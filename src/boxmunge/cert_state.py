# SPDX-License-Identifier: Apache-2.0
"""Each served host's certificate state: what Caddy serves (cert_probe),
whether an obtain is in progress, and the last obtain error.

- The hosts: every deployed project's production hosts while its site file
  exists, and its staging hosts while its staging site is up
  (domain_index). Wildcard hosts are listed but not probed.
- In progress: certmagic holds /data/caddy/locks/issue_cert_<name>.lock
  while it obtains a name, including its backoff sleeps, and refreshes it
  every few seconds. Only those files' modification times are read, with
  `stat` inside the Caddy container as the container's own user: nothing
  of Caddy's storage is read from the host, and no certificate or key file
  is ever opened.
- The last error: the newest error entry for the host in the project's
  filtered TLS log (tls_log), unless a later entry says a certificate was
  obtained or renewed.

The locks and the log are read only for a host without a valid
certificate: an issued host needs neither, and the log read is the slow
part.

Each source fails on its own, said in its own field: a lock listing or a
log that cannot be read never hides the probe's answer.
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from boxmunge.bounded_run import OutputError, run_bounded
from boxmunge.caddy_runtime_log import CADDY_CONTAINER, DOCKER_ERROR_PREFIXES
from boxmunge import cert_probe
from boxmunge.cert_probe import MISSING, VALID, CertProbe
from boxmunge.dns_preflight import local_ca_host
from boxmunge.docker import DockerError
from boxmunge.docker_run import docker_env
from boxmunge.domain_index import PRODUCTION, ProjectDomains, collect
from boxmunge.paths import BoxPaths
from boxmunge.tls_log import project_tls_log

ISSUED, OBTAINING, NOT_ISSUED, INVALID, UNREACHABLE, NOT_PROBED, LOCAL_CA = (
    "issued", "obtaining", "missing", "invalid", "unreachable", "not-probed", "local-ca")
FINE = (ISSUED, NOT_PROBED, LOCAL_CA)   # states that are no problem
# certmagic renews a certificate only from its configured issuers' storage:
# with Let's Encrypt the only one, a cached ZeroSSL certificate is never
# renewed; Caddy obtains a Let's Encrypt one when it next starts.
ZEROSSL_NOTE = ("on a ZeroSSL certificate, which Caddy will not renew now that Let's "
                "Encrypt is its only issuer: restart Caddy before it expires (as supervisor: "
                "sudo docker restart boxmunge-caddy), once DNS and CAA allow Let's Encrypt")
LOCK_DIR = "/data/caddy/locks"
LOCK_FRESH_SECONDS = 30      # certmagic refreshes a held lock every 5 s
LOCK_TIMEOUT = 30
_SAFE = re.compile(r"[^\w@.-]")
_SUCCESS = ("certificate obtained successfully", "certificate renewed successfully")


@dataclass(frozen=True)
class ServedHost:
    host: str
    project: str
    environment: str

    @property
    def wildcard(self) -> bool:
        return self.host.startswith("*.")


def served_hosts(paths: BoxPaths, index: list[ProjectDomains] | None = None,
                 project: str | None = None) -> list[ServedHost]:
    """The hosts Caddy has a site for, by project (or *project*'s only)."""
    index = collect(paths) if index is None else index
    hosts = []
    for entry in index:
        if project is not None and entry.project != project:
            continue
        live = os.path.lexists(paths.project_caddy_site(entry.project))
        for d in entry.domains:
            if d.environment == PRODUCTION and not live:
                continue
            hosts.append(ServedHost(d.name.lower(), entry.project, d.environment))
    return hosts


def lock_name(host: str) -> str:
    """certmagic's lock file name for an obtain of *host* (KeyBuilder.Safe)."""
    safe = host.strip().lower().replace(" ", "_").replace("+", "_plus_")
    safe = safe.replace("*", "wildcard_").replace(":", "-").replace("..", "")
    return "issue_cert_" + _SAFE.sub("", safe) + ".lock"


def lock_refreshed(hosts: list[str], now: float | None = None) -> dict[str, float | None]:
    """host -> when its held issue lock was last refreshed (epoch seconds),
    or None when no fresh lock is held. DockerError when the listing fails."""
    if not hosts:
        return {}
    paths = {f"{LOCK_DIR}/{lock_name(h)}": h for h in hosts}
    cmd = ["docker", "exec", CADDY_CONTAINER, "stat", "-c", "%Y %n", *paths]
    try:
        result = run_bounded(cmd, timeout=LOCK_TIMEOUT, env=docker_env(),
                             stdin=subprocess.DEVNULL, capture_output=True, text=True,
                             keep=65536, budget=65536)
    except FileNotFoundError as e:
        raise DockerError(f"docker is not available here ({e})") from e
    except subprocess.TimeoutExpired as e:
        raise DockerError(f"listing Caddy's issue locks took over {LOCK_TIMEOUT}s") from e
    except OutputError as e:
        raise DockerError(f"listing Caddy's issue locks: {e.reason}") from e
    other = [line for line in result.stderr.splitlines()
             if line.strip() and "No such file or directory" not in line]
    if other:
        docker = [line for line in other if line.startswith(DOCKER_ERROR_PREFIXES)]
        raise DockerError(f"listing Caddy's issue locks failed: "
                          f"{(docker or other)[-1].strip()[:300]}")
    now = time.time() if now is None else now
    found: dict[str, float | None] = dict.fromkeys(hosts)
    for line in result.stdout.splitlines():
        mtime, _, path = line.strip().partition(" ")
        if path in paths and mtime.isdigit() and now - int(mtime) <= LOCK_FRESH_SECONDS:
            found[paths[path]] = float(mtime)
    return found


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def last_error(entries: list[dict[str, Any]],
               since: float | None = None) -> dict[str, str] | None:
    """The newest error entry not followed by a success, as {ts, message};
    with *since* (epoch seconds), only entries logged at or after it."""
    latest = None
    for entry in entries:
        if since is not None and _epoch(entry["ts"]) < since:
            continue
        if entry["msg"] in _SUCCESS:
            latest = None
        elif entry["level"] == "error":
            text = entry["error"] or entry["problem"] or entry["msg"] or "(no message)"
            latest = {"ts": entry["ts"], "message": text}
    return latest


def _state(probe: CertProbe, since: float | None) -> str:
    if probe.state == VALID:
        return ISSUED
    if since is not None:
        return OBTAINING
    if probe.state == MISSING:
        return NOT_ISSUED
    return INVALID if probe.state == "invalid" else UNREACHABLE


def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def host_states(paths: BoxPaths, hosts: list[ServedHost], index: list[ProjectDomains],
                read_log: Callable[[], str]) -> tuple[list[dict[str, Any]], str | None]:
    """(one view per host, why Caddy's log could not be read). *read_log*
    gives Caddy's runtime log (DockerError when it cannot); it is read only
    when a host has no valid certificate, as are the issue locks."""
    probed = {h.host: cert_probe.probe_host(h.host) for h in hosts if not h.wildcard}
    local = {h for h in probed if local_ca_host(paths, h)}
    pending = [h for h, p in probed.items() if not p.valid and h not in local]
    locks: dict[str, float | None] = {}
    lock_problem = log_problem = None
    log_text = None
    if pending:
        try:
            locks = lock_refreshed(pending)
        except DockerError as e:
            lock_problem = str(e)
        try:
            log_text = read_log()
        except DockerError as e:
            log_problem = f"Caddy's log cannot be read: {e}"
    entries = {e.project: e for e in index}
    views = []
    for h in hosts:
        view: dict[str, Any] = {"host": h.host, "project": h.project,
                                "environment": h.environment}
        if h.wildcard:
            views.append({**view, "state": NOT_PROBED, "probe": None,
                          "lock_refreshed_at": None, "last_error": None,
                          "problem": "wildcard host: not probed", "note": None})
            continue
        probe = probed[h.host]
        if h.host in local:
            views.append({**view, "state": LOCAL_CA, "probe": probe.to_dict(),
                          "lock_refreshed_at": None, "last_error": None,
                          "problem": None, "note": "from Caddy's local CA: not publicly "
                                                   "trusted, as expected"})
            continue
        since = locks.get(h.host)
        error, problem = None, None
        if h.host in pending:
            problem = "; ".join(p for p in (lock_problem, log_problem) if p) or None
            if log_text is not None:
                log = project_tls_log(log_text, entries[h.project], index, h.host)
                error = last_error(log.entries)
        views.append({**view, "state": _state(probe, since), "probe": probe.to_dict(),
                      "lock_refreshed_at": None if since is None else _iso(since),
                      "last_error": error, "problem": problem, "note": _note(probe)})
    return views, log_problem


def _note(probe: CertProbe) -> str | None:
    return ZEROSSL_NOTE if probe.valid and "zerossl" in (probe.issuer or "").lower() else None
