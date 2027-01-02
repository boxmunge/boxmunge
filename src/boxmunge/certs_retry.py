# SPDX-License-Identifier: Apache-2.0
"""certs retry: ask Caddy again, now, for a project's missing certificates.

Caddy has no per-name "obtain again". An unchanged config's reload is a
no-op (which is why `prod-deploy --redeploy` does not help), and a forced
reload (`caddy reload --force`) replaces the whole config: every obtain in
flight on the box is cancelled, and each name with no certificate, on any
project, gets a fresh attempt at once with its backoff reset. Names that
have a certificate are untouched: no issuance, no restart. So this is a
box-wide nudge with project-scoped effects on a healthy box, and it says
so.

The steps, under the project lock:
1. the project's served hosts (cert_state) are probed; with none missing a
   valid certificate there is nothing to retry. A name Caddy issues from
   its local CA (and every name on a --self-signed-tls box) is no client's
   trusted certificate by design, and is never retried;
2. the DNS preflight runs on those hosts: retrying while DNS points
   elsewhere only burns Let's Encrypt's limit (refused unless
   --dns-pending; dns_preflight);
3. at most one retry per COOLDOWN on the whole box (state/certs-retry.json,
   which names the project): each forced reload gives every uncertified
   name on the box an attempt, and Let's Encrypt allows 5 failed
   validations per name per hour. The time is recorded before the reload,
   so a crash cannot skip it; a reload that fails removes the record again;
4. the forced reload, then the hosts are probed every POLL_EVERY until all
   are valid or POLL_FOR has passed;
5. each host is reported issued (issuer, expiry) or still failing with the
   last error its TLS log has logged since the reload (entries from before
   it are not shown as current).
"""
from __future__ import annotations

import fcntl
import math
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from boxmunge.caddy_runtime_log import read_caddy_runtime_log
from boxmunge import cert_probe
from boxmunge.cert_probe import CertProbe
from boxmunge.cert_state import last_error, served_hosts
from boxmunge.dns_preflight import dns_ready, local_ca_host, project_proxied
from boxmunge.docker import CaddyConfigRejected, DockerError, caddy_reload
from boxmunge.domain_index import collect, project_entry
from boxmunge.lock_file import LockFile
from boxmunge.log import log_operation
from boxmunge.manifest import ManifestError
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError, read_state, write_state
from boxmunge.tls_log import project_tls_log
from boxmunge.cmd_hint import cmd_hint

COMPONENT = "certs"
COOLDOWN = timedelta(minutes=15)
POLL_FOR = 120.0
POLL_EVERY = 5.0
SCOPE_NOTE = ("A forced reload restarts in-flight issuance for every name on this box "
              "that has no certificate yet (other projects' too); sites that have a "
              "certificate are untouched.")


@dataclass
class RetryOutcome:
    rc: int
    hosts: list[dict[str, Any]]

    def result(self) -> dict[str, Any]:
        return {"hosts": self.hosts, "all_issued": self.rc == 0 and bool(self.hosts)}


def _fail(message: str) -> RetryOutcome:
    print(f"ERROR: {message}", file=sys.stderr)
    return RetryOutcome(1, [])


def _hosts(paths: BoxPaths, project: str) -> list[str] | str:
    """The project's served hosts that get a Let's Encrypt certificate, or
    why there are none."""
    index = collect(paths)
    entry = project_entry(index, project)
    if entry is None:
        return f"'{project}' is not deployed, so it has no certificates to retry"
    if entry.problem is not None:
        print(f"WARNING: some of {project}'s hosts are unknown: {entry.problem}",
              file=sys.stderr)
    hosts = [h.host for h in served_hosts(paths, index, project)
             if not h.wildcard and not local_ca_host(paths, h.host)]
    if not hosts:
        return (f"Caddy serves no host of '{project}' that gets a Let's Encrypt "
                f"certificate (no live site, wildcard hosts only, or names from Caddy's "
                f"local CA), so there is nothing to retry")
    return hosts


def _cooldown(paths: BoxPaths, now: datetime) -> tuple[timedelta, str] | None:
    """(how long until the next retry on this box is allowed, the project
    the last one was for), or None."""
    path = paths.certs_retry_state
    state = read_state(path)   # StateError for a damaged record: refused, not ignored
    if not state:
        return None
    try:
        last = datetime.fromisoformat(state["at"])
    except (KeyError, TypeError, ValueError) as e:
        raise StateError(f"{path}: 'at' is not a timestamp ({e}); remove the file to "
                         f"retry") from e
    if last.tzinfo is None:
        raise StateError(f"{path}: 'at' has no timezone; remove the file to retry")
    left = last + COOLDOWN - now
    return (left, str(state.get("project", "?"))) if left > timedelta(0) else None


@contextmanager
def _cooldown_lock(paths: BoxPaths) -> Iterator[None]:
    """state/.certs-retry.lock, box-wide: the cooldown's read and write are
    one step, so two projects' retries at once cannot both pass it."""
    with LockFile(paths.certs_retry_lock) as lock:
        lock.acquire(fcntl.LOCK_EX)
        yield


def _claim(paths: BoxPaths, project: str, failing: list[str]) -> str | None:
    """Take the box's retry slot (record it), or say why not."""
    now = datetime.now(timezone.utc)
    with _cooldown_lock(paths):
        try:
            cooldown = _cooldown(paths, now)
        except StateError as e:
            return f"the last retry's record cannot be read: {e}"
        if cooldown is not None:
            left, last = cooldown
            # A project key may read this, so another project is not named;
            # the operations log names it for the owner.
            whose = project if last == project else "another project"
            return (f"Caddy's certificates were retried on this box (for {whose}) less "
                    f"than {int(COOLDOWN.total_seconds() // 60)} minutes ago; the next "
                    f"retry is allowed in {math.ceil(left.total_seconds() / 60)} minute(s). "
                    f"Each retry gives every name on the box without a certificate an "
                    f"attempt, and Let's Encrypt allows 5 failed validations per name per "
                    f"hour. Caddy keeps retrying on its own meanwhile "
                    f"(`{cmd_hint(f'tls-log {project}')}`).")
        write_state(paths.certs_retry_state,
                    {"at": now.isoformat(), "project": project, "hosts": failing})
    return None


def _view(probe: CertProbe, error: dict[str, str] | None) -> dict[str, Any]:
    return {"host": probe.host, "issued": probe.valid, "probe": probe.to_dict(),
            "last_error": error}


def _poll(hosts: list[str], sleep: Callable[[float], None],
          clock: Callable[[], float]) -> dict[str, CertProbe]:
    deadline = clock() + POLL_FOR
    while True:
        probes = {h: cert_probe.probe_host(h) for h in hosts}
        if all(p.valid for p in probes.values()) or clock() >= deadline:
            return probes
        sleep(POLL_EVERY)


def _errors(paths: BoxPaths, project: str, hosts: list[str],
            since: float) -> dict[str, dict[str, str] | None] | str:
    """host -> its last error logged at or after *since* (the reload), or
    why the log cannot be read."""
    minutes = math.ceil((time.time() - since) / 60) + 1
    try:
        text = read_caddy_runtime_log(minutes)
    except DockerError as e:
        return f"Caddy's log cannot be read: {e}"
    index = collect(paths)
    entry = project_entry(index, project)
    if entry is None:
        return f"'{project}' is no longer deployed"
    return {h: last_error(project_tls_log(text, entry, index, h).entries, since=since)
            for h in hosts}


def _report(project: str, probes: dict[str, CertProbe],
            errors: dict[str, dict[str, str] | None] | str) -> RetryOutcome:
    views = []
    for host, probe in probes.items():
        error = errors.get(host) if isinstance(errors, dict) else None
        views.append(_view(probe, error))
        if probe.valid:
            print(f"  {host}: issued by {probe.issuer or 'unknown issuer'}, expires "
                  f"{probe.not_after or 'unknown'}")
            continue
        print(f"  {host}: still no valid certificate: {probe.detail}")
        if error is not None:
            print(f"      last error {error['ts']}: {error['message']}")
    if isinstance(errors, str):
        print(f"  The last errors cannot be shown: {errors}", file=sys.stderr)
    if all(p.valid for p in probes.values()):
        print(f"{project}: every host has a valid certificate.")
        return RetryOutcome(0, views)
    print(f"ERROR: {project}: not every host has a valid certificate after "
          f"{POLL_FOR:g}s. Caddy keeps trying on its own; `{cmd_hint(f'tls-log {project}')}` "
          f"shows each attempt. The next retry on this box is allowed in "
          f"{int(COOLDOWN.total_seconds() // 60)} minutes.", file=sys.stderr)
    return RetryOutcome(1, views)


def retry_locked(project: str, paths: BoxPaths, *,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> RetryOutcome:
    """The certs retry core. Caller holds the project lock; never takes it."""
    hosts = _hosts(paths, project)
    if isinstance(hosts, str):
        return _fail(hosts)
    probes = {h: cert_probe.probe_host(h) for h in hosts}
    failing = [h for h, p in probes.items() if not p.valid]
    if not failing:
        print(f"{project}: every host already has a valid certificate; nothing to retry.")
        return RetryOutcome(0, [_view(p, None) for p in probes.values()])
    for host in failing:
        print(f"  {host}: {probes[host].detail}")
    try:
        proxied = project_proxied(paths, project)
    except ManifestError as e:
        return _fail(f"the manifest of '{project}' cannot be read: {e}")
    if not dns_ready(paths, project, failing, command="certs retry",
                     proxied=[h for h in failing if h in proxied], has_dry_run=False):
        return RetryOutcome(1, [_view(p, None) for p in probes.values()])
    claimed = _claim(paths, project, failing)
    if claimed is not None:
        return _fail(claimed)
    print(f"  {SCOPE_NOTE}")
    started = time.time()
    try:
        caddy_reload(paths.caddy, paths.state, force=True)
    except (CaddyConfigRejected, DockerError) as e:
        with _cooldown_lock(paths):
            paths.certs_retry_state.unlink(missing_ok=True)   # nothing was retried
        return _fail(f"the forced Caddy reload failed: {e}. Nothing was retried, so the "
                     f"retry is not counted against the cooldown.")
    log_operation(COMPONENT, f"Forced a Caddy reload to retry certificates for "
                  f"{', '.join(failing)}", paths, project=project, detail={"hosts": failing})
    print(f"  Caddy reloaded; waiting up to {POLL_FOR:g}s for {', '.join(failing)}...")
    polled = _poll(failing, sleep, clock)
    still = [h for h, p in polled.items() if not p.valid]
    errors = _errors(paths, project, still, started) if still else {}
    return _report(project, {**probes, **polled}, errors)
