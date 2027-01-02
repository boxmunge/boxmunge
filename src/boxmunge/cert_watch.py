# SPDX-License-Identifier: Apache-2.0
"""Certificate watch: alert when a production host has had no valid
certificate for more than GRACE, or its valid one expires within
EXPIRY_WARN_DAYS.

A project's smoke test runs inside its container and passes while the
public site fails TLS. So check-all (the five-minute health tick, as root)
also probes every production host Caddy has a live site for, from outside
the container (cert_probe), and records in state/cert-watch.json since
when each failing host has failed:

- a host that has failed for longer than GRACE is alerted, once per
  project with all its failing hosts, priority 1, with the DNS preflight's
  verdict for each (the usual cause) and the commands that show and fix
  it. A proxied host (manifest proxied_hosts) gets a note that a CDN
  redirecting /.well-known/acme-challenge/ to HTTPS breaks HTTP-01;
- while the same hosts stay failing, a reminder goes at most once every
  REMIND_AFTER; a host joining the set alerts afresh, also one that
  recovered and failed again (recovery drops it from the alerted set);
- when every probed host is unreachable, Caddy itself is not answering:
  one box-level alert instead of one per project;
- a valid certificate with under EXPIRY_WARN_DAYS left means renewal has
  failed (Caddy renews 30 days ahead): alerted once per project, reminded
  daily. A ZeroSSL certificate left from before Let's Encrypt became the
  only issuer is never renewed (cert_state.ZEROSSL_NOTE), and gets here;
- a host with a valid certificate again is logged as recovered and
  dropped, so a later failure starts a new GRACE.

An alert counts as sent only once Pushover accepted it. Without Pushover
configured nothing is sent, built or logged per tick: the `alerts` health
row says so, and the `certificates` row shows the hosts.

Right after a promote "no certificate" is expected for a few seconds to
minutes, which GRACE covers. Staging hosts are not watched, nor names
whose certificate comes from Caddy's local CA (dns_preflight.local_ca_host).
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge import cert_probe
from boxmunge.cert_probe import UNREACHABLE, CertProbe
from boxmunge.cert_state import ZEROSSL_NOTE, served_hosts
from boxmunge.config import ConfigError, load_config
from boxmunge.dns_preflight import local_ca_host, project_proxied
from boxmunge.domain_index import PRODUCTION
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.manifest import ManifestError
from boxmunge.alert_channels import configured
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError, read_state, write_state

COMPONENT = "cert-watch"
GRACE = timedelta(minutes=15)
REMIND_AFTER = timedelta(hours=24)
EXPIRY_WARN_DAYS = 14
BOX = "_caddy"            # the alerted key of the box-level "Caddy is down" alert
EXPIRING = "expiring:"    # prefix of a project's expiry alert key
CDN_NOTE = ("{host} is proxied by a CDN: Let's Encrypt validates through it over "
            "HTTP-01, so the CDN must pass /.well-known/acme-challenge/ through on "
            "plain HTTP (an 'always use HTTPS' rule breaks it)")


@dataclass(frozen=True)
class Failing:
    host: str
    project: str
    since: datetime
    probe: CertProbe


def production_hosts(paths: BoxPaths) -> list[tuple[str, str]]:
    """(host, project) for every production host with a live site whose
    certificate comes from Let's Encrypt."""
    return [(h.host, h.project) for h in served_hosts(paths)
            if h.environment == PRODUCTION and not h.wildcard
            and not local_ca_host(paths, h.host)]


def _stamp(value: Any, where: str) -> datetime:
    try:
        at = datetime.fromisoformat(value)
    except (TypeError, ValueError) as e:
        raise StateError(f"{where} is not a timestamp ({e})") from e
    if at.tzinfo is None:
        raise StateError(f"{where} has no timezone")
    return at


def read_watch(paths: BoxPaths) -> dict[str, Any]:
    """The recorded state, every record checked; StateError when any part
    is not what this module writes."""
    path = paths.cert_watch_state
    state = read_state(path)
    if not state:
        return {"hosts": {}, "alerted": {}}
    hosts, alerted = state.get("hosts"), state.get("alerted")
    if not isinstance(hosts, dict) or not isinstance(alerted, dict):
        raise StateError(f"{path}: expected 'hosts' and 'alerted' mappings")
    for host, record in hosts.items():
        if not isinstance(record, dict) or not isinstance(record.get("project"), str):
            raise StateError(f"{path}: the record of {host!r} has no project")
        _stamp(record.get("since"), f"{path}: the 'since' of {host!r}")
    for key, record in alerted.items():
        if not (isinstance(record, dict) and isinstance(record.get("hosts"), list)
                and all(isinstance(h, str) for h in record["hosts"])):
            raise StateError(f"{path}: the alert record {key!r} has no list of hosts")
        _stamp(record.get("at"), f"{path}: the 'at' of alert {key!r}")
    return state


def _probe_all(paths: BoxPaths) -> list[tuple[str, str, CertProbe]]:
    return [(host, project, cert_probe.probe_host(host))
            for host, project in production_hosts(paths)]


def failing_hosts(paths: BoxPaths, state: dict[str, Any], now: datetime,
                  probed: list[tuple[str, str, CertProbe]] | None = None) -> list[Failing]:
    """Every production host without a valid certificate now, with since
    when (now for one not seen failing before). *state* is read_watch's."""
    failing = []
    for host, project, probe in _probe_all(paths) if probed is None else probed:
        if probe.valid:
            continue
        record = state["hosts"].get(host)
        since = datetime.fromisoformat(record["since"]) if record is not None else now
        failing.append(Failing(host, project, since, probe))
    return failing


def expiring(probed: list[tuple[str, str, CertProbe]]) -> list[tuple[str, str, CertProbe]]:
    """The valid certificates with under EXPIRY_WARN_DAYS left."""
    return [(h, p, probe) for h, p, probe in probed if probe.valid
            and probe.days_left is not None and probe.days_left < EXPIRY_WARN_DAYS]


def _can_alert(paths: BoxPaths) -> bool:
    try:
        return configured(load_config(paths))
    except ConfigError:
        return False       # the alerts and host-config health rows say why


def _proxied(paths: BoxPaths, project: str) -> frozenset[str]:
    try:
        return project_proxied(paths, project)
    except ManifestError as e:
        log_error(COMPONENT, f"the manifest of {project} cannot be read: {e}", paths,
                  project=project)
        return frozenset()


def _failing_body(paths: BoxPaths, project: str, hosts: list[Failing], now: datetime) -> str:
    from boxmunge.dns_preflight import check_hosts, problem_lines  # patched in tests
    proxied = _proxied(paths, project)
    lines = [f"{f.host}: {f.probe.detail} (for {int((now - f.since).total_seconds() // 60)} "
             f"min)" for f in hosts]
    try:
        report = check_hosts(paths, [f.host for f in hosts], proxied=proxied)
    except Exception as e:  # noqa: BLE001 — one project's DNS check must not stop the watch
        log_error(COMPONENT, f"the DNS check for {project} failed: {type(e).__name__}",
                  paths, project=project)
        lines.append(f"DNS: the check itself failed ({type(e).__name__}); see the "
                     f"cert-watch log")
        report = None
    if report is not None:
        problems = problem_lines(report)
        lines.append("DNS: " + ("; ".join(problems) if problems else
                                "every host resolves everywhere, to this box unless "
                                f"proxied ({', '.join(report.box)})"))
    lines += [CDN_NOTE.format(host=f.host) for f in hosts if f.host in proxied]
    lines.append(f"Why: boxmunge tls-log {project} (and caddy-status). Once DNS points "
                 f"here: boxmunge certs retry {project}")
    return "\n".join(lines)


def _expiring_body(project: str, hosts: list[tuple[str, str, CertProbe]]) -> str:
    lines = [f"{h}: {probe.detail}" + (f"; {ZEROSSL_NOTE}" if "zerossl" in
                                        (probe.issuer or "").lower() else "")
             for h, _, probe in hosts]
    lines.append(f"Caddy renews 30 days ahead, so renewal is failing: boxmunge tls-log "
                 f"{project} says why")
    return "\n".join(lines)


def _due(alerted: Any, hosts: list[str], now: datetime) -> bool:
    if alerted is None or not set(hosts) <= set(alerted["hosts"]):
        return True
    at = datetime.fromisoformat(alerted["at"])
    # Later than now: the clock was wrong when it was stored.
    return at > now or now - at >= REMIND_AFTER


def _send(paths: BoxPaths, alerted: dict[str, Any], key: str, names: list[str],
          title: str, body: Any, now: datetime, project: str | None) -> None:
    """Send one alert if due; *body* is called only then."""
    if not _due(alerted.get(key), names, now):
        return
    if notify(paths, title, body(), component=COMPONENT, project=project, priority=1):
        alerted[key] = {"hosts": names, "at": now.isoformat()}
        log_operation(COMPONENT, f"Alert sent: {title}", paths, project=project)
    else:
        log_warning(COMPONENT, f"Alert not delivered ({title}); retrying on the next "
                    f"tick", paths, project=project)


def _alert(paths: BoxPaths, failing: list[Failing], soon: list[tuple[str, str, CertProbe]],
           alerted: dict[str, Any], probed_count: int, now: datetime) -> None:
    overdue = [f for f in failing if now - f.since >= GRACE]
    if overdue and len(failing) == probed_count and all(
            f.probe.state == UNREACHABLE for f in failing):
        names = sorted(f.host for f in overdue)
        _send(paths, alerted, BOX, names, "Caddy does not answer on 127.0.0.1:443",
              lambda: (f"No production host's handshake completes ({failing[0].probe.detail}"
                       f"); every site is down. `boxmunge health` (the caddy row) and "
                       f"`caddy-status` say why."), now, None)
        return
    by_project: dict[str, list[Failing]] = {}
    for f in overdue:
        by_project.setdefault(f.project, []).append(f)
    for project, hosts in sorted(by_project.items()):
        names = sorted(f.host for f in hosts)
        _send(paths, alerted, project, names,
              f"{project}: no valid certificate for {', '.join(names)}",
              lambda p=project, h=hosts: _failing_body(paths, p, h, now), now, project)
    by_expiry: dict[str, list[tuple[str, str, CertProbe]]] = {}
    for item in soon:
        by_expiry.setdefault(item[1], []).append(item)
    for project, items in sorted(by_expiry.items()):
        names = sorted(h for h, _, _ in items)
        _send(paths, alerted, EXPIRING + project, names,
              f"{project}: certificate expires within {EXPIRY_WARN_DAYS} days for "
              f"{', '.join(names)}", lambda p=project, i=items: _expiring_body(p, i),
              now, project)


def _still_alerted(alerted: dict[str, Any], failing: set[str],
                   soon: set[str]) -> dict[str, Any]:
    """The alert records, each without the hosts that recovered (so a host
    that fails again alerts afresh); a record with none left is dropped."""
    kept = {}
    for key, record in alerted.items():
        current = soon if key.startswith(EXPIRING) else failing
        hosts = [h for h in record["hosts"] if h in current]
        if hosts:
            kept[key] = {**record, "hosts": hosts}
    return kept


def watch_certificates(paths: BoxPaths, *, now: datetime | None = None) -> None:
    """One tick: probe, record, alert what is due, log what recovered."""
    now = now or datetime.now(timezone.utc)
    try:
        state = read_watch(paths)
    except StateError as e:
        print(f"ERROR: {COMPONENT}: {e}; starting it afresh", file=sys.stderr)
        log_warning(COMPONENT, f"{e}; starting it afresh", paths)
        state = {"hosts": {}, "alerted": {}}
    probed = _probe_all(paths)
    failing = failing_hosts(paths, state, now, probed)
    soon = expiring(probed)
    for host in sorted(set(state["hosts"]) - {f.host for f in failing}):
        log_operation(COMPONENT, f"{host} has a valid certificate again", paths,
                      project=state["hosts"][host]["project"])
    alerted = _still_alerted(state["alerted"], {f.host for f in failing},
                             {h for h, _, _ in soon})
    if _can_alert(paths):
        _alert(paths, failing, soon, alerted, len(probed), now)
    write_state(paths.cert_watch_state, {
        "checked_at": now.isoformat(),
        "hosts": {f.host: {"project": f.project, "since": f.since.isoformat(),
                           "state": f.probe.state, "detail": f.probe.detail}
                  for f in failing},
        "alerted": alerted,
    })
