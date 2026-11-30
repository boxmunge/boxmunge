# SPDX-License-Identifier: Apache-2.0
"""Certificate watch: alert when a production host has had no valid
certificate for more than GRACE.

A project's smoke test runs inside its container and passes while the
public site fails TLS. So check-all (the five-minute health tick, as root)
also probes every production host Caddy has a live site for, from outside
the container (cert_probe), and records in state/cert-watch.json since
when each failing host has failed:

- a host that has failed for longer than GRACE is alerted, once per
  project with all its failing hosts, priority 1, with the DNS preflight's
  verdict for each (the usual cause) and the commands that show and fix
  it; the alert counts as sent only once Pushover accepted it;
- while the same hosts stay failing, a reminder goes at most once every
  REMIND_AFTER; a host joining the set alerts afresh;
- a host that has a valid certificate again is logged as recovered and
  dropped, so a later failure starts a new GRACE.

Right after a promote "no certificate" is expected for a few seconds to
minutes, which GRACE covers. Staging hosts are not watched, nor names
Caddy issues from its local CA (dns_preflight.local_ca), nor anything on
a box installed with --self-signed-tls. The health
report's `certificates` row shows the same view, read-only.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge import cert_probe
from boxmunge.cert_probe import CertProbe
from boxmunge.cert_state import served_hosts
from boxmunge.dns_preflight import box_uses_local_certs, local_ca
from boxmunge.domain_index import PRODUCTION
from boxmunge.log import log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError, read_state, write_state

COMPONENT = "cert-watch"
GRACE = timedelta(minutes=15)
REMIND_AFTER = timedelta(hours=24)


@dataclass(frozen=True)
class Failing:
    host: str
    project: str
    since: datetime
    probe: CertProbe


def production_hosts(paths: BoxPaths) -> list[tuple[str, str]]:
    """(host, project) for every production host with a live site whose
    certificate comes from Let's Encrypt; none on a box whose certificates
    all come from Caddy's local CA (local_certs), which no client trusts."""
    if box_uses_local_certs(paths):
        return []
    return [(h.host, h.project) for h in served_hosts(paths)
            if h.environment == PRODUCTION and not h.wildcard and not local_ca(h.host)]


def _since(record: Any, now: datetime) -> datetime:
    try:
        since = datetime.fromisoformat(record["since"])
    except (KeyError, TypeError, ValueError) as e:
        raise StateError(f"a host's 'since' is not a timestamp ({e})") from e
    return since if since.tzinfo else since.replace(tzinfo=timezone.utc)


def read_watch(paths: BoxPaths) -> dict[str, Any]:
    """The recorded state; StateError when it cannot be read as one."""
    state = read_state(paths.cert_watch_state)
    if not state:
        return {"hosts": {}, "alerted": {}}
    if not isinstance(state.get("hosts"), dict) or not isinstance(state.get("alerted"), dict):
        raise StateError(f"{paths.cert_watch_state}: expected 'hosts' and 'alerted' mappings")
    return state


def failing_hosts(paths: BoxPaths, state: dict[str, Any], now: datetime) -> list[Failing]:
    """Every production host without a valid certificate now, with since
    when (now for one not seen failing before)."""
    failing = []
    for host, project in production_hosts(paths):
        probe = cert_probe.probe_host(host)
        if probe.valid:
            continue
        record = state["hosts"].get(host)
        since = _since(record, now) if record is not None else now
        failing.append(Failing(host, project, since, probe))
    return failing


def _alert_body(paths: BoxPaths, project: str, hosts: list[Failing], now: datetime) -> str:
    from boxmunge.dns_preflight import check_hosts, problem_lines  # patched in tests
    lines = [f"{f.host}: {f.probe.detail} (for {int((now - f.since).total_seconds() // 60)} "
             f"min)" for f in hosts]
    report = check_hosts(paths, [f.host for f in hosts])
    problems = problem_lines(report)
    lines.append("DNS: " + ("; ".join(problems) if problems else
                            f"every host points only at this box ({', '.join(report.box)})"))
    lines.append(f"Why: boxmunge tls-log {project} (and caddy-status). Once DNS points "
                 f"here: boxmunge certs retry {project}")
    return "\n".join(lines)


def _due(alerted: Any, hosts: list[str], now: datetime) -> bool:
    if not isinstance(alerted, dict) or not set(hosts) <= set(alerted.get("hosts", [])):
        return True
    try:
        at = datetime.fromisoformat(alerted["at"])
    except (KeyError, TypeError, ValueError):
        return True
    return now - at >= REMIND_AFTER


def watch_certificates(paths: BoxPaths, *, now: datetime | None = None) -> None:
    """One tick: probe, record, alert what is due, log what recovered."""
    now = now or datetime.now(timezone.utc)
    try:
        state = read_watch(paths)
    except StateError as e:
        print(f"ERROR: {COMPONENT}: {e}; starting it afresh", file=sys.stderr)
        log_warning(COMPONENT, f"{e}; starting it afresh", paths)
        state = {"hosts": {}, "alerted": {}}
    failing = failing_hosts(paths, state, now)
    for host in sorted(set(state["hosts"]) - {f.host for f in failing}):
        log_operation(COMPONENT, f"{host} has a valid certificate again", paths,
                      project=state["hosts"][host].get("project"))
    by_project: dict[str, list[Failing]] = {}
    for f in failing:
        by_project.setdefault(f.project, []).append(f)
    alerted = {p: a for p, a in state["alerted"].items() if p in by_project}
    for project, hosts in sorted(by_project.items()):
        overdue = [f for f in hosts if now - f.since >= GRACE]
        names = sorted(f.host for f in overdue)
        if not overdue or not _due(alerted.get(project), names, now):
            continue
        title = f"{project}: no valid certificate for {', '.join(names)}"
        if notify(paths, title, _alert_body(paths, project, overdue, now),
                  component=COMPONENT, project=project, priority=1):
            alerted[project] = {"hosts": names, "at": now.isoformat()}
            log_operation(COMPONENT, f"Alert sent: {title}", paths, project=project)
        else:
            log_warning(COMPONENT, f"Alert not delivered ({title}); retrying on the next "
                        f"tick", paths, project=project)
    write_state(paths.cert_watch_state, {
        "checked_at": now.isoformat(),
        "hosts": {f.host: {"project": f.project, "since": f.since.isoformat(),
                           "state": f.probe.state, "detail": f.probe.detail}
                  for f in failing},
        "alerted": alerted,
    })
