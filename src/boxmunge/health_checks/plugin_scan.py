# SPDX-License-Identifier: Apache-2.0
"""Make source image scanning availability visible in health reports."""
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.plugin_store import installed
from datetime import datetime, timezone

from boxmunge.cve.scan_state import read_scan_state, decisions_from_scan_state, SCAN_MAX_AGE
from boxmunge.cve.policy import Disposition
from boxmunge.state import StateError


def check_plugin_scan(paths):
    from boxmunge import plugin_redeploy as runner
    source = {name: entry for name, entry in installed(paths).items()
              if (entry.release or {}).get('kind') == 'source'}
    if source and not runner.SCAN_IMPLEMENTED:
        return HealthCheck('plugin-scan', 'error', 'Plugin scanner is disabled. Remedy: restore the installed release.')
    if source and not callable(runner.scan_image):
        return HealthCheck('plugin-scan', 'error', 'Plugin scanner is not wired. Remedy: restore the installed release.')
    if not source:
        return HealthCheck('plugin-scan', 'ok', 'No source plugins installed.')
    details = []
    for name, entry in source.items():
        try:
            state = read_scan_state(paths.project_scan_state(name))
            if state is None:
                details.append(f'{name}: no fleet scan recorded')
                continue
            decisions = decisions_from_scan_state(state, project_name=name)
            stamp = datetime.fromisoformat(state['scanned_at'])
            if stamp.tzinfo is None or datetime.now(timezone.utc) - stamp > SCAN_MAX_AGE:
                details.append(f'{name}: last scan stale; run boxmunge security scan')
            cves = sorted({f.finding.cve_id for d in decisions for f in d.findings
                           if f.disposition in (Disposition.QUARANTINE, Disposition.STILL_RUNNING_AT_RISK)})
            if state.get('unscanned'):
                details.append(f'{name}: last scan incomplete ({"; ".join(state["unscanned"])})')
            if entry.release['image_id'] not in {d.image_ref for d in decisions}:
                details.append(f'{name}: installed image has no recorded scan')
            if cves:
                details.append(f'{name}: not quarantined ({", ".join(cves)})')
        except (StateError, OSError, ValueError, TypeError, KeyError) as exc:
            details.append(f'{name}: scan record unreadable ({exc})')
    if not details:
        return HealthCheck('plugin-scan', 'ok', ', '.join(sorted(source)) +
                           ': last scan clear. ' + runner.SCAN_NOTICE)
    return HealthCheck('plugin-scan', 'warn', runner.SCAN_NOTICE + ' ' +
                       '; '.join(details) + '. Remedy: boxmunge security scan; ship fixes with plugin-deploy.')
