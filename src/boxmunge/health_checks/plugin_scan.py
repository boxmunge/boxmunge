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
    from boxmunge.plugin_admission import admitted_image, warnings
    try:
        heal_warnings = warnings(paths)
    except (OSError, ValueError) as exc:
        details.append(f'Heal scan record unreadable ({exc}); run sudo boxmunge-server plugin heal')
        heal_warnings = {}
    for name, entry in source.items():
        try:
            if admitted_image(paths, name) != entry.release['image_id']:
                details.append(f'{name}: admitted image unknown for the installed image; '
                               'run sudo boxmunge-server plugin heal')
        except (OSError, ValueError) as exc:
            details.append(f'{name}: admission record unreadable ({exc}); '
                           'run sudo boxmunge-server plugin heal')
        warning = heal_warnings.get(name)
        if warning:
            details.append(warning['detail'])
        prior_count = len(details)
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
            if (warning and len(details) == prior_count
                    and 'admitted image unknown' not in warning['detail']
                    and stamp >= datetime.fromisoformat(warning['checked_at'])):
                details.remove(warning['detail'])
        except (StateError, OSError, ValueError, TypeError, KeyError) as exc:
            details.append(f'{name}: scan record unreadable ({exc})')
    if not details:
        return HealthCheck('plugin-scan', 'ok', ', '.join(sorted(source)) + ': last scan clear and fresh.')
    return HealthCheck('plugin-scan', 'warn', '; '.join(details) +
                       '. Remedy: boxmunge security scan; ship fixes with plugin-deploy.')
