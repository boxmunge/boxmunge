# SPDX-License-Identifier: Apache-2.0
"""Source plugin scans: fixed runtime policy, admission and fleet alerts."""
from dataclasses import replace

from boxmunge.commands.security_scan_inputs import (
    ProjectHardening, ProjectScanError, plugin_inventory, project_meta,
)
from boxmunge.cve import exploited
from boxmunge.cve.alerting import Alert, emit_scan_alerts
from boxmunge.cve.hardening import HardeningProfile
from boxmunge.cve.policy import Disposition
from boxmunge.cve.scan_state import write_scan_state, ScanStateWriteError
from boxmunge.cve import suppressions
from boxmunge.printable_text import one_line


SCAN_NOTICE = ('Source plugin images and recorded bases are scanned; automatic plugin '
               'quarantine is unavailable. Install, redeploy, rollback and heal of a new image '
               'scan before start and refuse quarantine-level findings or incomplete scans. '
               'Heal of an admitted image scans and alerts while keeping it running.')


def hit_lines(decision) -> list[str]:
    """One line per quarantine-level finding of the decision's image: the CVE, the
    package with its installed version, and the fixed version or that none exists.
    Scanner text is a publisher's, so each part is one printable line."""
    hits = [f.finding for f in decision.findings if f.disposition == Disposition.QUARANTINE]
    return [f"    {one_line(f.cve_id, 200)}: {one_line(f.package, 200)} {one_line(f.installed_version, 200)}, "
            f"{'fixed in ' + one_line(f.fixed_version, 200) if f.fixed_version else 'no fix available'}"
            for f in sorted(hits, key=lambda f: (f.cve_id, f.package))]


def build_only_notes(decisions, build_only) -> list[str]:
    """Findings in bases only a build stage uses: they are not in the running
    image, so they alert (package named) and do not block."""
    notes = []
    for d in decisions:
        lines = hit_lines(d) if d.image_ref in build_only else []
        if lines:
            notes.append(f"  in build-only base {one_line(d.image_ref, 200)} (not in the running image):")
            notes.extend(lines)
    return notes


class PluginScanIncomplete(ProjectScanError):
    """A source image could not be completely checked."""


def clear_stale_quarantine(paths, plugin):
    """Plugins are alerted, never quarantined. Before 0.13.6 a fleet scan
    could take a registry plugin down the project path, whose quarantine
    wrote its record and then failed (a plugin names no hosts) before it
    stopped anything. Clear such a record, once, under the plugin's lock."""
    from boxmunge import restart_hold
    from boxmunge.cve.quarantine import clear_quarantine_state, is_quarantined, read_quarantine_state
    from boxmunge.log import log_operation
    if not is_quarantined(plugin, paths):
        return
    state = read_quarantine_state(plugin, paths) or {}
    if state.get('restart_policies'):  # give back any held policies first; Docker errors raise
        restart_hold.release(plugin, state['restart_policies'])
    clear_quarantine_state(plugin, paths)
    log_operation('cve-scan', f'cleared a stale quarantine record for plugin {plugin}; '
                  'plugins are alerted, not quarantined', paths, project=plugin)


def scan_plugin_locked(paths, plugin, *, kev, alerts=None, scanned=None, clock=None,
                       audit_only=False, image_id=None, registry=False):
    """Scan under the caller's project lock; candidate results never replace live state."""
    from boxmunge.commands.security_scan_core import ProjectScan, _scan_targets, scan_clock
    from boxmunge.commands.security_scan_evaluate import evaluate
    from boxmunge.commands.security_scan_inputs import load_prior_decisions
    if alerts is None and not audit_only:
        raise ValueError('Plugin scans need an alerts list unless audit_only')
    today, now = clock or scan_clock()
    if not audit_only:
        clear_stale_quarantine(paths, plugin)
    inventory = plugin_inventory(paths, plugin, image_id=image_id, registry=registry)
    meta = project_meta(plugin, {}, [])
    profile = ProjectHardening(HardeningProfile(True, True, False, False), None)
    try:
        supps = suppressions.load_suppressions(paths.host_suppressions, scope="host")
    except suppressions.SuppressionsError as exc:
        raise ProjectScanError(f"Failed to load host-scoped suppressions: {exc}") from exc
    results, failed, skipped, warnings = _scan_targets(paths, plugin, inventory.targets, scanned)
    complete = not (failed or skipped or inventory.unidentified)
    decisions = evaluate(paths, plugin, meta, profile, supps, results,
                         exploited.load_exploited(paths, today, cisa=kev), today,
                         now=now, complete=complete, alerts=None)
    scan = ProjectScan(plugin, meta.posture.value, False, tuple(decisions),
                       tuple([SCAN_NOTICE, *warnings]), failed_images=tuple(failed),
                       skipped_images=tuple(skipped), unidentified=tuple(inventory.unidentified.items()),
                       basis=inventory.basis, build_only_images=tuple(sorted(inventory.build_only)))
    if audit_only:
        return scan
    prior, prior_date = load_prior_decisions(paths, plugin)
    blocking = sorted({f.finding.cve_id for d in decisions if d.image_ref not in inventory.build_only
                       for f in d.findings if f.disposition == Disposition.QUARANTINE})
    build_notes = build_only_notes(decisions, inventory.build_only)
    # Fleet scans retain the policy explanation while making the actual
    # outcome explicit: this release has no automatic plugin stop or lift.
    actual = tuple(replace(d, findings=tuple(
        replace(f, disposition=Disposition.STILL_RUNNING_AT_RISK,
                explanation=f.explanation + ' Plugin is not quarantined; scan-and-alert only.')
        if f.disposition == Disposition.QUARANTINE else f for f in d.findings),
        quarantine_required=False,
        at_risk_running=d.at_risk_running or d.quarantine_required) for d in decisions)
    if blocking:
        fix = (f'run plugin-update {plugin} --version X.Y.Z once the publisher ships a fix'
               if not any(t.tier == 'built' for t in inventory.targets) else
               f'ship a fixed source release with plugin-deploy {plugin}')
        alerts.append(Alert('still_running', f'Plugin {plugin}: quarantine-level findings',
                            f'Plugin {plugin} is not quarantined and keeps running with {", ".join(blocking)}: '
                            f'plugins are alerted, never quarantined. Now: {fix}, or take it down with sudo boxmunge-server '
                            f'plugin remove {plugin}. ' + SCAN_NOTICE, 1, project=plugin))
    if build_notes:
        alerts.append(Alert('still_running', f'Plugin {plugin}: findings in build-only bases',
                            f'Plugin {plugin} keeps running. Its build stages use bases with quarantine-level findings; '
                            f'they are not in the running image, so nothing is blocked:\n' + '\n'.join(build_notes)
                            + '\nA leaner builder base (an alpine variant) avoids them.', 1, project=plugin))
    # A build-only base's findings have their own alert above; they are not at risk in the running image.
    transitions = emit_scan_alerts(project_name=plugin, posture=meta.posture,
                                   current=tuple(d for d in actual if d.image_ref not in inventory.build_only), prior=prior, suppressions=supps,
                                   paths=paths, today=today, prior_date=prior_date)
    alerts.extend(a for a in transitions.alerts if not (blocking and a.kind == 'still_running'))
    error = None
    scan = replace(scan, decisions=actual)
    try:
        write_scan_state(paths.project_scan_state(plugin), decisions=actual, judged_on=today,
                         unscanned=tuple(scan.incomplete_reasons()), basis=inventory.basis)
    except ScanStateWriteError as exc:
        error = str(exc)
    return replace(scan, record_error=error)
