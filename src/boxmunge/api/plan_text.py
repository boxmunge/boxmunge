# SPDX-License-Identifier: Apache-2.0
"""The same apid-written words appear on the gate and in the nightly digest."""
from boxmunge.api.admission import canonical


def describe(action: str, params: dict, plan: dict) -> str:
    if action.startswith('walls.'):
        if action == 'walls.create':
            text = (f"New status screen on {params['host']} showing layout {params['layout']!r}, "
                    f"for {params['days']} days, label {params['label']!r}")
            if params.get('project'):
                text += f", project {params['project']!r}"
            if params['turn_on']:
                text += f", and turns on status screens for {params['plugin']}"
            return text+'.'
        target = 'all status screens' if params['id'] == 'all' else f"status screen {params['label']!r} (layout {params['layout']!r})"
        if action == 'walls.extend':
            return f"Extend {target} on {params['host']} for {params['days']} days."
        return f"End {target} on {params['host']}."
    if action.startswith('settings.'):
        return _settings(action, params)
    lines = [f"Action: {action}", f"Project: {params.get('project', 'box')}"]
    targets = plan.get("targets", {})
    if action == "app.action":
        lines += ["Description: " + targets.get("description", "")]
        if "summary" in targets:
            lines += ["Summary: " + targets["summary"]]
    lines += [f"{key}: {canonical(value)}" for key, value in sorted(params.items()) if key != "project"]
    lines += [f"Approved targets: {canonical(plan.get('targets', {}))}",
              "If the project changes, this action will stop without running."]
    return "\n".join(lines)


_STALE = " If the settings change before this runs, it stops without changing anything."


def _settings(action: str, params: dict) -> str:
    """Box settings in words. Params hold keyed hashes, never secrets; neither is shown."""
    if action == 'settings.set_offsite':
        keep = (f"deleting snapshots older than {params['max_age']}" if params.get('max_age')
                else "leaving expiry to the bucket's own lifecycle rule")
        return (f"Copy backups off-site to {params['backend']} bucket {params['bucket']!r}, path "
                f"{params['path']!r}, {keep}, with a new key (not shown). The remote is checked "
                f"live first; nothing is saved if the check fails." + _STALE)
    if action == 'settings.clear_offsite':
        return "Stop copying backups off-site. Snapshots already there stay." + _STALE
    if action == 'settings.set_alerts':
        return ("Send this box's alerts with new Pushover keys (not shown). A test notification "
                "goes first; nothing is saved if Pushover refuses it." + _STALE)
    return "Turn Pushover alerts off." + _STALE
