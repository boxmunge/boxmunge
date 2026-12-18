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
