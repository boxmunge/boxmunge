# SPDX-License-Identifier: Apache-2.0
"""The same apid-written words appear on the gate and in the nightly digest."""
from boxmunge.api.admission import canonical


def describe(action: str, params: dict, plan: dict) -> str:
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
