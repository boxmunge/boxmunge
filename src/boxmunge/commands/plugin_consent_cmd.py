# SPDX-License-Identifier: Apache-2.0
"""Root's narrow project-consent publication entry point."""
import os

from boxmunge import plugin_policy
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.paths import BoxPaths
from boxmunge.plugin_consent_snapshot import publish, remove


def cmd_plugin_consent(args):
    parsed = parse_args("plugin-consent", args, min_positional=2, max_positional=2)
    operation, project = parsed.positional
    if operation not in {"publish", "remove"}:
        usage_error("plugin-consent", "Choose publish or remove.")
    if os.geteuid() != plugin_policy.OWNER:
        raise PermissionError("Plugin consent snapshots require root. Run sudo boxmunge-server plugin-consent.")
    {"publish": publish, "remove": remove}[operation](BoxPaths(), project)
