# SPDX-License-Identifier: Apache-2.0
"""Make source image scanning availability visible in health reports."""
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.plugin_store import installed


def check_plugin_scan(paths):
    from boxmunge import plugin_redeploy as runner
    source = any((entry.release or {}).get('kind') == 'source' for entry in installed(paths).values())
    if source and not runner.SCAN_IMPLEMENTED:
        return HealthCheck('plugin-scan', 'warn', runner.SCAN_NOTICE + '. Remedy: none yet; track the release notes')
    if source and not callable(runner.scan_image):
        return HealthCheck('plugin-scan', 'error', 'Plugin scanner is not wired. Remedy: restore the installed release.')
    return HealthCheck('plugin-scan', 'ok', 'Scanning is available.' if source else 'No source plugins installed.')
