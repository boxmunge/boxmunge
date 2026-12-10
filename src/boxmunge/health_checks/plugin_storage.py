# SPDX-License-Identifier: Apache-2.0
"""Report portable plugin volume admission limits without changing containers."""
from boxmunge.commands.health_cmd import HealthCheck
import os

from boxmunge.plugin_store import PluginStore
from boxmunge.plugin_storage import FILE_LIMIT, measurement


def check_plugin_storage(paths):
    records = PluginStore(paths).entries() if os.path.lexists(paths.config / "plugins.yml") else {}
    details, status = [], "ok"
    for name, entry in records.items():
        if "data_limit_bytes" not in entry:
            continue
        maximum = entry["data_limit_bytes"]
        used, files = measurement(name, entry, fresh=True)
        if files > FILE_LIMIT:
            status = "error"
            details.append(f"{name}: {files}/{FILE_LIMIT} entries; API and starts refused. Free /data files and directories.")
        elif files * 5 >= FILE_LIMIT * 4:
            if status != "error":
                status = "warn"
            details.append(f"{name}: {files}/{FILE_LIMIT} entries (80% threshold). Free /data files and directories.")
        if used >= maximum:
            status = "error"
            details.append(f"{name}: {used}/{maximum} bytes; API and starts refused. Raise plugin install --data-limit-mib or free /data space.")
        elif used * 5 >= maximum * 4:
            if status != "error":
                status = "warn"
            details.append(f"{name}: {used}/{maximum} bytes (80% threshold). Raise --data-limit-mib or free /data space.")
    return HealthCheck(name="plugin-storage", status=status, detail="; ".join(details) or
                       "Plugin data below 80%; local Docker storage uses admission limits, not a hard filesystem quota.")
