# SPDX-License-Identifier: Apache-2.0
import subprocess
from pathlib import Path


def test_retired_template_stops_numeric_instances_only():
    source = Path("scripts/boxmunge-upgrade.d/units.sh").resolve()
    script = '''source "$1"
systemctl() {
    if [[ "$1" == list-units ]]; then
        if [[ "$*" == *socket* ]]; then
            printf '%s\\n' 'boxmunge-apid@227536.socket loaded active listening' 'other.socket loaded active listening' 'boxmunge-apid@bad.socket loaded active listening'
        else printf '%s\\n' 'boxmunge-apid@227536.service loaded active running'; fi
    else printf '%s\\n' "$*"; fi
}
retire_apid_instances socket
retire_apid_instances service
'''
    result = subprocess.run(["bash", "-c", script, "units-test", str(source)], capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["disable --now boxmunge-apid@227536.socket", "stop boxmunge-apid@227536.service"]


def test_socket_files_are_recorded_and_templates_are_not_enabled_without_instances():
    bootstrap = Path("bootstrap/systemd-units.sh").read_text()
    restore = Path("scripts/boxmunge-upgrade.d/units.sh").read_text()
    assert '"$1"/boxmunge-*.socket' in bootstrap and '"${SRC}/"*.socket' in bootstrap
    assert "'boxmunge-*.socket'" in restore
    assert '"$name" != *.socket' in restore
    for name in ("boxmunge-apid@.socket", "boxmunge-apid-gate.socket"):
        text = Path("systemd", name).read_text()
        assert "SocketMode=0600" in text and "RemoveOnStop=yes" in text
