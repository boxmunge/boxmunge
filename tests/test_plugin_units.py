# SPDX-License-Identifier: Apache-2.0
import subprocess
from pathlib import Path

from boxmunge import platform_services
from boxmunge.platform_services import restart as restart_services


def test_python_service_refresh_restarts_instances_without_template_names(paths, monkeypatch):
    calls = []

    def systemctl(*args):
        calls.append(args)
        if args[0] == "list-units":
            return subprocess.CompletedProcess(args, 0, (
                "boxmunge-apid@62001.service loaded active running\n"
                "boxmunge-apid@.service loaded inactive dead\n"
                "boxmunge-apid@bad.service loaded active running\n"))
        return subprocess.CompletedProcess(args, 1 if args[0] == "is-enabled" else 0, "")

    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    restart_services(paths)
    assert next(c for c in calls if c[0] == "try-restart") == ("try-restart", "boxmunge-apid-worker.service",
                        "boxmunge-apid-gate.service", "boxmunge-apid@62001.service")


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


def test_worker_socket_starts_the_worker_so_usage_is_recorded_from_boot():
    socket = Path("systemd/boxmunge-apid-worker.socket").read_text()
    service = Path("systemd/boxmunge-apid-worker.service").read_text()
    assert "Wants=boxmunge-apid-worker.service" in socket
    assert "WantedBy=sockets.target" in socket
    # Stopping or disabling the socket (ui teardown) still stops the worker.
    assert "Requires=boxmunge-apid-worker.socket" in service and "[Install]" not in service
