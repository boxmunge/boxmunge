# SPDX-License-Identifier: Apache-2.0
"""boxmunge-apid: the dev-mode command line, end to end over a real socket."""
from __future__ import annotations

import ast
import json
import os
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from boxmunge.api import apid as apid_module
from boxmunge.api.apid import _ShutdownRequest, build_dev_app, main
from boxmunge.api.dev.fixture import FIXTURE_MARKER, make_fixture
from tests.api.dev_apid import DevApid
from tests.api.unix_http import call

REPO = Path(__file__).resolve().parents[2]


def test_make_fixture_command(tmp_path, capsys) -> None:
    main(["--make-fixture", str(tmp_path / "box")])
    assert (tmp_path / "box" / FIXTURE_MARKER).is_file()
    assert "Serve it with: boxmunge-apid --dev" in capsys.readouterr().out


def test_make_fixture_refuses_a_used_directory(tmp_path, capsys) -> None:
    (tmp_path / "box").mkdir()
    (tmp_path / "box" / "notes.txt").write_text("mine")
    with pytest.raises(SystemExit) as excinfo:
        main(["--make-fixture", str(tmp_path / "box")])
    assert excinfo.value.code == 1
    assert "not an empty directory" in capsys.readouterr().err


def test_dev_mode_refuses_a_real_box(paths, sock_path, capsys) -> None:
    paths.config_file.write_text("hostname: real.example.test\n")
    with pytest.raises(SystemExit) as excinfo:
        main(["--dev", "--root", str(paths.root), "--socket", str(sock_path)])
    assert excinfo.value.code == 1
    assert "is not a fixture box" in capsys.readouterr().err
    assert not sock_path.exists()


@pytest.mark.parametrize("argv", [
    [], ["--dev"], ["--dev", "--root", "x"],
    ["--make-fixture", "x", "--socket", "y"], ["--dev", "--make-fixture", "x"],
])
def test_usage_errors_exit_2(argv) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert excinfo.value.code == 2


def test_bad_plugin_name_is_refused(tmp_path, sock_path, capsys) -> None:
    make_fixture(tmp_path / "box")
    with pytest.raises(SystemExit):
        main(["--dev", "--root", str(tmp_path / "box"), "--socket", str(sock_path),
              "--plugin", "Web UI"])
    assert "invalid plugin name" in capsys.readouterr().err


def test_dev_app_serves_observe_as_the_named_plugin(tmp_path) -> None:
    make_fixture(tmp_path / "box")
    status, body = build_dev_app(tmp_path / "box", "webui").handle("GET", "/v1/actions", None)
    assert status == 200 and body["data"]["principal"] == "plugin:webui"
    assert {entry["tier"] for entry in body["data"]["actions"]} == {"observe"}


def test_dev_apid_end_to_end(tmp_path, sock_path) -> None:
    with DevApid(tmp_path / "box", sock_path) as apid:
        status, catalog = call(sock_path, "GET", "/v1/actions")
        assert status == 200 and catalog["data"]["principal"] == "plugin:webui"
        status, body = call(sock_path, "POST", "/v1/actions/status.get", {"params": {}})
        assert status == 200 and len(body["data"]["projects"]) == 5
        status, body = call(sock_path, "POST", "/v1/actions/project.rollback",
                            {"params": {"project": "shop"}})
        assert status == 403 and body["error"]["code"] == "forbidden"
    assert apid.returncode == 0, apid.stderr
    assert "DEV MODE" in apid.stderr
    assert not sock_path.exists()
    audit = [json.loads(line) for line in
             (tmp_path / "box" / "logs" / "audit.jsonl").read_text().splitlines()]
    assert [(r["principal"], r["action"], r["outcome"], r["code"]) for r in audit] == [
        ("plugin:webui", "project.rollback", "refused", "forbidden")]


def test_apid_samples_metrics_from_startup_so_the_first_read_has_history(tmp_path, sock_path) -> None:
    with DevApid(tmp_path / "box", sock_path):
        time.sleep(4)   # readings at 0 s and 2 s make the first sample; nobody has read yet
        status, body = call(sock_path, "POST", "/v1/actions/metrics.get", {"params": {}})
    assert status == 200, body
    assert len(body["data"]["samples"]) >= 1 and body["data"]["since"] is not None


def test_a_failing_test_body_still_stops_the_server(tmp_path, sock_path) -> None:
    with pytest.raises(AssertionError, match="body failed"):
        with DevApid(tmp_path / "box", sock_path) as apid:
            pid = apid.proc.pid
            raise AssertionError("body failed")
    assert not _alive(pid)


def test_the_server_stops_when_its_supervisor_is_killed_outright(tmp_path, sock_path) -> None:
    """The leak that ran for 33 hours: the test runner was SIGKILLed, so no teardown ran."""
    supervisor = subprocess.Popen(
        [sys.executable, "-c", _SUPERVISOR, str(tmp_path / "box"), str(sock_path)],
        env={**os.environ, "PYTHONPATH": f"{REPO / 'src'}{os.pathsep}{REPO}"},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    apid_pid = None
    try:
        line = supervisor.stdout.readline()  # the pid, printed once the socket is up
        if not line:
            supervisor.kill()
            pytest.fail(f"supervisor never reported apid: {supervisor.stderr.read().decode()}")
        apid_pid = int(line)
        assert _alive(apid_pid)
        supervisor.kill()
        supervisor.wait(timeout=10)
        _wait_until_gone(apid_pid)
    finally:
        supervisor.kill()
        supervisor.wait(timeout=10)
        stray = apid_pid is not None and _alive(apid_pid)
        if stray:
            os.kill(apid_pid, signal.SIGKILL)
        assert not stray, "apid outlived its killed supervisor"


def test_sigint_is_a_clean_shutdown_request(tmp_path, sock_path) -> None:
    with DevApid(tmp_path / "box", sock_path) as apid:
        apid.stop(signal.SIGINT)
    assert apid.returncode == 0 and "Traceback" not in apid.stderr, apid.stderr
    assert not sock_path.exists()


def test_a_stop_request_is_one_pipe_write_and_survives_a_nested_signal(monkeypatch) -> None:
    """No thread start, no lock: a second signal's handler running inside the
    first one's write must not deadlock, and the server still shuts down."""
    class Server:
        stopped = threading.Event()

        def shutdown(self) -> None:
            self.stopped.set()

    server = Server()
    stop = _ShutdownRequest(server)
    stop.start_stopper()
    real_write, nested = os.write, []

    def reentrant_write(fd, data):
        if not nested:
            nested.append(True)
            stop(signal.SIGINT, None)  # the second signal, landing mid-handler
        return real_write(fd, data)

    def no_threads(self, *args, **kwargs):
        raise AssertionError("a stop request started a thread")

    monkeypatch.setattr(apid_module.os, "write", reentrant_write)
    monkeypatch.setattr(threading.Thread, "start", no_threads)
    stop(signal.SIGTERM, None)
    monkeypatch.undo()
    assert server.stopped.wait(5)
    monkeypatch.setattr(apid_module.signal, "signal", lambda *args: None)  # keep pytest's own
    stop.close()
    stop.request()  # a late watcher write is harmless, not an error


def test_a_failure_before_serving_raises_instead_of_hanging(tmp_path, sock_path) -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    subprocess.run([sys.executable, "-m", "boxmunge.api.apid", "--make-fixture",
                    str(tmp_path / "box")], env=env, check=True, capture_output=True)
    script = (
        "import sys\nfrom pathlib import Path\nfrom boxmunge.api import apid\n"
        "def boom(*a, **k): raise OSError('banner failed')\n"
        "apid.print = boom\n"
        "apid.run_dev(Path(sys.argv[1]), Path(sys.argv[2]), 'webui')\n")
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path / "box"), str(sock_path)],
                          env=env, capture_output=True, timeout=30)
    assert done.returncode != 0 and b"banner failed" in done.stderr, done.stderr.decode()
    assert not sock_path.exists()


def test_stdin_already_closed_at_launch_stops_cleanly(tmp_path, sock_path) -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    apid = [sys.executable, "-m", "boxmunge.api.apid"]
    subprocess.run([*apid, "--make-fixture", str(tmp_path / "box")], env=env, check=True,
                   capture_output=True)
    done = subprocess.run([*apid, "--dev", "--root", str(tmp_path / "box"), "--socket",
                           str(sock_path), "--exit-on-stdin-eof"], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    assert done.returncode == 0, done.stderr.decode()
    assert b"Traceback" not in done.stderr
    assert not sock_path.exists()


def test_stdin_that_cannot_be_watched_fails_loudly(tmp_path, sock_path) -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    apid = [sys.executable, "-m", "boxmunge.api.apid"]
    subprocess.run([*apid, "--make-fixture", str(tmp_path / "box")], env=env, check=True,
                   capture_output=True)
    cmd = " ".join(shlex.quote(a) for a in [
        *apid, "--dev", "--root", str(tmp_path / "box"), "--socket", str(sock_path),
        "--exit-on-stdin-eof"])
    done = subprocess.run(["sh", "-c", f"{cmd} <&-"], env=env, capture_output=True, timeout=30)
    assert done.returncode == 1 and b"ERROR:" in done.stderr, done.stderr.decode()
    assert not sock_path.exists()


@pytest.mark.runs_long
def test_a_stop_right_after_the_socket_opens_always_cleans_up(tmp_path, sock_path) -> None:
    for attempt in range(40):
        with DevApid(tmp_path / "box", sock_path) as apid:
            pass  # stop() runs the instant the socket first accepts
        assert apid.returncode == 0, f"attempt {attempt}: {apid.stderr}"
        assert not sock_path.exists(), f"attempt {attempt}: socket left behind"


# Starts a dev apid the way the tests do, reports its pid, then dies without teardown.
_SUPERVISOR = """
import os, signal, sys
from pathlib import Path
from tests.api.dev_apid import DevApid
apid = DevApid(Path(sys.argv[1]), Path(sys.argv[2])).start()
print(apid.proc.pid, flush=True)
os.kill(os.getpid(), signal.SIGSTOP)
"""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _wait_until_gone(pid: int) -> None:
    for _ in range(200):
        if not _alive(pid):
            return
        time.sleep(0.05)


def test_apid_units_are_inert_until_explicit_ui_setup() -> None:
    install = (REPO / "install.sh").read_text()
    assert 'exec /opt/boxmunge/env-active/bin/boxmunge-apid "$@"' in install
    assert not any("systemctl" in line and "apid" in line for line in install.splitlines())
    assert {p.name for p in (REPO / "systemd").iterdir() if "apid" in p.name} == {
        "boxmunge-apid@.service", "boxmunge-apid@.socket", "boxmunge-apid-gate.service",
        "boxmunge-apid-gate.socket", "boxmunge-apid-worker.service", "boxmunge-apid-worker.socket"}


def test_pyproject_declares_the_entry_point() -> None:
    assert 'boxmunge-apid = "boxmunge.api.apid:main"' in (REPO / "pyproject.toml").read_text()


def _imports_of_the_api(path: Path) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module] + [f"{node.module}.{alias.name}" for alias in node.names]
        else:
            continue
        found += [f"{path.name}:{node.lineno} {name}" for name in names
                  if name == "boxmunge.api" or name.startswith("boxmunge.api.")]
    return found


# Modules outside boxmunge.api that route through it, each added deliberately.
API_FRONTENDS = frozenset({
    "userns/autocommit.py",  # records root's automatic commit in the action audit log
    "admin_manifest.py",  # closed app schemas and trusted declared risk
    "app_bridge.py",  # audited signing relay and pinned plans
    "app_offline.py",  # app_bridge's typed refusals (AppError conflict) for a project with no running app
    "app_event_hub.py",  # root-managed read-only fanout; never invokes app actions
    "app_event_parser.py",  # shared bounded API JSON parser for untrusted SSE bodies
    "app_health.py",  # SSH health uses the existing read-only host API for private listener checks
    "app_keys.py",  # SSH-only private key provisioning and audit
    "commands/ui_app_keys.py",  # supervisor-only key recovery
    "commands/app_keys_ensure.py",  # fixed root deploy helper records app-key setup
    "commands/plugin_layouts_cmd.py",  # read-only layout fetch records its counts in the action audit log

    # The setup helper: the approval binding key (root_state), canonical JSON and closed schemas.
    "setup_lane/binding.py", "setup_lane/operations.py", "setup_lane/server.py",  # not peer.py
    "plugin_host.py",  # gate key copies for host provisioning; plugins receive no key files
    "plugin_store.py",  # root-owned registrations shared with admission/worker readers
    "plugin_lifecycle.py",  # operator-only lifecycle and grant changes are audited
    "ui_teardown.py",  # supervisor-only retirement of gate state and units
    "ui_config.py",  # operator-owned UI setup and audited key provisioning
    "ui_enable.py",  # supervisor-only lifecycle wrapper catches API errors; enrollment uses ui_cmd
    "ui_claim.py",  # the claim window's root_state lock and its switch-off audit line
    "commands/ui_cmd.py",  # SSH-only passkey enrollment and recovery
    "commands/ui_walls.py",  # root-only screen administration through the local operator API
    "commands/plugin_cmd.py",  # root-only status screen support changes under the shared store lock
    "commands/ui_theme.py",  # operator-only theme removal reads the appearance selection under its lock
    "ui_theme_deploy.py",  # a deploy-route install over the selected theme: appearance selection under its lock, audit lines
    "commands/autofix_nightly.py",  # normal nightly batch of approved dashboard plans
    "commands/retention_apply_cmd.py",  # retention-apply --purge-now: recorded in the audit log
    "identity/notices.py",  # an identity notice is recorded in the action audit log
    "supply_chain/caddy_revert.py",  # the owner's Caddy-approval revert is recorded in the action audit log
    "holds/actions.py",  # hold start/renew/end: recorded in the audit log
    "consent_snapshot_records.py",  # privileged consent snapshot outcomes use the standard audit log records
    "commands/audit_cmd.py",  # _audit-seal / _audit-rotate: root seal and rotation of the audit log
    "health_checks/audit_log.py",  # the audit-log health check reads the seal's state
    "health_checks/appearance.py",  # read-only warning for an unknown stored box appearance
    "health_checks/walls.py",  # root-only read of screen freshness and expiry for health
    "health_checks/jobs_runner.py",  # the jobs-runner health check reads the job queue
    "commands/run_job_cmd.py",  # _run-job: the job worker, started by the job runner
    "commands/job_cmd.py",  # job run/show and jobs: the operator's job frontend (Invoker, JobStore)
    "commands/job_runner_cmd.py",  # _job-runner: the job runner, boxmunge-jobs.service
    "commands/action_call.py",  # runs observe actions for the CLI and MCP through the Invoker
    "commands/identity_cmd.py",  # identity: the identity actions via action_call
    "commands/domains_cmd.py",  # domains / domain: domains.list and domain.lookup via action_call
    "commands/tls_log_cmd.py",  # tls-log: project.tls_log via action_call
    "commands/supply_chain_decide.py",  # supply-chain pin/unpin/approve/...: decisions for the CLI and MCP
    "shell.py",  # refuses `job run` of a supervisor_only action (registry lookup only)
    "access/granting.py", "access/approving.py",  # access given, ended and approved: recorded in the action audit log
    "access/requests.py",  # the audit log's canonical JSON for request records
    "commands/access_cmd.py", "commands/access_helper_cmd.py",  # AuditError as a message, not a trace
    "access/session.py",  # who a session is, as the principal its audit entries and jobs name
    "access/repair.py",  # a repair of the tombstone file is recorded in the action audit log
    "access/caller.py",  # who is calling, for every command and MCP call (Principal only)
    "access/secret_audit.py",  # secret reads of a project key are recorded in the action audit log
    "commands/scoped_views.py",  # a project key's own jobs, inbox and log (JobStore, read only)
    "release_pin.py",  # a pinned release is compared with the plans' state token
    "commands/release_check.py",  # a project key's release check: the release plans' policy comparison
    "access/downgrade.py",  # force-target: finished job records made readable for the older release
    "commands/staging_teardown_cmd.py",  # the same, in every other rollback
    "userns/offsite_ack.py",  # migrating without an off-site backup: recorded in the audit log
})


def test_nothing_outside_the_api_package_imports_it() -> None:
    """Phase A shipped inert: no CLI command, shell, MCP tool or timer routed
    through boxmunge.api. The only ways in are the boxmunge-apid console
    script and API_FRONTENDS. Update this deliberately when a frontend
    converts."""
    src = REPO / "src" / "boxmunge"
    outside = [p for p in src.rglob("*.py") if (src / "api") not in p.parents
               and p.relative_to(src).as_posix() not in API_FRONTENDS]
    assert len(outside) > 50
    assert [hit for module in outside for hit in _imports_of_the_api(module)] == []
    for module in ("cli.py", "shell.py", "mcp_server.py", "mcp_tools.py"):
        assert "apid" not in (src / module).read_text(), module
