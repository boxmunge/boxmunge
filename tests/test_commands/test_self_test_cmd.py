"""Tests for boxmunge self-test command (unit tests, no Docker)."""

import json

import pytest

from boxmunge.commands.self_test_cmd import SelfTestStep, SelfTestReport, _canary_project_path


STEPS = ("_step_build", "_step_start", "_step_insert_data", "_step_backup",
         "_step_wipe", "_step_restore")


@pytest.fixture(autouse=True)
def _host_ready(monkeypatch):
    """The preflight looks at this machine's signer, disk and port."""
    from boxmunge.commands import self_test_cmd as st
    monkeypatch.setattr(st, "_step_preflight", lambda *_a: True)


class TestCanaryProjectPath:
    def test_returns_path_with_canary_name(self) -> None:
        path = _canary_project_path()
        assert path.name == "canary"


class TestSelfTestReport:
    def test_all_passed(self) -> None:
        report = SelfTestReport(steps=[
            SelfTestStep("deploy", True, ""),
            SelfTestStep("backup", True, ""),
        ])
        assert report.success is True
        assert report.exit_code == 0

    def test_any_failure(self) -> None:
        report = SelfTestReport(steps=[
            SelfTestStep("deploy", True, ""),
            SelfTestStep("backup", False, "age key missing"),
        ])
        assert report.success is False
        assert report.exit_code == 1

    def test_report_text(self) -> None:
        report = SelfTestReport(steps=[
            SelfTestStep("deploy", True, ""),
            SelfTestStep("backup", False, "failed"),
        ])
        text = report.format_text()
        assert "PASS" in text
        assert "FAIL" in text
        assert "backup" in text

    def test_report_json(self) -> None:
        report = SelfTestReport(steps=[
            SelfTestStep("deploy", True, "ok"),
        ])
        data = json.loads(report.format_json())
        assert data["success"] is True
        assert data["steps"][0]["name"] == "deploy"
        assert data["steps"][0]["passed"] is True


class TestCanaryRuntimeState:
    """self-test owns the canary's runtime state outside its project dir: a
    stale record from an old run (a health monitor's critical_stopped keeps a
    restore from starting the app) is cleared before the run and after it,
    never another project's."""

    def _stale(self, paths, project: str) -> list:
        from boxmunge.commands.project_delete_cmd import project_state_files
        from boxmunge.project_alerts import alert_state
        files = [paths.project_health_state(project), paths.project_scan_state(project),
                 alert_state(paths, project, "production-down"),
                 paths.supply_chain_ledger(project),
                 paths.container_update_target_state(project)]
        assert set(files[:3]) <= set(project_state_files(paths, project))
        for f in files:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text('{"status": "critical_stopped"}')
        return files

    def _run(self, paths, monkeypatch, during):
        from boxmunge.commands import self_test_cmd as st
        seen = {}
        monkeypatch.setattr(st, "_teardown_canary", lambda _dir: None)

        def build(report, _dir):
            seen["files"] = [f for f in during if f.exists()]
            report.steps.append(st.SelfTestStep("build", True, ""))
            return True
        for name in STEPS:
            monkeypatch.setattr(st, name, lambda *_a: True)
        monkeypatch.setattr(st, "_step_build", build)
        return st.run_self_test(paths), seen

    def test_a_stale_critical_stopped_is_cleared_before_and_after(
            self, paths, monkeypatch) -> None:
        from boxmunge.commands.self_test_cmd import CANARY_PROJECT
        canary = self._stale(paths, CANARY_PROJECT)
        other = self._stale(paths, "other")
        rc, seen = self._run(paths, monkeypatch, canary)
        assert rc == 0
        assert seen["files"] == [], "the run starts with no canary state"
        assert not any(f.exists() for f in canary)
        assert all(f.exists() for f in other), "another project's state is never touched"

    def test_state_a_run_leaves_is_removed_at_teardown(self, paths, monkeypatch) -> None:
        from boxmunge.commands import self_test_cmd as st
        written = paths.project_health_state(st.CANARY_PROJECT)

        def backup(report, _paths):
            written.parent.mkdir(parents=True, exist_ok=True)
            written.write_text('{"status": "critical"}')
            report.steps.append(st.SelfTestStep("backup", False, "failed"))
            return False
        monkeypatch.setattr(st, "_teardown_canary", lambda _dir: None)
        for name in STEPS:
            monkeypatch.setattr(st, name, lambda *_a: True)
        monkeypatch.setattr(st, "_step_backup", backup)
        assert st.run_self_test(paths) == 1
        assert not written.exists()

    def test_a_reset_that_fails_fails_the_run(self, paths, monkeypatch, capsys) -> None:
        from boxmunge.commands import self_test_cmd as st
        from boxmunge.fileutil import project_lock
        deploy = []
        monkeypatch.setattr(st, "_teardown_canary", lambda _dir: None)
        monkeypatch.setattr(st, "_step_build", lambda *_a: deploy.append(1) or True)
        with project_lock(st.CANARY_PROJECT, paths):
            assert st.run_self_test(paths, as_json=True) == 1
        assert deploy == []
        out = json.loads(capsys.readouterr().out)
        assert out["outcome"] == "could_not_run"
        assert out["steps"][0]["name"] == "reset" and "in progress" in out["steps"][0]["detail"]


class TestSelfTestNeverDeletesAUserProject:
    def test_a_foreign_directory_under_the_canary_name_is_refused_untouched(
            self, paths, monkeypatch, capsys) -> None:
        from boxmunge.commands import self_test_cmd as st
        d = paths.project_dir(st.CANARY_PROJECT)
        d.mkdir(parents=True)
        (d / "data.txt").write_text("precious")
        ran = []
        monkeypatch.setattr(st, "_step_build", lambda *_a: ran.append(1) or True)
        assert st.run_self_test(paths) == 1
        assert ran == []
        assert (d / "data.txt").read_text() == "precious"
        assert "not created by the self-test" in capsys.readouterr().err

    def test_a_user_project_with_the_old_canary_name_is_left_alone(
            self, paths, monkeypatch) -> None:
        from boxmunge.commands import self_test_cmd as st
        old = paths.project_dir("boxmunge-canary")
        old.mkdir(parents=True)
        (old / "data.txt").write_text("precious")
        monkeypatch.setattr(st, "_step_build", lambda *_a: False)
        monkeypatch.setattr(st, "_teardown_canary", lambda _dir: None)
        st.run_self_test(paths)
        assert (old / "data.txt").read_text() == "precious"

    def test_project_creation_refuses_the_canary_name(self) -> None:
        from boxmunge.paths import InvalidProjectName, SELF_TEST_PROJECT, validate_project_name
        with pytest.raises(InvalidProjectName, match="reserved"):
            validate_project_name(SELF_TEST_PROJECT)


def test_teardown_removes_volumes_and_orphans_through_the_stop_helper(tmp_path, monkeypatch):
    from boxmunge.commands import self_test_cmd as st
    calls = []

    def down(project_dir, **kwargs):
        calls.append((project_dir, kwargs))
    monkeypatch.setattr(st, "compose_down", down)
    project_dir = tmp_path / "canary"
    project_dir.mkdir()
    (project_dir / st.CANARY_MARKER).touch()
    (project_dir / "compose.yml").write_text("services: {}\n")
    st._teardown_canary(project_dir)
    assert calls == [(project_dir, {"project_name": st.CANARY_PROJECT,
                                   "remove_volumes": True, "remove_orphans": True})]
    assert not project_dir.exists()


def test_teardown_failure_keeps_project_files_and_returns_a_failed_report(paths, monkeypatch, capsys):
    from boxmunge.commands import self_test_cmd as st
    from boxmunge.docker_run import DockerError

    def down(*args, **kwargs):
        raise DockerError("Guarded Compose down failed; repair compose.yml and retry")
    monkeypatch.setattr(st, "compose_down", down)
    for name in STEPS:
        monkeypatch.setattr(st, name, lambda *_a: True)
    state = paths.project_health_state(st.CANARY_PROJECT)

    def restore(*args):
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text("{}")
        return True
    monkeypatch.setattr(st, "_step_restore", restore)
    assert st.run_self_test(paths, as_json=True) == 1
    # Progress lines precede the JSON report.
    output = capsys.readouterr().out
    report = json.loads(output[output.index("{"):])
    assert report["success"] is False
    assert report["steps"] == [{"name": "teardown", "passed": False,
                                "detail": "Guarded Compose down failed; repair compose.yml and retry"}]
    assert paths.project_dir(st.CANARY_PROJECT).exists()
    assert not state.exists()
