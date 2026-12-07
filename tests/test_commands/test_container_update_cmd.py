from datetime import datetime, timezone
from unittest.mock import patch
import pytest
import yaml
from boxmunge.paths import BoxPaths
from boxmunge.commands.container_update_cmd import run_container_update


@pytest.fixture
def paths(tmp_path):
    p = BoxPaths(root=tmp_path / "bm")
    p.config.mkdir(parents=True)
    p.projects.mkdir(parents=True)
    p.caddy.mkdir(parents=True)
    p.upgrade_state.mkdir(parents=True)
    p.state.mkdir(parents=True, exist_ok=True)
    (p.caddy / "compose.yml").write_text(
        "services:\n  caddy:\n    image: caddy:2-alpine\n    container_name: boxmunge-caddy\n"
    )
    p.config_file.write_text("hostname: t\nadmin_email: t@t\n")
    return p


class TestProbationGate:
    def test_skips_when_probation_active(self, paths):
        paths.probation.write_text('{"version":"0.2.1"}')
        with patch("boxmunge.commands.container_update_cmd.update_target_locked") as mock_update:
            rc = run_container_update(paths)
        assert rc == 0
        mock_update.assert_not_called()

    def test_runs_when_no_probation(self, paths):
        with patch("boxmunge.commands.container_update_cmd.update_target_locked") as mock_update:
            mock_update.return_value = {"name": "caddy", "status": "succeeded"}
            rc = run_container_update(paths)
        assert rc == 0
        # Update was called at least once (for caddy)
        assert mock_update.called

    def test_force_skips_probation(self, paths):
        paths.probation.write_text('{"version":"0.2.1"}')
        with patch("boxmunge.commands.container_update_cmd.update_target_locked") as mock_update:
            mock_update.return_value = {"name": "caddy", "status": "succeeded"}
            run_container_update(paths, force=False)
            run_container_update(paths, force=True)
        assert mock_update.called  # called via the force=True path


class TestDisabledMaster:
    def test_skips_when_box_disabled(self, paths):
        paths.config_file.write_text(
            "hostname: t\nadmin_email: t@t\n"
            "container_updates:\n  enabled: false\n"
        )
        with patch("boxmunge.commands.container_update_cmd.update_target_locked") as mock_update:
            rc = run_container_update(paths)
        assert rc == 0
        mock_update.assert_not_called()


class TestCaddyAbortCascade:
    def test_caddy_failure_aborts_loop(self, paths):
        # Add a user project
        pdir = paths.project_dir("myapp")
        pdir.mkdir(parents=True)
        (pdir / "manifest.yml").write_text(yaml.dump({
            "schema_version": 1, "id": "01TEST", "project": "myapp",
            "source": "bundle", "hosts": ["myapp.test"],
            "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
        }))
        (pdir / "compose.yml").write_text(
            "services:\n  web:\n    image: nginx:1.25\n    container_name: myapp_web\n"
        )

        call_log = []
        def fake_update(paths, target):
            call_log.append(target.name)
            if target.name == "caddy":
                return {"name": "caddy", "status": "failed", "reason": "test"}
            return {"name": target.name, "status": "succeeded"}

        with patch("boxmunge.commands.container_update_cmd.update_target_locked", side_effect=fake_update):
            rc = run_container_update(paths)

        assert call_log == ["caddy"]  # myapp NOT called
        assert rc == 1


    def test_caddy_failure_that_changed_nothing_does_not_stop_projects(self, paths):
        """Review focus: a registry that is unreachable or rate-limited fails
        Caddy's probe; nothing was pulled or recreated, and the projects'
        updates go on."""
        pdir = paths.project_dir("myapp")
        pdir.mkdir(parents=True)
        (pdir / "manifest.yml").write_text(yaml.dump({
            "schema_version": 1, "id": "01TEST", "project": "myapp",
            "source": "bundle", "hosts": ["myapp.test"],
            "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
        }))
        (pdir / "compose.yml").write_text("services:\n  web:\n    image: nginx:1.25\n")
        call_log = []

        def fake_update(paths, target):
            call_log.append(target.name)
            if target.name == "caddy":
                return {"name": "caddy", "status": "failed", "recreated": False,
                        "reason": "probe_failed: caddy: 429"}
            return {"name": target.name, "status": "no_change"}

        with patch("boxmunge.commands.container_update_cmd.update_target_locked",
                   side_effect=fake_update):
            rc = run_container_update(paths)
        assert call_log == ["caddy", "myapp"]
        assert rc == 1


class TestProjectIsolation:
    def test_one_project_failure_does_not_block_others(self, paths):
        for name in ["app-a", "app-b", "app-c"]:
            pdir = paths.project_dir(name)
            pdir.mkdir(parents=True)
            (pdir / "manifest.yml").write_text(yaml.dump({
                "schema_version": 1, "id": "01" + name.upper().replace("-", ""),
                "project": name, "source": "bundle", "hosts": [f"{name}.test"],
                "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
            }))
            (pdir / "compose.yml").write_text(
                f"services:\n  web:\n    image: nginx:1.25\n    container_name: {name}_web\n"
            )

        call_log = []
        def fake_update(paths, target):
            call_log.append(target.name)
            if target.name == "app-b":
                return {"name": target.name, "status": "failed", "reason": "test"}
            return {"name": target.name, "status": "succeeded"}

        with patch("boxmunge.commands.container_update_cmd.update_target_locked", side_effect=fake_update):
            rc = run_container_update(paths)

        assert "app-a" in call_log
        assert "app-b" in call_log
        assert "app-c" in call_log
        assert rc == 1  # because one failure


class TestDryRun:
    @patch("boxmunge.commands.container_update_cmd.update_target_locked")
    @patch("boxmunge.commands.container_update_cmd._dry_run_target")
    def test_dry_run_does_not_call_update_target(
        self, mock_dry, mock_update, paths
    ):
        mock_dry.return_value = {"name": "caddy", "status": "no_change"}
        rc = run_container_update(paths, dry_run=True)
        mock_update.assert_not_called()
        mock_dry.assert_called()
        assert rc == 0


def _make_paused_project(paths, name="paused-app"):
    """Helper: write a project file tree and mark it (completely) paused."""
    from boxmunge.pause import mark_pause_complete, write_paused_state
    pdir = paths.project_dir(name)
    pdir.mkdir(parents=True)
    (pdir / "manifest.yml").write_text(yaml.dump({
        "schema_version": 1, "id": "01" + name.upper().replace("-", ""),
        "project": name, "source": "bundle", "hosts": [f"{name}.test"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
    }))
    (pdir / "compose.yml").write_text(
        f"services:\n  web:\n    image: nginx:1.25\n    container_name: {name}_web\n"
    )
    write_paused_state(name, paths)
    mark_pause_complete(name, paths)


class TestSkipsPausedProjects:
    def test_paused_project_not_updated(self, paths):
        """Paused projects MUST NOT be applied (no compose recreate)."""
        _make_paused_project(paths, "paused-app")

        # Active project
        adir = paths.project_dir("active-app")
        adir.mkdir(parents=True)
        (adir / "manifest.yml").write_text(yaml.dump({
            "schema_version": 1, "id": "01ACTIVE", "project": "active-app",
            "source": "bundle", "hosts": ["active-app.test"],
            "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
        }))
        (adir / "compose.yml").write_text(
            "services:\n  web:\n    image: nginx:1.25\n    container_name: active_web\n"
        )

        update_call_log = []
        def fake_update(paths, target):
            update_call_log.append(target.name)
            return {"name": target.name, "status": "succeeded"}

        # Stub the dry-run too so the paused-project pre-fetch doesn't try to shell out
        def fake_dry(paths, target):
            return {"name": target.name, "status": "no_change",
                    "previous_digests": {}, "current_digests": {}}

        with patch("boxmunge.commands.container_update_cmd.update_target_locked", side_effect=fake_update), \
             patch("boxmunge.commands.container_update_cmd._dry_run_target", side_effect=fake_dry):
            rc = run_container_update(paths)

        # Paused project must NOT be in the apply path
        assert "paused-app" not in update_call_log
        # Active and caddy MUST be applied
        assert "active-app" in update_call_log
        assert "caddy" in update_call_log
        assert rc == 0

    def test_paused_project_gets_a_dry_run_plan(self, paths):
        """While paused, container-update reports the project's plan (the
        `_dry_run_target` path), which pulls and recreates nothing, so the
        operator can see what's pending."""
        _make_paused_project(paths, "paused-app")

        dry_call_log = []
        def fake_dry(paths, target):
            dry_call_log.append(target.name)
            return {
                "name": target.name, "status": "would_change",
                "previous_digests": {"web": "sha256:old"},
                "current_digests": {"web": "sha256:new"},
            }

        def fake_update(paths, target):
            return {"name": target.name, "status": "succeeded"}

        with patch("boxmunge.commands.container_update_cmd._dry_run_target", side_effect=fake_dry), \
             patch("boxmunge.commands.container_update_cmd.update_target_locked", side_effect=fake_update):
            rc = run_container_update(paths)

        assert "paused-app" in dry_call_log
        assert rc == 0

    def test_paused_project_appears_in_results_with_paused_status(self, paths):
        """Paused projects show up in the run summary with status='paused'."""
        _make_paused_project(paths, "paused-app")

        captured_results: list = []

        def fake_dry(paths, target):
            return {
                "name": target.name, "status": "would_change",
                "previous_digests": {"web": "sha256:old"},
                "current_digests": {"web": "sha256:new"},
            }

        def fake_log_op(component, message, paths, **kwargs):
            if "paused" in message.lower() and kwargs.get("project") == "paused-app":
                captured_results.append((message, kwargs))

        with patch("boxmunge.commands.container_update_cmd._dry_run_target", side_effect=fake_dry), \
             patch("boxmunge.commands.container_update_cmd.update_target_locked", return_value={"name": "caddy", "status": "succeeded"}), \
             patch("boxmunge.commands.container_update_cmd.log_operation", side_effect=fake_log_op):
            rc = run_container_update(paths)

        assert rc == 0
        assert captured_results, "expected a 'paused' log entry for paused-app"
        message, kwargs = captured_results[0]
        # The log line MUST include the pending services list so an operator
        # reading logs knows why resume might take a moment.
        assert "web" in message or "web" in str(kwargs.get("detail", {}))

    def test_paused_project_dry_run_failure_does_not_fail_run(self, paths):
        """If the pre-fetch pull fails (registry outage etc), the daily run still succeeds."""
        _make_paused_project(paths, "paused-app")

        def failing_dry(paths, target):
            return {"name": target.name, "status": "failed",
                    "reason": "pull_failed: network",
                    "previous_digests": {}, "current_digests": {}}

        with patch("boxmunge.commands.container_update_cmd._dry_run_target", side_effect=failing_dry), \
             patch("boxmunge.commands.container_update_cmd.update_target_locked", return_value={"name": "caddy", "status": "succeeded"}):
            rc = run_container_update(paths)

        assert rc == 0  # paused-project pre-fetch failure is non-fatal

    def test_paused_project_no_pending_logs_quietly(self, paths):
        """No-change pre-fetch still logs the skip but with empty pending list."""
        _make_paused_project(paths, "paused-app")

        captured_logs: list = []
        def fake_dry(paths, target):
            return {"name": target.name, "status": "no_change",
                    "previous_digests": {"web": "sha256:same"},
                    "current_digests": {"web": "sha256:same"}}

        def fake_log_op(component, message, paths, **kwargs):
            if kwargs.get("project") == "paused-app":
                captured_logs.append((message, kwargs))

        with patch("boxmunge.commands.container_update_cmd._dry_run_target", side_effect=fake_dry), \
             patch("boxmunge.commands.container_update_cmd.update_target_locked", return_value={"name": "caddy", "status": "succeeded"}), \
             patch("boxmunge.commands.container_update_cmd.log_operation", side_effect=fake_log_op):
            rc = run_container_update(paths)

        assert rc == 0
        assert captured_logs, "expected at least one log entry for paused-app"

    def test_paused_project_skipped_in_dry_run(self, paths):
        """In a top-level --dry-run, paused projects still go through the dry-run helper
        (no double-pull); update_target is never invoked."""
        _make_paused_project(paths, "paused-app")

        update_calls = []
        def fake_update(paths, target):
            update_calls.append(target.name)
            return {"name": target.name, "status": "succeeded"}

        def fake_dry(paths, target):
            return {"name": target.name, "status": "no_change",
                    "previous_digests": {}, "current_digests": {}}

        with patch("boxmunge.commands.container_update_cmd._dry_run_target", side_effect=fake_dry), \
             patch("boxmunge.commands.container_update_cmd.update_target_locked", side_effect=fake_update):
            rc = run_container_update(paths, dry_run=True)

        assert update_calls == []  # update_target never called in dry-run
        assert rc == 0


def _make_quarantined_project(paths, name="quarantined-app"):
    """Helper: write a project file tree and mark it CVE-quarantined."""
    pdir = paths.project_dir(name)
    pdir.mkdir(parents=True)
    (pdir / "manifest.yml").write_text(yaml.dump({
        "schema_version": 1, "id": "01" + name.upper().replace("-", ""),
        "project": name, "source": "bundle", "hosts": [f"{name}.test"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
    }))
    (pdir / "compose.yml").write_text(
        f"services:\n  web:\n    image: nginx:1.25\n    container_name: {name}_web\n"
    )
    paths.project_quarantine_state(name).parent.mkdir(parents=True, exist_ok=True)
    paths.project_quarantine_state(name).write_text("{}")


class TestSkipsQuarantinedProjects:
    """Wave 1: container-update must NOT pull/recreate a CVE-quarantined
    project. Unlike paused (which does a dry-run pre-fetch for fast
    resume), quarantine is "stay stopped" — so we skip entirely."""

    def test_quarantined_project_not_updated(self, paths):
        _make_quarantined_project(paths, "quar-app")

        update_call_log = []
        def fake_update(paths, target):
            update_call_log.append(target.name)
            return {"name": target.name, "status": "succeeded"}

        dry_call_log = []
        def fake_dry(paths, target):
            dry_call_log.append(target.name)
            return {"name": target.name, "status": "no_change",
                    "previous_digests": {}, "current_digests": {}}

        with patch("boxmunge.commands.container_update_cmd.update_target_locked", side_effect=fake_update), \
             patch("boxmunge.commands.container_update_cmd._dry_run_target", side_effect=fake_dry):
            rc = run_container_update(paths)

        # Neither update_target nor _dry_run_target may run for the
        # quarantined project — quarantine is stronger than paused.
        assert "quar-app" not in update_call_log
        assert "quar-app" not in dry_call_log
        assert "caddy" in update_call_log
        assert rc == 0

    def test_quarantined_project_logged_as_skip(self, paths):
        _make_quarantined_project(paths, "quar-app")

        captured: list = []
        def fake_log_op(component, message, paths, **kwargs):
            if kwargs.get("project") == "quar-app":
                captured.append((component, message, kwargs))

        def fake_update(paths, target):
            return {"name": target.name, "status": "succeeded"}

        with patch("boxmunge.commands.container_update_cmd.log_operation", side_effect=fake_log_op), \
             patch("boxmunge.commands.container_update_cmd.update_target_locked", side_effect=fake_update):
            run_container_update(paths)

        assert captured, "expected a log_operation call for the quarantined project"
        component, message, _ = captured[0]
        assert component == "container-update"
        assert "quarantine" in message.lower()
        assert "security resume" in message


class TestLock:
    def test_skips_when_lock_held(self, paths):
        paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
        # Simulate held lock
        import fcntl
        f = open(paths.container_update_lock, "w")
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with patch("boxmunge.commands.container_update_cmd.update_target_locked") as mock_update:
                rc = run_container_update(paths)
            assert rc == 0
            mock_update.assert_not_called()
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
            f.close()


class TestDeliberatelyStoppedProjects:
    """A paused, quarantined or monitor-stopped project has no running
    containers by design: container-update skips it, never fails it."""

    def test_paused_project_without_containers_is_skipped_with_a_warning(
        self, paths, fake_containers,
    ):
        _make_paused_project(paths, "paused-app")
        fake_containers.remove("paused-app")
        warnings: list = []
        with patch("boxmunge.commands.container_update_cmd.update_target_locked",
                   return_value={"name": "caddy", "status": "succeeded"}), \
             patch("boxmunge.commands.container_update_cmd.log_warning",
                   side_effect=lambda c, m, *a, **k: warnings.append(m)):
            rc = run_container_update(paths)
        assert rc == 0
        assert len(warnings) == 1
        assert "could not check for pending updates" in warnings[0]
        assert "has no container" in warnings[0]

    def test_monitor_stopped_project_is_not_pulled_or_recreated(self, paths):
        from boxmunge.state import write_state
        _make_quarantined_project(paths, "stopped-app")
        paths.project_quarantine_state("stopped-app").unlink()
        write_state(paths.project_health_state("stopped-app"), {
            "status": "critical_stopped", "stopped_at": "2026-10-01T03:00:00+00:00",
        })
        updated: list[str] = []
        with patch("boxmunge.commands.container_update_cmd.update_target_locked",
                   side_effect=lambda p, t: updated.append(t.name) or
                   {"name": t.name, "status": "succeeded"}), \
             patch("boxmunge.commands.container_update_cmd._dry_run_target") as dry:
            rc = run_container_update(paths)
        assert rc == 0
        assert updated == ["caddy"]
        dry.assert_not_called()


def test_incomplete_pause_is_reported_as_possibly_serving(paths, fake_containers) -> None:
    from boxmunge.commands.container_update_cmd import run_container_update
    from boxmunge.pause import write_paused_state
    _make_paused_project(paths, "paused-app")
    write_paused_state("paused-app", paths)  # a pause whose stop failed
    with patch("boxmunge.commands.container_update_cmd.update_target_locked",
               return_value={"name": "caddy", "status": "succeeded"}), \
            patch("boxmunge.commands.container_update_cmd._dry_run_target",
                  return_value={"name": "paused-app", "status": "no_change",
                                "previous_digests": {}, "current_digests": {}}), \
            patch("boxmunge.commands.container_update_cmd.log_warning") as warn:
        run_container_update(paths)
    assert any("Pause incomplete" in c.args[1] for c in warn.call_args_list)


def test_a_real_run_sends_one_quiet_supply_chain_digest(paths) -> None:
    from boxmunge.supply_chain.gate import Step, StepKind
    step = Step("caddy", StepKind.APPLY, "sha256:" + "2" * 64, "cooldown", None, "soaked")

    def fake_update(paths, target):
        return {"name": "caddy", "status": "succeeded", "plan": (step,),
                "applied": ["caddy"], "notes": []}
    with patch("boxmunge.commands.container_update_cmd.update_target_locked",
               side_effect=fake_update), \
            patch("boxmunge.commands.container_update_cmd.send_alerts") as send:
        assert run_container_update(paths) == 0
    ((alerts, _),) = [c.args for c in send.call_args_list]
    (alert,) = alerts
    assert alert.priority == -1
    assert "Updated: these services now run a newer image." in alert.body
    assert "- caddy/caddy: now 222222222222 (its cooldown passed)" in alert.body

    with patch("boxmunge.commands.container_update_cmd._dry_run_target",
               side_effect=fake_update), \
            patch("boxmunge.commands.container_update_cmd.send_alerts") as send:
        run_container_update(paths, dry_run=True)
    send.assert_not_called()


def test_a_paused_projects_plan_does_not_break_the_nightly_digest(paths) -> None:
    """Review P1-1: the paused project's result is a dry run's (no
    `applied`); the digest is built from real runs only."""
    from boxmunge.supply_chain.gate import Step, StepKind
    _make_paused_project(paths, "paused-app")
    soaking = Step("web", StepKind.SOAKING, "sha256:" + "2" * 64, None,
                   datetime(2026, 12, 2, tzinfo=timezone.utc), "soaking")

    def fake_update(paths, target):
        return {"name": target.name, "status": "no_change", "plan": (), "applied": [],
                "notes": []}
    with patch("boxmunge.container_update.plan",
               side_effect=lambda paths, target, ctx, dry_run: (ctx.ledger, (soaking,))), \
            patch("boxmunge.commands.container_update_cmd.update_target_locked",
                  side_effect=fake_update), \
            patch("boxmunge.commands.container_update_cmd.send_alerts") as send:
        assert run_container_update(paths) == 0
    send.assert_not_called()


def test_a_blocked_dry_run_still_prints_its_plan(paths, capsys) -> None:
    from boxmunge.commands.container_update_cmd import _dry_run_target
    from boxmunge.container_update_targets import UpdateTarget
    from boxmunge.supply_chain.gate import Step, StepKind
    steps = (Step("web", StepKind.PROBE_FAILED, None, None, None, "429"),
             Step("db", StepKind.SOAKING, "sha256:" + "2" * 64, None,
                  datetime(2026, 12, 2, tzinfo=timezone.utc), "soaking"))
    target = UpdateTarget(name="caddy", project_dir=paths.caddy, compose_files=["compose.yml"],
                          strategy="leave_broken", has_backup=False, cooldown_hours=24,
                          is_caddy=True)
    with patch("boxmunge.container_update.plan",
               side_effect=lambda paths, target, ctx, dry_run: (ctx.ledger, steps)):
        result = _dry_run_target(paths, target)
    assert result["status"] == "failed"
    out = capsys.readouterr().out
    assert "caddy/web: probe_failed: 429" in out and "caddy/db: soaking" in out


def _pending_trust(paths, n: int = 1):
    from boxmunge.supply_chain import trust_notices
    event = trust_notices.Notice(
        "trust", "01JDQ8V7Z3K4M5N6P7Q8R9S0T" + "VW"[n - 1], "myapp", "agent:mcp(claude)",
        "Example", "https://accounts.google.com", r"^ci@example\.com$", "ghcr.io/example/", None,
        "Checked https://example.org/docs/signing and its release workflow.",
        "2026-12-02T02:10:00Z")
    trust_notices.append(paths, "myapp", event)
    return event


def test_trust_notices_go_out_with_container_updates_disabled(paths) -> None:
    """R1-P2-1: the notice is what makes an agent's trust visible, so every
    real run sends it, container updates on or off; a dry run does not."""
    from boxmunge.supply_chain import trust_notices
    paths.config_file.write_text("hostname: t\nadmin_email: t@t\n"
                                 "container_updates:\n  enabled: false\n")
    event = _pending_trust(paths)
    with patch("boxmunge.commands.container_update_cmd.send_alerts", return_value=1) as send:
        assert run_container_update(paths, dry_run=True) == 0
        send.assert_not_called()
        assert run_container_update(paths) == 0
    ((alerts, _),) = [c.args for c in send.call_args_list]
    assert (alerts[0].title, alerts[0].body) == ("Publisher trust changed", event.line())
    assert trust_notices.pending(paths) == ()


def test_an_undelivered_trust_notice_stays_pending(paths) -> None:
    from boxmunge.supply_chain import trust_notices
    event = _pending_trust(paths)
    with patch("boxmunge.commands.container_update_cmd.update_target_locked",
               return_value={"name": "caddy", "status": "succeeded"}), \
            patch("boxmunge.commands.container_update_cmd.send_alerts", return_value=0):
        assert run_container_update(paths) == 0
    assert trust_notices.pending(paths) == (event,)


def test_a_trust_notice_failure_never_stops_the_run(paths, capsys) -> None:
    _pending_trust(paths)
    with patch("boxmunge.commands.container_update_cmd.update_target_locked",
               return_value={"name": "caddy", "status": "succeeded"}) as update, \
            patch("boxmunge.commands.container_update_cmd.send_alerts", return_value=1), \
            patch("boxmunge.supply_chain.trust_notices.mark_sent",
                  side_effect=OSError("disk full")):
        assert run_container_update(paths) == 0
    assert update.called
    err = capsys.readouterr().err
    assert "not marked sent (OSError: disk full)" in err and "sent again next run" in err
