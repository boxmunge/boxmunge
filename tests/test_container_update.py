from unittest.mock import MagicMock, patch
import pytest
import yaml
import boxmunge.container_update as cu
import boxmunge.container_update_apply as cua
from boxmunge.commands.container_update_cmd import update_project
from boxmunge.paths import BoxPaths
from boxmunge.container_update_targets import (
    UpdateTarget, build_targets, resolve_strategy,
)
from tests.deploy_helpers import mark_deployed


@pytest.fixture
def paths(tmp_path):
    p = BoxPaths(root=tmp_path / "bm")
    p.config.mkdir(parents=True)
    p.projects.mkdir(parents=True)
    p.caddy.mkdir(parents=True)
    (p.caddy / "compose.yml").write_text(
        "services:\n  caddy:\n    image: caddy:2-alpine\n    container_name: boxmunge-caddy\n"
    )
    p.config_file.write_text("hostname: t\nadmin_email: t@t\n")
    return p


def _write_project(paths, name, manifest_extra=None, with_backup=False):
    pdir = paths.project_dir(name)
    pdir.mkdir(parents=True)
    manifest = {
        "schema_version": 1, "id": "01TEST", "project": name,
        "source": "bundle", "hosts": [f"{name}.test"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
    }
    if with_backup:
        manifest["backup"] = {"type": "postgres", "service": "db", "dump_command": "pg_dump x",
                              "restore_command": "psql x"}
    if manifest_extra:
        manifest.update(manifest_extra)
    (pdir / "manifest.yml").write_text(yaml.dump(manifest))
    (pdir / "compose.yml").write_text(
        "services:\n  web:\n    image: nginx:1.25\n"
    )
    mark_deployed(paths, name)


_SEC = {"security": {"cooldown_hours": 24}}


class TestResolveStrategy:
    def test_box_default(self):
        box = {"strategy": "leave_broken"}
        assert resolve_strategy(box, project=None) == "leave_broken"

    def test_project_overrides_box(self):
        box = {"strategy": "leave_broken"}
        proj = {"strategy": "rollback_to_previous"}
        assert resolve_strategy(box, project=proj) == "rollback_to_previous"

    def test_project_no_override(self):
        box = {"strategy": "leave_broken"}
        proj = {"enabled": True}
        assert resolve_strategy(box, project=proj) == "leave_broken"


class TestBuildTargets:
    def test_caddy_always_first(self, paths):
        _write_project(paths, "myapp")
        config = {"container_updates": {"enabled": True, "strategy": "leave_broken"}, **_SEC}
        targets = build_targets(paths, config)
        assert targets[0].name == "caddy"

    def test_includes_enabled_projects(self, paths):
        _write_project(paths, "myapp")
        config = {"container_updates": {"enabled": True, "strategy": "leave_broken"}, **_SEC}
        targets = build_targets(paths, config)
        names = [t.name for t in targets]
        assert "myapp" in names

    def test_skips_opt_out_projects(self, paths):
        _write_project(paths, "myapp", manifest_extra={"container_updates": {"enabled": False}})
        config = {"container_updates": {"enabled": True, "strategy": "leave_broken"}, **_SEC}
        targets = build_targets(paths, config)
        names = [t.name for t in targets]
        assert "myapp" not in names

    def test_per_project_strategy_override(self, paths):
        _write_project(paths, "myapp", manifest_extra={
            "container_updates": {"strategy": "rollback_to_previous"}
        })
        config = {"container_updates": {"enabled": True, "strategy": "leave_broken"}, **_SEC}
        targets = build_targets(paths, config)
        myapp = next(t for t in targets if t.name == "myapp")
        assert myapp.strategy == "rollback_to_previous"

    def test_caddy_uses_box_strategy(self, paths):
        config = {"container_updates": {"enabled": True, "strategy": "rollback_to_previous"}, **_SEC}
        targets = build_targets(paths, config)
        caddy = targets[0]
        assert caddy.strategy == "rollback_to_previous"

    def test_has_backup_set_when_manifest_has_backup(self, paths):
        _write_project(paths, "stateful", with_backup=True)
        config = {"container_updates": {"enabled": True, "strategy": "leave_broken"}, **_SEC}
        targets = build_targets(paths, config)
        stateful = next(t for t in targets if t.name == "stateful")
        assert stateful.has_backup is True

    def test_update_stance_from_the_manifest(self, paths):
        _write_project(paths, "held", manifest_extra={"security": {"update_stance": "manual"}})
        _write_project(paths, "myapp")
        config = {"container_updates": {"enabled": True, "strategy": "leave_broken"}, **_SEC}
        stances = {t.name: t.update_stance for t in build_targets(paths, config)}
        assert stances == {"caddy": "auto", "held": "manual", "myapp": "auto"}

    def test_caddy_has_no_backup(self, paths):
        config = {"container_updates": {"enabled": True, "strategy": "leave_broken"}, **_SEC}
        targets = build_targets(paths, config)
        caddy = targets[0]
        assert caddy.has_backup is False


class TestTargetState:
    def test_read_missing_returns_none(self, paths):
        from boxmunge.container_update_targets import read_target_state
        assert read_target_state(paths, "nope") is None

    def test_write_then_read(self, paths):
        from boxmunge.container_update_targets import write_target_state, read_target_state
        paths.container_update_state.mkdir(parents=True)
        state = {
            "last_check": "2026-05-04T03:00:00Z",
            "last_change": "2026-05-02T03:00:00Z",
            "last_status": "succeeded",
            "current_digests": {"caddy": "sha256:abc"},
            "previous_digests": {"caddy": "sha256:def"},
        }
        write_target_state(paths, "caddy", state)
        assert read_target_state(paths, "caddy") == state

    def test_write_creates_state_dir(self, paths):
        from boxmunge.container_update_targets import write_target_state
        # state dir does NOT exist yet
        assert not paths.container_update_state.exists()
        write_target_state(paths, "caddy", {"last_status": "succeeded"})
        assert paths.container_update_state.exists()


from tests.container_update_fakes import DAY, T0, DigestDocker, digest, image_id  # noqa: E402

CADDY_REF = "caddy:2-alpine"
CADDY_REPO = "docker.io/library/caddy"
WEB_REF = "nginx:1.25"
WEB_REPO = "docker.io/library/nginx"


def _caddy_target(paths, strategy="leave_broken", hours=24):
    return UpdateTarget(
        name="caddy", project_dir=paths.caddy,
        compose_files=["compose.yml", "compose.override.yml"],
        strategy=strategy, has_backup=False, cooldown_hours=hours, is_caddy=True,
    )


def _project_target(paths, name="myapp", strategy="leave_broken", hours=24, backup=False):
    return UpdateTarget(
        name=name, project_dir=paths.project_dir(name),
        compose_files=["compose.yml", "compose.boxmunge.yml"], strategy=strategy,
        has_backup=backup, cooldown_hours=hours,
    )


@pytest.fixture
def caddy(paths, monkeypatch, fake_containers):
    from boxmunge.supply_chain import caddy_digest
    docker = DigestDocker(monkeypatch, fake_containers, paths, "caddy", {"caddy": CADDY_REF})
    docker.seed_ledger()
    caddy_digest.render(paths)
    docker._create()
    return docker


@pytest.fixture(name="myapp")
def myapp_fixture(paths, monkeypatch, fake_containers):
    from boxmunge.compose import prepare_compose_override
    from boxmunge.manifest import load_manifest
    _write_project(paths, "myapp")
    docker = DigestDocker(monkeypatch, fake_containers, paths, "myapp", {"web": WEB_REF})
    docker.seed_ledger()
    prepare_compose_override(paths, load_manifest(paths.project_dir("myapp") / "manifest.yml"))
    mark_deployed(paths, "myapp")
    docker._create()
    return docker


def _ledger(paths, target="myapp", service="web"):
    from boxmunge.supply_chain.ledger import read_ledger
    return read_ledger(paths, target).services[service]


class TestGate:
    def test_new_digest_soaks_then_applies_next_night(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        result = update_target_locked(paths, _project_target(paths))
        assert result["status"] == "no_change"
        assert myapp.pulls() == [] and myapp.ups == 0
        assert _ledger(paths).seen[-1].digest == digest(2)

        myapp.now = T0 + DAY
        result = update_target_locked(paths, _project_target(paths))
        assert result["status"] == "succeeded", result["reason"]
        assert myapp.pulls() == [f"{WEB_REPO}@{digest(2)}"]
        assert myapp.running() == {"web": image_id(2)}
        approved = _ledger(paths).approved
        assert (approved.digest, approved.how) == (digest(2), "cooldown")
        assert result["previous_digests"] == {"web": digest(1)}
        assert result["current_digests"] == {"web": digest(2)}
        assert result["applied"] == ["web"]

    def test_cooldown_zero_applies_newest_seen_at_once(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        result = update_target_locked(paths, _project_target(paths, hours=0))
        assert result["status"] == "succeeded", result["reason"]
        assert myapp.running() == {"web": image_id(2)}

    def test_pull_argv_is_by_digest(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        update_target_locked(paths, _project_target(paths, hours=0))
        pulls = [a for a in myapp.argv if "pull" in a]
        assert pulls == [["docker", "pull", f"{WEB_REPO}@{digest(2)}"]]
        assert not [a for a in myapp.argv if a[:2] == ["docker", "tag"]]

    def test_probe_failure_fails_the_target_and_changes_nothing(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        from boxmunge.container_update_targets import read_target_state
        myapp.publish(WEB_REF, 2)
        myapp.probe_error = "toomanyrequests: You have reached your pull rate limit"
        before = _ledger(paths)
        result = update_target_locked(paths, _project_target(paths, hours=0))
        assert result["status"] == "failed"
        assert result["reason"].startswith("probe_failed: ")
        assert "toomanyrequests" in result["reason"]
        assert myapp.pulls() == [] and myapp.ups == 0
        assert _ledger(paths) == before
        state = read_target_state(paths, "myapp")
        assert state["last_status"] == "failed"

    def test_drift_blocks_target_and_pushes_normal_priority(self, paths, myapp, monkeypatch,
                                                            fake_containers):
        import boxmunge.container_update as cu
        pushes = []
        monkeypatch.setattr(cu, "notify", lambda *a, **k: pushes.append((a, k)) or True)
        myapp.publish(WEB_REF, 2)
        myapp.store["rogue:1"] = image_id(4)
        fake_containers.remove("myapp")
        fake_containers.run("myapp", "web", image_id(4))
        result = cu.update_target_locked(paths, _project_target(paths, hours=0))
        assert result["status"] == "failed"
        assert result["reason"].startswith("digest_drift: ")
        assert myapp.pulls() == [] and myapp.ups == 0
        ((args, kwargs),) = pushes
        assert kwargs["priority"] == 0
        title, body = args[1], args[2]
        assert title == "myapp: digest drift"
        assert image_id(4) in body and digest(1) in body
        assert "boxmunge supply-chain accept-drift myapp web --reason" in body
        assert "prod-deploy myapp" in body

    def test_unidentified_identified_when_image_ids_match(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        from boxmunge.supply_chain.ledger import Ledger, update_ledger
        update_ledger(paths, "myapp", lambda _: Ledger("myapp", {}, {}))
        result = update_target_locked(paths, _project_target(paths))
        assert result["status"] == "no_change"
        approved = _ledger(paths).approved
        assert (approved.digest, approved.how) == (digest(1), "grandfather")
        assert myapp.pulls() == [f"{WEB_REPO}@{digest(1)}"]
        overlay = (paths.project_dir("myapp") / "compose.boxmunge.yml").read_text()
        assert f"{WEB_REPO}@{digest(1)}" in overlay

    def test_unidentified_mismatch_becomes_seen_not_applied(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        from boxmunge.supply_chain.ledger import Ledger, update_ledger
        update_ledger(paths, "myapp", lambda _: Ledger("myapp", {}, {}))
        myapp.publish(WEB_REF, 2)
        result = update_target_locked(paths, _project_target(paths))
        assert result["status"] == "no_change"
        entry = _ledger(paths)
        assert entry.approved is None and [s.digest for s in entry.seen] == [digest(2)]
        assert myapp.running() == {"web": image_id(1)}

    def test_a_local_repo_digest_does_not_identify(self, paths, myapp, fake_containers):
        """A `docker load`ed image on the containerd store carries a local repo
        digest. Identification never reads one: it pulls the digest the
        registry names and compares image IDs, so a container whose image
        claims the probed digest but is another image is only seen."""
        from boxmunge.container_update import update_target_locked
        from boxmunge.supply_chain.ledger import Ledger, update_ledger
        update_ledger(paths, "myapp", lambda _: Ledger("myapp", {}, {}))
        myapp.publish(WEB_REF, 2)
        fake_containers.remove("myapp")
        fake_containers.run("myapp", "web", image_id(4),
                            repo_digests=(f"{WEB_REPO}@{digest(2)}",))
        myapp.store["loaded"] = image_id(4)
        result = update_target_locked(paths, _project_target(paths))
        assert result["status"] == "no_change"
        entry = _ledger(paths)
        assert entry.approved is None and [s.digest for s in entry.seen] == [digest(2)]

    def test_held_service_is_pending_not_applied(self, paths, myapp, monkeypatch):
        import boxmunge.container_update as cu
        from boxmunge.supply_chain.stance import Held
        monkeypatch.setattr(cu, "held", lambda paths, project, stance: Held(
            manual=False, pinned=frozenset({"web"})))
        myapp.publish(WEB_REF, 2)
        result = cu.update_target_locked(paths, _project_target(paths, hours=0))
        assert result["status"] == "no_change"
        assert [s.kind.value for s in result["plan"]] == ["pending"]
        assert myapp.pulls() == []

    def test_manual_stance_target_is_pending_not_applied(self, paths, myapp):
        """The gate case: a target built from a manual manifest holds every
        service with no pin, and pulls and recreates nothing."""
        from dataclasses import replace

        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        target = replace(_project_target(paths, hours=0), update_stance="manual")
        result = update_target_locked(paths, target)
        assert result["status"] == "no_change"
        (step,) = result["plan"]
        assert (step.kind.value, step.held) == ("pending", "manual update stance")
        assert myapp.pulls() == []
        assert myapp.running() == {"web": image_id(1)}

    def test_failed_health_marks_last_failed_and_rolls_back_to_previous_digest(
            self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        myapp.health[image_id(2)] = "unhealthy"
        result = update_target_locked(
            paths, _project_target(paths, strategy="rollback_to_previous", hours=0))
        assert result["status"] == "failed" and result["reason"] == "unhealthy: web"
        assert result["rollback_attempted"] is True and result["rollback_succeeded"] is True
        assert myapp.running() == {"web": image_id(1)}
        entry = _ledger(paths)
        assert (entry.approved.digest, entry.approved.how) == (digest(1), "deploy")
        assert entry.last_failed == digest(2)
        assert result["current_digests"] == {"web": digest(1)}
        from boxmunge.commands.autofix_nightly import on_previous_images
        assert on_previous_images(result)
        # Not offered again.
        again = update_target_locked(
            paths, _project_target(paths, strategy="rollback_to_previous", hours=0))
        assert again["status"] == "no_change"

    def test_leave_broken_stays_on_the_new_digest_marked_failed(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        myapp.health[image_id(2)] = "unhealthy"
        result = update_target_locked(paths, _project_target(paths, hours=0))
        assert result["status"] == "failed" and result["rollback_attempted"] is False
        assert myapp.running() == {"web": image_id(2)}
        entry = _ledger(paths)
        assert entry.approved.digest == digest(2) and entry.last_failed == digest(2)
        from boxmunge.commands.autofix_nightly import on_previous_images
        assert not on_previous_images(result)

    def test_unhealthy_caddy_rolls_back_to_its_previous_digest(self, paths, caddy):
        from boxmunge.container_update import update_target_locked
        caddy.publish(CADDY_REF, 2)
        caddy.health[image_id(2)] = "unhealthy"
        result = update_target_locked(
            paths, _caddy_target(paths, strategy="rollback_to_previous", hours=0))
        assert result["status"] == "failed"
        assert result["rollback_succeeded"] is True
        assert caddy.running() == {"caddy": image_id(1)}
        override = (paths.caddy / "compose.override.yml").read_text()
        assert f"{CADDY_REPO}@{digest(1)}" in override
        assert not [a for a in caddy.argv if a[:2] == ["docker", "tag"]]

    def test_caddy_applies_by_digest(self, paths, caddy):
        from boxmunge.container_update import update_target_locked
        caddy.publish(CADDY_REF, 2)
        result = update_target_locked(paths, _caddy_target(paths, hours=0))
        assert result["status"] == "succeeded", result["reason"]
        assert caddy.running() == {"caddy": image_id(2)}
        assert f"{CADDY_REPO}@{digest(2)}" in \
            (paths.caddy / "compose.override.yml").read_text()

    def test_failed_pull_changes_nothing(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.registry[WEB_REF] = digest(3)   # the registry names an image it cannot serve
        result = update_target_locked(paths, _project_target(paths, hours=0))
        assert result["status"] == "failed" and result["reason"].startswith("pull_failed: ")
        assert _ledger(paths).approved.digest == digest(1)
        assert myapp.ups == 0

    def test_refused_recreate_puts_the_approval_back(self, paths, myapp, monkeypatch):
        import boxmunge.container_update as cu
        from boxmunge.compose_guard import ComposeRefused

        def refuse(*a, **k):
            raise ComposeRefused("nope")
        monkeypatch.setattr(cua, "recreate_project", refuse)
        myapp.publish(WEB_REF, 2)
        result = cu.update_target_locked(paths, _project_target(paths, hours=0))
        assert result["status"] == "failed" and result["reason"].startswith("refused: ")
        assert result["recreated"] is False
        entry = _ledger(paths)
        assert entry.approved.digest == digest(1) and entry.last_failed is None
        assert f"{WEB_REPO}@{digest(1)}" in \
            (paths.project_dir("myapp") / "compose.boxmunge.yml").read_text()

    def test_missing_overlay_is_refused_before_any_pull(self, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        target = _project_target(paths, hours=0)
        target.compose_files = ["compose.yml"]
        result = update_target_locked(paths, target)
        assert result["reason"].startswith("overlay_missing: ")
        assert myapp.pulls() == []

    def test_image_pinned_service_keeps_its_patch_visibly(self, paths, myapp, monkeypatch):
        from boxmunge.image_pins import ImagePin
        pin = ImagePin("web", "boxmunge.invalid/myapp/web:autofix-aaaaaaaaaaaa", image_id(5),
                       "autofix")
        monkeypatch.setattr(cu, "read_pins", lambda paths, project: (pin,))
        monkeypatch.setattr(cua, "read_pins", lambda paths, project: (pin,))
        recreated, backups = [], []
        monkeypatch.setattr(cua, "recreate", lambda *a, **k: recreated.append(a))
        monkeypatch.setattr(cua, "backup_locked", lambda *a, **k: backups.append(a) or 0)
        monkeypatch.setattr(cua, "render", lambda *a, **k: None)
        myapp.publish(WEB_REF, 2)
        target = _project_target(paths, hours=0, backup=True)
        result = cu.update_target_locked(paths, target)
        assert result["status"] == "succeeded", result["reason"]
        assert recreated == [] and backups == []   # only an approval changed
        assert result["recreated"] is False
        (note,) = result["notes"]
        assert "autofix patch" in note and digest(1) in note and digest(2) in note
        assert _ledger(paths).approved.digest == digest(2)

    @patch("boxmunge.container_update_apply.backup_locked")
    def test_no_backup_when_nothing_applies(self, mock_backup, paths, fake_containers,
                                            monkeypatch):
        _write_project(paths, "stateful", with_backup=True)
        docker = DigestDocker(monkeypatch, fake_containers, paths, "stateful", {"web": WEB_REF})
        docker.seed_ledger()
        result = update_project(paths, _project_target(paths, "stateful", backup=True),
                                dry_run=False)
        assert result["status"] == "no_change"
        mock_backup.assert_not_called()

    @patch("boxmunge.container_update_apply.backup_locked", return_value=1)
    def test_aborts_before_recreate_when_backup_fails(self, mock_backup, paths, myapp):
        from boxmunge.container_update import update_target_locked
        myapp.publish(WEB_REF, 2)
        result = update_target_locked(paths, _project_target(paths, hours=0, backup=True))
        assert result["status"] == "failed" and result["reason"] == "backup_failed"
        assert myapp.ups == 0 and _ledger(paths).approved.digest == digest(1)

    def test_service_without_container_fails_instead_of_no_change(
            self, paths, caddy, fake_containers):
        from boxmunge.container_update import update_target_locked
        fake_containers.remove("caddy")
        result = update_target_locked(paths, _caddy_target(paths))
        assert result["status"] == "failed"
        assert "service 'caddy' has no container" in result["reason"]

    def test_build_only_project_skips_probe_and_is_no_change(self, paths, monkeypatch):
        from boxmunge.container_update_targets import read_target_state
        pdir = paths.projects / "buildonly"
        pdir.mkdir()
        (pdir / "compose.yml").write_text("services:\n  web:\n    build: .\n")
        run = MagicMock()
        monkeypatch.setattr("boxmunge.docker_run.run", run)
        result = update_project(paths, _project_target(paths, "buildonly"), dry_run=False)
        assert result["status"] == "no_change"
        run.assert_not_called()
        assert read_target_state(paths, "buildonly")["last_status"] == "no_change"


class TestDryRun:
    def test_dry_run_pulls_nothing(self, paths, myapp):
        from boxmunge.commands.container_update_cmd import _dry_run_target
        from boxmunge.supply_chain.ledger import read_ledger
        myapp.publish(WEB_REF, 2)
        before = read_ledger(paths, "myapp")
        result = _dry_run_target(paths, _project_target(paths, hours=0))
        assert result["status"] == "would_change"
        assert result["current_digests"] == {"web": digest(2)}
        assert myapp.pulls() == [] and myapp.ups == 0
        assert read_ledger(paths, "myapp") == before

    def test_dry_run_reports_soaking(self, paths, myapp):
        from boxmunge.commands.container_update_cmd import _dry_run_target
        myapp.publish(WEB_REF, 2)
        result = _dry_run_target(paths, _project_target(paths))
        assert result["status"] == "no_change"
        assert [s.kind.value for s in result["plan"]] == ["soaking"]

    def test_service_without_container_fails(self, paths, caddy, fake_containers):
        from boxmunge.commands.container_update_cmd import _dry_run_target
        fake_containers.remove("caddy")
        result = _dry_run_target(paths, _caddy_target(paths))
        assert result["status"] == "failed"
        assert "has no container" in result["reason"]


class TestImageServices:
    def test_build_inactive_and_scaled_to_zero_services_are_not_updated(self, paths):
        from boxmunge.container_update import image_services
        pdir = paths.project_dir("myapp")
        pdir.mkdir(parents=True)
        (pdir / "compose.yml").write_text(
            "services:\n"
            "  web:\n    image: nginx:1.25\n    container_name: custom\n"
            "  app:\n    build: .\n    image: myapp-app\n"
            "  dev:\n    image: dev:1\n    profiles: [dev]\n"
            "  off:\n    image: off:1\n    deploy:\n      replicas: 0\n"
        )
        target = UpdateTarget(
            name="myapp", project_dir=pdir,
            compose_files=["compose.yml"], strategy="leave_broken",
            has_backup=False, cooldown_hours=24,
        )
        assert list(image_services(target)) == ["web"]

    def test_service_running_the_projects_own_build_is_not_pulled(self, paths):
        """`image: boxmunge.invalid/<p>/web` names this server's build; no
        registry serves it, and asking for it failed the whole pull."""
        from boxmunge.container_update import image_services
        pdir = paths.project_dir("myapp")
        pdir.mkdir(parents=True)
        (pdir / "compose.yml").write_text(
            "services:\n"
            "  web:\n    build: .\n"
            "  worker:\n    image: boxmunge.invalid/myapp/web\n"
            "  cache:\n    image: redis:7\n"
        )
        target = UpdateTarget(
            name="myapp", project_dir=pdir, compose_files=["compose.yml"],
            strategy="leave_broken", has_backup=False, cooldown_hours=24,
        )
        assert list(image_services(target)) == ["cache"]


class TestTargetStateErrors:
    def test_read_target_state_raises_on_corrupt(self, paths):
        import pytest
        from boxmunge.container_update_targets import TargetStateError, read_target_state
        paths.container_update_state.mkdir(parents=True)
        paths.container_update_target_state("caddy").write_text("not json {")
        with pytest.raises(TargetStateError):
            read_target_state(paths, "caddy")


class TestUpdateTargetSkipsQuarantined:
    """Wave 1 defense-in-depth: the update itself refuses to pull/recreate
    a CVE-quarantined user project, even if a future caller forgets to
    pre-filter. Caddy is exempt — it has no quarantine state."""

    def test_monitor_stopped_project_is_refused_under_the_lock(self, paths, monkeypatch):
        import boxmunge.container_update as cu
        from boxmunge.state import write_state
        _write_project(paths, "stopped-app")
        write_state(paths.project_health_state("stopped-app"), {
            "status": "critical_stopped", "stopped_at": "2026-10-01T03:00:00+00:00",
        })
        pull = MagicMock()
        monkeypatch.setattr("boxmunge.docker_run.run", pull)
        target = UpdateTarget(
            name="stopped-app", project_dir=paths.project_dir("stopped-app"),
            compose_files=["compose.yml"], strategy="leave_broken",
            has_backup=False, cooldown_hours=24, is_caddy=False,
        )
        assert update_project(paths, target, dry_run=False)["status"] == cu.SKIPPED_MONITOR_STOPPED
        pull.assert_not_called()

    @patch("boxmunge.docker_run.run")
    @patch("boxmunge.compose_guard.compose_up")
    @patch("boxmunge.container_update_apply.backup_locked")
    def test_quarantined_project_returns_quarantined_status(
        self, mock_backup, mock_up, mock_pull, paths,
    ):
        _write_project(paths, "quar-app")
        # Mark CVE-quarantined.
        paths.project_quarantine_state("quar-app").parent.mkdir(
            parents=True, exist_ok=True,
        )
        paths.project_quarantine_state("quar-app").write_text("{}")

        target = UpdateTarget(
            name="quar-app", project_dir=paths.project_dir("quar-app"),
            compose_files=["compose.yml"], strategy="leave_broken",
            has_backup=False, cooldown_hours=24, is_caddy=False,
        )
        result = update_project(paths, target, dry_run=False)
        assert result["status"] == "quarantined"
        # Mutating side effects MUST NOT have run.
        mock_pull.assert_not_called()
        mock_up.assert_not_called()
        mock_backup.assert_not_called()

    def test_caddy_is_not_blocked_by_quarantine_check(self, paths, caddy):
        """Caddy targets must continue updating regardless — quarantine state
        applies to user projects only."""
        from boxmunge.container_update import update_target_locked
        # Even if a stray "caddy.quarantined.json" exists (it shouldn't),
        # Caddy targets short-circuit via the is_caddy flag.
        # "caddy" is a reserved project name, so build the path by hand.
        paths.deploy_state.mkdir(parents=True, exist_ok=True)
        (paths.deploy_state / "caddy.quarantined.json").write_text("{}")
        result = update_target_locked(paths, _caddy_target(paths))
        # No-change path runs; status is no_change (not quarantined).
        assert result["status"] == "no_change"


class TestPersistResult:
    def test_persist_no_change_preserves_previous_digests(self, paths):
        from boxmunge.container_update_targets import (
            persist_result, read_target_state, write_target_state,
        )
        paths.container_update_state.mkdir(parents=True)
        write_target_state(paths, "caddy", {
            "last_check": "2026-05-01T00:00:00+00:00",
            "last_change": "2026-04-30T00:00:00+00:00",
            "last_status": "succeeded",
            "current_digests": {"caddy": digest(2)},
            "previous_digests": {"caddy": digest(1)},
        })
        result = {"name": "caddy", "ts": "2026-05-04T03:00:00+00:00", "status": "no_change",
                  "previous_digests": {"caddy": digest(2)},
                  "current_digests": {"caddy": digest(2)}, "drift": None}
        persist_result(paths, _caddy_target(paths), result)
        state = read_target_state(paths, "caddy")
        assert state["previous_digests"] == {"caddy": digest(1)}
        assert state["last_change"] == "2026-04-30T00:00:00+00:00"

    def test_a_change_records_the_approved_digests(self, paths):
        from boxmunge.container_update_targets import persist_result, read_target_state
        result = {"name": "caddy", "ts": "2026-05-04T03:00:00+00:00", "status": "succeeded",
                  "previous_digests": {"caddy": digest(1)},
                  "current_digests": {"caddy": digest(2)}, "drift": []}
        persist_result(paths, _caddy_target(paths), result)
        state = read_target_state(paths, "caddy")
        assert state["drift"] == []
        assert (state["previous_digests"], state["current_digests"]) == (
            {"caddy": digest(1)}, {"caddy": digest(2)})
        assert state["last_change"] == "2026-05-04T03:00:00+00:00"
