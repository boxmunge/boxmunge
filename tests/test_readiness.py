# SPDX-License-Identifier: Apache-2.0
"""The readiness rules (boxmunge.readiness): one test per rule id, and the
review's input classes (Docker unreachable, a project mid-deploy).

The read-only and no-stall guarantees are in test_readiness_safety.py."""
from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from boxmunge.commands.upgrade_cmd import run_upgrade
from boxmunge.docker_run import DockerError
from boxmunge.manifest import CURRENT_SCHEMA_VERSION
from boxmunge.readiness import evaluate
from boxmunge.readiness_contract import parse, to_json
from boxmunge.upgrade_floor import BRIDGE_COMMAND
from boxmunge.userns.journal import (
    FORWARD, FORWARD_PHASES, ROLLBACK, ROLLBACK_PHASES, Journal, interrupted_remedy,
    save_journal,
)
from boxmunge.userns.marker import SHIM, set_marker
from boxmunge.version import write_installed_version
from tests.readiness_helpers import (
    COMMAND, IMAGE, Recorder, add_project, findings, ids, make_box, open_install, tree_state,
)


@pytest.fixture
def recorder(monkeypatch) -> Recorder:
    rec = Recorder()
    monkeypatch.setattr("boxmunge.docker_run.subprocess.run", rec)
    return rec


@pytest.fixture
def box(tmp_path: Path, recorder):
    return make_box(tmp_path / "bm")


def _only(r, rule: str):
    [finding] = [f for f in findings(r) if f.id == rule]
    assert finding.when == "before"
    assert COMMAND.search(finding.remedy), finding.remedy
    return finding


def test_a_clean_box_passes(box) -> None:
    add_project(box, "alpha")
    r = evaluate(box)
    assert r.result == "pass" and ids(r) == []
    assert [p.name for p in r.projects] == ["alpha"] and r.installed == "0.12.10"
    assert parse(to_json(r)) == r


@pytest.mark.parametrize("phase", FORWARD_PHASES[:FORWARD_PHASES.index("applied")])
def test_interrupted_userns_journal_names_supervisor_recovery(
        box, fake_containers, recorder, phase) -> None:
    add_project(box, "shop")
    fake_containers.images[IMAGE] = None  # empty remapped store, not a deploy failure
    save_journal(box, Journal(FORWARD, phase, 1048576))
    before = tree_state(box.root)
    r = evaluate(box)
    assert r.result == "blocked" and ids(r) == [(None, "box.userns")]
    finding = _only(r, "box.userns")
    assert phase in finding.message and "supervisor" in finding.message
    assert interrupted_remedy(f"{SHIM} ") in finding.message
    assert interrupted_remedy(f"{SHIM} ") in finding.remedy
    assert "re-run the upgrade" in finding.remedy
    assert not any(word in finding.message for word in ("prod-deploy", "project-delete",
                                                       "force-target", "not on this box"))
    assert recorder.docker() == []  # never ask the incomplete daemon, even if it is down
    assert tree_state(box.root) == before
    assert parse(to_json(r)) == r


@pytest.mark.parametrize("finish, rollback", [
    ("userns-migrate (to resume) or userns-rollback", False), ("userns-rollback", True),
])
def test_deploy_readiness_uses_public_marker_when_journal_is_private(
        box, fake_containers, monkeypatch, recorder, finish, rollback) -> None:
    from boxmunge import readiness
    add_project(box, "shop")
    fake_containers.images[IMAGE] = None
    save_journal(box, Journal(FORWARD, "switched", 1048576))
    set_marker(box, finish)
    real_access = os.access
    monkeypatch.setattr(readiness.os, "access", lambda path, mode: (
        False if path == box.upgrade_root else real_access(path, mode)))
    monkeypatch.setattr(readiness, "load_journal",
                        lambda p: pytest.fail("deploy tried to read the root-only journal"))
    before = tree_state(box.root)
    r = evaluate(box)
    finding = _only(r, "box.userns")
    assert r.result == "blocked" and ids(r) == [(None, "box.userns")]
    assert interrupted_remedy(f"{SHIM} ", rollback=rollback) in finding.message
    assert "supervisor" in finding.message
    if rollback:
        assert "userns-migrate" not in finding.remedy
    assert recorder.docker() == [] and tree_state(box.root) == before


@pytest.mark.parametrize("phase", ROLLBACK_PHASES[:-1])
def test_interrupted_userns_rollback_only_offers_rollback(box, phase) -> None:
    save_journal(box, Journal(ROLLBACK, phase, 1048576))
    finding = _only(evaluate(box), "box.userns")
    assert phase in finding.message and "supervisor" in finding.remedy
    assert "userns-rollback" in finding.remedy and "userns-migrate" not in finding.remedy


def test_interrupted_userns_commit_only_offers_commit(box) -> None:
    save_journal(box, Journal(FORWARD, "applied", 1048576, items={"commit-before": "1"}))
    finding = _only(evaluate(box), "box.userns")
    assert "userns-commit" in finding.remedy and "supervisor" in finding.remedy
    assert "userns-migrate" not in finding.remedy and "userns-rollback" not in finding.remedy


@pytest.mark.parametrize("direction, phase", [
    (FORWARD, "applied"), (FORWARD, "committed"), (ROLLBACK, "rolled-back"),
])
def test_settled_userns_does_not_hide_normal_missing_images(
        box, fake_containers, direction, phase) -> None:
    add_project(box, "shop")
    fake_containers.images[IMAGE] = None
    save_journal(box, Journal(direction, phase, 1048576))
    r = evaluate(box)
    finding = _only(r, "project.image_missing")
    assert finding.message == (f"service web starts from image {IMAGE}, which is not "
                               "on this box, so the project cannot be started as deployed")
    assert finding.remedy == ("`prod-deploy shop --redeploy` pulls or builds it again, or "
                              "`project-delete shop` removes the project")
    assert (None, "box.userns") not in ids(r)


def test_a_pre_registered_project_is_not_listed(box) -> None:
    add_project(box, "alpha")
    box.project_dir("secrets-only").mkdir()
    assert [p.name for p in evaluate(box).projects] == ["alpha"]


# --- box rules --------------------------------------------------------------

def test_box_upgrade_floor(box) -> None:
    write_installed_version(box, "0.10.4", "abc1234")
    r = evaluate(box)
    finding = _only(r, "box.upgrade_floor")
    assert finding.severity == "block" and r.result == "blocked"
    assert "0.10.4" in finding.message and "`upgrade --target 0.12.10`" in finding.remedy
    assert "blocklist" not in finding.message  # the check leaves no blocklist entry
    assert r.installed == "0.10.4"


@pytest.mark.parametrize("installed", ["0.12.8", "0.12.8+abc1234", "0.12.9", "0.12.9+abc1234",
                                      "0.12.10-rc.1", "0.12.10-rc.2+abc1234"])
def test_floor_refuses_before_userns_docker_or_projects(box, monkeypatch, recorder, installed):
    from boxmunge import readiness
    box.version_file.write_text(installed + "\n")
    add_project(box, "shop")
    set_marker(box, "userns-migrate (to resume) or userns-rollback")
    before = tree_state(box.root)

    def must_not_check(*args):
        pytest.fail("below-floor readiness reached userns, Docker or projects")

    for name in ("_userns", "_missing_images", "_compose_version", "_engine_version",
                 "_linked_trees", "_project_dirs", "_dry_run", "registered_platform_projects",
                 "registered_compose_projects"):
        monkeypatch.setattr(readiness, name, must_not_check)
    r = evaluate(box)
    assert r.result == "blocked" and ids(r) == [(None, "box.upgrade_floor")]
    finding = _only(r, "box.upgrade_floor")
    assert BRIDGE_COMMAND in finding.message and BRIDGE_COMMAND in finding.remedy
    assert len("box: " + finding.message) <= 400  # the 0.12.8 shim's summary
    assert "blocklist" not in finding.message + finding.remedy
    assert r.installed == installed.split("+", 1)[0] and r.projects == ()
    assert recorder.docker() == [] and tree_state(box.root) == before
    assert parse(to_json(r)) == r


@pytest.mark.parametrize("installed", ["0.12.10", "0.12.10+abc1234", "0.13.0-rc.1+abc1234"])
def test_at_floor_and_later_readiness_reaches_userns(box, installed):
    box.version_file.write_text(installed + "\n")
    set_marker(box, "userns-migrate (to resume) or userns-rollback")
    assert ids(evaluate(box)) == [(None, "box.userns")]


def test_box_upgrade_floor_without_a_version_record(box) -> None:
    box.version_file.unlink()
    r = evaluate(box)
    finding = _only(r, "box.upgrade_floor")
    assert str(box.version_file) in finding.remedy
    assert finding.message == (f"{box.version_file} does not record the release this box "
                               f"runs as one line like 0.12.10 (it is missing), and an "
                               f"upgrade must start from 0.12.10 or later")
    assert r.installed == "0.0.0" and r.result == "blocked"


def test_box_compose_version(box, recorder) -> None:
    recorder.compose_version = "2.30.0"
    finding = _only(evaluate(box), "box.compose_version")
    assert finding.severity == "block" and "2.30.0" in finding.message
    assert "apt-get install --only-upgrade docker-compose-plugin" in finding.remedy


def test_box_engine_version_blocks_an_engine_older_than_28(box, recorder) -> None:
    recorder.engine_version = "27.5.1"
    finding = _only(evaluate(box), "box.engine_version")
    assert (finding.severity, finding.when) == ("block", "before")
    assert "27.5.1" in finding.message and "28.0.0" in finding.message
    assert "restarts the Docker daemon" in finding.remedy
    assert "security releases included" in finding.remedy


@pytest.mark.parametrize("tree", ["state", "projects"])
def test_box_linked_tree(box, tmp_path, tree) -> None:
    """F09: a link at state/ or projects/ blocks before anything changes."""
    real = tmp_path / f"real-{tree}"
    (box.root / tree).rename(real)
    (box.root / tree).symlink_to(real)
    finding = _only(evaluate(box), "box.linked_tree")
    assert finding.severity == "block" and str(box.root / tree) in finding.message
    assert "bind-mount" in finding.remedy


def test_box_dry_run(box) -> None:
    """Whatever fails `upgrade --dry-run` blocks: the check is never laxer."""
    add_project(box, "alpha")
    box.project_users_record("alpha").write_text("not json\n")
    assert run_upgrade(box, dry_run=True) == 1
    r = evaluate(box)
    finding = _only(r, "box.dry_run")
    assert finding.severity == "block" and "cannot read the users record" in finding.message


def test_box_docker(box, monkeypatch) -> None:
    add_project(box, "alpha")

    def unreachable(ref):
        raise DockerError("Cannot connect to the Docker daemon")
    monkeypatch.setattr("boxmunge.docker_containers.local_image", unreachable)
    finding = _only(evaluate(box), "box.docker")
    assert finding.severity == "block" and "Cannot connect" in finding.message


# --- project rules ----------------------------------------------------------

def test_project_validate(box) -> None:
    add_project(box, "shop", compose=f"services:\n  web:\n    image: {IMAGE}\n"
                                     f"    pull_policy: always\n")
    r = evaluate(box)
    finding = _only(r, "project.validate")
    assert finding.severity == "todo" and "pull_policy: always" in finding.message
    assert "`validate shop`" in finding.remedy and r.result == "pass"


def test_project_compose(box) -> None:
    add_project(box, "shop", compose=f"name: other\nservices:\n  web:\n    image: {IMAGE}\n")
    r = evaluate(box)
    finding = _only(r, "project.compose")
    assert finding.severity == "todo" and "top-level name" in finding.message
    assert "`prod-deploy shop`" in finding.remedy and r.result == "pass"


def test_project_left_as_is(box) -> None:
    add_project(box, "shop")
    open_install(box, "shop")
    r = evaluate(box)
    finding = _only(r, "project.left_as_is")
    assert finding.severity == "todo" and "an install (shop-x" in finding.message
    assert "prod-deploy shop" in finding.remedy and ids(r) == [("shop", "project.left_as_is")]


def test_project_unreadable_manifest(box) -> None:
    add_project(box, "shop")
    box.project_manifest("shop").write_text("- not\n- a mapping\n")
    add_project(box, "alpha", compose=f"name: other\nservices:\n  web:\n    image: {IMAGE}\n")
    r = evaluate(box)
    finding = _only(r, "project.unreadable")
    assert finding.severity == "block" and "not a YAML mapping" in finding.message
    assert "`prod-deploy shop --redeploy`" in finding.remedy
    assert "`project-delete shop`" in finding.remedy
    # The dry run still reports every other project.
    assert ids(r) == [("alpha", "project.compose"), ("shop", "project.unreadable")]


@pytest.mark.skipif(os.geteuid() == 0, reason="root enters any directory")
def test_a_project_directory_the_check_cannot_enter_is_unreadable(box) -> None:
    """The dry run passes over it (lexists is False on EACCES); the upgrade,
    as root, reads it. So the check, as deploy, must not pass it."""
    add_project(box, "alpha")
    pdir = add_project(box, "shop")
    pdir.chmod(0o000)
    try:
        r = evaluate(box)
    finally:
        pdir.chmod(0o755)
    finding = _only(r, "project.unreadable")
    assert ids(r) == [("shop", "project.unreadable")] and r.result == "blocked"
    assert f"`sudo chown -R deploy:deploy {pdir}`" in finding.remedy


def test_project_unreadable_compose_model(box) -> None:
    add_project(box, "shop", compose="services: [\n")
    r = evaluate(box)
    finding = _only(r, "project.unreadable")
    assert "cannot be resolved" in finding.message and r.result == "blocked"


def test_project_image_missing(box, fake_containers) -> None:
    add_project(box, "shop")
    fake_containers.images[IMAGE] = None
    r = evaluate(box)
    finding = _only(r, "project.image_missing")
    assert finding.severity == "block" and IMAGE in finding.message
    assert "`prod-deploy shop --redeploy`" in finding.remedy
    assert r.projects[0].result == "blocked"


@pytest.mark.skipif(os.geteuid() == 0, reason="root enters any directory")
def test_a_project_finding_does_not_repeat_the_project_name(box, fake_containers) -> None:
    """Findings are listed under their project, and the shim's one-line
    summary puts the name in front of each: a message that starts with it
    too reads "shop: shop: ..."."""
    add_project(box, "alpha", compose=f"name: other\nservices:\n  web:\n    image: {IMAGE}\n")
    add_project(box, "blog", compose="services:\n  web:\n    image: blog/app:1\n")
    fake_containers.images["blog/app:1"] = None
    add_project(box, "broken", compose="services: [\n")
    add_project(box, "mid")
    open_install(box, "mid")
    add_project(box, "shop", compose=f"services:\n  web:\n    image: {IMAGE}\n"
                                     f"    pull_policy: always\n")
    add_project(box, "torn").joinpath("manifest.yml").write_text("- not a mapping\n")
    locked = add_project(box, "zlocked")
    locked.chmod(0o000)
    try:
        r = evaluate(box)
    finally:
        locked.chmod(0o755)
    rules = {"project.compose", "project.image_missing", "project.left_as_is",
             "project.unreadable", "project.validate"}
    assert rules <= {rule for _, rule in ids(r)}, ids(r)
    assert {name for name, rule in ids(r) if rule == "project.unreadable"} >= {
        "broken", "torn", "zlocked"}, ids(r)
    for p in r.projects:
        for f in p.findings:
            assert not f.message.startswith(f"{p.name}: "), (p.name, f.id, f.message)


def test_a_git_project_not_yet_deployed_does_not_block(box, fake_containers) -> None:
    """add-git-project links manifest.yml into repo/ before any deploy: no
    image is missing until its first deploy, and the dry run passes it."""
    pdir = box.project_dir("fresh")
    (pdir / "repo").mkdir(parents=True)
    (pdir / "repo" / "manifest.yml").write_text(yaml.dump({
        "schema_version": CURRENT_SCHEMA_VERSION, "project": "fresh", "source": "git",
        "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "hosts": ["fresh.test"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}}}))
    (pdir / "repo" / "compose.yml").write_text("services:\n  web:\n    image: fresh/app:1\n")
    for name in ("manifest.yml", "compose.yml"):
        (pdir / name).symlink_to(pdir / "repo" / name)
    fake_containers.images["fresh/app:1"] = None
    assert run_upgrade(box, dry_run=True) == 0
    r = evaluate(box)
    assert "project.image_missing" not in {rule for _, rule in ids(r)}
    assert r.result == "pass"
    box.project_deploy_state("fresh").write_text('{"current_ref": "abc1234"}')
    assert ("fresh", "project.image_missing") in ids(evaluate(box))


# --- review focus -----------------------------------------------------------

def test_docker_unreachable_is_one_box_block(box, monkeypatch) -> None:
    """Review focus 1: not one misleading image_missing per project."""
    for name in ("alpha", "beta", "gamma"):
        add_project(box, name)
    asked = []

    def unreachable(ref):
        asked.append(ref)
        raise DockerError("Cannot connect to the Docker daemon")
    monkeypatch.setattr("boxmunge.docker_containers.local_image", unreachable)
    r = evaluate(box)
    assert ids(r) == [(None, "box.docker")] and r.result == "blocked"
    assert len(asked) == 1  # the image checks stop at the first failure


def test_open_install_is_left_as_is_and_takes_no_lock(box, monkeypatch) -> None:
    """Review focus 2: a project mid-deploy is reported, not locked, and its
    files are not read (the install may be rewriting them): a manifest it
    left broken, or a FIFO, is the install's business, as in the dry run."""
    pdir = add_project(box, "shop")
    open_install(box, "shop")
    (pdir / "manifest.yml").write_text("- not a mapping\n")
    (pdir / "compose.yml").unlink()
    os.mkfifo(pdir / "compose.yml")
    assert run_upgrade(box, dry_run=True) == 0
    taken = []
    monkeypatch.setattr("boxmunge.fileutil.fcntl.flock",
                        lambda fd, op: taken.append(op))
    monkeypatch.setattr("boxmunge.readiness.load_manifest_as_written",
                        lambda path: pytest.fail(f"read {path} mid-deploy"))
    monkeypatch.setattr("boxmunge.readiness.gather_validation",
                        lambda name, paths: pytest.fail(f"validated {name} mid-deploy"))
    before = sorted(p.name for p in box.state.iterdir())
    r = evaluate(box)
    assert ids(r) == [("shop", "project.left_as_is")]
    assert taken == [] and not box.project_lock_file("shop").exists()
    assert sorted(p.name for p in box.state.iterdir()) == before


def test_never_laxer_than_the_dry_run(box) -> None:
    """Every box below fails `upgrade --dry-run`; each is blocked."""
    add_project(box, "alpha")
    box.project_manifest("alpha").write_text("services: [\n")
    assert run_upgrade(box, dry_run=True) == 1
    assert evaluate(box).result == "blocked"


# --- a check that fails is a block, never a missing verdict -------------------

def test_a_project_check_that_fails_is_unreadable_naming_it(box, monkeypatch) -> None:
    from boxmunge import readiness
    add_project(box, "alpha")
    add_project(box, "shop")
    real = readiness.gather_validation

    def broken(name, paths):
        if name == "shop":
            raise TypeError("'int' object is not iterable")
        return real(name, paths)
    monkeypatch.setattr("boxmunge.readiness.gather_validation", broken)
    r = evaluate(box)
    finding = _only(r, "project.unreadable")
    assert finding.message.startswith("project shop could not be checked: TypeError: ")
    assert ids(r) == [("shop", "project.unreadable")] and r.result == "blocked"


def test_a_box_rule_that_fails_is_a_block_naming_it(box, monkeypatch) -> None:
    def broken():
        raise RuntimeError("compose version probe broke")
    monkeypatch.setattr("boxmunge.readiness.compose_version_problem", broken)
    finding = _only(evaluate(box), "box.compose_version")
    assert finding.message == ("box.compose_version could not be checked: RuntimeError: "
                               "compose version probe broke")


def test_projects_that_cannot_be_listed_are_a_dry_run_block(box, monkeypatch) -> None:
    def broken(paths):
        raise PermissionError(13, "Permission denied", str(paths.projects))
    monkeypatch.setattr("boxmunge.readiness._unenterable", broken)
    r = evaluate(box)
    assert _only(r, "box.dry_run").message.startswith(
        "the projects could not be checked: PermissionError: ")
    assert r.projects == ()


def test_an_open_install_with_an_unreadable_pause_record_is_left_as_is(box) -> None:
    add_project(box, "shop")
    open_install(box, "shop")
    box.project_paused_state("shop").write_text("{not json")
    assert ids(evaluate(box)) == [("shop", "project.left_as_is")]
