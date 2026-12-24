"""A project key's release acts on exactly what its check looked at."""
from __future__ import annotations

import os
from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace

import pytest

from boxmunge import deploy_meta, release_pin
from boxmunge.access.presets import FLAGS
from boxmunge.commands import deploy, install_abandon, promote_cmd, release_check, rollback, stage_cmd
from boxmunge.commands.release_check import prepare
from boxmunge.project_registry import add_project
from boxmunge.release import live_ref
from boxmunge.release_pin import ENV_VAR, SESSION_VAR, PinError, ReleasePin, from_json, tree_fingerprint
from boxmunge.staged_release import load_slot
from boxmunge.state import read_state
from tests.bundle_helpers import SAFE_COMPOSE, manifest_text, place_bundle, tree_snapshot
from tests.git_helpers import commit
from tests.git_project_helpers import git_manifest, git_project
from tests.stage_helpers import V1, V2, V3, prod_and_stage, staging_docker_off

KEY_ID = "pr_projectkey"


def _key(id, preset="maintain"):
    grants = {"myapp": SimpleNamespace(preset=preset)} if preset else {}
    return SimpleNamespace(is_owner=False, principal_for_api=lambda: SimpleNamespace(id=id),
                           grant_for=grants.get)


KEY = _key(KEY_ID)
OWNER = SimpleNamespace(is_owner=True)
HOOK = "deploy:\n  pre_deploy: hook.sh\n"
WITH_HOOK = {"manifest.yml": manifest_text() + HOOK, "hook.sh": "#!/bin/sh\n"}


@pytest.fixture(autouse=True)
def _scratch(tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr("boxmunge.bundle.BUNDLE_SCRATCH", scratch)
    yield
    assert not list(scratch.iterdir()), "a private copy was left behind"


@pytest.fixture
def prod(paths):
    """myapp with V1 in production."""
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1, files={"VERSION": "v1\n"})
    with staging_docker_off():
        assert deploy.run_deploy("myapp", paths, ref=V1) == 0
    return paths.project_dir("myapp")


def _run(paths, form: str, prepared, **kwargs) -> int:
    core = {"stage": stage_cmd.run_stage, "prod-deploy": deploy.run_deploy,
            "promote": promote_cmd.run_promote, "rollback": rollback.run_rollback}[form]
    if form == "rollback":
        kwargs["yes"] = True
    with staging_docker_off(), prepared.applied():
        return core("myapp", paths, **kwargs)


def _command(paths, monkeypatch, form: str, *flags: str, rc: int = 0) -> None:
    """The command as the shell runs it, with whatever pin the environment has."""
    monkeypatch.setattr("boxmunge.paths.BoxPaths", lambda: paths)
    for module in (deploy, rollback):
        monkeypatch.setattr(module, "BoxPaths", lambda: paths)
    command = {"stage": stage_cmd.cmd_stage, "prod-deploy": deploy.cmd_deploy,
               "promote": promote_cmd.cmd_promote, "rollback": rollback.cmd_rollback}[form]
    with staging_docker_off(), pytest.raises(SystemExit) as stop:
        command(["myapp", *flags, *(["--yes"] if form == "rollback" else [])])
    assert stop.value.code == rc


def _recorded_by(paths) -> str | None:
    return read_state(paths.project_deploy_state("myapp"))["meta"]["by"]


def _checked(paths, form: str, *args: str):
    prepared = prepare(paths, form, "myapp", ["myapp", *args], KEY)
    assert prepared.refusal is None, prepared.refusal
    assert from_json(prepared.env[ENV_VAR]) == prepared.pin
    return prepared


def _refused(paths, form: str, *args: str) -> str:
    prepared = prepare(paths, form, "myapp", ["myapp", *args], KEY)
    assert prepared.refusal and prepared.pin is None and not prepared.env
    with pytest.raises(RuntimeError):
        prepared.applied()
    return prepared.refusal


# What passes the check runs as usual.

@pytest.mark.parametrize("form", ["stage", "prod-deploy"])
def test_a_checked_bundle_runs(paths, prod, form):
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    prepared = _checked(paths, form)
    assert prepared.pin.ref == f"myapp-{V2}"
    assert _run(paths, form, prepared) == 0
    ref = load_slot(paths, "myapp").ref if form == "stage" else live_ref(paths, "myapp")
    assert ref == f"myapp-{V2}"


def test_a_checked_promote_and_then_rollback_run(paths):
    pdir = prod_and_stage(paths)
    assert _run(paths, "promote", _checked(paths, "promote")) == 0
    assert (pdir / "VERSION").read_text() == "v2\n"
    assert _run(paths, "rollback", _checked(paths, "rollback", "--yes")) == 0
    assert (pdir / "VERSION").read_text() == "v1\n"


def test_a_checked_git_release_stages_and_promotes(paths, tmp_path):
    pdir, work = git_project(paths, tmp_path)
    sha = commit(work, {"VERSION": "B\n"}, "B")
    prepared = _checked(paths, "stage")
    assert prepared.pin.ref == sha
    assert _run(paths, "stage", prepared) == 0
    assert _run(paths, "promote", _checked(paths, "promote")) == 0
    assert (pdir / "repo" / "VERSION").read_text() == "B\n"


def test_a_newer_bundle_does_not_displace_the_checked_one(paths, prod):
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    prepared = _checked(paths, "prod-deploy")
    place_bundle(paths, timestamp=V3, files=WITH_HOOK)
    assert _run(paths, "prod-deploy", prepared) == 0
    assert (prod / "VERSION").read_text() == "v2\n"


# What changed between the check and the core is refused.

@pytest.mark.parametrize("form", ["stage", "prod-deploy"])
def test_the_git_ref_moves_to_a_commit_with_a_hook(paths, tmp_path, capsys, form):
    pdir, work = git_project(paths, tmp_path)
    commit(work, {"VERSION": "B\n"}, "B")
    prepared = _checked(paths, form, "--ref", "main")
    origin = tmp_path / "origin.git"
    commit(work, {"manifest.yml": git_manifest(origin, extra=HOOK), "hook.sh": "#!/bin/sh\n"},
           "hook")
    assert _run(paths, form, prepared, ref="main") == 1
    assert "not the commit that was checked" in capsys.readouterr().err
    assert (pdir / "repo" / "VERSION").read_text() == "A\n"
    assert load_slot(paths, "myapp") is None
    assert "pre_deploy hook and needs an SSH review" in _refused(paths, form)


@pytest.mark.parametrize("form", ["stage", "prod-deploy"])
def test_the_inbox_bundle_is_replaced(paths, prod, capsys, form):
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    prepared = _checked(paths, form)
    place_bundle(paths, timestamp=V2, files=WITH_HOOK)
    before = tree_snapshot(prod)
    assert _run(paths, form, prepared) == 1
    assert "was replaced after this command was checked" in capsys.readouterr().err
    assert tree_snapshot(prod) == before


def test_the_bundle_is_replaced_while_the_core_reads_it(paths, prod, monkeypatch):
    """The core extracts the bytes it hashed, whatever the inbox name holds."""
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    prepared = _checked(paths, "prod-deploy")
    real = deploy.extract_candidate

    def swapped(bundle_path, workspace):
        place_bundle(paths, timestamp=V2, files={"VERSION": "other\n"})
        return real(bundle_path, workspace)

    monkeypatch.setattr(deploy, "extract_candidate", swapped)
    assert _run(paths, "prod-deploy", prepared) == 0
    assert (prod / "VERSION").read_text() == "v2\n"


def test_a_restage_between_a_promotes_check_and_its_core(paths, capsys):
    pdir = prod_and_stage(paths)
    prepared = _checked(paths, "promote")
    place_bundle(paths, timestamp=V3, files={"VERSION": "v3\n"})
    with staging_docker_off():
        assert stage_cmd.run_stage("myapp", paths, ref=V3) == 0
    assert _run(paths, "promote", prepared) == 1
    assert "The staged release was replaced" in capsys.readouterr().err
    assert (pdir / "VERSION").read_text() == "v1\n"


def test_the_staged_files_change(paths, capsys):
    pdir = prod_and_stage(paths)
    prepared = _checked(paths, "promote")
    (pdir / ".releases/staged/release/VERSION").write_text("edited\n")
    assert _run(paths, "promote", prepared) == 1
    assert "The staged release's files changed" in capsys.readouterr().err
    assert (pdir / "VERSION").read_text() == "v1\n"


def test_a_deploy_between_a_rollbacks_check_and_its_core(paths, prod, capsys):
    for version in (V2, V3):
        place_bundle(paths, timestamp=version, files={"VERSION": f"{version}\n"})
    with staging_docker_off():
        assert deploy.run_deploy("myapp", paths, ref=V2) == 0
        prepared = _checked(paths, "rollback")
        place_bundle(paths, timestamp=V3, files={"VERSION": "v3\n"})
        assert deploy.run_deploy("myapp", paths, ref=V3) == 0
    assert _run(paths, "rollback", prepared) == 1
    assert "The release to roll back to was replaced" in capsys.readouterr().err
    assert (prod / "VERSION").read_text() == "v3\n"


def test_the_installed_policy_changes(paths, prod, capsys):
    place_bundle(paths, timestamp=V2)
    prepared = _checked(paths, "prod-deploy")
    (prod / "compose.yml").write_text(SAFE_COMPOSE + "    read_only: true\n")
    assert _run(paths, "prod-deploy", prepared) == 1
    assert "'myapp' changed after this command was checked" in capsys.readouterr().err


def test_what_cannot_be_compared_is_refused(paths, prod, capsys, monkeypatch):
    place_bundle(paths, timestamp=V2)
    prepared = _checked(paths, "stage")
    monkeypatch.setattr("boxmunge.api.plans.state_token",
                        lambda *a: (_ for _ in ()).throw(OSError("disk")))
    assert _run(paths, "stage", prepared) == 1
    assert "cannot be compared" in capsys.readouterr().err


def test_a_pin_holds_only_its_own_command(paths, prod, capsys):
    place_bundle(paths, timestamp=V2)
    prepared = _checked(paths, "stage")
    assert _run(paths, "prod-deploy", prepared) == 1
    assert _run(paths, "prod-deploy", _checked(paths, "prod-deploy"), redeploy=True) == 1
    assert capsys.readouterr().err.count("The release check was made for") == 2


# What the check refuses.

def test_a_release_with_a_hook(paths, prod):
    place_bundle(paths, timestamp=V2, files=WITH_HOOK)
    for form in ("stage", "prod-deploy"):
        assert "The release has a host pre_deploy hook and needs an SSH review" in _refused(
            paths, form)


def test_a_release_that_changes_the_policy(paths, prod):
    place_bundle(paths, timestamp=V2,
                 files={"compose.yml": SAFE_COMPOSE + "    ports: ['127.0.0.1:9:9']\n"})
    refusal = _refused(paths, "stage")
    assert "changes the project's policy (policy." in refusal and "SSH review" in refusal


@pytest.mark.parametrize("installed_id", ["01TESTULID0000000000000000", ""])
def test_a_bundle_with_another_projects_id(paths, installed_id):
    """The core compares ids only once one is recorded and the bundle has one."""
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    with staging_docker_off():
        assert deploy.run_deploy("myapp", paths) == 0
    manifest = paths.project_manifest("myapp")
    manifest.write_text(manifest.read_text().replace("01TESTULID0000000000000000",
                                                     installed_id or "''"))
    other = "" if installed_id else "01OTHERULID000000000000000"
    place_bundle(paths, timestamp=V2, files={"manifest.yml": manifest_text(ulid=other or "''")})
    assert "manifest id" in _refused(paths, "stage")


def test_redeploy_with_an_installed_hook(paths):
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1,
                 files={"manifest.yml": manifest_text() + "deploy:\n  pre_deploy: 'true'\n"})
    with staging_docker_off():
        assert deploy.run_deploy("myapp", paths) == 0
    assert ("The installed release has a host pre_deploy hook and needs an SSH review"
            in _refused(paths, "prod-deploy", "--redeploy"))


def test_a_checked_redeploy_runs(paths, prod):
    prepared = _checked(paths, "prod-deploy", "--redeploy")
    assert _run(paths, "prod-deploy", prepared, redeploy=True) == 0


def test_promote_and_rollback_check_the_release_itself(paths):
    pdir = prod_and_stage(paths, staged_files=WITH_HOOK)
    assert "The release has a host pre_deploy hook" in _refused(paths, "promote")
    previous = pdir / ".releases/previous"
    assert not previous.exists()
    assert "RollbackUnavailable" in _refused(paths, "rollback")


def test_a_git_rollback_is_the_owners(paths, tmp_path):
    _, work = git_project(paths, tmp_path)
    commit(work, {"VERSION": "B\n"}, "B")
    with staging_docker_off():
        assert deploy.run_deploy("myapp", paths) == 0
    assert "SSH review" in _refused(paths, "rollback")


def test_a_first_release_is_the_owners(paths):
    add_project("myapp", paths)
    place_bundle(paths)
    assert "no installed release yet" in _refused(paths, "stage")


def test_any_exception_in_a_check_is_a_refusal(paths, prod, monkeypatch):
    place_bundle(paths, timestamp=V2)
    for error in (ZeroDivisionError("odd"), SystemExit(0)):
        monkeypatch.setattr(release_check.release_plans, "policy",
                            lambda *a, e=error: (_ for _ in ()).throw(e))
        assert "could not be checked" in _refused(paths, "stage")
    assert prepare(paths, "stage", "myapp", ["myapp"], object()).refusal


@pytest.mark.parametrize(("form", "args", "says"), [
    ("restore", [], "no release check"),
    ("stage", ["other"], "not this session's project"),
    ("stage", ["--ref"], "needs one value"),
    ("stage", ["--ref", "a", "--ref", "b"], "needs one value"),
    ("promote", [], "Nothing is staged"),
])
def test_what_the_arguments_cannot_ask(paths, prod, form, args, says):
    assert says in _refused(paths, form, *args)


FORMS = ("stage", "prod-deploy", "promote", "rollback")
OWNER_ONLY = [(form, flag) for form in FORMS for flag in sorted(FLAGS[form].owner_only)]


@pytest.mark.parametrize(("form", "flag"), [
    *OWNER_ONLY, *((form, flag) for form in FORMS
                   for flag in ("--unknown", "--reason=x", "--dry", "--reaso", "-"))])
def test_a_flag_the_preset_does_not_allow(paths, prod, form, flag):
    assert OWNER_ONLY
    place_bundle(paths, timestamp=V2)
    refusal = _refused(paths, form, flag)
    assert f"with {flag} is not open to project keys and needs an SSH review" in refusal


def test_the_flags_the_preset_allows(paths, prod):
    place_bundle(paths, timestamp=V2)
    _checked(paths, "stage", "--ref", V2, "--reason", "--public-staging", "--no-pull", "--dry-run")
    assert "with --ref is not open" in _refused(paths, "promote", "--ref", V2)


@pytest.mark.parametrize("preset", [None, "observe"])
def test_a_key_whose_grant_has_no_releases(paths, prod, preset):
    place_bundle(paths, timestamp=V2)
    refusal = prepare(paths, "stage", "myapp", ["myapp"], _key(KEY_ID, preset)).refusal
    assert "may not run 'stage' for 'myapp'" in refusal


def test_a_git_project_with_an_inbox_bundle_releases_its_commit(paths, tmp_path):
    pdir, work = git_project(paths, tmp_path)
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    for form, version in (("stage", "B\n"), ("prod-deploy", "C\n")):
        sha = commit(work, {"VERSION": version}, version.strip())
        prepared = _checked(paths, form)
        assert (prepared.pin.kind, prepared.pin.ref) == ("git", sha)
        assert _run(paths, form, prepared) == 0
    assert (pdir / "repo" / "VERSION").read_text() == "C\n"


def test_a_repo_link_that_leads_nowhere_is_no_git_project(paths, prod):
    """The cores then take the inbox bundle, so that is what is checked."""
    (prod / "repo").symlink_to(prod / "gone")
    for form in ("stage", "prod-deploy"):
        place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
        prepared = _checked(paths, form)
        assert prepared.pin.kind == "bundle"
        assert _run(paths, form, prepared) == 0


# An owner's command, and the pin's way into the core.

@pytest.mark.parametrize(("form", "flags"), [*((form, ()) for form in FORMS),
                                             ("prod-deploy", ("--abandon",))])
def test_a_project_session_without_a_pin_is_refused(paths, monkeypatch, capsys, form, flags):
    _releasable(paths, form)
    before = tree_snapshot(paths.project_dir("myapp"))
    monkeypatch.setenv(SESSION_VAR, "1")
    _command(paths, monkeypatch, form, *flags, rc=1)
    assert "a project key's release needs one" in capsys.readouterr().err
    assert SESSION_VAR not in os.environ
    assert tree_snapshot(paths.project_dir("myapp")) == before


@pytest.mark.parametrize("form", FORMS)
def test_a_project_session_with_its_pin_runs_without_the_marker(paths, monkeypatch, form):
    _releasable(paths, form)
    monkeypatch.setenv(SESSION_VAR, "1")
    monkeypatch.setenv(ENV_VAR, _checked(paths, form).env[ENV_VAR])
    seen, real = [], release_pin.holds
    monkeypatch.setattr(release_pin, "holds", lambda *a, **k: seen.append(
        {SESSION_VAR, ENV_VAR} & set(os.environ)) or real(*a, **k))
    _command(paths, monkeypatch, form)
    assert seen and not any(seen)


def test_only_an_owner_abandons_an_install(paths, prod, monkeypatch, capsys):
    ran = []
    monkeypatch.setattr(install_abandon, "run_abandon", lambda *a: ran.append(a) or 0)
    place_bundle(paths, timestamp=V2)
    monkeypatch.setenv(ENV_VAR, _checked(paths, "prod-deploy").env[ENV_VAR])
    _command(paths, monkeypatch, "prod-deploy", "--abandon", rc=1)
    assert "The release check was made for 'prod-deploy myapp'" in capsys.readouterr().err
    assert not ran
    _command(paths, monkeypatch, "prod-deploy", "--abandon")
    assert ran == [("myapp", paths)]


def test_an_owner_is_not_checked(paths, monkeypatch):
    monkeypatch.setattr(release_check, "_CHECKS", {})
    prepared = prepare(paths, "stage", "myapp", ["myapp", "--public-staging"], OWNER)
    assert prepared == release_check.Prepared()
    assert isinstance(prepared.applied(), nullcontext)


@pytest.mark.parametrize(("command", "form"), [
    (stage_cmd.cmd_stage, "stage"), (deploy.cmd_deploy, "prod-deploy"),
    (promote_cmd.cmd_promote, "promote"), (rollback.cmd_rollback, "rollback")])
def test_a_command_takes_its_pin_from_the_environment(paths, monkeypatch, capsys, command, form):
    prod_and_stage(paths)
    monkeypatch.setattr("boxmunge.paths.BoxPaths", lambda: paths)
    for module in (deploy, rollback):
        monkeypatch.setattr(module, "BoxPaths", lambda: paths)
    kind = {"promote": "staged", "rollback": "previous"}.get(form, "git")
    pin = ReleasePin(form, "myapp", kind, "x", "stale", KEY_ID)
    seen = []
    real = release_pin.holds

    def holds(*args, **kwargs):
        seen.append(ENV_VAR in os.environ)
        return real(*args, **kwargs)

    monkeypatch.setattr(release_pin, "holds", holds)
    # With no previous release a rollback stops before its core, so give it a plan.
    monkeypatch.setattr(rollback, "run_rollback",
                        lambda project, paths, **k: rollback.rollback_locked(project, paths))
    monkeypatch.setenv(ENV_VAR, pin.to_json())
    with pytest.raises(SystemExit) as stop:
        command(["myapp"])
    assert stop.value.code == 1 and seen == [False]
    assert "after this command was checked" in capsys.readouterr().err
    for text in ("{", "[]", replace(pin, project="other").to_json()):
        monkeypatch.setenv(ENV_VAR, text)
        with pytest.raises(SystemExit) as stop:
            command(["myapp"])
        assert stop.value.code == 1
        assert "release check cannot be used" in capsys.readouterr().err


# Who a release is recorded under.

RELEASES = ("prod-deploy", "promote", "rollback")


def _releasable(paths, form: str) -> None:
    """myapp with something for `form` to release."""
    prod_and_stage(paths)
    if form in ("stage", "prod-deploy"):
        place_bundle(paths, timestamp=V3, files={"VERSION": "v3\n"})
    if form == "rollback":
        with staging_docker_off():
            assert promote_cmd.run_promote("myapp", paths) == 0


@pytest.mark.parametrize("form", RELEASES)
@pytest.mark.parametrize(("root", "by"), [(False, "operator:ssh"), (True, "operator:supervisor")])
def test_an_owners_command_is_recorded_as_the_operators(paths, monkeypatch, form, root, by):
    _releasable(paths, form)
    monkeypatch.setattr(deploy_meta, "running_as_root", lambda: root)
    for name, value in prepare(paths, form, "myapp", ["myapp"], OWNER).env.items():
        monkeypatch.setenv(name, value)
    _command(paths, monkeypatch, form)
    assert _recorded_by(paths) == by


@pytest.mark.parametrize("form", RELEASES)
def test_a_pinned_command_is_recorded_under_the_key(paths, monkeypatch, form):
    _releasable(paths, form)
    monkeypatch.setenv(ENV_VAR, _checked(paths, form).env[ENV_VAR])
    _command(paths, monkeypatch, form)
    assert _recorded_by(paths) == KEY_ID


@pytest.mark.parametrize("form", RELEASES)
def test_a_pinned_core_in_process_is_recorded_under_the_key(paths, form):
    """MCP names its own agent around or inside the pin; the key comes first."""
    _releasable(paths, form)
    with deploy_meta.agent():
        assert _run(paths, form, _checked(paths, form)) == 0
    assert _recorded_by(paths) == KEY_ID
    with _pinned(form), deploy_meta.agent():
        assert deploy_meta.build(form, 0, None)["by"] == KEY_ID
    with deploy_meta.agent():
        assert deploy_meta.build(form, 0, None)["by"] == "agent:mcp(mcp-serve)"


def _pinned(form: str):
    kind = {"promote": "staged", "rollback": "previous"}.get(form, "git")
    return release_pin.applied(ReleasePin(form, "myapp", kind, "x", "state", KEY_ID))


@pytest.mark.parametrize("id", ["", None])
def test_a_key_without_a_principal_id_is_refused(paths, prod, id):
    place_bundle(paths, timestamp=V2)
    refusal = prepare(paths, "stage", "myapp", ["myapp"], _key(id)).refusal
    assert "no principal id" in refusal
    nameless = SimpleNamespace(is_owner=False, grant_for=KEY.grant_for)
    assert prepare(paths, "stage", "myapp", ["myapp"], nameless).refusal


@pytest.mark.parametrize("change", [
    {"form": "resume"}, {"kind": "staged"}, {"ref": ""}, {"state": ""}, {"slot": 1},
    {"requester": ""}, {"requester": None},
    {"kind": "bundle"}])
def test_a_malformed_pin(change):
    with pytest.raises(PinError):
        replace(ReleasePin("stage", "myapp", "git", "a" * 40, "state", KEY_ID), **change)


def test_a_tree_fingerprint_sees_every_change(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "f").write_text("a")
    os.symlink("f", tmp_path / "l")
    seen = {tree_fingerprint(tmp_path)}
    (tmp_path / "f").write_text("b")
    seen.add(tree_fingerprint(tmp_path))
    (tmp_path / "f").chmod(0o755)
    seen.add(tree_fingerprint(tmp_path))
    (tmp_path / "l").unlink()
    os.symlink("d", tmp_path / "l")
    seen.add(tree_fingerprint(tmp_path))
    (tmp_path / "d" / "empty").mkdir()
    seen.add(tree_fingerprint(tmp_path))
    assert len(seen) == 5


def test_links_and_special_files_are_never_followed(paths, prod, tmp_path):
    bundle = place_bundle(paths, timestamp=V2)
    bundle.rename(tmp_path / "elsewhere.tar.gz")
    bundle.symlink_to(tmp_path / "elsewhere.tar.gz")
    assert "Nothing was changed" in _refused(paths, "stage")
    tree = tmp_path / "tree"
    tree.mkdir()
    os.mkfifo(tree / "pipe")
    with pytest.raises(OSError):
        tree_fingerprint(tree)
