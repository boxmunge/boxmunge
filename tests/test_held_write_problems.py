# SPDX-License-Identifier: Apache-2.0
"""held_write_problems: a read-write bind mount the replaced release's live
containers hold over what the installed release has the host run or read
before its own containers replace them (compose_own_files)."""
from __future__ import annotations

from pathlib import Path

from boxmunge.compose_own_files import held_write_problems, pre_deploy_files
from boxmunge.git_target import GitTarget

P = Path("/srv/bm/projects/myapp")


def _model(volumes=(), build=None) -> dict:
    svc: dict = {"image": "nginx", "volumes": list(volumes)}
    if build is not None:
        svc["build"] = build
    return {"services": {"web": svc}}


def _held(*rels: str) -> list[tuple[str, str, str]]:
    return [("web", "myapp-web-1", str(P / rel)) for rel in rels]


def _hits(held, doc, *, read_files=(), run_files=(), code_rels=()) -> list[str]:
    return [w.hit for w in held_write_problems(held, doc, P, P, read_files, run_files,
                                               code_rels, target=GitTarget())]


def test_running_rw_bind_over_pre_deploy_script_is_refused() -> None:
    found = held_write_problems(_held("tools"), _model(["./tools:/tools:ro"]), P, P, [],
                                [P / "tools/migrate.sh"], ["tools"],
                                target=GitTarget())
    assert [(w.service, w.container, w.source, w.hit) for w in found] == [
        ("web", "myapp-web-1", str(P / "tools"), "tools/migrate.sh")]
    assert "pre_deploy" in found[0].why


def test_running_rw_bind_over_compose_include_is_refused() -> None:
    assert _hits(_held("conf"), _model(), read_files=[P / "conf/extra.yml"]) == [
        "conf/extra.yml"]


def test_running_rw_bind_over_build_context_is_refused() -> None:
    assert _hits(_held("ctx"), _model(build={"context": "./ctx/app"})) == ["ctx/app"]


def test_running_rw_bind_inside_build_context_is_allowed() -> None:
    """A release's data mount lies inside its `build: .` context."""
    assert _hits(_held("data"), _model(build=".")) == []


def test_running_rw_bind_over_release_code_is_refused_when_a_hook_is_set() -> None:
    assert _hits(_held("app/cache"), _model(), code_rels=["app"]) == ["app"]
    assert _hits(_held("repo/lib"), _model(), code_rels=["repo/lib/util.py"]) == [
        "repo/lib/util.py"]


def test_running_rw_bind_kept_read_write_by_the_incoming_release_is_left_to_own_file_rules(
) -> None:
    doc = _model(["./tools:/tools"])
    assert _hits(_held("tools"), doc, run_files=[P / "tools/migrate.sh"]) == []


def test_running_rw_bind_of_an_unrelated_data_dir_is_allowed() -> None:
    assert _hits(_held("data", "uploads"), _model(["./data:/data"]),
                 read_files=[P / "compose.yml"], run_files=[P / "tools/migrate.sh"],
                 code_rels=["tools", "compose.yml"]) == []


def test_top_level_hook_protects_siblings_while_allowing_data_input() -> None:
    run_files = pre_deploy_files("./manage.py migrate", P)
    assert _hits(_held("redis"), _model(), run_files=run_files) == ["."]
    assert _hits(_held("data"), _model(), run_files=run_files) == []


def test_explicit_hook_code_under_data_is_still_protected(tmp_path) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "data/task.py").write_text("")
    run_files = pre_deploy_files("./manage.py data/task.py", tmp_path)
    found = held_write_problems(
        [("web", "myapp-web-1", str(tmp_path / "data"))], _model(),
        tmp_path, tmp_path, [], run_files, target=GitTarget())
    assert [w.hit for w in found] == ["data/task.py"]


def test_running_rw_bind_of_commit_scripts_is_refused_and_of_backups_left_alone() -> None:
    """backups/ is only tolerated since 0.12 and no hook runs it; the commit's
    scripts become what the hook runs."""
    assert _hits(_held("backups"), _model()) == []
    assert _hits(_held("repo/boxmunge-scripts"), _model()) == ["repo/boxmunge-scripts"]


def test_running_rw_bind_outside_the_project_is_not_judged_here() -> None:
    assert held_write_problems([("web", "c", "/elsewhere/x")], _model(), P, P, [],
                               [P / "tools/migrate.sh"], target=GitTarget()) == []


def test_running_rw_bind_holding_a_bind_source_of_the_release_is_refused() -> None:
    """The nesting rule across the two releases: a source inside the mount."""
    assert _hits(_held("conf"), _model(["./conf/sub:/x:ro"])) == ["conf/sub"]
    secrets = {**_model(), "secrets": {"s": {"file": "./conf/s.txt"}}}
    assert _hits(_held("conf"), secrets) == ["conf/s.txt"]


def test_running_rw_bind_of_the_same_path_mounted_read_only_is_allowed() -> None:
    """Not inside it: what the old container writes there, the new one reads."""
    assert _hits(_held("conf"), _model(["./conf:/x:ro"])) == []


def test_a_release_not_installed_yet_is_judged_from_its_tree() -> None:
    tree = Path("/srv/bm/scratch/release")
    found = held_write_problems(_held("tools"), _model(["./tools/x:/x:ro"]), tree, P,
                                [tree / "compose.yml"], [tree / "tools/migrate.sh"],
                                target=GitTarget())
    assert [w.hit for w in found] == ["tools/migrate.sh"]
