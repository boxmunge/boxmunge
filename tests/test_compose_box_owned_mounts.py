"""No read-write bind mount may reach a box-owned project entry but data/.

The project's backups/ holds its encrypted snapshots, and the system
container's age runs as deploy, with all of /projects writable, on the
files in it (audit FILES-01). A container that could write backups/ could
swap a temp file there for a link into another project. The pre_deploy
script runs on the host as deploy on the next deploy (FILES-03), and a git
project's repo/boxmunge-scripts/ is copied over boxmunge-scripts/ on every
checkout. So each is refused read-write; read-only stays allowed.
"""
from __future__ import annotations

from typing import Any

import pytest
import yaml

from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.git_target import GitTarget
from boxmunge.paths import BoxPaths


def _validate(paths: BoxPaths, volumes: list, *, pre_deploy: str | None = None,
              files: dict[str, str] | None = None) -> None:
    project_dir = paths.project_dir("myapp")
    project_dir.mkdir(parents=True, exist_ok=True)
    for rel, text in (files or {}).items():
        (project_dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (project_dir / rel).write_text(text)
    compose = project_dir / "compose.yml"
    svc: dict[str, Any] = {"image": "nginx", "volumes": volumes}
    compose.write_text(yaml.safe_dump({"services": {"web": svc}}))
    validate_user_compose(compose, paths, project_name="myapp", pre_deploy=pre_deploy)


REFUSED = {
    "backups short": ["./backups:/app/backups"],
    "backups long": [{"type": "bind", "source": "./backups", "target": "/x"}],
    "inside backups": ["./backups/exports:/x"],
    "git commit scripts": ["./repo/boxmunge-scripts:/x"],
}


@pytest.mark.parametrize("volumes", REFUSED.values(), ids=REFUSED.keys())
def test_rw_mount_of_box_owned_entry_refused(paths: BoxPaths, volumes: list) -> None:
    with pytest.raises(ComposeSecurityError) as e:
        _validate(paths, volumes)
    msg = str(e.value)
    assert "read-write" in msg
    assert "backups" in msg or "repo/boxmunge-scripts" in msg


def test_backups_refusal_names_the_entry_and_why(paths: BoxPaths) -> None:
    with pytest.raises(ComposeSecurityError,
                       match=r"backups.*encrypted snapshots.*':ro'"):
        _validate(paths, ["./backups:/app/backups"])


ALLOWED = {
    "backups read-only": ["./backups:/app/backups:ro"],
    "backups long read-only": [{"type": "bind", "source": "./backups", "target": "/x",
                                "read_only": True}],
    "data read-write": ["./data:/data"],
    "a sibling named like it": ["./backups-export:/x"],
}


@pytest.mark.parametrize("volumes", ALLOWED.values(), ids=ALLOWED.keys())
def test_allowed(paths: BoxPaths, volumes: list) -> None:
    _validate(paths, volumes)


class TestPreDeployScript:
    def test_rw_mount_holding_the_program_refused(self, paths: BoxPaths) -> None:
        with pytest.raises(ComposeSecurityError, match=r"tools/migrate\.sh.*pre_deploy"):
            _validate(paths, ["./tools:/app/tools"], pre_deploy="./tools/migrate.sh --all",
                      files={"tools/migrate.sh": "#!/bin/sh\n"})

    def test_rw_mount_holding_an_interpreted_script_refused(self, paths: BoxPaths) -> None:
        with pytest.raises(ComposeSecurityError, match=r"tools/migrate\.py"):
            _validate(paths, ["./tools:/app/tools"], pre_deploy="python3 tools/migrate.py",
                      files={"tools/migrate.py": "print()\n"})

    def test_script_inside_data_refused(self, paths: BoxPaths) -> None:
        with pytest.raises(ComposeSecurityError, match=r"data/migrate\.py"):
            _validate(paths, ["./data:/data"], pre_deploy="python3 data/migrate.py",
                      files={"data/migrate.py": "print()\n"})

    def test_read_only_mount_allowed(self, paths: BoxPaths) -> None:
        _validate(paths, ["./tools:/app/tools:ro"], pre_deploy="python3 tools/migrate.py",
                  files={"tools/migrate.py": "print()\n"})

    @pytest.mark.parametrize("hook", ["./seed.sh data", "./seed.sh data/", "./seed.sh data/in",
                                      "./seed.sh --dir=data/in"])
    def test_pre_deploy_data_dir_argument_stays_input(self, paths: BoxPaths, hook: str) -> None:
        """`./seed.sh data`: a directory argument under data/ is input, not a script."""
        (paths.project_dir("myapp") / "data" / "in").mkdir(parents=True)
        _validate(paths, ["./data:/data"], pre_deploy=hook, files={"seed.sh": "#!/bin/sh\n"})

    def test_program_on_path_protects_nothing(self, paths: BoxPaths) -> None:
        _validate(paths, ["./data:/data"], pre_deploy="migrate --now")

    def test_program_in_the_project_root_protects_sibling_directories(self, paths) -> None:
        with pytest.raises(ComposeSecurityError, match=r"uploads.*pre_deploy"):
            _validate(paths, ["./uploads:/uploads"], pre_deploy="./seed.sh",
                      files={"seed.sh": "#!/bin/sh\n"})

    @pytest.mark.parametrize("hook", ["python3 manage.py migrate", "./manage.py migrate",
                                      "python3 -m app.migrate", "python3 -m missing.module",
                                      "python3 -mapp.migrate", "python3 -Bm app.migrate",
                                      "sh -c 'python3 -m app.migrate'"])
    def test_top_level_hook_refuses_writable_sibling_packages(self, paths, hook) -> None:
        with pytest.raises(ComposeSecurityError, match=r"redis.*pre_deploy"):
            _validate(paths, ["./redis:/data"], pre_deploy=hook,
                      files={"manage.py": "print()\n", "app/__init__.py": ""})

    @pytest.mark.parametrize("hook,script", [("python3 manage.py migrate", "manage.py"),
                                             ("./bin/rails db:migrate", "bin/rails")])
    def test_framework_hooks_allow_data_and_read_only_code(self, paths, hook, script) -> None:
        _validate(paths, ["./data:/data", "./app:/app:ro"], pre_deploy=hook,
                  files={script: "", "app/__init__.py": ""})

    def test_subdirectory_hook_allows_unrelated_writable_data(self, paths) -> None:
        _validate(paths, ["./uploads:/uploads"], pre_deploy="./bin/rails db:migrate",
                  files={"bin/rails": ""})

    @pytest.mark.parametrize("hook", ["python3 -m data.task", "python3 -mdata.task"])
    def test_module_code_under_data_is_refused_read_write(self, paths, hook) -> None:
        with pytest.raises(ComposeSecurityError, match=r"data.*pre_deploy"):
            _validate(paths, ["./data:/data"], pre_deploy=hook,
                      files={"data/task.py": ""})

    @pytest.mark.parametrize("hook", ["tool --script=ops/x.sh", "env OPS=ops/x.sh ./run.sh",
                                      "make -C ops migrate", "npm --prefix ops run migrate"])
    def test_pre_deploy_option_value_dir_is_protected(self, paths: BoxPaths, hook: str) -> None:
        with pytest.raises(ComposeSecurityError, match=r"ops.*pre_deploy"):
            _validate(paths, ["./ops:/ops"], pre_deploy=hook,
                      files={"ops/x.sh": "#!/bin/sh\n", "run.sh": "#!/bin/sh\n"})

    def test_pre_deploy_absolute_path_in_project_is_protected(self, paths: BoxPaths) -> None:
        script = paths.project_dir("myapp") / "ops" / "x.sh"
        with pytest.raises(ComposeSecurityError, match=r"ops/x\.sh.*pre_deploy"):
            _validate(paths, ["./ops:/ops"], pre_deploy=f"{script} --all",
                      files={"ops/x.sh": "#!/bin/sh\n"})

    def test_pre_deploy_sh_c_script_paths_are_protected(self, paths: BoxPaths) -> None:
        with pytest.raises(ComposeSecurityError, match=r"ops.*pre_deploy"):
            _validate(paths, ["./ops:/ops"], pre_deploy="sh -c 'cd ops && ./migrate.sh'",
                      files={"ops/migrate.sh": "#!/bin/sh\n"})

    def test_pre_deploy_program_directory_is_protected(self, paths: BoxPaths) -> None:
        """A script's siblings (what it sources or imports) are code too."""
        with pytest.raises(ComposeSecurityError, match=r"tools.*pre_deploy"):
            _validate(paths, ["./tools/cache:/cache"], pre_deploy="./tools/migrate.sh",
                      files={"tools/migrate.sh": "#!/bin/sh\n"})

    def test_pre_deploy_path_not_there_yet_is_protected(self, paths: BoxPaths) -> None:
        with pytest.raises(ComposeSecurityError, match=r"tools/gen\.py.*pre_deploy"):
            _validate(paths, ["./tools:/tools"], pre_deploy="python3 tools/gen.py")


def test_pre_deploy_absolute_path_maps_to_the_release_under_intake(tmp_path) -> None:
    """A bundle is validated before it is installed: an absolute path into
    the project directory names the release's file."""
    from boxmunge.compose_own_files import pre_deploy_files
    bundle, project = tmp_path / "bundle", tmp_path / "projects" / "myapp"
    assert pre_deploy_files(f"{project}/ops/x.sh /usr/bin/env", bundle, project) == [
        bundle / "ops" / "x.sh", bundle / "ops"]


def _box_entries() -> list[str]:
    from boxmunge.bundle import BOX_OWNED_ENTRIES, BOXMUNGE_ENTRIES
    return sorted((set(BOX_OWNED_ENTRIES) | set(BOXMUNGE_ENTRIES)) - {"data"})


@pytest.mark.parametrize("entry", _box_entries())
def test_every_box_owned_entry_but_data_is_refused(paths: BoxPaths, entry: str) -> None:
    """A new box-owned entry must be added to CONTROL_ENTRIES too."""
    with pytest.raises(ComposeSecurityError, match="read-write"):
        _validate(paths, [f"./{entry}:/x"])


def test_existing_containers_holding_backups_rw_are_tolerated(paths: BoxPaths) -> None:
    """A container made before 0.12 keeps its mount until the next deploy."""
    from boxmunge.compose_own_files import container_bind_problems
    project_dir = paths.project_dir("myapp")
    problems = container_bind_problems(
        [(str(project_dir / "backups"), True), (str(project_dir / "compose.yml"), True)],
        project_dir, [], target=GitTarget())
    assert [p for p in problems.tolerated if "backups" in p]
    assert [p for p in problems.refused if "compose.yml" in p]
    assert not [p for p in problems.refused if "rewrite backups" in p]


def _files(hook: str, base, project) -> list[str]:
    from boxmunge.compose_own_files import pre_deploy_files
    return [str(p.relative_to(base)) for p in pre_deploy_files(hook, base, project)]


def test_pre_deploy_program_under_data_is_always_protected(tmp_path) -> None:
    bundle, project = tmp_path / "bundle", tmp_path / "projects" / "myapp"
    assert _files("./data/x.sh", bundle, project) == ["data/x.sh"]


def test_pre_deploy_first_file_argument_directory_is_protected(tmp_path) -> None:
    bundle, project = tmp_path / "bundle", tmp_path / "projects" / "myapp"
    assert _files("python3 tools/migrate.py data/in.csv", bundle, project) == [
        "tools/migrate.py", "tools"]


def test_pre_deploy_assignment_word_is_judged_by_its_value_alone(tmp_path) -> None:
    """`OPS=ops/x.sh` is not itself a path: its value takes the first-file slot."""
    bundle, project = tmp_path / "bundle", tmp_path / "projects" / "myapp"
    assert _files("env OPS=ops/x.sh ./run.sh", bundle, project) == [
        "ops/x.sh", "ops", "run.sh"]


def test_pre_deploy_module_package_is_protected(tmp_path) -> None:
    bundle, project = tmp_path / "bundle", tmp_path / "projects" / "myapp"
    (bundle / "pkg").mkdir(parents=True)
    assert _files("python3 -m pkg.migrate", bundle, project) == [".", "pkg"]


def test_pre_deploy_intake_and_installed_judge_a_directory_argument_alike(tmp_path) -> None:
    """`uploads` is on the server, not in the bundle: both judgements protect it."""
    bundle, project = tmp_path / "bundle", tmp_path / "projects" / "myapp"
    bundle.mkdir()
    (bundle / "seed.sh").write_text("#!/bin/sh\n")
    (project / "uploads").mkdir(parents=True)
    (project / "seed.sh").write_text("#!/bin/sh\n")
    assert _files("./seed.sh uploads", bundle, project) == ["seed.sh", ".", "uploads"]
    assert _files("./seed.sh uploads", project, project) == ["seed.sh", ".", "uploads"]
