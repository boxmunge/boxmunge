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

    def test_argument_naming_a_directory_does_not_protect_it(self, paths: BoxPaths) -> None:
        """`./seed.sh data`: an argument that is a directory, not a script."""
        (paths.project_dir("myapp") / "data").mkdir(parents=True)
        _validate(paths, ["./data:/data"], pre_deploy="./seed.sh data",
                  files={"seed.sh": "#!/bin/sh\n"})

    def test_program_on_path_protects_nothing(self, paths: BoxPaths) -> None:
        _validate(paths, ["./data:/data"], pre_deploy="migrate --now")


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
        project_dir, [])
    assert [p for p in problems.tolerated if "backups" in p]
    assert [p for p in problems.refused if "compose.yml" in p]
    assert not [p for p in problems.refused if "rewrite backups" in p]
