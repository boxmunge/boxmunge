"""F-02: validation runs on the model Compose will run, not the literal file.

The resolver's Docker call is fed canned `docker compose config` output
here (the shape Docker Compose v2 emits); tests/integration/
test_compose_resolve.py runs the real command.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from boxmunge import docker
from boxmunge.compose import (
    ComposeError,
    load_user_compose,
)
from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.paths import BoxPaths


def _project(paths: BoxPaths, files: dict[str, object]) -> Path:
    project_dir = paths.project_dir("myapp")
    project_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = project_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else yaml.safe_dump(content))
    return project_dir / "compose.yml"


def _resolved_as(monkeypatch, resolved: dict) -> None:
    monkeypatch.setattr(
        docker, "compose_config",
        lambda project_dir, compose_files=None, *, project_name, **_kw: json.dumps(resolved),
    )


def _resolved_service(**svc) -> dict:
    return {
        "name": "myapp",
        "networks": {"default": {"name": "myapp_default", "ipam": {}}},
        "services": {"web": {"image": "nginx", "networks": {"default": None}, **svc}},
    }


def _validate(compose: Path, paths: BoxPaths) -> None:
    validate_user_compose(compose, paths, project_name="myapp")


# ---------------------------------------------------------------------------
# Values only visible after interpolation / extends
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("literal,resolved", [
    ({"cap_add": ["${C}"]}, {"cap_add": ["SYS_ADMIN"]}),
    ({"security_opt": ["apparmor=${U}"]}, {"security_opt": ["apparmor=unconfined"]}),
    ({"network_mode": "${N:-bridge}"}, {"network_mode": "host"}),
    ({"privileged": "${P:-false}"}, {"privileged": True}),
    ({"extends": {"file": "base.yml", "service": "evil"}}, {"pid": "host"}),
], ids=["cap from .env", "apparmor from .env", "network default", "privileged", "extends"])
def test_hostile_value_visible_only_after_resolution_rejected(
    paths: BoxPaths, monkeypatch, literal: dict, resolved: dict,
) -> None:
    compose = _project(paths, {
        "compose.yml": {"services": {"web": {"image": "nginx", **literal}}},
        "base.yml": {"services": {"evil": {"image": "x"}}},
    })
    _resolved_as(monkeypatch, _resolved_service(**resolved))
    with pytest.raises(ComposeSecurityError, match="service web"):
        _validate(compose, paths)


def test_resolved_bind_mount_outside_project_rejected(paths: BoxPaths, monkeypatch) -> None:
    compose = _project(paths, {"compose.yml": {"services": {"web": {"image": "nginx"}}}})
    _resolved_as(monkeypatch, _resolved_service(volumes=[
        {"type": "bind", "source": "/", "target": "/host", "bind": {}},
    ]))
    with pytest.raises(ComposeSecurityError, match="protected host path"):
        _validate(compose, paths)


def test_resolved_benign_project_accepted(paths: BoxPaths, monkeypatch) -> None:
    compose = _project(paths, {"compose.yml": {"services": {"web": {"image": "nginx"}}}})
    data = str(paths.project_dir("myapp") / "data")
    _resolved_as(monkeypatch, _resolved_service(
        volumes=[{"type": "bind", "source": data, "target": "/data", "bind": {}}],
        environment={"A": "1"},
    ))
    _validate(compose, paths)


def test_unresolvable_compose_refused(paths: BoxPaths, monkeypatch) -> None:
    compose = _project(paths, {"compose.yml": {"services": {"web": {"image": "nginx"}}}})

    def _fail(*a, **kw):
        raise docker.DockerError("service web refers to undefined network x")

    monkeypatch.setattr(docker, "compose_config", _fail)
    with pytest.raises(ComposeSecurityError, match="could not resolve"):
        _validate(compose, paths)


# ---------------------------------------------------------------------------
# include / extends / env_file references must stay inside the project
# ---------------------------------------------------------------------------

REFERENCES_REJECTED = {
    "include outside": {"include": ["../other/inc.yml"], "services": {}},
    "include long syntax outside": {"include": [{"path": "/srv/inc.yml"}], "services": {}},
    "include env_file outside": {
        "include": [{"path": "inc.yml", "env_file": "../projb/secrets.env"}], "services": {},
    },
    "include project_directory outside": {
        "include": [{"path": "inc.yml", "project_directory": "../.."}], "services": {},
    },
    "remote include": {"include": ["oci://registry.example.com/evil:latest"], "services": {}},
    "extends file outside": {
        "services": {"web": {"extends": {"file": "../projb/compose.yml", "service": "db"}}},
    },
    "env_file in another project": {
        "services": {"web": {"image": "x", "env_file": ["../projb/secrets.env"]}},
    },
    "env_file in boxmunge config": {
        "services": {"web": {"image": "x", "env_file": "../../config/secrets.env"}},
    },
    "env_file long syntax outside": {
        "services": {"web": {"image": "x", "env_file": [{"path": "/etc/environment"}]}},
    },
    "env_file interpolated": {
        "services": {"web": {"image": "x", "env_file": ["${ENVF}"]}},
    },
}


@pytest.mark.parametrize("doc", REFERENCES_REJECTED.values(), ids=REFERENCES_REJECTED.keys())
def test_reference_leaving_project_rejected(paths: BoxPaths, doc: dict) -> None:
    compose = _project(paths, {"compose.yml": doc, "inc.yml": {"services": {}}})
    with pytest.raises(ComposeSecurityError):
        _validate(compose, paths)


def test_nested_include_leaving_project_rejected(paths: BoxPaths) -> None:
    compose = _project(paths, {
        "compose.yml": {"include": ["parts/inc.yml"], "services": {}},
        "parts/inc.yml": {"include": ["../../projb/compose.yml"], "services": {}},
    })
    with pytest.raises(ComposeSecurityError, match="parts|inc.yml"):
        _validate(compose, paths)


def test_references_inside_project_accepted(paths: BoxPaths) -> None:
    compose = _project(paths, {
        "compose.yml": {
            "include": ["parts/db.yml"],
            "services": {"web": {
                "extends": {"file": "base.yml", "service": "app"},
                "env_file": ["project.env"],
            }},
        },
        "parts/db.yml": {"services": {"db": {"image": "postgres", "env_file": "../db.env"}}},
        "base.yml": {"services": {"app": {"image": "nginx"}}},
    })
    _validate(compose, paths)


# ---------------------------------------------------------------------------
# The overlay sees every resolved service; staging refuses what it cannot split
# ---------------------------------------------------------------------------

def test_overlay_reads_services_from_resolved_model(paths: BoxPaths, monkeypatch) -> None:
    compose = _project(paths, {"compose.yml": {"include": ["parts/db.yml"],
                                               "services": {"web": {"image": "nginx"}}},
                               "parts/db.yml": {"services": {"db": {"image": "postgres"}}}})
    resolved = _resolved_service()
    resolved["services"]["db"] = {"image": "postgres"}
    _resolved_as(monkeypatch, resolved)
    assert set(load_user_compose(compose, "myapp")["services"]) == {"web", "db"}


def test_overlay_refuses_unresolvable_compose(paths: BoxPaths) -> None:
    with pytest.raises(ComposeError, match="cannot resolve"):
        load_user_compose(paths.project_dir("myapp") / "compose.yml", "myapp")


def test_service_missing_from_resolved_model_fails_closed(paths: BoxPaths, monkeypatch) -> None:
    """A Compose that ignored `--profile '*'` would leave profiled services
    out of the model, unchecked and unhardened; resolution refuses instead."""
    compose = _project(paths, {"compose.yml": {"services": {
        "web": {"image": "nginx"}, "ops": {"image": "alpine", "profiles": ["ops"]},
    }}})
    _resolved_as(monkeypatch, _resolved_service())
    with pytest.raises(ComposeSecurityError, match="left out service.s. ops"):
        _validate(compose, paths)


@pytest.mark.parametrize("name", ["on", "yes", "off", "no", "123"])
def test_service_name_yaml_reads_as_non_text_refused(paths: BoxPaths, name: str) -> None:
    """PyYAML (YAML 1.1) reads `on:` as True; Compose reads it as "on"."""
    project_dir = paths.project_dir("myapp")
    project_dir.mkdir(parents=True)
    compose = project_dir / "compose.yml"
    compose.write_text(f"services:\n  {name}:\n    image: nginx\n")
    with pytest.raises(ComposeSecurityError, match="Quote the service name"):
        _validate(compose, paths)


def test_quoted_yaml_keyword_service_name_accepted(paths: BoxPaths) -> None:
    project_dir = paths.project_dir("myapp")
    project_dir.mkdir(parents=True)
    compose = project_dir / "compose.yml"
    compose.write_text("services:\n  'on':\n    image: nginx\n")
    _validate(compose, paths)


# ---------------------------------------------------------------------------
# One walk reads the files as written; resolution works from what it parsed
# ---------------------------------------------------------------------------

def _yaml_reads(monkeypatch) -> list[str]:
    """The first line of every document boxmunge (not a test double) parses."""
    import sys
    reads: list[str] = []
    real = yaml.safe_load

    def counted(stream):
        if sys._getframe(1).f_globals.get("__name__", "").startswith("boxmunge"):
            text = stream.getvalue().decode() if hasattr(stream, "getvalue") else str(stream)
            reads.append(text.splitlines()[0] if text.strip() else "")
        return real(stream)

    monkeypatch.setattr(yaml, "safe_load", counted)
    return reads


_INCLUDING = {
    "compose.yml": "# top\ninclude: [parts/db.yml]\nservices:\n  web:\n"
                   "    extends: {file: base.yml, service: app}\n    read_only: false\n",
    "parts/db.yml": "# db\nservices:\n  db:\n    image: postgres\n",
    "base.yml": "# base\nservices:\n  app:\n    image: nginx\n",
}


def _including_model() -> dict:
    resolved = _resolved_service()
    resolved["services"]["db"] = {"image": "postgres"}
    return resolved


def test_validation_parses_each_compose_file_once(paths: BoxPaths, monkeypatch) -> None:
    """The top file was parsed five times a validation: for the top-level
    checks, the reference walk, the env file stand-ins, the service names
    the model must have, and `read_only`."""
    compose = _project(paths, _INCLUDING)
    _resolved_as(monkeypatch, _including_model())
    reads = _yaml_reads(monkeypatch)
    _validate(compose, paths)
    assert sorted(reads) == ["# base", "# db", "# top"]


def test_the_overlays_model_parses_each_compose_file_once(paths: BoxPaths, monkeypatch) -> None:
    compose = _project(paths, _INCLUDING)
    _resolved_as(monkeypatch, _including_model())
    reads = _yaml_reads(monkeypatch)
    model = load_user_compose(compose, "myapp")
    assert sorted(reads) == ["# base", "# db", "# top"]
    assert model["services"]["web"]["read_only"] is False


def test_an_included_files_service_missing_from_the_model_fails_closed(
        paths: BoxPaths, monkeypatch) -> None:
    compose = _project(paths, _INCLUDING)
    _resolved_as(monkeypatch, _resolved_service())
    with pytest.raises(ComposeSecurityError, match="left out service.s. db"):
        _validate(compose, paths)
    with pytest.raises(ComposeError, match="left out service.s. db"):
        load_user_compose(compose, "myapp")


def test_a_file_boxmunge_cannot_parse_is_not_resolved_blind(paths: BoxPaths, monkeypatch) -> None:
    """Compose resolved it, boxmunge's reader cannot say what it declares:
    the services the model must have, and `read_only: false`, are unknown."""
    compose = _project(paths, {"compose.yml": "services: [\n"})
    _resolved_as(monkeypatch, _resolved_service())
    with pytest.raises(ComposeError, match="as written"):
        load_user_compose(compose, "myapp")


@pytest.mark.parametrize("files, refusal", [
    ({"compose.yml": "include: [a/one.yml]\nservices:\n  web:\n    image: nginx\n",
      "a/one.yml": "include: [two.yml]\n", "a/two.yml": "include: [three.yml]\n",
      "a/three.yml": "services:\n  deep:\n    image: x\n"}, "nests includes deeper"),
    ({"compose.yml": "include:\n  - path: parts/db.yml\n    project_directory: parts\n"
                     "services:\n  web:\n    image: nginx\n",
      "parts/db.yml": "services:\n  db:\n    image: postgres\n"},
     "entry sets project_directory"),
    ({"compose.yml": "include: [parts/db.yml]\nservices:\n  web:\n    image: nginx\n",
      "parts/db.yml": "services: [\n"}, "db.yml: cannot parse"),
])
def test_a_walk_that_stopped_short_is_not_resolved_on_fewer_files(
        paths: BoxPaths, monkeypatch, files, refusal) -> None:
    """Validation refuses each of these first. Were one to reach the
    overlay's resolve, the walk has not read every file Compose did, so the
    services it counted are not all the model must have: its refusal is
    raised, not dropped."""
    compose = _project(paths, files)
    _resolved_as(monkeypatch, _resolved_service())
    with pytest.raises(ComposeError, match=refusal):
        load_user_compose(compose, "myapp")


@pytest.mark.parametrize("named", [
    "services:\n  web:\n    image: nginx\n    env_file: {live}/shared.env\n",
    "include: [{live}/inc.yml]\nservices:\n  web:\n    image: nginx\n",
], ids=["env_file", "include"])
def test_a_release_elsewhere_may_name_a_file_in_the_project_directory(
        paths: BoxPaths, tmp_path, monkeypatch, named) -> None:
    """Validation walks a release that is not installed yet (a bundle being
    diffed, a slot) with the project directory as a second root, so it
    accepts an absolute path into it. The resolve walks the release alone:
    that path is validation's to judge, not a walk that stopped short."""
    live = paths.project_dir("myapp")
    _project(paths, {"shared.env": "A=1\n", "inc.yml": {"services": {"db": {"image": "x"}}}})
    release = tmp_path / "release"
    release.mkdir()
    (release / "compose.yml").write_text(named.format(live=live))
    resolved = _resolved_service()
    if named.startswith("include"):
        resolved["services"]["db"] = {"image": "x"}
    _resolved_as(monkeypatch, resolved)
    _validate(release / "compose.yml", paths)
    assert "web" in load_user_compose(release / "compose.yml", "myapp")["services"]


def test_a_service_the_model_has_and_no_read_file_declares_is_refused(
        paths: BoxPaths, monkeypatch) -> None:
    """Compose read a file the reference walk did not: what was checked and
    hashed is not what runs."""
    compose = _project(paths, {"compose.yml": {"services": {"web": {"image": "nginx"}}}})
    resolved = _resolved_service()
    resolved["services"]["hidden"] = {"image": "alpine"}
    _resolved_as(monkeypatch, resolved)
    with pytest.raises(ComposeSecurityError, match="hidden, which no compose file"):
        _validate(compose, paths)


@pytest.mark.parametrize("compose", [
    {"include": ["inc$$/c.yml"], "services": {"web": {"image": "nginx"}}},
    {"services": {"web": {"image": "nginx", "env_file": "lab$$.env"}}},
    {"services": {"web": {"image": "nginx", "label_file": "lab$$"}}},
    {"services": {"web": {"image": "nginx", "extends": {"file": "b$$/x.yml", "service": "x"}}}},
], ids=["include", "env_file", "label_file", "extends"])
def test_a_file_reference_with_a_double_dollar_is_refused(
        paths: BoxPaths, compose: dict) -> None:
    """Compose turns `$$` into `$`, so the literal path is not the file it reads."""
    path = _project(paths, {"compose.yml": compose, "inc$$/c.yml": {"services": {}},
                            "lab$$.env": "A=1\n", "lab$$": "a=1\n",
                            "b$$/x.yml": {"services": {"x": {"image": "nginx"}}}})
    with pytest.raises(ComposeSecurityError, match="holds a '\\$'"):
        _validate(path, paths)


def test_a_bind_source_with_a_double_dollar_is_refused(paths: BoxPaths) -> None:
    path = _project(paths, {"compose.yml": {"services": {"web": {
        "image": "nginx", "volumes": ["./inc$$/store:/data:ro"]}}}})
    with pytest.raises(ComposeSecurityError, match="has a '\\$' in its volumes"):
        _validate(path, paths)
