# SPDX-License-Identifier: Apache-2.0
"""Prove that staging and production share no Docker resource.

Both environments run on one daemon beside one project directory. Staging
is safe only if nothing either one names reaches the other: no volume,
network, network alias, container name or built image tag, and no bind
mount source (equal, or one inside the other). Every model is resolved by
`docker compose config` from the files the environment really runs with:
production from its project dir and overlay; staging from the slot
(staged_release.staging_target); and, before a stage or a production
install, production as it would run with the candidate. Any overlap
refuses the stage, or the install, before anything changes.

The shared ``boxmunge-proxy`` network itself is deliberately common to
every project; the explicit aliases on it are not.
"""
from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from boxmunge.fileutil import atomic_write_text
from boxmunge.compose import generate_compose_override, load_user_compose, production_env_files
from boxmunge.compose_build import is_local_ref
from boxmunge.compose_mounts import BindEntry, bind_entries, path_within, project_rel
from boxmunge.compose_resolve import ComposeResolveError, resolve_deployed_config
from boxmunge.docker import staging_compose_project
from boxmunge.project_yaml import load_project_yaml
from boxmunge.staged_release import ComposeTarget, has_slot, staging_target
from boxmunge.state import read_state

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


class StagingIsolationError(ValueError):
    """Staging would share a resource with production."""


@dataclass(frozen=True)
class Identities:
    volumes: set[str] = field(default_factory=set)
    networks: set[str] = field(default_factory=set)
    aliases: set[str] = field(default_factory=set)       # "<network>/<alias>"
    containers: set[str] = field(default_factory=set)
    images: set[str] = field(default_factory=set)        # every image a service runs
    built: set[str] = field(default_factory=set)         # the tags `build` writes
    binds: dict[str, str] = field(default_factory=dict)  # host path -> what mounts it


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _replicas(svc: dict[str, Any]) -> int:
    count = _mapping(svc.get("deploy")).get("replicas", svc.get("scale", 1))
    return max(1, count) if isinstance(count, int) else 1


def _file_use(bind: BindEntry) -> str:
    return f"{bind.section[:-1]} {bind.name}"


def identities(model: dict[str, Any], project: str, project_dir: Path) -> Identities:
    """Every resource name and host path a resolved compose model claims."""
    ids = Identities()
    networks = _mapping(model.get("networks"))
    for key, decl in _mapping(model.get("volumes")).items():
        ids.volumes.add(_mapping(decl).get("name") or f"{project}_{key}")
    for key, decl in networks.items():
        if not _mapping(decl).get("external"):
            ids.networks.add(_mapping(decl).get("name") or f"{project}_{key}")
    for name, svc in _mapping(model.get("services")).items():
        if not isinstance(svc, dict):
            continue
        explicit = svc.get("container_name")
        ids.containers.update([explicit] if explicit else
                              [f"{project}-{name}-{i}" for i in range(1, _replicas(svc) + 1)])
        image = svc.get("image") or f"{project}-{name}"
        ids.images.add(image)
        if svc.get("build") is not None:
            ids.built.add(image)
        for net, cfg in _mapping(svc.get("networks")).items():
            decl = _mapping(networks.get(net))
            if decl.get("external"):
                net_name = decl.get("name") or net
                ids.aliases.update(f"{net_name}/{a}" for a in _mapping(cfg).get("aliases") or [])
    for bind in bind_entries(model, project_dir):
        use = f"{bind.name}:{bind.target}" if bind.section == "services" else _file_use(bind)
        for path in (bind.path, os.path.realpath(bind.path)):
            ids.binds[path] = use
    return ids


def overlaps(prod: Identities, staging: Identities) -> list[str]:
    """Each resource both environments would use, described."""
    found = [f"{kind} {name}" for kind, a, b in (
        ("volume", prod.volumes, staging.volumes),
        ("network", prod.networks, staging.networks),
        ("network alias", prod.aliases, staging.aliases),
        ("container name", prod.containers, staging.containers),
    ) for name in sorted(a & b)]
    # A build replaces the tag it writes, whoever else runs that image.
    found += [f"image {name} (staging builds it; production runs it)"
              for name in sorted(staging.built & prod.images)]
    found += [f"image {name} (production builds it; staging would run it)"
              for name in sorted(prod.built & staging.images - staging.built)]
    seen: set[tuple[str, str]] = set()
    for p_path, p_use in sorted(prod.binds.items()):
        for s_path, s_use in sorted(staging.binds.items()):
            if (path_within(p_path, s_path) or path_within(s_path, p_path)) \
                    and (p_use, s_use) not in seen:
                seen.add((p_use, s_use))
                found.append(f"bind mount {s_path} (production {p_use} mounts "
                             f"{p_path}; staging {s_use})")
    return found


def whole_project_mounts(ids: Identities, project_dir: Path, environment: str) -> list[str]:
    whole = {os.path.normpath(project_dir), os.path.realpath(project_dir)}
    return [f"{environment} {use} mounts the whole project directory ({path}), which "
            f"staging and production cannot each have a copy of. Mount the "
            f"subdirectories the service needs instead."
            for path, use in sorted(ids.binds.items()) if path in whole]


def _build_inputs(build: Any) -> Iterator[tuple[str, str]]:
    """(what, host path) of each local input of a resolved build: Compose has
    made the context and additional contexts absolute; a relative dockerfile
    is resolved against the context."""
    if not isinstance(build, dict):
        return
    context = build.get("context")
    local = isinstance(context, str) and is_local_ref(context)
    if local:
        yield "context", context
    dockerfile = build.get("dockerfile")
    if isinstance(dockerfile, str) and (os.path.isabs(dockerfile) or local):
        yield "dockerfile", os.path.join(context if local else "", dockerfile)
    contexts = build.get("additional_contexts")
    if isinstance(contexts, list):
        contexts = dict(str(e).partition("=")[::2] for e in contexts)
    for name, ref in _mapping(contexts).items():
        if isinstance(ref, str) and is_local_ref(ref, additional=True):
            yield f"additional_contexts.{name}", ref


def _build_problems(name: str, build: Any, project_dir: Path, roots: set[str]) -> list[str]:
    """Staging builds only from the staged release: a build input elsewhere
    in the project dir (named by interpolation, say, which the base rewrite
    cannot see) would build production's files, or its data."""
    problems = []
    for what, ref in _build_inputs(build):
        path = os.path.normpath(ref)
        forms = dict.fromkeys((path, os.path.realpath(path)))
        if any(project_rel(form, project_dir, literal=True) is not None
               and not any(path_within(form, r) for r in roots)
               for form in forms):
            problems.append(f"staging service {name} build {what} reads {path}, which is "
                            f"production's; build from the staged release (a path "
                            f"relative to the release)")
    return problems


def _copy_top(path: str, project_dir: Path) -> str | None:
    """The top-level ``-staging`` entry a staging source lies in, if any."""
    rel = project_rel(path, project_dir)
    top = rel.split(os.sep, 1)[0] if rel not in (None, ".") else None
    return top if top is not None and top.endswith("-staging") else None


def staging_copy_tops(model: dict[str, Any], project_dir: Path, release: Path) -> set[str]:
    """The top-level ``-staging`` entries a staging model mounts."""
    tops = (_copy_top(bind.path, project_dir) for bind in bind_entries(model, release))
    return {t for t in tops if t is not None}


def separation_problems(model: dict[str, Any], project_dir: Path, release: Path,
                        foreign: set[str]) -> list[str]:
    """I3: staging mounts nothing of production's except staging's own
    -staging copies (read-write; ``foreign`` names the -staging entries that
    are not staging's, staging_copies) and the slot's release (read-only),
    and builds only from the slot's release."""
    roots = {os.path.normpath(release), os.path.realpath(release)}

    def check(bind: BindEntry) -> list[str]:
        path = bind.path
        what = f"service {bind.name}" if bind.section == "services" else _file_use(bind)
        if any(path_within(path, r) for r in roots):
            return [f"staging {what} mounts the staged release ({path}) read-write; "
                    f"mount release code read-only"] if bind.read_write else []
        if project_rel(path, project_dir) is None:
            return []
        top = _copy_top(path, project_dir)
        if top is None:
            return [f"staging {what} mounts {path}, which is production's"]
        if top in foreign:
            return [f"staging {what} mounts {path}, but {project_dir / top} is not staging's "
                    f"copy: staging did not create it, and production's release (or an "
                    f"operator) put it there, so staging must not write it. Rename it in "
                    f"production's release (the -staging suffix is reserved for staging's "
                    f"copies), or move it aside if nothing needs it, then stage again"]
        return []

    problems: list[str] = []
    for bind in bind_entries(model, release):
        problems += check(bind)
    for name, svc in _mapping(model.get("services")).items():
        if isinstance(svc, dict):
            problems += _build_problems(name, svc.get("build"), project_dir, roots)
    return problems


@contextmanager
def resolving() -> Iterator[None]:
    """A model that cannot be resolved cannot be proved apart: refuse."""
    try:
        yield
    except ComposeResolveError as e:
        raise StagingIsolationError(f"cannot resolve the environments to compare: {e}") from e


def never_deployed(paths: BoxPaths, project: str) -> bool:
    """No deploy of ``project`` was ever recorded (a git project that
    add-git-project registered, or whose first deploy failed)."""
    return "current_ref" not in read_state(paths.project_deploy_state(project))


def never_deployed_refusal(project: str) -> str:
    """Why a stage of a never-deployed project with a production manifest
    (a git project) is refused, and what to run instead."""
    return (f"'{project}' has never been deployed to production, so there is no "
            f"production for staging to be checked against, nor data for "
            f"staging.copy_data to copy. Deploy its first release straight to "
            f"production with 'prod-deploy {project}' (a bundle project's after its "
            f"upload), then stage the releases after it.")


def production_model(paths: BoxPaths, project: str) -> dict[str, Any] | None:
    """The model production runs with, from its project dir; None when it
    was never deployed."""
    project_dir = paths.project_dir(project)
    if not (project_dir / "manifest.yml").exists():
        return None
    overlay = paths.project_compose_override(project)
    if not overlay.exists():
        if never_deployed(paths, project):
            raise StagingIsolationError(never_deployed_refusal(project))
        raise StagingIsolationError(
            f"production of '{project}' has no {overlay.name}, so what it runs cannot be "
            f"checked against staging. Redeploy production first.")
    return resolve_deployed_config(project_dir, ["compose.yml", overlay.name], project,
                                   all_profiles=True)


def staging_model(target: ComposeTarget) -> dict[str, Any]:
    return resolve_deployed_config(target.cwd, target.files, target.project_name,
                                   all_profiles=True, project_directory=target.project_directory,
                                   env_file=target.env_file)


def _without_read_files(compose: Path, dest: Path) -> Path:
    """``compose`` without its services' env and label files. They are
    release code the project dir lacks until the install, which Compose
    2.35 refuses to resolve even with --no-env-resolution, and they name no
    resource the comparison looks at. Every relative path in it resolves
    against --project-directory, wherever the copy lies."""
    doc = load_project_yaml(compose, compose.parent)
    for svc in _mapping(_mapping(doc).get("services")).values():
        if isinstance(svc, dict):
            svc.pop("env_file", None)
            svc.pop("label_file", None)
    # A new name, never written through a link there (the check's scratch
    # can be in a directory deploy writes: staging_prepare's workspace).
    atomic_write_text(dest, yaml.safe_dump(doc, default_flow_style=False, sort_keys=False),
                      refuse_link=True)
    return dest


def _refuse_other_files(compose: Path) -> None:
    """The candidate is resolved with production's project dir as its
    --project-directory, so an include: or extends: file: would be read
    from production's current files, not the candidate's: the proof would
    compare the wrong model. Refused rather than proved wrongly."""
    doc = _mapping(load_project_yaml(compose, compose.parent))
    services = _mapping(doc.get("services")).values()
    if "include" in doc or any(isinstance(svc, dict) and isinstance(svc.get("extends"), dict)
                               and "file" in svc["extends"] for svc in services):
        raise StagingIsolationError(
            "a release whose compose.yml uses include: or extends: file: cannot be "
            "checked against staging while a release is staged. Unstage first, or "
            "remove include/extends (move those services into compose.yml)")


def candidate_model(paths: BoxPaths, project: str, tree: Path, manifest: dict[str, Any],
                    scratch: Path, *, user_compose: dict[str, Any] | None = None,
                    ) -> dict[str, Any]:
    """What production would run once ``tree`` is installed in the project
    dir: its compose.yml and the overlay it would get, resolved there.
    ``user_compose`` is the tree's compose.yml as load_user_compose
    resolves it, where the caller has just resolved it."""
    _refuse_other_files(tree / "compose.yml")
    if user_compose is None:
        user_compose = load_user_compose(tree / "compose.yml", project)
    overlay = scratch / "compose.boxmunge.candidate.yml"
    atomic_write_text(overlay, generate_compose_override(
        manifest, env_files=production_env_files(paths, project) or None,
        user_compose=user_compose), refuse_link=True)
    compose = _without_read_files(tree / "compose.yml", scratch / "compose.candidate.yml")
    env = tree / ".env"
    project_dir = paths.project_dir(project)
    return resolve_deployed_config(
        project_dir, [str(compose), str(overlay)], project, all_profiles=True,
        project_directory=project_dir, env_file=env if env.is_file() else Path(os.devnull))


def check_isolation(paths: BoxPaths, project: str, staging: dict[str, Any],
                    productions: list[tuple[str, dict[str, Any]]]) -> None:
    """Refuse a staging model that shares anything with any of the labelled
    production models. Raises StagingIsolationError naming each problem."""
    project_dir = paths.project_dir(project)
    staging_ids = identities(staging, staging_compose_project(project), project_dir)
    problems = whole_project_mounts(staging_ids, project_dir, "staging")
    for label, model in productions:
        prod_ids = identities(model, project, project_dir)
        problems += whole_project_mounts(prod_ids, project_dir, label)
        shared = overlaps(prod_ids, staging_ids)
        if shared:
            problems.append(f"staging would share these with {label}:\n    - "
                            + "\n    - ".join(shared))
    if problems:
        raise StagingIsolationError(
            "staging cannot be kept apart from production:\n  - " + "\n  - ".join(problems))


def check_install_isolation(paths: BoxPaths, project: str, tree: Path,
                            manifest: dict[str, Any]) -> None:
    """D8: a production install while a release is staged must share nothing
    with the slot's staging. Raises StagingIsolationError. The scratch is
    root-private, in this user's tmp, never in the deploy-writable .releases/."""
    if not has_slot(paths, project):
        return
    with resolving():
        # Root-private scratch (0700, in this user's tmp): deploy can neither
        # swap it for its own directory nor change the overlay compose reads.
        with tempfile.TemporaryDirectory(prefix="boxmunge-isolation-") as scratch:
            candidate = candidate_model(paths, project, tree, manifest, Path(scratch))
        staging = staging_model(staging_target(paths, project))
    check_isolation(paths, project, staging, [("production after this install", candidate)])
