# SPDX-License-Identifier: Apache-2.0
"""A build service's base runs at the approved digest, not wherever its tag moved.

The overlay gives each build service `build.additional_contexts` with one
entry per `FROM` base: keyed by the ref the Dockerfile names, valued
`docker-image://<repository>@<approved digest>`. BuildKit then builds on that
digest even with `--pull` and even after the tag moved, so the release runs
exactly the base the box approved. This proves it on real Docker and Compose
for each way a Dockerfile spells a base: a registry with a port, with
`:latest` and with another tag, a short Docker Hub ref and its long form.

The key is the ref's familiar form (refs.context_name): Compose passes keys
through as written and BuildKit looks a FROM up by that form, so a key that
spells out Docker Hub's host, or ends in `:latest`, would be ignored.
"""
from __future__ import annotations

import json
import subprocess
import uuid
from pathlib import Path

import pytest
import yaml

from boxmunge.compose import (
    generate_compose_override, generate_staging_compose_override, load_user_compose,
)
from boxmunge.supply_chain.refs import context_name
from boxmunge.supply_chain.registry_probe import probe_digest
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

_ALPINE = "alpine:3.20"      # also used by the other integration tests


def _docker(*args: str, cwd: Path | None = None) -> str:
    out = subprocess.run(["docker", *args], cwd=cwd, capture_output=True, text=True,
                         timeout=300, check=False)
    if out.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)} failed:\n{out.stderr}")
    return out.stdout.strip()


def _push_base(tmp_path: Path, ref: str, version: str) -> str:
    """Push a base whose /base-version says `version` as `ref`; returns the
    digest the registry serves for it."""
    d = tmp_path / f"base-{version}"
    d.mkdir()
    (d / "Dockerfile").write_text(f"FROM {_ALPINE}\nRUN echo {version} > /base-version\n")
    _docker("build", "-q", "-t", ref, str(d))
    _docker("push", "-q", ref)
    return probe_digest(ref)


def _project(root: Path, from_ref: str, contexts: dict[str, str] | None) -> str:
    """A compose project with one build service on `from_ref`; returns its
    built image's name."""
    name = f"bmctx{uuid.uuid4().hex[:10]}"
    (root / "web").mkdir(parents=True)
    (root / "web" / "Dockerfile").write_text(
        f"FROM {from_ref}\nRUN cat /base-version > /seen\n")
    image = f"boxmunge.invalid/{name}/web"
    build: dict = {"context": "./web"}
    if contexts is not None:
        build["additional_contexts"] = contexts
    (root / "compose.yml").write_text(yaml.safe_dump(
        {"name": name, "services": {"web": {"build": build, "image": image}}}))
    return image


def _build(root: Path) -> None:
    _docker("compose", "-f", "compose.yml", "build", "--pull", cwd=root)


def _read(image: str, path: str) -> str:
    return _docker("run", "--rm", image, "cat", path)


def _layers(ref: str) -> list[str]:
    return json.loads(_docker("image", "inspect", "-f", "{{json .RootFS.Layers}}", ref))


@pytest.mark.parametrize("spelling", ["registry-latest", "registry-tag", "hub-short", "hub-long"])
def test_named_context_pins_the_base_through_pull_and_a_moved_tag(
        registry, tmp_path, spelling) -> None:
    repository = f"{registry}/boxmunge-ctx/base{uuid.uuid4().hex[:8]}"
    tag = "v9" if spelling == "registry-tag" else "latest"
    ref = f"{repository}:{tag}"
    approved = _push_base(tmp_path, ref, "v1")
    _push_base(tmp_path, ref, "v2")           # the tag has moved before the first build
    # A Hub spelling stands in for a base the test cannot push to Docker Hub:
    # the context replaces it with the registry's approved image all the same.
    from_ref = {"hub-short": _ALPINE, "hub-long": f"docker.io/library/{_ALPINE}"
                }.get(spelling, ref)
    pinned = _project(tmp_path / "pinned", from_ref,
                      {context_name(from_ref): f"docker-image://{repository}@{approved}"})
    control = _project(tmp_path / "control", ref, None)
    try:
        _build(tmp_path / "pinned")
        assert _read(pinned, "/seen") == "v1"

        _push_base(tmp_path, ref, "v3")       # moved again between the two builds
        _build(tmp_path / "pinned")
        assert _read(pinned, "/seen") == "v1", "the moved tag replaced the pinned base"

        _docker("pull", "-q", f"{repository}@{approved}")
        base_layers = _layers(f"{repository}@{approved}")
        built_layers = _layers(pinned)
        assert built_layers[:len(base_layers)] == base_layers, \
            "the built image's base layers are not the pinned digest's"

        # Without the named context the same build follows the tag: the
        # assertions above would catch a context Compose ignored.
        _build(tmp_path / "control")
        assert _read(control, "/seen") == "v3"
    finally:
        subprocess.run(["docker", "image", "rm", "-f", pinned, control, ref,
                        f"{repository}@{approved}"], capture_output=True)


def _config(root: Path, *files: str) -> dict:
    args = [a for f in files for a in ("-f", f)]
    return yaml.safe_load(_docker("compose", "-p", root.name, *args, "config", cwd=root))


def test_the_generated_overlay_runs_the_approved_digest_and_base(registry, tmp_path) -> None:
    """The real overlay, merged onto a short-form `build: ./web` by Compose:
    the registry service runs repository@digest, the build runs on the
    approved base after its tag moved, and staging's overlay does the same."""
    repository = f"{registry}/boxmunge-ctx/ovl{uuid.uuid4().hex[:8]}"
    ref = f"{repository}:latest"
    approved = _push_base(tmp_path, ref, "v1")
    _push_base(tmp_path, ref, "v2")
    name = f"bmovl{uuid.uuid4().hex[:10]}"
    root = tmp_path / name
    (root / "web").mkdir(parents=True)
    (root / "web" / "Dockerfile").write_text(f"FROM {ref}\nRUN cat /base-version > /seen\n")
    (root / "compose.yml").write_text(yaml.safe_dump(
        {"services": {"web": {"build": "./web"}, "db": {"image": ref}}}))
    manifest = {"project": name, "services": {}}
    user_compose = load_user_compose(root / "compose.yml", name)
    pinned = f"{repository}@{approved}"
    approvals = {"digests": {"db": pinned}, "bases": {"web": {ref: pinned}}}
    (root / "compose.boxmunge.yml").write_text(generate_compose_override(
        manifest, user_compose=user_compose, users={}, **approvals))
    (root / "compose.boxmunge-staging.yml").write_text(generate_staging_compose_override(
        manifest, user_compose=user_compose, users={}, **approvals))
    contexts = {context_name(ref): f"docker-image://{pinned}"}
    for overlay in ("compose.boxmunge.yml", "compose.boxmunge-staging.yml"):
        merged = _config(root, "compose.yml", overlay)["services"]
        assert merged["db"]["image"] == pinned, overlay
        assert merged["web"]["build"]["additional_contexts"] == contexts, overlay
        assert merged["web"]["build"]["context"] == str(root / "web"), overlay
    built = _config(root, "compose.yml", "compose.boxmunge.yml")["services"]["web"]["image"]
    try:
        _docker("compose", "-p", name, "-f", "compose.yml", "-f", "compose.boxmunge.yml",
                "build", "--pull", "web", cwd=root)
        assert _read(built, "/seen") == "v1"
        _docker("pull", "-q", pinned)
        base_layers = _layers(pinned)
        assert _layers(built)[:len(base_layers)] == base_layers
    finally:
        subprocess.run(["docker", "image", "rm", "-f", built, ref, pinned], capture_output=True)


def test_the_release_builds_on_the_base_it_resolved_after_the_tag_moved(
        registry, tmp_path) -> None:
    """A deploy's build path (deploy_images.build_and_pull): the base is
    resolved before the build, and the tag moving in between (pushed while
    the overlay is rendered) does not reach the build. What is recorded is
    what the image was built on."""
    from boxmunge.supply_chain.ledger import Ledger
    from tests.integration.test_build_pull import OVERLAY, _project, render_into

    repository = f"{registry}/boxmunge-ctx/rel{uuid.uuid4().hex[:8]}"
    ref = f"{repository}:latest"
    resolved = _push_base(tmp_path, ref, "v1")
    target, services = _project(tmp_path / "app", {"web": ref})
    overlay = render_into(target.compose.cwd / OVERLAY)

    def render(digests) -> None:
        overlay(digests)
        _push_base(tmp_path, ref, "v2")      # the tag moves before the build runs
    from boxmunge.commands import deploy_images
    image = services["web"]["image"]
    try:
        _decided, digests = deploy_images.build_and_pull(
            target, services, pull=True, ledger=Ledger(target.project, {}, {}),
            rerun="(rerun)", render=render)
        assert digests.bases == {"web": {ref: (repository, resolved)}}
        assert digests.unresolved_bases == ()
        assert _read(image, "/seen") == "v1"
        _docker("pull", "-q", f"{repository}@{resolved}")
        base_layers = _layers(f"{repository}@{resolved}")
        assert _layers(image)[:len(base_layers)] == base_layers
    finally:
        subprocess.run(["docker", "image", "rm", "-f", image, ref,
                        f"{repository}@{resolved}"], capture_output=True)
