# SPDX-License-Identifier: Apache-2.0
"""The release builds, signs and pins the identity service (IdP) image.

scripts/idp-release.py and scripts/build-idp-image.sh run here on synthetic
bundles and a throwaway git repository, with a stand-in for docker: no
Docker, registry, network or private repository.
"""
from __future__ import annotations

import base64
import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "idp-release.py"
ARCNAME = "boxmunge/src/boxmunge/identity/image_pin.json"
DIGEST = "sha256:" + "c" * 64
SOURCE = json.loads((REPO / "src/boxmunge/identity/image_source.json").read_text())


def _run(*args, cwd=REPO, script=SCRIPT):
    return subprocess.run([sys.executable, str(script), *map(str, args)], cwd=cwd,
                          capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("tag,publishes", [
    ("v0.14.0", True), ("v0.14.0-rc.1", True), ("v0.14.3", True), ("v0.15.0", True), ("v1.0.0", True),
    ("v0.13.9", False), ("v0.13.6-rc.2", False), ("v0.9.99", False)])
def test_only_0_14_and_later_publish_the_image(tag, publishes):
    proc = _run("gate", "--tag", tag)
    assert proc.returncode == 0 and proc.stdout == ("true\n" if publishes else "false\n")


@pytest.mark.parametrize("tag", ["0.14.0", "v0.14", "v0.14.0-beta", "v0.14.0-rc.0", "refs/tags/v0.14.0"])
def test_a_non_release_tag_is_refused(tag):
    proc = _run("gate", "--tag", tag)
    assert proc.returncode == 1 and "not a release tag" in proc.stderr


# --- a copy of the tree, so the source and pin files can differ -------------

@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "tree"
    for rel in ("scripts/idp-release.py", "scripts/build-idp-image.sh", "src/boxmunge/__init__.py",
                "src/boxmunge/identity/__init__.py", "src/boxmunge/identity/image_pin.py",
                "src/boxmunge/identity/image_source.json"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / rel, root / rel)
    return root


def test_the_tree_gate_refuses_a_committed_local_build(tree):
    pin = tree / "src/boxmunge/identity/image_pin.json"
    pin.write_text(json.dumps({"digest": DIGEST, "source": SOURCE, "local_build": True}))
    proc = _run("tree", "--tag", "v0.14.0", script=tree / "scripts/idp-release.py")
    assert proc.returncode == 1 and "local_build" in proc.stderr
    pin.write_text(json.dumps({"digest": DIGEST, "source": SOURCE}))
    assert _run("tree", "--tag", "v0.14.0", script=tree / "scripts/idp-release.py").returncode == 0


def test_the_tree_gate_needs_a_valid_source_from_0_14(tree):
    (tree / "src/boxmunge/identity/image_source.json").write_text('{"repo": "x/y", "tag": "t"}')
    script = tree / "scripts/idp-release.py"
    assert _run("tree", "--tag", "v0.13.9", script=script).returncode == 0
    proc = _run("tree", "--tag", "v0.14.0", script=script)
    assert proc.returncode == 1 and "image_source.json" in proc.stderr


# --- labels and platforms of the pushed index --------------------------------

def _cargo(tmp_path, version="0.1.0"):
    path = tmp_path / "Cargo.toml"
    path.write_text(f'[workspace]\nmembers = []\n[workspace.package]\nversion = "{version}"\n')
    return path


def _config(**labels):
    want = {"niobiumm.contract": "2", "tungstenn.build": "release",
            "org.opencontainers.image.version": "0.1.0",
            "org.opencontainers.image.revision": SOURCE["commit"], "org.opencontainers.image.licenses": "Apache-2.0"}
    want.update(labels)
    return {"architecture": "amd64", "os": "linux", "config": {"Labels": {k: v for k, v in want.items() if v}}}


def _labels(tmp_path, doc, version="0.1.0"):
    inspect = tmp_path / "config.json"
    inspect.write_text(json.dumps(doc))
    return _run("labels", "--inspect", inspect, "--cargo", _cargo(tmp_path, version))


def test_a_contract_2_release_build_of_the_pinned_commit_passes(tmp_path):
    proc = _labels(tmp_path, {"linux/amd64": _config(), "linux/arm64": _config(), "unknown/unknown": {}})
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("bad", [
    {"niobiumm.contract": "1"}, {"niobiumm.contract": None}, {"tungstenn.build": "test"},
    {"org.opencontainers.image.revision": "0" * 40}, {"org.opencontainers.image.version": "0.2.0"}])
def test_a_label_mismatch_on_any_platform_signs_nothing(tmp_path, bad):
    proc = _labels(tmp_path, {"linux/amd64": _config(), "linux/arm64": _config(**bad)})
    assert proc.returncode == 1 and "linux/arm64" in proc.stderr and "nothing was signed" in proc.stderr


@pytest.mark.parametrize("doc", [_config(), {"linux/amd64": _config()},
                                 {"linux/amd64": _config(), "linux/arm64": _config(), "linux/s390x": _config()}])
def test_the_index_must_serve_exactly_amd64_and_arm64(tmp_path, doc):
    assert _labels(tmp_path, doc).returncode == 1


def _index(tmp_path, arches, media="application/vnd.oci.image.index.v1+json"):
    raw = tmp_path / "index.json"
    manifests = [{"platform": {"os": "linux", "architecture": a}} for a in arches]
    manifests.append({"platform": {"os": "unknown", "architecture": "unknown"},
                      "annotations": {"vnd.docker.reference.type": "attestation-manifest"}})
    raw.write_text(json.dumps({"mediaType": media, "manifests": manifests}))
    return _run("index", "--raw", raw, "--ref", "ghcr.io/boxmunge/niobiumm@" + DIGEST)


def test_the_anonymous_index_check(tmp_path):
    assert _index(tmp_path, ["amd64", "arm64"]).returncode == 0
    proc = _index(tmp_path, ["amd64"])
    assert proc.returncode == 1 and "linux/arm64" in proc.stderr
    assert _index(tmp_path, ["amd64", "arm64"], "application/vnd.oci.image.manifest.v1+json").returncode == 1


# --- the pin in the bundle and the installer --------------------------------

def _dist(tmp_path, pin=None):
    """A bundle as build-bundle.py makes one, and an installer embedding it."""
    stage = tmp_path / "stage"
    identity = stage / "boxmunge/src/boxmunge/identity"
    identity.mkdir(parents=True)
    (identity / "realms.py").write_text("# realms\n")
    (stage / "boxmunge/install.sh").write_text("#!/bin/sh\n")
    (stage / "boxmunge/install.sh").chmod(0o755)
    if pin is not None:
        (identity / "image_pin.json").write_text(pin)
    dist = tmp_path / "dist"
    dist.mkdir()
    bundle = dist / "boxmunge-0.14.0.tar.gz"
    subprocess.run([sys.executable, str(REPO / "scripts/build-bundle.py"), bundle, stage, "boxmunge"], check=True)
    installer = dist / "boxmunge-install.sh"
    installer.write_bytes(b"#!/usr/bin/env bash\necho header\n__PAYLOAD__\n" + base64.encodebytes(bundle.read_bytes()))
    return bundle, installer


def _members(data: bytes) -> dict[str, tuple[int, bytes | None]]:
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as tar:
        return {m.name: (m.mode, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()}


def _embedded(installer: Path) -> bytes:
    return base64.b64decode(installer.read_bytes().split(b"\n__PAYLOAD__\n")[1])


def test_the_pin_lands_in_the_bundle_and_the_installer(tmp_path):
    bundle, installer = _dist(tmp_path)
    before = _members(bundle.read_bytes())
    proc = _run("pin", "--bundle", bundle, "--installer", installer, "--digest", DIGEST)
    assert proc.returncode == 0, proc.stderr
    data = bundle.read_bytes()
    assert _embedded(installer) == data
    assert installer.read_bytes().startswith(b"#!/usr/bin/env bash\necho header\n__PAYLOAD__\n")
    after = _members(data)
    assert json.loads(after.pop(ARCNAME)[1]) == {"digest": DIGEST, "source": SOURCE}
    assert after == before
    names = [m.name for m in tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))).getmembers()]
    assert names == sorted(names)
    assert _run("check", "--bundle", bundle, "--installer", installer, "--digest", DIGEST).returncode == 0
    other = _run("check", "--bundle", bundle, "--installer", installer, "--digest", "sha256:" + "d" * 64)
    assert other.returncode == 1 and "not the pushed" in other.stderr


def test_pinning_is_deterministic_and_replaces_a_stub(tmp_path):
    stub = json.dumps({"digest": "sha256:" + "e" * 64, "source": SOURCE, "local_build": True})
    bundle, installer = _dist(tmp_path / "a", pin=stub)
    clean, clean_installer = _dist(tmp_path / "b")
    for b, i in ((bundle, installer), (clean, clean_installer)):
        assert _run("pin", "--bundle", b, "--installer", i, "--digest", DIGEST).returncode == 0
    assert bundle.read_bytes() == clean.read_bytes()
    assert installer.read_bytes() == clean_installer.read_bytes()


def test_a_stub_pin_never_ships(tmp_path):
    stub = json.dumps({"digest": DIGEST, "source": SOURCE, "local_build": True})
    bundle, installer = _dist(tmp_path, pin=stub)
    proc = _run("check", "--bundle", bundle, "--installer", installer, "--digest", DIGEST)
    assert proc.returncode == 1 and "rehearsal" in proc.stderr


def test_a_release_without_the_image_ships_no_pin(tmp_path):
    bundle, installer = _dist(tmp_path)
    assert _run("check", "--bundle", bundle, "--installer", installer, "--none").returncode == 0
    pinned, pinned_installer = _dist(tmp_path / "p", pin=json.dumps({"digest": DIGEST, "source": SOURCE}))
    assert _run("check", "--bundle", pinned, "--installer", pinned_installer, "--none").returncode == 1


def test_an_installer_of_another_bundle_is_refused(tmp_path):
    bundle, installer = _dist(tmp_path)
    other, _ = _dist(tmp_path / "other", pin="{}")
    installer.write_bytes(b"#!/bin/sh\n__PAYLOAD__\n" + base64.encodebytes(other.read_bytes()))
    proc = _run("pin", "--bundle", bundle, "--installer", installer, "--digest", DIGEST)
    assert proc.returncode == 1 and "does not embed" in proc.stderr


# --- build-idp-image.sh: the pinned commit, clean, and its tag unmoved -------

def _git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": os.devnull}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


@pytest.fixture
def source(tree, tmp_path):
    repo = tmp_path / "niobiumm"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = []\n[workspace.package]\nversion = "0.3.1"\n')
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "one")
    _git(repo, "tag", "-a", "contract-v9", "-m", "v9")
    commit = _git(repo, "rev-parse", "HEAD")
    (tree / "src/boxmunge/identity/image_source.json").write_text(
        json.dumps({"repo": "owner/niobiumm", "tag": "contract-v9", "commit": commit}))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CALLS"\n')
    docker.chmod(0o755)
    return repo, commit, bin_dir


def _build(tree, tmp_path, bin_dir, *args):
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "CALLS": str(tmp_path / "calls")}
    return subprocess.run(["bash", str(tree / "scripts/build-idp-image.sh"), *map(str, args)],
                          capture_output=True, text=True, timeout=60, env=env)


def test_the_build_pushes_both_platforms_by_digest_only(tree, source, tmp_path):
    repo, commit, bin_dir = source
    proc = _build(tree, tmp_path, bin_dir, repo, "push", "ghcr.io/boxmunge/niobiumm", tmp_path / "m.json")
    assert proc.returncode == 0, proc.stderr
    args = (tmp_path / "calls").read_text().splitlines()
    assert args[:2] == ["buildx", "build"] and args[-1] == str(repo)
    assert args[args.index("--platform") + 1] == "linux/amd64,linux/arm64"
    epoch = _git(repo, "log", "-1", "--format=%ct", commit)
    assert [args[i + 1] for i, a in enumerate(args) if a == "--build-arg"] == [
        f"SOURCE_DATE_EPOCH={epoch}", "NBM_VERSION=0.3.1"]
    assert args[args.index("--label") + 1] == f"org.opencontainers.image.revision={commit}"
    assert args[args.index("--output") + 1] == ("type=image,name=ghcr.io/boxmunge/niobiumm,"
                                                "push-by-digest=true,name-canonical=true,push=true,"
                                                "oci-mediatypes=true,rewrite-timestamp=true")
    assert args[args.index("--metadata-file") + 1] == str(tmp_path / "m.json")
    assert "--tag" not in args and "-t" not in args and "--push" not in args
    # Reproducible: no provenance or SBOM attestation inside the index.
    assert "--provenance=false" in args and "--sbom=false" in args
    assert not any(a.startswith("--attest") for a in args)


def test_the_oci_build_is_the_same_reproducible_build(tree, source, tmp_path):
    """A rehearsal (or anyone reproducing the digest) builds exactly what the release pushes."""
    repo, commit, bin_dir = source
    assert _build(tree, tmp_path, bin_dir, repo, "push", "r", tmp_path / "m.json").returncode == 0
    push = (tmp_path / "calls").read_text().splitlines()
    proc = _build(tree, tmp_path, bin_dir, repo, "oci", tmp_path / "out.tar", tmp_path / "m.json")
    assert proc.returncode == 0, proc.stderr
    oci = (tmp_path / "calls").read_text().splitlines()
    output = oci.index("--output") + 1
    assert oci[output] == f"type=oci,dest={tmp_path / 'out.tar'},oci-mediatypes=true,rewrite-timestamp=true"
    assert oci[:output] + oci[output + 1:] == push[:output] + push[output + 1:]


def test_a_moved_tag_stops_the_build(tree, source, tmp_path):
    repo, _, bin_dir = source
    (repo / "later").write_text("x")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "two")
    _git(repo, "tag", "-f", "-a", "contract-v9", "-m", "moved")
    proc = _build(tree, tmp_path, bin_dir, repo, "verify")
    assert proc.returncode == 1 and "The tag moved" in proc.stderr
    assert not (tmp_path / "calls").exists()


def test_another_commit_or_a_dirty_tree_stops_the_build(tree, source, tmp_path):
    repo, commit, bin_dir = source
    assert _build(tree, tmp_path, bin_dir, repo, "verify").returncode == 0
    (repo / "stray").write_text("x")
    proc = _build(tree, tmp_path, bin_dir, repo, "verify")
    assert proc.returncode == 1 and "uncommitted" in proc.stderr
    (repo / "stray").unlink()
    (repo / "later").write_text("x")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "two")
    proc = _build(tree, tmp_path, bin_dir, repo, "verify")
    assert proc.returncode == 1 and f"not the pinned {commit}" in proc.stderr
