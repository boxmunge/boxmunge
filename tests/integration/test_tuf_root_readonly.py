"""Integration spike (network): can the deploy user verify with a TUF root
it cannot write?

The proposed design keeps the box's sigstore TUF root root-owned and
read-only to the deploy user who runs verification. These tests record what
the box's pinned cosign actually does, so Task 20 builds on observed
behaviour, and so a cosign bump that changes it fails here first:

- A freshly initialised root made read-only is REFUSED: cosign opens its
  local TUF store for writing on every verify (v2.4.1: the leveldb LOCK
  file in tuf.db), whatever the metadata's age.
- A missing root fails closed, but only because verify_image checks for the
  directory; cosign itself would create and populate it.
- An existing empty root is silently initialised by cosign from the root
  embedded in its binary, so "the directory exists" does not prove the
  installer initialised it.
- A private, writable copy of the read-only root verifies.
- With SIGSTORE_NO_CACHE=true cosign verifies with the read-only root, and
  in fact without reading it at all: the trust anchor is the root embedded
  in the (hash-pinned) cosign binary, refreshed from the TUF CDN each time.
- With SIGSTORE_NO_CACHE=true and the TUF CDN unreachable, cosign fails
  closed, before it asks the registry anything. Task 20's ruling (verify
  with SIGSTORE_NO_CACHE=true, no TUF root on disk) rests on this one.
"""
from __future__ import annotations

import re
import shutil
import stat
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from boxmunge.supply_chain.verify import COSIGN, VerifyError, verify_image
from tests.integration.conftest import REQUIRE_INTEGRATION, skip_no_docker
from tests.integration.sigstore_cases import (
    CHILD_PATH, DISTROLESS, REPOSITORY, initialise_tuf_root, require_cosign,
)
from tests.integration.sigstore_cases import current_digest as _current_digest

pytestmark = [pytest.mark.integration, skip_no_docker]


@pytest.fixture(scope="module")
def current_digest() -> str:
    return _current_digest()


def _make_read_only(root: Path) -> None:
    for path in (root, *root.rglob("*")):
        mode = path.lstat().st_mode
        path.chmod(stat.S_IMODE(mode) & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _make_writable(root: Path) -> None:
    for path in (root, *root.rglob("*")):
        path.chmod(stat.S_IMODE(path.lstat().st_mode) | stat.S_IWUSR)


@pytest.fixture
def read_only_root(tmp_path) -> Iterator[Path]:
    """A freshly initialised TUF root this process cannot write."""
    root = initialise_tuf_root(tmp_path / "tuf")
    before = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
    _make_read_only(root)
    try:
        (root / "probe").touch()
    except PermissionError:
        pass
    else:
        _make_writable(root)
        reason = "running as root: a read-only mode bit does not stop this process writing"
        if REQUIRE_INTEGRATION:
            pytest.fail(reason)
        pytest.skip(reason)
    yield root
    after = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
    _make_writable(root)
    assert after == before, "cosign changed a read-only TUF root"


def test_fresh_read_only_root_is_refused(current_digest, read_only_root):
    with pytest.raises(VerifyError, match="permission denied") as caught:
        verify_image(REPOSITORY, current_digest, DISTROLESS,
                     tuf_root=read_only_root, docker_config=None)
    print(f"read-only TUF root: {caught.value}")


def test_missing_root_fails_closed(current_digest, tmp_path):
    missing = tmp_path / "no-such-tuf-root"
    with pytest.raises(VerifyError, match="not an existing absolute directory"):
        verify_image(REPOSITORY, current_digest, DISTROLESS, tuf_root=missing,
                     docker_config=None)
    assert not missing.exists()


def test_empty_root_is_silently_initialised_by_cosign(current_digest, tmp_path):
    empty = tmp_path / "empty-tuf-root"
    empty.mkdir()
    verify_image(REPOSITORY, current_digest, DISTROLESS, tuf_root=empty, docker_config=None)
    assert any(empty.iterdir()), "cosign verified without populating an empty TUF root"


def test_private_copy_of_a_read_only_root_verifies(current_digest, read_only_root, tmp_path):
    copy = tmp_path / "private-copy"
    shutil.copytree(read_only_root, copy)
    _make_writable(copy)
    copy.chmod(0o700)
    verify_image(REPOSITORY, current_digest, DISTROLESS, tuf_root=copy, docker_config=None)


@pytest.mark.parametrize("which", ["read-only root", "missing root"])
def test_no_cache_verifies_without_reading_the_root(current_digest, read_only_root,
                                                    tmp_path, which):
    root = read_only_root if which == "read-only root" else tmp_path / "absent"
    env = {"PATH": CHILD_PATH, "TUF_ROOT": str(root), "HOME": str(root),
           "SIGSTORE_NO_CACHE": "true"}
    result = subprocess.run(
        [COSIGN, "verify", "--certificate-oidc-issuer", DISTROLESS.issuer,
         "--certificate-identity-regexp", DISTROLESS.subject_regexp,
         f"{REPOSITORY}@{current_digest}"],
        capture_output=True, text=True, timeout=120, check=False, env=env)
    assert result.returncode == 0, result.stderr
    if which == "missing root":
        assert not root.exists()
    print(f"SIGSTORE_NO_CACHE with {which}: exit 0; stderr: {result.stderr.strip()[:400]}")



def test_no_cache_fails_closed_when_tuf_is_unreachable(tmp_path):
    """No live CDN or registry needed: every request goes to a dead proxy,
    so cosign cannot fetch the TUF root chain and must refuse."""
    require_cosign()
    home = tmp_path / "home"
    home.mkdir()
    dead = "http://127.0.0.1:9"
    env = {"PATH": CHILD_PATH, "TUF_ROOT": str(home), "HOME": str(home),
           "SIGSTORE_NO_CACHE": "true",
           "HTTPS_PROXY": dead, "https_proxy": dead, "HTTP_PROXY": dead, "http_proxy": dead}
    result = subprocess.run(
        [COSIGN, "verify", "--certificate-oidc-issuer", DISTROLESS.issuer,
         "--certificate-identity-regexp", DISTROLESS.subject_regexp,
         f"{REPOSITORY}@sha256:{'a' * 64}"],
        capture_output=True, text=True, timeout=120, check=False, env=env)
    assert result.returncode != 0, result.stdout
    assert re.search(r"tuf.*root\.json", result.stderr, re.IGNORECASE), result.stderr
    assert not any(home.iterdir()), "cosign wrote TUF state despite SIGSTORE_NO_CACHE"
