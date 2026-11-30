"""Integration (network): the box's cosign verifies a real keyless-signed image.

Resolves the current digest of gcr.io/distroless/static-debian13 with
`docker buildx imagetools inspect` (no pull) and verifies it with the
identity distroless documents (issuer https://accounts.google.com, subject
keyless@distroless.iam.gserviceaccount.com), through verify_image and the
real /usr/local/bin/cosign, with a TUF root this module initialises in a
temporary directory (`cosign initialize`), as the installer does for the box.
The same digest with another subject or issuer must fail.
CI installs the pinned cosign (bootstrap/cosign.sh) before this tier runs.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from boxmunge.supply_chain.verify import COSIGN, Identity, VerifyError, verify_image
from tests.integration.conftest import REQUIRE_INTEGRATION, skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPOSITORY = "gcr.io/distroless/static-debian13"
DISTROLESS = Identity(
    issuer="https://accounts.google.com",
    subject_regexp=r"^keyless@distroless\.iam\.gserviceaccount\.com$",
    match_prefix="gcr.io/distroless/",
)


@pytest.fixture(scope="module")
def current_digest() -> str:
    if not os.access(COSIGN, os.X_OK):
        if REQUIRE_INTEGRATION:
            pytest.fail(f"BOXMUNGE_REQUIRE_INTEGRATION=1 but {COSIGN} is not installed")
        pytest.skip(f"{COSIGN} is not installed (CI installs it via bootstrap/cosign.sh)")
    result = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", REPOSITORY,
         "--format", "{{json .Manifest}}"],
        capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr
    digest = json.loads(result.stdout)["digest"]
    assert digest.startswith("sha256:"), digest
    return digest


@pytest.fixture(scope="module")
def tuf_root(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("tuf")
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "TUF_ROOT": str(root), "HOME": str(root)}
    result = subprocess.run([COSIGN, "initialize"], capture_output=True, text=True,
                            timeout=120, check=False, env=env)
    assert result.returncode == 0, result.stderr
    return root


def test_distroless_verifies_with_documented_identity(current_digest, tuf_root):
    verify_image(REPOSITORY, current_digest, DISTROLESS, tuf_root=tuf_root, docker_config=None)


def test_distroless_with_another_subject_fails(current_digest, tuf_root):
    other = Identity(issuer=DISTROLESS.issuer,
                     subject_regexp=r"^someone@example\.com$",
                     match_prefix=DISTROLESS.match_prefix)
    with pytest.raises(VerifyError, match="no matching signatures"):
        verify_image(REPOSITORY, current_digest, other, tuf_root=tuf_root, docker_config=None)


def test_distroless_with_another_issuer_fails(current_digest, tuf_root):
    other = Identity(issuer="https://token.actions.githubusercontent.com",
                     subject_regexp=DISTROLESS.subject_regexp,
                     match_prefix=DISTROLESS.match_prefix)
    with pytest.raises(VerifyError, match="no matching signatures"):
        verify_image(REPOSITORY, current_digest, other, tuf_root=tuf_root, docker_config=None)
