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

from pathlib import Path

import pytest

from boxmunge.supply_chain.verify import Identity, VerifyError, verify_image
from tests.integration.conftest import skip_no_docker
from tests.integration.sigstore_cases import (
    DISTROLESS, REPOSITORY, initialise_tuf_root,
)
from tests.integration.sigstore_cases import current_digest as _current_digest

pytestmark = [pytest.mark.integration, skip_no_docker]


@pytest.fixture(scope="module")
def current_digest() -> str:
    return _current_digest()


@pytest.fixture(scope="module")
def tuf_root(tmp_path_factory) -> Path:
    return initialise_tuf_root(tmp_path_factory.mktemp("tuf"))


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
