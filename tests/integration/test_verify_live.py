"""Integration (network): the box's cosign verifies a real keyless-signed image.

Resolves the current digest of gcr.io/distroless/static-debian13 with
`docker buildx imagetools inspect` (no pull) and verifies it with the
identity distroless documents (issuer https://accounts.google.com, subject
keyless@distroless.iam.gserviceaccount.com), through verify_image and the
real /usr/local/bin/cosign, with SIGSTORE_NO_CACHE and a fresh HOME per
verify, as on the box (no TUF root on disk).
The same digest with another subject or issuer must fail.
CI installs the pinned cosign (bootstrap/cosign.sh) before this tier runs.
"""
from __future__ import annotations

import pytest

from boxmunge.supply_chain.verify import Identity, VerifyError, verify_image
from tests.integration.conftest import skip_no_docker
from tests.integration.sigstore_cases import DISTROLESS, REPOSITORY
from tests.integration.sigstore_cases import current_digest as _current_digest

pytestmark = [pytest.mark.integration, skip_no_docker]


@pytest.fixture(scope="module")
def current_digest() -> str:
    return _current_digest()


def test_distroless_verifies_with_documented_identity(current_digest):
    verify_image(REPOSITORY, current_digest, DISTROLESS, docker_config=None)


def test_distroless_with_another_subject_fails(current_digest):
    other = Identity(issuer=DISTROLESS.issuer,
                     subject_regexp=r"^someone@example\.com$",
                     match_prefix=DISTROLESS.match_prefix)
    with pytest.raises(VerifyError, match="no matching signatures"):
        verify_image(REPOSITORY, current_digest, other, docker_config=None)


def test_distroless_with_another_issuer_fails(current_digest):
    other = Identity(issuer="https://token.actions.githubusercontent.com",
                     subject_regexp=DISTROLESS.subject_regexp,
                     match_prefix=DISTROLESS.match_prefix)
    with pytest.raises(VerifyError, match="no matching signatures"):
        verify_image(REPOSITORY, current_digest, other, docker_config=None)
