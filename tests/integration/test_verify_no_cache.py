"""Integration (network): cosign verifies with SIGSTORE_NO_CACHE, keeping no
TUF state, and fails closed, naming the TUF host, when the sigstore TUF
repository cannot be reached.

verify_image runs cosign with SIGSTORE_NO_CACHE=true and a fresh, empty
HOME per verify (supply_chain/verify.py). The Task 19 spike found that a
read-only TUF root cannot work (cosign v2.4.1 opens its local store for
writing on every verify) and that with SIGSTORE_NO_CACHE cosign reads no
TUF root at all: its anchor is the root embedded in the hash-pinned binary,
refreshed from tuf-repo-cdn.sigstore.dev each time. These tests keep the
two cases that design rests on, so a cosign bump that changes them fails
here first.
"""
from __future__ import annotations

import re
import subprocess

import pytest

from boxmunge.supply_chain.verify import COSIGN, TUF_HOST, VerifyError, verify_image
from tests.integration.conftest import skip_no_docker
from tests.integration.sigstore_cases import (
    CHILD_PATH, DISTROLESS, REPOSITORY, require_cosign,
)

pytestmark = [pytest.mark.integration, skip_no_docker]

DEAD_PROXY = "http://127.0.0.1:9"
FAKE_DIGEST = f"sha256:{'a' * 64}"


def test_no_cache_fails_closed_when_tuf_is_unreachable(tmp_path):
    """No live CDN or registry needed: every request goes to a dead proxy,
    so cosign cannot fetch the TUF root chain and must refuse, writing
    nothing to HOME."""
    require_cosign()
    home = tmp_path / "home"
    home.mkdir()
    env = {"PATH": CHILD_PATH, "HOME": str(home), "SIGSTORE_NO_CACHE": "true",
           "HTTPS_PROXY": DEAD_PROXY, "https_proxy": DEAD_PROXY,
           "HTTP_PROXY": DEAD_PROXY, "http_proxy": DEAD_PROXY}
    result = subprocess.run(
        [COSIGN, "verify", "--certificate-oidc-issuer", DISTROLESS.issuer,
         "--certificate-identity-regexp", DISTROLESS.subject_regexp,
         f"{REPOSITORY}@{FAKE_DIGEST}"],
        capture_output=True, text=True, timeout=120, check=False, env=env)
    assert result.returncode != 0, result.stdout
    assert re.search(r"tuf.*root\.json", result.stderr, re.IGNORECASE), result.stderr
    assert not any(home.iterdir()), "cosign wrote TUF state despite SIGSTORE_NO_CACHE"


def test_verify_image_names_the_tuf_host_when_it_is_unreachable(monkeypatch):
    """Through verify_image, which passes the proxy variables on: the error
    names tuf-repo-cdn.sigstore.dev, as the gate's warning and the trust
    command's refusal show it."""
    require_cosign()
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(name, DEAD_PROXY)
    with pytest.raises(VerifyError) as caught:
        verify_image(REPOSITORY, FAKE_DIGEST, DISTROLESS, docker_config=None)
    assert f"could not reach the sigstore TUF repository ({TUF_HOST})" in \
        str(caught.value).splitlines()[0]
