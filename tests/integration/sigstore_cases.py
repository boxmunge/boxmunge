"""Shared by the live cosign tests: distroless, its documented keyless
identity, its current digest (no pull), and a fresh TUF root made with
`cosign initialize`, as the installer makes the box's."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from boxmunge.supply_chain.verify import COSIGN, Identity
from tests.integration.conftest import REQUIRE_INTEGRATION

REPOSITORY = "gcr.io/distroless/static-debian13"
DISTROLESS = Identity(
    issuer="https://accounts.google.com",
    subject_regexp=r"^keyless@distroless\.iam\.gserviceaccount\.com$",
    match_prefix="gcr.io/distroless/",
)
CHILD_PATH = "/usr/local/bin:/usr/bin:/bin"


def require_cosign() -> None:
    if not os.access(COSIGN, os.X_OK):
        if REQUIRE_INTEGRATION:
            pytest.fail(f"BOXMUNGE_REQUIRE_INTEGRATION=1 but {COSIGN} is not installed")
        pytest.skip(f"{COSIGN} is not installed (CI installs it via bootstrap/cosign.sh)")


def current_digest() -> str:
    require_cosign()
    result = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", REPOSITORY,
         "--format", "{{json .Manifest}}"],
        capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr
    digest = json.loads(result.stdout)["digest"]
    assert digest.startswith("sha256:"), digest
    return digest


def initialise_tuf_root(root: Path) -> Path:
    require_cosign()
    env = {"PATH": CHILD_PATH, "TUF_ROOT": str(root), "HOME": str(root)}
    result = subprocess.run([COSIGN, "initialize"], capture_output=True, text=True,
                            timeout=120, check=False, env=env)
    assert result.returncode == 0, result.stderr
    return root
