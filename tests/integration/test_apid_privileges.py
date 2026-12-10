# SPDX-License-Identifier: Apache-2.0
"""Dedicated plugin identities use the local host service without private state access."""
import json
import uuid
from pathlib import Path

import pytest

from tests.integration import test_shim_hop as shim
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]
BASE = "python:3.13-slim"
bundle = shim.bundle
image = shim.image


def test_plugin_transport_runs_under_its_mapped_identity(image):
    runner = "bmtest-apid-identity-" + uuid.uuid4().hex[:10]
    try:
        result = shim._docker("run", "--rm", "--network", "none", "--name", runner,
                              "-v", f"{Path(__file__).parent}:/t:ro", image,
                              "/relvenv/bin/python", "/t/apid_privileges.py", timeout=40)
        assert result.returncode == 0, result.stdout + result.stderr
        report = json.loads(result.stdout)
        assert report == {"peer_mapping": True, "private_state": True, "frontend_uid": 16 * 65536 + 62000, "approval_push": True, "mixed_tiers": True}
    finally:
        shim._docker("rm", "-f", runner)
