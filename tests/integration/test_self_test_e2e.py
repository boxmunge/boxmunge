# SPDX-License-Identifier: Apache-2.0
"""`boxmunge self-test` end to end: run_self_test unstubbed, on real Docker.

The canary (canary/) is deployed, written to, backed up through the real
system container, wiped and restored, then torn down. Backups are signed by
root's real signer (backup_sign_entry), run in process in place of the sudo
hop (tests/in_process_signer.py), so its checks of the self-test's project
name run as they do on a box. Unit tests of the self-test replace each step,
and the fake signer checks no names; this is the test that catches a step
that refuses the self-test's own project (0.12.7's rehearsal: bad-project).
"""
from __future__ import annotations

import random
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.in_process_signer import use_in_process_signer
from tests.integration.images import ensure
from tests.snapshot_signing_helpers import signing_box

pytestmark = [pytest.mark.integration, pytest.mark.real_signer,
              pytest.mark.usefixtures("system_container")]

CANARY = Path(__file__).resolve().parents[2] / "canary"


def _canary_images() -> set[str]:
    services = yaml.safe_load((CANARY / "compose.yml").read_text())["services"]
    return {s["image"] for s in services.values() if "image" in s}


def test_self_test_passes_end_to_end(int_paths, monkeypatch, capsys) -> None:
    from boxmunge.commands import self_test_cmd as st

    ensure(_canary_images(), "named by canary/compose.yml")
    signing_box(int_paths)
    calls = use_in_process_signer(monkeypatch, int_paths)
    monkeypatch.setattr(st, "_canary_project_path", lambda: CANARY)
    monkeypatch.setattr(st, "CANARY_PORT", random.randint(19000, 29999))
    try:
        rc = st.run_self_test(int_paths)
        out, err = capsys.readouterr()
        assert rc == 0, f"{out}\n{err}"
        assert "RESULT: ALL PASSED" in out
        assert ["sign", st.CANARY_PROJECT] in [c[:2] for c in calls]
        assert not int_paths.project_dir(st.CANARY_PROJECT).exists()
    finally:
        # The self-test tears its containers and volumes down; the image
        # `up --build` made for its web service is left, as on a box.
        subprocess.run(["docker", "image", "rm", f"{st.CANARY_PROJECT}-web"],
                       capture_output=True, check=False, timeout=60)
