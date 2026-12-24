"""The deploy account reads root's access files for every command.

Runs tests/integration/access_sessions/run_sessions.py as real root in a
throwaway Debian 13 container with a real deploy account: the file modes that
decide what deploy can read do nothing for a test that owns the files itself.
"""
import json
import subprocess
import uuid
from pathlib import Path

import pytest
import yaml

import boxmunge
import tests
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

IMAGE = "python:3.13-slim-trixie"
SRC = Path(boxmunge.__file__).parents[1]
KINDS = ("shell", "upload", "mcp")
NO_SHOP = "Project directory not found"  # the owner's MCP call runs `validate` in its own process


@pytest.fixture(scope="module")
def seen() -> dict:
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none",
         "--name", f"bmtest-session-as-deploy-{uuid.uuid4().hex[:10]}",
         "-v", f"{SRC}:/src:ro", "-v", f"{Path(tests.__file__).parent}:/work/tests:ro",
         "-v", f"{Path(yaml.__file__).parent}:/deps/yaml:ro",
         "-e", "PYTHONPATH=/src:/deps:/work", "-e", "PYTHONDONTWRITEBYTECODE=1", IMAGE,
         "python", "/work/tests/integration/access_sessions/run_sessions.py"],
        capture_output=True, text=True, timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


def _refused(seen: dict, state: str, who: str) -> dict[str, bool]:
    """Whether each kind of request was refused; one that was started nothing."""
    answers = {kind: seen[state][f"{who} {kind}"] for kind in KINDS}
    for code, text in answers.values():
        assert "Traceback" not in text, text
        assert ("RAN" in text or NO_SHOP in text) != ("This key cannot be used" in text), text
    return {kind: code != 0 and "This key cannot be used" in text for kind, (code, text) in answers.items()}


@pytest.mark.parametrize("state", ["in force", "readable again"])
@pytest.mark.parametrize("who", ["owner", "project"])
def test_both_keys_work_while_deploy_can_read_the_revocations(seen: dict, state: str, who: str) -> None:
    assert _refused(seen, state, who) == dict.fromkeys(KINDS, False), seen


def test_revocations_deploy_cannot_read_refuse_project_keys_but_not_the_owners(seen: dict) -> None:
    assert _refused(seen, "unreadable", "owner") == dict.fromkeys(KINDS, False), seen
    assert _refused(seen, "unreadable", "project") == dict.fromkeys(KINDS, True), seen
    assert "cannot be read" in seen["unreadable"]["project shell"][1], seen


def test_a_revoked_key_is_refused_and_told_why_while_the_owners_works(seen: dict) -> None:
    assert _refused(seen, "revoked", "owner") == dict.fromkeys(KINDS, False), seen
    assert _refused(seen, "revoked", "project") == dict.fromkeys(KINDS, True), seen
    assert "lost laptop" in seen["revoked"]["project shell"][1], seen
