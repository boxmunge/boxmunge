# SPDX-License-Identifier: Apache-2.0
"""bin/boxmunge-access: three verbs for deploy through sudo, and none that decides."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

from boxmunge.access import edit, granting, store
from boxmunge.access.schema import parse_access
from boxmunge.commands import access_helper_cmd as helper
from tests.access_helpers import (
    AGENT_KEY,
    OWNER,
    OWNER_KEY,
    credential_row,
    document_bytes,
    make_document,
    make_id,
)
from tests.access_p5_helpers import audit_lines, key_values, make_box, written_keys

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap/access-helper.sh"
USE = "boxmunge-access: use exactly: request|issue|revoke <credential id> <JSON object>\n"
BLOG = {"project": "blog", "preset": "observe", "expires_at": None}


def _install(root):
    subprocess.run(["bash", str(SCRIPT)], env={"PATH": os.environ["PATH"], "BOXMUNGE_ROOT": str(root)}, check=True)
    return root / "bin/boxmunge-access"


@pytest.fixture
def wrapper(tmp_path):
    (tmp_path / "root/bin").mkdir(parents=True)
    return _install(tmp_path / "root")


@pytest.fixture
def box(paths, monkeypatch):
    make_box(paths)
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: None)
    paths.keys = written_keys(monkeypatch)
    return paths


@pytest.mark.parametrize("args", [
    [], ["request"], ["request", OWNER_KEY], ["request", OWNER_KEY, "{}", "{}"],
    *[[verb, OWNER_KEY, "{}"] for verb in ("approve", "deny", "verify", "render", "import-keys", "whoami", "", "-h",
                                           "Request", "request ")],
    ["request", "{}", OWNER_KEY], ["request", "request", "{}"], ["request", "", "{}"],
    ["request", OWNER_KEY + "0", "{}"], ["request", OWNER_KEY[:-1], "{}"], ["request", OWNER_KEY.upper(), "{}"],
    ["request", OWNER_KEY[:-1] + ";", "{}"], ["request", OWNER_KEY[:-1] + "\n", "{}"],
    ["request", OWNER_KEY.replace("cr_", "pr_"), "{}"],
    ["request", OWNER_KEY, "revoke"], ["request", OWNER_KEY, OWNER_KEY], ["request", OWNER_KEY, "--help"],
    ["request", OWNER_KEY, "[]"], ["request", OWNER_KEY, ""], ["request", OWNER_KEY, "{" + "a" * 4096 + "}"]])
def test_the_wrapper_refuses_every_other_verb_and_shape(wrapper, args):
    result = subprocess.run([str(wrapper), *args], capture_output=True, text=True)
    assert (result.returncode, result.stdout, result.stderr) == (64, "", USE)


def test_the_wrapper_passes_three_words_and_a_clean_environment(wrapper, tmp_path):
    assert stat.S_IMODE(wrapper.stat().st_mode) == 0o755
    fake = tmp_path / "python"
    fake.write_text('#!/bin/sh\npwd\nfor a in "$@"; do echo "arg=$a"; done\nenv | sort\ncat\n')
    fake.chmod(0o755)
    local = tmp_path / "wrapper"
    local.write_text(wrapper.read_text().replace("/opt/boxmunge/env-active/bin/python", str(fake)))
    data = json.dumps({"id": f"revoke {OWNER_KEY} $(id)", "reason": "a 'b' \"c\""})
    result = subprocess.run(["sh", str(local), "revoke", AGENT_KEY, data], input="hidden input", text=True,
                            capture_output=True, check=True,
                            env={"PATH": os.environ["PATH"], "SUDO_USER": "deploy", "SUDO_UID": "1000",
                                 "PYTHONPATH": "/evil", "HOME": "/evil", "BASH_ENV": "/evil"})
    lines = result.stdout.splitlines()
    assert lines[:8] == ["/", *(f"arg={a}" for a in ("-I", "-m", "boxmunge", "access-helper", "revoke", AGENT_KEY, data))]
    env = {name for name, _, _ in (row.partition("=") for row in lines[8:])}
    assert env - {"PWD", "SHLVL", "_"} == {"LC_ALL", "PYTHONSAFEPATH", "PATH", "SUDO_USER", "SUDO_UID"}


def test_the_sudo_rule_gains_exactly_the_three_verbs():
    rule = subprocess.run(["bash", "-c", "source scripts/boxmunge-upgrade.d/system.sh; BIN_DIR=/b; sudoers_rule"],
                          cwd=REPO, capture_output=True, text=True, check=True).stdout
    assert re.findall(r"/b/boxmunge-access[^,\n]*", rule) == [
        f"/b/boxmunge-access {verb} *" for verb in ("request", "issue", "revoke")]
    assert "Defaults!BOXMUNGE_DEPLOY_CMDS env_reset, !setenv, secure_path=" in rule


def test_install_and_an_upgrade_that_skips_it_both_write_the_wrapper(tmp_path):
    assert 'bash "${SCRIPT_DIR}/bootstrap/access-helper.sh"' in (REPO / "install.sh").read_text()
    root, bundle, fakebin = tmp_path / "root", tmp_path / "bundle", tmp_path / "fakebin"
    for directory in (root / "bin", bundle / "bootstrap", fakebin):
        directory.mkdir(parents=True)
    (bundle / "bootstrap/access-helper.sh").write_text(SCRIPT.read_text())
    (bundle / "install.sh").write_text("#!/bin/bash\nexit 98\n")
    (fakebin / "sha256sum").write_text('#!/bin/sh\ncat >/dev/null\nprintf "samehash -\\n"\n')
    (fakebin / "sha256sum").chmod(0o755)
    script = ("source scripts/boxmunge-upgrade.d/system.sh\ninstaller_fingerprint() { echo samehash; }\n"
              "log() { :; }\nbm_log() { :; }\nrestore_previous_shim() { :; }\n"
              'preflight_fail() { echo "$3" >&2; exit 99; }\nsystem_upgrade "$BUNDLE" 0.14.1 0.14.0 previous\n')

    def upgrade():
        return subprocess.run(["bash", "-c", script], cwd=REPO, capture_output=True, text=True, env={
            **os.environ, "PATH": f"{fakebin}:{os.environ['PATH']}", "BOXMUNGE_ROOT": str(root), "BUNDLE": str(bundle)})
    (root / "bin/boxmunge-access").write_text("stale")
    assert upgrade().returncode == 0
    assert "access-helper" in (root / "bin/boxmunge-access").read_text()
    (bundle / "bootstrap/access-helper.sh").write_text("exit 1\n")
    failed = upgrade()
    assert (failed.returncode, failed.stderr.strip()) == (99, "access_helper_failed")


def _run(box, verb, credential, values):
    return helper.run(box, verb, credential, json.dumps(values))


def test_a_key_is_looked_up_again_on_every_call(box):
    ask = {"change": "project", "values": BLOG}
    assert _run(box, "request", AGENT_KEY, ask)["state"] == "pending"
    assert _run(box, "revoke", OWNER_KEY, {"id": AGENT_KEY, "reason": "done"})["ended"]
    with pytest.raises(ValueError):
        _run(box, "request", AGENT_KEY, ask)
    with pytest.raises(ValueError):
        _run(box, "request", "cr_01jf9999999999999999999999", ask)


def test_a_project_key_cannot_issue_or_revoke(box):
    before = box.access_file.read_bytes()
    for verb, values in (("issue", {"key": key_values(), "reinstate": False}),
                         ("revoke", {"id": AGENT_KEY, "reason": "x"})):
        with pytest.raises(ValueError, match="owner"):
            _run(box, verb, AGENT_KEY, values)
    assert box.access_file.read_bytes() == before


def test_no_verb_of_the_helper_decides():
    assert set(helper.VERBS) == {"request", "issue", "revoke"}
    source = Path(helper.__file__).read_text()
    assert "approving" not in source


@pytest.mark.parametrize("data", [
    "[]", "{", "{}", '{"id": 1, "id": 2, "reason": "x"}', '{"id": "a", "reason": "b", "verb": "issue"}',
    "[" * 4000, "{" + " " * 4096 + "}"])
def test_the_object_has_exactly_the_fields_of_its_verb(box, data):
    before = box.access_file.read_bytes()
    with pytest.raises(ValueError):
        helper.run(box, "revoke", OWNER_KEY, data)
    assert box.access_file.read_bytes() == before


def test_the_command_refuses_other_words_and_a_caller_that_is_not_root(box, monkeypatch, capsys):
    monkeypatch.setattr(helper, "running_as_root", lambda: False)
    for args in ([], ["approve", OWNER_KEY, "{}"], ["request", OWNER_KEY], ["request", OWNER_KEY, "{}", "x"]):
        with pytest.raises(SystemExit) as stop:
            helper.cmd_access_helper(args)
        assert stop.value.code == 2
    with pytest.raises(SystemExit) as stop:
        helper.cmd_access_helper(["request", OWNER_KEY, "{}"])
    assert stop.value.code == 1 and "runs as root" in capsys.readouterr().err


def test_an_import_of_owner_keys_is_logged_with_the_new_ids(box, monkeypatch):
    sent = []
    monkeypatch.setattr("boxmunge.notify.notify", lambda paths, title, body, **k: sent.append(title))

    def run(paths):
        def mutate(work):
            work.access = edit.add_credential(work.access, work.ledger, make_id("cr", 9), parse_access(document_bytes(
                make_document() | {"credentials": {make_id("cr", 9): credential_row(OWNER, 9)}})).credentials[
                    make_id("cr", 9)])
        store.change(paths, mutate)
        return ["one key"]
    assert granting.recorded_import(box, run) == ["one key"]
    row = audit_lines(box, "access.import_keys")[-1]
    assert (row["outcome"], row["via"], row["params"]["ids"]) == ("succeeded", "supervisor", [make_id("cr", 9)])
    assert len(sent) == 1

    def fail(paths):
        raise ValueError("no file")
    with pytest.raises(ValueError):
        granting.recorded_import(box, fail)
    assert audit_lines(box, "access.import_keys")[-1]["outcome"] == "failed" and len(sent) == 1
