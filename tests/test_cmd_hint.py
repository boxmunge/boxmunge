# SPDX-License-Identifier: Apache-2.0
"""Command text matches the surface: bare in the deploy shell, `boxmunge X` elsewhere."""
import os
from pathlib import Path

import pytest

from boxmunge import cmd_hint as mod

SRC = Path(__file__).resolve().parent.parent / "src"


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    monkeypatch.setenv(mod.DEPLOY_SHELL_ENV, "0")  # undo removes it after the test


def test_outside_the_shell_the_command_is_prefixed():
    assert mod.cmd_hint("resume shop") == "boxmunge resume shop"


def test_inside_the_shell_the_command_is_bare():
    mod.mark_deploy_shell()
    assert mod.cmd_hint("resume shop") == "resume shop"


def test_the_shell_entry_point_marks_itself(monkeypatch):
    from boxmunge import shell
    monkeypatch.setattr(shell, "restrict_environment", lambda env: None)
    monkeypatch.setattr(shell.sys, "argv", ["boxmunge-shell", "-c", ""])
    monkeypatch.setattr(shell, "_dispatch_string", lambda text: None)
    shell.main()
    assert mod.cmd_hint("pause shop") == "pause shop"


def test_pause_family_messages_follow_the_surface(monkeypatch):
    from boxmunge.commands.resume_cmd import _deploy_hint
    from boxmunge.paths import BoxPaths
    import boxmunge.commands.resume_cmd as r
    monkeypatch.setattr(r, "redeploy_command", lambda paths, name: f"prod-deploy {name} --redeploy")
    outside = _deploy_hint("shop", BoxPaths())
    assert "`boxmunge resume shop --no-start`" in outside and "`boxmunge prod-deploy shop --redeploy`" in outside
    mod.mark_deploy_shell()
    inside = _deploy_hint("shop", BoxPaths())
    assert "`resume shop --no-start`" in inside and "boxmunge" not in inside


def test_a_child_process_of_the_shell_sees_the_mark(monkeypatch):
    import subprocess
    import sys
    mod.mark_deploy_shell()
    code = "from boxmunge.cmd_hint import cmd_hint; print(cmd_hint('pause shop'))"
    out = subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(SRC)}, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "pause shop"


def test_surface_text_drops_the_prefix_only_in_the_deploy_shell(monkeypatch):
    from boxmunge.cmd_hint import DEPLOY_SHELL_ENV, surface_text
    text = "Usage: boxmunge resume <project>\n       boxmunge resume <project> --no-start\n\nSee `boxmunge recover` (boxmunge starts it)."
    monkeypatch.delenv(DEPLOY_SHELL_ENV, raising=False)
    assert surface_text(text) == text
    monkeypatch.setenv(DEPLOY_SHELL_ENV, "1")
    assert surface_text(text) == ("Usage: resume <project>\n       resume <project> --no-start\n\n"
                                  "See `recover` (boxmunge starts it).")
