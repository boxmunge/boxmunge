# SPDX-License-Identifier: Apache-2.0
"""`console` needs a terminal and shows the installed version."""
from __future__ import annotations

import asyncio
import sys

import pytest

pytest.importorskip("textual")

from boxmunge.commands import console  # noqa: E402
from boxmunge.release_version import ReleaseVersionError  # noqa: E402
from boxmunge.tui import dashboard  # noqa: E402
from boxmunge.tui.app import BoxmungeApp  # noqa: E402
from boxmunge.tui.data import HostInfo  # noqa: E402


class _Tty:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def _streams(monkeypatch, stdin: bool, stdout: bool) -> None:
    monkeypatch.setattr(sys, "stdin", _Tty(stdin))
    monkeypatch.setattr(sys, "stdout", _Tty(stdout))


@pytest.mark.parametrize("stdin,stdout", [(False, True), (True, False), (False, False)])
def test_no_terminal_refuses_before_textual_is_loaded(monkeypatch, capsys, stdin, stdout):
    _streams(monkeypatch, stdin, stdout)
    monkeypatch.delitem(sys.modules, "boxmunge.tui.app", raising=False)
    with pytest.raises(SystemExit) as e:
        console.cmd_console([])
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "console needs a terminal" in err and "ssh -t" in err
    assert "boxmunge.tui.app" not in sys.modules


def test_a_version_that_cannot_be_read_stops_the_console(monkeypatch, capsys):
    _streams(monkeypatch, True, True)

    def _bad():
        raise ReleaseVersionError("'x' is not a release version")

    monkeypatch.setattr("boxmunge.version.get_build_version", _bad)
    with pytest.raises(SystemExit) as e:
        console.cmd_console([])
    assert e.value.code == 1
    assert "cannot show its version" in capsys.readouterr().err


def test_the_console_is_started_with_the_version(monkeypatch, paths):
    _streams(monkeypatch, True, True)
    started = {}

    class _App:
        def __init__(self, paths, version):
            started["version"] = version

        def run(self):
            started["ran"] = True

    monkeypatch.setattr("boxmunge.version.get_build_version", lambda: "0.12.1+abc1234")
    monkeypatch.setattr("boxmunge.tui.app.BoxmungeApp", _App)
    console.cmd_console([])
    assert started == {"version": "0.12.1+abc1234", "ran": True}


def test_the_header_shows_the_version(monkeypatch, paths):
    monkeypatch.setattr(dashboard, "load_host_info", lambda p: HostInfo("box", 1.0, False))

    async def _go() -> str:
        app = BoxmungeApp(paths, version="0.12.1")
        async with app.run_test() as pilot:
            await pilot.pause()
            return app.title

    assert asyncio.run(_go()) == "boxmunge 0.12.1"
