# SPDX-License-Identifier: Apache-2.0
"""The console's command palette offers only what works over ssh."""
from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("textual")

from boxmunge.tui import dashboard  # noqa: E402
from boxmunge.tui.app import BoxmungeApp  # noqa: E402
from boxmunge.tui.data import HostInfo  # noqa: E402


def test_the_palette_has_no_screenshot_command(monkeypatch, paths):
    monkeypatch.setattr(dashboard, "load_host_info", lambda p: HostInfo("box", 1.0, False))
    monkeypatch.setattr(dashboard, "load_all_project_status", lambda p: [])

    async def _titles():
        app = BoxmungeApp(paths)
        async with app.run_test() as pilot:
            await pilot.pause()
            return [c.title for c in app.get_system_commands(app.screen)]

    titles = asyncio.run(_titles())
    assert "Quit" in titles and "Keys" in titles
    assert not [t for t in titles if "screenshot" in t.lower()]
