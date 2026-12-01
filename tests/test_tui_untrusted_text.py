# SPDX-License-Identifier: Apache-2.0
"""The console shows a project's own text (a smoke message, a manifest) as
typed: Textual markup in it is not interpreted."""
from __future__ import annotations

import asyncio

import pytest
import yaml

pytest.importorskip("textual")

from textual.widgets import Static  # noqa: E402

from boxmunge.state import write_state  # noqa: E402
from boxmunge.tui.app import BoxmungeApp  # noqa: E402
from boxmunge.tui.project_detail import ProjectDetailScreen  # noqa: E402

pytestmark = pytest.mark.usefixtures("docker_down")

REASON = "[@click=app.quit]quit[/] \x1b[31m[bold]boom"


def test_a_failure_reason_is_shown_as_typed(paths) -> None:
    paths.project_dir("myapp").mkdir(parents=True)
    paths.project_manifest("myapp").write_text(yaml.dump({
        "project": "myapp", "hosts": ["myapp.example.com"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}}}))
    write_state(paths.project_health_state("myapp"),
                {"status": "failing", "consecutive_failures": 1, "failure_reason": REASON})

    async def main() -> str:
        app = BoxmungeApp(paths)
        async with app.run_test() as pilot:
            app.push_screen_by_name("myapp")
            for _ in range(100):
                await pilot.pause(0.05)
                if isinstance(app.screen, ProjectDetailScreen):
                    break
            await pilot.pause(0.2)
            return app.screen.query_one("#health-summary", Static).render().plain

    shown = asyncio.run(main())
    assert "[@click=app.quit]quit[/] [bold]boom" in shown
    assert "\x1b" not in shown
