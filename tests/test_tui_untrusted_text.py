# SPDX-License-Identifier: Apache-2.0
"""The console shows a project's own text (a smoke message, a manifest) as
typed: Textual markup in it is not interpreted."""
from __future__ import annotations

import asyncio

import pytest
import yaml

pytest.importorskip("textual")

from textual.widgets import DataTable, Static  # noqa: E402

from boxmunge.state import write_state  # noqa: E402
from boxmunge.tui.app import BoxmungeApp  # noqa: E402
from boxmunge.tui.project_detail import ProjectDetailScreen, ProjectHeader  # noqa: E402

pytestmark = pytest.mark.usefixtures("docker_down")

REASON = "[@click=app.quit]quit[/] \x1b[31m[bold]boom"


@pytest.fixture
def shown(paths):
    """The console's project screen for a project whose own text holds markup:
    its widgets' text, by name."""
    paths.project_dir("myapp").mkdir(parents=True)
    paths.project_manifest("myapp").write_text(yaml.dump({
        "project": "myapp", "hosts": ["myapp.example.com"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/[bold]x"}]}}}))
    write_state(paths.project_health_state("myapp"),
                {"status": "failing", "consecutive_failures": 1, "failure_reason": REASON})
    write_state(paths.project_deploy_state("myapp"), {"current_ref": "[@click=app.quit]v1[/]"})

    async def main() -> dict:
        app = BoxmungeApp(paths)
        async with app.run_test() as pilot:
            app.push_screen_by_name("myapp")
            for _ in range(100):
                await pilot.pause(0.05)
                if isinstance(app.screen, ProjectDetailScreen):
                    break
            await pilot.pause(0.2)
            screen = app.screen
            return {
                "header": screen.query_one(ProjectHeader).render().plain,
                "summary": screen.query_one("#health-summary", Static).render().plain,
                "row": screen.query_one("#services-table", DataTable).get_row_at(0),
            }
    return asyncio.run(main())


def test_a_failure_reason_is_shown_as_typed(shown) -> None:
    assert "[@click=app.quit]quit[/] [bold]boom" in shown["summary"]
    assert "\x1b" not in shown["summary"]


def test_the_deployed_ref_in_the_header_is_shown_as_typed(shown) -> None:
    assert "ref: [@click=app.quit]v1[/]" in shown["header"]


def test_a_services_table_cell_is_shown_as_typed(shown) -> None:
    assert shown["row"][4] == "/\\[bold]x"
