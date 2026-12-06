"""BoxmungeApp — main Textual application."""

import asyncio

from collections.abc import Iterable

from textual.app import App, SystemCommand
from textual.screen import Screen

from boxmunge.paths import BoxPaths
from boxmunge.safe_text import tui
from boxmunge.tui.confirm import ConfirmScreen
from boxmunge.tui.dashboard import DashboardScreen
from boxmunge.tui.project_detail import ProjectDetailScreen


class BoxmungeApp(App):
    """boxmunge TUI console."""

    TITLE = "boxmunge"
    CSS_PATH = "boxmunge.tcss"

    def __init__(self, paths: BoxPaths | None = None, version: str | None = None,
                 **kwargs) -> None:
        super().__init__(**kwargs)
        if version is not None:
            self.title = f"boxmunge {version}"
        self.paths = paths or BoxPaths()
        self._refresh_timer = None

    def get_system_commands(self, screen: Screen) -> Iterable[SystemCommand]:
        """The command palette's commands, without Screenshot: Textual saves
        the SVG on the machine the app runs on, which here is the box (the
        deploy user has no Downloads folder, so it fails), never the
        operator's machine. Delivering it there needs the CLI's help."""
        for command in super().get_system_commands(screen):
            if "screenshot" not in command.title.lower():
                yield command

    def on_mount(self) -> None:
        self.push_screen(DashboardScreen(self.paths))
        self._refresh_timer = self.set_interval(10, self._auto_refresh)

    def _auto_refresh(self) -> None:
        """Periodically refresh the dashboard if it's the active screen."""
        screen = self.screen
        if isinstance(screen, DashboardScreen):
            screen.action_refresh()

    def push_screen_by_name(self, project_name: str) -> None:
        """Push the project detail screen for a given project."""
        self.push_screen(ProjectDetailScreen(project_name, self.paths))

    def run_action_with_confirm(self, action: str, project_name: str) -> None:
        """Ask first; on an explicit yes, run the action in the background
        and report how it went."""
        from boxmunge.tui.actions import PROMPTS

        def _answered(proceed: bool | None) -> None:
            if proceed:
                self.run_worker(_do_action(), exclusive=True)

        async def _do_action() -> None:
            from boxmunge.tui.actions import run_action

            self.notify(f"Running {action} for {project_name}...")
            outcome = await asyncio.to_thread(run_action, action, project_name, self.paths)
            self.notify(tui(outcome.message), severity="information" if outcome.ok else "error",
                        timeout=5 if outcome.ok else 30)
            for screen in self.screen_stack:
                if isinstance(screen, DashboardScreen):
                    screen.action_refresh()

        self.push_screen(ConfirmScreen(PROMPTS[action].format(project=project_name)),
                         _answered)
