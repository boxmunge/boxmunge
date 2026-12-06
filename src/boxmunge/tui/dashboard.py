"""Dashboard screen — project table with host status bar."""

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Static

from boxmunge.tui.data import (
    SORT_DEFAULT_DESCENDING,
    SORT_KEYS,
    load_all_project_status,
    load_host_info,
    relative_time,
    sort_projects,
)
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import tui


STATUS_DISPLAY = {
    "ok": "● OK",
    "failing": "● FAILING",
    "critical_stopped": "● CRITICAL (stopped)",
    "unknown": "● UNKNOWN",
}


class HostBar(Static):
    """Bottom bar showing host-level information."""
    pass


class DashboardScreen(Screen):
    """Main dashboard showing all projects."""

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("d", "deploy_project", "Deploy"),
        ("D", "redeploy_project", "Redeploy"),
        ("b", "backup_project", "Backup"),
        ("r", "refresh", "Refresh"),
        ("s", "cycle_sort", "Sort by"),
        ("S", "reverse_sort", "Reverse sort"),
    ]

    # Table column key -> sort key; REF is not sortable.
    COLUMNS = (("PROJECT", "name"), ("STATUS", "status"),
               ("LAST CHECK", "last_check"), ("DEPLOYED", "deployed"), ("REF", "ref"))
    SORT_LABELS = {"name": "PROJECT", "status": "STATUS", "last_check": "LAST CHECK",
                   "deployed": "DEPLOYED"}

    def __init__(self, paths: BoxPaths, **kwargs) -> None:
        super().__init__(**kwargs)
        self.paths = paths
        self._selected_project: str | None = None
        # The default order: project names A-Z (as load_all_project_status
        # returns them), kept across refreshes until the operator changes it.
        self._sort_key = "name"
        self._descending = False

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield DataTable(id="project-table", cursor_type="row")
        yield HostBar(id="host-bar")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        for label, key in self.COLUMNS:
            table.add_column(label, key=key)
        self._refresh_data()

    def _refresh_data(self) -> None:
        table = self.query_one(DataTable)
        keep = self._selected_project
        table.clear()

        projects = sort_projects(load_all_project_status(self.paths),
                                 self._sort_key, self._descending)
        for p in projects:
            status_text = STATUS_DISPLAY.get(p.status, f"● {p.status.upper()}")
            if p.autofixing:
                status_text += " (autofixing)"
            elif p.patched:
                status_text += " (patched)"
            table.add_row(
                p.name,
                status_text,
                relative_time(p.last_check),
                relative_time(p.deployed_at),
                tui(p.current_ref or "-"),
                key=p.name,
            )

        if keep is not None and any(p.name == keep for p in projects):
            table.move_cursor(row=table.get_row_index(keep))
        self.sub_title = (f"sorted by {self.SORT_LABELS[self._sort_key]} "
                          f"{'▼' if self._descending else '▲'}")

        host = load_host_info(self.paths)
        caddy_status = "running" if host.caddy_running else "stopped"
        bar = self.query_one(HostBar)
        bar.update(
            f"{tui(host.hostname)} │ Disk: {host.disk_free_gb}GB free │ "
            f"Caddy: {caddy_status}"
            + (f"\nboxmunge.yml: {tui(str(host.config_error))}" if host.config_error else "")
        )

    def on_data_table_row_highlighted(
        self, event: DataTable.RowHighlighted
    ) -> None:
        if event.row_key:
            self._selected_project = str(event.row_key.value)

    def on_data_table_row_selected(
        self, event: DataTable.RowSelected
    ) -> None:
        """Enter pressed on a row — open project detail."""
        if event.row_key:
            self.app.push_screen_by_name(str(event.row_key.value))

    def action_refresh(self) -> None:
        self._refresh_data()

    def _sort_by(self, key: str, descending: bool) -> None:
        self._sort_key, self._descending = key, descending
        self._refresh_data()

    def action_cycle_sort(self) -> None:
        """Next sort key, in that key's own starting direction."""
        key = SORT_KEYS[(SORT_KEYS.index(self._sort_key) + 1) % len(SORT_KEYS)]
        self._sort_by(key, SORT_DEFAULT_DESCENDING[key])

    def action_reverse_sort(self) -> None:
        self._sort_by(self._sort_key, not self._descending)

    def on_data_table_header_selected(self, event: DataTable.HeaderSelected) -> None:
        """A column header sorts by it; the same header again reverses."""
        key = event.column_key.value
        if key not in SORT_DEFAULT_DESCENDING:
            return
        if key == self._sort_key:
            self.action_reverse_sort()
        else:
            self._sort_by(key, SORT_DEFAULT_DESCENDING[key])

    def action_deploy_project(self) -> None:
        if self._selected_project:
            self.app.run_action_with_confirm(
                "deploy", self._selected_project
            )

    def action_redeploy_project(self) -> None:
        if self._selected_project:
            self.app.run_action_with_confirm("redeploy", self._selected_project)

    def action_backup_project(self) -> None:
        if self._selected_project:
            self.app.run_action_with_confirm(
                "backup", self._selected_project
            )

    def action_quit(self) -> None:
        self.app.exit()
