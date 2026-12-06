# SPDX-License-Identifier: Apache-2.0
"""Sorting the console's project table."""
from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("textual")

from boxmunge.tui import dashboard  # noqa: E402
from boxmunge.tui.app import BoxmungeApp  # noqa: E402
from boxmunge.tui.data import HostInfo, ProjectStatus, sort_projects  # noqa: E402


def _p(name, status="ok", last_check="", deployed_at=""):
    return ProjectStatus(name=name, status=status, last_check=last_check,
                         deployed_at=deployed_at, current_ref="", failure_reason="")


PROJECTS = [
    _p("b", "ok", "2026-01-02T00:00:00Z", "2026-02-01T00:00:00+00:00"),
    _p("a", "failing", "2026-01-01T00:00:00Z", ""),
    _p("c", "unknown", "", "2026-03-01T00:00:00Z"),
    _p("d", "critical_stopped", "2026-01-03T00:00:00Z", "2026-01-01T00:00:00Z"),
    _p("e", "ok", "2026-01-02T00:00:00Z", "2026-02-01T00:00:00Z"),
]


def _names(key, descending):
    return [p.name for p in sort_projects(PROJECTS, key, descending)]


def test_name():
    assert _names("name", False) == ["a", "b", "c", "d", "e"]
    assert _names("name", True) == ["e", "d", "c", "b", "a"]


def test_status_worst_first_ties_by_name():
    assert _names("status", False) == ["d", "a", "c", "b", "e"]
    assert _names("status", True) == ["b", "e", "c", "a", "d"]


def test_last_check_oldest_first_and_never_checked_last_either_way():
    assert _names("last_check", False) == ["a", "b", "e", "d", "c"]
    assert _names("last_check", True) == ["d", "b", "e", "a", "c"]


def test_deployed_never_deployed_last_either_way():
    assert _names("deployed", False) == ["d", "b", "e", "c", "a"]
    assert _names("deployed", True) == ["c", "b", "e", "d", "a"]


def test_a_status_boxmunge_does_not_write_sorts_with_unknown():
    odd = [_p("z", "weird"), _p("y", "ok"), _p("x", "unknown")]
    assert [p.name for p in sort_projects(odd, "status", False)] == ["x", "z", "y"]


def test_an_unreadable_timestamp_sorts_last_instead_of_raising():
    projects = [_p("a", last_check="not-a-time", deployed_at="garbage"),
                _p("b", last_check="2026-01-02T00:00:00Z", deployed_at="2026-01-02T00:00:00Z")]
    for key in ("last_check", "deployed"):
        for descending in (False, True):
            assert [p.name for p in sort_projects(projects, key, descending)] == ["b", "a"]


def test_unknown_key_raises():
    with pytest.raises(KeyError):
        sort_projects(PROJECTS, "ref", False)


def _drive(monkeypatch, paths, script):
    monkeypatch.setattr(dashboard, "load_host_info", lambda p: HostInfo("box", 1.0, False))
    monkeypatch.setattr(dashboard, "load_all_project_status", lambda p: list(PROJECTS))

    async def _go():
        app = BoxmungeApp(paths)
        async with app.run_test() as pilot:
            await pilot.pause()
            return await script(app, pilot)

    return asyncio.run(_go())


def _rows(app):
    table = app.screen.query_one(dashboard.DataTable)
    return [k.value for k in table.rows]


def test_s_cycles_and_shift_s_reverses_and_refresh_keeps_both(monkeypatch, paths):
    async def script(app, pilot):
        seen = [(_rows(app), app.screen.sub_title)]
        await pilot.press("s")
        seen.append((_rows(app), app.screen.sub_title))
        await pilot.press("S")
        seen.append((_rows(app), app.screen.sub_title))
        await pilot.press("r")
        seen.append((_rows(app), app.screen.sub_title))
        return seen

    seen = _drive(monkeypatch, paths, script)
    assert seen[0] == (list("abcde"), "sorted by PROJECT ▲")
    assert seen[1] == (list("dacbe"), "sorted by STATUS ▲")
    assert seen[2] == (list("becad"), "sorted by STATUS ▼")
    assert seen[3] == seen[2]


def test_cycle_wraps_and_deployed_starts_newest_first(monkeypatch, paths):
    async def script(app, pilot):
        await pilot.press("s", "s", "s")
        deployed = (_rows(app), app.screen.sub_title)
        await pilot.press("s")
        return deployed, app.screen.sub_title

    deployed, wrapped = _drive(monkeypatch, paths, script)
    assert deployed == (list("cbeda"), "sorted by DEPLOYED ▼")
    assert wrapped == "sorted by PROJECT ▲"


def test_refresh_keeps_the_cursor_on_the_same_project(monkeypatch, paths):
    async def script(app, pilot):
        table = app.screen.query_one(dashboard.DataTable)
        await pilot.press("down", "down", "down")  # row 3 of a..e is "d"
        await pilot.pause()
        await pilot.press("s")  # d moves to row 0
        await pilot.pause()
        sorted_row = table.cursor_row
        await pilot.press("r")
        await pilot.pause()
        return sorted_row, list(table.rows)[table.cursor_row].value

    assert _drive(monkeypatch, paths, script) == (0, "d")


def test_clicking_a_header_sorts_and_again_reverses(monkeypatch, paths):
    async def script(app, pilot):
        table = app.screen.query_one(dashboard.DataTable)
        screen = app.screen
        screen.on_data_table_header_selected(
            dashboard.DataTable.HeaderSelected(table, table.columns["status"].key, 1, None))
        first = _rows(app)
        screen.on_data_table_header_selected(
            dashboard.DataTable.HeaderSelected(table, table.columns["status"].key, 1, None))
        return first, _rows(app)

    first, second = _drive(monkeypatch, paths, script)
    assert first == list("dacbe") and second == list("becad")
