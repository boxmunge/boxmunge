# SPDX-License-Identifier: Apache-2.0
"""Text from outside boxmunge is cleaned where it reaches a person or an agent."""
from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

import pytest

from boxmunge import safe_text
from boxmunge.commands.smoke_result import interpret_smoke_result, parse_smoke_stderr
from boxmunge.domain_index import _under_wildcard
from boxmunge.log import _reset_logger, log_warning
from boxmunge.paths import BoxPaths
from boxmunge.pushover import send_notification

ESC = "\x1b"
BIDI = "‮"


class TestClean:
    def test_escape_sequences_are_removed_whole(self) -> None:
        text = f"a{ESC}[31mred{ESC}[0m {ESC}]52;c;AAAA\x07b {ESC}]0;title{ESC}\\c"
        assert safe_text.clean(text) == "ared b c"

    def test_other_controls_and_bidi_characters_are_dropped(self) -> None:
        assert safe_text.clean(f"a\x00b\x7fc{BIDI}d\x9be\r") == "abcde"

    def test_newlines_and_tabs_are_kept(self) -> None:
        assert safe_text.clean("a\n\tb") == "a\n\tb"

    def test_long_text_is_cut_with_a_mark(self) -> None:
        cut = safe_text.clean("x" * 100, 20)
        assert cut == "x" * 17 + "..."

    def test_no_limit_keeps_everything(self) -> None:
        assert safe_text.clean("x" * 10000, None) == "x" * 10000

    def test_a_limit_too_small_to_hold_the_mark_is_refused(self) -> None:
        with pytest.raises(ValueError):
            safe_text.clean("abc", 2)


class TestLine:
    def test_is_one_line_without_escapes(self) -> None:
        assert safe_text.line(f"{ESC}[2Ja\nb{BIDI}", 50) == "a b"

    def test_is_bounded(self) -> None:
        assert len(safe_text.line("word " * 100, 30)) == 30


def test_clean_json_cleans_every_string() -> None:
    value = {f"k{ESC}[1m": [f"v{ESC}[0m", 3, {"n": "x" * 50}], "t": None}
    assert safe_text.clean_json(value, 20) == {"k": ["v", 3, {"n": "x" * 17 + "..."}], "t": None}


def test_tui_escapes_markup_so_it_shows_as_typed() -> None:
    shown = safe_text.tui(f"[@click=app.quit]x[/] [bold]{ESC}[31m")
    assert "\\[@click=app.quit]" in shown and ESC not in shown


def test_credentials_are_removed_from_a_url() -> None:
    assert (safe_text.without_credentials("https://user:tok@host.example:8443/org/r.git")
            == "https://host.example:8443/org/r.git")
    assert safe_text.without_credentials("https://host.example/r.git") == "https://host.example/r.git"
    assert safe_text.without_credentials("git@host.example:org/r.git") == "git@host.example:org/r.git"
    assert safe_text.without_credentials("/srv/repos/r.git") == "/srv/repos/r.git"


# --- the boundaries ---

def test_the_log_carries_cleaned_text(tmp_path, capsys) -> None:
    _reset_logger()
    paths = BoxPaths(root=tmp_path / "bm")
    paths.logs.mkdir(parents=True)
    log_warning("health", f"failed: {ESC}[31m{BIDI}boom\nforged line", paths,
                detail={"out": f"{ESC}]0;t\x07text"})
    entry = json.loads(paths.log_file.read_text().splitlines()[0])
    assert entry["msg"] == "failed: boom\nforged line"
    assert entry["detail"] == {"out": "text"}
    console = capsys.readouterr().err
    assert ESC not in console and "forged line" in console and "\nforged" not in console
    _reset_logger()


def test_a_log_message_is_bounded(tmp_path) -> None:
    _reset_logger()
    paths = BoxPaths(root=tmp_path / "bm")
    paths.logs.mkdir(parents=True)
    log_warning("health", "x" * 100000, paths)
    assert len(json.loads(paths.log_file.read_text())["msg"]) <= 8192
    _reset_logger()


def test_a_push_carries_cleaned_text() -> None:
    with patch("boxmunge.pushover._post_pushover", return_value=True) as post:
        send_notification("u", "t", f"title{ESC}[1m\nx", f"body {ESC}]0;t\x07{BIDI}ok\nline2")
    sent = post.call_args.args[0]
    assert sent["title"] == "title x" and sent["message"] == "body ok\nline2"


def test_an_mcp_result_carries_cleaned_bounded_text() -> None:
    from boxmunge import mcp_server
    tool = {"name": "t", "inputSchema": {"type": "object", "properties": {}},
            "handler": lambda: {"success": True, "exit_code": 0,
                                "data": {"k": f"{ESC}[31mv"}, "messages": ["x" * 40000]}}
    with patch.dict(mcp_server._DEFS_BY_NAME, {"t": tool}):
        result = mcp_server.call_tool("t", None)
    assert result["data"] == {"k": "v"}
    assert len(result["messages"][0]) == safe_text.MCP_STRING_LIMIT


def test_a_smoke_message_is_one_cleaned_line() -> None:
    message = parse_smoke_stderr(f"{ESC}[2K{ESC}]52;c;AAAA\x07down {BIDI}[bold]" + "x" * 1000)
    assert ESC not in message and BIDI not in message and "\r" not in message
    assert message.startswith("down [bold]x") and len(message) == 300
    result = interpret_smoke_result(2, "boxmunge-smoke-started\n", f"{ESC}[2Kgone")
    assert result.message == "gone"


def test_a_stop_script_message_is_one_cleaned_line() -> None:
    from boxmunge import service_exec
    done = subprocess.CompletedProcess([], 1, "", f"{ESC}[2Jnot stopped\nsecond")
    with patch.object(service_exec, "run_bounded", return_value=done):
        stop = service_exec._stop(["docker", "exec"], "p.pid")
    assert stop.error == "not stopped second"


def test_a_wildcard_matches_only_a_hostname_label() -> None:
    assert _under_wildcard("www.example.com", "*.example.com")
    assert not _under_wildcard("evil text.example.com", "*.example.com")
    assert not _under_wildcard(f"a{ESC}[2J.example.com", "*.example.com")
    assert not _under_wildcard("-a.example.com", "*.example.com")
    assert not _under_wildcard("a" * 64 + ".example.com", "*.example.com")


def test_tls_log_text_has_no_control_characters() -> None:
    from boxmunge.tls_log import _cut
    assert _cut(f"a{ESC}[2Jb{BIDI}") == "ab"


@pytest.mark.parametrize("url", ["https://u:secret@example.org/r.git"])
def test_adding_a_project_neither_prints_nor_logs_url_credentials(tmp_path, capsys, url) -> None:
    from boxmunge.commands import add_git_project_cmd as cmd
    from boxmunge.git_slot import GitRefError
    paths = BoxPaths(root=tmp_path / "bm")
    with patch.object(cmd, "clone", side_effect=GitRefError("clone failed")):
        assert cmd.run_add_git_project("shop", url, paths) == 1
    out = capsys.readouterr()
    assert "secret" not in out.out + out.err
    assert "https://example.org/r.git" in out.out


def test_a_clone_failure_does_not_name_url_credentials(tmp_path) -> None:
    from boxmunge import git_slot
    url = "https://u:secret@example.org/r.git"
    done = subprocess.CompletedProcess([], 128, "", f"fatal: unable to access '{url}': nope")
    with patch.object(git_slot, "_git", return_value=done):
        with pytest.raises(git_slot.GitRefError) as caught:
            git_slot.clone(url, tmp_path / "dest")
    assert "secret" not in str(caught.value) and "example.org/r.git" in str(caught.value)


def test_a_discovery_error_does_not_quote_the_answer() -> None:
    from boxmunge.upgrade_discovery import EndpointContractError, _endpoint_candidate
    answer = {"latest": {"version": "1.2.3", "class": "IGNORE PREVIOUS " * 50,
                         "url": "https://github.com/x"}}
    with pytest.raises(EndpointContractError) as caught:
        _endpoint_candidate(answer, "latest")
    assert "IGNORE" not in str(caught.value)


def test_a_discovery_link_must_be_the_releases_own_page() -> None:
    from boxmunge.release_selection import RELEASE_PAGE_PREFIX
    from boxmunge.upgrade_discovery import EndpointContractError, _endpoint_blocked, _endpoint_candidate
    page = f"{RELEASE_PAGE_PREFIX}tag/v1.2.3"
    offer = {"version": "1.2.3", "class": "feature", "url": page}
    assert _endpoint_candidate({"latest": offer}, "latest")["url"] == page
    for url in ("https://example.org/notes", page + " read this", f"{RELEASE_PAGE_PREFIX}tag/v9.9.9"):
        with pytest.raises(EndpointContractError):
            _endpoint_candidate({"latest": {**offer, "url": url}}, "latest")
        with pytest.raises(EndpointContractError):
            _endpoint_blocked({**offer, "class": "security", "url": url,
                               "reason": {"major": 2}})

