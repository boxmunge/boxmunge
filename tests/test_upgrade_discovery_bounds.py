# SPDX-License-Identifier: Apache-2.0
"""Discovery reads GitHub's whole release list, page by page, or nothing;
and every exchange, status line and headers included, ends by its deadline."""
from __future__ import annotations

import io
import json
import socket
import threading
import time
from unittest.mock import patch
from urllib.error import URLError

import pytest

from boxmunge import upgrade_discovery as ud
from boxmunge.paths import BoxPaths
from boxmunge.upgrade_discovery import discover_update
from boxmunge.version import write_installed_version

GH = "https://github.com/boxmunge/boxmunge/releases/tag/"
API = "https://api.github.com/repositories/1/releases?per_page=100&page="


def _setup(tmp_path, version="0.3.0"):
    paths = BoxPaths(root=tmp_path / "bm")
    for d in ["config", "upgrade-state", "logs"]:
        (paths.root / d).mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: t\nadmin_email: a@b\n")
    write_installed_version(paths, version, "abc1234")
    paths.blocklist.write_text("{}")
    return paths


class _Page(io.BytesIO):
    def __init__(self, releases: list, next_page: int | None = None,
                 next_url: str | None = None) -> None:
        super().__init__(json.dumps(releases).encode())
        url = next_url or (f"{API}{next_page}" if next_page else None)
        self.headers = {"Link": f'<{url}>; rel="next", <{API}9>; rel="last"'} if url else {}


def _release(version, title=""):
    return {"tag_name": f"v{version}", "name": title or f"v{version}", "body": "",
            "html_url": f"{GH}v{version}", "draft": False, "prerelease": False}


def _via_github(tmp_path, *pages):
    with patch("urllib.request.OpenerDirector.open") as mock_open:
        mock_open.side_effect = [URLError("down"), *pages]
        result = discover_update(_setup(tmp_path), mode="security")
    return result, mock_open


class TestGitHubPages:
    def test_a_breaking_release_on_a_later_page_still_blocks(self, tmp_path):
        """30-odd newer releases push the breaking one off the first page."""
        newer = [_release(f"0.4.{n}", f"v0.4.{n} [security]") for n in range(40, 0, -1)]
        result, mock_open = _via_github(
            tmp_path, _Page(newer, next_page=2),
            _Page([_release("0.4.0", "v0.4.0 [breaking]"), _release("0.3.0")]))
        assert mock_open.call_count == 3
        assert result["action"] == "up_to_date"
        assert result["blocked"]["version"] == "0.4.40"
        assert result["blocked"]["reason"] == {"breaking_release": "0.4.0"}

    def test_the_first_request_asks_for_full_pages(self, tmp_path):
        _, mock_open = _via_github(tmp_path, _Page([_release("0.3.0")]))
        assert mock_open.call_args_list[1].args[0].full_url.endswith("/releases?per_page=100")

    def test_a_next_page_off_githubs_api_is_an_error(self, tmp_path):
        result, mock_open = _via_github(
            tmp_path, _Page([_release("0.3.1", "v0.3.1 [security]")],
                            next_url="https://example.com/releases?page=2"))
        assert result["action"] == "error"
        assert "not on its API" in result["message"]
        assert mock_open.call_count == 2

    def test_a_list_past_the_page_limit_is_an_error(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ud, "GITHUB_MAX_PAGES", 3)
        pages = [_Page([_release(f"0.3.{n}", f"v0.3.{n} [security]")], next_page=n + 1)
                 for n in range(1, 4)]
        result, _ = _via_github(tmp_path, *pages)
        assert result["action"] == "error"
        assert "runs past 3 pages" in result["message"]

    def test_the_byte_limit_covers_every_page(self, tmp_path, monkeypatch):
        page = _Page([_release("0.3.1", "v0.3.1 [security]")], next_page=2)
        monkeypatch.setattr(ud, "GITHUB_MAX_BYTES", len(page.getvalue()) + 10)
        result, _ = _via_github(tmp_path, page, _Page([_release("0.3.0")]))
        assert result["action"] == "error"
        assert "larger than" in result["message"]


def _trickling_server() -> tuple[socket.socket, threading.Event]:
    """A server that sends a status line, then one header byte every 0.2 s
    for a minute: never idle long enough for a per-read timeout."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(65536)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                    for _ in range(300):
                        if stop.is_set():
                            break
                        conn.sendall(b"a")
                        time.sleep(0.2)
                except OSError:
                    pass
    threading.Thread(target=serve, daemon=True).start()
    return listener, stop


def test_a_trickling_answer_ends_at_the_deadline(tmp_path, monkeypatch):
    listener, stop = _trickling_server()
    port = listener.getsockname()[1]
    monkeypatch.setenv("BOXMUNGE_VERSION_CHECK_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setattr(ud, "ENDPOINT_DEADLINE", 1)
    monkeypatch.setattr(ud, "GITHUB_DEADLINE", 1)
    monkeypatch.setattr(ud, "RELEASES_URL", f"http://127.0.0.1:{port}/releases")
    started = time.monotonic()
    try:
        result = discover_update(_setup(tmp_path), mode="security")
    finally:
        stop.set()
        listener.close()
    assert time.monotonic() - started < 10
    assert result["action"] == "error"
    assert "did not finish within 1s" in result["message"]


@pytest.mark.parametrize("seconds", [1])
def test_the_deadline_covers_the_status_line_and_headers(seconds):
    from boxmunge.http_read import Deadline, ReadDeadline
    import urllib.request
    listener, stop = _trickling_server()
    url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
    started = time.monotonic()
    try:
        with Deadline(seconds) as deadline, pytest.raises(ReadDeadline):
            deadline.open(deadline.opener(), urllib.request.Request(url), timeout=10)
    finally:
        stop.set()
        listener.close()
    assert time.monotonic() - started < seconds + 5
