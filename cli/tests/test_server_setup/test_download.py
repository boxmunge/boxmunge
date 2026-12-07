# SPDX-License-Identifier: Apache-2.0
"""Streaming download helper: every wait is announced, progress is honest."""

import io

import pytest

from boxmunge_cli.server_setup.download import (
    NON_TTY_INTERVAL,
    STALL_SECONDS,
    DownloadError,
    stream_download,
)

URL = "https://example.com/big.bin"
CHUNK = 64 * 1024


class _Resp:
    def __init__(self, body: bytes, length: bool = True, fail: Exception | None = None) -> None:
        self._io = io.BytesIO(body)
        self.headers = {"Content-Length": str(len(body))} if length else {}
        self._fail = fail

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None

    def read(self, n: int) -> bytes:
        if self._fail:
            raise self._fail
        return self._io.read(n)


class _Opener:
    def __init__(self, resp: _Resp | Exception) -> None:
        self.resp, self.timeout, self.url = resp, None, None

    def __call__(self, req, timeout=None):
        self.timeout, self.url = timeout, req.full_url
        if isinstance(self.resp, Exception):
            raise self.resp
        return self.resp


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class _Clock:
    """Advances one second per reading."""
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        self.t += 1.0
        return self.t


def _run(resp, stderr=None, notice=None, max_bytes=10**9, clock=None):
    out = stderr if stderr is not None else io.StringIO()
    got = bytearray()
    opener = _Opener(resp)
    kw = {"clock": clock} if clock else {}
    n = stream_download(URL, got.extend, max_bytes=max_bytes, notice=notice,
                        opener=opener, stderr=out, **kw)
    return n, bytes(got), out.getvalue(), opener


def test_notice_printed_before_any_bytes() -> None:
    _, _, out, _ = _run(_Resp(b"x" * 10), notice="Fetching cosign (one time only)")
    assert out.startswith("Fetching cosign (one time only)")


def test_returns_bytes_and_delivers_them_to_the_sink() -> None:
    n, got, _, _ = _run(_Resp(b"abc" * 100))
    assert (n, got) == (300, b"abc" * 100)


def test_non_tty_progress_is_rate_limited() -> None:
    body = b"x" * (CHUNK * 25)
    _, _, out, _ = _run(_Resp(body), clock=_Clock())
    progress = [ln for ln in out.splitlines() if "MB" in ln and "fetched" not in ln]
    assert 1 <= len(progress) <= 3, out
    assert "fetched" in out.splitlines()[-1]


def test_tty_progress_shows_percent_and_mb() -> None:
    _, _, out, _ = _run(_Resp(b"x" * (CHUNK * 4)), stderr=_Tty())
    assert "\r" in out and "%" in out and "MB" in out


def test_unknown_length_shows_mb_without_percent() -> None:
    _, _, out, _ = _run(_Resp(b"x" * (CHUNK * 4), length=False), stderr=_Tty())
    assert "MB" in out and "%" not in out


def test_max_bytes_exceeded_raises_naming_url() -> None:
    with pytest.raises(DownloadError, match="too large") as e:
        _run(_Resp(b"x" * 1000), max_bytes=500)
    assert URL in str(e.value)


def test_non_https_refused() -> None:
    with pytest.raises(DownloadError, match="non-HTTPS"):
        stream_download("http://example.com/x", lambda b: None, max_bytes=10,
                        opener=_Opener(_Resp(b"")), stderr=io.StringIO())


def test_stall_is_reported_with_url_and_rerun_advice() -> None:
    with pytest.raises(DownloadError, match="stalled") as e:
        _run(_Resp(b"", fail=TimeoutError("timed out")))
    assert URL in str(e.value) and "re-run" in str(e.value)


def test_oserror_names_url_and_cause() -> None:
    with pytest.raises(DownloadError, match="boom") as e:
        stream_download(URL, lambda b: None, max_bytes=10,
                        opener=_Opener(OSError("boom")), stderr=io.StringIO())
    assert URL in str(e.value)


def test_truncated_body_is_an_error_not_a_short_success() -> None:
    resp = _Resp(b"x" * 100)
    resp.headers["Content-Length"] = "5000"
    with pytest.raises(DownloadError, match="truncated") as e:
        _run(resp)
    assert URL in str(e.value) and "re-run" in str(e.value)


def test_dropped_chunked_response_is_a_download_error() -> None:
    import http.client
    with pytest.raises(DownloadError, match="connection dropped") as e:
        _run(_Resp(b"", fail=http.client.IncompleteRead(b"partial")))
    assert URL in str(e.value)


def test_quiet_prints_nothing_even_on_a_terminal() -> None:
    out = _Tty()
    stream_download(URL, lambda b: None, max_bytes=10**9, quiet=True,
                    opener=_Opener(_Resp(b"x" * (CHUNK * 4))), stderr=out)
    assert out.getvalue() == ""


def test_opener_called_with_stall_timeout() -> None:
    _, _, _, opener = _run(_Resp(b"x"))
    assert opener.timeout == STALL_SECONDS == 30
    assert opener.url == URL
    assert NON_TTY_INTERVAL == 10.0
