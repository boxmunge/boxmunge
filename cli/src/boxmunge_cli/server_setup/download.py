# SPDX-License-Identifier: Apache-2.0
"""Streaming HTTPS download that is never silent about a wait.

Any download server-setup does that can take noticeable time goes through
stream_download: it says what is being fetched before it starts, shows
progress while it runs (live on a terminal, a line every few seconds when
output is a log or an agent), says how long it took, and turns a stall or a
network error into a message that names the URL and the way out.
"""

from __future__ import annotations

import http.client
import io
import sys
import time
import urllib.request
from typing import Callable, TextIO

from boxmunge_cli import __version__

STALL_SECONDS = 30
NON_TTY_INTERVAL = 10.0
_TTY_INTERVAL = 0.2
_CHUNK = 64 * 1024
_MB = 1024 * 1024


class DownloadError(Exception):
    """Raised when a download fails, stalls or exceeds its size cap."""


def _progress(done: int, total: int | None) -> str:
    if total:
        return f"  {done / _MB:.1f} / {total / _MB:.1f} MB ({100 * done // total}%)"
    return f"  {done / _MB:.1f} MB"


def _is_timeout(e: OSError) -> bool:
    return isinstance(e, TimeoutError) or isinstance(getattr(e, "reason", None), TimeoutError)


def stream_download(url: str, sink: Callable[[bytes], None], *, max_bytes: int,
                    notice: str | None = None, quiet: bool = False,
                    opener=urllib.request.urlopen,
                    clock: Callable[[], float] = time.monotonic,
                    stderr: TextIO | None = None) -> int:
    """GET url, passing each chunk to sink. Returns the bytes received.

    quiet suppresses all output (for small assets that finish instantly);
    errors are raised either way.
    """
    out = stderr if stderr is not None else sys.stderr
    if quiet:
        out = io.StringIO()
    if not url.startswith("https://"):
        raise DownloadError(f"Refusing non-HTTPS URL: {url}")
    if notice:
        print(notice, file=out, flush=True)
    tty = out.isatty()
    req = urllib.request.Request(url, headers={"User-Agent": f"boxmunge-cli/{__version__}"})
    started = last = clock()
    shown = False
    done = 0
    try:
        with opener(req, timeout=STALL_SECONDS) as resp:
            length = resp.headers.get("Content-Length")
            total = int(length) if length and length.isdigit() else None
            while chunk := resp.read(_CHUNK):
                done += len(chunk)
                if done > max_bytes:
                    raise DownloadError(f"Download too large (over {max_bytes // _MB} MB): {url}")
                sink(chunk)
                now = clock()
                if now - last >= (_TTY_INTERVAL if tty else NON_TTY_INTERVAL) or not shown and tty:
                    last, shown = now, True
                    out.write(("\r" if tty else "") + _progress(done, total) + ("" if tty else "\n"))
                    out.flush()
    except http.client.HTTPException as e:
        raise DownloadError(f"Download failed, connection dropped ({e!r}): {url}. "
                            "Check your connection and re-run.") from e
    except OSError as e:
        if _is_timeout(e):
            raise DownloadError(
                f"Download stalled (no data for {STALL_SECONDS} s): {url}. "
                "Check your connection and re-run.") from e
        raise DownloadError(f"Download failed: {url}: {e}") from e
    if total is not None and done != total:
        # http.client returns a short body on early EOF instead of raising.
        raise DownloadError(f"Download truncated ({done} of {total} bytes): {url}. "
                            "Check your connection and re-run.")
    if tty and shown:
        out.write("\r" + " " * 60 + "\r")
    print(f"  fetched {done / _MB:.1f} MB in {clock() - started:.0f} s", file=out, flush=True)
    return done
