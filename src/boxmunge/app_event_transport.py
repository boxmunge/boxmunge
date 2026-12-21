# SPDX-License-Identifier: Apache-2.0
"""Async HTTP SSE input on a checked, inode-pinned app socket.

All providers share one I/O loop; four bounded connect workers perform the
kernel identity check. Header/framing limits apply before reading event data.
"""
import asyncio
import re

from boxmunge.app_socket import connect
from boxmunge.app_transport import TransportError

TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
HEADER_LIMIT = 32768


class EventConnection:
    def __init__(self, reader, writer, *, chunked=False, length=None):
        self.reader, self.writer = reader, writer
        self.chunked, self.length = chunked, length
        self.loop, self.closed = asyncio.get_running_loop(), False

    @classmethod
    async def connect(cls, path, uid, gid, target, headers, *, executor=None, connector=None):
        peer, writer, opened = None, None, False
        try:
            async with asyncio.timeout(2):
                loop = asyncio.get_running_loop()
                pending = loop.run_in_executor(executor, lambda: (connector or connect)(path, uid=uid, gid=gid, timeout=2))
                try:
                    peer = await asyncio.shield(pending)
                except BaseException:
                    def discard(future):
                        if not future.cancelled() and future.exception() is None:
                            future.result().close()
                    pending.add_done_callback(discard)
                    raise
                peer.setblocking(False)
                reader, writer = await asyncio.open_connection(sock=peer, limit=HEADER_LIMIT)
                lines = [f"GET {target} HTTP/1.1", "Host: app", "Accept: text/event-stream", "Connection: close"]
                lines.extend(f"{name}: {value}" for name, value in headers.items())
                writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
                await writer.drain()
                raw = await reader.readuntil(b"\r\n\r\n")
                fields = _headers(raw)
                result = cls(reader, writer, chunked=fields.get(b"transfer-encoding") == b"chunked",
                             length=int(fields[b"content-length"]) if b"content-length" in fields else None)
                opened = True
                return result
        except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            raise TransportError("App event listener failed its two-second admission or returned invalid HTTP headers.") from exc
        finally:
            # On success the connection owns the writer. On cancellation or
            # refused admission, close it here without racing a reader.
            if not opened:
                if writer is not None:
                    writer.close()
                elif peer is not None:
                    peer.close()

    async def _read(self, size):
        try:
            return await asyncio.wait_for(self.reader.read(size), 90)
        except (OSError, TimeoutError) as exc:
            if self.closed and isinstance(exc, OSError) and not isinstance(exc, TimeoutError):
                return b""
            raise TransportError("App event stream disconnected or exceeded its 90-second idle deadline.") from exc

    async def _line(self):
        try:
            return await asyncio.wait_for(self.reader.readuntil(b"\r\n"), 90)
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            if self.closed and isinstance(exc, (OSError, asyncio.IncompleteReadError)) and not isinstance(exc, TimeoutError):
                return b""
            raise TransportError("App event stream has invalid or incomplete chunk framing.") from exc

    async def chunks(self):
        try:
            if self.chunked:
                async for data in self._chunked():
                    yield data
                return
            remaining = self.length
            while not self.closed and (remaining is None or remaining > 0):
                data = await self._read(4096 if remaining is None else min(4096, remaining))
                if not data:
                    if self.closed:
                        return
                    if remaining:
                        raise TransportError("App event stream ended before its declared length.")
                    return
                if remaining is not None:
                    remaining -= len(data)
                yield data
        finally:
            self.close()
            try:
                await asyncio.wait_for(self.writer.wait_closed(), 1)
            except (OSError, TimeoutError):
                pass

    async def _chunked(self):
        while not self.closed:
            line = await self._line()
            if self.closed and not line:
                return
            size = line[:-2].split(b";", 1)[0].rstrip(b" \t")
            if len(line) > 1024 or not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size):
                raise TransportError("App event stream has invalid chunk sizes.")
            remaining = int(size, 16)
            if not remaining:
                total = 0
                while True:
                    trailer = await self._line()
                    if self.closed and not trailer:
                        return
                    total += len(trailer)
                    if total > HEADER_LIMIT:
                        raise TransportError("App event stream trailers exceed 32 KiB.")
                    if trailer == b"\r\n":
                        return
            while remaining:
                data = await self._read(min(4096, remaining))
                if not data:
                    if self.closed:
                        return
                    raise TransportError("App event stream has an incomplete chunk.")
                remaining -= len(data)
                yield data
            try:
                ending = await asyncio.wait_for(self.reader.readexactly(2), 90)
            except (OSError, TimeoutError, asyncio.IncompleteReadError) as exc:
                if self.closed and isinstance(exc, (OSError, asyncio.IncompleteReadError)) and not isinstance(exc, TimeoutError):
                    return
                raise TransportError("App event stream has an incomplete chunk ending.") from exc
            if ending != b"\r\n":
                raise TransportError("App event stream has an invalid chunk ending.")

    def close(self):
        if not self.closed:
            self.closed = True
            if self.loop.is_running():
                self.loop.call_soon_threadsafe(self.writer.close)
            else:
                self.writer.close()


def _headers(raw):
    if len(raw) > HEADER_LIMIT:
        raise ValueError("oversized headers")
    lines = raw[:-4].split(b"\r\n")
    status = lines.pop(0).split(b" ", 2)
    if len(status) < 2 or status[0] not in (b"HTTP/1.0", b"HTTP/1.1") or status[1] != b"200":
        raise ValueError("SSE requires HTTP 200; redirects are refused")
    if len(lines) > 100:
        raise ValueError("too many headers")
    fields = {}
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or not TOKEN.fullmatch(name) or any(byte < 32 and byte != 9 or byte > 126 for byte in value):
            raise ValueError("invalid header")
        name, value = name.lower(), value.strip(b" \t").lower()
        if name in (b"content-type", b"content-length", b"transfer-encoding", b"content-encoding"):
            if name in fields:
                raise ValueError("duplicate framing header")
            fields[name] = value
    if fields.get(b"content-type", b"").split(b";", 1)[0].strip() != b"text/event-stream":
        raise ValueError("SSE content type required")
    if fields.get(b"content-encoding") not in (None, b"identity"):
        raise ValueError("compressed stream")
    if b"transfer-encoding" in fields and (fields[b"transfer-encoding"] != b"chunked" or b"content-length" in fields):
        raise ValueError("ambiguous or unsupported body framing")
    if b"content-length" in fields and (not re.fullmatch(rb"[0-9]{1,19}", fields[b"content-length"]) or
                                         int(fields[b"content-length"]) > 2**63 - 1):
        raise ValueError("invalid body length")
    return fields
