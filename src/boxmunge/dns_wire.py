# SPDX-License-Identifier: Apache-2.0
"""A minimal DNS stub client (RFC 1035): one question per query, over UDP,
retried over TCP when the answer is truncated.

Only what the DNS preflight reads is parsed: A, AAAA, CNAME, NS, SOA (its
owner name) and CAA (RFC 8659). Any other record is kept with its type
number and no value. A reply that is not an answer to the question asked
(another id, not a response, another question) or cannot be parsed raises
DnsError: it is never read as an empty answer.

The stdlib is enough for this, so the root-run server venv takes no DNS
dependency.
"""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from dataclasses import dataclass

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "AAAA": 28, "CAA": 257}
TYPE_NAMES = {number: name for name, number in TYPES.items()}
CLASS_IN = 1
NOERROR, SERVFAIL, NXDOMAIN, REFUSED = 0, 2, 3, 5
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
               5: "REFUSED"}
QUERY_TIMEOUT = 3.0   # seconds, per server address
PORT = 53
_UDP_MAX = 4096
_POINTER_LIMIT = 64   # compression pointers followed in one name
_NAME_MAX = 255       # octets of a name on the wire (RFC 1035), pointers expanded


class DnsError(Exception):
    """No usable answer: the server did not reply, or the reply is malformed."""


class DnsTimeout(DnsError):
    """The server did not answer in time (the caller may skip it from then on)."""


@dataclass(frozen=True)
class Record:
    name: str           # owner, lowercase, no trailing dot
    rtype: str          # "A", "CAA", ... or "TYPE<n>" for one not parsed
    value: object       # str (A, AAAA, CNAME, NS, SOA's mname), (flags, tag, value) for CAA


@dataclass(frozen=True)
class Response:
    rcode: int
    authoritative: bool
    answers: tuple[Record, ...]
    authority: tuple[Record, ...]

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, f"RCODE{self.rcode}")

    def records(self, rtype: str, name: str | None = None) -> list[Record]:
        return [r for r in self.answers
                if r.rtype == rtype and (name is None or r.name == name)]


def printable(text: str, limit: int = 255) -> str:
    """*text* from a reply made safe to show: anything outside printable
    ASCII becomes '?', and it is cut at *limit* characters."""
    return "".join(c if " " <= c <= "~" else "?" for c in text)[:limit]


def _labels(name: str) -> list[bytes]:
    name = name.rstrip(".")
    if not name:
        return []
    try:
        labels = [label.encode("idna") for label in name.split(".")]
    except UnicodeError as e:
        raise DnsError(f"{printable(name)!r} is not a valid domain name") from e
    if any(not all(0x21 <= b <= 0x7E for b in label) for label in labels):
        raise DnsError(f"{printable(name)!r} is not a valid domain name")
    if any(not label or len(label) > 63 for label in labels):
        raise DnsError(f"{name!r} is not a valid domain name")
    return labels


def build_query(qid: int, name: str, rtype: str, *, recursion: bool) -> bytes:
    flags = 0x0100 if recursion else 0
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label for label in _labels(name)) + b"\0"
    return header + qname + struct.pack("!HH", TYPES[rtype], CLASS_IN)


def _name(data: bytes, offset: int) -> tuple[str, int]:
    """The name at *offset* and the offset after it (after the first
    pointer, if it is compressed)."""
    labels: list[str] = []
    end = None
    pointers = 0
    octets = 1  # the root label
    while True:
        if offset >= len(data):
            raise DnsError("truncated name in reply")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsError("truncated compression pointer in reply")
            pointers += 1
            if pointers > _POINTER_LIMIT:
                raise DnsError("compression pointer loop in reply")
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        if length & 0xC0:
            raise DnsError("unsupported label type in reply")
        offset += 1
        if length == 0:
            break
        label = data[offset:offset + length]
        if len(label) != length:
            raise DnsError("truncated label in reply")
        octets += length + 1
        if octets > _NAME_MAX:
            raise DnsError("a name in the reply is longer than 255 octets")
        if not all(0x21 <= b <= 0x7E for b in label):
            raise DnsError("a name in the reply has a label that is not printable ASCII")
        labels.append(label.decode("ascii").lower())
        offset += length
    return ".".join(labels), end if end is not None else offset


def _rdata(data: bytes, rtype: int, start: int, length: int) -> object:
    rdata = data[start:start + length]
    if len(rdata) != length:
        raise DnsError("truncated record data in reply")
    if rtype == TYPES["A"]:
        if length != 4:
            raise DnsError("A record of the wrong length in reply")
        return str(ipaddress.IPv4Address(rdata))
    if rtype == TYPES["AAAA"]:
        if length != 16:
            raise DnsError("AAAA record of the wrong length in reply")
        return str(ipaddress.IPv6Address(rdata))
    if rtype in (TYPES["CNAME"], TYPES["NS"], TYPES["SOA"]):
        return _name(data, start)[0]   # SOA: its mname, the primary server
    if rtype == TYPES["CAA"]:
        if length < 2 or length < 2 + rdata[1]:
            raise DnsError("malformed CAA record in reply")
        tag_end = 2 + rdata[1]
        return (rdata[0],
                printable(rdata[2:tag_end].decode("ascii", errors="replace").lower()),
                printable(rdata[tag_end:].decode("utf-8", errors="replace")))
    return None


def _records(data: bytes, offset: int, count: int) -> tuple[list[Record], int]:
    records = []
    for _ in range(count):
        owner, offset = _name(data, offset)
        if offset + 10 > len(data):
            raise DnsError("truncated record header in reply")
        rtype, _cls, _ttl, length = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        records.append(Record(owner, TYPE_NAMES.get(rtype, f"TYPE{rtype}"),
                              _rdata(data, rtype, offset, length)))
        offset += length
    return records, offset


def parse_response(data: bytes, qid: int, name: str, rtype: str) -> tuple[Response, bool]:
    """(the reply, whether it was truncated). DnsError when it is not a
    well-formed answer to this question."""
    if len(data) < 12:
        raise DnsError("reply shorter than a DNS header")
    rid, flags, qdcount, ancount, nscount, _ar = struct.unpack("!HHHHHH", data[:12])
    if rid != qid or not flags & 0x8000:
        raise DnsError("reply does not answer this query (id or flags differ)")
    if qdcount != 1:
        raise DnsError(f"reply carries {qdcount} questions, not the one asked")
    qname, offset = _name(data, 12)
    if offset + 4 > len(data):
        raise DnsError("truncated question in reply")
    qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
    if (qname, qtype, qclass) != (name.rstrip(".").lower(), TYPES[rtype], CLASS_IN):
        raise DnsError("reply is for another question")
    truncated = bool(flags & 0x0200)
    if truncated:
        return Response(flags & 0xF, bool(flags & 0x0400), (), ()), True
    answers, offset = _records(data, offset + 4, ancount)
    authority, _ = _records(data, offset, nscount)
    return Response(flags & 0xF, bool(flags & 0x0400), tuple(answers), tuple(authority)), False


def _family(server: str) -> int:
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def _udp(server: str, packet: bytes, timeout: float) -> bytes:
    with socket.socket(_family(server), socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, PORT))
        sock.send(packet)
        return sock.recv(_UDP_MAX)


def _recv_exact(sock: socket.socket, count: int, deadline: float) -> bytes:
    data = b""
    while len(data) < count:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise DnsError("TCP connection closed mid-reply")
        data += chunk
    return data


def _tcp(server: str, packet: bytes, timeout: float) -> bytes:
    """The TCP reply, within *timeout* in total: a server dripping bytes
    cannot hold the read past it."""
    deadline = time.monotonic() + timeout
    with socket.create_connection((server, PORT), timeout=timeout) as sock:
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length = struct.unpack("!H", _recv_exact(sock, 2, deadline))[0]
        return _recv_exact(sock, length, deadline)


def query(server: str, name: str, rtype: str, *, recursion: bool,
          timeout: float = QUERY_TIMEOUT) -> Response:
    """Ask *server* (an IP address) one question. DnsError, naming the
    server, when it gives no usable answer."""
    qid = secrets.randbelow(0x10000)
    packet = build_query(qid, name, rtype, recursion=recursion)
    try:
        response, truncated = parse_response(_udp(server, packet, timeout), qid, name, rtype)
        if truncated:
            response, truncated = parse_response(_tcp(server, packet, timeout), qid, name,
                                                 rtype)
            if truncated:
                raise DnsError("the TCP reply is marked truncated too")
    except TimeoutError as e:
        raise DnsTimeout(f"{server} did not answer within {timeout:.3g}s") from e
    except OSError as e:
        raise DnsError(f"{server} cannot be reached: {e.strerror or e}") from e
    except DnsError as e:
        raise DnsError(f"{server}: {e}") from e
    return response
