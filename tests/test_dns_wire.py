# SPDX-License-Identifier: Apache-2.0
"""dns_wire: queries are built as RFC 1035 says, and replies parse, or
raise DnsError, never pass for an empty answer."""
from __future__ import annotations

import socket
import struct

import pytest

from boxmunge import dns_wire
from boxmunge.dns_wire import DnsError, build_query, parse_response


def _qname(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def _rr(owner: bytes, rtype: int, rdata: bytes) -> bytes:
    return owner + struct.pack("!HHIH", rtype, 1, 300, len(rdata)) + rdata


def _reply(qid: int, name: str, qtype: int, answers: list[bytes], *, flags: int = 0x8180,
           qdcount: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", qid, flags, qdcount, len(answers), 0, 0)
    return header + _qname(name) + struct.pack("!HH", qtype, 1) + b"".join(answers)


POINTER_TO_QNAME = b"\xc0\x0c"   # the question's name, at offset 12


def test_a_query_asks_one_question_with_recursion_as_asked() -> None:
    packet = build_query(0x1234, "www.Example.com.", "AAAA", recursion=False)
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    assert (qid, flags, qd, an, ns, ar) == (0x1234, 0, 1, 0, 0, 0)
    assert packet[12:] == _qname("www.Example.com") + struct.pack("!HH", 28, 1)
    assert struct.unpack("!H", build_query(1, "a.b", "A", recursion=True)[2:4])[0] == 0x0100


def test_addresses_cname_and_caa_parse_through_compression() -> None:
    target = _qname("edge.cdn.net")
    data = _reply(7, "www.example.com", 1, [
        _rr(POINTER_TO_QNAME, 5, target),
        _rr(target, 1, socket.inet_aton("203.0.113.10")),
    ])
    response, truncated = parse_response(data, 7, "www.example.com", "A")
    assert not truncated
    assert [(r.name, r.rtype, r.value) for r in response.answers] == [
        ("www.example.com", "CNAME", "edge.cdn.net"), ("edge.cdn.net", "A", "203.0.113.10")]

    caa = bytes([0, 5]) + b"issue" + b"letsencrypt.org"
    six = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    response, _ = parse_response(_reply(8, "example.com", 257, [
        _rr(POINTER_TO_QNAME, 257, caa)]), 8, "example.com", "CAA")
    assert response.records("CAA")[0].value == (0, "issue", "letsencrypt.org")
    response, _ = parse_response(_reply(9, "example.com", 28, [
        _rr(POINTER_TO_QNAME, 28, six)]), 9, "example.com", "AAAA")
    assert response.records("AAAA")[0].value == "2001:db8::1"


@pytest.mark.parametrize("data, why", [
    (_reply(8, "example.com", 1, []), "id"),
    (_reply(7, "example.com", 1, [], flags=0x0100), "flags"),
    (_reply(7, "other.com", 1, []), "another question"),
    (_reply(7, "example.com", 1, [], qdcount=2), "questions"),
    (_reply(7, "example.com", 1, [_rr(POINTER_TO_QNAME, 1, b"\x01\x02")]), "wrong length"),
    (_reply(7, "example.com", 1, [_rr(b"\xc0\xff", 1, b"\0\0\0\0")]), "truncated"),
    (b"\0\x07", "shorter"),
], ids=["id", "not-a-response", "other-question", "two-questions", "short-a",
        "pointer-past-end", "short-header"])
def test_a_reply_that_is_not_an_answer_raises(data: bytes, why: str) -> None:
    with pytest.raises(DnsError, match=why):
        parse_response(data, 7, "example.com", "A")


def test_a_compression_loop_raises() -> None:
    loop = _reply(7, "example.com", 1, []) + _rr(b"\xc0\x1d", 1, b"\0\0\0\0")
    data = loop[:6] + struct.pack("!H", 1) + loop[8:]   # ancount 1, owner points at itself
    with pytest.raises(DnsError, match="loop|truncated"):
        parse_response(data, 7, "example.com", "A")


def test_a_truncated_udp_reply_is_asked_again_over_tcp(monkeypatch) -> None:
    sent = []

    def udp(server, packet, timeout):
        qid = struct.unpack("!H", packet[:2])[0]
        sent.append(("udp", qid))
        return _reply(qid, "example.com", 1, [], flags=0x8380)

    def tcp(server, packet, timeout):
        qid = struct.unpack("!H", packet[:2])[0]
        sent.append(("tcp", qid))
        return _reply(qid, "example.com", 1,
                      [_rr(POINTER_TO_QNAME, 1, socket.inet_aton("203.0.113.10"))])

    monkeypatch.setattr(dns_wire, "_udp", udp)
    monkeypatch.setattr(dns_wire, "_tcp", tcp)
    response = dns_wire.query("192.0.2.53", "example.com", "A", recursion=True)
    assert [kind for kind, _ in sent] == ["udp", "tcp"]
    assert response.records("A")[0].value == "203.0.113.10"


def test_a_server_that_does_not_answer_is_named(monkeypatch) -> None:
    def silent(server, packet, timeout):
        raise TimeoutError

    monkeypatch.setattr(dns_wire, "_udp", silent)
    with pytest.raises(DnsError, match="192.0.2.53 did not answer"):
        dns_wire.query("192.0.2.53", "example.com", "A", recursion=True)


def test_a_tcp_reply_dripping_bytes_is_cut_at_the_total_timeout(monkeypatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(dns_wire.time, "monotonic", lambda: clock[0])

    class Drip:
        def settimeout(self, t):
            assert t > 0
        def recv(self, n):
            clock[0] += 2.0
            return b"\x00"
    with pytest.raises(TimeoutError):
        dns_wire._recv_exact(Drip(), 100, deadline=5.0)


def test_a_name_with_a_non_ascii_byte_is_a_dns_error_not_a_crash() -> None:
    ns = _rr(POINTER_TO_QNAME, 2, b"\x03ns\x80\x04evil\x03com\x00")
    with pytest.raises(DnsError, match="not printable ASCII"):
        parse_response(_reply(5, "example.com", 2, [ns]), 5, "example.com", "NS")
    with pytest.raises(DnsError, match="not a valid domain name"):
        dns_wire.query("192.0.2.1", "ns�.example.com", "A", recursion=True)


def test_a_name_with_a_control_character_is_refused() -> None:
    ns = _rr(POINTER_TO_QNAME, 2, b"\x04ns1\n\x03com\x00")
    with pytest.raises(DnsError):
        parse_response(_reply(5, "example.com", 2, [ns]), 5, "example.com", "NS")


def test_a_caa_value_with_control_characters_is_made_printable_and_bounded() -> None:
    value = b"evil.ca\nWhy: run x\x1b[2J" + b"z" * 400
    caa = bytes([0, 5]) + b"issue" + value
    response, _ = parse_response(_reply(8, "example.com", 257, [
        _rr(POINTER_TO_QNAME, 257, caa)]), 8, "example.com", "CAA")
    shown = response.records("CAA")[0].value[2]
    assert shown.startswith("evil.ca?Why: run x?[2J") and len(shown) == 255
    assert shown.isprintable()


def test_an_outbound_name_with_a_control_character_is_refused() -> None:
    with pytest.raises(DnsError, match="not a valid domain name"):
        build_query(1, "a\nb.example.com", "A", recursion=True)


def test_a_name_longer_than_255_octets_is_refused() -> None:
    long_name = b"".join(b"\x3f" + b"a" * 63 for _ in range(4)) + b"\x00"   # 257 octets
    ns = _rr(POINTER_TO_QNAME, 2, long_name)
    with pytest.raises(DnsError, match="255 octets"):
        parse_response(_reply(5, "example.com", 2, [ns]), 5, "example.com", "NS")


def test_a_name_of_255_octets_still_parses() -> None:
    name = b"".join(b"\x3f" + b"a" * 63 for _ in range(3)) + b"\x3d" + b"b" * 61 + b"\x00"
    assert len(name) == 255
    ns = _rr(POINTER_TO_QNAME, 2, name)
    parse_response(_reply(5, "example.com", 2, [ns]), 5, "example.com", "NS")


def test_a_pointer_expanding_past_255_octets_is_refused() -> None:
    run = b"".join(b"\x01a" for _ in range(130)) + b"\x00"   # 261 octets once decoded
    first = _rr(run, 65280, b"")
    ptr = _rr(b"\xc0" + bytes([12 + len(_qname("example.com")) + 4]), 5, POINTER_TO_QNAME)
    with pytest.raises(DnsError, match="255 octets"):
        parse_response(_reply(5, "example.com", 5, [first, ptr]), 5, "example.com", "CNAME")
