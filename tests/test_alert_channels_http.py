# SPDX-License-Identifier: Apache-2.0
"""alert_channels.http.post: the one POST every alert channel sends with."""
from __future__ import annotations

import socket
import time

import pytest

from boxmunge.alert_channels import http
from boxmunge.alert_channels.http import DeliveryError, RateLimited, post, post_accepted
from tests.alert_channels_net import Net, answer

PUBLIC = "93.184.216.34"
URL = "https://hooks.example.com/in/PathSecret42?k=QuerySecret"


@pytest.fixture
def net(monkeypatch):
    return Net(dns={"hooks.example.com": [PUBLIC]}).install(monkeypatch)


def _refused(url, net, allow_private=False) -> str:
    with pytest.raises(DeliveryError) as e:
        post(url, b"{}", {}, allow_private=allow_private)
    assert net.connects == []
    return e.value.reason


def test_posts_to_the_vetted_address_with_sni_for_the_name(net):
    got = post(URL, b'{"a":1}', {"Content-Type": "application/json"}, allow_private=False)
    assert got.status == 200 and got.body == b"{}"
    assert net.connects == [(PUBLIC, 443)]
    assert net.server_names == ["hooks.example.com"]
    request = net.sent.decode()
    assert request.startswith("POST /in/PathSecret42?k=QuerySecret HTTP/1.1\r\n")
    assert "Host: hooks.example.com\r\n" in request and request.endswith('{"a":1}')


def test_dns_is_asked_once_and_the_connection_uses_that_answer(net, monkeypatch):
    """Rebinding: a second lookup that would answer 127.0.0.1 is never made."""
    import socket
    answers = iter([[PUBLIC], ["127.0.0.1"]])
    real = net.getaddrinfo

    def rebinding(host, port, *a, **k):
        net.dns[host] = next(answers)
        return real(host, port, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    post(URL, b"{}", {}, allow_private=False)
    assert net.lookups == ["hooks.example.com"]
    assert net.connects == [(PUBLIC, 443)]


@pytest.mark.parametrize("url", [
    "https://127.0.0.1/x", "https://[::1]/x", "https://169.254.169.254/latest/meta-data",
    "https://0.0.0.0/x", "https://224.0.0.1/x",
])
def test_always_refused_addresses(net, url):
    _refused(url, net, allow_private=True)


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "::1", "fe80::1",
                                "::ffff:127.0.0.1"])
def test_a_name_resolving_to_a_refused_address_is_refused(net, ip):
    net.dns["hooks.example.com"] = [ip]
    assert "does not send to" in _refused(URL, net, allow_private=True)


def test_private_needs_the_opt_in(net):
    net.dns["hooks.example.com"] = ["192.168.1.10"]
    assert "allow_private" in _refused(URL, net)
    post(URL, b"{}", {}, allow_private=True)
    assert net.connects == [("192.168.1.10", 443)]


def test_an_answer_mixing_public_and_private_is_refused(net):
    net.dns["hooks.example.com"] = [PUBLIC, "10.0.0.5"]
    _refused(URL, net)


def test_plain_http_only_to_a_private_address(net):
    assert "https" in _refused("http://hooks.example.com/x", net)
    assert "private" in _refused("http://hooks.example.com/x", net, allow_private=True)
    net.dns["ntfy.lan"] = ["10.1.2.3"]
    post("http://ntfy.lan:8080/", b"{}", {}, allow_private=True)
    assert net.connects == [("10.1.2.3", 8080)] and net.server_names == []


def test_userinfo_is_refused(net):
    _refused("https://user:pw@hooks.example.com/x", net)


def test_a_redirect_is_not_followed(net):
    net.reply = answer(302, headers={"Location": "http://169.254.169.254/"})
    with pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False)
    assert "302" in e.value.reason and "never followed" in e.value.reason
    assert len(net.connects) == 1


def test_the_answer_read_is_capped(net):
    net.reply = answer(200, b"x" * (http.MAX_RESPONSE + 5000))
    assert len(post(URL, b"{}", {}, allow_private=False).body) == http.MAX_RESPONSE


class _Dripping:
    """An answer whose headers never finish: each readline blocks until the
    socket is shut down (as a server sending a byte now and then would)."""

    def __init__(self, sock) -> None:
        self._sock = sock

    def readline(self, *_a):
        import time as _t
        while not self._sock.shut:
            _t.sleep(0.01)
        raise OSError("socket shut down")

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


def _drip(net, monkeypatch):
    made = net.create_connection

    def create_connection(address, *a, **k):
        sock = made(address, *a, **k)
        sock.makefile = lambda *_a, **_k: _Dripping(sock)
        return sock
    monkeypatch.setattr(socket, "create_connection", create_connection)


def test_one_deadline_covers_the_headers(net, monkeypatch):
    _drip(net, monkeypatch)
    with pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False, timeout=0.3)
    assert "within" in e.value.reason and net.sockets[0].shut


def test_within_tightens_the_deadline(net, monkeypatch):
    _drip(net, monkeypatch)
    started = time.monotonic()
    with http.within(0.2), pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False)
    assert time.monotonic() - started < 2
    assert "within 0.2 s" in e.value.reason and "10 s" not in e.value.reason   # the real limit, not the call timeout


def test_slow_dns_is_given_up_on(net, monkeypatch):
    def slow(*_a, **_k):
        time.sleep(1)
        return []
    monkeypatch.setattr(socket, "getaddrinfo", slow)
    with pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False, timeout=0.2)
    assert "in time" in e.value.reason and net.connects == []


@pytest.mark.parametrize("value", ["\u00b2", "\u0663", "99999999999999999999", "Wed, 21 Oct"])
def test_odd_retry_after_values_fall_back_to_the_default(value):
    assert http.retry_after({"retry-after": value}) == http.RETRY_AFTER_DEFAULT


def test_a_non_ascii_url_is_refused_before_any_request(net):
    reason = _refused("https://hooks.example.com/caf\u00e9", net)
    assert "ASCII" in reason


@pytest.mark.parametrize("ip", ["64:ff9b::5db8:d822", "2002:5db8:d822::1", "2001:0:4136:e378::1"])
def test_ipv6_transition_addresses_are_refused(net, ip):
    net.dns["hooks.example.com"] = [ip]
    assert "transition" in _refused(URL, net)


def test_an_oversize_request_is_not_sent(net):
    with pytest.raises(DeliveryError):
        post(URL, b"x" * (http.MAX_REQUEST + 1), {}, allow_private=False)
    assert net.connects == []


def test_reasons_never_hold_path_query_body_or_exception_text(net):
    net.connect_error = OSError("cannot reach https://hooks.example.com/in/PathSecret42")
    with pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False)
    assert e.value.reason == "https://hooks.example.com: OSError"
    net.connect_error = None
    net.reply = answer(500, b"PathSecret42 QuerySecret")
    with pytest.raises(DeliveryError) as e:
        post_accepted(URL, b"{}", {}, allow_private=False)
    assert e.value.reason == "https://hooks.example.com: HTTP 500"
    net.dns.clear()
    with pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False)
    assert "Secret" not in e.value.reason and "gaierror" in e.value.reason


@pytest.mark.parametrize("header,seconds", [({"Retry-After": "120"}, 120), ({}, 60),
                                            ({"Retry-After": "99999"}, 3600),
                                            ({"Retry-After": "Wed, 21 Oct 2026"}, 60)])
def test_429_is_rate_limited_with_retry_after(net, header, seconds):
    net.reply = answer(429, headers=header)
    with pytest.raises(RateLimited) as e:
        post_accepted(URL, b"{}", {}, allow_private=False)
    assert e.value.retry_after == seconds and "429" in e.value.reason


def test_the_deadline_stops_a_dripping_tls_handshake(monkeypatch):
    """A real server that accepts, then drips a TLS record one byte at a
    time: each read gets a byte before its own timeout, so only the
    watchdog (on a duplicate of the socket the TLS wrap detached) ends it."""
    import threading
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    stop = threading.Event()

    def drip():
        conn, _ = server.accept()
        with conn:
            give_up = time.monotonic() + 6
            try:
                conn.sendall(b"\x16\x03\x03\x40\x00")   # a handshake record of 16 KiB
                while not stop.is_set() and time.monotonic() < give_up:
                    conn.sendall(b"\x02")
                    time.sleep(0.1)
            except OSError:
                return
    threading.Thread(target=drip, daemon=True).start()
    monkeypatch.setattr(http, "url_problem", lambda *_a, **_k: None)
    monkeypatch.setattr(http, "address_problem", lambda *_a, **_k: None)
    started = time.monotonic()
    try:
        with pytest.raises(DeliveryError) as e:
            post(f"https://127.0.0.1:{port}/x", b"{}", {}, allow_private=False, timeout=1.0)
    finally:
        stop.set()
        server.close()
    assert time.monotonic() - started < 3
    assert "within 1 s" in e.value.reason


def test_a_resolver_error_of_any_kind_names_only_its_class(net, monkeypatch):
    def odd(*_a, **_k):
        raise RuntimeError("resolver said PathSecret42")
    monkeypatch.setattr(socket, "getaddrinfo", odd)
    with pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False)
    assert e.value.reason == "https://hooks.example.com: cannot resolve the host (RuntimeError)"


def test_hung_lookups_hold_at_most_the_resolver_slots(net, monkeypatch):
    import threading
    release = threading.Event()
    started = []

    def hung(*_a, **_k):
        started.append(1)
        release.wait(5)
        return []
    monkeypatch.setattr(socket, "getaddrinfo", hung)
    try:
        for _ in range(http.RESOLVER_THREADS + 2):
            with pytest.raises(DeliveryError):
                post(URL, b"{}", {}, allow_private=False, timeout=0.1)
        assert len(started) == http.RESOLVER_THREADS
    finally:
        release.set()
