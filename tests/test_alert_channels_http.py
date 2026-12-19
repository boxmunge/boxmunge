# SPDX-License-Identifier: Apache-2.0
"""alert_channels.http.post: the one POST every alert channel sends with."""
from __future__ import annotations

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


def test_the_whole_answer_must_arrive_within_the_timeout(net, monkeypatch):
    """Each read gets only the time left, and a dripping answer is cut off."""
    clock = iter([0.0, 3.0, 11.0])
    monkeypatch.setattr(http.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(http, "MAX_RESPONSE", 4)
    net.reply = answer(200, b"slow drip")
    monkeypatch.setattr("http.client.HTTPResponse.read1", lambda self, n=-1: b"x")
    with pytest.raises(DeliveryError) as e:
        post(URL, b"{}", {}, allow_private=False)
    assert "within" in e.value.reason
    assert net.sockets[0].timeouts[-1] == pytest.approx(7.0)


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
