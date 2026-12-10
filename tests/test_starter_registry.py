# SPDX-License-Identifier: Apache-2.0
"""The read-only preflight uses anonymous access, never pulls an image, and
names each host the starter's install needs that it could not reach."""
import io
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

import pytest

from boxmunge import starter_registry

TOKEN_URL = 'https://ghcr.io/token?service=ghcr.io&scope=repository%3Aboxmunge%2Fdashboard-starter%3Apull'
OTHER_HOSTS = ['pkg-containers.githubusercontent.com', 'rekor.sigstore.dev', 'tuf-repo-cdn.sigstore.dev']


def fake(monkeypatch, *, fail=None, error=None, token=b'{"token":"anonymous-token"}'):
    """Serve each URL from a fixture; `fail` names the step that raises `error`."""
    seen = []
    def open_url(request, *, timeout):
        assert timeout == 10
        seen.append(request)
        url = request.full_url
        step = ('token' if url.startswith('https://ghcr.io/token') else
                'manifest' if url.startswith('https://ghcr.io/v2/') else urlsplit(url).hostname)
        if step == fail:
            raise error
        return io.BytesIO(token if step == 'token' else b'')
    monkeypatch.setattr(starter_registry, 'urlopen', open_url)
    return seen


def test_probe_checks_the_release_manifest_anonymously_and_reaches_every_host(monkeypatch):
    seen = fake(monkeypatch)
    starter_registry.probe('0.13.0-rc.1')
    token, manifest, *others = seen
    assert token.full_url == TOKEN_URL and not token.has_header('Authorization')
    assert manifest.full_url == 'https://ghcr.io/v2/boxmunge/dashboard-starter/manifests/0.13.0-rc.1'
    assert manifest.get_method() == 'HEAD'
    assert manifest.get_header('Authorization') == 'Bearer anonymous-token'
    assert 'application/vnd.oci.image.index.v1+json' in manifest.get_header('Accept')
    assert [r.full_url for r in others] == [f'https://{host}/' for host in OTHER_HOSTS]
    assert all(r.get_method() == 'HEAD' and not r.has_header('Authorization') for r in others)
    assert tuple(OTHER_HOSTS) == starter_registry.REACHABLE_HOSTS


@pytest.mark.parametrize('step', ['token', 'manifest'])
@pytest.mark.parametrize('code', [401, 403, 404, 429, 503])
def test_http_errors_describe_availability_separately_from_connectivity(monkeypatch, step, code):
    seen = fake(monkeypatch, fail=step, error=HTTPError('https://ghcr.io/', code, 'fixture', {}, None))
    with pytest.raises(starter_registry.RegistryProbeError) as refused:
        starter_registry.probe('0.13.0')
    message = str(refused.value)
    assert str(code) in message and 'ghcr.io' in message
    assert 'could not reach' not in message
    if code in (401, 403, 404):
        assert "image isn't available" in message
    # The other hosts are still checked, so every problem is named at once.
    assert len(seen) == (4 if step == 'token' else 5)


@pytest.mark.parametrize('step', ['token', 'manifest'])
@pytest.mark.parametrize('error', [URLError('DNS failed'), TimeoutError(), socket.gaierror('DNS failed')])
def test_unreachable_registry_is_a_connectivity_failure(monkeypatch, step, error):
    fake(monkeypatch, fail=step, error=error)
    with pytest.raises(starter_registry.RegistryProbeError, match='could not reach ghcr.io') as refused:
        starter_registry.probe('0.13.0')
    assert not any(host in str(refused.value) for host in OTHER_HOSTS)


@pytest.mark.parametrize('host', OTHER_HOSTS)
@pytest.mark.parametrize('error', [URLError('DNS failed'), TimeoutError(), socket.gaierror('DNS failed'),
                                   URLError(OSError('certificate verify failed'))])
def test_each_unreachable_host_is_named(monkeypatch, host, error):
    fake(monkeypatch, fail=host, error=error)
    with pytest.raises(starter_registry.RegistryProbeError) as refused:
        starter_registry.probe('0.13.0')
    message = str(refused.value)
    assert message.startswith(f'could not reach {host} over HTTPS (')
    assert 'ghcr.io' not in message
    assert [h for h in OTHER_HOSTS if h in message] == [host]


@pytest.mark.parametrize('host', OTHER_HOSTS)
@pytest.mark.parametrize('code', [301, 302, 307, 400, 403, 404, 500])
def test_any_http_answer_proves_a_host_reachable(monkeypatch, host, code):
    fake(monkeypatch, fail=host, error=HTTPError(f'https://{host}/', code, 'fixture', {}, None))
    starter_registry.probe('0.13.0')


def test_every_failing_host_is_named_together(monkeypatch):
    def open_url(request, *, timeout):
        raise URLError('egress blocked')
    monkeypatch.setattr(starter_registry, 'urlopen', open_url)
    with pytest.raises(starter_registry.RegistryProbeError) as refused:
        starter_registry.probe('0.13.0')
    message = str(refused.value)
    for host in ['ghcr.io', *OTHER_HOSTS]:
        assert f'could not reach {host}' in message


@pytest.mark.parametrize('payload', [b'invalid', b'[]', b'{}', b'{"token":null}',
                                    b'{"token":""}', b'{"token":"line\\nbreak"}', b'x' * 65537])
def test_invalid_token_response_refuses_before_manifest(monkeypatch, payload):
    seen = fake(monkeypatch, token=payload)
    with pytest.raises(starter_registry.RegistryProbeError, match='invalid anonymous token'):
        starter_registry.probe('0.13.0')
    assert not any(r.full_url.startswith('https://ghcr.io/v2/') for r in seen)


def test_redirects_are_never_followed():
    from urllib.request import HTTPRedirectHandler
    opener = starter_registry.urlopen.__self__
    redirects = [h for h in opener.handlers if isinstance(h, HTTPRedirectHandler)]
    assert [type(h) for h in redirects] == [starter_registry._NoRedirect]
    assert redirects[0].redirect_request(None, None, 302, 'Found', {}, 'https://elsewhere.example/') is None


def test_failures_carry_their_kind(monkeypatch):
    fake(monkeypatch, fail='manifest', error=HTTPError('https://ghcr.io/', 404, 'fixture', {}, None))
    with pytest.raises(starter_registry.RegistryProbeError) as refused:
        starter_registry.probe('0.13.0')
    assert refused.value.unavailable and refused.value.unreachable == ()
    fake(monkeypatch, fail='rekor.sigstore.dev', error=URLError('blocked'))
    with pytest.raises(starter_registry.RegistryProbeError) as refused:
        starter_registry.probe('0.13.0')
    assert not refused.value.unavailable and refused.value.unreachable == ('rekor.sigstore.dev',)
    fake(monkeypatch, fail='manifest', error=HTTPError('https://ghcr.io/', 503, 'fixture', {}, None))
    with pytest.raises(starter_registry.RegistryProbeError) as refused:
        starter_registry.probe('0.13.0')
    assert not refused.value.unavailable and refused.value.unreachable == ()
