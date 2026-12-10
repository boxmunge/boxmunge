# SPDX-License-Identifier: Apache-2.0
"""The read-only GHCR preflight uses anonymous access and never pulls an image."""
import io
import json
import socket
from urllib.error import HTTPError, URLError

import pytest

from boxmunge import starter_registry


def test_probe_checks_the_release_manifest_with_an_anonymous_token(monkeypatch):
    seen = []
    def open_url(request, *, timeout):
        seen.append(request)
        assert timeout == 10
        if len(seen) == 1:
            assert request.full_url == ('https://ghcr.io/token?service=ghcr.io&'
                                        'scope=repository%3Aboxmunge%2Fdashboard-starter%3Apull')
            assert not request.has_header('Authorization')
            return io.BytesIO(json.dumps({'token': 'anonymous-token'}).encode())
        assert request.full_url == 'https://ghcr.io/v2/boxmunge/dashboard-starter/manifests/0.13.0-rc.1'
        assert request.get_method() == 'HEAD'
        assert request.get_header('Authorization') == 'Bearer anonymous-token'
        assert 'application/vnd.oci.image.index.v1+json' in request.get_header('Accept')
        return io.BytesIO()
    monkeypatch.setattr(starter_registry, 'urlopen', open_url)
    starter_registry.probe('0.13.0-rc.1')
    assert len(seen) == 2


@pytest.mark.parametrize('step', ['token', 'manifest'])
@pytest.mark.parametrize('code', [401, 403, 404, 429, 503])
def test_http_errors_describe_availability_separately_from_connectivity(monkeypatch, step, code):
    seen = []
    def open_url(request, **kwargs):
        seen.append(request)
        if step == 'token' or len(seen) == 2:
            raise HTTPError(request.full_url, code, 'fixture response', {}, None)
        return io.BytesIO(b'{"token":"anonymous-token"}')
    monkeypatch.setattr(starter_registry, 'urlopen', open_url)
    with pytest.raises(starter_registry.RegistryProbeError) as refused:
        starter_registry.probe('0.13.0')
    message = str(refused.value)
    assert str(code) in message
    assert 'could not reach' not in message
    if code in (401, 403, 404):
        assert "image isn't available" in message
    assert len(seen) == (1 if step == 'token' else 2)


@pytest.mark.parametrize('step', ['token', 'manifest'])
@pytest.mark.parametrize('error', [URLError('DNS failed'), TimeoutError(), socket.gaierror('DNS failed')])
def test_unreachable_registry_is_a_connectivity_failure(monkeypatch, step, error):
    seen = []
    def open_url(request, **kwargs):
        seen.append(request)
        if step == 'token' or len(seen) == 2:
            raise error
        return io.BytesIO(b'{"token":"anonymous-token"}')
    monkeypatch.setattr(starter_registry, 'urlopen', open_url)
    with pytest.raises(starter_registry.RegistryProbeError, match='could not reach ghcr.io'):
        starter_registry.probe('0.13.0')


@pytest.mark.parametrize('payload', [b'invalid', b'[]', b'{}', b'{"token":null}',
                                    b'{"token":""}', b'{"token":"line\\nbreak"}', b'x' * 65537])
def test_invalid_token_response_refuses_before_manifest(monkeypatch, payload):
    seen = []
    def open_url(request, **kwargs):
        seen.append(request)
        return io.BytesIO(payload)
    monkeypatch.setattr(starter_registry, 'urlopen', open_url)
    with pytest.raises(starter_registry.RegistryProbeError, match='invalid anonymous token'):
        starter_registry.probe('0.13.0')
    assert len(seen) == 1
