# SPDX-License-Identifier: Apache-2.0
"""Read-only anonymous reachability check for the release's starter image.

GHCR requires a bearer token even for public pulls. Request that token, then
HEAD the release manifest; a bare /v2/ check would mistake its normal 401
challenge for a private image. This never pulls, logs in or writes Docker state.
The plugin installer still resolves and verifies the digest itself.
"""
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from boxmunge.release_version import parse


class RegistryProbeError(Exception):
    """The public release image could not be reached anonymously."""


def probe(version: str) -> None:
    parse(version)
    query = urlencode({'service': 'ghcr.io', 'scope': 'repository:boxmunge/dashboard-starter:pull'})
    try:
        with urlopen(Request('https://ghcr.io/token?' + query), timeout=10) as response:
            raw = response.read(65537)
        try:
            data = json.loads(raw) if len(raw) <= 65536 else None
            token = data.get('token') if isinstance(data, dict) else None
            if (not isinstance(token, str) or not token or not token.isascii()
                    or any(ch.isspace() or not ch.isprintable() for ch in token)):
                raise ValueError('not a bearer token')
        except (ValueError, UnicodeError):
            raise RegistryProbeError('ghcr.io returned an invalid anonymous token') from None
        request = Request('https://ghcr.io/v2/boxmunge/dashboard-starter/manifests/' + version,
                          method='HEAD', headers={
                              'Authorization': 'Bearer ' + token,
                              'Accept': ', '.join((
                                  'application/vnd.oci.image.index.v1+json',
                                  'application/vnd.oci.image.manifest.v1+json',
                                  'application/vnd.docker.distribution.manifest.list.v2+json',
                                  'application/vnd.docker.distribution.manifest.v2+json'))})
        with urlopen(request, timeout=10):
            pass
    except HTTPError as exc:
        if exc.code in (401, 403, 404):
            raise RegistryProbeError(f"dashboard-starter image isn't available from ghcr.io "
                                     f"(HTTP {exc.code}); it may be private or not yet published") from None
        raise RegistryProbeError(f'ghcr.io returned HTTP {exc.code} for dashboard-starter') from None
    except (URLError, OSError):
        raise RegistryProbeError('could not reach ghcr.io for dashboard-starter') from None
