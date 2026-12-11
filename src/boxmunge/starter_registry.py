# SPDX-License-Identifier: Apache-2.0
"""Read-only anonymous reachability check for the release's starter image.

GHCR requires a bearer token even for public pulls. Request that token, then
HEAD the release manifest; a bare /v2/ check would mistake its normal 401
challenge for a private image. The other hosts a pull and its signature check
need are checked for reachability alone: an HTTPS HEAD of `/` whose TLS
certificate verifies and that gets any HTTP response (an error status
included, a redirect too: redirects are never followed). This never pulls,
logs in or writes Docker state. The plugin installer still resolves and
verifies the digest itself.
"""
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from boxmunge.release_version import parse


# Image layers (ghcr.io redirects blob downloads here), the signature's
# transparency log entry, and the sigstore trust root.
REACHABLE_HOSTS = ("pkg-containers.githubusercontent.com", "rekor.sigstore.dev",
                   "tuf-repo-cdn.sigstore.dev")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # the 3xx surfaces as an HTTPError: an answer, not a hop


urlopen = build_opener(_NoRedirect).open


class RegistryProbeError(Exception):
    """The public release image, or a host its install needs, could not be reached.

    `unreachable` names hosts with no HTTPS answer; `unavailable` is set when
    ghcr.io answered that the release image is missing or not public."""

    def __init__(self, message, *, unreachable=(), unavailable=False):
        super().__init__(message)
        self.unreachable, self.unavailable = tuple(unreachable), unavailable


def probe(version: str) -> None:
    """Check every host; report each that failed, by name."""
    parse(version)
    problems = []
    for check, arg in ((_manifest, version), *((_reach, host) for host in REACHABLE_HOSTS)):
        try:
            check(arg)
        except RegistryProbeError as exc:
            problems.append(exc)
    if problems:
        raise RegistryProbeError("; ".join(map(str, problems)),
                                 unreachable=[h for p in problems for h in p.unreachable],
                                 unavailable=any(p.unavailable for p in problems))


def _reach(host: str) -> None:
    try:
        with urlopen(Request(f"https://{host}/", method="HEAD"), timeout=10):
            pass
    except HTTPError:
        return  # the host answered over verified TLS: reachable
    except (URLError, OSError) as exc:
        raise RegistryProbeError(f"could not reach {host} over HTTPS ({_reason(exc)})",
                                 unreachable=[host]) from None


def _manifest(version: str) -> None:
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
                                     f"(HTTP {exc.code}); it may be private or not yet published",
                                     unavailable=True) from None
        raise RegistryProbeError(f'ghcr.io returned HTTP {exc.code} for dashboard-starter') from None
    except (URLError, OSError) as exc:
        raise RegistryProbeError(f'could not reach ghcr.io for dashboard-starter ({_reason(exc)})',
                                 unreachable=['ghcr.io']) from None


def _reason(exc: OSError) -> str:
    return str(getattr(exc, 'reason', None) or exc or type(exc).__name__)
