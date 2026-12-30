# SPDX-License-Identifier: Apache-2.0
"""Seeing the visitor behind a CDN: Caddy's trusted proxies and CrowdSec's allowlist.

A host in a manifest's `proxied_hosts` is reached through a CDN, so the
address Caddy sees on the connection is the CDN's, not the visitor's.
Unless Caddy is told which addresses are the CDN's and which header carries
the visitor's, CrowdSec judges (and can ban) the CDN's address, which every
visitor of every site behind that CDN shares.

boxmunge.yml's optional `cdn` block names both (default off):

    cdn:
      trusted_proxies: ["198.51.100.0/24", "2001:db8::/32"]   # the CDN's ranges
      client_ip_header: X-Client-IP                           # its visitor header

`apply` writes them into the Caddyfile's global options (between marker
comments, in place: the container bind-mounts the file) as `servers {
trusted_proxies static ... client_ip_headers ... }`, alongside the header
read timeout every box gets (`servers { timeouts { read_header 10s } }`; with
no `cdn` block the region holds only that), validates and loads
the result (putting the old file back if Caddy refuses it), and writes a
CrowdSec allowlist of the same ranges so the CDN's addresses are never
banned whatever a request carries. CrowdSec's parser reads Caddy's
`request.client_ip`, which is the visitor once Caddy trusts the CDN and the
connection's address when it does not.
"""
from __future__ import annotations

import ipaddress
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge.config import ConfigError, load_config
from boxmunge.config_values import cdn_problem
from boxmunge.crowdsec_files import restorer, sync_file
from boxmunge.docker import (
    CaddyConfigRejected, DockerError, caddy_config_lock, caddy_reload_locked,
)
from boxmunge.manifest import load_manifest
from boxmunge.project_registry import load_registered_projects

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

BEGIN = "    # >>> boxmunge cdn trust (from boxmunge.yml 'cdn'; managed, do not edit)"
END = "    # <<< boxmunge cdn trust"
ALLOWLIST = Path("/etc/crowdsec/parsers/s02-enrich/boxmunge-cdn-allowlist.yaml")
READ_HEADER = "10s"   # Caddy has no default: a client could hold a connection open forever
EXIT_SHAPE = 3   # the Caddyfile has no global options block this can edit


class CdnTrustError(Exception):
    """The CDN trust settings could not be applied; the message says why."""


class CaddyfileShape(CdnTrustError):
    """The Caddyfile is not the shape install writes (a `{` line, options,
    a `}` line): it is left as it is."""


@dataclass(frozen=True)
class CdnTrust:
    ranges: tuple[str, ...]
    header: str


def cdn_trust(config: dict[str, Any]) -> CdnTrust | None:
    """The `cdn` settings, or None when the block is absent (off)."""
    if "cdn" not in config:
        return None
    problem = cdn_problem(config["cdn"])
    if problem is not None:
        raise CdnTrustError(f"'cdn' in boxmunge.yml must be {problem}")
    block = config["cdn"]
    ranges = tuple(dict.fromkeys(
        str(ipaddress.ip_network(r, strict=False)) for r in block["trusted_proxies"]))
    return CdnTrust(ranges, block["client_ip_header"])


def http3_enabled(config: dict[str, Any]) -> bool:
    """boxmunge.yml's http3.enabled (on unless set false)."""
    return config["http3"]["enabled"] is not False


def trust_region(trust: CdnTrust | None, http3: bool = True) -> list[str]:
    """The managed lines: the header timeout always, the CDN's trust when set,
    and, with HTTP/3 off (no 443/udp), the protocols without h3 so Caddy does
    not advertise it with alt-svc. One `servers` block holds all: Caddy applies
    only the first block that names no listener address."""
    protocols = [] if http3 else ["        protocols h1 h2"]
    cdn = [] if trust is None else [
        f"        trusted_proxies static {' '.join(trust.ranges)}",
        "        trusted_proxies_strict",
        f"        client_ip_headers {trust.header}"]
    return [BEGIN, "    # the header timeout always; the cdn lines only when 'cdn' is set; "
                   "protocols only with http3 off",
            "    servers {", "        timeouts {", f"            read_header {READ_HEADER}",
            "        }", *protocols, *cdn, "    }", END]


def global_block(lines: list[str]) -> tuple[int, int]:
    """(index of the `{` line, index of its closing `}` line)."""
    if not lines or lines[0].strip() != "{":
        raise CaddyfileShape("it does not start with a global options block ('{' on the first line)")
    for i, line in enumerate(lines[1:], 1):
        if line.rstrip() == "}":
            return 0, i
    raise CaddyfileShape("its global options block has no closing '}' line")


def _region(lines: list[str]) -> tuple[int, int] | None:
    """(first, last) index of the managed region, or None."""
    if lines.count(BEGIN) > 1 or lines.count(END) > 1:
        raise CaddyfileShape("it has boxmunge's cdn trust lines more than once; remove all "
                             "but one pair (or all of them) by hand")
    if BEGIN not in lines:
        return None
    first = lines.index(BEGIN)
    if END not in lines[first:]:
        raise CaddyfileShape("it has the start of boxmunge's cdn trust lines but not their end")
    return first, lines.index(END, first)


def with_trust(text: str, trust: CdnTrust | None, http3: bool = True) -> str:
    """The Caddyfile text with the managed region as `trust` says: replaced
    where it is when that is inside the global block (other managed regions
    keep their places, so applying each in turn changes nothing), else
    moved, or added, to the global block's end."""
    lines = text.split("\n")
    existing = _region(lines)
    _, close = global_block(lines)
    if existing is not None and existing[1] < close:
        lines[existing[0]:existing[1] + 1] = trust_region(trust, http3)
        return "\n".join(lines)
    if existing is not None:
        del lines[existing[0]:existing[1] + 1]
        _, close = global_block(lines)
    lines[close:close] = trust_region(trust, http3)
    return "\n".join(lines)


def caddyfile_trust(text: str) -> list[str] | None:
    """The managed lines the Caddyfile holds now, or None when it has none."""
    lines = text.split("\n")
    region = _region(lines)
    return None if region is None else lines[region[0]:region[1] + 1]


def allowlist_text(trust: CdnTrust) -> str:
    cidrs = "\n".join(f'    - "{r}"' for r in trust.ranges)
    return ("# Managed by boxmunge (boxmunge.yml 'cdn'); rewritten by _caddy-trust-apply.\n"
            "name: boxmunge/cdn-allowlist\n"
            'description: "Never ban the CDN\'s own addresses (boxmunge.yml cdn)"\n'
            "whitelist:\n"
            '  reason: "boxmunge: CDN edge address"\n'
            f"  cidr:\n{cidrs}\n")


def write_in_place(path: Path, text: str) -> None:
    with open(path, "r+", encoding="utf-8") as f:
        f.seek(0)
        f.write(text)
        f.truncate()


def _apply_caddyfile(paths: BoxPaths, trust: CdnTrust | None, http3: bool) -> bool:
    """Put the managed region in the Caddyfile; True when it changed. Caddy
    refusing the result puts the old file back."""
    # One lock over the read, the edit and the reload: no site write can slip between.
    with caddy_config_lock(paths.state):
        old = paths.caddyfile.read_text(encoding="utf-8")
        new = with_trust(old, trust, http3)
        if new == old:
            return False
        write_in_place(paths.caddyfile, new)
        try:
            caddy_reload_locked(paths.caddy)
        except CaddyConfigRejected as e:
            write_in_place(paths.caddyfile, old)
            raise CdnTrustError(f"Caddy refused the new global options, so the Caddyfile was "
                                f"left as it was: {e}") from e
        except DockerError as e:
            print(f"  WARN: {e} The Caddyfile is changed; Caddy loads it when it starts.")
        return True


def _apply_allowlist(trust: CdnTrust | None, path: Path) -> bool:
    """Write (or remove) the CrowdSec allowlist; True when it changed. Only
    on a box with CrowdSec installed (its parsers directory exists)."""
    if not path.parent.is_dir():
        return False
    if trust is None:
        return sync_file(path, None)
    return sync_file(path, allowlist_text(trust))


def apply(paths: BoxPaths, *, allowlist: Path = ALLOWLIST) -> list[str]:
    """Make Caddy and CrowdSec follow boxmunge.yml's `cdn` block. Returns
    what changed. Raises CdnTrustError (CaddyfileShape: left as it is)."""
    try:
        config = load_config(paths, reads=("cdn", "http3"))
        trust, http3 = cdn_trust(config), http3_enabled(config)
    except ConfigError as e:
        raise CdnTrustError(str(e)) from e
    changed = []
    try:
        if _apply_caddyfile(paths, trust, http3):
            changed.append("the Caddyfile's global options")
    except CaddyfileShape as e:
        hint = (f" Add these lines to its global options by hand: "
                f"{' / '.join(line.strip() for line in trust_region(trust, http3)[2:-1])}")
        raise CaddyfileShape(f"{paths.caddyfile} was not changed: {e}.{hint}") from e
    except OSError as e:
        raise CdnTrustError(f"cannot write {paths.caddyfile}: {e}") from e
    try:
        put_back = restorer(allowlist)
        if _apply_allowlist(trust, allowlist):
            changed.append("CrowdSec's CDN allowlist")
            try:
                subprocess.run(["systemctl", "try-reload-or-restart", "crowdsec"], check=True,
                               timeout=60)
            except (OSError, subprocess.SubprocessError):
                put_back()   # left there, it would match next time and never be loaded
                raise
    except (OSError, subprocess.SubprocessError) as e:
        raise CdnTrustError(f"CrowdSec's allowlist {allowlist} was not applied: {e}") from e
    return changed


def proxied_hosts(paths: BoxPaths) -> dict[str, list[str]]:
    """project -> its manifest's proxied_hosts, for the projects that have
    any. A manifest that cannot be read raises ManifestError."""
    found: dict[str, list[str]] = {}
    for project in sorted(load_registered_projects(paths)):
        manifest_path = paths.project_manifest(project)
        if not manifest_path.exists():
            continue
        hosts = load_manifest(manifest_path).get("proxied_hosts") or []
        if hosts:
            found[project] = [h for h in hosts if isinstance(h, str)]
    return found

