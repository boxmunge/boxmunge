# SPDX-License-Identifier: Apache-2.0
"""Health check: do proxied (CDN) hosts reach CrowdSec as the visitor?

A host in a manifest's `proxied_hosts` is reached through a CDN. Unless
boxmunge.yml's `cdn` block names the CDN's ranges and visitor header and
the Caddyfile carries them (cdn_trust), CrowdSec judges the CDN's address,
shared by every visitor, and a ban on it shuts them all out.

Warns, never errors (see host_config).
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge import cdn_trust
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, load_config
from boxmunge.manifest import ManifestError
from boxmunge.project_registry import ProjectRegistryError
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "cdn-trust"
APPLY = "sudo boxmunge-server _caddy-trust-apply"


def check_cdn_trust(paths: BoxPaths) -> HealthCheck:
    try:
        config = load_config(paths, reads=("cdn", "http3"))
        trust, http3 = cdn_trust.cdn_trust(config), cdn_trust.http3_enabled(config)
        proxied = cdn_trust.proxied_hosts(paths)
    except (ConfigError, cdn_trust.CdnTrustError, ManifestError, ProjectRegistryError,
            StateError) as e:
        return HealthCheck(NAME, "warn", f"cannot tell whether proxied hosts are trusted: {e}")
    if trust is None:
        if not proxied:
            return HealthCheck(NAME, "ok", "no host is behind a CDN")
        hosts = "; ".join(f"{p}: {', '.join(h)}" for p, h in proxied.items())
        return HealthCheck(
            NAME, "warn",
            f"hosts behind a CDN ({hosts}) but boxmunge.yml has no 'cdn' block, so CrowdSec "
            f"sees the CDN's address, not the visitor's, and a ban on it would shut out "
            f"every visitor. Set cdn.trusted_proxies and cdn.client_ip_header (OPERATIONS.md), "
            f"then run: {APPLY}")
    try:
        held = cdn_trust.caddyfile_trust(paths.caddyfile.read_text(encoding="utf-8"))
    except (OSError, cdn_trust.CdnTrustError) as e:
        return HealthCheck(NAME, "warn", f"cannot read the Caddyfile's trusted proxies: {e}")
    if held != cdn_trust.trust_region(trust, http3):
        return HealthCheck(NAME, "warn", f"boxmunge.yml's 'cdn' block is not in the Caddyfile "
                                         f"yet; run: {APPLY}")
    if cdn_trust.ALLOWLIST.parent.is_dir() and not cdn_trust.ALLOWLIST.exists():
        return HealthCheck(NAME, "warn", f"CrowdSec is installed but its CDN allowlist is "
                                         f"missing; run: {APPLY}")
    return HealthCheck(NAME, "ok", f"Caddy trusts {len(trust.ranges)} CDN range(s) and reads "
                                   f"the visitor from {trust.header}")
