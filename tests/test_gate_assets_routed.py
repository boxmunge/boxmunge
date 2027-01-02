# SPDX-License-Identifier: Apache-2.0
"""Every asset the gate's pages load is proxied by the auth host's Caddy site
and answered by the gate, so sign-in and approval pages get theme and fonts."""
import re
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pytest

from boxmunge.ui_caddy import generate
from gate.app import ASSETS, GENERATED_ASSETS, THEME_ASSET_PATHS, Gate
from gate.security import CSP
from tests.test_gate import KEY, TOKEN, headers

PAGES = ["/login", "/enroll/abc", "/approve/abc", "/approvals"]
REF = re.compile(r'(?:href|src)="([^"]+)"|url\(["\']?([^)"\']+)["\']?\)')
# Paths a script loads at run time: fetch("/x"), json("/x"), src = "/x" and the like.
SCRIPT_REF = re.compile(r'["\'`](/[A-Za-z0-9_.-]+\.(?:css|js|json|svg|woff2|txt))["\'`]')


@pytest.fixture
def gate():
    return Gate({"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"}},
                lambda op, params: {"theme": "graphite", "mode": "dark"}, KEY, TOKEN)


def _refs(path: str, text: str) -> set[str]:
    return {urlsplit(urljoin(path, a or b)).path for a, b in REF.findall(text)
            if not (a or b).startswith(("data:", "http", "#"))}


def _referenced(gate) -> set[str]:
    found, queue = set(), []
    for page in PAGES:
        status, _, body = gate.handle("GET", page, headers(), b"")
        assert status == 200
        queue += sorted(_refs(page, body.decode()))
    while queue:
        asset = queue.pop()
        if asset in found:
            continue
        found.add(asset)
        if asset.endswith(".css"):
            queue += sorted(_refs(asset, (ASSETS / asset[1:]).read_text()))
        elif asset.endswith(".js"):
            queue += sorted(SCRIPT_REF.findall((ASSETS / asset[1:]).read_text()))
    return found


def _gate_matcher() -> list[str]:
    config = generate("auth.example.com", {}, TOKEN, {})
    return re.search(r"@gate path (.+)", config).group(1).split()


def _matches(pattern: str, path: str) -> bool:
    return re.fullmatch(re.escape(pattern).replace(r"\*", "[^/]*"), path) is not None


def test_pages_reference_the_theme_fonts_and_appearance_assets(gate):
    assets = _referenced(gate)
    assert {"/tokens.css", "/fonts.css", "/appearance.js", "/gate.css", "/gate.js",
            "/Geist.woff2"} <= assets


def test_every_referenced_asset_is_routed_to_the_gate(gate):
    patterns = _gate_matcher()
    unrouted = [a for a in sorted(_referenced(gate)) if not any(_matches(p, a) for p in patterns)]
    assert unrouted == []


def test_gate_serves_every_referenced_asset(gate):
    for asset in sorted(_referenced(gate)):
        status, response, body = gate.handle("GET", asset, headers(), b"")
        assert status == 200 and body, asset
        assert Path(ASSETS / asset[1:]).read_bytes() == body


def test_csp_allows_the_gate_assets():
    for directive in ("style-src 'self'", "script-src 'self'", "font-src 'self'"):
        assert directive in CSP


def test_the_auth_host_routes_exactly_the_files_the_gate_serves():
    # The gate answers its script, styles and appearance script, and every
    # name in assets.json (gate/app.py); a page or script may load any of
    # them at run time, so the matcher carries exactly that set.
    served = {*THEME_ASSET_PATHS, "/gate.js", "/gate.css", "/appearance.js", *("/" + name for name in GENERATED_ASSETS)}
    routed = {p for p in _gate_matcher() if p not in ("/login", "/approvals", "/enroll/*", "/approve/*", "/api/*")}
    assert routed == served
