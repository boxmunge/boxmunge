# SPDX-License-Identifier: Apache-2.0
"""The identity service is niobiumm. Its earlier name, and that name's `tng`
shorthand (`tng-`, `TNG_`, `#tngiv_`), must not come back anywhere boxmunge
ships, documents or tests. It never shipped in a release, so no upgrade note
needs to name it.

PENDING lists the names that live inside the identity service's image or on
its wire (in-container paths, the binary, a label, token prefixes, cookie
names, a discovery member). They change only when the identity repository's
runtime-name list arrives, together with compose.yml, the mounts and the
re-vendored contract. Each entry must still match something, so the list
shrinks to nothing as they are renamed.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCOPE = ("src", "scripts", "systemd", "docs", ".github", "tests")
OLD = re.compile(r"tungstenn|tng", re.IGNORECASE)
PENDING = {
    r"/(?:var/lib|run|etc)/tungstenn\b": "in-container state, socket and token directories",
    r"/tungstenn(?=[\"` ])": "the in-container binary (entrypoint and healthcheck)",
    r"\btungstenn\.build\b": "the image's build label",
    r"\btng(?:cs|en|ac|rt)_": "token prefixes the service issues",
    r"__Host-tng-": "cookie names the service sets",
    r"\btng_enrolment_endpoint\b": "the discovery document member",
}
_PENDING = [re.compile(p) for p in PENDING]


def _files() -> list[Path]:
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--", *SCOPE],
                         check=True, capture_output=True).stdout
    me = Path(__file__).resolve()
    return [REPO / n for n in out.decode().split("\0") if n and (REPO / n).resolve() != me]


def _scan():
    hits, used = [], set()
    for path in _files():
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if not OLD.search(line):
                continue
            for i, pattern in enumerate(_PENDING):
                if pattern.search(line):
                    used.add(i)
                    line = pattern.sub("", line)
            if OLD.search(line):
                hits.append(f"{path.relative_to(REPO)}:{number}: {line.strip()[:160]}")
    return hits, used


def test_the_old_identity_name_is_gone():
    hits, _ = _scan()
    assert hits == [], "rename these to niobiumm / nbm (branding/niobiumm-rename-plan.md):\n" + "\n".join(hits)


def test_every_pending_name_is_still_pending():
    _, used = _scan()
    stale = [p for i, p in enumerate(PENDING) if i not in used]
    assert stale == [], f"no longer used, remove from PENDING: {stale}"
