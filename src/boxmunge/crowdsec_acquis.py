# SPDX-License-Identifier: Apache-2.0
"""Helpers for bootstrap/crowdsec-trim.sh: which web servers CrowdSec really reads,
and which collections cscli lists. Run as `python -I -m boxmunge.crowdsec_acquis`.

    in-use NAME ACQUIS_FILE ACQUIS_DIR   exit 0 and say why when NAME's logs are read, 1 when not
    names [--enabled]                    top-level collection names from `cscli collections list -o json` on stdin

An acquisition block is YAML. A block with file sources (`filename`, `filenames`)
is in use when a glob matches an existing file; Debian's stock acquis.yaml names
/var/log/nginx/*.log and /var/log/apache2/*.log with `labels: {type: nginx}` on
boxes that run neither server, so a label alone says nothing there. A block with a
non-file source (docker, journalctl, ...) has no path to test: it is in use when its
labels.type is NAME. A file that does not parse counts as in use: the trim then keeps
the rules and says so.
"""
from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

import yaml


def _files(acquis_file: Path, acquis_dir: Path) -> list[Path]:
    found = [acquis_file] if acquis_file.is_file() else []
    if acquis_dir.is_dir():
        found += sorted(p for p in acquis_dir.rglob("*") if p.is_file())
    return found


def _block_in_use(block: dict, name: str) -> str | None:
    paths = [str(p) for p in block.get("filenames") or []]
    if block.get("filename"):
        paths.append(str(block["filename"]))
    labels = block.get("labels")
    kind = labels.get("type") if isinstance(labels, dict) else None
    if not paths:
        if kind != name:
            return None
        source = block.get("source")
        return f"it reads a {source} source labelled {name}" if source else f"a source labelled {name} names no file"
    if kind != name and not any(f"/{name}" in pattern for pattern in paths):
        return None     # another service's block
    for pattern in paths:
        if glob.glob(pattern):
            return f"it reads {pattern}, which exists"
    return None


def in_use(name: str, acquis_file: Path, acquis_dir: Path) -> str | None:
    """Why `name`'s logs count as read, or None when nothing real reads them."""
    for path in _files(acquis_file, acquis_dir):
        try:
            blocks = [b for b in yaml.safe_load_all(path.read_text(encoding="utf-8")) if b is not None]
        except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
            return f"{path} could not be parsed ({type(exc).__name__}), so it cannot be ruled out"
        for block in blocks:
            if not isinstance(block, dict):
                return f"{path} holds something other than acquisition blocks, so it cannot be ruled out"
            reason = _block_in_use(block, name)
            if reason:
                return f"{path}: {reason}"
    return None


def collection_names(listing: str, *, enabled_only: bool) -> list[str]:
    """Top-level item names; a collection's own dependency lists are not items."""
    data = json.loads(listing)
    return [c["name"] for c in data.get("collections") or []
            if not enabled_only or str(c.get("status", "")).startswith("enabled")]


def main(argv: list[str]) -> int:
    if len(argv) == 5 and argv[1] == "in-use":
        reason = in_use(argv[2], Path(argv[3]), Path(argv[4]))
        if reason:
            print(reason)
        return 0 if reason else 1
    if argv[1:2] == ["names"] and len(argv) in (2, 3):
        try:
            print("\n".join(collection_names(sys.stdin.read(), enabled_only=argv[2:] == ["--enabled"])))
        except (ValueError, AttributeError, KeyError):
            return 1    # not a collection listing; the caller says so in a sentence
        return 0
    print("usage: crowdsec_acquis in-use NAME ACQUIS_FILE ACQUIS_DIR | names [--enabled]", file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
