#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fill the rehearsal hub cache from CrowdSec's real hub CDN. Rarely, by hand.

THE ONLY SCRIPT IN THIS REPOSITORY THAT MAY CONTACT A crowdsec.net HOST.
The harness works without it: its default cache comes from Debian's package
(crowdsec_hub_cache.py). Run this only to rehearse against the hub's own
parsers and scenarios (Debian patches some) instead of Debian's copy.

CrowdSec's CDN rate-limits an IP that makes many requests (HTTP 403), and each
further request prolongs the block. So, deliberately:
  * BOXMUNGE_ALLOW_CROWDSEC_FETCH=1 must be set;
  * every request is first written to a log (CACHE/crowdsec-hub-fetch.log),
    and the script refuses to run within 90 minutes of the log's last entry;
  * one request per URL, ever: files already downloaded are not asked for again;
  * the first HTTP error stops the run, with no retry.

    BOXMUNGE_ALLOW_CROWDSEC_FETCH=1 tests/vm/fetch_crowdsec_hub_cache.py [--branch v1.4.6]

About 30 requests: the index, then the files of crowdsecurity/linux, sshd and
caddy and what they pull in. Data lists those items name come from GitHub and
Cloudflare, not CrowdSec, and are not fetched here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

CDN = "https://hub-cdn.crowdsec.net"
COLLECTIONS = ("crowdsecurity/linux", "crowdsecurity/sshd", "crowdsecurity/caddy")
MIN_GAP_SECONDS = 90 * 60
ALLOW_ENV = "BOXMUNGE_ALLOW_CROWDSEC_FETCH"
SUBITEMS = ("collections", "parsers", "postoverflows", "scenarios")
INDEX = ".index.json"


class Refused(Exception):
    """The guard refused to make any request."""


def _ts(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds")


def last_attempt(log: Path) -> float | None:
    if not log.is_file() or not log.read_text().strip():
        return None
    stamp = log.read_text().strip().splitlines()[-1].split("\t")[0]
    return datetime.fromisoformat(stamp).timestamp()


def guard(log: Path, env: dict[str, str], now: float) -> None:
    """Raise Refused unless this run may make requests."""
    if env.get(ALLOW_ENV) != "1":
        raise Refused(f"set {ALLOW_ENV}=1 to confirm you mean to contact CrowdSec")
    last = last_attempt(log)
    if last is not None and now - last < MIN_GAP_SECONDS:
        wait = int((MIN_GAP_SECONDS - (now - last)) / 60) + 1
        raise Refused(f"the last request was at {_ts(last)} ({log}); "
                      f"wait {wait} more minutes. Each request inside a block prolongs it.")


def wanted_items(index: dict) -> list[str]:
    """Hub paths of the collections' items, collections included, in a stable order."""
    paths: dict[str, None] = {}

    def add(kind: str, name: str) -> None:
        item = index[kind][name]
        for sub in SUBITEMS:
            for child in item.get(sub, []):
                add(sub, child)
        paths[item["path"]] = None

    for c in COLLECTIONS:
        add("collections", c)
    return list(paths)


class Fetcher:
    def __init__(self, cache_dir: Path, base_url: str = CDN, clock=time.time):
        self.root = cache_dir / "crowdsec-hub"
        self.download = cache_dir / "crowdsec-hub-fetch"
        self.log = cache_dir / "crowdsec-hub-fetch.log"
        self.base_url, self.clock = base_url, clock

    def _get(self, url: str) -> bytes:
        """One logged request; any failure stops the run (no retry)."""
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with self.log.open("a") as f:  # logged before sending: a crash still counts
            f.write(f"{_ts(self.clock())}\tGET\t{url}\n")
        try:
            with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310
                return r.read()
        except urllib.error.HTTPError as e:
            with self.log.open("a") as f:
                f.write(f"{_ts(self.clock())}\tHTTP {e.code}\t{url}\n")
            raise

    def _fetch_file(self, branch: str, rel: str) -> bytes:
        f = self.download / "hub" / rel
        if f.is_file():
            return f.read_bytes()  # asked for in an earlier run: never again
        body = self._get(f"{self.base_url}/{branch}/{rel}")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(body)
        return body

    def run(self, branch: str, env: dict[str, str]) -> int:
        guard(self.log, env, self.clock())
        index = json.loads(self._fetch_file(branch, INDEX))
        for rel in wanted_items(index):
            body = self._fetch_file(branch, rel)
            item = next(i for k in index.values() for i in k.values() if i["path"] == rel)
            if hashlib.sha256(body).hexdigest() != item["versions"][item["version"]]["digest"]:
                raise RuntimeError(f"{rel} does not match the index's digest")
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.copytree(self.download, self.root)
        (self.root / "manifest.json").write_text(json.dumps(
            {"source": f"hub-cdn {branch}", "version": branch, "branch": branch,
             "patched": []}, indent=1))
        return len(wanted_items(index)) + 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--branch", default="v1.4.6", help="hub branch (the crowdsec version's)")
    ap.add_argument("--cache", type=Path, default=Path(__file__).resolve().parents[2] / ".cache" / "vm")
    args = ap.parse_args(argv)
    print("*" * 72 + "\n  THIS CONTACTS CROWDSEC'S SERVERS (hub-cdn.crowdsec.net).\n"
          "  If requests continue after an HTTP 403 the block on this IP EXTENDS.\n"
          "  It stops at the first error and will not run again for 90 minutes.\n" + "*" * 72)
    fetcher = Fetcher(args.cache)
    try:
        n = fetcher.run(args.branch, dict(os.environ))
    except Refused as e:
        print(f"REFUSED, no request made: {e}", file=sys.stderr)
        return 2
    except urllib.error.HTTPError as e:
        print(f"STOPPED on HTTP {e.code} ({e.url}). No retry was made. Do NOT run this again "
              "until the block has cleared; files already fetched are kept and will not be asked for again.",
              file=sys.stderr)
        return 3
    print(f"Done: {n} requests; cache at {fetcher.root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
