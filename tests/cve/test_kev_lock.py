# SPDX-License-Identifier: Apache-2.0
"""Two processes changing the known-exploited lists at once lose no
withdrawal record (cve.kev_lock). Real processes; the first is held inside
its write until the second has started."""
from __future__ import annotations

import fcntl
import json
import subprocess
import sys
import textwrap
from datetime import datetime, timezone

import pytest

from boxmunge.cve import kev_lock
from boxmunge.cve.kev_config import KevConfig
from boxmunge.cve.kev_enisa import ENISA_URL, refresh_enisa
from boxmunge.cve.kev_lock import KevLockError, lists_lock
from boxmunge.cve.kev_withdrawals import (
    KevWithdrawalsError, accept_withdrawals, load_withdrawals, record_withdrawals,
)
from boxmunge.lock_file import LockFile
from boxmunge.paths import BoxPaths

_COMMON = """
import json, sys, time
from datetime import datetime, timezone
from pathlib import Path
from boxmunge.cve import kev_http, kev_enisa, kev_refresh, kev_withdrawals as kw
from boxmunge.cve.kev_config import KevConfig
from boxmunge.paths import BoxPaths
root = Path(sys.argv[1]); paths = BoxPaths(root=root); now = datetime.now(timezone.utc)
ids = [f"CVE-2021-{i:05d}" for i in range(1400)]
class Resp:
    headers = {}
    def __init__(self, b): self.b = b
    def __enter__(self): return self
    def __exit__(self, *e): return False
    def read1(self, n=-1): b, self.b = self.b, b""; return b
def serve(doc): kev_http._open = lambda req: Resp(json.dumps(doc).encode())
"""
# Drops 10 of ENISA's; waits between reading the withdrawals and writing them.
_ENISA = _COMMON + """
write = kw._write
def slow(paths, entries):
    (root / "reading").touch()
    deadline = time.monotonic() + 20
    while not (root / "other").exists() and time.monotonic() < deadline: time.sleep(0.01)
    time.sleep(0.5)
    write(paths, entries)
kw._write = slow
serve([{"cveId": c, "sources": ["eukev_kev"], "dateAdded": f"{now:%Y-%m-%d}"}
       for c in ids[10:] + [f"CVE-2026-{i}" for i in range(10)]])
print(kev_enisa.refresh_enisa(paths, KevConfig(), now).status)
"""
_CISA = _COMMON + """
serve({"dateReleased": now.isoformat(), "vulnerabilities": [{"cveID": c} for c in ids]})
(root / "other").touch()
print(kev_refresh.refresh_from(paths, ("https://kev.example/f.json",)).withdrawn)
"""
_ACCEPT = _COMMON + """
(root / "other").touch()
print(kw.accept_withdrawals(paths, "demo", ["CVE-1999-1"]))
"""


@pytest.fixture
def box(tmp_path) -> BoxPaths:
    paths = BoxPaths(root=tmp_path)
    paths.kev_enisa.parent.mkdir(parents=True)
    now = datetime.now(timezone.utc).isoformat()
    ids = [f"CVE-2021-{i:05d}" for i in range(1400)]
    paths.kev_enisa.write_text(json.dumps({
        "fetched_at": now, "etag": None, "last_modified": None,
        "entries": dict.fromkeys(ids, ["eukev_kev"])}))
    paths.kev_catalog.write_text(json.dumps({
        "source": "https://kev.example/f.json", "released_at": "2026-01-01T00:00:00+00:00",
        "fetched_at": now, "cve_ids": [*ids, "CVE-2000-1"]}))
    paths.kev_withdrawn.write_text(json.dumps({"withdrawn": {
        "CVE-1999-1": {"source": ENISA_URL, "at": "2026-01-01T00:00:00+00:00"}}}))
    return paths


def _start(paths: BoxPaths, code: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", textwrap.dedent(code), str(paths.root)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _overlap(paths: BoxPaths, other: str) -> tuple[str, str]:
    first = _start(paths, _ENISA)
    try:
        while not (paths.root / "reading").exists():
            assert first.poll() is None, first.communicate()
        second = _start(paths, other)
        out = second.communicate(timeout=60)
        assert second.returncode == 0, out
        done = first.communicate(timeout=60)
        assert first.returncode == 0, done
        return done[0].strip(), out[0].strip()
    finally:
        first.kill()


def test_an_accept_during_a_refresh_keeps_both_records(box) -> None:
    assert _overlap(box, _ACCEPT) == ("updated", "['CVE-1999-1']")
    recorded = load_withdrawals(box)
    assert recorded["CVE-1999-1"].accepted == {"demo"}
    assert {f"CVE-2021-{i:05d}" for i in range(10)} <= set(recorded)


def test_two_refreshes_at_once_keep_both_records(box) -> None:
    # CISA's catalog drops one CVE, and lists what ENISA's drops: those
    # records end, as CISA still counts them.
    assert _overlap(box, _CISA) == ("updated", "('CVE-2000-1',)")
    assert set(load_withdrawals(box)) == {"CVE-1999-1", "CVE-2000-1"}
    assert "CVE-2021-00000" not in json.loads(box.kev_enisa.read_text())["entries"]


def test_a_lock_that_stays_held_fails_loudly_and_changes_nothing(box, monkeypatch) -> None:
    monkeypatch.setattr(kev_lock, "WAIT_SECONDS", 0.2)
    monkeypatch.setattr("boxmunge.cve.kev_enisa.download", lambda *a, **k: (
        __import__("boxmunge.cve.kev_http", fromlist=["x"]).Downloaded(b"[]", None, None)))
    before = box.kev_withdrawn.read_text(), box.kev_enisa.read_text()
    with LockFile(box.kev_lists_lock) as held:
        assert held.acquire(fcntl.LOCK_EX)
        with pytest.raises(KevWithdrawalsError, match="has held") as e:
            accept_withdrawals(box, "demo", ["CVE-1999-1"])
        assert "remove" not in e.value.advice
        result = refresh_enisa(box, KevConfig(), datetime.now(timezone.utc))
        assert result.failed and "has held" in result.error
    assert (box.kev_withdrawn.read_text(), box.kev_enisa.read_text()) == before


def test_a_linked_lock_is_refused(box) -> None:
    box.kev_lists_lock.symlink_to(box.state / "elsewhere")
    with pytest.raises(KevLockError, match="cannot open the lock"), lists_lock(box):
        pass


def test_the_lock_is_free_again_after_a_failure(box) -> None:
    with pytest.raises(RuntimeError), lists_lock(box):
        raise RuntimeError
    with lists_lock(box):
        record_withdrawals(box, ENISA_URL, ["CVE-1999-2"], [])
    assert "CVE-1999-2" in load_withdrawals(box)
