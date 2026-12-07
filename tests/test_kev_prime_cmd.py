# SPDX-License-Identifier: Apache-2.0
"""_kev-prime: the KEV catalog is fetched once at install, so the first deploy
is not refused for want of one (#377); a failed fetch never fails the install."""
from __future__ import annotations

import contextlib
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from boxmunge.commands import kev_prime_cmd as cmd
from boxmunge.cve.kev import KevCatalog
from boxmunge.cve.kev_refresh import UNREACHABLE, KevRefresh, SourceFailure
from boxmunge.paths import BoxPaths

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = (REPO / "install.sh").read_text()
BASH = shutil.which("bash")
NOW = datetime.now(timezone.utc)


@pytest.fixture
def box(tmp_path, monkeypatch):
    paths = BoxPaths(tmp_path)
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(cmd, "log_warning", lambda *a, **k: None)
    monkeypatch.setattr(cmd, "log_operation", lambda *a, **k: None)
    monkeypatch.setattr(cmd, "load_kev", lambda p: KevCatalog(frozenset(), None, None, None))
    monkeypatch.setattr(cmd, "fleet_lock", lambda p: contextlib.nullcontext())
    return paths


def test_fetches_when_there_is_no_catalog(box, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cmd, "refresh_kev",
                        lambda paths, **kw: calls.append(kw) or KevRefresh(source="https://x"))
    cmd.cmd_kev_prime([])
    assert calls == [{"nightly": False}]  # the KEV watch's own refresh
    assert "KEV catalog fetched." in capsys.readouterr().out


def test_noop_and_silent_with_a_usable_catalog(box, monkeypatch, capsys):
    monkeypatch.setattr(cmd, "load_kev", lambda p: KevCatalog(frozenset({"CVE-1"}), NOW, NOW, "s"))
    monkeypatch.setattr(cmd, "refresh_kev", lambda *a, **k: pytest.fail("fetched"))
    cmd.cmd_kev_prime([])
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""


def test_a_failed_fetch_is_a_warning_not_an_error(box, monkeypatch, capsys):
    fail = KevRefresh(source=None, failures=(SourceFailure("https://x", UNREACHABLE, "no route"),))
    monkeypatch.setattr(cmd, "refresh_kev", lambda paths, **kw: fail)
    cmd.cmd_kev_prime([])  # returns: exit 0
    err = capsys.readouterr().err
    assert "WARNING: could not fetch the KEV catalog now" in err
    assert "kev-watch retries within ~30 minutes" in err and "no route" in err


def test_a_hung_fetch_is_cut_off(box, monkeypatch, capsys):
    monkeypatch.setattr(cmd, "DEADLINE_SECONDS", 1)
    monkeypatch.setattr(cmd, "refresh_kev", lambda paths, **kw: time.sleep(10))
    cmd.cmd_kev_prime([])
    assert "no answer within 1s" in capsys.readouterr().err


def test_deadline_after_the_catalog_was_cached_is_not_a_failure(box, monkeypatch, capsys):
    loads = iter([KevCatalog(frozenset(), None, None, None),
                  KevCatalog(frozenset({"CVE-1"}), NOW, NOW, "s")])
    monkeypatch.setattr(cmd, "load_kev", lambda p: next(loads))
    monkeypatch.setattr(cmd, "DEADLINE_SECONDS", 1)
    monkeypatch.setattr(cmd, "refresh_kev", lambda paths, **kw: time.sleep(10))
    cmd.cmd_kev_prime([])
    out = capsys.readouterr()
    assert "WARNING" not in out.err and "KEV catalog fetched." in out.out


def test_a_scan_holding_the_fleet_lock_is_left_alone(box, monkeypatch, capsys):
    from boxmunge.cve.fleet_lock import FleetLockBusy

    def busy(p):
        raise FleetLockBusy("held")
    monkeypatch.setattr(cmd, "fleet_lock", busy)
    monkeypatch.setattr(cmd, "refresh_kev", lambda *a, **k: pytest.fail("fetched"))
    cmd.cmd_kev_prime([])
    assert capsys.readouterr().err == ""


def test_refuses_non_root(box, monkeypatch):
    monkeypatch.setattr(cmd, "running_as_root", lambda: False)
    with pytest.raises(SystemExit) as e:
        cmd.cmd_kev_prime([])
    assert e.value.code == 1


def test_registered_and_listed():
    from boxmunge.cli import COMMANDS
    from boxmunge.commands.help import HELP_TEXT
    from boxmunge.commands.usage import USAGE
    assert COMMANDS["_kev-prime"] is cmd.cmd_kev_prime
    assert "_kev-prime" in HELP_TEXT and "_kev-prime" in USAGE


def _step() -> str:
    m = re.search(r'^"\$\(release_venv[^\n]*\n[^\n]*_kev-prime failed[^\n]*\n', INSTALL_SH, re.M)
    assert m, "install.sh does not run _kev-prime"
    return m.group(0)


def test_install_sh_runs_the_step_after_the_package_is_installed():
    assert INSTALL_SH.index("_kev-prime") > INSTALL_SH.index("apply_cdn_trust\n")
    assert INSTALL_SH.index("_kev-prime") > INSTALL_SH.index("--no-build-isolation")
    assert "note_incomplete" not in _step() and "exit" not in _step()


@pytest.mark.parametrize("shim", [0, 1])
def test_a_failing_prime_does_not_fail_install_or_the_shim(tmp_path, shim):
    """The step, run as install.sh runs it (set -e), with a prime that fails."""
    venv = tmp_path / "venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "boxmunge-server").write_text("#!/bin/sh\necho 'boom' >&2\nexit 1\n")
    (venv / "boxmunge-server").chmod(0o755)
    script = (f'set -euo pipefail\nFROM_UPGRADE_SHIM={shim}\nBOXMUNGE_ROOT=/x\n'
              f'release_venv() {{ echo {venv.parent}; }}\n{_step()}echo reached\n')
    r = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
    assert r.returncode == 0 and "reached" in r.stdout, r.stderr
    assert "WARNING: _kev-prime failed" in r.stderr
