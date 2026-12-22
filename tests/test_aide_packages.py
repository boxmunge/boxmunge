# SPDX-License-Identifier: Apache-2.0
"""aide_packages: only a package's own unmodified files and its directories are forgiven.

The fake dpkg answers in Debian's real formats:
  dpkg -S (dpkg-query --search), one line per owned path, packages comma-separated:
      apparmor-utils: /etc/apparmor/easyprof.conf
      apparmor, apparmor-utils: /etc/apparmor
  and, per path no package owns, on stderr with exit status 1:
      dpkg-query: no path found matching pattern /etc/passwd
  a diverted path adds:
      diversion by dash from: /bin/sh
  dpkg --verify PKG (rpm format, dpkg(1)): one line per path that failed a check,
  nine check characters, a space, 'c' for a conffile or a space, a space, the path:
      ??5?????? c /etc/apparmor/logprof.conf
      missing     /usr/share/doc/x/README (No such file or directory)
"""
from __future__ import annotations

import subprocess

import pytest

from boxmunge import aide_packages as mod


@pytest.fixture
def dpkg(monkeypatch, tmp_path):
    """Owners {path: 'pkg[, pkg]'}, verify output {pkg: text}; records every call."""
    state = {"owners": {}, "verify": {}, "calls": [], "search_rc": None, "search_err": None}

    def fake(*args):
        state["calls"].append(args)
        if args[0] == "-S":
            out, err = [], []
            for p in args[1:]:
                if p in state["owners"]:
                    out.append(f"{state['owners'][p]}: {p}")
                else:
                    err.append(f"dpkg-query: no path found matching pattern {p}")
            rc = 1 if err else 0
            if state["search_rc"] is not None:
                rc, err = state["search_rc"], [state["search_err"]]
            return subprocess.CompletedProcess(args, rc, "".join(f"{x}\n" for x in out), "".join(f"{x}\n" for x in err))
        assert args[0] == "--verify" and len(args) == 2
        text = state["verify"].get(args[1], "")
        if isinstance(text, tuple):
            return subprocess.CompletedProcess(args, text[0], "", text[1])
        return subprocess.CompletedProcess(args, 1 if text else 0, text, "")

    monkeypatch.setattr(mod, "_dpkg", fake)
    etc = tmp_path / "etc"
    (etc / "apparmor").mkdir(parents=True)
    (etc / "audit").mkdir()
    for name in ("apparmor/easyprof.conf", "apparmor/logprof.conf", "apparmor/severity.db",
                 "audit/audisp-filter.conf", "passwd"):
        (etc / name).write_text("x")
    state["etc"] = etc
    return state


def test_a_package_owned_unmodified_file_and_directory_are_forgiven(dpkg) -> None:
    etc = dpkg["etc"]
    f, d = str(etc / "apparmor/easyprof.conf"), str(etc / "audit")
    dpkg["owners"] = {f: "apparmor-utils", d: "auditd"}
    assert mod.unmodified([f, d]) == {f, d}
    # One dpkg -S for every path; --verify only for packages owning a regular file.
    assert dpkg["calls"] == [("-S", f, d), ("--verify", "apparmor-utils")]


def test_one_verify_per_package_and_shared_directories(dpkg) -> None:
    etc = dpkg["etc"]
    a, b, d = (str(etc / n) for n in ("apparmor/easyprof.conf", "apparmor/severity.db", "apparmor"))
    dpkg["owners"] = {a: "apparmor-utils", b: "apparmor-utils", d: "apparmor, apparmor-utils"}
    assert mod.unmodified([a, b, d]) == {a, b, d}
    assert [c for c in dpkg["calls"] if c[0] == "--verify"] == [("--verify", "apparmor-utils")]


def test_a_modified_conffile_is_refused(dpkg) -> None:
    etc = dpkg["etc"]
    conf, other = str(etc / "apparmor/logprof.conf"), str(etc / "apparmor/easyprof.conf")
    dpkg["owners"] = {conf: "apparmor-utils", other: "apparmor-utils"}
    dpkg["verify"] = {"apparmor-utils": f"??5?????? c {conf}\n"}
    assert mod.unmodified([conf, other]) == {other}


def test_a_modified_owned_file_is_refused_like_passwd_would_be(dpkg) -> None:
    """Were /etc/passwd shipped by a package, a digest mismatch would still refuse it."""
    passwd = str(dpkg["etc"] / "passwd")
    dpkg["owners"] = {passwd: "base-passwd"}
    dpkg["verify"] = {"base-passwd": f"??5??????   {passwd}\n"}
    assert mod.unmodified([passwd]) == set()


def test_an_unowned_file_like_passwd_stays_refused(dpkg) -> None:
    """/etc/passwd is made by base-passwd's scripts, not shipped: dpkg -S owns nothing."""
    etc = dpkg["etc"]
    passwd, owned = str(etc / "passwd"), str(etc / "apparmor/easyprof.conf")
    dpkg["owners"] = {owned: "apparmor-utils"}
    assert mod.unmodified([passwd, owned]) == {owned}


def test_a_missing_entry_in_the_verify_listing_refuses(dpkg) -> None:
    f = str(dpkg["etc"] / "apparmor/severity.db")
    dpkg["owners"] = {f: "apparmor"}
    dpkg["verify"] = {"apparmor": f"missing     {f} (No such file or directory)\n"}
    assert mod.unmodified([f]) == set()


@pytest.mark.parametrize("case", ["search-error", "verify-error", "verify-garbage", "search-garbage"])
def test_a_dpkg_error_forgives_nothing(dpkg, case, capsys) -> None:
    etc = dpkg["etc"]
    f, d = str(etc / "apparmor/easyprof.conf"), str(etc / "audit")
    dpkg["owners"] = {f: "apparmor-utils", d: "auditd"}
    if case == "search-error":
        dpkg["search_rc"], dpkg["search_err"] = 2, "dpkg-query: error: cannot read /var/lib/dpkg/status"
    elif case == "verify-error":
        dpkg["verify"] = {"apparmor-utils": (2, "dpkg: error: package 'apparmor-utils' is not installed")}
    elif case == "verify-garbage":
        dpkg["verify"] = {"apparmor-utils": "something new\n"}
    else:
        dpkg["owners"][d] = "Not A Package!"
    assert mod.unmodified([f, d]) == set()
    assert "no package file is taken as unmodified" in capsys.readouterr().err


def test_dpkg_that_cannot_run_forgives_nothing(dpkg, monkeypatch) -> None:
    f = str(dpkg["etc"] / "apparmor/easyprof.conf")

    def boom(*args):
        raise subprocess.TimeoutExpired(["dpkg", *args], mod.TIMEOUT)
    monkeypatch.setattr(mod, "_dpkg", boom)
    assert mod.unmodified([f]) == set()


def test_diverted_symlinked_missing_and_pattern_paths_are_refused(dpkg) -> None:
    etc = dpkg["etc"]
    diverted, link = str(etc / "apparmor/severity.db"), etc / "link"
    link.symlink_to(etc / "passwd")
    dpkg["owners"] = {diverted: "apparmor", str(link): "base-files", str(etc / "gone"): "base-files"}
    # Real shape: "diversion by dash from: /bin/sh", "diversion by dash to: /bin/sh.distrib", "dash: /bin/sh".
    dpkg["owners"][diverted] = f"diversion by x from: {diverted}\ndiversion by x to: {diverted}.distrib\napparmor"
    pattern = str(etc / "apparmor/*")
    assert mod.unmodified([diverted, str(link), str(etc / "gone"), pattern]) == set()
    assert all(pattern not in c for c in dpkg["calls"])


def test_nothing_to_ask_runs_nothing(dpkg) -> None:
    assert mod.unmodified([]) == set() and dpkg["calls"] == []
