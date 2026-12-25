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
      diversion by dash to: /bin/sh.distrib
  dpkg --verify PKG (rpm format, dpkg(1)): one line per path that failed a check,
  nine check characters, a space, 'c' for a conffile or a space, a space, the path:
      ??5?????? c /etc/apparmor/logprof.conf
      missing     /usr/share/doc/x/README (No such file or directory)
  /var/lib/dpkg/info/PKG.md5sums: "<md5>  <path without the leading slash>";
  PKG.conffiles: one absolute path per line.
"""
from __future__ import annotations

import os
import subprocess

import pytest

from boxmunge import aide_packages as mod

MD5 = "d41d8cd98f00b204e9800998ecf8427e"


@pytest.fixture
def dpkg(monkeypatch, tmp_path):
    """Owners {path: 'pkg[, pkg]'}, verify output {pkg: text}; records every call.
    state['ship'](pkg, *paths) writes the package's md5sums list."""
    info = tmp_path / "info"
    info.mkdir()
    state = {"owners": {}, "verify": {}, "calls": [], "search_rc": None, "search_err": None, "answer_as": {}}

    def fake(*args):
        state["calls"].append(args)
        if args[0] == "-S":
            out, err = [], []
            for p in args[1:]:
                if p in state["owners"]:
                    out.append(f"{state['owners'][p]}: {state['answer_as'].get(p, p)}")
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

    def ship(pkg, *paths, conffiles=()):
        (info / f"{pkg}.md5sums").write_text("".join(f"{MD5}  {p.lstrip('/')}\n" for p in paths))
        if conffiles:
            (info / f"{pkg}.conffiles").write_text("".join(f"{p}\n" for p in conffiles))

    monkeypatch.setattr(mod, "_dpkg", fake)
    monkeypatch.setattr(mod, "INFO", info)
    monkeypatch.setattr(mod, "ROOT_UID", os.getuid())  # the test's files are the test user's
    etc = tmp_path / "etc"
    (etc / "apparmor").mkdir(parents=True)
    (etc / "audit").mkdir()
    for name in ("apparmor/easyprof.conf", "apparmor/logprof.conf", "apparmor/severity.db",
                 "audit/audisp-filter.conf", "passwd"):
        (etc / name).write_text("x")
        (etc / name).chmod(0o644)
    (etc / "apparmor").chmod(0o755)
    (etc / "audit").chmod(0o750)
    state["etc"], state["ship"] = etc, ship
    return state


def test_a_package_owned_unmodified_file_and_directory_are_forgiven(dpkg) -> None:
    etc = dpkg["etc"]
    f, d = str(etc / "apparmor/easyprof.conf"), str(etc / "audit")
    dpkg["owners"] = {f: "apparmor-utils", d: "auditd"}
    dpkg["ship"]("apparmor-utils", f)
    assert mod.unmodified([f, d]) == {f, d}
    # One dpkg -S for every path; --verify only for packages owning a regular file.
    assert dpkg["calls"] == [("-S", f, d), ("--verify", "apparmor-utils")]


def test_one_verify_per_package_and_shared_directories(dpkg) -> None:
    etc = dpkg["etc"]
    a, b, d = (str(etc / n) for n in ("apparmor/easyprof.conf", "apparmor/severity.db", "apparmor"))
    dpkg["owners"] = {a: "apparmor-utils", b: "apparmor-utils", d: "apparmor, apparmor-utils"}
    dpkg["ship"]("apparmor-utils", a, b)
    assert mod.unmodified([a, b, d]) == {a, b, d}
    assert [c for c in dpkg["calls"] if c[0] == "--verify"] == [("--verify", "apparmor-utils")]


def test_a_directory_where_a_package_ships_a_file_is_refused(dpkg) -> None:
    replaced, conf, shared = (str(dpkg["etc"] / n) for n in ("audit", "audit/rules.d", "apparmor"))
    os.mkdir(conf, 0o755)
    dpkg["owners"] = {replaced: "base-files", conf: "auditd", shared: "apparmor, apparmor-utils"}
    dpkg["ship"]("base-files", replaced)
    dpkg["ship"]("auditd", conffiles=[conf])
    dpkg["ship"]("apparmor-utils", f"{shared}/easyprof.conf")
    assert mod.unmodified([replaced, conf, shared]) == {shared}


def test_a_conffile_is_recorded_through_the_conffiles_list(dpkg) -> None:
    conf = str(dpkg["etc"] / "apparmor/logprof.conf")
    dpkg["owners"] = {conf: "apparmor-utils"}
    dpkg["ship"]("apparmor-utils", conffiles=[conf])
    assert mod.unmodified([conf]) == {conf}


def test_a_modified_conffile_is_refused(dpkg) -> None:
    etc = dpkg["etc"]
    conf, other = str(etc / "apparmor/logprof.conf"), str(etc / "apparmor/easyprof.conf")
    dpkg["owners"] = {conf: "apparmor-utils", other: "apparmor-utils"}
    dpkg["ship"]("apparmor-utils", other, conffiles=[conf])
    dpkg["verify"] = {"apparmor-utils": f"??5?????? c {conf}\n"}
    assert mod.unmodified([conf, other]) == {other}


def test_an_owned_file_dpkg_holds_no_digest_for_is_refused(dpkg) -> None:
    """--verify is silent about a file missing from md5sums; silence is not a check."""
    etc = dpkg["etc"]
    f, g = str(etc / "apparmor/easyprof.conf"), str(etc / "apparmor/severity.db")
    dpkg["owners"] = {f: "apparmor-utils", g: "apparmor"}
    dpkg["ship"]("apparmor-utils", g)    # the wrong package lists g; apparmor has no md5sums at all
    assert mod.unmodified([f, g]) == set()


@pytest.mark.parametrize("mode", [0o4755, 0o2755, 0o646])
def test_a_setuid_setgid_or_world_writable_file_is_refused(dpkg, mode) -> None:
    f = str(dpkg["etc"] / "apparmor/easyprof.conf")
    dpkg["owners"] = {f: "apparmor-utils"}
    dpkg["ship"]("apparmor-utils", f)
    os.chmod(f, mode)
    assert mod.unmodified([f]) == set()


def test_a_file_or_directory_not_owned_by_root_is_refused(dpkg, monkeypatch) -> None:
    etc = dpkg["etc"]
    f, d = str(etc / "apparmor/easyprof.conf"), str(etc / "audit")
    dpkg["owners"] = {f: "apparmor-utils", d: "auditd"}
    dpkg["ship"]("apparmor-utils", f)
    monkeypatch.setattr(mod, "ROOT_UID", os.getuid() + 1)
    assert mod.unmodified([f, d]) == set()


def test_a_world_writable_directory_is_refused_unless_sticky(dpkg) -> None:
    d = dpkg["etc"] / "audit"
    dpkg["owners"] = {str(d): "auditd"}
    d.chmod(0o777)
    assert mod.unmodified([str(d)]) == set()
    d.chmod(0o1777)
    assert mod.unmodified([str(d)]) == {str(d)}


def test_a_modified_owned_file_is_refused_like_passwd_would_be(dpkg) -> None:
    """Were /etc/passwd shipped by a package, a digest mismatch would still refuse it."""
    passwd = str(dpkg["etc"] / "passwd")
    dpkg["owners"] = {passwd: "base-passwd"}
    dpkg["ship"]("base-passwd", passwd)
    dpkg["verify"] = {"base-passwd": f"??5??????   {passwd}\n"}
    assert mod.unmodified([passwd]) == set()


def test_an_unowned_file_like_passwd_stays_refused(dpkg) -> None:
    """/etc/passwd is made by base-passwd's scripts, not shipped: dpkg -S owns nothing."""
    etc = dpkg["etc"]
    passwd, owned = str(etc / "passwd"), str(etc / "apparmor/easyprof.conf")
    dpkg["owners"] = {owned: "apparmor-utils"}
    dpkg["ship"]("apparmor-utils", owned)
    assert mod.unmodified([passwd, owned]) == {owned}


def test_a_missing_entry_in_the_verify_listing_refuses(dpkg) -> None:
    f = str(dpkg["etc"] / "apparmor/severity.db")
    dpkg["owners"] = {f: "apparmor"}
    dpkg["ship"]("apparmor", f)
    dpkg["verify"] = {"apparmor": f"missing     {f} (No such file or directory)\n"}
    assert mod.unmodified([f]) == set()


def test_merged_usr_names_are_one_path(dpkg, monkeypatch) -> None:
    """A /bin path that dpkg answers as /usr/bin, with md5sums and verify in /usr spelling."""
    monkeypatch.setattr(mod, "_is_merged", lambda top: True)
    assert mod.spellings("/bin/ls") == {"/bin/ls", "/usr/bin/ls"}
    assert mod.spellings("/usr/lib/x") == {"/usr/lib/x", "/lib/x"}
    assert mod.spellings("/etc/x") == {"/etc/x"}
    monkeypatch.setattr(mod, "_kind", lambda p: "file")   # /bin/aa-x is not on the test host
    dpkg["owners"] = {"/bin/aa-x": "apparmor-utils"}
    dpkg["answer_as"] = {"/bin/aa-x": "/usr/bin/aa-x"}
    dpkg["ship"]("apparmor-utils", "/usr/bin/aa-x")
    assert mod.unmodified(["/bin/aa-x"]) == {"/bin/aa-x"}
    dpkg["verify"] = {"apparmor-utils": "??5??????   /usr/bin/aa-x\n"}
    assert mod.unmodified(["/bin/aa-x"]) == set()


def test_bin_is_not_usr_bin_without_the_merged_links(monkeypatch) -> None:
    monkeypatch.setattr(mod, "_is_merged", lambda top: False)
    assert mod.spellings("/bin/ls") == {"/bin/ls"}
    assert mod.spellings("/usr/bin/ls") == {"/usr/bin/ls"}


@pytest.mark.parametrize("case", ["search-error", "verify-error", "verify-garbage", "search-garbage", "md5sums-garbage", "md5sums-binary"])
def test_a_dpkg_error_forgives_nothing(dpkg, case, capsys) -> None:
    etc = dpkg["etc"]
    f, d = str(etc / "apparmor/easyprof.conf"), str(etc / "audit")
    dpkg["owners"] = {f: "apparmor-utils", d: "auditd"}
    dpkg["ship"]("apparmor-utils", f)
    if case == "search-error":
        dpkg["search_rc"], dpkg["search_err"] = 2, "dpkg-query: error: cannot read /var/lib/dpkg/status"
    elif case == "verify-error":
        dpkg["verify"] = {"apparmor-utils": (2, "dpkg: error: package 'apparmor-utils' is not installed")}
    elif case == "verify-garbage":
        dpkg["verify"] = {"apparmor-utils": "something new\n"}
    elif case == "md5sums-garbage":
        (mod.INFO / "apparmor-utils.md5sums").write_text("not a digest line\n")
    elif case == "md5sums-binary":
        (mod.INFO / "apparmor-utils.md5sums").write_bytes(b"\xff\xfe\x00")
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
    dpkg["owners"] = {str(link): "base-files", str(etc / "gone"): "base-files"}
    # Real shape: "diversion by dash from: /bin/sh", "diversion by dash to: /bin/sh.distrib", "dash: /bin/sh".
    dpkg["owners"][diverted] = f"diversion by x from: {diverted}\ndiversion by x to: {diverted}.distrib\napparmor"
    dpkg["ship"]("apparmor", diverted)
    pattern = str(etc / "apparmor/*")
    assert mod.unmodified([diverted, str(link), str(etc / "gone"), pattern]) == set()
    assert all(pattern not in c for c in dpkg["calls"])


def test_nothing_to_ask_runs_nothing(dpkg) -> None:
    assert mod.unmodified([]) == set() and dpkg["calls"] == []
