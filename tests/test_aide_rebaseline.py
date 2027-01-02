# SPDX-License-Identifier: Apache-2.0
"""The one-off AIDE rebaseline: rebuild when only excluded or boxmunge paths differ."""
from __future__ import annotations

import json
import os

import pytest

from boxmunge import aide_rebaseline as mod

REPORT = """AIDE found differences between database and filesystem!!

Summary:
  Total number of entries:\t100
  Added entries:\t\t{added}
  Removed entries:\t\t{removed}
  Changed entries:\t\t{changed}

---------------------------------------------------
Added entries:
---------------------------------------------------

{added_lines}
---------------------------------------------------
Removed entries:
---------------------------------------------------

{removed_lines}
---------------------------------------------------
Changed entries:
---------------------------------------------------

{changed_lines}
---------------------------------------------------
Detailed information about changes:
---------------------------------------------------

File: /etc/unrelated
"""


def report(added=(), removed=(), changed=()) -> str:
    lines = lambda items, mark: "\n".join(f"{mark}: {p}" for p in items) + "\n" if items else ""
    return REPORT.format(added=len(added), removed=len(removed), changed=len(changed),
                         added_lines=lines(added, "f++++++++++++++++"), removed_lines=lines(removed, "f----------------"),
                         changed_lines=lines(changed, "f   ...    .C..."))


@pytest.fixture
def box(paths, tmp_path, monkeypatch):
    """A fake aide that prints REPORT from a file and, on --init, writes db.new."""
    root = tmp_path / "opt-boxmunge"
    db_dir = tmp_path / "aide"
    db_dir.mkdir()
    (db_dir / "aide.db").write_text("old")
    conf = tmp_path / "aide.conf"
    conf.write_text(f"database_in=file:{db_dir}/aide.db\ndatabase_out=file:{db_dir}/aide.db.new\ndatabase_new=file:{db_dir}/aide.db.new\n")
    rules = tmp_path / "90_boxmunge"
    rules.write_text(f"{root} Full\n!/var/lib/docker\n!/var/lib/containerd\n")
    out = tmp_path / "report.txt"
    log = tmp_path / "aide-calls"
    aide = tmp_path / "fake-aide"
    # Like aide: --init writes the --config file's database_out (first setting); each
    # config it is given is copied to `configs` (the private one is gone afterwards).
    aide.write_text(f'#!/bin/sh\necho "$@" >> {log}\nconf=$2\n'
                    f'{{ echo "== $*"; cat "$conf"; }} >> {tmp_path}/configs\n'
                    'dbout=$(sed -n "s/^database_out=file://p" "$conf" | head -n 1)\n'
                    'for a; do last=$a; done\n'
                    'case "$last" in\n'
                    f'--check) cat {out}; exit "$(cat {tmp_path}/rc)";;\n'
                    '--init) echo new > "$dbout"; exit 0;;\n'
                    f'--compare) cat {tmp_path}/compare 2>/dev/null || cat {out}; exit "$(cat {tmp_path}/rc)";;\nesac\n')
    aide.chmod(0o755)
    (tmp_path / "rc").write_text("0")
    for name, value in (("AIDE", str(aide)), ("CONFIG", conf), ("RULES", rules)):
        monkeypatch.setattr(mod, name, value)
    vouched: set[str] = set()   # what dpkg vouches for (aide_packages has its own tests)
    monkeypatch.setattr(mod, "unmodified", lambda found: vouched & set(found))
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)

    def run(text, rc=0):
        out.write_text(text)
        (tmp_path / "rc").write_text(str(rc))
        return mod.rebaseline(paths, root)
    run.db, run.log, run.root, run.dir, run.conf = db_dir / "aide.db", log, root, db_dir, conf
    run.private, run.vouched = db_dir / mod.PRIVATE_NAME, vouched
    run.configs = lambda: (tmp_path / "configs").read_text()
    run.leftover = lambda: sorted(p.name for p in db_dir.glob(".boxmunge-aide-*"))
    run.compare = lambda text: (tmp_path / "compare").write_text(text)
    run.record = lambda: json.loads(paths.aide_rebaseline.read_text())
    return run


def test_only_docker_and_boxmunge_differences_rebuild_the_database(box) -> None:
    status, message = box(report(added=[f"{box.root}/bin/x"], removed=["/var/lib/docker/vfs/a", "/var/lib/containerd/b"], changed=[]), rc=7)
    assert status == "rebuilt", message
    assert box.db.read_text() == "new\n"
    assert not box.private.exists() and not box.db.with_name("aide.db.new").exists()
    assert "--init" in box.log.read_text() and box.leftover() == []
    assert box.record()["status"] == "rebuilt"


def test_a_difference_outside_those_paths_refuses_and_keeps_the_database(box) -> None:
    status, message = box(report(changed=["/etc/passwd", "/var/lib/docker/x"]), rc=4)
    assert status == "refused" and message == mod.REFUSED
    assert box.db.read_text() == "old" and "--init" not in box.log.read_text()
    record = box.record()
    assert record["status"] == "refused" and record["examples"] == ["/etc/passwd"]


def test_files_the_installer_writes_do_not_stop_the_rebuild(box) -> None:
    status, message = box(report(added=["/etc/systemd/system/boxmunge-apid.service", "/etc/sudoers.d/boxmunge-deploy"],
                                 changed=["/etc/systemd/system", "/etc/sudoers.d", "/usr/local/bin/boxmunge-server",
                                          "/var/lib/docker/x"]), rc=7)
    assert status == "rebuilt", message


@pytest.mark.parametrize("path", ["/etc/passwd", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/systemd/system/sshd.service"])
def test_a_change_to_a_file_the_installer_does_not_write_refuses(box, path) -> None:
    status, message = box(report(added=["/etc/systemd/system/boxmunge-apid.service"], changed=[path]), rc=5)
    assert status == "refused" and box.record()["examples"] == [path]
    assert box.db.read_text() == "old"


def test_no_differences_leaves_the_database_alone(box) -> None:
    status, _ = box(report())
    assert status == "current" and box.db.read_text() == "old" and "--init" not in box.log.read_text()


def test_an_aide_failure_or_an_unreadable_report_never_rebuilds(box) -> None:
    assert box(report(), rc=17)[0] == "failed"
    summary_only = report().replace("Added entries:\t\t0", "Added entries:\t\t3")
    assert box(summary_only, rc=1)[0] == "failed"
    assert box.db.read_text() == "old" and "--init" not in box.log.read_text()


def test_a_missing_aide_skips_without_a_record(paths, monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(mod, "AIDE", str(tmp_path / "no-aide"))
    with pytest.raises(mod.Skipped):
        mod.rebaseline(paths, tmp_path)
    assert not paths.aide_rebaseline.exists()


def test_health_records_a_refusal_without_warning(box, paths) -> None:
    """A refusal leaves AIDE as it was; its daily report stays the signal."""
    box(report(changed=["/etc/passwd"]), rc=4)
    assert box.record()["status"] == "refused"
    status, detail = mod.health_row(paths)
    assert status == "ok" and "database not rebuilt" in detail and "1 change(s)" in detail and "/etc/passwd" in detail
    box(report(), rc=17)
    status, detail = mod.health_row(paths)
    assert status == "warn" and detail.startswith("the AIDE check failed") and "sudo" not in detail


def test_what_a_running_system_rewrites_does_not_stop_the_rebuild(box) -> None:
    """The 0.14.0 -> 0.14.1 upgrade on a VM listed these and was refused."""
    churn = ["/run/ufw.lock", "/run/udev/rules.d/90-netplan.rules", "/dev/char", "/var/log/audit/audit.log.1",
             "/var/log/aide/aideinit.errors", "/var/lib/systemd/timers/stamp-boxmunge-auto-update.timer"]
    status, message = box(report(added=["/etc/boxmunge/ssh/deploy.keys"], changed=churn), rc=5)
    assert status == "rebuilt", message
    status, _ = box(report(added=["/var/lib/cloud/scripts/per-boot/x.sh"], changed=churn), rc=5)
    assert status == "refused" and box.record()["examples"] == ["/var/lib/cloud/scripts/per-boot/x.sh"]


@pytest.mark.parametrize("text, rc, status", [(report(changed=["/etc/passwd"]), 4, "ok"), (report(), 17, "warn")])
def test_a_database_the_owner_made_since_ends_what_health_says_of_the_rebuild(box, paths, monkeypatch, text, rc, status) -> None:
    monkeypatch.setattr(mod, "DEFAULT_DB", box.db)
    os.utime(box.db, (1, 1))   # an old database: the record is newer
    box(text, rc=rc)
    row = mod.health_row(paths)
    assert row is not None and row[0] == status
    if status == "ok":
        assert mod.ACCEPT in row[1]
    box.db.unlink()
    assert mod.health_row(paths) == row   # no database at all: still said
    box.db.write_text("made by aideinit")
    assert mod.health_row(paths) is None


# Entries as AIDE 0.19 prints them.
@pytest.mark.parametrize("attributes,kept", [
    ("f =.... mc..... . ", False), ("d =.... .c.. .. . ", False), ("d =.... mc.. .. . ", False),
    ("l.=.... mc..  .   ", False),
    ("f =.... mc..H.. . ", True), ("f >.... mc..... . ", True), ("f =.p.. .c..... . ", True),
    ("f =..u. .c..... . ", True), ("f =.... mci.... . ", True), ("d =.... mc.n .. . ", True),
    ("f =.... mc..  . . ", True),   # content not compared
    ("ll=.... mc..  .   ", True), ("! =.... mc..  . . ", True), ("f =.... mc..... A ", True), ("b =.... mc..... . ", True)])
def test_only_an_entry_whose_times_alone_changed_is_left_out(attributes, kept) -> None:
    text = REPORT.format(added=0, removed=0, changed=1, added_lines="", removed_lines="",
                         changed_lines=f"{attributes}: /etc/passwd\n")
    assert mod.reported_paths(text) == (["/etc/passwd"] if kept else [], 1)


def test_differences_in_times_alone_are_still_cleared_by_a_rebuild(box) -> None:
    text = REPORT.format(added=0, removed=0, changed=1, added_lines="", removed_lines="",
                         changed_lines="f =.... mc..... . : /var/lib/cloud/data/x\n")
    status, message = box(text, rc=4)
    assert status == "rebuilt" and "1 difference(s)" in message
    assert box.db.read_text() == "new\n"


def test_an_added_file_is_never_left_out_for_its_attributes() -> None:
    text = REPORT.format(added=1, removed=0, changed=0, added_lines="f =.... mc..... . : /etc/cron.d/x\n",
                         removed_lines="", changed_lines="")
    assert mod.reported_paths(text) == (["/etc/cron.d/x"], 1)


def test_cloud_inits_cache_is_accepted_only_as_the_last_boot_left_it(tmp_path, monkeypatch) -> None:
    cache, done = "/var/lib/cloud/instances/box/obj.pkl", "/var/lib/cloud/instances/box/boot-finished"
    times: dict[str, int] = {}
    monkeypatch.setattr(mod, "PROC_STAT", tmp_path / "stat")
    mod.PROC_STAT.write_text("cpu  1 2 3\nbtime 1000\nprocesses 5\n")
    second = 10**9
    real = os.lstat

    def lstat(path, *a, **kw):
        if not str(path).startswith("/var/lib/cloud/"):
            return real(path, *a, **kw)
        if path not in times:
            raise FileNotFoundError(path)
        return type("Stat", (), {"st_ctime_ns": times[path]})()
    monkeypatch.setattr(mod.os, "lstat", lstat)
    assert not mod._as_booted(cache)
    times[cache] = 1010 * second
    assert not mod._as_booted(cache)            # the boot has not finished
    times[done] = 1020 * second
    assert mod._as_booted(cache)
    assert not mod._as_booted(cache + "x") and not mod._as_booted(done)
    times[cache] = 1021 * second
    assert not mod._as_booted(cache)            # written since
    times[done] = (1000 + mod.BOOT_LIMIT + 1) * second
    assert not mod._as_booted(cache)            # and boot-finished written again after it
    mod.PROC_STAT.write_text("cpu  1 2 3\n")
    with pytest.raises(ValueError, match="does not say when"):
        mod._as_booted(cache)


def test_the_command_is_root_only_and_registered() -> None:
    from boxmunge.cli import COMMANDS
    from boxmunge.commands.help import HELP_TEXT
    from boxmunge.commands.usage import USAGE
    from boxmunge.shell import NOT_OPERATOR_COMMANDS
    assert "_aide-rebaseline" in COMMANDS and "_aide-rebaseline" in USAGE and "_aide-rebaseline" in HELP_TEXT
    assert "_aide-rebaseline" in NOT_OPERATOR_COMMANDS


# Debian's aide.conf (aide-common 0.17 to 0.19, debian/aide.conf) writes plain paths:
#   database_in=file:/var/lib/aide/aide.db
#   database_out=file:/var/lib/aide/aide.db.new
#   database_new=file:/var/lib/aide/aide.db.new
# A box whose conf uses @@define must resolve too (aide.conf(5) syntax).
def test_define_settings_are_expanded(box, monkeypatch, tmp_path) -> None:
    box.conf.write_text(f"@@define DBDIR {box.dir}\ndatabase_in=file:@@{{DBDIR}}/aide.db\n"
                        "database_out=file:@@{DBDIR}/aide.db.new\ndatabase_new=file:@@{DBDIR}/aide.db.new\n")
    assert box(report(changed=["/var/lib/docker/x"]), rc=4)[0] == "rebuilt"


def test_a_define_in_an_included_file_is_found(box, tmp_path) -> None:
    inc = tmp_path / "inc"
    inc.mkdir()
    (inc / "10_db").write_text(f"@@define DBDIR {box.dir}\n")
    box.conf.write_text(f"@@x_include {inc} ^[a-z0-9_]+$\ndatabase_in=file:@@{{DBDIR}}/aide.db\n"
                        "database_out=file:@@{DBDIR}/aide.db.new\ndatabase_new=file:@@{DBDIR}/aide.db.new\n")
    assert box(report(changed=["/var/lib/docker/x"]), rc=4)[0] == "rebuilt"


def test_an_unresolved_setting_fails_loudly_with_a_record(box) -> None:
    box.conf.write_text("database_in=file:@@{NOPE}/aide.db\ndatabase_out=file:/x\n")
    status, message = box(report(), rc=0)
    assert status == "failed" and "@@" in message and box.record()["status"] == "failed"


def test_a_missing_database_is_recorded_and_health_warns(box, paths) -> None:
    box.db.unlink()
    status, message = box(report(), rc=0)
    assert status == "failed" and "missing" in message
    assert mod.health_row(paths) == ("warn", message)


def test_changes_made_between_the_check_and_the_init_are_not_blessed(box) -> None:
    box.compare(report(added=["/etc/passwd"], changed=["/var/lib/docker/x"]))
    status, message = box(report(changed=["/var/lib/docker/x"]), rc=4)
    assert status == "refused" and box.record()["examples"] == ["/etc/passwd"]
    assert box.db.read_text() == "old", "the old database is kept"
    assert not box.private.exists(), "a refused new database is removed"


def test_a_clean_comparison_replaces_the_database(box) -> None:
    box.compare(report(changed=["/var/lib/docker/x"]))
    assert box(report(changed=["/var/lib/docker/x"]), rc=4)[0] == "rebuilt"
    assert "--compare" in box.log.read_text() and box.db.read_text() == "new\n"
    assert box.log.read_text().count(f"--config {box.dir}/.boxmunge-aide-") == 2


def test_a_move_across_filesystems_is_recorded_and_the_old_database_kept(box, monkeypatch) -> None:
    import errno
    def exdev(src, dst):
        raise OSError(errno.EXDEV, "Invalid cross-device link")
    monkeypatch.setattr(mod.os, "replace", exdev)
    status, message = box(report(changed=["/var/lib/docker/x"]), rc=4)
    assert status == "failed" and "old one was kept" in message and box.db.read_text() == "old"
    assert box.record()["status"] == "failed"


@pytest.mark.parametrize("text,rc,marked", [(report(changed=["/var/lib/docker/x"]), 4, True),
                                           (report(), 0, True),
                                           (report(changed=["/etc/passwd"]), 4, True),
                                           (report(), 17, False)])
def test_the_command_writes_its_marker_only_when_it_reached_a_verdict(box, paths, monkeypatch, text, rc, marked) -> None:
    from boxmunge.commands import aide_rebaseline_cmd as cmd
    out = box.dir.parent / "report.txt"
    out.write_text(text)
    (box.dir.parent / "rc").write_text(str(rc))
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(paths, "root", box.root)
    try:
        cmd.cmd_aide_rebaseline([])
    except SystemExit:
        pass
    assert paths.aide_rules_written.exists() is marked
    if marked:   # the generation aide-dropin.sh compares against (tests/test_aide_rearm.py)
        assert paths.aide_rules_written.read_text() == f"{mod.GENERATION}\n"


def test_a_stale_new_database_is_never_taken_for_this_inits_output(box, monkeypatch) -> None:
    """An interrupted run's output left behind; an --init that exits 0 without writing
    must not let that stale file be compared and swapped in."""
    import subprocess
    stale = box.private
    stale.write_text("stale\n")
    real = mod._run

    def silent_init(*args, **kw):
        if "--init" in args:
            return subprocess.CompletedProcess(args, 0, "", "")
        return real(*args, **kw)

    monkeypatch.setattr(mod, "_run", silent_init)
    status, _ = box(report(changed=["/var/lib/docker/x"]), rc=4)
    assert status == "failed" and box.db.read_text() == "old" and not stale.exists()


def test_the_daily_checks_database_out_is_never_touched(box) -> None:
    """Debian's dailyaidecheck writes aide.conf's database_out (aide.db.new) and can run
    mid-rebaseline; --init and --compare run with a private aide.conf naming our own file."""
    confd = box.dir.parent / "aide.conf.d"
    confd.mkdir()
    (confd / "90_boxmunge").write_text("!/var/lib/docker\n")
    box.conf.write_text(f"@@define DBDIR {box.dir}\ndatabase_in=file:@@{{DBDIR}}/aide.db\n"
                        f"database_out=file:{box.dir}/aide.db.new\n  database_new = file:{box.dir}/aide.db.new\n"
                        f"@@x_include {confd} ^[a-zA-Z0-9_-]+$\n/etc Full\n")
    daily = box.db.with_name("aide.db.new")
    daily.write_text("daily\n")
    box.compare(report(changed=["/var/lib/docker/x"]))
    assert box(report(changed=["/var/lib/docker/x"]), rc=4)[0] == "rebuilt"
    assert box.db.read_text() == "new\n" and daily.read_text() == "daily\n"
    blocks = box.configs().split("== ")[1:]
    assert [b.splitlines()[0].split()[-1] for b in blocks] == ["--check", "--init", "--compare"]
    assert blocks[0].split("\n", 1)[1] == box.conf.read_text(), "--check reads aide.conf itself"
    for block in blocks[1:]:
        body = block.split("\n", 1)[1]
        assert "aide.db.new" not in body
        assert body.count(f"database_out=file:{box.private}\n") == 1
        assert body.count(f"database_new=file:{box.private}\n") == 1
        assert f"database_in=file:@@{{DBDIR}}/aide.db\n" in body and f"@@x_include {confd} " in body
        assert "/etc Full" in body
    assert box.leftover() == [], "the private config is removed"


def test_a_database_setting_in_an_included_file_fails_loudly(box, tmp_path) -> None:
    inc = tmp_path / "inc"
    inc.mkdir()
    (inc / "10_db").write_text(f"database_out=file:{box.dir}/elsewhere\n")
    box.conf.write_text(f"@@x_include {inc} ^[a-z0-9_]+$\ndatabase_in=file:{box.db}\n")
    status, message = box(report(changed=["/var/lib/docker/x"]), rc=4)
    assert status == "failed" and "includes sets database_out" in message
    assert "--init" not in (box.log.read_text() if box.log.exists() else "") and box.db.read_text() == "old"


@pytest.mark.parametrize("how", ["init-fails", "compare-refuses", "timeout", "rebuilt"])
def test_the_private_config_is_removed_on_every_exit(box, monkeypatch, how) -> None:
    import subprocess
    real = mod._run

    def run(*args, **kw):
        if how == "init-fails" and "--init" in args:
            return subprocess.CompletedProcess(args, 1, "", "boom")
        if how == "timeout" and "--compare" in args:
            raise subprocess.TimeoutExpired("aide", 1)
        return real(*args, **kw)
    monkeypatch.setattr(mod, "_run", run)
    if how == "compare-refuses":
        box.compare(report(added=["/etc/passwd"]))
    status, _ = box(report(changed=["/var/lib/docker/x"]), rc=4)
    assert status == {"init-fails": "failed", "compare-refuses": "refused", "timeout": "failed", "rebuilt": "rebuilt"}[how]
    assert box.leftover() == [] and not box.private.exists()


def test_package_files_dpkg_vouches_for_do_not_stop_the_rebuild(box) -> None:
    """The VM legs' case: apparmor and auditd were installed after aideinit."""
    pkg = ["/etc/apparmor/easyprof.conf", "/etc/apparmor/logprof.conf", "/etc/apparmor/severity.db",
           "/etc/audit", "/etc/audit/audisp-filter.conf"]
    box.vouched.update(pkg)
    assert box(report(added=pkg, changed=["/var/lib/docker/x"]), rc=5)[0] == "rebuilt"
    box.vouched.discard("/etc/apparmor/logprof.conf")
    box.db.write_text("old")
    status, _ = box(report(added=pkg), rc=1)
    assert status == "refused" and box.record()["examples"] == ["/etc/apparmor/logprof.conf"]


def test_health_text_is_one_printable_line_and_never_none(paths) -> None:
    from boxmunge import root_record
    def row(doc):
        root_record.write_json(paths, paths.aide_rebaseline, doc, "the AIDE rebaseline record")
        return mod.health_row(paths)
    status, detail = row({"status": "failed", "message": "aide --init failed\nstderr: \x1b[31mboom\x1b[0m", "examples": ["/a\n/b\x1b[2J"]})
    assert status == "warn" and "\n" not in detail and "\x1b" not in detail and "boom" in detail
    status, detail = row({"status": "refused", "count": 1, "examples": ["/etc/x\nforged line\x07"]})
    assert "\n" not in detail and "\x07" not in detail
    status, detail = row({"status": "failed"})
    assert status == "warn" and "None" not in detail


def _audit_fake(tmp_path, monkeypatch, *, rc=0, out="/usr/sbin/augenrules: No change\n", sleep=False):
    from boxmunge import aide_audit
    fake = tmp_path / "fake-augenrules"
    fake.write_text(f"#!/bin/sh\n{'sleep 4' if sleep else ''}\nprintf %s '{out}'\nexit {rc}\n")
    fake.chmod(0o755)
    monkeypatch.setattr(aide_audit, "AUGENRULES", str(fake))
    monkeypatch.setattr(aide_audit, "TIMEOUT", 1 if sleep else 20)
    return aide_audit


@pytest.mark.parametrize("kw,blessed", [
    ({}, True),
    ({"rc": 1, "out": "Rules have changed and should be updated by running augenrules --load\\n"}, False),
    ({"rc": 0, "out": "something else\\n"}, False),
    ({"rc": 2, "out": ""}, False),
    ({"sleep": True}, False),
])
def test_audit_rules_are_blessed_only_when_augenrules_says_up_to_date(tmp_path, monkeypatch, kw, blessed):
    audit = _audit_fake(tmp_path, monkeypatch, **kw)
    assert (audit.AUDIT_RULES in audit.blessed([audit.AUDIT_RULES])) is blessed


def test_a_missing_augenrules_blesses_nothing(tmp_path, monkeypatch):
    from boxmunge import aide_audit
    monkeypatch.setattr(aide_audit, "AUGENRULES", str(tmp_path / "absent"))
    assert aide_audit.blessed([aide_audit.AUDIT_RULES]) == set()


def test_rc_links_are_blessed_only_when_they_point_at_the_init_script(tmp_path, monkeypatch):
    import os
    from boxmunge import aide_audit
    real = os.readlink
    targets = {"/etc/rc2.d/S01auditd": "../init.d/auditd", "/etc/rc0.d/K01auditd": "/tmp/evil",
               "/etc/rc3.d/S01auditd": "../init.d/other"}
    monkeypatch.setattr(os, "readlink", lambda p: targets[p] if p in targets else real(p))
    found = [*targets, "/etc/rc2.d", "/etc/rc0.d", "/etc/rc4.d/S01auditd", "/etc/rc2.d/S02auditd"]
    assert aide_audit.blessed(found) == {"/etc/rc2.d/S01auditd", "/etc/rc2.d"}
