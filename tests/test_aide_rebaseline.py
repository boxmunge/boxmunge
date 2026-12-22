# SPDX-License-Identifier: Apache-2.0
"""The one-off AIDE rebaseline: rebuild when only excluded or boxmunge paths differ."""
from __future__ import annotations

import json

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
    aide.write_text(f'#!/bin/sh\necho "$@" >> {log}\nfor a; do last=$a; done\ncase "$last" in\n'
                    f'--check) cat {out}; exit "$(cat {tmp_path}/rc)";;\n'
                    f'--init) echo new > {db_dir}/aide.db.new; exit 0;;\n'
                    f'--compare) cat {tmp_path}/compare 2>/dev/null || cat {out}; exit "$(cat {tmp_path}/rc)";;\nesac\n')
    aide.chmod(0o755)
    (tmp_path / "rc").write_text("0")
    for name, value in (("AIDE", str(aide)), ("CONFIG", conf), ("RULES", rules)):
        monkeypatch.setattr(mod, name, value)
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)

    def run(text, rc=0):
        out.write_text(text)
        (tmp_path / "rc").write_text(str(rc))
        return mod.rebaseline(paths, root)
    run.db, run.log, run.root, run.dir, run.conf = db_dir / "aide.db", log, root, db_dir, conf
    run.compare = lambda text: (tmp_path / "compare").write_text(text)
    run.record = lambda: json.loads(paths.aide_rebaseline.read_text())
    return run


def test_only_docker_and_boxmunge_differences_rebuild_the_database(box) -> None:
    status, message = box(report(added=[f"{box.root}/bin/x"], removed=["/var/lib/docker/vfs/a", "/var/lib/containerd/b"], changed=[]), rc=7)
    assert status == "rebuilt", message
    assert box.db.read_text() == "new\n"
    assert not box.db.with_name("aide.db.new").exists()
    assert "--init" in box.log.read_text()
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


def test_health_reports_a_refusal_without_sudo_wording(box, paths) -> None:
    box(report(changed=["/etc/passwd"]), rc=4)
    text = mod.problem(paths)
    assert text.startswith(mod.REFUSED) and "/etc/passwd" in text and "sudo" not in text
    box(report(), rc=0)
    assert mod.problem(paths) is None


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
    assert mod.problem(paths) == message


def test_changes_made_between_the_check_and_the_init_are_not_blessed(box) -> None:
    box.compare(report(added=["/etc/passwd"], changed=["/var/lib/docker/x"]))
    status, message = box(report(changed=["/var/lib/docker/x"]), rc=4)
    assert status == "refused" and box.record()["examples"] == ["/etc/passwd"]
    assert box.db.read_text() == "old", "the old database is kept"
    assert not box.db.with_name("aide.db.new").exists(), "a refused new database is removed"


def test_a_clean_comparison_replaces_the_database(box) -> None:
    box.compare(report(changed=["/var/lib/docker/x"]))
    assert box(report(changed=["/var/lib/docker/x"]), rc=4)[0] == "rebuilt"
    assert "--compare" in box.log.read_text() and box.db.read_text() == "new\n"
    assert f"-B database_new=file:{box.db.with_name('aide.db.new')} --compare" in box.log.read_text()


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


def test_a_stale_new_database_is_never_taken_for_this_inits_output(box, monkeypatch) -> None:
    """aideinit leaves aide.db.new behind; an --init that exits 0 without writing must not
    let that stale file be compared and swapped in."""
    import subprocess
    stale = box.db.with_name("aide.db.new")
    stale.write_text("stale\n")
    real = mod._run

    def silent_init(*args):
        if "--init" in args:
            return subprocess.CompletedProcess(args, 0, "", "")
        return real(*args)

    monkeypatch.setattr(mod, "_run", silent_init)
    status, _ = box(report(changed=["/var/lib/docker/x"]), rc=4)
    assert status == "failed" and box.db.read_text() == "old" and not stale.exists()
