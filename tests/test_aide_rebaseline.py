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
    conf.write_text(f"database_in=file:{db_dir}/aide.db\ndatabase_out=file:{db_dir}/aide.db.new\n")
    rules = tmp_path / "90_boxmunge"
    rules.write_text(f"{root} Full\n!/var/lib/docker\n!/var/lib/containerd\n")
    out = tmp_path / "report.txt"
    log = tmp_path / "aide-calls"
    aide = tmp_path / "fake-aide"
    aide.write_text(f'#!/bin/sh\necho "$@" >> {log}\ncase "$3" in\n'
                    f'--check) cat {out}; exit "$(cat {tmp_path}/rc)";;\n'
                    f'--init) echo new > {db_dir}/aide.db.new; exit 0;;\nesac\n')
    aide.chmod(0o755)
    (tmp_path / "rc").write_text("0")
    for name, value in (("AIDE", str(aide)), ("CONFIG", conf), ("RULES", rules)):
        monkeypatch.setattr(mod, name, value)
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)

    def run(text, rc=0):
        out.write_text(text)
        (tmp_path / "rc").write_text(str(rc))
        return mod.rebaseline(paths, root)
    run.db, run.log, run.root = db_dir / "aide.db", log, root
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
