# SPDX-License-Identifier: Apache-2.0
"""gate-check's box checks against a fake box (files under tmp_path, canned
command output from real gate evidence). No VM, no subprocess."""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts" / "gate"))

from gate_harness import checks_health, checks_host, checks_probe, checks_upgrade  # noqa: E402
from gate_harness.core import FAIL, PASS, SKIP  # noqa: E402
from gate_harness.fakes import FakeBox  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "gate"
SERVER = "/opt/boxmunge/bin/boxmunge-server"


def fx(name: str) -> str:
    return (FIX / name).read_text()


@pytest.fixture
def box(tmp_path):
    return FakeBox(tmp_path)


def status(result):
    return result.status


# --- release, upgrade log, probation ---

def test_version(box):
    box.write("/opt/boxmunge/config/version", "0.13.6-rc.1\n")
    assert checks_upgrade.check_version(box.ctx()).status == PASS
    r = checks_upgrade.check_version(box.ctx(expect_version="0.13.6-rc.2"))
    assert r.status == FAIL and "expected 0.13.6-rc.2" in r.line


def test_install_marked(box):
    assert checks_upgrade.check_install_marked(box.ctx()).status == FAIL
    box.write("/opt/boxmunge/upgrade-root/installer.sha256", "abc\n")
    assert checks_upgrade.check_install_marked(box.ctx()).status == PASS


def _log_box(box):
    box.write("/opt/boxmunge/logs/boxmunge.log", fx("boxmunge-log.jsonl"))
    box.write("/opt/boxmunge/upgrade-state/blocklist.json", "{}\n")


def test_upgrade_record_rc9_passes_and_probation_ended(box):
    _log_box(box)
    ctx = box.ctx(expect_version="0.13.5-rc.9")
    assert checks_upgrade.check_apply(ctx).status == PASS
    assert checks_upgrade.check_no_rollback(ctx).status == PASS
    r = checks_upgrade.check_probation(ctx)
    assert r.status == PASS and "Probation ended early: user interaction (backup)" in r.line


def test_rc8_rollback_and_missing_probation_entry_fail(box):
    _log_box(box)
    ctx = box.ctx(expect_version="0.13.5-rc.8")
    r = checks_upgrade.check_apply(ctx)
    assert r.status == FAIL and "no 'probation entered'" in r.line
    r = checks_upgrade.check_no_rollback(ctx)
    assert r.status == FAIL and "rollback initiated" in r.line


def test_a_blocklisted_release_fails(box):
    _log_box(box)
    box.write("/opt/boxmunge/upgrade-state/blocklist.json",
              json.dumps({"0.13.5-rc.9": {"reason": "health_probation"}}))
    r = checks_upgrade.check_no_rollback(box.ctx(expect_version="0.13.5-rc.9"))
    assert r.status == FAIL and "blocklist.json lists 0.13.5-rc.9" in r.line


def test_the_log_archive_is_read_too(box):
    lines = fx("boxmunge-log.jsonl").splitlines()
    box.write("/opt/boxmunge/logs/boxmunge.log.2026-12-20", "\n".join(lines[:3]) + "\n")
    box.write("/opt/boxmunge/logs/boxmunge.log.2026-12-19.gz", gzip.compress(b""))
    box.write("/opt/boxmunge/logs/boxmunge.log", "\n".join(lines[3:]) + "\n")
    assert checks_upgrade.check_apply(box.ctx(expect_version="0.13.5-rc.9")).status == PASS


def test_probation_running_and_require_ended(box):
    _log_box(box)
    box.write("/opt/boxmunge/upgrade-state/probation.json", json.dumps(
        {"version": "0.13.5-rc.9", "expires_at": "2026-12-21T06:48:00+00:00", "previous_slot": "b"}))
    assert checks_upgrade.check_probation(box.ctx(expect_version="0.13.5-rc.9")).status == PASS
    r = checks_upgrade.check_probation(box.ctx(expect_version="0.13.5-rc.9", require_probation_ended=True))
    assert r.status == FAIL
    r = checks_upgrade.check_probation(box.ctx(expect_version="0.13.6"))
    assert r.status == FAIL and "names 0.13.5-rc.9" in r.line


def test_probation_gone_without_a_record_fails(box):
    box.write("/opt/boxmunge/logs/boxmunge.log", fx("boxmunge-log.jsonl").replace("Probation ended early", "x"))
    r = checks_upgrade.check_probation(box.ctx(expect_version="0.13.5-rc.9"))
    assert r.status == FAIL and "no end" in r.line


def test_transcript_checks_on_leg_b(box):
    box.write("/root/up.txt", fx("upgrade-tty-B.txt"))
    ctx = box.ctx(transcript="/root/up.txt", exit_code=0)
    for fn in (checks_upgrade.check_exit, checks_upgrade.check_complete, checks_upgrade.check_cosign,
               checks_upgrade.check_dashboard, checks_upgrade.check_tx_rollback,
               checks_upgrade.check_tx_incomplete):
        assert fn(ctx).status == PASS, fn.__name__


def test_transcript_checks_on_the_partial_rollback(box):
    box.write("/root/up.txt", fx("upgrade-rollback-partial-A.txt"))
    ctx = box.ctx(transcript="/root/up.txt", exit_code=2)
    assert checks_upgrade.check_exit(ctx).status == FAIL
    assert checks_upgrade.check_complete(ctx).status == FAIL
    assert checks_upgrade.check_tx_rollback(ctx).status == FAIL
    assert checks_upgrade.check_dashboard(ctx).status == SKIP


def test_transcript_checks_skip_without_a_transcript(box):
    assert checks_upgrade.check_complete(box.ctx()).status == SKIP
    assert checks_upgrade.check_exit(box.ctx()).status == SKIP


def test_a_missing_transcript_file_raises(box):
    with pytest.raises(FileNotFoundError):
        checks_upgrade.check_complete(box.ctx(transcript="/root/nope.txt"))


def test_tracebacks_since_the_apply(box):
    _log_box(box)
    box.answer("journalctl", "--no-pager", "-o", "short-iso", "--since", "2026-12-21 00:46:30 UTC",
               out="Dec 21 boxmunge[1]: started\n")
    r = checks_upgrade.check_tracebacks(box.ctx(expect_version="0.13.5-rc.9"))
    assert r.status == FAIL and "1 in the log" in r.line
    box.answer("journalctl", "--no-pager", "-o", "short-iso", "--since", "2026-12-21 00:50:00 UTC", out="")
    assert checks_upgrade.check_tracebacks(box.ctx(since="2026-12-21T00:50:00")).status == PASS
    assert checks_upgrade.check_tracebacks(box.ctx(profile="fresh")).status == SKIP


# --- health, worker, starter ---

def _health(box, doc=None):
    text = doc or fx("health-root-B.json")
    box.answer(SERVER, "health", "--json", rc=1, out=text)
    box.answer("sudo", "-n", "-H", "-u", "deploy", "--", SERVER, "health", "--json", rc=1, out=text)


def test_health_on_leg_b(box):
    _health(box)
    ctx = box.ctx(profile="fresh")
    assert checks_health.check_health_root(ctx).status == PASS
    assert checks_health.check_health_deploy(ctx).status == PASS
    assert checks_health.check_key_rows(ctx).status == PASS
    assert sum(1 for c in box.calls if c[-1] == "--json") == 2  # each user's run once, shared


def test_health_errors_and_upgrade_rows(box):
    doc = json.loads(fx("health-root-B.json"))
    doc["checks"].append({"name": "caddy-ingress", "status": "error", "detail": "not attached"})
    doc["checks"] = [c for c in doc["checks"] if c["name"] != "upgrade-probation"]
    _health(box, json.dumps(doc))
    ctx = box.ctx()
    assert checks_health.check_health_root(ctx).status == FAIL
    r = checks_health.check_key_rows(ctx)
    assert "upgrade-probation missing" in r.line


def test_health_that_did_not_run_is_a_harness_error(box):
    box.answer(SERVER, "health", "--json", rc=127, err="not found")
    with pytest.raises(Exception, match="exited 127"):
        checks_health.check_health_root(box.ctx())


def test_worker(box):
    box.answer("systemctl", "is-enabled", "boxmunge-apid-worker.socket", rc=1, out="disabled\n")
    assert checks_health.check_worker(box.ctx()).status == SKIP
    box.answer("systemctl", "is-enabled", "boxmunge-apid-worker.socket", out="enabled\n")
    box.answer("systemctl", "is-active", "boxmunge-apid-worker.socket", out="active\n")
    box.answer("systemctl", "is-active", "boxmunge-app-admin.service", rc=3, out="failed\n")
    r = checks_health.check_worker(box.ctx())
    assert r.status == FAIL and "boxmunge-app-admin.service=failed" in r.line


def _starter(box, arch, digests):
    box.answer("docker", "inspect", "--format", "{{.Image}}", "boxmunge-plugin-dashboard", out="sha256:c878\n")
    box.answer("docker", "image", "inspect", "sha256:c878",
               out=json.dumps([{"Os": "linux", "Architecture": arch, "RepoDigests": digests}]))
    box.answer("uname", "-m", out="aarch64\n")


def test_starter_platform(box):
    ghcr = ["ghcr.io/boxmunge/dashboard-starter@sha256:ae028fc0"]
    _starter(box, "arm64", ghcr)
    assert checks_health.check_starter_platform(box.ctx()).status == PASS
    _starter(box, "amd64", ghcr)
    assert checks_health.check_starter_platform(box.ctx()).status == FAIL
    _starter(box, "arm64", [])
    assert checks_health.check_starter_platform(box.ctx()).status == FAIL
    assert checks_health.check_starter_platform(box.ctx(source_starter=True)).status == PASS
    box.answer("docker", "inspect", "--format", "{{.Image}}", "boxmunge-plugin-dashboard", rc=1)
    assert checks_health.check_starter_platform(box.ctx()).status == SKIP


# --- host state ---

def test_edge_ports_ufw(box):
    box.answer("docker", "network", "inspect", "boxmunge-edge", out=fx("edge-net-A.json"))
    box.answer("docker", "port", "boxmunge-caddy", out=fx("docker-port-A.txt"))
    box.answer("ufw", "status", out=fx("ufw-status-A.txt"))
    ctx = box.ctx()
    assert checks_host.check_edge_net(ctx).status == PASS
    assert checks_host.check_caddy_ports(ctx).status == PASS
    assert checks_host.check_ufw(ctx).status == PASS
    box.answer("ufw", "status", out=fx("ufw-status-A.txt").replace("443/udp (v6)", "4430/udp (v6)"))
    r = checks_host.check_ufw(ctx)
    assert r.status == FAIL and "443/udp v6" in r.line
    assert checks_host.check_ufw(box.ctx(no_http3=True)).status == PASS


def test_journald_operator_dropin_and_neither(box):
    d = "/etc/systemd/journald.conf.d"
    box.write("/etc/systemd/journald.conf", "[Journal]\n#SystemMaxUse=\n")
    box.write(f"{d}/10-gate0136-operator.conf", fx("journald-operator-B.conf"))
    r = checks_host.check_journald(box.ctx())
    assert r.status == PASS and "operator caps kept" in r.line
    box.write(f"{d}/50-boxmunge-size.conf", fx("journald-dropin-C.conf"))
    assert checks_host.check_journald(box.ctx()).status == FAIL
    (box.root / d.lstrip("/") / "10-gate0136-operator.conf").unlink()
    r = checks_host.check_journald(box.ctx())
    assert r.status == PASS and "SystemMaxUse=64M RuntimeMaxUse=32M" in r.line
    (box.root / d.lstrip("/") / "50-boxmunge-size.conf").unlink()
    assert checks_host.check_journald(box.ctx()).status == FAIL


def test_thp(box):
    assert checks_host.check_thp(box.ctx()).status == SKIP
    box.write(checks_host.THP, "[always] madvise never\n")
    assert checks_host.check_thp(box.ctx()).status == FAIL
    box.write(checks_host.THP, "always madvise [never]\n")
    assert checks_host.check_thp(box.ctx()).status == PASS


def test_aide_dropin_and_priority(box):
    assert checks_host.check_aide_dropin(box.ctx()).status == SKIP
    box.write(checks_host.AIDE_CONF, fx("aide-conf-excerpt.conf"))
    box.write(checks_host.AIDE_RULES + ".conf", "!/var/lib/docker\n")
    r = checks_host.check_aide_dropin(box.ctx())
    assert r.status == FAIL and "90_boxmunge.conf still present" in r.line and "90_boxmunge absent" in r.line
    (box.root / (checks_host.AIDE_RULES + ".conf").lstrip("/")).unlink()
    box.write(checks_host.AIDE_RULES, "/opt/boxmunge/bin Full\n!/var/lib/docker\n!/var/lib/containerd\n")
    assert checks_host.check_aide_dropin(box.ctx()).status == PASS
    assert checks_host.check_aide_priority(box.ctx()).status == FAIL
    box.write(checks_host.AIDE_PRIORITY, fx("aide-priority-B.conf"))
    assert checks_host.check_aide_priority(box.ctx()).status == PASS


def test_aide_db(box):
    box.write(checks_host.AIDE_RULES, "")
    _rebaseline_unit(box, "not-found")
    box.write(checks_host.AIDE_DB, gzip.compress(fx("aide-db-docker-C.txt").encode()))
    r = checks_host.check_aide_db(box.ctx())
    assert r.status == FAIL and "containerd 3" in r.line
    box.write(checks_host.AIDE_DB, b"/etc/passwd 0 1\n")
    box.write(checks_host.AIDE_DB + ".new", b"")
    r = checks_host.check_aide_db(box.ctx())
    assert r.status == PASS and "aide.db.new" not in r.line   # Debian's own file: normal
    _rebaseline_unit(box, "loaded")   # running, or queued behind dailyaidecheck (inactive)
    r = checks_host.check_aide_db(box.ctx())
    assert r.status == SKIP and "waiting to start" in r.line


def test_aide_db_defers_to_a_refused_rebaseline(box):
    """A7/A3: a refusal keeps the old database, so its Docker entries are expected."""
    box.write(checks_host.AIDE_RULES, "")
    _rebaseline_inactive(box)
    box.write(checks_host.AIDE_DB, gzip.compress(fx("aide-db-docker-C.txt").encode()))
    box.write(checks_host.AIDE_REBASELINE, fx("aide-rebaseline-refused-A3.json"))
    r = checks_host.check_aide_db(box.ctx())
    assert r.status == PASS and "containerd 3" in r.line and "refused" in r.line
    for state in ("rebuilt", "current", "failed"):
        box.write(checks_host.AIDE_REBASELINE, json.dumps({"status": state, "message": "m", "examples": []}))
        assert checks_host.check_aide_db(box.ctx()).status == FAIL, state


A3_APPLY = "2026-12-22T04:35:47Z"   # the A3 record is at 04:44:55, after this


def _rebaseline_unit(box, load_state):
    box.answer("systemctl", "show", "-p", "LoadState", "--value", checks_host.REBASELINE_UNIT, out=f"{load_state}\n")


def _rebaseline_inactive(box):
    _rebaseline_unit(box, "not-found")


def _ran(box, ran=True):
    """Whether the rebaseline unit logged anything since the apply (any --since)."""
    prefix = ("journalctl", "--no-pager", "-q", "-u", checks_host.REBASELINE_UNIT)
    box.prefixes = [(pre, ans) for pre, ans in box.prefixes if pre != prefix]
    box.answer_prefix(*prefix, out="Started boxmunge-aide-rebaseline.service\n" if ran else "")


@pytest.mark.parametrize("state,expected", [("rebuilt", PASS), ("current", PASS), ("built", PASS), ("refused", FAIL), ("failed", FAIL)])  # empty examples
def test_aide_rebaseline(box, state, expected):
    _rebaseline_inactive(box)
    _ran(box)
    box.write(checks_host.AIDE_REBASELINE, json.dumps({"status": state, "message": "m", "examples": [],
                                                       "at": "2026-12-22T05:00:00+00:00"}))
    assert checks_host.check_aide_rebaseline(box.ctx(since=A3_APPLY)).status == expected


def test_aide_rebaseline_refused_with_examples_passes_on_the_a3_record(box):
    _rebaseline_inactive(box)
    _ran(box)
    box.write(checks_host.AIDE_REBASELINE, fx("aide-rebaseline-refused-A3.json"))
    r = checks_host.check_aide_rebaseline(box.ctx(since=A3_APPLY))
    assert r.status == PASS and "/etc/audit/audit.rules" in r.line and "2414" in r.line
    assert ["journalctl", "--no-pager", "-q", "-u", checks_host.REBASELINE_UNIT, "--since", "2026-12-22 04:35:47 UTC",
            "-o", "cat"] in box.calls


EARLIER = {"status": "refused", "message": "m", "examples": ["/etc/x"], "count": 1, "at": "2026-12-22T08:57:56.1+00:00"}


@pytest.mark.parametrize("state", ["rebuilt", "refused"])
def test_aide_rebaseline_not_run_in_this_upgrade_skips(box, state):
    """Generation already current (or an earlier rebuild stands): nothing to judge."""
    _rebaseline_inactive(box)
    _ran(box, False)
    box.write(checks_host.AIDE_REBASELINE, json.dumps(dict(EARLIER, status=state)))
    r = checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T09:07:00Z"))
    assert r.status == SKIP and "did not run in this upgrade" in r.line and "2026-12-22T08:57:56" in r.line
    assert state in r.line


def test_aide_rebaseline_not_run_fails_under_expect_rebaseline(box):
    _rebaseline_inactive(box)
    _ran(box, False)
    box.write(checks_host.AIDE_REBASELINE, json.dumps(EARLIER))
    r = checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T09:07:00Z", expect_rebaseline=True))
    assert r.status == FAIL and "did not run in this upgrade" in r.line and "--expect-rebaseline" in r.line


SPAM = ("boxmunge-aide-rebaseline.service: Failed to open /run/systemd/transient/boxmunge-aide-rebaseline.service: "
        "No such file or directory\n") * 50
A8_RUN = {   # gate A8's journal (-o cat), by what the run left after the apply
    "start": "Started boxmunge-aide-rebaseline.service - [systemd-run] /opt/boxmunge/env-a/bin/boxmunge-server "
             "_aide-rebaseline.\n",
    "end": "2026-12-22T10:53:35Z WARNING aide AIDE found changes outside boxmunge's paths\n"
           "boxmunge-aide-rebaseline.service: Deactivated successfully.\n"
           "boxmunge-aide-rebaseline.service: Consumed 5min 42.252s CPU time, 2.6G memory peak.\n",
    "failed": "boxmunge-aide-rebaseline.service: Main process exited, code=exited, status=1/FAILURE\n"
              "boxmunge-aide-rebaseline.service: Failed with result 'exit-code'.\n",
}


def _journal(box, out):
    prefix = ("journalctl", "--no-pager", "-q", "-u", checks_host.REBASELINE_UNIT)
    box.prefixes = [(pre, ans) for pre, ans in box.prefixes if pre != prefix]
    box.answer_prefix(*prefix, out=out)


def test_transient_unit_spam_after_the_run_is_not_a_run(box):
    """A8: 802 'Failed to open /run/systemd/transient/...' lines after the collected unit ended."""
    _rebaseline_inactive(box)
    box.write(checks_host.AIDE_REBASELINE, json.dumps(EARLIER))
    _journal(box, SPAM + "boxmunge-aide-rebaseline.service: Consumed 1s CPU time.\n")
    r = checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T09:07:00Z"))
    assert r.status == SKIP and "did not run in this upgrade" in r.line


@pytest.mark.parametrize("kind", ["start", "end", "failed"])
def test_the_units_own_start_or_end_is_a_run_among_the_spam(box, kind):
    _rebaseline_inactive(box)
    box.write(checks_host.AIDE_REBASELINE, json.dumps(EARLIER))   # at 08:57:56, before the apply
    _journal(box, A8_RUN[kind] + SPAM)
    r = checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T09:07:00Z"))
    assert r.status == FAIL and "ran in this upgrade" in r.line


def test_aide_rebaseline_no_entries_line_is_not_a_run_and_an_undated_record_says_so(box):
    _rebaseline_inactive(box)
    box.answer_prefix("journalctl", "--no-pager", "-q", "-u", checks_host.REBASELINE_UNIT, out="-- No entries --\n")
    box.write(checks_host.AIDE_REBASELINE, json.dumps({"status": "rebuilt", "message": "m", "examples": []}))
    r = checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T09:07:00Z"))
    assert r.status == SKIP and "record with no date" in r.line and "None" not in r.line


def test_aide_rebaseline_journalctl_failure_is_a_harness_error_fail(box):
    from gate_harness.core import BOX, run_checks
    _rebaseline_inactive(box)
    box.answer_prefix("journalctl", "--no-pager", "-q", "-u", checks_host.REBASELINE_UNIT, rc=1, out="")
    box.write(checks_host.AIDE_REBASELINE, json.dumps(EARLIER))
    planned = [(c, r) for c, r in BOX.plan("upgrade", set(), ["AIDE-REBASELINE"], None) if r is None]
    rows = run_checks(planned, box.ctx(since="2026-12-22T09:07:00Z"), None)
    assert [row[0] for row in rows] == ["AIDE-REBASELINE"] and rows[0][1].status == FAIL
    assert rows[0][1].line.startswith("harness error: journalctl -u boxmunge-aide-rebaseline.service failed (rc 1)")


def test_a_missing_record_fails_only_under_expect_rebaseline(box):
    ctx = box.ctx(since="2026-12-22T09:07:00Z", expect_rebaseline=True)
    for check in (checks_host.check_aide_rebaseline, checks_host.check_aide_db_kept):
        r = check(ctx)
        assert r.status == FAIL and "expected a rebaseline this upgrade" in r.line and "no record" in r.line
        assert check(box.ctx(since="2026-12-22T09:07:00Z")).status == SKIP


def test_aide_rebaseline_ran_but_record_is_older_than_the_apply_fails(box):
    """A7: a record from 08:57:56 after a 09:07:00 apply in which the unit did run."""
    _rebaseline_inactive(box)
    _ran(box)
    box.write(checks_host.AIDE_REBASELINE, json.dumps(EARLIER))
    r = checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T09:07:00Z", expect_rebaseline=True))
    assert r.status == FAIL and "from an earlier release" in r.line
    assert checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T08:57:56Z")).status == PASS   # at or after


def test_aide_rebaseline_without_a_time_or_an_apply_time_fails(box):
    _rebaseline_inactive(box)
    _ran(box)
    box.write(checks_host.AIDE_REBASELINE, json.dumps({"status": "rebuilt", "message": "m", "examples": []}))
    r = checks_host.check_aide_rebaseline(box.ctx(since=A3_APPLY))
    assert r.status == FAIL and "no time" in r.line
    box.write(checks_host.AIDE_REBASELINE, fx("aide-rebaseline-refused-A3.json"))
    with pytest.raises(checks_host.HarnessError, match="no upgrade apply time"):
        checks_host.check_aide_rebaseline(box.ctx(since=None, profile="fresh"))


def test_aide_rebaseline_skips_while_the_job_runs_or_waits(box):
    _rebaseline_unit(box, "loaded")
    box.write(checks_host.AIDE_REBASELINE, fx("aide-rebaseline-refused-A3.json"))
    assert checks_host.check_aide_rebaseline(box.ctx(since="2026-12-22T09:07:00Z")).status == SKIP


def _a3_box(box, mtime):
    import os
    box.write(checks_host.AIDE_REBASELINE, fx("aide-rebaseline-refused-A3.json"))
    box.write(checks_host.AIDE_DB, b"db")
    os.utime(box.root / checks_host.AIDE_DB.lstrip("/"), (mtime, mtime))


def test_aide_db_is_kept_on_a_refusal(box):
    from datetime import datetime
    _ran(box)
    begin = "2026-12-22T04:35:47Z"
    began = datetime.fromisoformat(begin.replace("Z", "+00:00")).timestamp()
    _a3_box(box, began - 4 * 86400)   # A3: aide.db dated 12-18
    assert checks_host.check_aide_db_kept(box.ctx(since=begin)).status == PASS
    _a3_box(box, began + 60)
    r = checks_host.check_aide_db_kept(box.ctx(since=begin))
    assert r.status == FAIL and "changed after the upgrade began" in r.line
    assert checks_host.check_aide_db_kept(box.ctx(since=None, profile="fresh")).status == SKIP


def test_aide_db_kept_judges_only_a_record_this_upgrade_wrote(box):
    from datetime import datetime
    _a3_box(box, datetime.fromisoformat("2026-12-18T08:41:04+00:00").timestamp())
    later = "2026-12-22T09:07:00Z"   # the A3 record is at 04:44:55
    _ran(box, False)
    r = checks_host.check_aide_db_kept(box.ctx(since=later))
    assert r.status == SKIP and "did not run in this upgrade" in r.line
    assert checks_host.check_aide_db_kept(box.ctx(since=later, expect_rebaseline=True)).status == FAIL
    _ran(box)
    r = checks_host.check_aide_db_kept(box.ctx(since=later))
    assert r.status == FAIL and "from an earlier release" in r.line


def test_aide_db_kept_skips_when_the_rebaseline_did_not_refuse(box):
    box.write(checks_host.AIDE_REBASELINE, json.dumps({"status": "rebuilt", "message": "m", "examples": []}))
    assert checks_host.check_aide_db_kept(box.ctx(since="2026-12-22T04:35:47Z")).status == SKIP


def test_aide_leftover(box):
    assert checks_host.check_aide_leftover(box.ctx()).status == SKIP
    box.write(checks_host.AIDE_RULES, "")
    _rebaseline_unit(box, "not-found")
    box.write("/var/lib/aide/aide.db.new", b"")          # Debian's own: not a leftover
    assert checks_host.check_aide_leftover(box.ctx()).status == PASS
    box.write("/var/lib/aide/aide.db.boxmunge-new", b"")
    box.write("/var/lib/aide/.boxmunge-aide-x1.conf", "x")
    r = checks_host.check_aide_leftover(box.ctx())
    assert r.status == FAIL and "aide.db.boxmunge-new" in r.line and ".boxmunge-aide-x1.conf" in r.line


def _health_with_aide(box, row_text):
    doc = json.loads(fx("health-root-B.json"))
    doc["checks"] = [c for c in doc["checks"] if c["name"] != "aide"] + [json.loads(row_text)]
    _health(box, json.dumps(doc))


def test_aide_health_row_on_the_a3_refusal(box):
    box.write(checks_host.AIDE_RULES, "")
    box.write(checks_host.AIDE_REBASELINE, fx("aide-rebaseline-refused-A3.json"))
    _health_with_aide(box, fx("aide-health-row-A3.json"))
    assert checks_host.check_aide_health_row(box.ctx()).status == PASS
    bad = json.loads(fx("aide-health-row-A3.json"))
    bad["detail"] = "AIDE installed; None"
    _health_with_aide(box, json.dumps(bad))
    assert checks_host.check_aide_health_row(box.ctx()).status == FAIL
    bad.update(status="warn", detail="database not rebuilt: /etc/audit/audit.rules")
    _health_with_aide(box, json.dumps(bad))
    assert "should be ok" in checks_host.check_aide_health_row(box.ctx()).line


def test_an_applied_but_incomplete_install_is_an_expected_incomplete_skip_not_a_fail(box):
    box.write("/root/up.txt", fx("upgrade-applied-incomplete-A3.txt"))
    ctx = box.ctx(transcript="/root/up.txt", exit_code=0, expect_version="0.13.6-rc.3")
    r = checks_upgrade.check_complete(ctx)
    assert r.status == SKIP and r.line.startswith("expected-incomplete")
    r = checks_upgrade.check_install_marked(ctx)
    assert r.status == SKIP and r.line.startswith("expected-incomplete")
    assert checks_upgrade.check_tx_incomplete(ctx).status == FAIL     # the steps themselves still fail
    # No transcript: an absent marker is a plain failure.
    assert checks_upgrade.check_install_marked(box.ctx(expect_version="0.13.6-rc.3")).status == FAIL
    # The WARN names another release: not excused.
    other = box.ctx(transcript="/root/up.txt", expect_version="0.13.7")
    assert checks_upgrade.check_complete(other).status == FAIL


def test_crowdsec(box):
    box.answer("systemctl", "is-active", "crowdsec", out="active\n")
    box.answer("systemctl", "is-active", "crowdsec-firewall-bouncer", out="active\n")
    box.answer("cscli", "collections", "list", "-o", "json", out=fx("crowdsec-collections-C.json"))
    r = checks_host.check_crowdsec(box.ctx())
    assert r.status == PASS and "apache2=enabled" in r.line
    box.answer("cscli", "collections", "list", "-o", "json", out='{"collections": []}')
    assert checks_host.check_crowdsec(box.ctx()).status == FAIL


def test_build_worker_memory_on_leg_b(box):
    box.write("/proc/meminfo", "MemTotal:        4015940 kB\n")
    box.answer("docker", "ps", "-a", "--filter", "name=^boxmunge-build-", "--format", "{{.Names}}",
               out="boxmunge-build-rc5tbl\nboxmunge-build-tinyplug\n")
    fmt = "{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}"
    box.answer("docker", "inspect", "--format", fmt, "boxmunge-build-rc5tbl", out="2013265920 2013265920\n")
    box.answer("docker", "inspect", "--format", fmt, "boxmunge-build-tinyplug", out="0 0\n")
    r = checks_host.check_build_memory(box.ctx())
    assert r.status == PASS and "ok 1, uncapped until next build 1" in r.line
    box.answer("docker", "inspect", "--format", fmt, "boxmunge-build-rc5tbl", out="1006632960 1006632960\n")
    assert checks_host.check_build_memory(box.ctx()).status == FAIL


# --- the acting check ---

def test_client_ip_problems():
    seen = [("t-198.18.77.2", "198.18.77.2", "198.18.77.2"), ("t-fd00:b7::2", "fd00:b7::2", "172.18.0.1")]
    assert checks_probe.client_ip_problems(seen, {"t-198.18.77.2": "198.18.77.2", "t-fd00:b7::2": "fd00:b7::2",
                                                  "t-x": "x"}) == [
        "fd00:b7::2: Caddy logged client_ip 172.18.0.1", "x: no access-log entry"]


def test_client_ip_probe_tears_the_namespace_down(box, monkeypatch):
    monkeypatch.setattr(checks_probe.time, "sleep", lambda s: None)
    monkeypatch.setattr(checks_probe.time, "time", lambda: 1797891601)
    box.write("/opt/boxmunge/caddy/sites/plain134.conf", "plain134.gate134a.example.test {\n}\n")
    box.answer("ip", "-o", "route", "show", "default", out="default via 10.0.2.2 dev ens3 proto dhcp\n")
    box.answer("ip", "-4", "-o", "addr", "show", "dev", "ens3", out="2: ens3    inet 10.0.2.15/24 brd x\n")
    box.answer("ip", "-6", "-o", "addr", "show", "dev", "ens3",
               out="2: ens3    inet6 fec0::5054:ff:fe12:3456/64 scope site dynamic\n")
    box.answer_prefix("ip")
    log = "\n".join(json.dumps({"request": {"remote_ip": ip, "client_ip": ip}, "user_agent": f"gatecheck-1797891601-{ip}"})
                    for ip in ("198.18.77.2", "fd00:b7::2"))
    box.answer("docker", "logs", "--since", "5m", "boxmunge-caddy", out=log)
    r = checks_probe.check_client_ip(box.ctx(probe_client_ip=True))
    assert r.status == PASS, r.line
    assert box.calls[-2:] == [["ip", "netns", "del", "bmgate"], ["ip", "link", "del", "bmgateh"]]
    curls = [c for c in box.calls if "curl" in c]
    assert [c[c.index("--resolve") + 1] for c in curls] == [
        "plain134.gate134a.example.test:443:10.0.2.15", "plain134.gate134a.example.test:443:[fec0::5054:ff:fe12:3456]"]
