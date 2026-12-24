# SPDX-License-Identifier: Apache-2.0
"""ui enable from the deploy shell, the dashboard's view of every project, and
the 24-hour claim window (ui_claim)."""
import json
import os
import stat
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge import ui_claim, ui_enable
from boxmunge.commands import ui_cmd
from boxmunge.state import StateError
from tests import test_ui_enable as enable_tests

pytestmark = pytest.mark.usefixtures("owner_session")

HOST = enable_tests.HOST
box, published = enable_tests.box, enable_tests.published

REPO = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
def alerts(monkeypatch):
    sent = []
    monkeypatch.setattr("boxmunge.notify.notify", lambda paths, title, body, **kw: sent.append((title, body)) or True)
    monkeypatch.setattr(ui_claim, "_alert", lambda paths, title, body: sent.append((title, body)) or True)
    return sent


def record_file(paths):
    return paths.config / "ui-state" / "ui-claim.json"


# --- the deploy-shell route -------------------------------------------------

def test_deploy_runs_enable_through_the_fixed_helper(paths, monkeypatch):
    helper = paths.bin / ui_enable.HELPER
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text("")
    calls = []
    monkeypatch.setattr(ui_enable.subprocess, "run",
                        lambda argv, **kw: calls.append((argv, kw)) or subprocess.CompletedProcess(argv, 0))
    ui_cmd.run(["enable", HOST], paths)   # the test runner is not root
    (argv, kw), = calls
    assert argv == ["sudo", "-n", str(helper), "enable", HOST]
    assert kw["stdin"] == subprocess.DEVNULL and set(kw["env"]) == {"PATH", "LC_ALL"}
    calls.clear()
    ui_cmd.run(["enable", HOST, "--all-projects"], paths)
    assert calls[0][0] == ["sudo", "-n", str(helper), "enable", HOST, "--all-projects"]


def test_deploy_enable_validates_the_host_before_sudo_and_passes_failures(paths, monkeypatch):
    helper = paths.bin / ui_enable.HELPER
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text("")
    monkeypatch.setattr(ui_enable.subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 3))
    with pytest.raises(SystemExit) as failed:
        ui_cmd.run(["enable", HOST], paths)
    assert failed.value.code == 3
    monkeypatch.setattr(ui_enable.subprocess, "run", lambda *a, **kw: pytest.fail("invalid host reached sudo"))
    for bad in ("-n", "Auth.Example.com", "auth example.com", "a;b", "auth-.example.com", "auth.example-"):
        with pytest.raises(ValueError):
            ui_enable.enable_as_deploy(paths, bad)


def test_deploy_enable_without_the_helper_says_to_upgrade(paths, monkeypatch):
    monkeypatch.setattr(ui_enable.subprocess, "run", lambda *a, **kw: pytest.fail("no helper, no sudo"))
    with pytest.raises(StateError, match="no ui enable helper yet.*Run upgrade"):
        ui_cmd.run(["enable", HOST], paths)


@pytest.fixture
def wrapper(tmp_path):
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    subprocess.run(["bash", str(REPO / "bootstrap/ui-enable.sh")],
                   env={"PATH": os.environ["PATH"], "BOXMUNGE_ROOT": str(root)}, check=True)
    return root / "bin/boxmunge-ui"


@pytest.mark.parametrize("args", [
    [], ["enable"], ["enable", HOST, "--yes"], ["enable", HOST, "x"], ["setup", HOST], ["teardown", "--yes"],
    ["enable", "--auth-host"], ["enable", "-x"], ["enable", ".example.com"], ["enable", "Auth.example.com"],
    ["enable", "a b"], ["enable", "a;b"], ["enable", "../x"], ["enable", "a" * 254], ["--help"],
    ["enable", "auth-.example.com"], ["enable", "auth.example-"], ["enable", "auth.-example.com"],
    ["enable", "auth..example.com"], ["enable", "auth.example.com."], ["enable", HOST, "--all-projects", "x"],
    ["enable", "--all-projects", HOST], ["enable", HOST, "--all-projects=yes"],
    # theme forms: exactly `theme install ABS_PATH` or `theme remove ID`
    ["theme"], ["theme", "install"], ["theme", "remove"], ["theme", "list"], ["theme", "list", "x"],
    ["theme", "install", "/srv/t", "--yes"], ["theme", "install", "--yes", "/srv/t"],
    ["theme", "install", "/srv/t", "/srv/u"], ["theme", "install", "srv/t"], ["theme", "install", "./t"],
    ["theme", "install", "-"], ["theme", "install", "--help"], ["theme", "install", "/srv/../etc"],
    ["theme", "install", "/srv/t/.."], ["theme", "install", "/srv/-x"], ["theme", "install", "/srv/t x"],
    ["theme", "install", "/srv/t;id"], ["theme", "install", "/srv/$t"], ["theme", "install", "/srv/t\n"],
    ["theme", "install", "/" + "a" * 1024], ["theme", "install", ""],
    ["theme", "remove", "a", "b"], ["theme", "remove", "--yes"], ["theme", "remove", "-x"],
    ["theme", "remove", "Bad"], ["theme", "remove", "1abc"], ["theme", "remove", "a"],
    ["theme", "remove", "a" * 33], ["theme", "remove", "a_b"], ["theme", "remove", "a.b"],
    ["theme", "remove", "../x"], ["theme", "remove", ""], ["theme", "upgrade", "x"],
    ["themes", "install", "/srv/t"], ["enable", "theme", "install", "/srv/t"],
])
def test_the_wrapper_passes_nothing_but_enable_and_one_host(wrapper, args):
    # With a valid caller, so each theme form is refused for its own words.
    result = subprocess.run([str(wrapper), *args], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "SUDO_UID": "1000"})
    assert result.returncode == 64 and result.stdout == ""
    assert result.stderr.startswith("boxmunge-ui: ")


def _local_wrapper(wrapper, tmp_path, *, has_claim: bool):
    """The wrapper pointed at a fake env-active whose python reports how it
    was run; `has_claim` says whether that release has boxmunge.ui_claim."""
    env = tmp_path / "env-active"
    (env / "bin").mkdir(parents=True)
    package = env / "lib/python3.13/site-packages/boxmunge"
    package.mkdir(parents=True)
    if has_claim:
        (package / "ui_claim.py").write_text("")
    fake = env / "bin/python"
    fake.write_text('#!/bin/sh\npwd\necho "args=$*"\nenv | sort\ncat\n')
    fake.chmod(0o755)
    local = tmp_path / "wrapper"
    local.write_text(wrapper.read_text().replace("/opt/boxmunge/env-active", str(env)))
    return local


def test_the_wrapper_refuses_a_release_without_deploy_ui_enable(wrapper, tmp_path):
    """After a failed or rolled-back upgrade the sudo rule and wrapper can
    outlive the release that made them: an older env-active is refused."""
    local = _local_wrapper(wrapper, tmp_path, has_claim=False)
    result = subprocess.run(["sh", str(local), "enable", HOST], env={"PATH": os.environ["PATH"]},
                            capture_output=True, text=True)
    assert result.returncode == 64 and result.stdout == ""
    assert "predates ui enable from the deploy shell" in result.stderr


def test_the_wrapper_scrubs_the_environment_and_runs_only_ui_enable(wrapper, tmp_path):
    assert stat.S_IMODE(wrapper.stat().st_mode) == 0o755
    local = _local_wrapper(wrapper, tmp_path, has_claim=True)
    result = subprocess.run(["sh", str(local), "enable", HOST], input="hidden input",
                            env={"PATH": os.environ["PATH"], "SUDO_USER": "deploy", "SUDO_UID": "1000",
                                 "PYTHONPATH": "/evil", "HOME": "/evil"},
                            capture_output=True, text=True, check=True)
    lines = result.stdout.splitlines()
    assert lines[:2] == ["/", f"args=-I -m boxmunge ui enable {HOST}"]
    flagged = subprocess.run(["sh", str(local), "enable", HOST, "--all-projects"], env={"PATH": os.environ["PATH"]},
                             capture_output=True, text=True, check=True).stdout.splitlines()
    assert flagged[1] == f"args=-I -m boxmunge ui enable {HOST} --all-projects"
    env = dict(line.split("=", 1) for line in lines[2:] if "=" in line)
    for key in ("PWD", "SHLVL", "_"):
        env.pop(key, None)
    assert env == {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                   "SUDO_USER": "deploy", "SUDO_UID": "1000"}
    assert "hidden input" not in result.stdout


@pytest.mark.parametrize("uid", [None, "", "0", "00", "-1", "1000x", " 1000", "1e3", "1" * 11])
def test_theme_install_refuses_without_a_numeric_non_root_caller(wrapper, tmp_path, uid):
    """Fail closed: root's owner check needs SUDO_UID, so no caller, root or junk is refused."""
    fake = tmp_path / "python"
    fake.write_text("#!/bin/sh\necho ran\n")
    fake.chmod(0o755)
    local = tmp_path / "wrapper"
    local.write_text(wrapper.read_text().replace("/opt/boxmunge/env-active/bin/python", str(fake)))
    env = {"PATH": os.environ["PATH"], **({} if uid is None else {"SUDO_UID": uid})}
    result = subprocess.run(["sh", str(local), "theme", "install", "/srv/t"], env=env,
                            capture_output=True, text=True)
    assert result.returncode == 64 and "ran" not in result.stdout
    assert "SUDO_UID" in result.stderr


@pytest.mark.parametrize("args, expected", [
    (["theme", "install", "/tmp/boxmunge-theme-ab_1/package"],
     "-I -m boxmunge ui theme install /tmp/boxmunge-theme-ab_1/package --yes"),
    (["theme", "install", "/home/deploy/My.Theme-2"], "-I -m boxmunge ui theme install /home/deploy/My.Theme-2 --yes"),
    (["theme", "remove", "custom-theme"], "-I -m boxmunge ui theme remove custom-theme"),
    (["theme", "remove", "a" * 32], "-I -m boxmunge ui theme remove " + "a" * 32),
])
def test_the_wrapper_runs_exactly_the_theme_forms(wrapper, tmp_path, args, expected):
    local = _local_wrapper(wrapper, tmp_path, has_claim=True)
    lines = subprocess.run(["sh", str(local), *args],
                           env={"PATH": os.environ["PATH"], "SUDO_UID": "1000", "PYTHONPATH": "/evil"},
                           capture_output=True, text=True, check=True).stdout.splitlines()
    assert lines[1] == f"args={expected}"
    assert "SUDO_UID=1000" in lines and not any(line.startswith("PYTHONPATH=") for line in lines)


def test_sudoers_names_only_the_helper_forms_and_install_refreshes_the_wrapper():
    sudoers = subprocess.run(["bash", "-c", "source scripts/boxmunge-upgrade.d/system.sh; BIN_DIR=/root/bin; sudoers_rule"],
                             cwd=REPO, capture_output=True, text=True, check=True).stdout
    alias = next(line for line in sudoers.splitlines() if line.startswith("Cmnd_Alias"))
    assert sorted(entry.strip() for entry in alias.split(",") if "boxmunge-ui " in entry) == [
        "/root/bin/boxmunge-ui enable *", "/root/bin/boxmunge-ui theme install *",
        "/root/bin/boxmunge-ui theme remove *"]
    assert "bootstrap/ui-enable.sh" in (REPO / "install.sh").read_text()
    assert "bootstrap/ui-enable.sh" in (REPO / "scripts/boxmunge-upgrade.d/system.sh").read_text()


# --- the view of every project ---------------------------------------------

def test_a_project_added_after_enable_is_visible_and_sensitive_reads_are_not(box, published, alerts):
    from boxmunge.plugin_access import BoxConsent, Need, resolve
    from boxmunge.plugin_consent_schema import parse_project_consent
    from boxmunge.plugin_policy import BoxPolicy
    from boxmunge.plugin_root_flags import RootFlags
    ui_cmd.run(["enable", HOST], box)
    consent = BoxConsent.load(box)
    later = "added-later"   # no such project existed at enable
    args = (BoxPolicy(), consent, parse_project_consent(None), "dashboard", later)
    flags = RootFlags.load(box)
    assert resolve(*args, Need.APP_DATA, flags=flags).allowed
    assert not resolve(*args, Need.APP_ACTION, flags=flags).allowed
    refused = resolve(*args, Need.SENSITIVE_READ("project.logs"), flags=flags)
    assert not refused.allowed and "sensitive-read" in refused.reason
    from boxmunge.plugin_name_reuse import project_name_reuse_notices
    notice, = project_name_reuse_notices(box, later)
    assert "can view project added-later" in notice and "sudo" not in notice


def test_enable_keeps_an_existing_wildcard_entry(box, published, alerts):
    from boxmunge.plugin_access import BoxConsent, ConsentEntry
    ui_cmd.run(["enable", HOST], box)
    BoxConsent.add(box, "*", "dashboard", "operate", "operator")
    for args in (["enable", HOST], ["enable", HOST, "--all-projects"]):
        ui_cmd.run(args, box)
        assert BoxConsent.load(box).entries["*"]["dashboard"] == ConsentEntry("operate", "operator")
    assert not BoxConsent.add_if_absent(box, "*", "dashboard", "observe", "ui enable")
    assert BoxConsent.load(box).entries["*"]["dashboard"] == ConsentEntry("operate", "operator")


def test_a_rerun_never_puts_back_a_removed_entry_and_the_flag_adds_it(box, published, alerts, capsys):
    from boxmunge.plugin_access import BoxConsent
    ui_cmd.run(["enable", HOST], box)
    BoxConsent.remove(box, "*", "dashboard")
    capsys.readouterr()
    ui_cmd.run(["enable", HOST], box)
    assert "*" not in BoxConsent.load(box).entries
    out = capsys.readouterr().out
    assert f"ui enable {HOST} --all-projects" in out and "app data" in out and "sudo" not in out
    ui_cmd.run(["enable", HOST, "--all-projects"], box)
    assert BoxConsent.load(box).entries["*"]["dashboard"].origin == "ui enable"
    assert "can now view every project" in capsys.readouterr().out


# --- the claim window -------------------------------------------------------

def test_first_enable_opens_the_window_and_tells_the_owner(box, published, alerts, capsys):
    ui_cmd.run(["enable", HOST], box)
    doc = ui_claim.read(box)
    assert doc["state"] == ui_claim.OPEN
    deadline = ui_claim.parse_stamp(doc["deadline"])
    assert deadline - ui_claim.parse_stamp(doc["opened"]) == timedelta(hours=24)
    shown = deadline.strftime("%Y-%m-%d %H:%M UTC")
    assert f"switches off at {shown} unless someone signs in" in capsys.readouterr().out
    (title, body), = alerts
    assert title == "boxmunge: dashboard switched on" and shown in body
    assert "If nobody signs in, the dashboard switches itself off." in body
    assert stat.S_IMODE(record_file(box).stat().st_mode) == 0o600
    copy = box.config / "ui-claim.json"   # root's published copy for deploy's health
    assert stat.S_IMODE(copy.stat().st_mode) == 0o644 and json.loads(copy.read_text()) == doc
    # A rerun repeats the deadline; it neither extends it nor alerts again.
    ui_cmd.run(["enable", HOST], box)
    assert ui_claim.read(box) == doc and len(alerts) == 1
    assert shown in capsys.readouterr().out


def test_no_sign_in_within_24_hours_switches_off_with_audit_log_and_health(paths, alerts, monkeypatch):
    paths.audit_log.touch()
    logged = []
    monkeypatch.setattr("boxmunge.log.log_warning", lambda component, text, p, **kw: logged.append((component, text)))
    ui_claim.open_window(paths, now=T0)
    assert not ui_claim.expire(paths, now=T0 + timedelta(hours=23, minutes=59))
    assert ui_claim.expire(paths, now=T0 + timedelta(hours=24, minutes=3))
    assert not ui_claim.expire(paths, now=T0 + timedelta(hours=30))   # once
    assert ui_claim.is_off(paths)
    audit = [json.loads(line) for line in paths.audit_log.read_text().splitlines()]
    assert [(r["principal"], r["action"], r["outcome"]) for r in audit] == [
        ("platform:health", "ui.claim_expired", "succeeded")]
    (title, body), = alerts
    assert title == "boxmunge: dashboard switched off" and "ui enable" in body and "sudo" not in body
    from boxmunge.health_checks.dashboard_claim import check_dashboard_claim
    check = check_dashboard_claim(paths)
    assert check.status == "warn" and "switched off at 2026-12-19 09:03 UTC" in check.detail
    assert "passkeys and grants are kept" in check.detail
    (component, text), = logged
    assert component == "ui" and text == body
    assert ui_claim.read(paths)["pending"] == []


def test_an_unsent_switch_off_notice_is_retried_by_the_next_tick(paths, monkeypatch):
    paths.audit_log.touch()
    tries = []
    monkeypatch.setattr(ui_claim, "_alert", lambda p, title, body: tries.append(title) or len(tries) > 1)
    ui_claim.open_window(paths, now=T0)
    assert ui_claim.expire(paths, now=T0 + timedelta(hours=25))
    assert ui_claim.read(paths)["pending"] == ["alert"]   # audit done, alert not yet delivered
    assert not ui_claim.expire(paths, now=T0 + timedelta(hours=25, minutes=5))
    assert ui_claim.read(paths)["pending"] == [] and len(tries) == 2
    assert len(paths.audit_log.read_text().splitlines()) == 1   # no repeated audit line
    ui_claim.expire(paths, now=T0 + timedelta(hours=26))
    assert len(tries) == 2


def test_a_sign_in_at_23_hours_keeps_it_on_for_good(paths, alerts):
    ui_claim.open_window(paths, now=T0)
    assert ui_claim.claim(paths, now=T0 + timedelta(hours=23)) == ui_claim.CLAIMED
    assert not ui_claim.expire(paths, now=T0 + timedelta(days=30))
    from boxmunge.health_checks.dashboard_claim import check_dashboard_claim
    check = check_dashboard_claim(paths)
    assert check.status == "ok" and "claimed by a passkey sign-in at 2026-12-19 08:00 UTC" in check.detail
    assert alerts == []


def test_health_shows_the_open_window(paths):
    ui_claim.open_window(paths, now=T0)
    from boxmunge.health_checks.dashboard_claim import check_dashboard_claim
    check = check_dashboard_claim(paths)
    assert check.status == "warn" and "switches off at 2026-12-19 09:00 UTC" in check.detail


def test_the_record_survives_a_restart(paths):
    written = ui_claim.open_window(paths, now=T0)
    # Nothing is cached in memory: a fresh read (new process) sees the same record.
    assert json.loads(record_file(paths).read_text()) == written == ui_claim.read(paths)


def test_a_failing_report_still_publishes_off(paths, monkeypatch):
    ui_claim.open_window(paths, now=T0)
    def broken(*a, **kw):
        raise OSError("audit log unavailable")
    monkeypatch.setattr(ui_claim, "_report_off", broken)
    with pytest.raises(OSError):
        ui_claim.expire(paths, now=T0 + timedelta(hours=25))
    assert ui_claim.read_published(paths)["state"] == ui_claim.OFF


def test_publish_compares_bytes_and_refuses_a_wrong_mode(paths):
    ui_claim.open_window(paths, now=T0)
    copy = paths.config / "ui-claim.json"
    copy.write_text("not json")   # damaged, never parsed: replaced
    ui_claim.publish(paths)
    assert ui_claim.read_published(paths) == ui_claim.read(paths)
    copy.chmod(0o666)
    with pytest.raises(StateError, match="not group or world writable"):
        ui_claim.publish(paths)


def test_a_tld_may_be_63_characters_but_not_end_in_a_hyphen():
    from boxmunge import ui_config
    assert ui_config.validate_host("auth." + "a" * 63)
    for bad in ("auth." + "a" * 64, "auth.example-", "auth-.example.com"):
        with pytest.raises(ValueError):
            ui_config.validate_host(bad)


def test_deploy_health_reads_roots_published_copy(paths, monkeypatch):
    ui_claim.open_window(paths, now=T0)
    def denied(*a, **kw):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr("boxmunge.api.root_state.read", denied)   # deploy cannot open ui-state
    from boxmunge.health_checks.dashboard_claim import check_dashboard_claim
    assert "switches off at 2026-12-19 09:00 UTC" in check_dashboard_claim(paths).detail


def test_a_tampered_or_writable_record_fails_noisily(paths):
    ui_claim.open_window(paths, now=T0)
    copy = paths.config / "ui-claim.json"
    copy.chmod(0o666)
    with pytest.raises(StateError, match="not group or world writable"):
        ui_claim.read_published(paths)
    record_file(paths).chmod(0o644)
    with pytest.raises(StateError, match="unexpected owner or mode"):
        ui_claim.read(paths)
    record_file(paths).chmod(0o600)
    record_file(paths).write_text('{"version": 1, "state": "on"}')
    with pytest.raises(StateError, match="not a dashboard claim record"):
        ui_claim.expire(paths, now=T0 + timedelta(days=2))


def test_re_enable_after_switch_off_opens_a_new_window_and_keeps_everything(box, published, alerts, capsys):
    from boxmunge.plugin_store import PluginStore
    ui_cmd.run(["enable", HOST], box)
    capsys.readouterr()
    old = ui_claim.read(box)
    assert ui_claim.expire(box, now=ui_claim.parse_stamp(old["deadline"]) + timedelta(minutes=1))
    keys = sorted(p.name for p in (box.config / "ui-state").iterdir())
    entry = PluginStore(box, owner=os.getuid()).entries()["dashboard"]
    calls = list(published[0].calls)
    ui_cmd.run(["enable", HOST], box)
    new = ui_claim.read(box)
    assert new["state"] == ui_claim.OPEN and new["deadline"] >= old["deadline"]
    # Light off: nothing was removed or reinstalled, and no new enrollment link.
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"] == entry
    assert published[0].calls == calls
    assert set(keys) <= {p.name for p in (box.config / "ui-state").iterdir()}
    assert "#token=" not in capsys.readouterr().out
    assert alerts[-1][0] == "boxmunge: dashboard switched on"


def test_an_already_enabled_box_on_upgrade_counts_as_claimed(box, published, alerts, capsys):
    ui_cmd.run(["enable", HOST], box)
    # A box enabled before the window existed has no record.
    record_file(box).unlink()
    assert not ui_claim.expire(box, now=datetime.now(timezone.utc) + timedelta(days=30))
    from boxmunge.health_checks.dashboard_claim import check_dashboard_claim
    assert check_dashboard_claim(box).status == "ok"
    # Running enable on it again opens no window.
    capsys.readouterr()
    alerts.clear()
    ui_cmd.run(["enable", HOST], box)
    assert ui_claim.read(box) is None and alerts == []
    assert "switches off" not in capsys.readouterr().out
    assert not (box.config / "ui-claim.json").exists()   # the tick removed the stale copy


def test_the_health_tick_runs_the_window_as_root(paths, monkeypatch):
    from boxmunge.commands import check_all
    seen = []
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "_update_dashboard", lambda p: None)
    monkeypatch.setattr("boxmunge.ui_claim.expire", lambda p: seen.append(p) or False)
    monkeypatch.setattr("boxmunge.userns.soak_ledger.finish_tick", lambda *a: None)
    assert check_all._finish_tick(paths, False, 0, []) == 0
    assert seen == [paths]


def test_teardown_removes_the_record():
    from boxmunge import ui_state
    from boxmunge.paths import BoxPaths
    paths = BoxPaths(Path("/opt/boxmunge"))
    assert paths.config / "ui-claim.json" in ui_state.files(paths)
    assert paths.config / "ui-state" in ui_state.directories(paths)
