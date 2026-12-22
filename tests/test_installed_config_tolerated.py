"""An installed release that breaks a 0.12 compose rule keeps starting.

0.12 refuses a read-write mount of backups/ or the pre_deploy script and a
security_opt off the allowlist (audit FILES-01/03/04). A running site is
not taken down for it: a start of the installed release goes ahead, logs
an ERROR and alerts once per episode. A deploy refuses it until fixed.
Rules older than 0.12 still refuse the start.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from boxmunge.compose_guard import ComposeRefused, check_start, compose_up_checked
from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.paths import BoxPaths

NAME = "shop"


@pytest.fixture
def box(tmp_path: Path):
    paths = BoxPaths(root=tmp_path / "bm")
    for d in (paths.config, paths.deploy_state, paths.logs):
        d.mkdir(parents=True)
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box.example.com",
        "pushover": {"user_key": "u", "app_token": "t"},
    }))
    project_dir = paths.project_dir(NAME)
    project_dir.mkdir(parents=True)
    (project_dir / "manifest.yml").write_text(yaml.safe_dump({
        "schema_version": 2, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "project": NAME,
        "source": "bundle", "hosts": [f"{NAME}.example.com"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
    }))
    sent: list[tuple[str, str]] = []
    with patch("boxmunge.compose_guard.compose_up") as up, \
            patch("boxmunge.compose_guard.start_containers"), \
            patch("boxmunge.alert_channels.pushover.send_notification",
                  lambda u, t, title, body, priority=0: sent.append((title, body)) or True):
        yield paths, project_dir, up, sent


def _compose(project_dir: Path, svc: dict) -> None:
    (project_dir / "compose.yml").write_text(yaml.safe_dump(
        {"services": {"web": {"image": "nginx:1.27", **svc}}}))


def _start(paths: BoxPaths, *, record: bool = False) -> None:
    compose_up_checked(paths, NAME, component="upgrade", compose_files=["compose.yml"],
                       record=record)


def _log(paths: BoxPaths) -> str:
    return paths.log_file.read_text() if paths.log_file.exists() else ""


TOLERATED = {
    "backups rw": {"volumes": ["./backups:/app/backups"]},
    "apparmor profile": {"security_opt": ["apparmor=runc"]},
    "writable cgroups": {"security_opt": ["writable-cgroups=true"]},
    "syslog log driver": {"logging": {"driver": "syslog"}},
}


STANDING = {
    "hostname on a routed service": {"services": {"web": {
        "image": "nginx:1.27", "hostname": "other-web"}}},
    "proxy network key": {"services": {"web": {"image": "nginx:1.27"}},
                          "networks": {"boxmunge-proxy": {}}},
    "public ipam": {"services": {"web": {"image": "nginx:1.27", "networks": ["inner"]}},
                    "networks": {"inner": {"ipam": {"config": [{"subnet": "1.1.1.0/24"}]}}}},
}


@pytest.mark.parametrize("doc", STANDING.values(), ids=STANDING.keys())
def test_a_rule_refused_at_every_start_says_how_to_fix_it(box, doc: dict) -> None:
    """Not a change to the files: the alert names the fix, with no hint of
    a container changing them."""
    paths, project_dir, up, sent = box
    (project_dir / "compose.yml").write_text(yaml.safe_dump(doc))
    with pytest.raises(ComposeRefused, match="Fix compose.yml, then"):
        _start(paths, record=True)
    up.assert_not_called()
    assert len(sent) == 1
    assert "Fix compose.yml, then" in sent[0][1] and "tampered" not in sent[0][1]


def test_an_installed_release_with_network_ipam_starts_alerted(box) -> None:
    paths, project_dir, up, sent = box
    (project_dir / "compose.yml").write_text(yaml.safe_dump({
        "services": {"web": {"image": "nginx:1.27", "networks": ["inner"]}},
        "networks": {"inner": {"ipam": {"config": [{"subnet": "10.77.0.0/24"}]}}}}))
    _start(paths, record=True)
    assert up.call_count == 1
    assert len(sent) == 1 and "ipam" in sent[0][1]
    with pytest.raises(ComposeSecurityError, match="ipam"):
        validate_user_compose(project_dir / "compose.yml", paths, project_name=NAME)


@pytest.mark.parametrize("svc", TOLERATED.values(), ids=TOLERATED.keys())
def test_installed_release_starts_logs_and_alerts_once(box, svc: dict) -> None:
    paths, project_dir, up, sent = box
    _compose(project_dir, svc)
    _start(paths, record=True)   # as it was deployed before 0.12
    _start(paths)
    _start(paths)
    assert up.call_count == 3
    assert len(sent) == 1
    title, body = sent[0]
    assert "before its next deploy" in title
    assert "redeploy" in body
    assert any(key in body for key in ("backups", "security_opt", "logging"))
    assert _log(paths).count("runs a compose file 0.12 refuses") == 3


def test_a_start_on_an_earlier_check_logs_it_again(box) -> None:
    """Restore and resume check once and start on that check (unchanged
    fast path): each of those starts logs the ERROR too."""
    paths, project_dir, up, sent = box
    _compose(project_dir, TOLERATED["backups rw"])
    _start(paths, record=True)
    checked = check_start(paths, NAME, component="restore", compose_files=["compose.yml"])
    assert checked.tolerated
    compose_up_checked(paths, NAME, component="restore", compose_files=["compose.yml"],
                       earlier=checked)
    assert _log(paths).count("runs a compose file 0.12 refuses") == 3
    assert len(sent) == 1


@pytest.mark.parametrize("svc", TOLERATED.values(), ids=TOLERATED.keys())
def test_deploy_refuses_it(box, svc: dict) -> None:
    paths, project_dir, _, _ = box
    _compose(project_dir, svc)
    with pytest.raises(ComposeSecurityError):
        validate_user_compose(project_dir / "compose.yml", paths, project_name=NAME)


def test_a_fixed_release_ends_the_episode(box) -> None:
    paths, project_dir, _, sent = box
    _compose(project_dir, TOLERATED["backups rw"])
    _start(paths, record=True)
    _compose(project_dir, {"volumes": ["./backups:/app/backups:ro"]})
    _start(paths, record=True)   # the fixed release, deployed
    _compose(project_dir, TOLERATED["backups rw"])
    _start(paths, record=True)
    assert len(sent) == 2


@pytest.mark.parametrize("svc", [
    {"volumes": ["./compose.yml:/c.yml"]},
    {"security_opt": ["apparmor=unconfined"]},
    {"security_opt": ["no-new-privileges:false"]},
], ids=["compose rw", "apparmor unconfined", "nnp false"])
def test_rules_older_than_0_12_still_refuse_the_start(box, svc: dict) -> None:
    paths, project_dir, up, _ = box
    _compose(project_dir, svc)
    with pytest.raises(ComposeRefused):
        _start(paths, record=True)
    up.assert_not_called()


def test_a_tolerated_problem_does_not_hide_an_older_one(box) -> None:
    paths, project_dir, up, _ = box
    _compose(project_dir, {"security_opt": ["writable-cgroups=true", "label=disable"]})
    with pytest.raises(ComposeRefused, match="label"):
        _start(paths, record=True)
    up.assert_not_called()


class TestWhenTheHookRunsNext:
    """A rollback runs pre_deploy: what it runs is strict, backups/ is not."""

    def _validate(self, paths: BoxPaths, project_dir: Path, volumes: list) -> list[str]:
        (project_dir / "tools").mkdir(exist_ok=True)
        (project_dir / "tools" / "migrate.py").write_text("print()\n")
        _compose(project_dir, {"volumes": volumes})
        kept: list[str] = []
        validate_user_compose(project_dir / "compose.yml", paths, project_name=NAME,
                              lenient_values=True, runs_pre_deploy=True,
                              pre_deploy="python3 tools/migrate.py", tolerated=kept)
        return kept

    def test_the_pre_deploy_script_is_refused(self, box) -> None:
        paths, project_dir, _, _ = box
        with pytest.raises(ComposeSecurityError, match="pre_deploy"):
            self._validate(paths, project_dir, ["./tools:/t"])

    def test_the_commit_scripts_are_refused(self, box) -> None:
        paths, project_dir, _, _ = box
        with pytest.raises(ComposeSecurityError, match="repo/boxmunge-scripts"):
            self._validate(paths, project_dir, ["./repo/boxmunge-scripts:/s"])

    def test_backups_stays_tolerated(self, box) -> None:
        paths, project_dir, _, _ = box
        assert self._validate(paths, project_dir, ["./backups:/b"])

    def test_a_top_level_hooks_sibling_is_refused_before_running(self, box) -> None:
        paths, project_dir, _, _ = box
        _compose(project_dir, {"volumes": ["./redis:/data"]})
        with pytest.raises(ComposeSecurityError, match="top-level code.*pre_deploy"):
            validate_user_compose(project_dir / "compose.yml", paths, project_name=NAME,
                                  lenient_values=True, runs_pre_deploy=True,
                                  pre_deploy="./manage.py migrate")
