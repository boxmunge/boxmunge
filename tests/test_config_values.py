"""The shape and value of every setting load_config knows is checked.

A value of the wrong type used to load, and fail wherever it was first
used: `health: {alert_threshold: '3'}` raised TypeError in the health
state machine, in the middle of the fleet's tick. A command run by hand
(strict) now refuses any of them, an unattended job the ones it reads,
and a bare load none: it returns each value as written.
"""
from __future__ import annotations

import re

from pathlib import Path

import pytest
import yaml

from boxmunge.config import DEFAULTS, ConfigError, load_config
from boxmunge.paths import BoxPaths

BASE = {"hostname": "box.example.com"}


def _load(paths: BoxPaths, extra: dict, *, strict: bool = True, **kwargs) -> dict:
    paths.config_file.write_text(yaml.safe_dump({**BASE, **extra}))
    return load_config(paths, strict=strict, **kwargs)


def _kept_as_written(config: dict, extra: dict) -> None:
    for key, value in extra.items():
        assert config[key] == ({**DEFAULTS.get(key, {}), **value}
                               if isinstance(value, dict) else value)


REFUSED = [
    ("hostname", {"hostname": 123}),
    ("ssh_port", {"ssh_port": "922"}),
    ("ssh_port", {"ssh_port": True}),
    ("ssh_port", {"ssh_port": 0}),
    ("ssh_port", {"ssh_port": 65536}),
    ("backup_remote", {"backup_remote": 5}),
    ("pushover", {"pushover": "user:token"}),
    ("pushover", {"pushover": None}),
    ("pushover.user_key", {"pushover": {"user_key": 12345}}),
    ("pushover.app_token", {"pushover": {"app_token": ["t"]}}),
    ("health", {"health": 3}),
    ("health.alert_threshold", {"health": {"alert_threshold": "3"}}),
    ("health.alert_threshold", {"health": {"alert_threshold": True}}),
    ("health.alert_threshold", {"health": {"alert_threshold": 0}}),
    ("health.alert_threshold", {"health": {"alert_threshold": 2.5}}),
    ("health.check_interval_minutes", {"health": {"check_interval_minutes": "5"}}),
    ("health.check_interval_minutes", {"health": {"check_interval_minutes": 0}}),
    ("reboot", {"reboot": ["04:00"]}),
    ("reboot.auto_reboot", {"reboot": {"auto_reboot": "yes"}}),
    ("reboot.auto_reboot", {"reboot": {"auto_reboot": 1}}),
    ("reboot.reboot_window", {"reboot": {"reboot_window": 240}}),
    ("reboot.reboot_window", {"reboot": {"reboot_window": ""}}),
    ("logging", {"logging": "50m"}),
    ("logging.docker_max_size", {"logging": {"docker_max_size": 50}}),
    ("logging.docker_max_file", {"logging": {"docker_max_file": "5"}}),
    ("logging.docker_max_file", {"logging": {"docker_max_file": 0}}),
    ("container_updates", {"container_updates": None}),
    ("container_updates.enabled", {"container_updates": {"enabled": "false"}}),
    ("container_updates.strategy", {"container_updates": {"strategy": "rollback"}}),
    ("security.cooldown_hours", {"security": {"cooldown_hours": "24"}}),
    ("webhooks", {"webhooks": {"url": "https://hooks.example.com/x"}}),
    ("webhooks[0]", {"webhooks": ["https://hooks.example.com/x"]}),
    ("webhooks[0].url", {"webhooks": [{"url": 5, "events": ["deploy"]}]}),
    ("webhooks[0].events",
     {"webhooks": [{"url": "https://hooks.example.com/x", "events": "deployed"}]}),
    ("webhooks[1].events", {"webhooks": [
        {"url": "https://hooks.example.com/x", "events": ["deploy"]},
        {"url": "https://hooks.example.com/y", "events": [5]}]}),
]


@pytest.mark.parametrize("setting,extra", REFUSED, ids=[f"{s}={e}" for s, e in REFUSED])
def test_a_wrong_value_is_refused_naming_its_setting(paths: BoxPaths, setting, extra) -> None:
    with pytest.raises(ConfigError) as refused:
        _load(paths, extra)
    assert f"'{setting}'" in str(refused.value)
    assert str(paths.config_file) in str(refused.value)
    assert ", found " in str(refused.value)


@pytest.mark.parametrize("setting,extra", REFUSED, ids=[f"{s}={e}" for s, e in REFUSED])
def test_an_unattended_job_refuses_only_what_it_reads(paths: BoxPaths, setting, extra) -> None:
    block = re.split(r"[.\[]", setting)[0]
    named = re.escape(f"'{setting}'")
    with pytest.raises(ConfigError, match=named):
        _load(paths, extra, strict=False, reads=(setting,))
    with pytest.raises(ConfigError, match=named):
        _load(paths, extra, strict=False, reads=(block,))
    if "." not in setting:  # a block that is no mapping is wrong in each of its settings
        with pytest.raises(ConfigError, match=named):
            _load(paths, extra, strict=False, reads=(f"{setting}.any",))
    other = "ssh_port" if block != "ssh_port" else "hostname"
    _kept_as_written(_load(paths, extra, strict=False, reads=(other,)), extra)


def test_every_wrong_value_is_named_at_once(paths: BoxPaths) -> None:
    with pytest.raises(ConfigError) as refused:
        _load(paths, {"ssh_port": "922", "health": {"alert_threshold": "3"}})
    assert "'ssh_port'" in str(refused.value)
    assert "'health.alert_threshold'" in str(refused.value)


ACCEPTED = [
    {},
    {"ssh_port": 22, "backup_remote": "b2:bucket/box"},
    {"pushover": {"user_key": "u", "app_token": "t"}},
    {"pushover": {"user_key": None, "app_token": None}, "backup_remote": None},
    {"health": {"alert_threshold": 1}, "reboot": {"auto_reboot": False, "reboot_window": "23:59"}},
    # Handed to the OS's unattended upgrades as written, which take these.
    {"reboot": {"reboot_window": "4:00"}}, {"reboot": {"reboot_window": "now"}},
    {"container_updates": {"enabled": False, "strategy": "rollback_to_previous"}},
    {"webhooks": [{"url": "https://hooks.example.com/x", "events": ["deploy", "rollback"]}]},
    {"webhooks": [{"url": "https://hooks.example.com/x", "events": "deploy"}]},
    {"webhooks": []},
]


@pytest.mark.parametrize("extra", ACCEPTED, ids=[str(e) for e in ACCEPTED])
def test_a_right_value_loads(paths: BoxPaths, extra) -> None:
    config = _load(paths, extra)
    for key, value in extra.items():
        if not isinstance(value, dict):
            assert config[key] == value


def test_the_defaults_pass_their_own_checks(paths: BoxPaths) -> None:
    assert _load(paths, DEFAULTS) == {**DEFAULTS, **BASE}


def test_the_reference_template_loads(paths: BoxPaths) -> None:
    template = Path(__file__).parent.parent / "config" / "boxmunge.yml.template"
    paths.config_file.write_text(template.read_text()
                                 .replace("__HOSTNAME__", "box.example.com"))
    assert load_config(paths)["ssh_port"] == 922


@pytest.mark.parametrize("extra", [
    {"admin_email": "ops@example.com"},          # every box installed earlier
    {"admin_email": ["not", "text"]},
    {"some_future_setting": {"nested": True}},
], ids=["admin_email", "admin_email-odd", "unknown"])
def test_a_key_nothing_reads_is_tolerated(paths: BoxPaths, extra) -> None:
    """Keys the checks do not know are neither refused nor reported, so a
    box keeps its old admin_email line without any warning."""
    from boxmunge.config import read_config
    paths.config_file.write_text(yaml.safe_dump({**BASE, **extra}))
    config, problems = read_config(paths)
    assert problems == []
    assert load_config(paths, strict=True)["hostname"] == BASE["hostname"]


class TestABareLoad:
    """What load_config(paths) does, in this release and to whatever still
    calls it from an older one: every value as written; the checks older
    than config_values stay errors."""

    @pytest.mark.parametrize("setting,extra", REFUSED, ids=[f"{s}={e}" for s, e in REFUSED])
    def test_every_value_is_kept_as_written(self, paths: BoxPaths, setting, extra) -> None:
        _kept_as_written(_load(paths, extra, strict=False), extra)

    def test_the_older_checks_still_refuse(self, paths: BoxPaths) -> None:
        with pytest.raises(ConfigError, match="auto_update.breakfix"):
            _load(paths, {"auto_update": {"breakfix": "yes"}}, strict=False)
        with pytest.raises(ConfigError, match="version_check"):
            _load(paths, {"version_check": "off"}, strict=False)
        paths.config_file.write_text("ssh_port: 922\n")
        with pytest.raises(ConfigError, match="hostname"):
            load_config(paths)
