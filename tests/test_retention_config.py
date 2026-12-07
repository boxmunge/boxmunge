"""Retention settings: the duration grammar, the contradictions, the typed accessor."""
from __future__ import annotations

from datetime import timedelta

import pytest

from boxmunge.config import ConfigError, load_config
from boxmunge.paths import BoxPaths
from boxmunge.retention_config import RetentionSettings, parse_age, retention_settings

BASE = "hostname: box.example.test\nadmin_email: ops@example.test\n"


@pytest.mark.parametrize("text,days", [("30d", 30), ("1d", 1), ("4w", 28), ("1w", 7),
                                       ("3650d", 3650), ("521w", 3647)])
def test_accepted_ages(text: str, days: int) -> None:
    assert parse_age(text) == timedelta(days=days)


@pytest.mark.parametrize("bad", ["0d", "0w", "12h", "-5d", "30", "30 days", "abc", "", "1.5d",
                                 "3651d", "522w", "01d", " 30d", "30d\n", "30D", "99999d",
                                 30, 1.5, True, None, ["30d"]])
def test_refused_ages(bad: object) -> None:
    with pytest.raises(ValueError, match="30d or 4w"):
        parse_age(bad)


def _load(paths: BoxPaths, extra: str) -> dict:
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text(BASE + extra)
    return load_config(paths, strict=True)


def test_unset_means_no_limits(paths: BoxPaths) -> None:
    assert retention_settings(_load(paths, "")) == RetentionSettings(None, None, None, False)


def test_every_setting_set(paths: BoxPaths) -> None:
    config = _load(paths, "logging: {max_age: 30d}\nbackup_max_age: 5w\n"
                          "backup_remote: offsite:b/x\nbackup_remote_max_age: 35d\n")
    assert retention_settings(config) == RetentionSettings(
        timedelta(days=30), timedelta(days=35), timedelta(days=35), False)


def test_external_lifecycle(paths: BoxPaths) -> None:
    config = _load(paths, "backup_remote: offsite:b/x\nbackup_remote_lifecycle: external\n")
    assert retention_settings(config).remote_lifecycle_external is True


@pytest.mark.parametrize("extra,setting", [
    ("logging: {max_age: 12h}\n", "logging.max_age"),
    ("logging: {max_age: 0d}\n", "logging.max_age"),
    ("logging: {max_age: 30}\n", "logging.max_age"),
    ("backup_max_age: ''\n", "backup_max_age"),
    ("backup_max_age: 1.5\n", "backup_max_age"),
    ("backup_remote: r:b\nbackup_remote_max_age: -5d\n", "backup_remote_max_age"),
    ("backup_remote: r:b\nbackup_remote_lifecycle: internal\n", "backup_remote_lifecycle"),
    ("backup_remote: r:b\nbackup_remote_max_age: 35d\nbackup_remote_lifecycle: external\n",
     "backup_remote_max_age"),
    ("backup_remote_max_age: 35d\n", "backup_remote_max_age"),
    ("backup_remote_lifecycle: external\n", "backup_remote_lifecycle"),
])
def test_refused_settings_name_the_setting_and_never_the_value(paths: BoxPaths, extra: str,
                                                               setting: str) -> None:
    with pytest.raises(ConfigError, match=f"'{setting}'") as e:
        _load(paths, extra)
    for secret in ("12h", "internal", "-5d", "1.5"):
        assert secret not in str(e.value)


def test_a_wrong_setting_makes_the_accessor_raise() -> None:
    with pytest.raises(ValueError, match="'backup_max_age'"):
        retention_settings({"backup_max_age": "12h", "backup_remote": ""})


def test_the_docker_keys_stay_valid(paths: BoxPaths) -> None:
    _load(paths, "logging: {docker_max_size: 10m, docker_max_file: 2}\n")
