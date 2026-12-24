# SPDX-License-Identifier: Apache-2.0
"""Load and validate the host configuration file (boxmunge.yml)."""

from typing import Any

import yaml

from boxmunge.config_values import Problem, among, found, value_problems
from boxmunge import host_patching
from boxmunge.paths import BoxPaths


class ConfigError(Exception):
    """Raised when host configuration is invalid or missing."""


DEFAULTS: dict[str, Any] = {
    "ssh_port": 922,
    "pushover": {"user_key": "", "app_token": ""},
    "backup_remote": "",
    # Retention (retention_config): unset = no age limit.
    "backup_max_age": None,
    "backup_remote_max_age": None,
    "backup_remote_lifecycle": None,
    "health": {"check_interval_minutes": 5, "alert_threshold": 3},
    "reboot": {"auto_reboot": True, "reboot_window": "04:00"},
    # docker_max_size and docker_max_file are read by nothing (daemon.json
    # hard-codes 50m and 5); they are kept only so existing files stay valid.
    "logging": {"docker_max_size": "50m", "docker_max_file": 5, "max_age": None},
    "container_updates": {
        "enabled": True,
        "strategy": "leave_broken",
    },
    # Platform auto-update. Security releases always apply; non-breaking
    # releases (wire class breakfix) apply unless disabled here.
    "auto_update": {"breakfix": True},
    # The opt-out from everything the box sends the version-check service:
    # with enabled: false the box neither checks for releases (nor asks
    # GitHub instead) nor reports failed upgrades.
    "version_check": {"enabled": True},
    # The installer makes /swapfile on a box without swap (bootstrap/swap.sh)
    # unless managed is false (a fresh install's `install.sh --no-swap` writes it).
    "swap": {"managed": True},
    # HTTP/3 on 443/udp (caddy_digest.render leaves the port out when false,
    # for a box where something else holds UDP 443).
    "http3": {"enabled": True},
    # The weekly backup, wipe and restore of the built-in canary project
    # (boxmunge-self-test.timer); with weekly: false the timer's run does nothing.
    "self_test": {"weekly": True},
    # First-seen cooldown for unattended image changes, in hours (0 = off, max 72).
    "security": {"cooldown_hours": 24},
    # Docker Engine, containerd/runc and the CLI plugins: patched in the
    # nightly window unless the operator holds them (boxmunge.host_patching).
    "host_patching": dict(host_patching.DEFAULTS),
}

# Blocks of boolean switches: block -> its keys.
BOOLEAN_BLOCKS = {
    "auto_update": ("breakfix", "auto_update: {breakfix: true}"),
    "version_check": ("enabled", "version_check: {enabled: true}"),
    "swap": ("managed", "swap: {managed: true}"),
    "http3": ("enabled", "http3: {enabled: true}"),
    "self_test": ("weekly", "self_test: {weekly: true}"),
}

REQUIRED_FIELDS = ["hostname"]


def yaml_position(error: yaml.YAMLError) -> str:
    """Where a YAML error is, as ", line N, column M". Never the parser's
    own text: it quotes the file (an alias's name, the lines around the
    fault), and this file holds secrets."""
    mark = getattr(error, "problem_mark", None)
    return f", line {mark.line + 1}, column {mark.column + 1}" if mark else ""


def _deep_merge(defaults: dict, overrides: dict) -> dict:
    """Merge overrides into defaults, recursing into nested dicts."""
    result = dict(defaults)
    for key, value in overrides.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(paths: BoxPaths, *, strict: bool = False,
                reads: tuple[str, ...] = ()) -> dict[str, Any]:
    """Load boxmunge.yml and apply defaults.

    Raises ConfigError, naming the file, if it is missing, unreadable, not
    valid YAML, not a mapping, a required field is absent, or one of the
    BOOLEAN_BLOCKS is malformed. No message holds a setting's value.

    The other settings are checked by config_values, and what a wrong one
    costs is the caller's choice:
    - by default nothing: the value is returned exactly as written. A box
      that has run with it keeps running, and whatever is in memory from an
      older release (the upgrade shim's alerts) loads the config as before.
    - `reads` names the settings (or blocks) an unattended job reads: one
      of those wrong raises ConfigError naming it; any other is left to
      host_config_alert, which tells the operator.
    - `strict` is for a command a person runs: any wrong setting raises,
      naming each.
    """
    config, problems = read_config(paths)
    refused = problems if strict else among(problems, reads)
    if refused:
        raise ConfigError("; ".join(p.message for p in refused))
    return config


def read_config(paths: BoxPaths) -> tuple[dict[str, Any], list[Problem]]:
    """The config with defaults applied, every value as written, and the
    settings config_values finds wrong. Raises ConfigError for what
    load_config always refuses."""
    config_file = paths.config_file
    if not config_file.exists():
        raise ConfigError(f"Config file not found: {config_file}")

    try:
        with open(config_file) as f:
            raw = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"Config is not valid YAML: {config_file}{yaml_position(e)}") from e
    except RecursionError as e:
        raise ConfigError(f"Config is nested too deeply to read: {config_file}") from e
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"Cannot read config {config_file}: {e}") from e
    return _checked(raw, config_file)


def _checked(raw: Any, config_file: object) -> tuple[dict[str, Any], list[Problem]]:
    if not isinstance(raw, dict):
        raise ConfigError(f"Config is not a YAML mapping: {config_file}")

    config = _deep_merge(DEFAULTS, raw)

    for field in REQUIRED_FIELDS:
        if field not in config or not config[field]:
            raise ConfigError(
                f"Required field '{field}' missing from {config_file}"
            )

    for name, (key, example) in BOOLEAN_BLOCKS.items():
        _validate_boolean_block(config, name, key, example, config_file)
    return config, value_problems(config, config_file)


def check_text(text: str, config_file: object) -> None:
    """Validate boxmunge.yml's would-be text as load_config(strict=True)
    validates the file, before it is written. Raises ConfigError."""
    try:
        raw = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"Config is not valid YAML: {config_file}{yaml_position(e)}") from e
    _config, problems = _checked(raw, config_file)
    if problems:
        raise ConfigError("; ".join(p.message for p in problems))


def _validate_boolean_block(config: dict[str, Any], name: str, key: str, example: str,
                            config_file: object) -> None:
    """`name` must be a mapping holding only `key`, which must be a boolean."""
    block = config[name]
    if not isinstance(block, dict):
        raise ConfigError(f"'{name}' in {config_file} must be a mapping, e.g. '{example}'")
    unknown = sorted(set(block) - {key}, key=str)
    if unknown:
        raise ConfigError(
            f"Unknown key(s) under '{name}' in {config_file}: "
            f"{', '.join(map(str, unknown))} (allowed: {key})"
        )
    if not isinstance(block[key], bool):
        raise ConfigError(
            f"'{name}.{key}' in {config_file} must be true or false, "
            f"found {found(block[key])}"
        )


def auto_update_breakfix_enabled(config: dict[str, Any]) -> bool:
    """True if this box auto-applies non-breaking releases (wire class
    ``breakfix``; validated by load_config)."""
    return config["auto_update"]["breakfix"]


def version_check_enabled(config: dict[str, Any]) -> bool:
    """False if boxmunge.yml opts out of the version-check service (validated by load_config)."""
    return config["version_check"]["enabled"]


def weekly_self_test_enabled(config: dict[str, Any]) -> bool:
    """False if boxmunge.yml turns the weekly self-test off (validated by load_config)."""
    return config["self_test"]["weekly"]
