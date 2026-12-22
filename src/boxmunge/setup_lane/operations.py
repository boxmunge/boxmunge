# SPDX-License-Identifier: Apache-2.0
"""The setup lane's closed set of operations.

Each is a name, a closed parameter schema and a handler that runs the code
root's CLI runs. Adding one is a reviewed change here (and a catalogue
action in api/actions/settings.py); there is no generic write and no
command passthrough. A handler gets parameters that already match its
schema and the settings version the change was approved against; it raises
settings_files.Refused (or Stale/Busy) and returns a small closed result.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable

from boxmunge import alert_channels, alert_channels_settings, alerts_settings, offsite_settings
from boxmunge.alert_channels.urls import MAX_URL
from boxmunge.api.schema import BOOLEAN, obj
from boxmunge.offsite_probe import Occupied
from boxmunge.offsite_remote import (
    DEFAULT_NAME, DEFAULT_S3_PROVIDER, RemoteSpec, check_bucket, check_endpoint, check_path,
    check_provider, check_region, check_secret,
)
from boxmunge.paths import BoxPaths
from boxmunge.retention_config import parse_age
from boxmunge.setup_lane import PROBE_BUDGET
from boxmunge.settings_files import Refused

SECRET = {"type": "string", "minLength": 8, "maxLength": 256, "secret": True}
TEXT = {"type": "string", "minLength": 1, "maxLength": 253}
PUSHOVER_KEY = {"type": "string", "pattern": alerts_settings.KEY_PATTERN, "secret": True}

OFFSITE_SET = obj({
    "backend": {"type": "string", "enum": ["b2", "s3"]},
    "bucket": TEXT, "path": TEXT, "key_id": SECRET, "key": SECRET,
    "max_age": {"type": "string", "pattern": "[0-9]{1,4}[dw]"},
    "lifecycle_external": BOOLEAN,
    "region": TEXT, "provider": TEXT, "endpoint": TEXT,
}, optional=("max_age", "lifecycle_external", "region", "provider", "endpoint"))
ALERTS_SET = obj({"user_key": PUSHOVER_KEY, "app_token": PUSHOVER_KEY})
NOTHING = obj({})

CHANNEL_NAME = {"type": "string", "pattern": alert_channels.NAME_PATTERN}
_URL = {"type": "string", "minLength": 1, "maxLength": MAX_URL}
# Every field a list channel can have; check_entry judges which a type takes.
_CHANNEL_FIELDS = {
    "server": _URL,
    "topic": {"type": "string", "pattern": alert_channels.TOPIC_PATTERN},
    "token": {"type": "string", "pattern": alert_channels.TOKEN_PATTERN},
    "bot_token": {"type": "string", "pattern": alert_channels.BOT_TOKEN_PATTERN},
    "chat_id": {"type": "string", "pattern": alert_channels.CHAT_ID_PATTERN},
    "webhook_url": _URL,
    "hmac_secret": {"type": "string", "pattern": alert_channels.HMAC_PATTERN},
    "allow_private": BOOLEAN,
}
if set(_CHANNEL_FIELDS) != set(alert_channels.FIELDS):
    raise RuntimeError("the alerts.channel.set schema must list exactly alert_channels.FIELDS")
ALERT_CHANNEL_SET = obj({
    "name": CHANNEL_NAME, "type": {"type": "string", "enum": list(alert_channels.TYPES)},
    **{f: ({**_CHANNEL_FIELDS[f], "secret": True} if f in alert_channels.SECRET_FIELDS
           else _CHANNEL_FIELDS[f]) for f in alert_channels.FIELDS},
}, optional=alert_channels.FIELDS)
ALERT_CHANNEL_CLEAR = obj({"name": CHANNEL_NAME})


@dataclass(frozen=True)
class Operation:
    name: str
    params: dict[str, Any]
    run: Callable[[BoxPaths, dict[str, Any], str], dict[str, Any]]
    # What the schema subset cannot say (a field another type has, http
    # without the opt-in): why the params are refused, or None. Run before
    # anything is read or written; the message never holds a value.
    check: Callable[[dict[str, Any]], str | None] | None = None


def offsite_spec(params: dict[str, Any]) -> RemoteSpec:
    """The remote the parameters describe. Raises RemoteError (or
    ValueError for the max age); neither message holds a secret."""
    external = params.get("lifecycle_external", False)
    max_age = params.get("max_age")
    if external == (max_age is not None):
        raise Refused("give exactly one of max_age (days or weeks, like 35d) and "
                      "lifecycle_external (the bucket's own lifecycle rule expires snapshots)")
    if max_age is not None:
        parse_age(max_age)
    s3 = params["backend"] == "s3"
    if not s3 and {"region", "provider", "endpoint"} & set(params):
        raise Refused("region, provider and endpoint are for an S3 remote only")
    return RemoteSpec(
        name=DEFAULT_NAME, backend=params["backend"], bucket=check_bucket(params["bucket"]),
        path=check_path(params["path"]), key_id=check_secret(params["key_id"], "key ID"),
        key=check_secret(params["key"], "key"), max_age=max_age, lifecycle_external=external,
        region=check_region(params["region"]) if s3 and "region" in params else None,
        provider=check_provider(params.get("provider", DEFAULT_S3_PROVIDER)),
        endpoint=check_endpoint(params["endpoint"]) if "endpoint" in params else None)


def _own_path_only(spec: RemoteSpec) -> Callable[[str], Occupied]:
    """No one is at a terminal to confirm going on into a path that holds
    another box's snapshots (the two would expire each other's), so only
    this box's own current path may hold entries."""
    def for_current(current: str) -> Occupied:
        def occupied(_entries: list[str]) -> bool:
            if spec.backup_remote != current:
                raise Refused(f"{spec.bucket}/{spec.path} already holds files, perhaps another "
                              f"box's snapshots, and two boxes on one path expire each other's. "
                              f"Nothing was changed. Choose a path of this box's own")
            return True
        return occupied
    return for_current


def _offsite_set(paths: BoxPaths, params: dict[str, Any], version: str) -> dict[str, Any]:
    spec = offsite_spec(params)
    # No one is at a terminal to confirm a replacement here: the passkey text
    # named the remote it replaces (api/plan_text), and the settings version
    # the approval binds refuses the change if that remote changed since.
    applied = offsite_settings.apply(
        paths, spec, confirm=lambda _replaced: True, occupied=_own_path_only(spec),
        expect_version=version, wait=False, deadline=time.monotonic() + PROBE_BUDGET)
    if applied is None:
        raise Refused("the change was not confirmed; nothing was changed")
    return {"remote": spec.backup_remote, "replaced": applied.replaced,
            "left_behind": applied.left_behind is not None}


def _offsite_clear(paths: BoxPaths, _params: dict[str, Any], version: str) -> dict[str, Any]:
    return {"section_removed": offsite_settings.clear(paths, expect_version=version, wait=False)}


def _alerts_set(paths: BoxPaths, params: dict[str, Any], version: str) -> dict[str, Any]:
    return {"replaced": alerts_settings.apply(paths, params["user_key"], params["app_token"],
                                              expect_version=version, wait=False)}


def _alerts_clear(paths: BoxPaths, _params: dict[str, Any], version: str) -> dict[str, Any]:
    return {"was_set": alerts_settings.clear(paths, expect_version=version, wait=False)}


def _channel_set(paths: BoxPaths, params: dict[str, Any], version: str) -> dict[str, Any]:
    return {"replaced": alert_channels_settings.apply(paths, params, expect_version=version,
                                                      wait=False)}


def _channel_clear(paths: BoxPaths, params: dict[str, Any], version: str) -> dict[str, Any]:
    return {"type": alert_channels_settings.clear(paths, params["name"], expect_version=version,
                                                  wait=False)}


def _clear_problem(params: dict[str, Any]) -> str | None:
    if params["name"] == alert_channels.PUSHOVER:
        return ("the pushover channel is the `pushover:` block; turn it off with the "
                "Pushover settings (alerts.clear) instead")
    return None


OPERATIONS = MappingProxyType({op.name: op for op in (
    Operation("offsite.set", OFFSITE_SET, _offsite_set),
    Operation("offsite.clear", NOTHING, _offsite_clear),
    Operation("alerts.set", ALERTS_SET, _alerts_set),
    Operation("alerts.clear", NOTHING, _alerts_clear),
    Operation("alerts.channel.set", ALERT_CHANNEL_SET, _channel_set,
              check=alert_channels_settings.problem),
    Operation("alerts.channel.clear", ALERT_CHANNEL_CLEAR, _channel_clear,
              check=_clear_problem),
)})
