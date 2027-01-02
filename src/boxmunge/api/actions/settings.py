# SPDX-License-Identifier: Apache-2.0
"""UI-role box settings: off-site backup and alert channels.

settings.get, settings.test_alerts and settings.test_alert_channel use the
login session. The writes need a fresh passkey approval each and run in the
setup helper (api/settings_operations, setup_lane). Secrets are write-only:
no result holds one (api/settings_view), and the audit log records them
redacted.
"""
from __future__ import annotations

from boxmunge.access.presets import SCOPE_BOX
from boxmunge.alert_channels import ALL_TYPES, PUSHOVER, TYPES
from boxmunge.alert_channels_settings import problem as channel_problem
from boxmunge.alerts_settings import check_key
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.risk import Risk
from boxmunge.api.schema import BOOLEAN, obj
from boxmunge.api.settings_operations import execute, resolver
from boxmunge.api.settings_view import VIEW, send_test_alert, send_test_channel, view
from boxmunge.offsite_remote import RemoteError
from boxmunge.settings_files import Refused
from boxmunge.setup_lane.operations import (
    ALERT_CHANNEL_CLEAR, ALERT_CHANNEL_SET, ALERTS_SET, CHANNEL_NAME, NOTHING, OFFSITE_SET,
    offsite_spec,
)

PLUGIN = frozenset({PrincipalKind.PLUGIN})
KIND = {"type": "string", "enum": list(ALL_TYPES)}
OUTCOME = obj({"name": CHANNEL_NAME, "type": KIND, "delivered": BOOLEAN,
               "reason": {"type": ["string", "null"], "maxLength": 500}})


def _offsite_problem(params) -> str | None:
    try:
        offsite_spec(params)
    except (RemoteError, Refused, ValueError) as e:
        return str(e)
    return None


def _alerts_problem(params) -> str | None:
    try:
        check_key(params["user_key"], "user key")
        check_key(params["app_token"], "application token")
    except Refused as e:
        return str(e)
    return None


def _clear_channel_problem(params) -> str | None:
    if params["name"] == PUSHOVER:
        return "the pushover channel is turned off with settings.clear_alerts"
    return None


def _write(name, summary, params, result, param_check=None):
    return Action(name=name, tier=Tier.OPERATE, scope=SCOPE_BOX, risk=Risk.HIGH, job=False, summary=summary,
                  params=params, result=result, param_check=param_check, resolve=resolver(name),
                  handler=lambda p, ctx: execute(name, p, ctx), kinds=PLUGIN)


def _session(name, summary, params, result, handler):
    return Action(name=name, tier=Tier.OPERATE, scope=SCOPE_BOX, risk=Risk.LOW, job=False, kinds=PLUGIN,
                  summary=summary, params=params, result=result, handler=handler)


ACTIONS = (
    Action(name="settings.get", tier=Tier.OBSERVE, scope=SCOPE_BOX, risk=Risk.LOW, job=False, kinds=PLUGIN,
           summary="Read the off-site backup and alert settings, secrets redacted, using the "
                   "login session.",
           params=NOTHING, result=VIEW, handler=lambda p, ctx: view(ctx.paths)),
    _write("settings.set_offsite", "Check an off-site backup remote live, then save it, "
           "after a fresh passkey approval.", OFFSITE_SET,
           obj({"remote": {"type": "string"}, "replaced": BOOLEAN, "left_behind": BOOLEAN}),
           _offsite_problem),
    _write("settings.clear_offsite", "Stop copying backups off-site after a fresh passkey "
           "approval. Snapshots already there stay.", NOTHING, obj({"section_removed": BOOLEAN})),
    _write("settings.set_alerts", "Send a test alert with new Pushover keys, then save them, "
           "after a fresh passkey approval.", ALERTS_SET, obj({"replaced": BOOLEAN}),
           _alerts_problem),
    _write("settings.clear_alerts", "Turn Pushover alerts off after a fresh passkey approval.",
           NOTHING, obj({"was_set": BOOLEAN})),
    _write("settings.set_alert_channel", "Send a test alert through a new or changed alert "
           "channel (ntfy, Telegram, Discord, Slack or a webhook), then save it, after a fresh "
           "passkey approval.", ALERT_CHANNEL_SET, obj({"replaced": BOOLEAN}), channel_problem),
    _write("settings.clear_alert_channel", "Remove an alert channel after a fresh passkey "
           "approval.", ALERT_CHANNEL_CLEAR,
           obj({"type": {"type": "string", "enum": list(TYPES)}}), _clear_channel_problem),
    _session("settings.test_alerts", "Send a test alert to every alert channel, using the "
             "login session.", NOTHING,
             obj({"sent": BOOLEAN, "channels": {"type": "array", "items": OUTCOME}}),
             lambda p, ctx: send_test_alert(ctx.paths)),
    _session("settings.test_alert_channel", "Send a test alert to one alert channel, using the "
             "login session.", obj({"name": CHANNEL_NAME}),
             obj({"name": CHANNEL_NAME, "type": KIND, "sent": BOOLEAN}),
             lambda p, ctx: send_test_channel(ctx.paths, p["name"])),
)
