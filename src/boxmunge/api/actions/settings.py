# SPDX-License-Identifier: Apache-2.0
"""UI-role box settings: off-site backup and Pushover alerts.

settings.get and settings.test_alerts use the login session. The four
writes need a fresh passkey approval each and run in the setup helper
(api/settings_operations, setup_lane). Secrets are write-only: no result
holds one (api/settings_view), and the audit log records them redacted.
"""
from __future__ import annotations

from boxmunge.alerts_settings import check_key
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.risk import Risk
from boxmunge.api.schema import BOOLEAN, obj
from boxmunge.api.settings_operations import execute, resolver
from boxmunge.api.settings_view import VIEW, send_test_alert, view
from boxmunge.offsite_remote import RemoteError
from boxmunge.settings_files import Refused
from boxmunge.setup_lane.operations import ALERTS_SET, NOTHING, OFFSITE_SET, offsite_spec

PLUGIN = frozenset({PrincipalKind.PLUGIN})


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


def _write(name, summary, params, result, param_check=None):
    return Action(name=name, tier=Tier.OPERATE, risk=Risk.HIGH, job=False, summary=summary,
                  params=params, result=result, param_check=param_check, resolve=resolver(name),
                  handler=lambda p, ctx: execute(name, p, ctx), kinds=PLUGIN)


ACTIONS = (
    Action(name="settings.get", tier=Tier.OBSERVE, risk=Risk.LOW, job=False, kinds=PLUGIN,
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
    Action(name="settings.test_alerts", tier=Tier.OPERATE, risk=Risk.LOW, job=False, kinds=PLUGIN,
           summary="Send a test alert with the saved Pushover keys, using the login session.",
           params=NOTHING, result=obj({"sent": BOOLEAN}),
           handler=lambda p, ctx: send_test_alert(ctx.paths)),
)
