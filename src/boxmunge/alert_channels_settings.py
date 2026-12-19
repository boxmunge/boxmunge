# SPDX-License-Identifier: Apache-2.0
"""Set or clear one entry of boxmunge.yml's `alerts.channels` list.

`apply` sends a test alert through the new channel first and writes the
list only when it was delivered; an undelivered test writes nothing. A
channel of the same name is replaced in place, any other is added at the
end. `clear` removes one entry (and the `alerts` block with the last one).
The Pushover channel keeps its own `pushover:` block and alerts_settings.
Neither logs nor says a value: the log records the name and type only.
The channel's last-attempt record (alert_channels.status, under state/) is
not touched here: the setup helper's sandbox cannot write state/, so the
apid worker updates it once the helper reports success
(api/settings_operations).
"""
from __future__ import annotations

import stat
from datetime import datetime, timezone
from typing import Any, Callable

import yaml

from boxmunge.alert_channels import (
    FIELDS, PUSHOVER, Channel, channels, check_entry, entry_label, list_problems,
)
from boxmunge.alert_channels.http import within
from boxmunge.config import ConfigError, check_text, load_config
from boxmunge.log import log_operation
from boxmunge.offsite_config_edit import EditError, with_alert_channels
from boxmunge.paths import BoxPaths
from boxmunge.settings_files import Refused, held, stat_and_text, write
from boxmunge.setup_lane import PROBE_BUDGET

COMPONENT = "alerts"
TEST_TITLE = "alerts set up"
TEST_MESSAGE = "boxmunge sends this box's alerts here from now on."
# The whole test send, DNS to answer, in seconds: under the setup lane's
# probe budget, which itself leaves the write time before the worker's wait ends.
TEST_SEND_BUDGET = PROBE_BUDGET - 2

# send_one(channel, alert) -> Outcome (alert_channels.send).
Send = Callable[[Channel, Any], Any]


def entry_from(params: dict[str, Any]) -> dict[str, Any]:
    """The list entry the parameters describe: name, type, then the fields
    given, in FIELDS order."""
    return {"name": params["name"], "type": params["type"],
            **{f: params[f] for f in FIELDS if f in params}}


def problem(params: dict[str, Any]) -> str | None:
    """Why the parameters are not a usable channel, or None. No value in it."""
    wrong = check_entry(entry_from(params))
    return "; ".join(f"{f or 'the entry'} {m}" for f, m in wrong) or None


def _problems_text(problems: list[tuple[str, str]]) -> str:
    return "; ".join(f"{setting}: {message}" for setting, message in problems)


def _entries(paths: BoxPaths, text: str) -> list[Any]:
    """The list as the file has it now; refuses when the file already has a
    problem (nothing is changed on top of one)."""
    try:
        check_text(text, paths.config_file)
    except ConfigError as e:
        raise Refused(f"{paths.config_file} already has a problem, so nothing was changed. "
                      f"Fix it first, then try again: {e}") from e
    doc = yaml.safe_load(text) or {}
    wrong = list_problems(doc)
    if wrong:
        raise Refused(f"{paths.config_file} already has a problem, so nothing was changed. "
                      f"Fix it first, then try again: {_problems_text(wrong)}")
    return list(((doc.get("alerts") or {}).get("channels")) or [])


def _new_text(paths: BoxPaths, text: str, entries: list[Any]) -> str:
    try:
        new = with_alert_channels(text, entries or None)
    except EditError as e:
        raise Refused(f"{paths.config_file} cannot be edited safely: {e}. Edit its "
                      f"alerts.channels list there by hand") from e
    try:
        check_text(new, paths.config_file)
    except ConfigError as e:
        raise Refused(f"{paths.config_file} would not be valid with this change, so nothing "
                      f"was changed: {e}") from e
    wrong = list_problems(yaml.safe_load(new) or {})
    if wrong:
        raise Refused(f"{paths.config_file} would not be valid with this change, so nothing "
                      f"was changed: {_problems_text(wrong)}")
    return new


def _index(entries: list[Any], name: str) -> int | None:
    return next((i for i, e in enumerate(entries) if entry_label(i, e) == name), None)


def _send_one(channel: Channel, alert: Any) -> Any:
    from boxmunge.alert_channels.send import send_one
    return send_one(channel, alert)


def _test_alert(box: str) -> Any:
    from boxmunge.alert_channels.send import Alert
    return Alert(box=box, title=TEST_TITLE, message=TEST_MESSAGE, priority=0,
                 component=COMPONENT, time=datetime.now(timezone.utc))


def apply(paths: BoxPaths, params: dict[str, Any], *, expect_version: str | None = None,
          wait: bool = True, send: Send | None = None) -> bool:
    """Test-send through the new channel, then write it. Returns whether a
    channel of that name was replaced. Raises Refused."""
    send = send or _send_one
    wrong = problem(params)
    if wrong:
        raise Refused(f"the alert channel is not usable: {wrong}")
    entry = entry_from(params)
    name, kind = entry["name"], entry["type"]
    usable, _broken = channels({"alerts": {"channels": [entry]}})
    channel = usable[0]   # check_entry passed, so it is usable
    with held(paths, expect_version, wait=wait):
        st, text = stat_and_text(paths.config_file)
        entries = _entries(paths, text)
        index = _index(entries, name)
        if index is None:
            entries.append(entry)
        else:
            entries[index] = entry
        new = _new_text(paths, text, entries)
        hostname = str(load_config(paths)["hostname"])
        # Inside the lane's budget: the worker stops waiting at CALL_TIMEOUT,
        # and nothing may be written after it gave up.
        with within(TEST_SEND_BUDGET):
            outcome = send(channel, _test_alert(hostname))
        if not outcome.delivered:
            raise Refused(f"the {kind} channel {name} did not deliver a test alert "
                          f"({outcome.reason or 'no reason given'}). Nothing was changed")
        write(paths.config_file, st, new, stat.S_IMODE(st.st_mode))
    log_operation(COMPONENT, f"alert channel {name} ({kind}) set; a test alert was delivered",
                  paths, detail={"name": name, "type": kind, "replaced": index is not None})
    return index is not None


def clear(paths: BoxPaths, name: str, *, expect_version: str | None = None,
          wait: bool = True) -> str:
    """Remove the channel named `name`. Returns its type. Raises Refused
    when no channel of the list has that name."""
    if name == PUSHOVER:
        raise Refused("the pushover channel is the `pushover:` block; turn it off with the "
                      "Pushover settings instead")
    with held(paths, expect_version, wait=wait):
        st, text = stat_and_text(paths.config_file)
        entries = _entries(paths, text)
        index = _index(entries, name)
        if index is None:
            raise Refused(f"no alert channel is named {name}; nothing was changed")
        kind = str(entries.pop(index)["type"])
        new = _new_text(paths, text, entries)
        write(paths.config_file, st, new, stat.S_IMODE(st.st_mode))
    log_operation(COMPONENT, f"alert channel {name} ({kind}) removed", paths,
                  detail={"name": name, "type": kind, "remaining": len(entries)})
    return kind
