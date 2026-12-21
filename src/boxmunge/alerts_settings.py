# SPDX-License-Identifier: Apache-2.0
"""Set or clear the Pushover keys alerts are sent with.

`apply` sends a test notification with the new keys first and writes
boxmunge.yml's `pushover:` block only when Pushover accepted it; a refused
or unreachable send writes nothing. `clear` empties the block (alerts off,
as the shipped file has it; health's `alerts` check then warns). Neither
logs nor says a key: the log records only that the keys changed.
"""
from __future__ import annotations

import re
import stat
from typing import Callable

from boxmunge.config import ConfigError, check_text, load_config
from boxmunge.log import log_operation
from boxmunge.notify import pushover_credentials
from boxmunge.offsite_config_edit import EditError, with_pushover
from boxmunge.paths import BoxPaths
from boxmunge.pushover import send_notification
from boxmunge.settings_files import Refused, held, stat_and_text, write

COMPONENT = "alerts"
# Pushover user keys and application tokens: 30 letters and digits.
KEY_PATTERN = "[A-Za-z0-9]{30}"
_KEY = re.compile(KEY_PATTERN)

Send = Callable[[str, str, str, str], bool]


def check_key(value: str, what: str) -> str:
    if not _KEY.fullmatch(value):
        raise Refused(f"the Pushover {what} must be 30 letters and digits (check it was copied "
                      f"whole; it is not shown here)")
    return value


def _new_text(paths: BoxPaths, yml_text: str, user_key: str, app_token: str) -> str:
    try:
        new = with_pushover(yml_text, user_key, app_token)
        check_text(yml_text, paths.config_file)
    except EditError as e:
        raise Refused(f"{paths.config_file} cannot be edited safely: {e}. Set pushover.user_key "
                      f"and pushover.app_token there by hand") from e
    except ConfigError as e:
        raise Refused(f"{paths.config_file} already has a problem, so nothing was changed. "
                      f"Fix it first, then try again: {e}") from e
    try:
        check_text(new, paths.config_file)
    except ConfigError as e:
        raise Refused(f"{paths.config_file} would not be valid with this change, so nothing "
                      f"was changed: {e}") from e
    return new


def _was_set(paths: BoxPaths) -> bool:
    user_key, app_token = pushover_credentials(load_config(paths))
    return bool(user_key and app_token)


def apply(paths: BoxPaths, user_key: str, app_token: str, *, expect_version: str | None = None,
          wait: bool = True, send: Send | None = None) -> bool:
    """Test-send with the new keys, then write them. Returns whether keys
    were set before. Raises Refused."""
    send = send or send_notification
    check_key(user_key, "user key")
    check_key(app_token, "application token")
    with held(paths, expect_version, wait=wait):
        st, text = stat_and_text(paths.config_file)
        new = _new_text(paths, text, user_key, app_token)
        replaced = _was_set(paths)
        hostname = str(load_config(paths)["hostname"])
        if not send(user_key, app_token, f"[{hostname}] alerts set up",
                    "boxmunge sends this box's alerts here from now on."):
            raise Refused("Pushover did not accept a test notification with these keys (they "
                          "were refused, or Pushover could not be reached from this box). "
                          "Nothing was changed")
        write(paths.config_file, st, new, stat.S_IMODE(st.st_mode))
    log_operation(COMPONENT, "Pushover keys set; a test notification was accepted", paths,
                  detail={"replaced": replaced})
    return replaced


def clear(paths: BoxPaths, *, expect_version: str | None = None, wait: bool = True) -> bool:
    """Empty the Pushover keys. Returns whether keys were set before."""
    with held(paths, expect_version, wait=wait):
        st, text = stat_and_text(paths.config_file)
        new = _new_text(paths, text, "", "")
        was_set = _was_set(paths)
        write(paths.config_file, st, new, stat.S_IMODE(st.st_mode))
    log_operation(COMPONENT, "Pushover keys cleared; alerts are off", paths,
                  detail={"was_set": was_set})
    return was_set
