# SPDX-License-Identifier: Apache-2.0
"""What ties a setup-lane request to the passkey approval it came from.

An approval is granted for `bound(params)`: the parameters with every
secret replaced by an HMAC under a box-local key (config/ui-state, root
0600), so the ceremony store, the approval page and the nightly digest
never hold a secret or a guessable hash of one. Its plan carries
`digest(operation, bound)` and the settings version (settings_files) at
approval time. The helper recomputes the digest from the parameters it
receives, and the version under the settings lock.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from boxmunge.alert_channels import URL_FIELDS
from boxmunge.alert_channels.urls import host_label
from boxmunge.api import root_state
from boxmunge.api.admission import canonical
from boxmunge.offsite_remote import mask
from boxmunge.paths import BoxPaths
from boxmunge.setup_lane.operations import OPERATIONS

# Every parameter an operation's schema marks secret.
SECRET_FIELDS = frozenset(name for op in OPERATIONS.values()
                          for name, schema in op.params["properties"].items()
                          if schema.get("secret") is True)
# Identifiers the owner recognises by their last four characters (mask()):
# bound into the approval so its text can show them. Other secrets show as "new".
# A URL secret shows as scheme://host and its last four, so the approval names
# where alerts go.
SHOWN_FIELDS = frozenset({"key_id", "user_key", "topic", "bot_token", "webhook_url"})
KEY_FILE = "settings-binding.key"
LOCK_FILE = "settings-binding.lock"


class BindingError(ValueError):
    """No binding key: nothing was ever approved on this box."""


def _key(paths: BoxPaths, *, create: bool) -> bytes:
    file = root_state.path(paths, KEY_FILE)
    text = root_state.read(file, limit=128)
    if text is None and create:
        with root_state.lock(root_state.path(paths, LOCK_FILE)):
            text = root_state.read(file, limit=128)
            if text is None:
                text = secrets.token_hex(32)
                root_state.write(file, text)
    if text is None:
        raise BindingError("this box has no settings binding key, so no settings change was "
                           "approved here. Request the change again from the dashboard")
    return bytes.fromhex(text.strip())


def shown(name: str, value: str) -> str:
    """How the approval shows a SHOWN_FIELDS secret: never more than its last four."""
    return f"{host_label(value)} {mask(value)}" if name in URL_FIELDS else mask(value)


def bound(paths: BoxPaths, params: dict[str, Any], *, create: bool = False) -> dict[str, Any]:
    """params with each secret replaced by {"hmac": ...}, plus
    {"shown": shown(name, value)} for SHOWN_FIELDS."""
    key = _key(paths, create=create) if SECRET_FIELDS & set(params) else b""

    def sealed(name: str, value: str) -> dict[str, str]:
        out = {"hmac": hmac.new(key, value.encode(), hashlib.sha256).hexdigest()}
        return {**out, "shown": shown(name, value)} if name in SHOWN_FIELDS else out
    return {name: sealed(name, value) if name in SECRET_FIELDS else value
            for name, value in params.items()}


def digest(operation: str, bound_params: dict[str, Any]) -> str:
    return hashlib.sha256(canonical({"operation": operation,
                                     "params": bound_params}).encode()).hexdigest()


def strike(text: str, params: dict[str, Any]) -> str:
    """text with every secret value in params struck out, the longest first,
    so a secret inside another leaves no tail of the longer one."""
    values = [params[name] for name in SECRET_FIELDS & set(params)]
    for value in sorted((v for v in values if isinstance(v, str) and v), key=len, reverse=True):
        text = text.replace(value, "****")
    return text
