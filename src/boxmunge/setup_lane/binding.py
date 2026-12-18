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

from boxmunge.api import root_state
from boxmunge.api.admission import canonical
from boxmunge.paths import BoxPaths

SECRET_FIELDS = frozenset({"key_id", "key", "user_key", "app_token"})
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


def bound(paths: BoxPaths, params: dict[str, Any], *, create: bool = False) -> dict[str, Any]:
    """params with each secret replaced by {"hmac": ...}."""
    key = _key(paths, create=create) if SECRET_FIELDS & set(params) else b""
    return {name: ({"hmac": hmac.new(key, value.encode(), hashlib.sha256).hexdigest()}
                   if name in SECRET_FIELDS else value)
            for name, value in params.items()}


def digest(operation: str, bound_params: dict[str, Any]) -> str:
    return hashlib.sha256(canonical({"operation": operation,
                                     "params": bound_params}).encode()).hexdigest()
