# SPDX-License-Identifier: Apache-2.0
"""Load platform-provisioned keys; missing keys never trigger a new identity."""
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from boxmunge.api.authorization import verify_worker
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.sessions import Sessions
from boxmunge.api.root_state import lock as exclusive_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.state import StateError


def key_bytes(path, *, private=False, owner=0):
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if st.st_uid != owner or st.st_mode & (0o077 if private else 0o022):
                raise ValueError("wrong key owner or permissions")
            key = stream.read(33)
        if len(key) != 32:
            raise ValueError("key must contain 32 raw bytes")
        return key
    except (OSError, ValueError) as exc:
        raise StateError(f"Cannot read UI key {path}: {exc}. Run ui setup as the supervisor over SSH.") from exc


def credential_active(paths, credential):
    keys = PasskeyStore(paths)
    with exclusive_lock(keys.lock):
        return any(k["credential_id"] == credential for k in keys._read())


def worker_verifier(paths, record, plan, action):
    from boxmunge.api import root_state
    if os.geteuid() != root_state.OWNER:
        from boxmunge.api.local_rpc import Client
        from boxmunge.api.principal import Principal, Tier
        try:
            result = Client().call("verify", {"id": record["id"]})
        except Exception as exc:
            raise StateError("The host could not verify this job. Inspect boxmunge-apid-worker over SSH; nothing was run.") from exc
        return Principal.plugin(result["principal"].removeprefix("plugin:"), Tier(result["tier"])), result["execution"], result["evidence"]
    public = Ed25519PublicKey.from_public_bytes(key_bytes(paths.config / "ui-admission.pub"))
    # Worker reads live session state; it never needs the gate's proof secret.
    sessions = Sessions(paths, bytes(32), credential_active=lambda key: credential_active(paths, key))
    return verify_worker(paths, record, plan, action, grants=PluginGrants(paths),
                         public_key=public, sessions=sessions)


def private_key(paths):
    return Ed25519PrivateKey.from_private_bytes(key_bytes(paths.config / "ui-admission.key", private=True))
