# SPDX-License-Identifier: Apache-2.0
"""Operator-owned UI configuration and keys. No network operations here."""
import os
import re
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.fileutil import atomic_write_bytes, exclusive_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.state import StateError

HOST = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])")


def configured(paths):
    """Setup records UI configuration here; installer-shipped sources do not.

    Even an unreadable or linked record counts: broken configuration must
    not make an existing UI look absent.
    """
    return os.path.lexists(paths.config / "ui.json")


def validate_host(host):
    if not isinstance(host, str) or not HOST.fullmatch(host):
        raise ValueError("Use a lowercase public hostname, such as auth.example.com, without a port or path.")
    return host


def read(paths, *, owner=0):
    try:
        fd = open_regular_nofollow(paths.config / "ui.json", os.O_RDONLY)
        with os.fdopen(fd, "r") as stream:
            st = os.fstat(stream.fileno())
            if st.st_uid != owner or st.st_mode & 0o022:
                raise ValueError("UI configuration must be root-owned and not writable by group or others")
            doc = parse(stream.read(4097))
        if set(doc) != {"version", "auth_host"} or type(doc["version"]) is not int or doc["version"] != 1:
            raise ValueError("invalid UI configuration")
        validate_host(doc["auth_host"])
        return doc
    except (OSError, ValueError, TypeError) as exc:
        raise StateError(f"Cannot read UI configuration: {str(exc).rstrip('.')}. Run sudo boxmunge-server ui setup --auth-host auth.example.com.") from exc


def check_setup_caller(paths, host):
    """Refuse an unready box or caller before any lock is taken."""
    validate_host(host)
    if os.geteuid() != 0:
        raise StateError("UI setup needs the supervisor account. Run sudo boxmunge-server ui setup --auth-host " + host)
    from boxmunge.plugin_store import require_stable_platform
    require_stable_platform(paths)


def require_unserved(paths, host):
    """Refuse an auth host a project serves (exactly or by a wildcard) or a
    plugin's UI host holds, or when project domains cannot all be read."""
    from boxmunge.domain_index import collect, lookup, normalise, unreadable_projects
    from boxmunge.plugin_store import installed
    index = collect(paths)
    unreadable = unreadable_projects(index)
    if unreadable:
        raise StateError(f"The domain list of {', '.join(unreadable)} cannot be read, so the auth host "
                         f"cannot be checked against project hosts. Run domains over SSH and fix it, then retry. "
                         f"No change was made.")
    served = lookup(index, host)
    if served:
        raise StateError(f"{host} is served by project {served[0].domain.project} ({served[0].domain.name}). "
                         f"Choose an auth host no project serves. No change was made.")
    for name, grant in installed(paths).items():
        if normalise(grant.host) == normalise(host):
            raise StateError(f"{host} is plugin {name}'s UI host. Choose a separate auth host. No change was made.")


def setup(paths, host):
    check_setup_caller(paths, host)
    with exclusive_lock(paths.config / "ui-setup.lock"):
        if configured(paths):
            raise StateError("UI is already configured. Use ui auth-host set to change its passkey host.")
        require_unserved(paths, host)
        private = Ed25519PrivateKey.generate()
        material = {"ui-admission.key": private.private_bytes(serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw, serialization.NoEncryption()),
            "ui-admission.pub": private.public_key().public_bytes(serialization.Encoding.Raw,
                serialization.PublicFormat.Raw), "ui-proof.key": secrets.token_bytes(32)}
        # An interrupted setup never overwrites an identity; inspect partial
        # keys over SSH before restarting the setup.
        if any(os.path.lexists(paths.config / name) for name in material):
            raise StateError("Partial UI key setup exists. Inspect config/ui-* over SSH before retrying; no key was replaced.")
        audit = AuditLog(paths.audit_log, create=False)
        metadata = {"auth_host": host}
        audit.append(audit_record("operator:supervisor", "ui.setup", "accepted", params=metadata))
        try:
            for name, data in material.items():
                atomic_write_bytes(paths.config / name, data, mode=0o644 if name.endswith(".pub") else 0o600,
                                   owner=(0, 0), refuse_link=True)
            atomic_write_bytes(paths.config / "ui.json", (canonical({"version": 1, "auth_host": host}) + "\n").encode(),
                               mode=0o644, owner=(0, 0), refuse_link=True)
        except BaseException:
            outcome(audit, paths, "operator:supervisor", "ui.setup", "failed", metadata)
            raise
        outcome(audit, paths, "operator:supervisor", "ui.setup", "succeeded", metadata)


def set_auth_host(paths, host):
    from boxmunge.api.passkeys import PasskeyStore
    from boxmunge.api.principal import Principal
    validate_host(host)
    if os.geteuid() != 0:
        raise StateError("Changing the auth host needs sudo boxmunge-server ui auth-host set.")
    with exclusive_lock(paths.config / "ui-setup.lock"):
        previous = read(paths)
        if previous["auth_host"] == host:
            raise StateError("This auth host is already configured. No change was made.")
        require_unserved(paths, host)
        if PasskeyStore(paths).listing(Principal.operator("supervisor")):
            raise StateError("Changing the host requires re-enrollment. Remove every key with ui passkeys remove, then retry and run ui enroll.")
        audit = AuditLog(paths.audit_log, create=False)
        metadata = {"auth_host": host}
        audit.append(audit_record("operator:supervisor", "ui.auth_host", "accepted", params=metadata))
        try:
            atomic_write_bytes(paths.config / "ui.json", (canonical({"version": 1, "auth_host": host}) + "\n").encode(),
                               mode=0o644, owner=(0, 0), refuse_link=True)
        except BaseException:
            outcome(audit, paths, "operator:supervisor", "ui.auth_host", "failed", metadata)
            raise
        outcome(audit, paths, "operator:supervisor", "ui.auth_host", "succeeded", metadata)
