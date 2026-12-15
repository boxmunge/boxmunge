# SPDX-License-Identifier: Apache-2.0
"""Apid-only per-project keys and read-only app verification files."""
import hashlib
import os
import uuid
import time
import re
from pathlib import Path
from contextlib import nullcontext

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.ui_keys import key_bytes
from boxmunge.app_envelope import encode
from boxmunge.app_keys_fs import KeyFiles
from boxmunge.fileutil import durable_unlink, project_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.paths import validate_project_name, validate_storage_project_name
from boxmunge.state import StateError
from boxmunge.userns.offset import RemapError, required_offset


class AppKeys:
    def __init__(self, paths, *, owner=0, runtime=Path("/run/boxmunge/apps")):
        self.paths, self.owner, self.runtime = paths, owner, runtime
        self._files = None

    def public_dir(self, project):
        validate_storage_project_name(project)
        return self.paths.state / "app-public-keys" / project

    def private_path(self, project):
        validate_storage_project_name(project)
        return self.paths.config / "app-keys" / (project + ".key")

    def socket_dir(self, project):
        validate_storage_project_name(project)
        return self.runtime / project

    def _read(self, path):
        try:
            fd = self._files.open_file(path) if self._files else open_regular_nofollow(path, os.O_RDONLY)
            with os.fdopen(fd, "r") as stream:
                st = os.fstat(stream.fileno())
                if st.st_uid != self.owner or st.st_mode & 0o022 or st.st_size > 16384:
                    raise ValueError("wrong owner, permissions or size")
                value = parse(stream.read(16385))
            if not isinstance(value, dict):
                raise ValueError("expected an object")
            return value
        except (OSError, ValueError, TypeError) as exc:
            raise StateError(f"App key metadata cannot be read: {exc}. Run ui app-keys provision PROJECT over SSH; do not edit key files.") from exc

    def public(self, project):
        doc = self._read(self.public_dir(project) / "keys.json")
        try:
            if (set(doc) != {"version", "project", "keys"} or type(doc["version"]) is not int
                    or doc["version"] != 1 or str(uuid.UUID(doc["project"])) != doc["project"]
                    or not isinstance(doc["keys"], list) or not 1 <= len(doc["keys"]) <= 8):
                raise ValueError("invalid public key document")
            from boxmunge.api.webauthn import decode
            seen = set()
            for key in doc["keys"]:
                raw = decode(key["public"], maximum=32)
                if (set(key) != {"id", "public"} or len(raw) != 32
                        or hashlib.sha256(raw).hexdigest() != key["id"] or key["id"] in seen):
                    raise ValueError("key id does not match distinct public bytes")
                seen.add(key["id"])
            return doc
        except (ValueError, TypeError, KeyError) as exc:
            raise StateError("App public key file is invalid. Inspect it over SSH and run ui app-keys rotate PROJECT.") from exc

    def published(self, project):
        """The published binding, from world-readable files only.

        Deploy runs unprivileged and needs only the socket identity, so it
        must never touch the root-only private key. Provision writes
        binding.json last, so its key_id is the signer's once provision
        completes and is always one of the published keys.
        """
        public = self.public(project)
        doc = self._read(self.public_dir(project) / "binding.json")
        if (set(doc) != {"version", "project", "key_id", "uid", "gid"} or type(doc["version"]) is not int
                or doc["version"] != 1 or doc["project"] != public["project"]
                or not isinstance(doc["key_id"], str) or not re.fullmatch(r"[0-9a-f]{64}", doc["key_id"])
                or doc["key_id"] not in {entry["id"] for entry in public["keys"]}
                or type(doc["uid"]) is not int or not 1 <= doc["uid"] < 65536
                or type(doc["gid"]) is not int or not 0 <= doc["gid"] < 65536):
            raise StateError("App key and socket identity files disagree. Run ui app-keys provision PROJECT with its numeric service UID/GID over SSH.")
        return doc

    def binding(self, project):
        # Signing callers pin the id the private key actually signs with,
        # which differs from binding.json only mid-provision.
        doc = self.published(project)
        key = self.signer(project)
        active = hashlib.sha256(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
        return {**doc, "key_id": active}

    def signer(self, project):
        # Read the signer before the published set. Provision fsyncs the new
        # public file before replacing this private key, including across processes.
        raw = (self._files.private_bytes(self.private_path(project)) if self._files else
               key_bytes(self.private_path(project), private=True, owner=self.owner))
        key = Ed25519PrivateKey.from_private_bytes(raw)
        actual = hashlib.sha256(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
        if actual not in {entry["id"] for entry in self.public(project)["keys"]}:
            raise StateError("App key rotation is incomplete. Run ui app-keys rotate PROJECT over SSH before retrying; no request was sent.")
        return key

    def _validate_provision(self, project, uid, gid, offset):
        validate_project_name(project, paths=self.paths)
        if (os.geteuid() != self.owner or type(uid) is not int or not 1 <= uid < 65536
                or type(gid) is not int or not 0 <= gid < 65536):
            raise ValueError("App keys need the supervisor account, a non-root numeric UID, and a numeric GID below 65536.")
        current_offset = required_offset(self.paths)
        if type(offset) is not int or offset != current_offset:
            raise RemapError("App key offset does not match this box's user-namespace remapping. "
                             "Run ui app-keys provision PROJECT again over SSH.")
        from boxmunge.plugin_store import require_stable_platform
        require_stable_platform(self.paths)

    def provision(self, project, uid, gid, offset, *, rotate=False):
        self._validate_provision(project, uid, gid, offset)
        with project_lock(project, self.paths):
            return self.provision_unlocked(project, uid, gid, offset, rotate=rotate)

    def provision_unlocked(self, project, uid, gid, offset, *, rotate=False, actor="operator:supervisor", params=None):
        self._validate_provision(project, uid, gid, offset)
        audit = AuditLog(self.paths.audit_log, create=False)
        params = params or {"project": project, "uid": uid, "gid": gid, "rotate": rotate}
        with (nullcontext(self._files) if self._files else KeyFiles(self, project)) as files:
            previous_files, self._files = self._files, files
            try:
                audit.append(audit_record(actor, "ui.app_keys", "accepted", params=params))
                try:
                    self._files.prepare()
                    exists = self._files.exists(self.private_path(project))
                    public_exists = self._files.exists(self.public_dir(project) / "keys.json")
                    binding_exists = self._files.exists(self.public_dir(project) / "binding.json")
                    active_id = None
                    if exists and public_exists:
                        identity = self.public(project)["project"]
                        current = self.signer(project)
                        active_id = hashlib.sha256(current.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
                        key = Ed25519PrivateKey.generate() if rotate else current
                    elif not exists and not public_exists and not binding_exists:
                        identity, key = str(uuid.uuid4()), Ed25519PrivateKey.generate()
                    elif rotate and (public_exists or binding_exists):
                        identity = (self.public(project) if public_exists else
                                    self._read(self.public_dir(project) / "binding.json"))["project"]
                        if str(uuid.UUID(identity)) != identity:
                            raise StateError("App project identity is invalid. Restore its metadata from a trusted backup.")
                        key = Ed25519PrivateKey.generate()
                    else:
                        raise StateError("Partial app key setup exists. Inspect it and explicitly run ui app-keys rotate PROJECT; restore missing identity metadata from backup first.")
                    raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
                    public_bytes = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                    key_id = hashlib.sha256(public_bytes).hexdigest()
                    entry = {"id": key_id, "public": encode(public_bytes)}
                    document = {"version": 1, "project": identity, "keys": [entry]}
                    retained_path = self.private_path(project).with_suffix(".retained.json")
                    if public_exists:
                        previous = self.public(project)["keys"]
                        retained = self._read(retained_path) if self._files.exists(retained_path) else {}
                        now = int(time.time())
                        if any(not re.fullmatch(r"[0-9a-f]{64}", k) or type(v) is not int or v < 0
                               for k, v in retained.items()):
                            raise StateError("App rotation retention record is invalid. Inspect it over SSH before rotating.")
                        for old in previous:
                            if old["id"] != key_id and (rotate or old["id"] not in retained):
                                if old["id"] == active_id or active_id is None:
                                    retained[old["id"]] = now + 65
                                else:
                                    retained.setdefault(old["id"], now + 65)
                        retained = {k: v for k, v in retained.items() if v >= now and k != key_id}
                        document["keys"] += [old for old in previous if old["id"] in retained]
                        if len(document["keys"]) > 8:
                            raise StateError("Eight app keys are still within their overlap window. Wait 65 seconds before rotating again.")
                    binding = {"version": 1, "project": identity, "key_id": key_id, "uid": uid, "gid": gid}
                    self._files.write(self.public_dir(project) / "keys.json", (canonical(document) + "\n").encode(),
                                       mode=0o644, owner=(self.owner, os.getgid()), refuse_link=True)
                    self._files.write(self.private_path(project), raw, mode=0o600, owner=(self.owner, os.getgid()), refuse_link=True)
                    if public_exists:
                        # The overlap starts after the last old signature could be
                        # issued, rather than before potentially slow publication.
                        if rotate and active_id is not None:
                            retained[active_id] = int(time.time()) + 65
                        self._files.write(retained_path, (canonical(retained) + "\n").encode(),
                                           mode=0o600, owner=(self.owner, os.getgid()), refuse_link=True)
                    self._files.write(self.public_dir(project) / "binding.json", (canonical(binding) + "\n").encode(),
                                       mode=0o644, owner=(self.owner, os.getgid()), refuse_link=True)
                    self._runtime(project, offset + uid, offset + gid)
                except BaseException:
                    outcome(audit, self.paths, actor, "ui.app_keys", "failed", params)
                    raise
                outcome(audit, self.paths, actor, "ui.app_keys", "succeeded", params)
                return document
            finally:
                self._files = previous_files

    def remove(self, project):
        validate_storage_project_name(project)
        if os.geteuid() != self.owner:
            raise PermissionError("App key removal needs the supervisor account.")
        with project_lock(project, self.paths):
            return self.remove_unlocked(project)

    def remove_unlocked(self, project):
        validate_storage_project_name(project)
        if os.geteuid() != self.owner:
            raise PermissionError("App key removal needs the supervisor account.")
        from boxmunge.fs_tree import rmtree_nofollow
        audit = AuditLog(self.paths.audit_log, create=False)
        params = {"project": project}
        audit.append(audit_record("operator:supervisor", "ui.app_keys_remove", "accepted", params=params))
        try:
            try:
                durable_unlink(self.private_path(project))
            except FileNotFoundError:
                pass
            try:
                durable_unlink(self.private_path(project).with_suffix(".retained.json"))
            except FileNotFoundError:
                pass
            for directory in (self.public_dir(project), self.socket_dir(project)):
                if os.path.lexists(directory):
                    rmtree_nofollow(directory)
        except BaseException:
            outcome(audit, self.paths, "operator:supervisor", "ui.app_keys_remove", "failed", params)
            raise
        outcome(audit, self.paths, "operator:supervisor", "ui.app_keys_remove", "succeeded", params)


    def _runtime(self, project, uid, gid):
        if self._files:
            self._files.runtime(uid, gid)
            return
        with KeyFiles(self, project) as files:
            files.prepare()
            files.runtime(uid, gid)
