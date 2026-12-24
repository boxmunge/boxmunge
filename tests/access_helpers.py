# SPDX-License-Identifier: Apache-2.0
"""A whole access file and its tombstones, for the access tests."""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone

import yaml

from boxmunge.access.ids import parse_public_key
from boxmunge.access.schema import parse_access
from boxmunge.access.tombstones import GENESIS, next_tombstone, read_ledger
from boxmunge.access.view import AccessView
from boxmunge.commands.release_seam import PROJECT_SESSION

NOW = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
T = "2026-01-31T09:00:00Z"


def make_id(prefix, n):
    return f"{prefix}_01jf{n:022d}"


OWNER, AGENT, PLUGIN, WORKLOAD = (make_id("pr", n) for n in range(1, 5))
SHOP, BLOG = make_id("pj", 1), make_id("pj", 2)
OWNER_KEY, AGENT_KEY = make_id("cr", 1), make_id("cr", 2)
AGENT_GRANT, PLUGIN_GRANT, BOX_GRANT = (make_id("gr", n) for n in range(1, 4))
PAIRING = make_id("pa", 1)


def make_key(n):
    parts = (b"ssh-ed25519", bytes([n]) * 32)
    return parse_public_key("ssh-ed25519", base64.b64encode(
        b"".join(len(part).to_bytes(4, "big") + part for part in parts)).decode())


def credential_row(principal, n, **fields):
    key = make_key(n)
    return {"principal": principal, "kind": key.kind, "fingerprint": key.fingerprint, "public_key": key.line,
            "label": "laptop", "added_at": T, "expires_at": None, "origin": "test", "reinstates": None} | fields


def make_document():
    return {
        "version": 2, "owner": OWNER,
        "projects": {"shop": {"id": SHOP, "enrolled_at": T, "origin": "upgrade 0.14.1"},
                     "blog": {"id": BLOG, "enrolled_at": T, "origin": "project-add"}},
        "principals": {
            OWNER: {"type": "owner", "label": "owner", "created_at": T},
            AGENT: {"type": "project-agent", "label": "ci agent", "created_at": T, "issued_by": OWNER,
                    "receipt": make_id("ap", 1)},
            PLUGIN: {"type": "plugin", "label": "starter", "plugin": "starter", "install_nonce": None},
            WORKLOAD: {"type": "project-workload", "label": "shop app", "created_at": T, "project": SHOP}},
        "credentials": {OWNER_KEY: credential_row(OWNER, 1), AGENT_KEY: credential_row(AGENT, 2)},
        "grants": [
            {"id": AGENT_GRANT, "principal": AGENT, "project": SHOP, "preset": "maintain", "granted_at": T,
             "granted_by": OWNER, "receipt": None, "expires_at": None},
            {"id": PLUGIN_GRANT, "principal": PLUGIN, "project": SHOP, "tier": None, "reads": ["logs"],
             "origin": "owner", "approvals": "confirm"},
            {"id": BOX_GRANT, "principal": PLUGIN, "project": "*", "tier": "manage", "reads": [],
             "origin": "owner", "approvals": "confirm"}],
        "flags": {PLUGIN: {"security_view": True}},
        "pairings": [{"id": PAIRING, "consumer": {"project": SHOP, "principal": WORKLOAD},
                      "provider": {"project": BLOG}, "data": ["orders_summary"], "events": False,
                      "approved_by": OWNER, "receipt": make_id("ap", 2), "created_at": T, "expires_at": None}],
        "tombstones": {"file": "access-tombstones", "head": GENESIS}}


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def document_bytes(document):
    text = yaml.dump(document, Dumper=_NoAliases, sort_keys=False)
    return text.encode()


def parse_document(document):
    return parse_access(document_bytes(document))


def changed(path, value):
    document = make_document()
    *parents, last = path
    target = document
    for step in parents:
        target = target[step]
    if value is DELETE:
        del target[last]
    else:
        target[last] = value
    return document


DELETE = object()


def later_chain(*records):
    """A tombstone file as a later release might write it: each record is added to a grant's."""
    data, prev = b"", GENESIS
    for seq, fields in enumerate(records, 1):
        record = {"seq": seq, "kind": "grant", "id": make_id("gr", 90 + seq), "revoked_at": T, "by": OWNER,
                  "reason": "ended", "prev": prev} | fields
        body = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        prev = "sha256:" + hashlib.sha256(body).hexdigest()
        data += json.dumps(record | {"hash": prev}, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    return data, prev


def key_fields(n):
    """The two values a credential's tombstone keeps."""
    return {"fingerprint": make_key(n).fingerprint, "public_key": make_key(n).line}


def next_entry(ledger, kind="credential", id=AGENT_KEY, key=2, by=OWNER, reason="lost laptop"):
    return next_tombstone(ledger, kind=kind, id=id, by=by, reason=reason, revoked_at=NOW,
                          **key_fields(key) if kind == "credential" else {})


def make_chain(*revocations):
    """(file bytes, the entries) for revocations given as _revoke arguments."""
    data = b""
    for revocation in revocations:
        data += next_entry(read_ledger(data or None, GENESIS), **revocation).line
    return data, read_ledger(data or None, GENESIS).entries


def make_view(data, head, document=None, **options):
    document = document or make_document()
    document["tombstones"]["head"] = head
    return AccessView(parse_document(document), read_ledger(data, head, **options))


def put_access(paths, document=None, *revocations):
    """Write the access file and its tombstones as the box holds them."""
    from boxmunge.access import store
    document = document or make_document()
    data, entries = make_chain(*revocations)
    if entries:
        document["tombstones"]["head"] = entries[-1].hash
        store.ensure_state_directory(paths)
        paths.access_tombstones.write_bytes(data)
        paths.access_tombstones.chmod(0o644)
    store.write_access(paths, parse_document(document))


def open_with_key(monkeypatch, tmp_path, n):
    """This process is an SSH session that key *n* opened."""
    file = tmp_path / f"sshauth.{n}"
    file.write_text(f"publickey {make_key(n).line}\n")
    monkeypatch.setenv("SSH_USER_AUTH", str(file))
    # The shell sets this one itself; the test must leave none behind.
    monkeypatch.setenv(PROJECT_SESSION, "1")
    monkeypatch.delenv(PROJECT_SESSION)
