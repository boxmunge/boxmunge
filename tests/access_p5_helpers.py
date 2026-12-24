# SPDX-License-Identifier: Apache-2.0
"""A box with an access file and one project key, and a record of when its SSH keys are written."""
from __future__ import annotations

import json

from boxmunge.access import authority, keys_file, render_unit, store
from tests.access_helpers import AGENT_KEY, OWNER_KEY, document_bytes, make_document, make_key


def written_keys(monkeypatch) -> list:
    """Every call that writes deploy's SSH keys, by either route."""
    calls: list = []
    monkeypatch.setattr(keys_file, "refresh", lambda paths, **_: calls.append(paths))
    monkeypatch.setattr(render_unit, "refresh", calls.append)
    return calls


def make_box(paths, document=None):
    store.ensure_state_directory(paths)
    paths.access_file.write_bytes(document_bytes(document or make_document()))
    paths.access_file.chmod(0o644)
    store.write_marker(paths, "test\n")
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.touch()


def actor(paths, credential):
    return authority.by_credential(store.load_view(paths), credential, store.now())


def owner(paths):
    return actor(paths, OWNER_KEY)


def agent(paths):
    return actor(paths, AGENT_KEY)


def key_values(n=7, project="shop", preset="observe", label="new agent", expires_at=None):
    return {"project": project, "preset": preset, "label": label, "public_key": make_key(n).line,
            "expires_at": expires_at}


def audit_lines(paths, action=None):
    rows = [json.loads(line) for line in paths.audit_log.read_text().splitlines()]
    return [row for row in rows if action in (None, row["action"])]
