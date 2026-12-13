# SPDX-License-Identifier: Apache-2.0
"""First-install consent initializes once and preserves unavailable files."""
import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from boxmunge import plugin_policy
from boxmunge.plugin_access import BoxConsent


@pytest.fixture(autouse=True)
def consent_owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def test_create_empty_is_atomic_and_idempotent(paths):
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: BoxConsent.create_empty(paths), range(4)))
    assert BoxConsent.load(paths).entries == {}
    file = paths.config / "plugin-access.yml"
    generation = file.stat().st_ino
    BoxConsent.create_empty(paths)
    assert file.stat().st_ino == generation
    assert file.stat().st_uid == os.getuid() and file.stat().st_mode & 0o777 == 0o644


def test_create_empty_preserves_custom_consent(paths):
    BoxConsent.add(paths, "shop", "dashboard", "operate", "root consent")
    file = paths.config / "plugin-access.yml"
    before = file.read_bytes()
    BoxConsent.create_empty(paths)
    assert file.read_bytes() == before


@pytest.mark.parametrize("body", [b"{", b"version: 9\nentries: {}\n"])
def test_create_empty_preserves_unavailable_document(paths, body):
    file = paths.config / "plugin-access.yml"
    file.write_bytes(body)
    file.chmod(0o644)
    with pytest.raises(ValueError):
        BoxConsent.create_empty(paths)
    assert file.read_bytes() == body


def test_create_empty_refuses_nonroot(paths, monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid() + 1)
    with pytest.raises(PermissionError, match="root"):
        BoxConsent.create_empty(paths)
    assert not (paths.config / "plugin-access.yml").exists()
