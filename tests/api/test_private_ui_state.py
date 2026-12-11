# SPDX-License-Identifier: Apache-2.0
"""Private records have checked ownership, modes and bounded authority."""
import base64
import os
import time
from unittest.mock import Mock

import pytest

from boxmunge.api import root_state
from boxmunge.api.authorization import Authorized, seal, verify_worker
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.root_requests import RootRequests
from boxmunge.state import StateError
from tests.api import test_plugin_authorization as shared
from tests.userns_helpers import S, ready_box

system = shared.system
approved = shared.approved
PLUGIN = shared.PLUGIN


@pytest.mark.parametrize("mode", [0o644, 0o660, 0o777])
def test_private_record_modes_are_required(paths, mode):
    store = PasskeyStore(paths)
    store._write([])
    assert store.file.parent.stat().st_mode & 0o777 == 0o700
    assert store.file.stat().st_uid == os.getuid()
    store.file.chmod(mode)
    with pytest.raises(StateError):
        store._read()


def test_older_state_needs_explicit_supervisor_recovery(paths):
    (paths.state / "passkeys.json").write_text('{"version":1,"credentials":[]}')
    with pytest.raises(StateError, match="supervisor"):
        PasskeyStore(paths)


def test_private_directory_owner_is_required(paths, monkeypatch):
    store = PasskeyStore(paths)
    store._write([])
    monkeypatch.setattr(root_state, "OWNER", os.getuid() + 1)
    with pytest.raises(StateError):
        store._read()


def test_expired_signed_admissions_are_refused(system, paths):
    from boxmunge.api.admission import read
    invoker, auth, device, _, _ = system
    job = invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN, approved(auth, device)).data
    original = read(paths, job)["plan"]
    evidence = {**original["authorization"], "approved_at": int(time.time()) - 300,
                "not_after": int(time.time()) - 180}
    expired = seal(job, Authorized(original["execution"], evidence), auth.key)
    with pytest.raises(StateError, match="expired"):
        verify_worker(paths, job, expired, invoker._registry.get("project.pause"),
                      grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)


def test_host_derives_the_plugin_from_the_peer(system, paths, monkeypatch):
    invoker, _, _, _, _ = system
    service = Mock(invoker=invoker)
    requests = RootRequests(service)
    ready_box(paths, monkeypatch)
    doc = {"method": "GET", "target": "/v1/actions", "body": base64.b64encode(b"").decode()}
    reply = requests.call("plugin", doc, (1, S + 62000, 1))
    assert reply["response"]["data"]["principal"] == "plugin:dashboard"
    for uid in (0, 62000, S + 62001):
        with pytest.raises(ActionError) as exc:
            requests.call("plugin", doc, (1, uid, 1))
        assert exc.value.code is ErrorCode.FORBIDDEN
    with pytest.raises(ActionError):
        requests.call("plugin", {**doc, "principal": "operator:ssh"}, (1, S + 62000, 1))


def test_local_operation_names_are_fixed(system):
    service = Mock(invoker=system[0], worker_uid=123)
    with pytest.raises(ActionError) as exc:
        RootRequests(service).call("other", {}, (1, 123, 123))
    assert exc.value.code is ErrorCode.NOT_FOUND


def test_private_records_refuse_hardlinks_on_reads_and_cache_checks(paths):
    store = PasskeyStore(paths)
    store._write([])
    os.link(store.file, store.file.with_suffix(".link"))
    with pytest.raises(StateError, match="2 links"):
        store._read()
    with pytest.raises(OSError, match="2 links"):
        root_state.version(store.file)


@pytest.mark.parametrize("kind", ["app-request", "admission-claim"])
def test_old_private_claims_are_pruned_without_touching_fresh_claims(paths, kind):
    from boxmunge.fs_walk import open_dir_path
    directory = root_state.directory(paths)
    old = directory / ("01J" + "A" * 23 + "." + kind + ".json")
    fresh = directory / ("01J" + "B" * 23 + "." + kind + ".json")
    root_state.write(old, "old")
    root_state.write(fresh, "fresh")
    os.utime(old, (time.time() - 86401, time.time() - 86401))
    fd = open_dir_path(directory)
    try:
        root_state.prune_claims(fd)
    finally:
        os.close(fd)
    assert not old.exists()
    assert root_state.read(fresh, limit=256) == "fresh"
