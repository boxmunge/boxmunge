# SPDX-License-Identifier: Apache-2.0
"""A session belongs to the enrolled key sshd names, or there is no session."""
import dataclasses
import os

import pytest

from boxmunge.access import session, store
from boxmunge.access.session import SessionRefused, resolve_session, supervisor_session
from tests.access_helpers import (
    AGENT, AGENT_GRANT, AGENT_KEY, OWNER, OWNER_KEY, PLUGIN, SHOP, changed, make_chain, make_document, make_key, NOW,
    parse_document,
)


def put(paths, document=None, *revocations):
    document = document or make_document()
    data, entries = make_chain(*revocations)
    if entries:
        document["tombstones"]["head"] = entries[-1].hash
        store.ensure_state_directory(paths)
        paths.access_tombstones.write_bytes(data)
        paths.access_tombstones.chmod(0o644)
    store.write_access(paths, parse_document(document))


@pytest.fixture
def box(paths):
    put(paths)
    return paths


@pytest.fixture
def opened(tmp_path):
    """The environment of a session opened with key *n*, or with this text in sshd's file."""
    def environ(n=None, text=None):
        file = tmp_path / "sshauth.x"
        file.write_bytes(f"publickey {make_key(n).line}\n".encode() if text is None else text)
        return {"SSH_USER_AUTH": str(file)}
    return environ


def refused(paths, environ, now=NOW, **options):
    with pytest.raises(SessionRefused) as caught:
        resolve_session(paths, environ, now, **options)
    return str(caught.value)


def test_the_owner(box, opened):
    who = resolve_session(box, opened(1), NOW)
    assert (who.principal, who.credential, who.via, who.is_owner, who.grants, dict(who.projects)) == \
        (OWNER, OWNER_KEY, "ssh", True, (), {})
    api = who.principal_for_api()
    assert (api.id, api.credential) == (OWNER, OWNER_KEY)


def test_an_agent_has_its_grants_and_their_projects(box, opened):
    who = resolve_session(box, opened(2), NOW, via="mcp", client="claude-code")
    assert (who.principal, who.credential, who.via, who.client, who.is_owner) == \
        (AGENT, AGENT_KEY, "mcp", "claude-code", False)
    assert [grant.id for grant in who.grants] == [AGENT_GRANT] and dict(who.projects) == {"shop": SHOP}
    assert who.grant_for("shop").id == AGENT_GRANT and who.grant_for("blog") is None
    assert who.principal_for_api().id == AGENT
    with pytest.raises(dataclasses.FrozenInstanceError):
        who.principal = OWNER
    with pytest.raises(TypeError):
        who.projects["blog"] = "x"


def test_a_grant_that_ended_is_gone_from_the_next_resolution(paths, opened):
    put(paths, None, {"kind": "grant", "id": AGENT_GRANT})
    who = resolve_session(paths, opened(2), NOW)
    assert who.grants == () and who.grant_for("shop") is None


@pytest.mark.parametrize("via", ["supervisor", "root", ""])
def test_only_the_two_routes_of_deploy(box, opened, via):
    with pytest.raises(ValueError):
        resolve_session(box, opened(1), NOW, via=via)


# --- sshd's file is untrusted input -----------------------------------------

LINE = make_key(1).line.encode()


@pytest.mark.parametrize("text", [
    b"", b"\n", LINE + b"\n", b"password\n", b"publickey \n", b"publickey  " + LINE + b"\n",
    b"publickey " + LINE + b" laptop\n", b"publickey " + LINE + b"\npublickey " + LINE + b"\n",
    b"publickey " + LINE + b"\npassword\n", b"publickey ssh-rsa " + LINE.split()[1] + b"\n",
    b"publickey ssh-ed25519 AAAA\n", b"publickey \xff\n", b"publickey " + LINE + b"\n" + b"\n" * 16384,
])
def test_anything_but_one_public_key_is_refused(box, opened, text):
    said = refused(box, opened(text=text))
    assert "SSH_USER_AUTH" in said and "connect again" in said


@pytest.mark.parametrize("environ", [{}, {"SSH_USER_AUTH": ""}])
def test_a_connection_from_before_the_upgrade_is_told_to_reconnect(box, environ):
    assert "ssh -O exit HOST" in refused(box, environ)


def test_what_is_not_the_callers_own_regular_file_is_refused(box, opened, tmp_path, monkeypatch):
    environ = opened(1)
    link, fifo = tmp_path / "link", tmp_path / "fifo"
    link.symlink_to(environ["SSH_USER_AUTH"])
    os.mkfifo(fifo)
    for name in (link, fifo, tmp_path, tmp_path / "missing", "sshauth.x"):
        assert "cannot be told" in refused(box, {"SSH_USER_AUTH": str(name)})
    real = os.geteuid()
    monkeypatch.setattr(session.os, "geteuid", lambda: real + 1)
    assert "belongs to another user" in refused(box, environ)


# --- a key that opens nothing -----------------------------------------------

def test_a_key_that_is_not_enrolled(box, opened):
    said = refused(box, opened(9))
    assert make_key(9).fingerprint in said and "The owner can add it with: access add" in said


def test_a_revoked_key_says_when_and_why(paths, opened):
    put(paths, None, {"id": AGENT_KEY, "key": 2, "reason": "lost laptop"})
    said = refused(paths, opened(2))
    assert "revoked" in said and "lost laptop" in said


def test_an_expired_key(paths, opened):
    put(paths, changed(("credentials", AGENT_KEY, "expires_at"), "2026-06-01T12:00:00Z"))
    assert "expired" in refused(paths, opened(2))
    assert resolve_session(paths, opened(1), NOW).is_owner


def test_a_key_of_something_that_has_no_sessions(box, opened, monkeypatch):
    access = store.load_view(box).access
    plugin_key = dataclasses.replace(access.credentials[AGENT_KEY], principal=PLUGIN)
    fake = dataclasses.replace(access, credentials={**access.credentials, AGENT_KEY: plugin_key})
    view = dataclasses.replace(store.load_view(box), access=fake)
    monkeypatch.setattr(store, "load_view", lambda paths: view)
    assert "has no sessions" in refused(box, opened(2))


def test_without_a_readable_access_file_nobody_is_let_in(paths, opened):
    said = refused(paths, opened(1))
    assert str(paths.access_file) in said and "supervisor" in said
    paths.access_file.write_text("version: 99\n")
    paths.access_file.chmod(0o644)
    assert "sudo " in refused(paths, opened(1))


# --- the supervisor's route -------------------------------------------------

def test_root_is_the_owner_without_a_key(box, monkeypatch):
    monkeypatch.setattr(session, "running_as_root", lambda: True)
    who = supervisor_session(box)
    assert (who.principal, who.credential, who.via, who.is_owner) == (OWNER, None, "supervisor", True)
    assert who.principal_for_api().id == OWNER


def test_only_root_has_that_route(box, monkeypatch):
    monkeypatch.setattr(session, "running_as_root", lambda: False)
    with pytest.raises(SessionRefused, match="sudo boxmunge-server"):
        supervisor_session(box)
