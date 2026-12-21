# SPDX-License-Identifier: Apache-2.0
"""Root flags are closed, bounded and changed under their own exclusive lock."""
import fcntl
import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.plugin_policy import AccessUnavailable
from boxmunge.plugin_root_flags import RootFlags


@pytest.fixture(autouse=True)
def flags_owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def write_flags(paths, doc):
    file = paths.config / "plugin-root-flags.yml"
    file.write_text(yaml.safe_dump(doc))
    file.chmod(0o644)
    return file


def document():
    return {"version": 1, "sensitive": {"shop": {"optimus": ["project.logs"]}}, "security": ["optimus"]}


def test_missing_flags_are_empty_without_writing(paths, tmp_path):
    from boxmunge.paths import BoxPaths
    for where in (paths, BoxPaths(tmp_path / "absent")):
        assert RootFlags.load(where) == RootFlags()
        assert not (where.config / "plugin-root-flags.yml").exists()


def test_roundtrip_mutations_and_modes(paths):
    RootFlags.grant_sensitive(paths, "shop", "optimus", "project.logs")
    RootFlags.grant_sensitive(paths, "shop", "optimus", "security.project")
    RootFlags.grant_sensitive(paths, "shop", "optimus", "project.logs")
    RootFlags.set_security(paths, "optimus", True)
    flags = RootFlags.load(paths)
    assert flags.sensitive["shop"]["optimus"] == {"project.logs", "security.project"}
    assert flags.security == {"optimus"}
    file = paths.config / "plugin-root-flags.yml"
    assert file.stat().st_uid == os.getuid() and file.stat().st_mode & 0o777 == 0o644
    lock = paths.config / "ui-state" / "plugin-root-flags.lock"
    assert lock.stat().st_uid == os.getuid() and lock.stat().st_mode & 0o777 == 0o600
    assert lock.parent.stat().st_mode & 0o777 == 0o700
    assert not (lock.parent / "plugin-access.lock").exists()
    RootFlags.revoke_sensitive(paths, "shop", "optimus", "project.logs")
    RootFlags.revoke_sensitive(paths, "shop", "optimus", "project.logs")
    assert RootFlags.load(paths).sensitive["shop"]["optimus"] == {"security.project"}
    RootFlags.revoke_sensitive(paths, "shop", "optimus", "security.project")
    assert RootFlags.load(paths).sensitive == {}
    RootFlags.set_security(paths, "optimus", False)
    RootFlags.set_security(paths, "optimus", False)
    assert RootFlags.load(paths) == RootFlags()


def test_clear_and_references_preserve_other_flags(paths):
    for project, plugin in (("shop", "optimus"), ("shop", "another"), ("blog", "optimus")):
        RootFlags.grant_sensitive(paths, project, plugin, "project.logs")
    for plugin in ("optimus", "another"):
        RootFlags.set_security(paths, plugin, True)
    assert RootFlags.entries_naming_plugin(paths, "optimus") == {"sensitive": ["blog", "shop"], "security": True}
    RootFlags.clear_project(paths, "shop")
    RootFlags.clear_project(paths, "shop")
    assert RootFlags.entries_naming_plugin(paths, "another") == {"sensitive": [], "security": True}
    RootFlags.clear_plugin(paths, "optimus")
    RootFlags.clear_plugin(paths, "optimus")
    assert RootFlags.load(paths).sensitive == {}
    assert RootFlags.load(paths).security == {"another"}
    RootFlags.clear_plugin(paths, "another")
    assert RootFlags.load(paths) == RootFlags()


def test_flags_are_immutable_and_independent():
    entries = {"shop": {"optimus": ["project.logs"]}}
    security = ["optimus"]
    flags = RootFlags.of(entries, security)
    entries["shop"]["optimus"].append("security.project")
    security.append("another")
    assert flags.sensitive["shop"]["optimus"] == {"project.logs"}
    assert flags.security == {"optimus"}
    with pytest.raises(TypeError):
        flags.sensitive["shop"]["later"] = frozenset()
    with pytest.raises(ValueError):
        RootFlags(sensitive=entries)
    with pytest.raises(ValueError):
        RootFlags(security=["optimus"])


@pytest.mark.parametrize("doc", [
    {}, {"version": True, "sensitive": {}, "security": []},
    {"version": 2, "sensitive": {}, "security": []},
    {"version": 1, "sensitive": {}, "security": [], "extra": True},
    {"version": 1, "sensitive": [], "security": []},
    {"version": 1, "sensitive": {}, "security": {}},
    {"version": 1, "sensitive": {}, "security": ["*"]},
    {"version": 1, "sensitive": {}, "security": ["optimus", "optimus"]},
    *[{"version": 1, "sensitive": {p: {plug: reads}}, "security": []}
      for p, plug, reads in [("../shop", "optimus", []), ("shop", "*", []),
                            ("shop", "optimus", "project.logs"), ("shop", "optimus", [True]),
                            ("shop", "optimus", ["new.read"]), ("shop", "optimus", ["project.logs"] * 2)]],
])
def test_invalid_schema_is_unavailable(paths, doc):
    write_flags(paths, doc)
    with pytest.raises(AccessUnavailable):
        RootFlags.load(paths)


@pytest.mark.parametrize("problem", ["symlink", "dangling", "hardlink", "directory", "fifo", "mode", "owner", "oversize", "corrupt"])
def test_flags_file_safety(paths, monkeypatch, problem):
    file = write_flags(paths, document())
    if problem in ("symlink", "dangling"):
        target = file.with_suffix(".real")
        file.rename(target)
        file.symlink_to(target)
        if problem == "dangling":
            target.unlink()
    elif problem == "hardlink":
        os.link(file, file.with_suffix(".link"))
    elif problem in ("directory", "fifo"):
        file.unlink()
        file.mkdir() if problem == "directory" else os.mkfifo(file)
    elif problem == "mode":
        file.chmod(0o600)
    elif problem == "owner":
        actual, inode = os.fstat, file.stat().st_ino
        def other_owner(fd):
            st = actual(fd)
            if st.st_ino == inode:
                values = list(st)
                values[4] = os.getuid() + 1
                return os.stat_result(values)
            return st
        monkeypatch.setattr(os, "fstat", other_owner)
    elif problem == "oversize":
        file.write_bytes(b" " * (64 * 1024 + 1))
    else:
        file.write_text("{broken")
    for operation in (lambda: RootFlags.load(paths),
                      lambda: RootFlags.grant_sensitive(paths, "shop", "optimus", "project.logs"),
                      lambda: RootFlags.revoke_sensitive(paths, "shop", "optimus", "project.logs"),
                      lambda: RootFlags.set_security(paths, "optimus", False),
                      lambda: RootFlags.clear_project(paths, "shop"),
                      lambda: RootFlags.clear_plugin(paths, "optimus")):
        with pytest.raises(AccessUnavailable):
            operation()


@pytest.mark.parametrize("operation", [
    lambda p: RootFlags.grant_sensitive(p, "shop", "optimus", "logs"),
    lambda p: RootFlags.revoke_sensitive(p, "shop", "optimus", "new.read"),
    lambda p: RootFlags.grant_sensitive(p, "../shop", "optimus", "project.logs"),
    lambda p: RootFlags.grant_sensitive(p, "shop", "*", "project.logs"),
    lambda p: RootFlags.set_security(p, "*", True),
    lambda p: RootFlags.set_security(p, "optimus", 1),
    lambda p: RootFlags.clear_project(p, "../shop"),
    lambda p: RootFlags.clear_plugin(p, "*"),
])
def test_mutations_validate_before_writing(paths, operation):
    with pytest.raises(ValueError):
        operation(paths)
    assert not (paths.config / "plugin-root-flags.yml").exists()
    assert not (paths.config / "ui-state").exists()


@pytest.mark.parametrize("problem", ["symlink", "directory_mode", "lock_symlink", "lock_owner", "directory_owner"])
def test_lock_safety(paths, monkeypatch, problem):
    private = paths.config / "ui-state"
    private.mkdir(mode=0o700)
    lock = private / "plugin-root-flags.lock"
    if problem == "symlink":
        private.rename(paths.config / "real-private")
        private.symlink_to(paths.config / "real-private", target_is_directory=True)
    elif problem == "directory_mode":
        private.chmod(0o755)
    elif problem == "directory_owner":
        real, inode = os.fstat, private.stat().st_ino
    elif problem == "lock_symlink":
        lock.symlink_to(paths.config / "outside")
    elif problem == "lock_owner":
        lock.touch(mode=0o600)
        real, inode = os.fstat, lock.stat().st_ino
    if problem in ("directory_owner", "lock_owner"):
        def other_owner(fd):
            st = real(fd)
            if st.st_ino == inode:
                values = list(st)
                values[4] = os.getuid() + 1
                return os.stat_result(values)
            return st
        monkeypatch.setattr(os, "fstat", other_owner)
    with pytest.raises(AccessUnavailable):
        RootFlags.set_security(paths, "optimus", True)
    assert not (paths.config / "plugin-root-flags.yml").exists()


def test_nonroot_cannot_change_flags(paths, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: plugin_policy.OWNER + 1)
    with pytest.raises(AccessUnavailable, match="root"):
        RootFlags.set_security(paths, "optimus", True)
    assert not (paths.config / "plugin-root-flags.yml").exists()


def test_concurrent_mutations_do_not_lose_flags(paths):
    def mutate(i):
        RootFlags.grant_sensitive(paths, "shop", f"plugin-{i}", "project.logs")
        RootFlags.set_security(paths, f"plugin-{i}", True)
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(mutate, range(12)))
    flags = RootFlags.load(paths)
    assert set(flags.sensitive["shop"]) == flags.security == {f"plugin-{i}" for i in range(12)}
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(lambda i: RootFlags.clear_plugin(paths, f"plugin-{i}"), range(12)))
    assert RootFlags.load(paths) == RootFlags()


def test_change_waits_for_its_lock(paths):
    RootFlags.set_security(paths, "first", True)
    lock = paths.config / "ui-state" / "plugin-root-flags.lock"
    with lock.open("r+") as held, ThreadPoolExecutor(max_workers=1) as pool:
        fcntl.flock(held, fcntl.LOCK_EX)
        started = threading.Event()
        def change():
            started.set()
            return RootFlags.set_security(paths, "second", True)
        future = pool.submit(change)
        try:
            assert started.wait(5)
            assert not future.done()
            assert RootFlags.load(paths).security == {"first"}
        finally:
            fcntl.flock(held, fcntl.LOCK_UN)
        assert future.result(timeout=5).security == {"first", "second"}


def test_oversize_write_keeps_previous_document(paths):
    file = paths.config / "plugin-root-flags.yml"
    # Fill a valid document just below the read limit, then exceed it on write.
    many = [f"plugin-{i}-" + "x" * 45 for i in range(1200)]
    doc = {"version": 1, "sensitive": {}, "security": many}
    body = yaml.safe_dump(doc).encode()
    while len(body) > plugin_policy.MAX_BYTES - 20:
        many.pop()
        body = yaml.safe_dump(doc).encode()
    file.write_bytes(body)
    file.chmod(0o644)
    assert RootFlags.load(paths).security == frozenset(many)
    with pytest.raises(AccessUnavailable, match="64 KiB"):
        RootFlags.grant_sensitive(paths, "shop", "x" * 63, "project.logs")
    assert file.read_bytes() == body


@pytest.mark.parametrize('operation', ['load', 'grant', 'of'])
def test_sensitive_flags_refuse_wildcard_projects(paths, operation):
    if operation == 'load':
        write_flags(paths, {'version': 1, 'sensitive': {'*': {'optimus': ['project.logs']}}, 'security': []})
        with pytest.raises(AccessUnavailable):
            RootFlags.load(paths)
    else:
        with pytest.raises(ValueError):
            if operation == 'grant':
                RootFlags.grant_sensitive(paths, '*', 'optimus', 'project.logs')
            else:
                RootFlags.of({'*': {'optimus': ['project.logs']}})
