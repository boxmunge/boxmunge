# SPDX-License-Identifier: Apache-2.0
"""upgrade.lock stays root's 0600, whoever takes it (F19).

0.13's supervisor commands (plugin, ui setup/teardown/auth-host, app-keys,
ui enable) took upgrade.lock through the shared-lock path, which hands a lock
file to deploy (0660, deploy:deploy). The upgrade shim, upgrade_state's
upgrade_lock and open_root_lock then refused it, so a fresh 0.13 box refused
every upgrade, userns-commit and docker-patch. Root-only locks (those in
upgrade-root/) are now taken with lock_file.root_lock, the shared-lock path
refuses them, and install.sh's root_lock_heal gives a lock already handed to
deploy back to root. The shim's side is tests/shim/test_upgrade_lock.sh.
"""
from __future__ import annotations

import fcntl
import os
import stat
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from boxmunge import fileutil, lock_file, root_lock_heal
from boxmunge.lock_file import LockFile, RootLockDirError, root_lock
from boxmunge.paths import BoxPaths
from boxmunge.upgrade_state import UpgradeStateError, upgrade_lock

DEPLOY = (4242, 4243)
GIVE_BACK = "sudo chown root:root {0} && sudo chmod 0600 {0}"


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _as_owned_by(module, uid: int, chowned: list | None = None):
    """``module``'s os, but every regular file reads as ``uid``'s until it is
    fchown'd (recorded in ``chowned``, not done: the test is not root)."""
    real = os
    given: set[int] = set()

    def fstat(fd):
        st = real.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_ino in given:
            return st
        fields = list(st)
        fields[4], fields[5] = uid, DEPLOY[1]
        return real.stat_result(fields)

    def fchown(fd, owner, group):
        if chowned is None:
            raise AssertionError("fchown called")
        chowned.append((owner, group))
        given.add(real.fstat(fd).st_ino)

    return SimpleNamespace(**{**vars(real), "fstat": fstat, "fchown": fchown})


# --- Taking it -------------------------------------------------------------

def test_root_lock_keeps_an_existing_upgrade_lock_roots_0600(paths, monkeypatch):
    shared = []
    monkeypatch.setattr(lock_file, "fchown_deploy", lambda fd, what: shared.append(what))
    with upgrade_lock(paths):  # the shim's (and the timers') own make
        pass
    inode = paths.upgrade_lock.stat().st_ino
    with root_lock(paths, paths.upgrade_lock):
        pass
    assert paths.upgrade_lock.stat().st_ino == inode
    st = paths.upgrade_lock.stat()
    assert (st.st_uid, _mode(paths.upgrade_lock)) == (os.geteuid(), 0o600)
    assert _mode(paths.upgrade_root) == 0o700
    assert shared == []  # never handed to deploy
    with upgrade_lock(paths):  # the root opener the timers use still takes it
        pass


def test_no_shared_lock_file_is_made_in_upgrade_root(paths):
    paths.upgrade_root.mkdir(mode=0o700, parents=True)
    with pytest.raises(ValueError, match="root-only lock; take it with lock_file.root_lock"):
        with fileutil.exclusive_lock(paths.upgrade_lock):
            pytest.fail("took upgrade.lock as a shared lock")
    with pytest.raises(ValueError, match="root-only lock"):
        LockFile(paths.upgrade_lock)
    with pytest.raises(ValueError, match="root-only lock"):
        with fileutil.shared_lock(paths.upgrade_root / "userns-soak.lock"):
            pass
    assert list(paths.upgrade_root.iterdir()) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root opens any directory")
@pytest.mark.parametrize("made", [True, False])
def test_a_caller_who_is_not_root_refuses_and_makes_nothing(paths, made):
    """On a box upgrade-root/ (or /opt/boxmunge, to make it) is root's: a
    caller who is not root cannot open it. Here the test user's are closed."""
    paths.root.mkdir(parents=True, exist_ok=True)
    closed = paths.upgrade_root if made else paths.root
    if made:
        paths.upgrade_root.mkdir(mode=0o700)
    closed.chmod(0o000 if made else 0o555)
    try:
        with pytest.raises(RootLockDirError, match="taken only as root.*nothing was made.*sudo"):
            with root_lock(paths, paths.upgrade_lock):
                pytest.fail("took the lock")
    finally:
        closed.chmod(0o700 if made else 0o755)
    assert not paths.upgrade_lock.exists()
    assert made or not paths.upgrade_root.exists()


def test_root_still_refuses_an_upgrade_lock_it_does_not_own(paths, monkeypatch):
    with root_lock(paths, paths.upgrade_lock):
        pass
    command = GIVE_BACK.format(paths.upgrade_lock)
    monkeypatch.setattr(lock_file, "os", _as_owned_by(lock_file, DEPLOY[0]))
    with pytest.raises(RootLockDirError, match="owned by uid 4242") as refused:
        with root_lock(paths, paths.upgrade_lock):
            pytest.fail("took a lock deploy owns")
    assert command in str(refused.value)
    from boxmunge import upgrade_state
    monkeypatch.setattr(upgrade_state, "os", _as_owned_by(upgrade_state, DEPLOY[0]))
    with pytest.raises(UpgradeStateError, match="owned by uid 4242") as refused:
        with upgrade_lock(paths):
            pytest.fail("took a lock deploy owns")
    assert command in str(refused.value)


# --- Serialising against the upgrade ----------------------------------------

def _as_root(*modules, monkeypatch):
    for module in modules:
        monkeypatch.setattr(module, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))


def _waits_for_the_upgrade(paths, run, calls):
    """``run`` blocks while the upgrade (upgrade_state's root opener, as the
    timers use, or the shim) holds upgrade.lock, and goes ahead after."""
    attempted = threading.Event()
    real = lock_file.root_lock

    def observed(box, path, on_wait=None):
        if path == paths.upgrade_lock:
            attempted.set()
        return real(box, path, on_wait=on_wait)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with upgrade_lock(paths):
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(lock_file, "root_lock", observed)
                for name in ("boxmunge.commands.plugin_cmd", "boxmunge.commands.ui_app_keys"):
                    mp.setattr(f"{name}.root_lock", observed)
                request = pool.submit(run)
                assert attempted.wait(5), "did not take upgrade.lock"
                assert not request.done() and calls == []
        request.result(timeout=10)
    assert calls
    assert (paths.upgrade_lock.stat().st_uid, _mode(paths.upgrade_lock)) == (os.geteuid(), 0o600)
    with upgrade_lock(paths):  # and the next upgrade still accepts it
        pass


def test_ui_teardown_waits_for_the_upgrade_on_the_root_lock(paths, monkeypatch):
    from boxmunge.commands import ui_cmd
    calls = []
    _as_root(ui_cmd, monkeypatch=monkeypatch)
    monkeypatch.setattr("boxmunge.ui_teardown.teardown", lambda p: calls.append("teardown"))
    _waits_for_the_upgrade(paths, lambda: ui_cmd.run(["teardown", "--yes"], paths), calls)


def test_ui_setup_waits_for_the_upgrade_on_the_root_lock(paths, monkeypatch):
    from boxmunge.commands import ui_cmd
    calls = []
    monkeypatch.setattr("boxmunge.ui_config.check_setup_caller", lambda *a: None)
    monkeypatch.setattr(ui_cmd, "setup_locked", lambda p, host: calls.append(host))
    _waits_for_the_upgrade(
        paths, lambda: ui_cmd.run(["setup", "--auth-host", "auth.example.com"], paths), calls)


def test_auth_host_change_waits_for_the_upgrade_on_the_root_lock(paths, monkeypatch):
    from boxmunge.commands import ui_cmd
    calls = []
    monkeypatch.setattr(ui_cmd.ui_config, "set_auth_host", lambda p, host: calls.append(host))
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda p: None)
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda p: True)
    monkeypatch.setattr("boxmunge.platform_services.restart", lambda p: None)
    _waits_for_the_upgrade(
        paths, lambda: ui_cmd.run(["auth-host", "set", "auth.example.com"], paths), calls)


def test_plugin_heal_waits_for_the_upgrade_on_the_root_lock(paths, monkeypatch):
    from boxmunge.commands import plugin_cmd
    calls = []
    _as_root(plugin_cmd, monkeypatch=monkeypatch)
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a, **kw: SimpleNamespace(offset=1048576))
    monkeypatch.setattr(plugin_cmd, "PluginManager",
                        lambda *a: SimpleNamespace(heal=lambda: calls.append("heal") or []))
    _waits_for_the_upgrade(paths, lambda: plugin_cmd.run(["heal"], paths), calls)


def test_app_key_removal_waits_for_the_upgrade_on_the_root_lock(paths, monkeypatch):
    from boxmunge.commands import ui_app_keys
    calls = []
    _as_root(ui_app_keys, monkeypatch=monkeypatch)
    monkeypatch.setattr(ui_app_keys, "AppKeys",
                        lambda p: SimpleNamespace(remove_unlocked=lambda project: calls.append(project)))
    _waits_for_the_upgrade(paths, lambda: ui_app_keys.run_app_keys(["remove", "site"], paths), calls)


# --- install.sh's heal --------------------------------------------------------

def test_install_makes_the_lock_roots_0600_and_nothing_else(paths):
    assert root_lock_heal.heal(paths, DEPLOY) == []
    assert (paths.upgrade_lock.stat().st_uid, _mode(paths.upgrade_lock)) == (os.geteuid(), 0o600)
    assert _mode(paths.upgrade_root) == 0o700
    assert sorted(p.name for p in paths.upgrade_root.iterdir()) == ["upgrade.lock"]


def test_install_puts_back_the_mode_of_a_root_lock(paths):
    root_lock_heal.heal(paths, DEPLOY)
    paths.upgrade_lock.chmod(0o660)  # a shared-lock take without a deploy user
    assert root_lock_heal.heal(paths, DEPLOY) == []
    assert _mode(paths.upgrade_lock) == 0o600


def test_install_gives_a_deploy_lock_back_to_root_and_logs_it(paths, monkeypatch):
    with root_lock(paths, paths.upgrade_lock):
        pass
    (paths.upgrade_root / "userns-soak.lock").touch(mode=0o660)
    paths.upgrade_lock.chmod(0o660)
    chowned = []
    monkeypatch.setattr(root_lock_heal, "os", _as_owned_by(root_lock_heal, DEPLOY[0], chowned))
    monkeypatch.setattr(root_lock_heal, "deploy_ids", lambda: DEPLOY)
    assert root_lock_heal.main([str(paths.root)]) == 0
    me = (os.geteuid(), os.getegid())
    assert chowned == [me, me]
    assert _mode(paths.upgrade_lock) == 0o600
    assert _mode(paths.upgrade_root / "userns-soak.lock") == 0o600
    logged = "".join(p.read_text() for p in paths.logs.glob("*.log*"))
    assert f"{paths.upgrade_lock} was deploy's (uid 4242, gid 4243, mode 0660); gave it back to root" in logged
    assert "userns-soak.lock was deploy's" in logged


def test_install_leaves_a_held_deploy_lock_and_says_so(paths, monkeypatch):
    with root_lock(paths, paths.upgrade_lock):
        pass
    held = os.open(paths.upgrade_lock, os.O_RDONLY)
    fcntl.flock(held, fcntl.LOCK_EX)
    monkeypatch.setattr(root_lock_heal, "os", _as_owned_by(root_lock_heal, DEPLOY[0]))
    try:
        with pytest.raises(root_lock_heal.RootLockHealError, match="a running command holds it.*lslocks"):
            root_lock_heal.heal(paths, DEPLOY)
    finally:
        os.close(held)


def test_install_refuses_a_lock_owned_by_anyone_else(paths, monkeypatch):
    with root_lock(paths, paths.upgrade_lock):
        pass
    monkeypatch.setattr(root_lock_heal, "os", _as_owned_by(root_lock_heal, 5000))
    with pytest.raises(root_lock_heal.RootLockHealError, match="neither root nor deploy") as refused:
        root_lock_heal.heal(paths, DEPLOY)
    assert GIVE_BACK.format(paths.upgrade_lock) in str(refused.value)


def test_install_refuses_a_linked_lock_without_following_it(paths, tmp_path):
    paths.upgrade_root.mkdir(mode=0o700, parents=True)
    target = tmp_path / "elsewhere"
    target.write_text("x")
    target.chmod(0o644)
    paths.upgrade_lock.symlink_to(target)
    assert root_lock_heal.main([str(paths.root)]) == 1
    assert _mode(target) == 0o644


def test_a_lock_replaced_while_opened_says_run_again_not_sudo_rm(paths, monkeypatch):
    import errno
    paths.upgrade_root.mkdir(mode=0o700, parents=True)

    def churning(*args, **kwargs):
        raise OSError(errno.EAGAIN, "was replaced")
    monkeypatch.setattr(root_lock_heal, "open_regular_nofollow", churning)
    with pytest.raises(root_lock_heal.RootLockHealError) as refused:
        root_lock_heal.heal(paths, DEPLOY)
    assert "sudo rm" not in str(refused.value) and "again" in str(refused.value)


def test_install_runs_the_heal_with_the_release_being_installed():
    from pathlib import Path
    install = (Path(__file__).resolve().parents[1] / "install.sh").read_text()
    step = '"${LOCK_VENV}/bin/python" -P -m boxmunge.root_lock_heal "${BOXMUNGE_ROOT}"'
    assert step in install
    assert install.index('source "${SCRIPT_DIR}/bootstrap/release-venv.sh"') < install.index(step)
    assert install.index(step) < install.index("bootstrap/systemd-units.sh")


def test_the_lock_directory_name_matches_box_paths():
    assert BoxPaths().upgrade_root.name == lock_file.ROOT_LOCK_DIR
