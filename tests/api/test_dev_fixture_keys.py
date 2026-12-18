# SPDX-License-Identifier: Apache-2.0
"""A fresh marked fixture starts controls without a remapped workstation."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

from boxmunge.api.apid import build_dev_app
from boxmunge.api.dev.fixture import make_fixture
from boxmunge.api.dev.fixture import FIXTURE_MARKER, FixtureError
from boxmunge.app_keys import AppKeys
from boxmunge.userns.offset import RemapError


def test_fresh_controls_fixture_provisions_local_keys_and_restarts(tmp_path):
    paths = make_fixture(tmp_path / "box")
    app = build_dev_app(paths.root, "dashboard", controls=True)
    try:
        keys = app._invoker._app_relay.keys
        before = keys.published("shop")
        assert (before["uid"], before["gid"]) == (os.getuid(), os.getgid())
        assert keys.signer("shop")
        runtime = keys.socket_dir("shop").stat()
        assert (runtime.st_uid, runtime.st_gid, runtime.st_mode & 0o777) == (
            os.getuid(), os.getgid(), 0o700)
        status, body = app.handle("GET", "/v1/apps/shop/data/stats", None)
        assert status == 200 and body["ok"]
    finally:
        app.close()
    restarted = build_dev_app(paths.root, "dashboard", controls=True)
    try:
        assert restarted._invoker._app_relay.keys.published("shop") == before
    finally:
        restarted.close()
    # A fixture marker never bypasses the installed provisioner's remap guard.
    with pytest.raises(RemapError, match="not remapped"):
        AppKeys(paths, owner=os.getuid(), runtime=paths.root / "dev/run/apps").provision(
            "shop", os.getuid(), os.getgid(), 0)


@pytest.mark.parametrize("uid,gid,offset", [
    (1, 0, 0), (True, 0, 0), (None, None, 65536), (None, None, False),
])
def test_fixture_keys_refuse_other_identities_and_offsets(tmp_path, uid, gid, offset):
    from boxmunge.api.dev.keys import FixtureKeys
    paths = make_fixture(tmp_path / "box")
    keys = FixtureKeys(paths)
    with pytest.raises(ValueError, match="current local UID/GID and offset zero"):
        keys.provision("shop", os.getuid() if uid is None else uid,
                       os.getgid() if gid is None else gid, offset)
    assert not keys.private_path("shop").exists()


def test_fixture_keys_require_marker_at_creation_and_provision(tmp_path):
    from boxmunge.api.dev.keys import FixtureKeys
    paths = make_fixture(tmp_path / "box")
    keys = FixtureKeys(paths)
    (paths.root / FIXTURE_MARKER).unlink()
    with pytest.raises(FixtureError):
        FixtureKeys(paths)
    with pytest.raises(FixtureError):
        keys.provision("shop", os.getuid(), os.getgid(), 0)
    assert not keys.private_path("shop").exists()


@pytest.mark.parametrize("controls", [False, True])
def test_documented_cli_bootstrap_without_test_ownership_stubs(tmp_path, controls):
    # Run outside pytest's autouse ownership/remap fixtures. Replace only the
    # listener so both documented CLI commands run without opening a socket.
    script = """
import socket
import sys
from boxmunge.api import apid
def no_sockets(*args, **kwargs):
    raise AssertionError('bootstrap opened a socket')
socket.socket = no_sockets
apid.main(['--make-fixture', sys.argv[1]])
def serve(app, *args, **kwargs):
    try:
        status, body = app.handle('GET', '/v1/appearance', None)
        assert status == 200, body
        if app._mode == 'dev-controls':
            assert app.handle('GET', '/v1/ui', None)[1]['data']['fixture']
            status, body = app.handle('GET', '/v1/apps/shop/catalog', None)
            assert status == 200, body
    finally:
        app.close()
apid._serve = serve
apid.main(['--dev', '--root', sys.argv[1], '--socket', sys.argv[1] + '/api.sock',
           '--plugin', 'dashboard'] + (['--dev-controls'] if sys.argv[2] == 'yes' else []))
"""
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path / "fixture"),
                           "yes" if controls else "no"],
                          env={**os.environ, "PYTHONPATH": str(Path.cwd() / "src")},
                          capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, done.stdout + done.stderr
