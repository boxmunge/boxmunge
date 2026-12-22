# SPDX-License-Identifier: Apache-2.0
"""The identity service's host paths and its proxy token: owners from the
userns offset, the contract's modes, and who can read the token."""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from boxmunge.identity import host_paths
from boxmunge.identity.host_setup import (
    TOKEN_DIR_MODE, TOKEN_MODE, HostSetupError, Mapped, caddy_writable_by_deploy, ensure_token, prepare_dirs)

REPO = Path(__file__).resolve().parents[2]
OFFSET = 231072
MAPPED = Mapped(OFFSET)
DEPLOY = (1000, 1000)


class Chowns:
    """Records chown(fd, uid, gid) by the path the fd names."""

    def __init__(self):
        self.by_path: dict[str, tuple[int, int]] = {}

    def __call__(self, fd, uid, gid):
        st = os.fstat(fd)
        self.by_path[(st.st_dev, st.st_ino)] = (uid, gid)

    def of(self, path: Path) -> tuple[int, int]:
        st = os.stat(path, follow_symlinks=False)
        return self.by_path[(st.st_dev, st.st_ino)]


def test_directories_take_the_contract_owner_and_mode_through_the_offset(paths, tmp_path):
    paths.root.mkdir(parents=True, exist_ok=True)
    run = tmp_path / "run" / "boxmunge-idp"
    run.parent.mkdir()
    chowns = Chowns()
    prepare_dirs(paths, MAPPED, run_root=run, chown=chowns)
    prepare_dirs(paths, MAPPED, run_root=run, chown=chowns)           # idempotent
    root = host_paths.identity_root(paths)
    assert chowns.of(root) == (0, 0) and stat.S_IMODE(root.stat().st_mode) == 0o711
    for name, (owner, group, mode) in {**host_paths.SERVICE_DIRS}.items():
        assert chowns.of(root / name) == (OFFSET + owner, OFFSET + group), name
        assert stat.S_IMODE((root / name).stat().st_mode) == mode, name
    for name, (owner, group, mode) in host_paths.RUN_DIRS.items():
        assert chowns.of(run / name) == (OFFSET + owner, OFFSET + group)
        assert stat.S_IMODE((run / name).stat().st_mode) == mode
    assert chowns.of(root / "data") == (OFFSET + 64103, OFFSET + 64100)
    assert chowns.of(run / "signer") == (OFFSET + 64102, OFFSET + 64100)


def test_a_file_where_a_directory_belongs_is_refused(paths, tmp_path):
    host_paths.identity_root(paths).mkdir(parents=True)
    (host_paths.identity_root(paths) / "keys").write_text("not a directory")
    with pytest.raises(HostSetupError, match="keys is not a directory"):
        prepare_dirs(paths, MAPPED, run_root=tmp_path / "run", chown=Chowns())


@pytest.fixture
def caddy(paths):
    paths.caddy.mkdir(parents=True, exist_ok=True)
    paths.caddy.chmod(0o750)
    return paths.caddy


def test_the_token_is_minted_once_with_its_owner_group_and_mode(paths, caddy):
    chowns = Chowns()
    assert ensure_token(paths, MAPPED, chown=chowns, deploy=lambda: DEPLOY) is True
    token = host_paths.token_file(paths)
    body = token.read_bytes()
    assert len(body) == 65 and body.endswith(b"\n") and all(c in b"0123456789abcdef" for c in body[:-1])
    assert stat.S_IMODE(token.stat().st_mode) == TOKEN_MODE
    assert chowns.of(token) == (OFFSET, OFFSET + 64100)
    assert chowns.of(host_paths.token_dir(paths)) == (0, OFFSET + 64100)
    assert stat.S_IMODE(host_paths.token_dir(paths).stat().st_mode) == TOKEN_DIR_MODE
    assert [p.name for p in host_paths.token_dir(paths).iterdir()] == ["proxy-token"]


class Here(Mapped):
    """The test user's own ids stand in for the mapped ones (no chown off a box)."""

    def uid(self, container_id):
        return os.getgid() if container_id == host_paths.GROUP else os.getuid()

    @property
    def caddy(self):
        return os.getuid()


def test_a_second_start_keeps_the_token_it_finds(paths, caddy):
    assert ensure_token(paths, Here(0), chown=Chowns(), deploy=lambda: DEPLOY) is True
    before = host_paths.token_file(paths).read_bytes()
    assert ensure_token(paths, Here(0), chown=Chowns(), deploy=lambda: DEPLOY) is False
    assert host_paths.token_file(paths).read_bytes() == before


def test_a_token_that_is_not_as_written_is_refused_never_replaced(paths, caddy):
    ensure_token(paths, Here(0), chown=Chowns(), deploy=lambda: DEPLOY)
    token = host_paths.token_file(paths)
    before = token.read_bytes()
    token.chmod(0o644)
    with pytest.raises(HostSetupError, match="0644, not .* 0440.*Remove it as root"):
        ensure_token(paths, Here(0), chown=Chowns(), deploy=lambda: DEPLOY)
    assert token.read_bytes() == before


@pytest.mark.parametrize("mode, owner, writable", [
    (0o750, (0, 1000), False),          # root:deploy 0750, a real 0.13.5 box
    (0o770, (0, 1000), True),           # deploy's group may write
    (0o757, (0, 0), True),              # anyone may write
    (0o750, (1000, 1000), True),        # deploy owns it
])
def test_a_caddy_dir_deploy_could_write_mints_nothing(paths, caddy, mode, owner, writable):
    st = os.stat_result((stat.S_IFDIR | mode, 0, 0, 2, owner[0], owner[1], 0, 0, 0, 0))
    assert caddy_writable_by_deploy(st, DEPLOY) is writable


def test_ensure_token_refuses_a_deploy_writable_caddy_dir(paths, caddy):
    caddy.chmod(0o777)
    with pytest.raises(HostSetupError, match="writable by the deploy user"):
        ensure_token(paths, MAPPED, chown=Chowns(), deploy=lambda: DEPLOY)
    assert not host_paths.token_dir(paths).exists()


def _can(path_modes, uid, gids, want):
    """POSIX permission check, no capabilities: every directory needs x, the file `want`."""
    for kind, (owner, group, mode) in path_modes:
        bits = 0o700 if uid == owner else 0o070 if group in gids else 0o007
        need = (0o111 if kind == "dir" else want) & bits
        if not mode & need:
            return False
    return True


def test_caddy_and_front_read_the_token_and_deploy_gets_eacces():
    """caddy/ root:deploy 0750 -> idp/ root:mapped64100 0751 -> proxy-token caddy:mapped64100 0440."""
    group = OFFSET + 64100
    caddy_dir = ("dir", (0, DEPLOY[1], 0o750))
    chain = [("dir", (0, group, TOKEN_DIR_MODE)), ("file", (MAPPED.caddy, group, TOKEN_MODE))]
    read = 0o444
    # Caddy and front reach it through their bind mounts (the mount root is idp/).
    assert _can(chain, MAPPED.caddy, {MAPPED.caddy}, read)            # Caddy: as owner, no DAC_OVERRIDE
    assert _can(chain, OFFSET + 64101, {group}, read)                   # front: uid 64101, gid 64100
    assert not _can([caddy_dir, *chain], DEPLOY[0], {DEPLOY[1]}, read)  # deploy: EACCES on the file
    assert _can([caddy_dir, chain[0]], DEPLOY[0], {DEPLOY[1]}, 0)       # it reaches the name, no more
    assert TOKEN_DIR_MODE & 0o022 == 0 and caddy_dir[1][2] & 0o022 == 0              # nor replace idp/


def test_the_token_directory_is_beside_sites_never_under_it(paths):
    token_dir = host_paths.token_dir(paths)
    assert token_dir.parent == paths.caddy
    assert not token_dir.is_relative_to(paths.caddy_sites)
    assert TOKEN_DIR_MODE & 0o022 == 0


def test_every_box_gets_an_empty_token_directory(tmp_path):
    root = tmp_path / "root"
    (root / "caddy").mkdir(parents=True)
    env = {"PATH": os.environ["PATH"], "BOXMUNGE_ROOT": str(root)}
    if os.geteuid() != 0:   # install -o root needs root: run the script's check paths only
        script = (REPO / "bootstrap/identity-token-dir.sh").read_text().replace("-o root -g root ", "")
        runner = tmp_path / "token-dir.sh"
        runner.write_text(script)
    else:
        runner = REPO / "bootstrap/identity-token-dir.sh"
    subprocess.run(["bash", str(runner)], env=env, check=True)
    assert (root / "caddy/idp").is_dir() and list((root / "caddy/idp").iterdir()) == []
    assert stat.S_IMODE((root / "caddy/idp").stat().st_mode) == 0o750
    (root / "caddy/idp").chmod(0o751)
    subprocess.run(["bash", str(runner)], env=env, check=True)        # left as the first start set it
    assert stat.S_IMODE((root / "caddy/idp").stat().st_mode) == 0o751
    (root / "caddy/idp").rmdir()
    (root / "caddy/idp").symlink_to(tmp_path)
    result = subprocess.run(["bash", str(runner)], env=env, capture_output=True, text=True)
    assert result.returncode == 1 and "is not a directory" in result.stderr


def test_install_and_the_upgrade_make_it_before_caddy_starts():
    install = (REPO / "install.sh").read_text()
    assert install.index("bootstrap/identity-token-dir.sh") < install.index("\nrefresh_caddy\n")
    system = (REPO / "scripts/boxmunge-upgrade.d/system.sh").read_text()
    assert '"$bundle/bootstrap/identity-token-dir.sh"' in system
