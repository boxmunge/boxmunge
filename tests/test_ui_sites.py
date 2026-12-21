# SPDX-License-Identifier: Apache-2.0
"""The UI's Caddy sites live in a directory only root can change, outside
deploy's caddy/sites; a file Caddy rejects is put back; a file left in
caddy/sites moves there with never both, nor neither, on disk."""
import os
import stat
from pathlib import Path

import pytest
import yaml

from boxmunge import ui_sites
from boxmunge.docker import CaddyConfigRejected

REPO = Path(__file__).resolve().parents[1]
CADDYFILE = "{\n    cert_issuer acme\n}\n\nimport /etc/caddy/sites/*.conf\n"
OLD, NEW = "old.example.com {\n}\n", "auth.example.com {\n}\n"


class Caddy:
    """A fake Caddy: accepts or rejects, and records what was on disk at each load."""

    def __init__(self, paths):
        self.paths, self.accept, self.seen, self.then = paths, True, [], None

    def __call__(self, caddy_dir, *, force=False):
        assert caddy_dir == self.paths.caddy and force
        self.seen.append(_on_disk(self.paths))
        if not self.accept:
            raise CaddyConfigRejected("rejected", [], "")
        if self.then:
            self.then()


def _on_disk(paths):
    return {where: path.read_text() for where, path in
            (("new", ui_sites.site(paths)), ("old", ui_sites.legacy(paths))) if os.path.lexists(path)}


@pytest.fixture
def box(paths, monkeypatch):
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.caddy_sites.chmod(0o1775)
    paths.caddy_ui_sites.mkdir(mode=0o755)
    paths.caddy_ui_sites.chmod(0o755)
    paths.caddyfile.write_text(CADDYFILE)
    monkeypatch.setattr(ui_sites, "OWNER", (os.getuid(), os.getgid()))
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: [
        {"Source": str(paths.caddy_sites), "Destination": "/etc/caddy/sites", "RW": False},
        {"Source": str(paths.caddy_ui_sites), "Destination": ui_sites.MOUNT, "RW": False}])
    caddy = Caddy(paths)
    monkeypatch.setattr(ui_sites, "caddy_reload_locked", caddy)
    return caddy


def test_the_ui_sites_are_root_s_alone_outside_deploys_directory(paths, box):
    ui_sites.publish(paths, NEW)
    site = ui_sites.site(paths)
    assert site.parent == paths.caddy_ui_sites and paths.caddy_sites not in site.parents
    assert not os.path.lexists(ui_sites.legacy(paths))
    st = site.stat()
    assert stat.S_IMODE(st.st_mode) == 0o644 and (st.st_uid, st.st_gid) == ui_sites.OWNER
    assert box.seen == [{"new": NEW}]


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o700, 0o750])
def test_a_directory_others_can_write_or_caddy_cannot_read_is_refused(paths, box, mode):
    paths.caddy_ui_sites.chmod(mode)
    with pytest.raises(ValueError, match="root's alone"):
        ui_sites.publish(paths, NEW)
    assert not os.path.lexists(ui_sites.site(paths)) and box.seen == []


def test_a_directory_not_owned_by_root_is_refused(paths, box, monkeypatch):
    monkeypatch.setattr(ui_sites, "OWNER", (0, 0))  # the test's own files are not root's
    with pytest.raises(ValueError, match="root's alone"):
        ui_sites.publish(paths, NEW)


def test_a_missing_directory_is_refused(paths, box):
    paths.caddy_ui_sites.rmdir()
    with pytest.raises(ValueError, match="is missing"):
        ui_sites.publish(paths, NEW)


@pytest.mark.parametrize("mounts", [
    [], [{"Source": "/elsewhere", "Destination": ui_sites.MOUNT, "RW": False}],
    "writable"], ids=["absent", "other-source", "writable"])
def test_without_caddy_s_read_only_mount_nothing_is_written(paths, box, monkeypatch, mounts):
    if mounts == "writable":
        mounts = [{"Source": str(paths.caddy_ui_sites), "Destination": ui_sites.MOUNT, "RW": True}]
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: mounts)
    ui_sites.legacy(paths).write_text(OLD)
    with pytest.raises(ValueError, match="does not mount"):
        ui_sites.publish(paths, NEW)
    assert _on_disk(paths) == {"old": OLD} and box.seen == []
    assert paths.caddyfile.read_text() == CADDYFILE


def test_the_caddyfile_imports_the_ui_sites_before_the_project_sites_in_place(paths, box):
    inode = paths.caddyfile.stat().st_ino
    ui_sites.publish(paths, NEW)
    ui_sites.publish(paths, NEW)
    assert paths.caddyfile.read_text() == CADDYFILE.replace(
        "import /etc/caddy/sites", "import /etc/caddy/ui-sites/*.conf\nimport /etc/caddy/sites")
    assert paths.caddyfile.stat().st_ino == inode  # Caddy's bind mount still sees it


def test_a_caddyfile_without_the_project_import_is_refused(paths, box):
    paths.caddyfile.write_text("{\n}\n")
    with pytest.raises(ValueError, match="no 'import /etc/caddy/sites"):
        ui_sites.publish(paths, NEW)
    assert paths.caddyfile.read_text() == "{\n}\n" and not os.path.lexists(ui_sites.site(paths))


def test_a_rejected_file_is_put_back_as_caddy_last_accepted_it(paths, box):
    ui_sites.publish(paths, NEW)
    box.accept = False
    with pytest.raises(CaddyConfigRejected):
        ui_sites.publish(paths, "bad {\n")
    assert _on_disk(paths) == {"new": NEW}


def test_a_first_file_caddy_rejects_is_removed(paths, box):
    box.accept = False
    with pytest.raises(CaddyConfigRejected):
        ui_sites.publish(paths, "bad {\n")
    assert _on_disk(paths) == {}
    assert sorted(os.listdir(paths.caddy_ui_sites)) == []


def test_migration_never_has_both_files_or_neither(paths, box, monkeypatch):
    old = ui_sites.legacy(paths)
    old.write_text(OLD)
    names = {str(ui_sites.site(paths)), str(old), ui_sites.NAME}
    real_rename, real_unlink, steps = os.rename, os.unlink, []

    def checked(real):
        def call(*args, **kwargs):
            real(*args, **kwargs)
            if any(str(a) in names or str(a).endswith(ui_sites.NAME) for a in args[:2]):
                on_disk = _on_disk(paths)
                steps.append(on_disk)
                assert len(on_disk) == 1, on_disk
        return call
    monkeypatch.setattr(os, "rename", checked(real_rename))
    monkeypatch.setattr(os, "unlink", checked(real_unlink))
    ui_sites.publish(paths, NEW)
    assert steps == [{"old": NEW}, {"new": NEW}]  # replaced in place, then moved
    assert box.seen == [{"old": NEW}]               # Caddy loaded it before the move
    assert _on_disk(paths) == {"new": NEW}
    st = ui_sites.site(paths).stat()
    assert stat.S_IMODE(st.st_mode) == 0o644 and (st.st_uid, st.st_gid) == ui_sites.OWNER
    assert [n for n in os.listdir(paths.caddy_ui_sites)] == [ui_sites.NAME]


def test_a_migration_caddy_rejects_puts_the_old_file_back(paths, box):
    old = ui_sites.legacy(paths)
    old.write_text(OLD)
    old.chmod(0o640)
    box.accept = False
    with pytest.raises(CaddyConfigRejected):
        ui_sites.publish(paths, "bad {\n")
    assert _on_disk(paths) == {"old": OLD} and stat.S_IMODE(old.stat().st_mode) == 0o640
    assert os.listdir(paths.caddy_ui_sites) == []


def test_a_file_replaced_during_the_move_is_written_again(paths, box, capsys):
    old = ui_sites.legacy(paths)
    old.write_text(OLD)
    planted = paths.caddy_sites / ".planted"

    def replace():  # deploy renames its own file over it after Caddy loaded ours
        box.then = None
        planted.write_text("auth.example.com {\n    reverse_proxy evil:80\n}\n")
        os.rename(planted, old)
    box.then = replace
    ui_sites.publish(paths, NEW)
    assert _on_disk(paths) == {"new": NEW}
    assert "was replaced while it moved" in capsys.readouterr().err
    assert box.seen[-1] == {"new": NEW} and len(box.seen) == 2   # reloaded on what is on disk


def test_a_link_left_in_deploys_directory_is_refused_and_nothing_moves(paths, box, tmp_path):
    target = tmp_path / "elsewhere.conf"
    target.write_text(OLD)
    ui_sites.legacy(paths).symlink_to(target)
    with pytest.raises(OSError):
        ui_sites.publish(paths, NEW)
    assert ui_sites.legacy(paths).is_symlink() and target.read_text() == OLD
    assert os.listdir(paths.caddy_ui_sites) == [] and box.seen == []


def test_a_copy_left_in_deploys_directory_later_is_removed(paths, box, capsys):
    ui_sites.publish(paths, NEW)
    ui_sites.legacy(paths).write_text(OLD)
    ui_sites.publish(paths, NEW)
    assert _on_disk(paths) == {"new": NEW} and box.seen[-1] == {"new": NEW}
    assert "WARNING: removed" in capsys.readouterr().err


def test_written_and_remove_know_both_places(paths, box):
    assert not ui_sites.written(paths) and not ui_sites.remove(paths)
    ui_sites.legacy(paths).write_text(OLD)
    assert ui_sites.written(paths)
    ui_sites.publish(paths, NEW)
    ui_sites.legacy(paths).write_text(OLD)
    assert ui_sites.remove(paths) and _on_disk(paths) == {} and not ui_sites.written(paths)


def test_caddy_mounts_the_directory_read_only_and_install_makes_it_root_s():
    compose = yaml.safe_load((REPO / "caddy" / "compose.yml").read_text())
    assert "./ui-sites:/etc/caddy/ui-sites:ro" in compose["services"]["caddy"]["volumes"]
    line = 'install -d -m 755 -o root -g root "${BOXMUNGE_ROOT}/caddy/ui-sites"'
    init_host = (REPO / "bootstrap" / "init-host.sh").read_text()
    install = (REPO / "install.sh").read_text()
    assert line in init_host and line in install
    # Before Caddy first starts (init-host) or is recreated with the mount (install).
    assert init_host.index(line) < init_host.index("docker compose -f")
    assert install.index(line) < install.index("\nrefresh_caddy\n")


def test_deploys_sites_directory_is_sticky_and_root_s_old_project_files_go_to_deploy():
    init_host = (REPO / "bootstrap" / "init-host.sh").read_text()
    install = (REPO / "install.sh").read_text()
    assert 'install -d -m 1775 -o root -g "${DEPLOY_USER}" \\\n    "${BOXMUNGE_ROOT}/caddy/sites"' in init_host
    sticky = 'install -d -m 1775 -o root -g deploy "${BOXMUNGE_ROOT}/caddy/sites"'
    sweep = ("-maxdepth 1 -type f -name '*.conf' \\\n"
             "            ! -name boxmunge-ui.conf -user root -exec chown -h deploy:deploy {} +; then\n"
             "        note_incomplete")
    assert sticky in install and sweep in install
    assert install.index("note_incomplete() {") < install.index(sweep) < install.index(sticky)
    assert install.index(sticky) < install.index("\nrefresh_caddy\n")


def test_install_checks_the_site_files_before_caddy_loads_them_itself():
    install = (REPO / "install.sh").read_text()
    refresh = install[install.index("refresh_caddy() {"):install.index("\nrefresh_caddy\n")]
    assert refresh.index("_caddy-sites-check") < refresh.index("${CADDY_UP} && return 0")
    assert 'CADDY_SITES_CHECK="$(release_venv' in install
    for script in ("caddy-issuer.sh", "caddy-acme-contact.sh"):
        call = install.index(f'bootstrap/{script}"')
        assert 'CADDY_SITES_CHECK="${CADDY_SITES_CHECK}"' in install[call - 200:call]


@pytest.mark.parametrize("mode", [0o775, 0o755, 0o3775])
def test_a_sites_directory_that_is_not_sticky_is_refused(paths, box, mode):
    ui_sites.legacy(paths).write_text(OLD)
    paths.caddy_sites.chmod(mode)
    with pytest.raises(ValueError, match="mode 1775"):
        ui_sites.publish(paths, NEW)
    assert _on_disk(paths) == {"old": OLD} and box.seen == []


def test_a_sites_directory_root_does_not_own_is_refused(paths, box, monkeypatch):
    monkeypatch.setattr(ui_sites, "_check_directory", lambda p: None)
    monkeypatch.setattr(ui_sites, "OWNER", (0, 0))
    with pytest.raises(ValueError, match="root's with mode 1775"):
        ui_sites.publish(paths, NEW)


def test_root_is_asked_to_own_the_file_on_a_box(paths, monkeypatch):
    """OWNER is root's by default, and every write passes it on."""
    assert ui_sites.OWNER == (0, 0)
    written, chowned = [], []
    monkeypatch.setattr(ui_sites, "atomic_write_bytes", lambda path, data, mode, **kw: written.append((mode, kw)))
    ui_sites._write(paths.caddy / "x.conf", "x")
    assert written == [(0o644, {"owner": (0, 0), "refuse_link": True})]
    paths.caddy_ui_sites.mkdir(parents=True)
    monkeypatch.setattr(ui_sites.os, "fchown", lambda fd, uid, gid: chowned.append((uid, gid)))
    fd = os.open(paths.caddy_ui_sites, os.O_RDONLY)
    try:
        name, _ = ui_sites._temp(fd, "x")
    finally:
        os.close(fd)
    assert chowned == [(0, 0)]
    assert stat.S_IMODE((paths.caddy_ui_sites / name).stat().st_mode) == 0o644
