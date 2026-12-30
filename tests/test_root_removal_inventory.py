# SPDX-License-Identifier: Apache-2.0
"""No by-path removal, rename, copy, link, mkdir, file write, directory
anchor or archive input in src/ goes unreviewed.

A removal or rename by path (Path.unlink, os.unlink, os.remove, rmdir,
shutil.rmtree, os.rename, Path.rename, a one-argument Path.replace) resolves
every directory on the way, so a link deploy swaps in for one (state/
image_pins, projects/<p>/.releases) makes root remove or move a file
elsewhere. Root's code uses fs_nofollow.unlink_nofollow, fs_tree
(rmtree_nofollow, remove_nofollow, rmdir_nofollow, rename_nofollow) or the
fileutil durable_* helpers, which act beneath a descriptor of the directory
(fs_walk.open_dir_path). A call acting beneath a descriptor is not counted:
dir_fd for one path, both src_dir_fd and dst_dir_fd for two (a rename or
link with only one side beneath a descriptor still resolves the other by
path).

WRITES_ALLOWED does the same for every call that makes or writes a name
by path: shutil.move/copy/copy2/copyfile/copytree, os.link, os.symlink,
Path.symlink_to/hardlink_to, mkdir/makedirs, Path.write_text/write_bytes,
open() or Path.open() with a write mode, os.open with a create or write
flag, tempfile's TemporaryDirectory/mkdtemp/mkstemp/NamedTemporaryFile
given dir=, os.chmod/chown/lchown/utime/truncate, Path.chmod, os.mkfifo/
mknod, and a tar or zip extract/extractall. A copy or move by path is worse
than a rename: shutil.move falls back to a copy across filesystems, and the
copy opens its destination following a link. Root's code uses fs_tree
(rename_nofollow, link_nofollow, symlink_nofollow, mkdir_nofollow,
copytree_nofollow, mkstemp_beneath), fs_nofollow (mkdir_p_deploy,
chmod_nofollow, open_regular_nofollow) or fileutil.atomic_write_* instead,
or root-private scratch from tempfile with no dir= (0700, in root's tmp).

ANCHORS_ALLOWED covers a directory opened by path (os.open with
O_DIRECTORY or O_PATH, no dir_fd): even opened read-only, it can anchor a
later destructive call, and the open resolves every component on the way.
Root's code gets anchors from fs_walk.open_dir_path or open_dir_beneath.
ARCHIVES_ALLOWED covers an archive library given a path (gzip.open,
tarfile.open, zipfile.ZipFile, ... without fileobj=) and tar.add, each a
hidden pathname open that follows links and can block on a FIFO. Root's
code opens the input with open_regular_nofollow and hands the stream over.

COMMANDS_ALLOWED covers, coarsely, any call given an argv list whose
first word is rm, mv, cp, ln, chmod, chown, install, mkdir or tar: those
tools resolve their paths themselves.

The rules live in tests/root_inventory_rules.py. A descriptor keyword set
to the constant None is by path; os.open flags not spelt out as os.O_*
constants count for both the write and the anchor rule; a function
imported by name (`from os import unlink as rm`) or reached through
getattr(os|shutil, "...") is judged as the call it is.

Each allowlist names call sites, "module:function" (the enclosing def,
with its class), with how many such calls there are and why they are safe.
The helper modules are scanned like any other: their few by-path calls are
listed too. A new call fails until it is converted or justified here, and
a converted one is taken off."""
from __future__ import annotations

import ast

import pytest

from tests.root_inventory_rules import (
    anchor_by_path, archive_by_path, by_path, command_by_path, found, normalise, sites,
    writes_by_path,
)

_DIRECT_CHILD = ("a direct child of state/ or upgrade-state/, whose own name is in root's "
                 "/opt/boxmunge: unlinking the final name never follows a link")
_ROOT_PARENT = "upgrade-root/ itself, made in root's /opt/boxmunge: no link on the way"
_DEV = "dev mode's fixture box only (apid --dev refuses a real box), never deploy's tree"
_PRIVATE_TMP = ("inside a root-private scratch directory this process made with tempfile "
                "(0700, in root's tmp), which deploy can neither reach nor swap")
_SHELL = "the deploy shell runs as deploy: its own session and inbox/.tmp uploads, never root"
_USERNS = "root's alone (/var/lib/boxmunge-userns, /etc/docker, Docker's data root), under upgrade.lock"
_AUDIT = ("logs/ is a direct child of root's /opt/boxmunge, opened "
          "O_NOFOLLOW|O_NONBLOCK with a regular-file check")
_DAEMON_JSON = ("/etc/docker/daemon.json, root's alone, read-only with no-follow flags held "
                "in a name")
_HTTP = "an HTTP opener's open(request), not a file"
_SOCKET = ("the private 0700 directory and the socket the server stages in its runtime "
           "directory, and their modes")

_ROOT_CONF = ("a file in a directory only root writes (caddy/ is root:deploy 0750, "
              "/etc/crowdsec is root's): no link on the way")

_THEME_STDIN = ("runs only as deploy (root refuses ui theme install -): it unpacks stdin into a private mkdtemp directory of its own and renames and removes only inside it")
ALLOWED: dict[str, tuple[int, str]] = {
    "aide_rebaseline.py:_first_build": (5, "as rebaseline: the first build's mark in upgrade-root/, and its own new database file and private aide.conf copy in /var/lib/aide"),
    "aide_rebaseline.py:rebaseline": (5, "the first build's mark in upgrade-root/, root's alone (0700); and AIDE's database directory /var/lib/aide (root and _aide only, from Debian's aide package): its own new database file and private aide.conf copy beside database_in, which comes from root's aide.conf"),
    "crowdsec_files.py:sync_file": (2, _ROOT_CONF),
    "crowdsec_files.py:restorer.restore": (4, _ROOT_CONF),
    "fail2ban_trust.py:_clear_scratch": (1, "real directories named .boxmunge-fail2ban-* in root's /etc: only root makes entries there"),
    "fail2ban_trust.py:_proven_text": (2, "a private copy it made with mkdtemp in root's /etc: only root writes there"),
    "certs_retry.py:retry_locked": (1, _DIRECT_CHILD),
    "manual_update.py:record_manual": (3, _DIRECT_CHILD),
    "upgrade_state.py:clear_probation": (1, _DIRECT_CHILD),
    "commands/auto_update_cmd.py:run_auto_update": (1, "upgrade-root/, root's alone (0700)"),
    "userns/images.py:remove_tars": (1, _USERNS),
    "userns/images.py:save_all": (1, _USERNS),
    "userns/marker.py:clear_marker": (1, "the migration marker in root's /opt/boxmunge"),
    "userns/switch.py:remove_docker_tree": (1, _USERNS),
    "userns/switch.py:write_daemon_json": (1, _USERNS),
    "userns/volumes.py:move": (1, _USERNS),
    "shell.py:_sweep_abandoned_uploads": (2, _SHELL),
    "shell.py:handle_scp_upload": (1, _SHELL),
    "supply_chain/verify.py:verify_image": (1, "a private temporary home this process made "
                                               "with mkdtemp"),
    "api/server.py:UnixHTTPServer.server_bind": (2, _SOCKET),
    "api/server.py:prepare_socket_path": (1, _SOCKET),
    "ui_theme_deploy.py:stdin_package": (2, _THEME_STDIN),
}

_MANIFEST_CHECK = ("the author-run manifest checker (python -m boxmunge.plugin_manifest PATH / admin_manifest PATH) opens read-only the one file its caller names on the command line, on the caller's own machine; it writes nothing and never runs from a root service on a deploy-writable path")
WRITES_ALLOWED: dict[str, tuple[int, str]] = {
    "aide_rebaseline.py:rebaseline": (2, "AIDE's database directory /var/lib/aide (root and _aide only, from Debian's aide package); paths come from root's aide.conf"),
    "aide_rebaseline.py:_first_build": (2, "as rebaseline: its own new database file and private aide.conf copy in /var/lib/aide (root and _aide only)"),
    "aide_rebaseline.py:_write_config": (1, "mkstemp (O_EXCL, 0600) of the private aide.conf copy in AIDE's database directory /var/lib/aide (root and _aide only)"),
    "ui_theme_deploy.py:stdin_package": (2, _THEME_STDIN),
    "plugin_source.py:_staging": (1, "mkdtemp makes an unpredictable root-owned 0700 parent in "
        "/var/tmp (root-owned sticky directory); mode becomes 0711, still without deploy write "
        "access, and deploy cannot replace that parent. Only its "
        "stage child is handed to deploy, through held descriptors; root reads below stage "
        "through no-follow directory and regular-file descriptors"),
    "plugin_source.py:build_source": (1, "mkdtemp makes a root-owned 0700 snapshot under "
        "upgrade-root/, whose root ownership and lack of other writers open_root_lock checked "
        "before this call; deploy cannot enter, rename or replace the snapshot or its parent"),
    "manifest_check.py:_read": (1, _MANIFEST_CHECK),
    "api/ui_api.py:UiService._call": (1, "Sessions.touch refreshes a login session, not Path.touch; "
                                       "Sessions._write uses atomic_write_text with refuse_link=True"),
    "build_local_images.py:contexts": (1, "mkdtemp makes unique 0700 disk scratch in the "
        "caller's ~/.cache/boxmunge-build (home from the user database, so root's is under /root, "
        "never deploy's tree), each component checked to be the caller's and writable by no one "
        "else. Parent opens, export writes and cleanup use no-follow helpers"),
    "crowdsec_files.py:sync_file": (2, _ROOT_CONF),
    "crowdsec_files.py:restorer.restore": (3, _ROOT_CONF),
    "fail2ban_trust.py:_proven_text": (4, "a private copy it made with mkdtemp in root's /etc: only root writes there"),
    "project_builder.py:_create_worker": (2, "the build worker's subordinate-id files, new names in "
                                             "a private directory this process made with tempfile (0700)"),
    "cdn_trust.py:write_in_place": (1, _ROOT_CONF),
    "alert_channels/status.py:record": (1, "state/.mkdir(exist_ok=True): state/ sits in "
        "/opt/boxmunge, which only root writes, so deploy cannot plant a link at that name; "
        "on a box it already exists and nothing is made (bare test roots only). The record "
        "itself is written by atomic_write_bytes, which refuses a linked directory"),
    "ui_sites.py:_ensure_import": (1, _ROOT_CONF),  # the Caddyfile, in place
    "api/audit_seal.py:_root_dir": (1, _ROOT_PARENT),
    "upgrade_state.py:upgrade_lock": (1, _ROOT_PARENT),
    "upgrade_state.py:ensure_upgrade_root": (1, _ROOT_PARENT),
    "crowdsec_online.py:touch_unreadable": (1, "the record's time in upgrade-root/, root's alone (0700, checked by read); follow_symlinks=False"),
    "stash.py:create_stash": (1, "stashes/, made in root's /opt/boxmunge: no link on the way"),
    "api/dev/fixture.py:_write_caddy_log": (1, _DEV),
    "api/dev/fixture.py:_write_inbox": (2, _DEV),
    "api/dev/fixture.py:_write_jobs": (1, _DEV),
    "api/dev/fixture.py:_write_oplog": (1, _DEV),
    "api/dev/fixture.py:make_fixture": (4, _DEV),
    "api/dev/fixture_projects.py:_write_backups": (3, _DEV),
    "api/dev/fixture_projects.py:_write_dev_data": (2, _DEV),
    "api/dev/fixture_projects.py:_write_state": (4, _DEV),
    "api/dev/fixture_projects.py:write_json": (2, _DEV),
    "api/dev/fixture_projects.py:write_project": (3, _DEV),
    "api/server.py:UnixHTTPServer.server_bind": (4, _SOCKET),
    "reception.py:receive_bundle": (2, "run by the deploy shell (shell.py), as deploy, "
                                       "never as root"),
    "shell.py:handle_scp_upload": (2, _SHELL),
    "shell_history.py:ShellHistory._save": (1, "the deploy shell runs as deploy, never root; the "
                                               "history file is in deploy's own home, opened "
                                               "O_NOFOLLOW, mode 0600"),
    "userns/images.py:_root_only_dir": (1, _USERNS),
    "userns/journal.py:_checked_dir": (1, "upgrade-root/, root's alone, under upgrade.lock"),
    "root_record.py:dir_ok": (1, "upgrade-root/, root's alone, made 0700 if missing"),
    "userns/switch.py:write_daemon_json": (1, _USERNS),
    "commands/autofix_upstream.py:_release_images": (1, _PRIVATE_TMP),
    "backup_offline.py:run_offline": (1, _PRIVATE_TMP),
    "commands/release_config.py:_render_scratch": (1, _PRIVATE_TMP),
    "commands/deploy_window_git.py:commit_tree": (1, "mkdtemp in /var/tmp, as "
                                                  "bundle.extract_bundle's; the commit is "
                                                  "materialised below it by descriptors"),
    "release_pin.py:private_copy": (2, "mkdtemp in /var/tmp, as bundle.extract_bundle's, and "
                                       "the copy created in it"),
    "bundle.py:extract_bundle": (2, "mkdtemp in /var/tmp (root's sticky directory: an "
                                    "unpredictable 0700 directory no other user can rename "
                                    "or enter), and tarfile's extractall into it; the tree "
                                    "is then installed by copytree_nofollow"),
    "api/audit.py:AuditLog.append": (1, _AUDIT),
    "userns/switch.py:read_daemon_json": (1, _DAEMON_JSON),
    "fs_walk.py:open_dir_path": (2, "/ itself, opened read-only to start the walk (flags in "
                                    "a name, so the write rule cannot read them)"),
    "userns/walk.py:open_parent_nofollow": (1, "/ itself, opened read-only (flags in a name)"),
    "cve/kev_http.py:_open": (1, _HTTP),
    "http_read.py:Deadline.open": (1, _HTTP),
    "upgrade_discovery.py:_endpoint_answer": (1, _HTTP),
    "upgrade_discovery.py:_github_releases": (1, _HTTP),
    "webhooks.py:fire_webhook": (1, _HTTP),
    "fs_nofollow.py:_chmod_beneath": (1, "chmod of /proc/self/fd/<n>: the O_PATH descriptor "
                                         "just opened no-follow and checked"),
}

ANCHORS_ALLOWED: dict[str, tuple[int, str]] = {
    "manifest_check.py:_read": (1, _MANIFEST_CHECK),
    "api/audit.py:AuditLog.append": (1, _AUDIT),
    "userns/switch.py:read_daemon_json": (1, _DAEMON_JSON),
    "fs_walk.py:open_dir_path": (2, "the walk's own start, and restart for an absolute link "
                                    "target: / itself"),
    "userns/walk.py:open_parent_nofollow": (1, "/ itself, then every component O_NOFOLLOW"),
    "traffic_shield/caddy_metrics.py:fetch": (1, "Caddy's metrics socket, O_PATH|O_NOFOLLOW: must "
                                                 "be a socket, only connected to, never an anchor"),
}

COMMANDS_ALLOWED: dict[str, tuple[int, str]] = {
    "userns/orphans.py:_archive": (1, "GNU tar reads a canonical plain-local orphan's data "
        "below protected ancestors and writes a new 0600 partial in a checked root-only "
        "0700 archive directory, under upgrade.lock"),
    "userns/orphans.py:_checked_archive": (1, "GNU tar only lists an archive in the checked "
        "root-only 0700 archive directory; opened no-follow and checked root-owned "
        "regular 0600 before verification"),
    "userns/orphans.py:gnu_tar_problem": (1, "tar --version only: no path is read or written"),
    "offsite_probe.py:_remove": (1, "rm -f of the probe's temp config inside the "
        "boxmunge-system container's private /tmp tmpfs, run as deploy in the container: no "
        "host path is touched"),
    "identity/gate_probe_sandbox.py:_cleanup": (1, "docker rm -f of the probe's own container, "
        "by name: rm is docker's subcommand, and no host path is named"),
}

ARCHIVES_ALLOWED: dict[str, tuple[int, str]] = {
    "commands/bundle_cmd.py:run_bundle": (2, "`boxmunge bundle` writing the caller's own "
                                             "project into the bundle it names: a developer's "
                                             "tool, never run by root on deploy's tree"),
}

# Descriptor-only removals need no by-path exception; keep their boundaries explicit.
PINNED_REMOVALS = {
    'app_keys_fs.py:KeyFiles.clear_runtime':
        'repair/uid-change: pinned socket directory, no-follow stat, non-directories only; test_app_keys_ensure.py',
}


@pytest.mark.parametrize('site', PINNED_REMOVALS)
def test_pinned_removals_stay_beneath_descriptors(site):
    assert _found().get(site, 0) == 0, PINNED_REMOVALS[site]


def _found(rule=by_path) -> dict[str, int]:
    return found(rule)


def _differences(found: dict[str, int], allowed: dict[str, tuple[int, str]]) -> dict:
    counts = {site: n for site, (n, _why) in allowed.items()}
    return {site: (found.get(site, 0), counts.get(site, 0))
            for site in set(found) | set(counts) if found.get(site, 0) != counts.get(site, 0)}


_HINT = ("If deploy can write any directory on the way and root may run it, use fs_walk / "
         "fs_nofollow / fs_tree's helpers; otherwise record the call site, its count and why "
         "it is safe. Differences (site: found, allowed): ")


def test_every_by_path_removal_or_rename_is_justified() -> None:
    assert not _differences(_found(), ALLOWED), _HINT + str(_differences(_found(), ALLOWED))


@pytest.mark.parametrize("rule, allowed", [
    (writes_by_path, "WRITES_ALLOWED"), (anchor_by_path, "ANCHORS_ALLOWED"),
    (archive_by_path, "ARCHIVES_ALLOWED"), (command_by_path, "COMMANDS_ALLOWED"),
], ids=["writes", "anchors", "archives", "commands"])
def test_every_other_by_path_call_is_justified(rule, allowed) -> None:
    diff = _differences(_found(rule), globals()[allowed])
    assert not diff, f"{allowed}: " + _HINT + str(diff)


def test_every_allowlisted_site_has_a_reason() -> None:
    for allowed in (ALLOWED, WRITES_ALLOWED, ANCHORS_ALLOWED, ARCHIVES_ALLOWED,
                    COMMANDS_ALLOWED):
        for site, (n, why) in allowed.items():
            assert ":" in site and n > 0 and why.strip(), site


def test_sites_are_named_by_their_enclosing_function() -> None:
    src = ("import os\nos.unlink(p)\ndef f():\n    os.unlink(p)\n    os.unlink(q)\n"
           "class C:\n    def g(self):\n        os.rmdir(p)\n")
    assert sites(src, by_path) == {"m.py:<module>": 1, "m.py:f": 2, "m.py:C.g": 1}


@pytest.mark.parametrize("src, rule", [
    ("from os import unlink\nunlink(p)", by_path),
    ("from os import unlink as rm\nrm(p)", by_path),
    ("from shutil import rmtree\nrmtree(p)", by_path),
    ("from shutil import copy2 as cp\ncp(a, b)", writes_by_path),
    ("from tempfile import mkdtemp\nmkdtemp(dir=d)", writes_by_path),
    ("from io import open as o\no(p, 'w')", writes_by_path),
    ("getattr(os, 'unlink')(p)", by_path),
    ("getattr(shutil, 'rmtree')(p)", by_path),
    ("getattr(os, 'chmod')(p, 0o600)", writes_by_path),
    ("getattr(os, 'open')(p, os.O_WRONLY | os.O_CREAT)", writes_by_path),
    ("getattr(os, 'open')(p, os.O_RDONLY | os.O_DIRECTORY)", anchor_by_path),
    ("import os as o\no.unlink(p)", by_path),
    ("import shutil as sh\nsh.copy(a, b)", writes_by_path),
    ("import os as o\no.open(p, o.O_WRONLY)", writes_by_path),
    ("rm = os.unlink\nrm(p)", by_path),
    ("import os as o\nrm = o.unlink\ndef f():\n    rm(p)", by_path),
    ("mk = os.makedirs\nmk(p)", writes_by_path),
], ids=lambda v: v if isinstance(v, str) else "")
def test_an_alias_does_not_hide_a_call(src, rule) -> None:
    assert sum(sites(src, rule).values()) == 1, src


def test_an_unrelated_import_is_not_resolved() -> None:
    assert sites("from json import dump\ndump(x, f)", writes_by_path) == {}
    assert sites("import json as o\no.dump(x, f)", writes_by_path) == {}
    assert sites("getattr(os, 'unlink')(p, dir_fd=d)", by_path) == {}


def _call(src: str) -> ast.Call:
    return normalise(ast.parse(src).body[0].value)   # type: ignore[attr-defined]


def _check(rule, counted: list[str], ignored: list[str]) -> None:
    for src in counted:
        assert rule(_call(src)), src
    for src in ignored:
        assert not rule(_call(src)), src


def test_the_anchor_rule_sees_each_form() -> None:
    _check(anchor_by_path,
           ["os.open(p, os.O_RDONLY | os.O_DIRECTORY)", "os.open(p, _DIR_FLAGS)",
            "os.open(p, o_path | os.O_NOFOLLOW)", "os.open(p, os.O_PATH)", "os.open(p, flags)",
            "os.open(p, os.O_RDONLY | os.O_DIRECTORY, dir_fd=None)"],
           ["os.open(n, _DIR_FLAGS, dir_fd=d)", "os.open(p, os.O_RDONLY)",
            "os.open(p, os.O_RDONLY | os.O_CLOEXEC)", "open_dir_path(p)"])


def test_the_archive_rule_sees_each_form() -> None:
    _check(archive_by_path,
           ["gzip.open(p, 'rb')", "gzip.GzipFile(p)", "tarfile.open(p, 'r:gz')",
            "zipfile.ZipFile(p)", "tar.add(p, arcname=n)", "t.add(p, arcname=n)", "tar.add(p)",
            "bz2.open(p)", "lzma.open(p)"],
           ["gzip.GzipFile(fileobj=f, mode='rb')", "tarfile.open(fileobj=f, mode='r:')",
            "tar.addfile(info, f)", "seen.add(x)"])


def test_the_command_rule_sees_each_form() -> None:
    _check(command_by_path,
           ["subprocess.run(['rm', '-rf', p])", "subprocess.run(['/bin/mv', a, b])",
            "subprocess.check_call(('cp', a, b))", "run_helper(['chown', 'x', p])",
            "subprocess.run(['install', '-d', p])", "subprocess.run(['tar', 'xf', p])",
            "subprocess.Popen(['ln', '-s', a, b])", "subprocess.run(['chmod', '600', p])",
            "subprocess.run(['mkdir', p])"],
           ["subprocess.run(['docker', 'ps'])", "subprocess.run(argv)", "f([])",
            "subprocess.run(['git', 'rm', p])"])


def test_the_write_rule_sees_each_form() -> None:
    _check(writes_by_path,
           ["shutil.move(a, b)", "shutil.copy(a, b)", "shutil.copy2(a, b)",
            "shutil.copyfile(a, b)", "shutil.copytree(a, b)", "shutil.chown(p, 'u')",
            "shutil.copystat(a, b)", "shutil.copymode(a, b)", "shutil.unpack_archive(a, d)",
            "os.link(a, b)", "os.symlink(a, b)", "p.symlink_to(q)", "p.hardlink_to(q)",
            "p.mkdir()", "os.mkdir(p)", "os.makedirs(p)", "p.write_text(t)",
            "p.write_bytes(b)", "p.touch()", "open(p, 'w')", "open(p, mode='ab')", "open(p, m)",
            "io.open(p, 'w')", "builtins.open(p, 'a')", "p.open('x')", "p.open(mode='r+')",
            "p.open(m)", "p.open(mode=m)", "os.open(p, os.O_WRONLY | os.O_CREAT)",
            "os.open(p, os.O_RDWR)", "os.open(p, flags)", "tempfile.mkstemp(dir=d)",
            "tempfile.mkstemp('', 'x', d)", "tempfile.mkdtemp('', 'x', d)",
            "tempfile.TemporaryDirectory('', 'x', d)",
            "tempfile.NamedTemporaryFile('w', -1, None, None, '', 'x', d)",
            "tempfile.TemporaryDirectory(dir=d)", "tempfile.mkdtemp(dir=d)",
            "tempfile.NamedTemporaryFile(dir=d)", "os.chmod(p, 0o600)", "os.chown(p, 0, 0)",
            "os.lchown(p, 0, 0)", "os.utime(p)", "os.truncate(p, 0)", "p.chmod(0o600)",
            "os.chflags(p, 0)", "os.setxattr(p, k, v)", "os.removexattr(p, k)",
            "os.mkfifo(p)", "os.mknod(p)", "tar.extractall(path=d)", "tar.extract(m, d)",
            "os.link(a, b, src_dir_fd=d)", "os.link(a, b, dst_dir_fd=d)",
            "os.mkdir(n, dir_fd=None)", "os.link(a, b, src_dir_fd=d, dst_dir_fd=None)",
            "opener.open(request, timeout=5)"],
           ["os.link(a, b, src_dir_fd=d, dst_dir_fd=d)", "os.symlink(t, n, dir_fd=d)",
            "os.mkdir(n, 0o700, dir_fd=d)", "mkdir_nofollow(p)", "shutil.rmtree(p)",
            "open(p)", "open(p, 'rb')", "io.open(p)", "p.open()", "p.open('rb')",
            "os.open(p, os.O_RDONLY)", "os.open(n, os.O_WRONLY, dir_fd=d)",
            "tempfile.mkstemp()", "tempfile.mkstemp('', 'x')",
            "tempfile.TemporaryDirectory(prefix='x')", "os.chmod(n, 0o600, dir_fd=d)",
            "gzip.open(p, 'wb')"])


def test_the_rule_sees_each_form() -> None:
    """Each by-path form counts, each beneath-a-descriptor or string form
    does not; a two-path call counts unless both sides are beneath a
    descriptor, and a descriptor keyword set to None is by path."""
    _check(by_path,
           ["p.unlink()", "os.unlink(p)", "os.remove(p)", "p.rmdir()", "shutil.rmtree(p)",
            "os.rename(a, b)", "p.rename(q)", "p.replace(q)", "os.replace(a, b)",
            "os.rename(a, b, src_dir_fd=d)", "os.rename(a, b, dst_dir_fd=d)",
            "os.replace(a, b, dir_fd=d)", "os.unlink(n, dir_fd=None)",
            "os.rename(a, b, src_dir_fd=None, dst_dir_fd=None)", "shutil.rmtree(n, dir_fd=None)"],
           ["os.unlink(n, dir_fd=d)", "os.rename(a, b, src_dir_fd=d, dst_dir_fd=d)",
            "shutil.rmtree(n, dir_fd=d)", "s.replace('a', 'b')", "items.remove(x)",
            "t.replace(tzinfo=z)"])
