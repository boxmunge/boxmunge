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

Each allowlist names call sites, "module:function" (the enclosing def,
with its class), with how many such calls there are and why they are safe.
The helper modules are scanned like any other: their few by-path calls are
listed too. A new call fails until it is converted or justified here, and
a converted one is taken off."""
from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"
_OPS = {"unlink", "rmdir", "rename", "replace", "remove", "rmtree", "removedirs", "renames"}
_TWO_SIDED = {"rename", "replace", "renames", "link"}

_DIRECT_CHILD = ("a direct child of state/ or upgrade-state/, whose own name is in root's "
                 "/opt/boxmunge: unlinking the final name never follows a link")
_ROOT_PARENT = "upgrade-root/ itself, made in root's /opt/boxmunge: no link on the way"
_DEV = "dev mode's fixture box only (apid --dev refuses a real box), never deploy's tree"
_PRIVATE_TMP = ("a root-private scratch directory (tempfile with no dir=: 0700, in root's "
                "tmp), which deploy can neither reach nor swap")
_SHELL = "the deploy shell runs as deploy: its own session and inbox/.tmp uploads, never root"
_USERNS = "root's alone (/var/lib/boxmunge-userns, /etc/docker, Docker's data root), under upgrade.lock"
_SOCKET = ("the private 0700 directory and the socket the server stages in its runtime "
           "directory, and their modes")

ALLOWED: dict[str, tuple[int, str]] = {
    "certs_retry.py:retry_locked": (1, _DIRECT_CHILD),
    "manual_update.py:record_manual": (1, _DIRECT_CHILD),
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
    "api/apid.py:run_dev": (1, "dev mode only (a fixture box, never a real one): the socket "
                               "the caller named"),
    "api/server.py:UnixHTTPServer.server_bind": (2, _SOCKET),
    "api/server.py:prepare_socket_path": (1, _SOCKET),
}

WRITES_ALLOWED: dict[str, tuple[int, str]] = {
    "api/audit_seal.py:_root_dir": (1, _ROOT_PARENT),
    "upgrade_state.py:upgrade_lock": (1, _ROOT_PARENT),
    "stash.py:create_stash": (1, "stashes/, made in root's /opt/boxmunge: no link on the way"),
    "api/dev/fixture.py:_write_caddy_log": (1, _DEV),
    "api/dev/fixture.py:_write_inbox": (2, _DEV),
    "api/dev/fixture.py:_write_jobs": (1, _DEV),
    "api/dev/fixture.py:_write_oplog": (1, _DEV),
    "api/dev/fixture.py:make_fixture": (4, _DEV),
    "api/dev/fixture_projects.py:_write_backups": (3, _DEV),
    "api/dev/fixture_projects.py:_write_dev_data": (2, _DEV),
    "api/dev/fixture_projects.py:_write_state": (1, _DEV),
    "api/dev/fixture_projects.py:write_json": (2, _DEV),
    "api/dev/fixture_projects.py:write_project": (3, _DEV),
    "api/server.py:UnixHTTPServer.server_bind": (4, _SOCKET),
    "reception.py:receive_bundle": (2, "run by the deploy shell (shell.py), as deploy, "
                                       "never as root"),
    "shell.py:handle_scp_upload": (2, _SHELL),
    "userns/images.py:_root_only_dir": (1, _USERNS),
    "userns/journal.py:_checked_dir": (1, "upgrade-root/, root's alone, under upgrade.lock"),
    "userns/switch.py:write_daemon_json": (1, _USERNS),
    "commands/autofix_upstream.py:_release_images": (1, _PRIVATE_TMP),
    "backup_offline.py:run_offline": (1, _PRIVATE_TMP),
    "commands/release_config.py:_render_scratch": (1, _PRIVATE_TMP),
    "bundle.py:extract_bundle": (2, "mkdtemp in /var/tmp (root's sticky directory: an "
                                    "unpredictable 0700 directory no other user can rename "
                                    "or enter), and tarfile's extractall into it; the tree "
                                    "is then installed by copytree_nofollow"),
    "fs_nofollow.py:_chmod_beneath": (1, "chmod of /proc/self/fd/<n>: the O_PATH descriptor "
                                         "just opened no-follow and checked"),
}

ANCHORS_ALLOWED: dict[str, tuple[int, str]] = {
    "fs_walk.py:open_dir_path": (2, "the walk's own start, and restart for an absolute link "
                                    "target: / itself"),
    "userns/walk.py:open_parent_nofollow": (1, "/ itself, then every component O_NOFOLLOW"),
}

ARCHIVES_ALLOWED: dict[str, tuple[int, str]] = {
    "commands/bundle_cmd.py:run_bundle": (2, "`boxmunge bundle` writing the caller's own "
                                             "project into the bundle it names: a developer's "
                                             "tool, never run by root on deploy's tree"),
}
_SHUTIL_WRITES = {"move", "copy", "copy2", "copyfile", "copytree"}
_OS_WRITES = {"link", "symlink", "makedirs", "mkdir", "chmod", "chown", "lchown", "utime",
              "truncate", "mkfifo", "mknod"}
_PATH_WRITES = {"symlink_to", "hardlink_to", "mkdir", "write_text", "write_bytes", "chmod",
                "lchmod", "extract", "extractall"}
_TEMPFILE = {"TemporaryDirectory", "mkdtemp", "mkstemp", "NamedTemporaryFile"}
_WRITE_FLAGS = ("O_CREAT", "O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND")
_ARCHIVE_OPENERS = {"gzip.open", "gzip.GzipFile", "tarfile.open", "tarfile.TarFile",
                    "zipfile.ZipFile", "bz2.open", "bz2.BZ2File", "lzma.open", "lzma.LZMAFile"}


def _beneath_fd(call: ast.Call, attr: str) -> bool:
    """Whether the call acts beneath a descriptor: dir_fd, or both
    src_dir_fd and dst_dir_fd for a call that takes two paths."""
    keywords = {k.arg for k in call.keywords}
    if attr in _TWO_SIDED:
        return {"src_dir_fd", "dst_dir_fd"} <= keywords
    return "dir_fd" in keywords


def _write_mode(call: ast.Call, position: int, *, literal_only: bool) -> bool:
    """Whether the open's mode writes: a literal with w, a, x or +; a mode
    computed at run time counts too, unless ``literal_only``."""
    mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if mode is None and len(call.args) > position:
        mode = call.args[position]
    if mode is None:
        return False
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        return any(c in mode.value for c in "wax+")
    return not literal_only


def _writes_by_path(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id == "open" and _write_mode(call, 1, literal_only=False)
    if not isinstance(func, ast.Attribute) or _beneath_fd(call, func.attr):
        return False
    base = ast.unparse(func.value)
    if base == "shutil":
        return func.attr in _SHUTIL_WRITES
    if base == "tempfile":
        return func.attr in _TEMPFILE and any(k.arg == "dir" for k in call.keywords)
    if base == "os":
        if func.attr == "open":
            return len(call.args) > 1 and any(f in ast.unparse(call.args[1])
                                              for f in _WRITE_FLAGS)
        return func.attr in _OS_WRITES
    if func.attr == "open":   # Path.open(mode): an opener's open(request) is not a file
        return base not in ("tarfile", "gzip", "zipfile") and _write_mode(
            call, 0, literal_only=True)
    return func.attr in _PATH_WRITES


def _by_path(call: ast.Call) -> bool:
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr not in _OPS:
        return False
    if _beneath_fd(call, func.attr):
        return False
    base = ast.unparse(func.value)
    if func.attr == "remove":
        return base == "os"
    if func.attr == "replace":   # str.replace(a, b) takes two; Path.replace one
        return base == "os" or (len(call.args) == 1 and not call.keywords
                                and not isinstance(call.args[0], ast.Constant))
    return True


def _anchor_by_path(call: ast.Call) -> bool:
    """os.open of a directory (O_DIRECTORY, O_PATH, or a *_DIR* flags
    constant) with no dir_fd: it resolves every component by path."""
    if ast.unparse(call.func) != "os.open" or len(call.args) < 2:
        return False
    if any(k.arg == "dir_fd" for k in call.keywords):
        return False
    flags = ast.unparse(call.args[1]).upper()
    return any(f in flags for f in ("O_DIRECTORY", "O_PATH", "_DIR"))


def _archive_by_path(call: ast.Call) -> bool:
    """An archive library opening a path itself (no fileobj=), or tar.add."""
    name = ast.unparse(call.func)
    if name in _ARCHIVE_OPENERS:
        return bool(call.args) and not any(k.arg == "fileobj" for k in call.keywords)
    return isinstance(call.func, ast.Attribute) and call.func.attr == "add" and (
        any(k.arg == "arcname" for k in call.keywords) or "tar" in ast.unparse(call.func.value))


class _Sites(ast.NodeVisitor):
    """Counts the calls ``rule`` matches by "module:function"."""

    def __init__(self, module: str, rule, found: Counter[str]) -> None:
        self.module, self.rule, self.found, self.scope = module, rule, found, []

    def _enter(self, node) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _enter

    def visit_Call(self, node: ast.Call) -> None:
        if self.rule(node):
            self.found[f"{self.module}:{'.'.join(self.scope) or '<module>'}"] += 1
        self.generic_visit(node)


def _found(rule=None) -> dict[str, int]:
    found: Counter[str] = Counter()
    for file in sorted(SRC.rglob("*.py")):
        module = file.relative_to(SRC).as_posix()
        _Sites(module, rule or _by_path, found).visit(ast.parse(file.read_text()))
    return dict(found)


def _differences(found: dict[str, int], allowed: dict[str, tuple[int, str]]) -> dict:
    counts = {site: n for site, (n, _why) in allowed.items()}
    return {site: (found.get(site, 0), counts.get(site, 0))
            for site in set(found) | set(counts) if found.get(site, 0) != counts.get(site, 0)}


_HINT = ("If deploy can write any directory on the way and root may run it, use fs_walk / "
         "fs_nofollow / fs_tree's helpers; otherwise record the call site, its count and why "
         "it is safe. Differences (site: found, allowed): ")


def test_every_by_path_removal_or_rename_is_justified() -> None:
    assert not _differences(_found(), ALLOWED), _HINT + str(_differences(_found(), ALLOWED))


def test_every_by_path_copy_link_or_mkdir_is_justified() -> None:
    found = _found(_writes_by_path)
    assert not _differences(found, WRITES_ALLOWED), _HINT + str(_differences(found,
                                                                              WRITES_ALLOWED))


def test_every_directory_anchor_by_path_is_justified() -> None:
    found = _found(_anchor_by_path)
    assert not _differences(found, ANCHORS_ALLOWED), _HINT + str(_differences(found,
                                                                               ANCHORS_ALLOWED))


def test_every_archive_input_by_path_is_justified() -> None:
    found = _found(_archive_by_path)
    assert not _differences(found, ARCHIVES_ALLOWED), _HINT + str(
        _differences(found, ARCHIVES_ALLOWED))


def test_every_allowlisted_site_has_a_reason() -> None:
    for allowed in (ALLOWED, WRITES_ALLOWED, ANCHORS_ALLOWED, ARCHIVES_ALLOWED):
        for site, (n, why) in allowed.items():
            assert ":" in site and n > 0 and why.strip(), site


def _sites(src: str, rule) -> dict[str, int]:
    found: Counter[str] = Counter()
    _Sites("m.py", rule, found).visit(ast.parse(src))
    return dict(found)


def test_sites_are_named_by_their_enclosing_function() -> None:
    src = ("import os\nos.unlink(p)\ndef f():\n    os.unlink(p)\n    os.unlink(q)\n"
           "class C:\n    def g(self):\n        os.rmdir(p)\n")
    assert _sites(src, _by_path) == {"m.py:<module>": 1, "m.py:f": 2, "m.py:C.g": 1}


def test_the_anchor_and_archive_rules_see_each_form() -> None:
    anchors = ["os.open(p, os.O_RDONLY | os.O_DIRECTORY)", "os.open(p, _DIR_FLAGS)",
               "os.open(p, o_path | os.O_NOFOLLOW)", "os.open(p, os.O_PATH)"]
    not_anchors = ["os.open(n, _DIR_FLAGS, dir_fd=d)", "os.open(p, os.O_RDONLY)",
                   "open_dir_path(p)"]
    archives = ["gzip.open(p, 'rb')", "gzip.GzipFile(p)", "tarfile.open(p, 'r:gz')",
                "zipfile.ZipFile(p)", "tar.add(p, arcname=n)", "t.add(p, arcname=n)",
                "bz2.open(p)", "lzma.open(p)"]
    not_archives = ["gzip.GzipFile(fileobj=f, mode='rb')", "tarfile.open(fileobj=f, mode='r:')",
                    "tar.addfile(info, f)", "seen.add(x)"]
    for src in anchors:
        assert _anchor_by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
    for src in not_anchors:
        assert not _anchor_by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
    for src in archives:
        assert _archive_by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
    for src in not_archives:
        assert not _archive_by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]


def test_the_write_rule_sees_each_form() -> None:
    counted = ["shutil.move(a, b)", "shutil.copy(a, b)", "shutil.copy2(a, b)",
               "shutil.copyfile(a, b)", "shutil.copytree(a, b)", "os.link(a, b)",
               "os.symlink(a, b)", "p.symlink_to(q)", "p.hardlink_to(q)", "p.mkdir()",
               "os.mkdir(p)", "os.makedirs(p)", "p.write_text(t)", "p.write_bytes(b)",
               "open(p, 'w')", "open(p, mode='ab')", "open(p, m)", "p.open('x')",
               "p.open(mode='r+')", "os.open(p, os.O_WRONLY | os.O_CREAT)",
               "os.open(p, os.O_RDWR)", "tempfile.mkstemp(dir=d)",
               "tempfile.TemporaryDirectory(dir=d)", "tempfile.mkdtemp(dir=d)",
               "tempfile.NamedTemporaryFile(dir=d)", "os.chmod(p, 0o600)", "os.chown(p, 0, 0)",
               "os.lchown(p, 0, 0)", "os.utime(p)", "os.truncate(p, 0)", "p.chmod(0o600)",
               "os.mkfifo(p)", "os.mknod(p)", "tar.extractall(path=d)", "tar.extract(m, d)",
               "os.link(a, b, src_dir_fd=d)", "os.link(a, b, dst_dir_fd=d)"]
    ignored = ["os.link(a, b, src_dir_fd=d, dst_dir_fd=d)", "os.symlink(t, n, dir_fd=d)",
               "os.mkdir(n, 0o700, dir_fd=d)", "mkdir_nofollow(p)", "shutil.rmtree(p)",
               "open(p)", "open(p, 'rb')", "p.open()", "opener.open(request, timeout=5)",
               "os.open(p, os.O_RDONLY)", "os.open(n, os.O_WRONLY, dir_fd=d)",
               "tempfile.mkstemp()", "tempfile.TemporaryDirectory(prefix='x')",
               "os.chmod(n, 0o600, dir_fd=d)", "gzip.open(p, 'wb')"]
    for src in counted:
        assert _writes_by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
    for src in ignored:
        assert not _writes_by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]


def test_the_rule_sees_each_form() -> None:
    """Guards the scan: each by-path form counts, each beneath-a-descriptor
    or string form does not; a two-path call counts unless both sides are
    beneath a descriptor."""
    counted = ["p.unlink()", "os.unlink(p)", "os.remove(p)", "p.rmdir()", "shutil.rmtree(p)",
               "os.rename(a, b)", "p.rename(q)", "p.replace(q)", "os.replace(a, b)",
               "os.rename(a, b, src_dir_fd=d)", "os.rename(a, b, dst_dir_fd=d)",
               "os.replace(a, b, dir_fd=d)"]
    ignored = ["os.unlink(n, dir_fd=d)", "os.rename(a, b, src_dir_fd=d, dst_dir_fd=d)",
               "shutil.rmtree(n, dir_fd=d)", "s.replace('a', 'b')", "items.remove(x)",
               "t.replace(tzinfo=z)"]
    for src in counted:
        assert _by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
    for src in ignored:
        assert not _by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
