# SPDX-License-Identifier: Apache-2.0
"""No by-path removal, rename, copy, link, mkdir or file write in src/ goes unreviewed.

A removal or rename by path (Path.unlink, os.unlink, os.remove, rmdir,
shutil.rmtree, os.rename, Path.rename, a one-argument Path.replace) resolves
every directory on the way, so a link deploy swaps in for one (state/
image_pins, projects/<p>/.releases) makes root remove or move a file
elsewhere. Root's code uses fs_nofollow.unlink_nofollow, fs_tree
(rmtree_nofollow, remove_nofollow, rmdir_nofollow, rename_nofollow) or the
fileutil durable_* helpers, which act beneath a descriptor of the directory
(open_dir_path). A call with dir_fd/src_dir_fd/dst_dir_fd already acts beneath
a descriptor and is not counted.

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
copytree_nofollow, mkstemp_beneath, working_in), fs_nofollow
(mkdir_p_deploy, chmod_nofollow, open_regular_nofollow) or
fileutil.atomic_write_* instead, or root-private scratch from tempfile with
no dir= (0700, in root's tmp).

ALLOWED lists, per module, the by-path calls left and why each is safe. The
count must match exactly: a new one fails until it is converted or justified
here, and a converted one is taken off."""
from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"
_OPS = {"unlink", "rmdir", "rename", "replace", "remove", "rmtree", "removedirs", "renames"}
_FD_KEYWORDS = {"dir_fd", "src_dir_fd", "dst_dir_fd"}
# The descriptor-relative implementations themselves.
_HELPERS = {"fs_nofollow.py", "fs_tree.py"}

_DIRECT_CHILD = ("a direct child of state/ or upgrade-state/, whose own name is in root's "
                 "/opt/boxmunge: unlinking the final name never follows a link")
ALLOWED: dict[str, tuple[int, str]] = {
    "certs_retry.py": (1, _DIRECT_CHILD),
    "manual_update.py": (1, _DIRECT_CHILD),
    "upgrade_state.py": (1, _DIRECT_CHILD),
    "commands/auto_update_cmd.py": (1, "upgrade-root/, root's alone (0700)"),
    "userns/images.py": (2, "the migration's image tars in /var/lib/boxmunge-userns, "
                            "root's alone, under upgrade.lock"),
    "userns/marker.py": (1, "the migration marker in root's /opt/boxmunge"),
    "userns/switch.py": (2, "Docker's data root and /etc/docker/daemon.json: root's alone, "
                            "under upgrade.lock"),
    "userns/volumes.py": (1, "Docker's volume directories, root's alone, under upgrade.lock"),
    "shell.py": (3, "the deploy shell runs as deploy: its own session and inbox/.tmp "
                    "uploads, never as root"),
    "supply_chain/verify.py": (1, "a private temporary home this process made with mkdtemp"),
    "api/apid.py": (1, "dev mode only (a fixture box, never a real one): the socket the "
                       "caller named"),
    "api/server.py": (3, "the socket and the private 0700 directory the server made to stage "
                         "it, in its runtime directory"),
}


_ROOT_PARENT = "upgrade-root/ itself, made in root's /opt/boxmunge: no link on the way"
_DEV = "dev mode's fixture box only (apid --dev refuses a real box), never deploy's tree"
_PRIVATE_TMP = ("a file in a root-private scratch directory (tempfile with no dir=: 0700, "
                "in root's tmp), which deploy can neither reach nor swap")
WRITES_ALLOWED: dict[str, tuple[int, str]] = {
    "api/audit_seal.py": (1, _ROOT_PARENT),
    "lock_file.py": (1, _ROOT_PARENT),
    "upgrade_state.py": (1, _ROOT_PARENT),
    "stash.py": (1, "stashes/, made in root's /opt/boxmunge: no link on the way"),
    "api/dev/fixture.py": (9, _DEV),
    "api/dev/fixture_projects.py": (11, _DEV),
    "api/server.py": (4, "the private 0700 directory and the socket the server stages in "
                         "its runtime directory, and their modes"),
    "reception.py": (2, "run by the deploy shell (shell.py), as deploy, never as root"),
    "shell.py": (2, "the deploy shell runs as deploy: its own inbox/.tmp"),
    "userns/images.py": (1, "/var/lib/boxmunge-userns, root's alone, under upgrade.lock"),
    "userns/journal.py": (1, "upgrade-root/, root's alone, under upgrade.lock"),
    "userns/switch.py": (1, "/etc/docker, root's alone, under upgrade.lock"),
    "commands/autofix_upstream.py": (1, _PRIVATE_TMP),
    "backup_offline.py": (1, _PRIVATE_TMP),
    "commands/release_config.py": (1, _PRIVATE_TMP),
    "bundle.py": (1, "extractall(path=\".\") inside fs_tree.working_in(dest): every name "
                     "it makes is beneath dest's descriptor"),
}
_SHUTIL_WRITES = {"move", "copy", "copy2", "copyfile", "copytree"}
_OS_WRITES = {"link", "symlink", "makedirs", "mkdir", "chmod", "chown", "lchown", "utime",
              "truncate", "mkfifo", "mknod"}
_PATH_WRITES = {"symlink_to", "hardlink_to", "mkdir", "write_text", "write_bytes", "chmod",
                "lchmod", "extract", "extractall"}
_TEMPFILE = {"TemporaryDirectory", "mkdtemp", "mkstemp", "NamedTemporaryFile"}
_WRITE_FLAGS = ("O_CREAT", "O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND")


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
    if any(k.arg in _FD_KEYWORDS for k in call.keywords):
        return False
    if isinstance(func, ast.Name):
        return func.id == "open" and _write_mode(call, 1, literal_only=False)
    if not isinstance(func, ast.Attribute):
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
    if any(k.arg in _FD_KEYWORDS for k in call.keywords):
        return False
    base = ast.unparse(func.value)
    if func.attr == "remove":
        return base == "os"
    if func.attr == "replace":   # str.replace(a, b) takes two; Path.replace one
        return base == "os" or (len(call.args) == 1 and not call.keywords
                                and not isinstance(call.args[0], ast.Constant))
    return True


def _found(rule=None) -> dict[str, int]:
    rule = rule or _by_path
    found: Counter[str] = Counter()
    for file in sorted(SRC.rglob("*.py")):
        module = file.relative_to(SRC).as_posix()
        if module in _HELPERS:
            continue
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.Call) and rule(node):
                found[module] += 1
    return dict(found)


def test_every_by_path_removal_or_rename_is_justified() -> None:
    found = _found()
    allowed = {m: n for m, (n, _why) in ALLOWED.items()}
    assert found == allowed, (
        "a removal or rename by path changed. If deploy can write any directory on the "
        "way and root may run it, use fs_nofollow.unlink_nofollow or fs_tree's helpers; "
        "otherwise record the count and why it is safe in ALLOWED. Differences: "
        f"{ {m: (found.get(m, 0), allowed.get(m, 0)) for m in set(found) | set(allowed) if found.get(m, 0) != allowed.get(m, 0)} }")


def test_every_by_path_copy_link_or_mkdir_is_justified() -> None:
    found = _found(_writes_by_path)
    allowed = {m: n for m, (n, _why) in WRITES_ALLOWED.items()}
    assert found == allowed, (
        "a write, copy, move, link or mkdir by path changed. If deploy can write any directory on "
        "the way and root may run it, use fs_tree's helpers or mkdir_p_deploy; otherwise "
        "record the count and why it is safe in WRITES_ALLOWED. Differences: "
        f"{ {m: (found.get(m, 0), allowed.get(m, 0)) for m in set(found) | set(allowed) if found.get(m, 0) != allowed.get(m, 0)} }")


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
               "os.mkfifo(p)", "os.mknod(p)", "tar.extractall(path=d)", "tar.extract(m, d)"]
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
    or string form does not."""
    counted = ["p.unlink()", "os.unlink(p)", "os.remove(p)", "p.rmdir()", "shutil.rmtree(p)",
               "os.rename(a, b)", "p.rename(q)", "p.replace(q)", "os.replace(a, b)"]
    ignored = ["os.unlink(n, dir_fd=d)", "os.rename(a, b, src_dir_fd=d, dst_dir_fd=d)",
               "shutil.rmtree(n, dir_fd=d)", "s.replace('a', 'b')", "items.remove(x)",
               "t.replace(tzinfo=z)"]
    for src in counted:
        assert _by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
    for src in ignored:
        assert not _by_path(ast.parse(src).body[0].value), src   # type: ignore[attr-defined]
