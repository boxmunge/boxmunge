# SPDX-License-Identifier: Apache-2.0
"""No by-path removal, rename, copy, link or mkdir in src/ goes unreviewed.

A removal or rename by path (Path.unlink, os.unlink, os.remove, rmdir,
shutil.rmtree, os.rename, Path.rename, a one-argument Path.replace) resolves
every directory on the way, so a link deploy swaps in for one (state/
image_pins, projects/<p>/.releases) makes root remove or move a file
elsewhere. Root's code uses fs_nofollow.unlink_nofollow, fs_tree
(rmtree_nofollow, remove_nofollow, rmdir_nofollow, rename_nofollow) or the
fileutil durable_* helpers, which act beneath a descriptor of the directory
(open_dir_path). A call with dir_fd/src_dir_fd/dst_dir_fd already acts beneath
a descriptor and is not counted.

WRITES_ALLOWED does the same for the calls that make a name by path:
shutil.move/copy/copy2/copyfile/copytree, os.link, os.symlink,
Path.symlink_to/hardlink_to and mkdir/makedirs. A copy or move by path is
worse than a rename: shutil.move falls back to a copy across filesystems,
and the copy opens its destination following a link. Root's code uses
fs_tree (rename_nofollow, link_nofollow, symlink_nofollow, mkdir_nofollow,
copytree_nofollow) or fs_nofollow.mkdir_p_deploy instead.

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
WRITES_ALLOWED: dict[str, tuple[int, str]] = {
    "api/audit_seal.py": (1, _ROOT_PARENT),
    "lock_file.py": (1, _ROOT_PARENT),
    "upgrade_state.py": (1, _ROOT_PARENT),
    "stash.py": (3, "stashes/ in root's /opt/boxmunge; and an upgrade rollback's restore, "
                    "which resolves each target's directory and refuses one outside its "
                    "expected root (config/, deploy/, projects/) before writing"),
    "api/dev/fixture.py": (1, "dev mode's fixture box only, never a real one"),
    "api/dev/fixture_projects.py": (5, "dev mode's fixture box only, never a real one"),
    "api/server.py": (2, "the private 0700 directory and the socket the server stages in "
                         "its runtime directory"),
    "reception.py": (2, "run by the deploy shell (shell.py), as deploy, never as root"),
    "shell.py": (1, "the deploy shell runs as deploy: its own inbox/.tmp"),
    "userns/images.py": (1, "/var/lib/boxmunge-userns, root's alone, under upgrade.lock"),
    "userns/journal.py": (1, "upgrade-root/, root's alone, under upgrade.lock"),
    "userns/switch.py": (1, "/etc/docker, root's alone, under upgrade.lock"),
}
_SHUTIL_WRITES = {"move", "copy", "copy2", "copyfile", "copytree"}
_OS_WRITES = {"link", "symlink", "makedirs", "mkdir"}
_PATH_WRITES = {"symlink_to", "hardlink_to", "mkdir"}


def _writes_by_path(call: ast.Call) -> bool:
    func = call.func
    if not isinstance(func, ast.Attribute) or any(k.arg in _FD_KEYWORDS for k in call.keywords):
        return False
    base = ast.unparse(func.value)
    if base == "shutil":
        return func.attr in _SHUTIL_WRITES
    if base == "os":
        return func.attr in _OS_WRITES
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
        "a copy, move, link or mkdir by path changed. If deploy can write any directory on "
        "the way and root may run it, use fs_tree's helpers or mkdir_p_deploy; otherwise "
        "record the count and why it is safe in WRITES_ALLOWED. Differences: "
        f"{ {m: (found.get(m, 0), allowed.get(m, 0)) for m in set(found) | set(allowed) if found.get(m, 0) != allowed.get(m, 0)} }")


def test_the_write_rule_sees_each_form() -> None:
    counted = ["shutil.move(a, b)", "shutil.copy(a, b)", "shutil.copy2(a, b)",
               "shutil.copyfile(a, b)", "shutil.copytree(a, b)", "os.link(a, b)",
               "os.symlink(a, b)", "p.symlink_to(q)", "p.hardlink_to(q)", "p.mkdir()",
               "os.mkdir(p)", "os.makedirs(p)"]
    ignored = ["os.link(a, b, src_dir_fd=d, dst_dir_fd=d)", "os.symlink(t, n, dir_fd=d)",
               "os.mkdir(n, 0o700, dir_fd=d)", "mkdir_nofollow(p)", "shutil.rmtree(p)"]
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
