# SPDX-License-Identifier: Apache-2.0
"""No by-path removal or rename in src/ goes unreviewed.

A removal or rename by path (Path.unlink, os.unlink, os.remove, rmdir,
shutil.rmtree, os.rename, Path.rename, a one-argument Path.replace) resolves
every directory on the way, so a link deploy swaps in for one (state/
image_pins, projects/<p>/.releases) makes root remove or move a file
elsewhere. Root's code uses fs_nofollow.unlink_nofollow, fs_tree
(rmtree_nofollow, remove_nofollow, rmdir_nofollow, rename_nofollow) or the
fileutil durable_* helpers, which act beneath a descriptor of the directory
(open_dir_path). A call with dir_fd/src_dir_fd/dst_dir_fd already acts beneath
a descriptor and is not counted.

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


def _found() -> dict[str, int]:
    found: Counter[str] = Counter()
    for file in sorted(SRC.rglob("*.py")):
        module = file.relative_to(SRC).as_posix()
        if module in _HELPERS:
            continue
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.Call) and _by_path(node):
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
