# SPDX-License-Identifier: Apache-2.0
"""The scan rules behind tests/test_root_removal_inventory.py.

Each rule takes one ast.Call and says whether it reaches the filesystem
by path. _Sites normalises a call first, so an alias cannot hide one:
a bare name imported from os, shutil, pathlib, tempfile, io or builtins
(`from os import unlink as rm`), a module alias (`import os as o`), a
module-level rebinding (`rm = os.unlink`) and `getattr(os, "unlink")(...)`
are judged as `os.unlink(...)` with the call's own arguments. Rules are deliberately coarse: a false positive is
allowlisted with a reason, a false negative is a hole."""
from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"

OPS = {"unlink", "rmdir", "rename", "replace", "remove", "rmtree", "removedirs", "renames"}
_TWO_SIDED = {"rename", "replace", "renames", "link"}
_FD_KEYWORDS = {"dir_fd", "src_dir_fd", "dst_dir_fd"}
SHUTIL_WRITES = {"move", "copy", "copy2", "copyfile", "copytree", "chown", "copystat",
                 "copymode", "unpack_archive"}
OS_WRITES = {"link", "symlink", "makedirs", "mkdir", "chmod", "chown", "lchown", "utime",
             "truncate", "mkfifo", "mknod", "chflags", "lchflags", "setxattr", "removexattr"}
_PATH_WRITES = {"symlink_to", "hardlink_to", "mkdir", "write_text", "write_bytes", "chmod",
                "lchmod", "touch", "extract", "extractall"}
# tempfile's makers and the position of their dir argument.
_TEMPFILE_DIR = {"TemporaryDirectory": 2, "mkdtemp": 2, "mkstemp": 2, "NamedTemporaryFile": 6}
_WRITE_FLAGS = ("O_CREAT", "O_WRONLY", "O_RDWR", "O_TRUNC", "O_APPEND")
_ARCHIVE_OPENERS = {"gzip.open", "gzip.GzipFile", "tarfile.open", "tarfile.TarFile",
                    "zipfile.ZipFile", "bz2.open", "bz2.BZ2File", "lzma.open", "lzma.LZMAFile"}
_RESOLVED_MODULES = {"os", "shutil", "pathlib", "tempfile", "io", "builtins"}
_COMMANDS = {"rm", "mv", "cp", "ln", "chmod", "chown", "install", "mkdir", "tar"}


def _fd_value(call: ast.Call, name: str) -> bool:
    """A descriptor keyword given, and not the constant None."""
    return any(k.arg == name and not (isinstance(k.value, ast.Constant) and k.value.value is None)
               for k in call.keywords)


def beneath_fd(call: ast.Call, attr: str) -> bool:
    """Whether the call acts beneath a descriptor: dir_fd, or both
    src_dir_fd and dst_dir_fd for a call that takes two paths. A keyword
    whose value is the constant None is by path."""
    if attr in _TWO_SIDED:
        return _fd_value(call, "src_dir_fd") and _fd_value(call, "dst_dir_fd")
    return _fd_value(call, "dir_fd")


def _literal_flags(node: ast.expr) -> bool:
    """Flags spelt out as os.O_* constants (and | of them), readable here."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _literal_flags(node.left) and _literal_flags(node.right)
    return isinstance(node, ast.Attribute) and ast.unparse(node.value) == "os" \
        and node.attr.startswith("O_")


def _write_mode(call: ast.Call, position: int) -> bool:
    """Whether the open's mode writes: a literal with w, a, x or +, or a
    mode computed at run time."""
    mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if mode is None and len(call.args) > position:
        mode = call.args[position]
    if mode is None:
        return False
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        return any(c in mode.value for c in "wax+")
    return True


def _tempfile_dir(call: ast.Call, maker: str) -> bool:
    return any(k.arg == "dir" for k in call.keywords) or len(call.args) > _TEMPFILE_DIR[maker]


def writes_by_path(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id == "open" and _write_mode(call, 1)
    if not isinstance(func, ast.Attribute) or beneath_fd(call, func.attr):
        return False
    base = ast.unparse(func.value)
    if base == "shutil":
        return func.attr in SHUTIL_WRITES
    if base == "tempfile":
        return func.attr in _TEMPFILE_DIR and _tempfile_dir(call, func.attr)
    if base == "os":
        if func.attr == "open":
            return len(call.args) > 1 and (not _literal_flags(call.args[1]) or any(
                f in ast.unparse(call.args[1]) for f in _WRITE_FLAGS))
        return func.attr in OS_WRITES
    if func.attr == "open":
        if base in ("io", "builtins"):
            return _write_mode(call, 1)
        # Path.open(mode); an HTTP opener's open(request) counts too and is allowlisted.
        return base not in ("tarfile", "gzip", "zipfile") and _write_mode(call, 0)
    return func.attr in _PATH_WRITES


def by_path(call: ast.Call) -> bool:
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr not in OPS:
        return False
    if beneath_fd(call, func.attr):
        return False
    base = ast.unparse(func.value)
    if func.attr == "remove":
        return base == "os"
    if func.attr == "replace":   # str.replace(a, b) takes two; Path.replace one
        return base == "os" or (len(call.args) == 1 and not call.keywords
                                and not isinstance(call.args[0], ast.Constant))
    return True


def anchor_by_path(call: ast.Call) -> bool:
    """os.open with no dir_fd of a directory (O_DIRECTORY or O_PATH), or
    with flags not spelt out as os.O_* constants here."""
    if ast.unparse(call.func) != "os.open" or len(call.args) < 2 or beneath_fd(call, "open"):
        return False
    return not _literal_flags(call.args[1]) or any(
        f in ast.unparse(call.args[1]) for f in ("O_DIRECTORY", "O_PATH"))


def archive_by_path(call: ast.Call) -> bool:
    """An archive library opening a path itself (no fileobj=), or tar.add
    (with or without arcname)."""
    name = ast.unparse(call.func)
    if name in _ARCHIVE_OPENERS:
        return bool(call.args) and not any(k.arg == "fileobj" for k in call.keywords)
    return isinstance(call.func, ast.Attribute) and call.func.attr == "add" and (
        any(k.arg == "arcname" for k in call.keywords) or "tar" in ast.unparse(call.func.value))


def command_by_path(call: ast.Call) -> bool:
    """Coarse: any call given an argv list whose first word is a command
    that changes files by path (rm, mv, cp, ln, chmod, ...)."""
    if not call.args or not isinstance(call.args[0], (ast.List, ast.Tuple)):
        return False
    first = call.args[0].elts[0] if call.args[0].elts else None
    return isinstance(first, ast.Constant) and isinstance(first.value, str) \
        and first.value.rsplit("/", 1)[-1] in _COMMANDS


class Names:
    """What a module's names stand for: module aliases (`import os as o`)
    and functions (`from os import unlink as rm`, or `rm = os.unlink` /
    `rm = o.unlink` at module level)."""

    def __init__(self, tree: ast.Module) -> None:
        self.modules: dict[str, str] = {}
        self.functions: dict[str, tuple[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in _RESOLVED_MODULES and alias.asname:
                        self.modules[alias.asname] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module in _RESOLVED_MODULES:
                for alias in node.names:
                    self.functions[alias.asname or alias.name] = (node.module, alias.name)
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name):
                target = self._function(node.value)
                if target is not None:
                    self.functions[node.targets[0].id] = target

    def module(self, node: ast.expr) -> str | None:
        if not isinstance(node, ast.Name):
            return None
        if node.id in _RESOLVED_MODULES:
            return node.id
        return self.modules.get(node.id)

    def _function(self, node: ast.expr) -> tuple[str, str] | None:
        if isinstance(node, ast.Attribute):
            module = self.module(node.value)
            if module is not None:
                return module, node.attr
        return None


def normalise(call: ast.Call, names: Names | None = None) -> ast.Call:
    """The call as `module.function(...)`, with its own arguments, when it
    reaches one through a module alias, an imported or rebound name, or
    getattr(os|shutil, "name")(...)."""
    names = names or Names(ast.Module(body=[], type_ignores=[]))
    func = call.func

    def as_call(module: str, name: str) -> ast.Call:
        return ast.Call(ast.Attribute(ast.Name(module), name), call.args, call.keywords)
    if isinstance(func, ast.Name) and func.id in names.functions:
        return as_call(*names.functions[func.id])
    if isinstance(func, ast.Attribute) and names.module(func.value) is not None:
        return as_call(names.module(func.value), func.attr)   # type: ignore[arg-type]
    if isinstance(func, ast.Call) and isinstance(func.func, ast.Name) \
            and func.func.id == "getattr" and len(func.args) >= 2 \
            and names.module(func.args[0]) in ("os", "shutil") \
            and isinstance(func.args[1], ast.Constant) and isinstance(func.args[1].value, str):
        return as_call(names.module(func.args[0]), func.args[1].value)   # type: ignore[arg-type]
    return call


class Sites(ast.NodeVisitor):
    """Counts the calls ``rule`` matches by "module:function"."""

    def __init__(self, module: str, rule, found: Counter[str], tree: ast.Module) -> None:
        self.module, self.rule, self.found, self.scope = module, rule, found, []
        self.names = Names(tree)

    def _enter(self, node) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _enter

    def visit_Call(self, node: ast.Call) -> None:
        if self.rule(normalise(node, self.names)):
            self.found[f"{self.module}:{'.'.join(self.scope) or '<module>'}"] += 1
        self.generic_visit(node)


def found(rule) -> dict[str, int]:
    out: Counter[str] = Counter()
    for file in sorted(SRC.rglob("*.py")):
        tree = ast.parse(file.read_text())
        Sites(file.relative_to(SRC).as_posix(), rule, out, tree).visit(tree)
    return dict(out)


def sites(src: str, rule) -> dict[str, int]:
    out: Counter[str] = Counter()
    tree = ast.parse(src)
    Sites("m.py", rule, out, tree).visit(tree)
    return dict(out)
