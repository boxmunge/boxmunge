# SPDX-License-Identifier: Apache-2.0
"""The off-site copy's rclone filters skip directories that are not projects.

rclone is not on the test host, so `_Rclone` models the part of its filter
engine these rules exercise, as in rclone v1.69.1 fs/filter: rules.go
parseRules (every --include before any --filter, then an implicit `- /**`),
filter.go Add/addDirGlobs (an include adds its parent directories as
directory rules; an exclude ending in `/` or holding `**` is a directory
rule too), glob.go globToDirGlobs, first match wins, and fs/list
filterAndSortDir (an excluded directory is dropped from its parent's
listing, so it is never opened).
"""

import os
import re
from pathlib import Path

import pytest

from boxmunge.offsite_expiry import ALL_PROJECTS, filters
from boxmunge.paths import PLUGIN_PROJECT_STAGE


def _regex(glob: str) -> re.Pattern[str]:
    out = "^" if glob.startswith("/") else "(^|/)"
    body = glob.lstrip("/")
    i = 0
    while i < len(body):
        if body.startswith("**", i):
            out, i = out + ".*", i + 2
        elif body[i] == "*":
            out, i = out + "[^/]*", i + 1
        else:
            out, i = out + re.escape(body[i]), i + 1
    return re.compile(out + "$")


def _dir_globs(glob: str) -> list[str]:
    out: list[str] = []
    while (i := glob.rfind("/")) >= 0:
        glob = glob[:i]
        out.append(glob + "/")
    return out


class _Rclone:
    def __init__(self, argv: list[str]) -> None:
        self.file_rules: list[tuple[bool, re.Pattern[str]]] = []
        self.dir_rules: list[tuple[bool, re.Pattern[str]]] = []
        flags = list(zip(argv[::2], argv[1::2]))
        includes = [v for f, v in flags if f == "--include"]
        for glob in includes:
            self._add(True, glob)
        for glob in (v for f, v in flags if f == "--exclude"):
            self._add(False, glob)
        for rule in (v for f, v in flags if f == "--filter"):
            self._add(rule[0] == "+", rule[2:])
        if includes:
            self._add(False, "/**")

    def _add(self, include: bool, glob: str) -> None:
        dir_rule = glob.endswith("/")
        if dir_rule and not include:
            glob += "**"
        file_rule = not dir_rule
        if "**" in glob:
            dir_rule = file_rule = True
        if file_rule:
            self.file_rules.append((include, _regex(glob)))
            if include:
                self.dir_rules += [(True, _regex(g)) for g in _dir_globs(glob) if g != "/"]
        if dir_rule:
            self.dir_rules.append((include, _regex(glob)))

    @staticmethod
    def _first(rules: list[tuple[bool, re.Pattern[str]]], remote: str) -> bool:
        return next((inc for inc, rx in rules if rx.search(remote)), True)

    def copy(self, root: Path) -> list[str]:
        """The files a copy of `root` takes; opens only directories it lists."""
        taken: list[str] = []

        def walk(rel: str) -> None:
            for entry in os.scandir(root / rel):   # PermissionError if unreadable
                remote = f"{rel}/{entry.name}" if rel else entry.name
                if entry.is_dir(follow_symlinks=False):
                    if self._first(self.dir_rules, remote + "/"):
                        walk(remote)
                elif self._first(self.file_rules, remote):
                    taken.append(remote)
        walk("")
        return sorted(taken)


SNAP = "app-20261201T000000Z-ab12cd34.tar.gz.age"


@pytest.fixture
def projects(tmp_path: Path):
    backups = tmp_path / "app" / "backups"
    backups.mkdir(parents=True)
    for name in (SNAP, SNAP + ".sig", "dump.sql"):
        (backups / name).write_text("x")
    (tmp_path / "app" / "data").mkdir()
    (tmp_path / ".offsite-expiry-1.txt").write_text("x")
    stage = tmp_path / PLUGIN_PROJECT_STAGE
    (stage / "pending" / "backups").mkdir(parents=True)
    (stage / "pending" / "backups" / SNAP).write_text("x")
    stage.chmod(0o000)   # what remapped root sees of root's 0711 stage
    yield tmp_path
    stage.chmod(0o700)


def test_filters_only_ever_use_ordered_filter_rules() -> None:
    args = filters(ALL_PROJECTS)
    assert set(args[::2]) == {"--filter"}   # --include would be put before them
    assert args[1::2] == ["- /.*/", "+ /*/backups/*.tar.gz.age",
                          "+ /*/backups/*.tar.gz.age.sig", "- **"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a 0000 directory")
def test_copy_never_opens_an_unreadable_dot_directory(projects: Path) -> None:
    assert _Rclone(filters(ALL_PROJECTS)).copy(projects) == [
        f"app/backups/{SNAP}", f"app/backups/{SNAP}.sig"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a 0000 directory")
def test_the_old_include_form_opened_it(projects: Path) -> None:
    """The model reproduces the release gate failure, and that an exclude
    given as --filter after --include would not have helped."""
    old = ["--include", f"{ALL_PROJECTS}*.tar.gz.age",
           "--include", f"{ALL_PROJECTS}*.tar.gz.age.sig"]
    for argv in (old, ["--filter", "- /.*/", *old]):
        with pytest.raises(PermissionError):
            _Rclone(argv).copy(projects)


def test_single_project_copy_takes_snapshots_and_signatures(projects: Path) -> None:
    assert _Rclone(filters("/")).copy(projects / "app" / "backups") == [SNAP, SNAP + ".sig"]
