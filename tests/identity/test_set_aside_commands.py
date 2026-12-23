# SPDX-License-Identifier: Apache-2.0
"""The set-aside and put-back commands in OPERATIONS.md, run as written on a copy of the layout."""
from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

import pytest

DOC = Path(__file__).resolve().parents[2] / "docs" / "on-server" / "OPERATIONS.md"
STOP, START = "disable --now boxmunge-idp.service", "enable --now boxmunge-idp.service"


def _command(bullet: str) -> str:
    """The first code block after `bullet`."""
    after = DOC.read_text().split(f"- **{bullet}", 1)[1]
    return textwrap.dedent(after.split("  ```\n", 2)[1])


SET_ASIDE, PUT_BACK = _command("Restore before you deploy on a rebuilt box."), _command("Undo a set-aside")


class Box:
    def __init__(self, tmp: Path):
        self.tmp, self.root, self.calls = tmp, tmp / "boxmunge", tmp / "calls"
        self.bin = tmp / "bin"
        self.bin.mkdir()
        self.systemctl()
        self.new("first")

    def systemctl(self, then: str = "") -> None:
        self.stub("systemctl", f'echo "$*" >> {self.calls}\n{then}')

    def stub(self, name: str, body: str) -> None:
        (self.bin / name).write_text(f"#!/bin/sh\n{body}\n")
        (self.bin / name).chmod(0o755)

    def new(self, mark: str) -> None:
        """An identity/ and a realms.json, both marked."""
        (self.root / "identity" / "data").mkdir(parents=True)
        (self.root / "identity" / "data" / "mark").write_text(mark)
        (self.root / "config" / "identity").mkdir(parents=True, exist_ok=True)
        self.realms.write_text(mark)

    @property
    def realms(self) -> Path:
        return self.root / "config" / "identity" / "realms.json"

    def run(self, command: str) -> int:
        self.calls.write_text("")
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}"}
        done = subprocess.run(["bash", "-c", command.replace("/opt/boxmunge", str(self.root))], env=env,
                              capture_output=True, text=True, timeout=30)
        self.err = done.stderr
        return done.returncode

    def called(self) -> list[str]:
        return self.calls.read_text().splitlines()

    def live(self) -> tuple[str | None, str | None]:
        return tuple(p.read_text() if p.exists() else None
                     for p in (self.root / "identity" / "data" / "mark", self.realms))

    def unused(self) -> dict[str, str]:
        return {p.relative_to(d).as_posix(): p.read_text() for d in self.root.glob("identity.unused.*")
                for p in d.rglob("*") if p.is_file()}


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_a_second_set_aside_is_refused_before_anything_stops(box):
    assert box.run(SET_ASIDE) == 0
    assert box.called() == [STOP, START] and box.live() == (None, None)
    box.new("second")
    assert box.run(SET_ASIDE) != 0
    assert box.called() == [] and box.live() == ("second", "second")
    assert (box.root / "identity.set-aside" / "realms.json").read_text() == "first"


def test_put_back_keeps_what_was_created_since(box):
    box.run(SET_ASIDE)
    box.new("second")
    assert box.run(PUT_BACK) == 0
    assert box.called() == [STOP, START] and box.live() == ("first", "first")
    assert box.unused() == {"identity/data/mark": "second", "realms.json": "second"}
    assert not (box.root / "identity.set-aside").exists()
    assert box.run(SET_ASIDE) == 0          # and it can be set aside again


def test_put_back_after_a_set_aside_that_only_moved_identity(box):
    box.realms.unlink()
    assert box.run(SET_ASIDE) != 0          # realms.json couldn't be moved
    assert box.called() == [STOP]
    box.realms.write_text("first")
    assert box.run(PUT_BACK) == 0
    assert box.live() == ("first", "first") and box.unused() == {}


def test_a_put_back_that_stopped_half_way_can_be_run_again(box):
    box.run(SET_ASIDE)
    box.new("second")
    real = subprocess.run(["which", "mv"], capture_output=True, text=True, check=True).stdout.strip()
    box.stub("mv", f'case "$1" in identity.set-aside/realms.json) exit 1;; esac; exec {real} "$@"')
    assert box.run(PUT_BACK) != 0
    assert box.called() == [STOP] and box.live() == ("first", None)
    (box.bin / "mv").unlink()
    assert box.run(PUT_BACK) == 0
    assert box.live() == ("first", "first")
    assert box.unused() == {"identity/data/mark": "second", "realms.json": "second"}


def _unused_dirs(box) -> list[Path]:
    return list(box.root.glob("identity.unused.*"))


def test_put_back_with_nothing_set_aside_only_starts_the_service(box):
    assert box.run(PUT_BACK) == 0
    assert box.called() == [START] and box.live() == ("first", "first")
    assert _unused_dirs(box) == []


def test_put_back_again_after_the_service_did_not_start(box):
    box.run(SET_ASIDE)
    box.systemctl('case "$1" in enable) exit 1;; esac')
    assert box.run(PUT_BACK) != 0
    assert box.called() == [STOP, START] and not (box.root / "identity.set-aside").exists()
    box.systemctl()
    assert box.run(PUT_BACK) == 0
    assert box.called() == [START] and box.live() == ("first", "first")
    assert _unused_dirs(box) == []


def test_put_back_reports_other_files_in_the_set_aside_and_starts_the_service(box):
    box.run(SET_ASIDE)
    other = box.root / "identity.set-aside" / "notes.txt"
    other.write_text("kept")
    assert box.run(PUT_BACK) == 0
    assert "identity.set-aside still holds other files" in box.err
    assert box.called() == [STOP, START] and box.live() == ("first", "first")
    assert other.read_text() == "kept"
