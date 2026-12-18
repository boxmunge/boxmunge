# SPDX-License-Identifier: Apache-2.0
"""The gate image never runs sources other than the installed ones.

Release bundles carry mtime 0 on every entry, and BuildKit's context sync
skips a file whose size and mtime it already holds: a 0.13.0 -> 0.13.1
upgrade rebuilt the gate from the 0.13.0 app.py and gate.css (same sizes).
Publishing the sources (install or restore) gives them fresh mtimes and
writes their digest to gate/.env; the build checks the copied sources
against it and fails rather than produce a stale image."""
from __future__ import annotations

import ast
import os
import re
import shutil
import time
from pathlib import Path

import yaml

from tests.gate_build_helpers import GATE_PY, REPO, gate_image_digest, run_transfer, transfer_code

DOCKERFILE = (REPO / "gate" / "Dockerfile").read_text()
EPOCH = 0


def _required() -> set[str]:
    match = re.search(r"^required = (\{.*?\})$", transfer_code(), re.M | re.S)
    assert match, "the transfer code names its required gate files"
    return ast.literal_eval(match.group(1))


def test_the_digest_covers_exactly_what_the_image_copies() -> None:
    copies = [line.split()[1:] for line in DOCKERFILE.splitlines() if line.startswith("COPY ")]
    assert copies == [[*(f"gate/{n}" for n in GATE_PY), "/app/gate/"],
                      ["gate/static", "/app/gate/static"]]
    assert set(GATE_PY) == {n for n in _required() if n.endswith(".py")}


def test_the_build_checks_its_sources_after_copying_them() -> None:
    lines = DOCKERFILE.splitlines()
    last_copy = max(i for i, line in enumerate(lines) if line.startswith("COPY "))
    arg = lines.index("ARG BOXMUNGE_GATE_SOURCES")
    check = next(i for i, line in enumerate(lines) if line.startswith("RUN "))
    user = next(i for i, line in enumerate(lines) if line.startswith("USER "))
    assert last_copy < arg < check < user
    assert "find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum" in DOCKERFILE
    assert '[ "$have" = "$want" ] ||' in DOCKERFILE and "exit 1" in DOCKERFILE


def test_compose_refuses_to_build_without_the_digest() -> None:
    build = yaml.safe_load((REPO / "gate" / "compose.yml").read_text())["services"]["gate"]["build"]
    assert build["args"]["BOXMUNGE_GATE_SOURCES"].startswith("${BOXMUNGE_GATE_SOURCES:?")


def _release(root: Path, app: bytes) -> Path:
    """A gate source tree as a bundle extracts it: every mtime 0."""
    gate = root / "gate"
    (gate / "static").mkdir(parents=True)
    for name in sorted(_required()):
        shutil.copyfile(REPO / "gate" / name, gate / name)
    for asset in (REPO / "gate" / "static").iterdir():
        shutil.copyfile(asset, gate / "static" / asset.name)
    (gate / "app.py").write_bytes(app)
    for path in [gate, gate / "static", *gate.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)
        os.utime(path, (EPOCH, EPOCH))
    return gate


def _published(dest: Path, since: float) -> None:
    env = (dest / ".env").read_text()
    assert env == f"BOXMUNGE_GATE_SOURCES={gate_image_digest(dest)}\n"
    stale = [p for p in dest.rglob("*") if p.is_file() and p.name != ".env" and p.stat().st_mtime < since]
    assert not stale, f"published with the bundle's mtimes: {stale}"


def test_install_and_restore_publish_fresh_mtimes_and_the_digest(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir(mode=0o755)
    dest = root / "gate"
    since = time.time() - 1
    one = _release(tmp_path / "r1", b"print('r1')\n")
    two = _release(tmp_path / "r2", b"print('r2')\n")  # the same size as r1's
    for src, mode in ((one, "install"), (two, "install"), (one, "restore")):
        result = run_transfer(src, dest, mode)
        assert result.returncode == 0, result.stderr
        assert (dest / "app.py").read_bytes() == (src / "app.py").read_bytes()
        _published(dest, since)
    first = gate_image_digest(one)
    assert (dest / ".env").read_text() == f"BOXMUNGE_GATE_SOURCES={first}\n"
    assert first != gate_image_digest(two)


def test_a_record_carries_no_env(tmp_path: Path) -> None:
    record = tmp_path / "slot" / "boxmunge-gate"
    record.parent.mkdir(mode=0o755)
    result = run_transfer(_release(tmp_path / "r1", b"x\n"), record, "record")
    assert result.returncode == 0, result.stderr
    assert not (record / ".env").exists()


def test_installer_and_rollback_transfer_helpers_are_identical():
    shim = (REPO / 'scripts/boxmunge-upgrade.d/units.sh').read_text()
    assert transfer_code() == shim.split("<<'PYGATE'\n", 1)[1].split('\nPYGATE', 1)[0]


def test_older_gate_sources_can_still_be_recorded_and_restored(tmp_path):
    old = _release(tmp_path / 'old', b"print('older release')\n")
    (old / 'wall_paths.py').unlink()
    for name in ('wall-session.html', 'wall-session.js'):
        (old / 'static' / name).unlink()
    dockerfile = old / 'Dockerfile'
    dockerfile.write_text(dockerfile.read_text().replace(' gate/wall_paths.py', ''))
    record, dest = tmp_path / 'record', tmp_path / 'live'
    for src, target, mode in ((old, record, 'record'), (record, dest, 'restore')):
        result = run_transfer(src, target, mode)
        assert result.returncode == 0, result.stderr
    assert (dest / 'app.py').read_bytes() == (old / 'app.py').read_bytes()
    assert not (dest / 'wall_paths.py').exists()


def test_new_gate_refuses_incomplete_status_screen_sources(tmp_path):
    for name in ('wall_paths.py', 'static/wall-session.js', 'static/wall-session.html'):
        tree = _release(tmp_path / name.replace('/', '-'), b"print('new release')\n")
        (tree / name).unlink()
        result = run_transfer(tree, tmp_path / ('dest-'+name.replace('/', '-')), 'install')
        assert result.returncode != 0 and 'missing' in result.stderr
