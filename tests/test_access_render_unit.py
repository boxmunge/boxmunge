# SPDX-License-Identifier: Apache-2.0
"""The gate's route to the SSH key files: a root unit writes them, and the gate waits."""
from __future__ import annotations

import ast
import configparser
import subprocess
from pathlib import Path

import pytest

from boxmunge.access import keys_file, render_unit, store
from boxmunge.access.ids import AccessFileError
from boxmunge.paths import BoxPaths
from tests.test_access_keys_file import accepted, live, revoke_key  # noqa: F401
from tests.test_access_migration import box, keys  # noqa: F401

REPO = Path(__file__).resolve().parents[1]
UNITS = REPO / "systemd"
CONFIG = "/opt/boxmunge/config/"
# What the gate writes in config/: an approval, sign-in, and leftovers of the first access files.
GATE_WRITES = {"access.yml", "ui-state", *store.V1_FILES}
# What it has no use for: the box's own keys and secrets.
GATE_NEVER_READS = {"backup.key", "rclone", "signing", "secrets.env", "app-keys", "ui-proxy.key"}


def unit(name):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read(UNITS / name)
    return parser


@pytest.fixture
def systemctl(live, monkeypatch):  # noqa: F811
    """Each start runs the next step in place of the unit."""
    steps, calls = [], []

    def run(argv, **options):
        calls.append((argv, options["timeout"]))
        return subprocess.CompletedProcess(argv, *(steps.pop(0)() or (0, "", "")))
    monkeypatch.setattr(render_unit.subprocess, "run", run)
    return steps, calls


def test_the_unit_is_started_and_the_files_are_looked_at(live, systemctl):  # noqa: F811
    steps, calls = systemctl
    revoke_key(live, 2)

    def write():
        with store.consent_lock(live, timeout=0):          # the gate does not hold it while it waits
            keys_file.render(live, store.load_view(live))
    steps.append(write)
    render_unit.refresh(live)
    [(argv, seconds)] = calls
    assert argv == ["systemctl", "start", "boxmunge-access-render.service"] and 0 < seconds <= 10
    assert accepted(live) == {1}


def test_a_start_that_joined_an_earlier_run_is_repeated_once(live, systemctl):  # noqa: F811
    steps, calls = systemctl
    revoke_key(live, 2)
    steps += [lambda: None, lambda: keys_file.refresh(live)]
    render_unit.refresh(live)
    assert len(calls) == 2
    revoke_key(live, 1)
    steps += [lambda: None, lambda: None]
    with pytest.raises(AccessFileError, match="not in force"):
        render_unit.refresh(live)


def late():
    raise subprocess.TimeoutExpired("systemctl", 10)


def missing():
    raise FileNotFoundError("systemctl")


@pytest.mark.parametrize("step,said", [(lambda: (1, "", "Job failed."), "Job failed.*journalctl"),
                                       (late, "did not finish within 10 seconds"), (missing, "systemctl")])
def test_a_unit_that_does_not_do_it_is_an_error(live, systemctl, step, said):  # noqa: F811
    systemctl[0].append(step)
    with pytest.raises((AccessFileError, OSError), match=said):
        render_unit.refresh(live)


def test_a_box_without_a_deploy_user_starts_nothing(live, systemctl, monkeypatch):  # noqa: F811
    monkeypatch.setattr(render_unit.version1, "authorized_keys", lambda: None)
    render_unit.refresh(live)
    assert systemctl[1] == []


def test_the_units_fit_each_other():
    service = unit(render_unit.UNIT)
    assert service["Service"]["Type"] == "oneshot" and service["Service"]["User"] == "root"
    assert service["Service"]["ExecStart"] == "/opt/boxmunge/bin/boxmunge access render"
    assert service["Unit"]["StartLimitIntervalSec"] == "0" and "Install" not in service
    # What the gate writes in an approval, and no release slot.
    assert unit("boxmunge-apid-gate.service")["Service"]["ReadWritePaths"].split() == [
        "/opt/boxmunge/state", "/opt/boxmunge/logs", "/opt/boxmunge/config", "/var/lib/boxmunge/access"]


def config_names():
    """Every name in config/ the code uses: those in BoxPaths, and `paths.config / name` with a
    literal or a constant of the module."""
    paths = BoxPaths(Path("/box"))
    names = {path.name for path in vars(paths).values() if isinstance(path, Path) and path.parent == paths.config}
    for file in (REPO / "src/boxmunge").rglob("*.py"):
        tree = ast.parse(file.read_text())
        constants = {target.id: node.value.value for node in tree.body
                     if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                     for target in node.targets if isinstance(target, ast.Name)}
        for node in ast.walk(tree):
            if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
                    and isinstance(node.left, ast.Attribute) and node.left.attr == "config"):
                name = (node.right.value if isinstance(node.right, ast.Constant)
                        else constants.get(node.right.id) if isinstance(node.right, ast.Name) else None)
                if isinstance(name, str):
                    names.add(name.partition("/")[0])
    return names


def test_the_gate_unit_names_every_file_in_config():
    """A new file in config/ goes on a list in the unit, or in GATE_WRITES if the gate writes it."""
    listed = {"ReadOnlyPaths": [], "InaccessiblePaths": []}
    for text in (UNITS / "boxmunge-apid-gate.service").read_text().splitlines():
        key, _, value = text.partition("=")
        if key in listed:
            listed[key] += [path for path in value.split() if CONFIG in path]
    assert all(path.startswith("-" + CONFIG) for paths in listed.values() for path in paths)
    read_only, never = ([path.removeprefix("-" + CONFIG) for path in paths] for paths in listed.values())
    named = [*read_only, *never, *GATE_WRITES]
    assert len(named) == len(set(named)) and set(never) == GATE_NEVER_READS
    assert set(named) == config_names() | GATE_WRITES
