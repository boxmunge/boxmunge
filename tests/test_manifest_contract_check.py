# SPDX-License-Identifier: Apache-2.0
"""Author contract checks work locally and identify mistyped fields."""
import copy
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from boxmunge.admin_manifest import contract
from boxmunge.plugin_manifest import release_manifest
from tests.test_app_bridge import MANIFEST

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = yaml.safe_load((ROOT / "plugins/dashboard-starter/manifest.yml").read_text())


def test_published_starter_requests_observe_all_only():
    from boxmunge.plugin_grant_map import request
    block = release_manifest(PLUGIN)
    assert block["grant"] == {"observe": "all"}
    assert request(block["grant"], role=block["role"]) == {"grant": {}, "all": "observe"}


@pytest.mark.parametrize("location,old,new,expected", [
    ((), "services", "servcies", "servcies"),
    (("plugin",), "grant", "grants", "plugin.grants"),
    (("plugin", "routes"), "host", "hostname", "plugin.routes.hostname"),
])
def test_plugin_typos_identify_unknown_and_missing_fields(location, old, new, expected):
    doc = copy.deepcopy(PLUGIN)
    entry = doc
    for key in location:
        entry = entry[key]
    entry[new] = entry.pop(old)
    with pytest.raises(ValueError) as exc:
        release_manifest(doc)
    assert f"Unknown field `{expected}`" in str(exc.value)
    if old != "services":
        assert "Missing required field `" + ".".join((*location, old)) + "`" in str(exc.value)


@pytest.mark.parametrize("location,old,new", [
    (("admin",), "service", "servcie"),
    (("admin", "data", "stats"), "path", "paht"),
    (("admin", "actions", "refresh"), "description", "descripton"),
    (("admin", "actions", "refresh"), "params_schema", "param_schema"),
])
def test_admin_typos_identify_complete_paths(location, old, new):
    doc = copy.deepcopy(MANIFEST)
    entry = doc
    for key in location:
        entry = entry[key]
    entry[new] = entry.pop(old)
    with pytest.raises(ValueError) as exc:
        contract(doc)
    assert f"Unknown field `{'.'.join((*location, new))}`" in str(exc.value)
    assert f"Missing required field `{'.'.join((*location, old))}`" in str(exc.value)


def test_admin_optional_and_event_typos_name_the_endpoint():
    doc = copy.deepcopy(MANIFEST)
    doc["admin"]["data"]["stats"]["timout_ms"] = 1000
    with pytest.raises(ValueError, match=r"admin\.data\.stats\.timout_ms"):
        contract(doc)
    doc = copy.deepcopy(MANIFEST)
    doc["admin"]["events"] = {"paht": "/events"}
    with pytest.raises(ValueError, match=r"admin\.events\.paht.*admin\.events\.path"):
        contract(doc)


@pytest.mark.parametrize("module,document", [("plugin_manifest", PLUGIN), ("admin_manifest", MANIFEST)])
@pytest.mark.parametrize("invalid", [False, True])
def test_docker_free_checker_cli(tmp_path, module, document, invalid):
    doc = copy.deepcopy(document)
    if invalid:
        if module == "plugin_manifest":
            doc["plugin"]["grants"] = doc["plugin"].pop("grant")
        else:
            doc["admin"]["data"]["stats"]["paht"] = doc["admin"]["data"]["stats"].pop("path")
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(doc))
    result = subprocess.run([sys.executable, "-m", f"boxmunge.{module}", str(path)],
                            env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True, timeout=20)
    assert result.returncode == int(invalid), result.stderr
    assert ("Unknown field" in result.stderr) if invalid else ("Valid " in result.stdout)
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("source", ["[", "[]", "null", "é: \ud800"])
def test_checker_bad_input_has_an_actionable_error(tmp_path, monkeypatch, capsys, source):
    from boxmunge.manifest_check import main
    path = tmp_path / "manifest.yml"
    path.write_bytes(source.encode("utf-8", errors="surrogatepass"))
    monkeypatch.setattr(sys, "argv", ["checker", str(path)])
    assert main(release_manifest, "plugin release manifest") == 1
    assert "ERROR:" in capsys.readouterr().err


@pytest.mark.parametrize("check,document,location", [
    (release_manifest, PLUGIN, ("plugin",)), (contract, MANIFEST, ("admin",))])
def test_unknown_field_names_are_escaped_capped_and_bounded(check, document, location):
    doc = copy.deepcopy(document)
    entry = doc
    for key in location:
        entry = entry[key]
    hostile = "a\x1b]0;owned\x07\nline‮" + "y" * 500
    entry[hostile] = 1
    for index in range(30):
        entry[f"extra{index:02d}"] = 1
    with pytest.raises(ValueError) as exc:
        check(doc)
    message = str(exc.value)
    assert all(ch.isprintable() for ch in message)
    assert "\\x1b]0;owned\\x07\\nline\\u202e" in message
    names = [part.split("`")[1] for part in message.split("Unknown field ")[1:]]
    assert len(names) == 10 and all(len(name) <= 64 for name in names)
    assert "21 more unknown fields" in message


def test_shown_leaves_ordinary_names_alone():
    from boxmunge.closed_manifest import shown
    assert shown("admin.data.stats.paht") == "admin.data.stats.paht"
    assert shown("é_ok") == "é_ok"
    assert shown("a" * 64) == "a" * 64
    assert shown("a" * 65) == "a" * 61 + "..."


@pytest.mark.parametrize("kind", ["large", "fifo"])
def test_checker_reads_only_a_regular_file_of_at_most_64_kib(tmp_path, monkeypatch, capsys, kind):
    from boxmunge.manifest_check import main
    path = tmp_path / "manifest.yml"
    if kind == "large":
        text = yaml.safe_dump(PLUGIN)
        path.write_text(text + "#" * (65537 - len(text.encode())) + "\n")
    else:
        os.mkfifo(path)  # opening it for reading would block without a writer
    monkeypatch.setattr(sys, "argv", ["checker", str(path)])
    assert main(release_manifest, "plugin release manifest") == 1
    err = capsys.readouterr().err
    assert ("64 KiB" if kind == "large" else "regular file") in err


def test_checker_accepts_a_manifest_of_exactly_64_kib(tmp_path, monkeypatch, capsys):
    from boxmunge.manifest_check import main
    path = tmp_path / "manifest.yml"
    text = yaml.safe_dump(PLUGIN)
    path.write_text(text + "#" * (65536 - len(text.encode()) - 1) + "\n")
    assert path.stat().st_size == 65536
    monkeypatch.setattr(sys, "argv", ["checker", str(path)])
    assert main(release_manifest, "plugin release manifest") == 0
