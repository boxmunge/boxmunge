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
