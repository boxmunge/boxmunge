"""Tests for boxmunge status."""
import json
from pathlib import Path

import yaml

from boxmunge.commands.status import run_status
from boxmunge.pause import write_paused_state
from boxmunge.paths import BoxPaths
from tests.host_config_helpers import write_compose, write_host_config


def _setup(tmp_path: Path) -> BoxPaths:
    paths = BoxPaths(root=tmp_path / "bm")
    for d in ["projects/myapp", "state/deploy", "state/health", "logs"]:
        (paths.root / d).mkdir(parents=True, exist_ok=True)
    (paths.project_dir("myapp") / "manifest.yml").write_text(yaml.dump({
        "schema_version": 1, "id": "01TEST", "project": "myapp",
        "source": "bundle", "hosts": ["myapp.test"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
    }))
    write_host_config(paths)
    write_compose(paths.project_dir("myapp"), ["web"])
    return paths


class TestStatusPaused:
    def test_paused_project_shows_paused(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        write_paused_state("myapp", paths)
        run_status(paths)
        out = capsys.readouterr().out
        assert "PAUSED" in out

    def test_paused_overrides_health_status(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        # Health says failing, but pause should win.
        paths.project_health_state("myapp").write_text(json.dumps({
            "status": "failing", "last_check": "2026-05-05T00:00:00Z"
        }))
        write_paused_state("myapp", paths)
        run_status(paths)
        out = capsys.readouterr().out
        assert "PAUSED" in out
        assert "FAILING" not in out


def _write_quarantine(paths: BoxPaths, name: str, **fields: object) -> None:
    """Write a quarantine marker. Keys mirror cve.quarantine.write_quarantine_state."""
    payload = {
        "quarantined_at": "2026-05-28T03:11:49+00:00",
        "cve_id": "CVE-2026-42496",
        "severity": "Critical",
        "effective_severity": "Critical",
        "explanation": "Critical, no upstream fix. Meets balanced threshold — quarantine.",
        "image_ref": "sha256:abc",
    }
    payload.update(fields)
    paths.project_quarantine_state(name).write_text(json.dumps(payload))


class TestStatusQuarantined:
    def test_quarantined_project_shows_quarantined(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        _write_quarantine(paths, "myapp")
        run_status(paths)
        out = capsys.readouterr().out
        assert "QUARANTINED" in out

    def test_quarantine_rationale_surfaced(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        _write_quarantine(paths, "myapp")
        run_status(paths)
        out = capsys.readouterr().out
        # CVE id, severity, since-timestamp, explanation, and lift command
        # must all appear in the rationale block.
        assert "CVE-2026-42496" in out
        assert "Critical" in out
        assert "2026-05-28 03:11:49" in out
        assert "Critical, no upstream fix" in out
        assert "security resume myapp" in out

    def test_quarantine_overrides_health_status(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        paths.project_health_state("myapp").write_text(json.dumps({
            "status": "ok", "last_check": "2026-05-28T03:09:25Z",
        }))
        _write_quarantine(paths, "myapp")
        run_status(paths)
        out = capsys.readouterr().out
        # The pre-fix bug: OK from stale health state masked the quarantine.
        assert "QUARANTINED" in out
        # OK row for myapp should not be emitted (only the rationale block
        # under "Quarantined projects:" may legitimately use the word).
        rows_section = out.split("Quarantined projects:")[0]
        assert "myapp" in rows_section
        assert " OK " not in rows_section

    def test_quarantine_overrides_pause(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        write_paused_state("myapp", paths)
        _write_quarantine(paths, "myapp")
        run_status(paths)
        out = capsys.readouterr().out
        # Mirrors lifecycle.is_blocked precedence: quarantine wins.
        assert "QUARANTINED" in out
        assert "PAUSED" not in out

    def test_quarantine_json_includes_rationale(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        _write_quarantine(paths, "myapp")
        run_status(paths, as_json=True)
        rows = json.loads(capsys.readouterr().out)
        myapp = next(r for r in rows if r["project"] == "myapp")
        assert myapp["raw_status"] == "quarantined"
        assert myapp["cve_id"] == "CVE-2026-42496"
        assert myapp["severity"] == "Critical"
        assert "no upstream fix" in myapp["explanation"]
        assert myapp["quarantined_at"].startswith("2026-05-28")


class TestStatusAutofix:
    def test_status_shows_patched_and_autofixing(self, tmp_path, capsys):
        from tests.autofix_helpers import mark_patching, patch_record, write_patches
        paths = _setup(tmp_path)
        write_patches(paths, "myapp", patch_record("myapp", "web"), patch_record(
            "myapp", "worker", cves=("CVE-2026-3",),
            packages=(("openssl", "3.0.1-1", "3.0.2-1"), ("zlib", "1.3-1", "1.3-2"))))
        mark_patching(paths, "myapp", ("CVE-2026-4",), downtime=False)
        run_status(paths)
        out = capsys.readouterr().out
        assert ("patched: running image differs from the release (2 packages upgraded for "
                "CVE-2026-1, CVE-2026-3, since 2026-11-14)") in out
        assert "bring the fix into the repo" in out and "boxmunge security myapp" in out
        assert "autofixing: patching CVE-2026-4" in out and "site up" in out

        run_status(paths, as_json=True)
        [row] = json.loads(capsys.readouterr().out)
        assert row["patched"] == {"since": "2026-11-14T03:10:00+00:00",
                                  "cves": ["CVE-2026-1", "CVE-2026-3"],
                                  "packages": ["openssl", "zlib"]}
        assert row["autofixing"]["cves"] == ["CVE-2026-4"]
        assert row["autofixing"]["downtime"] is False

    def test_unpatched_project_has_neither(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        run_status(paths, as_json=True)
        [row] = json.loads(capsys.readouterr().out)
        assert row["patched"] is None and row["autofixing"] is None
        run_status(paths)
        assert "patched:" not in capsys.readouterr().out

    def test_an_unreadable_patch_record_is_an_error_row(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        record = paths.project_autofix_records("myapp")
        record.parent.mkdir(parents=True, exist_ok=True)
        record.write_text("{not json")
        assert run_status(paths, as_json=True) == 1
        [row] = json.loads(capsys.readouterr().out)
        assert row["raw_status"] == "error" and str(record) in row["error"]


class TestStatusSupplyChainIsolation:
    """A supply-chain fault shows in its own column, never in place of the row."""

    def test_a_broken_config_keeps_the_quarantine_and_exits_1(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        _write_quarantine(paths, "myapp")
        paths.config_file.unlink()
        assert run_status(paths) == 1
        captured = capsys.readouterr()
        out = captured.out
        assert "ERROR: status: myapp: supply chain: Config file not found" in captured.err
        row = next(line for line in out.splitlines() if line.startswith("myapp"))
        assert "QUARANTINED" in row and row.rstrip().endswith("ERROR")
        assert "CVE-2026-42496" in out
        assert "myapp: ERROR: Config file not found" in out

    def test_a_corrupt_ledger_is_named_in_json(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        write_paused_state("myapp", paths)
        ledger = paths.supply_chain_ledger("myapp")
        ledger.parent.mkdir(parents=True, exist_ok=True)
        ledger.write_text("{")
        assert run_status(paths, as_json=True) == 1
        [row] = json.loads(capsys.readouterr().out)
        assert row["raw_status"] in ("paused", "pause_incomplete")
        assert row["supply_chain"] is None and str(ledger) in row["supply_chain_error"]

    def test_the_column_counts_untrusted_services(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        assert run_status(paths) == 0
        row = next(line for line in capsys.readouterr().out.splitlines()
                   if line.startswith("myapp"))
        assert row.rstrip().endswith("1/1 untrusted")


class TestStatusOpenInstall:
    """Smoke: a deploy the CVE guard refused leaves its install open at
    `installed`; every production start, and the nightly base judging, wait
    for it, so status says so instead of showing the project as OK."""

    def _open(self, paths: BoxPaths) -> None:
        from boxmunge.release_txn import advance, open_txn
        txn = open_txn(paths, "myapp", source="bundle", ref="bundle-2", replaced_ref=None,
                       staged_id=None, snapshot="")
        txn = advance(paths, "myapp", txn, "previous_kept")
        advance(paths, "myapp", txn, "installed")

    def test_names_the_install_and_the_ways_out(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        paths.project_health_state("myapp").write_text(json.dumps(
            {"status": "ok", "last_check": "2026-05-05T00:00:00Z"}))
        self._open(paths)
        run_status(paths)
        out = capsys.readouterr().out
        assert "Open installs (production starts of these wait for them):" in out
        assert "myapp: an install of bundle-2 (bundle) is open at phase installed" in out
        assert "--abandon" in out

    def test_json_carries_it_and_none_without_one(self, tmp_path, capsys):
        paths = _setup(tmp_path)
        run_status(paths, as_json=True)
        assert json.loads(capsys.readouterr().out)[0]["open_install"] is None
        self._open(paths)
        run_status(paths, as_json=True)
        assert "phase installed" in json.loads(capsys.readouterr().out)[0]["open_install"]

    def test_a_first_install_open_before_its_files_shows_too(self, tmp_path, capsys):
        from boxmunge.release_txn import open_txn
        paths = _setup(tmp_path)
        paths.project_dir("fresh").mkdir()
        open_txn(paths, "fresh", source="bundle", ref="bundle-1", replaced_ref=None,
                 staged_id=None, snapshot="")
        run_status(paths)
        out = capsys.readouterr().out
        assert "fresh: an install of bundle-1 (bundle) is open at phase committed" in out
