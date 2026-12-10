"""An acknowledged lack of a remote stays visible until one is configured."""
import pytest
import yaml

from boxmunge.health_checks import offsite_retention
from boxmunge.health_checks.offsite_retention import check_offsite_retention
from boxmunge.userns import journal as journal_module
from boxmunge.userns.journal import FORWARD, Journal, save_journal


@pytest.fixture(autouse=True)
def as_root(monkeypatch):
    monkeypatch.setattr(offsite_retention, "running_as_root", lambda: True)


def test_without_remote_or_ack_retention_is_currently_ok(paths):
    paths.config_file.write_text("hostname: box.example.test\n")
    check = check_offsite_retention(paths)
    assert check.status == "ok" and check.detail == "no off-site remote is set"


def test_offsite_ack_warns_until_remote_set(paths):
    save_journal(paths, Journal(FORWARD, "committed", 1048576,
                                items={"offsite-ack": "2026-12-01 by=root how=typed"}))
    paths.config_file.write_text("hostname: box.example.test\n")
    check = check_offsite_retention(paths)
    assert check.status == "warn" and "disk loss" in check.detail
    doc = yaml.safe_load(paths.config_file.read_text())
    doc.update(backup_remote="archive:box", backup_remote_lifecycle="external")
    paths.config_file.write_text(yaml.safe_dump(doc))
    assert check_offsite_retention(paths).status == "ok"


def test_deploy_health_skips_the_root_only_journal_without_warning(paths, monkeypatch):
    save_journal(paths, Journal(FORWARD, "committed", 1048576))
    paths.config_file.write_text("hostname: box.example.test\n")
    monkeypatch.setattr(offsite_retention, "running_as_root", lambda: False)
    real = journal_module.os.geteuid()
    monkeypatch.setattr(journal_module.os, "geteuid", lambda: real + 1)  # root owns the journal
    check = check_offsite_retention(paths)
    assert check.status == "ok" and "checked by root" in check.detail
