"""An acknowledged lack of a remote stays visible until one is configured."""
import yaml

from boxmunge.health_checks.offsite_retention import check_offsite_retention
from boxmunge.userns.journal import FORWARD, Journal, save_journal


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
