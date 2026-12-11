# SPDX-License-Identifier: Apache-2.0
"""health's ui-sites row warns when the boundary between the UI's Caddy
sites and deploy's has drifted, and reserved-hosts names a site file that
would take a reserved host."""
import os

import pytest

from boxmunge import ui_sites
from boxmunge.health_checks import reserved_hosts as reserved_row
from boxmunge.health_checks import ui_sites as row
from boxmunge.reserved_hosts import Holder

CADDYFILE = "{\n}\n\nimport /etc/caddy/ui-sites/*.conf\nimport /etc/caddy/sites/*.conf\n"


@pytest.fixture
def drifted(paths, monkeypatch):
    """A box as install and plugin heal leave it, owned by the test."""
    monkeypatch.setattr(ui_sites, "OWNER", (os.getuid(), os.getgid()))
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: [
        {"Source": str(paths.caddy_ui_sites), "Destination": ui_sites.MOUNT, "RW": False}])
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.caddy_sites.chmod(0o1775)
    paths.caddy_ui_sites.mkdir()
    paths.caddy_ui_sites.chmod(0o755)
    paths.caddyfile.write_text(CADDYFILE)
    site = ui_sites.site(paths)
    site.write_text("auth.example.com {\n}\n")
    site.chmod(0o644)
    return paths


def test_a_box_as_install_and_heal_leave_it_is_ok(drifted):
    assert row.check_ui_sites(drifted).status == "ok"


def test_installer_directories_without_ui_do_not_require_gate_or_caddy_mount(drifted, monkeypatch):
    ui_sites.site(drifted).unlink()
    assert not (drifted.config / "ui.json").exists()
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: pytest.fail("No UI site needs a mount probe"))
    assert row.check_ui_sites(drifted).status == "ok"


@pytest.mark.parametrize("change,says", [
    (lambda p: p.caddy_ui_sites.chmod(0o775), "is not root:root 0755"),
    (lambda p: p.caddy_sites.chmod(0o775), "mode 1775 (sticky)"),
    (lambda p: ui_sites.site(p).chmod(0o666), "is not root's 0644"),
    (lambda p: ui_sites.legacy(p).write_text("x"), "duplicates the UI's sites"),
    (lambda p: p.caddyfile.write_text("import /etc/caddy/sites/*.conf\n"), "does not import the UI's sites"),
    (lambda p: ui_sites.site(p).rename(ui_sites.legacy(p)), "still in"),
    (lambda p: p.caddy_ui_sites.chmod(0o755) or os.rename(p.caddy_ui_sites, p.caddy / "x"), "is missing"),
])
def test_each_drift_warns_with_its_fix(drifted, change, says):
    change(drifted)
    check = row.check_ui_sites(drifted)
    assert check.status == "warn" and says in check.detail


def test_a_missing_caddy_mount_warns(drifted, monkeypatch):
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: [])
    assert "does not mount" in row.check_ui_sites(drifted).detail


def test_the_reserved_hosts_row_names_a_site_file_taking_a_reserved_host(paths, monkeypatch):
    holder = Holder("this box's passkey sign-in host (auth_host in ui.json)", "passkey sign-in", "-")
    monkeypatch.setattr(reserved_row, "held", lambda p: {"auth.example.com": holder})
    monkeypatch.setattr("boxmunge.caddy_site_guard.held", lambda p: {"auth.example.com": holder})
    from tests.test_caddy_site_guard import FakeCaddy
    monkeypatch.setattr("boxmunge.caddy_site_guard.adapt", FakeCaddy(paths))
    monkeypatch.setattr(reserved_row, "existing_claims", lambda p, index: [])
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    check = reserved_row.check_reserved_hosts(paths)
    assert check.status == "warn"
    assert "every Caddy reload is refused" in check.detail and "zz.conf" in check.detail


def test_caddy_status_lists_the_ui_sites(drifted):
    from boxmunge.commands.caddy_status import _sites
    sites, unreadable = _sites(drifted)
    assert {"site": "ui-sites/boxmunge-ui", "first_line": "auth.example.com {"} in sites and not unreadable


def test_both_rows_only_warn_even_when_their_check_raises(paths, monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("synthetic")
    monkeypatch.setattr(row, "drift", boom)
    assert row.check_ui_sites(paths).status == "warn"
    holder = Holder("this box's passkey sign-in host (auth_host in ui.json)", "passkey sign-in", "-")
    monkeypatch.setattr(reserved_row, "held", lambda p: {"auth.example.com": holder})
    monkeypatch.setattr(reserved_row, "existing_claims", lambda p, index: [])
    monkeypatch.setattr(reserved_row, "site_file_claims", boom)
    check = reserved_row.check_reserved_hosts(paths)
    assert check.status == "warn" and "could not be checked (RuntimeError" in check.detail
