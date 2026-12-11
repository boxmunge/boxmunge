# SPDX-License-Identifier: Apache-2.0
"""A site file found serving a reserved host only after Caddy has reloaded
is set aside and reported; the caller's own files, which Caddy is already
serving, are never rolled back for it: not the UI's sites, not a deploy's."""
import os

import pytest

from boxmunge import caddy_site_guard as guard, docker, ui_sites
from boxmunge.caddy_journal import write_site
from boxmunge.commands import deploy

PLANTED = "/etc/caddy/sites/zz.conf serves auth.example.com"


@pytest.fixture
def window(paths, monkeypatch):
    """Caddy reloads fine, but a file appears between the check and the load."""
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.caddy_sites.chmod(0o1775)
    reloads, reports = [], []

    def reload(*a, **kw):
        reloads.append(1)
        if len(reloads) == 1:
            (paths.caddy_sites / "zz.conf").write_text("auth.example.com/* {\n}\n")
    monkeypatch.setattr(docker, "caddy_validate", lambda d: True)
    monkeypatch.setattr(docker, "_run", reload)
    monkeypatch.setattr(guard, "problems", lambda p: [("zz.conf", PLANTED)]
                        if (p.caddy_sites / "zz.conf").exists() else [])
    monkeypatch.setattr(guard, "report", lambda p, level, text: reports.append((level, text)))
    return reloads, reports


def _set_aside(paths, reloads, reports):
    assert reloads == [1, 1]                       # Caddy reloaded again without the file
    assert not (paths.caddy_sites / "zz.conf").exists()
    assert reports and reports[0][0] == "error" and PLANTED in reports[0][1]


def test_the_ui_sites_stay_as_published(paths, window, monkeypatch):
    paths.caddy_ui_sites.mkdir(mode=0o755)
    paths.caddy_ui_sites.chmod(0o755)
    paths.caddyfile.write_text("{\n}\n\nimport /etc/caddy/sites/*.conf\n")
    monkeypatch.setattr(ui_sites, "OWNER", (os.getuid(), os.getgid()))
    monkeypatch.setattr(ui_sites, "_check_sites_directory", lambda p: None)  # the test's sites dir is not root's
    monkeypatch.setattr(ui_sites, "_caddy_mounts", lambda: [
        {"Source": str(paths.caddy_ui_sites), "Destination": ui_sites.MOUNT, "RW": False}])
    ui_sites.publish(paths, "auth.example.com {\n}\n")      # no CaddyConfigRejected
    assert ui_sites.site(paths).read_text() == "auth.example.com {\n}\n"
    _set_aside(paths, *window)


def test_a_deploy_keeps_its_new_site_and_goes_on(paths, window, monkeypatch):
    monkeypatch.setattr(deploy, "post_deploy_diagnostics", lambda *a: None)
    monkeypatch.setattr(deploy, "smoke_ok", lambda *a: True)
    monkeypatch.setattr(deploy, "_caddy_rejected", lambda *a: pytest.fail("rolled back"))
    site = paths.project_caddy_site("shop")
    write_site(paths.caddy, site, "shop.example.com {\n    respond new\n}\n")
    assert deploy._verify("shop", paths, {}, "deploy", None, None, "ref") == 0
    assert "respond new" in site.read_text()
    _set_aside(paths, *window)
