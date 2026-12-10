# SPDX-License-Identifier: Apache-2.0
"""No file in deploy's caddy/sites may name a reserved host in any form:
every Caddy reload refuses before Caddy validates anything, and an
unreadable ui.json or plugins.yml refuses too."""
import os

import pytest

from boxmunge import caddy_site_guard, docker
from boxmunge.caddy_journal import write_site
from boxmunge.reserved_hosts import Holder, ReservedHostsUnreadable
from tests.test_ui_enable import box  # noqa: F401 (pytest fixture, requested by name)

AUTH = Holder("this box's passkey sign-in host (auth_host in ui.json)", "passkey sign-in", "-")
DASH = Holder("plugin dashboard's UI host (plugins.yml)", "the dashboard dashboard", "-")
FORMS = ["auth.example.com/*", "auth.example.com/login*", "https://auth.example.com",
         "auth.example.com:443", "AUTH.EXAMPLE.COM", "http://auth.example.com",
         "auth.example.com.", "shop.example.com, auth.example.com/*"]


@pytest.fixture
def sites(paths, monkeypatch):
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.caddy_ui_sites.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(caddy_site_guard, "held",
                        lambda p: {"auth.example.com": AUTH, "dash.example.com": DASH})
    (paths.caddy_sites / "shop.conf").write_text('shop.example.com {\n    respond "shop"\n}\n')
    return paths.caddy_sites


@pytest.mark.parametrize("address", FORMS)
def test_every_form_of_a_reserved_address_is_refused(paths, sites, address):
    (sites / "zz.conf").write_text(f'{address} {{\n    respond "not the gate"\n}}\n')
    found = caddy_site_guard.problems(paths)
    assert len(found) == 1 and "/etc/caddy/sites/zz.conf" in found[0]
    assert "sign-in host" in found[0]


def test_a_plugin_host_in_any_phase_and_a_wildcard_are_judged_apart(paths, sites):
    (sites / "a.conf").write_text("*.example.com {\n}\n")
    assert caddy_site_guard.problems(paths) == []      # the exact UI sites answer first
    (sites / "b.conf").write_text("dash.example.com/* {\n}\n")
    assert "plugin dashboard" in caddy_site_guard.problems(paths)[0]


def test_only_conf_files_load_but_an_import_of_another_file_is_followed(paths, sites):
    (sites / "evil.txt").write_text("auth.example.com/* {\n}\n")
    assert caddy_site_guard.problems(paths) == []
    (sites / "z.conf").write_text("import evil.txt\n")
    assert "/etc/caddy/sites/evil.txt" in caddy_site_guard.problems(paths)[0]
    (sites / "z.conf").write_text("import /etc/caddy/maintenance/*\n")
    assert "outside" in caddy_site_guard.problems(paths)[0]


def test_a_link_in_the_sites_directory_is_refused(paths, sites, tmp_path):
    (tmp_path / "target").write_text("x.example.com {\n}\n")
    (sites / "link.conf").symlink_to(tmp_path / "target")
    assert "cannot be read as Caddy reads it" in caddy_site_guard.problems(paths)[0]


def test_unreadable_reserved_records_refuse(paths, sites, monkeypatch):
    def unreadable(p):
        raise ReservedHostsUnreadable("plugins.yml cannot be read.")
    monkeypatch.setattr(caddy_site_guard, "held", unreadable)
    assert "plugins.yml cannot be read, so the site files cannot be checked" in caddy_site_guard.problems(paths)[0]


def test_nothing_reserved_checks_nothing(paths, sites, monkeypatch):
    monkeypatch.setattr(caddy_site_guard, "held", lambda p: {})
    (sites / "z.conf").write_text("{$X} {\n}\n")
    assert caddy_site_guard.problems(paths) == []


def test_the_ui_file_root_still_has_in_caddy_sites_is_not_a_claim(paths, sites, monkeypatch):
    legacy = sites / "boxmunge-ui.conf"
    legacy.write_text("auth.example.com {\n}\n")
    monkeypatch.setattr(caddy_site_guard, "ROOT_UID", os.getuid())   # the test's file is "root's"
    assert caddy_site_guard.problems(paths) == []
    monkeypatch.setattr(caddy_site_guard, "ROOT_UID", 0)             # deploy's: a claim
    assert "boxmunge-ui.conf" in caddy_site_guard.problems(paths)[0]


def test_a_copy_planted_once_the_ui_sites_moved_is_dropped(paths, sites, capsys):
    (paths.caddy_ui_sites / "boxmunge-ui.conf").write_text("auth.example.com {\n}\n")
    (sites / "boxmunge-ui.conf").write_text("auth.example.com/* {\n}\n")
    caddy_site_guard.drop_planted_ui_copy(paths)
    assert not (sites / "boxmunge-ui.conf").exists() and caddy_site_guard.problems(paths) == []
    assert "WARNING: removed" in capsys.readouterr().err


def test_the_reload_refuses_before_validating_and_puts_journaled_sites_back(paths, sites, monkeypatch):
    calls = []
    monkeypatch.setattr(docker, "caddy_validate", lambda d: calls.append("validate") or True)
    monkeypatch.setattr(docker, "_run", lambda *a, **kw: calls.append("reload"))
    (sites / "zz.conf").write_text("auth.example.com/login* {\n}\n")
    write_site(paths.caddy, sites / "shop.conf", 'shop.example.com {\n    respond "new"\n}\n')
    with pytest.raises(docker.ReservedHostSites, match="zz.conf has the site address auth.example.com/login") as e:
        docker.caddy_reload_locked(paths.caddy)
    assert calls == [] and e.value.restored == ["shop.conf"]
    assert '"shop"' in (sites / "shop.conf").read_text()
    (sites / "zz.conf").unlink()
    docker.caddy_reload_locked(paths.caddy)
    assert calls == ["validate", "reload"]


def test_a_real_auth_host_is_reserved_for_the_check(box, monkeypatch):  # noqa: F811
    from boxmunge import ui_config
    ui_config.setup(box, "auth.example.com")
    box.caddy_sites.mkdir(parents=True, exist_ok=True)
    (box.caddy_sites / "zz.conf").write_text("auth.example.com/* {\n}\n")
    assert "sign-in host" in caddy_site_guard.problems(box)[0]
    (box.config / "ui.json").write_text("{not json")
    assert "cannot be checked" in caddy_site_guard.problems(box)[0]


def test_the_install_check_command_exits_1_naming_the_file(paths, sites, monkeypatch, capsys):
    from boxmunge.commands import caddy_sites_check_cmd as cmd
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    cmd.cmd_caddy_sites_check([])                       # nothing to refuse
    (sites / "zz.conf").write_text("http://auth.example.com {\n}\n")
    with pytest.raises(SystemExit) as e:
        cmd.cmd_caddy_sites_check([])
    assert e.value.code == 1 and "zz.conf has the site address" in capsys.readouterr().err
