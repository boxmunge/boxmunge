# SPDX-License-Identifier: Apache-2.0
"""The nightly Caddy recreate loads every site file, outside
caddy_reload_locked's check: a file serving a reserved host is set aside
first, and a check that cannot run refuses the update before anything is
recreated."""
from types import SimpleNamespace

import pytest

from boxmunge import caddy_site_guard, container_update_apply as apply
from boxmunge.compose_guard import ComposeRefused


@pytest.fixture
def target(paths, monkeypatch):
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    started = []
    monkeypatch.setattr(apply, "compose_up_platform", lambda *a, **kw: started.append(a))
    return SimpleNamespace(is_caddy=True, project_dir=paths.caddy, name="caddy",
                           compose_files=["compose.yml", "compose.override.yml"], started=started)


def test_a_named_file_is_set_aside_before_caddy_is_recreated(paths, target, monkeypatch):
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com/* {\n}\n")
    monkeypatch.setattr(caddy_site_guard, "problems", lambda p: (
        [("zz.conf", "/etc/caddy/sites/zz.conf serves auth.example.com")]
        if (p.caddy_sites / "zz.conf").exists() else []))
    reports = []
    monkeypatch.setattr(caddy_site_guard, "report", lambda p, level, text: reports.append((level, text)))
    apply.recreate(paths, target)
    assert target.started and not (paths.caddy_sites / "zz.conf").exists()
    assert reports == [("error", reports[0][1])] and "zz.conf serves" in reports[0][1]
    assert list(paths.caddy_sites.glob("zz.conf.refused-*"))


def test_a_check_that_cannot_run_refuses_the_update_and_recreates_nothing(paths, target, monkeypatch):
    monkeypatch.setattr(caddy_site_guard, "problems",
                        lambda p: [(None, "Caddy did not read the site files within 30s")])
    with pytest.raises(ComposeRefused, match="Caddy was not updated; the old container keeps running"):
        apply.recreate(paths, target)
    assert target.started == []


def test_a_project_target_is_not_checked(paths, monkeypatch):
    monkeypatch.setattr(caddy_site_guard, "problems", lambda p: pytest.fail("checked"))
    monkeypatch.setattr(apply, "recreate_project", lambda *a, **kw: None)
    apply.recreate(paths, SimpleNamespace(is_caddy=False, name="shop", compose_files=["compose.yml"]))
