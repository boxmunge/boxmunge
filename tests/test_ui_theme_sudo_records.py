# SPDX-License-Identifier: Apache-2.0
"""Root's records when it installs or removes a theme through sudo (the deploy
route): an oplog line naming SUDO_USER, and for an install over the selected
theme an audit line pair and a priority-0 notice. Never a refusal."""
import os

import pytest

from boxmunge import theme_store, ui_theme_deploy
from boxmunge.api.audit import AuditError
from boxmunge.commands.ui_theme import run_theme
from boxmunge.paths import BoxPaths
from tests.theme_helpers import package


@pytest.fixture
def paths(tmp_path, monkeypatch):
    result = BoxPaths(tmp_path / "box")
    result.root.mkdir()
    result.config.mkdir()
    monkeypatch.setattr(theme_store, "OWNER", os.geteuid())
    monkeypatch.setattr("boxmunge.api.root_state.OWNER", os.geteuid())
    return result


@pytest.fixture
def via_sudo(paths, monkeypatch):
    monkeypatch.setattr(ui_theme_deploy, "caller_uid", lambda: os.geteuid())
    monkeypatch.setenv("SUDO_USER", "deploy")
    logged, sent, audited = [], [], []
    monkeypatch.setattr("boxmunge.log.log_operation",
                        lambda c, m, p, detail=None: logged.append((c, m, detail)))
    monkeypatch.setattr("boxmunge.notify.notify",
                        lambda p, t, b, **kw: sent.append((t, b, kw)) or True)
    monkeypatch.setattr("boxmunge.api.audit.AuditLog.append",
                        lambda self, record: audited.append(record))
    return logged, sent, audited


def _select(monkeypatch, theme):
    monkeypatch.setattr("boxmunge.api.appearance.stored",
                        lambda _: {"theme": theme} if theme else {})


def test_sudo_install_and_remove_log_the_caller(tmp_path, paths, via_sudo, monkeypatch):
    logged, sent, audited = via_sudo
    _select(monkeypatch, None)
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    run_theme(["remove", "custom-theme"], paths)
    assert [m for _, m, _ in logged] == [
        "Theme custom-theme installed from the deploy shell by deploy",
        "Theme custom-theme removed from the deploy shell by deploy"]
    assert logged[0][2]["sudo_user"] == "deploy"
    assert sent == [] and audited == []   # not the selected theme


def test_sudo_install_over_the_selected_theme_is_audited_and_notified(tmp_path, paths, via_sudo,
                                                                      monkeypatch):
    logged, sent, audited = via_sudo
    _select(monkeypatch, "custom-theme")
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    run_theme(["install", str(root), "--yes"], paths)   # replaced while selected: not refused
    assert [r["outcome"] for r in audited] == ["accepted", "succeeded"] * 2
    assert {r["action"] for r in audited} == {"ui.theme.install"}
    assert audited[0]["params"]["theme"] == "custom-theme"
    assert audited[0]["params"]["sudo_user"] == "deploy"
    _, body, kw = sent[-1]
    assert body.startswith("Theme custom-theme, currently in use, was replaced from the deploy shell")
    assert kw == {"component": "ui", "priority": 0}


def test_selected_replace_without_an_audit_line_installs_nothing(tmp_path, paths, via_sudo,
                                                                 monkeypatch):
    def refuse(self, record):
        raise AuditError("sealed log missing")
    monkeypatch.setattr("boxmunge.api.audit.AuditLog.append", refuse)
    _select(monkeypatch, "custom-theme")
    root, _ = package(tmp_path)
    with pytest.raises(AuditError):
        run_theme(["install", str(root), "--yes"], paths)
    assert not (paths.root / "ui/themes/custom-theme").exists()


def test_root_itself_writes_no_deploy_route_records(tmp_path, paths, monkeypatch):
    monkeypatch.setattr(ui_theme_deploy, "caller_uid", lambda: None)
    monkeypatch.setattr("boxmunge.log.log_operation", lambda *a, **kw: pytest.fail("logged"))
    _select(monkeypatch, "custom-theme")
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
