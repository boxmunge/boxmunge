# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
import stat
import pytest
from tests.theme_helpers import package, save, font
from boxmunge.commands.ui_theme import run_theme
from boxmunge.paths import BoxPaths
from boxmunge import theme_store


@pytest.fixture
def paths(tmp_path, monkeypatch):
    result = BoxPaths(tmp_path / "box")
    result.root.mkdir()
    result.config.mkdir()
    monkeypatch.setattr(theme_store, "OWNER", os.geteuid())
    monkeypatch.setattr("boxmunge.api.root_state.OWNER", os.geteuid())
    return result


def test_install_list_replace_remove(tmp_path, paths, capsys):
    root, doc = package(tmp_path)
    old = os.umask(0o077)
    try:
        run_theme(["install", str(root), "--yes"], paths)
    finally:
        os.umask(old)
    dest = paths.root / "ui/themes/custom-theme"
    index = json.loads((dest / "index.json").read_text())
    assert set(index) == {"format", "id", "name", "version", "licence", "assets"}
    assert index["format"] == "boxmunge.theme-index/1"
    for name, info in index["assets"].items():
        data = (dest / name).read_bytes()
        assert info == {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        assert stat.S_IMODE((dest / name).stat().st_mode) == 0o644
    assert stat.S_IMODE(dest.stat().st_mode) == 0o755
    run_theme(["list"], paths)
    assert "custom-theme  Custom theme  1.2.3  MIT" in capsys.readouterr().out
    doc["version"] = "2.0.0"
    save(root, doc)
    run_theme(["install", str(root), "--yes"], paths)
    assert json.loads((dest / "index.json").read_text())["version"] == "2.0.0"
    assert list((paths.root / "ui/themes").iterdir()) == [dest]
    run_theme(["remove", "custom-theme"], paths)
    assert not dest.exists()


@pytest.mark.parametrize(
    "answer,installed", [("yes", True), ("y", False), ("YES", False), ("no", False)]
)
def test_typed_confirmation(tmp_path, paths, monkeypatch, capsys, answer, installed):
    root, _ = package(tmp_path)
    monkeypatch.setattr("builtins.input", lambda _: answer)
    run_theme(["install", str(root)], paths)
    assert (paths.root / "ui/themes/custom-theme").exists() == installed
    assert "dashboard" in capsys.readouterr().out.lower()


def test_remove_selected_refused(tmp_path, paths, monkeypatch):
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    monkeypatch.setattr(
        "boxmunge.api.appearance.stored", lambda _: {"theme": "custom-theme"}
    )
    with pytest.raises(ValueError, match="selected"):
        run_theme(["remove", "custom-theme"], paths)
    assert (paths.root / "ui/themes/custom-theme").is_dir()


def test_install_uses_checked_snapshot(tmp_path, paths, monkeypatch):
    root, _ = package(tmp_path)

    def confirm(_):
        (root / "theme.css").write_text("evil")
        return "yes"

    monkeypatch.setattr("builtins.input", confirm)
    run_theme(["install", str(root)], paths)
    assert (paths.root / "ui/themes/custom-theme/theme.css").read_bytes() == b""


def test_invalid_never_prompts(tmp_path, paths, monkeypatch):
    root, doc = package(tmp_path)
    doc["id"] = "graphite"
    save(root, doc)
    monkeypatch.setattr(
        "builtins.input", lambda _: pytest.fail("prompt before validation")
    )
    with pytest.raises(ValueError):
        run_theme(["install", str(root)], paths)
    assert not (paths.root / "ui").exists()


@pytest.mark.parametrize(
    "args", [[], ["bad"], ["list", "extra"], ["remove"], ["install", "--oops"]]
)
def test_strict_arguments(paths, args):
    with pytest.raises(SystemExit):
        run_theme(args, paths)


def test_ui_dispatch(paths, monkeypatch):
    from boxmunge.commands.ui_cmd import run

    called = []
    monkeypatch.setattr(
        "boxmunge.commands.ui_theme.run_theme", lambda a, p: called.append((a, p))
    )
    run(["theme", "list"], paths)
    assert called == [(["list"], paths)]


def test_destination_symlink_refused(tmp_path, paths):
    root, _ = package(tmp_path)
    (paths.root / "ui").symlink_to(tmp_path)
    with pytest.raises((ValueError, OSError)):
        run_theme(["install", str(root), "--yes"], paths)


def test_failed_publish_preserves_old(tmp_path, paths, monkeypatch):
    root, doc = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    doc["version"] = "2.0.0"
    save(root, doc)
    monkeypatch.setattr(
        theme_store,
        "_exchange",
        lambda *a: (_ for _ in ()).throw(OSError("cannot exchange")),
    )
    with pytest.raises(OSError):
        run_theme(["install", str(root), "--yes"], paths)
    index = json.loads((paths.root / "ui/themes/custom-theme/index.json").read_text())
    assert index["version"] == "1.2.3"


def test_list_empty_and_corrupt_index_fails(tmp_path, paths):
    assert theme_store.listing(paths) == []
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    (paths.root / "ui/themes/custom-theme/index.json").unlink()
    with pytest.raises(FileNotFoundError):
        theme_store.listing(paths)


def test_store_modes_and_nested_files(tmp_path, paths):
    root, doc = package(tmp_path)
    font(root, doc)
    old = os.umask(0o077)
    try:
        run_theme(["install", str(root), "--yes"], paths)
    finally:
        os.umask(old)
    for name in (
        "ui",
        "ui/themes",
        "ui/themes/custom-theme",
        "ui/themes/custom-theme/fonts",
    ):
        assert stat.S_IMODE((paths.root / name).stat().st_mode) == 0o755
    assert (
        stat.S_IMODE(
            (paths.root / "ui/themes/custom-theme/fonts/x.woff2").stat().st_mode
        )
        == 0o644
    )


def test_nonroot_mutations_refused(tmp_path, paths, monkeypatch):
    root, _ = package(tmp_path)
    monkeypatch.setattr(theme_store, "OWNER", os.geteuid() + 1)
    with pytest.raises(PermissionError):
        run_theme(["install", str(root), "--yes"], paths)
    with pytest.raises(PermissionError):
        run_theme(["remove", "custom-theme"], paths)


def test_replace_refuses_existing_theme_symlink(tmp_path, paths):
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    dest = paths.root / "ui/themes/custom-theme"
    import shutil

    shutil.rmtree(dest)
    dest.symlink_to(root)
    with pytest.raises(OSError):
        run_theme(["install", str(root), "--yes"], paths)
    assert dest.is_symlink()


def test_theme_commands_in_ui_help():
    from boxmunge.commands.usage import usage_for

    text = usage_for("ui")
    for command in ("theme install", "theme list", "theme remove"):
        assert command in text
