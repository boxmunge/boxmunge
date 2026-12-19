# SPDX-License-Identifier: Apache-2.0
from contextlib import contextmanager
import hashlib
import io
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
    "answer,installed", [("yes", False), ("y", True), ("Y", True), ("no", False)]
)
def test_terminal_confirmation(tmp_path, paths, monkeypatch, capsys, answer, installed):
    root, _ = package(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: answer)
    if installed:
        run_theme(["install", str(root)], paths)
    else:
        with pytest.raises(SystemExit) as exc:
            run_theme(["install", str(root)], paths)
        assert exc.value.code == 1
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
        assert _ == "ui theme install"
        return True

    monkeypatch.setattr("boxmunge.commands.ui_theme.confirm", confirm)
    run_theme(["install", str(root)], paths)
    assert (paths.root / "ui/themes/custom-theme/theme.css").read_bytes() == b""


def test_invalid_never_prompts(tmp_path, paths, monkeypatch):
    root, doc = package(tmp_path)
    doc["id"] = "graphite"
    save(root, doc)
    monkeypatch.setattr(
        "boxmunge.commands.ui_theme.confirm", lambda _: pytest.fail("prompt before validation")
    )
    with pytest.raises(ValueError):
        run_theme(["install", str(root)], paths)
    assert not (paths.root / "ui").exists()


@pytest.mark.parametrize("unattended", [False, True])
def test_install_explains_checks_and_limits_before_confirmation(
    tmp_path, paths, monkeypatch, capsys, unattended
):
    root, _ = package(tmp_path)
    (root / "theme.css").write_text('input[value^="a"]{color:red !important}')

    def confirm(_):
        assert "Not checked:" in capsys.readouterr().out
        return True

    monkeypatch.setattr("boxmunge.commands.ui_theme.confirm", confirm)
    args = ["install", str(root)] + (["--yes"] if unattended else [])
    run_theme(args, paths)
    output = capsys.readouterr().out
    if unattended:
        assert "Checked:" in output
        for text in ("package", "token", "gate contrast", "CSS subset", "asset"):
            assert text in output
        assert "Not checked:" in output
        for text in ("!important", "attribute selectors", "dashboard contrast", "overlays"):
            assert text in output
    assert output.endswith("Installed theme custom-theme 1.2.3.\n")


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


def test_list_empty_and_missing_index_reported(tmp_path, paths):
    assert theme_store.listing(paths) == []
    root, _ = package(tmp_path)
    run_theme(["install", str(root), "--yes"], paths)
    (paths.root / "ui/themes/custom-theme/index.json").unlink()
    records = theme_store.listing(paths)
    assert records[0]["id"] == "custom-theme"
    assert "index.json" in records[0]["error"]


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
    # The command routes a non-root caller through root's helper
    # (test_ui_theme_deploy); the store itself refuses direct mutation.
    from boxmunge.theme_package import validate_package
    with pytest.raises(PermissionError, match="ui theme install over SSH"):
        theme_store.install(paths, validate_package(root))
    with pytest.raises(PermissionError, match="ui theme remove over SSH"):
        theme_store.remove(paths, "custom-theme", None)
    assert not (paths.root / "ui").exists()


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


def installed_theme(paths, identity):
    dest = paths.root / "ui" / "themes" / identity
    dest.mkdir(parents=True, mode=0o755)
    lock = paths.root / 'ui/.themes.lock'
    lock.touch(exist_ok=True)
    lock.chmod(0o600)
    index = dict(format="boxmunge.theme-index/1", id=identity,
                 name="Custom theme", version="1.2.3", licence="MIT", assets={
                     name: {"size": 0, "sha256": hashlib.sha256(b"").hexdigest()}
                     for name in ("tokens.css", "fonts.css", "theme.css")})
    for name in index["assets"]:
        (dest / name).write_bytes(b"")
    (dest / "index.json").write_text(json.dumps(index))
    return dest


def break_index(dest, problem, monkeypatch):
    if problem == "corrupt":
        (dest / "index.json").write_text("{")
        return "Expecting property name"
    if problem == "missing":
        (dest / "index.json").unlink()
        return "No such file"
    real_open = os.open
    target = dest.stat()

    def deny_index(path, flags, *args, dir_fd=None, **kwargs):
        if path == "index.json" and dir_fd is not None:
            info = os.fstat(dir_fd)
            if (info.st_dev, info.st_ino) == (target.st_dev, target.st_ino):
                raise PermissionError(13, "Permission denied", "index.json")
        return real_open(path, flags, *args, dir_fd=dir_fd, **kwargs)

    monkeypatch.setattr(os, "open", deny_index)
    return "Permission denied"


@pytest.mark.parametrize("problem", ["corrupt", "unreadable", "missing"])
def test_list_keeps_good_theme_and_reports_broken(paths, monkeypatch, capsys, problem):
    bad = installed_theme(paths, "aa-broken")
    installed_theme(paths, "zz-good")
    reason = break_index(bad, problem, monkeypatch)
    records = theme_store.listing(paths)
    assert [r["id"] for r in records] == ["aa-broken", "zz-good"]
    assert reason in records[0]["error"]
    assert records[1]["name"] == "Custom theme"
    with pytest.raises(SystemExit) as exc:
        run_theme(["list"], paths)
    assert exc.value.code == 1
    output = capsys.readouterr().out
    assert "aa-broken  ERROR:" in output
    assert reason in output
    assert "zz-good  Custom theme  1.2.3  MIT" in output


@pytest.mark.parametrize("problem", ["corrupt", "unreadable", "missing"])
def test_remove_broken_index_never_follows_nested_links(paths, tmp_path, monkeypatch, problem):
    bad = installed_theme(paths, "aa-broken")
    break_index(bad, problem, monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("untouched")
    (bad / "linked-dir").symlink_to(outside, target_is_directory=True)
    (bad / "linked-file").symlink_to(outside / "keep")
    run_theme(["remove", "aa-broken"], paths)
    assert not bad.exists()
    assert (outside / "keep").read_text() == "untouched"


@pytest.mark.parametrize("problem", ["owner", "mode", "symlink", "file"])
def test_unsafe_directory_listed_but_removal_refused(paths, tmp_path, monkeypatch, problem):
    dest = installed_theme(paths, "aa-broken")
    (dest / "index.json").unlink()
    if problem == "owner":
        real_fstat = os.fstat
        target = dest.stat()

        def wrong_owner(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (target.st_dev, target.st_ino):
                values = list(info)
                values[4] = os.geteuid() + 1
                return os.stat_result(values)
            return info

        monkeypatch.setattr(os, "fstat", wrong_owner)
    elif problem == "mode":
        dest.chmod(0o777)
    else:
        for asset in dest.iterdir():
            asset.unlink()
        dest.rmdir()
        if problem == "symlink":
            dest.symlink_to(tmp_path, target_is_directory=True)
        else:
            dest.write_text("keep")
    with pytest.raises((ValueError, OSError), match=(
        "root-owned" if problem in {"owner", "mode"} else "directory|symbolic"
    )):
        run_theme(["remove", "aa-broken"], paths)
    assert dest.exists()
    records = theme_store.listing(paths)
    assert records[0]["id"] == "aa-broken"
    assert records[0]["error"]


def test_selected_broken_theme_checked_before_directory(paths, monkeypatch):
    dest = installed_theme(paths, "aa-broken")
    (dest / "index.json").write_text("{")
    dest.chmod(0o777)
    monkeypatch.setattr("boxmunge.api.appearance.stored", lambda _: {"theme": "aa-broken"})
    with pytest.raises(ValueError, match="selected"):
        run_theme(["remove", "aa-broken"], paths)
    assert dest.is_dir()
    records = theme_store.listing(paths)
    assert records[0]["id"] == "aa-broken"
    assert "root-owned" in records[0]["error"]


@pytest.mark.parametrize("operation", ["install", "remove"])
@pytest.mark.parametrize("suffix", ["new", "remove"])
def test_mutations_sweep_only_exact_owned_staging_dirs(paths, tmp_path, monkeypatch, operation, suffix):
    installed_theme(paths, "custom-theme")
    parent = paths.root / "ui/themes"
    stale = parent / f".old-theme.0123456789abcdef.{suffix}"
    stale.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("untouched")
    (stale / "link").symlink_to(outside, target_is_directory=True)
    preserved = []
    for name in (
        f".old-theme.0123456789abcdeg.{suffix}",
        f".old-theme.0123456789abcde.{suffix}",
        f".old-theme.0123456789abcdef0.{suffix}",
        f".old-theme.0123456789abcdef.{suffix}.extra",
        f".BAD.0123456789abcdef.{suffix}",
        f".graphite.0123456789abcdef.{suffix}",
    ):
        path = parent / name
        path.mkdir()
        preserved.append(path)
    link = parent / f".linked-theme.0123456789abcdef.{suffix}"
    link.symlink_to(outside, target_is_directory=True)
    plain = parent / f".plain-theme.0123456789abcdef.{suffix}"
    plain.write_text("keep")
    unowned = parent / f".unowned-theme.0123456789abcdef.{suffix}"
    unowned.mkdir()
    real_stat = os.stat

    def wrong_owner(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if path == unowned.name and kwargs.get("dir_fd") is not None:
            values = list(info)
            values[4] = os.geteuid() + 1
            return os.stat_result(values)
        return info

    monkeypatch.setattr(os, "stat", wrong_owner)
    if operation == "install":
        root, _ = package(tmp_path)
        run_theme(["install", str(root), "--yes"], paths)
    else:
        run_theme(["remove", "custom-theme"], paths)
    assert not stale.exists()
    assert all(path.is_dir() for path in preserved)
    assert link.is_symlink()
    assert plain.read_text() == "keep"
    assert unowned.is_dir()
    assert (outside / "keep").read_text() == "untouched"


def test_nonterminal_install_refuses_without_reading(tmp_path, paths, monkeypatch, capsys):
    root, _ = package(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO("yes\n"))
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("read without terminal"))
    with pytest.raises(SystemExit) as exc:
        run_theme(["install", str(root)], paths)
    assert exc.value.code == 1
    output = capsys.readouterr()
    assert "dashboard CSS" in output.out
    assert "--yes" in output.err
    assert "Nothing was changed" in output.err
    assert not (paths.root / "ui").exists()


def test_list_permission_denial_explains_deploy_access(paths, monkeypatch, capsys):
    def denied(_):
        raise PermissionError(13, 'Permission denied', '.themes.lock')
    monkeypatch.setattr(theme_store, 'listing', denied)
    with pytest.raises(SystemExit) as exc:
        run_theme(['list'], paths)
    assert exc.value.code == 1
    detail = capsys.readouterr().err
    assert 'deploy' in detail.lower() and 'root' in detail.lower()
    assert 'ui theme install' in detail and 'sudo' not in detail
    assert 'Errno' not in detail


@pytest.mark.parametrize('mask', [0o022, 0o077])
def test_install_creates_private_lock(tmp_path, paths, mask):
    root, _ = package(tmp_path)
    old = os.umask(mask)
    try:
        run_theme(['install', str(root), '--yes'], paths)
    finally:
        os.umask(old)
    info = (paths.root / 'ui/.themes.lock').stat()
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_uid == theme_store.OWNER


def test_list_same_size_damage_exits_nonzero(tmp_path, paths, capsys):
    root, _ = package(tmp_path)
    run_theme(['install', str(root), '--yes'], paths)
    target = paths.root / 'ui/themes/custom-theme/tokens.css'
    target.write_bytes(b'x' * target.stat().st_size)
    with pytest.raises(SystemExit) as exc:
        run_theme(['list'], paths)
    assert exc.value.code == 1
    assert 'sha256' in capsys.readouterr().out


def test_remove_requires_selection_factory(paths):
    with pytest.raises(TypeError, match="selection_locked"):
        theme_store.remove(paths, "custom-theme")


def test_remove_holds_themes_then_injected_selection_lock(paths, monkeypatch):
    dest = installed_theme(paths, "custom-theme")
    held = []
    real_locked = theme_store._locked
    real_rename = theme_store.rename_noreplace

    @contextmanager
    def themes_locked(ui):
        with real_locked(ui):
            held.append("themes")
            try:
                yield
            finally:
                assert held.pop() == "themes"

    @contextmanager
    def selection_locked():
        assert held == ["themes"]
        held.append("appearance")
        try:
            yield "other-theme"
            assert not dest.exists()
        finally:
            assert held.pop() == "appearance"

    def rename(*args):
        assert held == ["themes", "appearance"]
        return real_rename(*args)

    monkeypatch.setattr(theme_store, "_locked", themes_locked)
    monkeypatch.setattr(theme_store, "rename_noreplace", rename)
    theme_store.remove(paths, "custom-theme", selection_locked)
    assert held == []
    assert not dest.exists()
