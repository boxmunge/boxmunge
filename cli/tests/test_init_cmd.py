"""Tests for boxmunge init command."""

import yaml
from pathlib import Path

from boxmunge_cli.init_cmd import run_init


class TestRunInit:
    def test_creates_boxmunge_config(self, tmp_path: Path) -> None:
        result = run_init(tmp_path, server="box.example.com", project="myapp")
        assert result == 0
        cfg = yaml.safe_load((tmp_path / ".boxmunge").read_text())
        assert cfg["server"] == "box.example.com"
        assert cfg["port"] == 922
        assert cfg["user"] == "deploy"

    def test_project_defaults_to_dir_name(self, tmp_path: Path) -> None:
        project_dir = tmp_path / "my-cool-app"
        project_dir.mkdir()
        run_init(project_dir, server="box.example.com")
        cfg = yaml.safe_load((project_dir / ".boxmunge").read_text())
        assert cfg["project"] == "my-cool-app"

    def test_custom_port_user_project(self, tmp_path: Path) -> None:
        run_init(tmp_path, server="10.0.0.1", port=2222, user="admin", project="myapp")
        cfg = yaml.safe_load((tmp_path / ".boxmunge").read_text())
        assert cfg["port"] == 2222
        assert cfg["user"] == "admin"
        assert cfg["project"] == "myapp"

    def test_refuses_overwrite_without_force(self, tmp_path: Path) -> None:
        (tmp_path / ".boxmunge").write_text("server: old\n")
        result = run_init(tmp_path, server="new.example.com")
        assert result == 1
        assert "old" in (tmp_path / ".boxmunge").read_text()

    def test_force_overwrites(self, tmp_path: Path) -> None:
        (tmp_path / ".boxmunge").write_text("server: old\n")
        result = run_init(tmp_path, server="new.example.com", force=True, project="myapp")
        assert result == 0
        cfg = yaml.safe_load((tmp_path / ".boxmunge").read_text())
        assert cfg["server"] == "new.example.com"

    def test_invalid_project_name_fails(self, tmp_path: Path) -> None:
        result = run_init(tmp_path, server="box.example.com", project="BAD!")
        assert result == 1

    def test_scaffolds_when_no_manifest(self, tmp_path: Path) -> None:
        run_init(tmp_path, server="box.example.com", project="myapp")
        assert (tmp_path / "manifest.yml").exists()
        assert (tmp_path / "compose.yml").exists()
        assert (tmp_path / "boxmunge-scripts" / "smoke.sh").exists()
        assert (tmp_path / "Dockerfile").exists()

    def test_skips_scaffold_when_manifest_exists(self, tmp_path: Path) -> None:
        (tmp_path / "manifest.yml").write_text("project: existing\n")
        run_init(tmp_path, server="box.example.com", project="myapp")
        content = (tmp_path / "manifest.yml").read_text()
        assert "existing" in content

    def test_no_scaffold_flag(self, tmp_path: Path) -> None:
        run_init(tmp_path, server="box.example.com", project="myapp", no_scaffold=True)
        assert (tmp_path / ".boxmunge").exists()
        assert not (tmp_path / "manifest.yml").exists()

    def test_force_scaffold_creates_missing_only(self, tmp_path: Path) -> None:
        (tmp_path / "manifest.yml").write_text("project: existing\n")
        run_init(tmp_path, server="box.example.com", project="myapp", force_scaffold=True)
        assert "existing" in (tmp_path / "manifest.yml").read_text()
        assert (tmp_path / "compose.yml").exists()

    def test_scaffold_substitutes_project_name(self, tmp_path: Path) -> None:
        run_init(tmp_path, server="box.example.com", project="coolapp")
        manifest = (tmp_path / "manifest.yml").read_text()
        assert "coolapp" in manifest

    def test_scaffold_marks_the_host_to_change(self, tmp_path: Path) -> None:
        run_init(tmp_path, server="box.example.com", project="myapp")
        manifest = (tmp_path / "manifest.yml").read_text()
        assert "myapp.change-me.invalid" in manifest


class TestInitDoesNotWriteThroughSymlinks:
    def test_dangling_config_link_is_refused(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / ".boxmunge").symlink_to(tmp_path / "outside")
        assert run_init(proj, server="box.example.com", project="myapp", no_scaffold=True) == 1
        assert not (tmp_path / "outside").exists()

    def test_force_still_refuses_a_config_link_and_leaves_its_target(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        proj.mkdir()
        victim = tmp_path / "victim"
        victim.write_text("keep")
        (proj / ".boxmunge").symlink_to(victim)
        assert run_init(proj, server="box.example.com", project="myapp", force=True,
                        no_scaffold=True) == 1
        assert victim.read_text() == "keep"

    def test_force_replaces_a_regular_config_atomically(self, tmp_path: Path) -> None:
        (tmp_path / ".boxmunge").write_text("server: old\n")
        assert run_init(tmp_path, server="new.example.com", project="myapp", force=True) == 0
        assert "new.example.com" in (tmp_path / ".boxmunge").read_text()
        assert [p.name for p in tmp_path.glob(".boxmunge.*")] == []

    def test_scaffold_skips_a_dangling_link(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / "app.py").symlink_to(tmp_path / "outside.py")
        assert run_init(proj, server="box.example.com", project="myapp") == 0
        assert not (tmp_path / "outside.py").exists()
        assert (proj / "app.py").is_symlink()

    def test_scaffold_refuses_a_linked_scripts_directory(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        proj.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        (proj / "boxmunge-scripts").symlink_to(outside)
        assert run_init(proj, server="box.example.com", project="myapp") == 1
        assert list(outside.iterdir()) == []
        assert not (proj / ".boxmunge").exists()
        assert not (proj / "app.py").exists()

    def test_scaffold_refuses_a_file_where_the_scripts_directory_goes(self, tmp_path,
                                                                      capsys) -> None:
        (tmp_path / "boxmunge-scripts").write_text("x")
        assert run_init(tmp_path, server="box.example.com", project="myapp") == 1
        assert "not a directory" in capsys.readouterr().err
        assert not (tmp_path / ".boxmunge").exists()
        assert not (tmp_path / "manifest.yml").exists()

    def test_config_directory_is_a_clean_error_even_with_force(self, tmp_path, capsys) -> None:
        (tmp_path / ".boxmunge").mkdir()
        assert run_init(tmp_path, server="box.example.com", project="myapp", force=True) == 1
        assert "is a directory" in capsys.readouterr().err

    def test_kept_files_are_reported(self, tmp_path, capsys) -> None:
        (tmp_path / "app.py").write_text("mine")
        assert run_init(tmp_path, server="box.example.com", project="myapp") == 0
        assert "Kept existing app.py" in capsys.readouterr().out
        assert (tmp_path / "app.py").read_text() == "mine"

    def test_dangling_manifest_link_counts_as_present(self, tmp_path: Path) -> None:
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / "manifest.yml").symlink_to(tmp_path / "outside.yml")
        assert run_init(proj, server="box.example.com", project="myapp") == 0
        assert not (proj / "compose.yml").exists()
