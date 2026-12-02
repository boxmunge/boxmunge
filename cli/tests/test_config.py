"""Tests for .boxmunge config parsing, validation, and discovery."""

import os
import pytest
from pathlib import Path

from boxmunge_cli.config import (
    load_config,
    discover_config,
    validate_config,
    ConfigError,
)


class TestLoadConfig:
    def test_loads_valid_config(self, boxmunge_config: Path) -> None:
        cfg = load_config(boxmunge_config / ".boxmunge")
        assert cfg["server"] == "box.example.com"
        assert cfg["port"] == 922
        assert cfg["user"] == "deploy"
        assert cfg["project"] == "myapp"

    def test_defaults_port(self, tmp_path: Path) -> None:
        (tmp_path / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        cfg = load_config(tmp_path / ".boxmunge")
        assert cfg["port"] == 922

    def test_defaults_user(self, tmp_path: Path) -> None:
        (tmp_path / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        cfg = load_config(tmp_path / ".boxmunge")
        assert cfg["user"] == "deploy"

    def test_defaults_project_from_dir_name(self, tmp_path: Path) -> None:
        project_dir = tmp_path / "my-app"
        project_dir.mkdir()
        (project_dir / ".boxmunge").write_text("server: box.example.com\n")
        cfg = load_config(project_dir / ".boxmunge")
        assert cfg["project"] == "my-app"

    def test_missing_server_raises(self, tmp_path: Path) -> None:
        (tmp_path / ".boxmunge").write_text("port: 922\n")
        with pytest.raises(ConfigError, match="server"):
            load_config(tmp_path / ".boxmunge")

    def test_file_not_found_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="not found"):
            load_config(tmp_path / ".boxmunge")


class TestValidateConfig:
    def test_valid_config_passes(self) -> None:
        validate_config({
            "server": "box.example.com",
            "port": 922, "user": "deploy", "project": "myapp",
        })

    def test_rejects_injection_in_server(self) -> None:
        with pytest.raises(ConfigError, match="server"):
            validate_config({
                "server": "; rm -rf /",
                "port": 922, "user": "deploy", "project": "myapp",
            })

    def test_rejects_backtick_in_server(self) -> None:
        with pytest.raises(ConfigError, match="server"):
            validate_config({
                "server": "`whoami`.evil.com",
                "port": 922, "user": "deploy", "project": "myapp",
            })

    def test_rejects_dollar_in_server(self) -> None:
        with pytest.raises(ConfigError, match="server"):
            validate_config({
                "server": "$HOME.evil.com",
                "port": 922, "user": "deploy", "project": "myapp",
            })

    def test_rejects_spaces_in_server(self) -> None:
        with pytest.raises(ConfigError, match="server"):
            validate_config({
                "server": "box .example.com",
                "port": 922, "user": "deploy", "project": "myapp",
            })

    def test_rejects_port_out_of_range(self) -> None:
        with pytest.raises(ConfigError, match="port"):
            validate_config({
                "server": "box.example.com", "port": 99999,
                "user": "deploy", "project": "myapp",
            })

    def test_rejects_port_zero(self) -> None:
        with pytest.raises(ConfigError, match="port"):
            validate_config({
                "server": "box.example.com", "port": 0,
                "user": "deploy", "project": "myapp",
            })

    def test_rejects_non_integer_port(self) -> None:
        with pytest.raises(ConfigError, match="port"):
            validate_config({
                "server": "box.example.com", "port": "abc",
                "user": "deploy", "project": "myapp",
            })

    def test_rejects_invalid_user(self) -> None:
        with pytest.raises(ConfigError, match="user"):
            validate_config({
                "server": "box.example.com", "port": 922,
                "user": "root; whoami", "project": "myapp",
            })

    def test_rejects_invalid_project(self) -> None:
        with pytest.raises(ConfigError, match="project"):
            validate_config({
                "server": "box.example.com", "port": 922,
                "user": "deploy", "project": "BAD NAME!",
            })

    def test_accepts_ip_address(self) -> None:
        validate_config({
            "server": "192.168.1.100",
            "port": 922, "user": "deploy", "project": "myapp",
        })

    def test_accepts_ipv6(self) -> None:
        validate_config({
            "server": "::1",
            "port": 922, "user": "deploy", "project": "myapp",
        })


class TestDiscoverConfig:
    def test_finds_in_current_dir(self, boxmunge_config: Path) -> None:
        path = discover_config(boxmunge_config)
        assert path == boxmunge_config / ".boxmunge"

    def test_finds_in_parent_dir(self, boxmunge_config: Path) -> None:
        subdir = boxmunge_config / "src" / "deep"
        subdir.mkdir(parents=True)
        path = discover_config(subdir)
        assert path == boxmunge_config / ".boxmunge"

    def test_raises_when_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="No .boxmunge found"):
            discover_config(tmp_path)


class TestStricterConfig:
    def _load(self, tmp_path: Path, text: str):
        (tmp_path / ".boxmunge").write_text(text)
        return load_config(tmp_path / ".boxmunge")

    @pytest.mark.parametrize("field, value", [
        ("server", "box.example.com\n"), ("user", "deploy\n"), ("project", "myapp\n"),
    ])
    def test_trailing_newline_is_rejected(self, field: str, value: str) -> None:
        config = {"server": "box.example.com", "port": 922, "user": "deploy",
                  "project": "myapp", field: value}
        with pytest.raises(ConfigError, match=field):
            validate_config(config)

    def test_boolean_port_is_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="port"):
            self._load(tmp_path, "server: box.example.com\nport: true\nproject: myapp\n")

    def test_unknown_keys_are_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="prot.*server, port, user, project"):
            self._load(tmp_path, "server: box.example.com\nprot: 2222\nproject: myapp\n")

    def test_yaml_errors_are_config_errors_naming_the_file(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match=str(tmp_path)):
            self._load(tmp_path, "server: [unclosed\n")

    def test_errors_name_the_file(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match=str(tmp_path)):
            self._load(tmp_path, "server: 'a b'\nproject: myapp\n")

    @pytest.mark.parametrize("server", ["-oProxyCommand=id", "[::1]"])
    def test_server_cannot_be_an_option_or_bracketed(self, server: str) -> None:
        with pytest.raises(ConfigError, match="server"):
            validate_config({"server": server, "port": 922, "user": "deploy",
                             "project": "myapp"})


class TestBoundedDiscovery:
    def test_home_config_does_not_capture_projects(self, tmp_path: Path, monkeypatch) -> None:
        home = tmp_path / "home"
        work = home / "code" / "myapp"
        work.mkdir(parents=True)
        (home / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        monkeypatch.setenv("HOME", str(home))
        with pytest.raises(ConfigError, match="No .boxmunge found"):
            discover_config(work)

    def test_stops_at_the_repository_root(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        (tmp_path / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / "src").mkdir()
        with pytest.raises(ConfigError, match="No .boxmunge found"):
            discover_config(repo / "src")


class TestTrustedDiscovery:
    def test_file_owned_by_another_user_is_refused(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        (tmp_path / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        uid = os.getuid()
        monkeypatch.setattr("boxmunge_cli.config.os.getuid", lambda: uid + 1)
        with pytest.raises(ConfigError, match="not used"):
            discover_config(tmp_path)

    def test_world_writable_file_is_refused(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        cfg = tmp_path / ".boxmunge"
        cfg.write_text("server: box.example.com\nproject: myapp\n")
        cfg.chmod(0o666)
        with pytest.raises(ConfigError, match="not used"):
            discover_config(tmp_path)

    def test_walk_stops_at_a_directory_owned_by_someone_else(self, tmp_path: Path,
                                                             monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        shared = tmp_path / "shared"
        work = shared / "work"
        work.mkdir(parents=True)
        (shared / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        real = os.stat

        def fake_stat(path, *a, **kw):
            st = real(path, *a, **kw)
            if Path(path) == work:
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink,
                                       st.st_uid + 1, *tuple(st)[5:]))
            return st

        monkeypatch.setattr(Path, "stat", lambda self, **kw: fake_stat(self, **kw))
        with pytest.raises(ConfigError, match=rf"stopped at {work} \(owned by uid "):
            discover_config(work)

    def test_parent_config_is_announced(self, tmp_path: Path, monkeypatch, capsys) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        (tmp_path / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        sub = tmp_path / "src"
        sub.mkdir()
        discover_config(sub)
        assert f"Using {tmp_path.resolve() / '.boxmunge'}" in capsys.readouterr().err
        discover_config(tmp_path)
        assert capsys.readouterr().err == ""

    def test_refusal_names_the_owner_and_the_fix(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        (tmp_path / ".boxmunge").write_text("server: box.example.com\nproject: myapp\n")
        uid = os.getuid()
        monkeypatch.setattr("boxmunge_cli.config.os.getuid", lambda: uid + 1)
        with pytest.raises(ConfigError, match=rf"owned by uid {uid}.*chown"):
            discover_config(tmp_path)

    def test_world_writable_refusal_offers_chmod(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        cfg = tmp_path / ".boxmunge"
        cfg.write_text("server: box.example.com\nproject: myapp\n")
        cfg.chmod(0o666)
        with pytest.raises(ConfigError, match="writable by everyone.*chmod o-w"):
            discover_config(tmp_path)

    def test_a_link_to_a_good_file_is_used(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        real = tmp_path / "dotfiles" / "boxmunge"
        real.parent.mkdir()
        real.write_text("server: box.example.com\nproject: myapp\n")
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / ".boxmunge").symlink_to(real)
        assert discover_config(proj) == proj / ".boxmunge"

    def test_a_link_to_a_bad_file_is_refused_naming_the_target(self, tmp_path: Path,
                                                               monkeypatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
        real = tmp_path / "boxmunge-shared"
        real.write_text("server: box.example.com\nproject: myapp\n")
        real.chmod(0o666)
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / ".boxmunge").symlink_to(real)
        with pytest.raises(ConfigError, match=r"is a link to .*boxmunge-shared; .*writable"):
            discover_config(proj)
