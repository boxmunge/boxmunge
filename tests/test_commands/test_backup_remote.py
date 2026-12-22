"""backup-remote set/show: probe first, write only on success, never leak the key."""
from __future__ import annotations

import io
import os
import stat
import subprocess

import pytest
import yaml

import boxmunge.commands.backup_remote_cmd as cmd
import boxmunge.offsite_probe as offsite_probe
from boxmunge.commands.argv import parse_args
from boxmunge.commands.backup_remote_show import run_show
from boxmunge.offsite_remote import RemoteSpec
from boxmunge.paths import BoxPaths
from boxmunge.system_container import SystemContainerError

KEY = "K005abcdefSECRETkeyMATERIALwxyz"
KEY_ID = "0051234567890abcd0000000001"
YML = """\
# boxmunge host configuration
hostname: box1.example.com

pushover:
  user_key: ""
  app_token: ""

# off-site
backup_remote: ""

health:
  check_interval_minutes: 5
"""
OTHER = "[other]\ntype = s3\nprovider = AWS\naccess_key_id = AKIAOTHER\n"


class FakeRemote:
    """The system container running rclone against an in-memory bucket."""

    def __init__(self, fail: dict[str, str] | None = None) -> None:
        self.fail = fail or {}
        self.argv: list[list[str]] = []
        self.objects: dict[str, str] = {}
        self.files: dict[str, str] = {}   # the container's /tmp
        self.listing: list[str] = []      # the target path's entries (rclone lsf)

    def _maybe_fail(self, cmd: list[str]) -> None:
        verb = cmd[1] if cmd[0] == "rclone" else cmd[0]
        if verb in self.fail:
            raise SystemContainerError(f"Command failed in system container: "
                                       f"{' '.join(cmd)}\n{self.fail[verb]}")

    def run(self, cmd: list[str], timeout: int = 0) -> subprocess.CompletedProcess:
        self.argv.append(cmd)
        self._maybe_fail(cmd)
        out = ""
        if cmd[0] == "rm":
            self.files.pop(cmd[-1], None)
        elif cmd[0] == "sh":
            assert cmd[2] == "rm -f /tmp/boxmunge-remote-probe-*.conf"
            self.files.clear()
        elif cmd[1] == "lsf":
            out = "".join(f"{e}\n" for e in self.listing)
        elif cmd[1] == "cat":
            out = self.objects[cmd[2]]
        elif cmd[1] == "deletefile":
            del self.objects[cmd[2]]
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    def pipe(self, cmd: list[str], *, stdin: int, stdout: int, timeout: int = 0) -> None:
        self.argv.append(cmd)
        data = os.read(stdin, 65536).decode()
        if cmd[0] == "sh":
            assert "umask 077" in cmd[2]
            self.files[cmd[-1]] = data
            return
        self._maybe_fail(cmd)
        self.objects[cmd[2]] = data


@pytest.fixture
def box(paths: BoxPaths, monkeypatch) -> BoxPaths:
    paths.config_file.write_text(YML)
    paths.config_file.chmod(0o640)
    paths.rclone_config_dir.mkdir()
    paths.rclone_config.write_text(OTHER)
    paths.rclone_config.chmod(0o640)
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    return paths


@pytest.fixture
def remote(monkeypatch) -> FakeRemote:
    fake = FakeRemote()
    monkeypatch.setattr(offsite_probe, "connect", lambda _paths: fake)
    return fake


def _stdin(monkeypatch, text: str) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def _set(paths: BoxPaths, *extra: str) -> int:
    retention = [] if "--lifecycle-external" in extra else ["--max-age", "35d"]
    args = ["--backend", "b2", "--bucket", "my-bucket", "--key-id", KEY_ID,
            "--key-stdin", *retention, *extra]
    return cmd.run_set(paths, parse_args("backup-remote", args, options=cmd.SET_OPTIONS,
                                         flags=cmd.SET_FLAGS))


def _snapshot(paths: BoxPaths) -> tuple[bytes, bytes, int, int]:
    return (paths.rclone_config.read_bytes(), paths.config_file.read_bytes(),
            paths.rclone_config.stat().st_mode, paths.config_file.stat().st_mode)


def test_hint_ignores_the_echoed_command_line() -> None:
    """The probe's random config name can hold "403"; the reading goes by rclone's output."""
    spec = RemoteSpec(name="offsite", backend="b2", bucket="bkt", path="p", key_id=KEY_ID,
                      key=KEY, max_age="35d")
    said = offsite_probe.summarise(
        "Command failed in system container: rclone rcat --config /tmp/x-0b4034.conf o:bkt/p\n"
        "ERROR : dial tcp: lookup api.backblazeb2.com: no such host", spec)
    assert said.startswith("the remote could not be reached")


def test_the_echoed_command_line_is_not_shown() -> None:
    """Gate A8: the echo says "failed", so it was picked as the first shown line."""
    spec = RemoteSpec(name="offsite", backend="b2", bucket="bkt", path="p", key_id=KEY_ID,
                      key=KEY, max_age="35d")
    said = offsite_probe.summarise(
        "Command failed in system container: rclone lsd offsite:bkt --config /tmp/boxmunge-remote-probe-1.conf\n"
        "2026/12/22 11:00:00 CRITICAL: Failed to create file system: failed to authenticate: Unknown 401", spec)
    assert "Command failed in system container" not in said and "rclone lsd" not in said
    assert said.endswith("rclone said:\n  CRITICAL: Failed to create file system: failed to authenticate: Unknown 401")
    only_echo = offsite_probe.summarise("Command failed in system container: rclone lsd offsite:bkt", spec)
    assert only_echo == "rclone said:\n  (rclone said nothing)"


class TestSet:
    def test_success_writes_both_files_with_modes_kept(self, box, remote, monkeypatch) -> None:
        _stdin(monkeypatch, KEY + "\n")
        assert _set(box) == 0
        conf = box.rclone_config.read_text()
        assert conf.startswith(OTHER)   # the other remote is kept as written
        assert ("[offsite]\ntype = b2\naccount = " + KEY_ID + "\nkey = " + KEY
                + "\nhard_delete = true\n") in conf
        assert stat.S_IMODE(box.rclone_config.stat().st_mode) == 0o640
        assert stat.S_IMODE(box.config_file.stat().st_mode) == 0o640
        text = box.config_file.read_text()
        assert "# boxmunge host configuration" in text and "# off-site" in text
        doc = yaml.safe_load(text)
        assert doc["backup_remote"] == "offsite:my-bucket/box1.example.com"
        assert doc["backup_remote_max_age"] == "35d"
        assert "backup_remote_lifecycle" not in doc
        assert doc["health"] == {"check_interval_minutes": 5}
        # the probe ran, cleaned up its object and its temp config
        assert remote.objects == {} and remote.files == {}
        verbs = [c[1] for c in remote.argv if c[0] == "rclone"]
        assert verbs == ["lsd", "lsf", "rcat", "cat", "deletefile"]

    def test_writes_are_atomic_renames(self, box, remote, monkeypatch) -> None:
        _stdin(monkeypatch, KEY)
        before = (box.rclone_config.stat().st_ino, box.config_file.stat().st_ino)
        assert _set(box) == 0
        after = (box.rclone_config.stat().st_ino, box.config_file.stat().st_ino)
        assert before[0] != after[0] and before[1] != after[1]
        assert not [p for p in box.config.rglob("*.tmp")]

    def test_mode_wider_than_0640_is_narrowed(self, box, remote, monkeypatch) -> None:
        box.rclone_config.chmod(0o666)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 0
        assert stat.S_IMODE(box.rclone_config.stat().st_mode) == 0o640

    def test_lifecycle_external_has_no_hard_delete(self, box, remote, monkeypatch) -> None:
        _stdin(monkeypatch, KEY)
        assert _set(box, "--lifecycle-external", "--path", "boxes/one") == 0
        assert "hard_delete" not in box.rclone_config.read_text()
        doc = yaml.safe_load(box.config_file.read_text())
        assert doc["backup_remote"] == "offsite:my-bucket/boxes/one"
        assert doc["backup_remote_lifecycle"] == "external"
        assert "backup_remote_max_age" not in doc

    @pytest.mark.parametrize("verb,stderr,said", [
        ("lsd", "2026/12/14 10:00:00 CRITICAL: Failed to create file system: 401 bad_auth_token",
         "key ID or key was rejected"),
        ("lsd", "ERROR : : error listing: directory not found", "bucket does not exist"),
        ("rcat", "ERROR : dial tcp: lookup api.backblazeb2.com: no such host",
         "could not be reached"),
        ("cat", "ERROR : something odd", "read the test file back"),
    ])
    def test_probe_failure_changes_nothing(self, box, remote, monkeypatch, capsys,
                                           verb, stderr, said) -> None:
        remote.fail = {verb: stderr}
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        assert _snapshot(box) == before
        err = capsys.readouterr().err
        assert "nothing was changed" in err and said in err
        assert remote.files == {}   # the temp config is removed even on failure

    def test_delete_refused_fails_with_max_age(self, box, remote, monkeypatch, capsys) -> None:
        remote.fail = {"deletefile": "ERROR : 401 unauthorized"}
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        assert _snapshot(box) == before
        assert "needs delete permission" in capsys.readouterr().err

    def test_delete_refused_is_a_note_with_external_lifecycle(self, box, remote, monkeypatch,
                                                              capsys) -> None:
        remote.fail = {"deletefile": "ERROR : 401 unauthorized"}
        _stdin(monkeypatch, KEY)
        assert _set(box, "--lifecycle-external") == 0
        assert "test file" in capsys.readouterr().out

    def test_key_never_in_argv_logs_or_output(self, box, remote, monkeypatch, capsys) -> None:
        remote.fail = {}
        _stdin(monkeypatch, KEY)
        assert _set(box) == 0
        _stdin(monkeypatch, KEY)
        remote.fail = {"lsd": f"ERROR : echoed {KEY} back"}   # rclone quoting it: struck out
        box.config_file.write_text(YML)
        assert _set(box, "--remote-name", "second", "--yes") == 1
        out = capsys.readouterr()
        assert KEY not in out.out + out.err
        assert KEY_ID not in out.out + out.err
        assert not any(KEY in " ".join(c) for c in remote.argv)
        for f in box.root.rglob("*"):
            if f.is_file() and f != box.rclone_config:
                assert KEY.encode() not in f.read_bytes(), f

    def test_refused_for_non_root(self, box, remote, monkeypatch, capsys) -> None:
        monkeypatch.setattr(cmd, "running_as_root", lambda: False)
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        assert "sudo boxmunge-server backup-remote set" in capsys.readouterr().err
        assert _snapshot(box) == before and remote.argv == []

    def test_replacing_asks_and_declining_changes_nothing(self, box, remote, monkeypatch,
                                                          capsys) -> None:
        box.config_file.write_text(YML.replace('backup_remote: ""', "backup_remote: old:b/x"))
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)   # not a terminal: confirm refuses
        assert _set(box) == 1
        captured = capsys.readouterr()
        assert "backup_remote is old:b/x" in captured.out
        assert "--yes" in captured.err
        assert _snapshot(box) == before and remote.argv == []

    def test_replacing_same_named_section_asks(self, box, remote, monkeypatch, capsys) -> None:
        box.rclone_config.write_text(OTHER + "\n[offsite]\ntype = b2\naccount = x\nkey = y\n")
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        assert "has a [offsite] section" in capsys.readouterr().out

    def test_replacing_with_yes_replaces_the_section(self, box, remote, monkeypatch) -> None:
        box.rclone_config.write_text("[offsite]\ntype = b2\naccount = x\nkey = y\n\n" + OTHER)
        _stdin(monkeypatch, KEY)
        assert _set(box, "--yes") == 0
        conf = box.rclone_config.read_text()
        assert conf.count("[offsite]") == 1 and "account = x" not in conf
        assert conf.endswith(OTHER)

    def test_missing_flag_without_terminal_is_refused(self, box, remote, monkeypatch,
                                                      capsys) -> None:
        _stdin(monkeypatch, KEY)
        parsed = parse_args("backup-remote", ["--backend", "b2", "--key-stdin"],
                            options=cmd.SET_OPTIONS, flags=cmd.SET_FLAGS)
        assert cmd.run_set(box, parsed) == 1
        assert "--bucket is missing" in capsys.readouterr().err

    @pytest.mark.parametrize("stdin", [io.StringIO(""), None])
    def test_missing_key_without_terminal_prints_one_error(
        self, box, remote, monkeypatch, capsys, stdin,
    ) -> None:
        monkeypatch.setattr("sys.stdin", stdin)
        before = _snapshot(box)
        parsed = parse_args("backup-remote", [
            "--backend", "b2", "--bucket", "my-bucket", "--key-id", KEY_ID,
            "--max-age", "35d",
        ], options=cmd.SET_OPTIONS, flags=cmd.SET_FLAGS)
        assert cmd.run_set(box, parsed) == 1
        err = capsys.readouterr().err
        assert err.count("ERROR:") == 1
        assert "stdin is not a terminal" in err
        assert "--key-file FILE" in err and "--key-stdin" in err
        assert _snapshot(box) == before and remote.argv == []

    def test_key_file(self, box, remote, tmp_path) -> None:
        key_file = tmp_path / "key"
        key_file.write_text(KEY + "\n")
        parsed = parse_args("backup-remote", ["--backend", "s3", "--bucket", "bkt",
                                              "--region", "eu-west-1", "--key-id", KEY_ID,
                                              "--key-file", str(key_file),
                                              "--lifecycle-external"],
                            options=cmd.SET_OPTIONS, flags=cmd.SET_FLAGS)
        assert cmd.run_set(box, parsed) == 0
        assert (f"secret_access_key = {KEY}\nregion = eu-west-1\n"
                in box.rclone_config.read_text())

    def test_bad_key_refused_before_probe(self, box, remote, monkeypatch, capsys) -> None:
        _stdin(monkeypatch, "has space\n")
        assert _set(box) == 1
        assert remote.argv == [] and "no spaces" in capsys.readouterr().err


class TestShow:
    def _configured(self, box: BoxPaths) -> None:
        box.config_file.write_text(YML.replace('backup_remote: ""',
                                               "backup_remote: offsite:my-bucket/box1\n"
                                               "backup_remote_max_age: 35d"))
        box.rclone_config.write_text(f"[offsite]\ntype = b2\naccount = {KEY_ID}\n"
                                     f"key = {KEY}\nhard_delete = true\n")

    def test_show_masks_secrets(self, box, capsys) -> None:
        self._configured(box)
        assert run_show(box) == 0
        out = capsys.readouterr().out
        assert KEY not in out and KEY_ID not in out
        assert "wxyz" not in out and "key:" in out and " set" in out
        assert "****0001" in out
        assert "my-bucket" in out and "box1" in out and "35d" in out and "b2" in out
        assert "never" in out   # no sync recorded yet

    def test_show_without_read_access_to_rclone_conf(self, box, capsys, monkeypatch) -> None:
        self._configured(box)

        def denied(*_a, **_k):
            raise PermissionError(13, "Permission denied")
        monkeypatch.setattr("boxmunge.commands.backup_remote_show.read_text_nofollow", denied)
        assert run_show(box) == 0
        out = capsys.readouterr().out
        assert "cannot be read as this user" in out and "35d" in out

    def test_show_reports_last_sync_failure(self, box, capsys) -> None:
        from boxmunge.backup_evidence import record_sync_run
        self._configured(box)
        record_sync_run(box, "rclone copy to offsite:my-bucket/box1 failed: boom")
        assert run_show(box) == 0
        assert "FAILED" in capsys.readouterr().out

    def test_show_hides_inline_connection_string(self, box, capsys) -> None:
        box.config_file.write_text(YML.replace('backup_remote: ""',
                                               f'backup_remote: ":b2,account=x,key={KEY}:b/p"'))
        assert run_show(box) == 0
        assert KEY not in capsys.readouterr().out

    def test_show_unset(self, box, capsys) -> None:
        assert run_show(box) == 0
        assert "backup-remote set" in capsys.readouterr().out


@pytest.mark.parametrize("args,allowed", [
    (["show"], True), (["--help"], True), ([], True),
    (["set"], False), (["set", "--yes"], False), (["--yes", "set"], False),
    (["SET"], False), (["x"], False),
])
def test_deploy_shell_allows_show_only(args, allowed) -> None:
    from boxmunge.shell import ALLOWED_COMMANDS, operator_only_reason
    assert "backup-remote" in ALLOWED_COMMANDS
    reason = operator_only_reason("backup-remote", args)
    assert (reason is None) == allowed
    assert allowed or "sudo boxmunge-server backup-remote set" in reason


def test_cli_registers_backup_remote() -> None:
    from boxmunge.cli import COMMANDS
    assert COMMANDS["backup-remote"] is cmd.cmd_backup_remote


def test_probe_feeds_config_on_stdin_only(box, remote) -> None:
    from boxmunge.offsite_remote import RemoteSpec
    spec = RemoteSpec(name="offsite", backend="b2", bucket="bkt", path="p", key_id=KEY_ID,
                      key=KEY, max_age="35d")
    offsite_probe.probe(box, spec, lambda _entries: True)
    config_cmds = [c for c in remote.argv if c[0] == "sh" and "umask" in c[2]]
    assert len(config_cmds) == 1 and config_cmds[0][-1].startswith("/tmp/")
    rclone_cmds = [c for c in remote.argv if c[0] == "rclone"]
    assert all(c[-2:] == ["--config", config_cmds[0][-1]] for c in rclone_cmds)
    assert remote.argv[-1][:2] == ["rm", "-f"]


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_interactive_prompts_with_defaults(box, remote, monkeypatch, capsys) -> None:
    # backend, bucket, path (default), key ID, retention (default)
    monkeypatch.setattr("sys.stdin", _Terminal(f"b2\nmy-bucket\n\n{KEY_ID}\n\n"))
    monkeypatch.setattr("getpass.getpass", lambda _prompt: KEY)
    parsed = parse_args("backup-remote", [], options=cmd.SET_OPTIONS, flags=cmd.SET_FLAGS)
    assert cmd.run_set(box, parsed) == 0
    doc = yaml.safe_load(box.config_file.read_text())
    assert doc["backup_remote"] == "offsite:my-bucket/box1.example.com"
    assert doc["backup_remote_max_age"] == "35d"
    out = capsys.readouterr().out
    assert "[box1.example.com]" in out and "[35d]" in out and KEY not in out


def _parsed(*args: str):
    return parse_args("backup-remote", list(args), options=cmd.SET_OPTIONS, flags=cmd.SET_FLAGS)


class TestReviewFixes:
    def test_no_terminal_needs_an_explicit_retention(self, box, remote, monkeypatch,
                                                     capsys) -> None:
        _stdin(monkeypatch, KEY)
        before = _snapshot(box)
        assert cmd.run_set(box, _parsed("--backend", "b2", "--bucket", "my-bucket",
                                        "--key-id", KEY_ID, "--key-stdin")) == 1
        err = capsys.readouterr().err
        assert "--max-age" in err and "--lifecycle-external" in err
        assert _snapshot(box) == before and remote.argv == []

    def test_quoted_key_is_refused(self, box, remote, monkeypatch, capsys) -> None:
        box.config_file.write_text(YML + '"backup_remote": ""\n')
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        assert "quoted key" in capsys.readouterr().err
        assert _snapshot(box) == before and remote.argv == []

    def test_an_already_invalid_config_is_refused_before_the_probe(self, box, remote, monkeypatch,
                                                        capsys) -> None:
        box.config_file.write_text(YML + "ssh_port: lots\n")
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        err = capsys.readouterr().err
        assert "already has a problem" in err and "ssh_port" in err
        assert _snapshot(box) == before and remote.argv == []

    def test_stale_probe_configs_are_swept_first(self, box, remote, monkeypatch) -> None:
        remote.files["/tmp/boxmunge-remote-probe-old.conf"] = "stale"
        _stdin(monkeypatch, KEY)
        assert _set(box) == 0
        assert remote.argv[0] == ["sh", "-c", "rm -f /tmp/boxmunge-remote-probe-*.conf"]
        assert remote.files == {}

    def test_sigterm_during_probe_still_cleans_up(self, box, remote, monkeypatch,
                                                  capsys) -> None:
        import signal
        real_run = remote.run

        def terminated(command, timeout=0):
            if command[:2] == ["rclone", "lsd"]:
                signal.raise_signal(signal.SIGTERM)
            return real_run(command, timeout)
        monkeypatch.setattr(remote, "run", terminated)
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        assert "SIGTERM" in capsys.readouterr().err
        assert _snapshot(box) == before and remote.files == {}
        assert signal.getsignal(signal.SIGTERM) is not None

    def test_occupied_path_refused_without_terminal(self, box, remote, monkeypatch,
                                                    capsys) -> None:
        remote.listing = ["myapp/"]
        before = _snapshot(box)
        _stdin(monkeypatch, KEY)
        assert _set(box) == 1
        captured = capsys.readouterr()
        assert "another box" in captured.out and "--yes" in captured.err
        assert _snapshot(box) == before
        assert remote.files == {} and remote.objects == {}

    def test_occupied_path_with_yes_goes_on(self, box, remote, monkeypatch) -> None:
        remote.listing = ["myapp/"]
        _stdin(monkeypatch, KEY)
        assert _set(box, "--yes") == 0

    def test_occupied_path_asks_at_a_terminal(self, box, remote, monkeypatch) -> None:
        remote.listing = ["myapp/"]
        monkeypatch.setattr("sys.stdin", _Terminal("\ny\n"))   # default path, then yes
        monkeypatch.setattr("getpass.getpass", lambda _prompt: KEY)
        assert cmd.run_set(box, _parsed("--backend", "b2", "--bucket", "my-bucket",
                                        "--key-id", KEY_ID, "--max-age", "35d")) == 0

    def test_own_current_path_does_not_ask(self, box, remote, monkeypatch, capsys) -> None:
        box.config_file.write_text(YML.replace(
            'backup_remote: ""', "backup_remote: offsite:my-bucket/box1.example.com"))
        remote.listing = ["myapp/"]
        _stdin(monkeypatch, KEY)
        assert _set(box) == 0
        assert "this box's off-site copies" in capsys.readouterr().out
