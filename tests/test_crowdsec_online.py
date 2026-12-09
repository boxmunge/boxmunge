"""crowdsec_online(_run): one attempt per run at CrowdSec's servers, a backoff
after a refusal, and no call at all before the recorded time."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge import crowdsec_online as online
from boxmunge import crowdsec_online_run as runner
from boxmunge.paths import BoxPaths

T0 = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
FORBIDDEN = ('level=fatal msg="Failed to get Hub index : failed to download index: bad http '
             'code 403 while requesting https://hub-cdn.crowdsec.net/v1.4.6/.index.json"')
CADDY = "collection:crowdsecurity/caddy"
ALL = list(online.STEPS)


class FakeCscli:
    """Records each call; fails the calls whose first words are in `fail`."""

    def __init__(self, fail: dict[str, str] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail or {}

    def __call__(self, args: list[str]) -> tuple[int, str]:
        self.calls.append(args)
        for prefix, output in self.fail.items():
            if " ".join(args).startswith(prefix):
                return 1, output
        return 0, "ok"


@pytest.fixture
def paths(tmp_path: Path) -> BoxPaths:
    paths = BoxPaths(tmp_path / "bm")
    paths.root.mkdir()
    paths.upgrade_root.mkdir(mode=0o700)
    return paths


@pytest.fixture
def etc(tmp_path: Path) -> Path:
    """An /etc/crowdsec with every collection boxmunge relies on, registered."""
    etc = tmp_path / "etc"
    (etc / "collections").mkdir(parents=True)
    for name in ("linux", "sshd", "caddy"):
        (etc / "collections" / f"{name}.yaml").write_text("x")
    (etc / runner.CAPI_FILE).write_text("url: https://api.example\nlogin: a\npassword: b\n")
    return etc


def _run(paths, etc, cscli, now) -> int:
    return runner.run(paths, etc=etc, call=cscli, now=now)


def _record(paths: BoxPaths) -> dict:
    return json.loads(online.record_path(paths).read_text())


# --- backoff and classification ------------------------------------------------

@pytest.mark.parametrize(("failures", "wait"), [
    (1, timedelta(minutes=90)), (2, timedelta(hours=6)), (3, timedelta(hours=24)),
    (9, timedelta(hours=24)),
])
def test_backoff_is_90_minutes_then_6_hours_then_24_hours_at_most(failures, wait) -> None:
    assert online.backoff(failures) == wait


def test_backoff_refuses_a_count_below_one() -> None:
    with pytest.raises(ValueError):
        online.backoff(0)


@pytest.mark.parametrize(("output", "cls"), [
    (FORBIDDEN, online.RATE_LIMITED),
    ("api register (https://api.crowdsec.net/) : 403 Forbidden", online.RATE_LIMITED),
    ("unexpected status 429 Too Many Requests", online.RATE_LIMITED),
    ('Get "https://hub-cdn.crowdsec.net/x": dial tcp 1.2.3.4:443: i/o timeout', online.NETWORK),
    ("`cscli hub update` timed out after 300s", online.NETWORK),
    ("dial tcp 127.0.0.1:443: connect: connection refused", online.NETWORK),
    ("x509: certificate signed by unknown authority", online.NETWORK),
    ("remote error: tls: handshake failure", online.NETWORK),
    ("lookup hub-cdn.crowdsec.net: no such host", online.NETWORK),
    ("Downloaded version doesn't match index, please 'hub update'", online.ERROR),
    ("", online.ERROR),
])
def test_classify_names_rate_limits_and_network_failures(output, cls) -> None:
    assert online.classify(output) == cls


# --- what a run does ---------------------------------------------------------------

def test_nothing_pending_calls_nothing(paths, etc, capsys) -> None:
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == 0
    assert cscli.calls == [] and not online.record_path(paths).exists()
    assert capsys.readouterr().out == ""


def test_a_missing_collection_refreshes_the_index_then_installs_it(paths, etc) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == 0
    assert cscli.calls == [["hub", "update"],
                           ["collections", "install", "crowdsecurity/caddy", "--force"]]
    assert not online.record_path(paths).exists()


def test_a_refusal_stops_the_run_and_records_the_backoff(paths, etc, capsys) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    cscli = FakeCscli({"hub update": FORBIDDEN})
    assert _run(paths, etc, cscli, T0) == runner.DEGRADED
    assert cscli.calls == [["hub", "update"]]       # one attempt, nothing after the refusal
    rec = _record(paths)
    assert rec == {
        "first_failed_at": T0.isoformat(), "last_attempt_at": T0.isoformat(), "failures": 1,
        "error_class": "rate-limited", "detail": "refresh CrowdSec's hub index: " + FORBIDDEN,
        "next_attempt_at": (T0 + timedelta(minutes=90)).isoformat(),
        "pending": ["hub-index", CADDY]}
    assert os.stat(online.record_path(paths)).st_mode & 0o777 == 0o600
    out = capsys.readouterr().out
    assert out.count("CrowdSec:") == 1
    assert "refused it (HTTP 403/429, what CrowdSec returns when rate limiting)" in out


def test_backoff_grows_and_no_call_is_made_before_the_next_attempt(paths, etc, capsys) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    cscli = FakeCscli({"hub update": FORBIDDEN})
    expected = [(T0, 90), (T0 + timedelta(minutes=90), 6 * 60),
                (T0 + timedelta(hours=7, minutes=30), 24 * 60),
                (T0 + timedelta(hours=31, minutes=30), 24 * 60)]
    for attempt, (at, wait) in enumerate(expected, start=1):
        # Just before the attempt is allowed: no call at all.
        if attempt > 1:
            before = len(cscli.calls)
            assert _run(paths, etc, cscli, at - timedelta(seconds=1)) == runner.DEGRADED
            assert len(cscli.calls) == before
            assert "boxmunge's hub step did not contact them" in capsys.readouterr().out
        assert _run(paths, etc, cscli, at) == runner.DEGRADED
        rec = _record(paths)
        assert rec["failures"] == attempt and rec["first_failed_at"] == T0.isoformat()
        assert rec["next_attempt_at"] == (at + timedelta(minutes=wait)).isoformat()
        capsys.readouterr()
    assert cscli.calls == [["hub", "update"]] * 4


def test_success_clears_the_record_and_the_next_run_calls_nothing(paths, etc) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    assert _run(paths, etc, FakeCscli({"hub update": FORBIDDEN}), T0) == runner.DEGRADED
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0 + timedelta(minutes=90)) == 0
    assert not online.record_path(paths).exists()
    (etc / "collections" / "caddy.yaml").write_text("x")
    later = FakeCscli()
    assert _run(paths, etc, later, T0 + timedelta(hours=2)) == 0 and later.calls == []


def test_a_failure_part_way_leaves_only_the_rest_pending(paths, etc) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    cscli = FakeCscli({"collections install": "dial tcp: lookup hub-data.crowdsec.net: no such host"})
    assert _run(paths, etc, cscli, T0) == runner.DEGRADED
    rec = _record(paths)
    assert rec["pending"] == [CADDY] and rec["error_class"] == "network"


def test_first_setup_is_the_old_installer_sequence_then_registers(paths, etc) -> None:
    (etc / runner.CAPI_FILE).write_text(runner.CAPI_DEFERRED)
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == 0
    assert cscli.calls == [["hub", "update"],
                           ["collections", "install", "crowdsecurity/linux", "--force"],
                           ["collections", "install", "crowdsecurity/sshd", "--force"],
                           ["collections", "install", "crowdsecurity/caddy", "--force"],
                           ["capi", "register"]]


def test_a_refused_registration_retries_only_the_registration(paths, etc) -> None:
    (etc / runner.CAPI_FILE).write_text(runner.CAPI_DEFERRED)
    assert _run(paths, etc, FakeCscli({"capi register": "403 Forbidden"}), T0) == runner.DEGRADED
    assert _record(paths)["pending"] == ["capi-register"]
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0 + timedelta(minutes=90)) == 0
    assert cscli.calls == [["capi", "register"]]


def test_an_operators_own_capi_opt_out_is_left_alone(paths, etc) -> None:
    (etc / runner.CAPI_FILE).write_text("# no thanks\n")
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == 0 and cscli.calls == []


# --- records that cannot be trusted: never call out ---------------------------------

def _plant(paths: BoxPaths, text: str, *, age: timedelta) -> None:
    path = online.record_path(paths)
    path.write_text(text)
    stamp = (T0 - age).timestamp()
    os.utime(path, (stamp, stamp))


@pytest.mark.parametrize("text", [
    "not json", "[]", "{}",
    json.dumps({"first_failed_at": T0.isoformat(), "last_attempt_at": T0.isoformat(),
                "failures": 1, "error_class": "rate-limited", "detail": "",
                "next_attempt_at": (T0 - timedelta(days=9)).isoformat(),  # not its backoff
                "pending": ["hub-index"]}),
    json.dumps({"first_failed_at": T0.isoformat(), "last_attempt_at": T0.isoformat(),
                "failures": 1, "error_class": "rate-limited", "detail": "",
                "next_attempt_at": (T0 + timedelta(minutes=90)).isoformat(),
                "pending": ["rm -rf /"]}),
])
def test_an_unreadable_record_waits_the_longest_backoff_from_its_last_change(
        paths, etc, capsys, text) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    _plant(paths, text, age=timedelta(hours=23))
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == runner.DEGRADED and cscli.calls == []
    assert "cannot be read" in capsys.readouterr().out
    _plant(paths, text, age=timedelta(hours=25))
    assert _run(paths, etc, cscli, T0) == 0 and len(cscli.calls) == 2
    assert not online.record_path(paths).exists()


def test_a_linked_record_is_not_followed_and_calls_nothing(paths, etc, tmp_path) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    online.record_path(paths).symlink_to(target)
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, datetime.now(timezone.utc)) == runner.DEGRADED
    assert cscli.calls == []


def test_an_untrusted_record_directory_refuses_without_calling(paths, etc, capsys) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    paths.upgrade_root.chmod(0o755)
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == 1 and cscli.calls == []
    assert "were not contacted" in capsys.readouterr().err


def test_a_stale_record_with_nothing_left_to_do_is_cleared_without_calls(paths, etc) -> None:
    _plant(paths, "not json", age=timedelta(0))
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == 0 and cscli.calls == []
    assert not online.record_path(paths).exists()


# --- the notice ---------------------------------------------------------------------

def test_the_notice_says_what_happened_what_protects_the_box_and_when_it_retries() -> None:
    state = online.failed(None, T0, online.RATE_LIMITED, "refresh CrowdSec's hub index: 403",
                          ("hub-index", CADDY, "capi-register"))
    text = online.message(state, T0, attempted=True)
    assert text.startswith("CrowdSec: CrowdSec's servers refused it (HTTP 403/429, what "
                           "CrowdSec returns when rate limiting): refresh CrowdSec's hub index: 403.")
    assert ("Still to do: refresh CrowdSec's hub index, install the crowdsecurity/caddy "
            "collection, register with CrowdSec's central API.") in text
    assert "crowdsecurity/caddy is not installed yet" in text
    assert "not registered with CrowdSec's central API yet" in text
    assert "CrowdSec keeps protecting this box with the rules already installed on it." in text
    assert "at or after 2026-12-07 11:30 UTC" in text
    assert "may make the block last longer (CrowdSec's own guidance)" in text
    waiting = online.message(state, T0 + timedelta(minutes=1), attempted=False)
    assert waiting.startswith("CrowdSec: waiting until 2026-12-07 11:30 UTC before asking "
                              "CrowdSec's servers again")
    assert "boxmunge's hub step did not contact them" in waiting


def test_the_notice_for_a_network_failure_does_not_claim_a_refusal() -> None:
    state = online.failed(None, T0, online.NETWORK, "x: connection refused", ("hub-index",))
    text = online.message(state, T0, attempted=True)
    assert "could not be reached" in text and "refused it" not in text


def test_main_takes_the_root_and_nothing_else(capsys) -> None:
    assert runner.main(["a", "b"]) == 2
    assert "Usage" in capsys.readouterr().err


def test_a_linked_credentials_file_is_not_followed(paths, etc, tmp_path) -> None:
    target = tmp_path / "placeholder"
    target.write_text(runner.CAPI_DEFERRED)
    (etc / runner.CAPI_FILE).unlink()
    (etc / runner.CAPI_FILE).symlink_to(target)
    assert not runner.capi_deferred(etc)
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == 0 and cscli.calls == []


# --- review probes: credentials written since, future dates, odd records -----------

REAL = "url: https://api.crowdsec.net/\nlogin: realmachine\npassword: secret\n"


@pytest.mark.parametrize("since", [REAL, "# no thanks\n"])
def test_a_pending_registration_never_overwrites_what_was_written_since(paths, etc, since) -> None:
    (etc / runner.CAPI_FILE).write_text(runner.CAPI_DEFERRED)
    assert _run(paths, etc, FakeCscli({"capi register": "403 Forbidden"}), T0) == runner.DEGRADED
    (etc / runner.CAPI_FILE).write_text(since)
    cscli = FakeCscli()
    # Inside the wait too: the step is dropped and, nothing else pending, the record goes.
    assert _run(paths, etc, cscli, T0 + timedelta(minutes=5)) == 0
    assert cscli.calls == [] and not online.record_path(paths).exists()
    assert (etc / runner.CAPI_FILE).read_text() == since


def test_the_placeholder_is_checked_again_right_before_registering(paths, etc) -> None:
    (etc / runner.CAPI_FILE).write_text(runner.CAPI_DEFERRED)

    class Registers(FakeCscli):
        def __call__(self, args):
            if args == ["hub", "update"]:      # the operator registers meanwhile
                (etc / runner.CAPI_FILE).write_text(REAL)
            return super().__call__(args)
    cscli = Registers()
    assert _run(paths, etc, cscli, T0) == 0
    assert ["capi", "register"] not in cscli.calls
    assert (etc / runner.CAPI_FILE).read_text() == REAL


def test_a_record_dated_in_the_future_waits_at_most_the_longest_backoff(paths, etc, capsys) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    future = T0 + timedelta(days=365)                 # the clock was a year ahead
    _run(paths, etc, FakeCscli({"hub update": "403"}), future)
    now = T0 + timedelta(days=3)
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, now) == runner.DEGRADED and cscli.calls == []
    assert "dated in the future" in capsys.readouterr().out
    rec = _record(paths)
    assert rec["last_attempt_at"] == now.isoformat()
    assert rec["next_attempt_at"] == (now + online.LONGEST).isoformat()
    assert _run(paths, etc, cscli, now + online.LONGEST) == 0 and cscli.calls


def test_an_unreadable_record_dated_in_the_future_is_re_dated_to_now(paths, etc) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    _plant(paths, "not json", age=-timedelta(days=365))
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0) == runner.DEGRADED and cscli.calls == []
    assert os.lstat(online.record_path(paths)).st_mtime == T0.timestamp()
    assert _run(paths, etc, cscli, T0 + online.LONGEST) == 0 and cscli.calls


def test_a_crlf_placeholder_is_the_placeholder_and_nothing_else_is(etc) -> None:
    capi = etc / runner.CAPI_FILE
    capi.write_bytes(runner.CAPI_DEFERRED.replace("\n", "\r\n").encode())
    assert runner.capi_deferred(etc)
    capi.write_text(runner.CAPI_DEFERRED + "url: x\n")
    assert not runner.capi_deferred(etc)
    capi.write_text(runner.CAPI_DEFERRED.rstrip("\n") + " \n")
    assert not runner.capi_deferred(etc)


@pytest.mark.parametrize("doc", [
    {"failures": True}, {"failures": 1, "error_class": "error", "detail": 5},
    {"failures": 1, "error_class": "error", "detail": "", "pending": ["hub-index"],
     "first_failed_at": 5, "last_attempt_at": None, "next_attempt_at": []},
])
def test_wrongly_typed_records_call_nothing(paths, etc, doc) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    online.record_path(paths).write_text(json.dumps(doc))
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, datetime.now(timezone.utc)) == runner.DEGRADED
    assert cscli.calls == []


@pytest.mark.parametrize("kind", ["huge", "fifo"])
def test_a_huge_or_fifo_record_calls_nothing(paths, etc, kind) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    if kind == "huge":
        online.record_path(paths).write_text("x" * (20 * 1024 * 1024))
    else:
        os.mkfifo(online.record_path(paths))
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, datetime.now(timezone.utc)) == runner.DEGRADED
    assert cscli.calls == []


def test_a_second_concurrent_run_calls_nothing(paths, etc, capsys) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    held = runner._lock(paths)
    assert held is not None
    try:
        cscli = FakeCscli()
        assert _run(paths, etc, cscli, T0) == runner.DEGRADED and cscli.calls == []
        assert "another install.sh run" in capsys.readouterr().out
    finally:
        os.close(held)


def test_a_failure_that_cannot_be_recorded_exits_1(paths, etc, monkeypatch) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    def refuse(*_a):
        raise OSError("disk full")
    monkeypatch.setattr(online, "write", refuse)
    assert _run(paths, etc, FakeCscli({"hub update": FORBIDDEN}), T0) == 1


def test_the_error_line_wins_over_a_trailing_warning(paths, etc) -> None:
    (etc / "collections" / "caddy.yaml").unlink()
    output = ('level=fatal msg="while installing crowdsecurity/caddy: 403"\n'
              'level=warning msg="Run \'sudo systemctl reload crowdsec\'"')
    _run(paths, etc, FakeCscli({"collections install": output}), T0)
    assert _record(paths)["detail"].endswith('level=fatal msg="while installing crowdsecurity/caddy: 403"')


def test_the_record_is_read_under_the_lock(paths, etc, monkeypatch) -> None:
    """A refusal another run records while this one waits for the lock is seen."""
    (etc / "collections" / "caddy.yaml").unlink()
    real_lock = runner._lock

    def lock_then_other_run_records(p):
        fd = real_lock(p)
        online.write(p, online.failed(None, T0, online.RATE_LIMITED, "x: 403", ("hub-index",)))
        return fd
    monkeypatch.setattr(runner, "_lock", lock_then_other_run_records)
    cscli = FakeCscli()
    assert _run(paths, etc, cscli, T0 + timedelta(minutes=1)) == runner.DEGRADED
    assert cscli.calls == []


def test_a_failing_flock_closes_its_descriptor(paths, monkeypatch) -> None:
    opened = []
    real_open = runner.open_root_lock
    monkeypatch.setattr(runner, "open_root_lock", lambda *a: opened.append(real_open(*a)) or opened[-1])
    monkeypatch.setattr(runner.fcntl, "flock", lambda fd, op: (_ for _ in ()).throw(OSError("io")))
    with pytest.raises(OSError, match="io"):
        runner._lock(paths)
    with pytest.raises(OSError):
        os.fstat(opened[0])        # closed


def test_a_long_detail_is_cut_at_its_end_so_the_step_name_stays_whole() -> None:
    step = "refresh CrowdSec's hub index"
    rec = online.failed(None, T0, online.ERROR, f"{step}: " + "x" * 1000, (online.HUB_INDEX,))
    assert rec.detail.startswith(f"{step}: x")
    assert rec.detail.endswith("\u2026") and len(rec.detail) == online.DETAIL_LIMIT


@pytest.mark.parametrize("args,limit", [
    (["hub", "update"], runner.CSCLI_TIMEOUT),
    (["collections", "install", "crowdsecurity/caddy", "--force"], runner.COLLECTION_TIMEOUT),
])
def test_cscli_bounds_each_call_and_a_collection_install_gets_longer(monkeypatch, args, limit) -> None:
    import subprocess
    seen = {}

    def fake(argv, **kw):
        seen["timeout"] = kw["timeout"]
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    monkeypatch.setattr(subprocess, "run", fake)
    status, out = runner.cscli(args)
    assert seen["timeout"] == limit and status == 124 and f"timed out after {limit}s" in out
    assert runner.COLLECTION_TIMEOUT > runner.CSCLI_TIMEOUT
