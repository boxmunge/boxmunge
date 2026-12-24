"""A restore starts only once the backup service serves for real: a database on empty
data first runs a temporary server that answers on its socket or loopback alone."""
from __future__ import annotations

import subprocess

import pytest

from boxmunge import restore_core
from boxmunge.restore_core import RestoreError, _listens, wait_ready

HEAD = "  sl  local_address rem_address   st tx_queue rx_queue\n"


def _row(address: str, state: str = "0A") -> str:
    return f"   0: {address}:1538 00000000:0000 {state} 00000000:00000000 00:00000000\n"


NOTHING = HEAD
ANY_V4 = HEAD + _row("00000000")
LOOPBACK = HEAD + _row("0100007F")


@pytest.mark.parametrize(("table", "open_"), [
    (NOTHING, False),
    ("", False),
    (ANY_V4, True),
    (HEAD + _row("020012AC"), True),                                # 172.18.0.2
    (LOOPBACK, False),
    (HEAD + _row("0B00007F"), False),                               # 127.0.0.11, Docker's DNS
    (HEAD + _row("0" * 32), True),                                  # ::
    (HEAD + _row("00000000000000000000000001000000"), False),       # ::1
    (HEAD + _row("0000000000000000FFFF00000100007F"), False),       # ::ffff:127.0.0.1
    (HEAD + _row("0000000000000000FFFF0000020012AC"), True),        # ::ffff:172.18.0.2
    (HEAD + _row("020012AC", state="01"), False),                   # a connection, not a listener
    (LOOPBACK + ANY_V4, True),
])
def test_what_counts_as_an_open_port(table: str, open_: bool) -> None:
    assert _listens(table) is open_


class Service:
    """Answers wait_ready's docker calls, one table per look; the last one repeats."""

    def __init__(self, inspect: str | list[str], tables: list[str], exec_rc: int = 0):
        self.inspect = [inspect] if isinstance(inspect, str) else inspect
        self.tables, self.exec_rc = tables, exec_rc
        self.execs = 0
        self.naps: list[float] = []
        self.said: list[str] = []

    @staticmethod
    def _next(answers: list[str]) -> str:
        return answers.pop(0) if len(answers) > 1 else answers[0]

    def run(self, cmd, **_kw):
        if cmd[1] == "inspect":
            return subprocess.CompletedProcess(cmd, 0, self._next(self.inspect) + "\n", "")
        assert cmd[1:] == ["exec", "shop-db-1", "cat", "/proc/net/tcp", "/proc/net/tcp6"]
        self.execs += 1
        return subprocess.CompletedProcess(cmd, self.exec_rc, self._next(self.tables), "")

    def wait(self, monkeypatch) -> None:
        monkeypatch.setattr(restore_core.subprocess, "run", self.run)
        monkeypatch.setattr(restore_core.time, "sleep", self.naps.append)
        wait_ready("shop", "db", echo=self.said.append)


@pytest.mark.parametrize("health", ["none", "healthy"])
def test_waits_for_the_port_of_a_database_that_sets_itself_up(monkeypatch, health) -> None:
    db = Service(f"running {health} 1", [NOTHING, LOOPBACK, NOTHING, ANY_V4])
    db.wait(monkeypatch)
    assert db.execs == 4
    assert db.said == ["  Waiting for db to open its port..."]


def test_a_port_open_at_once_is_not_mentioned(monkeypatch) -> None:
    db = Service("running healthy 1", [ANY_V4])
    db.wait(monkeypatch)
    assert (db.execs, db.naps, db.said) == (1, [], [])


def test_no_port_to_wait_for(monkeypatch) -> None:
    app = Service("running none 0", [NOTHING])
    app.wait(monkeypatch)
    assert app.execs == 0
    assert app.naps == [restore_core._NO_HEALTHCHECK_GRACE]


@pytest.mark.parametrize("code", [126, 127])
def test_an_image_without_cat_is_not_waited_for(monkeypatch, code) -> None:
    db = Service("running healthy 1", [""], exec_rc=code)
    db.wait(monkeypatch)
    assert (db.execs, db.said) == (1, [])


def test_a_container_that_can_not_answer_yet_is_asked_again(monkeypatch) -> None:
    db = Service("running healthy 1", ["", "", ANY_V4], exec_rc=1)
    db.wait(monkeypatch)
    assert db.execs == 3


def test_ipv6_off_still_reads_the_ipv4_table(monkeypatch) -> None:
    db = Service("running healthy 1", [NOTHING, ANY_V4], exec_rc=1)
    db.wait(monkeypatch)
    assert db.execs == 2


def test_a_port_that_never_opens_does_not_stop_the_restore(monkeypatch) -> None:
    worker = Service("running none 1", [NOTHING])
    worker.wait(monkeypatch)
    assert worker.execs == restore_core._READY_ATTEMPTS
    assert worker.said[-1] == "  db opened no port that other services can reach; restoring anyway"


@pytest.mark.parametrize("state", ["running starting", "running unhealthy", "exited none"])
def test_a_service_that_is_not_ready_is_an_error(monkeypatch, state) -> None:
    db = Service(f"{state} 1", [ANY_V4])
    with pytest.raises(RestoreError, match=f"last state: {state}"):
        db.wait(monkeypatch)
    assert db.execs == 0


def test_a_service_that_stops_while_waiting_is_an_error(monkeypatch) -> None:
    db = Service(["running none 1", "exited none 1"], [NOTHING])
    with pytest.raises(RestoreError, match="last state: exited none"):
        db.wait(monkeypatch)


def test_docker_not_answering_is_an_error(monkeypatch) -> None:
    def hang(cmd, timeout, **_kw):
        raise subprocess.TimeoutExpired(cmd, timeout)
    monkeypatch.setattr(restore_core.subprocess, "run", hang)
    with pytest.raises(RestoreError, match="docker inspect did not answer within 30 s"):
        wait_ready("shop", "db")
