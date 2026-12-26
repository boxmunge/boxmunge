# SPDX-License-Identifier: Apache-2.0
"""Admin that ends by itself while it starts is started again, a bounded number of times: at a
unit start, an image switch, a switch back, a restore and `identity retry-start-up`."""
from __future__ import annotations

from contextlib import contextmanager

import pytest

from boxmunge.commands import identity_ensure as helper
from boxmunge.heal_tries import MAX_TRIES
from boxmunge.identity import host_paths, idp_heal, idp_starting, maintenance, realms, service, set_aside
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.admin_starts import ADMIN, AdminStarts, limit
from boxmunge.identity.idp_runtime import HostRuntime, IdpRuntimeError, wait_for_realm
from boxmunge.identity.image_switch import let_set_aside_go
from tests.identity.backup_box import IdentityBox
from tests.identity.test_reconcile import manifest
from tests.identity.test_switch_back import A, B, SwitchBox

ABORTED = 134


class Mortal(service.Docker):
    """Containers whose admin ends by itself at its next `ends` starts, before it is healthy or
    (`late`) after, during its start-up work."""

    def __init__(self, fake, ends=0, late=False, code=ABORTED):
        self.fake, self.ends, self.late, self.code = fake, ends, late, code
        self.running, self.exited, self.starts, self.calls = set(), {}, 0, []
        self.ended = 0          # admin's ends so far: when the last one was

    def last_end(self, name):
        return (self.exited[name], f"t{self.ended}") if name in self.exited else None

    def start(self, name):
        self.calls.append(("start", name))
        if name in self.running:
            return
        self.exited.pop(name, None)
        self.running.add(name)
        if name == ADMIN:
            self.starts += 1
            self.fake.restarted()
            if self.ends and not self.late:
                self.end()

    def end(self):
        self.ends -= 1
        self.ended += 1
        self.running.discard(ADMIN)
        self.exited[ADMIN] = self.code

    def health(self, name):
        return "healthy" if name in self.running else "starting"

    def stop(self, name):
        self.calls.append(("stop", name))
        if name in self.running:
            self.running.discard(name)
            self.exited[name] = 0

    def status(self, name):
        return "running" if name in self.running else "exited"

    def container_image(self, name):
        return self.image

    def network_exists(self, name):
        return True

    def bring_up(self, compose_file):
        self.image = compose_file.read_text().split("image: ")[1].split()[0].strip('"')
        for name in host_paths.CONTAINERS:
            self.start(name)
            self.wait_healthy(name)

    def exchange(self, line, timeout):
        """The admin socket: gone while admin isn't running; a `late` one ends at the first question."""
        if self.late and self.ends and ADMIN in self.running:
            self.end()
        if ADMIN not in self.running:
            raise ConnectionRefusedError("refused")
        return self.fake.exchange(line, timeout)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    waited = []
    monkeypatch.setattr(idp_starting, "sleep", waited.append)
    monkeypatch.setattr(idp_starting, "clock", lambda: float(sum(waited)))
    return waited


@pytest.fixture
def box(tmp_path, monkeypatch, contract_28):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("forum", manifest("forum"))
    return box


def up(paths, docker, late=False, ends=0):
    """The three containers running, before the ends begin."""
    for name in host_paths.CONTAINERS:
        docker.start(name)
    docker.starts, docker.calls, docker.ends, docker.late = 0, [], ends, late
    return docker


# ---- the count -----------------------------------------------------------------------------------

def test_the_limit_is_twice_the_realms_plus_one_and_a_retired_one_counts(box, tmp_path):
    from boxmunge.paths import BoxPaths
    assert limit(box.paths) == 5
    assert helper.main(["retire", "forum"], paths=box.paths, idp_factory=lambda: AdminClient(box.fake),
                       ask=lambda prompt: "forum") == 0
    assert realms.load(box.paths)["realms"]["forum"]["state"] == "retired" and limit(box.paths) == 5
    assert limit(BoxPaths(root=tmp_path / "none")) == 1


@pytest.mark.parametrize("code, again", [(None, False), (0, False), (ABORTED, True), (137, True)])
def test_only_an_end_of_its_own_is_started_again(box, code, again):
    docker = Mortal(box.fake)
    docker.exited = {} if code is None else {ADMIN: code}
    starts = AdminStarts(docker, box.paths)
    assert starts.again() is again and docker.calls == ([("start", ADMIN)] if again else [])
    assert starts.count == 1 + again


def test_one_that_refused_to_start_is_not_started_again(box):
    docker = Mortal(box.fake)
    docker.exited = {ADMIN: 1}
    with pytest.raises(service.ServiceError, match="refused to start .*exit code 1.*docker logs boxmunge-idp-admin"):
        AdminStarts(docker, box.paths).again()
    assert docker.calls == []


def test_a_failure_that_is_not_admins_end_is_raised_as_it_is(box):
    def step():
        raise service.ServiceError("compose failed")
    with pytest.raises(service.ServiceError, match="compose failed"):
        AdminStarts(Mortal(box.fake), box.paths).through(step)


def _fails(docker, monkeypatch, name, text):
    """Container `name` doesn't get healthy; the tries are returned."""
    tries, healthy = [], docker.wait_healthy

    def wait_healthy(which, *args):
        if which == name:
            tries.append(which)
            raise service.ServiceError(text)
        return healthy(which, *args)
    monkeypatch.setattr(docker, "wait_healthy", wait_healthy)
    return tries


@pytest.mark.parametrize("code", [1, ABORTED, 137])
@pytest.mark.parametrize("name", [host_paths.CONTAINERS[0], host_paths.CONTAINERS[2]])
def test_another_containers_failure_is_not_put_down_to_an_earlier_end_of_admin(box, monkeypatch, code, name):
    docker = Mortal(box.fake)
    docker.exited = {ADMIN: code}
    tries, starts = _fails(docker, monkeypatch, name, "not healthy within 90 s"), AdminStarts(docker, box.paths)
    with pytest.raises(service.ServiceError, match="^not healthy within 90 s$"):
        service.start_idp_in_order(starts)
    assert len(tries) == 1 and starts.count == 1


def test_a_failure_of_front_while_admin_ended_is_fronts(box, monkeypatch):
    """Starting front again wouldn't start admin."""
    docker = Mortal(box.fake, late=True, ends=1)
    healthy = docker.wait_healthy

    def wait_healthy(name, *args):
        if name == host_paths.CONTAINERS[2]:
            docker.end()
            raise service.ServiceError("front failed")
        healthy(name, *args)
    monkeypatch.setattr(docker, "wait_healthy", wait_healthy)
    starts = AdminStarts(docker, box.paths)
    with pytest.raises(service.ServiceError, match="^front failed$"):
        service.start_idp_in_order(starts)
    assert starts.count == 1 and docker.calls.count(("start", host_paths.CONTAINERS[2])) == 1


@pytest.mark.parametrize("code_after", [1, ABORTED, 137])
def test_a_compose_failure_is_not_put_down_to_an_earlier_end_of_admin(box, monkeypatch, code_after):
    """Docker can set another exit code when it can't start the container; the end is still the old one."""
    docker, tries = Mortal(box.fake), []
    docker.exited = {ADMIN: 137}

    def bring_up(compose_file):
        tries.append(1)
        docker.exited = {ADMIN: code_after}
        raise service.ServiceError("port is already allocated")
    monkeypatch.setattr(docker, "bring_up", bring_up)
    counts = []
    monkeypatch.setattr(service, "AdminStarts", lambda *a: counts.append(AdminStarts(*a)) or counts[-1])
    with pytest.raises(service.ServiceError, match="^port is already allocated$"):
        service._up(box.paths, f"ghcr.io/boxmunge/niobiumm@{A}", docker, exists=False)
    assert len(tries) == 1 and [s.count for s in counts] == [1]


@pytest.mark.parametrize("composed", [False, True])
def test_a_new_end_of_admin_is_started_again_after_an_earlier_one(box, composed):
    docker = Mortal(box.fake, ends=2)
    docker.exited = {ADMIN: 137}
    if composed:
        starts = service._up(box.paths, f"ghcr.io/boxmunge/niobiumm@{A}", docker, exists=False)
    else:
        starts = AdminStarts(docker, box.paths)
        service.start_idp_in_order(starts)
    assert starts.count == docker.starts == 3 and docker.running == set(host_paths.CONTAINERS)


@pytest.mark.parametrize("said, end", [
    ("exited 137 2026-12-26T01:02:03.4Z\n", (137, "2026-12-26T01:02:03.4Z")),
    ("running 0 0001-01-01T00:00:00Z\n", None), ("", None)])
def test_the_last_end_is_read_from_docker(monkeypatch, said, end):
    import subprocess
    docker = service.Docker()
    monkeypatch.setattr(docker, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0 if said else 1, said, ""))
    assert docker.last_end(ADMIN) == end and docker.exit_code(ADMIN) == (end and end[0])


# ---- the unit's start ----------------------------------------------------------------------------

def unit_start(box, docker, monkeypatch, digest=A):
    from boxmunge.identity.image_check import Verified
    monkeypatch.setattr(service, "_release", lambda: "0.14.0")
    monkeypatch.setattr(service, "box_pin", lambda: None)
    monkeypatch.setattr(service, "ensure_image", lambda paths, pin, release: Verified(digest, "0.1.0", False))
    monkeypatch.setattr(service, "_admin", lambda: AdminClient(docker))
    lines = []
    service.start(box.paths, docker=docker, prepare_host=lambda p: None, backups_factory=lambda p: box.backups(),
                  progress=lines.append)
    return lines


@pytest.fixture
def installed(box, monkeypatch):
    docker = Mortal(box.fake)
    docker.image = None
    unit_start(box, docker, monkeypatch)
    for name in reversed(host_paths.CONTAINERS):
        docker.stop(name)
    docker.starts = 0
    return docker


@pytest.mark.parametrize("late", [False, True])
def test_a_unit_start_goes_on_through_every_end_the_limit_allows(box, installed, monkeypatch, late):
    installed.ends, installed.late = 4, late
    assert unit_start(box, installed, monkeypatch) == []
    assert installed.starts == 5 and installed.running == set(host_paths.CONTAINERS)


@pytest.mark.parametrize("late", [False, True])
def test_a_unit_start_gives_up_at_the_limit_and_names_no_realm(box, installed, monkeypatch, late):
    installed.ends, installed.late = 99, late
    with pytest.raises(service.ServiceError) as gave_up:
        unit_start(box, installed, monkeypatch)
    text = str(gave_up.value)
    assert installed.starts == 5 and "at each of 5 starts" in text and "docker logs boxmunge-idp-admin" in text
    assert "shop" not in text and "forum" not in text


def test_a_kill_is_said_to_be_about_memory(box, installed, monkeypatch):
    installed.ends, installed.code = 99, 137
    with pytest.raises(service.ServiceError, match="ran out of memory"):
        unit_start(box, installed, monkeypatch)


def test_start_up_work_that_takes_long_leaves_the_service_running(box, installed, monkeypatch):
    box.fake.start_up_work(monkeypatch, 1000)
    [line] = unit_start(box, installed, monkeypatch)
    assert "still finishing its start-up work" in line and "The service runs" in line
    assert installed.running == set(host_paths.CONTAINERS)


def test_each_heal_try_has_the_whole_limit(box, installed, monkeypatch):
    """The heal counts unit starts, not admin's: its tries don't run out before the realms that
    stop admin are set aside, which takes at most one of them."""
    installed.ends, queued = 99, []

    def systemctl(*args):
        import subprocess
        if args[0] == "restart":
            queued.append(args)
            with pytest.raises(service.ServiceError):
                service._start_running_image(AdminStarts(installed, box.paths), AdminClient(installed))
        return subprocess.CompletedProcess(args, 0, stdout="failed", stderr="")
    monkeypatch.setattr(idp_heal, "log_warning", lambda *a, **k: None)
    for _tick in range(MAX_TRIES + 2):
        idp_heal.heal(box.paths, systemctl=systemctl,
                      statuses=lambda: {n: installed.status(n) for n in host_paths.CONTAINERS})
    assert len(queued) == MAX_TRIES
    assert installed.starts == MAX_TRIES * limit(box.paths) and limit(box.paths) > 2 * 2


# ---- a switch and the way back -------------------------------------------------------------------

@pytest.mark.parametrize("target", [B, A])
@pytest.mark.parametrize("ends, runs_new", [(2, True), (3, False)])       # one realm: the limit is 3
def test_a_switch_counts_the_new_images_ends_from_one(tmp_path, monkeypatch, contract_28, target, ends, runs_new):
    from boxmunge.identity.image_switch import SwitchFailed
    box = SwitchBox(tmp_path, monkeypatch)
    if target == A:
        box.to(B)
    old = box.runs
    docker, tried = box.docker, []
    real_up = docker.bring_up

    def bring_up(compose_file):
        real_up(compose_file)
        if box.runs == target:
            tried.append(target)
            if len(tried) <= ends:
                raise service.ServiceError("admin ended")
    monkeypatch.setattr(docker, "bring_up", bring_up)
    monkeypatch.setattr(docker, "last_end", lambda name: (ABORTED, f"t{len(tried)}")
                        if name == ADMIN and 0 < len(tried) <= ends else None)
    if runs_new:
        box.to(target)
        assert box.runs == target
    else:
        with pytest.raises(SwitchFailed):
            box.to(target)
        assert box.runs == old
    assert len(tried) == 3


def test_a_forward_switch_starts_the_old_image_through_its_ends_first(box):
    docker = Mortal(box.fake, ends=4)
    service._start_running_image(AdminStarts(docker, box.paths), AdminClient(docker))
    assert docker.starts == 5


# ---- a restore -----------------------------------------------------------------------------------

@pytest.mark.parametrize("late", [False, True])
@pytest.mark.parametrize("ends", [4, 99])
def test_a_restores_start_does_the_same(box, monkeypatch, late, ends):
    docker = Mortal(box.fake, ends=ends, late=late)
    monkeypatch.setattr(service, "_prepare_host", lambda paths: None)
    monkeypatch.setattr(service, "Docker", lambda: docker)
    runtime = HostRuntime(box.paths)

    def restore_start():
        runtime.start()
        return wait_for_realm(AdminClient(docker), "shop", runtime.revive)
    if ends == 4:
        assert restore_start()["state"] == "ready"
    else:
        with pytest.raises(IdpRuntimeError, match="at each of 5 starts"):
            restore_start()
    assert docker.starts == 5


# ---- letting set-aside realms go before the old image stops --------------------------------------

def test_a_switch_lets_the_set_aside_realms_go(box):
    box.fake.set_state("shop", "start_up_failed")
    let_set_aside_go(AdminClient(box.fake), pytest.fail)
    assert box.fake.released == {"shop"}


def test_without_a_set_aside_realm_the_switch_does_not_ask(box):
    let_set_aside_go(AdminClient(box.fake), pytest.fail)
    assert [op for op, _ in box.fake.calls][-1] == "health"


def test_a_refusal_does_not_stop_the_switch_and_is_said(box):
    box.fake.set_state("shop", "start_up_failed")
    box.fake.refuse_next["realm.retry_start_up"] = ("admin_starting", None, "Start-up work is under way.", "Wait.")
    said = []
    let_set_aside_go(AdminClient(box.fake), said.append)
    [line] = said
    assert "shop" in line and "Start-up work is under way." in line
    assert "sudo boxmunge-server identity retry-start-up" in line


def test_a_way_back_asks_the_old_image_just_before_it_stops(tmp_path, monkeypatch, contract_28):
    box = SwitchBox(tmp_path, monkeypatch)
    box.to(B)
    box.fake.set_state("shop", "start_up_failed")
    order, stop = [], box.docker.stop
    monkeypatch.setattr(box.docker, "stop", lambda name: order.append(set(box.fake.released)) or stop(name))
    box.to(A)
    assert box.runs == A and order[0] == {"shop"}


# ---- the owner's command -------------------------------------------------------------------------

@pytest.fixture
def owner(box, monkeypatch):
    docker = up(box.paths, Mortal(box.fake))
    monkeypatch.setattr(service, "Docker", lambda: docker)

    def run():
        return helper.main(["retry-start-up"], paths=box.paths, idp_factory=lambda: AdminClient(docker))
    return run, docker


def test_retry_start_up_restarts_admin_alone_and_says_what_pauses_first(box, owner, capsys):
    run, docker = owner
    box.fake.set_state("shop", "start_up_failed")
    assert run() == 0
    out = capsys.readouterr().out
    assert "Admin operations pause briefly; sign-in continues." in out and "Realm shop: serving" in out
    assert docker.calls == [("stop", ADMIN), ("start", ADMIN)] and box.fake.realms["shop"].state == "ready"


def test_retry_start_up_with_nothing_set_aside_restarts_nothing(owner, capsys):
    run, docker = owner
    assert run() == 0 and docker.calls == []
    assert "No realm is set aside; nothing was restarted." in capsys.readouterr().out


def test_retry_start_up_starts_admin_through_its_ends(box, owner):
    run, docker = owner
    box.fake.set_state("shop", "start_up_failed")
    docker.ends = 2
    assert run() == 0 and docker.starts == 3


def test_retry_start_up_says_what_it_waits_for(box, owner, monkeypatch, capsys):
    run, docker = owner
    held, said = maintenance.held, []

    @contextmanager
    def held_once_the_other_is_done(paths):
        said.append(capsys.readouterr().out)
        other.__exit__(None, None, None)
        with held(paths):
            yield
    other = held(box.paths)
    other.__enter__()
    monkeypatch.setattr(maintenance, "held", held_once_the_other_is_done)
    assert run() == 0
    assert said == [f"{set_aside.WAITING}\n"]
    monkeypatch.setattr(maintenance, "held", held)
    assert run() == 0 and "Waiting" not in capsys.readouterr().out


def test_retry_start_up_waits_its_turn_behind_start_up_work(box, owner, capsys):
    run, docker = owner
    box.fake.set_state("shop", "start_up_failed")
    box.fake.refuse_next["realm.retry_start_up"] = ("admin_starting", None, "Start-up work is under way.", "Wait.")
    assert run() != 0 and docker.calls == []
    assert "Start-up work is under way." in capsys.readouterr().err


def test_retry_start_up_leaves_a_service_stopped_on_purpose_alone(box, owner, capsys):
    run, docker = owner
    maintenance.mark_left_stopped(box.paths, "restore", "Placing failed.", "Run the restore again.", realm="shop",
                                  store_schema=1)
    assert run() == helper.EXIT_REFUSED and docker.calls == []
    assert "Run the restore again." in capsys.readouterr().err


def test_the_op_answers_through_the_client(box):
    box.fake.set_state("shop", "start_up_failed")
    assert AdminClient(box.fake).call("realm.retry_start_up", {}) == {"retried": [box.fake.realms["shop"].realm_id]}
    assert AdminClient(box.fake).call("realm.status", {"realm": "shop"})["state"] == "start_up_failed"
    with pytest.raises(IdentityRefusal):
        AdminClient(box.fake).call("export.snapshot", {"realm": "shop"})
