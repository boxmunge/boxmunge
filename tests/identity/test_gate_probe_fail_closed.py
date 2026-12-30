# SPDX-License-Identifier: Apache-2.0
"""The gate probe fails closed: deploys need a recorded pass for the running
Caddy, a probe that cannot run is a recorded failure, front's answers must be
exactly front's, a failed live probe takes the site down, and the throwaway's
scratch is made and removed without following links. No Docker, no network."""
from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path

import pytest

from boxmunge.commands import identity_deploy
from boxmunge.identity import gate_probe, gate_probe_cmd, gate_probe_sandbox as sandbox_mod, host_paths, maintenance, realms
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup_store import AgeCipher, Store
from boxmunge.identity.finalise_record import mark_placed
from boxmunge.identity.gate_probe_checks import (
    GATE_ANSWER, STUB_ISSUER, AuthTarget, GateTarget, live_steps, run_steps,
)
from boxmunge.identity.gate_probe_http import Response
from boxmunge.identity.helper_args import EXIT_REFUSED, HelperError
from boxmunge.paths import BoxPaths
from boxmunge.release_target import DeployRefused

from tests.identity.test_gate_probe import IMAGE, MANIFEST, OTHER, FakeCaddy, fake_sandbox, run_digest

AUTH = AuthTarget("auth.example.com", "shop")
GATE = GateTarget("shop.example.com", "/admin", "g-1", AUTH.issuer)
CALLBACK = "redirect_uri=https%3A%2F%2Fshop.example.com%2F__boxmunge%2Fgate%2Fcallback"


@pytest.fixture
def paths(tmp_path) -> BoxPaths:
    p = BoxPaths(tmp_path)
    p.caddy.mkdir(parents=True)
    p.state.mkdir(parents=True)
    p.config.mkdir(parents=True, exist_ok=True)
    run_digest(p, IMAGE)
    return p


# deploy_blocked: only a pass for the running digest lets identity deploys through.

def test_no_record_blocks_and_names_the_probe_command(paths) -> None:
    blocked = gate_probe.deploy_blocked(paths)
    assert blocked and "has not passed" in blocked
    assert f"sudo {paths.bin / 'boxmunge-identity'} probe" in blocked
    with pytest.raises(DeployRefused, match="has not passed"):
        gate_probe.probe_deploy(paths, "shop", MANIFEST, staging=False, transport=FakeCaddy(stub=False))


def test_a_pass_for_the_running_digest_unblocks(paths) -> None:
    gate_probe.record(paths, IMAGE, [])
    assert gate_probe.deploy_blocked(paths) is None


def test_an_unknown_running_digest_blocks(paths) -> None:
    gate_probe.record(paths, IMAGE, [])
    (paths.caddy / "compose.override.yml").unlink()
    blocked = gate_probe.deploy_blocked(paths)
    assert blocked and "cannot tell which Caddy digest runs" in blocked


# The throwaway: whatever stops it is a recorded failure.

@contextlib.contextmanager
def _sandbox_building_real_sites(paths, image, token):
    sandbox_mod.synthetic_sites()   # P2's generator
    yield FakeCaddy(token=token)


def test_missing_gate_module_is_a_recorded_failure(paths, monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, gate_probe.GATE_MODULE, None)   # as on a box without it
    problems = gate_probe.probe_caddy_image(paths, IMAGE, sandbox=_sandbox_building_real_sites)
    assert len(problems) == 1 and "gate module not installed" in problems[0]
    last = gate_probe.last_result(paths)
    assert last["ok"] is False and last["digest"] == IMAGE
    assert "gate module not installed" in gate_probe.deploy_blocked(paths)


def test_installed_gate_module_is_not_reported_missing(paths) -> None:
    problems = gate_probe.probe_caddy_image(paths, IMAGE, sandbox=_sandbox_building_real_sites)
    assert not any("gate module not installed" in p for p in problems), problems


def test_an_unexpected_error_is_recorded_not_raised(paths) -> None:
    @contextlib.contextmanager
    def broken(paths, image, token):
        raise KeyError("surprise")
        yield  # pragma: no cover

    problems = gate_probe.probe_caddy_image(paths, IMAGE, sandbox=broken)
    assert len(problems) == 1 and "KeyError" in problems[0]
    assert gate_probe.last_result(paths)["ok"] is False


# Front's answers, exactly.

@pytest.mark.parametrize("location", [
    None,
    "https://evil.example/r/shop/authorize?" + CALLBACK,
    "https://auth.example.com/r/shop/authorize.evil?" + CALLBACK,
    "https://auth.example.com/r/other/authorize?" + CALLBACK,
    "https://auth.example.com/r/shop/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
    "https://auth.example.com/r/shop/authorize",
])
def test_a_302_must_go_to_the_realms_authorize_with_the_gate_callback(location) -> None:
    def transport(reqs):
        headers = (("Location", location),) if location else ()
        return [Response(302, headers, "") for _ in reqs]
    problems = run_steps(transport, live_steps([GATE], [])[:1])
    assert [p.check for p in problems] == [GATE_ANSWER] and "/r/shop/authorize" in problems[0].message


def test_the_contracts_302_passes() -> None:
    location = f"https://auth.example.com/r/shop/authorize?client_id=x&{CALLBACK}&state=s"
    assert run_steps(lambda reqs: [Response(302, (("Location", location),))], live_steps([GATE], [])[:1]) == []


@pytest.mark.parametrize("body", ["", "{}", '{"error":"other"}', "not json", '["sign_in_required"]'])
def test_a_401_must_carry_sign_in_required(body) -> None:
    problems = run_steps(lambda reqs: [Response(401, (), body)], live_steps([GATE], [])[1:])
    assert [p.check for p in problems] == [GATE_ANSWER] and "sign_in_required" in problems[0].message


def test_the_stub_front_answers_as_front_does() -> None:
    stubs = sandbox_mod.stub_sites()
    assert (f"redir @nav {STUB_ISSUER}/authorize?redirect_uri=https://{{http.request.host}}"
            f"/__boxmunge/gate/callback 302") in stubs
    assert r'respond `\{"error":"sign_in_required"\}` 401' in stubs
    assert sandbox_mod.PROBE_TARGET.issuer == STUB_ISSUER


# H3: a failed live probe takes the project's site down at once.

class _Caddy:
    def __init__(self, fail: bool = False):
        self.written: list[tuple[Path, str]] = []
        self.reloads = 0
        self.fail = fail

    def install(self, monkeypatch) -> None:
        import boxmunge.caddy_journal as journal
        import boxmunge.docker as docker

        @contextlib.contextmanager
        def lock(_):
            yield

        def reload(_):
            if self.fail:
                raise docker.DockerError("caddy is down")
            self.reloads += 1
        monkeypatch.setattr(docker, "caddy_config_lock", lock)
        monkeypatch.setattr(docker, "caddy_reload_locked", reload)
        monkeypatch.setattr(journal, "write_site", lambda d, site, text: self.written.append((site, text)))


def test_failed_live_probe_closes_the_site_and_fails(paths, monkeypatch, capsys) -> None:
    caddy = _Caddy()
    caddy.install(monkeypatch)
    monkeypatch.setattr(identity_deploy, "log_error", lambda *a, **k: None)

    def failing(*a, **k):
        raise DeployRefused(["gate-answer check: reached https://shop.example.com/admin"])
    monkeypatch.setattr(gate_probe, "probe_deploy", failing)
    assert identity_deploy.gate_probe_ok(paths, "shop", MANIFEST) is False
    assert caddy.reloads == 1 and len(caddy.written) == 1
    site, text = caddy.written[0]
    assert site == paths.project_caddy_site("shop")
    assert "shop.example.com {" in text and "status 503" in text and "reverse_proxy" not in text
    assert "maintenance page (503)" in capsys.readouterr().err


def test_a_site_that_cannot_be_closed_is_a_loud_error(paths, monkeypatch, capsys) -> None:
    _Caddy(fail=True).install(monkeypatch)
    logged: list = []
    monkeypatch.setattr(identity_deploy, "log_error", lambda *a, **k: logged.append(a[1]))
    identity_deploy.close_gated_site(paths, "shop", MANIFEST)
    err = capsys.readouterr().err
    assert "WITHOUT the gate" in err and "pause shop" in err and logged


def test_a_passing_probe_leaves_the_site(paths, monkeypatch) -> None:
    caddy = _Caddy()
    caddy.install(monkeypatch)
    monkeypatch.setattr(gate_probe, "probe_deploy", lambda *a, **k: None)
    assert identity_deploy.gate_probe_ok(paths, "shop", MANIFEST) is True
    assert caddy.written == [] and caddy.reloads == 0


# The probe command: what writes the record.

def test_probe_command_pass_records_and_reports(paths, monkeypatch) -> None:
    monkeypatch.setattr(gate_probe, "live_transport", FakeCaddy(stub=False))
    monkeypatch.setattr(sandbox_mod, "throwaway", fake_sandbox(FakeCaddy()))
    lines = gate_probe_cmd.run(paths)
    assert lines and "passed" in lines[0] and IMAGE in lines[0]
    assert gate_probe.deploy_blocked(paths) is None


def test_probe_command_failure_records_then_refuses(paths, monkeypatch) -> None:
    monkeypatch.setattr(gate_probe, "live_transport", FakeCaddy(stub=False))
    monkeypatch.setattr(sandbox_mod, "throwaway", fake_sandbox(FakeCaddy(strip_cookie=False)))
    with pytest.raises(HelperError) as e:
        gate_probe_cmd.run(paths)
    assert e.value.code == EXIT_REFUSED and "probe" in e.value.fix
    assert gate_probe.last_result(paths)["ok"] is False


def test_probe_command_without_a_known_digest_refuses(paths) -> None:
    (paths.caddy / "compose.override.yml").unlink()
    with pytest.raises(HelperError, match="cannot run"):
        gate_probe_cmd.run(paths)
    assert gate_probe.last_result(paths) is None


def _stopped_by_a_restore(paths):
    maintenance.mark_left_stopped(paths, "restore", "It stopped.", "Run it again.", realm="shop", store_schema=1)


class _Service:
    """The identity service's health, with shop in `state`; None: no answer."""
    def __init__(self, state):
        self.state = state

    def call(self, op, _args):
        assert op == "health"
        if self.state is None:
            raise IdentityRefusal(op, "no_answer", None, "No answer.", "Look.")
        return {"realms": [{"realm": "blog", "state": "ready"}, {"realm": "shop", "state": self.state}]}


def _asks(monkeypatch, state):
    monkeypatch.setattr(gate_probe_cmd, "_default_client", lambda: _Service(state))


def _awaiting_finalise(paths):
    host_paths.identity_root(paths).mkdir(mode=0o700, exist_ok=True)
    mark_placed(Store(paths, AgeCipher(paths)), "shop", print)


@pytest.mark.parametrize("wait, state", [
    (_stopped_by_a_restore, "ready"), (_awaiting_finalise, "awaiting_finalise"),
    (_awaiting_finalise, "start_up_failed"), (_awaiting_finalise, "starting"), (_awaiting_finalise, None)])
def test_an_unfinished_restore_records_nothing(paths, monkeypatch, wait, state) -> None:
    """Its gates answer with a maintenance page; a failure recorded for that would stay until the next run."""
    monkeypatch.setattr(gate_probe, "run_live", lambda paths, _: pytest.fail("the probe ran"))
    monkeypatch.setattr(realms, "load", lambda paths: {"realms": {"shop": {"state": "ready"}}})
    _asks(monkeypatch, state)
    gate_probe.record(paths, IMAGE, [])
    before = gate_probe.last_result(paths)
    wait(paths)
    with pytest.raises(HelperError, match="a restore of realm shop is not finished.*The last result stands") as e:
        gate_probe_cmd.run(paths)
    assert e.value.code == EXIT_REFUSED and gate_probe.last_result(paths) == before


@pytest.fixture
def two_realms(paths, monkeypatch):
    """shop waits for its restore; blog is served, and only its gates are asked on the live Caddy."""
    entries = {n: {"state": "ready", "auth_host": f"auth.{n}.example.com", "members": {n: {"deployed": {
        "hosts": [f"{n}.example.com"], "gated": [{"path": "/admin*", "route_id": f"g-{n}"}]}}}} for n in ("blog", "shop")}
    monkeypatch.setattr(realms, "load", lambda paths: {"realms": entries})
    monkeypatch.setattr(gate_probe_cmd, "_default_client", lambda: _Service("awaiting_finalise"))
    monkeypatch.setattr(sandbox_mod, "throwaway", fake_sandbox(FakeCaddy()))
    asked, live = [], FakeCaddy(stub=False, sent_to="https://auth.blog.example.com/r/blog")
    monkeypatch.setattr(gate_probe, "live_transport", lambda reqs: asked.extend(r.host for r in reqs) or live(reqs))
    gate_probe.record(paths, OTHER, [])
    _awaiting_finalise(paths)
    return asked, live


def test_only_the_waiting_realm_is_left_out_and_that_is_no_pass(paths, two_realms) -> None:
    before = gate_probe.last_result(paths)
    with pytest.raises(HelperError) as e:
        gate_probe_cmd.run(paths)
    assert "the gates of shop were left out" in e.value.message and "Nothing was recorded" in e.value.message
    assert set(two_realms[0]) == {"blog.example.com", "auth.blog.example.com"}
    assert gate_probe.last_result(paths) == before and gate_probe.deploy_blocked(paths) is not None


def test_a_failure_beside_the_waiting_realm_is_recorded(paths, two_realms) -> None:
    two_realms[1].front_answer = (503, "misconfigured")
    with pytest.raises(HelperError, match="failed.*blog.example.com.*Not asked: the gates of shop"):
        gate_probe_cmd.run(paths)
    last = gate_probe.last_result(paths)
    assert last["ok"] is False and last["digest"] == IMAGE and not any("shop" in p for p in last["problems"])


def test_a_damaged_realms_file_leaves_the_last_result(paths, monkeypatch) -> None:
    monkeypatch.setattr(gate_probe, "run_live", lambda *_: pytest.fail("the probe ran"))
    gate_probe.record(paths, IMAGE, [])
    before = gate_probe.last_result(paths)
    file = realms.realms_path(paths)
    file.parent.mkdir(mode=0o700)
    file.write_text("{")
    file.chmod(0o600)
    with pytest.raises(HelperError, match="did not run: .*realms.json.*The last result stands"):
        gate_probe_cmd.run(paths)
    assert gate_probe.last_result(paths) == before


def test_a_file_left_behind_for_a_realm_that_serves_does_not_stop_the_probe(paths, monkeypatch) -> None:
    monkeypatch.setattr(gate_probe, "run_live", lambda paths, _: [])
    monkeypatch.setattr(realms, "load", lambda paths: {"realms": {"shop": {"state": "ready"}}})
    _asks(monkeypatch, "ready")
    _awaiting_finalise(paths)
    assert "passed" in gate_probe_cmd.run(paths)[0]


def test_a_backups_directory_that_cannot_be_read_stops_the_probe(paths, monkeypatch) -> None:
    monkeypatch.setattr(gate_probe, "run_live", lambda paths, _: pytest.fail("the probe ran"))
    _awaiting_finalise(paths)
    (host_paths.identity_root(paths) / "backups").chmod(0o755)
    with pytest.raises(HelperError, match="can't tell whether a restore is unfinished.*The last result stands"):
        gate_probe_cmd.run(paths)


def test_a_retired_realms_left_over_record_does_not_stop_the_probe(paths, monkeypatch) -> None:
    monkeypatch.setattr(gate_probe, "run_live", lambda paths, _: [])
    monkeypatch.setattr(realms, "load", lambda paths: {"realms": {"shop": {"state": "retired"}}})
    _awaiting_finalise(paths)
    assert "passed" in gate_probe_cmd.run(paths)[0]


# The throwaway's scratch: made beneath a descriptor, removed without following links.

@pytest.fixture
def no_sites(monkeypatch):
    monkeypatch.setattr(sandbox_mod, "synthetic_sites", lambda: "# synthetic\n")
    monkeypatch.setattr(sandbox_mod, "_cdn_lines", lambda paths: [])


def _scratch(tmp_path: Path, mode: int = 0o700) -> Path:
    d = tmp_path / "scratch"
    d.mkdir()
    d.chmod(mode)
    return d


def test_write_makes_world_readable_files_beneath_the_scratch(paths, tmp_path, no_sites) -> None:
    d = _scratch(tmp_path)
    sandbox_mod._write(d, paths, "tok")
    assert (d / "idp" / "proxy-token").read_text() == "tok"
    assert oct((d / "probe" / "stubs.conf").stat().st_mode & 0o777) == "0o644"
    assert oct(d.stat().st_mode & 0o777) == "0o755"


def test_write_refuses_a_planted_link(paths, tmp_path, no_sites) -> None:
    d = _scratch(tmp_path)
    target = tmp_path / "elsewhere"
    os.symlink(target, d / "Caddyfile")
    with pytest.raises(FileExistsError):
        sandbox_mod._write(d, paths, "tok")
    assert not target.exists()


def test_write_refuses_a_scratch_others_can_write(paths, tmp_path, no_sites) -> None:
    with pytest.raises(sandbox_mod.SandboxError, match="0700"):
        sandbox_mod._write(_scratch(tmp_path, 0o777), paths, "tok")


def test_cleanup_reports_what_it_could_not_remove(tmp_path, monkeypatch) -> None:
    class Done:
        returncode, stderr = 1, "daemon gone"
    monkeypatch.setattr(sandbox_mod, "_docker", lambda argv: Done())
    d = _scratch(tmp_path)
    (d / "f").write_text("x")
    left = sandbox_mod._cleanup("boxmunge-gate-probe-x", d)
    assert len(left) == 1 and "daemon gone" in left[0] and not d.exists()


def test_cleanup_ignores_a_container_never_created(tmp_path, monkeypatch) -> None:
    class Gone:
        returncode, stderr = 1, "Error: No such container: boxmunge-gate-probe-x"
    monkeypatch.setattr(sandbox_mod, "_docker", lambda argv: Gone())
    assert sandbox_mod._cleanup("boxmunge-gate-probe-x", _scratch(tmp_path)) == []
