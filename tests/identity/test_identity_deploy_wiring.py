# SPDX-License-Identifier: Apache-2.0
"""Identity on the deploy path: release config, record/commit, smoke gate probe,
rollback membership and project delete. identity_client is mocked at its
module boundary: no sudo, no socket, no Docker."""
from __future__ import annotations

import copy
import sys
import types
import pytest
import yaml

from boxmunge import identity_client
from boxmunge.commands import identity_deploy, release_config
from boxmunge.commands.deploy_steps import record_deploy_state, smoke_ok
from boxmunge.compose import generate_compose_override, render_compose_override
from boxmunge.dns_preflight import DnsReport, HostCheck, dns_pending
from boxmunge.release_target import DeployRefused
from boxmunge.supply_chain.release_digests import ReleaseDigests

GATED = {
    "schema_version": 5, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
    "project": "shop", "hosts": ["shop.example.com"],
    "identity": {"auth_host": "auth.example.com", "roles": ["member", "admin"],
                 "oidc": {"service": "web", "callback_paths": ["/auth/callback"]}},
    "services": {"web": {"port": 3000, "routes": [{"path": "/"},
                                                  {"path": "/admin*", "gate": {"roles": ["admin"]}}]},
                 "worker": {}},
}
PLAIN = {"schema_version": 3, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
         "project": "shop", "hosts": ["shop.example.com"],
         "services": {"web": {"port": 3000, "routes": [{"path": "/"}]}, "worker": {}}}
USER_COMPOSE = {"services": {"web": {}, "worker": {}}}


def _no_helper(*a, **k):
    raise AssertionError("the identity helper must not be called")


@pytest.fixture
def box(paths, monkeypatch):
    paths.project_dir("shop").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(identity_client, "_run", _no_helper)
    return paths


def _delivers(paths, project, staging=False):
    """What a successful ensure leaves behind for an OIDC client: its env file."""
    from boxmunge.identity.env_files import env_path
    env_path(paths, project, staging).write_text("OIDC_ISSUER=x\n")


def _identity_box(paths):
    (paths.config / "identity").mkdir(mode=0o700)


@pytest.fixture
def calls(monkeypatch):
    seen: list[tuple] = []
    for verb in ("ensure", "commit", "revert", "leave"):
        monkeypatch.setattr(identity_client, verb,
                            lambda paths, project, *, _v=verb, **kw: seen.append((_v, project, kw))
                            or (_v == "ensure" and _delivers(paths, project, kw.get("staging", False))))
    return seen


@pytest.fixture
def config_steps(monkeypatch):
    """generate_release_config with its non-identity steps recorded, not run."""
    steps: list[str] = []
    monkeypatch.setattr(release_config.deploy_images, "record_release_users", lambda *a, **k: None)
    monkeypatch.setattr("boxmunge.reserved_hosts.refusal", lambda *a, **k: None)
    monkeypatch.setattr(release_config, "prepare_caddy_config", lambda *a, **k: steps.append("caddy"))
    monkeypatch.setattr(release_config, "prepare_compose_override",
                        lambda *a, **k: steps.append("overlay"))
    monkeypatch.setattr("boxmunge.dns_preflight.dns_ready", lambda *a, **k: True)
    return steps


def _generate(paths, manifest, component="deploy"):
    release_config.generate_release_config("shop", paths, manifest, component, {},
                                           ReleaseDigests({}, {}))


# ---- release config --------------------------------------------------------

def test_ensure_runs_before_caddy(box, calls, config_steps, monkeypatch):
    monkeypatch.setattr(identity_client, "ensure",
                        lambda paths, project, *, staging: config_steps.append(f"ensure:{staging}")
                        or _delivers(paths, project))
    _generate(box, GATED)
    assert config_steps == ["ensure:False", "caddy", "overlay"]


def test_an_ensure_that_delivers_no_env_file_fails_the_deploy(box, calls, config_steps, monkeypatch):
    """compose leaves a missing identity.env out; the deploy must not start the app without it."""
    monkeypatch.setattr(identity_client, "ensure", lambda paths, project, *, staging: None)
    with pytest.raises(DeployRefused, match="identity.env doesn't exist"):
        _generate(box, GATED)
    assert config_steps == [] and ("revert", "shop", {}) in calls


def test_failed_ensure_stops_the_deploy_before_caddy_is_written(box, calls, config_steps, monkeypatch):
    def refuse(paths, project, *, staging):
        raise DeployRefused(["Identity setup failed: realm shop is busy. Fix: retry."])
    monkeypatch.setattr(identity_client, "ensure", refuse)
    with pytest.raises(DeployRefused, match="realm shop is busy"):
        _generate(box, GATED)
    assert config_steps == []
    assert ("revert", "shop", {}) in calls   # whatever it staged is dropped


def test_a_failure_after_ensure_reverts(box, calls, config_steps, monkeypatch):
    monkeypatch.setattr(release_config, "prepare_caddy_config",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        _generate(box, GATED)
    assert [c[0] for c in calls] == ["ensure", "revert"]


def test_d_h_gated_routes_with_a_caddy_override_are_refused(box, calls, config_steps):
    box.project_caddy_override("shop").write_text("shop.example.com { respond 200 }\n")
    with pytest.raises(DeployRefused) as e:
        _generate(box, GATED)
    assert e.value.problems == ["caddy.override.conf replaces the generated site, so the gate on "
                                "/admin* would not apply. Remove the override or the gate."]
    assert calls == [] and config_steps == []


def test_d_g_identity_with_a_staging_override_is_refused(box, calls, config_steps):
    box.project_staging_caddy_override("shop").write_text("x\n")
    with pytest.raises(DeployRefused, match="caddy.staging.override.conf replaces the generated "
                                            "staging site.*Remove caddy.staging.override.conf or identity:"):
        _generate(box, GATED)
    assert calls == [] and config_steps == []


def _dns_says_elsewhere(monkeypatch):
    """The real dns_ready, over a canned report."""
    monkeypatch.setattr("boxmunge.dns_preflight.box_uses_local_certs", lambda paths: False)
    monkeypatch.setattr("boxmunge.dns_preflight.check_hosts", lambda *a, **k: DnsReport(
        ("203.0.113.10",), "test", (HostCheck("auth.example.com",
                                              problems=("auth.example.com: does not resolve",)),)))
    monkeypatch.setattr("boxmunge.box_addresses.box_addresses",
                        lambda paths: (["203.0.113.10", "2001:db8::10"], "test"))


def test_auth_host_dns_refusal_names_the_exact_records(box, monkeypatch, capsys):
    _dns_says_elsewhere(monkeypatch)
    monkeypatch.setattr(identity_client, "ensure", _no_helper)
    with pytest.raises(DeployRefused) as e:
        identity_deploy.before_caddy(box, "shop", GATED, "deploy")
    text = e.value.problems[0]
    assert "identity.auth_host auth.example.com does not point at this box" in text
    assert "auth.example.com. A 203.0.113.10; auth.example.com. AAAA 2001:db8::10" in text
    assert "prod-deploy shop --dns-pending" in text


def test_dns_pending_goes_ahead(box, monkeypatch):
    _dns_says_elsewhere(monkeypatch)
    seen = []
    monkeypatch.setattr(identity_client, "ensure",
                        lambda p, project, *, staging: seen.append(project) or _delivers(p, project))
    with dns_pending(True):
        assert identity_deploy.before_caddy(box, "shop", GATED, "promote") is True
    assert seen == ["shop"]


def test_a_rollback_does_not_rerun_the_dns_preflight(box, calls, monkeypatch):
    monkeypatch.setattr("boxmunge.dns_preflight.dns_ready", _no_helper)
    assert identity_deploy.before_caddy(box, "shop", GATED, "rollback") is True
    assert calls == [("ensure", "shop", {"staging": False})]


def test_a_former_member_without_identity_still_ensures_so_the_leave_is_staged(box, calls, config_steps):
    _identity_box(box)
    _generate(box, PLAIN)
    assert calls == [("ensure", "shop", {"staging": False})]
    assert config_steps == ["caddy", "overlay"]


def test_golden_no_identity_anywhere_makes_no_helper_call(box, config_steps):
    _generate(box, PLAIN)   # identity_client._run raises if reached
    assert config_steps == ["caddy", "overlay"]


# ---- compose overlay -------------------------------------------------------

def _render(paths, manifest):
    return render_compose_override(paths, manifest, USER_COMPOSE, {}, installing=True,
                                   digests={}, bases={})


def test_golden_a_manifest_without_identity_renders_byte_identical(box):
    before = _render(box, PLAIN)
    (box.project_dir("shop") / "identity.env").write_text("OIDC_CLIENT_SECRET=x\n")
    (box.project_dir("shop") / "identity-staging.env").write_text("OIDC_CLIENT_SECRET=y\n")
    assert _render(box, PLAIN) == before == generate_compose_override(PLAIN, user_compose=USER_COMPOSE)


def test_production_oidc_service_alone_gets_identity_env_after_secrets(box):
    (box.project_dir("shop") / "secrets.env").write_text("A=1\n")
    assert "identity" not in _render(box, GATED)   # no file yet: nothing named
    (box.project_dir("shop") / "identity.env").write_text("OIDC_CLIENT_SECRET=x\n")
    (box.project_dir("shop") / "identity-staging.env").write_text("OIDC_CLIENT_SECRET=y\n")
    services = yaml.safe_load(_render(box, GATED))["services"]
    assert services["web"]["env_file"] == ["./secrets.env", "./identity.env"]
    assert services["worker"]["env_file"] == ["./secrets.env"]
    assert "identity-staging" not in _render(box, GATED)


# ---- record, commit and revert --------------------------------------------

def test_settle_commits_a_deployed_switch_and_reverts_a_failed_one(box, calls):
    identity_deploy.settle(box, "shop", {"outcome": "deployed"})
    assert calls == []   # no identity on this box: no helper call
    _identity_box(box)
    identity_deploy.settle(box, "shop", {"outcome": "deployed"})
    identity_deploy.settle(box, "shop", {"outcome": "failed"})
    identity_deploy.settle(box, "shop", None)
    assert [c[0] for c in calls] == ["commit", "revert", "revert"]


def test_a_failed_commit_is_loud_but_never_raises(box, monkeypatch, capsys):
    _identity_box(box)

    def fail(paths, project):
        raise identity_client.IdentityHelperError("transport", "The identity service is down.",
                                                  "Check boxmunge health, then retry.")
    monkeypatch.setattr(identity_client, "commit", fail)
    identity_deploy.settle(box, "shop", {"outcome": "deployed"})
    err = capsys.readouterr().err
    assert "ERROR: shop's identity change could not be committed: The identity service is down." in err
    assert "Fix: Check boxmunge health" in err


def test_record_deploy_state_commits_once_recorded(box, calls, monkeypatch):
    _identity_box(box)
    monkeypatch.setattr("boxmunge.commands.deploy_steps.clear_release_overrides", lambda *a: None)
    monkeypatch.setattr("boxmunge.commands.deploy_steps.record_release", lambda *a: None)
    record_deploy_state(box, "shop", "r1", None, digests=ReleaseDigests({}, {}), component="promote",
                        meta={"via": "promote", "outcome": "deployed"})
    assert calls == [("commit", "shop", {})]
    assert box.project_deploy_state("shop").exists()


# ---- smoke step: the gate probe -------------------------------------------

@pytest.fixture
def probe(monkeypatch):
    seen = []
    fake = types.ModuleType("boxmunge.identity.gate_probe")
    fake.result = None

    def probe_deploy(paths, project, manifest, *, staging):
        seen.append((project, staging))
        if fake.result:
            raise DeployRefused([fake.result])
    fake.probe_deploy = probe_deploy
    monkeypatch.setitem(sys.modules, "boxmunge.identity.gate_probe", fake)
    return seen, fake


def test_gated_release_is_probed_in_the_smoke_step(box, probe):
    seen, _ = probe
    assert smoke_ok("shop", box, box.project_dir("shop"), GATED, []) is True
    assert seen == [("shop", False)]
    assert smoke_ok("shop", box, box.project_dir("shop"), PLAIN, []) is True
    assert seen == [("shop", False)]


def test_a_failed_probe_fails_the_smoke_step(box, probe, capsys, monkeypatch):
    _, fake = probe
    fake.result = ("Caddy sent two X-Forwarded-For entries to the identity service; check the "
                   "trusted-CDN setting (cdn_trust) and redeploy.")
    closed = []
    monkeypatch.setattr(identity_deploy, "close_gated_site", lambda *a: closed.append(a[1]))
    assert smoke_ok("shop", box, box.project_dir("shop"), GATED, []) is False
    assert "two X-Forwarded-For entries" in capsys.readouterr().err
    assert closed == ["shop"]   # fail closed: the site is taken down (test_gate_probe_fail_closed)


# ---- rollback --------------------------------------------------------------

def _member_of(monkeypatch, realm):
    monkeypatch.setattr(identity_client, "membership", lambda paths, project: realm)


def test_rollback_that_would_leave_is_refused(box, monkeypatch):
    _identity_box(box)
    _member_of(monkeypatch, "shop")
    reason = identity_deploy.rollback_refusal(box, "shop", PLAIN, leave_realm=False)
    assert reason == ("This rollback would change shop's realm membership. Deploy the change instead. "
                      "To leave realm shop with this rollback, add --leave-realm.")


def test_rollback_that_would_join_is_refused_even_with_leave_realm(box, monkeypatch):
    _member_of(monkeypatch, None)
    for leave in (False, True):
        reason = identity_deploy.rollback_refusal(box, "shop", GATED, leave_realm=leave)
        assert reason.startswith("This rollback would change shop's realm membership. "
                                 "Deploy the change instead.")


def test_rollback_moving_realms_is_refused(box, monkeypatch):
    _identity_box(box)
    _member_of(monkeypatch, "community")
    assert identity_deploy.rollback_refusal(box, "shop", GATED, leave_realm=True) is not None


def test_leave_realm_lets_the_rollback_run_the_normal_leave(box, monkeypatch, calls, config_steps):
    _identity_box(box)
    _member_of(monkeypatch, "shop")
    assert identity_deploy.rollback_refusal(box, "shop", PLAIN, leave_realm=True) is None
    _generate(box, PLAIN, component="rollback")   # ensure stages the leave (last member: helper refuses)
    assert calls == [("ensure", "shop", {"staging": False})]


def test_same_membership_rollback_is_allowed(box, monkeypatch):
    _identity_box(box)
    _member_of(monkeypatch, "shop")
    assert identity_deploy.rollback_refusal(box, "shop", GATED, leave_realm=False) is None
    # No identity on the box and none in the target: no helper call at all.
    other = box.__class__(box.root.parent / "other")
    assert identity_deploy.rollback_refusal(other, "shop", PLAIN, leave_realm=False) is None


class FakeRealm:
    """The helper's membership state for one project: pending until commit."""

    def __init__(self):
        self.committed, self.pending = None, None

    def install(self, monkeypatch):
        monkeypatch.setattr(identity_client, "ensure",
                            lambda p, project, *, staging: setattr(self, "pending", "shop")
                            or _delivers(p, project))
        monkeypatch.setattr(identity_client, "commit", lambda p, project: self._commit())
        monkeypatch.setattr(identity_client, "revert", lambda p, project: setattr(self, "pending", None))
        monkeypatch.setattr(identity_client, "membership", lambda p, project: self.committed)

    def _commit(self):
        self.committed, self.pending = self.pending, None


def test_auto_rollback_after_failed_join(box, monkeypatch, config_steps):
    """A deploy that joins a realm fails its smoke step: the join is reverted,
    committed membership never changed, so rolling back to the release without
    identity matches it and is allowed, with no --leave-realm."""
    realm = FakeRealm()
    realm.install(monkeypatch)
    _generate(box, GATED)                     # the join is staged
    _identity_box(box)                        # the helper's first save made the realms dir
    identity_deploy.settle(box, "shop", {"outcome": "failed"})
    assert realm.pending is None and realm.committed is None
    assert identity_deploy.rollback_refusal(box, "shop", PLAIN, leave_realm=False) is None
    # Even when the revert never ran (a crash), membership is still the committed one.
    realm.pending = "shop"
    assert identity_deploy.rollback_refusal(box, "shop", PLAIN, leave_realm=False) is None


def test_run_rollback_refuses_before_the_prompt_and_passes_leave_realm(box, monkeypatch, tmp_path, capsys):
    from boxmunge.commands import rollback
    tree = tmp_path / "prev"
    tree.mkdir()
    manifest = copy.deepcopy(PLAIN)
    (tree / "manifest.yml").write_text(yaml.safe_dump(manifest))
    target = rollback.RollbackTarget(ref="r0", snapshot="", tree=tree)
    monkeypatch.setattr(rollback, "refuse_if_blocked", lambda *a, **k: False)
    monkeypatch.setattr(rollback, "_open_install", lambda *a: (True, None))
    monkeypatch.setattr(rollback, "find_rollback_target", lambda *a: target)
    monkeypatch.setattr(rollback, "checked_target", lambda p, n, t, txn, whole: t)
    monkeypatch.setattr(rollback, "_reserved_refused", lambda *a: False)
    monkeypatch.setattr("boxmunge.manifest.load_manifest", lambda path: manifest)
    locked = []
    monkeypatch.setattr(rollback, "_locked", lambda p, paths, t, leave: locked.append(leave) or 0)
    _identity_box(box)
    _member_of(monkeypatch, "shop")
    assert rollback.run_rollback("shop", box, yes=True) == 1
    assert "This rollback would change shop's realm membership" in capsys.readouterr().err
    assert locked == []
    assert rollback.run_rollback("shop", box, yes=True, leave_realm=True) == 0
    assert locked == [True]


# ---- project delete --------------------------------------------------------

def test_delete_of_the_last_member_is_refused_even_with_yes(box, monkeypatch, capsys):
    from boxmunge.commands import project_delete_cmd
    from boxmunge.project_registry import add_project
    add_project("shop", box)
    _identity_box(box)

    def last(paths, project):
        raise DeployRefused([
            "Identity leave failed: shop is the last project in realm shop; leaving would retire the "
            "realm and its 12 users for good. Run: sudo boxmunge-server identity retire shop (asks you "
            "to type the realm name), or keep identity:."])
    monkeypatch.setattr(identity_client, "leave", last)
    monkeypatch.setattr(project_delete_cmd, "_teardown", _no_helper)
    assert project_delete_cmd.run_project_delete("shop", box, yes=True) == 1
    assert "sudo boxmunge-server identity retire shop" in capsys.readouterr().err
    assert box.project_dir("shop").is_dir()


def test_delete_of_a_non_last_member_leaves_only_itself_first(box, monkeypatch, calls):
    from boxmunge.commands import project_delete_cmd
    from boxmunge.project_registry import add_project
    add_project("shop", box)
    _identity_box(box)
    order = []
    monkeypatch.setattr(identity_client, "leave", lambda p, project: order.append(("leave", project)))
    monkeypatch.setattr(project_delete_cmd, "_teardown", lambda *a: order.append(("teardown",)) or [])
    monkeypatch.setattr(project_delete_cmd, "caddy_reload", lambda *a: None)
    assert project_delete_cmd.run_project_delete("shop", box, yes=True) == 0
    assert order == [("leave", "shop"), ("teardown",)]
    assert not box.project_dir("shop").exists()


def test_delete_on_a_box_without_identity_makes_no_helper_call(box, monkeypatch):
    from boxmunge.commands import project_delete_cmd
    from boxmunge.project_registry import add_project
    add_project("shop", box)
    monkeypatch.setattr(project_delete_cmd, "_teardown", lambda *a: [])
    monkeypatch.setattr(project_delete_cmd, "caddy_reload", lambda *a: None)
    assert project_delete_cmd.run_project_delete("shop", box, yes=True) == 0
