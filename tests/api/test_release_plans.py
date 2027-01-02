# SPDX-License-Identifier: Apache-2.0
import json
from dataclasses import replace

import pytest
import yaml

from boxmunge.api.admission import read
from boxmunge.api.plans import revalidate, resolve
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.principal import Principal
from boxmunge.api.webauthn import decode
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.log_cmd import query_log
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.docker_containers import LocalImage
from boxmunge.log import _reset_logger
from boxmunge.release_pin import SESSION_VAR
from boxmunge.resume_plan import images
from boxmunge.staged_release import release_dir, slot_dir
from boxmunge.supply_chain.release_digests import ReleaseDigests
from tests.access_helpers import AGENT, AGENT_KEY, make_document, make_view
from tests.api import test_plugin_authorization as shared
from tests.api.fakes import StubHost
from tests.stage_helpers import V1, V2, staging_docker_off
from tests.test_promote_digests import _bundles, registry
from tests.test_proxy_names import _deployed, _manifest

system = shared.system
registry = registry


@pytest.fixture
def staged(system, paths, registry, monkeypatch):
    # This fixture owns its registration as the test user; production requires root.
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: system[1].grants.read())
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0
        assert run_stage("myapp", paths, ref=V2) == 0
    return system


def test_promote_stays_on_ssh_and_its_core_consumes_pinned_images(staged, paths, registry):
    from boxmunge.api.actions.operate_release import _promote
    from boxmunge.api.context import ActionContext
    invoker, auth, _, _, _ = staged
    params = {"project": "myapp"}
    with pytest.raises(ActionError) as caught:
        auth.ceremonies.request_approval(shared.PLUGIN, "project.promote", params)
    assert caught.value.code is ErrorCode.FORBIDDEN
    assert not list(paths.jobs_queue.glob("*.json"))
    plan = resolve("project.promote", params, paths)
    assert plan["targets"]["slot"] and plan["targets"]["digests"]["images"]["web"]["digest"] == registry.tag
    registry.tag = "sha256:" + "9" * 64
    revalidate("project.promote", params, paths, plan)
    ctx = ActionContext(Principal.operator(), paths, invoker._host, invoker._result_schema_of, plan=plan)
    with staging_docker_off():
        assert _promote(params, ctx) == {}
    assert registry.calls[-1][1] is not None


@pytest.mark.parametrize("change", [
    {"services": {"web": {"security": {"profile": "off"}}}},
    {"future_policy": True}, {"admin": {"service": "web", "actions": {}}},
])
def test_manifest_policy_changes_refused_by_pinned_resolver(staged, paths, change):
    _, auth, _, _, _ = staged
    path = release_dir(slot_dir(paths, "myapp")) / "manifest.yml"
    manifest = yaml.safe_load(path.read_text())
    if "services" in change:
        manifest["services"]["web"].update(change["services"]["web"])
    else:
        manifest.update(change)
    path.write_text(yaml.safe_dump(manifest))
    with pytest.raises(ActionError) as refused:
        auth.ceremonies.request_approval(shared.PLUGIN, "project.promote", {"project": "myapp"})
    assert refused.value.code is ErrorCode.FORBIDDEN
    with pytest.raises(ActionError) as exc:
        resolve("project.promote", {"project": "myapp"}, paths)
    assert exc.value.code is ErrorCode.GOVERNED_CHANGE
    assert not list(paths.jobs_queue.glob("*.json"))


@pytest.mark.parametrize("field,value", [("privileged", True), ("network_mode", "host"), ("cap_add", ["SYS_ADMIN"]),
    ("security_opt", ["seccomp:unconfined"]), ("read_only", False), ("build", {"context": ".", "network": "host"})])
def test_compose_policy_weakenings_refused_by_pinned_resolver(staged, paths, field, value):
    _, auth, _, _, _ = staged
    path = release_dir(slot_dir(paths, "myapp")) / "compose.yml"
    doc = yaml.safe_load(path.read_text())
    doc["services"]["web"][field] = value
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ActionError) as refused:
        auth.ceremonies.request_approval(shared.PLUGIN, "project.promote", {"project": "myapp"})
    assert refused.value.code is ErrorCode.FORBIDDEN
    with pytest.raises(ActionError) as exc:
        resolve("project.promote", {"project": "myapp"}, paths)
    assert exc.value.code is ErrorCode.GOVERNED_CHANGE


def test_code_and_caddy_drift_invalidate_plan(staged, paths):
    params = {"project": "myapp"}
    plan = resolve("project.promote", params, paths)
    tree = release_dir(slot_dir(paths, "myapp"))
    (tree / "VERSION").write_text("tampered")
    with pytest.raises(ActionError) as exc:
        revalidate("project.promote", params, paths, plan)
    assert exc.value.code is ErrorCode.STALE_APPROVAL


def test_a_failed_recheck_is_logged_as_the_projects_keys_may_read_it(staged, paths, capfd):
    """After the plan was made, project myapp-web took the name of a container
    of myapp's service web. The owner is told which project it is."""
    params, whose = {"project": "myapp"}, "project myapp-web's service 1"
    plan = resolve("project.promote", params, paths)
    _deployed(paths, "myapp-web", _manifest("myapp-web", "1"))
    with pytest.raises(ActionError) as refused:
        resolve("project.promote", params, paths)
    assert refused.value.code is ErrorCode.UNAVAILABLE and whose in refused.value.message
    _reset_logger()   # it keeps the stderr of its first entry
    capfd.readouterr()
    with pytest.raises(ActionError) as stale:
        revalidate("project.promote", params, paths, plan)
    assert stale.value.code is ErrorCode.STALE_APPROVAL
    assert whose in capfd.readouterr().err   # a job's events
    logged = [e for e in query_log(paths).entries if e["project"] == "myapp"]
    entry = next(e for e in logged if e["component"] == "api-plans")
    assert "another project on this box" in entry["msg"] and "Traceback" in entry["detail"]["traceback"]
    assert "myapp-web's" not in json.dumps(logged)


def test_a_project_key_is_not_told_which_project_a_plan_clashes_with(staged, paths, monkeypatch):
    _deployed(paths, "myapp-web", _manifest("myapp-web", "1"))
    monkeypatch.setenv(SESSION_VAR, "1")
    with pytest.raises(ActionError) as refused:
        resolve("project.promote", {"project": "myapp"}, paths)
    body = json.dumps(refused.value.to_dict())
    assert "another project on this box" in body and "myapp-web's" not in body


def test_host_hook_and_unpinned_records_stay_on_ssh(staged, paths, monkeypatch):
    path = release_dir(slot_dir(paths, "myapp")) / "manifest.yml"
    doc = yaml.safe_load(path.read_text())
    doc["deploy"] = {"pre_deploy": "boxmunge-scripts/change.sh"}
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ActionError, match="host pre_deploy"):
        resolve("project.promote", {"project": "myapp"}, paths)
    from boxmunge.api.release_plans import _recorded
    with pytest.raises(ActionError, match="unpinned"):
        _recorded(replace(ReleaseDigests({}, {}), local=frozenset({("web", "base")})))


def test_resume_records_approved_registry_and_local_image_ids(paths, monkeypatch):
    from boxmunge.deployed_inventory import DeployedInventory, DeployedService
    inventory = DeployedInventory("myapp", {"web": DeployedService("web", "web:local", True, True, ())})
    monkeypatch.setattr("boxmunge.commands.resume_cmd._services_to_pull", lambda *a: ({"db": "db@sha256:" + "1" * 64}, ()))
    monkeypatch.setattr("boxmunge.resume_plan.load_deployed_inventory", lambda *a: inventory)
    monkeypatch.setattr("boxmunge.resume_plan.docker_containers.local_image", lambda *a: LocalImage("sha256:" + "2" * 64, ()))
    pinned = images("myapp", paths)
    assert pinned["registry"]["db"].startswith("db@sha256:")
    assert pinned["local"]["web"]["image_id"] == "sha256:" + "2" * 64
    monkeypatch.setattr("boxmunge.commands.resume_cmd._services_to_pull", lambda *a: ({}, ("unknown",)))
    with pytest.raises(ValueError, match="unidentified"):
        images("myapp", paths)


@pytest.mark.parametrize("name", ["project.stage", "project.deploy"])
def test_candidate_bundle_is_pinned_and_handler_uses_that_ref(staged, paths, monkeypatch, name):
    from boxmunge.api.actions import operate_release
    from boxmunge.api.context import ActionContext
    from boxmunge.commands.deploy_images import _ADMITTED
    from boxmunge.supply_chain.release_record import digests_doc
    from tests.bundle_helpers import place_bundle
    from tests.stage_helpers import V3
    from tests.test_promote_digests import _rd
    place_bundle(paths, timestamp=V3, files={"VERSION": "v3\n"})
    monkeypatch.setattr("boxmunge.api.release_plans._candidate_images", lambda *a: digests_doc(_rd(3)))
    plan = resolve(name, {"project": "myapp"}, paths)
    assert plan["targets"]["ref"] == "myapp-" + V3
    assert len(plan["targets"]["bundle_sha256"]) == 64
    invoker, auth, device, session, _ = staged
    if name == "project.stage":
        from boxmunge.api.sessions import make_proof
        with pytest.raises(ActionError) as refused:
            invoker.invoke(name, {"project": "myapp"}, shared.PLUGIN,
                session_proof=make_proof(shared.KEY, session, "dashboard"))
        assert refused.value.code is ErrorCode.FORBIDDEN
        principal = Principal.operator()
    else:
        request = auth.ceremonies.request_approval(shared.PLUGIN, name, {"project": "myapp"})
        pending = auth.ceremonies.pending(request["approval_id"], "approve")
        auth.ceremonies.complete(pending["id"], "approve", device.response(decode(pending["challenge"]), counter=2))
        job = invoker.invoke(name, {"project": "myapp"}, shared.PLUGIN, {"approval_id": pending["id"]}).data
        assert read(paths, job)["plan"]["execution"] == plan
        principal = shared.PLUGIN
    seen = []
    def core(*args, **kwargs):
        seen.append((kwargs["ref"], _ADMITTED.get()))
        return 0
    ctx = ActionContext(principal, paths, invoker._host, invoker._result_schema_of, plan=plan)
    monkeypatch.setattr(operate_release, "stage_locked" if name.endswith("stage") else "deploy_locked", core)
    handler = operate_release._stage if name.endswith("stage") else operate_release._deploy
    handler({"project": "myapp"}, ctx)
    assert seen == [("myapp-" + V3, ("myapp", _rd(3)))]
    assert _ADMITTED.get() is None
    # A newer uploaded bundle makes a no-ref approval stale, never selects it silently.
    place_bundle(paths, timestamp="2026-10-16T120000000000", files={"VERSION": "v4\n"})
    with pytest.raises(ActionError) as exc:
        revalidate(name, {"project": "myapp"}, paths, plan)
    assert exc.value.code is ErrorCode.STALE_APPROVAL


@pytest.mark.decides_users
def test_existing_image_preparation_receives_only_the_admitted_digests(paths, monkeypatch):
    from boxmunge.commands import deploy_images
    from boxmunge.release_target import production_target
    from tests.test_promote_digests import _rd
    class Stop(Exception):
        pass
    monkeypatch.setattr(deploy_images, "resolved_services", lambda *a: ({}, {"web": {"image": "nginx"}}))
    seen = []
    def build(*a, **kw):
        seen.append(kw["recorded"].digests)
        raise Stop
    monkeypatch.setattr(deploy_images, "build_and_pull", build)
    with deploy_images.admitted_release("myapp", _rd(3)):
        with pytest.raises(Stop):
            deploy_images.prepare_release_users(paths, production_target(paths, "myapp"), {}, component="deploy", pull=True, render=lambda *a: None)
    assert seen == [_rd(3)]
    assert deploy_images._ADMITTED.get() is None


def test_git_plan_uses_full_sha_and_never_moves_production_head(paths, tmp_path, monkeypatch):
    from tests.git_project_helpers import git_project
    from tests.git_helpers import commit, git
    from tests.test_promote_digests import _rd
    from boxmunge.supply_chain.release_record import digests_doc
    directory, work = git_project(paths, tmp_path)
    original = git("rev-parse", "HEAD", cwd=directory / "repo")
    chosen = commit(work, {"VERSION": "planned\n"}, "planned release")
    monkeypatch.setattr("boxmunge.api.release_plans._candidate_images", lambda *a: digests_doc(_rd(2)))
    params = {"project": "myapp"}
    plan = resolve("project.stage", params, paths)
    assert plan["targets"]["ref"] == chosen and len(chosen) == 40
    revalidate("project.stage", params, paths, plan)
    assert git("rev-parse", "HEAD", cwd=directory / "repo") == original
    commit(work, {"VERSION": "later\n"}, "later release")
    with pytest.raises(ActionError) as exc:
        revalidate("project.stage", params, paths, plan)
    assert exc.value.code is ErrorCode.STALE_APPROVAL
    assert git("rev-parse", "HEAD", cwd=directory / "repo") == original


def test_bundle_rollback_uses_existing_exact_target(staged, paths, registry):
    from boxmunge.api.actions.operate_release import _rollback
    from boxmunge.api.context import ActionContext
    from boxmunge.commands.promote_cmd import run_promote
    with staging_docker_off():
        assert run_promote("myapp", paths) == 0
    plan = resolve("project.rollback", {"project": "myapp"}, paths)
    invoker = staged[0]
    assert plan["targets"]["ref"] == "myapp-" + V1
    assert plan["targets"]["digests"]["images"]["web"]["digest"] == registry.tag
    registry.tag = "sha256:" + "8" * 64
    ctx = ActionContext(shared.PLUGIN, paths, invoker._host, invoker._result_schema_of, plan=plan)
    with staging_docker_off():
        assert _rollback({"project": "myapp"}, ctx) == {}
    assert registry.calls[-1][1] is not None


def test_rescan_stays_on_ssh_and_existing_scan_core_keeps_its_lock(system, paths, monkeypatch):
    from boxmunge.api.actions.rescan import _rescan
    from boxmunge.api.context import ActionContext
    from boxmunge.api.risk import Risk
    from boxmunge.api.sessions import make_proof
    from types import SimpleNamespace
    invoker, auth, _, session, _ = system
    action = invoker._registry.get("project.rescan")
    assert action.risk is Risk.LOW
    invoker._registry._actions[action.name] = replace(action, resolve=lambda p, paths: {"version": 1, "state": "fixture", "targets": {}})
    with pytest.raises(ActionError) as refused:
        invoker.invoke(action.name, {"project": "myapp"}, shared.PLUGIN,
            session_proof=make_proof(shared.KEY, session, "dashboard"))
    assert refused.value.code is ErrorCode.FORBIDDEN
    assert not list(paths.jobs_queue.glob("*.json"))
    calls = []
    scan = SimpleNamespace(failed_images=(), skipped_images=(), unidentified=(), record_error=None, decisions=(), warnings=())
    monkeypatch.setattr("boxmunge.commands.security_scan_core.scan_one_project_locked", lambda *a, **kw: calls.append((a, kw)) or scan)
    after = []
    ctx = ActionContext(Principal.operator(), paths, invoker._host, invoker._result_schema_of, after_release=after.append)
    assert _rescan({"project": "myapp"}, ctx)["complete"]
    assert calls[0][0] == (paths, "myapp") and calls[0][1]["alerts"] == []
    from boxmunge.cve.fleet_lock import fleet_lock
    with fleet_lock(paths):
        with pytest.raises(ActionError) as exc:
            _rescan({"project": "myapp"}, ctx)
        assert exc.value.code is ErrorCode.BUSY
    assert len(calls) == 1


@pytest.mark.parametrize("ref", ["a" * 40, "myapp-2026-10-16T090000000000"])
def test_candidate_image_remedy_stages_the_exact_candidate(paths, tmp_path, monkeypatch, ref):
    from boxmunge.api.release_plans import _candidate_images
    from boxmunge.release_target import DeployRefused
    monkeypatch.setattr("boxmunge.api.release_plans.resolve_compose_config", lambda *a: {
        "services": {"web": {"image": "registry.example.com/web:1"}}})
    # A locally loaded image with no registry digest cannot be admitted.
    monkeypatch.setattr("boxmunge.docker_containers.local_image", lambda *a: LocalImage("sha256:" + "2" * 64, ()))
    with pytest.raises(DeployRefused) as exc:
        _candidate_images(paths, "myapp", tmp_path, {}, {}, ref)
    assert "docker pull registry.example.com/web:1" in str(exc.value)
    assert f"stage myapp --ref {ref}" in str(exc.value)


def _project_key(paths):
    """An invoker whose access file gives a project key `maintain` on myapp."""
    from boxmunge.access.tombstones import GENESIS
    from boxmunge.api.actions import build_registry
    from boxmunge.api.audit import AuditLog
    from boxmunge.api.invoke import Invoker
    document = make_document()
    document["projects"] = {"myapp": document["projects"]["shop"], "blog": document["projects"]["blog"]}
    view = make_view(b"", GENESIS, document)
    grants = [g for g in view.access.grants if g.principal == AGENT]
    invoker = Invoker(build_registry(), paths, StubHost(), AuditLog(paths.audit_log, create=True),
                      jobs=True, access=lambda: view)
    return invoker, Principal.project_agent(AGENT, "ssh", AGENT_KEY, grants)


def test_a_project_keys_promote_is_queued_with_its_pinned_plan(staged, paths, registry):
    invoker, key = _project_key(paths)
    record = invoker.invoke("project.promote", {"project": "myapp"}, key).data
    targets = read(paths, record)["plan"]["targets"]
    assert targets["slot"] and targets["digests"]["images"]["web"]["digest"] == registry.tag


def test_a_project_key_may_not_change_the_projects_policy(staged, paths):
    path = release_dir(slot_dir(paths, "myapp")) / "manifest.yml"
    path.write_text(yaml.safe_dump(yaml.safe_load(path.read_text()) | {"future_policy": True}))
    invoker, key = _project_key(paths)
    with pytest.raises(ActionError) as exc:
        invoker.invoke("project.promote", {"project": "myapp"}, key)
    assert exc.value.code is ErrorCode.GOVERNED_CHANGE
    assert not list(paths.jobs_queue.glob("*.json"))


def test_a_plugins_refusal_without_a_plan_names_the_command_over_ssh():
    from boxmunge.api.plans import require_plugin_plan
    with pytest.raises(ActionError) as caught:
        require_plugin_plan("project.nosuch")
    assert caught.value.message == (
        "project.nosuch has no complete pinned execution plan yet. Run its command over SSH; "
        "this API will not execute an unpinned plugin call.")
