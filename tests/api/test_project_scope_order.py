# SPDX-License-Identifier: Apache-2.0
"""Project authorization precedes action validation in every admission path."""
import shutil
from dataclasses import replace

import pytest
import yaml

from boxmunge.api.authorization import verify_worker
from boxmunge.api.job_worker import _Worker
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sessions import make_proof
from boxmunge.api.webauthn import VerificationError
from tests.api import test_plugin_authorization as shared
from tests.api.fakes import StubHost, read_audit
from tests.api.test_backup_none_refused import MANIFEST

plugin_system = shared.system
PLUGIN = shared.PLUGIN


@pytest.fixture
def system(plugin_system, monkeypatch):
    # Registrations in this fixture belong to the test user, not production root.
    monkeypatch.setattr("boxmunge.plugin_store.installed",
                        lambda _: plugin_system[1].grants.read())
    return plugin_system


def _call(system, pipeline, name, params):
    invoker, auth, *_ = system
    if pipeline == "invoke":
        return invoker.invoke(name, params, PLUGIN)
    return auth.ceremonies.request_approval(PLUGIN, name, params)


@pytest.mark.parametrize("pipeline", ["invoke", "ceremony"])
@pytest.mark.parametrize("grant", [None, "observe"])
def test_unauthorized_backup_has_the_same_forbidden_answer_for_every_project_state(
        system, paths, pipeline, grant):
    _, _, _, _, doc = system
    if grant is not None:
        doc["plugins"]["dashboard"]["grant"]["shop"] = grant
        (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    params = {"project": "shop"}
    errors = []
    # Probe the same target name absent, disabled, enabled, and unreadable as a
    # manifest. Its existence and configuration must have no effect on denial.
    for backup in (None, "backup:\n  type: none\n",
                   "backup:\n  type: filesystem\n  service: web\n  dump_command: tar c /data\n",
                   "backup: ["):
        if backup is not None:
            paths.project_dir("shop").mkdir(parents=True, exist_ok=True)
            paths.project_manifest("shop").write_text(MANIFEST.format(backup=backup))
        with pytest.raises(ActionError) as caught:
            _call(system, pipeline, "project.backup", params)
        errors.append((caught.value.code, caught.value.message, caught.value.details))
    assert all(error == errors[0] for error in errors)
    assert errors[0][0] is ErrorCode.FORBIDDEN
    assert not list(paths.jobs_queue.glob("*.json"))
    if pipeline == "invoke":
        refusals = [record for record in read_audit(paths) if record["action"] == "project.backup"]
        assert refusals and all(record["code"] == "forbidden" for record in refusals)


@pytest.mark.parametrize("pipeline", ["invoke", "ceremony"])
def test_authorized_plugin_still_gets_the_backup_none_refusal(system, paths, pipeline):
    paths.project_manifest("myapp").write_text(MANIFEST.format(backup="backup:\n  type: none\n"))
    error = ActionError if pipeline == "invoke" else VerificationError
    with pytest.raises(error, match="myapp's manifest sets backup: none") as caught:
        _call(system, pipeline, "project.backup", {"project": "myapp"})
    if pipeline == "invoke":
        assert caught.value.code is ErrorCode.INVALID_PARAMS
    assert not list(paths.jobs_queue.glob("*.json"))


@pytest.mark.parametrize("pipeline,name", [
    ("invoke", "project.pause"), ("ceremony", "project.pause"),
    ("invoke", "project.resume"), ("ceremony", "project.resume"),
    ("invoke", "project.get"),
])
@pytest.mark.parametrize("project", ["shop", "boxmunge-shop"])
def test_project_grant_precedes_all_action_hooks_and_registry_reads(
        system, monkeypatch, pipeline, name, project):
    invoker, *_ = system
    action = invoker._registry.get(name)

    def forbidden(*args):
        pytest.fail("unauthorized project reached validation or a registry read")

    invoker._registry._actions[name] = replace(
        action, param_check=forbidden, state_check=forbidden, resolve=forbidden)
    monkeypatch.setattr("boxmunge.project_registry.is_registered", forbidden)
    with pytest.raises(ActionError) as caught:
        _call(system, pipeline, name, {"project": project})
    assert caught.value.code is ErrorCode.FORBIDDEN


def test_scope_check_precedes_action_hooks_for_project_limited_plugins(system):
    invoker, *_ = system
    action = invoker._registry.get("status.get")

    def forbidden(*args):
        pytest.fail("a scoped-out call reached action validation")

    invoker._registry._actions[action.name] = replace(
        action, param_check=forbidden, state_check=forbidden)
    with pytest.raises(ActionError) as caught:
        invoker.invoke(action.name, {}, PLUGIN)
    assert caught.value.code is ErrorCode.FORBIDDEN
    assert "all-project coverage" in caught.value.message


@pytest.mark.parametrize("hook", ["param_check", "state_check"])
@pytest.mark.parametrize("project_state", ["missing", "none"])
def test_worker_rechecks_live_grant_before_action_validation(
        system, paths, monkeypatch, hook, project_state):
    invoker, auth, _, session, doc = system
    action = invoker._registry.get("project.backup")
    job = invoker.invoke(action.name, {"project": "myapp"}, PLUGIN,
                         session_proof=make_proof(shared.KEY, session, "dashboard")).data
    # Keep the signed revision but remove this target from the live grant.
    doc["plugins"]["dashboard"]["grant"] = {"elsewhere": "operate"}
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    if project_state == "missing":
        shutil.rmtree(paths.project_dir("myapp"))
    else:
        paths.project_manifest("myapp").write_text(MANIFEST.format(backup="backup:\n  type: none\n"))

    def forbidden(*args):
        pytest.fail("a revoked plugin reached an action validation hook")

    invoker._registry._actions[action.name] = replace(action, **{hook: forbidden})

    def verify(p, record, plan, current_action):
        return verify_worker(p, record, plan, current_action, grants=auth.grants,
                             public_key=auth.key.public_key(), sessions=auth.sessions)

    monkeypatch.setattr("boxmunge.api.ui_keys.worker_verifier", verify)
    prepared = _Worker(paths, job, invoker._registry, StubHost())._prepare()
    assert prepared.error["code"] == "forbidden"
    assert "outside the plugin's grant" in prepared.error["message"]


def test_worker_checks_non_plugin_tier_before_action_hooks(system, paths):
    invoker, *_ = system
    action = invoker._registry.get("project.backup")
    # An operator job can become unauthorized when installed code raises its tier.
    job = invoker.invoke(action.name, {"project": "myapp"}, Principal.operator()).data

    def forbidden(*args):
        pytest.fail("an unauthorized operator reached action validation")

    invoker._registry._actions[action.name] = replace(
        action, tier=Tier.PLATFORM, param_check=forbidden, state_check=forbidden)
    prepared = _Worker(paths, job, invoker._registry, StubHost())._prepare()
    assert prepared.error["code"] == "forbidden"
