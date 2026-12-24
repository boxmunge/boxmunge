# SPDX-License-Identifier: Apache-2.0
"""What a project key is told about names on boxmunge-proxy.

The check compares every project on the box. The box's owner is told which
project and service holds a name; a project key is told that another project
does. What is refused is the same for both.
"""
from __future__ import annotations

import os

import pytest

from boxmunge import proxy_names, release_pin, shell_scope
from boxmunge.access import caller
from boxmunge.compose_validate import ComposeSecurityError
from boxmunge.intake import check_release_compose
from tests.access_helpers import (
    AGENT, AGENT_KEY, OWNER, OWNER_KEY, make_document, open_with_key, put_access,
)
from tests.api.test_job_worker import box as box_fixture
from tests.api.test_job_worker_identity import _identity_job, _run_as, _view
from tests.test_proxy_names import _deployed, _manifest, _tree

box = box_fixture
ANOTHER = "another project on this box"

# (staging, my project, my services, the other project, its services, refused)
CASES = {
    "claims its alias": (False, "x", ("shop-widget",), "shop", ("widget",), True),
    "claims its alias in staging": (True, "x", ("shop-widget",), "shop", ("widget",), True),
    "the same alias": (False, "my", ("app-widget",), "my-app", ("widget",), True),
    "its staging names": (False, "x", ("shop-staging-widget",), "shop", ("gadget",), True),
    "its staging names in staging": (True, "x", ("shop-staging-widget",), "shop", ("gadget",), True),
    "it holds my alias": (False, "x", ("web",), "shop", ("x-web",), False),
    "it holds my staging alias": (True, "x", ("web",), "shop", ("x-staging-web",), False),
    "the same service name": (False, "x", ("web",), "shop", ("web", "widget"), False),
    "the same service name in staging": (True, "x", ("web",), "shop", ("web", "widget"), False),
}
cases = pytest.mark.parametrize("case", CASES.values(), ids=CASES)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(proxy_names, "_REPORTED", set())
    monkeypatch.delenv(release_pin.SESSION_VAR, raising=False)


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv(release_pin.SESSION_VAR, "1")


def _check(paths, case) -> proxy_names.NameCheck:
    staging, mine, services, other, others, _ = case
    _deployed(paths, other, _manifest(other, *others))
    return proxy_names.box_name_check(paths, mine, _manifest(mine, *services), staging=staging)


def _without_own_names(text: str, case) -> str:
    """*text* less what the key's own release says: its services and aliases."""
    staging, mine, services, *_ = case
    prefix = f"{mine}-staging" if staging else mine
    for service in services:
        text = text.replace(f"{prefix}-{service}", "").replace(service, "")
    return text


@cases
def test_a_project_key_is_not_told_whose_name_it_is(paths, key, case):
    check = _check(paths, case)
    assert bool(check.refused) is case[5] and (check.refused or check.warnings), check
    for text in [*check.refused, *check.warnings]:
        assert ANOTHER in text
        rest = _without_own_names(text, case)
        assert case[3] not in rest, text
        assert not any(service in rest for service in case[4]), text


@cases
def test_the_owner_is_told_whose_name_it_is(paths, case):
    check = _check(paths, case)
    assert bool(check.refused) is case[5]
    texts = [*check.refused, *check.warnings]
    assert texts and all(case[3] in text and ANOTHER not in text for text in texts), check


def test_the_name_a_project_key_must_free_is_its_own_service(paths, key):
    refused = _check(paths, CASES["claims its alias"]).refused
    assert len(refused) == 1
    assert "routed service shop-widget" in refused[0] and "Rename the service" in refused[0]


def test_a_project_key_keeps_the_advice_on_calling_siblings(paths, key):
    warnings = _check(paths, CASES["the same service name in staging"]).warnings
    assert len(warnings) == 1 and "<service>.x-staging_default" in warnings[0]


def test_a_project_key_is_not_told_how_many_projects_share_a_name(paths, key):
    _deployed(paths, "blog", _manifest("blog", "web"))
    assert len(_check(paths, CASES["the same service name"]).warnings) == 1


def test_a_project_key_is_told_in_full_about_its_own_project(paths, key):
    check = proxy_names.box_name_check(paths, "shop", _manifest("shop", "web", "staging-web"),
                                       staging=False)
    assert "shop-staging- are the aliases of shop's staging copy" in check.refused[0]


def _broken(paths, name: str) -> None:
    paths.logs.mkdir(parents=True, exist_ok=True)
    paths.project_dir(name).mkdir(parents=True)
    paths.project_manifest(name).write_text("services: [secretword\n")


def test_an_unreadable_manifest_is_named_only_in_the_log(paths, key, capfd):
    _broken(paths, "broken")
    proxy_names.box_name_check(paths, "x", _manifest("x", "web"), staging=False)
    said = capfd.readouterr()
    assert said.err.count("its manifest cannot be read") == 1 and ANOTHER in said.err
    assert "broken" not in said.out + said.err and "secretword" not in said.out + said.err
    logged = [line for line in paths.log_file.read_text().splitlines() if "proxy-names" in line]
    assert len(logged) == 1 and "broken/manifest.yml" in logged[0]
    assert '"project": null' in logged[0]   # `log` shows a project key its own project's lines


def test_its_own_unreadable_manifest_is_named(paths, key, capfd):
    _broken(paths, "x")
    proxy_names.box_name_check(paths, "x", _manifest("x", "web"), staging=True)
    assert "x/manifest.yml" in capfd.readouterr().err


# Who is asking, by each route a release is checked on.

@pytest.fixture
def session(paths, monkeypatch, tmp_path):
    """open(n): sign in over SSH with key *n* (1 the owner's, 2 a project key)."""
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    document = make_document()
    document["projects"]["x"] = document["projects"].pop("shop")
    put_access(paths, document)
    before = dict(os.environ)
    yield lambda n: open_with_key(monkeypatch, tmp_path, n)
    os.environ.clear()   # the shell marks its own environment
    os.environ.update(before)


def _refusal(paths) -> str:
    """The refusal intake gives the release that takes shop's alias."""
    _deployed(paths, "shop", _manifest("shop", "widget"))
    manifest = _manifest("x", "shop-widget")
    with pytest.raises(ComposeSecurityError) as refused:
        check_release_compose(_tree(paths, "x", manifest), "x", paths, manifest)
    return str(refused.value)


@pytest.mark.parametrize("n,told", [(1, "project shop"), (2, ANOTHER)], ids=["owner", "project key"])
def test_the_command_a_shell_runs(paths, session, n, told):
    session(n)
    assert shell_scope.open_session(paths, "validate", ["x"]) is not None
    assert told in _refusal(paths)


@pytest.mark.parametrize("n,told", [(1, "project shop"), (2, ANOTHER)], ids=["owner", "project key"])
def test_an_mcp_call(paths, session, n, told):
    session(n)
    with caller.acting_as(caller.mcp_session(paths, "a-client")):
        assert told in _refusal(paths)


def test_a_release_command_that_has_taken_its_pin_from_the_environment(paths, monkeypatch, key):
    pin = release_pin.ReleasePin("stage", "x", "bundle", "x-1", "state", "pr_key", bundle_sha256="0")
    monkeypatch.setenv(release_pin.ENV_VAR, pin.to_json())
    with release_pin.from_environment("stage", "x"):
        assert release_pin.SESSION_VAR not in os.environ
        assert ANOTHER in _refusal(paths)
    assert "project shop" in _refusal(paths)


def test_root_is_told_in_full(paths):
    assert "project shop" in _refusal(paths)


@pytest.mark.parametrize("principal,credential,told", [
    (OWNER, OWNER_KEY, "project shop"), (AGENT, AGENT_KEY, ANOTHER)], ids=["owner", "project key"])
def test_a_queued_job(box, principal, credential, told):
    """The worker has no session of its own: its job names who asked."""
    said = []

    def handler(params, ctx):
        said.append(_refusal(box))
        return {"n": 1}

    _identity_job(box, principal, credential)
    assert _run_as(box, handler, _view())["state"] == "succeeded"
    assert len(said) == 1 and told in said[0]
    assert not caller.for_project_key()
