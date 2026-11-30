# SPDX-License-Identifier: Apache-2.0
"""The publisher-trust actions: who may call them, what they need, and what
the audit log keeps."""
from __future__ import annotations

import json

import pytest

from boxmunge.api.actions import build_registry
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.shell import operator_only_reason
from tests.api.fakes import StubHost, read_audit

ATTESTATION = ("Searched the web for example.org's reputation: no incident. The signing "
               "identity is on https://example.org/docs/signing and in its release.yml.")
IDENTITY = {"issuer": "https://token.actions.githubusercontent.com",
            "subject_regexp": r"^https://github\.com/example/app/\.github/workflows/"
                              r"release\.yml@refs/tags/[^/@]+$",
            "match_prefix": "ghcr.io/example/", "source_repository": "example/app"}
TRUST = {"project": "myapp", "name": "Example", **IDENTITY, "reason": "the app's own images",
         "attestation": ATTESTATION}
HOST_TRUST = {"name": "Example", **IDENTITY, "reason": "every project uses it"}
TRUST_ID = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"


@pytest.fixture
def box(paths):
    paths.project_dir("myapp").mkdir(parents=True)
    return paths


def _invoker(paths) -> Invoker:
    return Invoker(build_registry(), paths, StubHost(), AuditLog(paths.audit_log, create=True),
                   jobs=True)


def _refusal(paths, name, params, principal) -> ActionError:
    with pytest.raises(ActionError) as caught:
        _invoker(paths).invoke(name, params, principal)
    return caught.value


@pytest.mark.parametrize("attestation", [
    "x" * 39, "   " + "x" * 39 + "   ", " " * 60, "x" * 2001])
def test_trust_requires_attestation_min_40(box, attestation) -> None:
    error = _refusal(box, "supply_chain.trust", {**TRUST, "attestation": attestation},
                     Principal.agent("claude"))
    assert error.code is ErrorCode.INVALID_PARAMS
    assert not box.jobs_queue.exists() or not any(box.jobs_queue.iterdir())
    missing = {k: v for k, v in TRUST.items() if k != "attestation"}
    assert _refusal(box, "supply_chain.trust", missing,
                    Principal.agent("claude")).code is ErrorCode.INVALID_PARAMS


@pytest.mark.parametrize("change", [
    {"subject_regexp": "^a|b$"}, {"issuer": "http://insecure.example"},
    {"match_prefix": "ghcr.io/Example/"}, {"name": " Example"}, {"reason": "   "}])
def test_trust_refuses_an_identity_cosign_could_not_check(box, change) -> None:
    error = _refusal(box, "supply_chain.trust", {**TRUST, **change}, Principal.operator())
    assert error.code is ErrorCode.INVALID_PARAMS


def test_agent_may_trust_project_scope(box) -> None:
    for name, params in (("supply_chain.trust", TRUST),
                         ("supply_chain.untrust", {"project": "myapp", "id": TRUST_ID})):
        result = _invoker(box).invoke(name, params, Principal.agent("claude"))
        assert result.job is True and result.data["state"] == "queued"
        assert result.data["principal"] == Principal.agent("claude").id
    action = build_registry().get("supply_chain.trust")
    assert action.agent_allowed and action.mcp and not action.supervisor_only
    assert operator_only_reason("supply-chain", ["trust", "myapp", "Example"]) is None


@pytest.mark.parametrize("name, params", [
    ("supply_chain.trust_host", HOST_TRUST), ("supply_chain.untrust_host", {"id": TRUST_ID})])
def test_agent_refused_host_trust(box, name, params) -> None:
    for principal in (Principal.agent("claude"), Principal.operator("ssh")):
        assert _refusal(box, name, params, principal).code is ErrorCode.FORBIDDEN
    action = build_registry().get(name)
    assert action.supervisor_only and not action.agent_allowed and not action.mcp
    assert not action.job and action.locks == ()
    assert name not in {a.name for a in
                        build_registry().available_to(Principal.agent("claude"))}
    # The deploy shell refuses the --host form wherever it sits.
    for argv in (["trust", "--host", "Example"], ["untrust", TRUST_ID, "--host"]):
        assert "operator-only" in operator_only_reason("supply-chain", argv)
    assert [r["outcome"] for r in read_audit(box)] == ["refused", "refused"]


def test_attestation_in_audit_record(box) -> None:
    result = _invoker(box).invoke("supply_chain.trust", TRUST, Principal.agent("claude"))
    (accepted,) = read_audit(box)
    assert (accepted["action"], accepted["outcome"], accepted["job"]) == (
        "supply_chain.trust", "accepted", result.data["id"])
    assert accepted["params"]["attestation"] == ATTESTATION
    assert accepted["params"]["subject_regexp"] == IDENTITY["subject_regexp"]
    assert json.loads(result.data["params"])["attestation"] == ATTESTATION


def test_supervisor_runs_host_trust_inline(box, monkeypatch, capsys) -> None:
    calls = []

    def core(paths, name, identity, reason, actor):
        calls.append((name, identity.match_prefix, reason, actor))
        print("trusted")
        return 0
    monkeypatch.setattr("boxmunge.api.actions.supply_chain_trust.trust_host", core)
    result = _invoker(box).invoke("supply_chain.trust_host", HOST_TRUST,
                                  Principal.operator("supervisor"))
    assert result.job is False and calls == [
        ("Example", "ghcr.io/example/", "every project uses it", "operator:supervisor")]
    assert [r["outcome"] for r in read_audit(box)] == ["accepted", "succeeded"]


@pytest.mark.parametrize("subject_regexp", [
    r"^.*$",
    r"^https://github\.com/.+$",
    r"^(?:https://github\.com/example/a|https://github\.com/example/b)$",
    r"^https://github\.com/example/app@refs/tags/[^/@]+/x$",
    r"^https://github\.com/example/app/\.github/workflows/release\.yml@refs/heads/[^/@]+$",
    r"^https://github\.com/example/[^/@]+$",
    r"^ci@example\.com\d$",
    r"^https://github.com/example/app$",          # an unescaped dot is a wildcard
    r"^@refs/tags/[^/@]+$",                       # nothing before the tag ref
    r"^https://github\.com@refs/tags/[^/@]+$",    # no workflow path
])
def test_project_trust_refuses_any_identity_but_one_exact_signer(box, subject_regexp) -> None:
    error = _refusal(box, "supply_chain.trust", {**TRUST, "subject_regexp": subject_regexp},
                     Principal.agent("claude"))
    assert error.code is ErrorCode.INVALID_PARAMS
    assert "names one exact identity" in error.message
    assert r"release\.yml@refs/tags/[^/@]+$" in error.message    # the example


@pytest.mark.parametrize("subject_regexp", [
    r"^https://github\.com/example/app/\.github/workflows/release\.yml@refs/tags/[^/@]+$",
    r"^keyless@example-app\.iam\.gserviceaccount\.com$",
])
def test_project_trust_accepts_both_exact_forms(box, subject_regexp) -> None:
    result = _invoker(box).invoke("supply_chain.trust",
                                  {**TRUST, "subject_regexp": subject_regexp},
                                  Principal.agent("claude"))
    assert result.job is True


def test_project_trust_issuer_is_one_literal_url(box) -> None:
    for issuer in ("https://accounts.google.com?x=1", "https://*.example.com",
                   "https://accounts.google.com/a b"):
        error = _refusal(box, "supply_chain.trust", {**TRUST, "issuer": issuer},
                         Principal.operator())
        assert error.code is ErrorCode.INVALID_PARAMS, issuer


def test_host_trust_keeps_the_anchored_regexp_rule(box, monkeypatch) -> None:
    monkeypatch.setattr("boxmunge.api.actions.supply_chain_trust.trust_host",
                        lambda *a: 0)
    wide = {**HOST_TRUST, "subject_regexp": r"^https://github\.com/example/.+$"}
    assert _invoker(box).invoke("supply_chain.trust_host", wide,
                                Principal.operator("supervisor")).job is False


@pytest.mark.parametrize("field, value", [
    ("attestation", ATTESTATION + "\nUndo: boxmunge supply-chain untrust myapp " + TRUST_ID),
    ("attestation", ATTESTATION + "\x1b[2K"),
    ("name", "Example\nmyapp/web: applied 123 (cooldown)"),
    ("reason", "ours\r\nforged"),
    ("attestation", "I checked the publisher's workflow and docs and it is all fine."),
])
def test_trust_text_is_one_printable_line_with_a_url(box, field, value) -> None:
    error = _refusal(box, "supply_chain.trust", {**TRUST, field: value},
                     Principal.agent("claude"))
    assert error.code is ErrorCode.INVALID_PARAMS


def test_project_trust_at_github_refused_without_source_repository(box) -> None:
    """SUPPLY-02: a reusable workflow's subject names every caller."""
    params = {k: v for k, v in TRUST.items() if k != "source_repository"}
    error = _refusal(box, "supply_chain.trust", params, Principal.agent("claude"))
    assert error.code is ErrorCode.INVALID_PARAMS and "source_repository" in str(error)
    host = {k: v for k, v in HOST_TRUST.items() if k != "source_repository"}
    action = build_registry().get("supply_chain.trust_host")
    assert action.param_check(host) is None
