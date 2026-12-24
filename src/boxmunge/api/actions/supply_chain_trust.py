# SPDX-License-Identifier: Apache-2.0
"""Publisher trust: supply_chain.trust and untrust for one project, and
trust_host and untrust_host for the whole box (supply_chain.trust).

supply_chain.trust is govern, and an agent (the MCP principal; over the
deploy shell an agent holding the deploy key is the operator) may make it
(spec decision 7):
a trusted publisher's signed digests skip the cooldown, so it widens
what reaches the box unattended, and it needs a written `attestation`
(40-2000 characters) of what was checked and where, the identity, and a
verification of the project's images that passes. The attestation is a
parameter like any other, so invoke's `accepted` audit record carries it;
it is not secret. A job under the project lock.

supply_chain.untrust is operate: taking a trust back only narrows what
skips the cooldown.

supply_chain.trust_host and untrust_host reach every project, so they are
govern, closed to agents, and supervisor_only: never queued, refused to
the deploy shell (which refuses any `--host` form itself) and to the API,
run inline as the supervisor account. They have no project and take no
project lock around the call: the core takes the host's decision lock,
then each target's lock to update its ledger.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any

from boxmunge.access.presets import SCOPE_BOX, SCOPE_PROJECT
from boxmunge.api.actions._operate import PROJECT, non_blank, operate_job, run_core
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.schema import obj
from boxmunge.supply_chain.decisions import (
    ATTESTATION_MAX, ATTESTATION_MIN, NAME_MAX, REASON_MAX, attestation_problem, text_problem,
)
from boxmunge.supply_chain.exact_identity import EXAMPLE, exact_identity_problem
from boxmunge.supply_chain.trust import trust_host, trust_project_locked, untrust_host, untrust_locked
from boxmunge.supply_chain.verify import SUBJECT_REGEXP_MAX, Identity

NO_RESULT = obj({})
DECISION_ID: dict[str, Any] = {
    "type": "string", "pattern": "^[0-9A-HJKMNP-TV-Z]{26}$",
    "description": "The trust's decision id, as trust printed it and the nightly notice and "
                   "the supply-chain view name it.",
}
IDENTITY: dict[str, dict[str, Any]] = {
    "name": {"type": "string", "minLength": 1, "maxLength": NAME_MAX,
             "description": "The publisher's name, as the views and notices show it."},
    "issuer": {"type": "string", "minLength": 9, "maxLength": 500,
               "description": "The OIDC issuer of the signing certificates, exactly "
                              "(https://token.actions.githubusercontent.com, say)."},
    "subject_regexp": {"type": "string", "minLength": 3, "maxLength": SUBJECT_REGEXP_MAX,
                       "description": "The certificate subject, anchored ^...$. A project "
                                      "trust names one exact identity: the literal "
                                      "identity escaped, or a workflow identity up to "
                                      "@refs/tags/ then [^/@]+ (" + EXAMPLE + ")."},
    "match_prefix": {"type": "string", "minLength": 3, "maxLength": 255,
                     "description": "The images it may vouch for: a canonical repository "
                                    "prefix ending in / (ghcr.io/example/), or one full "
                                    "canonical repository."},
    "source_repository": {"type": "string", "minLength": 3, "maxLength": 140,
                          "description": "For the GitHub Actions issuer: the GitHub "
                                         "repository (owner/name) whose workflow signs. "
                                         "Required for a project trust at that issuer; cosign "
                                         "checks it against the certificate, so a reusable "
                                         "workflow that other repositories call does not "
                                         "verify for them."},
}
REASON: dict[str, Any] = {
    "type": "string", "minLength": 1, "maxLength": REASON_MAX,
    "description": "Why the publisher is trusted; recorded.",
}
ATTESTATION: dict[str, Any] = {
    "type": "string", "minLength": ATTESTATION_MIN, "maxLength": ATTESTATION_MAX,
    "description": "What was checked and where before trusting: the publisher's reputation "
                   "(a web search with no significant negative signal), and the signing "
                   "identity confirmed on the publisher's own documentation or release "
                   "workflow, with at least one https:// URL. One line. Recorded, audited "
                   "and told to the operator.",
}


def _identity(params: dict[str, Any]) -> Identity:
    return Identity(params["issuer"], params["subject_regexp"], params["match_prefix"],
                    params.get("source_repository"))


def _identity_check(params: dict[str, Any]) -> str | None:
    try:
        _identity(params)
    except ValueError as e:
        return str(e)
    if params["name"] != params["name"].strip():
        return "name has leading or trailing space"
    return (text_problem("the name", params["name"])
            or text_problem("the reason", params["reason"])
            or non_blank("name", "reason")(params))


def _trust_check(params: dict[str, Any]) -> str | None:
    """A project trust: one exact identity (exact_identity), and an
    attestation of what was checked and where."""
    return (_identity_check(params) or exact_identity_problem(_identity(params))
            or attestation_problem(params["attestation"]))


def _trust(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: trust_project_locked(
        ctx.paths, params["project"], params["name"], _identity(params), params["reason"],
        params["attestation"], ctx.principal.id))
    return {}


def _untrust(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: untrust_locked(
        ctx.paths, params["project"], params["id"], ctx.principal.id))
    return {}


def _trust_host(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: trust_host(
        ctx.paths, params["name"], _identity(params), params["reason"], ctx.principal.id))
    return {}


def _untrust_host(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: untrust_host(ctx.paths, params["id"], ctx.principal.id))
    return {}


TRUST = Action(
    name="supply_chain.trust", tier=Tier.GOVERN, scope=SCOPE_PROJECT,
    summary="Trust a publisher's signing identity for one project, after verifying its images "
            "and with a written attestation: its signed digests skip the cooldown "
            "(supply-chain trust).",
    params=obj({"project": PROJECT, **IDENTITY, "reason": REASON,
                "attestation": ATTESTATION}, optional=("source_repository",)),
    result=NO_RESULT, handler=_trust, locks=("project",), job=True, cli="supply-chain",
    mcp=True, agent_allowed=True, param_check=_trust_check,
)

ACTIONS = (
    TRUST,
    replace(operate_job(
        "supply_chain.untrust",
        "Take back a project's publisher trust: its signed digests wait out the cooldown "
        "again (supply-chain untrust).",
        params={"id": DECISION_ID}, result=NO_RESULT, handler=_untrust, cli="supply-chain",
        param_check=lambda params: None if "id" in params else "id is required",
    ), mcp=True),
    Action(
        name="supply_chain.trust_host", tier=Tier.GOVERN, scope=SCOPE_BOX,
        summary="Trust a publisher's signing identity for every project and Caddy, after "
                "verifying the box's images it covers (supply-chain trust --host, "
                "operator-only).",
        params=obj({**IDENTITY, "reason": REASON}, optional=("source_repository",)),
        result=NO_RESULT, handler=_trust_host,
        cli="supply-chain", supervisor_only=True, param_check=_identity_check,
    ),
    Action(
        name="supply_chain.untrust_host", tier=Tier.GOVERN, scope=SCOPE_BOX,
        summary="Take back a host-wide publisher trust (supply-chain untrust --host, "
                "operator-only).",
        params=obj({"id": DECISION_ID}), result=NO_RESULT, handler=_untrust_host,
        cli="supply-chain", supervisor_only=True,
    ),
)
