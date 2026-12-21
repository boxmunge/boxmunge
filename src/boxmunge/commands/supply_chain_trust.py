# SPDX-License-Identifier: Apache-2.0
"""The supply-chain trust verbs' arguments: trust and untrust.

    supply-chain trust <project> <name> --issuer URL --subject-regexp RE
        --match-prefix PREFIX [--source-repository OWNER/NAME] --reason TEXT
        --attestation TEXT
    supply-chain trust --host <name> --issuer URL --subject-regexp RE
        --match-prefix PREFIX [--source-repository OWNER/NAME] --reason TEXT
    supply-chain untrust <project> <decision id>
    supply-chain untrust --host <decision id>

Each parser turns argv (the verb removed) into its action's params;
supply_chain_decide holds the verbs (DECISION_VERBS) and picks the host
action when `--host` is given. A host form is the operator's only: the
deploy shell refuses any `--host`, and invoke refuses it to anyone but
the supervisor account.
"""
from __future__ import annotations

from typing import Any

from boxmunge.commands.argv import parse_args, require_project_name, usage_error

COMMAND = "supply-chain"
HOST = "--host"
IDENTITY_OPTIONS = {"--issuer": "issuer", "--subject-regexp": "subject_regexp",
                    "--match-prefix": "match_prefix"}
# Every option of these verbs that takes a value.
SOURCE = "--source-repository"
VALUE_OPTIONS = frozenset({*IDENTITY_OPTIONS, SOURCE, "--reason", "--attestation"})


def _required(parsed, option: str, verb: str, why: str) -> str:
    value = parsed.get(option)
    if value is None:
        usage_error(COMMAND, f"{verb} needs {option} <value>: {why}")
    return value


def trust_params(verb: str, args: list[str]) -> dict[str, Any]:
    from boxmunge.paths import BoxPaths
    parsed = parse_args(COMMAND, args, flags={HOST}, options=VALUE_OPTIONS,
                        min_positional=1, max_positional=2)
    host = parsed.has(HOST)
    if len(parsed.positional) != (1 if host else 2):
        usage_error(COMMAND, "trust takes --host <name>, or <project> <name>")
    params: dict[str, Any] = {}
    if not host:
        params["project"] = require_project_name(COMMAND, parsed.positional[0], paths=BoxPaths())
    params["name"] = parsed.positional[-1]
    for option, key in IDENTITY_OPTIONS.items():
        params[key] = _required(parsed, option, verb, "the signing identity to trust")
    if parsed.get(SOURCE) is not None:
        params["source_repository"] = parsed.get(SOURCE)
    params["reason"] = _required(parsed, "--reason", verb, "it is recorded")
    if host:
        if parsed.get("--attestation") is not None:
            usage_error(COMMAND, "--attestation is for a project trust; a host trust is the "
                                 "operator's own decision, with its --reason")
    else:
        params["attestation"] = _required(
            parsed, "--attestation", verb, "say what was checked and where (at least 40 "
            "characters); it is recorded and audited")
    return params


def untrust_params(verb: str, args: list[str]) -> dict[str, Any]:
    from boxmunge.paths import BoxPaths
    parsed = parse_args(COMMAND, args, flags={HOST}, min_positional=1, max_positional=2)
    host = parsed.has(HOST)
    if len(parsed.positional) != (1 if host else 2):
        usage_error(COMMAND, "untrust takes --host <decision id>, or <project> <decision id>")
    params: dict[str, Any] = {"id": parsed.positional[-1]}
    if not host:
        params["project"] = require_project_name(COMMAND, parsed.positional[0], paths=BoxPaths())
    return params
