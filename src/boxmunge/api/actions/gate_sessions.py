# SPDX-License-Identifier: Apache-2.0
"""Ending a gate session needs a pinned, high-risk plugin job."""
import hashlib

from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api.admission import canonical
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.schema import obj


def plan(params, paths):
    return {"version": 1, "state": hashlib.sha256(canonical(params).encode()).hexdigest(),
            "targets": {"session_id": params["id"]}}


def end(params, ctx):
    from boxmunge.api.app_worker import WorkerClient
    return WorkerClient().run(ctx.job_id)


ACTIONS = (Action(name="sessions.end", tier=Tier.OPERATE, scope=SCOPE_BOX,
    summary="End one gate session after a fresh passkey approval (root security flag required).",
    params=obj({"id": {"type": "string", "pattern": "[0-9a-f]{64}"}}), result=obj({}),
    handler=end, job=True, resolve=plan, kinds=frozenset({PrincipalKind.PLUGIN})),)
