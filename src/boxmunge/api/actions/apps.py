# SPDX-License-Identifier: Apache-2.0
"""Named app data and actions. HTTP destinations always come from the manifest."""
from boxmunge.access.presets import SCOPE_PROJECT
from boxmunge.admin_manifest import contract
from boxmunge.api import live_state
from boxmunge.api.actions._common import PROJECT_PARAM
from boxmunge.api.live_state import app_cache
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import Risk
from boxmunge.api.schema import STRING, arr, enum, obj
from boxmunge.api.timefmt import TIMESTAMP
from boxmunge.app_bridge import endpoint, resolve

NAME = {"type": "string", "pattern": "[a-z][a-z0-9_]{0,62}"}
CURSOR = {"type": "string", "maxLength": 512}
PARAMS = obj({"project": PROJECT_PARAM, "name": NAME, "cursor": CURSOR, "arguments": {**STRING, "maxLength": 16384}}, optional=("cursor", "arguments"))
RESULT = obj({"json": STRING})
# fetched_at and stale appear only on a serving apid, which caches app data
# (live_state.app_cache): stale is null when fresh, else why it is old.
DATA_RESULT = obj({"json": STRING, "next_cursor": CURSOR, "fetched_at": TIMESTAMP,
                   "stale": {"type": ["string", "null"], "maxLength": 512}},
                  optional=("next_cursor", "fetched_at", "stale"))


def _relay(ctx):
    if ctx.app_relay is None:
        raise ActionError(ErrorCode.UNAVAILABLE, "This server has no app bridge. Use the installed API, or the explicit fixture controls demo.")
    return ctx.app_relay


def _cached(ctx):
    return live_state.get(ctx.paths) is not None


def _catalog(params, ctx):
    relay = _relay(ctx)
    if _cached(ctx):
        return app_cache.for_relay(relay).catalog(relay, params["project"], ctx.paths)
    return relay.catalog(params["project"])


def _data(params, ctx):
    relay = _relay(ctx)
    if _cached(ctx):
        return app_cache.for_relay(relay).data(relay, params, ctx.principal, ctx.paths)
    return relay.data(params, ctx.principal)


def _action(params, ctx):
    if ctx.job_id is None:
        raise ActionError(ErrorCode.UNAVAILABLE, "App actions run as approved plugin jobs. Use the dashboard action button.")
    if ctx.app_relay is not None:
        return ctx.app_relay.action(params, ctx.principal, ctx.plan, ctx.job_id)
    from boxmunge.api.app_worker import WorkerClient
    return WorkerClient().relay(ctx.job_id, project=params["project"], endpoint=params["name"])


def _risk(params, paths):
    _, declaration = endpoint(paths, params, "actions")
    return Risk(declaration["risk"])


def _plan(params, paths):
    return resolve(params, paths)


def declared_risk(manifest, name):
    return contract(manifest)["actions"][name]["risk"]


ACTIONS = (
    Action(name="app.catalog", tier=Tier.OBSERVE, scope=SCOPE_PROJECT,
        summary="The data and actions this project chooses to expose.",
        params=obj({"project": PROJECT_PARAM}), result=obj({"project": STRING, "data": arr(obj({"name": STRING, "params_schema": STRING}, optional=("params_schema",))),
            "actions": arr(obj({"name": STRING, "description": STRING, "risk": enum("low", "high"), "params_schema": STRING})),
            "events": obj({"max_event_bytes": {"type": "integer", "minimum": 1, "maximum": 16384},
                           "max_rate": {"type": "integer", "minimum": 1, "maximum": 50}})}, optional=("events",)),
        handler=_catalog),
    Action(name="app.data", tier=Tier.OBSERVE, scope=SCOPE_PROJECT,
        summary="Read one named app data endpoint through apid.",
        params=PARAMS, result=DATA_RESULT, handler=_data),
    Action(name="app.action", tier=Tier.OPERATE, scope=SCOPE_PROJECT,
        summary="Run one declared app action under the project's lock.",
        params=obj({"project": PROJECT_PARAM, "name": NAME, "arguments": {**STRING, "maxLength": 16384}}),
        result=RESULT, handler=_action, locks=("project",), job=True, risk=_risk, resolve=_plan,
        kinds=frozenset({PrincipalKind.PLUGIN})),
)
