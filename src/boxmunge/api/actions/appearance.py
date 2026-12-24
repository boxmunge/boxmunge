# SPDX-License-Identifier: Apache-2.0
"""Box cosmetics are readable at observe tier; writes also need a UI session."""
from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api import appearance
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.risk import Risk
from boxmunge.api.schema import obj

VALUE = obj({'theme': {'type': 'string'}, 'mode': {'type': 'string'}})
ACTIONS = (
    Action(name='appearance.get', tier=Tier.OBSERVE, scope=SCOPE_BOX,
           summary='Read the box theme and light/dark preference.',
           params=obj({}), result=VALUE, handler=lambda p, ctx: appearance.read(ctx.paths)),
    Action(name='appearance.set', tier=Tier.OPERATE, scope=SCOPE_BOX,
           summary='Change box appearance using a UI-role plugin and login session.',
           params=VALUE, result=VALUE, handler=lambda p, ctx: appearance.write(ctx.paths, p),
           param_check=appearance.problem, resolve=appearance.plan, risk=Risk.LOW,
           kinds=frozenset({PrincipalKind.PLUGIN})),
)
