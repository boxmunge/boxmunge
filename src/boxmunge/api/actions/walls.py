# SPDX-License-Identifier: Apache-2.0
"""UI-role status screen operations: a session-proof listing and passkey-approved changes."""
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.risk import Risk
from boxmunge.api.schema import obj
from boxmunge.api.wall_operations import execute, listing
from boxmunge.api.wall_sessions import IDENTIFIER

DAYS = {'type': 'integer', 'enum': [7, 30, 90]}
ID = {'type': 'string', 'pattern': '[0-9a-f]{64}'}
CREATE = obj({'layout': {'type': 'string', 'pattern': IDENTIFIER},
              'label': {'type': 'string', 'minLength': 1, 'maxLength': 40},
              'project': {'type': 'string', 'pattern': '[a-z0-9][a-z0-9-]{0,62}'}, 'days': DAYS},
             optional=('project', 'days'))
TIME = {'type': 'integer', 'minimum': 0}
SCREEN = obj({'id': ID, 'label': {'type': 'string'}, 'layout': {'type': 'string'},
              'project': {'type': ['string', 'null']}, 'created': TIME, 'expires': TIME, 'last_seen': TIME})
LISTING = obj({'walls': {'type': 'array', 'items': SCREEN},
               'support': {'type': 'string', 'enum': ['on', 'denied', 'unset']}})
ACTIONS = tuple(Action(name=name, tier=Tier.OPERATE, risk=Risk.HIGH, job=False,
    summary=summary, params=params, result=result,
    handler=lambda p, ctx, name=name: execute(name, p, ctx), kinds=frozenset({PrincipalKind.PLUGIN}))
    for name, summary, params, result in (
        ('walls.create', 'Create a status screen after a fresh passkey approval.', CREATE,
         obj({'id': ID, 'url': {'type': 'string'}})),
        ('walls.extend', 'Extend a status screen after a fresh passkey approval.',
         obj({'id': ID, 'days': DAYS}, optional=('days',)), obj({})),
        ('walls.end', 'End one or all status screens on this dashboard after a fresh passkey approval.',
         obj({'id': {'type': 'string', 'pattern': '(?:[0-9a-f]{64}|all)'}}), obj({})),
    )) + (Action(name='walls.list', tier=Tier.OBSERVE, risk=Risk.LOW, job=False,
                 summary="List this dashboard's own live status screens using the login session.",
                 params=obj({}), result=LISTING, handler=lambda p, ctx: listing(ctx),
                 kinds=frozenset({PrincipalKind.PLUGIN})),)
