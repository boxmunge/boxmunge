# SPDX-License-Identifier: Apache-2.0
"""UI-role status screen operations: a session-proof listing and passkey-approved changes."""
from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.risk import Risk
from boxmunge.api.schema import obj
from boxmunge.api.wall_operations import execute, listing
from boxmunge.api.wall_sessions import DAYS as DAY_CHOICES, IDENTIFIER

DAYS = {'type': 'integer', 'enum': list(DAY_CHOICES)}
ID = {'type': 'string', 'pattern': '[0-9a-f]{64}'}
# An IPv4 or IPv6 range; wall_networks checks each one strictly and caps the list.
ALLOW = {'type': 'array', 'items': {'type': 'string', 'minLength': 2, 'maxLength': 43}}
CREATE = obj({'layout': {'type': 'string', 'pattern': IDENTIFIER},
              'label': {'type': 'string', 'minLength': 1, 'maxLength': 40},
              'project': {'type': 'string', 'pattern': '[a-z0-9][a-z0-9-]{0,62}'}, 'days': DAYS, 'allow': ALLOW},
             optional=('project', 'days', 'allow'))
TIME = {'type': 'integer', 'minimum': 0}
SCREEN = obj({'id': ID, 'label': {'type': 'string'}, 'layout': {'type': 'string'},
              'project': {'type': ['string', 'null']}, 'created': TIME, 'expires': TIME, 'last_seen': TIME,
              'allow': {'type': 'array', 'items': {'type': 'string'}}, 'displays': TIME})
LISTING = obj({'walls': {'type': 'array', 'items': SCREEN},
               'support': {'type': 'string', 'enum': ['on', 'denied', 'unset']}})
PAIRING = obj({'id': ID, 'url': {'type': 'string'}})
ACTIONS = tuple(Action(name=name, tier=Tier.OPERATE, scope=SCOPE_BOX, risk=Risk.HIGH, job=False,
    summary=summary, params=params, result=result,
    handler=lambda p, ctx, name=name: execute(name, p, ctx), kinds=frozenset({PrincipalKind.PLUGIN}))
    for name, summary, params, result in (
        ('walls.create', 'Create a status screen after a fresh passkey approval.', CREATE, PAIRING),
        ('walls.extend', 'Extend a status screen after a fresh passkey approval.',
         obj({'id': ID, 'days': DAYS}, optional=('days',)), obj({})),
        ('walls.allow', "Set or clear a status screen's network limit after a fresh passkey approval.",
         obj({'id': ID, 'allow': ALLOW}), obj({})),
        ('walls.link', 'Issue a new one-time pairing link for a status screen after a fresh passkey approval.',
         obj({'id': ID}), PAIRING),
        ('walls.end', 'End one or all status screens on this dashboard after a fresh passkey approval.',
         obj({'id': {'type': 'string', 'pattern': '(?:[0-9a-f]{64}|all)'}}), obj({})),
    )) + (Action(name='walls.list', tier=Tier.OBSERVE, scope=SCOPE_BOX, risk=Risk.LOW, job=False,
                 summary="List this dashboard's own live status screens using the login session.",
                 params=obj({}), result=LISTING, handler=lambda p, ctx: listing(ctx),
                 kinds=frozenset({PrincipalKind.PLUGIN})),)
