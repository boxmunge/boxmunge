# SPDX-License-Identifier: Apache-2.0
"""Inline, high-risk status screen changes for UI-role plugins."""
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.risk import Risk
from boxmunge.api.schema import obj
from boxmunge.api.wall_operations import execute
from boxmunge.api.wall_sessions import IDENTIFIER

DAYS = {'type': 'integer', 'enum': [7, 30, 90]}
ID = {'type': 'string', 'pattern': '[0-9a-f]{64}'}
CREATE = obj({'layout': {'type': 'string', 'pattern': IDENTIFIER},
              'label': {'type': 'string', 'minLength': 1, 'maxLength': 40},
              'project': {'type': 'string', 'pattern': '[a-z0-9][a-z0-9-]{0,62}'}, 'days': DAYS},
             optional=('project', 'days'))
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
    ))
