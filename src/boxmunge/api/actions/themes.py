# SPDX-License-Identifier: Apache-2.0
"""Observe-only cosmetic catalog and indexed theme asset reads."""
from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api import themes
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.schema import obj

TEXT = {'type': 'string'}
RECORD = obj({'id': TEXT, 'name': TEXT, 'version': TEXT, 'licence': TEXT,
              'builtin': {'type': 'boolean'}, 'error': TEXT}, optional=('error',))
ACTIONS = (
    Action(name='themes.list', tier=Tier.OBSERVE, scope=SCOPE_BOX,
           summary='List built-in and installed themes, including errors.',
           params=obj({}), result=obj({'themes': {'type': 'array', 'items': RECORD}}),
           handler=lambda p, ctx: themes.listing(ctx.paths)),
    Action(name='themes.asset', tier=Tier.OBSERVE, scope=SCOPE_BOX,
           summary='Read an indexed theme asset as base64; GET /v1/themes/<id>/<asset> returns bytes.',
           params=obj({'id': TEXT, 'asset': TEXT}),
           result=obj({'content': TEXT, 'content_type': TEXT, 'sha256': TEXT}),
           handler=lambda p, ctx: themes.asset(ctx.paths, p)),
)
