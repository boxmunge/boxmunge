# SPDX-License-Identifier: Apache-2.0
"""Status screen operations bind the caller's host and live project permission."""
from urllib.parse import urlencode

from boxmunge.api import plugin_wall
from boxmunge.api import root_state
from boxmunge.api.plugin_permissions import permits, enforce
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.wall_sessions import WallSessions, values, lifetime, networks
from boxmunge.api.webauthn import VerificationError


def canonical_params(name, params, paths, grant):
    """Only server facts extend the public parameters stored in an approval."""
    walls = WallSessions.live(paths)
    with walls.locked():
        return _canonical_params(name, params, paths, grant, walls)


def _canonical_params(name, params, paths, grant, walls):
    support = plugin_wall.require(paths, grant.name)
    if name == 'walls.create':
        layout, project, label, days = params['layout'], params.get('project'), params['label'], params.get('days', 30)
        allow = networks(params.get('allow', []))
        label = values(layout, project, label, days, allow)
        walls._require_capacity()
        result = {'layout': layout, 'project': project, 'label': label, 'days': days,
                  'host': grant.host, 'plugin': grant.name, 'turn_on': support is None}
        if allow:
            result['allow'] = allow
    else:
        # Already under the store lock: avoid taking a second flock.
        record = walls._prune(walls._read())['walls'].get(params['id']) if params['id'] != 'all' else None
        if params['id'] != 'all' and record is None:
            raise VerificationError('This status screen has ended. Create a new one.')
        if record is not None and record['host'] != grant.host:
            raise VerificationError('This status screen belongs to another dashboard host.')
        project = record['project'] if record else None
        result = {'id': params['id'], 'host': grant.host, 'plugin': grant.name, 'project': project}
        if record is not None:
            result.update(label=record['label'], layout=record['layout'])
        if name == 'walls.extend':
            lifetime(params.get('days', 30), record.get('allow'))
            result['days'] = params.get('days', 30)
        elif name == 'walls.allow':
            result['allow'] = networks(params['allow'])
            result['trim'] = not result['allow'] and walls.trims(record)
        elif name == 'walls.link':
            walls.require_room(record)
    if name != 'walls.end' and not permits(paths, grant, 'project.get', project):
        raise ActionError(ErrorCode.FORBIDDEN, 'This plugin cannot read the status screen project. Inspect plugin access.')
    if project is None:
        result.pop('project', None)
    return result


LIST_FIELDS = ('label', 'layout', 'project', 'created', 'expires')


def pairing_url(host, code):
    return 'https://'+host+'/__boxmunge/wall?'+urlencode({'code': code})


def listing(ctx):
    """The caller's live screens on its own grant host; never bearer, pairing or passkey material."""
    from boxmunge.api.plugin_grants import PluginGrants
    walls = WallSessions.live(ctx.paths, actor=ctx.principal.id)
    with root_state.lock(walls.lock):
        grant = PluginGrants(ctx.paths, owner=root_state.OWNER).get(ctx.principal.name)
        enforce(ctx.paths, grant, 'walls.list', {})
        support = plugin_wall.read(ctx.paths, grant.name)
        # Pruning drops expired, idle and passkey-removed screens, so ended screens never appear.
        records = walls._prune(walls._read())['walls']
        rows = [{'id': identity, **{key: record[key] for key in LIST_FIELDS},
                 'last_seen': record['seen'] - record['seen'] % 60,
                 'allow': record.get('allow', []), 'displays': len(record['devices'])}
                for identity, record in records.items() if record['host'] == grant.host]
    rows.sort(key=lambda row: (row['created'], row['id']))
    return {'walls': rows, 'support': support or 'unset'}


def execute(name, params, ctx):
    from boxmunge.api.plugin_grants import PluginGrants
    walls = WallSessions.live(ctx.paths, actor=ctx.principal.id)
    try:
        with walls.locked(timeout=2.0):
            # Removal publishes phase=removing before waiting for this lock.
            grant = PluginGrants(ctx.paths, owner=root_state.OWNER).get(ctx.principal.name)
            enforce(ctx.paths, grant, name, params)
            bound = _canonical_params(name, params, ctx.paths, grant, walls)
            if not ctx.approving_credential:
                raise ActionError(ErrorCode.APPROVAL_REQUIRED, 'Status screen changes need a fresh passkey approval.')
            from boxmunge.api.security_ceremony import plan
            if ctx.plan != plan(name, bound):
                raise ActionError(ErrorCode.STALE_APPROVAL,
                                  'The status screen host or support state changed. Request a fresh approval.')
            if name == 'walls.create':
                plugin_wall.enable_for_create(ctx.paths, grant.name)
                result = walls._create(ctx.approving_credential, grant.host, bound['layout'], bound.get('project'),
                                       bound['label'], bound['days'], plugin=grant.name, allow=bound.get('allow', []))
                return {'id': result['id'], 'url': pairing_url(grant.host, result['code'])}
            if name == 'walls.link':
                result = walls._link(bound['id'], host=grant.host, credential=ctx.approving_credential)
                return {'id': result['id'], 'url': pairing_url(grant.host, result['code'])}
            if name == 'walls.extend':
                walls._extend(bound['id'], bound['days'], host=grant.host, credential=ctx.approving_credential)
            elif name == 'walls.allow':
                walls._allow(bound['id'], bound['allow'], host=grant.host, credential=ctx.approving_credential)
            else:
                walls._revoke(bound['id'], host=grant.host, reason='dashboard')
            return {}
    except VerificationError as exc:
        raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc)) from exc
