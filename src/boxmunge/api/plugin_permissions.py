# SPDX-License-Identifier: Apache-2.0
"""Closed catalogue classification and live policy/consent admission."""
from types import MappingProxyType

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.plugin_access import BoxConsent, Need, resolve
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_policy import AccessUnavailable, BoxPolicy, UI_ROLE_OPERATIONS
from boxmunge.plugin_root_flags import RootFlags

# Every catalogue addition needs an explicit classification before plugins use it.
OPERATION_NEEDS = MappingProxyType({
    'app.catalog': Need.APP_DATA,
    'app.data': Need.APP_DATA,
    'app.action': Need.APP_ACTION,
    'status.get': Need.PLATFORM_READ('status.get'),
    'health.get': Need.PLATFORM_READ('health.get'),
    'metrics.get': Need.PLATFORM_READ('metrics.get'),
    'traffic.get': Need.PLATFORM_READ('traffic.get'),
    'shield.get': Need.PLATFORM_READ('shield.get'),
    'usage.get': Need.PLATFORM_READ('usage.get'),
    'schedule.get': Need.PLATFORM_READ('schedule.get'),
    'jobs.list': Need.PLATFORM_READ('jobs.list'),
    'job.get': Need.PLATFORM_READ('job.get'),
    'project.get': Need.PLATFORM_READ('project.get'),
    'backups.list': Need.PLATFORM_READ('backups.list'),
    'appearance.get': Need.PLATFORM_READ('appearance.get'),
    'themes.list': Need.PLATFORM_READ('themes.list'),
    'themes.asset': Need.PLATFORM_READ('themes.asset'),
    'project.backup': Need.PLATFORM_ACTION('project.backup'),
    'project.health': Need.PLATFORM_ACTION('project.health'),
    'project.pause': Need.PLATFORM_ACTION('project.pause'),
    'project.resume': Need.PLATFORM_ACTION('project.resume'),
    'project.rollback': Need.PLATFORM_ACTION('project.rollback'),
    'project.restore': Need.PLATFORM_ACTION('project.restore'),
    'project.deploy': Need.PLATFORM_ACTION('project.deploy'),
    **{op: Need.PLATFORM_ACTION(op) for op in ('supply_chain.pin', 'supply_chain.unpin', 'supply_chain.approve')},
    **{op: Need.SENSITIVE_READ(op) for op in ('project.logs', 'security.project')},
    **{op: Need.SECURITY_VIEW(op) for op in ('sessions.end', 'security.summary', 'supply_chain.summary', 'supply_chain.project')},
})
REFUSED_OPERATIONS = frozenset({
    'access.approve', 'access.request', 'access.requests', 'access.whoami',
    'domain.lookup', 'domains.list', 'inbox.list', 'job.events', 'oplog.query', 'platform.info',
    'project.abandon_install', 'project.certs_retry', 'project.promote',
    'project.recover', 'project.rehearse', 'project.rescan', 'project.stage', 'project.tls_log', 'project.unstage',
    'projects.list',
    'supply_chain.accept_drift',
    'supply_chain.skip_cooldown',
    'supply_chain.trust', 'supply_chain.trust_host',
    'supply_chain.untrust', 'supply_chain.untrust_host',
    'identity.disable', 'identity.enable', 'identity.invite', 'identity.members', 'identity.realms',
    'identity.reinvite', 'identity.rotate_secret', 'identity.status',
})


def configuration_inputs(paths):
    """Every path BoxPolicy, BoxConsent and RootFlags.load open (tested)."""
    from boxmunge.access.store import input_paths
    return [*input_paths(paths), paths.config / 'plugin-policy.yml']


def configuration(paths, *, owner=None):
    """Every installed plugin route must refuse unavailable access files.
    Reused while the files are unchanged (file_token): any edit reloads."""
    from boxmunge.api.file_token import ACCESS
    try:
        return ACCESS.get(('configuration', str(paths.root), owner), configuration_inputs(paths), lambda: (
            BoxPolicy.load(paths, owner=owner), BoxConsent.load(paths, owner=owner),
            RootFlags.load(paths, owner=owner)))
    except AccessUnavailable as exc:
        raise ActionError(ErrorCode.FORBIDDEN, f'{exc}. Plugins have no access; inspect plugin access health.') from exc


def decision(paths, grant, name, params):
    policy, box, flags = configuration(paths, owner=grant.access_owner)
    need = OPERATION_NEEDS.get(name)
    if need is None:
        raise ActionError(ErrorCode.FORBIDDEN,
                          f'{name} is unavailable to plugins. Project and wildcard consent cannot enable it.')
    project = params.get('project')
    if need.kind in {'app_data', 'app_action', 'platform_action', 'sensitive_read'} and project is None:
        raise ActionError(ErrorCode.FORBIDDEN, f'{name} requires an explicit project; no box-wide consent is inferred.')
    # Snapshot reads apply only to consent-bearing operations. Default reads
    # have no project consent requirement, including global default reads.
    consent = parse_project_consent(None)
    if project is not None and need.kind in {'app_data', 'app_action', 'platform_action'}:
        from boxmunge.api.plugin_consent_source import consent_for
        consent = consent_for(paths, project)
    return resolve(policy, box, consent, grant.name, project, need, flags=flags)


def enforce(paths, grant, name, params):
    if name in UI_ROLE_OPERATIONS:
        configuration(paths, owner=grant.access_owner)
        if (grant.release or {}).get('role') != UI_ROLE_OPERATIONS[name]:
            raise ActionError(ErrorCode.FORBIDDEN, 'This operation requires a UI-role plugin.')
        return
    result = decision(paths, grant, name, params)
    if not result.allowed:
        raise ActionError(ErrorCode.FORBIDDEN, f'{result.reason} {result.remedy}')


def permits(paths, grant, name, project):
    try:
        enforce(paths, grant, name, {} if project is None else {'project': project})
        return True
    except ActionError as exc:
        # Unavailable configuration must remain visible, including during a
        # result filter or event refresh; only ordinary scope refusals filter.
        if isinstance(exc.__cause__, AccessUnavailable):
            raise
        return False
