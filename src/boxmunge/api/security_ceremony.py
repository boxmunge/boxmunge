# SPDX-License-Identifier: Apache-2.0
"""Admission for the root-enabled security views and other inline ceremonies.

Sensitive reads (SECURITY_READS) are admitted either on the plugin's passkey
sign-in session (session_read) or on a single-use passkey approval. Every
change, sessions.end included, still needs its own passkey approval."""
import hashlib

from boxmunge.api.admission import canonical
from boxmunge.api.schema import obj, enum
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api import root_state
from boxmunge.api.webauthn import VerificationError
from boxmunge.plugin_policy import SECURITY_OPERATIONS, SENSITIVE_READS

WALL_OPERATIONS = frozenset({'walls.create', 'walls.extend', 'walls.allow', 'walls.link', 'walls.end'})
# Box settings writes (api/settings_operations): a single-use passkey each, run by
# the setup helper. Their approvals bind HMACs of the secrets, never the secrets.
SETTINGS_OPERATIONS = frozenset({'settings.set_offsite', 'settings.clear_offsite',
                                 'settings.set_alerts', 'settings.clear_alerts',
                                 'settings.set_alert_channel', 'settings.clear_alert_channel'})
SECURITY_READS = (SECURITY_OPERATIONS - {'sessions.end'}) | SENSITIVE_READS
# Single-use passkey approvals consumed inline (optional for SECURITY_READS).
SINGLE_USE = SECURITY_READS | WALL_OPERATIONS | SETTINGS_OPERATIONS
# Plugin calls that run inline on a fresh login-session proof, with no plan and no passkey.
SESSION_CALLS = frozenset({'project.health', 'walls.list', 'settings.get', 'settings.test_alerts',
                           'settings.test_alert_channel'})
INLINE_CEREMONIES = SINGLE_USE | SESSION_CALLS | {'appearance.set'}


SECURITY_VIEWS = frozenset({'sessions', 'passkeys', 'audit', 'signins', 'shield'})


def approval_schema(action):
    """Security route approvals name their view; summary invocation keeps its schema."""
    if action.name == 'security.summary':
        return obj({'view': enum(*sorted(SECURITY_VIEWS))}, optional=('view',))
    return action.params


def plan(name, params):
    return {'version': 1, 'state': hashlib.sha256(canonical({'action': name, 'params': params}).encode()).hexdigest(),
            'targets': {}}


def consume(auth, principal, name, params, approval):
    if not isinstance(approval, dict) or set(approval) != {'approval_id'}:
        if name in SECURITY_READS:
            why = name + ' is unlocked by your passkey sign-in, or by one passkey approval.'
        else:
            why = (('Status screen changes need' if name in WALL_OPERATIONS else name+' needs') +
                   ' a passkey each time.')
        raise ActionError(ErrorCode.APPROVAL_REQUIRED, why + ' Confirm it in the UI.')
    try:
        record = auth.ceremonies.approved(approval['approval_id'], principal, name, params)
        with root_state.lock(auth.ceremonies.lock):
            records = auth.ceremonies._read()
            auth.ceremonies._require(records, record['id'], 'approve')
            del records[record['id']]
            auth.ceremonies._write(records)
        return record
    except (ValueError, VerificationError) as exc:
        raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc)) from exc


def session_read(sessions, name, principal, grant, proof):
    """Admit one SECURITY_READS call on the plugin's passkey sign-in session.

    Every browser session is created only by a passkey sign-in at the gate. The
    proof is gate-minted, HMAC-bound to that session, this plugin and a 60-second
    expiry, single use, and valid only while the session is live (not signed
    out, ended, idle- or absolute-expired, passkey still enrolled) on the
    plugin's current host. The caller has already enforced the grant and flags.
    Returns the session id digest for the audit record."""
    if name not in SECURITY_READS:
        raise ValueError(f'{name} is not a sensitive read; it cannot use the sign-in session.')
    if proof is None:
        raise ActionError(ErrorCode.APPROVAL_REQUIRED,
                          name + ' reads on your passkey sign-in session. Open the dashboard through its gate and sign in.')
    try:
        return sessions.consume(proof, principal.name, host=grant.host)['session']
    except VerificationError as exc:
        raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc)) from exc


def evidence_params(authorized):
    evidence = authorized.evidence
    return {'_ui_session': evidence['session'],
            **({'_passkey': evidence['credential']} if evidence['credential'] else {})}
