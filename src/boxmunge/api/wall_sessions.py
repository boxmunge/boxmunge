# SPDX-License-Identifier: Apache-2.0
"""Hash-only status screen secrets, pairing links and immediate revocation."""
from contextlib import contextmanager

import base64
import hmac
import math
import re
import secrets
import time
import unicodedata

from boxmunge.api import root_state
from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sessions import digest
from boxmunge.api.webauthn import VerificationError
from boxmunge.paths import validate_project_name
from boxmunge.state import StateError
from boxmunge.ui_config import validate_host

DAY = 86400
IDLE = 14 * DAY
MAX_WALLS = 16
IDENTIFIER = r'[a-z][a-z0-9_-]{0,62}'
FIELDS = {'credential', 'plugin', 'host', 'layout', 'project', 'label', 'created', 'seen', 'expires'}
ENDED = 'This status screen has ended. Create a new one.'
# Plugin phases of a same-host reinstall or its retry; screens wait them out.
TRANSIENT_PHASES = frozenset({'installing', 'failed'})
REINSTALLING = 'The dashboard is being reinstalled. This status screen retries shortly.'


def values(layout, project, label, days):
    """Validate screen parameters; return the label as it is stored (surrounding whitespace trimmed)."""
    if not isinstance(layout, str) or not re.fullmatch(IDENTIFIER, layout):
        raise VerificationError('Choose a valid layout for this status screen.')
    if project is not None:
        validate_project_name(project)
    label = label.strip() if isinstance(label, str) else label
    if (not isinstance(label, str) or not 1 <= len(label) <= 40
            or any(not c.isprintable() or unicodedata.category(c).startswith('C') for c in label)):
        raise VerificationError('A status screen label needs 1–40 printable characters without control or bidi characters.')
    lifetime(days)
    return label


def lifetime(days):
    if type(days) is not int or days not in (7, 30, 90):
        raise VerificationError('Choose 7, 30 or 90 days for this status screen.')


class WallSessions:
    def __init__(self, paths, *, credential_active, clock=time.time, actor="operator:supervisor", binding_active=None):
        self.paths, self.clock, self.credential_active = paths, clock, credential_active
        self.actor = actor
        self.binding_active = binding_active or self._binding_active
        self.file = root_state.path(paths, 'ui-walls.json')
        self.lock = root_state.path(paths, 'ui-walls.lock')
        self.audit = AuditLog(paths.audit_log, create=False)

    @classmethod
    def live(cls, paths, *, actor="operator:supervisor"):
        from boxmunge.api.ui_keys import credential_active
        return cls(paths, credential_active=lambda key: credential_active(paths, key), actor=actor)

    @contextmanager
    def locked(self, *, timeout=None):
        from boxmunge.lock_file import LockBusy
        try:
            with root_state.lock(self.lock, blocking=False, timeout=timeout):
                yield
        except LockBusy as exc:
            if timeout is not None:
                raise VerificationError('Status screens stayed busy. Nothing was changed; the approval was consumed. '
                                        'Retry with a fresh approval.') from exc
            raise VerificationError('Status screens are busy. Wait a moment and try again with a fresh approval.') from exc

    def _read(self):
        try:
            raw = root_state.read(self.file, limit=128*1024)
            doc = parse(raw) if raw is not None else {'version': 1, 'walls': {}, 'codes': {}}
            if (not isinstance(doc, dict) or set(doc) != {'version', 'walls', 'codes'}
                    or type(doc['version']) is not int or doc['version'] != 1
                    or not isinstance(doc['walls'], dict) or not isinstance(doc['codes'], dict)
                    or len(doc['walls']) > MAX_WALLS or len(doc['codes']) > MAX_WALLS):
                raise ValueError('invalid store shape/version')
            for identity, record in doc['walls'].items():
                if (not re.fullmatch('[0-9a-f]{64}', identity) or not isinstance(record, dict)
                        or set(record) != FIELDS or not isinstance(record['credential'], str)
                        or not 1 <= len(record['credential']) <= 2048):
                    raise ValueError('invalid status screen record')
                validate_host(record['host'])
                validate_project_name(record['plugin'])
                values(record['layout'], record['project'], record['label'], 30)
                if any(type(record[k]) is not int or record[k] < 0 for k in ('created', 'seen', 'expires')):
                    raise ValueError('invalid status screen timestamps')
                if not record['created'] <= record['seen'] < record['expires']:
                    raise ValueError('invalid status screen lifetime')
            for identity, code in doc['codes'].items():
                if (not re.fullmatch('[0-9a-f]{64}', identity) or not isinstance(code, dict)
                        or set(code) != {'id', 'expires'} or code['id'] not in doc['walls']
                        or type(code['expires']) is not int or code['expires'] < 0):
                    raise ValueError('invalid pairing record')
            return doc
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            raise StateError(f'Cannot read {self.file}: {exc}. Run ui walls list as root and inspect the store.') from exc

    def _write(self, doc):
        root_state.write(self.file, canonical(doc)+'\n')

    def _metadata(self, identity, record, *, reason=None, days=None):
        data = {'id': identity, **record, 'days': days if days is not None else
                min(90, max(1, math.ceil((record['expires']-record['created'])/DAY)))}
        if reason:
            data['reason'] = reason
        return data

    def _event(self, action, metadata, change):
        self.audit.append(audit_record(self.actor, action, 'accepted', params=metadata))
        try:
            result = change()
        except BaseException:
            outcome(self.audit, self.paths, self.actor, action, 'failed', metadata)
            raise
        outcome(self.audit, self.paths, self.actor, action, 'succeeded', metadata)
        return result

    def _drop(self, doc, identity, reason):
        record = doc['walls'][identity]
        def change():
            del doc['walls'][identity]
            doc['codes'] = {k: v for k, v in doc['codes'].items() if v['id'] != identity}
            self._write(doc)
        self._event('ui.wall_end', self._metadata(identity, record, reason=reason), change)

    def _prune(self, doc):
        now = int(self.clock())
        for identity, record in list(doc['walls'].items()):
            reason = ('expired' if record['expires'] <= now else 'idle' if now-record['seen'] >= IDLE
                      else 'passkey removed' if not self.credential_active(record['credential']) else None)
            if reason:
                self._drop(doc, identity, reason)
        for pending in list(doc['codes'].values()):
            if pending['expires'] <= now and pending['id'] in doc['walls']:
                self._drop(doc, pending['id'], 'expired')
        return doc

    def create(self, credential, host, layout, project, label, days=30, *, plugin):
        label = values(layout, project, label, days)
        validate_host(host)
        with root_state.lock(self.lock):
            return self._create(credential, host, layout, project, label, days, plugin=plugin)

    def _create(self, credential, host, layout, project, label, days, *, plugin):
        validate_project_name(plugin)
        doc = self._prune(self._read())
        if not self.credential_active(credential):
            raise VerificationError('The approving passkey was removed. Create a status screen with an active key.')
        self._require_capacity(doc)
        # A keyed derivation keeps the cookie stable without storing either bearer.
        raw_code = base64.b32encode(secrets.token_bytes(8)).decode()[:12]
        code = '-'.join(raw_code[i:i+4] for i in (0, 4, 8))
        secret = self._secret(code)
        identity = digest(secret)
        now = int(self.clock())
        record = dict(credential=credential, plugin=plugin, host=host, layout=layout, project=project, label=label,
                      created=now, seen=now, expires=now+days*DAY)
        def change():
            doc['walls'][identity] = record
            doc['codes'][digest(code)] = {'id': identity, 'expires': now+600}
            self._write(doc)
            return {'id': identity, 'code': code, **record}
        return self._event('ui.wall_create', self._metadata(identity, record, days=days), change)

    def _require_capacity(self, doc=None):
        """Caller holds the walls lock; count only screens that remain live."""
        if doc is None:
            doc = self._prune(self._read())
        if len(doc['walls']) >= MAX_WALLS:
            raise VerificationError('This box has 16 status screens. End one before creating another.')

    def _secret(self, code):
        from boxmunge.api.ui_keys import key_bytes
        key = key_bytes(self.paths.config / 'ui-proof.key', private=True, owner=root_state.OWNER)
        return base64.urlsafe_b64encode(hmac.digest(key, b'boxmunge-status-screen:'+code.encode(), 'sha256')).rstrip(b'=').decode()

    def exchange(self, code, host):
        with root_state.lock(self.lock):
            doc = self._prune(self._read())
            pending = doc['codes'].get(digest(code))
            record = doc['walls'].get(pending['id']) if pending else None
            if record is None or record['host'] != host or not self.binding_active(record):
                raise VerificationError('This status screen link has ended or was used. Create a new one.')
            # Derivation is one-way; a stored hash can never act as its cookie.
            secret = self._secret(code)
            if digest(secret) != pending['id']:
                raise StateError('Status screen pairing record is inconsistent. Create a new one.')
            def change():
                del doc['codes'][digest(code)]
                self._write(doc)
                return secret
            return self._event('ui.wall_exchange', self._metadata(pending['id'], record), change)

    def check(self, secret, host):
        with root_state.lock(self.lock):
            doc = self._prune(self._read())
            record = doc['walls'].get(digest(secret))
            if record is None or record['host'] != host or not self.binding_active(record):
                raise VerificationError(ENDED)
            now = int(self.clock())
            if now-record['seen'] >= 60:
                record['seen'] = now
                self._write(doc)
            return dict(record)

    def _binding_active(self, record):
        """Read the current registration and support while holding the walls lock.

        No grant, a changed host or role, or denied support end the screen. A
        same-host reinstall, or one that failed and awaits a retry, is
        temporary: refuse with UNAVAILABLE, which the gate answers with 503
        and keeps the screen's cookie."""
        from boxmunge.api import plugin_wall
        from boxmunge.api.plugin_grants import PluginGrants
        grant = PluginGrants(self.paths, owner=root_state.OWNER).read().get(record['plugin'])
        if (grant is None or grant.host != record['host'] or (grant.release or {}).get('role') != 'ui'
                or plugin_wall.read(self.paths, grant.name) != 'on'):
            return False
        if grant.phase in TRANSIENT_PHASES:
            raise ActionError(ErrorCode.UNAVAILABLE, REINSTALLING)
        return grant.phase == 'active'

    def listing(self):
        with root_state.lock(self.lock):
            return [{'id': identity, 'kind': 'wall', **record}
                    for identity, record in self._prune(self._read())['walls'].items()]

    def get(self, identity, host=None):
        with root_state.lock(self.lock):
            record = self._prune(self._read())['walls'].get(identity)
            if record is None:
                raise VerificationError(ENDED)
            if host is not None and record['host'] != host:
                raise VerificationError('This status screen belongs to another dashboard host.')
            return dict(record)

    def extend(self, identity, days=30, *, host=None, credential=None):
        with root_state.lock(self.lock):
            return self._extend(identity, days, host=host, credential=credential)

    def _extend(self, identity, days=30, *, host=None, credential=None):
        lifetime(days)
        doc = self._prune(self._read())
        record = doc['walls'].get(identity)
        if record is None:
            raise VerificationError(ENDED)
        if host is not None and record['host'] != host:
            raise VerificationError('This status screen belongs to another dashboard host.')
        def change():
            record['expires'] = int(self.clock())+days*DAY
            if credential is not None:
                record['credential'] = credential
            self._write(doc)
            return {'id': identity, **record}
        return self._event('ui.wall_extend', self._metadata(identity,
            {**record, 'credential': credential or record['credential']}, days=days), change)

    def revoke(self, identity, *, host=None, reason='root'):
        with root_state.lock(self.lock):
            return self._revoke(identity, host=host, reason=reason)

    def _revoke(self, identity, *, host=None, reason='root'):
        doc = self._read()
        selected = list(doc['walls']) if identity == 'all' else [identity]
        for key in selected:
            record = doc['walls'].get(key)
            if record is None:
                raise VerificationError('Unknown status screen id; see ui walls list.' if reason == 'root' else ENDED)
            if host is not None and record['host'] != host:
                if identity == 'all':
                    continue
                raise VerificationError('This status screen belongs to another dashboard host.')
            self._drop(doc, key, reason)

    def _end_host(self, host, reason):
        doc = self._read()
        for identity, record in list(doc['walls'].items()):
            if record['host'] == host:
                self._drop(doc, identity, reason)

    def end_host(self, host, reason='plugin removed'):
        with root_state.lock(self.lock):
            self._end_host(host, reason)
