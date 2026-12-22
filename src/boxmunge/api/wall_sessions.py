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

from boxmunge.api import root_state, wall_networks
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
# Displays paired to one screen through its first link and New link.
MAX_DEVICES = 10
DAYS = (7, 30, 90, 365)
# Longer than this only for a screen limited to the owner's networks (wall_networks).
OPEN_DAYS = 90
IDENTIFIER = r'[a-z][a-z0-9_-]{0,62}'
DIGEST = '[0-9a-f]{64}'
FIELDS = {'credential', 'plugin', 'host', 'layout', 'project', 'label', 'created', 'seen', 'expires', 'devices'}
# A screen with no network limit has no 'allow' field.
OPTIONAL = {'allow'}
ENDED = 'This status screen has ended. Create a new one.'
NETWORK_REFUSED = 'This status screen is limited to other networks.'
# Plugin phases of a same-host reinstall or its retry; screens wait them out.
TRANSIENT_PHASES = frozenset({'installing', 'failed'})
REINSTALLING = 'The dashboard is being reinstalled. This status screen retries shortly.'


def values(layout, project, label, days, allow=()):
    """Validate screen parameters; return the label as it is stored (surrounding whitespace trimmed)."""
    if not isinstance(layout, str) or not re.fullmatch(IDENTIFIER, layout):
        raise VerificationError('Choose a valid layout for this status screen.')
    if project is not None:
        validate_project_name(project)
    label = label.strip() if isinstance(label, str) else label
    if (not isinstance(label, str) or not 1 <= len(label) <= 40
            or any(not c.isprintable() or unicodedata.category(c).startswith('C') for c in label)):
        raise VerificationError('A status screen label needs 1–40 printable characters without control or bidi characters.')
    lifetime(days, allow)
    return label


def choice(days):
    if type(days) is not int or days not in DAYS:
        raise VerificationError('Choose 7, 30, 90 or 365 days for this status screen.')


def lifetime(days, allow=()):
    choice(days)
    if days > OPEN_DAYS and not allow:
        raise VerificationError('A status screen runs for 365 days only when it is limited to your own networks. '
                                'Add them, or choose 90 days or fewer.')


def networks(allow):
    """The canonical allowlist from an owner's request; a VerificationError names what is wrong."""
    try:
        return wall_networks.canonical(allow)
    except wall_networks.NetworkError as exc:
        raise VerificationError(str(exc)) from exc


def network_refused():
    # A distinct reason, so the gate keeps the display's pairing and says why.
    return ActionError(ErrorCode.FORBIDDEN, NETWORK_REFUSED, {'reason': 'screen_network'})


def _implied_devices(identity, codes):
    """Displays as 0.13.6 records them, with no 'devices' field: the first link's
    display once that link was used, none while it is pending."""
    return [] if any(code['device'] == identity for code in codes.values()) else [identity]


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
            for identity, code in doc['codes'].items():
                # Stores written before New link have no 'device': it is then the screen's id.
                code.setdefault('device', code.get('id'))
                if (not re.fullmatch(DIGEST, identity) or not isinstance(code, dict)
                        or set(code) != {'id', 'expires', 'device'} or code['id'] not in doc['walls']
                        or not isinstance(code['device'], str) or not re.fullmatch(DIGEST, code['device'])
                        or type(code['expires']) is not int or code['expires'] < 0):
                    raise ValueError('invalid pairing record')
            if len({code['id'] for code in doc['codes'].values()}) != len(doc['codes']):
                raise ValueError('more than one pairing link for a status screen')
            for identity, record in doc['walls'].items():
                if isinstance(record, dict) and 'devices' not in record:
                    record['devices'] = _implied_devices(identity, doc['codes'])
                if (not re.fullmatch(DIGEST, identity) or not isinstance(record, dict)
                        or not FIELDS <= set(record) <= FIELDS | OPTIONAL or not isinstance(record['credential'], str)
                        or not 1 <= len(record['credential']) <= 2048):
                    raise ValueError('invalid status screen record')
                validate_host(record['host'])
                validate_project_name(record['plugin'])
                # Fail closed: an unreadable limit stops every screen rather than dropping the limit.
                wall_networks.stored(record['allow']) if 'allow' in record else None
                values(record['layout'], record['project'], record['label'], 30)
                devices = record['devices']
                if (not isinstance(devices, list) or len(devices) > MAX_DEVICES or len(set(devices)) != len(devices)
                        or any(not isinstance(d, str) or not re.fullmatch(DIGEST, d) for d in devices)):
                    raise ValueError('invalid status screen displays')
                if any(type(record[k]) is not int or record[k] < 0 for k in ('created', 'seen', 'expires')):
                    raise ValueError('invalid status screen timestamps')
                if not record['created'] <= record['seen'] < record['expires']:
                    raise ValueError('invalid status screen lifetime')
            return doc
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            raise StateError(f'Cannot read {self.file}: {exc}. Run ui walls list as root and inspect the store.') from exc

    def _write(self, doc):
        # A screen using neither New link nor extra displays is written exactly
        # as 0.13.6 writes it, so a rollback to 0.13.6 still reads the store.
        walls = {identity: {k: v for k, v in record.items()
                            if k != 'devices' or v != _implied_devices(identity, doc['codes'])}
                 for identity, record in doc['walls'].items()}
        codes = {key: {k: v for k, v in code.items() if k != 'device' or v != code['id']}
                 for key, code in doc['codes'].items()}
        root_state.write(self.file, canonical({**doc, 'walls': walls, 'codes': codes})+'\n')

    def _metadata(self, identity, record, *, reason=None, days=None):
        # The display count, not their digests, goes in the audit log.
        data = {'id': identity, **record, 'devices': len(record['devices']), 'days': days if days is not None else
                min(DAYS[-1], max(1, math.ceil((record['expires']-record['created'])/DAY)))}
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
        for key, pending in list(doc['codes'].items()):
            if pending['expires'] > now or pending['id'] not in doc['walls']:
                continue
            if doc['walls'][pending['id']]['devices']:
                # An unused New link lapses; the screen's paired displays carry on.
                del doc['codes'][key]
                self._write(doc)
            else:
                self._drop(doc, pending['id'], 'expired')
        return doc

    def create(self, credential, host, layout, project, label, days=30, *, plugin, allow=()):
        allow = networks(list(allow))
        label = values(layout, project, label, days, allow)
        validate_host(host)
        with root_state.lock(self.lock):
            return self._create(credential, host, layout, project, label, days, plugin=plugin, allow=allow)

    def _create(self, credential, host, layout, project, label, days, *, plugin, allow=()):
        validate_project_name(plugin)
        allow = networks(list(allow))
        lifetime(days, allow)
        doc = self._prune(self._read())
        if not self.credential_active(credential):
            raise VerificationError('The approving passkey was removed. Create a status screen with an active key.')
        self._require_capacity(doc)
        code, identity = self._new_code()
        now = int(self.clock())
        record = dict(credential=credential, plugin=plugin, host=host, layout=layout, project=project, label=label,
                      created=now, seen=now, expires=now+days*DAY, devices=[], **({'allow': allow} if allow else {}))
        def change():
            doc['walls'][identity] = record
            doc['codes'][digest(code)] = {'id': identity, 'expires': now+600, 'device': identity}
            self._write(doc)
            return {'id': identity, 'code': code, **record}
        return self._event('ui.wall_create', self._metadata(identity, record, days=days), change)

    def _require_capacity(self, doc=None):
        """Caller holds the walls lock; count only screens that remain live."""
        if doc is None:
            doc = self._prune(self._read())
        if len(doc['walls']) >= MAX_WALLS:
            raise VerificationError('This box has 16 status screens. End one before creating another.')

    def _new_code(self):
        """A one-time pairing code and the digest of the display secret it becomes.
        A keyed derivation keeps the cookie stable without storing either bearer."""
        raw_code = base64.b32encode(secrets.token_bytes(8)).decode()[:12]
        code = '-'.join(raw_code[i:i+4] for i in (0, 4, 8))
        return code, digest(self._secret(code))

    def _secret(self, code):
        from boxmunge.api.ui_keys import key_bytes
        key = key_bytes(self.paths.config / 'ui-proof.key', private=True, owner=root_state.OWNER)
        return base64.urlsafe_b64encode(hmac.digest(key, b'boxmunge-status-screen:'+code.encode(), 'sha256')).rstrip(b'=').decode()

    def exchange(self, code, host, address):
        with root_state.lock(self.lock):
            doc = self._prune(self._read())
            pending = doc['codes'].get(digest(code))
            record = doc['walls'].get(pending['id']) if pending else None
            if record is None or record['host'] != host:
                raise VerificationError('This status screen link has ended or was used. Create a new one.')
            # Refused before the link is used, so it still works from an allowed network.
            if not wall_networks.permits(record.get('allow'), address):
                raise network_refused()
            if not self.binding_active(record):
                raise VerificationError('This status screen link has ended or was used. Create a new one.')
            # Derivation is one-way; a stored hash can never act as its cookie.
            secret = self._secret(code)
            device = digest(secret)
            if device != pending['device'] or device in record['devices'] or any(
                    device in other['devices'] for other in doc['walls'].values()):
                raise StateError('Status screen pairing record is inconsistent. Create a new one.')
            if len(record['devices']) >= MAX_DEVICES:
                raise VerificationError(f'This status screen already has {MAX_DEVICES} displays. End it and create a new one.')
            def change():
                del doc['codes'][digest(code)]
                record['devices'].append(device)
                self._write(doc)
                return secret
            return self._event('ui.wall_exchange', self._metadata(pending['id'], record), change)

    def check(self, secret, host, address):
        with root_state.lock(self.lock):
            doc = self._prune(self._read())
            device = digest(secret)
            record = next((r for r in doc['walls'].values() if device in r['devices']), None)
            if record is None or record['host'] != host:
                raise VerificationError(ENDED)
            if not wall_networks.permits(record.get('allow'), address):
                raise network_refused()
            if not self.binding_active(record):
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

    def _live(self, doc, identity, host):
        record = doc['walls'].get(identity)
        if record is None:
            raise VerificationError(ENDED)
        if host is not None and record['host'] != host:
            raise VerificationError('This status screen belongs to another dashboard host.')
        return record

    def _extend(self, identity, days=30, *, host=None, credential=None):
        choice(days)
        doc = self._prune(self._read())
        record = self._live(doc, identity, host)
        lifetime(days, record.get('allow'))
        def change():
            record['expires'] = int(self.clock())+days*DAY
            if credential is not None:
                record['credential'] = credential
            self._write(doc)
            return {'id': identity, **record}
        return self._event('ui.wall_extend', self._metadata(identity,
            {**record, 'credential': credential or record['credential']}, days=days), change)

    def _allow(self, identity, allow, *, host=None, credential=None):
        """Set or clear a screen's network limit. Clearing it brings a later end date
        within OPEN_DAYS, since only a limited screen runs longer."""
        allow = networks(allow)
        doc = self._prune(self._read())
        record = self._live(doc, identity, host)
        def change():
            if allow:
                record['allow'] = allow
            else:
                record.pop('allow', None)
                record['expires'] = min(record['expires'], int(self.clock())+OPEN_DAYS*DAY)
            if credential is not None:
                record['credential'] = credential
            self._write(doc)
            return {'id': identity, **record}
        return self._event('ui.wall_allow', self._metadata(identity,
            {**record, 'allow': allow, 'credential': credential or record['credential']}), change)

    def trims(self, record):
        """True when clearing this screen's network limit would bring its end date forward."""
        return record['expires'] > int(self.clock())+OPEN_DAYS*DAY

    def _link(self, identity, *, host=None, credential=None):
        """A fresh one-time pairing code for an existing screen: same name, view and end date.
        Displays already paired stay paired; an earlier unused link stops working."""
        doc = self._prune(self._read())
        record = self._live(doc, identity, host)
        self.require_room(record)
        code, device = self._new_code()
        now = int(self.clock())
        def change():
            doc['codes'] = {k: v for k, v in doc['codes'].items() if v['id'] != identity}
            doc['codes'][digest(code)] = {'id': identity, 'expires': now+600, 'device': device}
            if credential is not None:
                record['credential'] = credential
            self._write(doc)
            return {'id': identity, 'code': code}
        return self._event('ui.wall_link', self._metadata(identity,
            {**record, 'credential': credential or record['credential']}), change)

    @staticmethod
    def require_room(record):
        if len(record['devices']) >= MAX_DEVICES:
            raise VerificationError(f'This status screen already has {MAX_DEVICES} displays, the most it can have. '
                                    'End it and create a new one to start again.')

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
