# SPDX-License-Identifier: Apache-2.0
"""A root-held intent makes every interrupted image change repeatable."""
import copy
import secrets
from datetime import datetime, timezone

from boxmunge.fileutil import exclusive_lock, project_lock, durable_unlink
from boxmunge.root_record import read_json, write_json
from boxmunge.ulid import generate_ulid
from boxmunge.plugin_manifest import image_ref, revision_of
from boxmunge.plugin_runner_lock import upgrade_section
from boxmunge.redeploy_hint import plugin_install_command
from boxmunge.commands.security_scan_plugins import PluginScanIncomplete


class Swap:
    def _journal(self, doc):
        write_json(self.paths, self.intent_path, doc, 'plugin swap intent')

    def _start(self, name, entry, entries, *, restoring=False):
        image = self.image_id(entry['release'])
        notice = None
        scan = None
        try:
            scan = self.scan(name, image)
        except PluginScanIncomplete as exc:
            if not restoring:
                raise
            from boxmunge.log import log_warning
            from boxmunge.notify import notify
            notice = f'Plugin {name}: restoring previously running image {image} despite an incomplete scan: {exc}'
            log_warning('plugin-redeploy', notice, self.paths, project=name)
            notify(self.paths, f'Plugin {name}: restore scan incomplete', notice,
                   component='plugin-redeploy', project=name, priority=1)
        if not self.backend.image_present(image):
            raise ValueError(f'Plugin image {image} is missing.')
        self.backend.redeploy(name, entry, entries)
        self.fault('after_compose')
        self.backend.wait_healthy(name, image)
        if scan is not None and entry['release'].get('kind') == 'source':
            # The source plugin path keeps this record; fleet scans judge a registry
            # plugin as a project from its compose file and keep their own.
            self.record_scan(name, scan)
        return notice

    def swap(self, request, uid, entries, old, target):
        name = request['plugin']
        previous = {**old['release'], 'previous': None}
        new = {**copy.deepcopy(old), 'revision': generate_ulid(),
               'release': {**target, 'previous': previous}}
        doc = {'plugin': name, 'from_image': self.image_id(previous), 'to_image': self.image_id(target),
               'started': datetime.now(timezone.utc).isoformat(), 'old': old, 'new': new,
               'request': request, 'requester_uid': uid, 'direction': 'forward'}
        self._journal(doc)
        if self.ready_path.exists():
            durable_unlink(self.ready_path)
        self.fault('after_intent')
        entries[name] = new
        self.store.write(entries)
        self.fault('after_registration')
        return self._finish_forward(doc, entries)

    def _finish_forward(self, doc, entries):
        name, new = doc['plugin'], doc['new']
        try:
            self._start(name, new, entries)
        except Exception as exc:
            return self._restore(doc, entries, str(exc))
        self.fault('before_commit')
        return self._commit(doc, entries[name], 'deployed', 'Plugin image started and passed its health check.')

    def _restore(self, doc, entries, reason):
        name = doc['plugin']
        # Persist the decision before changing registration or compose again.
        if doc['direction'] != 'restore':
            doc.update(direction='restore', reason=reason,
                       restore={**copy.deepcopy(doc['old']), 'revision': generate_ulid()})
            self._journal(doc)
            self.fault('after_restore_intent')
        old = doc['restore']
        try:
            entries[name] = old
            self.store.write(entries)
            notice = self._start(name, old, entries, restoring=True)
        except Exception as exc:
            held = {**old, 'phase': 'failed', 'revision': generate_ulid()}
            doc.update(direction='held', held=held, reason=f"{reason}; rollback could not start: {exc}")
            self._journal(doc)
            entries[name] = held
            self.store.write(entries)
            self.backend.withdraw(name, held, entries)
            return self._commit(doc, held, 'failed', doc['reason'] + '; plugin stays behind its held 503. Root command: ' + plugin_install_command(held, name))
        return self._commit(doc, old, 'rolled_back', reason + (f'; {notice}' if notice else ''))

    def _commit(self, doc, entry, status, reason):
        request, uid = doc['request'], doc['requester_uid']
        revision = revision_of(doc['new']['release'])
        self.event(request, uid, 'swapped' if status == 'deployed' else status, reason, revision)
        images = set()
        for state in (doc['old'], doc['new'], doc.get('restore'), doc.get('held')):
            if state:
                release = state['release']
                images.add(image_ref(release))
                if release.get('previous'):  # registry records from before updates have none
                    images.add(image_ref(release['previous']))
        cleanup = {'images': sorted(images), 'plugin': doc['plugin'], 'entry': entry, 'request': request, 'requester_uid': uid,
                   'status': status, 'reason': reason, 'commit_or_sha256': revision, 'marker': secrets.token_hex(16)}
        write_json(self.paths, self.cleanup_path, cleanup, 'plugin image cleanup')
        durable_unlink(self.intent_path)
        return self._complete_cleanup(cleanup, entry)

    def _complete_cleanup(self, doc, entry):
        try:
            self.prune(doc['plugin'], entry['release'] if entry else None, doc['images'])
        except Exception as exc:
            reason = doc['reason'] + f'\npruning old images failed; will retry: {exc}'
            # The committed outcome is final even when Docker cleanup is deferred.
            if self.spool:
                existing = self.spool.result(doc['request']['id'])
                if existing is not None:
                    return existing
            return self.result(doc['request'], doc['requester_uid'], doc['status'],
                               reason, doc['commit_or_sha256'])
        doc['pruned'] = True
        write_json(self.paths, self.cleanup_path, doc, 'plugin image cleanup')
        existing = self.spool.result(doc['request']['id']) if self.spool else None
        if existing and existing.get('status') == doc['status']:
            result = existing
        else:
            result = self.result(doc['request'], doc['requester_uid'], doc['status'],
                                 doc['reason'], doc['commit_or_sha256'], cleanup_marker=doc['marker'])
        durable_unlink(self.cleanup_path)
        return result

    def _reconcile_cleanup(self):
        doc = read_json(self.paths, self.cleanup_path, 'plugin image cleanup')
        if not doc:
            return None
        if self.spool:
            result = self.spool.result(doc['request']['id'])
            if result is not None and doc.get('pruned') and result.get('cleanup_marker') == doc['marker']:
                durable_unlink(self.cleanup_path)
                return result
        name = doc['plugin']
        with upgrade_section(self.paths), exclusive_lock(self.paths.config / 'plugins.lock'), project_lock(name, self.paths):
            entry = self.store.entries().get(name)
            return self._complete_cleanup(doc, entry)

    def reconcile(self):
        doc = read_json(self.paths, self.intent_path, 'plugin swap intent')
        if not doc:
            return self._reconcile_cleanup()
        name = doc['plugin']
        with upgrade_section(self.paths), exclusive_lock(self.paths.config / 'plugins.lock'), project_lock(name, self.paths):
            entries = self.store.entries()
            entry = entries.get(name)
            candidates = [doc['old'], doc['new'], doc.get('restore'), doc.get('held')]
            if entry is None or entry not in candidates:
                # A newer root operation always wins, including remove/reinstall.
                durable_unlink(self.intent_path)
                result = self.result(doc['request'], doc['requester_uid'], 'failed',
                                     'Root registration changed after interruption; no old image was started.')
                self.event(doc['request'], doc['requester_uid'], 'failed', result['reason'])
                return result
            running = self.backend.current_image(name)
            if doc['direction'] == 'held':
                entries[name] = doc['held']
                self.store.write(entries)
                self.backend.withdraw(name, doc['held'], entries)
                return self._commit(doc, doc['held'], 'failed', doc['reason'] + '; plugin stays behind its held 503. Root command: ' + plugin_install_command(doc['held'], name))
            if doc['direction'] == 'restore' or entry == doc['old']:
                return self._restore(doc, entries, doc.get('reason', 'Interrupted before registration changed; restored previous image.'))
            if running not in (None, doc['from_image'], doc['to_image']):
                return self._restore(doc, entries, 'Unexpected running image after interruption.')
            return self._finish_forward(doc, entries)
