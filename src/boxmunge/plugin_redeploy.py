# SPDX-License-Identifier: Apache-2.0
"""Root re-derives source identity; builds run outside registration locks."""
import copy
import json
import os
import re
import secrets
import subprocess
import time
from datetime import datetime, timezone

from boxmunge.fileutil import exclusive_lock, project_lock, durable_unlink
from boxmunge.paths import validate_project_name
from boxmunge.plugin_source import build_source, validate_git_url
from boxmunge.plugin_store import PluginStore, require_stable_platform
from boxmunge.plugin_manifest import release_manifest, revision_of
from boxmunge.plugin_images import prune_images
from boxmunge.plugin_swap import Swap
from boxmunge.plugin_spool import Spool
from boxmunge import plugin_registry_update as registry
from boxmunge.plugin_registry_update import Refusal
from boxmunge.redeploy_hint import CHANGE, NAME, ROLE, IdentityRefusal, identity_refusal_hint, plugin_install_command
from boxmunge.plugin_runner_lock import upgrade_section, UpgradeBusy
from boxmunge.root_record import read_json, write_json


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate JSON key.')
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda v: (_ for _ in ()).throw(ValueError('Invalid JSON constant.')))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError('Invalid request JSON.') from exc


def valid_id(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{16}', value):
        raise ValueError('Request id must be 16 lower-case hex characters.')


def valid_ref(value):
    if (not isinstance(value, str) or not value or len(value) > 256
            or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_./@+-]*', value)
            or value.endswith(('/', '.')) or '..' in value or '@{' in value
            or '//' in value or value == '@'
            or any(part.startswith(('.', '-')) or part.endswith('.lock') for part in value.split('/'))):
        raise ValueError('ref must be a Git ref or 40-hex commit without a leading -.')


def valid_bundle(value):
    if (not isinstance(value, str) or len(value) > 255
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', value) or '..' in value):
        raise ValueError('bundle must be a plain inbox file name without path separators.')


def parse_request(raw):
    if len(raw) > 4096:
        raise ValueError('Request exceeds 4 KiB.')
    doc = strict_json(raw)
    if not isinstance(doc, dict) or not {'v', 'id', 'plugin', 'action'} <= doc.keys():
        raise ValueError('Request fields must be v, id, plugin, action and optionally ref, bundle or version.')
    if doc.keys() - {'v', 'id', 'plugin', 'action', 'ref', 'bundle', 'version'}:
        raise ValueError(registry.request_fields_refusal(doc.keys() - {'v', 'id', 'plugin', 'action', 'ref', 'bundle', 'version'}))
    if type(doc['v']) is not int or doc['v'] != 1:
        raise ValueError('Request v must be 1.')
    valid_id(doc['id'])
    if not isinstance(doc['plugin'], str):
        raise ValueError('plugin must be a valid plugin name.')
    validate_project_name(doc['plugin'])
    if doc['action'] not in ('deploy', 'rollback', 'update'):
        raise ValueError('action must be deploy, rollback or update.')
    if 'ref' in doc and 'bundle' in doc or doc['action'] != 'deploy' and ('ref' in doc or 'bundle' in doc):
        raise ValueError('Choose ref or bundle for deploy; rollback and update accept neither.')
    if (doc['action'] == 'update') != ('version' in doc):
        raise ValueError('update needs a version; deploy and rollback accept none.')
    if 'version' in doc:
        registry.valid_version(doc['version'])
    if 'ref' in doc:
        valid_ref(doc['ref'])
    if 'bundle' in doc:
        valid_bundle(doc['bundle'])
    return doc


from boxmunge.commands.security_scan_plugins import SCAN_NOTICE, PluginScanIncomplete
from boxmunge.commands.quarantine_gate import scan_plugin_image as scan_image

SCAN_IMPLEMENTED = True


def scan_gate(paths, plugin, image_id):
    """Supply-chain admission point for every image about to start."""
    if not callable(scan_image):
        raise ValueError('Plugin scanner is not wired; refusing to start an image.')
    return scan_image(paths, plugin, image_id)


def _git(release):
    return len(release['commit_or_sha256']) == 40


class Runner(Swap):
    def __init__(self, paths, backend, *, store=None, spool=None):
        self.paths, self._backend = paths, backend
        self.store = store or PluginStore(paths)
        self.spool = spool
        self.intent_path = paths.upgrade_root / 'plugin-swap.json'
        self.cleanup_path = paths.upgrade_root / 'plugin-prune.json'
        self.ready_path = paths.upgrade_root / 'plugin-ready.json'
        self.fault = lambda step: None

    @property
    def backend(self):
        if self._backend is None:
            from boxmunge.plugin_backend import DockerPluginBackend
            self._backend = DockerPluginBackend(self.paths, existing_only=True)
        return self._backend

    def event(self, request, uid, status, reason='', revision=None):
        # Reuse the lifecycle's append-only audit log, including failed refusals.
        from boxmunge.plugin_lifecycle import redeploy_event
        redeploy_event(self.paths, request, uid, status, reason, revision)
        if self.spool:
            self.spool.progress(request['id'], status, plugin=request['plugin'])

    def _entry(self, name, action, entries=None):
        entries = self.store.entries() if entries is None else entries
        entry = entries.get(name)
        if entry is None:
            raise ValueError('Plugin is not installed.')
        release = entry['release']
        if registry.is_registry(release):
            if action == 'deploy':
                raise Refusal(f'Plugin {name} is a signed registry plugin; plugin-deploy builds source plugins only. '
                              f'Update it with plugin-update {name} --version X.Y.Z. To run it from source instead, '
                              f'root removes and reinstalls it: sudo boxmunge-server plugin remove {name}; then '
                              f'sudo boxmunge-server plugin install --source <reviewed source>.')
            if entry['phase'] != 'active':
                raise ValueError('Plugin must be active; recover its held 503. Root command: ' + plugin_install_command(entry, name))
            if not isinstance(release.get('publisher'), dict) or not release.get('image'):
                raise Refusal(f'Plugin {name} has no recorded image and publisher pin to verify an update against. '
                              f'Root reinstalls it after review: ' + plugin_install_command(entry, name))
            require_stable_platform(self.paths)
            return entries, entry
        if action == 'update':
            raise Refusal(f'Plugin {name} is a source plugin; plugin-update installs signed registry releases only. '
                          f'Ship a new source release with plugin-deploy {name} [--ref REF | --bundle FILE].')
        if entry['phase'] != 'active':
            raise ValueError('Plugin must be active; recover its held 503. Root command: ' + plugin_install_command(entry, name))
        if not release.get('nonce'):
            raise ValueError('this plugin was installed before redeploys existed; reinstall it from source as root to enable them')
        if not release.get('manifest_host'):
            raise ValueError('Plugin has no installed manifest host; reinstall it from source as root.')
        require_stable_platform(self.paths)
        return entries, entry

    def _spec(self, request, entry):
        release = entry['release']
        if _git(release):
            if 'bundle' in request:
                raise ValueError('A bundle is not the installed source; this plugin uses Git.')
            validate_git_url(release['source'])
            ref = request.get('ref', release.get('selector', {}).get('ref', release['ref']))
            if ref:
                valid_ref(ref)
            return {'git_url': release['source'], 'path': release['path'], 'ref': ref}
        if 'ref' in request:
            raise ValueError('A Git ref is not the installed source; this plugin uses bundles.')
        bundle = request.get('bundle', release.get('selector', {}).get('bundle', release['source']))
        valid_bundle(bundle)
        # The inbox name is only a selector. Plugin name + root's nonce bind
        # the transaction; the bundle hash is recorded as a content label.
        return {'bundle': bundle}

    def _identity(self, prepared, entry, spec, name):
        if prepared.manifest.get('schema_version') != 4:
            raise ValueError('Redeploy requires schema 4.')
        block = release_manifest(prepared.manifest)
        if block['name'] != name:
            raise IdentityRefusal('Manifest plugin.name differs from the installed plugin name.', NAME)
        if block['role'] != entry['release']['role']:
            raise IdentityRefusal('Manifest plugin.role differs from the installed role.', ROLE)
        if block['routes']['host'] != entry['release']['manifest_host']:
            raise IdentityRefusal('Manifest routes.host differs from the installed host.', CHANGE)
        expected_source = spec.get('git_url', spec.get('bundle'))
        if prepared.source != expected_source:
            raise IdentityRefusal('Fetched source differs from the installed source selector.', CHANGE)
        if _git(entry['release']) and spec['path'] != entry['release']['path']:
            raise IdentityRefusal('Source path differs from the installed source path.', CHANGE)

    def run_request(self, request, uid):
        artifact, journalled, entry, pulled = None, False, None, None
        revision, identity_refusal, deferred = None, False, False
        claimed_at = time.time()
        try:
            request = parse_request(json.dumps(request).encode())
            name = request['plugin']
            if self.intent_path.exists() or self.cleanup_path.exists():
                raise ValueError('An interrupted swap must be reconciled before a new request.')
            self.event(request, uid, 'accepted')
            with exclusive_lock(self.paths.config / 'plugins.lock'), project_lock(name, self.paths):
                entries = self.store.entries()
                entry = entries.get(name)
                try:
                    _, entry = self._entry(name, request['action'], entries)
                except ValueError as exc:
                    identity_refusal = entry is not None and not isinstance(exc, Refusal)
                    raise
                entry = copy.deepcopy(entry)
                try:
                    spec = self._spec(request, entry) if request['action'] == 'deploy' else None
                except ValueError:
                    identity_refusal = True
                    raise
                if request['action'] == 'rollback' and not entry['release'].get('previous'):
                    raise Refusal(f'Plugin {name} has no previous release to roll back to; nothing was changed.')
            ready = read_json(self.paths, self.ready_path, 'prepared plugin swap')
            if ready:
                if ready['request'] != request or ready['requester_uid'] != uid:
                    raise ValueError('Another prepared swap is waiting; wait and retry.')
                if time.time() - ready['claimed_at'] > 1800:
                    durable_unlink(self.ready_path)
                    raise ValueError('Claim is older than 30 minutes; submit a new request.')
                if entry != ready['entry']:
                    durable_unlink(self.ready_path)
                    raise ValueError('Registration changed while waiting for an upgrade; submit a new request.')
                target = ready['target']
                revision = revision_of(target)
                if request['action'] == 'update':
                    pulled = target['image']
            elif request['action'] == 'update':
                target = registry.prepare(entry, name, request['version'], self.backend.artifact)
                pulled = target['image']
                revision = revision_of(target)
                self.event(request, uid, 'verified', revision=revision)
            elif request['action'] == 'deploy':
                def check_prepared(prepared):
                    nonlocal revision, identity_refusal
                    revision = prepared.commit_or_sha256
                    try:
                        self._identity(prepared, entry, spec, name)
                    except ValueError:
                        identity_refusal = True
                        raise
                    if not _git(entry['release']) and 'bundle' not in request:
                        expected = entry['release'].get('selector', {}).get('sha256', entry['release']['commit_or_sha256'])
                        if revision != expected:
                            raise ValueError('Recorded bundle sha256 differs; pass --bundle explicitly to select this content.')
                try:
                    artifact = build_source(self.paths, name, spec,
                        before_build=check_prepared, lock_during_build=False)
                except ValueError as exc:
                    # Manifest identity validation can refuse before check_prepared.
                    if isinstance(exc, IdentityRefusal) or str(exc) in (
                        'Plugin name differs from its project. Ask its publisher to fix the release manifest.',
                        'plugin.role must be ui, assistant or service.',
                    ):
                        identity_refusal = True
                    raise
                self._identity(artifact, entry, spec, name)
                revision = artifact.commit_or_sha256
                self.event(request, uid, 'built', revision=revision)
                target = {**entry['release'], 'ref': artifact.ref, 'commit_or_sha256': revision,
                          'image_id': artifact.image_id, 'version': artifact.version, 'previous': None,
                          'selector': ({'ref': spec['ref']} if _git(entry['release']) else
                                       {'bundle': spec['bundle'], 'sha256': revision})}
            else:
                target = copy.deepcopy(entry['release']['previous'])
                revision = revision_of(target)
            try:
                scan_gate(self.paths, name, self.image_id(target))
            except Exception as exc:
                if request['action'] != 'update':
                    raise
                if isinstance(exc, PluginScanIncomplete):
                    raise Refusal(f'The scan of release {request["version"]} did not complete ({str(exc).rstrip(". ")}). '
                                  f'Nothing was changed: {name} keeps running its installed release. Retry '
                                  f'plugin-update in a few minutes; boxmunge security scan shows whether the scanner works.') from exc
                raise Refusal(f'{str(exc).rstrip(". ")}. Nothing was changed: {name} keeps running its installed '
                              f'release. Run plugin-update again once the publisher ships a fixed release.') from exc
            if not ready:
                write_json(self.paths, self.ready_path, {'entry': entry, 'target': target, 'request': request,
                           'requester_uid': uid, 'claimed_at': claimed_at}, 'prepared plugin swap')
            with upgrade_section(self.paths), exclusive_lock(self.paths.config / 'plugins.lock'), project_lock(name, self.paths):
                entries, current = self._entry(name, request['action'])
                if current != entry:
                    durable_unlink(self.ready_path)
                    raise ValueError('Registration changed during the build (nonce or revision); submit a new request.')
                journalled = True
                result = self.swap(request, uid, entries, entry, target)
                if self.ready_path.exists():
                    durable_unlink(self.ready_path)
            return result
        except UpgradeBusy:
            deferred = True
            if self.spool:
                self.spool.deferred.add(request['id'])
                self.spool.progress(request['id'], 'waiting for an upgrade to finish', plugin=name)
            return None
        except Exception as exc:
            if self.intent_path.exists() or self.cleanup_path.exists():
                return None
            if self.ready_path.exists():
                durable_unlink(self.ready_path)
            status = 'failed' if journalled else 'refused'
            if journalled and artifact is not None and not self.intent_path.exists() and not self.cleanup_path.exists():
                with exclusive_lock(self.paths.config / 'plugins.lock'), project_lock(request['plugin'], self.paths):
                    current = self.store.entries().get(request['plugin'], {}).get('release', {})
                    pins = {current.get('image_id'), (current.get('previous') or {}).get('image_id')}
                    if artifact.image_id not in pins:
                        journalled = False
            reason = str(exc)[:4096]
            if (entry is not None and request.get('action') == 'deploy' and 'bundle' not in request
                    and entry['release'].get('kind') == 'source' and not _git(entry['release'])
                    and (isinstance(exc, FileNotFoundError) or isinstance(exc, subprocess.CalledProcessError)
                         and 'No such file or directory' in (exc.stderr or ''))):
                bundle = self._spec(request, entry)['bundle']
                reason = f'Recorded bundle {bundle} is absent; upload it again or pass --bundle FILE explicitly.'
            pulled = pulled or getattr(exc, 'pulled', None)
            if pulled is not None and not journalled:
                reason += self._discard_pulled(request['plugin'], pulled)
            if identity_refusal and 'Root command:' not in reason:
                reason = reason.rstrip('. ') + '. ' + identity_refusal_hint(entry, name, getattr(exc, 'kind', None), request)
            elif not journalled and not identity_refusal and entry is not None and not isinstance(exc, Refusal):
                reason += self._retry_hint(reason, request, entry)
            try:
                self.event(request, uid, status, reason, revision)
            except Exception as log_error:
                status = 'failed'
                reason += f'; audit log could not record the outcome: {log_error}'
            return self.result(request, uid, status, reason, revision)
        finally:
            if artifact is not None and artifact.resources is not None and not journalled and not deferred:
                artifact.resources.cleanup()

    def result(self, request, uid, status, reason, revision=None, *, cleanup_marker=None):
        if not SCAN_IMPLEMENTED:
            reason = reason + '\n' + SCAN_NOTICE
        result = {'id': request['id'], 'plugin': request.get('plugin'), 'status': status,
                  'reason': reason, 'requester_uid': uid, 'commit_or_sha256': revision,
                  'finished': datetime.now(timezone.utc).isoformat()}
        if cleanup_marker:
            result['cleanup_marker'] = cleanup_marker
        if self.spool:
            existing = self.spool.result(request['id'])
            if existing is not None:
                if all(existing.get(key) == result.get(key) for key in ('plugin', 'status', 'reason', 'commit_or_sha256')):
                    return existing
                result.update(id=secrets.token_hex(8), follow_up_to=request['id'])
            self.spool.finish(result['id'], result, notify=False)
        return result

    @staticmethod
    def _retry_hint(reason, request, entry):
        if any(word in reason.lower() for word in ('busy', 'another', 'rate limit')):
            return '; wait and retry.'
        if request.get('action') == 'update':
            return '; check the version is published and signed, then retry plugin-update.'
        if registry.is_registry(entry['release']):
            return '; fix the cause, then retry plugin-rollback.'
        return '; fix the source and retry with --bundle or --ref.'

    def image_id(self, release):
        """The local image ID a release starts: recorded for source, resolved for a registry digest."""
        return release['image_id'] if release.get('kind') == 'source' else registry.local_image(release['image'])

    def _discard_pulled(self, name, image):
        """Remove a refused registry pull unless the registration still pins it."""
        try:
            current = self.store.entries().get(name, {}).get('release', {})
            if image in (current.get('image'), (current.get('previous') or {}).get('image')):
                return ''
            from boxmunge.plugin_images import _remove
            _remove('image', image)
            return ''
        except Exception as exc:
            return f'; the refused image {image} could not be removed ({exc}); remove it with docker image rm as root'

    def scan(self, name, image):
        return scan_gate(self.paths, name, image)

    def record_scan(self, name, scan):
        from boxmunge.cve.scan_state import write_scan_state
        write_scan_state(self.paths.project_scan_state(name), decisions=scan.decisions,
                         basis=scan.basis, stopped_reason=scan.stopped_reason,
                         unscanned=tuple(scan.incomplete_reasons()))

    def prune(self, name, release, images=()):
        if release is not None and registry.is_registry(release):
            registry.prune(name, release, images)
        else:
            prune_images(self.paths, name, release)


def run_runner(paths):
    from boxmunge.as_deploy import deploy_account
    if os.geteuid() != 0:
        raise PermissionError('Plugin runner must run as root.')
    def record_refusal(result):
        if result['status'] in ('refused', 'failed'):
            from boxmunge.plugin_lifecycle import redeploy_event
            redeploy_event(paths, {'plugin': result.get('plugin'), 'id': result['id']},
                           result.get('requester_uid'), result['status'], result['reason'])
    spool = Spool(paths, on_result=record_refusal)
    spool.initialize()
    from boxmunge.plugin_scratch import sweep_startup
    sweep_startup(paths)
    runner = Runner(paths, None, spool=spool)
    if drain_queue(paths, runner, spool, {0, deploy_account().pw_uid}):
        # Leave every lock before spacing path activations below the start limit.
        time.sleep(35)
    return 0


def reconcile_bounded(runner):
    for delay in (0, 20, 40, 60):
        if delay:
            time.sleep(delay)
        try:
            from boxmunge.plugin_runner_lock import runner_lock
            with runner_lock(runner.paths):
                runner.reconcile()
                if not runner.intent_path.exists() and not runner.cleanup_path.exists():
                    return True
        except UpgradeBusy:
            return False
        except Exception as exc:
            print(f'Plugin reconciliation will retry: {exc}')
    return False


def drain_queue(paths, runner, spool, allowed_uids):
    from boxmunge.plugin_runner_lock import runner_lock
    spool.claimed_count = 0
    try:
        with runner_lock(paths):
            spool.expire()
        while spool.claimed_count < 64:
            if not reconcile_bounded(runner):
                return True
            with runner_lock(paths):
                # Recheck after reacquiring serialization; another drain may have run.
                if runner.intent_path.exists() or runner.cleanup_path.exists():
                    continue
                ready = read_json(paths, runner.ready_path, 'prepared plugin swap')
                if ready:
                    result = runner.run_request(ready['request'], ready['requester_uid'])
                    if result is None:
                        return True
                spool.interrupted()
                claims = spool.claims(limit=64 - spool.claimed_count)
                try:
                    item = next(claims, None)
                    if item is None:
                        break
                    rid, request, uid = item
                    if uid not in allowed_uids:
                        spool.finish(rid, {'plugin': request['plugin'], 'status': 'refused',
                                          'reason': 'Only deploy or root may request plugin changes.', 'requester_uid': uid})
                    elif runner.run_request(request, uid) is None:
                        spool.deferred.add(rid)
                        return True
                finally:
                    claims.close()
        if not reconcile_bounded(runner):
            return True
        with runner_lock(paths):
            with spool.directory(spool.queue, 0o1730) as queue, spool.directory(spool.processing, 0o700) as held:
                return bool(os.listdir(queue) or os.listdir(held))
    finally:
        spool.summarize_malformed()


def record_refusal(paths, result):
    from boxmunge.plugin_lifecycle import redeploy_event
    redeploy_event(paths, {'plugin': result.get('plugin'), 'id': result['id']},
                   result.get('requester_uid'), result['status'], result['reason'])


def remove_source_resources(paths, name, release):
    from boxmunge import plugin_images, project_builder
    from boxmunge.fs_nofollow import unlink_nofollow
    if release.get('kind') != 'source':
        return
    plugin_images.prune_images(paths, name, release, remove=True)
    project_builder.remove(name)
    unlink_nofollow(paths.upgrade_root / f'plugin-build-{name}.time', missing_ok=True)
    spool = Spool(paths, on_result=lambda result: record_refusal(paths, result))
    spool.cancel(name)
