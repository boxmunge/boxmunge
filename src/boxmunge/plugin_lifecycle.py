# SPDX-License-Identifier: Apache-2.0
"""Plugin changes record safe source locations and require consent before builds.

Source fetches use credential-free SSH/HTTPS URLs and deploy's SSH identity.
Consent names the copied source, revision, plugin, role and host before any
Dockerfile runs. The backend supplies Docker, DNS and host wiring.
"""
import os
import secrets
import sys
from dataclasses import asdict
from contextlib import nullcontext

from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.fileutil import exclusive_lock, project_lock, registry_lock
from boxmunge.paths import validate_project_name
from boxmunge.plugin_manifest import release_manifest
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_notices import existing_consent_notice, removal_consent_notice
from boxmunge.plugin_publisher import for_version
from boxmunge.plugin_heal_check import record_problem
from boxmunge.plugin_store import PluginStore, allocate_uid, require_stable_platform
from boxmunge.ui_config import validate_host
from boxmunge.ulid import generate_ulid


class InstallFailed(ValueError):
    """An install failed after its registration was published (see retained)."""


def retained(name, exc, withdrawn=None, *, set_up_auth=False):
    """What a failed install leaves, and the two ways on. The registration
    keeps its UID and data volume, so a retry is an update and nothing the
    plugin stored is lost; removal is explicit. `withdrawn`: why stopping
    the plugin failed, or None when it is stopped and unrouted."""
    cause = str(exc) if isinstance(exc, (ValueError, OSError)) else f"{type(exc).__name__}: {exc}"
    state = ("its container is stopped and its UI host answers 503" if withdrawn is None else
             f"stopping it failed too ({withdrawn.rstrip('.')}), so its container may still run and "
             f"its UI host may still reach it until it is removed")
    return (f"{cause.rstrip('.')}. Plugin {name} stays registered as failed and its API refuses "
            f"every call; {state}. Its UID, project files and data volume are kept. Fix the cause, "
            f"then run the same plugin install again, which completes it as an update; or remove it "
            f"with sudo boxmunge-server plugin remove {name} (add --purge to delete its data volume)."
            + (" The auth host is now set up, so a retried plugin install must not pass --auth-host." if set_up_auth else ""))


class PluginManager:
    def __init__(self, paths, backend, *, store=None):
        self.paths, self.backend = paths, backend
        self.store = store or PluginStore(paths)
        self.audit = AuditLog(paths.audit_log, create=False)

    def install(self, source, version=None, publisher=None, *, host=None,
                confirm_operate=False, confirm=None, data_limit_bytes=None, before_changes=None,
                repair_failed=False):
        """Confirm source builds before changes; access comes from consent stores.

        confirm_operate is the existing source-build --yes switch.
        repair_failed reinstalls a registered plugin whose last install
        failed: it is down already, so upgrade probation does not hold the
        retry back (remapping must still be committed). Refused for any
        other plugin.
        """
        source_kind = isinstance(source, dict)
        if source_kind:
            from boxmunge.plugin_source import validate_source
            validate_source(source)
        if repair_failed:
            from boxmunge.userns.requirement import require_remap_committed
            require_remap_committed(self.paths)
        else:
            require_stable_platform(self.paths)
        # Stored: the stable publisher pin. Verified: that pin at this version's tag.
        signer = None if source_kind else for_version(publisher, version)
        metadata = {"source": source, "version": version, "host": host}

        with exclusive_lock(self.paths.config / "plugins.lock"):
            self.audit.append(audit_record("operator:supervisor", "plugin.install", "accepted", params=metadata))
            entries, name, published, set_up = {}, None, False, False
            built, pulled = None, None
            try:
                if not source_kind:
                    self.store.initialize()
                entries = self.store.entries() if os.path.lexists(self.store.path) else {}
                if source_kind:
                    from boxmunge.plugin_source import build_source
                    confirmed = False
                    def confirm_source(prepared):
                        nonlocal confirmed
                        validate_source({'git_url' if 'git_url' in source else 'bundle': prepared.source})
                        block = release_manifest(prepared.manifest)
                        name = block['name']
                        if prepared.manifest.get('project') != name:
                            raise ValueError('Plugin name differs from its project name.')
                        previous = entries.get(name)
                        if previous:
                            release = previous['release']
                            if release.get('kind', 'registry') != 'source':
                                raise ValueError('Plugin source kind differs from its registration. Remove it before changing its source kind.')
                            validate_source({'bundle': release['source']})
                            if release['source'] != prepared.source or release['path'] != source.get('path', '.'):
                                raise ValueError('Plugin source URL or path differs from its registration. Remove it before changing its source.')
                        ui_host = validate_host(host or (previous['host'] if previous else self.backend.default_host(block)))
                        print(f"Source {prepared.source}, commit or sha256 {prepared.commit_or_sha256}. "
                              f"Plugin {name}: role {block['role']}, host {ui_host}.")
                        if not confirm_operate and (confirm is None or not confirm('plugin install', timeout=300)):
                            raise ValueError('Source plugin installation was not confirmed. Rerun with --yes if intended.')
                        confirmed = True
                    built = build_source(self.paths, None, source, confirm_source)
                    validate_source({'git_url' if 'git_url' in source else 'bundle': built.source})
                    if not confirmed:
                        raise ValueError('Source build did not obtain operator confirmation before building.')
                    self.store.initialize()
                    artifact = {"manifest": built.manifest, "image": built.image_id}
                    version = built.version
                else:
                    artifact = self.backend.artifact(source, version, signer)
                    pulled = artifact["image"]
                block = release_manifest(artifact["manifest"])
                if block["ignored_grant"]:
                    print("plugin.grant is ignored for access; access comes from box policy and project consent.")
                name = block["name"]
                if artifact["manifest"].get("project") != name:
                    raise ValueError("Plugin name differs from its project name. Ask its publisher to fix the manifest.")
                previous = entries.get(name)
                if repair_failed and (previous is None or previous["phase"] != "failed"):
                    raise ValueError(f"Plugin {name} is not a failed install; it waits for upgrade probation to finish.")
                kind = "source" if source_kind else "registry"
                if previous and previous["release"].get("kind", "registry") != kind:
                    raise ValueError("Plugin source kind differs from its registration. Remove the plugin before changing its source kind.")
                if previous and not source_kind and previous["release"]["publisher"] != asdict(publisher):
                    raise ValueError("Plugin publisher differs from the installed pin. Remove and review the plugin before changing its publisher.")
                from boxmunge.plugin_storage import DEFAULT_LIMIT, limit
                data_limit_bytes = limit(data_limit_bytes if data_limit_bytes is not None else
                                         (previous or {}).get("data_limit_bytes", DEFAULT_LIMIT))
                granted = {key: previous[key] for key in ("grant", "all") if key in previous} if previous else {"grant": {name: "observe"}}
                security_view = (previous or {}).get("security_view", False)
                ui_host = validate_host(host or (previous["host"] if previous else self.backend.default_host(block)))
                if source_kind:
                    if previous and any(previous["release"][key] != value for key, value in
                                        (("source", built.source), ("path", source.get("path", ".")))):
                        raise ValueError("Plugin source URL or path differs from its registration. Remove it before changing its source.")
                if any(record["host"] == ui_host for other, record in entries.items() if other != name):
                    raise ValueError("UI host already belongs to another plugin. Choose a different --host.")
                from boxmunge.platform_names import locked_platform_projects, require_plugin_names
                require_plugin_names(self.paths, name, installed_plugins=entries)
                self.backend.preflight(ui_host)
                if not source_kind:
                    self._scan_registry(name, version, artifact["image"], previous)
                BoxConsent.create_empty(self.paths)
                if previous is None:
                    existing_consent_notice(self.paths, name)
                if source_kind:
                    print("Downgrade: remove source plugins before rolling back to 0.13.0.")
                if before_changes is not None:
                    before_changes()
                    set_up = True
                uid = previous["uid"] if previous else allocate_uid(entries)
                release = ({"kind": "source", "source": built.source, "path": source.get("path", "."),
                            "ref": built.ref, "commit_or_sha256": built.commit_or_sha256,
                            "image_id": built.image_id, "version": built.version, "previous": None,
                            "role": block["role"], "nonce": (previous or {}).get("release", {}).get("nonce") or secrets.token_hex(16),
                            "manifest_host": block["routes"]["host"]} if source_kind else
                           {"image": artifact["image"], "version": version, "publisher": asdict(publisher), "role": block["role"]})
                with project_lock(name, self.paths):
                    entry = {"revision": generate_ulid(), **granted,
                        "host": ui_host, "uid": uid, "security_view": security_view, "phase": "installing", "data_limit_bytes": data_limit_bytes,
                        "release": release}
                    with locked_platform_projects(self.paths), registry_lock(self.paths):
                        require_plugin_names(self.paths, name, installed_plugins=entries)
                        self.backend.check_provision(name, entry, artifact["manifest"])
                        # Before registration: a ledger failure refuses with
                        # nothing changed and never withdraws the running UI.
                        self.backend.record_ledger(name, entry)
                        entries[name] = entry
                        self.store.write(entries)  # pending names are visible to deploy admission
                        published = True
                    if previous and previous['host'] != ui_host:
                        self._end_sessions(previous['host'], reason='plugin host changed')
                    self.backend.provision(name, entry, artifact["manifest"])
                    if entry['release'].get('kind') == 'source':
                        from boxmunge.commands.quarantine_gate import scan_plugin_image
                        scan_plugin_image(self.paths, name, entry['release']['image_id'])
                    self.backend.activate(name, entry, entries)
                    if previous is None:   # a reinstall or heal says nothing about the plugin's age
                        from boxmunge.first_deployed import stamp_first_deployed
                        stamp_first_deployed(self.paths, name)
                    if source_kind:
                        from boxmunge.plugin_admission import admit
                        admit(self.paths, name, entry['release']['image_id'])
                    entry["phase"] = "active"
                    self.store.write(entries)
                    self.backend.refresh(name, entry)
            except BaseException as exc:
                if built is not None and built.resources is not None and not published:
                    built.resources.cleanup()
                pulled = pulled or getattr(exc, "pulled", None)
                if pulled is not None and not published:
                    self._discard(pulled, entries)
                if published:
                    entries[name]["phase"] = "failed"
                    self.store.write(entries)
                outcome(self.audit, self.paths, "operator:supervisor", "plugin.install", "failed", metadata)
                if published and isinstance(exc, Exception):
                    raise InstallFailed(retained(name, exc, self._withdraw(name, entries),
                                                 set_up_auth=set_up)) from exc
                if published:
                    reason = self._withdraw(name, entries)  # interrupted: best effort, then re-raise
                    if reason is not None:
                        print(f"WARNING: Plugin {name} could not be stopped after the interruption ({reason}); "
                              f"run plugin install again or plugin remove {name} over SSH.", file=sys.stderr)
                raise
            outcome(self.audit, self.paths, "operator:supervisor", "plugin.install", "succeeded", metadata)
            return {"name": name, **entry}

    def _scan_registry(self, name, version, image, previous):
        """The pre-start scan gate plugin-update uses, before anything changes."""
        from boxmunge.plugin_registry_update import scan_refusal
        try:
            self.backend.scan_registry_image(name, image)
        except Exception as exc:
            unchanged = (f"Nothing was changed: {name} keeps running its installed release." if previous
                         else "Nothing was installed.")
            raise ValueError(scan_refusal(exc, version, unchanged, "the same plugin install")) from exc

    def _discard(self, image, entries):
        """Refused before registration: drop the pull unless a registration pins
        it. A failed removal is reported and never replaces the install's error."""
        try:
            self.backend.discard_registry_image(image, [entry["release"] for entry in entries.values()])
        except Exception as exc:  # reported here; the install's own error is raised by the caller
            print(f"WARNING: the refused image {image} could not be removed ({type(exc).__name__}: {exc}); "
                  f"remove it with sudo docker image rm {image} once nothing uses it.", file=sys.stderr)

    def _end_sessions(self, host, *, reason='plugin removed'):
        """Sign out every browser session on a plugin host being removed."""
        from boxmunge.api import root_state
        from boxmunge.api.sessions import Sessions
        from boxmunge.api.wall_sessions import WallSessions
        walls = WallSessions.live(self.paths)
        with root_state.lock(walls.lock):
            if os.path.lexists(root_state.path(self.paths, "ui-sessions.json")):
                # Removal needs no proof key: it only deletes session records.
                Sessions(self.paths, bytes(32), credential_active=lambda _: True).end_host(host)
            walls._end_host(host, reason)

    def _withdraw(self, name, entries):
        """Stop and unroute a plugin whose install failed: None, or why not."""
        try:
            self.backend.withdraw(name, entries[name], entries)
        except Exception as exc:  # reported in the install's error, which names the way out
            return f"{type(exc).__name__}: {exc}"
        return None

    def remove(self, name, *, purge=False):
        # No paths: this is the plugin's own name, which install never grandfathers.
        validate_project_name(name)
        from boxmunge.plugin_runner_lock import runner_lock
        with runner_lock(self.paths, timeout=120, plugin=name), exclusive_lock(self.paths.config / "plugins.lock"), project_lock(name, self.paths):
            entries = self.store.entries()
            if name not in entries:
                from boxmunge.plugin_removal import finish_unregistered
                finished = finish_unregistered(self.paths, name, purge)
                if finished is not None:
                    outcome(self.audit, self.paths, "operator:supervisor", "plugin.remove", "succeeded", {"plugin": name, "purge": purge})
                    return finished
                raise ValueError("Plugin is not installed. Use plugin list to find its name.")
            purged = purge and "data_limit_bytes" in entries[name]
            metadata = {"plugin": name, "purge": purge}
            self.audit.append(audit_record("operator:supervisor", "plugin.remove", "accepted", params=metadata))
            try:
                source = entries[name]["release"].get("kind") == "source"
                from boxmunge.plugin_source import _build_lock
                with _build_lock(self.paths) if source else nullcontext():
                    if entries[name]['phase'] != 'removing':
                        entries[name].update(phase="removing", revision=generate_ulid())
                    self.store.write(entries)  # deny all new reads/jobs before teardown
                    removal_consent_notice(self.paths, name)
                    self._end_sessions(entries[name]["host"])
                    from boxmunge.api import plugin_wall
                    plugin_wall.remove(self.paths, name)
                    options = {"purge": True} if purge else {}
                    if source:
                        from boxmunge.plugin_redeploy import remove_source_resources
                        options["before_retire"] = lambda: remove_source_resources(self.paths, name, entries[name]["release"])
                    self.backend.remove(name, entries[name], entries, **options)
                    del entries[name]
                    self.store.write(entries)
                    from boxmunge.plugin_removal import clear
                    clear(self.paths, name)
                    if source:
                        from boxmunge.plugin_admission import forget
                        forget(self.paths, name)
            except BaseException:
                outcome(self.audit, self.paths, "operator:supervisor", "plugin.remove", "failed", metadata)
                raise
            outcome(self.audit, self.paths, "operator:supervisor", "plugin.remove", "succeeded", metadata)
            return purged

    def heal(self, *, republish_ui=True):
        problems = []
        with exclusive_lock(self.paths.config / "plugins.lock"):
            entries = self.store.entries()
            # Heal routes active plugins only; every other registration keeps
            # its host as a held site (an interrupted install shows as failed).
            rendered = False
            routing = {name: entry if entry["phase"] != "installing" else {**entry, "phase": "failed"}
                       for name, entry in entries.items()}
            for name, entry in entries.items():
                if entry["phase"] != "active":
                    problems.append(f"Plugin {name} is {entry['phase']}; complete its install or removal over SSH.")
                    continue
                metadata = {"plugin": name}
                try:
                    problem = record_problem(name, entry, self.backend.image_present)
                except Exception as exc:  # one plugin's failed check never stops heal for the others
                    problems.append(f"Plugin {name} was skipped: its record or image could not be checked "
                                    f"({type(exc).__name__}: {exc}). Retry plugin heal over SSH once Docker answers.")
                    continue
                if problem:
                    problems.append(problem)
                    continue
                try:
                    self.audit.append(audit_record("operator:supervisor", "plugin.heal", "accepted", params=metadata))
                    with project_lock(name, self.paths):
                        if "data_limit_bytes" not in entry:
                            from boxmunge.plugin_storage import DEFAULT_LIMIT
                            entry["data_limit_bytes"] = DEFAULT_LIMIT
                            self.store.write(entries)
                        self.backend.record_ledger(name, entry)
                        self.backend.provision(name, entry, {"schema_version": 4, "project": name,
                            "plugin": {"name": name, "api": ">=1.0,<2.0", "role": entry["release"]["role"],
                            "routes": {"host": "ui"}}})
                        if entry['release'].get('kind') == 'source':
                            self._heal_scan(name, entry, problems)
                        self.backend.activate(name, entry, routing)
                        rendered = True
                    outcome(self.audit, self.paths, "operator:supervisor", "plugin.heal", "succeeded", metadata)
                except Exception as exc:
                    try:
                        outcome(self.audit, self.paths, "operator:supervisor", "plugin.heal", "failed", metadata)
                    except Exception:
                        pass  # the aggregate report still names this plugin
                    problems.append(f"Plugin {name} could not be healed: {type(exc).__name__}: {str(exc).rstrip('.')}. Retry plugin heal over SSH.")
            if entries and not rendered:
                try:  # no activation wrote them: still render held sites and the auth host
                    self.backend.reroute(routing)
                except Exception as exc:
                    problems.append(f"The UI routes could not be written: {type(exc).__name__}: {exc}. "
                                    "Retry plugin heal over SSH.")
            if republish_ui:
                from boxmunge.plugin_host import republish_ui_sites
                try:
                    republish_ui_sites(self.paths, routing)
                except Exception as exc:
                    problems.append(f"The UI sites could not be republished: {type(exc).__name__}: {exc}. "
                                    "Retry plugin heal over SSH.")
            if problems:
                from boxmunge.plugin_report import report
                report(self.paths, problems)
        return problems

    def _heal_scan(self, name, entry, problems):
        from boxmunge.commands.quarantine_gate import scan_plugin_image
        from boxmunge.plugin_admission import admit, admitted_image, scan_warning
        image = entry['release']['image_id']
        previous = admitted_image(self.paths, name)
        new = previous is not None and previous != image
        warning = (f'Plugin {name}: admitted image unknown; keeping the registered image running. '
                   'Run boxmunge security scan; ship fixes with plugin-deploy.' if previous is None else None)
        try:
            scan_plugin_image(self.paths, name, image)
        except Exception as exc:
            result = f'{type(exc).__name__}: {exc}'
            if new:
                raise ValueError(f'new image scan refused: {result}. Run boxmunge security scan; '
                                 'ship a fixed image with plugin-deploy, then retry plugin heal') from exc
            warning = (f'Plugin {name}: {"admitted image unknown; " if previous is None else ""}'
                       f'heal scan alert: {result}; keeping the admitted image running. '
                       'Run boxmunge security scan; ship fixes with plugin-deploy.')
        else:
            if new or previous is None:
                admit(self.paths, name, image)
            warning = None  # a clean scan admits an image with no record and clears the unknown-image notice
        try:
            scan_warning(self.paths, name, warning)
        except Exception as exc:
            problems.append(f'Plugin {name}: heal scan report could not be saved: {exc}. '
                            'Run sudo boxmunge-server plugin heal to retry reporting.')
        if warning:
            problems.append(warning)
            try:
                self.audit.append(audit_record('operator:supervisor', 'plugin.heal.scan', 'failed',
                                               params={'plugin': name, 'image': image, 'reason': warning}))
            except Exception as exc:
                problems.append(f'Plugin {name}: heal scan alert could not be logged: {exc}. '
                                'Run sudo boxmunge-server plugin heal to retry reporting.')


def redeploy_event(paths, request, uid, status, reason='', revision=None):
    """Record request ownership and source revision at every runner outcome."""
    if status in {'swapped', 'rolled_back'}:
        from boxmunge import plugin_policy
        from boxmunge.plugin_admission import admit
        name = request['plugin']
        entry = PluginStore(paths, owner=plugin_policy.OWNER).entries()[name]
        if entry['release'].get('kind') == 'source':  # admission records source images only
            admit(paths, name, entry['release']['image_id'])
    AuditLog(paths.audit_log, create=False).append(audit_record(
        f"uid:{uid}", "plugin.redeploy." + status,
        status if status in ("accepted", "refused", "failed") else "succeeded", params={
            "stage": status,
            "plugin": request.get("plugin"), "request_id": request.get("id"),
            "requester_uid": uid, "commit_or_sha256": revision, "reason": reason}))
