# SPDX-License-Identifier: Apache-2.0
"""Audited plugin lifecycle. The backend supplies Docker, DNS and host wiring."""
from dataclasses import asdict

from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.fileutil import exclusive_lock, project_lock
from boxmunge.paths import validate_project_name
from boxmunge.plugin_manifest import validate, release_manifest
from boxmunge.plugin_store import PluginStore, allocate_uid, require_stable_platform
from boxmunge.ui_config import validate_host
from boxmunge.ulid import generate_ulid


class PluginManager:
    def __init__(self, paths, backend, *, store=None):
        self.paths, self.backend = paths, backend
        self.store = store or PluginStore(paths)
        self.audit = AuditLog(paths.audit_log, create=False)

    def install(self, source, version, publisher, *, host=None, confirm_all=False):
        require_stable_platform(self.paths)
        metadata = {"source": source, "version": version, "host": host}
        with exclusive_lock(self.paths.config / "plugins.lock"):
            self.audit.append(audit_record("operator:supervisor", "plugin.install", "accepted", params=metadata))
            entries, name, published = {}, None, False
            try:
                self.store.initialize()
                entries = self.store.entries()
                artifact = self.backend.artifact(source, version, publisher)
                block = release_manifest(artifact["manifest"])
                name = block["name"]
                if artifact["manifest"].get("project") != name:
                    raise ValueError("Plugin name differs from its project name. Ask its publisher to fix the manifest.")
                if block["projects"] == "all" and not confirm_all:
                    raise ValueError("Plugin requests all projects. Inspect its publisher and rerun with --confirm-all-projects if intended.")
                previous = entries.get(name)
                if previous and previous["release"]["publisher"] != asdict(publisher):
                    raise ValueError("Plugin publisher differs from the installed pin. Remove and review the plugin before changing its publisher.")
                ui_host = validate_host(host or (previous["host"] if previous else self.backend.default_host(block)))
                if any(record["host"] == ui_host for other, record in entries.items() if other != name):
                    raise ValueError("UI host already belongs to another plugin. Choose a different --host.")
                self.backend.preflight(ui_host)
                uid = previous["uid"] if previous else allocate_uid(entries)
                with project_lock(name, self.paths):
                    entry = {"revision": generate_ulid(), "grant": block["grant"], "projects": block["projects"],
                        "host": ui_host, "uid": uid, "phase": "installing",
                        "release": {"image": artifact["image"], "version": version, "publisher": asdict(publisher), "role": block["role"]}}
                    entries[name] = entry
                    self.store.write(entries)  # not admitted while host state is incomplete
                    published = True
                    self.backend.provision(name, entry, artifact["manifest"])
                    self.backend.activate(name, entry, entries)
                    entry["phase"] = "active"
                    self.store.write(entries)
                    self.backend.refresh(name, entry)
            except BaseException:
                if published:
                    entries[name]["phase"] = "failed"
                    self.store.write(entries)
                outcome(self.audit, self.paths, "operator:supervisor", "plugin.install", "failed", metadata)
                raise
            outcome(self.audit, self.paths, "operator:supervisor", "plugin.install", "succeeded", metadata)
            return {"name": name, **entry}

    def grants(self, name, tier, projects, *, confirm_all=False):
        validate_project_name(name)
        # Reuse the exact manifest grant validation, including assistant rules.
        validate({"name": name, "api": ">=1.0,<2.0", "grant": tier, "projects": projects,
                  "role": "ui", "routes": {"host": "ui"}})
        if projects == "all" and not confirm_all:
            raise ValueError("Grant for all projects needs --confirm-all-projects.")
        with exclusive_lock(self.paths.config / "plugins.lock"):
            entries = self.store.entries()
            if name not in entries or entries[name]["phase"] != "active":
                raise ValueError("Plugin is not active. Inspect plugin list and complete its install first.")
            if entries[name]["release"]["role"] == "assistant" and tier != "observe":
                raise ValueError("Assistant plugins may receive observe only.")
            metadata = {"plugin": name, "grant": tier, "projects": projects}
            self.audit.append(audit_record("operator:supervisor", "plugin.grants", "accepted", params=metadata))
            try:
                entries[name].update(grant=tier, projects=projects, revision=generate_ulid())
                self.store.write(entries)  # revokes old jobs before restarting a daemon
                self.backend.refresh(name, entries[name])
            except BaseException:
                outcome(self.audit, self.paths, "operator:supervisor", "plugin.grants", "failed", metadata)
                raise
            outcome(self.audit, self.paths, "operator:supervisor", "plugin.grants", "succeeded", metadata)

    def remove(self, name):
        validate_project_name(name)
        with exclusive_lock(self.paths.config / "plugins.lock"), project_lock(name, self.paths):
            entries = self.store.entries()
            if name not in entries:
                raise ValueError("Plugin is not installed. Use plugin list to find its name.")
            metadata = {"plugin": name}
            self.audit.append(audit_record("operator:supervisor", "plugin.remove", "accepted", params=metadata))
            try:
                entries[name].update(phase="removing", revision=generate_ulid())
                self.store.write(entries)  # deny all new reads/jobs before teardown
                self.backend.remove(name, entries[name], entries)
                del entries[name]
                self.store.write(entries)
            except BaseException:
                outcome(self.audit, self.paths, "operator:supervisor", "plugin.remove", "failed", metadata)
                raise
            outcome(self.audit, self.paths, "operator:supervisor", "plugin.remove", "succeeded", metadata)

    def heal(self):
        with exclusive_lock(self.paths.config / "plugins.lock"):
            entries = self.store.entries()
            self.audit.append(audit_record("operator:supervisor", "plugin.heal", "accepted", params={}))
            try:
                for name, entry in entries.items():
                    if entry["phase"] != "active":
                        raise ValueError(f"Plugin {name} is {entry['phase']}. Retry its install or removal first.")
                    with project_lock(name, self.paths):
                        self.backend.provision(name, entry, {"plugin": {"name": name, "api": ">=1.0,<2.0",
                            "role": entry["release"]["role"], "grant": entry["grant"], "projects": entry["projects"],
                            "routes": {"host": "ui"}}})
                        self.backend.activate(name, entry, entries)
            except BaseException:
                outcome(self.audit, self.paths, "operator:supervisor", "plugin.heal", "failed", {})
                raise
            outcome(self.audit, self.paths, "operator:supervisor", "plugin.heal", "succeeded", {})
