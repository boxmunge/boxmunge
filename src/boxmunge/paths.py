# SPDX-License-Identifier: Apache-2.0
"""Canonical path constants for boxmunge.

All paths are relative to a configurable root so tests can use a temp directory.
"""

import re
from pathlib import Path

# The self-test's canary project. No user project may have this name (the
# self-test deletes whatever it finds under it): validate_project_name refuses
# it even if a registry line names it, while BoxPaths (storage-level checks,
# used by the self-test itself) accepts it.
SELF_TEST_PROJECT = "boxmunge-selftest"

PLUGIN_PROJECT_STAGE = ".boxmunge-plugin-provision"

_VALID_PROJECT_NAME = re.compile(r'[a-z0-9][a-z0-9\-]{0,62}')

# Staging runs as the compose project `<project>-staging`, so a project
# whose own name ends in this suffix would share containers, networks and
# volumes with another project's staging copy. The suffix is reserved.
STAGING_SUFFIX = "-staging"

# Compose project names of the platform's own stacks (/opt/boxmunge/caddy
# and /opt/boxmunge/system, named after their directories). A project with
# one of these names would share that compose project, and its
# `up --remove-orphans` would remove the platform's containers.
# "boxmunge-idp" is the identity service stack (identity/service.py).
RESERVED_PROJECT_NAMES: frozenset[str] = frozenset({"caddy", "system", "boxmunge-idp"})

# The platform names its own containers, networks, compose projects and Caddy
# site files `boxmunge` or `boxmunge-<x>` (the gate, plugin UIs, the UI site
# file). A project's routed services join boxmunge-proxy as
# `<project>-<service>`, so a project in this name space could answer there
# under a platform name. New registrations reserve the whole namespace;
# already registered projects retain their names, checked for exact collisions.
PLATFORM_NAME = "boxmunge"


def is_platform_name(name: str) -> bool:
    """True for `boxmunge` and every `boxmunge-<x>`."""
    return name == PLATFORM_NAME or name.startswith(PLATFORM_NAME + "-")


class InvalidProjectName(ValueError):
    """A name that is not, or is no longer, a usable project name.

    A project created before a name was reserved (`<x>-staging`, `caddy`,
    `system`) can no longer be managed. Fleet loops treat this like any
    other unreadable per-project input (boxmunge.fleet): report the project
    loudly and carry on with the rest.
    """


def validate_project_name(name: str, *, paths=None) -> None:
    """Validate public admission, allowing registered legacy platform names.

    Omitting paths validates a new name. A box's registry can grandfather
    the platform prefix, but never traversal, reserved stacks or staging.
    """
    validate_storage_project_name(name)
    if is_platform_name(name):
        if paths is not None and name != SELF_TEST_PROJECT:
            from boxmunge.project_registry import is_registered
            if is_registered(name, paths):
                return
        raise InvalidProjectName(
            f"Invalid project name: {name!r}. Names starting with "
            f"'{PLATFORM_NAME}' are reserved for boxmunge's own containers and "
            f"networks. Choose another name, for example {name[len(PLATFORM_NAME):].lstrip('-') or 'app'!r}."
        )


def validate_storage_project_name(name: str) -> None:
    """Check path/snapshot syntax, including historical namespace names.

    Storage references do not create registrations. Public admission uses
    validate_project_name; new registrations always refuse platform names.
    """
    if not isinstance(name, str) or not _VALID_PROJECT_NAME.fullmatch(name):
        raise InvalidProjectName(
            f"Invalid project name: {name!r}. "
            f"Must be lowercase alphanumeric with hyphens, 1-63 chars."
        )
    if name in RESERVED_PROJECT_NAMES:
        raise InvalidProjectName(
            f"Invalid project name: {name!r}. It is reserved for a boxmunge "
            f"platform service. Choose another name."
        )
    if name.endswith(STAGING_SUFFIX):
        raise InvalidProjectName(
            f"Invalid project name: {name!r}. Names ending in "
            f"'{STAGING_SUFFIX}' are reserved: boxmunge runs the staging copy "
            f"of project '{name[:-len(STAGING_SUFFIX)]}' under that name. "
            f"Choose a name without the suffix."
        )


def _checked(name: str) -> str:
    """Return *name* unchanged after validate_storage_project_name.

    Every BoxPaths method that turns a project name into a path calls this,
    so no caller (CLI, MCP, TUI, timers) can resolve a path outside its
    project by passing "", ".", ".." or a name containing "/".
    """
    # Historical projects and the shipped canary use storage helpers directly.
    # Public admission separately checks registration for platform names.
    validate_storage_project_name(name)
    return name


DEFAULT_ROOT = Path("/opt/boxmunge")


class BoxPaths:
    """Resolve all boxmunge paths from a root directory."""

    def __init__(self, root: Path = DEFAULT_ROOT) -> None:
        self.root = root
        self.bin = root / "bin"
        self.config = root / "config"
        self.config_file = self.config / "boxmunge.yml"
        self.backup_key = self.config / "backup.key"
        # Mounted read-only into the system container at /config/rclone.
        self.rclone_config_dir = self.config / "rclone"
        self.rclone_config = self.rclone_config_dir / "rclone.conf"
        # The access file, and root's directory for its revocations. The
        # directory is outside config/ and state/, so that no stash, backup or
        # restore can bring an older one back (access.store).
        self.access_file = self.config / "access.yml"
        self.access_state = (Path("/var/lib/boxmunge/access") if root == DEFAULT_ROOT
                             else root / "access-state")
        self.access_tombstones = self.access_state / "access-tombstones.jsonl"
        self.access_marker = self.access_state / "migrated"
        self.access_requests = self.access_state / "requests.jsonl"
        # The owner's keys, as sshd reads them (access.keys_file).
        self.deploy_keys = (Path("/etc/boxmunge/ssh/deploy.keys") if root == DEFAULT_ROOT
                            else root / "etc-ssh" / "deploy.keys")
        self.version_file = self.config / "version"
        self.system = root / "system"
        self.system_compose = self.system / "compose.yml"
        self.caddy = root / "caddy"
        self.caddy_sites = self.caddy / "sites"
        # The UI's Caddy sites (sign-in and plugin dashboard hosts): root's
        # alone, unlike caddy_sites, which deploy writes (boxmunge.ui_sites).
        self.caddy_ui_sites = self.caddy / "ui-sites"
        self.caddyfile = self.caddy / "Caddyfile"
        self.projects = root / "projects"
        self.state = root / "state"
        self.plugin_requests = self.root / "spool" / "plugin-requests"
        self.health_state = self.state / "health"
        # Root's record of the checks only root can make, root:deploy 0640,
        # for deploy's health and doctor (root_health).
        self.root_health = self.state / "root-health.json"
        # Root's record of firewall drop counters, root:root 0600, for the
        # API worker's shield (firewall_drops.record); deploy cannot read it.
        self.firewall_drops = self.state / "firewall-drops.json"
        # Root's records for the API worker, root:root 0600 (root_records):
        # what the firewall drops (firewall_drops.detail) and the scheduled
        # jobs' states (scheduled_jobs.record).
        self.firewall_detail = self.state / "firewall-detail.json"
        self.scheduled_jobs = self.state / "scheduled-jobs.json"
        # The API worker's per-project CPU and traffic history, root:root
        # 0600 (host_metrics.usage_store).
        self.usage_history = self.state / "usage-history.json"
        self.deploy_state = self.state / "deploy"
        # Decrypted snapshots during a restore: outside every project (no
        # container mounts it), on the snapshots' disk rather than a tmpfs.
        self.restore_scratch = self.state / "restore-scratch"
        # Action API jobs: finished records and event logs here, every
        # unfinished (queued or running) record under queue/.
        self.jobs_dir = self.state / "jobs"
        self.jobs_queue = self.jobs_dir / "queue"
        # What the job runner found in queue/ that is not a job record.
        self.jobs_rejected = self.jobs_dir / "rejected"
        # Held shared by every running job, exclusively by the upgrade shim.
        self.jobs_gate = self.jobs_dir / "gate.lock"
        self.templates = root / "templates" / "project"
        self.docs = root / "docs"
        self.logs = root / "logs"
        self.log_file = self.logs / "boxmunge.log"
        # Action API audit log: one JSON object per line, append-only.
        self.audit_log = self.logs / "audit.jsonl"
        self.inbox = root / "inbox"
        self.inbox_tmp = self.inbox / ".tmp"
        self.inbox_consumed = self.inbox / ".consumed"
        self.host_secrets = self.config / "secrets.env"
        # Writer locks for secrets files. Kept out of the project tree, which
        # a release install prunes, so the lock file never vanishes mid-use.
        self.secrets_locks = self.state / "secrets-locks"
        self.host_secrets_lock = self.secrets_locks / ".host.lock"
        # Host-scoped CVE suppressions — applied across every project on
        # the box. Per-project files at <project>/security/suppressions.yml
        # remain authoritative for project-specific entries and take
        # precedence; this file is for fleet-wide noise such as base-image
        # CVEs whose vulnerable code path is never loaded by any deployed
        # service. Same YAML schema as the per-project file.
        self.host_suppressions = self.config / "suppressions.yml"
        self.stashes = root / "stashes"
        self.canary = root / "canary"
        self.upgrade_state = root / "upgrade-state"
        self.blocklist = self.upgrade_state / "blocklist.json"
        self.probation = self.upgrade_state / "probation.json"
        # Root-only (BOXMUNGE_ROOT is root:root 0755): deploy cannot replace
        # the lock there to let a second upgrade run. The userns migration
        # journal lives there too.
        self.upgrade_root = root / "upgrade-root"
        self.upgrade_lock = self.upgrade_root / "upgrade.lock"
        # The start of the weekly self-test the shim last stopped (self_test_stop).
        self.self_test_stopped = self.upgrade_root / "self-test-stopped"
        self.userns_journal = self.upgrade_root / "userns-migration.json"
        # Root's record of each version an upgrade blocklisted, and of the
        # last alert about a release auto-update skips for being blocklisted
        # (upgrade_state, blocklisted_update).
        self.blocklist_record = self.upgrade_root / "blocklist-record.json"
        self.blocklisted_alert = self.upgrade_root / "blocklisted-alert.json"
        # Root's records about the audit log (api.audit_seal): that this host
        # cannot set its append-only attribute, a rotation in progress, and
        # logs/'s owner and mode while root has it closed, and the lock that
        # keeps seals and rotations from running at once (lock_file.open_root_lock).
        self.audit_append_unsupported = self.upgrade_root / "audit-append-unsupported"
        self.audit_rotating = self.upgrade_root / "audit-rotating"
        self.audit_logs_closed = self.upgrade_root / "audit-logs-closed"
        self.audit_lock = self.upgrade_root / "audit.lock"
        # Root's, world-readable, in the root-only-writable top directory:
        # while it exists no command may change a project (lifecycle).
        self.userns_marker = root / "userns-migrating"
        self.active_slot = self.upgrade_state / "active-slot"
        self.cosign_pub = self.config / "cosign.pub"
        # Backup signing (backup_signing_key): the private key in a
        # root:root 0700 directory, never mounted into any container; the
        # public record root:deploy 0640; the root entry deploy reaches by sudo.
        self.signing_dir = self.config / "signing"
        self.backup_signing_key = self.signing_dir / "backup-signing.key"
        self.backup_signing_record = self.config / "backup-signing.pub"
        self.backup_sign_wrapper = self.bin / "boxmunge-backup-sign"
        self.container_update_state = self.state / "container-updates"
        # Root's alone: only root runs container-update (lock_file.open_root_lock).
        self.container_update_lock = self.upgrade_root / "container-update.lock"
        # One Docker patch run at a time (docker_patch), and its record.
        self.docker_patch_lock = self.upgrade_root / "docker-patch.lock"
        # One `backup-remote set` at a time, from its probe to its writes.
        self.backup_remote_lock = self.upgrade_root / "backup-remote.lock"
        self.docker_patch_state = self.upgrade_root / "docker-patch.json"
        # Projects an upgrade apply could not regenerate (regen_pending).
        self.regen_pending = self.upgrade_root / "regen-pending.json"
        # What the one-off AIDE rebaseline did (aide_rebaseline).
        self.aide_rebaseline = self.upgrade_root / "aide-rebaseline.json"
        # There from a fresh install (bootstrap/aide.sh) until AIDE's first database is built.
        self.aide_first_build = self.upgrade_root / "aide-first-build"
        # Holds the rebaseline GENERATION that ran to a verdict; aide-dropin.sh starts it until then.
        self.aide_rules_written = self.upgrade_root / "aide-rules-written"
        # Snapshots an upgrade could not adopt yet, retried by root's check-all
        # (backup_adopt).
        self.adopt_pending = self.upgrade_root / "adopt-pending.json"
        # CISA KEV catalog cache (singleton, fleet-wide). Refreshed best-effort
        # before each scan; consumed by the CVE policy engine as the
        # active-exploitation signal.
        self.kev_catalog = self.state / "kev" / "catalog.json"
        # CVEs a KEV refresh withdrew, until the catalog lists them again:
        # a quarantine held for one is not lifted without the operator.
        self.kev_withdrawn = self.state / "kev" / "withdrawn.json"
        # What each KEV source last served (cve.kev_source_history).
        self.kev_sources = self.state / "kev" / "sources.json"
        # Why a known-exploited list was last not refreshed (cve.kev_corrections).
        self.kev_refresh = self.state / "kev" / "refresh.json"
        # Held while any of these lists is judged and replaced (cve.kev_lock).
        self.kev_lists_lock = self.state / ".kev-lists.lock"
        # The optional known-exploited sources beside CISA's (cve.exploited):
        # ENISA's EU KEV and, when the operator opts in, VulnCheck's.
        self.kev_enisa = self.state / "kev" / "enisa.json"
        self.kev_vulncheck = self.state / "kev" / "vulncheck.json"
        # Trivy results by image ID, so the deploy guard does not scan an
        # unchanged image again (cve.scan_cache).
        self.scan_cache_dir = self.state / "scans" / "cache"
        # Held for the whole of a fleet CVE run: the nightly scan or a KEV
        # watch tick (cve.fleet_lock).
        self.cve_fleet_lock = self.state / ".cve-fleet.lock"
        # Every CVE any source listed as of the KEV watch's last tick, and
        # when that tick ran (commands.kev_watch).
        self.kev_watch = self.state / "kev" / "watch.json"
        # The suppression expiry warnings already sent, and the host expiries a
        # partial run left for the fleet run to alert (cve.suppression_record).
        self.suppression_notices = self.state / "cve" / "suppression-notices.json"
        # The urgent autofix queue, one entry per project (cve.autofix_queue).
        self.autofix_queue_dir = self.state / "autofix" / "queue"
        # Last auto-update discovery that installed nothing: any security
        # release it could not install, and the alert sent for it.
        self.platform_update_state = self.state / "platform-updates.json"
        self.blocklisted_update_state = self.state / "blocklisted-update.json"
        # The release needing a manual upgrade that auto-update last said so
        # about (boxmunge.manual_update).
        self.platform_manual_update = self.state / "platform-manual-update.json"
        # The newer release track this box needs a manual upgrade to reach,
        # and when it was last announced (boxmunge.release_track).
        self.platform_update_track = self.state / "platform-update-track.json"
        # When auto-update's discovery last got a usable answer from the
        # version-check service, and since when it has been failing.
        self.update_discovery_state = self.state / "update-discovery.json"
        # The pre-release auto-update last alerted about (prerelease_notice).
        self.prerelease_alert_state = self.state / "prerelease-alert.json"
        # Last OS-update check by auto-update, and the alert sent for it.
        self.os_update_state = self.state / "os-updates.json"
        # Backup evidence (backup_evidence): each project's newest good
        # snapshot and off-site copy, and the all-projects sync's own record.
        self.backup_state = self.state / "backup"
        self.backup_sync_state = self.state / "backup-sync.json"
        # Rehearsals (boxmunge.recovery): each project's record, the box's
        # and the projects' switches for the weekly run, the lock one run holds, and the runs' own copies.
        self.recovery_state = self.state / "recovery"
        self.rehearsal_schedule = self.state / "rehearsal-schedule.json"
        self.rehearsal_lock = self.state / ".rehearsal.lock"
        self.rehearsal_runs = self.state / "rehearsal"
        # Hosts without a valid certificate, since when, and when alerted (cert_watch).
        self.cert_watch_state = self.state / "cert-watch.json"
        # When `certs retry` last forced a Caddy reload, and for which project:
        # one cooldown for the box, as the reload is box-wide (certs_retry).
        self.certs_retry_state = self.state / "certs-retry.json"
        self.certs_retry_lock = self.state / ".certs-retry.lock"
        # The self-test's last result, the lock on a whole run, and the short
        # lock around each write of the result (self_test_record).
        self.self_test_state = self.state / "self-test.json"
        self.self_test_lock = self.state / ".self-test.lock"
        self.self_test_record_lock = self.state / ".self-test-record.lock"
        # When notify() last logged that no alert channel is configured.
        self.alerts_unconfigured_state = self.state / "alerts-unconfigured.json"
        # Each alert channel's last attempt (alert_channels.status).
        self.alert_channel_state = self.state / "alert-channels"
        # Supply chain (boxmunge.supply_chain): each target's ledger of
        # approved and seen digests, the operator's decisions, the locks
        # their writers hold, and the trust notices not yet sent.
        self.supply_chain_dir = self.state / "supply-chain"
        # The base images boxmunge itself pulled for builds (base_pulls).
        self.base_pulls = self.state / "base-pulls"
        self.supply_chain_govern_dir = self.supply_chain_dir / "locks"

    def job_lock(self, job_id: str) -> Path:
        """The flock every step of one job's publish, claim and finish holds."""
        from boxmunge.ulid import JOB_ID_PATTERN
        if not isinstance(job_id, str) or not re.fullmatch(JOB_ID_PATTERN, job_id):
            raise ValueError("Job ID must be a 26-character ULID.")
        return self.jobs_dir / f"{job_id}.lock"

    def container_update_target_state(self, name: str) -> Path:
        return self.container_update_state / f"{name}.json"

    def project_secrets(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "secrets.env"

    def project_secrets_lock(self, name: str) -> Path:
        name = _checked(name)
        return self.secrets_locks / f"{name}.lock"

    def project_entries(self):
        """Candidate entries, excluding the platform's private publication area."""
        return (entry for entry in self.projects.iterdir() if entry.name not in (PLUGIN_PROJECT_STAGE, SELF_TEST_PROJECT))

    def project_dir(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name

    def project_manifest(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "manifest.yml"

    def project_compose(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "compose.yml"

    def project_compose_override(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "compose.boxmunge.yml"

    def project_caddy_override(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "caddy.override.conf"

    def project_staging_caddy_override(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "caddy.staging.override.conf"

    def project_caddy_site(self, name: str) -> Path:
        name = _checked(name)
        return self.caddy_sites / f"{name}.conf"

    def project_backups(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "backups"

    def project_data(self, name: str) -> Path:
        name = _checked(name)
        return self.projects / name / "data"

    def project_releases(self, name: str) -> Path:
        """Release workspace: incoming bundle trees and code snapshots."""
        name = _checked(name)
        return self.projects / name / ".releases"

    def project_health_state(self, name: str) -> Path:
        name = _checked(name)
        return self.health_state / f"{name}.json"

    def project_deploy_state(self, name: str) -> Path:
        name = _checked(name)
        return self.deploy_state / f"{name}.json"

    def project_bind_record(self, name: str, *, staging: bool = False) -> Path:
        """Bind sources (and their kinds) a project, or its staging copy,
        was last deployed with. Outside the project: no container reaches it."""
        name = _checked(name)
        return self.deploy_state / f"{name}{STAGING_SUFFIX if staging else ''}.binds.json"

    def project_user_drift(self, name: str) -> Path:
        """Services whose pulled image changed USER and was held back (user_drift)."""
        name = _checked(name)
        return self.deploy_state / f"{name}.user-drift.json"

    def project_users_record(self, name: str, *, staging: bool = False) -> Path:
        """Who each service of a project, or its staging copy, runs as,
        decided at deploy, stage and promote (run_as)."""
        name = _checked(name)
        return self.deploy_state / f"{name}{STAGING_SUFFIX if staging else ''}.users.json"

    def project_paused_state(self, name: str) -> Path:
        name = _checked(name)
        return self.deploy_state / f"{name}.paused.json"

    def project_quarantine_state(self, name: str) -> Path:
        name = _checked(name)
        return self.deploy_state / f"{name}.quarantined.json"

    def project_scan_state(self, name: str) -> Path:
        name = _checked(name)
        return self.state / "scans" / f"{name}.json"

    def project_image_pins(self, name: str) -> Path:
        """The patched images a project's services are pinned to (image_pins)."""
        name = _checked(name)
        return self.state / "image_pins" / f"{name}.json"

    def project_autofix_records(self, name: str) -> Path:
        """The patches autofix applied to a project (cve.autofix_record)."""
        name = _checked(name)
        return self.state / "autofix" / f"{name}.json"

    def project_autofix_marker(self, name: str) -> Path:
        """Present while autofix is patching a project (cve.autofix_record)."""
        name = _checked(name)
        return self.state / "autofix" / f"{name}.active"

    def project_autofix_queue(self, name: str) -> Path:
        """A project's urgent autofix queue entry (cve.autofix_queue)."""
        name = _checked(name)
        return self.autofix_queue_dir / f"{name}.json"

    def project_autofix_journal(self, name: str) -> Path:
        """What a running autofix must undo if it is killed (cve.autofix_record)."""
        name = _checked(name)
        return self.state / "autofix" / f"{name}.journal"

    def project_autofix_failed(self, name: str) -> Path:
        """The last failed autofix of each trigger (cve.autofix_record)."""
        name = _checked(name)
        return self.state / "autofix" / f"{name}.failed"

    def project_fix_grace(self, name: str) -> Path:
        """Strict's fix deadlines for a project (cve.fix_grace)."""
        name = _checked(name)
        return self.state / "cve" / "fix_grace" / f"{name}.json"

    def project_backup_state(self, name: str) -> Path:
        """A project's newest good snapshot and off-site copy (backup_evidence)."""
        name = _checked(name)
        return self.backup_state / f"{name}.json"

    def project_recovery_state(self, name: str) -> Path:
        """What a project's rehearsals showed (recovery.evidence)."""
        name = _checked(name)
        return self.recovery_state / f"{name}.json"

    def project_staging_caddy_site(self, name: str) -> Path:
        name = _checked(name)
        return self.caddy_sites / f"{name}-staging.conf"

    def project_alerts_dir(self, name: str) -> Path:
        """The once-only alerts last sent for a project (see project_alerts)."""
        name = _checked(name)
        return self.state / "project-alerts" / name

    def supply_chain_ledger(self, target: str) -> Path:
        """A target's digest ledger (supply_chain.ledger): a project, or
        `caddy`, the platform's own stack (a name no project can take)."""
        if target != "caddy":
            target = _checked(target)
        return self.supply_chain_dir / "ledger" / f"{target}.json"

    def supply_chain_ledger_lock(self, target: str) -> Path:
        """The lock every read-modify-write of a target's ledger holds
        (supply_chain.ledger.update_ledger)."""
        if target != "caddy":
            target = _checked(target)
        return self.supply_chain_govern_dir / f"{target}.ledger.lock"

    def supply_chain_inflight(self, target: str) -> Path:
        """The record of a container update of a target in progress
        (supply_chain.inflight): a project, or `caddy`."""
        if target != "caddy":
            target = _checked(target)
        return self.supply_chain_dir / "inflight" / f"{target}.json"

    def supply_chain_decisions(self, project: str | None) -> Path:
        """A project's supply-chain decisions, or the host's for None
        (supply_chain.decisions). The leading dot keeps the host file
        outside the project-name space."""
        name = ".host" if project is None else _checked(project)
        return self.supply_chain_dir / "decisions" / f"{name}.json"

    def supply_chain_notices(self, project: str) -> Path:
        """A project's trust and untrust events the nightly push has not yet
        told (supply_chain.trust_notices), written under its decision lock."""
        return self.supply_chain_dir / "notices" / f"{_checked(project)}.json"

    def supply_chain_govern(self, project: str | None) -> Path:
        """The lock a writer of a project's (or, for None, the host's)
        decisions holds."""
        name = ".host" if project is None else _checked(project)
        return self.supply_chain_govern_dir / f"{name}.lock"

    def project_lock_file(self, name: str) -> Path:
        name = _checked(name)
        return self.state / f"{name}.lock"

    def is_project_pre_registered(self, name: str) -> bool:
        """True if project dir exists but has no manifest (secrets-only)."""
        project_dir = self.project_dir(name)  # validates name
        return project_dir.exists() and not (project_dir / "manifest.yml").exists()
