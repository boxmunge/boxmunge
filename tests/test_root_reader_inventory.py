# SPDX-License-Identifier: Apache-2.0
"""The reader inventory: no reader of deploy-writable state is added
without being checked. Every call of a read helper in src/ is exercised by
a row of test_root_state_reads.py or named in ELSEWHERE, and is listed in
docs/DEVELOPMENT.md ("Reader and lock inventory"); a read that goes around
the helpers raises a module's count past RAW_READS. F11 was a reader none of these knew about."""
from __future__ import annotations

import ast
import os
import re
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from boxmunge import fs_nofollow
from tests.test_root_state_reads import DANGLING_ONLY, READERS, _outcome

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "boxmunge"
DOC = REPO / "docs" / "DEVELOPMENT.md"
TEXT_HELPERS = {"read_text_nofollow_or_none", "read_text_nofollow", "read_bytes_nofollow"}
OPENERS = {"open_regular_nofollow", "open_resolved_nofollow"}
Site = tuple[str, str]   # (module under src/boxmunge, function the call is in)


def _calls() -> Iterator[tuple[str, str, ast.Call]]:
    """(module, enclosing function, call) for every call in src/boxmunge."""
    for file in sorted(SRC.rglob("*.py")):
        todo: list[tuple[str, ast.AST]] = [("<module>", ast.parse(file.read_text()))]
        while todo:
            scope, node = todo.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = node.name
            if isinstance(node, ast.Call):
                yield file.relative_to(SRC).as_posix(), scope, node
            todo.extend((scope, child) for child in ast.iter_child_nodes(node))


def _name(call: ast.Call) -> str | None:
    return call.func.id if isinstance(call.func, ast.Name) else getattr(call.func, "attr", None)


def _sites(helpers: set[str], *, read_only: bool = False) -> set[Site]:
    return {(module, fn) for module, fn, call in _calls()
            if _name(call) in helpers and module != "fs_nofollow.py"
            and (not read_only or ast.unparse(call.args[1]) == "os.O_RDONLY")}


# Readers whose refusals are tested somewhere other than a row above.
ELSEWHERE: dict[Site, str] = {
    ("identity/env_files.py", "read"): "identity/test_env_files.py (identity.env read by root's identity helper: no-follow, FIFO refused at once, 4 KiB cap, malformed rewritten)",
    ("identity/membership.py", "_image_sha256"): "identity/test_ensure.py, identity/test_identity_ensure_wrapper.py (brand images: no-follow, 64 KiB cap, empty refused)",
    ("identity/release_source.py", "read_image"): "identity/test_identity_ensure_wrapper.py (brand images read from the release tree with the no-follow cap)",
    ("identity/gate_probe.py", "last_result"): "identity/test_gate_probe.py (root-written probe record; malformed refused)",
    ("identity/gate_probe.py", "running_image"): "identity/test_gate_probe.py (approved Caddy digest from the override, bounded no-follow read)",
    ("identity/auth_host_list.py", "read"): "identity/test_caddy_gate_platform.py (deploy-readable auth-host list: no-follow, 1 MiB cap, link, unreadable and malformed refused)",
    ("identity/auth_host_list.py", "write"): "identity/test_caddy_gate_platform.py (the same list, read before an unchanged rewrite is skipped)",
    ("supply_chain/caddy_revert.py", "read_history"): "test_caddy_revert.py (root's Caddy switch record in root:deploy config/: no-follow, 64 KiB cap, malformed refused)",
    ("identity/gate_probe_sandbox.py", "_cdn_lines"): "identity/test_gate_probe.py (trusted-CDN lines copied into the throwaway probe only)",
    ("cve/scan_state.py", "never_scanned"): "test_cve_scan_freshness.py (no-follow read; a link or unreadable file is not \"never scanned\", so scan_problem's unreadable row stands)",
    ("commands/app_keys_ensure.py", "ensure"): "test_app_keys_ensure.py (bounded registry; links, FIFO, oversize and missing registry refused before key access)",
    ("plugin_spool_retention.py", "trim"): "test_plugin_redeploy_fixes2.py (bounded no-follow reads in root-held result directory; symlink targets remain untouched)",
    ("plugin_spool.py", "claims"): "test_plugin_redeploy.py (bounded no-follow claims; duplicate keys, links and special files refused)",
    ("plugin_spool.py", "interrupted"): "test_plugin_redeploy.py (interrupted claims are parsed for reporting only, never executed again)",
    ("plugin_spool.py", "last_result"): "test_plugin_redeploy.py (root-owned results directory; bounded no-follow reads)",
    ("plugin_spool.py", "progress"): "test_plugin_redeploy.py (bounded no-follow progress; symlinks, hardlinks, FIFO and oversize refused)",
    ("plugin_spool.py", "_cancel"): "test_plugin_redeploy.py (bounded no-follow pending selectors; unparseable entries left for the runner)",
    ("supply_chain/plugin_release.py", "_compose_image"): "test_container_update_plugins.py (no-follow read of the plugin's compose.yml, compared with plugins.yml's pin only; a link is refused with a warning)",
    ("plugin_source.py", "_manifest"): "test_plugin_source.py (bounded manifest in root-held snapshot)",
    ("plugin_source.py", "build_source"): "test_plugin_source.py (root-held rate stamp; symlink/FIFO/oversize refused)",
    ("plugin_source.py", "_build_image"): "test_plugin_source.py (bounded image ID in root-held builder output)",
    ("plugin_artifact.py", "_load_runtime_image"): "test_plugin_source.py (bounded config from root-held image export)",
    ("api/appearance.py", "theme_ids"): "test_appearance.py (checked bundled token source; symlink/FIFO refused)",
    ("base_pulls.py", "_needed"): "test_base_pulls.py (release, autofix, plugin and platform records searched for a digest; a link or unreadable one stops the cleanup)",
    ("access/migration.py", "_file_v1"): "test_access_version1.py (root's version 1 files, read and checked just before; a link or special file refused)",
    ("access/migration.py", "_earlier"): "test_access_migration.py (root's last access file)",
    ("access/downgrade.py", "_put_aside"): "test_access_downgrade.py (root's access file, checked when it was loaded just before)",
    ("access/keys_file.py", "_held"): "test_access_keys_file.py (root's rendered key files, compared by health)",
    ("access/keys_install.py", "_require_no_other_source"): "test_access_keys_install.py (key files sshd read before; only whether they hold a key)",
    ("access/version1.py", "read_keys"): "test_access_version1.py (deploy's authorized_keys; a link refused)",
    ("root_record.py", "read_json"): "test_host_patching.py, test_regen_pending.py",
    ("host_patching.py", "reboot_time"): "test_host_patching.py",
    ("host_patching_carry.py", "carry_over_no_auto_updates"): "test_host_patching.py",
    ("health_checks/upgrade_slot.py", "check_upgrade_slot"): "test_health_checks/test_upgrade_slot.py",
    ("health_checks/platform_files.py", "_sudoers"): "test_health_checks/test_platform_files.py",
    ("crowdsec_online_run.py", "capi_deferred"): "test_crowdsec_online.py",
    ("health_checks/ui_sites.py", "drift"): "test_health_ui_sites.py (the Caddyfile, root's)",
    ("ui_sites.py", "_read"): "test_ui_sites.py (root's caddy/ui-sites; a link in deploy's caddy/sites refused)",
    ("ui_sites.py", "_ensure_import"): "test_ui_sites.py (the Caddyfile, root's)",
    ("health_checks/backup_signing.py", "_sudo_entry"): "test_health_checks/test_backup_signing.py",
    ("log_bounds/files.py", "read_config"): "test_log_bounds/test_apply_config.py",
    ("commands/quarantine_gate.py", "lift_after_deploy"): "test_commands/test_quarantine_gate.py",
    ("release_keep.py", "_reads_as"): "test_release_record_reads.py",
    ("release_txn.py", "_sha"): "test_release_record_reads.py",
    ("start_alerts.py", "record"): "test_root_state_reads.py (recorded over a link)",
    ("commands/caddy_status.py", "_sites"): "test_remaining_raw_reads.py",
    ("settings_files.py", "stat_and_text"): "test_commands/test_backup_remote.py, test_setup_lane.py (root's rclone.conf and boxmunge.yml, not deploy-writable; read the same way all the same)",
    ("settings_files.py", "version"): "test_setup_lane.py (the same two files, hashed for an approval's settings version)",
    ("api/settings_view.py", "_section"): "api/test_settings_api.py (rclone.conf read by the root apid worker, returned masked)",
    ("commands/backup_remote_show.py", "_backend"): "test_commands/test_backup_remote.py (rclone.conf, root:deploy 0640; unreadable is shown, not fatal)",
    ("commands/diff_cmd.py", "run_diff"): "test_remaining_raw_reads.py",
    ("commands/logs.py", "_show_boxmunge_logs"): "test_remaining_raw_reads.py",
    ("compose_up_steps.py", "sweep_live_scripts"): "test_remaining_raw_reads.py",
    ("health_checks/projects.py", "_drifted"): "test_remaining_raw_reads.py",
    ("project_yaml.py", "read_project_bytes"): "test_remaining_raw_reads.py",
    ("self_test_schedule.py", "_shutdown_due"): "test_self_test/test_runs.py (a link is refused)",
    ("self_test_stop.py", "stopped_for_upgrade"): "test_self_test/test_stops.py (a link is refused, and logged)",
    ("secrets.py", "_parse"): "test_remaining_raw_reads.py",
    ("root_health_scrub.py", "_read"): "test_root_health_scrub.py (a linked secrets file raises, so no record is written)",
    ("recovery/private.py", "_read"): "test_recovery_run.py (a linked env file ends the rehearsal, by name)",
    ("tui/project_detail.py", "_caddy_text"): "test_remaining_raw_reads.py",
}


def test_every_text_reader_is_checked_here_or_named(paths, tmp_path, monkeypatch) -> None:
    """A new reader of deploy-writable state gets a row in READERS (or in
    DANGLING_ONLY), so the link, FIFO and dangling-link tests run on it."""
    reached: set[Site] = set()
    real = fs_nofollow.read_bytes_nofollow

    def recording(path: Path, **kwargs: Any) -> bytes:
        frame = sys._getframe(1)
        while frame.f_code.co_filename == fs_nofollow.__file__:
            frame = frame.f_back
        module = Path(frame.f_code.co_filename).relative_to(Path(fs_nofollow.__file__).parent)
        reached.add((module.as_posix(), frame.f_code.co_name))
        return real(path, **kwargs)

    monkeypatch.setattr(fs_nofollow, "read_bytes_nofollow", recording)
    rows = [(r.path, r.read) for r in READERS] + [(path, read) for _n, path, read in DANGLING_ONLY]
    for path, read in rows:
        link = path(paths)
        link.parent.mkdir(parents=True, exist_ok=True)
        if not os.path.lexists(link):
            link.symlink_to(tmp_path / "gone.json")
        _outcome(lambda: read(paths))
    unchecked = _sites(TEXT_HELPERS) - reached
    assert unchecked == set(ELSEWHERE), (
        "a reader of deploy-writable state is not exercised by this file: add a row to "
        f"READERS in test_root_state_reads.py for it, or name its test in ELSEWHERE: {sorted(unchecked ^ set(ELSEWHERE))}")


def test_the_inventory_in_development_md_lists_every_reader() -> None:
    """A row's first cell is the module, its second the functions."""
    section = DOC.read_text().split("## Reader and lock inventory", 1)[1].split("\n## ", 1)[0]
    listed = {(module, fn) for module, fns in re.findall(r"^\| `([\w/]+\.py)` \| ([^|]+)\|",
                                                         section, re.M)
              for fn in re.findall(r"`(\w+)`", fns)}
    readers = _sites(TEXT_HELPERS) | _sites(OPENERS, read_only=True)
    assert listed == readers, (
        f"docs/DEVELOPMENT.md's reader inventory is out of date: {sorted(listed ^ readers)}")


def _goes_around_the_helpers(call: ast.Call) -> bool:
    """open(), Path.read_text(), Path.read_bytes() or Path.open()."""
    if isinstance(call.func, ast.Name):
        return call.func.id == "open"
    if not isinstance(call.func, ast.Attribute):
        return False
    on_module = isinstance(call.func.value, ast.Name) and call.func.value.id in {
        "os", "tarfile", "gzip"}
    return call.func.attr in {"read_text", "read_bytes"} or (
        call.func.attr == "open" and not on_module)


# Reads that go around the helpers, counted per module, as they stood when
# the inventory was taken (0.11.9). A baseline, not a certificate for each
# one: the count makes a new one a decision somebody has to take. Only a
# rise fails. A lower count is welcome, and the baseline may be lowered to
# match when convenient.
RAW_READS: dict[str, int] = {
    "recovery/budget.py": 2,  # /proc/meminfo and /proc/locks are the kernel's
    "identity/contract_schema.py": 1,  # the vendored contract schemas: package data in the installed code
    "identity/image_pin.py": 2,  # image_source.json and image_pin.json: package data in the installed code
    "identity/seccomp.py": 2,  # the vendored seccomp profiles.json and profiles: package data in the installed code
    "identity/seccomp_record.py": 2,  # identity/seccomp-by-image.json and the profile copies: root's 0600 files in root's 0711 identity/
    "identity/image_check.py": 1,  # identity/service.json: root's 0600 record in root's 0711 identity/
    # identity/compose.yml: the package template, and root's 0600 render in root's 0711 identity/
    "identity/service.py": 2,
    "api/dev/controls.py": 1,  # explicit synthetic fixture mode, never an installed reader
    "api/dev/fixture_host.py": 4, "backup.py": 1,
    "aide_rebaseline.py": 4,  # /proc/stat is the kernel's; /etc/aide/aide.conf, its included files and drop-in are root's: deploy cannot write them
    "aide_packages.py": 2,  # /var/lib/dpkg/info/<pkg>.md5sums and .conffiles are dpkg's (root's): deploy cannot write them
    "crowdsec_acquis.py": 1,  # /etc/crowdsec/acquis.yaml and acquis.d/ are root's: deploy cannot write them
    "api/worker_identity.py": 2,  # /proc is kernel-owned: deploy cannot write it
    "health_checks/ipv6_edge.py": 1,  # /etc/docker/daemon.json is root's: deploy cannot write it
    "firewall_drops/record.py": 1,  # /proc/sys/kernel/random/boot_id is kernel-owned: deploy cannot write it
    "setup_lane/peer.py": 2,  # the peer's /proc/<pid>/cgroup and our pidfd's fdinfo: kernel-owned
    "commands/auto_update_cmd.py": 1, "commands/bundle_cmd.py": 1,
    "commands/doctor.py": 1, "commands/health_cmd.py": 1, "commands/help.py": 1,
    "commands/backup_remote_cmd.py": 1,  # --key-file: the file the operator names, read as root at their word
    "config.py": 1, "cve/kev_http.py": 1,
    "dns_preflight.py": 1,  # caddy/Caddyfile is root's: deploy cannot write it
    # The Caddyfile (root:deploy 0750 caddy/, root's file) and CrowdSec's allowlist under /etc
    "cdn_trust.py": 3, "health_checks/cdn_trust.py": 1,
    "ui_sites.py": 1,  # the Caddyfile, rewritten in place (read by read_text_nofollow_or_none first)
    "retention/crowdsec.py": 1,  # /etc/crowdsec/config.yaml(.local): root:root 644, deploy cannot write it
    # /opt/boxmunge/caddy/compose.yml: root:deploy 640 in root:deploy 755 caddy/, deploy cannot write either;
    # /etc/docker/daemon.json: root:root 644
    "retention/docker_logs.py": 2,
    "crowdsec_files.py": 2, "crowdsec_policy.py": 1,  # /etc/crowdsec is root's: deploy cannot write it
    "fail2ban_trust.py": 2,  # /etc/fail2ban is root's: deploy cannot write it
    "health_checks/trusted_addresses.py": 1,  # /etc/crowdsec, as above
    "lock_holder.py": 2,  # /proc/locks and /proc/<pid>/cmdline are kernel files, not deploy-writable
    "health_checks/sshd.py": 2, "health_checks/userns.py": 1,
    "health_checks/host_defences.py": 1,  # /proc/swaps is kernel-owned: deploy cannot write it
    "health_checks/build_worker.py": 1,  # /proc/sys is kernel-owned: deploy cannot write it
    "caddy_metrics_config.py": 1,  # the Caddyfile, root's (caddy/ is root:deploy 0750), rewritten in place
    "host_metrics/procfs.py": 1,  # /proc, /sys and cgroup files are kernel-owned: deploy cannot write them
    "system_container.py": 1,
    "supply_chain/publishers.py": 1,  # shipped package data: deploy cannot write the install
    "theme_package.py": 1,  # shipped theme_spdx.json: deploy cannot write the install
    "theme_values.py": 2,  # shipped theme_tokens.json and theme_limits.json: same root-held install
    # The release bundle's floor, root:deploy caddy/compose.yml and root's own
    # compose.override.yml (the identity gate probe's "is this a switch"), in root:deploy 0750 caddy/
    "supply_chain/caddy_digest.py": 2,
    # The pyproject.toml of the bundle or checkout being built or installed (its CLI)
    "release_version.py": 1,
    "readiness.py": 1, "upgrade_floor.py": 1,
    # HTTP responses read under a deadline, not files
    "http_read.py": 1, "upgrade_discovery.py": 2,
    "upgrade_notes.py": 1, "upgrade_target.py": 1,
    "userns/marker.py": 1,
    "userns/offset.py": 6, "userns/preflight.py": 1, "userns/shift.py": 1, "userns/steps.py": 1,
    "version.py": 1,
    "version_check_optout.py": 1,  # boxmunge.yml is root-owned: deploy cannot swap it
    "webhooks.py": 1,  # an HTTP opener, not a file read
    # A docker save archive read from a descriptor open_regular_nofollow returned
    "build_local_images.py": 1,
    # Writes the build worker's id files into its own new mkdtemp (0700) directory;
    # reads the kernel's /proc/meminfo for the worker's memory cap
    "project_builder.py": 2,
    # Writes a bundle's private copy into its own new mkdtemp (0700) directory
    "release_pin.py": 1,
}


def test_no_new_read_goes_around_the_helpers() -> None:
    found = dict(Counter(module for module, _fn, call in _calls()
                         if _goes_around_the_helpers(call) and module != "fs_nofollow.py"))
    grown = sorted(m for m, count in found.items() if count > RAW_READS.get(m, 0))
    assert not grown, (
        f"new reads go around fs_nofollow in {grown}. If deploy can write the path and "
        "root may read it, read it with fs_nofollow.read_text_nofollow_or_none and add a "
        "row to READERS in test_root_state_reads.py. Otherwise set the module's count in "
        f"RAW_READS: { {m: found[m] for m in grown} }")
