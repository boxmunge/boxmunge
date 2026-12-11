# SPDX-License-Identifier: Apache-2.0
"""Which manifest a backup reads: the one of the release the containers run.

Without an open install that is the project dir's. During one (see
release_txn), the project dir may already hold the new release's files
while the old containers still run: from previous_kept to hook_started the
running release is the kept one (a git project's: the replaced commit);
at switching (only after a crash) it is ambiguous, and while a rollback
is open the data is being restored, so both skip. A manifest or install record that cannot be read is an error
(ManifestError, ReleaseStateError), never a skip.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge.data_dirs import ReleaseStateError
from boxmunge.git_slot import GitRefError, resolve_recorded_ref
from boxmunge.git_target import manifest_at, recorded_target
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.release import previous_dir
from boxmunge.release_txn import CODE_RESTORED, load_txn, options_text
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


@dataclass(frozen=True)
class BackupSource:
    manifest: dict[str, Any] | None   # None: skip the backup
    skip: str = ""
    alert: bool = False
    # The running release's compose file when it is not the project dir's.
    compose_file: Path | None = None


def backup_available(paths: BoxPaths, project: str) -> bool:
    """Whether the backup action accepts this project's backup configuration.

    An unknown answer (source or plugin registrations) returns True so the
    backup core can report the real problem. Ambiguous sources also reach
    the core. Plugin data volumes need no dump command.
    """
    try:
        manifest = backup_source(paths, project).manifest
    except (ManifestError, ReleaseStateError):
        return True
    if manifest is None or (manifest.get("backup") or {}).get("type", "none") != "none":
        return True
    from boxmunge.plugin_store import installed
    try:
        plugin = installed(paths).get(project)
    except StateError:
        return True
    return plugin is not None and plugin.data_limit_bytes is not None


def backup_source(paths: BoxPaths, project: str) -> BackupSource:
    """Raises ManifestError or ReleaseStateError when it cannot tell."""
    txn = load_txn(paths, project)
    if txn is None or txn.source != "rollback" and txn.phase in ("committed", CODE_RESTORED):
        return BackupSource(load_manifest(paths.project_manifest(project)))
    if txn.source == "rollback":
        return BackupSource(None, skip=f"a rollback to {txn.ref} is restoring its data")
    if txn.containers_may_run_other():
        return BackupSource(None, alert=True, skip=(
            f"an install of {txn.ref} (at {txn.phase}, or one it replaced) may have started its "
            f"containers, so which release production runs is ambiguous; finish it "
            f"first: {options_text(project, txn)}"))
    if txn.replaced_ref is None:
        return BackupSource(None, skip=f"the first deploy ({txn.ref}) is not running yet")
    repo = paths.project_dir(project) / "repo"
    if repo.is_dir():
        # Git keeps no previous tree: the replaced commit's manifest, from the
        # repository. The dump execs through the project dir's compose.yml,
        # which follows the new checkout from installed on; a renamed backup
        # service fails the dump (noisily), it never reaches another container.
        try:
            running = resolve_recorded_ref(repo, txn.replaced_ref)
            target = recorded_target(paths, project)
        except GitRefError as e:
            raise ManifestError(f"cannot resolve the replaced commit {txn.replaced_ref}: "
                                f"{e}") from e
        except StateError as e:
            raise ManifestError(f"cannot tell which manifest the running release has: "
                                f"{e}") from e
        return BackupSource(manifest_at(repo, running, target))
    kept = previous_dir(paths, project)
    return BackupSource(load_manifest(kept / "manifest.yml"),
                        compose_file=kept / "compose.yml")
