"""boxmunge test-restore <project> [snapshot] — verify a backup decrypts."""
import os
import sys

from boxmunge.backup import decrypted_snapshot, BackupError
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths
from boxmunge.snapshot_trust import SnapshotRefused, TrustOptions, open_verified


def run_test_restore(project_name: str, paths: BoxPaths, snapshot: str | None = None,
                     trust: TrustOptions = TrustOptions()) -> int:
    """Test that a backup (the newest signed one, unless named) is what was
    signed and can be decrypted.

    Does NOT actually restore data — just verifies the archive decrypts. The
    project's restore_command is never run, so this does not prove an
    end-to-end restore.
    Returns 0 if the backup decrypts successfully, 1 on failure,
    snapshot_trust.EXIT_REFUSED for one whose signature does not check out.
    """
    key_path = paths.backup_key
    if not key_path.exists():
        print(f"ERROR: Backup key not found: {key_path}", file=sys.stderr)
        return 1

    try:
        with open_verified(paths, project_name, snapshot, trust, "test-restore") as verified:
            print(f"Testing restore of {verified.name}...")
            for text in verified.describe():
                print(f"  {text}")
            try:
                with decrypted_snapshot(verified, paths) as plaintext:
                    size = os.fstat(plaintext).st_size
            except (BackupError, FileNotFoundError) as e:
                print(f"FAIL: Decryption failed: {e}")
                return 1
    except SnapshotRefused as e:
        print(f"FAIL: {e.cause}.\n  {e.fix}.", file=sys.stderr)
        log_error("test-restore", f"Snapshot refused: {e.cause}", paths, project=project_name)
        return e.exit_code

    if size == 0:
        print("FAIL: Decrypted output is empty")
        return 1
    print(f"PASS: Backup decrypts successfully ({size} bytes)")
    log_operation("test-restore", f"Test-restore passed: {verified.name}", paths,
                  project=project_name)
    return 0


def cmd_test_restore(args: list[str]) -> None:
    """CLI entry point."""
    from boxmunge.commands.argv import parse_args, require_project_name
    from boxmunge.commands.restore import trust_options
    parsed = parse_args("test-restore", args, flags={"--allow-unsigned"},
                        options={"--trust-key"}, min_positional=1, max_positional=2)
    project = require_project_name("test-restore", parsed.positional[0], paths=BoxPaths())
    snapshot = parsed.positional[1] if len(parsed.positional) > 1 else None
    trust = trust_options("test-restore", parsed)
    paths = BoxPaths()
    sys.exit(run_test_restore(project, paths, snapshot, trust))
