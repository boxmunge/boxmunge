"""boxmunge inbox — list and manage bundles in the inbox."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.commands.confirm import confirm

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def _parse_bundle_filename(filename: str) -> tuple[str, str] | None:
    """Parse project name and timestamp from a bundle filename.

    Expected format: <project>-<YYYY-MM-DDTHHMMSS......>.tar.gz
    Timestamp is 23 chars (YYYY-MM-DDTHHMMSS + 6 digit microseconds).
    Returns (project, timestamp) or None if the filename doesn't match.
    """
    if not filename.endswith(".tar.gz"):
        return None
    stem = filename.removesuffix(".tar.gz")
    # Timestamp is last 23 chars, preceded by a hyphen separator
    if len(stem) < 25:  # at least 1 char project + '-' + 23 char timestamp
        return None
    timestamp = stem[-23:]
    separator = stem[-24]
    project = stem[:-24]
    if separator != "-" or not project:
        return None
    if not timestamp[:4].isdigit():
        return None
    return project, timestamp


def _format_size(size_bytes: int) -> str:
    """Format bytes as human-readable size."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    else:
        return f"{size_bytes / (1024 * 1024):.1f} MB"


def _listed(project: str, project_filter: str | None, within: frozenset[str] | None) -> bool:
    """Whether a bundle of *project* is shown: it matches the project asked
    for, and is one of *within* (None: every project)."""
    return (not project_filter or project == project_filter) and (within is None or project in within)


def run_inbox_list(paths: BoxPaths, project_filter: str | None,
                   within: frozenset[str] | None = None) -> int:
    """List bundles in the inbox. Returns 0."""
    bundles: list[tuple[str, str, int]] = []

    if paths.inbox.exists():
        for entry in paths.inbox.iterdir():
            if entry.is_file() and entry.suffix == ".gz":
                parsed = _parse_bundle_filename(entry.name)
                if parsed:
                    project, timestamp = parsed
                    if not _listed(project, project_filter, within):
                        continue
                    bundles.append((project, timestamp, entry.stat().st_size))

    if not bundles:
        scope = f" for '{project_filter}'" if project_filter else ""
        print(f"No bundles in inbox{scope}.")
        return 0

    bundles.sort(key=lambda b: b[1], reverse=True)

    print(f"{'PROJECT':<16} {'UPLOADED':<26} {'SIZE':>10}")
    for project, timestamp, size in bundles:
        # Replace T separator with space: 2026-03-31T102300... -> 2026-03-31 102300...
        display_ts = timestamp.replace("T", " ", 1)
        print(f"{project:<16} {display_ts:<26} {_format_size(size):>10}")

    return 0


def collect_inbox(paths: BoxPaths, project_filter: str | None,
                  within: frozenset[str] | None = None) -> list[dict[str, object]]:
    """The inbox's bundles, newest first, as `inbox --json` lists them."""
    items: list[dict[str, object]] = []
    if paths.inbox.exists():
        for entry in paths.inbox.iterdir():
            if not (entry.is_file() and entry.suffix == ".gz"):
                continue
            parsed = _parse_bundle_filename(entry.name)
            if not parsed:
                continue
            project, _ = parsed
            if not _listed(project, project_filter, within):
                continue
            stat = entry.stat()
            mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
            items.append({
                "name": entry.name,
                "project": project,
                "size": stat.st_size,
                "mtime": mtime.isoformat().replace("+00:00", "Z"),
            })
    items.sort(key=lambda b: b["mtime"], reverse=True)
    return items


def _run_inbox_list_json(paths: BoxPaths, project_filter: str | None) -> int:
    """Emit the inbox listing as JSON on stdout. Returns 0."""
    print(json.dumps({"bundles": collect_inbox(paths, project_filter)}))
    return 0


def run_inbox_clean(
    paths: BoxPaths, project_filter: str | None, yes: bool = False,
    within: frozenset[str] | None = None,
) -> int:
    """Remove bundles from the inbox. Returns 0, or 1 when not confirmed."""
    targets: list[Path] = []

    if paths.inbox.exists():
        for entry in paths.inbox.iterdir():
            if entry.is_file() and entry.suffix == ".gz":
                parsed = _parse_bundle_filename(entry.name)
                if parsed:
                    project, _ = parsed
                    if not _listed(project, project_filter, within):
                        continue
                    targets.append(entry)

    if not targets:
        scope = f" for '{project_filter}'" if project_filter else ""
        print(f"No bundles to clean{scope}.")
        return 0

    if not yes:
        print(f"Will remove {len(targets)} bundle(s):")
        for t in targets:
            print(f"  {t.name}")
        if not confirm("inbox clean"):
            return 1

    removed_names = [t.name for t in targets]
    for t in targets:
        unlink_nofollow(t)
    from boxmunge.log import log_operation
    log_operation(
        "inbox",
        f"Cleaned {len(removed_names)} bundle(s)",
        paths,
        detail={"removed": removed_names},
    )
    print(f"Removed {len(removed_names)} bundle(s).")
    return 0


def cmd_inbox(args: list[str]) -> None:
    """CLI entry point for inbox command."""
    from boxmunge.commands.argv import parse_args, require_project_name
    from boxmunge.paths import BoxPaths

    if args and args[0] == "clean":
        parsed = parse_args("inbox", args[1:], flags={"--yes"},
                            max_positional=1)
        project = parsed.positional[0] if parsed.positional else None
        if project is not None:
            require_project_name("inbox", project, paths=BoxPaths())
        paths = BoxPaths()
        sys.exit(run_inbox_clean(paths, project_filter=project,
                                 yes=parsed.has("--yes")))

    parsed = parse_args("inbox", args, flags={"--json"}, max_positional=1)
    project = parsed.positional[0] if parsed.positional else None
    if project is not None:
        require_project_name("inbox", project, paths=BoxPaths())
    paths = BoxPaths()
    if parsed.has("--json"):
        sys.exit(_run_inbox_list_json(paths, project_filter=project))
    sys.exit(run_inbox_list(paths, project_filter=project))
