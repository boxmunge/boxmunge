"""boxmunge console — launch the TUI dashboard."""

import sys


def cmd_console(args: list[str]) -> None:
    """Launch the interactive TUI console."""
    from boxmunge.commands.argv import parse_args
    parse_args("console", args)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(
            "ERROR: console needs a terminal. With ssh use -t "
            "(ssh -t <host> console), or run: boxmunge remote console",
            file=sys.stderr,
        )
        sys.exit(1)
    from boxmunge.release_version import ReleaseVersionError
    from boxmunge.version import get_build_version
    try:
        version = get_build_version()
    except ReleaseVersionError as e:
        print(f"ERROR: console cannot show its version: {e}", file=sys.stderr)
        sys.exit(1)
    try:
        from boxmunge.tui.app import BoxmungeApp
    except ImportError:
        print(
            "ERROR: TUI requires textual, which ships with boxmunge-server by "
            "default — this environment looks incomplete.\n"
            "Repair with: /opt/boxmunge/env-active/bin/pip install 'textual>=0.50'",
            file=sys.stderr,
        )
        sys.exit(1)

    from boxmunge.paths import BoxPaths
    app = BoxmungeApp(paths=BoxPaths(), version=version)
    app.run()
