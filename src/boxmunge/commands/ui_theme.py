# SPDX-License-Identifier: Apache-2.0
"""SSH theme package commands."""

from contextlib import contextmanager
import sys

from boxmunge.api import appearance, root_state
from boxmunge.commands.confirm import confirm
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.theme_package import validate_package
from boxmunge import theme_store

WARNING = (
    "Checked: package structure and metadata, token grammar and bounds, gate contrast "
    "in dark and light, the supported CSS subset and local asset paths, "
    "font headers and licence files, and texture signatures.\n"
    "Not checked: the effects of !important or attribute selectors, rendered dashboard contrast, "
    "overlays, text substitution, or font glyph coverage and declared family matching.\n"
    "Check this theme’s dashboard CSS and preview both variants before installing it. "
    "A theme runs in the same page as the dashboard. "
    "This also applies to a theme your agent downloaded."
)


def run_theme(args, paths):
    if not args:
        usage_error("ui", "Choose theme install <dir>, list, or remove <id>.")
    command = args[0]
    if command == "install":
        parsed = parse_args(
            "ui", args[1:], flags={"--yes"}, min_positional=1, max_positional=1
        )
        package = validate_package(parsed.positional[0])
        print(WARNING)
        if not parsed.has("--yes") and not confirm("ui theme install"):
            raise SystemExit(1)
        theme_store.install(paths, package)
        print(
            f"Installed theme {package.metadata['id']} {package.metadata['version']}."
        )
    elif command == "list":
        parse_args("ui", args[1:])
        try:
            records = theme_store.listing(paths)
        except PermissionError as exc:
            print("Cannot list the root-held theme store with this account. "
                  "Deploy can list readable installed packages but cannot repair store permissions. "
                  "Run sudo boxmunge-server ui theme list to inspect all installed themes.",
                  file=sys.stderr)
            raise SystemExit(1) from exc
        print(
            "\n".join(
                (
                    f"{r['id']}  ERROR: {r['error']}"
                    if "error" in r else
                    f"{r['id']}  {r['name']}  {r['version']}  {r['licence']}"
                )
                for r in records
            )
            or "No installed themes."
        )
        if any("error" in record for record in records):
            raise SystemExit(1)
    elif command == "remove":
        parsed = parse_args("ui", args[1:], min_positional=1, max_positional=1)

        @contextmanager
        def selection_locked():
            with root_state.lock(root_state.path(paths, "appearance.lock")):
                yield appearance.stored(paths).get("theme")

        theme_store.remove(paths, parsed.positional[0], selection_locked)
        print(f"Removed theme {parsed.positional[0]}.")
    else:
        usage_error("ui", "Choose theme install <dir>, list, or remove <id>.")
