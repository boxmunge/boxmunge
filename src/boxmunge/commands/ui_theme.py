# SPDX-License-Identifier: Apache-2.0
"""SSH theme package commands. Root installs and removes directly; the deploy
shell validates as itself, then runs root's fixed helper (ui_theme_deploy)."""

from contextlib import contextmanager, nullcontext
import os
import sys

from boxmunge.api import appearance, root_state
from boxmunge.commands.confirm import confirm
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.theme_package import validate_package
from boxmunge import theme_store, ui_theme_deploy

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
CHOOSE = "Choose theme install <dir>|-, list, or remove <id>."


def _root():
    return os.geteuid() == theme_store.OWNER


def _install(paths, source, yes):
    root = _root()
    caller = ui_theme_deploy.caller_uid() if root else None
    package = validate_package(source, owner=caller)
    # Deploy with --yes leaves the warning to root's run of the same install.
    if root or not yes:
        print(WARNING)
    if not yes and not confirm("ui theme install"):
        raise SystemExit(1)
    if not root:
        ui_theme_deploy.install(paths, source)
        return
    identity = package.metadata['id']
    if caller is None:   # root itself, not through sudo for another account
        theme_store.install(paths, package)
    else:
        guard = (ui_theme_deploy.replacing_selected(paths, identity)
                 if ui_theme_deploy.selected(paths) == identity else nullcontext())
        with guard:
            theme_store.install(paths, package)
        ui_theme_deploy.log_change(paths, "installed", identity)
    print(f"Installed theme {identity} {package.metadata['version']}.")


def _install_command(paths, args):
    parsed = parse_args("ui", args, flags={"--yes"}, min_positional=1, max_positional=1)
    source, yes = parsed.positional[0], parsed.has("--yes")
    if source != ui_theme_deploy.STDIN:
        _install(paths, source, yes)
        return
    if _root():
        usage_error("ui", "ui theme install - is for the deploy shell; as root, install a package "
                          "directory. Nothing was changed.")
    if not yes:
        usage_error("ui", "ui theme install - reads a tar of the package from stdin, so it cannot "
                          "prompt: add --yes after reviewing the package. Nothing was read or changed.")
    with ui_theme_deploy.stdin_package() as package_dir:
        _install(paths, package_dir, True)


def _list(paths):
    try:
        records = theme_store.listing(paths)
    except PermissionError as exc:
        print("Cannot list the root-held theme store with this account: its directories are not "
              "readable by deploy. Installing or reinstalling any theme with ui theme install "
              "resets the store directories to mode 0755; then run ui theme list again.",
              file=sys.stderr)
        raise SystemExit(1) from exc
    print(
        "\n".join(
            f"{r['id']}  ERROR: {r['error']}" if "error" in r
            else f"{r['id']}  {r['name']}  {r['version']}  {r['licence']}"
            for r in records
        )
        or "No installed themes."
    )
    if any("error" in record for record in records):
        raise SystemExit(1)


def _remove(paths, identity):
    if not _root():
        ui_theme_deploy.remove(paths, identity)
        return

    @contextmanager
    def selection_locked():
        with root_state.lock(root_state.path(paths, "appearance.lock")):
            yield appearance.stored(paths).get("theme")

    theme_store.remove(paths, identity, selection_locked)
    if ui_theme_deploy.caller_uid() is not None:
        ui_theme_deploy.log_change(paths, "removed", identity)
    print(f"Removed theme {identity}.")


def run_theme(args, paths):
    if not args:
        usage_error("ui", CHOOSE)
    command = args[0]
    if command == "install":
        _install_command(paths, args[1:])
    elif command == "list":
        parse_args("ui", args[1:])
        _list(paths)
    elif command == "remove":
        parsed = parse_args("ui", args[1:], min_positional=1, max_positional=1)
        _remove(paths, parsed.positional[0])
    else:
        usage_error("ui", CHOOSE)
