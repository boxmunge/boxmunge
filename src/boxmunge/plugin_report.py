# SPDX-License-Identifier: Apache-2.0
"""Plugin repair reports must never keep a platform upgrade from proceeding."""
import sys


def republish_after_upgrade(paths):
    """Keep existing UI sites serving when their refresh cannot finish."""
    try:
        from boxmunge.plugin_host import republish_ui_sites
        republish_ui_sites(paths)
    except Exception as exc:
        report(paths, [
            f"UI sites could not be republished: {type(exc).__name__}: {exc}. "
            "The platform upgrade continues; fix the cause, then run "
            "sudo boxmunge-server plugin heal over SSH.",
        ])


def report(paths, problems, *, component="plugin-heal", title="boxmunge: plugin repair needs attention"):
    text = "\n".join(problems)
    print("WARNING: " + text, file=sys.stderr)
    try:
        from boxmunge.log import log_error
        log_error(component, text, paths)
    except Exception as exc:
        print(f"WARNING: {component} log failed: {exc}", file=sys.stderr)
    try:
        from boxmunge.notify import notify
        notify(paths, title, text, component=component, priority=1)
    except Exception as exc:
        print(f"WARNING: {component} alert failed: {exc}", file=sys.stderr)
