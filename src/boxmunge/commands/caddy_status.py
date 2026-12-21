# SPDX-License-Identifier: Apache-2.0
"""boxmunge caddy-status [--json] — Caddy's container, its sites, and each
served host's certificate (cert_state).

Each part fails on its own: a site file that cannot be read, a lock
listing or a runtime log docker cannot give, is said where it belongs and
the rest is still shown. Exit 1 when any host has no valid certificate or
anything could not be read; 0 when every host is issued.
"""
from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from boxmunge.caddy_journal import MAX_SITE_BYTES
from boxmunge.cert_state import FINE
from boxmunge.docker_run import docker_env
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.paths import BoxPaths

LOG_WINDOW_MINUTES = 24 * 60


def _container() -> str:
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Status}}", "boxmunge-caddy"],
            capture_output=True, text=True, check=False, env=docker_env(), timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return f"unknown ({e})"
    if result.returncode != 0:
        return f"not found ({result.stderr.strip()[:200] or result.returncode})"
    return result.stdout.strip() or "unknown"


def _sites(paths: BoxPaths) -> tuple[list[dict[str, str]], list[str]]:
    """(each site file and its first line, the site files that cannot be read)."""
    sites, unreadable = [], []
    if not paths.caddy_sites.exists():
        return sites, ["the sites directory is missing"]
    for conf in sorted(paths.caddy_sites.glob("*.conf")):  # deploy can write caddy/sites/: no link, no FIFO
        try:
            first_line = read_text_nofollow(conf, limit=MAX_SITE_BYTES).split("\n")[0].strip()
        except (OSError, UnicodeDecodeError) as e:
            unreadable.append(f"{conf.name}: cannot read: {e}")
            continue
        sites.append({"site": conf.stem, "first_line": first_line})
    # The UI's sign-in and plugin host sites, root's alone (ui_sites).
    for conf in sorted(paths.caddy_ui_sites.glob("*.conf")) if paths.caddy_ui_sites.is_dir() else []:
        try:
            first_line = read_text_nofollow(conf, limit=MAX_SITE_BYTES).split("\n")[0].strip()
        except (OSError, UnicodeDecodeError) as e:
            unreadable.append(f"ui-sites/{conf.name}: cannot read: {e}")
            continue
        sites.append({"site": f"ui-sites/{conf.stem}", "first_line": first_line})
    return sites, unreadable


def _certificates(paths: BoxPaths) -> tuple[list[dict[str, Any]], str | None]:
    """(each served host's certificate view, why Caddy's log could not be read)."""
    from boxmunge.caddy_runtime_log import read_caddy_runtime_log
    from boxmunge.cert_state import host_states, served_hosts
    from boxmunge.domain_index import collect
    index = collect(paths)
    return host_states(paths, served_hosts(paths, index), index,
                       lambda: read_caddy_runtime_log(LOG_WINDOW_MINUTES))


def _host_line(view: dict[str, Any]) -> str:
    probe = view["probe"]
    where = f"{view['host']} ({view['project']}, {view['environment']})"
    if view["state"] == "issued":
        lines = [f"  {where}: issued by {probe['issuer'] or 'unknown issuer'}, expires "
                 f"{probe['not_after'] or 'unknown'} ({probe['days_left']} days)"]
    elif view["state"] == "obtaining":
        lines = [f"  {where}: OBTAINING (issue lock held, last refreshed "
                 f"{view['lock_refreshed_at']}): {probe['detail']}"]
    elif view["state"] == "not-probed":
        lines = [f"  {where}: not probed (wildcard host)"]
    elif view["state"] == "local-ca":
        lines = [f"  {where}: local CA ({view['note']})"]
    else:
        lines = [f"  {where}: {view['state'].upper()}: {probe['detail']}"]
    if view["last_error"] is not None:
        lines.append(f"      last error {view['last_error']['ts']}: "
                     f"{view['last_error']['message']}")
    if view["problem"]:
        lines.append(f"      cannot tell everything: {view['problem']}")
    if view["note"] and view["state"] != "local-ca":
        lines.append(f"      NOTE: {view['note']}")
    return "\n".join(lines)


def _print_text(report: dict[str, Any]) -> None:
    print("Caddy Status")
    print("=" * 40)
    print(f"  Container: {report['container']}")
    print("\nActive sites:")
    for site in report["sites"]:
        print(f"  {site['site']}: {site['first_line']}")
    if not report["sites"]:
        print("  (none)")
    for line in report["unreadable_sites"]:
        print(f"  {line}", file=sys.stderr)
    print("\nCertificates (as served on 127.0.0.1:443):")
    for view in report["certificates"]:
        print(_host_line(view))
    if not report["certificates"]:
        print("  (no hosts served)")
    if report["log_problem"]:
        print(f"  Last errors not shown: {report['log_problem']}")
    if any(v["state"] not in FINE for v in report["certificates"]):
        print("\n  A host without a valid certificate: `tls-log <project>` shows why; "
              "`certs retry <project>` asks Caddy again once DNS points here.")


def run_caddy_status(paths: BoxPaths, *, as_json: bool = False) -> int:
    sites, unreadable = _sites(paths)
    certificates, log_problem = _certificates(paths)
    report = {"container": _container(), "sites": sites, "unreadable_sites": unreadable,
              "certificates": certificates, "log_problem": log_problem}
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        _print_text(report)
    healthy = all(v["state"] in FINE and not v["problem"]
                  for v in certificates)
    return 0 if healthy and not unreadable and log_problem is None else 1


def cmd_caddy_status(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parsed = parse_args("caddy-status", args, flags={"--json"})
    sys.exit(run_caddy_status(BoxPaths(), as_json=parsed.has("--json")))
