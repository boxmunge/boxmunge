"""Best-effort failure reporting to the version-check service.

A failed report never fails the upgrade (the local blocklist protects the
box regardless), but it is not silent: one stderr line says why it was not sent.
Nothing is sent when boxmunge.yml turns version checks off, or cannot be read
to tell (boxmunge.version_check_optout).
"""
import json
import sys
import urllib.error
import urllib.request

from boxmunge.config import ConfigError
from boxmunge.paths import BoxPaths
from boxmunge.version_check_optout import version_checks_off
from boxmunge.version_check_url import version_check_base

# The service rejects longer or non-printable detail, which would lose the report.
DETAIL_MAX = 200


def _printable_detail(detail: str) -> str:
    return "".join(c if " " <= c <= "~" else "?" for c in detail)[:DETAIL_MAX]


def _refusal(e: urllib.error.HTTPError) -> str:
    """The service's JSON `error` text, or what could be read of the body."""
    try:
        text = e.read(1024).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 — the body is a courtesy; the status already says it failed
        return e.reason
    try:
        err = json.loads(text).get("error")
    except (ValueError, AttributeError):
        err = None
    return _printable_detail(str(err or text or e.reason))


def report_failure(version: str, installed_from: str, stage: str, detail: str = "",
                   paths: BoxPaths | None = None) -> bool:
    """Report a failed upgrade to the version-check service.

    Stages: 'preflight', 'apply', 'health_immediate', 'health_probation', ...
    `detail` is the reason (e.g. "system_upgrade_failed: install_sh_exit_100").
    The service records when it received the report; the box sends no time.
    Returns True if the report was accepted, False otherwise; never raises.
    """
    url = f"{version_check_base()}/v1/report-failure"
    try:
        off = version_checks_off(paths or BoxPaths())
    except ConfigError as e:
        print(f"boxmunge: the upgrade failure report was not sent to {url}: cannot read "
              f"boxmunge.yml to see whether version checks are on ({e})", file=sys.stderr)
        return False
    if off:
        print(f"boxmunge: the upgrade failure report was not sent to {url}: "
              "version_check.enabled: false in boxmunge.yml", file=sys.stderr)
        return False
    body = {
        "version": version,
        "installed_from": installed_from,
        "stage": stage,
    }
    if detail:
        body["detail"] = _printable_detail(detail)
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"boxmunge/{installed_from}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 204:
                return True
            reason = f"the service answered HTTP {resp.status}"
    except urllib.error.HTTPError as e:
        # The service says why it refused (e.g. "version 0.12.0 is not a
        # release listed in releases.json"); a bare "HTTP Error 400" hides it.
        reason = f"the service answered HTTP {e.code}: {_refusal(e)}"
    except Exception as e:  # noqa: BLE001 — best-effort: any failure is reported, not raised
        reason = f"{type(e).__name__}: {e}"
    print(f"boxmunge: could not send the upgrade failure report to {url}: {reason}",
          file=sys.stderr)
    return False
