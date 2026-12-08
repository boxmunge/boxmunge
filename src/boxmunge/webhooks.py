"""Webhook delivery — best-effort HTTP POST notifications.

Delivery is best-effort: a failed POST is logged as a warning and never
fails the operation that fired it. Delivery also never holds that
operation's project lock. ``webhook_safe`` loads config and selects the
matching hooks synchronously (so config errors surface at once), then POSTs
on a background thread and returns. The caller releases its lock without
waiting on the network. The thread is non-daemon, so a CLI process still
finishes delivering before it exits.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from boxmunge.config import ConfigError, load_config
from boxmunge.config_values import hook_events, hook_problems, hook_secret_problem
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths

_POST_TIMEOUT_SEC = 10


def build_payload(event: str, project: str, hostname: str,
                  details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "event": event,
        "project": project,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": hostname,
        "details": details or {},
    }


def _matching_hooks(event: str, config: dict[str, Any]) -> list[tuple[int, dict[str, Any]]]:
    """Valid subscribed hooks. Explicit malformed secrets are NEVER unsigned."""
    hooks = config.get("webhooks", [])
    if not isinstance(hooks, list):
        return []
    return [(index, hook) for index, hook in enumerate(hooks)
            if isinstance(hook, dict) and isinstance(hook.get("url"), str) and hook["url"]
            and event in (hook_events(hook) or []) and hook_secret_problem(hook) is None]


def signed_headers(body: bytes, secret: str, timestamp: int) -> dict[str, str]:
    """HMAC-SHA256 over decimal Unix seconds + '.' + EXACT transmitted bytes."""
    problem = hook_secret_problem({"secret": secret})
    if problem is not None:
        raise ValueError(f"Webhook secret must be {problem}.")
    if type(timestamp) is not int or timestamp < 0:
        raise ValueError("Webhook timestamp must be nonnegative Unix seconds.")
    stamp = str(timestamp)
    signature = hmac.new(bytes.fromhex(secret), stamp.encode("ascii") + b"." + body,
                         hashlib.sha256).hexdigest()
    return {"Boxmunge-Webhook-Timestamp": stamp,
            "Boxmunge-Webhook-Signature": f"v1={signature}"}


_LABEL_HOST = re.compile(r"[A-Za-z0-9.:-]+")
_MALFORMED = ("its url setting is malformed; correct 'url' of the entry in "
              "'webhooks' in the host config")


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A webhook is never redirected: a 3xx is a failed delivery, so a
    receiver cannot make this box send requests to a URL of its choosing."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirects)


def _url_host(url: str) -> str:
    """Scheme and host only: webhook URL paths, queries and userinfo often
    carry secret tokens. Parsing a malformed URL can raise, and a host that
    is not plain host syntax is not echoed, so this never fails and never
    returns more than a hostname."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "<invalid url>"
    if parts.scheme not in ("http", "https") or not host or not _LABEL_HOST.fullmatch(host):
        return "<invalid url>"
    return f"{parts.scheme}://{host}"


def _describe(url: str, e: Exception) -> str:
    """A delivery failure as the endpoint label, the exception class and the
    allowed detail (HTTP status, the transport error's class). Never the
    exception's text: urllib and http.client quote the request target."""
    label = _url_host(url)
    if isinstance(e, urllib.error.HTTPError):
        return f"{label}: HTTPError (HTTP {e.code})"
    if isinstance(e, (http.client.InvalidURL, ValueError)):
        return f"{label}: {type(e).__name__} ({_MALFORMED})"
    if isinstance(e, urllib.error.URLError):
        return f"{label}: URLError ({type(e.reason).__name__})"
    return f"{label}: {type(e).__name__}"


def fire_webhook(event: str, project: str, config: dict[str, Any],
                 details: dict[str, Any] | None = None) -> list[str]:
    """POST the event to every matching hook, synchronously.

    Returns one description per failed delivery (empty if all succeeded).
    """
    hooks = _matching_hooks(event, config)
    if not hooks:
        return []
    payload = build_payload(event, project, config.get("hostname", "unknown"), details)
    body = json.dumps(payload).encode("utf-8")
    failures: list[str] = []
    for _, hook in hooks:
        url = hook["url"]
        try:
            headers = {"Content-Type": "application/json"}
            if "secret" in hook:
                headers.update(signed_headers(body, hook["secret"], int(time.time())))
            request = urllib.request.Request(
                url, data=body,
                headers=headers,
                method="POST",
            )
            with _OPENER.open(request, timeout=_POST_TIMEOUT_SEC):
                pass
        except Exception as e:  # noqa: BLE001 — best-effort delivery, logged by caller
            failures.append(_describe(url, e))
    return failures


def _deliver(event: str, name: str, config: dict[str, Any],
             details: dict[str, Any] | None, paths: BoxPaths) -> None:
    for index, hook in _matching_hooks(event, config):
        if "secret" not in hook:
            log_warning("webhook", f"{event}: legacy unsigned webhook to {_url_host(hook['url'])}. "
                        f"Set webhooks[{index}].secret using openssl rand -hex 32, then enable "
                        "signature verification at the receiver (agent-help WEBHOOKS).",
                        paths, project=name)
    for failure in fire_webhook(event, name, config, details=details):
        log_warning("webhook", f"{event} webhook delivery failed: {failure}",
                    paths, project=name)


def webhook_safe(
    event: str,
    name: str,
    paths: BoxPaths,
    details: dict[str, Any] | None = None,
) -> threading.Thread | None:
    """Fire the event's webhooks in the background; return the delivery thread.

    Returns None when no hook subscribes to the event or config could not
    be loaded. ConfigError and OSError from loading config are logged as
    warnings, and so is a hook that is skipped for being malformed; programming errors propagate so they surface during
    development instead of being silently dropped.
    """
    try:
        config = load_config(paths)
    except (ConfigError, OSError) as e:
        log_warning("webhook", f"failed to fire {event} webhook: {e}",
                    paths, project=name)
        return None
    skipped = hook_problems(config.get("webhooks", []))
    if skipped:
        said = "; ".join(f"'{setting}' must be {must_be}, found {kind}"
                         for setting, must_be, kind in skipped)
        log_warning("webhook", f"{event}: a webhook in {paths.config_file} that is not what "
                    f"it must be is not fired; the others are: {said}", paths, project=name)
    if not _matching_hooks(event, config):
        return None
    thread = threading.Thread(
        target=_deliver, args=(event, name, config, details, paths),
        name=f"webhook-{event}-{name}",
    )
    thread.start()
    return thread
