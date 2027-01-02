# SPDX-License-Identifier: Apache-2.0
"""Upgrade discovery — finds the next version to install.

Single source of truth for "what version should we upgrade to?". The mode
says which release classes qualify:

- ``security`` — newest reachable security release (auto-update, break-fixes off);
- ``breakfix`` — newest reachable non-breaking or security release (auto-update default);
- ``latest``   — newest release of any class on any line (manual upgrade).

A release is reachable when it has the box's major version and no release
between the box and it (it included) is breaking; it may be on a newer
minor line (see boxmunge.release_selection). Every result also carries
``blocked``: the newest security release auto-update may not install, and
why, or None; ``manual``: the offered newest release when auto-update will
not install it and it is not ``blocked`` (an ordinary release that needs a
manual upgrade), or None; and ``track``: when the newest release is on a newer
track (a breaking release or a major version is in the way), the ``reason``
that names the track (the newest breaking release, or the major) and
``exhausted``, true when the answer holds no newer release this box can
reach; else None. ``track_unknown`` is true when the answer did not say.

The version-check endpoint is asked first. Its answer also carries the
releases its circuit breaker holds (``held``): a held release is never
installed automatically, and a manual upgrade refuses one. Only when the
endpoint cannot be reached at all (no HTTP answer: DNS, connection or
timeout failure) is the GitHub releases list the fallback, using the same
rules on the ``[security]``, ``[breakfix]`` and ``[breaking]`` markers in
release titles and notes, and taking ``[held]`` in a release title as a hold
(boxmunge.release_selection); a fallback result carries ``endpoint_error``
so callers can log it. An answer the box cannot use (an HTTP error such as
the service's own 429, or a body that breaks the contract) is an error, not
a reason to ask GitHub: the maintainer marks a hold on GitHub by hand, after
tripping the breaker, so GitHub's holds can lag the service's, and its answer
could install the very release the maintainer withdrew. The box retries on
its next check. The trade-off: a security release waits while the service
answers with errors, rather than a held (known-broken) release being
installed fleet-wide.

With ``version_check.enabled: false`` in boxmunge.yml nothing is asked, of
the service or of GitHub (boxmunge.version_check_optout).

Release candidates (X.Y.Z-rc.N) are never discovered: the service lists
releases.json, which holds X.Y.Z releases only, and the fallback drops
GitHub pre-releases and every tag but vX.Y.Z; an offer that is not X.Y.Z
breaks the contract. A box that runs a pre-release asks nobody and gets an
error saying how to leave it: auto-update never moves a box off one.
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from boxmunge.config import ConfigError, auto_update_breakfix_enabled
from boxmunge.http_read import Deadline
from boxmunge.paths import BoxPaths
from boxmunge.version_check_url import version_check_base
from boxmunge.release_selection import (
    AUTO_CLASSES, GITHUB_REPO, MODE_CLASSES, MODES, RELEASE_PAGE_PREFIX, VERSION_RE,
    github_check_response, newer, parse_github_releases, reason_problem,
)
from boxmunge.safe_text import line
from boxmunge.upgrade_state import UpgradeStateError, is_blocklisted
from boxmunge.version_check_optout import OFF, version_checks_off
from boxmunge.version import read_installed_version, parse_version_string


RELEASES_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=100"
# Where GitHub's next page of the list may be: its own API, over HTTPS.
_GITHUB_API = "https://api.github.com/"
_NEXT_LINK = re.compile(r'<([^<>]+)>\s*;\s*rel="next"')
# Discovery runs as root, under upgrade.lock (which check-probation skips
# while it is held), so no answer is read without bounds: the /v1/check
# answer is a few hundred bytes, GitHub's release list a few hundred KiB
# (every page together).
ENDPOINT_MAX_BYTES = 64 * 1024
GITHUB_MAX_BYTES = 8 * 1024 * 1024
GITHUB_MAX_PAGES = 20
_DETAIL_LIMIT = 300   # what an error message may carry of text from outside
_HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", re.IGNORECASE)
# Seconds for a whole exchange (connect, status line, headers, redirects and
# body; for GitHub, every page): the socket timeout bounds each read only.
ENDPOINT_DEADLINE = 60
GITHUB_DEADLINE = 120


class EndpointContractError(ValueError):
    """The version-check endpoint answered with a response we cannot trust."""


# What makes GitHub unusable: network failures and timeouts (URLError and
# socket timeouts are OSErrors), malformed HTTP responses, and responses that
# break the contract (a body that cannot be decoded is one).
_SOURCE_ERRORS = (OSError, http.client.HTTPException, EndpointContractError)


class _RedirectTracker(urllib.request.HTTPRedirectHandler):
    """Remembers where the service redirected to: a redirect is an answer,
    so a redirect target that cannot be reached is not an outage."""

    def __init__(self) -> None:
        super().__init__()
        self.redirected_to: str | None = None

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        self.redirected_to = newurl
        # urllib reads a redirect's body whole before following it: closed
        # here, there is nothing left to read.
        fp.close()
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _host_of(url: str) -> str:
    """The host of a redirect target when it is a plain hostname, else a
    description: the answer's own text is not repeated."""
    host = urllib.parse.urlsplit(url).hostname
    return host if host and _HOSTNAME.fullmatch(host) else "an address that is not a hostname"


def _check_endpoint(current: str) -> Any:
    """The decoded /v1/check answer.

    Raises OSError only when no answer arrived at all (the one case discovery
    falls back to GitHub for), and EndpointContractError for an answer it
    cannot use: an HTTP error status, a malformed HTTP response, a redirect
    to somewhere unreachable, a body that breaks off mid-read or is not JSON.
    """
    req = urllib.request.Request(
        f"{version_check_base()}/v1/check?v={current}",
        headers={"User-Agent": f"boxmunge/{current}"},
    )
    tracker = _RedirectTracker()
    with Deadline(ENDPOINT_DEADLINE) as deadline:
        return _endpoint_answer(deadline, deadline.opener(tracker), req, tracker)


def _endpoint_answer(deadline: Deadline, opener: urllib.request.OpenerDirector,
                     req: urllib.request.Request, tracker: _RedirectTracker) -> Any:
    try:
        resp = deadline.open(opener, req, timeout=10)
    except urllib.error.HTTPError as e:  # an answer, not an outage
        raise EndpointContractError(f"it answered HTTP {e.code}") from e
    except http.client.HTTPException as e:
        raise EndpointContractError(f"its HTTP response is malformed ({type(e).__name__})") from e
    except OSError as e:
        if tracker.redirected_to is None:
            raise
        raise EndpointContractError(
            f"it redirected to {_host_of(tracker.redirected_to)}, which could not be reached "
            f"({line(str(e), _DETAIL_LIMIT)})") from e
    try:
        raw = _read_capped(deadline, resp, ENDPOINT_MAX_BYTES)
    except (OSError, http.client.HTTPException) as e:
        why = line(str(e), _DETAIL_LIMIT) if isinstance(e, OSError) else type(e).__name__
        raise EndpointContractError(f"its answer broke off while being read ({why})") from e
    try:
        return json.loads(raw)
    except ValueError as e:     # malformed, not UTF-8, or a number too long to read
        raise EndpointContractError(f"its answer is not JSON ({e})") from e


def _read_capped(deadline: Deadline, resp: Any, limit: int) -> bytes:
    """The body, refused past `limit` bytes or past the deadline (a
    TimeoutError, an OSError like any other failed read)."""
    raw = deadline.read(resp, limit + 1)
    if len(raw) > limit:
        raise EndpointContractError(f"its answer is larger than {limit} bytes")
    return raw


def _require_release_page(field: str, url: str, version: str) -> None:
    """The offer's link is the release's own page in this repository: the
    link goes into alerts, and text from the answer is not shown as it came."""
    if url != f"{RELEASE_PAGE_PREFIX}tag/v{version}":
        raise EndpointContractError(f"'{field}' links to a page that is not its release page")


def _endpoint_candidate(result: dict[str, Any], mode: str) -> dict[str, Any] | None:
    """Read the field for this mode from a /v1/check response, strictly."""
    offer = result[mode]
    if offer is None:
        return None
    if not isinstance(offer, dict):
        raise EndpointContractError(f"'{mode}' is not an object")
    version, url, cls = offer.get("version"), offer.get("url"), offer.get("class")
    if not isinstance(version, str) or not isinstance(url, str):
        raise EndpointContractError(f"'{mode}' lacks a version or url")
    if not VERSION_RE.fullmatch(version):
        raise EndpointContractError(f"'{mode}' offers a version that is not X.Y.Z")
    if cls not in MODE_CLASSES[mode]:
        raise EndpointContractError(
            f"'{mode}' offers a release whose class is not one of {sorted(MODE_CLASSES[mode])}")
    _require_release_page(mode, url, version)
    return {"version": version, "url": url, "class": cls}


def _endpoint_blocked(blocked: Any) -> dict[str, Any] | None:
    """Read ``blocked`` from a /v1/check response, strictly."""
    if blocked is None:
        return None
    if not isinstance(blocked, dict):
        raise EndpointContractError("'blocked' is not an object")
    version, url, cls = blocked.get("version"), blocked.get("url"), blocked.get("class")
    reason = blocked.get("reason")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise EndpointContractError("'blocked' lacks an X.Y.Z version")
    if not isinstance(url, str):
        raise EndpointContractError("'blocked' lacks a url")
    _require_release_page("blocked", url, version)
    if cls not in AUTO_CLASSES:
        raise EndpointContractError(
            f"'blocked' names a release whose class is not one of {sorted(AUTO_CLASSES)}")
    problem = reason_problem(reason)
    if problem is not None:
        raise EndpointContractError(f"'blocked' reason {problem}")
    if cls != "security":
        # A service older than 0.14.1 names an ordinary release here too. That
        # one only needs a manual upgrade, which `manual` says.
        return None
    return {"version": version, "url": url, "class": cls, "reason": dict(reason)}


def _endpoint_track(result: dict[str, Any], held: list[str]) -> dict[str, Any]:
    """{"track": ...} from the optional ``latest_track`` field; null means no
    newer track. An answer without the field, or with one this box cannot
    read, does not say: ``track_unknown`` is true. The latter also adds
    ``track_error``, which auto-update warns about: like ``latest``, the field
    only words a notice, so it must never stop an install."""
    if "latest_track" not in result:
        return {"track": None, "track_unknown": True}
    reason = result["latest_track"]
    if reason is None:
        return {"track": None}
    problem = reason_problem(reason)
    if problem is not None:
        return {"track": None, "track_unknown": True,
                "track_error": f"'latest_track' {problem}"}
    # A held release besides `latest` is a reachable one, withdrawn for now.
    latest = result["latest"]
    newest = latest.get("version") if isinstance(latest, dict) else None
    reachable = (result["security"] is not None or result["breakfix"] is not None
                 or any(version != newest for version in held))
    return {"track": {"reason": dict(reason), "exhausted": not reachable}}


def _endpoint_held(held: Any) -> list[str]:
    """Read the optional ``held`` list from a /v1/check response, strictly."""
    if not isinstance(held, list):
        raise EndpointContractError("'held' is not a list")
    versions = []
    for entry in held:
        if (not isinstance(entry, dict) or not isinstance(entry.get("version"), str)
                or not VERSION_RE.fullmatch(entry["version"])
                or not isinstance(entry.get("reason"), str)):
            raise EndpointContractError("'held' entries need an X.Y.Z version and a reason")
        versions.append(entry["version"])
    return versions


def _manual_offer(result: dict[str, Any], candidate: dict[str, Any] | None,
                  blocked: dict | None, held: list[str], current: str) -> dict[str, Any] | None:
    """The newest offer when it is newer than ``current``, not held, not the
    ``candidate`` and not ``blocked`` (which has its own alert): a release the
    operator must upgrade to by hand. A malformed ``latest`` gives None: the
    notice must never stop the install path."""
    try:
        latest = _endpoint_candidate(result, "latest")
    except EndpointContractError:
        return None
    if latest is None or not newer(latest["version"], current) or latest["version"] in held:
        return None
    if candidate is not None and candidate["version"] == latest["version"]:
        return None
    if blocked is not None and blocked["version"] == latest["version"]:
        return None
    return latest


def _read_endpoint(
    result: Any, mode: str, current: str,
) -> tuple[dict[str, Any] | None, list[str], dict[str, Any]]:
    """(candidate, held versions, {blocked, manual, track}) from a /v1/check
    response; the last also has track_unknown and track_error (_endpoint_track)."""
    if not isinstance(result, dict):
        raise EndpointContractError("response is not a JSON object")
    for field in ("security", "breakfix", "latest", "blocked"):
        if field not in result:
            raise EndpointContractError(
                f"response has no '{field}' field (version-check service out of date?)")
    held = _endpoint_held(result.get("held", []))
    candidate = _endpoint_offer(result, mode, held)
    blocked = _endpoint_blocked(result["blocked"])
    return candidate, held, {
        "blocked": blocked, "manual": _manual_offer(result, candidate, blocked, held, current),
        **_endpoint_track(result, held)}


def _endpoint_offer(result: dict[str, Any], mode: str, held: list[str]) -> dict[str, Any] | None:
    """The candidate for ``mode``. A manual (``latest``) upgrade whose newest
    release is held takes the newest unheld offer in the response instead
    (the break-fix or security offer, which the service never holds); a held
    candidate with no such alternative is returned, and refused by the caller."""
    candidate = _endpoint_candidate(result, mode)
    if mode != "latest" or candidate is None or candidate["version"] not in held:
        return candidate
    best = None
    for other in (_endpoint_candidate(result, m) for m in ("breakfix", "security")):
        if other is not None and other["version"] not in held and (
                best is None or newer(other["version"], best["version"])):
            best = other
    return best or candidate


def _check_github(current: str) -> dict[str, Any]:
    """The GitHub releases list as a /v1/check answer (``[held]`` titles as holds)."""
    return github_check_response(parse_github_releases(_github_releases()), current)


def _github_releases() -> list[Any]:
    """Every page of GitHub's release list, or an error: whether a release
    is reachable depends on every breaking release between the box and it,
    so selecting from part of the list could cross one. The pages share
    GITHUB_MAX_BYTES and one GITHUB_DEADLINE."""
    releases: list[Any] = []
    url = RELEASES_URL
    budget = GITHUB_MAX_BYTES
    with Deadline(GITHUB_DEADLINE) as deadline:
        opener = deadline.opener(_RedirectTracker())
        for _ in range(GITHUB_MAX_PAGES):
            req = urllib.request.Request(url, headers={
                "Accept": "application/vnd.github+json", "User-Agent": "boxmunge"})
            resp = deadline.open(opener, req, timeout=30)
            raw = deadline.read(resp, budget + 1)
            if len(raw) > budget:
                raise EndpointContractError(
                    f"its answer is larger than {GITHUB_MAX_BYTES} bytes")
            budget -= len(raw)
            try:
                page = json.loads(raw)
            except ValueError as e:     # as in _endpoint_answer
                raise EndpointContractError(f"its release list is not JSON ({e})") from e
            if not isinstance(page, list):
                raise EndpointContractError("GitHub releases response is not a list")
            releases.extend(page)
            following = _next_page(resp)
            if following is None:
                return releases
            url = following
    raise EndpointContractError(
        f"GitHub's release list runs past {GITHUB_MAX_PAGES} pages; not selecting from part of it")


def _next_page(resp: Any) -> str | None:
    """The Link header's rel="next" page, which must be GitHub's own API."""
    match = _NEXT_LINK.search(resp.headers.get("Link") or "")
    if match is None:
        return None
    if not match.group(1).startswith(_GITHUB_API):
        raise EndpointContractError("GitHub's next page of releases is not on its API")
    return match.group(1)


def auto_update_mode(config: dict[str, Any]) -> str:
    """The discovery mode auto-update uses under this box's boxmunge.yml."""
    return "breakfix" if auto_update_breakfix_enabled(config) else "security"


def discover_update(paths: BoxPaths, mode: str) -> dict[str, Any]:
    """Find the next version to install under ``mode``. Returns a dict with action.

    Possible actions:
      - "upgrade": {action, version, url, class, ...}
      - "up_to_date": {action, ...}
      - "blocklisted": {action, version, class, ...}
      - "error": {action, message}
    With ``version_check.enabled: false`` in boxmunge.yml (or a boxmunge.yml
    that cannot be read) it asks nobody and returns an error saying so.
    Every action but "error" also carries ``current_version``, ``blocked``,
    ``manual`` and ``track`` (see the module docstring) and ``source`` ("endpoint" or "github"), and
    ``held`` (the versions held: by the service's circuit breaker, or by
    ``[held]`` in a GitHub release title) when it is not empty. A github
    result, and an error the service caused, also carry ``endpoint_error``
    (why the endpoint was not used). An error found after a usable answer (the
    offer is held, or the blocklist cannot be read) carries ``current_version``,
    ``blocked`` and ``source``: a security release out of reach is still known.
    """
    if mode not in MODES:
        raise ValueError(f"unknown discovery mode {mode!r}; expected one of {MODES}")
    try:
        if version_checks_off(paths):
            return {"action": "error", "message": f"Not checking for updates: {OFF}."}
    except ConfigError as e:
        return {"action": "error", "message": (
            f"Not checking for updates: cannot read boxmunge.yml to see whether version "
            f"checks are on ({e}). Fix the file, then run the command again.")}
    current, _ = parse_version_string(read_installed_version(paths))
    if "-" in current:
        return {"action": "error", "message": _on_prerelease(current)}

    meta: dict[str, Any] = {"source": "endpoint"}
    held: list[str] = []
    try:
        candidate, held, reading = _read_endpoint(_check_endpoint(current), mode, current)
    except EndpointContractError as e:
        return {"action": "error", "message": _unusable_answer(e),
                "endpoint_error": line(str(e), _DETAIL_LIMIT)}
    except OSError as e:  # no answer at all: the service is unreachable
        why = line(str(e), _DETAIL_LIMIT)
        meta = {"source": "github", "endpoint_error": why}
        try:
            candidate, held, reading = _read_endpoint(_check_github(current), mode, current)
        except _SOURCE_ERRORS as gh:
            return {"action": "error", "endpoint_error": why,
                    "message": f"Cannot use boxmunge.dev ({why}) or GitHub "
                               f"({line(str(gh), _DETAIL_LIMIT)})"}
    meta = {"current_version": current, **reading, **meta}
    known = {key: meta[key] for key in ("current_version", "blocked", "source")}
    if held:
        meta["held"] = held

    if candidate is not None and candidate["version"] in held:
        version = candidate["version"]
        by = ("the version-check circuit breaker" if meta["source"] == "endpoint"
              else "its GitHub release title ([held]; the version-check service could "
                   "not be reached)")
        return {"action": "error", **known, "message": (
            f"Release {version} is held by {by} (withdrawn as broken); not installing "
            f"it. It is offered again once the hold is reset. "
            f"To install it deliberately anyway: `upgrade --target {version}` (as root, "
            f"`boxmunge-upgrade target {version}`, or `force-target {version}` past the "
            f"blocklist).")}
    if candidate is None or not newer(candidate["version"], current):
        return {"action": "up_to_date", **meta}

    try:
        blocklisted = is_blocklisted(paths, candidate["version"])
    except UpgradeStateError as e:
        return {"action": "error", **known, "message": f"Cannot read the upgrade blocklist: {e}"}
    if blocklisted:
        return {"action": "blocklisted", "version": candidate["version"],
                "class": candidate["class"], **meta}

    return {"action": "upgrade", **candidate, **meta}


def _on_prerelease(current: str) -> str:
    final = current.partition("-")[0]
    return (f"Not checking for updates: this box runs the pre-release {current}, and "
            f"discovery (auto-update included) never moves a box off a pre-release. Upgrade "
            f"it by name: `upgrade --target {final}` once {final} is out, or another "
            f"candidate with `upgrade --target X.Y.Z-rc.N`; to go back, the operator runs "
            f"`sudo /opt/boxmunge/bin/boxmunge-upgrade force-target <release>`.")


def _unusable_answer(error: EndpointContractError) -> str:
    return (f"The version-check service at {version_check_base()} gave an answer this "
            f"box cannot use: {line(str(error), _DETAIL_LIMIT)}. GitHub is not asked instead: its holds can lag "
            "the releases the service has held as broken. Nothing is installed; "
            "auto-update retries on its next check, or run `boxmunge upgrade` again later.")
