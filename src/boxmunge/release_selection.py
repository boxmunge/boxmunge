# SPDX-License-Identifier: Apache-2.0
"""Which release auto-update may install — the GitHub-fallback twin of the
version-check service's selection (services/version-check/release_catalog.py).

The service cannot be imported here (it is deployed on its own), so the rule
is implemented twice; tests/test_release_selection_parity.py runs one
scenario table through both and fails if they ever disagree.

The rule: a security (or break-fix) candidate is the newest release of that
class newer than the box, with the box's major version, and with no breaking
release in (box, candidate], the candidate included. ``find_blocked`` names
the newest security release that rule excludes, and why; when it excludes the
newest release, ``latest_track`` names the track that one is on.

On GitHub a release's class and breaking flag come from markers in its title
or notes: ``[security]``, ``[breakfix]`` and ``[breaking]``. The release
workflow generates them from releases.json and verifies the published text
carries exactly those (scripts/release-lint.py).

A circuit-breaker hold has a GitHub twin too: ``[held]`` in a release's
*title* (never its notes, which quote contributors' PR titles). Only someone
with write access to the repository can edit a release title, and the
release workflow never publishes one with the marker, so it is the
maintainer's deliberate edit, made when tripping the breaker. ``withhold``
applies it exactly as the service applies its holds.
"""
from __future__ import annotations

import re
from typing import Any, Callable

GITHUB_REPO = "boxmunge/boxmunge"
RELEASE_PAGE_PREFIX = f"https://github.com/{GITHUB_REPO}/releases/"
# Wire values, fixed: old boxes' shims refuse any other class name. Owners
# hear them as non-breaking (breakfix, breaking false), breaking (the
# breaking flag) and security; `feature` is historical only (0.13.0 and
# earlier) and still parsed, and a GitHub release without a marker reads as it.
RELEASE_CLASSES = ("feature", "breakfix", "security")
AUTO_CLASSES = frozenset({"breakfix", "security"})
MODES = ("security", "breakfix", "latest")
# Which release classes each discovery mode accepts.
MODE_CLASSES = {
    "security": frozenset({"security"}),
    "breakfix": AUTO_CLASSES,
    "latest": frozenset(RELEASE_CLASSES),
}
# ASCII digits, the whole string (fullmatch: no trailing newline).
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_TAG_RE = re.compile(r"v([0-9]+\.[0-9]+\.[0-9]+)")


def version_tuple(v: str) -> tuple[int, ...] | None:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return None


def newer(candidate: str, current: str) -> bool:
    """True if candidate > current. False if either is unparseable."""
    c, cur = version_tuple(candidate), version_tuple(current)
    if c is None or cur is None:
        return False
    n = max(len(c), len(cur))
    return c + (0,) * (n - len(c)) > cur + (0,) * (n - len(cur))


def _text(release: dict[str, Any]) -> str:
    return f"{release.get('name') or ''}\n{release.get('body') or ''}".lower()


def github_release_class(release: dict[str, Any]) -> str:
    text = _text(release)
    if "[security]" in text:
        return "security"
    if "[breakfix]" in text:
        return "breakfix"
    return "feature"


def github_release_breaking(release: dict[str, Any]) -> bool:
    return "[breaking]" in _text(release)


HELD_MARKER = "[held]"
GITHUB_HOLD_REASON = "github_held_marker"


def github_release_held(release: dict[str, Any]) -> bool:
    """True if the release title (only the title) carries ``[held]``."""
    return HELD_MARKER in (release.get("name") or "").lower()


def parse_github_releases(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Published vX.Y.Z server releases from the GitHub releases API, as
    {version, url, class, breaking, held}. Drafts, prereleases, client tags
    (cli-v*) and releases whose page is not in this repository are dropped."""
    releases = []
    for r in raw:
        if r.get("draft") or r.get("prerelease"):
            continue
        match = _TAG_RE.fullmatch(r.get("tag_name") or "")
        url = r.get("html_url") or ""
        if not match or not url.startswith(RELEASE_PAGE_PREFIX):
            continue
        releases.append({"version": match.group(1), "url": url,
                         "class": github_release_class(r),
                         "breaking": github_release_breaking(r),
                         "held": github_release_held(r)})
    return releases


def _newest(releases: list[dict[str, Any]],
            keep: Callable[[dict[str, Any]], bool]) -> dict[str, Any] | None:
    best = None
    for r in releases:
        if keep(r) and (best is None or newer(r["version"], best["version"])):
            best = r
    return best


def block_reason(releases: list[dict[str, Any]], current: str,
                 target: str) -> dict[str, Any] | None:
    """Why auto-update must not move ``current`` to ``target``; None if it may.

    ``{"major": N}`` when ``target`` is in another major version, else
    ``{"breaking_release": V}`` naming the oldest breaking release in
    (current, target], the target itself included.
    """
    pc, pt = version_tuple(current), version_tuple(target)
    if pc is None or pt is None:
        raise ValueError(f"cannot compare versions {current!r} and {target!r}")
    if pt[0] != pc[0]:
        return {"major": pt[0]}
    on_path = [r for r in releases
               if r["breaking"] and newer(r["version"], current)
               and not newer(r["version"], target)]
    if not on_path:
        return None
    first = min(on_path, key=lambda r: version_tuple(r["version"]))
    return {"breaking_release": first["version"]}


def reason_problem(reason: Any) -> str | None:
    """What is wrong with a block reason read from outside; None if it is one."""
    if not isinstance(reason, dict) or len(reason) != 1:
        return "must name exactly one cause"
    if "breaking_release" in reason:
        cause = reason["breaking_release"]
        if not isinstance(cause, str) or not VERSION_RE.fullmatch(cause):
            return "breaking_release is not X.Y.Z"
    elif "major" in reason:
        if type(reason["major"]) is not int:
            return "major is not an integer"
    else:
        return "names a cause this box does not know"
    return None


def select(releases: list[dict[str, Any]], current: str,
           mode: str) -> dict[str, Any] | None:
    """The release ``mode`` would install: {version, url, class} or None.

    ``latest`` is the newest release of any class (manual upgrade). The auto
    modes take only releases auto-update may reach.
    """
    classes = MODE_CLASSES[mode]

    def keep(r: dict[str, Any]) -> bool:
        if r["class"] not in classes or not newer(r["version"], current):
            return False
        return mode == "latest" or block_reason(releases, current, r["version"]) is None

    best = _newest(releases, keep)
    if best is None:
        return None
    return {"version": best["version"], "url": best["url"], "class": best["class"]}


def find_blocked(releases: list[dict[str, Any]], current: str) -> dict[str, Any] | None:
    """The newest security release newer than ``current`` that auto-update
    may not install, as {version, url, class, reason}, whatever ordinary
    releases follow it; else None.

    Reachability only shrinks as versions rise, so when the newest security
    release is reachable, every older one is too.
    """
    newest = _newest(releases, lambda r: r["class"] == "security"
                     and newer(r["version"], current))
    if newest is None:
        return None
    reason = block_reason(releases, current, newest["version"])
    if reason is None:
        return None
    return {"version": newest["version"], "url": newest["url"],
            "class": newest["class"], "reason": reason}


def latest_track(releases: list[dict[str, Any]], current: str) -> dict[str, Any] | None:
    """The newer track the newest release is on, when auto-update may not
    move ``current`` to it: ``{"major": N}``, or ``{"breaking_release": V}``
    naming the newest breaking release up to it (``block_reason`` names the
    oldest). None when it may, or when nothing is newer."""
    latest = select(releases, current, "latest")
    if latest is None:
        return None
    reason = block_reason(releases, current, latest["version"])
    if reason is None or "major" in reason:
        return reason
    newest = _newest(releases, lambda r: r["breaking"])
    return {"breaking_release": newest["version"]}


def withhold(offers: dict[str, dict[str, Any] | None],
             is_held: Callable[[str], bool]) -> tuple[dict[str, dict[str, Any] | None], list[str]]:
    """The service's apply_holds, for the GitHub fallback.

    A held security or break-fix candidate is withdrawn, not replaced by an
    older one, except that an unheld security candidate stands in for a held
    break-fix candidate. A held ``latest`` (a feature release too) stays in
    the offers and is listed as held; the box skips it (see
    upgrade_discovery). Returns (offers, held versions, each once).
    """
    security, breakfix, latest = offers["security"], offers["breakfix"], offers["latest"]
    held: list[str] = []

    def hold(version: str) -> bool:
        if version in held:
            return True
        if is_held(version):
            held.append(version)
            return True
        return False

    if security and hold(security["version"]):
        security = None
    if breakfix and hold(breakfix["version"]):
        breakfix = security
    if latest:
        hold(latest["version"])
    return {**offers, "security": security, "breakfix": breakfix}, held


def github_check_response(releases: list[dict[str, Any]], current: str) -> dict[str, Any]:
    """What the version-check service's /v1/check would answer, built from
    the GitHub releases list (parse_github_releases), ``[held]`` titles as
    the holds."""
    marked = {r["version"] for r in releases if r["held"]}
    offers, held = withhold({mode: select(releases, current, mode) for mode in MODES},
                            marked.__contains__)
    return {**offers, "blocked": find_blocked(releases, current),
            "latest_track": latest_track(releases, current),
            "held": [{"version": v, "reason": GITHUB_HOLD_REASON} for v in held]}
