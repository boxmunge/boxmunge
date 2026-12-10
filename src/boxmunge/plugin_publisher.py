# SPDX-License-Identifier: Apache-2.0
"""Bind a stored plugin publisher pin to the release being installed.

The installed pin stays the same from release to release (install refuses a
reinstall whose publisher differs, and the plugin's /data volume belongs to
it), so it names the publisher's release workflow at any release tag. Each
install then verifies the image against that workflow at exactly the tag of
its --version: a genuine older release retagged as a newer version is
refused, since its signature names the older tag.

A pin is one of:
- a release-tag pin, whose subject regexp ends in one of TAG_SUFFIXES; its
  verification identity has that suffix replaced by the literal tag; or
- an exact pin (an anchored literal with no pattern), verified as stored:
  it names one signer and one tag, so it has no rollback route. Pins made
  before release-tag binding existed are exact.
Any other pattern is refused: it could not be bound to one release.
"""
import re
from dataclasses import replace

# The release-tag patterns a pin may end with, each then anchored with `$`.
# The first is boxmunge's own release form (scripts/boxmunge-upgrade.d/release.sh);
# docs/plugins/PUBLISHING.md teaches the others.
TAG_PATTERNS = (
    r"v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?",
    r"v[0-9]+\.[0-9]+\.[0-9]+",
    r"[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?",
    r"[0-9]+\.[0-9]+\.[0-9]+",
)
TAG_SUFFIXES = tuple("@refs/tags/" + pattern + "$" for pattern in TAG_PATTERNS)
_META = set(".^$*+?()[]{}|\\")


def tag_pattern(subject_regexp):
    """The documented tag pattern the pin ends in, or None."""
    for pattern, suffix in zip(TAG_PATTERNS, TAG_SUFFIXES):
        if subject_regexp.endswith(suffix):
            return pattern
    return None


def is_exact(subject_regexp):
    """An anchored literal: every metacharacter between ^ and $ is escaped."""
    if not (subject_regexp.startswith("^") and subject_regexp.endswith("$")):
        return False
    body, i = subject_regexp[1:-1], 0
    while i < len(body):
        if body[i] == "\\":
            if i + 1 >= len(body) or body[i + 1].isalnum():
                return False  # \d, \w and the like are classes, not literals
            i += 2
            continue
        if body[i] in _META:
            return False
        i += 1
    return True


def for_version(publisher, version):
    """The identity an image of `version` must be signed by."""
    pattern = tag_pattern(publisher.subject_regexp)
    if pattern is not None:
        tag = ("v" if pattern.startswith("v") else "") + version
        if not re.fullmatch(pattern, tag):
            raise ValueError(f"Plugin version {version} is not a release tag its publisher pin accepts "
                             f"(`{pattern}`). Install a version the publisher released under that pattern.")
        prefix = publisher.subject_regexp[:-len("@refs/tags/" + pattern + "$")]
        return replace(publisher, subject_regexp=prefix + "@refs/tags/" + tag.replace(".", r"\.") + "$")
    if is_exact(publisher.subject_regexp):
        return publisher
    raise ValueError(
        "The publisher subject must be one exact signer, or end in a release-tag pattern so each install "
        "is bound to its --version: " + ", ".join(f"`{suffix}`" for suffix in TAG_SUFFIXES)
        + ". See docs/plugins/PUBLISHING.md.")
