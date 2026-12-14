# SPDX-License-Identifier: Apache-2.0
r"""Bind a stored plugin publisher pin to the release being installed.

The installed pin stays the same from release to release (install refuses a
reinstall whose publisher differs, and the plugin's /data volume belongs to
it), so it names the publisher's release workflow at any release tag. Each
install then verifies the image against that workflow at exactly the tag of
its --version: a genuine older release retagged as a newer version is
refused, since its signature names the older tag.

A pin is one of:
- a release-tag pin, whose subject regexp ends in one of TAG_SUFFIXES; its
  verification identity has that suffix replaced by the literal tag; or
- an exact pin (an anchored literal with no pattern), verified as stored.
  A single-tag pin (`...@refs/tags/1\.2\.3$`) verifies that one release
  only, so it has no rollback route, and installing any other version under
  it is refused up front. An email or branch pin names no tag: anything that
  signer ever signed verifies under any version, so it does not stop an
  older release retagged as a newer one.
Any other pattern is refused: it could not be bound to one release.

Whatever the form, the identity verified must name one exact signer
(supply_chain.exact_identity): a literal subject, a literal https issuer,
and the signing repository for GitHub's issuer.
"""
import re
from dataclasses import replace

from boxmunge.supply_chain.exact_identity import Wording, exact_identity_problem, unescaped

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

# Exact-signer problems in the install command's own terms.
PUBLISHER_PIN = Wording(
    "a plugin publisher pin", "--publisher-issuer", "--publisher-repository",
    "--publisher-subject names one exact signer: ^<the signer identity, metacharacters escaped>$, "
    "optionally ending in @refs/tags/ and one of the release-tag patterns before the $")


def tag_pattern(subject_regexp):
    """The documented tag pattern the pin ends in, or None."""
    for pattern, suffix in zip(TAG_PATTERNS, TAG_SUFFIXES):
        if subject_regexp.endswith(suffix):
            return pattern
    return None


def is_exact(subject_regexp):
    """An anchored literal: every metacharacter between ^ and $ is escaped."""
    if not (len(subject_regexp) > 2 and subject_regexp.startswith("^") and subject_regexp.endswith("$")):
        return False
    return bool(unescaped(subject_regexp[1:-1]))


def for_version(publisher, version):
    """The identity an image of `version` must be signed by."""
    pattern = tag_pattern(publisher.subject_regexp)
    if pattern is not None:
        tag = ("v" if pattern.startswith("v") else "") + version
        if not re.fullmatch(pattern, tag):
            raise ValueError(f"Plugin version {version} is not a release tag its publisher pin accepts "
                             f"(`{pattern}`). Install a version the publisher released under that pattern.")
        prefix = publisher.subject_regexp[:-len("@refs/tags/" + pattern + "$")]
        bound = replace(publisher, subject_regexp=prefix + "@refs/tags/" + re.escape(tag) + "$")
    elif is_exact(publisher.subject_regexp):
        _single_tag_matches(publisher.subject_regexp, version)
        bound = publisher
    else:
        raise ValueError(
            "The publisher subject must be one exact signer, or end in a release-tag pattern so each install "
            "is bound to its --version: " + ", ".join(f"`{suffix}`" for suffix in TAG_SUFFIXES)
            + ". See docs/plugins/PUBLISHING.md.")
    problem = exact_identity_problem(bound, PUBLISHER_PIN)
    if problem is not None:
        raise ValueError(f"The publisher pin does not name one exact signer for version {version}: {problem}. "
                         "See docs/plugins/PUBLISHING.md.")
    return bound


def _single_tag_matches(subject_regexp, version):
    """A single-tag pin can verify only its own release: refuse any other up front."""
    text = unescaped(subject_regexp[1:-1])
    if "@refs/tags/" not in text:
        return  # an email or branch pin: no tag to compare
    tag = text.rsplit("@refs/tags/", 1)[1]
    if tag not in (version, "v" + version):
        raise ValueError(
            f"This plugin's publisher pin names only the tag {tag}, so it cannot verify version {version}. "
            "To update, remove the plugin, then install it with a release-tag pattern pin "
            "(docs/plugins/PUBLISHING.md). Its /data volume stays bound to the old pin: back it up, "
            "then purge it (plugin remove --purge) or remove it by hand before installing.")
