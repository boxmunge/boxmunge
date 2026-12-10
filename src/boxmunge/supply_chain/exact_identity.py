# SPDX-License-Identifier: Apache-2.0
"""A project trust names one exact signing identity, not a pattern.

A project trust (which an agent may make) lets a publisher's signed digests
skip the cooldown, so it must name the one signer the publisher uses. A
pattern such as `^.*$` or `^https://github\\.com/.+$` would trust every
keyless signer at the issuer: anyone with a throwaway repository could sign
an image that then skips the cooldown. So a project trust's subject regexp
is one of two forms:

- a literal identity: `^` + the identity with its regexp metacharacters
  escaped + `$`, as `^ci@example\\.com$`;
- a literal workflow identity up to `@refs/tags/`, then exactly one bounded
  tag tail `[^/@]+` before the `$`, as
  `^https://github\\.com/example/app/\\.github/workflows/release\\.yml@refs/tags/[^/@]+$`.

The literal part may hold no unescaped metacharacter and no escape of a
letter or digit (`\\d`, `\\w`), and must match itself. The issuer must be
one literal https URL (host and path, no query, fragment, user or
pattern). Host trust, the operator's own decision, keeps the anchored RE2
check verify.Identity makes.

For the GitHub Actions issuer the subject alone is not one signer: a
reusable workflow's certificate names the shared workflow file, which every
repository calling it gets. So a project trust at that issuer also names
the GitHub repository that signs (`source_repository`, owner/name), which
cosign checks against the certificate's workflow-repository extension.
When the subject names a workflow of another repository than that, it is
a reusable workflow, and the source repository is what makes it exact.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from boxmunge.supply_chain.verify import GITHUB_ACTIONS_ISSUER, Identity

TAG_TAIL = "[^/@]+"
TAG_REF = "@refs/tags/"
EXAMPLE = (r"^https://github\.com/example/app/\.github/workflows/release\.yml"
           r"@refs/tags/[^/@]+$")
_META = frozenset(".^$*+?{}[]|()")
_ISSUER = re.compile(r"https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?"
                     r"(?:/[A-Za-z0-9._~-]+)*/?")

_FORMS = (f"a project trust's subject_regexp names one exact identity: either "
          f"^<the identity, metacharacters escaped>$, or a workflow identity ending in "
          f"{TAG_REF} followed by exactly {TAG_TAIL} before the $ (for example {EXAMPLE})")


@dataclass(frozen=True)
class Wording:
    """How a problem names the identity's owner and fields, in its user's terms."""
    owner: str        # "a project trust"
    issuer: str       # the issuer field's name
    repository: str   # the source repository field's name
    forms: str        # the accepted subject forms, as one sentence


PROJECT_TRUST = Wording("a project trust", "issuer", "source_repository", _FORMS)


def unescaped(literal: str) -> str | None:
    """The text a regexp `literal` matches, or None when it is not a literal."""
    out, escaped = [], False
    for ch in literal:
        if escaped:
            if ch.isalnum():
                return None       # \d, \w, \1: a class or reference, not a character
            out.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch in _META:
            return None
        else:
            out.append(ch)
    if escaped:
        return None
    text = "".join(out)
    return text if re.fullmatch(literal, text) else None


def exact_identity_problem(identity: Identity, wording: Wording = PROJECT_TRUST) -> str | None:
    """Why `identity` does not name one exact signer, or None; worded for a
    project trust unless `wording` names another owner's fields."""
    forms = wording.forms
    if not _ISSUER.fullmatch(identity.issuer):
        return (f"{wording.owner}'s {wording.issuer} is one literal https URL (host and path, no query, "
                f"fragment or pattern), got {identity.issuer!r}")
    pattern = identity.subject_regexp
    if not (pattern.startswith("^") and pattern.endswith("$")):
        return f"{forms}; got {pattern!r}"
    body = pattern[1:-1]
    tail = body.endswith(TAG_TAIL)
    literal = body[:-len(TAG_TAIL)] if tail else body
    text = unescaped(literal)
    if text is None or not text:
        return f"{forms}; got {pattern!r}"
    if tail and not text.endswith(TAG_REF):
        return f"{forms}; the {TAG_TAIL} tail must follow {TAG_REF}; got {pattern!r}"
    if tail and not re.fullmatch(r"https://[^/\s]+/.+" + re.escape(TAG_REF), text):
        return (f"{forms}; the workflow identity before {TAG_REF} is an https:// URL with "
                f"a path; got {pattern!r}")
    if identity.issuer == GITHUB_ACTIONS_ISSUER and identity.source_repository is None:
        return (f"{wording.owner} at {GITHUB_ACTIONS_ISSUER} names the GitHub repository whose "
                f"workflow signs ({wording.repository}, owner/name): the subject alone is a "
                f"workflow file, and a reusable workflow's is shared by every repository "
                f"that calls it")
    return None
