# SPDX-License-Identifier: Apache-2.0
"""cosign keyless verification of one registry image at one digest.

`verify_image` runs the box's pinned cosign (bootstrap/cosign.sh) against
`<repository>@<digest>` with an exact OIDC issuer and an anchored subject
regexp, and returns only when cosign exits 0 *and* its output confirms a
signature on that digest from that issuer and subject. Every other outcome
raises: a non-zero exit, cosign missing or not executable, a timeout, or
output that does not say what was asked. Nothing here falls back to a tag,
to a pull, or to "unverified is fine".

Arguments go to cosign as an argv list (never a shell), and only after
validation: the repository must be canonical and inside the identity's
`match_prefix`, the digest a lowercase sha256. Bad input is a caller bug and
raises ValueError before cosign runs. Environment variables that redirect
cosign's trust roots or signature lookup (SIGSTORE_*, COSIGN_*, TUF_*) are
removed from the child's environment.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from urllib.parse import urlsplit

COSIGN = "/usr/local/bin/cosign"
VERIFY_TIMEOUT_SECONDS = 120

_SCRUBBED_ENV_PREFIXES = ("SIGSTORE_", "COSIGN_", "TUF_")

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# A registry host: localhost or a dotted lowercase name, optionally a port.
_HOST = (r"(?:localhost|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
         r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::[0-9]{1,5})?")
_COMPONENT = r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*"
_REPOSITORY = re.compile(rf"{_HOST}(?:/{_COMPONENT})+")
_PREFIX = re.compile(rf"{_HOST}(?:/{_COMPONENT})+/")
# Docker Hub's other names; the canonical one is docker.io.
_HUB_ALIASES = frozenset({"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"})


class VerifyError(Exception):
    """cosign did not confirm a signature from the expected identity."""


def _canonical_problem(value: str, *, prefix: bool) -> str | None:
    """Why `value` is not a canonical repository (or, with `prefix`, a
    canonical repository prefix ending in "/"); None when it is."""
    if len(value) > 255 or not (_PREFIX if prefix else _REPOSITORY).fullmatch(value):
        shape = "<registry host>/<path>/" if prefix else "<registry host>/<path>"
        return f"not a canonical repository{' prefix' if prefix else ''} ({shape}, lowercase)"
    host, _, path = value.partition("/")
    if host in _HUB_ALIASES:
        return f"{host} is an alias of docker.io; use docker.io"
    if host == "docker.io" and "/" not in path.rstrip("/"):
        return "a Docker Hub repository is docker.io/<namespace>/<name> (library/ for official images)"
    return None


def _anchoring_problem(pattern: str) -> str | None:
    """Why `pattern` is not anchored `^...$` as a whole; None when it is.

    Refuses a top-level `|` (`^a|b$` matches any string ending in b), inline
    flag groups such as `(?m)` (which turn ^ and $ into line anchors), an
    escaped final `\\$`, and an empty body."""
    if len(pattern) < 3 or not pattern.startswith("^") or not pattern.endswith("$"):
        return "must be anchored as ^...$ with a non-empty body"
    depth, in_class, escaped = 0, False, False
    class_start = -1
    last = len(pattern) - 1
    for i in range(1, last):
        ch = pattern[i]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif in_class:
            leading = i == class_start or (i == class_start + 1 and pattern[class_start] == "^")
            if ch == "]" and not leading:
                in_class = False
        elif ch == "[":
            in_class, class_start = True, i + 1
        elif ch == "(":
            if pattern.startswith("(?", i) and not pattern.startswith("(?:", i):
                return "inline flags and special groups are refused; use (?:...) to group"
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            return "a top-level | escapes the anchors; group it as ^(?:a|b)$"
    if escaped or in_class or depth != 0:
        return "the final $ is escaped, inside a class, or inside a group"
    return None


@dataclass(frozen=True)
class Identity:
    """A keyless signing identity: the OIDC issuer (exact), the certificate
    subject (an anchored regexp), and which repositories it may vouch for
    (`match_prefix`: a canonical repository prefix ending in "/", or one full
    canonical repository)."""

    issuer: str
    subject_regexp: str
    match_prefix: str

    def __post_init__(self) -> None:
        for name in ("issuer", "subject_regexp", "match_prefix"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"identity {name} must be a string")
        parts = urlsplit(self.issuer)
        if (not self.issuer.startswith("https://") or not parts.hostname
                or any(c.isspace() or not c.isprintable() for c in self.issuer)):
            raise ValueError(f"identity issuer {self.issuer!r} must be an https:// URL")
        problem = _anchoring_problem(self.subject_regexp)
        if problem is None:
            try:
                re.compile(self.subject_regexp)
            except re.error as exc:
                problem = f"does not compile ({exc})"
        if problem is not None:
            raise ValueError(f"identity subject_regexp {self.subject_regexp!r} {problem}")
        problem = _canonical_problem(self.match_prefix, prefix=self.match_prefix.endswith("/"))
        if problem is not None:
            raise ValueError(f"identity match_prefix {self.match_prefix!r} is {problem}")

    def covers(self, repository: str) -> bool:
        if self.match_prefix.endswith("/"):
            return repository.startswith(self.match_prefix)
        return repository == self.match_prefix


def verify_image(repository: str, digest: str, identity: Identity, *,
                 timeout: float = VERIFY_TIMEOUT_SECONDS) -> None:
    """Verify `<repository>@<digest>` was keyless-signed by `identity`.

    Returns None on success; raises VerifyError on any verification failure
    and ValueError (before cosign runs) on a ref that is not a canonical
    repository at a sha256 digest, or one outside the identity's prefix."""
    problem = _canonical_problem(repository, prefix=False)
    if problem is not None:
        raise ValueError(f"cannot verify {repository!r}: {problem}")
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError(f"cannot verify {repository} at {digest!r}: only a sha256 digest "
                         "is verified, never a tag")
    if not identity.covers(repository):
        raise ValueError(f"cannot verify {repository} with an identity whose match_prefix "
                         f"is {identity.match_prefix}")
    ref = f"{repository}@{digest}"
    argv = [COSIGN, "verify",
            "--certificate-oidc-issuer", identity.issuer,
            "--certificate-identity-regexp", identity.subject_regexp,
            ref]
    env = {k: v for k, v in os.environ.items() if not k.startswith(_SCRUBBED_ENV_PREFIXES)}
    try:
        result = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                                timeout=timeout, check=False, env=env)
    except subprocess.TimeoutExpired:
        raise VerifyError(f"cosign verify {ref} timed out after {timeout} seconds") from None
    except OSError as exc:
        raise VerifyError(f"cannot run {COSIGN} to verify {ref}: {exc}. The installer puts "
                          "the pinned cosign there (bootstrap/cosign.sh); re-run it") from None
    if result.returncode != 0:
        stderr = result.stderr.strip() or "(no output on stderr)"
        raise VerifyError(f"cosign verify {ref} failed (exit {result.returncode}): {stderr}")
    _check_output(ref, digest, identity, result.stdout)


def _check_output(ref: str, digest: str, identity: Identity, stdout: str) -> None:
    """Fail unless cosign's JSON lists at least one signature, and every one
    it lists is on `digest`, from the issuer, with a subject the regexp
    matches in full."""
    try:
        entries = json.loads(stdout)
    except ValueError:
        raise VerifyError(f"cosign verify {ref} exited 0 but its output is not JSON") from None
    if not isinstance(entries, list) or not entries:
        raise VerifyError(f"cosign verify {ref} exited 0 but listed no verified signature")
    for entry in entries:
        critical = entry.get("critical") if isinstance(entry, dict) else None
        image = critical.get("image") if isinstance(critical, dict) else None
        optional = entry.get("optional") if isinstance(entry, dict) else None
        if not isinstance(image, dict) or not isinstance(optional, dict):
            raise VerifyError(f"cosign verify {ref} exited 0 but a signature entry is malformed")
        if image.get("docker-manifest-digest") != digest:
            raise VerifyError(f"cosign verify {ref} listed a signature for another digest "
                              f"({image.get('docker-manifest-digest')!r})")
        if optional.get("Issuer") != identity.issuer:
            raise VerifyError(f"cosign verify {ref} listed a signature from issuer "
                              f"{optional.get('Issuer')!r}, not {identity.issuer}")
        subject = optional.get("Subject")
        if not isinstance(subject, str) or not re.fullmatch(identity.subject_regexp, subject):
            raise VerifyError(f"cosign verify {ref} listed a signature whose subject "
                              f"{subject!r} does not match {identity.subject_regexp}")
