# SPDX-License-Identifier: Apache-2.0
"""cosign keyless verification of one registry image at one digest.

`verify_image` runs the box's pinned cosign (bootstrap/cosign.sh) against
`<repository>@<digest>` with an exact OIDC issuer, an anchored subject
regexp and, when the identity names one, the GitHub workflow repository
(`--certificate-github-workflow-repository`), and returns only when cosign
exits 0 *and* its output confirms a signature on that digest from that
issuer, subject and repository. Every other outcome
raises: a non-zero exit, cosign missing or not executable, a timeout, or
output that does not say what was asked. Nothing here falls back to a tag,
to a pull, or to "unverified is fine".

Arguments go to cosign as an argv list (never a shell), and only after
validation: the repository must be canonical and inside the identity's
`match_prefix`, the digest a lowercase sha256. Bad input is a caller bug and
raises ValueError before cosign runs. Subject regexps use RE2 syntax only
(what cosign's Go regexp accepts); constructs Python and RE2 read differently
are refused.

cosign's environment is an allowlist, never inherited: a fixed PATH, the
standard proxy variables when set, SIGSTORE_NO_CACHE=true, DOCKER_CONFIG
from verify_image's own argument, and a HOME that is a fresh, empty 0700
directory made for this one verify and deleted after it. With
SIGSTORE_NO_CACHE cosign keeps no TUF state on disk: its trust anchor is the
sigstore root embedded in the hash-pinned binary (bootstrap/cosign.sh), and
every verify refreshes the trusted metadata from tuf-repo-cdn.sigstore.dev.
So there is no cached trust root for anyone to rewrite, no installer step
and no nightly refresh; the cost is a few small fetches per verify. A
verify needs egress to the image's registry, Rekor (rekor.sigstore.dev) and
tuf-repo-cdn.sigstore.dev (SECURITY.md#verified). When the TUF repository
cannot be reached cosign fails closed, and the VerifyError says so, naming
the host. A SIGSTORE_*, COSIGN_*, TUF_ROOT, HOME or DOCKER_CONFIG in the
caller's environment never reaches cosign.

cosign v3 under SIGSTORE_NO_CACHE logs "Could not fetch trusted_root.json
from the TUF repository. Continuing with individual targets" and carries
on: moving the pin to v3 means revisiting this module first
(tests/supply_chain/test_verify.py pins the v2 major).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from boxmunge.printable_text import one_line

COSIGN = "/usr/local/bin/cosign"
VERIFY_TIMEOUT_SECONDS = 120
SUBJECT_REGEXP_MAX = 512
_STDERR_KEPT = 1000

_CHILD_PATH = "/usr/local/bin:/usr/bin:/bin"
_PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy")

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# A registry host as refs.parse_image_ref reads one (Docker's rule): localhost
# or a dotted lowercase name, optionally a port, or one label with a port
# (`myreg:5000`). Every repository it parses is one this module accepts.
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_HOST = (rf"(?:(?:localhost|{_LABEL}(?:\.{_LABEL})+)(?::[0-9]+)?"
         rf"|{_LABEL}:[0-9]+)")
# The canonical form of Docker's longest name (refs.NAME_MAX, as written):
# docker.io/library/ added to it.
_REPOSITORY_MAX = 255 + len("docker.io/library/")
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
    shape_ok = (_PREFIX if prefix else _REPOSITORY).fullmatch(value)
    if len(value) > _REPOSITORY_MAX or not shape_ok:
        shape = "<registry host>/<path>/" if prefix else "<registry host>/<path>"
        return f"not a canonical repository{' prefix' if prefix else ''} ({shape}, lowercase)"
    host, _, path = value.partition("/")
    if host in _HUB_ALIASES:
        return f"{host} is an alias of docker.io; use docker.io"
    if host == "docker.io" and not prefix and "/" not in path:
        return "a Docker Hub repository is docker.io/<namespace>/<name> (library/ for official images)"
    return None


def _anchoring_problem(pattern: str) -> str | None:
    """Why `pattern` is not anchored `^...$` as a whole; None when it is.

    Refuses a top-level `|` (`^a|b$` matches any string ending in b), inline
    flag groups such as `(?m)` (which turn ^ and $ into line anchors), an
    escaped final `\\$`, and an empty body. Also refuses what RE2 (cosign's
    Go regexp) reads differently from Python, or rejects: lookarounds and
    other `(?` groups, backreferences and octal escapes (`\\1`), `\\A`,
    `\\Z`, `\\z`, and `{,n}` quantifiers."""
    if len(pattern) > SUBJECT_REGEXP_MAX:
        return f"is longer than {SUBJECT_REGEXP_MAX} characters"
    if len(pattern) < 3 or not pattern.startswith("^") or not pattern.endswith("$"):
        return "must be anchored as ^...$ with a non-empty body"
    depth, in_class, escaped = 0, False, False
    class_start = -1
    last = len(pattern) - 1
    for i in range(1, last):
        ch = pattern[i]
        if escaped:
            escaped = False
            if ch.isdigit() or ch in "AZz":
                return f"uses \\{ch}, which RE2 and Python read differently; RE2 syntax only"
        elif ch == "\\":
            escaped = True
        elif in_class:
            leading = i == class_start or (i == class_start + 1 and pattern[class_start] == "^")
            if ch == "]" and not leading:
                in_class = False
        elif ch == "[":
            in_class, class_start = True, i + 1
        elif ch == "{" and pattern.startswith("{,", i):
            return "uses a {,n} quantifier, which RE2 reads as literal text; write {0,n}"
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


GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"
# A GitHub repository, owner/name, as the certificate's workflow-repository
# extension (Fulcio OID 1.3.6.1.4.1.57264.1.5) carries it.
_GITHUB_REPOSITORY = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")


@dataclass(frozen=True)
class Identity:
    """A keyless signing identity: the OIDC issuer (exact), the certificate
    subject (an anchored regexp), which repositories it may vouch for
    (`match_prefix`: a canonical repository prefix ending in "/", or one full
    canonical repository) and, for the GitHub Actions issuer, the GitHub
    repository whose workflow run signed (`source_repository`, owner/name).

    The subject of a GitHub Actions certificate is the workflow that ran,
    which for a reusable workflow is the shared workflow's own file: every
    repository that calls it gets the same subject. The source repository is
    the caller's, so it pins the signer to the publisher's own repository."""

    issuer: str
    subject_regexp: str
    match_prefix: str
    source_repository: str | None = None

    def __post_init__(self) -> None:
        for name in ("issuer", "subject_regexp", "match_prefix"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"identity {name} must be a string")
        if self.source_repository is not None:
            if not isinstance(self.source_repository, str) \
                    or not _GITHUB_REPOSITORY.fullmatch(self.source_repository):
                raise ValueError(f"identity source_repository {self.source_repository!r} "
                                 f"is not a GitHub repository, owner/name")
            if self.issuer != GITHUB_ACTIONS_ISSUER:
                raise ValueError(f"identity source_repository is the GitHub repository a "
                                 f"workflow run signed from: it is for the issuer "
                                 f"{GITHUB_ACTIONS_ISSUER} only, not {self.issuer}")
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


def check_repository(repository: str, action: str) -> None:
    """Raise ValueError, starting with `action`, unless `repository` is a
    canonical repository (<registry host>/<path>, docker.io/<ns>/<name>)."""
    problem = _canonical_problem(repository, prefix=False) if isinstance(repository, str) \
        else "not a string"
    if problem is not None:
        raise ValueError(f"{action} {repository!r}: {problem}")


def _hub_canonical(reference: str) -> str:
    """A repository reference in the canonical form: Docker Hub aliases and
    the implicit library/ namespace normalised to docker.io/library/<name>."""
    host, _, path = reference.partition("/")
    if host in _HUB_ALIASES or host == "docker.io":
        return f"docker.io/{path if '/' in path else 'library/' + path}"
    return reference


TUF_HOST = "tuf-repo-cdn.sigstore.dev"
# cosign's words when it cannot refresh the TUF metadata (v2: "error
# updating to TUF remote mirror: tuf: failed to download 10.root.json").
_TUF_UNREACHABLE = re.compile(r"TUF remote mirror|tuf: failed to download|"
                              r"root\.json|trusted_root\.json", re.IGNORECASE)


def _child_env(home: Path, docker_config: Path | None) -> dict[str, str]:
    env = {"PATH": _CHILD_PATH, "HOME": str(home), "SIGSTORE_NO_CACHE": "true"}
    if docker_config is not None:
        env["DOCKER_CONFIG"] = str(docker_config)
    env.update({k: os.environ[k] for k in _PROXY_VARS if k in os.environ})
    return env


def _failure(ref: str, returncode: int, stderr: str) -> VerifyError:
    # cosign relays the registry's and Rekor's words: one printable line.
    stderr = one_line(stderr, _STDERR_KEPT) if stderr.strip() else "(no output on stderr)"
    if _TUF_UNREACHABLE.search(stderr):
        return VerifyError(f"cosign verify {ref} could not reach the sigstore TUF repository "
                           f"({TUF_HOST}), so nothing was verified (exit {returncode}): "
                           f"{stderr}. Verification needs egress to {TUF_HOST}, Rekor and "
                           f"the registry (SECURITY.md#verified)")
    return VerifyError(f"cosign verify {ref} failed (exit {returncode}): {stderr}")


def verify_image(repository: str, digest: str, identity: Identity, *,
                 docker_config: Path | None,
                 timeout: float = VERIFY_TIMEOUT_SECONDS) -> None:
    """Verify `<repository>@<digest>` was keyless-signed by `identity`.

    `docker_config` is the registry credentials directory, or None for
    anonymous access. Returns None on success; raises VerifyError on any
    verification failure and ValueError (before cosign runs) on a ref that
    is not a canonical repository at a sha256 digest, or one outside the
    identity's prefix."""
    check_repository(repository, "cannot verify")
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError(f"cannot verify {repository} at {digest!r}: only a sha256 digest "
                         "is verified, never a tag")
    if not identity.covers(repository):
        raise ValueError(f"cannot verify {repository} with an identity whose match_prefix "
                         f"is {identity.match_prefix}")
    ref = f"{repository}@{digest}"
    if docker_config is not None and (not isinstance(docker_config, Path)
                                      or not docker_config.is_absolute()
                                      or not docker_config.is_dir()):
        raise VerifyError(f"cannot verify {ref}: the Docker config directory {docker_config} "
                          f"is not an existing absolute directory")
    argv = [COSIGN, "verify",
            "--certificate-oidc-issuer", identity.issuer,
            "--certificate-identity-regexp", identity.subject_regexp]
    if identity.source_repository is not None:
        argv += ["--certificate-github-workflow-repository", identity.source_repository]
    argv.append(ref)
    home = Path(tempfile.mkdtemp(prefix="boxmunge-cosign-"))   # 0700, this verify's only
    try:
        result = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                                timeout=timeout, check=False,
                                env=_child_env(home, docker_config))
    except subprocess.TimeoutExpired:
        raise VerifyError(f"cosign verify {ref} timed out after {timeout} seconds") from None
    except OSError as exc:
        raise VerifyError(f"cannot run {COSIGN} to verify {ref}: {exc}. The installer puts "
                          "the pinned cosign there (bootstrap/cosign.sh); re-run it") from None
    finally:
        shutil.rmtree(home)
    if result.returncode != 0:
        raise _failure(ref, result.returncode, result.stderr)
    _check_output(ref, repository, digest, identity, result.stdout)


def _check_output(ref: str, repository: str, digest: str, identity: Identity,
                  stdout: str) -> None:
    """Fail unless cosign's JSON lists at least one signature, and every one
    it lists is for `repository` (compared canonically) at `digest`, from the
    issuer, with a subject the regexp matches in full and, when the identity
    names one, from its source repository."""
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
        claimed = critical.get("identity")
        reference = claimed.get("docker-reference") if isinstance(claimed, dict) else None
        if not isinstance(reference, str) or _hub_canonical(reference) != repository:
            raise VerifyError(f"cosign verify {ref} listed a signature whose docker-reference "
                              f"{reference!r} is not {repository}")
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
        source = optional.get("githubWorkflowRepository")
        if identity.source_repository is not None and source != identity.source_repository:
            raise VerifyError(f"cosign verify {ref} listed a signature from the workflow "
                              f"repository {source!r}, not {identity.source_repository}")
