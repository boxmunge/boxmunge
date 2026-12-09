# SPDX-License-Identifier: Apache-2.0
"""Image references, parsed by Docker's rules into a canonical repository.

`postgres:16`, `docker.io/library/postgres:16` and
`index.docker.io/library/postgres:16` name the same repository, so every
comparison here is made on the canonical form: the registry host spelled
out, and Docker Hub's official images under `library/`. The first path
component is a registry when it contains `.` or `:` or is `localhost`;
otherwise the image is on Docker Hub.

A reference that does not parse raises ValueError: a malformed name is
never guessed into a repository. So does a name under the platform's own
host (`boxmunge.invalid/...`), which is built on the box and no registry
serves.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from boxmunge.compose_images import is_platform_image

DOCKER_HUB = "docker.io"
_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io",
                          "registry.hub.docker.com"})
NAME_MAX = 255   # Docker's longest name, as written
FLOATING_TAGS = frozenset({"latest", "edge"})

# Docker's reference grammar (distribution/reference). The repository path
# is lowercase; a tag may carry uppercase.
_COMPONENT = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")
_HOST = re.compile(
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*"
    r"(?::[0-9]+)?")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class ImageName:
    """A parsed image reference. `repository` is canonical
    (`docker.io/library/postgres`, `ghcr.io/org/app`)."""

    registry: str
    repository: str
    tag: str | None
    digest: str | None

    def by_digest(self, digest: str) -> str:
        """The reference that runs exactly `digest` from this repository."""
        _check_digest(digest, self.repository)
        return f"{self.repository}@{digest}"

    @property
    def floating(self) -> bool:
        """True when the reference names whatever its publisher pushed last:
        no tag, `latest` or `edge`, and no digest."""
        return self.digest is None and (self.tag is None or self.tag in FLOATING_TAGS)


def _check_digest(digest: str, where: str) -> None:
    if not DIGEST_RE.fullmatch(digest):
        raise ValueError(f"{where}: digest {digest!r} is not sha256:<64 lowercase hex>")


def parse_image_ref(ref: str) -> ImageName:
    """Parse `ref` by Docker's rules. Raises ValueError for an empty or
    malformed reference, an uppercase repository, or a platform image."""
    if not ref or not ref.strip():
        raise ValueError("image reference is empty")
    if ref != ref.strip():
        raise ValueError(f"image reference {ref!r} has surrounding whitespace")
    if is_platform_image(ref):
        raise ValueError(f"{ref} is built on this server (boxmunge.invalid/): "
                         "no registry serves it")
    name, digest = ref, None
    if "@" in ref:
        name, digest = ref.split("@", 1)
        _check_digest(digest, ref)
    tag = None
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
        if not _TAG.fullmatch(tag):
            raise ValueError(f"image reference {ref!r}: tag {tag!r} is not a Docker tag")
    if len(name) > NAME_MAX:
        raise ValueError(f"image reference {ref[:40]!r}...: the name is longer than "
                         f"{NAME_MAX} characters")
    registry, path = _split_registry(name, ref)
    if registry in _HUB_ALIASES:
        registry = DOCKER_HUB
        if "/" not in path:
            path = f"library/{path}"
    return ImageName(registry=registry, repository=f"{registry}/{path}", tag=tag,
                     digest=digest)


def _split_registry(name: str, ref: str) -> tuple[str, str]:
    first, sep, rest = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        if not _HOST.fullmatch(first):
            raise ValueError(f"image reference {ref!r}: {first!r} is not a registry host")
        registry, path = first.lower(), rest
    else:
        registry, path = DOCKER_HUB, name
    for component in path.split("/"):
        if not _COMPONENT.fullmatch(component):
            what = "uppercase" if component.lower() != component else "malformed"
            raise ValueError(f"image reference {ref!r}: path component {component!r} "
                             f"is {what} (repositories are lowercase a-z0-9 . _ -)")
    return registry, path


def context_name(ref: str, *, allow_platform: bool = False) -> str:
    """The BuildKit named-context name that replaces `FROM ref`.

    BuildKit looks a `FROM` up among the named contexts by the reference's
    familiar form (distribution/reference: ParseNormalizedNamed, then
    FamiliarString), with a trailing `:latest` trimmed when there is no
    digest. Compose passes `additional_contexts` keys through as written,
    so a key spelled any other way is silently ignored and the build runs
    on the moving tag. The form is computed from `ref` as written: only a
    lowercase `docker.io` or `index.docker.io` host is Docker Hub's and is
    dropped (with `library/` before a one-component path); any other host,
    `registry-1.docker.io` and a host in capitals included, is kept as it
    is spelled. Raises ValueError for an unexpanded build ARG and as
    parse_image_ref does."""
    if "$" in ref:
        raise ValueError(f"FROM {ref!r} names an unexpanded build ARG: a base is pinned "
                         f"by the ref it resolves to, so write that ref in the Dockerfile")
    if not (allow_platform and is_platform_image(ref)):
        parse_image_ref(ref)  # the grammar; the familiar form is the literal's
    name, at, digest = ref.partition("@")
    tag = ""
    if ":" in name.rsplit("/", 1)[-1]:
        name, tag = name.rsplit(":", 1)
    first, sep, rest = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"
                or first.lower() != first):
        domain, path = first, rest
    else:
        domain, path = DOCKER_HUB, name
    if domain in (DOCKER_HUB, "index.docker.io"):
        official = path.removeprefix("library/")
        familiar = official if "/" not in official else path
    else:
        familiar = f"{domain}/{path}"
    if tag:
        familiar += f":{tag}"
    if at:
        return f"{familiar}@{digest}"
    return familiar.removesuffix(":latest")


# A build's BuildKit frontend (`# syntax=<ref>`, or build.args BUILDKIT_SYNTAX)
# is recorded among its bases under FRONTEND + <ref>: never a valid image
# reference ("=" is not in the grammar), so no FROM ref can collide with it.
FRONTEND = "syntax="


def frontend_key(ref: str) -> str:
    """The bases key of a build's frontend image `ref`."""
    return FRONTEND + ref


def is_frontend(key: str) -> bool:
    return key.startswith(FRONTEND)


def base_image(key: str) -> str:
    """The image reference a bases key names: the frontend's, or the key."""
    return key.removeprefix(FRONTEND)


def base_label(key: str) -> str:
    """How a base is named to the operator: `FROM <ref>` (which also covers
    a `COPY --from` or `RUN --mount from` of that ref), or `# syntax=<ref>`."""
    return f"# syntax={base_image(key)}" if is_frontend(key) else f"FROM {key}"


def same_repository(a: str, b: str) -> bool:
    """True when `a` and `b` name the same repository, in canonical form."""
    return parse_image_ref(a).repository == parse_image_ref(b).repository


def recorded_digests(repository: str, repo_digests: Iterable[str]) -> set[str]:
    """Every digest `repo_digests` (LocalImage.repo_digests entries) records
    for `repository`. Docker writes a Docker Hub entry in its familiar form
    (`postgres@sha256:...`), so entries are compared parsed, never as
    strings. Platform entries are skipped; a malformed entry, or a
    `repository` that is a reference, raises ValueError."""
    wanted = parse_image_ref(repository)
    if wanted.tag is not None or wanted.digest is not None:
        raise ValueError(f"{repository!r} is a reference, not a repository")
    return {name.digest for name in
            (parse_image_ref(entry) for entry in repo_digests if not is_platform_image(entry))
            if name.repository == wanted.repository}


def repo_digest_for(repository: str, repo_digests: Iterable[str], *,
                    approved: str | None = None,
                    preferred: frozenset[str] = frozenset()) -> str | None:
    """The digest among `repo_digests` (LocalImage.repo_digests entries,
    `name@sha256:...`) recorded for `repository`, or None when none is.

    One image can record several digests for one repository: a publisher
    that republishes an index (new attestations, same platform manifest)
    leaves a re-pulled image with both. Then `approved` wins when it is
    among them, else the one candidate in `preferred`; anything else is
    ambiguous and raises ValueError naming every candidate, never picking
    one. Platform entries (`boxmunge.invalid/...`) are skipped; any other
    malformed entry raises ValueError."""
    found = recorded_digests(repository, repo_digests)
    if len(found) <= 1:
        return found.pop() if found else None
    if approved is not None and approved in found:
        return approved
    chosen = found & preferred
    if len(chosen) == 1:
        return chosen.pop()
    raise ValueError(f"the image records {len(found)} digests for "
                     f"{parse_image_ref(repository).repository} and none is decided by the approved or preferred digest: "
                     f"{', '.join(sorted(found))}")
