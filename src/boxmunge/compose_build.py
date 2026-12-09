# SPDX-License-Identifier: Apache-2.0
"""Build-input isolation rules for user compose files.

A build runs on the host's builder, as whoever runs the deploy, so every
input it reads from the host must stay inside the project: the context,
each named additional context, the Dockerfile (resolved against the
context, the way the builder resolves it), and any cache directory. The
remote forms with public qualified hosts stay allowed: HTTP(S)
and `git://` contexts, `docker-image://` and `service:` additional
contexts, registry and inline caches. SSH git contexts (`git@`, `ssh://`)
are refused: Compose forwards the deploying user's SSH agent to fetch
them, as with `build.ssh`. Anything else, including build keys this
module does not know, is refused, because it cannot be checked.

Build privileges (`network: host`, `privileged`, `entitlements`) are
hardening questions and live in compose_service_rules; these rules are not
relaxed by `security.profile: off`.
"""
from __future__ import annotations

import csv
import posixpath
from pathlib import Path
from typing import Any

from boxmunge.build_urls import remote_problem
from boxmunge.compose_mounts import host_path_forms, outside_roots

_REMOTE_PREFIXES = ("https://", "http://", "git://")
_SSH_PREFIXES = ("ssh://", "git@")
_ADDITIONAL_PREFIXES = _REMOTE_PREFIXES + ("docker-image://", "service:")
# build_local_images.EXPORTS_CONTEXT, which boxmunge adds to every build it hands bases to.
_RESERVED_CONTEXT = "boxmunge-exports"
# Cache backends that read and write only a registry, with the keys each
# accepts (buildx parses entries as CSV with case-insensitive keys).
_SAFE_CACHE_KEYS: dict[str, frozenset[str]] = {
    "registry": frozenset({
        "type", "ref", "mode", "image-manifest", "oci-mediatypes", "compression",
        "compression-level", "force-compression", "ignore-error",
    }),
    "inline": frozenset({"type"}),
}
_ALLOWED_BUILD_NETWORKS = frozenset({"", "default", "none", "host"})

# Keys that read nothing from the host and grant nothing beyond an ordinary
# build.
_PLAIN_KEYS = frozenset({
    "args", "extra_hosts", "isolation", "labels",
    "no_cache", "no_cache_filter", "platforms", "provenance", "pull", "sbom",
    "shm_size", "target", "ulimits",
})
# Checked here, in compose_images (`tags`, `dockerfile_inline` images) or
# (privileges) in compose_service_rules. `secrets` names top-level secrets,
# which compose_isolation keeps to files inside the project.
_CHECKED_KEYS = frozenset({
    "context", "dockerfile", "additional_contexts", "network", "cache_from",
    "cache_to", "ssh", "entitlements", "privileged", "secrets", "tags",
    "dockerfile_inline",
})

_KEEP_INSIDE = "Keep every build input inside the project directory."


def _is_remote(ref: str) -> bool:
    return ref.startswith(_REMOTE_PREFIXES)


def _has_scheme(ref: str) -> bool:
    return "://" in ref


def _is_ssh(ref: str) -> bool:
    return ref.startswith(_SSH_PREFIXES)


def is_local_ref(ref: str, *, additional: bool = False) -> bool:
    """True for a build input Compose reads from this host's filesystem: not
    a URL or other scheme, not an SSH git context and, for an additional
    context, not ``service:<name>``."""
    if _has_scheme(ref) or _is_ssh(ref):
        return False
    return not (additional and ref.startswith("service:"))


_SSH_ADVICE = (
    "is fetched over SSH, so Compose hands the build the deploying user's "
    "SSH agent. Use an https:// git URL, or vendor the code into the project."
)


def _cache_problem(entry: Any) -> bool:
    """True unless the entry is a plain registry ref or a registry/inline
    cache using only that backend's keys."""
    text = str(entry)
    if "=" not in text and "," not in text and '"' not in text:
        return False  # a bare registry reference
    fields: dict[str, str] = {}
    for field in next(csv.reader([text]), []):
        key, sep, value = field.partition("=")
        if not sep:
            return True
        fields[key.strip().lower()] = value.strip()
    allowed = _SAFE_CACHE_KEYS.get(fields.get("type", "registry").lower())
    return allowed is None or not set(fields) <= allowed


class _BuildCheck:
    def __init__(self, svc_name: str, base_dir: Path, roots: tuple[Path, ...]) -> None:
        self.prefix = f"service {svc_name}:"
        self.base_dir = base_dir
        self.roots = roots
        self.problems: list[str] = []

    def _outside(self, label: str, path: str) -> None:
        if outside_roots(path, self.base_dir, self.roots):
            norm, _ = host_path_forms(path, self.base_dir)
            self.problems.append(
                f"{self.prefix} {label} resolves to {norm}, outside the project "
                f"directory. {_KEEP_INSIDE}"
            )

    def context(self, context: Any) -> str | None:
        """Check the main context; return its local path, or None if remote."""
        if context is None:
            return "."
        if not isinstance(context, str) or not context:
            self.problems.append(f"{self.prefix} build context {context!r} must be a path")
            return None
        if _is_ssh(context):
            self.problems.append(f"{self.prefix} build context {context!r} {_SSH_ADVICE}")
            return None
        if _is_remote(context):
            if problem := remote_problem(context):
                self.problems.append(f"{self.prefix} build context {context!r} {problem}")
            return None
        if _has_scheme(context):
            self.problems.append(
                f"{self.prefix} build context {context!r} is neither a path nor a "
                f"git or HTTP(S) URL. Use a directory inside the project or a "
                f"remote git repository."
            )
            return None
        self._outside(f"build context {context!r}", context)
        return context

    def dockerfile(self, dockerfile: Any, context: str | None) -> None:
        if not isinstance(dockerfile, str) or not dockerfile:
            return
        if not dockerfile.startswith("/") and context is None:
            return  # a path inside the remote repository
        local = dockerfile if dockerfile.startswith("/") else posixpath.join(
            host_path_forms(context or ".", self.base_dir)[0], dockerfile,
        )
        self._outside(f"build.dockerfile {dockerfile!r}", local)

    def additional_contexts(self, contexts: Any) -> None:
        if contexts is None:
            return
        if isinstance(contexts, list):
            contexts = dict(
                str(e).split("=", 1) if "=" in str(e) else (str(e), "") for e in contexts
            )
        if not isinstance(contexts, dict):
            self.problems.append(f"{self.prefix} build.additional_contexts must be a mapping")
            return
        for name, ref in contexts.items():
            label = f"build.additional_contexts.{name} {ref!r}"
            if str(name).lower() == _RESERVED_CONTEXT:
                self.problems.append(f"{self.prefix} build.additional_contexts.{name}: the name is "
                                     f"reserved for the base images boxmunge hands to the build; "
                                     f"rename the context")
            elif not isinstance(ref, str) or not ref:
                self.problems.append(f"{self.prefix} {label} must be a path")
            elif _is_ssh(ref):
                self.problems.append(f"{self.prefix} {label} {_SSH_ADVICE}")
            elif _is_remote(ref):
                if problem := remote_problem(ref):
                    self.problems.append(f"{self.prefix} {label} {problem}")
            elif ref.startswith(_ADDITIONAL_PREFIXES):
                continue
            elif _has_scheme(ref):
                self.problems.append(
                    f"{self.prefix} {label} reads from the host or a source "
                    f"boxmunge cannot check (oci-layout:// reads a host "
                    f"directory). Use a directory inside the project, "
                    f"docker-image://<image>, service:<name>, or a remote git URL."
                )
            else:
                self._outside(label, ref)

    def caches(self, key: str, entries: Any) -> None:
        for entry in entries if isinstance(entries, list) else [entries]:
            if entry is not None and _cache_problem(entry):
                self.problems.append(
                    f"{self.prefix} build.{key} entry {entry!r} uses a cache that "
                    f"reads or writes host paths or a store boxmunge cannot check. "
                    f"Use type=registry,ref=<image> or type=inline, or remove it."
                )

    def network(self, network: Any) -> None:
        if network is None:
            return
        if not isinstance(network, str) or network.strip().lower() not in _ALLOWED_BUILD_NETWORKS:
            self.problems.append(
                f"{self.prefix} build.network {network!r} attaches build steps to "
                f"a Docker network by name, which may be another project's. "
                f"Remove it (builds use the default build network), or use none."
            )

    def ssh(self, ssh: Any) -> None:
        if ssh:
            self.problems.append(
                f"{self.prefix} build.ssh {ssh!r} hands build steps the SSH agent "
                f"or private key files of whoever runs the deploy. Remove it: "
                f"vendor private dependencies into the project before bundling, "
                f"or pass a credential as a build secret whose file is inside "
                f"the project."
            )

    def unknown_keys(self, build: dict[str, Any]) -> None:
        for key in build:
            if key in _PLAIN_KEYS or key in _CHECKED_KEYS or str(key).startswith("x-"):
                continue
            self.problems.append(
                f"{self.prefix} build.{key} is not a build option boxmunge "
                f"knows how to check. Remove it."
            )


def local_build_inputs(build: Any, base_dir: Path) -> list[tuple[str, str]]:
    """(what, absolute path) for every host path a build reads: the local
    context, the Dockerfile, and each local additional context. Remote and
    non-path forms read nothing from this host and are left out (and
    build_problems refuses the ones it cannot check)."""
    build = {"context": build} if isinstance(build, str) else build
    if not isinstance(build, dict):
        return []
    inputs: list[tuple[str, str]] = []
    context = build.get("context", ".")
    local_context = isinstance(context, str) and bool(context) and is_local_ref(context)
    if local_context:
        inputs.append(("build context", host_path_forms(context, base_dir)[0]))
    dockerfile = build.get("dockerfile") or "Dockerfile"
    if build.get("dockerfile_inline") is None and isinstance(dockerfile, str):
        if local_context and not dockerfile.startswith("/"):
            dockerfile = posixpath.join(inputs[0][1], dockerfile)
        if dockerfile.startswith("/"):
            inputs.append(("Dockerfile", host_path_forms(dockerfile, base_dir)[0]))
    contexts = build.get("additional_contexts")
    if isinstance(contexts, list):
        contexts = dict(str(e).split("=", 1) for e in contexts if "=" in str(e))
    for name, ref in (contexts.items() if isinstance(contexts, dict) else ()):
        if isinstance(ref, str) and ref and is_local_ref(ref, additional=True):
            inputs.append((f"additional context {name}", host_path_forms(ref, base_dir)[0]))
    return inputs


def local_dockerfile(build: Any, base_dir: Path, roots: tuple[Path, ...]) -> Path | None:
    """The Dockerfile a build reads from this host, if it is inside the
    project (anything else is refused by build_problems, and not read)."""
    dockerfile = dict(local_build_inputs(build, base_dir)).get("Dockerfile")
    if dockerfile is None or outside_roots(dockerfile, base_dir, roots):
        return None
    return Path(dockerfile)


def build_problems(
    svc_name: str, build: Any, base_dir: Path, roots: tuple[Path, ...],
) -> list[str]:
    """Return every build input of one service that reaches outside the project."""
    if build is None:
        return []
    if isinstance(build, str):
        build = {"context": build}
    if not isinstance(build, dict):
        return [f"service {svc_name}: build must be a path or a mapping"]
    check = _BuildCheck(svc_name, base_dir, roots)
    check.unknown_keys(build)
    context = check.context(build.get("context"))
    check.dockerfile(build.get("dockerfile"), context)
    check.additional_contexts(build.get("additional_contexts"))
    for key in ("cache_from", "cache_to"):
        check.caches(key, build.get(key))
    check.network(build.get("network"))
    check.ssh(build.get("ssh"))
    return check.problems
