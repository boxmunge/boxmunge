# SPDX-License-Identifier: Apache-2.0
"""The approved digests and bases in the overlay (supply_chain.ledger).

Each registry service runs `image: <repository>@<digest>`; each build service
gets a BuildKit named context per approved `FROM` base,
`docker-image://<repository>@<digest>`, keyed by the name BuildKit looks that
FROM up by (refs.context_name), so the build runs on exactly that base even
with `--pull` and after its tag moved; the same context serves a `COPY
--from` or `RUN --mount from` of that ref. A build's frontend (a bases key
refs.frontend_key) is pinned as `build.args.BUILDKIT_SYNTAX:
<repository>@<digest>`, which BuildKit prefers over the `# syntax=`
directive. Every entry is checked against compose.yml first; one that does
not fit it raises, never renders a tag.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from boxmunge.compose_errors import ComposeError, LedgerMismatch
from boxmunge.supply_chain.build_bases import SYNTAX_ARG
from boxmunge.supply_chain.refs import (
    ImageName, base_image, context_name, is_frontend, parse_image_ref,
)

_NOT_THIS_RELEASE = "The supply-chain ledger's digests are not this release's."


def apply_approved(services: dict[str, Any], declared: dict[str, Any],
                   digests: Mapping[str, str],
                   bases: Mapping[str, Mapping[str, str]]) -> None:
    """Set the approved images and base contexts on `services` (the
    overlay's) for the compose.yml services `declared`. Raises
    LedgerMismatch for an entry compose.yml does not fit, ComposeError for
    a malformed one or a compose.yml that claims a base context itself."""
    for service, ref in digests.items():
        what = f"the approved digest of service {service!r} ({ref})"
        user_svc = _declared(declared, service, what)
        if _builds(user_svc):
            raise LedgerMismatch(f"{what}: the service is built on this server, so it has "
                                 f"approved bases, not a digest. {_NOT_THIS_RELEASE}")
        approved = _by_digest(ref, what)
        _check_image(user_svc, approved, ref, what)
        services.setdefault(service, {})["image"] = ref
    for service, refs in bases.items():
        what = f"the approved bases of service {service!r}"
        user_svc = _declared(declared, service, what)
        if not _builds(user_svc):
            raise LedgerMismatch(f"{what}: the service builds nothing, so it has an "
                                 f"approved digest, not bases. {_NOT_THIS_RELEASE}")
        contexts = _contexts({k: v for k, v in refs.items() if not is_frontend(k)}, what)
        _check_user_contexts(user_svc, contexts, what)
        if contexts:
            services.setdefault(service, {}).setdefault("build", {})[
                "additional_contexts"] = contexts
        frontend = _frontend({k: v for k, v in refs.items() if is_frontend(k)}, user_svc,
                             what)
        if frontend is not None:
            services.setdefault(service, {}).setdefault("build", {})["args"] = {
                SYNTAX_ARG: frontend}


def _builds(user_svc: Any) -> bool:
    return isinstance(user_svc, dict) and user_svc.get("build") is not None


def _declared(declared: dict[str, Any], service: str, what: str) -> Any:
    if service not in declared:
        raise LedgerMismatch(f"{what}: compose.yml has no such service. {_NOT_THIS_RELEASE}")
    return declared[service]


def _by_digest(ref: str, what: str) -> ImageName:
    """`ref` parsed; it must be `repository@digest` and nothing else."""
    try:
        name = parse_image_ref(ref)
    except ValueError as e:
        raise ComposeError(f"{what}: {e}") from e
    if name.digest is None or name.tag is not None or ref != name.by_digest(name.digest):
        raise ComposeError(f"{what}: {ref!r} is not <repository>@sha256:<digest>")
    return name


def _check_image(user_svc: Any, approved: ImageName, ref: str, what: str) -> None:
    """compose.yml's image must be the approved digest's repository, and a
    digest written there must be the approved one."""
    image = user_svc.get("image") if isinstance(user_svc, dict) else None
    if not isinstance(image, str) or not image:
        raise LedgerMismatch(f"{what}: compose.yml gives the service no image. "
                             f"{_NOT_THIS_RELEASE}")
    try:
        written = parse_image_ref(image)
    except ValueError as e:
        raise ComposeError(f"{what}: compose.yml's image: {e}") from e
    if written.repository != approved.repository:
        raise LedgerMismatch(f"{what}: compose.yml runs {image}, another repository. "
                             f"{_NOT_THIS_RELEASE}")
    if written.digest is not None and written.digest != approved.digest:
        raise LedgerMismatch(f"{what}: compose.yml pins {image}, another digest. "
                             f"{_NOT_THIS_RELEASE}")


def _contexts(refs: Mapping[str, str], what: str) -> dict[str, str]:
    contexts: dict[str, str] = {}
    for from_ref, ref in refs.items():
        base = f"{what}, FROM {from_ref}"
        try:
            name = context_name(from_ref)
        except ValueError as e:
            raise ComposeError(f"{base}: {e}") from e
        _by_digest(ref, base)
        value = f"docker-image://{ref}"
        if contexts.setdefault(name, value) != value:
            raise ComposeError(f"{base}: another spelling of the same base is approved at "
                               f"another digest ({contexts[name]}); one build cannot run "
                               f"both")
    return contexts


def _frontend(refs: Mapping[str, str], user_svc: dict[str, Any], what: str) -> str | None:
    """The approved frontend `repository@digest`, or None. compose.yml's own
    BUILDKIT_SYNTAX, when it gives one, must be the frontend the ledger
    recorded (its ref, or that very digest)."""
    if not refs:
        return None
    if len(refs) > 1:
        raise ComposeError(f"{what}: {len(refs)} frontends are approved ({', '.join(refs)}); "
                           f"one build runs one")
    (key, ref), = refs.items()
    _by_digest(ref, f"{what}, # syntax={base_image(key)}")
    build = user_svc.get("build")
    args = build.get("args") if isinstance(build, dict) else None
    if isinstance(args, list):
        args = dict(str(e).split("=", 1) if "=" in str(e) else (str(e), None) for e in args)
    own = args.get(SYNTAX_ARG) if isinstance(args, dict) else None
    if own is not None and own != base_image(key) and not _same_image(f"docker-image://{own}",
                                                                      f"docker-image://{ref}"):
        raise LedgerMismatch(f"{what}: compose.yml's build.args {SYNTAX_ARG} is {own}, not "
                             f"the approved frontend {base_image(key)}. {_NOT_THIS_RELEASE}")
    return ref


def _check_user_contexts(user_svc: dict[str, Any], contexts: dict[str, str],
                         what: str) -> None:
    """A base context compose.yml names itself is refused, not replaced:
    the build would silently stop running what the user wrote. One that
    names the very digest approved (the release recorded it from that
    context: supply_chain.release_digests) is the same context."""
    build = user_svc.get("build")
    own = build.get("additional_contexts") if isinstance(build, dict) else None
    if isinstance(own, list):
        own = dict(str(e).split("=", 1) if "=" in str(e) else (str(e), "") for e in own)
    if not isinstance(own, dict):
        return
    claimed = sorted(name for name in set(own) & set(contexts)
                     if not _same_image(own[name], contexts[name]))
    if claimed:
        name = claimed[0]
        raise ComposeError(
            f"{what}: compose.yml's build.additional_contexts already names {name!r} "
            f"({own[name]}), the base boxmunge pins to {contexts[name]}. Remove it from "
            f"compose.yml: the box runs the base it approved")


def _same_image(own: Any, ours: str) -> bool:
    """True when compose.yml's context value is the approved base itself."""
    prefix = "docker-image://"
    if not isinstance(own, str) or not own.startswith(prefix):
        return False
    try:
        a = parse_image_ref(own.removeprefix(prefix))
        b = parse_image_ref(ours.removeprefix(prefix))
    except ValueError:
        return False
    return a.digest is not None and (a.repository, a.digest) == (b.repository, b.digest)
