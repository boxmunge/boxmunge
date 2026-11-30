# SPDX-License-Identifier: Apache-2.0
"""Is this digest signed by a publisher the box trusts for its repository?

check_digest asks supply_chain.publishers which publishers cover the
repository (the shipped baseline, the host's trust, the project's trust;
Caddy gets the first two) and runs verify.verify_image for each, in that
order, until one passes. It returns the Verification to record, None when
no publisher covers the repository (nothing to check: the cooldown
governs), and raises VerifyError, naming each publisher's failure, when
every covering publisher's check failed.

signature_check wraps it for the nightly gate, `supply-chain approve` and
skip-cooldown (gate.verify_candidate): a failed check is logged as a
warning and re-raised, and the caller lets the digest soak normally with
"signature check failed: <first line>" shown. That is not a fallback:
verification is the way past the cooldown, and a digest that fails it
simply takes the ordinary path.

cosign reaches the registry with the invoking user's docker credentials,
as the registry probe does: `~/.docker` of the user in the password
database (root's for the nightly run, deploy's for a job), or anonymous
access when that user has none.
"""
from __future__ import annotations

import os
import pwd
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.log import log_warning
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import Entry, Verification
from boxmunge.supply_chain.publishers import Publisher, platform_publishers_for, publishers_for
from boxmunge.supply_chain.verify import Identity, VerifyError, verify_image

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "supply-chain"
CADDY = "caddy"

SignatureCheck = Callable[[Entry, str], "Verification | None"]


def docker_config_dir() -> Path | None:
    """The invoking user's docker config directory, or None when it has none."""
    found = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".docker"
    return found if found.is_dir() else None


def first_line(text: str) -> str:
    return text.strip().splitlines()[0] if text.strip() else "(no detail)"


def covering(paths: BoxPaths, project: str | None, repository: str) -> tuple[Publisher, ...]:
    """The publishers that may vouch for `repository` in `project` (None:
    Caddy). Raises StateError for an unusable baseline or decisions file."""
    try:
        if project is None:
            return platform_publishers_for(paths, repository)
        return publishers_for(paths, project, repository)
    except ValueError as e:
        raise StateError(str(e)) from e


def verify_identity(identity: Identity, repository: str, digest: str) -> None:
    """Verify `repository@digest` was signed by `identity`, with the invoking
    user's registry credentials; raises VerifyError."""
    verify_image(repository, digest, identity, docker_config=docker_config_dir())


def verify_with(publisher: Publisher, repository: str, digest: str,
                now: datetime) -> Verification:
    """Verify `repository@digest` against one publisher; raises VerifyError."""
    verify_identity(publisher.identity, repository, digest)
    return Verification(digest, publisher.name, now, publisher.source, publisher.decision_id)


def check_digest(paths: BoxPaths, project: str | None, repository: str, digest: str,
                 now: datetime) -> Verification | None:
    """The Verification of `repository@digest` by the first covering
    publisher whose signature checks, None when none covers it. Raises
    VerifyError when every covering publisher's check failed, StateError
    when the publishers cannot be read."""
    failures: list[str] = []
    for publisher in covering(paths, project, repository):
        try:
            return verify_with(publisher, repository, digest, now)
        except VerifyError as e:
            failures.append(f"{e} (publisher {publisher.name})")
    if failures:
        raise VerifyError("\n".join(failures))
    return None


def signature_check(paths: BoxPaths, target: str, now: datetime) -> SignatureCheck:
    """The check the gate runs on a target's candidate digests: check_digest,
    with a failure logged as a warning before it is raised."""
    project = None if target == CADDY else target

    def check(entry: Entry, digest: str) -> Verification | None:
        try:
            return check_digest(paths, project, entry.repository, digest, now)
        except VerifyError as e:
            log_warning(COMPONENT, f"{target}: the signature check of {entry.repository}@"
                        f"{digest} failed, so it waits out the cooldown: "
                        f"{first_line(str(e))}", paths, project=project)
            raise
    return check
