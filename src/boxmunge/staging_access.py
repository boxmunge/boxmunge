# SPDX-License-Identifier: Apache-2.0
"""Who may reach a project's staging site, decided before stage changes anything.

Production's site is the operator's caddy.override.conf when there is one,
which is where an operator puts access rules the manifest cannot express.
Staging is generated from the manifest and does not use that file, so a
project with an override would be staged without its rules. stage therefore
refuses unless staging is protected some other way, or the operator says it
may be public (--public-staging):

- STAGING_AUTH_USER and STAGING_AUTH_PASS both set: the generated site has
  basic auth. Exactly one set, or either empty, is always an error.
- an operator-written caddy.staging.override.conf: used verbatim as the
  staging site (read like caddy.override.conf), and counts as the protection.

A project with neither override nor credentials is staged as before.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from boxmunge.caddy import read_override

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

FLAG = "--public-staging"


class StagingAccessError(Exception):
    """Staging's protection is missing or unusable; the message says why."""


@dataclass(frozen=True)
class StagingAccess:
    auth: tuple[str, str] | None = None   # (user, bcrypt hash) for the generated site
    override: str | None = None           # caddy.staging.override.conf, verbatim
    public: bool = False                  # --public-staging, despite a production override

    def describe(self, gated: tuple[str, ...] = ()) -> str:
        """One line for stage's output, next to the URLs. `gated`: the route paths the
        generated staging site gates through the identity realm (its staging client)."""
        if self.override is not None:
            return "protected by your caddy.staging.override.conf"
        sign_in = f"{', '.join(gated)} need{'s' if len(gated) == 1 else ''} a sign-in through the identity realm"
        if self.auth is not None:
            extra = f"; {sign_in} as well" if gated else ""
            return f"protected by basic auth (user '{self.auth[0]}'){extra}"
        if gated:
            why = ", as --public-staging was given" if self.public else ""
            return (f"gated where production is: {sign_in}. Its other routes are open to anyone who can "
                    f"reach staging.<host>{why}")
        if self.public:
            return "NOT protected: public, as --public-staging was given"
        return "NOT protected: anyone who can reach staging.<host> can use it"


def _credentials(paths: BoxPaths, project: str) -> tuple[str, str] | None:
    from boxmunge.secrets import SecretsFile, get_internal_key
    secrets = SecretsFile.project(paths, project)   # boxmunge's own keys, not the app's
    user = get_internal_key(secrets, "STAGING_AUTH_USER")
    password = get_internal_key(secrets, "STAGING_AUTH_PASS")
    if user is None and password is None:
        return None
    if not user or not password:
        raise StagingAccessError(
            "STAGING_AUTH_USER and STAGING_AUTH_PASS must both be set and non-empty, or "
            f"both removed ('secrets set {project} KEY=VALUE' or 'secrets unset {project} KEY').")
    return user, password


def _hash(password: str) -> str:
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def staging_access(paths: BoxPaths, project: str, *, public_staging: bool = False,
                   ) -> StagingAccess:
    """Decide staging's protection. Raises StagingAccessError, with why and
    the ways forward, when the project must not be staged as it is."""
    try:
        production_override = read_override(paths.project_caddy_override(project))
        override = read_override(paths.project_staging_caddy_override(project))
    except OSError as e:
        raise StagingAccessError(str(e)) from e
    credentials = _credentials(paths, project)
    if override is not None:
        return StagingAccess(override=override)
    if credentials is not None:
        user, password = credentials
        return StagingAccess(auth=(user, _hash(password)))
    if production_override is not None and not public_staging:
        raise StagingAccessError(
            f"{project} has a caddy.override.conf, which staging does not use, so "
            f"staging.<host> would be served without its access rules. Either protect "
            f"staging (set STAGING_AUTH_USER and STAGING_AUTH_PASS with 'secrets set', "
            f"or write {paths.project_staging_caddy_override(project).name} in the "
            f"project directory, used verbatim for the staging site), or stage it "
            f"publicly on purpose with {FLAG}.")
    return StagingAccess(public=production_override is not None)
