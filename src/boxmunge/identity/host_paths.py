# SPDX-License-Identifier: Apache-2.0
"""Where the identity service's directories live on the host (contract v2 §2.3).

One definition for every root-side reader and writer: the lifecycle (start,
stop, chown), backup (the export directory) and restore (placing a snapshot
or a journal). Everything is under `<root>/identity/`, which the apid units
cannot reach. `backups/` is boxmunge's own, root-only; the others are the
identity service's, owned by its remapped uids.
"""
from __future__ import annotations

from pathlib import Path

# Start order is signer -> admin -> front (contract §2.2); stop is the reverse,
# front first, so nothing is staged after admin's final journal flush on SIGTERM.
CONTAINERS = ("boxmunge-idp-signer", "boxmunge-idp-admin", "boxmunge-idp-front")
STOP_ORDER = tuple(reversed(CONTAINERS))
COMPOSE_PROJECT = "boxmunge-idp"
UNIT = "boxmunge-idp.service"

# The socket directories (contract §2.3 /run/niobiumm/{signer,admin}). /run is
# a tmpfs, so the lifecycle makes them again at every start.
RUN_ROOT = Path("/run/boxmunge-idp")

# The identity service's own directories under identity/ (contract §2.3), by
# the role that owns each: (owner role, group role, mode). Roles are the
# container uids 64100-64103, mapped through the userns remap on the host.
GROUP, FRONT, SIGNER, ADMIN = 64100, 64101, 64102, 64103
SERVICE_DIRS = {
    "data": (ADMIN, GROUP, 0o3770),   # sticky, as admin sets it at start-up (contract §2.3)
    "config": (ADMIN, GROUP, 0o2750),
    "witness": (ADMIN, GROUP, 0o2750),
    "journal": (ADMIN, ADMIN, 0o700),
    "export": (ADMIN, ADMIN, 0o700),
    "keys": (SIGNER, SIGNER, 0o700),
}
WITNESS_FILE_MODE = 0o640   # what admin gives each record in witness/ (contract §3.3)
RUN_DIRS = {"signer": (SIGNER, GROUP, 0o750), "admin": (ADMIN, ADMIN, 0o700)}


def identity_root(paths) -> Path:
    return paths.root / "identity"


def compose_file(paths) -> Path:
    """The rendered compose file the service runs (root's, 0600)."""
    return identity_root(paths) / "compose.yml"


def service_state_file(paths) -> Path:
    """Root's record of the verified image the service runs (image_check)."""
    return identity_root(paths) / "service.json"


def token_dir(paths) -> Path:
    """caddy/idp/: mounted read-only into Caddy (/etc/caddy/idp) and front (/etc/niobiumm)."""
    return paths.caddy / "idp"


def token_file(paths) -> Path:
    return token_dir(paths) / "proxy-token"


def data_dir(paths) -> Path:
    return identity_root(paths) / "data"


def realm_stores_dir(paths) -> Path:
    """`data/realms/`: one `<realm_id>.sqlite` per realm."""
    return data_dir(paths) / "realms"


def journal_dir(paths) -> Path:
    return identity_root(paths) / "journal"


def witness_dir(paths) -> Path:
    """`witness/`: the identity service's records of each realm (`<realm_id>.gen`, `.head`, `.intent`)."""
    return identity_root(paths) / "witness"


def export_dir(paths) -> Path:
    return identity_root(paths) / "export"


def backups_dir(paths) -> Path:
    """boxmunge's encrypted realm snapshots and journal copies (root 0700)."""
    return identity_root(paths) / "backups"
