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

# Start order is signer -> admin -> front (contract §2.2); stop is the reverse.
CONTAINERS = ("boxmunge-idp-signer", "boxmunge-idp-admin", "boxmunge-idp-front")


def identity_root(paths) -> Path:
    return paths.root / "identity"


def data_dir(paths) -> Path:
    return identity_root(paths) / "data"


def realm_stores_dir(paths) -> Path:
    """`data/realms/`: one `<realm_id>.sqlite` per realm."""
    return data_dir(paths) / "realms"


def journal_dir(paths) -> Path:
    return identity_root(paths) / "journal"


def export_dir(paths) -> Path:
    return identity_root(paths) / "export"


def backups_dir(paths) -> Path:
    """boxmunge's encrypted realm snapshots and journal copies (root 0700)."""
    return identity_root(paths) / "backups"
