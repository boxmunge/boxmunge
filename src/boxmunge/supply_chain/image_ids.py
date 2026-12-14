# SPDX-License-Identifier: Apache-2.0
"""Operational reporting of local image IDs changing under a registry digest."""
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths


def log_refresh(paths: BoxPaths, project: str, service: str, digest: str,
                old_id: str | None, new_id: str) -> None:
    if old_id is None or old_id == new_id:
        return  # nothing recorded before, or nothing changed: no refresh to report
    log_operation(
        "supply-chain", f"{project}/{service}: registry digest {digest} unchanged; "
        f"refreshed local image_id from {old_id} to {new_id}", paths, project=project,
        detail={"service": service, "digest": digest,
                "old_image_id": old_id, "new_image_id": new_id})
