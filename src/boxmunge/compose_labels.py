# SPDX-License-Identifier: Apache-2.0
"""Compose container identity and the label namespace reserved for it."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from boxmunge.docker_run import DockerError

PREFIX = "com.docker.compose."
# Compose adds these to build results as well as containers. They do not
# establish container membership without the container creation metadata.
_BUILD_LABELS = {PREFIX + key for key in ("project", "service", "version")}
IDENTITY_LABELS = tuple(PREFIX + key for key in
                        ("project", "service", "oneoff", "config-hash",
                         "container-number", "project.working_dir"))


def has_identity(labels: Mapping[str, Any]) -> bool:
    """Require Compose's creation metadata before considering service membership.

    The service label is checked separately so an incomplete service identity
    still produces the existing operator guidance.
    """
    project, _, oneoff, config_hash, number, working_dir = (
        labels.get(key, "") for key in IDENTITY_LABELS)
    return (isinstance(project, str) and bool(project)
            and isinstance(oneoff, str) and oneoff.lower() in ("true", "false")
            and isinstance(config_hash, str) and bool(config_hash)
            and (number == "" if oneoff.lower() == "true" else
                 isinstance(number, str) and number.isascii() and number.isdecimal()
                 and bool(number.strip("0")))
            and isinstance(working_dir, str) and working_dir.startswith("/"))


def refuse_image_labels(doc: Mapping[str, Any], ref: str) -> None:
    """An image must leave Compose's container labels to the container creator."""
    labels = (doc.get("Config") or {}).get("Labels") or {}
    if not isinstance(labels, dict):
        raise DockerError(f"image {ref}: Config.Labels is not an object; rebuild the image "
                          "with a label mapping")
    reserved = sorted(key for key in labels if key.startswith(PREFIX) and key not in _BUILD_LABELS)
    if reserved:
        raise DockerError(f"image {ref} defines reserved Compose container labels: {', '.join(reserved)}. "
                          "Remove these labels from the image, rebuild or "
                          "select another image, then redeploy the project.")
