# SPDX-License-Identifier: Apache-2.0
"""A plugin's release in its supply-chain ledger.

No deploy runs for a plugin: the plugin lifecycle (plugin install, `ui
enable`, the dashboard starter's update after a platform upgrade, heal)
writes the plugin project's compose.yml itself (plugin_backend.provision).
It records here what that compose.yml will run, as a deploy records its
release (release_digests.record_release), so the nightly container-update
judges the plugin against the image installed:

- A registry plugin is pinned by digest. Its service is approved
  `how=compose`: compose.yml names the digest and only the lifecycle moves
  it, so the gate never probes it (gate.plan_target). A container then
  running any other image is digest drift, and still warns.
- A source-built plugin runs a bare local image ID, which no registry
  serves: its ledger holds no service. Any entry an earlier release left
  (grandfathering recorded such images "not yet identified") goes.

The lifecycle records before it registers or publishes anything, so a
ledger that cannot be written refuses the install with nothing changed
and the running plugin left alone (never withdrawn).

Root's nightly reconciles too (reconcile_plugin_ledger), before the gate
judges a plugin project: a registry plugin's ledger is brought to the
digest root's plugins.yml pins, never to what a container runs. This
repairs ledgers written before the lifecycle recorded its releases.

Callers hold the plugin's project lock; the ledger lock is taken inside
it, the order every ledger writer keeps.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

import yaml

from boxmunge.compose_images import is_local_image_id
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.log import log_operation, log_warning
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import Ledger, read_ledger, update_ledger
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.release_digests import approved_entry

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "container-update"


class PluginLedgerError(ValueError):
    """The plugin's ledger could not be read or written."""


def release_image(release: dict[str, Any]) -> str:
    """The image a plugin release runs: a source build's local image ID, or
    the registry image pinned by digest."""
    return release["image_id"] if release.get("kind", "registry") == "source" else release["image"]


def check_pin(project: str, image: str) -> None:
    """Refuse an image that is neither a local image ID nor pinned by
    digest. Pure: nothing is read or written."""
    if is_local_image_id(image):
        return
    if parse_image_ref(image).digest is None:
        raise ValueError(f"plugin {project} image {image} is not pinned by digest")


def record_plugin_release(paths: BoxPaths, project: str, service: str, image: str,
                          now: datetime | None = None) -> None:
    """Make the plugin project's ledger hold what its compose.yml runs:
    `service` on `image` (`<repository>@<digest>`, or a local image ID).
    Bases and untracked bases are kept. Docker is not asked. Raises
    ValueError for an image not pinned, PluginLedgerError (naming the
    file and the fix) for a ledger that cannot be read or written."""
    check_pin(project, image)
    now = now or datetime.now(timezone.utc)
    if is_local_image_id(image):
        change = lambda ledger: replace(ledger, services={})  # noqa: E731
    else:
        name = parse_image_ref(image)

        def change(ledger: Ledger) -> Ledger:
            old = ledger.services.get(service)
            # The image ID is kept for the same release; for a new one the
            # nightly records it (gate._image_known) from the running container.
            same = (old is not None and old.ref == image and old.approved is not None
                    and old.approved.digest == name.digest)
            entry = approved_entry(old, image, name.repository, name.digest, "compose", now,
                                   old.image_id if same else None)
            return replace(ledger, services={service: entry})
    try:
        update_ledger(paths, project, change)
    except (StateError, OSError) as e:
        path = paths.supply_chain_ledger(project)
        raise PluginLedgerError(
            f"Cannot record plugin {project}'s image in its supply-chain ledger {path}: {e}. "
            f"Nothing was changed and the running plugin was left as it is. Move {path} aside "
            f"(it holds this plugin's approval and its recorded bases, which are recorded "
            f"again), then retry."
        ) from e


def plugin_releases(paths: BoxPaths) -> dict[str, dict[str, Any]]:
    """{plugin: release} from root's plugins.yml; empty when there is none.
    Raises StateError when it cannot be read."""
    from boxmunge.plugin_store import installed
    return {name: grant.release for name, grant in installed(paths).items()
            if grant.release is not None}


def _compose_image(paths: BoxPaths, project: str, service: str) -> str | None:
    text = read_text_nofollow_or_none(paths.project_dir(project) / "compose.yml")
    doc = yaml.safe_load(text) if text else None
    try:
        image = doc["services"][service]["image"]
    except (TypeError, KeyError):
        return None
    return image if isinstance(image, str) else None


def reconcile_plugin_ledger(paths: BoxPaths, project: str, service: str,
                            release: dict[str, Any]) -> None:
    """Root's nightly, under the project lock: bring a registry plugin's
    ledger to the digest plugins.yml pins (`release`), logged with the old
    and new digest. Refused with a warning (at most one a day per plugin),
    the ledger left as it is, when the project's compose.yml pins another
    image. A source plugin is left
    alone: the gate does not judge it."""
    if release.get("kind", "registry") == "source":
        return
    pinned = release["image"]
    check_pin(project, pinned)
    try:
        composed = _compose_image(paths, project, service)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        composed = f"unreadable ({e})"
    if composed != pinned:
        from boxmunge.commands.check_all import _first_today
        if _first_today(paths, f"plugin {project} compose.yml differs from plugins.yml"):
            log_warning(COMPONENT, (
                f"Plugin {project}: plugins.yml pins {pinned}, but its compose.yml runs {composed}; "
                f"its ledger was left as it is. Run `sudo boxmunge-server plugin heal` to publish "
                f"the registered release again."), paths, project=project)
        return
    new = parse_image_ref(pinned).digest
    try:
        entry = read_ledger(paths, project).services.get(service)
    except StateError as e:
        raise PluginLedgerError(str(e)) from e
    old = entry.approved.digest if entry is not None and entry.approved is not None else None
    if (entry is not None and old == new and entry.ref == pinned
            and entry.approved.how == "compose"):
        return
    record_plugin_release(paths, project, service, pinned)
    log_operation(COMPONENT, f"Plugin {project}: plugin ledger refreshed to its pinned digest "
                  f"({old or 'none'} -> {new})", paths, project=project,
                  detail={"plugin": project, "old_digest": old, "new_digest": new})
