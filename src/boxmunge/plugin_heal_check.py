# SPDX-License-Identifier: Apache-2.0
"""What heal checks about an installed plugin before running it again.

Heal does not verify the signature again: it reruns the digest install
verified. It does check that the record still describes that: a publisher
pin that parses, an image pinned by digest in a repository that pin covers,
and the image present on this box. Each problem names the reinstall that
restores the plugin from its signed release.
"""
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.verify import Identity


def record_problem(name, entry, image_present):
    """Why `entry` cannot be healed as recorded, or None."""
    release = entry.get("release") if isinstance(entry, dict) else None
    if not isinstance(release, dict):
        return f"Plugin {name} has no release record. Remove it and install it again over SSH."
    version = release.get("version")
    try:
        publisher = Identity(**release["publisher"])
        image = parse_image_ref(release["image"])
    except (KeyError, TypeError, ValueError) as exc:
        return (f"Plugin {name}'s release record is unreadable ({exc}). Remove it and install it "
                "again over SSH with its reviewed publisher pin.")
    reinstall = f"plugin install {image.repository} --version {version}"
    if image.digest is None:
        return f"Plugin {name}'s image {release['image']} is not pinned by digest. Run `{reinstall}` over SSH."
    if not publisher.covers(image.repository):
        return (f"Plugin {name}'s image repository {image.repository} is not covered by its publisher "
                f"pin ({publisher.match_prefix}). Inspect the record, then run `{reinstall}` over SSH.")
    if not image_present(image.by_digest(image.digest)):
        return (f"Plugin {name}'s image {image.repository}@{image.digest} is not on this box. "
                f"Run `{reinstall}` over SSH to pull and verify it again.")
    return None
