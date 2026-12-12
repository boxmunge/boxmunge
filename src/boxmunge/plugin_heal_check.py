# SPDX-License-Identifier: Apache-2.0
"""What heal checks about an installed plugin before running it again.

Source releases require their recorded local image ID on the box, without a
registry digest or publisher. Registry releases keep the checks below.

Heal does not verify the signature again: it reruns the digest install
verified. It does check that the record still describes that: a publisher
pin that parses, an image pinned by digest in a repository that pin covers,
and the image present on this box. Each problem names the full reinstall
command, built from the record's version and publisher pin, that restores
the plugin from its signed release.
"""
import shlex

from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.verify import Identity


def reinstall_command(publisher, version):
    """The install command that reproduces this record's pin, quoted for a shell."""
    argv = ["sudo", "boxmunge-server", "plugin", "install", publisher.match_prefix, "--version", version,
            "--publisher-issuer", publisher.issuer, "--publisher-subject", publisher.subject_regexp]
    if publisher.source_repository is not None:
        argv += ["--publisher-repository", publisher.source_repository]
    return shlex.join(argv)


def record_problem(name, entry, image_present):
    """Why `entry` cannot be healed as recorded, or None.

    `image_present` answers False only when the image is definitely absent;
    it raises when it cannot tell, and that propagates to the caller."""
    release = entry.get("release") if isinstance(entry, dict) else None
    if not isinstance(release, dict):
        return f"Plugin {name} has no release record. Remove it and install it again over SSH."
    from boxmunge.plugin_manifest import validate_release
    try:
        validate_release(release)
    except ValueError as exc:
        return f"Plugin {name}'s release record is unreadable ({exc}). Inspect plugin list over SSH."
    if release.get("kind", "registry") == "source":
        if not image_present(release["image_id"]):
            return (f"Plugin {name}'s local source image {release['image_id']} is not on this box. "
                    "Run its plugin install --source command over SSH to rebuild it.")
        return None
    try:
        version = release["version"]
        if not isinstance(version, str) or not version:
            raise ValueError(f"version {version!r} is not a release version")
        publisher = Identity(**release["publisher"])
        image = parse_image_ref(release["image"])
    except (KeyError, TypeError, ValueError) as exc:
        return (f"Plugin {name}'s release record is unreadable ({exc}). Remove it and install it "
                "again over SSH with its reviewed publisher pin.")
    reinstall = reinstall_command(publisher, version)
    if image.digest is None:
        return f"Plugin {name}'s image {release['image']} is not pinned by digest. Run `{reinstall}` over SSH."
    if not publisher.covers(image.repository):
        return (f"Plugin {name}'s image repository {image.repository} is not covered by its publisher "
                f"pin ({publisher.match_prefix}). Inspect the record, then run `{reinstall}` over SSH.")
    if not image_present(image.by_digest(image.digest)):
        return (f"Plugin {name}'s image {image.repository}@{image.digest} is not on this box. "
                f"Run `{reinstall}` over SSH to pull and verify it again.")
    return None
