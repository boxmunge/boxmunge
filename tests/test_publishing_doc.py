# SPDX-License-Identifier: Apache-2.0
"""The publishing guide teaches one publisher pin that survives every update."""
import re
import shlex
from pathlib import Path

import pytest
import yaml

from boxmunge.supply_chain.verify import Identity

DOC = (Path(__file__).resolve().parents[1] / "docs/plugins/PUBLISHING.md").read_text()
SUBJECT = "https://github.com/owner/dashboard/.github/workflows/publish-plugin.yml@refs/tags/"


def _blocks(language):
    return re.findall(rf"```{language}\n(.*?)```", DOC, re.S)


def _installs():
    commands = [shlex.split(block.replace("\\\n", " ")) for block in _blocks("sh")]
    return [c for c in commands if c[:4] == ["sudo", "boxmunge-server", "plugin", "install"]]


def _updates():
    commands = [shlex.split(block) for block in _blocks("sh")]
    return [c for c in commands if c[:2] == ["boxmunge", "plugin-update"]]


def test_first_install_and_update_record_the_same_stable_pin():
    (first,) = _installs()
    (update,) = _updates()
    # The update names only the plugin and version; the pin comes from the registration.
    assert update[3:4] == ["--version"] and len(update) == 5
    pins = [{flag: first[first.index(flag) + 1] for flag in ("--publisher-issuer", "--publisher-subject",
                                                            "--publisher-repository")}]
    assert first[first.index("--version") + 1] != update[4]
    assert "--auth-host" in first
    subject = pins[0]["--publisher-subject"]
    Identity(pins[0]["--publisher-issuer"], subject, first[4], pins[0]["--publisher-repository"])
    for tag in ("1.2.3", "1.2.4", "10.0.0"):
        assert re.fullmatch(subject, SUBJECT + tag)
    for other in (SUBJECT + "1.2", SUBJECT + "1.2.3-rc.1", SUBJECT + "latest",
                  SUBJECT.replace("refs/tags/", "refs/heads/") + "1.2.3",
                  SUBJECT.replace("publish-plugin.yml", "other.yml") + "1.2.3",
                  SUBJECT.replace("owner/dashboard", "other/dashboard") + "1.2.3"):
        assert not re.fullmatch(subject, other)
    # The documented table row is the pin the commands use.
    assert f"| `{subject}` |" in DOC


def test_workflow_guard_and_build_driver_match_the_pin():
    (workflow,) = _blocks("yaml")
    run = yaml.safe_load(workflow)["jobs"]["publish"]["steps"][-1]["run"]
    guard = re.search(r'\[\[ "\$GITHUB_REF_NAME" =~ (\S+) \]\]', run).group(1)
    assert guard == r"^[0-9]+\.[0-9]+\.[0-9]+$"
    assert run.index("--driver docker-container") < run.index("docker buildx build --push")


def test_candidate_variant_is_identity_valid():
    subject = re.search(r"which then ends\n`@refs/tags/(\S+)`", DOC).group(1)
    pin = "^" + re.escape(SUBJECT).replace(r"\/", "/") + subject
    Identity("https://token.actions.githubusercontent.com", pin, "ghcr.io/owner/dashboard", "owner/dashboard")
    assert re.fullmatch(pin, SUBJECT + "1.3.0-rc.1") and re.fullmatch(pin, SUBJECT + "1.3.0")


def test_the_guide_lists_every_accepted_tag_suffix():
    from boxmunge.plugin_publisher import TAG_SUFFIXES
    for suffix in TAG_SUFFIXES:
        assert f"| `{suffix}` |" in DOC


def test_the_taught_pins_bind_to_one_exact_signer_per_version():
    from boxmunge.plugin_publisher import TAG_SUFFIXES, for_version
    (first,) = _installs()
    issuer, subject, repository = (first[first.index(flag) + 1] for flag in (
        "--publisher-issuer", "--publisher-subject", "--publisher-repository"))
    rc_pin = "^" + subject[1:].split("@refs/tags/")[0] + TAG_SUFFIXES[2]
    for pin, version in ((subject, "1.2.4"), (rc_pin, "1.3.0-rc.1"), (rc_pin, "1.3.0")):
        stored = Identity(issuer, pin, "ghcr.io/owner/dashboard", repository)
        bound = for_version(stored, version)
        assert re.fullmatch(bound.subject_regexp, SUBJECT + version)
        assert not re.fullmatch(bound.subject_regexp, SUBJECT + "9.9.9")
    # Without the rc group, a candidate version is not a tag the pin accepts.
    with pytest.raises(ValueError, match="not a release tag"):
        for_version(Identity(issuer, subject, "ghcr.io/owner/dashboard", repository), "1.3.0-rc.1")


def test_the_example_builder_runs_a_digest_pinned_buildkit():
    (workflow,) = _blocks("yaml")
    run = yaml.safe_load(workflow)["jobs"]["publish"]["steps"][-1]["run"]
    assert re.search(r"--driver-opt image=moby/buildkit@sha256:[0-9a-f]{64} ", run)
