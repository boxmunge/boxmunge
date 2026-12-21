# SPDX-License-Identifier: Apache-2.0
"""Plugin install stores a stable publisher pin but verifies each image against
that pin at exactly the tag of its --version, so an older signed release
retagged as a newer version is refused."""
import io
import os
import re
import tarfile

import pytest
import yaml

from tests.userns_helpers import ready_box
from boxmunge import plugin_artifact
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_publisher import TAG_PATTERNS, TAG_SUFFIXES, for_version, is_exact, tag_pattern
from boxmunge.plugin_store import PluginStore
from boxmunge.supply_chain.verify import Identity, VerifyError
from tests.test_plugin_lifecycle import BLOCK, Backend

ISSUER = "https://token.actions.githubusercontent.com"
SOURCE = "ghcr.io/owner/dashboard"
WORKFLOW = "https://github.com/owner/dashboard/.github/workflows/publish-plugin.yml@refs/tags/"
PREFIX = re.escape(WORKFLOW[:-len("@refs/tags/")]).replace(r"\/", "/").replace(r"\-", "-")


def pin(suffix):
    return Identity(ISSUER, "^" + PREFIX + suffix, SOURCE, "owner/dashboard")


RELEASE_PIN = pin(TAG_SUFFIXES[2])  # X.Y.Z with an optional -rc.N


@pytest.mark.parametrize("suffix,version,tag", [
    (TAG_SUFFIXES[0], "0.13.1", "v0.13.1"), (TAG_SUFFIXES[0], "0.13.1-rc.2", "v0.13.1-rc.2"),
    (TAG_SUFFIXES[1], "1.2.3", "v1.2.3"), (TAG_SUFFIXES[2], "1.2.3", "1.2.3"),
    (TAG_SUFFIXES[2], "1.3.0-rc.1", "1.3.0-rc.1"), (TAG_SUFFIXES[3], "10.0.0", "10.0.0")])
def test_each_documented_form_binds_to_exactly_its_version(suffix, version, tag):
    stored = pin(suffix)
    assert tag_pattern(stored.subject_regexp) == TAG_PATTERNS[TAG_SUFFIXES.index(suffix)]
    bound = for_version(stored, version)
    assert (bound.issuer, bound.match_prefix, bound.source_repository) == (
        stored.issuer, stored.match_prefix, stored.source_repository)
    assert bound.subject_regexp == "^" + PREFIX + "@refs/tags/" + re.escape(tag) + "$"
    assert re.fullmatch(bound.subject_regexp, WORKFLOW + tag)
    for other in ("0.13.0", "1.2.4", "1.2.3-rc.1", "v1.2.3", "1.2.30", "1x2x3"):
        if other != tag:
            assert not re.fullmatch(bound.subject_regexp, WORKFLOW + other)


@pytest.mark.parametrize("suffix,version", [
    (TAG_SUFFIXES[1], "1.2.3-rc.1"), (TAG_SUFFIXES[3], "1.2.3-rc.1"), (TAG_SUFFIXES[2], "1.2"),
    (TAG_SUFFIXES[2], "1.2.3-rc.0"), (TAG_SUFFIXES[2], "latest"), (TAG_SUFFIXES[0], "v1.2.3")])
def test_a_version_the_pattern_does_not_accept_is_refused(suffix, version):
    with pytest.raises(ValueError, match="not a release tag its publisher pin accepts"):
        for_version(pin(suffix), version)


@pytest.mark.parametrize("subject", [
    "^" + PREFIX + "@refs/tags/.*$", "^" + PREFIX + "@refs/tags/[^/@]+$", "^.*$",
    "^" + PREFIX + r"@refs/tags/v\d+\.\d+\.\d+$", "^" + PREFIX + "@refs/(tags|heads)/1\\.2\\.3$"])
def test_a_pattern_that_cannot_be_bound_is_refused(subject):
    with pytest.raises(ValueError) as refused:
        for_version(Identity(ISSUER, subject, SOURCE, "owner/dashboard"), "1.2.3")
    message = str(refused.value)
    assert "docs/plugins/PUBLISHING.md" in message
    assert all(suffix in message for suffix in TAG_SUFFIXES)


@pytest.mark.parametrize("subject", [
    r"^keyless@distroless\.iam\.gserviceaccount\.com$", "^publisher$", "^" + PREFIX + "@refs/heads/main$"])
def test_an_email_or_branch_pin_is_verified_as_stored_for_any_version(subject):
    # No tag binding: these pins accept anything their signer signed (documented).
    stored = Identity(ISSUER, subject, SOURCE, "owner/dashboard")
    assert is_exact(subject) and for_version(stored, "9.9.9") == for_version(stored, "1.0.0") == stored


@pytest.mark.parametrize("tag,version", [("1.2.3", "1.2.3"), ("v1.2.3", "1.2.3"), ("1.3.0-rc.1", "1.3.0-rc.1")])
def test_a_single_tag_pin_verifies_its_own_release_as_stored(tag, version):
    stored = Identity(ISSUER, "^" + PREFIX + "@refs/tags/" + re.escape(tag) + "$", SOURCE, "owner/dashboard")
    assert for_version(stored, version) == stored


@pytest.mark.parametrize("version", ["1.2.4", "1.3.0-rc.1", "2.0.0"])
def test_updating_a_single_tag_pin_to_another_version_is_refused_with_the_remedy(version):
    stored = Identity(ISSUER, "^" + PREFIX + r"@refs/tags/1\.2\.3$", SOURCE, "owner/dashboard")
    with pytest.raises(ValueError) as refused:
        for_version(stored, version)
    message = str(refused.value)
    assert f"names only the tag 1.2.3, so it cannot verify version {version}" in message
    assert "remove the plugin" in message and "release-tag pattern pin" in message
    assert "/data" in message and "PUBLISHING.md" in message


@pytest.mark.parametrize("identity,reason", [
    # A release-tag pin whose workflow part is a pattern names no one workflow.
    (Identity(ISSUER, r"^https://github\.com/.+/\.github/workflows/x\.yml" + TAG_SUFFIXES[2], SOURCE,
              "owner/dashboard"), "--publisher-subject names one exact signer"),
    (Identity(ISSUER, r"^https://github\.com/[a-z]+/dashboard" + TAG_SUFFIXES[3], SOURCE, "owner/dashboard"),
     "--publisher-subject names one exact signer"),
    # The issuer must be one literal https URL.
    (Identity("https://issuer.example.com/?q=1", "^publisher$", SOURCE), "--publisher-issuer is one literal https URL"),
    (Identity("https://issuer.example.com#frag", "^" + PREFIX + TAG_SUFFIXES[3], SOURCE),
     "--publisher-issuer is one literal https URL"),
    # GitHub's issuer needs the signing repository.
    (Identity(ISSUER, "^" + PREFIX + TAG_SUFFIXES[3], SOURCE), "(--publisher-repository, owner/name)"),
    (Identity(ISSUER, "^publisher$", SOURCE), "(--publisher-repository, owner/name)")])
def test_the_verified_identity_must_name_one_exact_signer(identity, reason):
    with pytest.raises(ValueError) as refused:
        for_version(identity, "1.2.3")
    message = str(refused.value)
    assert message.startswith("The publisher pin does not name one exact signer for version 1.2.3")
    assert reason in message and "PUBLISHING.md" in message
    # Worded in the install command's flags, not a project trust's fields.
    assert "project trust" not in message and "subject_regexp" not in message
    assert "source_repository" not in message


@pytest.mark.parametrize("subject", [r"^a\d$", "^a.b$", "^a+$", "a$", "^a", r"^a\$"])
def test_patterns_are_not_mistaken_for_exact_pins(subject):
    assert not is_exact(subject)


# -- Through the real install and artifact inspection, with registry,
#    signature and Docker stand-ins.

class InspectingBackend(Backend):
    def artifact(self, *args):
        self._call("artifact")
        return plugin_artifact.inspect(*args)


@pytest.fixture
def registry(paths, monkeypatch):
    """tag -> (digest, the tag its signature names); verify matches like cosign."""
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    ready_box(paths, monkeypatch)  # plugins need a box remapped as recorded
    tags, verified = {}, []
    monkeypatch.setattr(plugin_artifact, "probe_digest", lambda ref: tags[ref.rsplit(":", 1)[1]][0])
    def verify(identity, repository, digest):
        verified.append(identity.subject_regexp)
        signed = {d: t for d, t in tags.values()}[digest]
        if identity.issuer != ISSUER or not re.fullmatch(identity.subject_regexp, WORKFLOW + signed):
            raise VerifyError(f"signature subject {WORKFLOW + signed!r} does not match {identity.subject_regexp}")
    monkeypatch.setattr(plugin_artifact, "verify_identity", verify)
    raw = yaml.safe_dump({"project": "dashboard", "plugin": BLOCK}).encode()
    def docker(*args, **kwargs):
        if args[0] == "image":
            return b"[{}]"
        if args[0] != "cp":
            return b""
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as archive:
            info = tarfile.TarInfo("manifest.yml")
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
        return out.getvalue()
    monkeypatch.setattr(plugin_artifact, "docker", docker)
    paths.audit_log.touch()
    manager = PluginManager(paths, InspectingBackend(), store=PluginStore(paths, owner=os.getuid()))
    return manager, tags, verified


def install(manager, version, identity=RELEASE_PIN):
    return manager.install(SOURCE, version, identity, confirm_operate=True)


def digest(n):
    return "sha256:" + format(n, "x") * 64


def test_an_older_release_retagged_as_a_newer_version_is_refused(registry):
    manager, tags, verified = registry
    tags.update({"1.2.3": (digest(1), "1.2.3")})
    install(manager, "1.2.3")
    # The registry's 1.2.4 tag points at the genuine, signed 1.2.3 image.
    tags["1.2.4"] = (digest(1), "1.2.3")
    with pytest.raises(VerifyError, match="does not match"):
        install(manager, "1.2.4")
    entry = manager.store.entries()["dashboard"]
    assert entry["release"]["version"] == "1.2.3" and entry["phase"] == "active"
    assert verified[-1] == "^" + PREFIX + r"@refs/tags/1\.2\.4$"


def test_a_candidate_updates_to_its_final_release_under_one_stored_pin(registry):
    manager, tags, verified = registry
    tags.update({"1.3.0-rc.1": (digest(2), "1.3.0-rc.1"), "1.3.0": (digest(3), "1.3.0")})
    install(manager, "1.3.0-rc.1")
    install(manager, "1.3.0")
    entry = manager.store.entries()["dashboard"]
    assert entry["phase"] == "active" and entry["release"]["version"] == "1.3.0"
    assert entry["release"]["image"].endswith(digest(3))
    # Stored: the stable pin, unchanged. Verified: each version's own tag.
    assert entry["release"]["publisher"]["subject_regexp"] == RELEASE_PIN.subject_regexp
    assert verified == ["^" + PREFIX + r"@refs/tags/1\.3\.0\-rc\.1$", "^" + PREFIX + r"@refs/tags/1\.3\.0$"]


def test_an_unbindable_pin_is_refused_before_any_state(registry, paths):
    manager, tags, verified = registry
    before = sorted(p.relative_to(paths.root) for p in paths.root.rglob("*"))
    audit = paths.audit_log.read_bytes()
    with pytest.raises(ValueError, match="PUBLISHING.md"):
        install(manager, "1.2.3", Identity(ISSUER, "^" + PREFIX + "@refs/tags/.*$", SOURCE, "owner/dashboard"))
    assert sorted(p.relative_to(paths.root) for p in paths.root.rglob("*")) == before
    assert paths.audit_log.read_bytes() == audit and verified == [] and manager.backend.calls == []


def test_an_exact_legacy_pin_still_installs_and_verifies_as_stored(registry):
    manager, tags, verified = registry
    tags["1.2.3"] = (digest(4), "1.2.3")
    exact = Identity(ISSUER, "^" + PREFIX + r"@refs/tags/1\.2\.3$", SOURCE, "owner/dashboard")
    install(manager, "1.2.3", exact)
    assert verified == [exact.subject_regexp]
    assert manager.store.entries()["dashboard"]["release"]["publisher"]["subject_regexp"] == exact.subject_regexp


def test_heal_reruns_the_installed_digest_without_verifying_again(registry, monkeypatch):
    manager, tags, verified = registry
    tags["1.2.3"] = (digest(5), "1.2.3")
    install(manager, "1.2.3")
    calls = list(manager.backend.calls)
    monkeypatch.setattr(plugin_artifact, "verify_identity", lambda *a: pytest.fail("heal verified again"))
    assert manager.heal() == []
    assert "artifact" not in manager.backend.calls[len(calls):]
    assert manager.store.entries()["dashboard"]["release"]["image"].endswith(digest(5))


def test_the_install_command_refuses_an_unbindable_pin_before_any_setup(paths, monkeypatch):
    from contextlib import nullcontext
    from boxmunge.commands import plugin_cmd
    ready_box(paths, monkeypatch)  # past the remap requirement, to the pin check
    # Root for the command only: the journal check keeps the real euid.
    import os as real_os
    from types import SimpleNamespace as NS
    monkeypatch.setattr(plugin_cmd, "os", NS(**{**vars(real_os), "geteuid": lambda: 0}))
    monkeypatch.setattr(plugin_cmd, "root_lock", lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd, "PluginManager", lambda *a: pytest.fail("install was reached"))
    monkeypatch.setattr("boxmunge.ui_config.setup", lambda *a: pytest.fail("auth host was set up"))
    with pytest.raises(ValueError, match="PUBLISHING.md"):
        plugin_cmd.run(["install", SOURCE, "--version", "1.2.3", "--publisher-issuer", ISSUER,
                        "--publisher-subject", "^" + PREFIX + "@refs/tags/.*$",
                        "--publisher-repository", "owner/dashboard", "--auth-host", "auth.example.com"], paths)


@pytest.mark.parametrize("damage,expected", [
    (lambda r: r.update(image="ghcr.io/owner/dashboard:1.2.3"), "is not pinned by digest"),
    (lambda r: r.update(image="ghcr.io/other/dashboard@" + "sha256:" + "5" * 64), "is not covered by its publisher"),
    (lambda r: r["publisher"].update(subject_regexp="^(unclosed$"), "release record is unreadable"),
])
def test_heal_refuses_a_record_that_no_longer_describes_a_verified_install(registry, damage, expected):
    manager, tags, verified = registry
    tags["1.2.3"] = (digest(5), "1.2.3")
    install(manager, "1.2.3")
    entries = manager.store.entries()
    damage(entries["dashboard"]["release"])
    manager.store.write(entries)
    calls = list(manager.backend.calls)
    (problem,) = manager.heal()
    assert expected in problem and problem.startswith("Plugin dashboard")
    # Nothing provisioned or activated; the UI sites are still written (held and auth hosts).
    assert manager.backend.calls == calls + ["reroute"]


def test_heal_names_the_reinstall_when_the_image_is_gone(registry):
    manager, tags, verified = registry
    tags["1.2.3"] = (digest(5), "1.2.3")
    install(manager, "1.2.3")
    manager.backend.missing_images = {f"{SOURCE}@{digest(5)}"}
    calls = list(manager.backend.calls)
    (problem,) = manager.heal()
    assert f"{SOURCE}@{digest(5)} is not on this box" in problem
    assert (f"Run `sudo boxmunge-server plugin install {SOURCE} --version 1.2.3 --publisher-issuer {ISSUER} "
            f"--publisher-subject '{RELEASE_PIN.subject_regexp}' --publisher-repository owner/dashboard` over SSH"
            in problem)
    assert manager.backend.calls == calls + ["reroute"]


@pytest.mark.parametrize("returncode,present", [(0, True), (1, False)])
def test_the_docker_backend_checks_the_local_image_by_digest(monkeypatch, returncode, present):
    from types import SimpleNamespace
    from boxmunge import bounded_run
    from boxmunge.plugin_backend import DockerPluginBackend
    seen = []
    def run(cmd, **kwargs):
        seen.append(cmd)
        return SimpleNamespace(returncode=returncode, stderr="Error: No such image: x")
    monkeypatch.setattr(bounded_run, "run_bounded", run)
    assert DockerPluginBackend.image_present(None, f"{SOURCE}@{digest(5)}") is present
    assert seen == [["docker", "image", "inspect", "--format", "{{.Id}}", f"{SOURCE}@{digest(5)}"]]
