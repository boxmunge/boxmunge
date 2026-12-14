# SPDX-License-Identifier: Apache-2.0
import io
import tarfile

import pytest

from boxmunge import plugin_artifact
from boxmunge.supply_chain.verify import VerifyError
from tests.test_plugin_lifecycle import IDENTITY


def archive(kind):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        member = tarfile.TarInfo("../escape" if kind == "path" else "manifest.yml")
        raw = b"project: dashboard\nplugin: {}\n"
        if kind in ("symlink", "hardlink"):
            member.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
            member.linkname = "/etc/shadow"
            tar.addfile(member)
        else:
            member.size = 65537 if kind == "large" else len(raw)
            tar.addfile(member, io.BytesIO(b"x" * 65537 if kind == "large" else raw))
    return output.getvalue()


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "path", "large", "broken"])
def test_image_manifest_must_be_a_small_plain_file(monkeypatch, kind):
    calls = []
    monkeypatch.setattr(plugin_artifact, "probe_digest", lambda _: "sha256:" + "a" * 64)
    monkeypatch.setattr(plugin_artifact, "verify_identity", lambda *args: None)
    def docker(*args, **kwargs):
        calls.append(args[0])
        if args[0] == "image":
            return b"[{}]"
        return (b"invalid archive" if kind == "broken" else archive(kind)) if args[0] == "cp" else b""
    monkeypatch.setattr(plugin_artifact, "docker", docker)
    with pytest.raises(ValueError, match="manifest"):
        plugin_artifact.inspect("registry.example.com/plugins/dashboard", "1.2.3", IDENTITY)
    assert calls[-1] == "rm" and "start" not in calls and "run" not in calls


def test_signature_failure_never_pulls_or_creates_the_image(monkeypatch):
    monkeypatch.setattr(plugin_artifact, "probe_digest", lambda _: "sha256:" + "a" * 64)
    def fail(*args):
        raise VerifyError("wrong publisher")
    monkeypatch.setattr(plugin_artifact, "verify_identity", fail)
    monkeypatch.setattr(plugin_artifact, "docker", lambda *_: pytest.fail("Docker called before signature verified"))
    with pytest.raises(VerifyError, match="wrong publisher"):
        plugin_artifact.inspect("registry.example.com/plugins/dashboard", "1.2.3", IDENTITY)


def test_missing_release_tag_is_refused_with_what_to_check(monkeypatch):
    from boxmunge.supply_chain.registry_probe import ProbeError
    def missing(ref):
        raise ProbeError(f"registry probe of {ref} failed (exit 1): ERROR: {ref}: not found")
    monkeypatch.setattr(plugin_artifact, "probe_digest", missing)
    monkeypatch.setattr(plugin_artifact, "verify_identity", lambda *_: pytest.fail("verified a missing tag"))
    monkeypatch.setattr(plugin_artifact, "docker", lambda *_: pytest.fail("Docker called for a missing tag"))
    with pytest.raises(ValueError) as refused:
        plugin_artifact.inspect("registry.example.com/plugins/dashboard", "9.9.9", IDENTITY)
    message = str(refused.value)
    assert message.startswith("The registry did not resolve registry.example.com/plugins/dashboard:9.9.9: ")
    assert "not found. Nothing was installed." in message and "published under the tag 9.9.9" in message
    assert "docker buildx imagetools inspect registry.example.com/plugins/dashboard:9.9.9" in message


@pytest.mark.parametrize("labels", [{"com.docker.compose.oneoff": "False"},
                                    {"com.docker.compose.config-hash": "abc"}])
def test_image_with_compose_container_labels_is_refused_before_any_container(monkeypatch, labels):
    import json
    calls = []
    monkeypatch.setattr(plugin_artifact, "probe_digest", lambda _: "sha256:" + "a" * 64)
    monkeypatch.setattr(plugin_artifact, "verify_identity", lambda *args: None)
    def docker(*args, **kwargs):
        calls.append(args[0])
        return json.dumps([{"Config": {"Labels": labels}}]).encode() if args[0] == "image" else b""
    monkeypatch.setattr(plugin_artifact, "docker", docker)
    with pytest.raises(ValueError, match="reserved Compose container labels") as refused:
        plugin_artifact.inspect("registry.example.com/plugins/dashboard", "1.2.3", IDENTITY)
    assert "Nothing was installed" in str(refused.value)
    assert calls == ["pull", "image"]
