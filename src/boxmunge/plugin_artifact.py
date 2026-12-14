# SPDX-License-Identifier: Apache-2.0
"""An OCI plugin release contains its manifest inside its signed image.

Nothing in that image is executed during inspection. The same verified digest
is later started by the generated, confined Compose model.
"""
import io
import json
import re
import tarfile
import uuid

import yaml

from boxmunge.bounded_run import run_bounded
from boxmunge.compose_labels import refuse_image_labels
from boxmunge.docker_run import DockerError
from boxmunge.supply_chain.registry_probe import ProbeError, probe_digest
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.signatures import verify_identity


def docker(*args, budget=256 * 1024):
    result = run_bounded(["docker", *args], timeout=120, keep=budget, budget=budget,
                         capture_output=True, env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
    if result.returncode:
        raise ValueError(f"Docker {args[0]} failed with exit {result.returncode}. Inspect Docker over SSH and retry plugin install.")
    return result.stdout


def _refuse_reserved_labels(image):
    """A plugin image must not carry Compose's container labels: the
    inspection container would inherit them and count as a project's."""
    raw = docker("image", "inspect", image)
    try:
        (doc,) = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"docker image inspect {image} returned unexpected output: {exc}. "
                         "Nothing was installed; retry plugin install.") from exc
    try:
        refuse_image_labels(doc, image)
    except DockerError as exc:
        raise ValueError(f"{str(exc).split('. Remove')[0]}. Nothing was installed. Ask the "
                         "publisher to remove these labels and publish a new release.") from exc


def inspect(source, version, publisher):
    parsed = parse_image_ref(source)
    if parsed.digest or parsed.tag or parsed.repository != source:
        raise ValueError("Plugin source must be a canonical image repository without a tag. Supply its release with --version.")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version):
        raise ValueError("Plugin version must name a release, such as 1.2.3. Floating tags are refused.")
    reference = source + ":" + version
    try:
        digest = probe_digest(reference)
    except ProbeError as exc:
        raise ValueError(
            f"The registry did not resolve {reference}: {str(exc).rstrip('.')}. Nothing was installed. "
            f"Check that release {version} of {source} is published under the tag {version}, and that "
            f"this box can reach that registry (docker buildx imagetools inspect {reference} over SSH), "
            f"then retry.") from exc
    verify_identity(publisher, parsed.repository, digest)
    image = parsed.by_digest(digest)
    docker("pull", "--quiet", image)
    _refuse_reserved_labels(image)
    name = "boxmunge-plugin-inspect-" + uuid.uuid4().hex[:12]
    created = False
    try:
        docker("create", "--name", name, "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--user", "65534:65534", "--entrypoint", "/bin/false", image)
        created = True
        raw = docker("cp", name + ":/boxmunge/manifest.yml", "-")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            members = archive.getmembers()
            if (len(members) != 1 or not members[0].isfile() or members[0].name != "manifest.yml"
                    or members[0].size > 65536):
                raise ValueError("Signed plugin image must contain one regular /boxmunge/manifest.yml of at most 64 KiB.")
            manifest = yaml.safe_load(archive.extractfile(members[0]).read())
        if not isinstance(manifest, dict):
            raise ValueError("Signed plugin manifest must be a YAML object.")
        return {"image": image, "manifest": manifest}
    except (tarfile.TarError, yaml.YAMLError, UnicodeError) as exc:
        raise ValueError("Signed plugin manifest archive is invalid. Ask the publisher to fix /boxmunge/manifest.yml and publish a new release.") from exc
    finally:
        if created:
            docker("rm", "-f", "-v", name)
