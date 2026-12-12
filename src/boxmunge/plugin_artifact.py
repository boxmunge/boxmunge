# SPDX-License-Identifier: Apache-2.0
"""An OCI plugin release contains its manifest inside its signed image.

Nothing in that image is executed during inspection. The same verified digest
is later started by the generated, confined Compose model.
"""
import io
import re
import tarfile
import uuid

import yaml

from boxmunge.bounded_run import run_bounded
from boxmunge.supply_chain.registry_probe import ProbeError, probe_digest
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.signatures import verify_identity


def docker(*args, budget=256 * 1024):
    result = run_bounded(["docker", *args], timeout=120, keep=budget, budget=budget,
                         capture_output=True, env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
    if result.returncode:
        raise ValueError(f"Docker {args[0]} failed with exit {result.returncode}. Inspect Docker over SSH and retry plugin install.")
    return result.stdout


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


def runtime_image(image_id, root):
    """Load the built filesystem with no image-declared anonymous volumes.

    Layers and entrypoint stay unchanged. Compose fixes USER; clearing Volumes
    here prevents Docker from making mounts the runtime template never named.
    """
    import hashlib
    import json

    from boxmunge.build_local_images import export
    from boxmunge.docker_run import run
    from boxmunge.fs_nofollow import read_bytes_nofollow
    from boxmunge.fs_tree import mkdir_nofollow, rmtree_nofollow

    mkdir_nofollow(root, 0o700)
    try:
        layout = root / 'layout'
        reference = export(image_id, layout)
        blobs = layout / 'blobs' / 'sha256'
        manifest = json.loads(read_bytes_nofollow(blobs / reference.rsplit('@sha256:', 1)[1], limit=4 * 1024**2))
        config_id = manifest['config']['digest']
        if config_id != image_id:
            raise ValueError('Plugin image export changed its config ID; refusing to load it.')
        config = json.loads(read_bytes_nofollow(blobs / config_id[7:], limit=4 * 1024**2))
        config.setdefault('config', {}).pop('Volumes', None)
        # Older image formats also carry the build container's configuration.
        if isinstance(config.get('container_config'), dict):
            config['container_config'].pop('Volumes', None)
        raw = json.dumps(config, separators=(',', ':')).encode()
        pinned = 'sha256:' + hashlib.sha256(raw).hexdigest()
        config_name = pinned[7:] + '.json'
        layers = manifest['layers']
        names = [f'layers/{n}.tar' for n in range(len(layers))]
        load_manifest = json.dumps([{'Config': config_name, 'RepoTags': [], 'Layers': names}]).encode()
        archive_path = root / 'runtime.tar'
        with tarfile.open(archive_path, 'w') as archive:
            for name, content in ((config_name, raw), ('manifest.json', load_manifest)):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
            for layer, name in zip(layers, names):
                digest = layer['digest']
                if not re.fullmatch('sha256:[0-9a-f]{64}', digest):
                    raise ValueError('Plugin export has an invalid layer digest.')
                archive.add(blobs / digest[7:], arcname=name, recursive=False)
        run(['docker', 'image', 'load', '--input', str(archive_path)], capture=True, timeout=300)
        loaded = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', pinned], capture=True).stdout.strip()
        if loaded != pinned:
            raise ValueError('Plugin runtime image did not load under its expected local image ID.')
        return pinned
    finally:
        rmtree_nofollow(root)
