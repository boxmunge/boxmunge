# SPDX-License-Identifier: Apache-2.0
"""An OCI plugin release contains its manifest inside its signed image.

Nothing in that image is executed during inspection. The same verified digest
is later started by the generated, confined Compose model.
"""
import io
import json
import os
import re
import tarfile
import uuid
from contextlib import contextmanager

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
    try:
        return _read_manifest(image)
    except Exception as exc:
        exc.pulled = image  # the plugin runner removes a refused pull nothing pins
        raise


def _read_manifest(image):
    """The pulled image's /boxmunge/manifest.yml, read without running it."""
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


class ImageResources:
    """Only newly introduced images, tags and retention containers can be removed."""

    def __init__(self, runner):
        self.run = runner
        self.existing = set(runner(['docker', 'image', 'ls', '--all', '--no-trunc', '--quiet'], capture=True).stdout.split())
        self.images, self.tags, self.containers = set(), set(), set()

    def cleanup(self):
        for kind, names in (('container', self.containers), ('image', self.tags),
                            ('image', self.images - self.existing)):
            for name in sorted(names):
                args = ['docker', kind, 'rm', *(['-f', '-v'] if kind == 'container' else []), name]
                result = self.run(args, capture=True, check=False)
                if result.returncode and not self.run(['docker', kind, 'inspect', name], capture=True, check=False).returncode:
                    raise ValueError(f'Cannot remove unregistered plugin {kind} {name}; remove it over SSH before retrying.')
        self.images.clear()
        self.tags.clear()
        self.containers.clear()

    @contextmanager
    def on_failure(self):
        try:
            yield self
        except BaseException:
            self.cleanup()
            raise


def runtime_image(image_id, root, resources=None):
    """Load the built filesystem with no image-declared anonymous volumes.

    Layers and entrypoint stay unchanged. Compose fixes USER; clearing Volumes
    here prevents Docker from making mounts the runtime template never named.
    """
    from boxmunge.docker_run import run
    from boxmunge.fs_tree import mkdir_nofollow, rmtree_nofollow

    resources = resources or ImageResources(run)
    tag = 'boxmunge-plugin-runtime:' + uuid.uuid4().hex
    with resources.on_failure():
        mkdir_nofollow(root, 0o700)
        try:
            return _load_runtime_image(image_id, root, tag, resources)
        finally:
            rmtree_nofollow(root)


def _load_runtime_image(image_id, root, tag, resources):
    import hashlib

    from boxmunge.build_local_images import export
    from boxmunge.docker_run import run
    from boxmunge.fs_nofollow import open_regular_nofollow, read_bytes_nofollow

    # export binds the selected config to the daemon's image ID on both stores.
    # On containerd that ID can name an index or manifest rather than a config.
    layout = root / 'layout'
    reference = export(image_id, layout)
    blobs = layout / 'blobs' / 'sha256'
    manifest = json.loads(read_bytes_nofollow(blobs / reference.rsplit('@sha256:', 1)[1], limit=4 * 1024**2))
    config_id = manifest['config']['digest']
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
    load_manifest = json.dumps([{'Config': config_name, 'RepoTags': [tag], 'Layers': names}]).encode()
    archive_path = root / 'runtime.tar'
    fd = open_regular_nofollow(archive_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    with os.fdopen(fd, 'wb') as output, tarfile.open(fileobj=output, mode='w') as archive:
        for name, content in ((config_name, raw), ('manifest.json', load_manifest)):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
        for layer, name in zip(layers, names):
            digest = layer['digest']
            if not re.fullmatch('sha256:[0-9a-f]{64}', digest):
                raise ValueError('Plugin export has an invalid layer digest.')
            with os.fdopen(open_regular_nofollow(blobs / digest[7:], os.O_RDONLY), 'rb') as layer_file:
                info = tarfile.TarInfo(name)
                info.size = os.fstat(layer_file.fileno()).st_size
                archive.addfile(info, layer_file)
    resources.tags.add(tag)
    run(['docker', 'image', 'load', '--input', str(archive_path)], capture=True, timeout=300)
    loaded = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', tag], capture=True).stdout.strip()
    if not re.fullmatch('sha256:[0-9a-f]{64}', loaded):
        raise ValueError('Plugin runtime image did not load under a local sha256 image ID.')
    resources.images.add(loaded)
    return loaded
