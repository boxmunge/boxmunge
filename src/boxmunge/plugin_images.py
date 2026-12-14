# SPDX-License-Identifier: Apache-2.0
"""Remove exactly named images only when root recorded building them."""
import re
import sys

from boxmunge.docker_run import run
from boxmunge.root_record import dir_ok, read_json, write_json
from boxmunge.lock_file import root_lock
from boxmunge.paths import validate_project_name
from boxmunge.platform_names import plugin_image_tag, plugin_retention_name, plugin_builder_name


def record_image(paths, plugin, image):
    validate_project_name(plugin)
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
        raise ValueError('Cannot record an invalid plugin image ID.')
    dir_ok(paths, create=True, what='plugin image ledger')
    # Builds serialize updates to this root-only ledger.
    with root_lock(paths, paths.upgrade_root / 'plugin-images.lock'):
        path = paths.upgrade_root / 'plugin-images.json'
        ledger = read_json(paths, path, 'plugin image ledger')
        records = ledger.setdefault(plugin, {})
        records[image] = plugin_image_tag(plugin, image)
        write_json(paths, path, ledger, 'plugin image ledger')


def _remove(kind, name):
    args = ['docker', kind, 'rm', *(['-f', '-v'] if kind == 'container' else []), name]
    result = run(args, capture=True, check=False)
    if not result.returncode:
        return
    message = result.stderr.lower()
    if kind == 'image' and any(word in message for word in ('is being used', 'is using its referenced image', 'in use', 'referenced in multiple repositories')):
        print(f'Skipping plugin image {name}: in use; retained by Docker.', file=sys.stderr)
        return
    inspected = run(['docker', kind, 'inspect', name], capture=True, check=False)
    if inspected.returncode and any(word in inspected.stderr.lower() for word in ('no such image', 'no such container', 'no such object')):
        return
    raise ValueError(f'Cannot remove plugin {kind} {name}; inspect Docker and retry.')


def prune_images(paths, plugin, release=None, retired=(), *, remove=False):
    ledger = read_json(paths, paths.upgrade_root / 'plugin-images.json', 'plugin image ledger').get(plugin, {})
    recorded = {image for image, tag in ledger.items() if re.fullmatch(r'sha256:[0-9a-f]{64}', image)
                and tag == plugin_image_tag(plugin, image)}
    keep, images, tags, containers = set(), set(), set(), set()
    if release:
        if not remove:
            keep.add(release['image_id'])
            if release['previous']:
                keep.add(release['previous']['image_id'])
    # A project-controlled label is never authority to remove an image.
    listing = run(['docker', 'image', 'ls', '--all', '--no-trunc', '--format',
                   '{{.ID}} {{.Repository}}:{{.Tag}}'], capture=True).stdout
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) == 2 and re.fullmatch(r'sha256:[0-9a-f]{64}', fields[0]):
            if fields[1] == plugin_image_tag(plugin, fields[0]):
                images.add(fields[0])
                tags.add(fields[0])
    anchors = run(['docker', 'container', 'ls', '--all', '--no-trunc', '--format',
                   '{{.Names}} {{.Image}}'], capture=True).stdout
    for line in anchors.splitlines():
        fields = line.split()
        if len(fields) == 2 and re.fullmatch(r'sha256:[0-9a-f]{64}', fields[1]):
            if fields[0] == plugin_retention_name(plugin, fields[1]):
                images.add(fields[1])
                containers.add(fields[1])
    for image in sorted((images & recorded) - keep):
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
            raise ValueError('Docker returned an invalid plugin image ID.')
        if image in containers:
            _remove('container', plugin_retention_name(plugin, image))
        if image in tags:
            _remove('image', plugin_image_tag(plugin, image))
        _remove('image', image)
    if release is None or remove:
        result = run(['docker', 'buildx', 'rm', '--force', plugin_builder_name(plugin)], capture=True, check=False)
        if result.returncode and not any(word in result.stderr.lower() for word in ('no builder', 'not found', 'does not exist')):
            raise ValueError('Cannot remove plugin builder; inspect Docker and retry removal.')
