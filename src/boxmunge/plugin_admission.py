# SPDX-License-Identifier: Apache-2.0
"""Remember source images that completed admission and non-blocking heal warnings."""
import re
from datetime import datetime, timezone

import yaml

from boxmunge import plugin_policy
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.paths import validate_project_name
from boxmunge.plugin_access import consent_lock

FILE = 'plugin-admission.yml'


def _load(paths):
    doc = plugin_policy._read_document(paths, FILE)
    if doc is None:
        return {'version': 1, 'images': {}, 'warnings': {}}
    if (not isinstance(doc, dict) or set(doc) != {'version', 'images', 'warnings'}
            or type(doc['version']) is not int or doc['version'] != 1
            or not isinstance(doc['images'], dict) or not isinstance(doc['warnings'], dict)):
        raise ValueError('Invalid plugin-admission.yml; inspect it as root and retry plugin heal.')
    for name, image in doc['images'].items():
        validate_project_name(name)
        if not isinstance(image, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
            raise ValueError('Invalid admitted source image; inspect plugin-admission.yml as root.')
    for name, warning in doc['warnings'].items():
        validate_project_name(name)
        if (not isinstance(warning, dict) or set(warning) != {'detail', 'checked_at'}
                or not isinstance(warning['detail'], str) or not warning['detail']
                or not isinstance(warning['checked_at'], str)
                or datetime.fromisoformat(warning['checked_at']).tzinfo is None):
            raise ValueError('Invalid source scan warning; inspect plugin-admission.yml as root.')
    return doc


def _change(paths, name, *, image=None, warning=None, remove=False):
    validate_project_name(name)
    with consent_lock(paths, 'plugin-admission.lock'):
        doc = _load(paths)
        if remove:
            doc['images'].pop(name, None)
        elif image is not None:
            if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
                raise ValueError('Admitted source image must be a local sha256 image ID.')
            doc['images'][name] = image
        doc['warnings'].pop(name, None)
        if warning:
            doc['warnings'][name] = {'detail': warning, 'checked_at': datetime.now(timezone.utc).isoformat()}
        body = yaml.safe_dump(doc, sort_keys=True).encode()
        if len(body) > plugin_policy.MAX_BYTES:
            raise ValueError('Source admission records exceed 64 KiB.')
        atomic_write_bytes(paths.config / FILE, body, mode=0o644,
                           owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)


def admitted_image(paths, name):
    return _load(paths)['images'].get(name)


def admit(paths, name, image):
    _change(paths, name, image=image)


def scan_warning(paths, name, warning):
    _change(paths, name, warning=warning)


def warnings(paths):
    return _load(paths)['warnings']


def forget(paths, name):
    _change(paths, name, remove=True)
