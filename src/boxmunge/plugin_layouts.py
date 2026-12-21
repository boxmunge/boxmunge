# SPDX-License-Identifier: Apache-2.0
"""Bounded, read-only layout retrieval from one identity-checked plugin volume."""
import io
import json
import re
import tarfile
import uuid

from boxmunge import plugin_storage
from boxmunge.bounded_run import run_bounded
from boxmunge.data_helper import helper_argv, volume
from boxmunge.docker_run import docker_env, run

# Same identifier and limits as the separately shipped starter's layout store.
IDENTIFIER = re.compile(r'[a-z][a-z0-9_-]{0,62}')
_MEMBER = re.compile(r'layouts/([a-z][a-z0-9_-]{0,62})\.json')
# A save that crashed midway leaves one of these behind; it is reported, not fetched.
_LEFTOVER = re.compile(r'layouts/\.layout-[A-Za-z0-9._-]{1,100}')
MAX_FILE = 256 * 1024
MAX_FILES = 64
MAX_ARCHIVE = 17 * 1024 * 1024
_EMPTY = 3


def validate_id(identifier):
    if not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier):
        raise ValueError('Invalid layout id: use [a-z][a-z0-9_-]{0,62}.')
    return identifier


def _script(identifier):
    # Pass children explicitly so tar adds no layouts/ directory header. No
    # dereferencing: a directory or link is kept for the host to refuse.
    prefix = ('cd /data || exit 1; '
              'if [ -L layouts ] || { [ -e layouts ] && [ ! -d layouts ]; }; '
              'then exec tar -cf - layouts; fi; '
              f'[ -d layouts ] || exit {_EMPTY}; ')
    if identifier is not None:
        validate_id(identifier)
        return prefix + f'exec tar -cf - layouts/{identifier}.json'
    return prefix + ('set --; for path in layouts/* layouts/.[!.]* layouts/..?*; do '
                     'if [ -e "$path" ] || [ -L "$path" ]; then set -- "$@" "$path"; fi; '
                     f'done; [ "$#" -gt 0 ] || exit {_EMPTY}; exec tar -cf - "$@"')


def fetch(name, release, identifier=None):
    if identifier is not None:
        validate_id(identifier)
    target = plugin_storage.inspect(name, plugin_storage.identity(release))
    container = 'boxmunge-plugin-layouts-' + uuid.uuid4().hex
    try:
        result = run_bounded(helper_argv(container, volume(target, '/data', ro=True), _script(identifier)),
                             capture_output=True, timeout=60, keep=MAX_ARCHIVE, budget=MAX_ARCHIVE,
                             env=docker_env())
    finally:
        run(['docker', 'rm', '-f', container], capture=True, check=False, timeout=15)
    if result.returncode == _EMPTY and not result.stdout:
        if identifier is not None:
            raise ValueError(f'Plugin {name} has no edited layout {identifier}.')
        return {}, []
    if result.returncode:
        detail = result.stderr[:2048].decode('utf-8', errors='replace')
        raise ValueError(f'Plugin {name} layout helper failed (exit {result.returncode}): {detail!r}')
    return _read_archive(result.stdout, identifier)


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def _constant(value):
    raise ValueError(f'invalid JSON number {value}')


def _read_archive(raw, identifier):
    if len(raw) > MAX_ARCHIVE:
        raise ValueError('Layout archive exceeds 17 MiB.')
    files, skipped = {}, []
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
            for member in archive:
                if (_LEFTOVER.fullmatch(member.name) and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and member.sparse is None and not member.linkname):
                    skipped.append(member.name)
                    continue
                match = _MEMBER.fullmatch(member.name)
                if (not match or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        or member.sparse is not None or member.linkname):
                    raise ValueError(f'Refused layout entry {member.name!r}: expected a regular layouts/<id>.json file.')
                key = match[1]
                if key in files or (identifier is not None and key != identifier):
                    raise ValueError(f'Refused layout entry {member.name!r}: duplicate or unexpected layout.')
                if len(files) >= MAX_FILES or not 0 <= member.size <= MAX_FILE:
                    raise ValueError(f'Refused layout entry {member.name!r}: at most 64 files, each at most 256 KiB.')
                with archive.extractfile(member) as stream:
                    content = stream.read(MAX_FILE + 1)
                try:
                    doc = json.loads(content.decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant)
                    if not isinstance(doc, dict) or doc.get('id') != key or doc.get('format') != 'boxmunge.layout/1':
                        raise ValueError('expected a boxmunge.layout/1 object with id matching its filename')
                except (ValueError, UnicodeError, RecursionError) as exc:
                    raise ValueError(f'Refused layout entry {member.name!r}: {exc}') from exc
                files[key] = content
            if any(raw[archive.offset:]):
                raise ValueError('Refused layout archive: unexpected trailing data.')
    except (tarfile.TarError, EOFError) as exc:
        raise ValueError(f'Cannot read layout archive: {exc}') from exc
    if identifier is not None and identifier not in files:
        raise ValueError(f'No edited layout {identifier} in the helper result.')
    return files, skipped


def normalized_tar(files):
    """Only validated file bytes, sorted, with fixed metadata; never extract to disk."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for identifier, content in sorted(files.items()):
            member = tarfile.TarInfo(f'layouts/{identifier}.json')
            member.mode, member.size = 0o644, len(content)
            archive.addfile(member, io.BytesIO(content))
    return output.getvalue()
