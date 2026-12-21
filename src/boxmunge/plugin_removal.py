# SPDX-License-Identifier: Apache-2.0
"""A root receipt lets removal finish after its ownership marker is gone."""
from boxmunge.root_record import read_json, write_json
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge import plugin_storage as storage


def receipt_path(paths, name):
    return paths.upgrade_root / f'plugin-removed-{name}.json'


def completed(paths, name, entry):
    doc = read_json(paths, receipt_path(paths, name), 'completed plugin removal')
    return doc if doc.get('entry') == entry else {}


def record(paths, name, entry, purge):
    write_json(paths, receipt_path(paths, name), {'entry': entry, 'purged': purge}, 'completed plugin removal')


def clear(paths, name):
    unlink_nofollow(receipt_path(paths, name), missing_ok=True)


def purge_data(name, entry):
    # Only reached for an explicit --purge. A prior attempt may already have deleted the volume before stopping.
    target = storage.name(name)
    existing = storage._docker('volume', 'ls', '--filter', 'name=^' + target + '$', '--format', '{{.Name}}').splitlines()
    if target in existing:
        storage.purge(name, entry, discard_mismatched=True)


def finish_unregistered(paths, name, purge):
    doc = read_json(paths, receipt_path(paths, name), 'completed plugin removal')
    if not doc:
        return None
    entry = doc['entry']
    purged = purge and 'data_limit_bytes' in entry
    if purged and not doc['purged']:
        purge_data(name, entry)
        record(paths, name, entry, True)
    clear(paths, name)
    return purged
