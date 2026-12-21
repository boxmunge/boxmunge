# SPDX-License-Identifier: Apache-2.0
"""A root receipt lets removal finish after its ownership marker is gone."""
import os
import stat

from boxmunge.root_record import read_json, write_json
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.fs_tree import rmtree_nofollow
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


def purge_runtime(paths, name):
    """--purge: delete config/plugin-runtime/NAME (the runtime Compose file and
    retired-project-* folders) so the name is free again. The directory must be
    a real root-owned directory; nothing inside is followed out of it."""
    from boxmunge import plugin_ownership as ownership
    target = ownership.runtime(paths, name)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != ownership.OWNER:
        raise ValueError(f"{target} is not a root-owned directory, so --purge left it alone. "
                         f"Inspect it, remove it yourself as root, then retry plugin remove {name} --purge.")
    rmtree_nofollow(target, missing_ok=True)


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
