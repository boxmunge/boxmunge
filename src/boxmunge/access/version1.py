# SPDX-License-Identifier: Apache-2.0
"""The files a release before 0.14.1 keeps plugin access and the owner's keys in.

`config/plugin-access.yml` holds the consent tiers, `config/plugin-root-flags.yml`
the sensitive reads and security flags, and `~deploy/.ssh/authorized_keys` the
keys. The migration reads them and the downgrade writes them. Nothing else does.
"""
from __future__ import annotations

import os
import pwd
import stat
from dataclasses import dataclass
from pathlib import Path

import yaml

from boxmunge import plugin_policy
from boxmunge.access.ids import KEY_TYPE_RE, AccessFileError, PublicKey, parse_public_key, text
from boxmunge.access.store import V1_FILES
from boxmunge.closed_manifest import check_fields
from boxmunge.crashpoint import crash_point
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.plugin_access import BoxConsent, ConsentEntry
from boxmunge.plugin_root_flags import RootFlags

CONSENT_FILE, FLAGS_FILE = V1_FILES
# After 00-boxmunge.conf, which must stay first. The rule refuses deploy from everywhere else.
SSHD_ADDRESS_FILE = "/etc/ssh/sshd_config.d/10-deploy-address.conf"


# --- plugin access ----------------------------------------------------------

def _version(doc, name, fields):
    check_fields(doc, name, {"version", *fields})
    if type(doc["version"]) is not int or doc["version"] != 1:
        raise ValueError(f"{name}.version must be 1.")


def read_consent(paths) -> BoxConsent | None:
    """The consent tiers, or None when there is no file."""
    doc = plugin_policy._read_document(paths, CONSENT_FILE)
    if doc is None:
        return None
    _version(doc, "plugin-access", {"entries"})
    if not isinstance(doc["entries"], dict) or not all(isinstance(row, dict) for row in doc["entries"].values()):
        raise ValueError("plugin-access.entries must map projects to plugins.")
    entries = {}
    for project, plugins in doc["entries"].items():
        entries[project] = {}
        for plugin, entry in plugins.items():
            check_fields(entry, "plugin-access entry", {"tier", "origin"})
            entries[project][plugin] = ConsentEntry(**entry)
    return BoxConsent.of(entries)


def read_flags(paths) -> RootFlags:
    """The sensitive reads and security flags. No file means none."""
    doc = plugin_policy._read_document(paths, FLAGS_FILE)
    if doc is None:
        return RootFlags()
    _version(doc, "plugin-root-flags", {"sensitive", "security"})
    if not isinstance(doc["sensitive"], dict):
        raise ValueError("plugin-root-flags.sensitive must be a mapping.")
    if not isinstance(doc["security"], list):
        raise ValueError("plugin-root-flags.security must be a list of plugin names.")
    for plugins in doc["sensitive"].values():
        if not isinstance(plugins, dict) or any(not isinstance(reads, list) for reads in plugins.values()):
            raise ValueError("Sensitive projects must map plugin names to lists of read names.")
    return RootFlags.of(doc["sensitive"], doc["security"])


def render_plugin_access(box: BoxConsent, flags: RootFlags) -> tuple[bytes, bytes]:
    """The two files' bytes. ValueError when an older release could not read one."""
    documents = (
        (CONSENT_FILE, {"version": 1, "entries": {
            project: {plugin: {"tier": entry.tier, "origin": entry.origin} for plugin, entry in plugins.items()}
            for project, plugins in box.entries.items()}}),
        (FLAGS_FILE, {"version": 1, "sensitive": {
            project: {plugin: sorted(reads) for plugin, reads in plugins.items()}
            for project, plugins in flags.sensitive.items()}, "security": sorted(flags.security)}))
    bodies = []
    for name, document in documents:
        body = yaml.safe_dump(document, sort_keys=True).encode()
        if len(body) > plugin_policy.MAX_BYTES:
            raise AccessFileError(
                f"config/{name} would be over the 64 KiB an older release reads. Remove plugin access that is no "
                "longer needed first: sudo boxmunge-server plugin access remove PLUGIN --project PROJECT")
        bodies.append(body)
    return bodies[0], bodies[1]


def write_plugin_access(paths, consent: bytes, flags: bytes) -> None:
    """The consent file last: without it an older release gives plugins no access at all."""
    for name, body in ((FLAGS_FILE, flags), (CONSENT_FILE, consent)):
        atomic_write_bytes(paths.config / name, body, mode=0o644,
                           owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)
        crash_point(f"access-v1-written-{name}")


# --- the owner's keys -------------------------------------------------------

@dataclass(frozen=True)
class KeyLine:
    number: int
    key: PublicKey
    label: str


def authorized_keys() -> Path | None:
    """deploy's key file, or None on a box without a deploy user."""
    try:
        return Path(pwd.getpwnam("deploy").pw_dir) / ".ssh" / "authorized_keys"
    except KeyError:
        return None


def _label(comment: str, number: int) -> str:
    try:
        return text(comment[:500].strip(), "comment")
    except ValueError:
        return f"key on line {number}"


def read_keys(file: Path) -> tuple[list[KeyLine], list[str]]:
    """The keys, one for each distinct key, and a notice for each line sshd ignores.

    A line sshd accepts and this cannot carry over, one with options included,
    is refused: it would otherwise stop working without a word.
    """
    found, notices, seen = [], [], set()
    try:
        data = read_bytes_nofollow(file)
    except FileNotFoundError:
        return [], [f"WARNING: {file} does not exist: no owner key was enrolled."]
    for number, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
        words = line.split(None, 2)
        if not words or words[0].startswith("#"):
            continue
        if not any(KEY_TYPE_RE.fullmatch(word) for word in line.split()):
            notices.append(f"WARNING: {file} line {number} is not a key. sshd ignores it, and it was not enrolled.")
            continue
        where = f"{file} line {number}"
        if not KEY_TYPE_RE.fullmatch(words[0]):
            raise AccessFileError(
                f"{where} has key options, which an enrolled key cannot have. If from=\"...\" is one of them, sshd can "
                f"keep that limit, for every key of deploy together. Put these two lines, with your addresses, in "
                f"{SSHD_ADDRESS_FILE}: `Match User deploy Address *,!203.0.113.0/24` and `DenyUsers deploy`. Check "
                "them with `sudo sshd -t`, then run `sudo systemctl reload ssh`. Then remove the options, or the line, "
                "and try again.")
        try:
            key = parse_public_key(words[0], words[1] if len(words) > 1 else None, where)
        except ValueError as exc:
            raise AccessFileError(f"{exc} Replace or remove that line, then try again.") from exc
        if key.fingerprint not in seen:
            seen.add(key.fingerprint)
            found.append(KeyLine(number, key, _label(words[2] if len(words) > 2 else "", number)))
    return found, notices


def write_keys(file: Path, rows) -> None:
    """Replace deploy's keys with these credentials. The file keeps its owner and mode."""
    try:
        held = os.lstat(file)
        owner, mode = (held.st_uid, held.st_gid), stat.S_IMODE(held.st_mode)
    except FileNotFoundError:
        owner, mode = None, 0o600                  # deploy's
    body = "".join(f"{row.public_key} {row.label}\n" for row in rows).encode()
    atomic_write_bytes(file, body, mode=mode, owner=owner, refuse_link=True)
