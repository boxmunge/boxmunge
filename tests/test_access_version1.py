# SPDX-License-Identifier: Apache-2.0
"""The files a release before 0.14.1 uses: read closed and strictly, written so that release can read them."""
import os

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.access import version1
from boxmunge.plugin_access import BoxConsent, ConsentEntry
from boxmunge.plugin_root_flags import RootFlags
from tests.access_helpers import credential_row, make_key
from tests.txn_helpers import crash_at

READERS = {version1.CONSENT_FILE: version1.read_consent, version1.FLAGS_FILE: version1.read_flags}


def consent_document(tier="observe", origin="root"):
    return {"version": 1, "entries": {"shop": {"optimus": {"tier": tier, "origin": origin}}}}


def flags_document():
    return {"version": 1, "sensitive": {"shop": {"optimus": ["project.logs"]}}, "security": ["optimus"]}


def write(paths, name, doc):
    file = paths.config / name
    file.write_text(yaml.safe_dump(doc))
    file.chmod(0o644)
    return file


def test_what_the_files_say(paths):
    assert version1.read_consent(paths) is None and version1.read_flags(paths) == RootFlags()
    write(paths, version1.CONSENT_FILE, consent_document())
    write(paths, version1.FLAGS_FILE, flags_document())
    assert version1.read_consent(paths) == BoxConsent.of({"shop": {"optimus": ConsentEntry("observe", "root")}})
    assert version1.read_flags(paths) == RootFlags.of({"shop": {"optimus": ["project.logs"]}}, ["optimus"])


@pytest.mark.parametrize("doc", [
    {}, {"version": True, "entries": {}}, {"version": 2, "entries": {}},
    {"version": 1, "entries": []}, {"version": 1, "entries": {"../shop": {}}}, {"version": 1, "entries": {"shop": []}},
    {"version": 1, "entries": {"shop": {"*": {"tier": "observe", "origin": "root"}}}},
    {"version": 1, "entries": {"shop": {"optimus": "observe"}}},
    {"version": 1, "entries": {"shop": {"optimus": {"tier": "observe", "origin": "root", "extra": True}}}},
    {"version": 1, "entries": {}, "migration_0130": {"source_revision": "absent", "notices": []}},
    consent_document(origin=""), consent_document(origin=False), consent_document(tier=True),
    consent_document("govern"),
])
def test_an_invalid_consent_file_is_refused(paths, doc):
    write(paths, version1.CONSENT_FILE, doc)
    with pytest.raises(ValueError):
        version1.read_consent(paths)


@pytest.mark.parametrize("doc", [
    {}, {"version": True, "sensitive": {}, "security": []}, {"version": 2, "sensitive": {}, "security": []},
    {"version": 1, "sensitive": {}, "security": [], "extra": True}, {"version": 1, "sensitive": [], "security": []},
    {"version": 1, "sensitive": {}, "security": {}}, {"version": 1, "sensitive": {}, "security": ["*"]},
    {"version": 1, "sensitive": {}, "security": ["optimus", "optimus"]},
    *[{"version": 1, "sensitive": {project: {plugin: reads}}, "security": []} for project, plugin, reads in [
        ("../shop", "optimus", []), ("*", "optimus", ["project.logs"]), ("shop", "*", []),
        ("shop", "optimus", "project.logs"), ("shop", "optimus", [True]), ("shop", "optimus", ["new.read"]),
        ("shop", "optimus", ["project.logs"] * 2)]],
])
def test_an_invalid_flags_file_is_refused(paths, doc):
    write(paths, version1.FLAGS_FILE, doc)
    with pytest.raises(ValueError):
        version1.read_flags(paths)


@pytest.mark.parametrize("name", list(READERS))
@pytest.mark.parametrize("problem", ["symlink", "dangling", "directory", "hardlink", "fifo", "owner", "mode",
                                     "oversize", "malformed", "empty"])
def test_an_unsafe_file_is_refused(paths, monkeypatch, name, problem):
    file = write(paths, name, consent_document() if name == version1.CONSENT_FILE else flags_document())
    if problem in ("symlink", "dangling"):
        target = file.with_suffix(".real")
        file.rename(target)
        file.symlink_to(target)
        if problem == "dangling":
            target.unlink()
    elif problem in ("directory", "fifo"):
        file.unlink()
        file.mkdir() if problem == "directory" else os.mkfifo(file)
    elif problem == "hardlink":
        os.link(file, file.with_suffix(".link"))
    elif problem == "owner":
        real, inode = os.fstat, file.stat().st_ino
        def other_owner(fd):
            st = real(fd)
            return os.stat_result([*st[:4], os.getuid() + 1, *st[5:]]) if st.st_ino == inode else st
        monkeypatch.setattr(os, "fstat", other_owner)
    elif problem == "mode":
        file.chmod(0o600)
    elif problem == "oversize":
        file.write_bytes(b" " * (plugin_policy.MAX_BYTES + 1))
    else:
        file.write_text("{broken" if problem == "malformed" else "")
    with pytest.raises((ValueError, OSError)):
        READERS[name](paths)


def test_writing_and_reading_agree_and_the_consent_file_comes_last(paths):
    box = BoxConsent.of({"shop": {"optimus": ConsentEntry("manage", "root")}, "*": {"dash": ConsentEntry("observe", "x")}})
    flags = RootFlags.of({"shop": {"optimus": ["security.project", "project.logs"]}}, ["dash"])
    bodies = version1.render_plugin_access(box, flags)
    assert crash_at(f"access-v1-written-{version1.FLAGS_FILE}",
                    lambda: version1.write_plugin_access(paths, *bodies)) == 137
    assert not (paths.config / version1.CONSENT_FILE).exists()
    version1.write_plugin_access(paths, *bodies)
    assert (version1.read_consent(paths), version1.read_flags(paths)) == (box, flags)


def test_more_than_an_older_release_reads_is_refused_with_the_command(paths):
    box = BoxConsent.of({f"shop-{n}": {"optimus": ConsentEntry("observe", "x" * 60)} for n in range(900)})
    with pytest.raises(ValueError, match="plugin access remove"):
        version1.render_plugin_access(box, RootFlags())


# --- the owner's keys -------------------------------------------------------

@pytest.fixture
def keys_file(tmp_path):
    file = tmp_path / "authorized_keys"
    file.touch(mode=0o600)
    return file


def test_each_key_is_read_once_with_a_printable_label(keys_file):
    one, two, three, four = (make_key(n).line for n in range(1, 5))
    keys_file.write_text(f"# laptops\n\n{one} my laptop key\n  {two}\n{three} {'x' * 600}\n{one} again\n{four} a\x07b\r\n")
    lines, notices = version1.read_keys(keys_file)
    assert notices == []
    assert [(row.number, row.key.line) for row in lines] == [(3, one), (4, two), (5, three), (7, four)]
    assert [row.label for row in lines] == ["my laptop key", "key on line 4", "x" * 500, "key on line 7"]


@pytest.mark.parametrize("line", [
    'from="10.0.0.1" {key}', 'command="echo hello" {key}', "restrict {key}", "no-pty,no-agent-forwarding {key} me",
    "ssh-ed25519", "ssh-ed25519 AAAA", "ssh-ed25519 !!!!", "ssh-rsa {encoded}"])
def test_a_line_that_would_stop_working_is_refused_with_its_number(keys_file, line):
    key = make_key(1).line
    keys_file.write_text(f"{make_key(2).line}\n" + line.format(key=key, encoded=key.split()[1]) + "\n")
    with pytest.raises(ValueError, match="line 2"):
        version1.read_keys(keys_file)


def test_a_line_limited_to_an_address_says_where_to_read_how_sshd_can_keep_the_limit(keys_file):
    from pathlib import Path
    keys_file.write_text(f'from="203.0.113.0/24" {make_key(1).line}\n')
    with pytest.raises(ValueError) as refused:
        version1.read_keys(keys_file)
    assert "line 1 has key options" in str(refused.value) and "OPERATIONS.md" in str(refused.value)
    assert version1.ADDRESS_SECTION in str(refused.value) and "DenyUsers" not in str(refused.value)
    guide = (Path(__file__).parents[1] / "docs/on-server/OPERATIONS.md").read_text()
    section = guide.split(f"\n#### {version1.ADDRESS_SECTION}\n")[1].split("\n#")[0]
    for part in ("Match User deploy Address *,!203.0.113.0/24", "DenyUsers deploy", "!2001:db8::/32", "sudo sshd -t",
                 "sudo sshd -T -C user=deploy,host=x,addr=YOUR.IP | grep -i denyusers", "supervisor", "second terminal"):
        assert part in section


def test_a_line_that_is_no_key_and_a_missing_file_are_said(keys_file):
    keys_file.write_text(f"hello there\n{make_key(1).line}\n")
    lines, notices = version1.read_keys(keys_file)
    assert len(lines) == 1 and "line 1 is not a key" in notices[0]
    keys_file.unlink()
    lines, notices = version1.read_keys(keys_file)
    assert lines == [] and "does not exist" in notices[0]


def test_keys_are_not_read_through_a_link(keys_file, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(keys_file)
    with pytest.raises(OSError, match="symlink"):
        version1.read_keys(link)


def test_written_keys_read_back_and_the_file_keeps_its_mode(keys_file, tmp_path):
    from types import SimpleNamespace
    rows = [SimpleNamespace(**credential_row("pr", n, label=f"key {n}")) for n in (1, 2)]
    keys_file.chmod(0o640)
    version1.write_keys(keys_file, rows)
    assert keys_file.stat().st_mode & 0o777 == 0o640
    assert [(row.key.line, row.label) for row in version1.read_keys(keys_file)[0]] == \
        [(row.public_key, row.label) for row in rows]
    link = tmp_path / "link"
    link.symlink_to(keys_file)
    with pytest.raises((OSError, ValueError)):
        version1.write_keys(link, rows)
