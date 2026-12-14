"""boxmunge.yml's off-site keys are edited in place, comments kept, or not at all."""
from __future__ import annotations

import pytest
import yaml

from boxmunge.offsite_config_edit import EditError, with_remote
from boxmunge.offsite_remote import replace_section, sections

SET = {"backup_remote": "offsite:b/box", "backup_remote_max_age": "35d",
       "backup_remote_lifecycle": None}


def test_replaces_in_place_and_adds_retention_after_backup_remote() -> None:
    text = "# top\nhostname: h\nbackup_remote: \"\"  # set me\nhealth:\n  a: 1\n"
    new = with_remote(text, SET)
    assert new == ('# top\nhostname: h\nbackup_remote: "offsite:b/box"  # set me\n'
                   'backup_remote_max_age: "35d"\nhealth:\n  a: 1\n')


def test_removes_the_other_retention_key() -> None:
    text = "hostname: h\nbackup_remote: x:y\nbackup_remote_lifecycle: external\n"
    assert yaml.safe_load(with_remote(text, SET)) == {
        "hostname": "h", "backup_remote": "offsite:b/box", "backup_remote_max_age": "35d"}


def test_appends_when_absent_and_no_trailing_newline() -> None:
    new = with_remote("hostname: h", SET)
    assert yaml.safe_load(new) == {"hostname": "h", "backup_remote": "offsite:b/box",
                                   "backup_remote_max_age": "35d"}


def test_unusual_layout_is_refused() -> None:
    with pytest.raises(EditError):
        with_remote("{hostname: h, backup_remote: x}\n", SET)


def test_section_replaced_in_place_others_kept() -> None:
    text = "# c\n[a]\ntype = s3\n\n[offsite]\ntype = b2\nkey = old\n\n[z]\ntype = b2\n"
    new = replace_section(text, "offsite", "[offsite]\ntype = b2\nkey = new\n")
    assert sections(new) == {"a": {"type": "s3"}, "offsite": {"type": "b2", "key": "new"},
                             "z": {"type": "b2"}}
    assert new.startswith("# c\n[a]\n")


def test_trailing_comment_is_kept() -> None:
    new = with_remote('hostname: h\nbackup_remote: "a#b"  # where it goes\n', SET)
    assert 'backup_remote: "offsite:b/box"  # where it goes\n' in new


@pytest.mark.parametrize("line", ['"backup_remote": x\n', "'backup_remote_max_age': 1d\n",
                                  '? "backup_remote"\n: x\n'])
def test_quoted_spelling_of_an_edited_key_is_refused(line: str) -> None:
    with pytest.raises(EditError, match="quoted key"):
        with_remote("hostname: h\n" + line, SET)
