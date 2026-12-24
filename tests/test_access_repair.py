# SPDX-License-Identifier: Apache-2.0
"""`access verify --repair`: no readable revocation is lost, and it can be stopped anywhere."""
import json
from dataclasses import replace

import pytest

from boxmunge.access import repair, store
from boxmunge.access.ids import AccessFileError
from boxmunge.access.schema import InertRow
from boxmunge.access.tombstones import GENESIS, read_ledger
from boxmunge.health_checks.plugin_access import check_plugin_access
from tests.access_helpers import (
    AGENT_GRANT, AGENT_KEY, BLOG, OWNER, OWNER_KEY, PLUGIN_GRANT, SHOP, document_bytes,
    key_fields, later_chain, make_document, make_id, parse_document,
)
from tests.txn_helpers import crash_at

STEPS = ["access-repair-copied", "access-repair-tombstones", "access-repair-access"]
NEW_KEY = make_id("cr", 7)


@pytest.fixture
def box(paths):
    """Five revocations: three grants, the agent's old key, and another grant after it."""
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.write_text("")
    data, _ = later_chain({}, {}, {}, {"kind": "credential", "id": make_id("cr", 9), **key_fields(2)}, {})
    put(paths, data)
    store.write_marker(paths, "test\n")
    return paths


def lines_of(data):
    return data.splitlines(keepends=True)


def hash_of(line):
    return json.loads(line)["hash"]


def put(paths, data, *, head=None, **credential):
    """The tombstones, and an access file whose agent key was reinstated against the fourth."""
    lines = lines_of(data)
    store.ensure_state_directory(paths)
    paths.access_tombstones.write_bytes(data)
    paths.access_tombstones.chmod(0o644)
    document = make_document()
    document["credentials"][AGENT_KEY] |= {"reinstates": hash_of(lines[3])} | credential
    document["tombstones"]["head"] = head or hash_of(lines[-1])
    store.write_access(paths, parse_document(document))


def damage(paths, *numbers, by=b"x"):
    """Break these lines (from 1); return the bytes."""
    lines = lines_of(paths.access_tombstones.read_bytes())
    for number in numbers:
        lines[number - 1] = by + lines[number - 1][len(by):]
    paths.access_tombstones.write_bytes(b"".join(lines))
    return b"".join(lines)


def fix(paths, answer=True):
    said = []
    return repair.run(paths, confirm=lambda: answer, show=said.append), "\n".join(said)


def agent_refusal(paths):
    return store.load_view(paths).credential_refusal(AGENT_KEY, store.now())


def ids(paths):
    return [entry.id for entry in store.load_view(paths).ledger.entries]


def copies(paths):
    return sorted(paths.access_state.glob("access-tombstones.damaged-*.jsonl"))


def test_a_sound_file_is_left_alone(box):
    before = box.access_tombstones.read_bytes(), box.access_file.read_bytes()
    assert fix(box) == (True, "The tombstone file is sound. There is nothing to repair.")
    assert (box.access_tombstones.read_bytes(), box.access_file.read_bytes()) == before
    assert copies(box) == [] and box.audit_log.read_text() == ""


def test_whole_lines_after_the_damage_are_kept_and_reinstatements_follow(box):
    before, old = ids(box), store.load_view(box)
    assert agent_refusal(box) is None
    damaged = damage(box, 2)
    assert "Project keys are refused" in agent_refusal(box)
    done, said = fix(box)
    assert done and "1 verified, 3 salvaged, 1 lost." in said
    view = store.load_view(box)
    assert view.ledger.fault is None and view.ledger.pending == 0
    assert ids(box) == [before[0], *before[2:]]
    for new, was in zip(view.ledger.entries[1:], old.ledger.entries[2:], strict=True):
        assert replace(new, seq=0, prev="", hash="") == replace(was, seq=0, prev="", hash="")
    assert agent_refusal(box) is None          # its revocation has a new hash
    (copy,) = copies(box)
    assert copy.read_bytes() == damaged and copy.stat().st_mode & 0o777 == 0o640
    assert box.access_tombstones.stat().st_mode & 0o777 == 0o644
    (entry,) = map(json.loads, box.audit_log.read_text().splitlines())
    assert (entry["principal"], entry["action"], entry["outcome"]) == (OWNER, "access.repair", "succeeded")
    assert entry["params"] == {"old_head": old.access.head, "new_head": view.ledger.head, "verified": 1,
                               "salvaged": 3, "lost": 1, "copy": copy.name}


def test_declining_changes_nothing(box):
    damaged, access = damage(box, 2), box.access_file.read_bytes()
    done, said = fix(box, answer=False)
    assert not done and said.endswith("Nothing was changed.")
    assert (box.access_tombstones.read_bytes(), box.access_file.read_bytes()) == (damaged, access)
    assert copies(box) == []


def test_only_the_typed_word_confirms(monkeypatch):
    for typed, answer in ((repair.WORD, True), ("y", False), ("yes", False), ("", False), (None, False)):
        monkeypatch.setattr("boxmunge.commands.confirm.ask", lambda *a, **k: typed)
        assert repair.typed_confirmation() is answer


@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("numbers", [(2,), (1,), (1, 2, 3), (5,), (2, 5)])
def test_a_repair_stopped_anywhere_finishes_when_run_again(box, step, numbers):
    damage(box, *numbers)
    whole = repair.plan(box)
    assert crash_at(step, lambda: fix(box)) == 137
    assert ids(box) or numbers == (1,) or step == STEPS[0]
    done, said = fix(box)
    assert done
    view = store.load_view(box)
    assert view.ledger.entries == whole.ledger.entries and view.access == whole.access
    assert view.ledger.fault is None and agent_refusal(box) is None
    assert len(copies(box)) == 1
    if step == STEPS[1] and 5 not in numbers:  # a lost head cannot be found in the copy
        assert "An earlier repair did not finish" in said
        assert f"{whole.verified} verified, {whole.salvaged} salvaged, {whole.lost} lost." in said
    assert fix(box)[1].endswith("nothing to repair.")


def test_without_the_copy_a_stopped_repair_leaves_the_key_out_of_use(box):
    damage(box, 2)
    assert crash_at(STEPS[1], lambda: fix(box)) == 137
    copies(box)[0].unlink()
    assert fix(box)[0]
    assert "not the newest" in agent_refusal(box)
    assert "was reinstated against a revocation that is not in" in check_plugin_access(box).detail


def test_an_unfinished_repair_is_found_without_a_fault(box):
    """The recorded head is one of the verified entries, so only the reinstated key shows it."""
    lines = lines_of(box.access_tombstones.read_bytes())
    put(box, b"".join(lines), head=hash_of(lines[0]))
    damage(box, 2)
    assert crash_at(STEPS[1], lambda: fix(box)) == 137
    assert store.load_view(box).ledger.fault is None and agent_refusal(box)
    assert fix(box)[0]
    assert agent_refusal(box) is None


def test_a_lost_revocation_clears_the_reinstatement_only_when_nothing_else_revokes_the_key(box):
    damage(box, 4)
    assert fix(box)[0]
    view = store.load_view(box)
    assert view.access.credentials[AGENT_KEY].reinstates is None and agent_refusal(box) is None


def test_a_lost_revocation_with_an_older_one_for_the_key_keeps_it_out_of_use(box):
    old = {"kind": "credential", **key_fields(2)}
    data, _ = later_chain({}, old | {"id": make_id("cr", 8)}, {}, old | {"id": make_id("cr", 9)}, {})
    put(box, data)
    damage(box, 4)
    named = store.read_access(box).credentials[AGENT_KEY].reinstates
    assert fix(box)[0]
    assert store.read_access(box).credentials[AGENT_KEY].reinstates == named
    assert agent_refusal(box)


def test_a_row_that_is_set_aside_follows_too(box):
    old = hash_of(lines_of(box.access_tombstones.read_bytes())[3])
    document = make_document()
    document["credentials"][AGENT_KEY] |= {"reinstates": old, "from_a_later_release": 1}
    document["tombstones"]["head"] = store.read_access(box).head
    box.access_file.write_bytes(document_bytes(document))
    (row,) = store.read_access(box).inert_in("credentials")
    assert isinstance(row, InertRow)
    damage(box, 2)
    assert fix(box)[0]
    view = store.load_view(box)
    (row,) = view.access.inert_in("credentials")
    assert row.raw["reinstates"] == view.ledger.entries[2].hash != old
    assert row.raw["from_a_later_release"] == 1


def test_a_missing_file_loses_an_unknown_number(box):
    box.access_tombstones.unlink()
    done, said = fix(box)
    assert done and "0 verified, 0 salvaged, an unknown number lost." in said
    assert "Look for anything in this list that you had revoked" in said
    view = store.load_view(box)
    assert view.ledger.fault is None and view.access.head == GENESIS
    assert copies(box) == []


@pytest.mark.parametrize("keep", [0, 3])
def test_a_file_cut_short(box, keep):
    box.access_tombstones.write_bytes(b"".join(lines_of(box.access_tombstones.read_bytes())[:keep]))
    before = box.access_tombstones.read_bytes()
    done, said = fix(box)
    assert done and f"{keep} verified, 0 salvaged, an unknown number lost." in said
    assert store.load_view(box).ledger.fault is None
    assert box.access_tombstones.read_bytes() == before and copies(box) == []


def test_unknown_kinds_and_fields_are_salvaged_and_a_line_that_is_no_tombstone_is_shown(box):
    data, _ = later_chain({}, {}, {"kind": "widget", "colour": "red"}, {"by": "nobody"}, {})
    put(box, data)
    damage(box, 1)
    done, said = fix(box)
    assert done and "0 verified, 3 salvaged, 2 lost." in said
    assert "Lost, not usable as a revocation:" in said and '"by":"nobody"' in said
    entries = store.load_view(box).ledger.entries
    assert [(entry.kind, dict(entry.extra)) for entry in entries][1] == ("widget", {"colour": "red"})


def test_a_line_repeated_after_the_damage_is_not_added_twice(box):
    lines = lines_of(box.access_tombstones.read_bytes())
    put(box, b"".join(lines))
    box.access_tombstones.write_bytes(b"".join([*lines[:2], lines[0], *lines[2:]]))
    before = [json.loads(line)["id"] for line in lines]
    done, said = fix(box)
    assert done and "2 verified, 3 salvaged, 0 lost." in said
    assert ids(box) == before and agent_refusal(box) is None


def test_a_file_over_the_limit_is_salvaged_or_refused(box, monkeypatch):
    size = box.access_tombstones.stat().st_size
    for module in (repair, store):
        monkeypatch.setattr(module, "TOMBSTONES_MAX_BYTES", size - 1)
    monkeypatch.setattr("boxmunge.access.tombstones.TOMBSTONES_MAX_BYTES", size - 1)
    with pytest.raises(AccessFileError, match="is over"):
        repair.plan(box)
    damage(box, 2)
    assert fix(box)[0] and store.load_view(box).ledger.fault is None


@pytest.mark.parametrize("which, mode, right", [("access_tombstones", 0o664, "0644"), ("access_tombstones", 0o600, "0644"),
                                                ("access_state", 0o777, "0751")])
def test_a_wrong_mode_is_named_with_its_correction_and_not_repaired(box, which, mode, right):
    path = getattr(box, which)
    path.chmod(mode)
    command = f"sudo chown root:deploy {path} && sudo chmod {right} {path}"
    with pytest.raises(AccessFileError, match="Nothing was repaired") as refused:
        fix(box)
    assert command in str(refused.value)
    check = check_plugin_access(box)
    assert check.status == "error" and command in check.detail


def test_a_link_is_not_repaired(box):
    real = box.access_state / "elsewhere"
    box.access_tombstones.rename(real)
    box.access_tombstones.symlink_to(real)
    with pytest.raises(AccessFileError, match="must be a plain file with one link"):
        fix(box)


def test_what_stays_in_force_is_listed_and_marked_from_the_audit_log(box):
    records = [{"action": "access.revoke", "outcome": outcome, "params": {"id": id}}
               for id, outcome in ((AGENT_GRANT, "succeeded"), (PLUGIN_GRANT, "failed"))]
    box.audit_log.write_text("not json\n[]\n" + "".join(json.dumps(record) + "\n" for record in records))
    damage(box, 2)
    said = fix(box)[1].splitlines()
    marked = [line for line in said if "THE AUDIT LOG SAYS" in line]
    assert len(marked) == 1 and AGENT_GRANT in marked[0] and "ci agent on shop: maintain" in marked[0]
    for id in (OWNER_KEY, AGENT_KEY, PLUGIN_GRANT):
        assert any(id in line for line in said)
    assert any("on every project: manage" in line for line in said)


def test_an_unreadable_audit_log_is_said_and_a_failed_entry_is_not_hidden(box):
    damage(box, 2)
    box.audit_log.unlink()
    said = []
    with pytest.raises(AccessFileError, match="The repair is done, but it is not in the audit log"):
        repair.run(box, confirm=lambda: True, show=said.append)
    assert any("The audit log could not be read" in line for line in said)
    assert store.load_view(box).ledger.fault is None


def test_a_change_while_the_owner_reads_is_refused(box):
    damage(box, 2)

    def confirm():
        damage(box, 3)
        return True
    with pytest.raises(AccessFileError, match="changed meanwhile"):
        repair.run(box, confirm=confirm, show=lambda line: None)
    assert copies(box) == []


def test_a_box_without_an_access_file_can_still_repair(box):
    """After a downgrade the tombstones are all that is left, and the next upgrade needs them sound."""
    box.access_file.unlink()
    box.access_marker.unlink()
    damage(box, 2)
    done, said = fix(box)
    assert done and store.MIGRATE_COMMAND in said
    assert read_ledger(box.access_tombstones.read_bytes(), GENESIS).fault is None
    assert not box.access_file.exists()


def test_a_second_damage_after_a_repair(box):
    damage(box, 2)
    fix(box)
    damage(box, 2)
    assert fix(box)[0]
    assert store.load_view(box).ledger.fault is None and agent_refusal(box) is None
    assert len(copies(box)) == 2 and len(ids(box)) == 3


def test_health_reports_a_fault_and_how_to_repair_it(box):
    damage(box, 2)
    check = check_plugin_access(box)
    assert check.status == "error" and "sudo boxmunge-server access verify --repair" in check.detail


def test_nothing_that_was_revoked_comes_back_from_a_readable_line(box):
    """A revoked project's grants stay out, whatever else was damaged."""
    data, _ = later_chain({}, {}, {"kind": "project", "id": SHOP}, {"kind": "credential", "id": make_id("cr", 9),
                                                                      **key_fields(2)}, {})
    put(box, data)
    damage(box, 1)
    said = fix(box)[1]
    assert AGENT_GRANT not in said and SHOP not in said and BLOG not in said
    assert store.load_view(box).project_name(SHOP) is None
