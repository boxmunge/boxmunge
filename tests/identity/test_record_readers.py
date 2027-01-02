# SPDX-License-Identifier: Apache-2.0
"""Every JSON reader of the identity code, listed. A record root writes on the box can be read by
an older release after a downgrade, so each reader of one chooses, here, what a key it doesn't know
means: TOLERANT (known keys checked, others kept) or STRICT (refused, with the reason), and names
the test that shows it. A new reader fails this test until it is listed."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parents[1] / "src" / "boxmunge"
LATER = "test_later_record_keys.py::"

# (module, function), or (module, record) for a record read through the store's read_json.
TOLERANT = {
    ("identity/realms.py", "load"): LATER + "test_the_realms_file_keeps_later_keys_at_every_level",
    ("identity/auth_host_list.py", "_parse"): LATER + "test_the_auth_host_list_is_left_alone_until_its_hosts_change",
    ("identity/gate_probe.py", "last_result"): LATER + "test_the_gate_probes_record_is_read_with_later_keys",
    ("identity/seccomp_record.py", "_load"): LATER + "test_the_seccomp_record_keeps_later_keys",
    ("identity/image_check.py", "_load"): LATER + "test_the_checked_images_record_keeps_later_keys",
    ("identity/backup_store.py", "_read"):
        LATER + "test_a_record_with_a_later_key_is_read_and_its_known_keys_are_required",
    ("identity/offbox_ship.py", "_ship_copy"): LATER + "test_ticks_and_a_restore_run_with_later_keys_everywhere",
    ("read_json", "paths"): LATER + "test_the_sign_in_alert_record_keeps_later_keys",
    ("read_json", "STATE"): LATER + "test_the_state_keeps_later_keys",
    ("read_json", "SKIPPED"): LATER + "test_a_skipped_ticks_record_keeps_later_keys",
    ("read_json", "SWITCHES"): LATER + "test_the_switch_records_keep_later_keys",
}
STRICT = {
    ("identity/maintenance.py", "left_stopped"):
        (LATER + "test_a_left_stopped_marker_with_a_later_key_keeps_the_service_stopped",
         "a later key may mark a pause this release can't judge safe to end"),
    ("identity/offbox_seal.py", "unseal"):
        (LATER + "test_an_off_box_envelope_with_a_later_key_is_refused",
         "the signed envelope has its own version; the record inside it carries later keys"),
    ("read_json", "file_name(self.realm)"):
        ("test_finalise_record.py::test_a_damaged_file_is_said_and_stops_only_what_needs_it",
         "the arguments are sent again as they are, so one this release doesn't know can't be left out"),
}
# Files of this release, and answers and streams of another program: not records on the box.
NOT_RECORDS = {
    ("identity/seccomp.py", "_manifest"): "the vendored profiles' index",
    ("identity/image_pin.py", "_object"): "this release's pin",
    ("identity/contract_schema.py", "load"): "the vendored contract schemas",
    ("identity/image_check.py", "_inspect"): "docker image inspect",
    ("identity/admin_client.py", "_parse"): "the service's answer",
    ("identity/journal_copies.py", "parse"): "a journal line of the service",
    ("identity/journal_collect.py", "_instance_names"): "a journal line of the service",
    ("identity/gate_probe_http.py", "main"): "the probe's requests",
    ("identity/gate_probe_sandbox.py", "transport"): "the probe's responses",
    ("identity/gate_probe_checks.py", "judge"): "an HTTP answer",
    ("identity/gate_probe_checks.py", "_exact_problems"): "an HTTP answer",
    ("identity_client.py", "_json"): "the root helper's answer",
    ("supply_chain/identity.py", "store_kind"): "docker's answer",
}


def _identity_files():
    return [f for f in sorted(SRC.rglob("*.py")) if re.search("identity|idp", f.relative_to(SRC).as_posix())]


def _reads(call: ast.Call) -> bool:
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id == "loads"
    return isinstance(fn, ast.Attribute) and fn.attr in ("load", "loads") and ast.unparse(fn.value) == "json"


def _sites() -> set[tuple[str, str]]:
    out = set()
    for file in _identity_files():
        todo = [("<module>", ast.parse(file.read_text()))]
        while todo:
            scope, node = todo.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = node.name
            if isinstance(node, ast.Call):
                if _reads(node):
                    out.add((file.relative_to(SRC).as_posix(), scope))
                elif getattr(node.func, "attr", getattr(node.func, "id", None)) == "read_json":
                    out.add(("read_json", ast.unparse(node.args[0])))
            todo.extend((scope, child) for child in ast.iter_child_nodes(node))
    return out


def test_every_reader_is_listed_once():
    listed = [*TOLERANT, *STRICT, *NOT_RECORDS]
    assert len(listed) == len(set(listed))
    found = _sites()
    assert found == set(listed), (
        f"not listed: {sorted(found - set(listed))}; gone: {sorted(set(listed) - found)}. A reader of a record "
        f"root writes goes in TOLERANT or STRICT with its test; anything else in NOT_RECORDS.")


@pytest.mark.parametrize("test", sorted([*TOLERANT.values(), *(t for t, _why in STRICT.values())]))
def test_each_choice_has_its_test(test):
    file, _, name = test.partition("::")
    defined = {n.name for n in ast.parse((TESTS / file).read_text()).body if isinstance(n, ast.FunctionDef)}
    assert name in defined
