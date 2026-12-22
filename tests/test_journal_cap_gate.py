# SPDX-License-Identifier: Apache-2.0
"""boxmunge.journal_cap_gate: when the journal must not be capped at 64 MB."""
from boxmunge import journal_cap_gate as gate


def test_the_cap_may_apply_with_no_max_age_and_no_hold(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(gate, "setting", lambda paths, alert: None)
    monkeypatch.setattr(gate.HoldSet, "load", classmethod(lambda cls, paths: cls(())))
    assert gate.main([str(tmp_path)]) == 0 and capsys.readouterr().out == ""


def test_max_age_blocks_the_cap(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(gate, "setting", lambda paths, alert: object())
    assert gate.main([str(tmp_path)]) == 0
    assert "logging.max_age is set" in capsys.readouterr().out


def test_an_open_hold_blocks_the_cap(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace
    monkeypatch.setattr(gate, "setting", lambda paths, alert: None)
    monkeypatch.setattr(gate.HoldSet, "load",
                        classmethod(lambda cls, paths: cls((SimpleNamespace(id="h1"),))))
    assert gate.main([str(tmp_path)]) == 0
    assert "preservation hold is open (h1)" in capsys.readouterr().out


def test_an_unreadable_holds_record_is_an_error_not_a_yes(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(gate, "setting", lambda paths, alert: None)

    def boom(cls, paths):
        raise gate.HoldStateError("bad record")
    monkeypatch.setattr(gate.HoldSet, "load", classmethod(boom))
    assert gate.main([str(tmp_path)]) == 1
    assert "bad record" in capsys.readouterr().err
