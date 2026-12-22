"""Release gate harness: deterministic checks a gate agent runs in one command.

gate-check runs on the rehearsal VM as root; host-verify runs on the
workstation. Both print `ID | PASS/FAIL/SKIP | evidence` and write full
evidence files. See docs/development/GATE_HARNESS.md.

Standard library only: the box's system python3 runs it, outside any venv.
"""
