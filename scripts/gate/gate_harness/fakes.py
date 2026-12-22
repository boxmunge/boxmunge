"""A fake box for testing checks (tests/test_gate_harness*.py): files under a
temporary root and canned command output. No VM, no subprocess."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from gate_harness.core import Cmd, Ctx


def box_opts(**over) -> SimpleNamespace:
    """gate-check's options with their defaults, as argparse would give them."""
    opts = dict(expect_version="0.13.6-rc.1", profile="upgrade", transcript=None, exit_code=None,
                since=None, require_probation_ended=False, expect_rebaseline=False, no_http3=False, source_starter=False,
                probe_client_ip=False, probe_host=None)
    opts.update(over)
    return SimpleNamespace(**opts)


class FakeBox:
    """Files under `root`; commands answered from `answers` (argv tuple ->
    (rc, stdout, stderr)). An unplanned command raises: a check must not run
    anything its test did not plan for."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.answers: dict[tuple[str, ...], tuple[int, str, str]] = {}
        self.prefixes: list[tuple[tuple[str, ...], tuple[int, str, str]]] = []
        self.calls: list[list[str]] = []

    def write(self, box_path: str, content: str | bytes) -> None:
        p = self.root / box_path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content)

    def answer(self, *argv: str, rc: int = 0, out: str = "", err: str = "") -> None:
        self.answers[argv] = (rc, out, err)

    def answer_prefix(self, *prefix: str, rc: int = 0, out: str = "") -> None:
        """Answer every command starting with `prefix` (when no exact answer)."""
        self.prefixes.append((prefix, (rc, out, "")))

    def runner(self, argv: list[str], timeout: int) -> Cmd:
        self.calls.append(argv)
        key = tuple(argv)
        if key in self.answers:
            return Cmd(argv, *self.answers[key])
        for prefix, answer in self.prefixes:
            if key[:len(prefix)] == prefix:
                return Cmd(argv, *answer)
        raise AssertionError(f"unplanned command: {argv}")

    def ctx(self, opts: SimpleNamespace | None = None, **over) -> Ctx:
        return Ctx(opts or box_opts(**over), root=self.root, runner=self.runner)
