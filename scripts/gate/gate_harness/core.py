"""Check registry, box access (Ctx), runner, table and evidence files.

Every check is a small function `fn(ctx) -> Result` registered under a stable
ID. All box access goes through Ctx (commands, files, globs), so a test can
give a check a fake root directory and canned command output.
"""
from __future__ import annotations

import json
import subprocess
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"
PROFILES = ("upgrade", "fresh")


@dataclass(frozen=True)
class Result:
    status: str
    line: str


def passed(line: str) -> Result:
    return Result(PASS, line)


def failed(line: str) -> Result:
    return Result(FAIL, line)


def skipped(line: str) -> Result:
    return Result(SKIP, line)


class HarnessError(Exception):
    """A check could not gather what it needs (a command missing, output that
    does not parse). Reported as FAIL with a `harness error:` prefix, never
    silently skipped."""


@dataclass
class Cmd:
    argv: list[str]
    rc: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.rc == 0


@dataclass(frozen=True)
class Check:
    id: str
    fn: Callable[["Ctx"], Result]
    profiles: frozenset[str]
    flag: str | None
    doc: str


class Registry:
    def __init__(self) -> None:
        self.checks: dict[str, Check] = {}

    def check(self, check_id: str, *, profiles: tuple[str, ...] = PROFILES,
              flag: str | None = None) -> Callable:
        """Register `fn` as check `check_id`. `flag` names an option that
        must be set for the check to run: checks that act on the box."""
        unknown = set(profiles) - set(PROFILES)
        if unknown:
            raise ValueError(f"{check_id}: unknown profile(s) {sorted(unknown)}")

        def register(fn: Callable[["Ctx"], Result]) -> Callable[["Ctx"], Result]:
            if check_id in self.checks:
                raise ValueError(f"duplicate check id {check_id}")
            doc = (fn.__doc__ or "").strip().splitlines()[0] if fn.__doc__ else ""
            self.checks[check_id] = Check(check_id, fn, frozenset(profiles), flag, doc)
            return fn
        return register

    def plan(self, profile: str, flags: set[str], only: list[str] | None,
             skip: list[str] | None) -> list[tuple[Check, str | None]]:
        """Every check in registration order, each with the reason it is
        skipped (None when it runs). Unknown IDs in only/skip are an error."""
        for name, ids in (("--only", only), ("--skip", skip)):
            bad = sorted(set(ids or []) - set(self.checks))
            if bad:
                raise SystemExit(f"{name}: unknown check id(s): {', '.join(bad)}")
        planned = []
        for check in self.checks.values():
            reason = None
            if only and check.id not in only:
                reason = "not selected (--only)"
            elif skip and check.id in skip:
                reason = "skipped (--skip)"
            elif profile not in check.profiles:
                reason = f"not in the {profile} profile"
            elif check.flag and check.flag not in flags:
                reason = f"acts on the box; pass --{check.flag} to run it"
            planned.append((check, reason))
        return planned


# gate-check's checks (on the box) and host-verify's (on the workstation).
BOX = Registry()
HOST = Registry()


def _subprocess_runner(argv: list[str], timeout: int) -> Cmd:
    try:
        # From /: deploy cannot read root's working directory.
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              check=False, errors="replace", cwd="/")
    except FileNotFoundError:
        return Cmd(argv, 127, "", f"{argv[0]}: command not found")
    except subprocess.TimeoutExpired as e:
        raise HarnessError(f"{' '.join(argv)} did not finish within {timeout} s") from e
    return Cmd(argv, done.returncode, done.stdout, done.stderr)


@dataclass
class Ctx:
    """The box as a check sees it. `root` prefixes every file path (a test's
    fake root); `runner` runs commands."""
    opts: Any
    root: Path = Path("/")
    runner: Callable[[list[str], int], Cmd] = _subprocess_runner
    _cache: dict[str, Any] = field(default_factory=dict)
    _log: list[str] = field(default_factory=list)

    def path(self, box_path: str) -> Path:
        return self.root / box_path.lstrip("/")

    def read(self, box_path: str) -> str | None:
        """The file's text, or None when it does not exist. Any other error
        (permission, a directory) raises: it is a harness problem."""
        try:
            return self.path(box_path).read_text(errors="replace")
        except FileNotFoundError:
            return None

    def read_bytes(self, box_path: str) -> bytes | None:
        try:
            return self.path(box_path).read_bytes()
        except FileNotFoundError:
            return None

    def exists(self, box_path: str) -> bool:
        return self.path(box_path).exists()

    def glob(self, pattern: str) -> list[str]:
        """Box paths matching an absolute glob pattern, sorted."""
        found = self.root.glob(pattern.lstrip("/"))
        return sorted("/" + str(p.relative_to(self.root)) for p in found)

    def run(self, argv: list[str], *, user: str | None = None, timeout: int = 300) -> Cmd:
        """Run a command (as `user` when given: sudo -H, so HOME is that
        user's) and record it and its output in the current check's evidence."""
        full = ["sudo", "-n", "-H", "-u", user, "--", *argv] if user else list(argv)
        cmd = self.runner(full, timeout)
        self._log.append(f"$ {' '.join(full)}\n[rc={cmd.rc}]\n{cmd.out}"
                         + (f"\n[stderr]\n{cmd.err}" if cmd.err.strip() else ""))
        return cmd

    def note(self, text: str) -> None:
        self._log.append(text)

    def cached(self, key: str, make: Callable[[], Any]) -> Any:
        """Share one gathering (the root health run, the operational log)
        between checks."""
        if key not in self._cache:
            self._cache[key] = make()
        return self._cache[key]

    def take_evidence(self) -> str:
        text, self._log = "\n\n".join(self._log), []
        return text


def run_checks(planned: list[tuple[Check, str | None]], ctx: Ctx,
               evidence_dir: Path | None) -> list[tuple[str, Result]]:
    """Run each planned check; a crash is a FAIL with its traceback kept."""
    rows = []
    for check, reason in planned:
        if reason is not None:
            rows.append((check.id, skipped(reason)))
            continue
        ctx.take_evidence()
        try:
            result = check.fn(ctx)
        except HarnessError as e:
            result = failed(f"harness error: {e}")
            ctx.note(traceback.format_exc())
        except Exception as e:  # noqa: BLE001 - a crashing check must not stop the others
            result = failed(f"harness error: {type(e).__name__}: {e}")
            ctx.note(traceback.format_exc())
        rows.append((check.id, result))
        if evidence_dir is not None:
            body = f"{check.id}: {check.doc}\n{result.status} | {result.line}\n\n{ctx.take_evidence()}\n"
            (evidence_dir / f"{check.id}.txt").write_text(body)
    return rows


def format_table(rows: list[tuple[str, Result]], width: int = 160) -> str:
    id_w = max([len("ID")] + [len(cid) for cid, _ in rows])
    lines = [f"{'ID':<{id_w}} | STAT | EVIDENCE", "-" * min(width, id_w + 60)]
    for cid, res in rows:
        line = " ".join(res.line.split())
        room = max(20, width - id_w - 10)
        if len(line) > room:
            line = line[:room - 3] + "..."
        lines.append(f"{cid:<{id_w}} | {res.status} | {line}")
    counts = {s: sum(1 for _, r in rows if r.status == s) for s in (PASS, FAIL, SKIP)}
    lines.append(f"\nRESULT: {counts[PASS]} PASS, {counts[FAIL]} FAIL, {counts[SKIP]} SKIP")
    return "\n".join(lines)


def write_summary(evidence_dir: Path, rows: list[tuple[str, Result]], meta: dict) -> None:
    doc = {**meta, "results": [{"id": cid, "status": r.status, "line": r.line} for cid, r in rows]}
    (evidence_dir / "summary.json").write_text(json.dumps(doc, indent=2) + "\n")
    (evidence_dir / "summary.txt").write_text(format_table(rows, width=10_000) + "\n")


def exit_code(rows: list[tuple[str, Result]]) -> int:
    return 1 if any(r.status == FAIL for _, r in rows) else 0


def list_checks(registry: Registry) -> str:
    out = []
    for c in registry.checks.values():
        extra = f" [--{c.flag}]" if c.flag else ""
        out.append(f"{c.id:<22} {'/'.join(sorted(c.profiles)):<14} {c.doc}{extra}")
    return "\n".join(out)
