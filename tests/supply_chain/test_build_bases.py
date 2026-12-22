# SPDX-License-Identifier: Apache-2.0
"""Every registry image a build consumes is a base (SUPPLY-01): the FROM
refs, the --from images of COPY, ADD and RUN mounts, and the frontend."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from boxmunge.compose_approved import apply_approved
from boxmunge.compose_errors import LedgerMismatch
from boxmunge.docker_containers import LocalImage
from boxmunge.release_target import DeployRefused, ReleaseTarget
from boxmunge.staged_release import ComposeTarget
from boxmunge.supply_chain import release_digests as rd
from boxmunge.supply_chain.build_bases import FromLine, dockerfile_bases, syntax_directive
from boxmunge.supply_chain.gate import StepKind, plan_bases
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, overlay_bases


def _refs(text, args=None, contexts=None) -> list[tuple[str | None, bool, str]]:
    return [(b.ref, b.frontend, b.via)
            for b in dockerfile_bases(text, args or {}, contexts or {})]


def test_the_audit_dockerfile_yields_every_image() -> None:
    text = ("# syntax=docker/dockerfile:1.7\n"
            "FROM python:3.12-slim\n"
            "COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv\n"
            "RUN --mount=type=bind,from=composer:2,source=/usr/bin/composer,target=/c true\n")
    assert _refs(text) == [
        ("docker/dockerfile:1.7", True, "# syntax"),
        ("python:3.12-slim", False, "FROM"),
        ("ghcr.io/astral-sh/uv:latest", False, "COPY --from"),
        ("composer:2", False, "RUN --mount from"),
    ]


def test_stages_indexes_scratch_and_contexts_are_not_registry_images() -> None:
    text = ("FROM golang:1.23 AS build\nFROM alpine:3.20\n"
            "COPY --from=build /a /a\nCOPY --from=BUILD /b /b\nCOPY --from=0 /c /c\n"
            "ADD --chown=1:1 --from=tools /d /d\n"
            "RUN --mount=type=cache,target=/x,from=build true\n"
            "RUN --mount=type=secret,id=x true\nCOPY . /src\n")
    lines = dockerfile_bases(text, {}, {"tools": "docker-image://busybox@sha256:" + "a" * 64})
    assert [(b.ref, b.context is not None) for b in lines] == [
        ("golang:1.23", False), ("alpine:3.20", False), ("tools", True)]


def test_one_ref_named_twice_is_one_base() -> None:
    text = "FROM python:3.13\nCOPY --from=python:3.13 /x /x\n"
    assert dockerfile_bases(text, {}, {}) == [FromLine("python:3.13", "python:3.13")]


def test_a_from_flag_with_a_variable_is_reported_not_tracked() -> None:
    """BuildKit expands no variable in a --from or a mount's from."""
    text = ("ARG UV=0.5\nFROM python:3.13\nCOPY --from=ghcr.io/astral-sh/uv:$UV /a /a\n"
            "RUN --mount=type=bind,from=busybox:${T},target=/b true\n")
    assert [(b.ref, b.why) for b in dockerfile_bases(text, {}, {})] == [
        ("python:3.13", ""),
        (None, "COPY --from ghcr.io/astral-sh/uv:$UV uses a variable, which BuildKit does "
               "not expand there"),
        (None, "RUN --mount from busybox:${T} uses a variable, which BuildKit does not "
               "expand there")]


def test_an_unreadable_mount_is_named_by_its_spec_not_the_run_line() -> None:
    from boxmunge.supply_chain.build_bases import dockerfile_bases
    for spec in ("x" * 200_000,):   # a field over the csv limit is the one spec csv refuses
        line = dockerfile_bases(f"FROM alpine:3.20\nRUN --mount={spec} echo TOKEN=hunter2\n", {}, {}).pop()
        assert line.raw == (spec if len(spec) <= 80 else spec[:80] + "...") and "hunter2" not in line.raw and "cannot be read" in line.why


def test_mount_specs_are_csv_and_a_mount_from_has_no_index() -> None:
    text = ('FROM alpine:3.20\nRUN --mount=type=bind,"from=tools:1",target=/t true\n'
            "RUN --mount=type=bind,from=0,target=/z true\n")
    assert _refs(text) == [("alpine:3.20", False, "FROM"),
                           ("tools:1", False, "RUN --mount from"),
                           ("0", False, "RUN --mount from")]


def test_onbuild_triggers_of_the_file_are_read() -> None:
    """BuildKit runs an earlier stage's ONBUILD when a later stage builds on it."""
    text = ("FROM alpine:3.20 AS base\nONBUILD COPY --from=tools:1 /a /a\n"
            "ONBUILD RUN --mount=type=bind,from=helper:2,target=/h true\nFROM base\n")
    assert _refs(text) == [("alpine:3.20", False, "FROM"), ("tools:1", False, "COPY --from"),
                           ("helper:2", False, "RUN --mount from")]


@pytest.mark.parametrize("text, want", [
    ("# syntax=docker/dockerfile:1\nFROM a\n", "docker/dockerfile:1"),
    ("\ufeff#!/usr/bin/env docker\n# check=skip=all\n#  SYNTAX = x/y:2 extra\nFROM a\n",
     "x/y:2"),
    (" # syntax=docker/dockerfile:1\nFROM a\n", None),                  # not column 0
    ("# foo=bar\n# syntax=docker/dockerfile:1\nFROM a\n", None),       # unknown directive
    ("# escape=`\n\n# syntax=docker/dockerfile:1\nFROM a\n", None),     # after a blank line
    ("FROM a\n# syntax=docker/dockerfile:1\n", None),
    ("# a comment\n# syntax=docker/dockerfile:1\nFROM a\n", None),
])
def test_syntax_directive_is_read_only_at_the_top(text, want) -> None:
    assert syntax_directive(text) == want


def test_buildkit_syntax_arg_wins_over_the_directive() -> None:
    text = "# syntax=docker/dockerfile:1\nFROM alpine:3.20\n"
    assert _refs(text, {"BUILDKIT_SYNTAX": "docker/dockerfile:1.9"})[0] == (
        "docker/dockerfile:1.9", True, "BUILDKIT_SYNTAX")
    (line, _) = dockerfile_bases(text, {"BUILDKIT_SYNTAX": None}, {})
    assert (line.ref, line.frontend) == (None, True) and "no value" in line.why


# --- the release and the rebuild: tracked, pinned, or refused ---------------

UV = "ghcr.io/astral-sh/uv:latest"
FRONT = "syntax=docker/dockerfile:1.7"
TEXT = ("# syntax=docker/dockerfile:1.7\nFROM python:3.12-slim\n"
        f"COPY --from={UV} /uv /bin/uv\n")


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


def _resolve(root: Path, text: str, monkeypatch, *, store=(), pull=True, probe=None):
    (root / "web").mkdir(parents=True, exist_ok=True)
    (root / "web" / "Dockerfile").write_text(text)
    monkeypatch.setattr(rd.docker_containers, "local_image",
                        lambda ref: LocalImage(_d(9), ()) if ref in store else None)
    svc = {"build": {"context": str(root / "web"), "dockerfile": "Dockerfile"},
           "image": "boxmunge.invalid/myapp/web"}
    target = ReleaseTarget("myapp", ComposeTarget(cwd=root, project_name="myapp",
                                                  files=["compose.yml"]))
    return rd.resolve_release_digests(target, {"web": svc}, pull=pull,
                                      ledger=Ledger("myapp", {}, {}), rerun="redeploy",
                                      probe=probe or (lambda ref: _d(5)))


def test_a_release_tracks_and_pins_every_image_the_build_uses(tmp_path, monkeypatch) -> None:
    got = _resolve(tmp_path, TEXT, monkeypatch)
    assert got.bases == {"web": {FRONT: ("docker.io/docker/dockerfile", _d(5)),
                                 "python:3.12-slim": ("docker.io/library/python", _d(5)),
                                 UV: ("ghcr.io/astral-sh/uv", _d(5))}}
    assert got.unresolved_bases == ()
    overlay: dict = {}
    apply_approved(overlay, {"web": {"build": {"context": "web"}}}, {},
                   got.overlay()["bases"])
    build = overlay["web"]["build"]
    assert build["args"] == {"BUILDKIT_SYNTAX": f"docker.io/docker/dockerfile@{_d(5)}"}
    assert build["additional_contexts"] == {
        "python:3.12-slim": f"docker-image://docker.io/library/python@{_d(5)}",
        "ghcr.io/astral-sh/uv": f"docker-image://ghcr.io/astral-sh/uv@{_d(5)}"}


def test_a_rebuild_refuses_an_untracked_copy_from_image_the_store_lacks(
        tmp_path, monkeypatch) -> None:
    with rd.rebuilding_on({"python:3.12-slim": _d(5), FRONT: _d(5)}):
        with pytest.raises(DeployRefused) as e:
            _resolve(tmp_path, TEXT, monkeypatch, pull=False)
    assert f"FROM {UV} is not tracked" in str(e.value) and "Nothing was built" in str(e.value)


def test_a_rebuild_refuses_an_untracked_frontend_even_from_the_store(
        tmp_path, monkeypatch) -> None:
    with rd.rebuilding_on({"python:3.12-slim": _d(5), UV: _d(5)}):
        with pytest.raises(DeployRefused, match="# syntax=docker/dockerfile:1.7 is not tracked"):
            _resolve(tmp_path, TEXT, monkeypatch, pull=False,
                     store={"docker/dockerfile:1.7"})


def test_a_rebuild_builds_with_each_tracked_image_at_its_digest(tmp_path, monkeypatch) -> None:
    with rd.rebuilding_on({"python:3.12-slim": _d(6), UV: _d(7), FRONT: _d(8)}):
        got = _resolve(tmp_path, TEXT, monkeypatch, pull=False, probe=lambda r: 1 / 0)
    assert {k: d for k, (_, d) in got.bases["web"].items()} == {
        "python:3.12-slim": _d(6), UV: _d(7), FRONT: _d(8)}


def test_a_written_frontend_digest_is_the_releases_own(tmp_path, monkeypatch) -> None:
    text = f"# syntax=docker/dockerfile:1.7@{_d(4)}\nFROM python:3.12-slim\n"
    got = _resolve(tmp_path, text, monkeypatch)
    key = f"syntax=docker/dockerfile:1.7@{_d(4)}"
    assert got.bases["web"][key] == ("docker.io/docker/dockerfile", _d(4))
    assert ("web", key) in got.written


def test_a_tracked_frontend_is_probed_by_its_image_and_rendered_from_the_ledger() -> None:
    t0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
    entry = Entry(FRONT, "docker.io/docker/dockerfile", Approval(_d(5), "deploy", t0), None,
                  (), None, None)
    ledger = Ledger("myapp", {}, {"web": {FRONT: entry}})
    probed: list[str] = []
    _, steps = plan_bases(ledger, now=t0, hours=24, held=lambda s: None,
                          verified=lambda e, d: None,
                          probe=lambda ref: probed.append(ref) or _d(5))
    assert probed == ["docker/dockerfile:1.7"] and steps[0].kind is StepKind.UNCHANGED
    overlay: dict = {}
    apply_approved(overlay, {"web": {"build": "web"}}, {}, overlay_bases(ledger))
    assert overlay["web"]["build"] == {
        "args": {"BUILDKIT_SYNTAX": f"docker.io/docker/dockerfile@{_d(5)}"}}


def test_compose_ymls_own_buildkit_syntax_must_be_the_approved_frontend() -> None:
    bases = {"web": {FRONT: f"docker.io/docker/dockerfile@{_d(5)}"}}
    same = {"web": {"build": {"context": "web",
                              "args": ["BUILDKIT_SYNTAX=docker/dockerfile:1.7"]}}}
    apply_approved({}, same, {}, bases)
    other = {"web": {"build": {"context": "web",
                               "args": {"BUILDKIT_SYNTAX": "evil/frontend:1"}}}}
    with pytest.raises(LedgerMismatch, match="BUILDKIT_SYNTAX"):
        apply_approved({}, other, {}, bases)
