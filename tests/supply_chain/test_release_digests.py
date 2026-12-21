# SPDX-License-Identifier: Apache-2.0
"""A release resolves the digests it runs and its switch approves them
(supply_chain.release_digests, supply_chain.build_bases). The deploy
paths are tests/test_deploy_approves_digests.py; the real build on a
resolved base is tests/integration/test_named_context_base.py."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge.docker_containers import LocalImage
from boxmunge.docker_run import DockerError
from boxmunge.release_target import DeployRefused, ReleaseTarget
from boxmunge.staged_release import ComposeTarget
from boxmunge.supply_chain import release_digests as rd
from boxmunge.supply_chain.build_bases import FromLine, dockerfile_bases
from boxmunge.supply_chain.ledger import (
    Approval, Entry, Ledger, Seen, read_ledger, update_ledger,
)
from boxmunge.supply_chain.registry_probe import ProbeError

P = "myapp"
PG = "docker.io/library/postgres"
PY = "docker.io/library/python"
T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
EMPTY = Ledger(P, {}, {})


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


def _target(root: Path) -> ReleaseTarget:
    root.mkdir(parents=True, exist_ok=True)
    return ReleaseTarget(P, ComposeTarget(cwd=root, project_name=P,
                                          files=["compose.yml", "compose.boxmunge.yml"]))


def _store(monkeypatch, images: dict[str, LocalImage]) -> list[str]:
    asked: list[str] = []

    def local(ref: str) -> LocalImage | None:
        asked.append(ref)
        return images.get(ref)
    monkeypatch.setattr(rd.docker_containers, "local_image", local)
    return asked


def _no_probe(ref: str) -> str:
    raise AssertionError(f"probed {ref}")


def _resolve(root: Path, services: dict, *, pull: bool = True, ledger: Ledger = EMPTY,
             probe=_no_probe, local_builds=frozenset()) -> rd.ReleaseDigests:
    return rd.resolve_release_digests(_target(root), services, pull=pull, ledger=ledger,
                                      rerun=f"prod-deploy {P} --redeploy",
                                      local_builds=local_builds, probe=probe)


def _build(root: Path, dockerfile: str, **build) -> dict:
    (root / "web").mkdir(parents=True, exist_ok=True)
    (root / "web" / "Dockerfile").write_text(dockerfile)
    return {"build": {"context": str(root / "web"), "dockerfile": "Dockerfile", **build},
            "image": f"boxmunge.invalid/{P}/web"}


def test_registry_service_digest_from_local_repo_digests(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"postgres:16-alpine": LocalImage(
        _d(9), (f"{PG}@{_d(1)}", f"ghcr.io/other/pg@{_d(2)}"))})
    got = _resolve(tmp_path, {"db": {"image": "postgres:16-alpine"}})
    assert got.images == {"db": (PG, _d(1))}
    assert got.refs == {"db": "postgres:16-alpine"} and got.image_ids == {"db": _d(9)}
    assert got.written == frozenset()
    assert got.overlay() == {"digests": {"db": f"{PG}@{_d(1)}"}, "bases": {}}


def test_several_digests_for_one_repository_take_the_approved(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"postgres:16": LocalImage(_d(9), (f"{PG}@{_d(1)}", f"{PG}@{_d(2)}"))})
    entry = Entry("postgres:16", PG, Approval(_d(2), "deploy", T0), _d(9), (), None, None)
    got = _resolve(tmp_path, {"db": {"image": "postgres:16"}},
                   ledger=Ledger(P, {"db": entry}, {}))
    assert got.images["db"] == (PG, _d(2))
    with pytest.raises(DeployRefused) as e:
        _resolve(tmp_path, {"db": {"image": "postgres:16"}})
    assert "docker pull postgres:16" in str(e.value)


def test_user_written_digest_recorded_as_compose(tmp_path, monkeypatch, paths) -> None:
    ref = f"postgres:16@{_d(3)}"
    _store(monkeypatch, {ref: LocalImage(_d(9), (f"{PG}@{_d(3)}",))})
    got = _resolve(tmp_path, {"db": {"image": ref}})
    assert got.images == {"db": (PG, _d(3))} and got.written == {("db", None)}
    rd.record_release(paths, P, got, "deploy", T0)
    approved = read_ledger(paths, P).services["db"].approved
    assert approved == Approval(_d(3), "compose", T0)


def test_image_without_repo_digest_refuses_deploy_naming_pull(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"postgres:16": LocalImage(_d(9), ()),
                         "redis:7": LocalImage(_d(8), (f"docker.io/library/redis@{_d(4)}",))})
    with pytest.raises(DeployRefused) as e:
        _resolve(tmp_path, {"db": {"image": "postgres:16"}, "cache": {"image": "redis:7"}})
    (problem,) = e.value.problems
    assert "service db" in problem and f"no registry digest for {PG}" in problem
    assert "`docker pull postgres:16`" in problem
    assert f"`prod-deploy {P} --redeploy`" in problem


def test_an_image_missing_after_the_pull_is_a_docker_error(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {})
    with pytest.raises(DockerError, match="not in the local image store after the pull"):
        _resolve(tmp_path, {"db": {"image": "postgres:16"}})


def test_platform_images_and_unnamed_services_are_skipped(tmp_path, monkeypatch) -> None:
    asked = _store(monkeypatch, {})
    got = _resolve(tmp_path, {"side": {"image": f"boxmunge.invalid/{P}/web"}, "x": {}})
    assert got.images == {} and asked == []


def test_build_bases_probed_when_pulling(tmp_path, monkeypatch) -> None:
    asked = _store(monkeypatch, {})
    probed: list[str] = []

    def probe(ref: str) -> str:
        probed.append(ref)
        return _d(5)
    svc = _build(tmp_path, "FROM python:3.13-alpine AS deps\nFROM deps\n"
                           "COPY --from=deps / /\nFROM python:3.13-alpine\n")
    got = _resolve(tmp_path, {"web": svc}, probe=probe)
    assert got.bases == {"web": {"python:3.13-alpine": (PY, _d(5))}}
    assert probed == ["python:3.13-alpine"] and asked == []
    assert got.overlay()["bases"] == {"web": {"python:3.13-alpine": f"{PY}@{_d(5)}"}}
    assert got.unresolved_bases == () and got.unpinned_builds == frozenset()


def test_a_probe_failure_names_no_pull(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {})

    def probe(ref: str) -> str:
        raise ProbeError(f"registry probe of {ref} failed (exit 1): timeout")
    with pytest.raises(DockerError) as e:
        _resolve(tmp_path, {"web": _build(tmp_path, "FROM python:3.13\n")}, probe=probe)
    assert "python:3.13" in str(e.value) and "--no-pull" in str(e.value)
    assert "timeout" in str(e.value)


@pytest.mark.parametrize("how", ["no-pull", "pull-false"])
def test_build_bases_from_local_with_no_pull(tmp_path, monkeypatch, how) -> None:
    """A base the local store has is built from it, as --no-pull and
    build.pull: false promise: a named context would fetch it from its
    registry (and the containerd store gives even a local-only base a
    digest no registry serves), so it is not tracked, whatever it records."""
    _store(monkeypatch, {"python:3.13": LocalImage(_d(9), (f"{PY}@{_d(6)}",))})
    svc = _build(tmp_path, "FROM python:3.13\n")
    got = (_resolve(tmp_path, {"web": svc}, pull=False) if how == "no-pull"
           else _resolve(tmp_path, {"web": svc}, local_builds=frozenset({"web"})))
    assert got.bases == {"web": {}} and got.unpinned_builds == {"web"}
    (line,) = got.unresolved_bases
    assert line.startswith("service web: FROM python:3.13 is not tracked")
    assert "local image store" in line


def test_a_no_pull_base_the_store_lacks_is_probed(tmp_path, monkeypatch) -> None:
    """--no-pull's build asks the registry for a base the store lacks."""
    _store(monkeypatch, {})
    got = _resolve(tmp_path, {"web": _build(tmp_path, "FROM python:3.13\n")}, pull=False,
                   probe=lambda ref: _d(7))
    assert got.bases == {"web": {"python:3.13": (PY, _d(7))}}


def test_a_no_pull_probe_failure_names_docker_pull(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {})

    def probe(ref: str) -> str:
        raise ProbeError("down")
    with pytest.raises(DockerError, match="docker pull python:3.13"):
        _resolve(tmp_path, {"web": _build(tmp_path, "FROM python:3.13\n")}, pull=False,
                 probe=probe)


def test_arg_from_reported_unresolved(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {})
    svc = _build(tmp_path, "ARG BASE\nARG PY=3.13\nFROM ${BASE}\nFROM python:${PY}\n")
    got = _resolve(tmp_path, {"web": svc}, probe=lambda ref: _d(5))
    assert got.bases == {"web": {"python:3.13": (PY, _d(5))}}
    (line,) = got.unresolved_bases
    assert "FROM ${BASE}" in line and "BASE has no value" in line
    assert got.unpinned_builds == {"web"}
    # The build's args expand it; a digest the Dockerfile writes is `compose`.
    svc = _build(tmp_path, f"ARG BASE\nFROM ${{BASE}}\nFROM python:3.13@{_d(4)}\n",
                 args={"BASE": "python:3.12"})
    got = _resolve(tmp_path, {"web": svc}, probe=lambda ref: _d(5))
    assert got.bases == {"web": {"python:3.12": (PY, _d(5)),
                                 f"python:3.13@{_d(4)}": (PY, _d(4))}}
    assert got.written == {("web", f"python:3.13@{_d(4)}")} and got.unresolved_bases == ()


def test_a_remote_context_is_reported_unresolved(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {})
    got = _resolve(tmp_path, {"web": {"build": {"context": "https://github.com/x/y.git"}}})
    assert got.bases == {"web": {}}
    assert "remote build context" in got.unresolved_bases[0]


@pytest.mark.parametrize("text, args, want", [
    ("FROM --platform=$BUILDPLATFORM golang:1.23 AS build\nFROM build\n", {},
     [FromLine("golang:1.23", "golang:1.23")]),
    ("FROM scratch\nFROM boxmunge.invalid/myapp/base\n", {}, []),
    # A FROM names only an earlier stage: a name declared later is an image.
    ("FROM app\nFROM alpine:3.20 AS app\nFROM app\n", {},
     [FromLine("app", "app"), FromLine("alpine:3.20", "alpine:3.20")]),
    ("ARG V=3.20\nFROM alpine:${V:-x} AS a\nFROM alpine:$V\n", {"V": "3.21"},
     [FromLine("alpine:${V:-x}", "alpine:3.21"), FromLine("alpine:$V", "alpine:3.21")]),
    ("ARG V\nFROM alpine:${V:-3.19}\n", {}, [FromLine("alpine:${V:-3.19}", "alpine:3.19")]),
    ("# c\nFROM \\\n  alpine:3.20\n", {}, [FromLine("alpine:3.20", "alpine:3.20")]),
    # An ARG declared after the first FROM does not reach a FROM.
    ("FROM alpine:3.20\nARG V=1\nFROM alpine:$V\n", {"V": "2"},
     [FromLine("alpine:3.20", "alpine:3.20"),
      FromLine("alpine:$V", None, "the build ARG V has no value here")]),
])
def test_dockerfile_bases(text, args, want) -> None:
    assert dockerfile_bases(text, args, {}) == want


def _entry(ref: str, repo: str, digest: str, how: str = "deploy") -> Entry:
    return Entry(ref, repo, Approval(digest, how, T0), _d(9), (), None, None)


def test_record_release_approves_and_keeps_only_the_release(paths) -> None:
    later = T0 + timedelta(days=2)
    update_ledger(paths, P, lambda _l: Ledger(P, {
        "db": _entry("postgres:16", PG, _d(1), "cooldown"),
        "gone": _entry("redis:7", "docker.io/library/redis", _d(2))}, {}))
    rd.record_release(paths, P, rd.ReleaseDigests(
        {"db": (PG, _d(1))}, {"web": {"python:3.13": (PY, _d(5))}, "tool": {}},
        {"db": "postgres:16"}, {"db": _d(9)}), "deploy", later)
    ledger = read_ledger(paths, P)
    assert set(ledger.services) == {"db"}
    # The same digest keeps its approval time: the cooldown dates from it.
    assert ledger.services["db"].approved == Approval(_d(1), "deploy", T0)
    assert ledger.bases == {"web": {"python:3.13": Entry(
        "python:3.13", PY, Approval(_d(5), "deploy", later), None, (), None, None)},
        "tool": {}}


def test_record_release_starts_afresh_when_the_ref_changes(paths) -> None:
    later = T0 + timedelta(days=2)
    update_ledger(paths, P, lambda _l: Ledger(P, {"db": Entry(
        "postgres:16", PG, Approval(_d(1), "deploy", T0), _d(9),
        (Seen(_d(3), T0, T0),), _d(3), None)}, {}))
    rd.record_release(paths, P, rd.ReleaseDigests(
        {"db": (PG, _d(4))}, {}, {"db": "postgres:17"}, {"db": _d(8)}), "promote", later)
    assert read_ledger(paths, P).services["db"] == Entry(
        "postgres:17", PG, Approval(_d(4), "promote", later), _d(8), (), None, None)


def test_a_from_naming_its_own_service_context_is_not_probed(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {})
    svc = _build(tmp_path, "FROM base\nRUN true\n",
                 additional_contexts={"base": "service:base"})
    got = _resolve(tmp_path, {"web": svc})
    assert got.bases == {"web": {}} and got.unpinned_builds == {"web"}
    (line,) = got.unresolved_bases
    assert "FROM base is not tracked" in line and "service:base" in line


def test_a_from_naming_its_own_digest_context_is_compose(tmp_path, monkeypatch, paths) -> None:
    _store(monkeypatch, {})
    context = f"docker-image://python@{_d(4)}"
    svc = _build(tmp_path, "FROM python\n", additional_contexts=[f"python={context}"])
    got = _resolve(tmp_path, {"web": svc})
    assert got.bases == {"web": {"python": (PY, _d(4))}} and got.untracked == {"web": ()}
    # Its own context builds it: the overlay adds none.
    assert got.overlay()["bases"] == {}
    rd.record_release(paths, P, got, "deploy", T0)
    assert read_ledger(paths, P).bases["web"]["python"].approved.how == "compose"
    # The ledger's render (a restart) names the same digest compose.yml does:
    # not refused as a context compose.yml claims.
    from boxmunge.compose_approved import apply_approved
    services: dict = {}
    apply_approved(services, {"web": {"build": {"context": ".", "additional_contexts": {
        "python": context}}}}, {}, {"web": {"python": f"{PY}@{_d(4)}"}})
    assert services["web"]["build"]["additional_contexts"] == {
        "python": f"docker-image://{PY}@{_d(4)}"}


def test_heredoc_bodies_are_not_instructions() -> None:
    text = ("FROM python:3.13\nRUN <<EOF\nfrom pathlib import Path\nFROM nothing\nEOF\n"
            "COPY <<-'END' /x\n\tfrom os import path\n\tEND\nFROM alpine:3.20\n")
    assert dockerfile_bases(text, {}, {}) == [FromLine("python:3.13", "python:3.13"),
                                              FromLine("alpine:3.20", "alpine:3.20")]


def test_a_no_pull_digest_base_the_store_has_is_compose_without_a_context(
        tmp_path, monkeypatch) -> None:
    ref = f"python:3.13@{_d(4)}"
    _store(monkeypatch, {ref: LocalImage(_d(9), (f"{PY}@{_d(4)}",))})
    got = _resolve(tmp_path, {"web": _build(tmp_path, f"FROM {ref}\n")}, pull=False)
    assert got.bases == {"web": {ref: (PY, _d(4))}} and got.written == {("web", ref)}
    assert got.overlay()["bases"] == {} and got.untracked == {"web": ()}


def test_untracked_bases_are_recorded_and_a_local_base_keeps_its_entry(paths) -> None:
    from boxmunge.supply_chain.ledger import Untracked
    seen = (Seen(_d(5), T0, T0), Seen(_d(6), T0 + timedelta(hours=1), T0 + timedelta(hours=1)))
    kept = Entry("python:3.13", PY, Approval(_d(5), "deploy", T0), None, seen, None, None)
    update_ledger(paths, P, lambda _l: Ledger(P, {}, {"web": {"python:3.13": kept}}))
    local = Untracked("python:3.13", "the build takes it from this box's local image store")
    arg = Untracked("${BASE}", "the build ARG BASE has no value here")
    rd.record_release(paths, P, rd.ReleaseDigests(
        {}, {"web": {}}, untracked={"web": (local, arg)},
        local=frozenset({("web", "python:3.13")})), "deploy", T0 + timedelta(days=1))
    ledger = read_ledger(paths, P)
    assert ledger.bases == {"web": {"python:3.13": kept}}
    assert ledger.untracked == {"web": (local, arg)}


NG = "docker.io/library/nginx"
NIGHTLY = Ledger(P, {"web": Entry("nginx", NG, Approval(_d(2), "cooldown", T0), _d(8), (),
                                  None, None)}, {})


def _note(got: rd.ReleaseDigests, service: str) -> rd.Note:
    (note,) = [n for n in got.notes if n.service == service]
    return note


def test_an_unchanged_ref_keeps_the_approved_digest_the_nightly_pulled(
        tmp_path, monkeypatch) -> None:
    """The nightly pulled _d(2) by digest and approved it; the tag still
    names the deploy-time _d(1). The release runs _d(2), probing nothing."""
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"{NG}@{_d(1)}",)),
                         f"{NG}@{_d(2)}": LocalImage(_d(8), (f"{NG}@{_d(2)}",))})
    got = _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)
    assert got.images == {"web": (NG, _d(2))} and got.image_ids == {"web": _d(8)}
    assert got.kept_refs == {"web": f"{NG}@{_d(2)}"}
    note = _note(got, "web")
    assert f"keeps the approved {_d(2)[:19]}" in note.text and not note.warning
    assert _d(9)[:19] in note.text


def test_the_tags_own_image_is_the_approved_one(tmp_path, monkeypatch) -> None:
    asked = _store(monkeypatch, {"nginx": LocalImage(_d(8), (f"{NG}@{_d(1)}",
                                                             f"{NG}@{_d(2)}"))})
    got = _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)
    assert got.images == {"web": (NG, _d(2))} and asked == ["nginx"]
    assert "keeps the approved" in _note(got, "web").text


def test_a_changed_ref_resolves_from_the_tag(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"nginx:1.27": LocalImage(_d(9), (f"{NG}@{_d(1)}",)),
                         f"{NG}@{_d(2)}": LocalImage(_d(8), (f"{NG}@{_d(2)}",))})
    got = _resolve(tmp_path, {"web": {"image": "nginx:1.27"}}, ledger=NIGHTLY)
    assert got.images == {"web": (NG, _d(1))} and got.kept_refs == {}
    note = _note(got, "web")
    assert "resolved from the tag nginx:1.27" in note.text and "changed from nginx" in note.text
    assert not note.warning


def test_a_missing_approved_image_falls_back_to_the_tag_and_says_so(
        tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"{NG}@{_d(1)}",))})
    got = _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)
    assert got.images == {"web": (NG, _d(1))} and got.kept_refs == {}
    note = _note(got, "web")
    assert note.warning and "resolved from the tag nginx" in note.text
    assert f"the approved {_d(2)[:19]} is not in the local image store" in note.text


def test_a_first_release_resolves_from_the_tag(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"{NG}@{_d(1)}",))})
    got = _resolve(tmp_path, {"web": {"image": "nginx"}})
    note = _note(got, "web")
    assert "resolved from the tag nginx" in note.text and not note.warning


def test_an_approved_lookup_naming_another_image_is_a_docker_error(
        tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"{NG}@{_d(1)}",)),
                         f"{NG}@{_d(2)}": LocalImage(_d(8), (f"{NG}@{_d(3)}",))})
    with pytest.raises(DockerError, match="does not record"):
        _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)


# --- the containerd image store (supply_chain.identity) ----------------------
# Shaped as that store reports a built or loaded image: RepoDigests holds a
# local index digest under the registry's name. Not run on a real containerd
# daemon here; the release smoke test does that.

@pytest.fixture
def containerd(monkeypatch) -> None:
    monkeypatch.setattr("boxmunge.supply_chain.identity.store_kind", lambda: "containerd")


def test_containerd_repo_digest_confirmed_by_the_registry(tmp_path, monkeypatch,
                                                          containerd) -> None:
    _store(monkeypatch, {"postgres:16": LocalImage(_d(9), (f"{PG}@{_d(1)}",))})
    probed: list[str] = []

    def probe(ref: str) -> str:
        probed.append(ref)
        return _d(1)
    got = _resolve(tmp_path, {"db": {"image": "postgres:16"}}, probe=probe)
    assert got.images == {"db": (PG, _d(1))} and probed == [f"{PG}@{_d(1)}"]


def test_containerd_local_index_digest_is_the_no_registry_digest_refusal(
        tmp_path, monkeypatch, containerd) -> None:
    _store(monkeypatch, {"postgres:16": LocalImage(_d(9), (f"{PG}@{_d(7)}",))})
    with pytest.raises(DeployRefused) as e:
        _resolve(tmp_path, {"db": {"image": "postgres:16"}}, probe=lambda ref: _d(1))
    (problem,) = e.value.problems
    assert f"no registry digest for {PG}" in problem
    assert "`docker pull postgres:16`" in problem and f"{PG}@{_d(7)}" in problem


def test_containerd_probe_failure_says_the_registry_could_not_be_asked(
        tmp_path, monkeypatch, containerd) -> None:
    _store(monkeypatch, {"postgres:16": LocalImage(_d(9), (f"{PG}@{_d(1)}",))})

    def probe(ref: str) -> str:
        raise ProbeError(f"registry probe of {ref} failed (exit 1): toomanyrequests")
    with pytest.raises(DeployRefused) as e:
        _resolve(tmp_path, {"db": {"image": "postgres:16"}}, probe=probe)
    (problem,) = e.value.problems
    assert f"could not confirm {PG}@{_d(1)} with the registry" in problem
    assert "toomanyrequests" in problem and "Check the network" in problem
    assert "loaded or built" not in problem and f"`prod-deploy {P} --redeploy`" in problem


def test_containerd_digest_confirmed_before_needs_no_probe(tmp_path, monkeypatch,
                                                           containerd) -> None:
    """An offline or --no-pull redeploy keeps an approved registry digest,
    including when a store migration changed the local image ID."""
    _store(monkeypatch, {"postgres:16": LocalImage(_d(9), (f"{PG}@{_d(1)}",))})
    entry = Entry("postgres:16", PG, Approval(_d(1), "deploy", T0), _d(9), (), None, None)
    got = _resolve(tmp_path, {"db": {"image": "postgres:16"}},
                   ledger=Ledger(P, {"db": entry}, {}))  # _no_probe raises if asked
    assert got.images == {"db": (PG, _d(1))}
    other = Entry("postgres:16", PG, Approval(_d(1), "deploy", T0), _d(8), (), None, None)
    migrated = _resolve(tmp_path, {"db": {"image": "postgres:16"}},
                        ledger=Ledger(P, {"db": other}, {}))
    assert migrated.images == got.images and migrated.image_ids == {"db": _d(9)}


def test_containerd_compose_written_digest_needs_no_probe(tmp_path, monkeypatch,
                                                          containerd) -> None:
    ref = f"postgres:16@{_d(3)}"
    _store(monkeypatch, {ref: LocalImage(_d(9), (f"{PG}@{_d(3)}",))})
    assert _resolve(tmp_path, {"db": {"image": ref}}).images == {"db": (PG, _d(3))}


def test_containerd_a_kept_approved_digest_needs_no_probe(tmp_path, monkeypatch,
                                                          containerd) -> None:
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"{NG}@{_d(1)}",)),
                         f"{NG}@{_d(2)}": LocalImage(_d(8), (f"{NG}@{_d(2)}",))})
    got = _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)
    assert got.images == {"web": (NG, _d(2))} and got.kept_refs


def test_containerd_the_tag_path_still_probes(tmp_path, monkeypatch, containerd) -> None:
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"{NG}@{_d(1)}",))})
    probed: list[str] = []
    got = _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY,
                   probe=lambda ref: probed.append(ref) or _d(1))
    assert got.images == {"web": (NG, _d(1))} and probed == [f"{NG}@{_d(1)}"]


# --- RepoDigests as Docker writes them -------------------------------------
# Docker writes a Docker Hub image's RepoDigests in its familiar form
# (`nginx@sha256:...`), and on the classic store the image ID is the config
# digest, never a repo digest.

def test_familiar_repo_digests_keep_the_tags_own_approved_image(tmp_path, monkeypatch) -> None:
    asked = _store(monkeypatch, {"nginx": LocalImage(_d(8), (f"nginx@{_d(2)}",))})
    got = _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)
    assert got.images == {"web": (NG, _d(2))} and asked == ["nginx"]
    assert got.kept_refs == {"web": f"{NG}@{_d(2)}"}


def test_familiar_repo_digests_keep_an_image_found_by_digest(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"nginx@{_d(1)}",)),
                         f"{NG}@{_d(2)}": LocalImage(_d(8), (f"nginx@{_d(2)}",))})
    got = _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)
    assert got.images == {"web": (NG, _d(2))} and got.image_ids == {"web": _d(8)}


def test_a_malformed_repo_digest_in_the_keep_path_refuses(tmp_path, monkeypatch) -> None:
    _store(monkeypatch, {"nginx": LocalImage(_d(9), ("nginx@sha256:short",))})
    with pytest.raises(DeployRefused, match="docker pull nginx"):
        _resolve(tmp_path, {"web": {"image": "nginx"}}, ledger=NIGHTLY)


def test_an_approved_digest_is_a_repo_digest_never_an_image_id(tmp_path, monkeypatch,
                                                               paths) -> None:
    """Deploy, then redeploy with the ledger: each time the approved digest
    is the one RepoDigests records (or compose.yml writes), not the ID."""
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"nginx@{_d(1)}",)),
                         f"postgres:16@{_d(3)}": LocalImage(_d(7), (f"postgres@{_d(3)}",))})
    services = {"web": {"image": "nginx"}, "db": {"image": f"postgres:16@{_d(3)}"}}
    for _ in range(2):
        got = _resolve(tmp_path, services, ledger=read_ledger(paths, P))
        rd.record_release(paths, P, got, "deploy", T0)
        ledger = read_ledger(paths, P)
        assert {s: e.approved.digest for s, e in ledger.services.items()} == {
            "web": _d(1), "db": _d(3)}
        assert {s: e.image_id for s, e in ledger.services.items()} == {
            "web": _d(9), "db": _d(7)}


def test_a_stage_that_keeps_an_approved_digest_records_it_exactly(tmp_path,
                                                                  monkeypatch) -> None:
    """The slot's read-back check compares what staging runs: the kept
    digest is in it, and the resolution's notes (output only) are not."""
    from boxmunge.staged_release import SlotDigests, load_slot_digests, write_slot_digests
    _store(monkeypatch, {"nginx": LocalImage(_d(9), (f"nginx@{_d(1)}",)),
                         f"{NG}@{_d(2)}": LocalImage(_d(8), (f"nginx@{_d(2)}",))})
    got = _resolve(tmp_path / "rel", {"web": {"image": "nginx"}}, ledger=NIGHTLY)
    assert got.kept_refs and got.notes
    slot = tmp_path / "slot"
    slot.mkdir()
    write_slot_digests(slot, SlotDigests(got, True))
    back = load_slot_digests(slot).digests
    assert back == got and back.images == {"web": (NG, _d(2))}
    assert back.image_ids == {"web": _d(8)} and back.notes == ()
    # Anything that runs still counts: another digest is another record.
    assert rd.ReleaseDigests({"web": (NG, _d(1))}, {}, got.refs, got.image_ids) != got
