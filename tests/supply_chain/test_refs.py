# SPDX-License-Identifier: Apache-2.0
"""Image references: Docker's parsing rules, canonical repositories."""
from __future__ import annotations

import pytest

from boxmunge.supply_chain.refs import (
    ImageName,
    context_name,
    parse_image_ref,
    repo_digest_for,
    same_repository,
)

D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64


def test_docker_hub_short_names_canonicalise() -> None:
    caddy = parse_image_ref("caddy:2-alpine")
    assert caddy == ImageName(registry="docker.io", repository="docker.io/library/caddy",
                              tag="2-alpine", digest=None)
    me = parse_image_ref("me/app")
    assert (me.registry, me.repository, me.tag) == ("docker.io", "docker.io/me/app", None)
    assert parse_image_ref("index.docker.io/library/caddy").repository == \
        "docker.io/library/caddy"
    assert parse_image_ref("ghcr.io/org/app:1").repository == "ghcr.io/org/app"


def test_registry_with_port_is_not_a_tag() -> None:
    name = parse_image_ref("localhost:5000/app")
    assert (name.registry, name.repository, name.tag) == (
        "localhost:5000", "localhost:5000/app", None)
    assert parse_image_ref("localhost/app").registry == "localhost"
    assert parse_image_ref("localhost:5000/app:2").tag == "2"


def test_tag_and_digest_both_kept() -> None:
    name = parse_image_ref(f"foo:1@{D1}")
    assert (name.repository, name.tag, name.digest) == ("docker.io/library/foo", "1", D1)
    assert name.by_digest(D2) == f"docker.io/library/foo@{D2}"


def test_floating_tags() -> None:
    assert parse_image_ref("nginx:latest").floating
    assert parse_image_ref("nginx:edge").floating
    assert parse_image_ref("nginx").floating
    assert not parse_image_ref("nginx:1.2").floating
    assert not parse_image_ref(f"nginx@{D1}").floating
    assert not parse_image_ref(f"nginx:latest@{D1}").floating


def test_platform_refs_refused() -> None:
    with pytest.raises(ValueError, match="boxmunge.invalid"):
        parse_image_ref("boxmunge.invalid/p/s:autofix-20261129")


@pytest.mark.parametrize("ref", [
    "", "   ", "Nginx:1", "docker.io/Me/app", "nginx:", "nginx@", "nginx@sha256:abc",
    "nginx@md5:" + "a" * 32, "-nginx", "nginx:1:2", "nginx//x", "/nginx", "nginx:-x",
    "nginx:\u00e9", "nginx:1\u0663",
])
def test_malformed_refs_refused(ref: str) -> None:
    with pytest.raises(ValueError):
        parse_image_ref(ref)


def test_by_digest_refuses_a_malformed_digest() -> None:
    with pytest.raises(ValueError):
        parse_image_ref("nginx").by_digest("sha256:x")


def test_same_repository_compares_canonical_forms() -> None:
    assert same_repository("postgres", "docker.io/library/postgres")
    assert same_repository("postgres:16", f"postgres@{D1}")
    assert not same_repository("postgres", "ghcr.io/library/postgres")
    assert not same_repository("me/postgres", "postgres")


def test_repo_digest_for_matches_short_and_long_forms() -> None:
    digests = [f"ghcr.io/org/app@{D2}", f"postgres@{D1}"]
    assert repo_digest_for("docker.io/library/postgres", digests) == D1
    assert repo_digest_for("postgres", [f"docker.io/library/postgres@{D1}"]) == D1
    assert repo_digest_for("ghcr.io/org/app", digests) == D2
    assert repo_digest_for("docker.io/library/redis", digests) is None
    assert repo_digest_for("postgres", []) is None


D3 = "sha256:" + "d" * 64
TWO = [f"postgres@{D1}", f"docker.io/library/postgres@{D2}"]


def test_repo_digest_for_refuses_two_digests_for_one_repository() -> None:
    with pytest.raises(ValueError, match="docker.io/library/postgres") as e:
        repo_digest_for("postgres", TWO)
    assert D1 in str(e.value) and D2 in str(e.value)


def test_repo_digest_for_prefers_the_approved_digest() -> None:
    assert repo_digest_for("postgres", TWO, approved=D2) == D2
    assert repo_digest_for("postgres", TWO, approved=D2, preferred=frozenset({D1})) == D2


def test_repo_digest_for_takes_the_one_preferred_candidate() -> None:
    assert repo_digest_for("postgres", TWO, approved=D3, preferred=frozenset({D1, D3})) == D1


def test_repo_digest_for_never_picks_among_several_preferred() -> None:
    with pytest.raises(ValueError):
        repo_digest_for("postgres", TWO, preferred=frozenset({D1, D2}))
    with pytest.raises(ValueError):
        repo_digest_for("postgres", TWO, approved=D3, preferred=frozenset({D3}))


def test_repo_digest_for_one_candidate_ignores_approved_and_preferred() -> None:
    assert repo_digest_for("postgres", [f"postgres@{D1}"], approved=D2,
                           preferred=frozenset({D3})) == D1


def test_repo_digest_for_skips_platform_entries() -> None:
    digests = [f"boxmunge.invalid/p/web@{D2}", f"postgres@{D1}"]
    assert repo_digest_for("postgres", digests) == D1


def test_repo_digest_for_still_refuses_a_malformed_entry() -> None:
    with pytest.raises(ValueError):
        repo_digest_for("postgres", ["Postgres@" + D1, f"postgres@{D1}"])


def test_repo_digest_for_takes_a_repository_not_a_reference() -> None:
    with pytest.raises(ValueError):
        repo_digest_for("postgres:16", [f"postgres@{D1}"])


@pytest.mark.parametrize(("ref", "name"), [
    ("python:3.13-alpine", "python:3.13-alpine"),
    ("docker.io/library/python:3.13-alpine", "python:3.13-alpine"),
    ("index.docker.io/library/python:3.13", "python:3.13"),
    ("library/python:3.13", "python:3.13"),
    ("python", "python"),
    ("python:latest", "python"),
    ("docker.io/bitnami/redis:7", "bitnami/redis:7"),
    ("docker.io/library/a/b:1", "library/a/b:1"),
    ("ghcr.io/org/app:1.2", "ghcr.io/org/app:1.2"),
    ("ghcr.io/org/app:latest", "ghcr.io/org/app"),
    ("localhost:5000/x/base:v9", "localhost:5000/x/base:v9"),
    ("python:3.13@sha256:" + "a" * 64, "python:3.13@sha256:" + "a" * 64),
    ("python:latest@sha256:" + "a" * 64, "python:latest@sha256:" + "a" * 64),
    ("registry-1.docker.io/library/python:3.13", "registry-1.docker.io/library/python:3.13"),
    ("registry-1.docker.io/python:3", "registry-1.docker.io/python:3"),
    ("Ghcr.io/org/app:1", "Ghcr.io/org/app:1"),
    ("INDEX.DOCKER.IO/python:3", "INDEX.DOCKER.IO/python:3"),
    ("DOCKER.IO/library/python:3", "DOCKER.IO/library/python:3"),
    ("index.docker.io/python:3", "python:3"),
])
def test_context_name_is_buildkits_familiar_form(ref: str, name: str) -> None:
    assert context_name(ref) == name


@pytest.mark.parametrize("ref", ["${BASE}", "$BASE", "python:${TAG}", "${REGISTRY}/app:1"])
def test_context_name_names_an_unexpanded_build_arg(ref: str) -> None:
    with pytest.raises(ValueError, match="unexpanded build ARG"):
        context_name(ref)


@pytest.mark.parametrize("ref", [
    "myreg:5000/app", "myreg:5000/team/app:1", "localhost/app", "localhost:5000/app",
    "registry.example.com:443/a/b", "registry.hub.docker.com/library/postgres:16",
    "registry.hub.docker.com/postgres", "registry-1.docker.io/x/y", "index.docker.io/x",
    "MyReg.Example.com/app", "postgres", "a" * 230,
])
def test_every_parsed_repository_is_one_the_verifier_accepts(ref) -> None:
    """SUPPLY-08: refs and the verifier agree, so a nightly signature check
    never fails a target on a reference the box deploys."""
    from boxmunge.supply_chain.verify import check_repository
    check_repository(parse_image_ref(ref).repository, "verify")


def test_registry_hub_is_docker_hub() -> None:
    assert parse_image_ref("registry.hub.docker.com/postgres:16").repository == \
        "docker.io/library/postgres"


def test_a_name_longer_than_dockers_is_refused() -> None:
    with pytest.raises(ValueError, match="longer than 255"):
        parse_image_ref("a" * 256)
