# SPDX-License-Identifier: Apache-2.0
"""domain_index: which project serves which domain."""
from __future__ import annotations

import yaml

from boxmunge.domain_index import (
    DAMAGED, DEPLOYED, EXACT, PRODUCTION, STAGING, UNREADABLE, WILDCARD, collect, lookup,
    normalise, serves, wildcard_trusted,
)
from boxmunge.paths import BoxPaths
from boxmunge.staged_release import release_dir, slot_dir


def deploy(paths: BoxPaths, name: str, hosts: list[str]) -> None:
    project_dir = paths.projects / name
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / "manifest.yml").write_text(yaml.safe_dump(
        {"schema_version": 3, "project": name, "hosts": hosts}))


def stage(paths: BoxPaths, name: str, hosts: list[str]) -> None:
    release = release_dir(slot_dir(paths, name))
    release.mkdir(parents=True)
    (release / "manifest.yml").write_text(yaml.safe_dump(
        {"schema_version": 3, "project": name, "hosts": hosts}))
    paths.project_staging_caddy_site(name).write_text("staging site\n")


def _names(paths, name):
    entry = next(p for p in collect(paths) if p.project == name)
    return [(d.name, d.environment) for d in entry.domains]


def test_normalise_ignores_case_and_one_trailing_dot() -> None:
    assert normalise("WWW.Example.COM.") == "www.example.com"
    assert normalise("example.com") == "example.com"


def test_production_hosts_come_from_the_manifest(paths) -> None:
    deploy(paths, "shop", ["example.com", "www.example.com"])
    assert _names(paths, "shop") == [("example.com", PRODUCTION), ("www.example.com", PRODUCTION)]


def test_staging_hosts_are_listed_only_while_the_staging_site_is_up(paths) -> None:
    deploy(paths, "shop", ["example.com"])
    stage(paths, "shop", ["example.com", "new.example.com"])
    assert _names(paths, "shop") == [
        ("example.com", PRODUCTION), ("staging.example.com", STAGING),
        ("staging.new.example.com", STAGING)]
    paths.project_staging_caddy_site("shop").unlink()
    assert _names(paths, "shop") == [("example.com", PRODUCTION)]


def test_an_unreadable_staged_manifest_is_reported_not_skipped(paths) -> None:
    deploy(paths, "shop", ["example.com"])
    paths.project_staging_caddy_site("shop").write_text("staging site\n")
    entry = collect(paths)[0]
    assert entry.state == DEPLOYED and "staged release's hosts cannot be read" in entry.problem
    assert [d.name for d in entry.domains] == ["example.com"]


def test_damaged_and_unreadable_projects_are_listed_and_awaiting_ones_are_not(paths) -> None:
    deploy(paths, "good", ["example.com"])
    (paths.projects / "broken").mkdir()
    paths.project_deploy_state("broken").write_text('{"current_ref": "v1"}')        # deployed once: damaged
    (paths.projects / "garbled").mkdir()
    (paths.projects / "garbled" / "manifest.yml").write_text("hosts: [unclosed\n")
    (paths.projects / "fresh").mkdir()                            # never deployed
    by_name = {p.project: p for p in collect(paths)}
    assert sorted(by_name) == ["broken", "garbled", "good"]
    assert by_name["broken"].state == DAMAGED and "manifest.yml is missing" in by_name["broken"].problem
    assert by_name["garbled"].state == UNREADABLE and by_name["garbled"].domains == ()
    assert by_name["good"].problem is None


def test_lookup_is_exact_case_insensitive_and_ignores_a_trailing_dot(paths) -> None:
    deploy(paths, "shop", ["example.com"])
    [match] = lookup(collect(paths), "EXAMPLE.com.")
    assert (match.domain.project, match.via) == ("shop", EXACT)


def test_wildcard_matches_one_label_below_it_only(paths) -> None:
    deploy(paths, "wild", ["*.example.com"])
    index = collect(paths)
    [match] = lookup(index, "a.example.com")
    assert (match.domain.project, match.domain.name, match.via) == ("wild", "*.example.com",
                                                                    WILDCARD)
    assert lookup(index, "a.b.example.com") == []
    assert lookup(index, "example.com") == []
    assert lookup(index, "aexample.com") == []
    assert [m.via for m in lookup(index, "*.example.com")] == [EXACT]


def test_an_exact_host_beats_a_wildcard(paths) -> None:
    deploy(paths, "wild", ["*.example.com"])
    deploy(paths, "api", ["api.example.com"])
    [match] = lookup(collect(paths), "api.example.com")
    assert (match.domain.project, match.via) == ("api", EXACT)


def test_lookalikes_never_match(paths) -> None:
    deploy(paths, "shop", ["example.com"])
    index = collect(paths)
    for name in ("myexample.com", "example.com.evil.net", "www.example.com", "example.co"):
        assert lookup(index, name) == [], name


def test_a_wildcard_serves_only_while_every_other_project_is_known(paths) -> None:
    deploy(paths, "wild", ["*.example.com"])
    deploy(paths, "api", ["api.example.com"])
    index = collect(paths)
    assert wildcard_trusted(index) and serves(index, "wild", "x.example.com")
    assert not serves(index, "wild", "api.example.com") and serves(index, "api", "api.example.com")
    (paths.projects / "api" / "manifest.yml").unlink()
    paths.project_deploy_state("api").write_text('{"current_ref": "v1"}')
    index = collect(paths)
    assert not wildcard_trusted(index) and wildcard_trusted(index, "api")
    assert not serves(index, "wild", "x.example.com")
    assert serves(index, "wild", "*.example.com")   # its own exact name still is
