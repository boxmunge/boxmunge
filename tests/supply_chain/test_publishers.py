# SPDX-License-Identifier: Apache-2.0
"""The publisher baseline and the identity lookup for one repository."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from boxmunge.supply_chain import publishers
from boxmunge.supply_chain.decisions import Decision, add_decision
from boxmunge.supply_chain.publishers import (
    Publisher, baseline, parse_baseline, platform_publishers_for, publishers_for,
)
from boxmunge.supply_chain.verify import Identity

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
EXAMPLE = Identity("https://token.actions.githubusercontent.com",
                   r"^https://github\.com/example/app/\.github/workflows/release\.yml@refs/tags/v.+$",
                   "ghcr.io/example/")
OTHER = Identity("https://token.actions.githubusercontent.com",
                 r"^https://github\.com/other/tool/\.github/workflows/ci\.yml@refs/heads/main$",
                 "ghcr.io/other/tool")
ATTESTATION = "I checked https://github.com/example/app: the signing workflow is the publisher's own."


def _trust(n: int, project: str | None, identity: Identity) -> Decision:
    return Decision(id="01J" + str(n).rjust(23, "0"), kind="trust", project=project,
                    service=None, repository=None, digest=None, identity=identity,
                    reason="their own release workflow",
                    attestation=None if project is None else ATTESTATION,
                    actor="operator", created_at=T0, name=f"publisher {n}")


def test_baseline_parses_and_is_anchored() -> None:
    assert baseline() == (Publisher(
        name="Distroless",
        identity=Identity("https://accounts.google.com",
                          r"^keyless@distroless\.iam\.gserviceaccount\.com$",
                          "gcr.io/distroless/"),
        source="baseline", decision_id=None),)
    for publisher in baseline():
        regexp = publisher.identity.subject_regexp
        assert regexp.startswith("^") and regexp.endswith("$")
        assert publisher.identity.match_prefix.endswith("/")


def test_distroless_baseline_covers_distroless_only(paths) -> None:
    assert publishers_for(paths, "myapp", "gcr.io/distroless/static-debian13") == baseline()
    assert publishers_for(paths, "myapp", "gcr.io/distrolessx/static") == ()


def test_doi_not_in_baseline(paths) -> None:
    assert publishers_for(paths, "myapp", "docker.io/library/caddy") == ()


def test_project_trust_applies_only_to_its_project(paths) -> None:
    add_decision(paths, "myapp", _trust(1, "myapp", EXAMPLE))
    found = publishers_for(paths, "myapp", "ghcr.io/example/app")
    assert found == (Publisher(name="publisher 1", identity=EXAMPLE, source="project",
                               decision_id="01J" + "1".rjust(23, "0")),)
    assert publishers_for(paths, "demo", "ghcr.io/example/app") == ()
    assert publishers_for(paths, "myapp", "ghcr.io/elsewhere/app") == ()


def test_host_trust_applies_to_all(paths) -> None:
    add_decision(paths, None, _trust(1, None, OTHER))
    add_decision(paths, "myapp", _trust(2, "myapp", EXAMPLE))
    for project in ("myapp", "demo"):
        found = publishers_for(paths, project, "ghcr.io/other/tool")
        assert [(p.source, p.identity) for p in found] == [("host", OTHER)]
    assert publishers_for(paths, "myapp", "ghcr.io/other/toolbox") == ()


def test_lookup_orders_baseline_then_host_then_project(paths) -> None:
    wide = Identity(EXAMPLE.issuer, EXAMPLE.subject_regexp, "gcr.io/distroless/")
    add_decision(paths, "myapp", _trust(1, "myapp", wide))
    add_decision(paths, None, _trust(2, None, wide))
    found = publishers_for(paths, "myapp", "gcr.io/distroless/static-debian13")
    assert [p.source for p in found] == ["baseline", "host", "project"]


def test_lookup_refuses_a_non_canonical_repository(paths) -> None:
    with pytest.raises(ValueError, match="canonical"):
        publishers_for(paths, "myapp", "caddy")


@pytest.mark.parametrize("text, match", [
    ("[]", "publishers"),
    ("publishers: {}", "list"),
    ("publishers: []\nextra: 1", "publishers"),
    ("publishers:\n- {name: X, issuer: https://a.example, subject_regexp: ^a$}", "exactly"),
    ("publishers:\n- {name: X, issuer: https://a.example, subject_regexp: '^a',"
     " match_prefix: gcr.io/x/}", "anchored"),
    ("publishers:\n- {name: '', issuer: https://a.example, subject_regexp: ^a$,"
     " match_prefix: gcr.io/x/}", "name"),
    ("publishers:\n- {name: X, issuer: https://a.example, subject_regexp: ^a$,"
     " match_prefix: gcr.io/x/}\n- {name: X, issuer: https://a.example,"
     " subject_regexp: ^b$, match_prefix: gcr.io/y/}", "twice"),
    ("publishers:\n- {name: X, issuer: https://a.example, subject_regexp: ^a$,"
     " match_prefix: gcr.io/x/}\n- {name: Y, issuer: https://a.example,"
     " subject_regexp: ^a$, match_prefix: gcr.io/y/}", "one signer is listed twice"),
])
def test_malformed_baseline_raises(text, match) -> None:
    with pytest.raises(ValueError, match=match):
        parse_baseline(text)


def test_empty_baseline_parses() -> None:
    assert parse_baseline("publishers: []\n") == ()


def test_lookup_refuses_a_project_that_is_not_a_string(paths) -> None:
    with pytest.raises(ValueError, match="project None"):
        publishers_for(paths, None, "gcr.io/distroless/static-debian13")


@pytest.mark.parametrize("name, match", [
    ("no-such-baseline.yml", "missing or malformed"),
    ("__init__.py", "missing or malformed"),
])
def test_a_missing_or_malformed_shipped_baseline_raises_on_use(monkeypatch, paths,
                                                              name, match) -> None:
    monkeypatch.setattr(publishers, "BASELINE_FILE", name)
    monkeypatch.setattr(publishers, "_baseline", None)
    for _ in range(2):  # strict every time, never cached as empty
        with pytest.raises(ValueError, match=match):
            baseline()
    with pytest.raises(ValueError, match="shipped publisher baseline"):
        publishers_for(paths, "myapp", "gcr.io/distroless/static-debian13")


def test_caddy_gets_the_baseline_and_host_trust_only(paths) -> None:
    add_decision(paths, None, _trust(1, None, OTHER))
    assert platform_publishers_for(paths, "ghcr.io/other/tool")[0].source == "host"
    assert platform_publishers_for(paths, "gcr.io/distroless/static") == baseline()
    assert platform_publishers_for(paths, "docker.io/library/caddy") == ()
