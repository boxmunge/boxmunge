# SPDX-License-Identifier: Apache-2.0
"""The publisher baseline and the identity lookup for one repository."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from boxmunge.supply_chain.decisions import Decision, add_decision
from boxmunge.supply_chain.publishers import Publisher, baseline, parse_baseline, publishers_for
from boxmunge.supply_chain.verify import Identity

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
EXAMPLE = Identity("https://token.actions.githubusercontent.com",
                   r"^https://github\.com/example/app/\.github/workflows/release\.yml@refs/tags/v.+$",
                   "ghcr.io/example/")
OTHER = Identity("https://token.actions.githubusercontent.com",
                 r"^https://github\.com/other/tool/\.github/workflows/ci\.yml@refs/heads/main$",
                 "ghcr.io/other/tool")
ATTESTATION = "I checked the workflow that signs these images and it is the publisher's own."


def _trust(n: int, project: str | None, identity: Identity) -> Decision:
    return Decision(id="01J" + str(n).rjust(23, "0"), kind="trust", project=project,
                    service=None, repository=None, digest=None, identity=identity,
                    reason="their own release workflow",
                    attestation=None if project is None else ATTESTATION,
                    actor="operator", created_at=T0)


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
    assert found == (Publisher(name="ghcr.io/example/", identity=EXAMPLE, source="project",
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
])
def test_malformed_baseline_raises(text, match) -> None:
    with pytest.raises(ValueError, match=match):
        parse_baseline(text)


def test_empty_baseline_parses() -> None:
    assert parse_baseline("publishers: []\n") == ()
