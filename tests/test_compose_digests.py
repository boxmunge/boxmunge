# SPDX-License-Identifier: Apache-2.0
"""The overlay runs each registry service at its approved digest, and builds
each build service on its approved bases (supply_chain.ledger)."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
import yaml

from boxmunge.compose import (
    ComposeError, generate_compose_override, generate_staging_compose_override,
    render_compose_override,
)
from boxmunge.image_pins import ImagePin, pin_ref
from boxmunge.supply_chain.ledger import (
    Approval, Entry, Ledger, overlay_bases, update_ledger,
)
from boxmunge.compose_errors import LedgerMismatch

NAME = "myapp"
T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
D1, D2, D3 = ("sha256:" + c * 64 for c in "123")
MANIFEST = {
    "schema_version": 2, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "project": NAME,
    "source": "bundle", "hosts": [f"{NAME}.example.com"],
    "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
}
COMPOSE = {"services": {"web": {"build": {"context": "./web"}},
                        "db": {"image": "postgres:16"}, "cache": {"image": "redis:7"}}}
POSTGRES = "docker.io/library/postgres"


def _services(digests=None, bases=None, pins=(), compose=COMPOSE) -> dict:
    return yaml.safe_load(generate_compose_override(
        MANIFEST, user_compose=compose, users={}, pins=pins,
        digests=digests or {}, bases=bases or {}))["services"]


def _entry(ref: str, repository: str, digest: str | None, *, base: bool = False) -> Entry:
    return Entry(ref=ref, repository=repository,
                 approved=None if digest is None else Approval(digest, "deploy", T0),
                 image_id=None if base else "sha256:" + "f" * 64, seen=(),
                 last_failed=None, verified=None)


def _record(paths, ledger: Ledger) -> None:
    update_ledger(paths, NAME, lambda _old: ledger)


def test_build_service_gets_named_context_per_base() -> None:
    services = _services(bases={"web": {
        "python:3.13-alpine": f"docker.io/library/python@{D1}",
        "docker.io/library/node:22": f"docker.io/library/node@{D2}",
        "ghcr.io/org/tools:latest": f"ghcr.io/org/tools@{D3}"}})
    # Keyed by the name BuildKit looks each FROM up by (refs.context_name).
    assert services["web"]["build"] == {"additional_contexts": {
        "python:3.13-alpine": f"docker-image://docker.io/library/python@{D1}",
        "node:22": f"docker-image://docker.io/library/node@{D2}",
        "ghcr.io/org/tools": f"docker-image://ghcr.io/org/tools@{D3}"}}
    assert services["web"]["image"].startswith("boxmunge.invalid/")


def test_registry_service_runs_repo_at_digest() -> None:
    services = _services(digests={"db": f"{POSTGRES}@{D1}"})
    assert services["db"]["image"] == f"{POSTGRES}@{D1}"


def test_autofix_pin_wins_over_digest() -> None:
    image_id = "sha256:" + "a" * 64
    pin = ImagePin("db", pin_ref(NAME, "db", image_id), image_id, "autofix")
    services = _services(digests={"db": f"{POSTGRES}@{D1}"}, pins=(pin,))
    assert services["db"]["image"] == pin.ref


def test_unidentified_service_keeps_its_tag(paths) -> None:
    _record(paths, Ledger(NAME, {"db": _entry("postgres:16", POSTGRES, D1),
                                 "cache": _entry("redis:7", "docker.io/library/redis", None)},
                          {}))
    services = yaml.safe_load(render_compose_override(
        paths, MANIFEST, COMPOSE, users={}))["services"]
    assert services["db"]["image"] == f"{POSTGRES}@{D1}"
    assert "image" not in services["cache"]


def test_digest_for_unknown_service_raises() -> None:
    with pytest.raises(LedgerMismatch, match="'gone'.*compose.yml has no such service"):
        _services(digests={"gone": f"{POSTGRES}@{D1}"})
    with pytest.raises(ComposeError, match="'gone'.*compose.yml has no such service"):
        _services(bases={"gone": {"python:3.13": f"docker.io/library/python@{D1}"}})


def test_digest_and_service_kind_must_agree() -> None:
    """A build service runs the image it builds; a registry service builds nothing."""
    with pytest.raises(ComposeError, match="'web'.*built on this server"):
        _services(digests={"web": f"{POSTGRES}@{D1}"})
    with pytest.raises(ComposeError, match="'db'.*builds nothing"):
        _services(bases={"db": {"python:3.13": f"docker.io/library/python@{D1}"}})


def test_unreadable_ledger_raises_compose_error(paths) -> None:
    path = paths.supply_chain_ledger(NAME)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json")
    with pytest.raises(ComposeError, match="ledger"):
        render_compose_override(paths, MANIFEST, COMPOSE, users={})


def test_installing_render_uses_passed_digests_not_ledger(paths) -> None:
    base = _entry("python:3.13", "docker.io/library/python", D3, base=True)
    _record(paths, Ledger(NAME, {"db": _entry("postgres:16", POSTGRES, D1)},
                          {"web": {base.ref: base}}))
    services = yaml.safe_load(render_compose_override(
        paths, MANIFEST, COMPOSE, users={}, installing=True,
        digests={"db": f"{POSTGRES}@{D2}"}, bases={}))["services"]
    assert services["db"]["image"] == f"{POSTGRES}@{D2}"
    assert "build" not in services["web"]


def test_only_an_installing_render_takes_digests(paths) -> None:
    with pytest.raises(ValueError, match="installed"):
        render_compose_override(paths, MANIFEST, COMPOSE, users={},
                                digests={"db": f"{POSTGRES}@{D2}"})


def test_staging_overlay_takes_digests_and_bases() -> None:
    staging = yaml.safe_load(generate_staging_compose_override(
        MANIFEST, user_compose=COMPOSE, users={}, digests={"db": f"{POSTGRES}@{D1}"},
        bases={"web": {"python:3.13": f"docker.io/library/python@{D2}"}}))["services"]
    assert staging["db"]["image"] == f"{POSTGRES}@{D1}"
    assert staging["web"]["build"]["additional_contexts"] == {
        "python:3.13": f"docker-image://docker.io/library/python@{D2}"}


def test_overlay_bases_lists_approved_bases_only() -> None:
    approved = _entry("python:3.13", "docker.io/library/python", D1, base=True)
    pending = _entry("node:22", "docker.io/library/node", None, base=True)
    ledger = Ledger(NAME, {}, {"web": {approved.ref: approved, pending.ref: pending},
                               "worker": {pending.ref: pending}})
    assert overlay_bases(ledger) == {"web": {"python:3.13": f"docker.io/library/python@{D1}"}}


def test_digest_of_another_repository_raises() -> None:
    with pytest.raises(LedgerMismatch, match="'cache'.*runs redis:7, another repository"):
        _services(digests={"cache": f"{POSTGRES}@{D1}"})


def test_digest_other_than_the_one_compose_pins_raises() -> None:
    compose = {"services": {**COMPOSE["services"], "db": {"image": f"postgres:16@{D2}"}}}
    with pytest.raises(LedgerMismatch, match=f"'db'.*pins postgres:16@{D2}, another digest"):
        _services(digests={"db": f"{POSTGRES}@{D1}"}, compose=compose)
    assert _services(digests={"db": f"{POSTGRES}@{D2}"}, compose=compose)["db"]["image"] \
        == f"{POSTGRES}@{D2}"


def test_a_ledger_mismatch_names_the_redeploy(paths) -> None:
    _record(paths, Ledger(NAME, {"cache": _entry("postgres:16", POSTGRES, D1)}, {}))
    with pytest.raises(LedgerMismatch, match=f"Run `prod-deploy {NAME}.*`"):
        render_compose_override(paths, MANIFEST, COMPOSE, users={})


@pytest.mark.parametrize("own", [{"python:3.13": "./vendor"}, ["python:3.13=./vendor"]])
def test_a_base_context_compose_names_itself_is_refused(own) -> None:
    compose = {"services": {**COMPOSE["services"],
                            "web": {"build": {"context": "./web", "additional_contexts": own}}}}
    with pytest.raises(ComposeError, match="already names 'python:3.13'"):
        _services(bases={"web": {"python:3.13": f"docker.io/library/python@{D1}"}},
                  compose=compose)


def test_an_unexpanded_build_arg_base_is_named_as_such() -> None:
    with pytest.raises(ComposeError, match="unexpanded build ARG"):
        _services(bases={"web": {"${BASE}": f"docker.io/library/python@{D1}"}})
