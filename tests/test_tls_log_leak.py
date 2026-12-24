# SPDX-License-Identifier: Apache-2.0
"""tls-log never shows one project anything about another (the leak test).

Two projects share one Caddy: A owns example.com and www.example.com; B owns
myexample.com, api.example.com and the lookalike example.com.evil.net. The
fixture log (Caddy 2.11's runtime log format) mixes both, with an entry
naming both, an A error naming B's domain, an ACME account email and URL,
order URLs, a maintenance entry with no domain, lines that are not JSON and
other loggers. Through the action and through the CLI (text and --json),
A sees exactly its entries and none of B's names, the email or the URLs.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from boxmunge import caddy_runtime_log, cli, mcp_tools
from boxmunge.api.principal import Principal
from boxmunge.paths import BoxPaths
from boxmunge.tls_log import EMAIL_WITHHELD, URL_WITHHELD, WITHHELD
from tests.access_helpers import put_access
from tests.api.fakes import StubHost, make_invoker
from tests.test_domain_index import deploy

pytestmark = pytest.mark.usefixtures("owner_session")

LOG = (Path(__file__).parent / "fixtures" / "caddy_tls_two_projects.log").read_text()
LINES = len([line for line in LOG.splitlines() if line.strip()])
NEVER_SHOWN = (
    "myexample.com", "api.example.com", "evil.net", "admin@", "ops@example.com",
    "acme/order", "acme/acct", "acme-v02", "letsencrypt", "203.0.113", "mailto",
)
A_ENTRIES = [
    ("acquiring lock", ["example.com"]),
    ("lock acquired", ["example.com"]),
    ("obtaining certificate", ["example.com"]),
    ("trying to solve challenge", ["example.com"]),
    ("authorization finalized", ["example.com"]),
    ("certificate obtained successfully", ["example.com"]),
    ("could not get certificate from issuer", ["www.example.com"]),
    ("could not get certificate from issuer", ["www.example.com"]),
    ("attempting certificate renewal", ["example.com", "www.example.com"]),
    ("served key authentication certificate", ["www.example.com"]),
]
WWW_ENTRIES = [A_ENTRIES[6], A_ENTRIES[7], A_ENTRIES[9]]


@pytest.fixture
def box(paths: BoxPaths) -> BoxPaths:
    put_access(paths)
    deploy(paths, "alpha", ["example.com", "www.example.com"])
    deploy(paths, "beta", ["myexample.com", "api.example.com", "example.com.evil.net"])
    return paths


def _action(paths: BoxPaths, params: dict) -> dict:
    invoker = make_invoker(paths, host=StubHost(caddy_log=LOG))
    return invoker.invoke("project.tls_log", params, Principal.plugin("webui")).data


def _cli(paths: BoxPaths, argv: list[str], monkeypatch, capsys) -> tuple[int, str]:
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (paths.root,))
    monkeypatch.setattr(caddy_runtime_log, "read_caddy_runtime_log", lambda minutes: LOG)
    monkeypatch.setattr(sys, "argv", ["boxmunge", *argv])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    out, err = capsys.readouterr()
    return exc.value.code, out + err


def _assert_no_leak(rendered: str) -> None:
    for needle in NEVER_SHOWN:
        assert needle not in rendered, needle


def _summary(entries: list[dict]) -> list[tuple[str, list[str]]]:
    return [(e["msg"], e["domains"]) for e in entries]


@pytest.mark.parametrize("domain, expected", [(None, A_ENTRIES),
                                              ("www.example.com", WWW_ENTRIES)],
                         ids=["project", "one-domain"])
def test_the_action_returns_exactly_the_projects_entries(box, domain, expected) -> None:
    params = {"project": "alpha"} | ({"domain": domain} if domain else {})
    log = _action(box, params)
    assert _summary(log["entries"]) == expected
    assert log["filtered"] == LINES - len(expected) and log["omitted"] == 0
    _assert_no_leak(json.dumps(log))


def test_text_naming_another_projects_domain_is_withheld_and_urls_emails_redacted(box) -> None:
    rate_limited, no_solvers = _action(box, {"project": "alpha"})["entries"][6:8]
    assert rate_limited["error"] == WITHHELD
    assert URL_WITHHELD in no_solvers["error"] and EMAIL_WITHHELD in no_solvers["error"]
    assert no_solvers["error"].startswith("[www.example.com] solving challenges")


def test_only_allowlisted_fields_are_returned(box) -> None:
    entry = _action(box, {"project": "alpha"})["entries"][3]
    assert entry == {
        "ts": "2025-11-29T08:00:01.201500Z", "level": "info",
        "logger": "tls.issuance.acme.acme_client", "msg": "trying to solve challenge",
        "domains": ["example.com"], "error": None, "problem": None, "attempt": None,
        "retrying_in": None, "remaining": None, "challenge_type": "http-01",
    }


@pytest.mark.parametrize("extra, expected", [([], A_ENTRIES),
                                             (["--domain", "WWW.example.com."], WWW_ENTRIES)],
                         ids=["project", "one-domain"])
def test_the_cli_shows_exactly_the_projects_entries(box, monkeypatch, capsys, extra,
                                                    expected) -> None:
    code, text = _cli(box, ["tls-log", "alpha", *extra], monkeypatch, capsys)
    assert code == 0
    _assert_no_leak(text)
    assert [line.split("  ")[-1] for line in text.splitlines()
            if line.startswith("2025-")] == [msg for msg, _ in expected]
    assert f"{len(expected)} TLS entries" in text
    assert f"{LINES - len(expected)} other log line(s) filtered out" in text

    code, rendered = _cli(box, ["tls-log", "alpha", "--json", *extra], monkeypatch, capsys)
    assert code == 0
    _assert_no_leak(rendered)
    assert _summary(json.loads(rendered)["entries"]) == expected


def test_beta_sees_none_of_alphas_entries(box) -> None:
    log = _action(box, {"project": "beta"})
    assert _summary(log["entries"]) == [
        ("obtaining certificate", ["myexample.com"]),
        ("trying to solve challenge", ["api.example.com"]),
        ("challenge failed", ["example.com.evil.net"]),
        ("renewing certificate", ["api.example.com"]),
        ("served key authentication certificate", ["api.example.com"]),
        ("certificate renewed successfully", ["example.com.evil.net"]),
    ]
    rendered = json.dumps(log)
    assert "www.example.com" not in rendered and '"example.com"' not in rendered


def test_a_domain_of_another_project_is_refused_without_naming_its_owner(
        box, monkeypatch, capsys) -> None:
    code, text = _cli(box, ["tls-log", "alpha", "--domain", "api.example.com"],
                      monkeypatch, capsys)
    assert code == 2
    assert "api.example.com is not one of alpha's domains" in text
    assert "beta" not in text


def test_the_mcp_tool_shows_exactly_the_projects_entries(box, monkeypatch) -> None:
    monkeypatch.setattr(mcp_tools, "_paths", box)
    monkeypatch.setattr(caddy_runtime_log, "read_caddy_runtime_log", lambda minutes: LOG)
    result = mcp_tools._tool_tls_log("alpha", domain="www.example.com")
    assert result["success"] is True
    assert _summary(result["data"]["entries"]) == WWW_ENTRIES
    _assert_no_leak(json.dumps(result))
    refused = mcp_tools._tool_tls_log("alpha", domain="myexample.com")
    assert refused["success"] is False and "beta" not in json.dumps(refused)
