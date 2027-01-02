# SPDX-License-Identifier: Apache-2.0
"""domains.list, domain.lookup and project.tls_log: refusals and shapes."""
from __future__ import annotations

import json
import sys

import pytest

from boxmunge import cli
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.docker import DockerError
from boxmunge.paths import BoxPaths
from tests.access_helpers import put_access
from tests.api.fakes import StubHost, make_invoker
from tests.test_domain_index import deploy, stage

pytestmark = pytest.mark.usefixtures("owner_session")

WEBUI = Principal.plugin("webui")


def _call(paths, name, params, host=None):
    return make_invoker(paths, host=host or StubHost()).invoke(name, params, WEBUI).data


def _error(paths, name, params, host=None) -> ActionError:
    with pytest.raises(ActionError) as excinfo:
        _call(paths, name, params, host)
    return excinfo.value


def _cli(paths: BoxPaths, argv: list[str], monkeypatch, capsys) -> tuple[int, str, str]:
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (paths.root,))
    monkeypatch.setattr(sys, "argv", ["boxmunge", *argv])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    out, err = capsys.readouterr()
    return exc.value.code, out, err


@pytest.fixture
def box(paths: BoxPaths) -> BoxPaths:
    put_access(paths)
    deploy(paths, "shop", ["example.com", "www.example.com"])
    deploy(paths, "wild", ["*.example.org"])
    stage(paths, "shop", ["example.com"])
    return paths


def test_domains_list_names_every_domain_with_its_environment(box) -> None:
    listing = _call(box, "domains.list", {})
    assert listing == {"projects": [
        {"project": "shop", "state": "deployed", "problem": None, "domains": [
            {"domain": "example.com", "environment": "production", "wildcard": False},
            {"domain": "www.example.com", "environment": "production", "wildcard": False},
            {"domain": "staging.example.com", "environment": "staging", "wildcard": False}]},
        {"project": "wild", "state": "deployed", "problem": None, "domains": [
            {"domain": "*.example.org", "environment": "production", "wildcard": True}]},
    ]}
    assert [p["project"] for p in _call(box, "domains.list", {"project": "wild"})["projects"]] \
        == ["wild"]


def test_domains_list_refuses_an_unknown_or_undeployed_project(box) -> None:
    assert _error(box, "domains.list", {"project": "nope"}).code is ErrorCode.NOT_FOUND
    (box.projects / "fresh").mkdir()
    assert _error(box, "domains.list", {"project": "fresh"}).code is ErrorCode.CONFLICT


def test_domain_lookup_exact_and_wildcard(box) -> None:
    assert _call(box, "domain.lookup", {"domain": "WWW.example.com."}) == {
        "domain": "www.example.com", "unreadable": [], "matches": [
            {"project": "shop", "environment": "production", "host": "www.example.com",
             "via": "exact"}]}
    [match] = _call(box, "domain.lookup", {"domain": "a.example.org"})["matches"]
    assert (match["project"], match["via"], match["host"]) == ("wild", "wildcard",
                                                              "*.example.org")


def test_an_unknown_domain_is_not_found_and_names_unreadable_projects(box) -> None:
    (box.projects / "broken").mkdir()
    box.project_deploy_state("broken").write_text('{"current_ref": "v1"}')
    error = _error(box, "domain.lookup", {"domain": "myexample.com"})
    assert error.code is ErrorCode.NOT_FOUND
    assert error.message.startswith("No project on this box serves myexample.com.")
    assert "broken" in error.message


def test_cli_domains_and_domain(box, monkeypatch, capsys) -> None:
    code, out, _ = _cli(box, ["domains"], monkeypatch, capsys)
    assert code == 0
    assert "staging.example.com  shop     staging\n" in out
    assert "*.example.org        wild     production (wildcard)" in out
    code, out, _ = _cli(box, ["domain", "b.example.org"], monkeypatch, capsys)
    assert (code, out) == (0, "b.example.org is served by wild (production, through its "
                              "wildcard host *.example.org).\n")
    code, _, err = _cli(box, ["domain", "example.net"], monkeypatch, capsys)
    assert code == 1 and "No project on this box serves example.net." in err
    code, out, _ = _cli(box, ["domains", "--json"], monkeypatch, capsys)
    assert code == 0 and json.loads(out) == _call(box, "domains.list", {})


def test_cli_domains_exits_1_naming_a_damaged_project(box, monkeypatch, capsys) -> None:
    (box.projects / "broken").mkdir()
    box.project_deploy_state("broken").write_text('{"current_ref": "v1"}')
    code, out, err = _cli(box, ["domains"], monkeypatch, capsys)
    assert code == 1 and "example.com" in out
    assert "WARNING: broken: DAMAGED: deployed before, but its manifest.yml is missing" in err


def test_tls_log_reads_the_window_asked_for(box) -> None:
    host = StubHost(caddy_log="")
    log = _call(box, "project.tls_log", {"project": "shop", "since": "7d"}, host)
    assert (log["since"], log["entries"], log["filtered"]) == ("7d", [], 0)
    _call(box, "project.tls_log", {"project": "shop"}, host)
    assert host.caddy_log_calls == [7 * 24 * 60, 24 * 60]


def test_tls_log_refuses_too_long_a_window_before_reading(box) -> None:
    host = StubHost(caddy_log="")
    error = _error(box, "project.tls_log", {"project": "shop", "since": "91d"}, host)
    assert error.code is ErrorCode.INVALID_PARAMS and host.caddy_log_calls == []


def test_tls_log_domain_must_be_the_projects_and_its_owner_is_not_named(box) -> None:
    host = StubHost(caddy_log="")
    error = _error(box, "project.tls_log", {"project": "shop", "domain": "a.example.org"},
                   host)
    assert error.code is ErrorCode.INVALID_PARAMS
    assert error.message == "a.example.org is not one of shop's domains."
    assert host.caddy_log_calls == []
    # Its staging name and a name under its own wildcard are its own.
    _call(box, "project.tls_log", {"project": "shop", "domain": "staging.example.com"}, host)
    _call(box, "project.tls_log", {"project": "wild", "domain": "a.example.org"}, host)


def test_tls_log_of_a_damaged_project_is_a_conflict(box) -> None:
    (box.projects / "broken").mkdir()
    box.project_deploy_state("broken").write_text('{"current_ref": "v1"}')
    error = _error(box, "project.tls_log", {"project": "broken"})
    assert error.code is ErrorCode.CONFLICT and "cannot be read" in error.message


def test_docker_failure_is_unavailable_and_the_cli_exits_1(box, monkeypatch, capsys) -> None:
    host = StubHost(caddy_log=DockerError("docker is not available here"))
    error = _error(box, "project.tls_log", {"project": "shop"}, host)
    assert error.code is ErrorCode.UNAVAILABLE and "docker is not available" in error.message
    from boxmunge import caddy_runtime_log

    def unavailable(minutes):
        raise DockerError("docker is not available here")
    monkeypatch.setattr(caddy_runtime_log, "read_caddy_runtime_log", unavailable)
    code, _, err = _cli(box, ["tls-log", "shop"], monkeypatch, capsys)
    assert code == 1 and err.startswith("ERROR: Caddy's log could not be read")


def test_tls_log_entries_are_capped_at_the_newest(box) -> None:
    line = ('{{"level":"info","ts":{ts},"logger":"tls.renew","msg":"renewing certificate",'
            '"identifier":"example.com"}}')
    text = "\n".join(line.format(ts=1764403200 + i) for i in range(510))
    log = _call(box, "project.tls_log", {"project": "shop"}, StubHost(caddy_log=text))
    assert (len(log["entries"]), log["omitted"]) == (500, 10)
    assert log["entries"][-1]["ts"] == "2025-11-29T08:08:29Z"


@pytest.mark.parametrize("argv", [["tls-log", "shop", "--since", "1w"],
                                  ["domain", "exa mple.com"]], ids=["since", "domain"])
def test_cli_rejects_malformed_arguments(box, monkeypatch, capsys, argv) -> None:
    code, _, err = _cli(box, argv, monkeypatch, capsys)
    assert code == 2 and "ERROR" in err


def test_mcp_domains_and_domain_tools(box, monkeypatch) -> None:
    from boxmunge import mcp_tools
    monkeypatch.setattr(mcp_tools, "_paths", box)
    assert mcp_tools._tool_domains()["data"] == _call(box, "domains.list", {})
    assert mcp_tools._tool_domain("www.example.com")["data"]["matches"][0]["project"] == "shop"
    missing = mcp_tools._tool_domain("example.net")
    assert (missing["success"], missing["exit_code"]) == (False, 1)
    (box.projects / "broken").mkdir()
    box.project_deploy_state("broken").write_text('{"current_ref": "v1"}')
    damaged = mcp_tools._tool_domains()
    assert (damaged["success"], damaged["exit_code"]) == (False, 1)
    assert damaged["messages"][0].startswith("WARNING: broken: DAMAGED")
