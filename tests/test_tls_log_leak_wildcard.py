# SPDX-License-Identifier: Apache-2.0
"""tls-log leaks nothing through a wildcard host or glued punctuation.

A wildcard host reaches a name only while every other project's domains
are known: Caddy still serves a damaged project, or one whose staged
manifest cannot be read, and one of its unknown exact hosts would win.
Hostnames glued to punctuation are still hostnames.
"""
from __future__ import annotations

import json
import sys

import pytest

from boxmunge import caddy_runtime_log, cli
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.paths import BoxPaths
from boxmunge.tls_log import CUT, TEXT_MAX, WITHHELD
from tests.access_helpers import put_access
from tests.api.fakes import StubHost, make_invoker
from tests.test_domain_index import deploy

WEBUI = Principal.plugin("webui")


def _line(ts: int, logger: str, msg: str, **fields) -> str:
    return json.dumps({"level": "info", "ts": 1764403200 + ts, "logger": logger, "msg": msg,
                       **fields})


LOG = "\n".join([
    _line(1, "tls.obtain", "obtaining certificate", identifier="shop.a.com"),
    _line(2, "tls.obtain", "could not get certificate from issuer", identifier="shop.a.com",
          error="[shop.a.com] solving challenges: shop.a.com: no solvers"),
    _line(3, "tls", "served key authentication certificate", server_name="shop.a.com"),
    _line(4, "tls.obtain", "obtaining certificate", identifier="*.a.com"),
    _line(5, "tls", "served key authentication certificate", server_name="x.a.com"),
    _line(6, "tls.obtain", "could not get certificate from issuer", identifier="*.a.com",
          error="presenting for x.a.com and _acme-challenge.a.com failed"),
])
LEAKS = ("shop.a.com", "x.a.com")


def _call(paths, params, log=LOG):
    invoker = make_invoker(paths, host=StubHost(caddy_log=log))
    return invoker.invoke(params.pop("action", "project.tls_log"), params, WEBUI).data


def _error(paths, params) -> ActionError:
    with pytest.raises(ActionError) as excinfo:
        _call(paths, params)
    return excinfo.value


def _damage(paths: BoxPaths, name: str) -> None:
    (paths.projects / name / "manifest.yml").unlink()
    paths.project_deploy_state(name).write_text('{"current_ref": "v1"}')


@pytest.fixture
def box(paths: BoxPaths) -> BoxPaths:
    deploy(paths, "wild", ["*.a.com"])
    deploy(paths, "shop", ["shop.a.com"])
    return paths


def test_with_every_project_known_the_wildcard_reaches_names_under_it(box) -> None:
    log = _call(box, {"project": "wild"})
    assert [(e["msg"], e["domains"]) for e in log["entries"]] == [
        ("obtaining certificate", ["*.a.com"]),
        ("served key authentication certificate", ["x.a.com"]),
        ("could not get certificate from issuer", ["*.a.com"])]
    assert log["entries"][2]["error"] == "presenting for x.a.com and _acme-challenge.a.com failed"
    assert log["warning"] is None
    assert "shop.a.com" not in json.dumps(log)


def test_a_damaged_project_stops_the_wildcard_reaching_any_name(box) -> None:
    _damage(box, "shop")
    log = _call(box, {"project": "wild"})
    assert [(e["msg"], e["domains"]) for e in log["entries"]] == [
        ("obtaining certificate", ["*.a.com"]),
        ("could not get certificate from issuer", ["*.a.com"])]
    assert log["entries"][1]["error"] == WITHHELD
    assert "wildcard hosts are not shown" in log["warning"]
    rendered = json.dumps(log)
    for leak in LEAKS:
        assert leak not in rendered
    assert "shop" not in log["warning"]


def test_domain_under_the_wildcard_is_refused_without_naming_the_damaged_project(box) -> None:
    _damage(box, "shop")
    error = _error(box, {"project": "wild", "domain": "shop.a.com"})
    assert error.code is ErrorCode.CONFLICT
    assert "only through its wildcard host" in error.message and "shop " not in error.message
    assert _call(box, {"project": "wild", "domain": "*.a.com"})["entries"]


def test_lookup_refuses_a_wildcard_answer_a_damaged_project_could_contradict(box) -> None:
    assert _call(box, {"action": "domain.lookup", "domain": "y.a.com"})["matches"][0]["via"] \
        == "wildcard"
    _damage(box, "shop")
    error = _error(box, {"action": "domain.lookup", "domain": "y.a.com"})
    assert error.code is ErrorCode.CONFLICT and "shop" in error.message


def test_an_unreadable_staged_manifest_also_stops_the_wildcard(paths) -> None:
    deploy(paths, "wild", ["*.b.com"])
    deploy(paths, "other", ["b.com"])
    paths.project_staging_caddy_site("other").write_text("staging site\n")
    staged = _line(1, "tls.obtain", "obtaining certificate", identifier="staging.b.com")
    error = _error(paths, {"project": "wild", "domain": "staging.b.com"})
    assert error.code is ErrorCode.CONFLICT
    hello = _line(2, "tls", "served key authentication certificate", server_name="staging.b.com")
    assert _call(paths, {"project": "wild"}, log=f"{staged}\n{hello}")["entries"] == []


@pytest.mark.usefixtures("owner_session")
def test_the_cli_warns_when_the_projects_own_staged_manifest_is_unreadable(
        paths, monkeypatch, capsys) -> None:
    put_access(paths)
    deploy(paths, "shop", ["example.com"])
    paths.project_staging_caddy_site("shop").write_text("staging site\n")
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (paths.root,))
    monkeypatch.setattr(caddy_runtime_log, "read_caddy_runtime_log", lambda minutes: "")
    monkeypatch.setattr(sys, "argv", ["boxmunge", "tls-log", "shop"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 0
    assert "WARNING: Some of shop's domains are unknown" in capsys.readouterr().err


GLUED = ["bad name ..myexample.com", "for -api.example.com", "*myexample.com",
         "myexample.com_", "myexample.com.1", "(myexample.com)", "x,api.example.com;",
         "_acme-challenge.myexample.com", "*.myexample.com"]
ALLOWED = ["_acme-challenge.example.com failed", "ca acme-v02.api.letsencrypt.org said no",
           "issuer acme-staging-v02.api.letsencrypt.org-directory", "v0.25.6 at 10.0.0.1",
           "[www.example.com] timed out after 1.25s"]


@pytest.fixture
def two(paths: BoxPaths) -> BoxPaths:
    deploy(paths, "alpha", ["example.com", "www.example.com"])
    deploy(paths, "beta", ["myexample.com", "api.example.com"])
    return paths


def _error_text(paths, text: str) -> str:
    line = _line(1, "tls.obtain", "could not get certificate from issuer",
                 identifier="example.com", error=text)
    [entry] = _call(paths, {"project": "alpha"}, log=line)["entries"]
    return entry["error"]


@pytest.mark.parametrize("text", GLUED)
def test_a_host_glued_to_punctuation_is_still_withheld(two, text) -> None:
    assert _error_text(two, text) == WITHHELD


@pytest.mark.parametrize("text", ALLOWED)
def test_own_names_challenge_records_ca_hosts_and_non_hosts_are_shown(two, text) -> None:
    assert _error_text(two, text) == text


def test_long_text_is_cut_and_marked(two) -> None:
    text = "x" * (TEXT_MAX + 50)
    assert _error_text(two, text) == "x" * TEXT_MAX + CUT
