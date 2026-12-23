# SPDX-License-Identifier: Apache-2.0
"""host-verify's evaluation, and the harness runner (plan, crash handling,
table, evidence files, gate-check's entry). No network, no VM."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts" / "gate"))

from gate_harness import gate_check, host_verify  # noqa: E402
from gate_harness.core import (  # noqa: E402
    BOX, FAIL, HOST, PASS, SKIP, Ctx, Registry, Result, format_table, passed, run_checks, write_summary,
)
from gate_harness.fakes import FakeBox  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "gate"
V = "0.13.6-rc.1"


def fx(name: str) -> str:
    return (FIX / name).read_text()


# --- host-verify evaluation ---

def test_leg_b_release_view_is_complete():
    problems, desc = host_verify.release_view_problems(fx("release-view-B.json"), V)
    assert problems == [] and "prerelease=True 9 assets" in desc


def test_a_missing_asset_and_wrong_prerelease_flag():
    doc = json.loads(fx("release-view-B.json"))
    doc["assets"] = [a for a in doc["assets"] if a["name"] != "SHA256SUMS.sig"]
    problems, _ = host_verify.release_view_problems(json.dumps(doc), V)
    assert problems == ["missing asset SHA256SUMS.sig"]
    problems, _ = host_verify.release_view_problems(fx("release-view-B.json").replace(V, "0.13.6"), "0.13.6")
    assert problems == ["isPrerelease=True, expected False"]


def test_sha256sums_of_leg_b():
    sums = host_verify.parse_sha256sums(fx("SHA256SUMS-B"))
    assert sums["boxmunge-install.sh"].startswith("23add8ca")
    assert host_verify.sha256sums_problems(sums, dict(sums), V) == []
    actual = dict(sums, **{"sbom.json": "0" * 64, "upgrade-notes.json": None})
    assert host_verify.sha256sums_problems(sums, actual, V) == [
        "upgrade-notes.json listed but not downloaded", "sbom.json sha256 000000000000 != listed 764d08faec4f"]
    del sums["sbom.json"]
    assert "sbom.json not listed" in host_verify.sha256sums_problems(sums, dict(sums), V)


def test_identity_sboms_are_expected_from_0_14_on():
    sboms = ["niobiumm-x86_64-unknown-linux-musl.cdx.json", "niobiumm-aarch64-unknown-linux-musl.cdx.json"]
    assert host_verify.required_assets("0.14.0-rc.5")[-2:] == sboms
    assert not set(sboms) & set(host_verify.required_assets("0.13.8"))
    problems = host_verify.sha256sums_problems({}, {}, "0.14.0")
    assert problems[-2:] == [f"{n} not listed" for n in sboms]


def test_sha256sums_that_do_not_parse_fail_loudly():
    with pytest.raises(Exception, match="does not parse"):
        host_verify.parse_sha256sums("nonsense line\n")


def test_starter_index_platforms_leave_out_attestations():
    assert host_verify.index_platforms(fx("starter-index-C2.json")) == {"linux/amd64", "linux/arm64"}
    with pytest.raises(Exception, match="not an image index"):
        host_verify.index_platforms(json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json"}))


def test_version_check_offers():
    body = json.dumps({"status": "breakfix_update_available", "security": None,
                       "breakfix": {"version": "0.13.6", "url": "u", "class": "breakfix"},
                       "latest": {"version": "0.13.6", "url": "u", "class": "breakfix"}, "blocked": None})
    assert host_verify.version_check_offers(body) == {"breakfix": "0.13.6", "latest": "0.13.6"}


def _host_opts(tmp_path, **over):
    opts = dict(version=V, repo="boxmunge/boxmunge", dir=str(tmp_path / "assets"), expect_commit=None,
                version_check_from=None)
    opts.update(over)
    return SimpleNamespace(**opts)


def test_release_view_and_tag_commit_through_a_fake_gh(tmp_path):
    box = FakeBox(tmp_path)
    box.answer("gh", "release", "view", f"v{V}", "--repo", "boxmunge/boxmunge", "--json",
               "assets,isDraft,isPrerelease,tagName", out=fx("release-view-B.json"))
    box.answer("git", "ls-remote", "https://github.com/boxmunge/boxmunge.git", f"refs/tags/v{V}", f"refs/tags/v{V}^{{}}",
               out=f"aaaa\trefs/tags/v{V}\n61b3db553bd9a9d7b91ddbf74ab0635092027519\trefs/tags/v{V}^{{}}\n")
    ctx = Ctx(_host_opts(tmp_path, expect_commit="61b3db55"), root=tmp_path, runner=box.runner)
    assert host_verify.check_release_view(ctx).status == PASS
    r = host_verify.check_tag_commit(ctx)
    assert r.status == PASS and r.line.endswith("61b3db553bd9a9d7b91ddbf74ab0635092027519")
    ctx = Ctx(_host_opts(tmp_path, expect_commit="8f4c4b55"), root=tmp_path, runner=box.runner)
    assert host_verify.check_tag_commit(ctx).status == FAIL


def test_sums_check_hashes_the_downloaded_files(tmp_path):
    box = FakeBox(tmp_path)
    assets = tmp_path / "assets"
    assets.mkdir()
    names = ["boxmunge-install.sh", f"boxmunge-{V}.tar.gz", "upgrade-notes.json", "sbom.json"]
    for n in names:
        (assets / n).write_text(n)
    (assets / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(n.encode()).hexdigest()}  {n}\n" for n in names))
    box.answer_prefix("gh", "release", "download")
    ctx = Ctx(_host_opts(tmp_path), root=tmp_path, runner=box.runner)
    assert host_verify.check_sums(ctx).status == PASS
    (assets / "sbom.json").write_text("tampered")
    assert host_verify.check_sums(Ctx(_host_opts(tmp_path), root=tmp_path, runner=box.runner)).status == FAIL


# --- the runner ---

def test_plan_skips_by_profile_flag_only_and_rejects_unknown_ids():
    reg = Registry()
    reg.check("A")(lambda ctx: passed("a"))
    reg.check("U", profiles=("upgrade",))(lambda ctx: passed("u"))
    reg.check("P", flag="probe-x")(lambda ctx: passed("p"))
    reasons = {c.id: r for c, r in reg.plan("fresh", set(), None, None)}
    assert reasons["A"] is None and "fresh profile" in reasons["U"] and "--probe-x" in reasons["P"]
    reasons = {c.id: r for c, r in reg.plan("upgrade", {"probe-x"}, ["P"], None)}
    assert reasons["P"] is None and reasons["A"] == "not selected (--only)"
    with pytest.raises(SystemExit):
        reg.plan("upgrade", set(), ["NOPE"], None)
    with pytest.raises(ValueError):
        reg.check("A")(lambda ctx: passed("again"))


def test_a_crashing_check_is_a_fail_with_its_traceback_kept(tmp_path):
    reg = Registry()

    def boom(ctx):
        """Crashes."""
        raise KeyError("checks")
    reg.check("BOOM")(boom)
    reg.check("OK")(lambda ctx: passed("fine"))
    rows = run_checks(reg.plan("upgrade", set(), None, None), Ctx(SimpleNamespace(), root=tmp_path), tmp_path)
    assert rows[0] == ("BOOM", Result(FAIL, "harness error: KeyError: 'checks'"))
    assert rows[1][1].status == PASS
    assert "Traceback" in (tmp_path / "BOOM.txt").read_text()
    write_summary(tmp_path, rows, {"tool": "t"})
    assert json.loads((tmp_path / "summary.json").read_text())["results"][0]["status"] == FAIL


def test_table_shape():
    table = format_table([("VERSION", passed("config/version 0.13.6")), ("THP", Result(SKIP, "x " * 200))])
    lines = table.splitlines()
    assert lines[0] == "ID      | STAT | EVIDENCE"
    assert lines[2] == "VERSION | PASS | config/version 0.13.6"
    assert lines[3].endswith("...")
    assert lines[-1] == "RESULT: 1 PASS, 0 FAIL, 1 SKIP"


def test_registries_hold_the_documented_ids():
    # Registration order (the table order) follows gate_check's imports; compare as sets.
    assert set(BOX.checks) == {
        "VERSION", "INSTALL-MARKED", "UPG-APPLY", "UPG-NO-ROLLBACK", "UPG-PROBATION", "TX-EXIT",
        "TX-COMPLETE", "TX-COSIGN", "TX-DASHBOARD", "TX-NO-ROLLBACK", "TX-INCOMPLETE", "TRACEBACK",
        "HEALTH-ROOT", "HEALTH-DEPLOY", "HEALTH-KEY-ROWS", "WORKER", "STARTER-PLATFORM",
        "EDGE-NET", "CADDY-PORTS", "UFW-RULES", "JOURNALD", "THP", "AIDE-DROPIN", "AIDE-PRIORITY",
        "AIDE-DB", "AIDE-REBASELINE", "AIDE-DB-KEPT", "AIDE-LEFTOVER", "AIDE-HEALTH-ROW", "CROWDSEC", "BUILD-WORKER-MEM", "CLIENT-IP"}
    assert list(HOST.checks) == ["REL-VIEW", "TAG-COMMIT", "SHA256SUMS", "COSIGN-SUMS", "COSIGN-INSTALLER",
                                 "STARTER-PLATFORMS", "STARTER-SIG", "VERSION-CHECK"]
    doc = (Path(__file__).resolve().parent.parent / "docs" / "development" / "GATE_HARNESS.md").read_text()
    for cid in [*BOX.checks, *HOST.checks]:
        assert f"`{cid}`" in doc, f"{cid} is not documented in GATE_HARNESS.md"


def test_gate_check_refuses_a_non_root_run(monkeypatch, capsys):
    monkeypatch.setattr(gate_check.os, "geteuid", lambda: 1000)
    assert gate_check.main(["--expect-version", V]) == 2
    assert "as root" in capsys.readouterr().err
    assert gate_check.main(["--list"]) == 0
    assert "CLIENT-IP" in capsys.readouterr().out


def test_client_ip_probe_names_a_device_with_no_ipv4(tmp_path):
    from gate_harness import checks_probe
    box = FakeBox(tmp_path)
    box.answer("ip", "-o", "route", "show", "default", out="default via 10.0.0.1 dev eth0 proto dhcp\n")
    box.answer("ip", "-4", "-o", "addr", "show", "dev", "eth0", out="")
    with pytest.raises(checks_probe.HarnessError, match="no IPv4 address on eth0"):
        checks_probe.check_client_ip(box.ctx(probe_client_ip=True))
    assert not any(c[:3] == ["ip", "netns", "add"] for c in box.calls)
