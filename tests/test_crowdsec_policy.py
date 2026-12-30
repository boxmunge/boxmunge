"""CrowdSec policy: the operator allowlist and the gentler generic 401/403 tuning."""
from __future__ import annotations

import pytest
import yaml

from boxmunge import crowdsec_policy as cp
from boxmunge.config_values import crowdsec_problem

STOCK_PROFILES = ("name: default_ip_remediation\n#debug: true\nfilters:\n"
                  " - Alert.Remediation == true && Alert.GetScope() == \"Ip\"\n"
                  "decisions:\n - type: ban\n   duration: 4h\non_success: break\n")
HUB_TEXT = "# hub scenarios\ncapacity: 5\n"
ALLOW = ["203.0.113.7", "198.51.100.0/24"]


def _config(paths, **extra) -> None:
    paths.config_file.write_text(yaml.safe_dump(
        {"hostname": "box.example.com", **extra}))


SELF = "CrowdSec's allowlist for the box's own addresses"


@pytest.fixture
def box(paths, monkeypatch, tmp_path):
    cs = tmp_path / "crowdsec"
    (cs / "parsers" / "s02-enrich").mkdir(parents=True)
    (cs / "scenarios").mkdir()
    (cs / "profiles.yaml").write_text(STOCK_PROFILES)
    hub = tmp_path / "hub-http-generic-bf.yaml"
    hub.write_text(HUB_TEXT)
    (cs / "scenarios" / "http-generic-bf.yaml").symlink_to(hub)
    calls = []
    monkeypatch.setattr("boxmunge.crowdsec_self.box_addresses",
                        lambda p: (["203.0.113.10", "2001:db8::10"], "test"))
    monkeypatch.setattr(cp.subprocess, "run", lambda *a, **k: calls.append((a, k)))
    paths.cs, paths.calls, paths.hub = cs, calls, hub
    paths.allowlist = cs / "parsers" / "s02-enrich" / "boxmunge-operator-allowlist.yaml"
    paths.self_allowlist = cs / "parsers" / "s02-enrich" / "boxmunge-self-allowlist.yaml"
    paths.scenario = cs / "scenarios" / "http-generic-bf.yaml"
    return paths


def test_allowlist_splits_ips_and_ranges() -> None:
    text = cp.allowlist_text(cp.CrowdsecPolicy(("203.0.113.7", "198.51.100.0/24", "2001:db8::1/128")))
    doc = yaml.safe_load(text)
    assert doc["name"] == "boxmunge/operator-allowlist"
    assert doc["whitelist"]["ip"] == ["203.0.113.7", "2001:db8::1"]
    assert doc["whitelist"]["cidr"] == ["198.51.100.0/24"]
    assert cp.allowlist_text(cp.CrowdsecPolicy(())) is None


def test_apply_writes_all_three_and_reloads_once(box) -> None:
    _config(box, crowdsec={"allowlist": ALLOW})
    changed = cp.apply(box, crowdsec_dir=box.cs)
    assert changed == ["CrowdSec's operator allowlist", SELF, "the generic 401/403 ban length",
                       "the generic 401/403 threshold"]
    assert box.allowlist.read_text() == cp.allowlist_text(cp.CrowdsecPolicy(tuple(ALLOW)))
    assert box.scenario.read_text() == cp.scenario_file_text() and not box.scenario.is_symlink()
    assert box.hub.read_text() == HUB_TEXT
    assert cp.profiles_with_block("").startswith("# >>> boxmunge crowdsec tuning")
    assert (box.cs / "profiles.yaml").read_text() == cp.profiles_with_block(STOCK_PROFILES)
    assert [c[0][0] for c in box.calls] == [["systemctl", "try-reload-or-restart", "crowdsec"]]
    assert box.calls[0][1] == {"check": True, "timeout": 60}


def test_second_apply_changes_nothing_and_does_not_reload(box) -> None:
    _config(box, crowdsec={"allowlist": ALLOW})
    cp.apply(box, crowdsec_dir=box.cs)
    box.calls.clear()
    assert cp.apply(box, crowdsec_dir=box.cs) == []
    assert box.calls == []


def test_removing_the_block_removes_the_allowlist_file_but_keeps_the_tuning(box) -> None:
    _config(box, crowdsec={"allowlist": ALLOW})
    cp.apply(box, crowdsec_dir=box.cs)
    box.calls.clear()
    _config(box)
    assert cp.apply(box, crowdsec_dir=box.cs) == ["CrowdSec's operator allowlist"]
    assert box.self_allowlist.exists()
    assert not box.allowlist.exists()
    assert box.scenario.read_text() == cp.scenario_file_text()
    assert len(box.calls) == 1


def test_no_block_still_applies_the_tuning(box) -> None:
    _config(box)
    assert cp.apply(box, crowdsec_dir=box.cs) == [
        SELF, "the generic 401/403 ban length", "the generic 401/403 threshold"]
    assert not box.allowlist.exists()


def test_profiles_block_leaves_the_rest_byte_identical() -> None:
    edited = STOCK_PROFILES.replace("4h", "12h") + "# operator note\n\n"
    once = cp.profiles_with_block(edited)
    assert once.endswith(edited) and once.startswith(cp.BEGIN + "\n")
    assert "duration: 10m" in once and "boxmunge_generic_auth_short_ban" in once
    assert cp.profiles_with_block(once) == once
    assert cp.profiles_with_block("# head\n" + once) == "# head\n" + once
    assert cp.profiles_with_block(once.replace("10m", "1h")) == once


def test_profiles_with_half_a_block_raises() -> None:
    with pytest.raises(cp.CrowdsecPolicyError, match="end marker"):
        cp.profiles_with_block(cp.BEGIN + "\nname: x\n")


def test_profiles_not_utf8_raises_naming_the_file(box) -> None:
    _config(box)
    (box.cs / "profiles.yaml").write_bytes(b"name: \xff\xfe\n")
    with pytest.raises(cp.CrowdsecPolicyError, match="profiles.yaml is not valid UTF-8"):
        cp.apply(box, crowdsec_dir=box.cs)
    assert box.calls == [] and not box.allowlist.exists()


def test_missing_crowdsec_dir_raises_naming_the_path(box, tmp_path) -> None:
    _config(box)
    missing = tmp_path / "nope"
    with pytest.raises(cp.CrowdsecPolicyError, match=f"not installed.*{missing}"):
        cp.apply(box, crowdsec_dir=missing)


def test_missing_http_generic_bf_raises(box) -> None:
    _config(box, crowdsec={"allowlist": ALLOW})
    box.scenario.unlink()
    with pytest.raises(cp.CrowdsecPolicyError, match="http-generic-bf.yaml"):
        cp.apply(box, crowdsec_dir=box.cs)
    assert box.calls == []
    assert not box.allowlist.exists()
    assert (box.cs / "profiles.yaml").read_text() == STOCK_PROFILES


def test_failed_reload_puts_the_files_back_so_the_next_run_reloads(box, monkeypatch) -> None:
    _config(box, crowdsec={"allowlist": ALLOW})
    working = cp.subprocess.run

    def fail(*a, **k):
        raise cp.subprocess.CalledProcessError(1, "systemctl")
    monkeypatch.setattr(cp.subprocess, "run", fail)
    (box.cs / "profiles.yaml").chmod(0o640)
    for _ in range(2):
        with pytest.raises(cp.CrowdsecPolicyError, match="not applied.*put back.*systemctl restart crowdsec.*needs root"):
            cp.apply(box, crowdsec_dir=box.cs)
        assert not box.allowlist.exists() and not box.self_allowlist.exists()
        assert box.scenario.is_symlink() and box.scenario.read_text() == HUB_TEXT
        assert (box.cs / "profiles.yaml").read_text() == STOCK_PROFILES
        assert (box.cs / "profiles.yaml").stat().st_mode & 0o777 == 0o640
    monkeypatch.setattr(cp.subprocess, "run", working)
    assert len(cp.apply(box, crowdsec_dir=box.cs)) == 4 and len(box.calls) == 1


@pytest.mark.parametrize("stray", [cp.BEGIN, cp.END])
def test_profiles_with_one_marker_raises(stray) -> None:
    with pytest.raises(cp.CrowdsecPolicyError, match="only one of"):
        cp.profiles_with_block(STOCK_PROFILES + stray + "\n")


def test_scenario_regular_file_with_our_text_is_left_alone(box) -> None:
    _config(box)
    box.scenario.unlink()
    box.scenario.write_text(cp.scenario_file_text())
    assert "the generic 401/403 threshold" not in cp.apply(box, crowdsec_dir=box.cs)


def test_scenario_regular_file_with_other_text_is_overwritten(box) -> None:
    _config(box)
    box.scenario.unlink()
    box.scenario.write_text("capacity: 99\n")
    assert "the generic 401/403 threshold" in cp.apply(box, crowdsec_dir=box.cs)
    assert box.scenario.read_text() == cp.scenario_file_text()


def test_scenario_text_has_capacity_30_on_401_and_403_only() -> None:
    docs = list(yaml.safe_load_all(cp.scenario_file_text()))
    assert [(d["name"], d["capacity"]) for d in docs] == [
        ("crowdsecurity/http-generic-bf", 5),
        ("LePresidente/http-generic-401-bf", 30),
        ("LePresidente/http-generic-403-bf", 30)]


@pytest.mark.parametrize("value", [
    {"allowlist": ["0.0.0.0/0"]}, {"allowlist": ["::/0"]}, {"allowlist": ["10.0.0.0/8"]},
    {"allowlist": ["example.com"]}, {"allowlist": [7]}, {"allowlist": []}, 7, [],
    {"allowlist": ["203.0.113.7"], "x": 1}, {"allowlist": ["::ffff:0:0/96"]}, {"allowlist": ["fe80::1%eth0"]}])
def test_crowdsec_problem_refuses(value) -> None:
    assert '{allowlist: ["203.0.113.7", "2001:db8::/48"]}' in crowdsec_problem(value)


@pytest.mark.parametrize("entry", ["203.0.113.7/32", "198.51.0.0/16", "2001:db8::/48"])
def test_crowdsec_problem_accepts(entry) -> None:
    assert crowdsec_problem({"allowlist": [entry]}) is None


def test_host_bits_refused_naming_the_network() -> None:
    problem = crowdsec_problem({"allowlist": ["203.0.113.7/16"]})
    assert "host bits" in problem and "203.0.0.0/16" in problem


@pytest.mark.parametrize("entry", ["203.0.113.7", "203.0.113.7/32", "2001:db8::1"])
def test_single_addresses_are_not_host_bits(entry) -> None:
    assert crowdsec_problem({"allowlist": [entry]}) is None


def test_ipv4_mapped_single_address_says_to_give_the_ipv4_form() -> None:
    problem = crowdsec_problem({"allowlist": ["::ffff:203.0.113.7"]})
    assert "give the IPv4 form: 203.0.113.7" in problem and "every IPv4" not in problem
    assert "every IPv4" in crowdsec_problem({"allowlist": ["::ffff:0:0/96"]})


def test_bad_block_in_config_raises_policy_error(box) -> None:
    _config(box, crowdsec={"allowlist": ["0.0.0.0/0"]})
    with pytest.raises(cp.CrowdsecPolicyError, match="'crowdsec'"):
        cp.apply(box, crowdsec_dir=box.cs)


def test_the_box_itself_is_whitelisted_over_ipv6_as_over_ipv4(box) -> None:
    """[::1] reaches Caddy as the edge gateway; the box's own address as itself."""
    _config(box)
    cp.apply(box, crowdsec_dir=box.cs)
    doc = yaml.safe_load(box.self_allowlist.read_text())
    assert doc["name"] == "boxmunge/self-allowlist"
    assert doc["whitelist"]["ip"] == ["fd62:6d65:6467::1", "2001:db8::10"]


def test_a_box_that_cannot_tell_its_addresses_still_whitelists_the_gateway(box, monkeypatch) -> None:
    from boxmunge.box_addresses import BoxAddressError

    def none(paths):
        raise BoxAddressError("behind NAT")
    monkeypatch.setattr("boxmunge.crowdsec_self.box_addresses", none)
    _config(box)
    cp.apply(box, crowdsec_dir=box.cs)
    assert yaml.safe_load(box.self_allowlist.read_text())["whitelist"]["ip"] == ["fd62:6d65:6467::1"]
