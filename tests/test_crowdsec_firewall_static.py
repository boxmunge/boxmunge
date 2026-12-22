"""Where CrowdSec's bans apply, and what its SSH scenarios read.

Static checks on bootstrap/crowdsec-firewall.sh's nftables tables and bouncer
config and on crowdsec-acquis.sh's sshd-session parser, with the helpers run
in bash. The runs on Debian 13 are in tests/integration/test_host_defences_trixie.py
(bans on a DNAT'd port) and tests/integration/test_crowdsec_caddy_trixie.py.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.test_host_defences_static import _function, _unit

REPO = Path(__file__).resolve().parents[1]
FIREWALL = (REPO / "bootstrap" / "crowdsec-firewall.sh").read_text()
ACQUIS = (REPO / "bootstrap" / "crowdsec-acquis.sh").read_text()


def _assignments(script: str, *names: str) -> str:
    """The script's own `NAME=value` lines for names, as a bash prelude."""
    lines = []
    for name in names:
        found = re.search(rf"^{name}=.*$", script, re.M)
        assert found, name
        lines.append(found.group(0))
    return "\n".join(lines) + "\n"


def _bash(body: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", 'fail() { echo "ERROR: $*" >&2; exit 1; }\n' + body],
                          capture_output=True, text=True, timeout=30, check=False)


# --- the ban tables -------------------------------------------------------------

def _rules(tmp_path: Path) -> str:
    # The function ends at the `}` a blank line follows: its heredoc closes
    # nftables blocks at the start of a line too.
    found = re.search(r"^write_rules\(\) {\n.*?^}\n(?=\n)", FIREWALL, re.M | re.S)
    assert found
    result = _bash(f"RULES={tmp_path}/rules.nft\n" + _function(FIREWALL, "install_if_changed")
                   + found.group(0) + "write_rules")
    assert result.returncode == 0, result.stderr
    return (tmp_path / "rules.nft").read_text()


def test_ban_tables_drop_on_input_and_forward_hooks(tmp_path) -> None:
    rules = _rules(tmp_path)
    for family, table, addr in (("ip", "crowdsec", "ipv4_addr"),
                                ("ip6", "crowdsec6", "ipv6_addr")):
        # Replaced whole in one transaction: declared first so the delete never fails.
        head = f"table {family} {table}\ndelete table {family} {table}\ntable {family} {table} {{\n"
        assert head in rules
        body = rules.split(head, 1)[1].split("\n}\n", 1)[0]
        assert f"    set {table}-blacklists {{\n        type {addr}\n        flags timeout\n" in body
        for hook in ("input", "forward"):
            assert (f"    chain {table}-{hook} {{\n"
                    f"        type filter hook {hook} priority filter; policy accept;\n"
                    f"        {family} saddr @{table}-blacklists counter drop\n") in body


def test_ban_tables_load_before_each_bouncer_start() -> None:
    service = _unit(FIREWALL, "\"${NFT_DROPIN}.tmp\" <<UNIT", "UNIT")
    assert service["ExecStartPre"] == "/usr/sbin/nft -f ${RULES}"
    assert "NFT_DROPIN=/etc/systemd/system/${UNIT}.service.d/boxmunge-nftables.conf" in FIREWALL
    assert "systemctl daemon-reload" in _function(FIREWALL, "write_nft_dropin")


def test_bouncer_restarts_when_anything_changed_or_the_tables_are_gone() -> None:
    main = FIREWALL[FIREWALL.index('[[ -f "${CONFIG}" ]] ||'):]
    restart = main.index('    systemctl restart "${UNIT}"')
    for step in ('config="$(write_bouncer_config)"', 'rules="$(write_rules)"',
                 'nft_dropin="$(write_nft_dropin)"'):
        assert main.index(step) < restart, step
    assert 'if [[ -n "${config}${rules}${nft_dropin}" ]] || ! both_hooks_drop; then' in main


@pytest.mark.parametrize(("before", "after", "out"), [
    (None, "new", "changed\n"),
    ("same", "same", ""),
    ("old", "new", "changed\n"),
])
def test_files_are_replaced_only_when_they_change(tmp_path, before, after, out) -> None:
    target = tmp_path / "f"
    if before is not None:
        target.write_text(before)
    (tmp_path / "f.tmp").write_text(after)
    result = _bash(_function(FIREWALL, "install_if_changed") + f"install_if_changed {target}")
    assert result.returncode == 0 and result.stdout == out
    assert target.read_text() == after and not (tmp_path / "f.tmp").exists()


# --- the bouncer's config -----------------------------------------------------------

def _local(tmp_path: Path, text: str, runs: int = 1) -> subprocess.CompletedProcess:
    local = tmp_path / "bouncer.yaml.local"
    local.write_text(text)
    # install(1) as the script calls it, without the chown a test cannot do.
    prelude = (_assignments(FIREWALL, "RULES", "BLOCK_BEGIN", "BLOCK_END") + f"LOCAL={local}\n"
               'install() { : > "${@: -1}"; chmod 600 "${@: -1}"; }\n'
               + _function(FIREWALL, "install_if_changed"))
    for _ in range(runs):
        result = _bash(prelude + _function(FIREWALL, "write_bouncer_config")
                       + "write_bouncer_config")
    return result


def test_bouncer_only_fills_the_sets_of_the_ban_tables(tmp_path) -> None:
    debian = "mode: nftables\napi_key: 0123abcd\n"       # what the package's postinst writes
    assert _local(tmp_path, debian).stdout == "changed\n"
    result = _local(tmp_path, (tmp_path / "bouncer.yaml.local").read_text())
    assert result.returncode == 0 and result.stdout == "", result.stderr   # stable
    text = (tmp_path / "bouncer.yaml.local").read_text()
    assert text.count("BEGIN boxmunge nftables hooks") == 1     # rewritten, not appended
    assert text.count("mode:") == 1
    config = yaml.safe_load(text)
    assert config["api_key"] == "0123abcd" and config["mode"] == "nftables"
    assert config["nftables"] == {
        "ipv4": {"enabled": True, "set-only": True, "table": "crowdsec"},
        "ipv6": {"enabled": True, "set-only": True, "table": "crowdsec6"},
    }
    rules = _rules(tmp_path)
    for key, table in (("blacklists_ipv4", "crowdsec"), ("blacklists_ipv6", "crowdsec6")):
        assert config[key] == f"{table}-blacklists"
        assert f"table {'ip6' if '6' in table else 'ip'} {table} {{\n    set {config[key]} {{" \
            in rules


def test_bouncer_config_refuses_an_operators_own_nftables_keys(tmp_path) -> None:
    result = _local(tmp_path, "api_key: x\nnftables:\n  ipv4:\n    table: mine\n")
    assert result.returncode == 1
    assert "sets nftables or blacklists_ipv4/6 itself" in result.stderr


@pytest.mark.parametrize("markers", [
    ["BEGIN"],                      # sed would delete from it to the end of the file
    ["END", "BEGIN"],
    ["BEGIN", "END", "BEGIN", "END"],
    ["END"],
])
def test_bouncer_config_refuses_unpaired_markers(tmp_path, markers) -> None:
    text = "api_key: x\n" + "".join(f"# {m} boxmunge nftables hooks\napi_url: u\n"
                                    for m in markers)
    result = _local(tmp_path, text)
    assert result.returncode == 1, result.stdout
    assert "does not hold exactly one" in result.stderr
    assert (tmp_path / "bouncer.yaml.local").read_text() == text


_INHERIT = _bash("shopt -s inherit_errexit").returncode == 0
_ORIGINAL = "mode: nftables\napi_key: 0123abcd\n"


def _write_with(tmp_path: Path, broken: str, shell_options: str) -> tuple[subprocess.CompletedProcess, str]:
    local = tmp_path / "bouncer.yaml.local"
    local.write_text(_ORIGINAL)
    body = (shell_options + _assignments(FIREWALL, "RULES", "BLOCK_BEGIN", "BLOCK_END")
            + f"LOCAL={local}\n" + _function(FIREWALL, "install_if_changed")
            + _function(FIREWALL, "write_bouncer_config") + broken
            + 'config="$(write_bouncer_config)"\necho REACHED\n')
    return _bash(body), local.read_text()


@pytest.mark.skipif(not _INHERIT, reason="this bash has no inherit_errexit (bash 4.4+)")
@pytest.mark.parametrize("broken", [
    'install() { return 1; }\n',                          # the .tmp cannot be made
    'cat() { return 1; }\n',                              # the block is not written
    'sed() { return 1; }\n',                              # LOCAL cannot be read
])
def test_a_failed_write_moves_nothing_into_place(tmp_path, broken) -> None:
    """The writers run in $(...): errexit must reach inside, or a partial .tmp
    would replace LOCAL and lose its api_key."""
    assert "\nset -euo pipefail\n" in FIREWALL and "\nshopt -s inherit_errexit\n" in FIREWALL
    result, after = _write_with(tmp_path, broken, "set -euo pipefail\nshopt -s inherit_errexit\n")
    assert result.returncode != 0 and "REACHED" not in result.stdout
    assert after == _ORIGINAL
    if broken.startswith("sed"):
        # Without inherit_errexit a partial file replaces LOCAL, its key gone:
        # the case this guards.
        result, after = _write_with(tmp_path, broken, "set -euo pipefail\n")
        assert "REACHED" in result.stdout and "api_key" not in after


# --- the install's checks -------------------------------------------------------------

def _ruleset(*hooks: str, set_ref: str = "@crowdsec-blacklists", op: str = "==",
             field: str = "saddr", tail: list | None = None) -> dict:
    """`nft -j -t list table ip crowdsec` as nftables 1.1.3 prints it, one
    `ip saddr @set counter drop` chain per hook (tail replaces counter, drop)."""
    items: list[dict] = [{"table": {"family": "ip", "name": "crowdsec"}}]
    for hook in hooks:
        items.append({"chain": {"table": "crowdsec", "name": f"c-{hook}", "type": "filter",
                                "hook": hook, "prio": 0, "policy": "accept"}})
        items.append({"rule": {"chain": f"c-{hook}", "expr": [
            {"match": {"op": op, "left": {"payload": {"protocol": "ip", "field": field}},
                       "right": set_ref}},
            *(tail if tail is not None else [{"counter": {"packets": 0}}, {"drop": None}])]}})
    return {"nftables": items}


@pytest.mark.parametrize(("ruleset", "rc"), [
    (_ruleset("input", "forward"), 0),
    (_ruleset("input"), 1),                       # the package's own table
    (_ruleset("forward"), 1),
    (_ruleset("input", "forward", set_ref="@other"), 1),
    (_ruleset("input", "forward", op="!="), 1),                 # ip saddr != @set drop
    (_ruleset("input", "forward", field="daddr"), 1),
    (_ruleset("input", "forward", tail=[{"accept": None}]), 1),  # not a drop
    (_ruleset("input", "forward", tail=[{"counter": {}}, {"drop": None}, {"log": {}}]), 1),
])
def test_install_requires_drops_on_both_hooks(tmp_path, ruleset, rc) -> None:
    (tmp_path / "table.json").write_text(json.dumps(ruleset))
    result = _bash(f"set -o pipefail\nnft() {{ cat {tmp_path}/table.json; }}\n"
                   + _function(FIREWALL, "hooks_drop") + "hooks_drop ip crowdsec crowdsec-blacklists")
    assert result.returncode == rc, result.stderr


def test_install_checks_both_hooks_then_that_a_ban_reaches_the_set() -> None:
    main = FIREWALL[FIREWALL.index('    systemctl restart "${UNIT}"'):]
    assert main.index("both_hooks_drop || fail") < main.index("ban_reaches_set || fail")
    probe = _function(FIREWALL, "ban_reaches_set")
    assert "PROBE_IP=192.0.2.1\n" in FIREWALL                  # TEST-NET-1
    assert 'nft get element ip crowdsec crowdsec-blacklists "{ ${PROBE_IP} }"' in probe
    assert probe.index("add_probe_ban") < probe.index("decisions delete")


def _probe(tmp_path: Path, replies: list[tuple[int, str]], seconds: int = 30) -> subprocess.CompletedProcess:
    """add_probe_ban against a cscli that answers with replies in turn (the last repeats)."""
    (tmp_path / "n").write_text("0")
    cases = "\n".join(f'{i}) echo "{msg}" >&2; return {rc};;' for i, (rc, msg) in enumerate(replies))
    body = (f"PROBE_IP=192.0.2.1\nMACHINE_AUTH_SECONDS={seconds}\nn={tmp_path}/n\n"
            "sleep() { SECONDS=$((SECONDS + $1)); }\n"
            f"cscli() {{ local i=$(<$n); echo $((i+1)) > $n; case $(( i > {len(replies) - 1} ? {len(replies) - 1} : i )) in\n"
            f"{cases}\nesac; }}\n" + _function(FIREWALL, "add_probe_ban") + "add_probe_ban")
    return _bash(body)


AUTH = "API error: incorrect Username or Password"


def test_a_machine_login_refusal_is_retried_until_it_clears(tmp_path) -> None:
    result = _probe(tmp_path, [(1, AUTH), (1, AUTH), (0, "")])
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "n").read_text().strip() == "3"
    assert "waiting up to 30s" in result.stdout


def test_a_machine_login_refusal_that_persists_fails_after_the_bound(tmp_path) -> None:
    result = _probe(tmp_path, [(1, AUTH)], seconds=10)
    assert result.returncode == 1
    assert (tmp_path / "n").read_text().strip() == "6"          # 0, 2, ... 10 seconds
    assert "still refused its machine login after 10s" in result.stderr
    assert AUTH in result.stderr


def test_any_other_cscli_error_is_not_retried(tmp_path) -> None:
    result = _probe(tmp_path, [(1, "connection refused"), (0, "")])
    assert result.returncode == 1
    assert (tmp_path / "n").read_text().strip() == "1"
    assert "connection refused" in result.stderr


# --- sshd-session --------------------------------------------------------------------

def test_sshd_session_parser_hands_its_lines_to_the_sshd_parser() -> None:
    body = ACQUIS.split("\"${SSHD_PARSER}.tmp\" <<'YAML'\n", 1)[1].split("\nYAML\n", 1)[0]
    doc = yaml.safe_load(body)
    # A stage drops every event no node of it takes, so this node takes all.
    assert doc["filter"] == "true" and doc["onsuccess"] == "next_stage"
    assert doc["statics"] == [{
        "parsed": "program",
        "expression": "evt.Parsed.program == 'sshd-session' ? 'sshd' : evt.Parsed.program",
    }]


def test_sshd_session_stage_runs_between_syslog_and_the_hub_parsers() -> None:
    path = re.search(r"^SSHD_PARSER=(\S+)$", ACQUIS, re.M).group(1)
    stage = Path(path).parent.name
    assert path.startswith("/etc/crowdsec/parsers/")
    assert sorted(["s00-raw", "s01-parse", "s02-enrich", stage]) \
        == ["s00-raw", stage, "s01-parse", "s02-enrich"]
    assert ACQUIS.index("\nwrite_sshd_parser\n") < ACQUIS.index("\nrestart_and_verify\n")


def test_acquis_verifies_sshd_journal_and_ssh_scenarios() -> None:
    verify = _function(ACQUIS, "verify_sshd")
    assert 'logged_since "${OFFSET}" "${SSHD_JOURNAL}"' in verify
    assert ("boxmunge/sshd-session crowdsecurity/sshd-logs crowdsecurity/ssh-bf" in verify)
    assert "fail " not in verify                  # reports and returns; the caller exits 3
    # Only after Caddy's side is checked: exit 3 tells install.sh Caddy is read.
    assert ACQUIS.endswith("\nrestart_and_verify\n"
                           "# Exit 3: Caddy is read (install.sh still applies the crowdsec block),"
                           " sshd is not.\nverify_sshd || exit 3\n")
    assert "SSHD_JOURNAL" not in _function(ACQUIS, "restart_and_verify")
    assert "sshd-session[" in ACQUIS and "Failed password for invalid user" in ACQUIS
    pattern = re.search(r"^SSHD_JOURNAL='(.*)'$", ACQUIS, re.M).group(1)
    # What CrowdSec 1.4.6 logs when it starts crowdsec.sh's journalctl source.
    logged = ('level=info msg="Running journalctl command: /usr/bin/journalctl [journalctl '
              '--follow -n 0 _SYSTEMD_UNIT=ssh.service]" type=journalctl')
    assert re.search(pattern, logged)
    assert not re.search(pattern, logged.replace("ssh.service", "sshd.service"))


@pytest.mark.parametrize(("out", "rc"), [
    ("├ s01-boxmunge\n|  └ 🟢 boxmunge/sshd-session\n|  └ 🟢 crowdsecurity/sshd-logs\n"
     "├-------- parser success 🟢\n  ├ 🟢 crowdsecurity/ssh-bf\n", 0),
    ("|  └ 🔴 crowdsecurity/sshd-logs\n├-------- parser failure 🔴\n", 1),
    ("|  └ 🟢 crowdsecurity/sshd-logs\n├-------- parser success 🟢\n", 1),   # no scenario
])
def test_explain_takes_requires_every_named_item(tmp_path, out, rc) -> None:
    (tmp_path / "out").write_text(out)
    body = (f"cscli() {{ cat {tmp_path}/out; }}\n" + _function(ACQUIS, "explain_takes")
            + "explain_takes syslog line boxmunge/sshd-session crowdsecurity/sshd-logs "
              "crowdsecurity/ssh-bf")
    result = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=30,
                            check=False)
    assert result.returncode == rc, result.stdout


@pytest.mark.parametrize("rc", [0, 1])
def test_explain_takes_leaves_no_dump_files(tmp_path, rc) -> None:
    """Gate A8: cscli explain left bucket-dump.yaml, bucketpour-dump.yaml and
    parser-dump.yaml in /tmp. It runs in a private directory, removed after."""
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    (tmp_path / "out").write_text("|  └ 🟢 x\n├-------- parser success 🟢\n")
    fake = (f'cscli() {{ echo "$TMPDIR" > {tmp_path}/seen; '
            'for f in bucket-dump.yaml bucketpour-dump.yaml parser-dump.yaml; do '
            ': > "$TMPDIR/$f"; : > "./$f"; done; '
            f'cat {tmp_path}/out; return {rc}; }}\n')
    body = fake + _function(ACQUIS, "explain_takes") + "explain_takes syslog line x"
    result = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=30, check=False,
                            env={"PATH": "/usr/bin:/bin", "TMPDIR": str(tmp)}, cwd=tmp_path)
    assert result.returncode == rc, result.stdout + result.stderr
    seen = (tmp_path / "seen").read_text().strip()
    assert seen.startswith(f"{tmp}/boxmunge-cscli-explain.")
    assert list(tmp.iterdir()) == [], "the private directory and its dumps are gone"
    assert not list(tmp_path.glob("*-dump.yaml")), "nothing written to the caller's directory"
