"""Pure parsing and evaluation of what the checks gather. No box access here:
every function takes text and returns plain data, so the unit tests feed it
excerpts of real gate evidence (tests/fixtures/gate/)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from gate_harness.core import HarnessError

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def clean_transcript(text: str) -> str:
    return ANSI.sub("", text).replace("\r", "")


# --- health ---------------------------------------------------------------

# Rows every gate expects OK on a rehearsal box. A missing row is a FAIL: a
# renamed check must be renamed here too, on purpose.
KEY_ROWS = (
    "docker", "caddy", "gate", "system-container", "config-drift", "upgrade-slot",
    "platform-files", "docker-userns", "caddy-ingress", "ipv6-edge", "ufw", "crowdsec",
    "crowdsec-bouncer", "crowdsec-firewall", "aide", "auditd", "sysctl", "timers",
    "build-account",
)


@dataclass
class Health:
    exit_code: int
    rows: dict[str, tuple[str, str]]  # name -> (status, detail)

    def named(self, status: str) -> list[str]:
        return [n for n, (s, _) in self.rows.items() if s == status]


def parse_health_json(text: str) -> Health:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise HarnessError(f"health --json printed something that is not JSON ({e})") from e
    rows = {c["name"]: (c["status"], c.get("detail") or "") for c in doc["checks"]}
    return Health(doc["exit_code"], rows)


def health_summary(h: Health) -> str:
    errs, warns = h.named("error"), h.named("warn")
    s = f"{len(h.rows)} rows, {len(errs)} ERR, {len(warns)} WARN"
    if errs:
        s += f"; ERR: {', '.join(errs)}"
    if warns:
        s += f"; WARN: {', '.join(warns)}"
    return s


# Rows that are `skip` by design while the dashboard UI is off (the default on a
# fresh box). Only that exact skip is accepted; any other status still fails.
UI_ROWS = ("gate", "caddy-ingress")
UI_OFF = "UI is not set up"


def key_row_problems(h: Health, rows: tuple[str, ...] = KEY_ROWS) -> list[str]:
    out = []
    for name in rows:
        if name not in h.rows:
            out.append(f"{name} missing")
        elif name in UI_ROWS and h.rows[name][0] == "skip" and UI_OFF in h.rows[name][1]:
            continue
        elif h.rows[name][0] != "ok":
            out.append(f"{name} {h.rows[name][0]}: {h.rows[name][1][:120]}")
    return out


# --- the operational log (logs/boxmunge.log, JSON lines) -------------------

APPLY = re.compile(r"^Apply (\S+) -> (\S+)$")
ROLLBACK_MSGS = ("rollback initiated", "interrupted upgrade rolled back")


def parse_log(text: str) -> tuple[list[dict], int]:
    """Entries in file order, and the count of lines that are not JSON."""
    entries, bad = [], 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            bad += 1
            continue
        if isinstance(entry, dict) and "ts" in entry and "msg" in entry:
            entries.append(entry)
        else:
            bad += 1
    return entries, bad


def _version_of(entry: dict) -> str | None:
    detail = entry.get("detail")
    return detail.get("version") if isinstance(detail, dict) else None


@dataclass
class UpgradeRecord:
    apply: dict | None
    from_version: str | None
    probation_entered: dict | None
    rollbacks: list[dict]
    probation_end: dict | None


def upgrade_record(entries: list[dict], version: str) -> UpgradeRecord:
    """What the log says about the last upgrade to `version`: the newest
    `Apply X -> version`, and the probation and rollback entries after it."""
    upgrade = [e for e in entries if e.get("component") == "upgrade"]
    applies = [(e, m) for e in upgrade if (m := APPLY.match(e["msg"])) and m.group(2) == version]
    if not applies:
        return UpgradeRecord(None, None, None, [], None)
    apply, match = max(applies, key=lambda pair: pair[0]["ts"])
    after = [e for e in upgrade if e["ts"] >= apply["ts"]]
    entered = next((e for e in after if e["msg"] == "probation entered"
                    and _version_of(e) == version), None)
    rollbacks = [e for e in after if (e["msg"] in ROLLBACK_MSGS or e["msg"].startswith("rolling back "))
                 and (_version_of(e) == version or version in e["msg"])]
    end = next((e for e in after if e["msg"].startswith("Probation ended early")
                or (e["msg"] == "probation passed" and _version_of(e) == version)), None)
    return UpgradeRecord(apply, match.group(1), entered, rollbacks, end)


def tracebacks_in_log(entries: list[dict], since: str) -> list[dict]:
    return [e for e in entries if e["ts"] >= since and "Traceback (most recent call last)"
            in json.dumps(e)]


# --- the upgrade or install transcript (the agent's capture) ---------------

COSIGN_LINE = "Cosign signature on SHA256SUMS verified (release-workflow identity)"


@dataclass
class Transcript:
    cosign: bool
    complete: str | None
    dashboard: str | None
    dashboard_failed: str | None
    rollback: list[str]
    incomplete: list[str]
    tracebacks: int
    applied_incomplete: str | None = None   # the WARN an upgrade prints, instead of the completion line, when install steps did not complete


def parse_transcript(text: str, version: str, profile: str) -> Transcript:
    text = clean_transcript(text)
    lines = text.splitlines()
    if profile == "upgrade":
        want = f"Upgrade to {version} complete, probation started"
    else:
        want = f"boxmunge {version} installed successfully"
    complete = next((ln.strip() for ln in lines if want in ln), None)
    dash = re.compile(rf"Dashboard updated from \S+ to {re.escape(version)}\.")
    dashboard = next((ln.strip() for ln in lines if dash.search(ln)), None)
    dash_fail = next((ln.strip() for ln in lines if re.search(r"Dashboard update from \S+ to \S+ failed", ln)), None)
    rollback = [ln.strip() for ln in lines if re.search(r"\bROLLBACK\b|Rollback (complete|PARTIAL)", ln)]
    incomplete = []
    warn = re.compile(rf"Upgrade to {re.escape(version)} is applied and on probation, but these install steps did not complete")
    applied_incomplete = next((ln.strip() for ln in lines if warn.search(ln)), None)
    for i, ln in enumerate(lines):
        if "Install not marked complete" in ln:
            incomplete.append(ln.strip())
        elif "fix each step below" in ln or warn.search(ln):
            # install.sh and the upgrade shim list each incomplete step as "  - <step>" below it.
            steps = []
            for nxt in lines[i + 1:]:
                if not re.match(r"^\s+- ", nxt):
                    break
                steps.append(nxt.strip())
            incomplete.extend(steps)
    return Transcript(COSIGN_LINE in text, complete, dashboard, dash_fail, rollback, incomplete,
                      text.count("Traceback (most recent call last)"), applied_incomplete)


# --- docker, network and firewall ------------------------------------------

def parse_docker_ports(text: str) -> set[tuple[str, str]]:
    """{("443/udp", "v6"), ...} from `docker port <container>`."""
    found = set()
    for m in re.finditer(r"(\d+/(?:tcp|udp)) -> (\[::\]|0\.0\.0\.0):\d+", text):
        found.add((m.group(1), "v6" if m.group(2) == "[::]" else "v4"))
    return found


def missing_ports(found: set[tuple[str, str]], http3: bool) -> list[str]:
    want = [("80/tcp", f) for f in ("v4", "v6")] + [("443/tcp", f) for f in ("v4", "v6")]
    if http3:
        want += [("443/udp", f) for f in ("v4", "v6")]
    return [f"{p} {f}" for p, f in want if (p, f) not in found]


def parse_ufw_allow(text: str) -> set[tuple[str, str]]:
    """{("443/udp", "v6"), ...}: the ALLOW rules from `ufw status`."""
    found = set()
    for ln in text.splitlines():
        m = re.match(r"^(\S+)( \(v6\))?\s+ALLOW(?: IN)?\s+Anywhere", ln)
        if m:
            found.add((m.group(1), "v6" if m.group(2) else "v4"))
    return found


def edge_network_problems(inspect_json: str, caddy: str = "boxmunge-caddy") -> tuple[list[str], str]:
    """Problems with `docker network inspect boxmunge-edge`, and a one-line
    description of what it is."""
    try:
        nets = json.loads(inspect_json)
    except json.JSONDecodeError as e:
        raise HarnessError(f"docker network inspect printed no JSON ({e})") from e
    if not nets:
        return ["boxmunge-edge does not exist"], "absent"
    net = nets[0]
    subnets = [c.get("Subnet", "") for c in (net.get("IPAM") or {}).get("Config") or []]
    v6 = [s for s in subnets if ":" in s]
    v4 = [s for s in subnets if "." in s]
    members = {c.get("Name"): c for c in (net.get("Containers") or {}).values()}
    problems = []
    if not net.get("EnableIPv6"):
        problems.append("EnableIPv6 is false")
    if not v6:
        problems.append("no IPv6 subnet")
    if not v4:
        problems.append("no IPv4 subnet")
    member = members.get(caddy)
    if member is None:
        problems.append(f"{caddy} is not attached")
    elif not (member.get("IPv6Address") or "").strip():
        problems.append(f"{caddy} has no IPv6 address on it")
    ip6 = (member or {}).get("IPv6Address", "")
    desc = f"EnableIPv6={net.get('EnableIPv6')} subnets={' '.join(subnets)} caddy6={ip6 or '-'}"
    return problems, desc


def caddy_client_ips(log_text: str, tag: str) -> list[tuple[str, str, str]]:
    """(user_agent, remote_ip, client_ip) of each access-log entry whose
    user agent carries `tag`. Caddy's access log is JSON on stdout."""
    out = []
    for raw in log_text.splitlines():
        if tag not in raw or not raw.lstrip().startswith("{"):
            continue
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            continue
        req = entry.get("request") or {}
        ua = entry.get("user_agent") or ""
        if tag in ua:
            out.append((ua, req.get("remote_ip", ""), req.get("client_ip", "")))
    return out


# --- host settings --------------------------------------------------------

def thp_mode(text: str) -> str:
    m = re.search(r"\[(\w+)\]", text)
    if not m:
        raise HarnessError(f"cannot read the THP mode from {text.strip()!r}")
    return m.group(1)


JOURNAL_CAP = re.compile(r"^\s*(System|Runtime)MaxUse=", re.M)


def operator_journal_caps(files: dict[str, str], dropin: str) -> list[str]:
    """Files other than boxmunge's drop-in that set a journal size cap."""
    return sorted(p for p, text in files.items() if p != dropin and JOURNAL_CAP.search(text))


def aide_include_regex(aide_conf: str, conf_dir: str = "/etc/aide/aide.conf.d") -> str | None:
    """The file-name regex of `@@x_include <conf_dir> <regex>` in aide.conf."""
    m = re.search(rf"^\s*@@x_include\s+{re.escape(conf_dir)}\s+(\S+)\s*$", aide_conf, re.M)
    return m.group(1) if m else None


AIDE_DOCKER = re.compile(rb"^/var/lib/(docker|containerd)(/|\s|$)", re.M)


def aide_docker_entries(db: bytes) -> dict[str, int]:
    counts = {"docker": 0, "containerd": 0}
    for m in AIDE_DOCKER.finditer(db):
        counts[m.group(1).decode()] += 1
    return counts


def systemd_props(text: str) -> dict[str, str]:
    props = {}
    for ln in text.splitlines():
        m = re.match(r"^\s*([A-Za-z]+)=(.*)$", ln)
        if m:
            props[m.group(1)] = m.group(2).strip()
    return props


def collection_states(listing_json: str) -> dict[str, str]:
    """{name: status} from `cscli collections list -o json`."""
    try:
        doc = json.loads(listing_json)
    except json.JSONDecodeError as e:
        raise HarnessError(f"cscli collections list printed no JSON ({e})") from e
    return {c["name"]: str(c.get("status", "")) for c in doc.get("collections") or []}


def mem_total_kib(meminfo: str) -> int:
    m = re.search(r"^MemTotal:\s+(\d+) kB", meminfo, re.M)
    if not m:
        raise HarnessError("no MemTotal in /proc/meminfo")
    return int(m.group(1))


def expected_build_memory(mem_kib: int) -> int:
    """Bytes: project_builder._memory_limit (half of MemTotal, 64 MB steps,
    512 MB floor)."""
    mb = int(mem_kib * 0.5) // 1024
    return max(512, mb // 64 * 64) * 1024 * 1024


def host_arch(uname_m: str) -> str:
    arch = uname_m.strip()
    mapping = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    if arch not in mapping:
        raise HarnessError(f"unknown machine type {arch!r}")
    return mapping[arch]
