# SPDX-License-Identifier: Apache-2.0
"""Per-service hostile-key rules for user compose files.

Compose's multi-file merge lets some user keys win over boxmunge's overlay
(privileged/pid/network_mode/userns_mode/ipc/cgroup overwrite;
cap_add/volumes/security_opt/devices/device_cgroup_rules extend). Each
rule here inspects one service mapping and reports the keys that would
defeat the default hardening. Values are normalised before comparison
(case, whitespace, `CAP_` prefixes, `=` versus `:` separators) and flags
that must be booleans are type-checked strictly, so a quoted `"true"`
cannot slip past a check written for `true`.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, NamedTuple

from boxmunge.capabilities import is_denied_cap, normalise_cap
from boxmunge.compose_mounts import check_volumes
from boxmunge.paths import BoxPaths

HARDENING_ADVICE = (
    "defeats boxmunge hardening; remove it or set security.profile: off "
    "with reason"
)


class Finding(NamedTuple):
    """One offending key on one service. `advice` completes the sentence
    `service <svc>: <key> = <value> <advice>`."""
    key: str
    value: str
    advice: str = HARDENING_ADVICE
    relaxable: bool = True  # False: refused under `profile: off` too
    # True: refused since 0.12 only; an installed release keeps starting with
    # it, alerted (compose_validate's lenient_values), until its next deploy.
    tolerated: bool = False


# Keys that Docker reads as booleans. A non-boolean value (for example the
# string "true") is rejected outright rather than interpreted.
_STRICT_BOOL_KEYS: tuple[str, ...] = ("privileged", "read_only", "init")

# Namespace keys: the value `host` shares the host's namespace. Joining
# another container's namespace (`container:<name>`, a network by name) is
# an isolation question, answered in compose_isolation. userns_mode is not
# here: namespace_refusals refuses it outright.
_NAMESPACE_KEYS: tuple[str, ...] = ("pid", "ipc", "network_mode", "uts", "cgroup")

_SECCOMP_DEFAULTS: frozenset[str] = frozenset({"runtime/default", "builtin"})
# The only AppArmor profile a project may name: Docker's own, the one its
# containers get anyway. boxmunge's profiles (bootstrap/apparmor.sh) are the
# platform containers'. Any other loaded profile could be an application's
# `flags=(unconfined)` one (AppArmor 4 ships several), so it is refused.
_APPARMOR_ALLOWED: frozenset[str] = frozenset({"docker-default"})
# no-new-privileges may only be switched on: bare, or `true`.
_NNP_ON: frozenset[str | None] = frozenset({None, "true"})


def _check_strict_bools(svc: dict[str, Any]) -> list[Finding]:
    hits: list[Finding] = []
    for key in _STRICT_BOOL_KEYS:
        if key not in svc:
            continue
        value = svc[key]
        if not isinstance(value, bool):
            hits.append(Finding(
                key, repr(value),
                "is not a boolean; write an unquoted true or false "
                "(boxmunge does not guess what a quoted value means)",
            ))
        elif key == "privileged" and value is True:
            hits.append(Finding("privileged", "true"))
    return hits


def _check_namespaces(svc: dict[str, Any]) -> list[Finding]:
    hits: list[Finding] = []
    for key in _NAMESPACE_KEYS:
        if key not in svc:
            continue
        raw = svc[key]
        if not isinstance(raw, str):
            hits.append(Finding(
                key, repr(raw), "must be a string; remove it or quote the value",
            ))
            continue
        if raw.strip().lower() == "host":
            hits.append(Finding(key, raw))
    return hits


# A remapped daemon refuses these outright (privileged, host pid and host
# network fail at create; host ipc fails at runc's mqueue mount), so on a
# remapped box profile: off cannot relax them.
_HOST_ONLY_UNDER_REMAP: dict[str, str] = {
    "pid": "process", "network_mode": "network", "ipc": "IPC"}

_USERNS_ADVICE = (
    "is not allowed: every project runs in the daemon's user namespace, and "
    "leaving it (userns_mode: host) runs the service's root as real host root on "
    "a remapped box. Remove it (not relaxed by profile: off)")
_REMAP_ADVICE = (
    "cannot run on this box: its Docker daemon remaps user namespaces, which "
    "refuses {what}. Remove it (not relaxed by profile: off); a service that "
    "needs it cannot run on a remapped box")


def namespace_refusals(svc: dict[str, Any], *, remapped: bool) -> list[Finding]:
    """Findings profile: off does not relax: userns_mode with any value, and,
    on a remapped box, privileged and host pid, network_mode and ipc."""
    hits: list[Finding] = []
    if "userns_mode" in svc:
        hits.append(Finding("userns_mode", repr(svc["userns_mode"]), _USERNS_ADVICE))
    if not remapped:
        return hits
    if svc.get("privileged") is True:
        hits.append(Finding("privileged", "true", _REMAP_ADVICE.format(what="privileged mode")))
    for key, what in _HOST_ONLY_UNDER_REMAP.items():
        raw = svc.get(key)
        if isinstance(raw, str) and raw.strip().lower() == "host":
            hits.append(Finding(key, raw, _REMAP_ADVICE.format(
                what=f"sharing the host's {what} namespace")))
    return hits


def _check_devices(svc: dict[str, Any]) -> list[Finding]:
    """Any `devices`, `device_cgroup_rules`, `gpus` or reserved device
    grants host devices."""
    deploy = svc.get("deploy")
    resources = deploy.get("resources") if isinstance(deploy, dict) else None
    reservations = resources.get("reservations") if isinstance(resources, dict) else None
    candidates = {key: svc.get(key) for key in ("devices", "device_cgroup_rules", "gpus")}
    if isinstance(reservations, dict):
        candidates["deploy.resources.reservations.devices"] = reservations.get("devices")
    hits: list[Finding] = []
    for key, entries in candidates.items():
        if isinstance(entries, list) and entries:
            hits.append(Finding(key, str(entries[0])))
        elif isinstance(entries, str) and entries:
            hits.append(Finding(key, entries))
    return hits


_API_SOCKET_ADVICE = (
    "hands the container the Docker daemon's API, which can start privileged "
    "containers with any host path mounted; remove it (boxmunge runs the "
    "project's containers itself), or set security.profile: off with reason"
)

_PRIVILEGED_HOOK_ADVICE = (
    "runs the hook with full privileges, regaining every capability the "
    "hardening drops; remove privileged: (hooks run with the service's own "
    "privileges), or set security.profile: off with reason"
)


def _check_daemon_access(svc: dict[str, Any]) -> list[Finding]:
    """`use_api_socket` mounts the daemon socket without a volume entry."""
    value = svc.get("use_api_socket")
    if value is None or value is False:
        return []
    return [Finding("use_api_socket", repr(value), _API_SOCKET_ADVICE)]


def _hook_entries(svc: dict[str, Any]) -> list[tuple[str, Any]]:
    """Every lifecycle hook as (label, hook): post_start, pre_stop, and the
    `exec` hook of `develop.watch` sync+exec rules."""
    hooks: list[tuple[str, Any]] = []
    for key in ("post_start", "pre_stop"):
        entries = svc.get(key)
        if isinstance(entries, list):
            hooks += [(f"{key}[{i}]", hook) for i, hook in enumerate(entries)]
    develop = svc.get("develop")
    watch = develop.get("watch") if isinstance(develop, dict) else None
    if isinstance(watch, list):
        hooks += [
            (f"develop.watch[{i}].exec", rule.get("exec"))
            for i, rule in enumerate(watch)
            if isinstance(rule, dict) and "exec" in rule
        ]
    return hooks


def _check_hooks(svc: dict[str, Any]) -> list[Finding]:
    hits: list[Finding] = []
    for label, hook in _hook_entries(svc):
        value = hook.get("privileged") if isinstance(hook, dict) else None
        if value is not None and value is not False:
            hits.append(Finding(f"{label}.privileged", repr(value), _PRIVILEGED_HOOK_ADVICE))
    return hits


def _check_cgroup_parent(svc: dict[str, Any]) -> list[Finding]:
    """Reject absolute or traversing cgroup_parent; flat names are allowed."""
    val = svc.get("cgroup_parent")
    if isinstance(val, str) and val and (val.startswith("/") or ".." in val):
        return [Finding("cgroup_parent", val)]
    return []


def _split_security_opt(entry: str) -> tuple[str, str | None]:
    """Split `key:value` or `key=value` (Docker accepts both)."""
    lowered = entry.strip().lower()
    cut = min((i for i in (lowered.find(":"), lowered.find("=")) if i >= 0),
              default=-1)
    if cut < 0:
        return lowered, None
    return lowered[:cut].strip(), lowered[cut + 1:].strip()


def _security_opt_problem(entry: str) -> tuple[str, bool] | None:
    """(advice, refused only since 0.12) for a security_opt entry, or None
    for one on the allowlist (no-new-privileges on, Docker's default seccomp
    and AppArmor profiles). Unknown keys are refused."""
    lowered = entry.lower()
    key, value = _split_security_opt(entry)
    if "unconfined" in lowered:
        return HARDENING_ADVICE, False
    if key == "label" and value == "disable":
        return HARDENING_ADVICE, False
    if key == "label":
        # type:spc_t runs unconfined; user/role/level change the identity
        # the policy confines, which boxmunge cannot verify.
        return ("sets the container's SELinux label, which can run it unconfined "
                "or under another identity; remove it or set security.profile: off "
                "with reason"), False
    if key == "no-new-privileges":
        if value == "false":
            return HARDENING_ADVICE, False
        return None if value in _NNP_ON else (HARDENING_ADVICE, True)
    if key == "seccomp" and value not in _SECCOMP_DEFAULTS:
        return ("replaces Docker's default seccomp profile with a custom one, "
                "which boxmunge cannot verify; remove it"), False
    if key == "seccomp":
        return None
    if key == "apparmor":
        if value in _APPARMOR_ALLOWED:
            return None
        return ("names an AppArmor profile other than docker-default, which may run "
                "the container unconfined (AppArmor ships flags=(unconfined) "
                "application profiles); remove it, or set security.profile: off "
                "with reason"), True
    # writable-cgroups=true and any option boxmunge does not know: only the
    # ones above are understood, so anything else is refused, not trusted.
    return ("is not a security_opt boxmunge allows (only no-new-privileges, "
            "seccomp=runtime/default and apparmor=docker-default); remove it, or "
            "set security.profile: off with reason"), True


def _check_security_opt(svc: dict[str, Any]) -> list[Finding]:
    sec_opt = svc.get("security_opt")
    if not isinstance(sec_opt, list):
        return []
    hits: list[Finding] = []
    for entry in sec_opt:
        if not isinstance(entry, str):
            continue
        problem = _security_opt_problem(entry)
        if problem is not None:
            advice, since_0_12 = problem
            hits.append(Finding("security_opt", entry, advice, tolerated=since_0_12))
    return hits


def _check_cap_add(svc: dict[str, Any]) -> list[Finding]:
    cap_add = svc.get("cap_add")
    if not isinstance(cap_add, list):
        return []
    return [
        Finding("cap_add", cap, tolerated=normalise_cap(cap) == "SYS_TIME")
        for cap in cap_add
        if isinstance(cap, str) and is_denied_cap(cap)
    ]


def _check_build(svc: dict[str, Any]) -> list[Finding]:
    """Build steps run in their own container: keep it off the host network
    and unprivileged, like the service itself."""
    build = svc.get("build")
    if not isinstance(build, dict):
        return []
    hits: list[Finding] = []
    network = build.get("network")
    if isinstance(network, str) and network.strip().lower() == "host":
        hits.append(Finding(
            "build.network", network,
            "lets build steps reach services listening on the host; remove it",
        ))
    if build.get("privileged") is not None and build.get("privileged") is not False:
        hits.append(Finding("build.privileged", repr(build.get("privileged"))))
    if build.get("entitlements"):
        hits.append(Finding(
            "build.entitlements", repr(build["entitlements"]),
            "grants build steps privileges beyond an ordinary container "
            "(network.host, security.insecure); remove it, or set "
            "security.profile: off with reason",
        ))
    return hits


# Log drivers that keep the output on the box (or drop it), and the options
# they may take. Every other driver runs in the Docker daemon (root, the
# host's network namespace) and sends the container's output where its
# options say. The rotation is capped: the daemon accepts any max-size.
_LOG_DRIVERS = frozenset({"json-file", "local", "none"})
_LOG_OPTIONS = frozenset({"max-size", "max-file", "compress", "tag", "labels",
                          "labels-regex", "env", "env-regex", "mode", "max-buffer-size"})
LOG_MAX_SIZE = "50m"
_LOG_MAX_SIZE_BYTES = 50_000_000
LOG_MAX_FILES = 10
_SIZE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?) ?([kmgtp]?)i?b?", re.IGNORECASE)
_LOGGING_ADVICE = (
    "is not a logging setting boxmunge allows: only the json-file, local and none "
    f"drivers, with max-size (at most {LOG_MAX_SIZE}), max-file (at most "
    f"{LOG_MAX_FILES}), compress, tag, labels, labels-regex, env, env-regex, mode and "
    "max-buffer-size. Other drivers are run by the Docker daemon on the host and send "
    "the output where their options say. Remove it, or ship logs from a service of "
    "the project (not relaxed by profile: off)"
)


def _size_bytes(value: Any) -> float | None:
    """A Docker size (`50m`, `10MB`, `1024`), in bytes, read as Docker reads a
    log driver's max-size: decimal units (50m is 50,000,000). None for
    anything else."""
    match = _SIZE_RE.fullmatch(str(value).strip())
    if match is None:
        return None
    return float(match.group(1)) * 1000 ** "_kmgtp".index(match.group(2).lower() or "_")


def _log_option_ok(key: str, value: Any) -> bool:
    if key == "max-size":
        size = _size_bytes(value)
        return size is not None and 0 < size <= _LOG_MAX_SIZE_BYTES
    if key == "max-file":
        text = str(value).strip()
        return text.isascii() and text.isdigit() and 1 <= int(text) <= LOG_MAX_FILES
    return key in _LOG_OPTIONS


def _log_finding(key: str, value: Any) -> Finding:
    """Refused since 0.12 under every profile: an installed release keeps
    starting, alerted, until its next deploy."""
    return Finding(key, repr(value), _LOGGING_ADVICE, relaxable=False, tolerated=True)


def _check_logging(svc: dict[str, Any]) -> list[Finding]:
    logging = svc.get("logging")
    if logging is None:
        return []
    if not isinstance(logging, dict):
        return [_log_finding("logging", logging)]
    hits: list[Finding] = []
    driver = logging.get("driver")
    if driver is not None and driver not in _LOG_DRIVERS:
        hits.append(_log_finding("logging.driver", driver))
    options = logging.get("options")
    if options is not None and not isinstance(options, dict):
        hits.append(_log_finding("logging.options", options))
    elif options:
        hits += [_log_finding(f"logging.options.{key}", value)
                 for key, value in options.items() if not _log_option_ok(str(key), value)]
    return hits


# What a start may do with a service's image: use the local one, or (a
# deploy's pull of a missing one aside) nothing else.
_START_PULL_POLICIES = frozenset({"missing", "if_not_present", "never"})


def pull_policy_problem(svc_name: str, svc: dict[str, Any]) -> str | None:
    """Why a service's `pull_policy` cannot stand, or None. `always`, a
    period (`daily`, `every_12h`) or `build` would have every start pull or
    build an image no deploy scanned or decided users for; boxmunge's
    starts run local images only, so the policy would be silently not
    applied instead."""
    policy = svc.get("pull_policy")
    if policy is None or (isinstance(policy, str) and policy in _START_PULL_POLICIES):
        return None
    what = "build" if policy == "build" else "pull"
    return (f"service {svc_name}: pull_policy: {policy} would {what} a new image at every "
            f"start, one no deploy scanned or decided users for. Remove it: a deploy builds "
            f"and pulls what the release needs, and container-update takes new registry "
            f"images")


_RULES = (
    _check_strict_bools, _check_namespaces, _check_devices, _check_daemon_access,
    _check_hooks, _check_cgroup_parent, _check_security_opt, _check_cap_add,
    _check_build, _check_logging,
)


def service_findings(
    svc: dict[str, Any], base_dir: Path, paths: BoxPaths, roots: tuple[Path, ...],
) -> list[Finding]:
    """Return every hostile key on one service, in rule order."""
    findings: list[Finding] = []
    for rule in _RULES:
        findings.extend(rule(svc))
    findings.extend(
        Finding("volumes", entry, advice, relaxable)
        for entry, advice, relaxable in check_volumes(svc, base_dir, paths, roots)
    )
    return findings
