# SPDX-License-Identifier: Apache-2.0
"""The MCP tools: name, description, input schema and handler of each."""

from typing import Any

from boxmunge.mcp_tools import (
    _tool_access_request,
    _tool_access_requests,
    _tool_access_whoami,
    _tool_agent_help,
    _tool_backup,
    _tool_certs_retry,
    _tool_check,
    _tool_domain,
    _tool_domains,
    _tool_identity_realms,
    _tool_identity_status,
    _tool_prod_deploy,
    _tool_handshake,
    _tool_health,
    _tool_inbox,
    _tool_log,
    _tool_promote,
    _tool_project_add,
    _tool_project_delete,
    _tool_project_list_mcp,
    _tool_restore,
    _tool_rollback,
    _tool_secrets,
    _tool_self_test,
    _tool_stage,
    _tool_status,
    _tool_supply_chain,
    _tool_supply_chain_approve,
    _tool_supply_chain_pin,
    _tool_supply_chain_trust,
    _tool_supply_chain_unpin,
    _tool_supply_chain_untrust,
    _tool_tls_log,
    _tool_unstage,
    _tool_upgrade,
    _tool_upgrade_check,
    _tool_upgrade_howto,
    _tool_validate,
)

_TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "prod_deploy",
        "description": "Deploy a project directly to production (skip staging).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "ref": {"type": "string", "description": "Git ref or bundle to deploy"},
                "dry_run": {"type": "boolean", "description": "Preview without applying"},
                "no_pull": {"type": "boolean", "description": "Build from the base images in "
                            "this box's local image store instead of checking their "
                            "registries for newer digests (when a registry is unreachable)"},
                "redeploy": {"type": "boolean", "description": "Deploy the installed "
                             "release again when the inbox has no new bundle"},
                "dns_pending": {"type": "boolean", "description": "Go ahead although "
                                "the hosts do not all point at this box yet (the site has "
                                "no valid certificate until they do)"},
            },
            "required": ["project"],
        },
        "handler": _tool_prod_deploy,
        "action": "project.deploy",
    },
    {
        "name": "stage",
        "description": "Stage a project alongside production for testing.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "ref": {"type": "string", "description": "Bundle to stage"},
                "dry_run": {"type": "boolean", "description": "Preview without applying"},
                "no_pull": {"type": "boolean", "description": "Build from the base images in "
                            "this box's local image store instead of checking their "
                            "registries for newer digests (when a registry is unreachable)"},
                "dns_pending": {"type": "boolean", "description": "Go ahead although "
                                "the hosts do not all point at this box yet (the site has "
                                "no valid certificate until they do)"},
            },
            "required": ["project"],
        },
        "handler": _tool_stage,
        "action": "project.stage",
    },
    {
        "name": "promote",
        "description": "Promote staging to production.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "dry_run": {"type": "boolean", "description": "Preview without applying"},
                "no_pull": {"type": "boolean", "description": "Build from the base images in "
                            "this box's local image store instead of checking their "
                            "registries for newer digests (when a registry is unreachable)"},
                "dns_pending": {"type": "boolean", "description": "Go ahead although "
                                "the hosts do not all point at this box yet (the site has "
                                "no valid certificate until they do)"},
            },
            "required": ["project"],
        },
        "handler": _tool_promote,
        "action": "project.promote",
    },
    {
        "name": "unstage",
        "description": "Tear down staging, leave production untouched.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "dry_run": {"type": "boolean", "description": "Preview without applying"},
            },
            "required": ["project"],
        },
        "handler": _tool_unstage,
    },
    {
        "name": "rollback",
        "description": "Rollback a project to the previous deployment. Destructive: requires confirm=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "confirm": {"type": "boolean", "description": "Must be true; rollback replaces the running deployment"},
            },
            "required": ["project", "confirm"],
        },
        "handler": _tool_rollback,
        "action": "project.rollback",
    },
    {
        "name": "check",
        "description": "Run health checks for a specific project.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "verbose": {"type": "boolean", "description": "Show detailed output"},
            },
            "required": ["project"],
        },
        "handler": _tool_check,
    },
    {
        "name": "backup",
        "description": "Create a backup snapshot for a project.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
            },
            "required": ["project"],
        },
        "handler": _tool_backup,
    },
    {
        "name": "restore",
        "description": "Restore a project from a backup snapshot. Destructive: requires confirm=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "snapshot": {"type": "string", "description": "Snapshot filename to restore"},
                "confirm": {"type": "boolean", "description": "Must be true; restore overwrites the project's data"},
            },
            "required": ["project", "confirm"],
        },
        "handler": _tool_restore,
        "action": "project.restore",
    },
    {
        "name": "validate",
        "description": "Validate a project's manifest and configuration.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
            },
            "required": ["project"],
        },
        "handler": _tool_validate,
    },
    {
        "name": "secrets",
        "description": "Manage project or host secrets (get, set, list, unset).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Arguments: e.g. ['set', 'myapp', 'KEY=VALUE']",
                },
            },
            "required": ["args"],
        },
        "handler": _tool_secrets,
    },
    {
        "name": "upgrade",
        "description": (
            "Upgrade the boxmunge platform through the root upgrade shim (signature check, "
            "venv swap, probation with automatic rollback). Without a version, installs the "
            "latest release; with one, that release, which must not be older than the installed "
            "version or blocklisted."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "version": {"type": "string", "description": "Release to install, e.g. 0.11.2"},
            },
        },
        "handler": _tool_upgrade,
    },
    {
        "name": "upgrade_howto",
        "description": (
            "What to change before and after a platform upgrade, on the box and in each "
            "project, from the target release's signed upgrade notes. Run it before "
            "upgrade_check and before any upgrade (agent-help upgrade)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "version": {"type": "string", "description": "Release to prepare for, "
                            "X.Y.Z (default: the newest; required when the box has "
                            "version checks off)"},
                "as_json": {"type": "boolean", "description": "Return JSON output"},
            },
        },
        "handler": _tool_upgrade_howto,
    },
    {
        "name": "upgrade_check",
        "description": (
            "Run the target release's own readiness check against this box and every "
            "project: PASS, BLOCKED or CAN'T VERIFY, per project. It can take several "
            "minutes (if the call times out, run upgrade-check in the deploy shell). "
            "Upgrade only on PASS; never force."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "version": {"type": "string", "description": "Release to check, X.Y.Z "
                            "(default: the newest; required when the box has version "
                            "checks off)"},
                "as_json": {"type": "boolean", "description": "Return JSON output"},
            },
        },
        "handler": _tool_upgrade_check,
    },
    {
        "name": "self_test",
        "description": "Run the canary self-test to verify platform integrity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "as_json": {"type": "boolean", "description": "Return JSON output"},
            },
        },
        "handler": _tool_self_test,
    },
    {
        "name": "health",
        "description": "Run platform-wide health checks and return structured results.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
        "handler": _tool_health,
    },
    {
        "name": "log",
        "description": "Query structured operational logs with filtering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Filter by project name"},
                "component": {"type": "string", "description": "Filter by component"},
                "level": {"type": "string", "description": "Filter by log level (info, warn, error)"},
                "since": {"type": "string", "description": "Duration filter, e.g. '1h', '7d', '30m'"},
                "tail": {"type": "integer", "description": "Number of recent entries to return"},
            },
        },
        "handler": _tool_log,
    },
    {
        "name": "domains",
        "description": "List every domain this box serves, with the project serving it "
                       "and whether it is production or staging.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Only this project's domains"},
            },
        },
        "handler": _tool_domains,
    },
    {
        "name": "domain",
        "description": "Which project serves a domain (exact host, or a wildcard host).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "format": "domain", "description": "The domain name"},
            },
            "required": ["name"],
        },
        "handler": _tool_domain,
    },
    {
        "name": "tls_log",
        "description": "One project's certificate entries (obtain, renew, ACME) from "
                       "Caddy's log; other projects' entries are filtered out.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "domain": {"type": "string",
                           "description": "Only entries about this one of its domains"},
                "since": {"type": "string",
                          "description": "How far back: '30m', '6h', '7d' (default 24h)"},
            },
            "required": ["project"],
        },
        "handler": _tool_tls_log,
    },
    {
        "name": "certs",
        "description": "certs retry <project>: ask Caddy again now for a project's missing certificates: DNS "
                       "preflight, at most once per 15 minutes on this box, a forced "
                       "Caddy reload (restarts pending issuance for every name on the "
                       "box that has no certificate; issued sites are untouched), then "
                       "up to 2 minutes of watching.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Project name"},
                "dns_pending": {"type": "boolean", "description": "Retry although the "
                                "hosts do not all point at this box yet"},
            },
            "required": ["project"],
        },
        "handler": _tool_certs_retry,
    },
    {
        "name": "identity_realms",
        "description": "Each application-identity realm on this box: state, auth host, "
                       "user count and member projects.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": _tool_identity_realms,
    },
    {
        "name": "identity_status",
        "description": "One project's identity: realm, realm state, roles, OIDC clients "
                       "(never their secrets) and brand, with any contrast advice.",
        "inputSchema": {"type": "object", "properties": {
            "project": {"type": "string", "format": "project", "description": "Project name"}},
            "required": ["project"]},
        "handler": _tool_identity_status,
    },
    {
        "name": "supply_chain",
        "description": "Each registry service's protection tier, approved digest and soak "
                       "state: Caddy and every project, or one project.",
        "inputSchema": {"type": "object", "properties": {
            "project": {"type": "string", "format": "project", "description": "Only this project"}}},
        "handler": _tool_supply_chain,
    },
    {
        "name": "supply_chain_pin",
        "description": "Hold a registry service at its approved digest: a newer digest "
                       "waits for supply_chain_approve. Runs as a job; waits for it.",
        "inputSchema": {"type": "object", "properties": {
            "project": {"type": "string", "format": "project", "description": "Project name"},
            "service": {"type": "string", "description": "A registry service"},
            "reason": {"type": "string", "description": "Why it is held; recorded"}},
            "required": ["project", "service", "reason"]},
        "handler": _tool_supply_chain_pin,
    },
    {
        "name": "supply_chain_unpin",
        "description": "Release a pin: the service is back under the first-seen cooldown.",
        "inputSchema": {"type": "object", "properties": {
            "project": {"type": "string", "format": "project", "description": "Project name"},
            "service": {"type": "string", "description": "The pinned service"}},
            "required": ["project", "service"]},
        "handler": _tool_supply_chain_unpin,
    },
    {
        "name": "supply_chain_approve",
        "description": "Apply a pinned service's soaked pending digest (each held service, "
                       "or the one named), with backup, health check and rollback. Runs as "
                       "a job; waits for it.",
        "inputSchema": {"type": "object", "properties": {
            "project": {"type": "string", "format": "project", "description": "Project name"},
            "service": {"type": "string", "description": "Only this held service"}},
            "required": ["project"]},
        "handler": _tool_supply_chain_approve,
    },
    {
        "name": "supply_chain_trust",
        "description": "Trust a publisher's keyless signing identity for one project: its "
                       "signed digests skip the cooldown. First follow agent-help rules, "
                       "'Trusting a publisher': search the publisher's reputation, confirm "
                       "the identity on its own docs or release workflow, name that one exact "
                       "identity (no wildcards), and write what you checked and where, with "
                       "the URLs, as the attestation. The project's covered images must "
                       "verify. Runs as a job; waits for it.",
        "inputSchema": {"type": "object", "properties": {
            "project": {"type": "string", "format": "project", "description": "Project name"},
            "publisher": {"type": "string", "description": "The publisher's name"},
            "issuer": {"type": "string", "description": "OIDC issuer URL, exactly"},
            "subject_regexp": {"type": "string",
                               "description": "One exact certificate subject: ^<identity, "
                                              "metacharacters escaped>$, or ^<workflow "
                                              "identity>@refs/tags/[^/@]+$"},
            "match_prefix": {"type": "string",
                             "description": "Repository prefix ending in / (ghcr.io/x/), or "
                                            "one full repository"},
            "source_repository": {"type": "string",
                                  "description": "GitHub Actions issuer only, and then "
                                                 "required: the GitHub repository "
                                                 "(owner/name) whose workflow signs"},
            "reason": {"type": "string", "description": "Why; recorded"},
            "attestation": {"type": "string",
                            "description": "40-2000 characters on one line: what you "
                                           "checked and where (https:// URLs); recorded, "
                                           "audited, sent to the operator"}},
            "required": ["project", "publisher", "issuer", "subject_regexp", "match_prefix",
                         "reason", "attestation"]},
        "handler": _tool_supply_chain_trust,
    },
    {
        "name": "supply_chain_untrust",
        "description": "Take back a project's publisher trust: its signed digests wait out "
                       "the cooldown again. Runs as a job; waits for it.",
        "inputSchema": {"type": "object", "properties": {
            "project": {"type": "string", "format": "project", "description": "Project name"},
            "id": {"type": "string", "description": "The trust's decision id"}},
            "required": ["project", "id"]},
        "handler": _tool_supply_chain_untrust,
    },
    {
        "name": "status",
        "description": "Show dashboard status of all projects, with any running an "
                       "autofix-patched image (fix it in the repo) or being patched.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
        "handler": _tool_status,
    },
    {
        "name": "inbox",
        "description": "List uploaded bundles in the inbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "format": "project", "description": "Filter by project name"},
            },
        },
        "handler": _tool_inbox,
    },
    {
        "name": "agent_help",
        "description": "Show agent-specific orientation and help topics.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic": {"type": "string", "description": "Help topic to show"},
            },
        },
        "handler": _tool_agent_help,
    },
    {
        "name": "project_add",
        "description": "Register a project name on this server.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "format": "project", "description": "Project name to register"},
            },
            "required": ["name"],
        },
        "handler": _tool_project_add,
    },
    {
        "name": "project_delete",
        "description": "Destructively delete a project: stop containers, remove files, deregister. Requires yes=true to skip confirmation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "format": "project", "description": "Project name to delete"},
                "yes": {"type": "boolean", "description": "Skip interactive confirmation"},
            },
            "required": ["name"],
        },
        "handler": _tool_project_delete,
    },
    {
        "name": "project_list",
        "description": "List all registered project names.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
        "handler": _tool_project_list_mcp,
    },
    {
        "name": "handshake",
        "description": "Return server version and compatibility info.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
        "handler": _tool_handshake,
    },
    {
        "name": "access_whoami",
        "description": "Show the key this session uses, the projects it may work on and until when.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": _tool_access_whoami,
    },
    {
        "name": "access_requests",
        "description": "List the requests for access this key's holder made, and what became of them.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": _tool_access_requests,
    },
    {
        "name": "access_request",
        "description": "Ask the owner for a new project key, for access to a project, or for a plugin's level "
                       "on one. It changes nothing until the owner approves it; no tool approves a request.",
        "inputSchema": {"type": "object", "properties": {
            "change": {"type": "string", "description": "key, project or plugin"},
            "name": {"type": "string", "description": "The project; for change plugin, the plugin"},
            "label": {"type": "string", "description": "For change key: a name for the key's holder"},
            "public_key": {"type": "string", "description": "For change key: the line in the .pub file. "
                           "Never a private key"},
            "observe": {"type": "boolean", "description": "For change key or project: reading only"},
            "expires": {"type": "string", "description": "For change key or project: when the access ends, as "
                        "30d, 12h or 2026-12-31"},
            "on_project": {"type": "string", "description": "For change plugin: the project"},
            "level": {"type": "string", "description": "For change plugin: observe, operate, manage or none"}},
            "required": ["change", "name"]},
        "handler": _tool_access_request,
    },
]

_DEFS_BY_NAME: dict[str, dict[str, Any]] = {d["name"]: d for d in _TOOL_DEFS}
