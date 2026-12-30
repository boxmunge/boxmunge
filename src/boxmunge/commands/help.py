"""Help and agent-help commands."""

import sys

from boxmunge.commands.usage import USAGE, usage_for

HELP_TEXT = """\
boxmunge — minimalist, agent-friendly VPS hosting framework

Usage: boxmunge <command> [options]

Host operations:
  help [command]          Show help (this text, or detailed help for a command)
  agent-help              AI agent orientation
  version                 Show installed boxmunge version
  doctor                  Verify host health and configuration
  status                  Dashboard of all projects (status, last check, deployed-at)
  health                  Run platform-wide health checks
  self-test               Run canary self-test to verify platform integrity
  handshake               Print server version and compatibility info
  test-alert              Send a test Pushover notification

Project lifecycle:
  add-git-project <name> <repo> [--ref REF] [--manifest PATH]
                          Register a git-backed project
  stage <project>         Stage alongside production for verification
  promote <project>       Promote staging to production
  unstage <project>       Tear down staging
  prod-deploy <project>   Deploy directly to production (skip staging)
  prod-deploy <p> --abandon  Put back the files of an install left open
  prod-deploy <p> --redeploy Deploy the installed release again (no new upload)
  rollback <project>      Restore previous deployment (--leave-realm: and leave its
                          identity realm, when the older release has none)
  pause <project>         Take offline with a styled maintenance page
  resume <project>        Bring back online (on its approved digests)
  recover <project>       Un-stop a health-monitor-stopped prod (same build)
  diff <project>          Preview what a deploy would change
  project-add <name>      Register a project name in the allowlist
  project-list            List registered project names
  project-delete <p>      Destructive: stop, remove files, deregister (with confirm)
  data adopt <p> <svc>:<path> <name>
                          Copy an anonymous volume into a named one deploy adopts
  data chown <p> <svc> <uid>:<gid> [--no-snapshot | --staging]
                          Snapshot, then give a service's data to its new user
                          (stays stopped until you deploy)

Inbox & secrets:
  inbox [project]         List uploaded bundles
  inbox clean [project]   Remove bundles from the inbox (asks unless --yes)
  secrets set <p> KEY=VAL Set a project secret
  secrets set <p> KEY     Same, value from stdin or a no-echo prompt
  secrets set --host K=V  Set a host-level secret
  secrets list <p|--host> List secret keys
  secrets get <p|--host> K  Read a secret value
  secrets unset <p|--host> K  Remove a secret

Project operations:
  plugin-layouts NAME [--id LAYOUT]
                          Fetch edited source-plugin layouts (tar, or one JSON file)
  check <project>         Run the project smoke test
  check-all [--read-only] Check all projects (--read-only skips state writes,
                          Pushover alerts, and compose_down on critical)
  validate <project>      Validate manifest, env, compose without deploying
  log [filters]           Query structured operational audit log (deploy/check/rollback)
  logs <project> [svc]    Tail container logs (--staging, --follow, --tail N)
  logs --host             Show host journalctl for boxmunge-* units
  logs --boxmunge         Tail the boxmunge service log
  backup <project>        Backup, encrypt, store locally
  backup-all              Backup all configured projects
  backup-sync [project]   Copy encrypted backups off-box (expires per backup_remote_max_age)
  backup-key show         The backup signing key, its fingerprint and box ID
  backup-remote show      The off-site remote, its retention and last sync
  restore <project>       Restore from a backup snapshot
  test-restore <project>  Verify a backup's signature and that it decrypts
  rehearse <project>      Restore the off-site backup into a separate copy and check it
  rehearse schedule       The weekly rehearsal (on, off; for the box or a project)
  caddy-status            Caddy's sites and each host's certificate (--json)
  domains [project]       Every domain served, its project, production or staging
  domain <name>           Which project serves a domain
  tls-log <project>       The project's certificate log (--domain D, --since DUR)
  certs retry <project>   Ask Caddy again now for missing certificates: reloads
                          Caddy for the whole box (once per 15 min; --dns-pending)
  job run <action> [params]  Queue a job action and follow it (--detach: don't)
  job show <id>           One job's record (--events, --json)
  jobs                    Recent jobs (--running, --project P, --json)
  ui                      Enroll, list and remove passkeys; configure the gate
  plugin-deploy NAME [--ref REF | --bundle FILE]
  plugin-rollback NAME
  plugin-update NAME --version X.Y.Z
  plugin-status NAME
  plugin                  List plugins; install and manage them as supervisor
  console                 Open the boxmunge TUI

Container security & CVE policy:
  security                        Fleet CVE summary (use --json for parseable)
  security <project>              Per-project view (hardening + CVE state)
  security scan [<project>]       Run Trivy scan now (no project = fleet)
  security suppress <CVE>         Add a CVE suppression with --until and --reason
  security suppress --current     Suppress all currently-quarantining CVEs
                                  for --project, or --host (across all projects)
  security suppress --host        Suppress for every project on this box (operator)
  security unsuppress <CVE>       Remove a suppression (--project NAME; --host: operator)
  security resume <project>       Lift a CVE quarantine (re-scans first)
  security scan --apply-held      Apply quarantines the circuit breaker held (operator)
  security kev-watch              Rescan projects hit by a newly listed exploited CVE (operator)

Supply chain (image digests, the cooldown and decisions):
  supply-chain [project]  Each service's protection tier, approved digest and
                          soak state (--json)
  supply-chain pin <p> <svc>  Hold a service at its approved digest (--reason)
  supply-chain unpin <p> <svc>  Release a pin: back under the cooldown
  supply-chain approve <p> [svc]  Apply a held service's soaked digest
  supply-chain trust <p> <name>  Trust a publisher's signing identity: its
                          signed digests skip the cooldown (--issuer,
                          --subject-regexp, --match-prefix, --reason,
                          --attestation; agent-help rules first)
  supply-chain untrust <p> <id>  Take a publisher trust back

Application identity (shared sign-in; agent-help identity):
  identity realms         Each realm: state, auth host, users and member projects
  identity status <p>     A project's realm, state, roles, clients and brand
  identity invite <realm> One-time enrolment link (--role R, --realm-admin, --ttl)
  identity members <realm>  Users (by id) and pending invites
  identity disable <realm> <user-id>
                          End a user's sessions and stop their sign-in
  identity enable <realm> <user-id>
                          Let a disabled user sign in again
  identity reinvite <realm> <user-id>
                          Remove their passkeys; print a new enrolment link
  identity rotate-secret <p>
                          New OIDC client secret into identity.env (--staging,
                          --revoke-previous, --revoke-sessions)

Who has access (help access has every form):
  access whoami           The key you are using and what it may do
  access request key|project|plugin <name>
                          Ask the owner for access; nothing changes until then
  access requests         What was asked for, and what became of it
  access add <p>          A new project key (the owner; --observe, --expires)
  access revoke <id>      End a key, a key holder or one grant (the owner)

Platform updates:
  upgrade                 Upgrade boxmunge platform from latest release
  upgrade --target VER    Upgrade to a specific version, never older (e.g. 0.3.5;
                          deploy shell; as root: boxmunge-upgrade target VER)
  upgrade --repair-deps   Install the installed release's missing hash-pinned
                          dependencies (e.g. MCP), also during probation (deploy
                          shell; as root: boxmunge-upgrade repair-deps)
  upgrade --clear-blocklist VER
                          Let auto-update and upgrade try VER again after its
                          failed upgrade, once the cause is fixed (a newer
                          release installs without this)
  upgrade-howto           What to change before and after an upgrade, on the box
                          and in each project (--version VER: for that release)
  upgrade-check           Run the target release's readiness check: PASS, BLOCKED
                          or CAN'T VERIFY; upgrade only on PASS (--version VER)
  docker-patch --now      Patch Docker Engine, containerd and runc now, as the
                          nightly window does (every container restarts)
  docker-patch --status   Show their patch state (root's health result)
  mcp-serve               Run MCP server (stdio) for AI agent integration

Operator only (as root, not in the deploy shell):
  auto-update             Check for and apply a platform update now, as the
                          auto-update timer does (deploy shell: upgrade)
  upgrade-readiness       Check this box and its projects against the installed
                          release's rules (--json: the upgrade check's contract)
  container-update        Pull and recreate Caddy and project image: containers
  install-txn <p> --drop  Drop a stale install record
  supply-chain skip-cooldown <p> [svc]
                          Apply now the digest the cooldown holds (--reason,
                          --digest)
  supply-chain accept-drift <p> [svc]
                          Approve the digest a drifted service runs (--reason)
  supply-chain trust --host <name>
                          Trust a publisher for every project and Caddy
  supply-chain untrust --host <id>
                          Take a host-wide publisher trust back
  project-forget <p>      Drop a registry entry whose project directory is gone
  unban <ip>              Lift CrowdSec's ban on one address (as root)
  trust-ip add <ip>       Never ban this address, and lift its bans (as root;
                          also: remove <ip>, list, apply)
  access approve <request>
                          Show a request for access and approve it (or --deny)
  access verify           Check the access file (--repair: write a damaged
                          record of revocations again)
  access import-keys      Enrol the owner's keys from ~deploy/.ssh/authorized_keys
  access render           Write deploy's SSH keys again from the access file
  retention [--json]      Show each log's bound and its oldest line (read-only)
  backup-remote set       Set up off-site backup: probe the bucket, then write
                          rclone.conf and boxmunge.yml (as root)
  backup-key rotate       A new backup signing key, same box ID (as root;
                          --distrust-old after a deploy compromise)
  retention-apply         Bound the box's logs by logging.max_age now, as the
                          daily timer does (--dry-run: show what it would do;
                          --purge-now: also files spanning the limit, asked)
  hold start|list|renew|end
                          Preservation holds: keep chosen logs from age
                          pruning (as root; OPERATIONS.md)
  identity reconcile <realm>
                          Rebuild a realm's record from the identity service
  identity retire <realm>
                          End a realm for good (type its name to confirm)
  identity prune <realm>  Purge a realm's disabled roles and their assignments
  identity restore <realm> <snapshot>
                          Restore a realm (--pre-upgrade: from before the last
                          upgrade; --incident-cut N, --yes)
  identity offbox-adopt <realm>
                          Make the realm's off-box records this box's own
                          (type its name to confirm)
  identity keys-rotate <realm>
                          New signing key (--retire-previous-now: drop the old
                          key at once, for a suspected leak)
  identity brand clear <realm>
                          Return the realm to the built-in look
  identity journal-quota <realm> <MiB>
                          How large the realm's journal may grow
  identity retry-start-up
                          Try the realms again that were set aside at start-up
  _audit-seal             Make the action audit log append-only again (install
                          does it; health's audit-log check names it)
  stash list | restore --latest
                          List or restore platform state stashes (the
                          upgrade shim's recovery text names these)
  bundle <dir>            Build a bundle on this machine (the client's
                          'boxmunge bundle' is the usual way)
  boxmunge-upgrade force-target VER
                          Install VER despite the blocklist or downgrade refusal
  boxmunge-upgrade clear-blocklist VER
                          Take VER off the blocklist so it can install again
  boxmunge-upgrade userns-migrate [--check] | userns-rollback | userns-commit
                          Remap Docker's user namespaces (OPERATIONS.md)

Internal (run by the upgrade shim, a timer, the job runner or a deploy, not by hand):
app-keys, access-helper, plugin-consent, _discover-update, staging-teardown-all, _audit-rotate, _run-job,
_job-runner, _plugin-runner, _supply-chain-caddy-seed, _supply-chain-grandfather,
_caddy-trust-apply, _caddy-metrics-apply, _caddy-sites-check, _caddy-ingress-restore, _crowdsec-apply,
_kev-prime, _backup-key-ensure, _aide-rebaseline

Options (run 'help <command>' to see exactly which a command accepts):
  -h, --help              Show a command's usage; never runs the command
  --dry-run               Preview without changing anything. Only prod-deploy,
                          stage, promote, unstage and upgrade (and the operator's
                          container-update and retention-apply) support it; every other command
                          rejects it
  --yes                   Skip confirmation prompts (where the command asks)
  --json                  Machine-readable JSON output (where supported)

An unknown or unsupported flag is an error (exit 2); nothing is run.

Upload bundles with: scp -O -P 922 (or the SSH port chosen at install) bundle.tar.gz deploy@<host>:

If you are an AI agent, run: agent-help
"""

AGENT_HELP_TEXT = """\
boxmunge agent orientation
==========================

You are operating a boxmunge-managed VPS through a restricted deploy shell.
Only boxmunge commands exist here. 'help <command>' shows usage and never
runs it.

Rules that prevent outages (building or changing a project):
  1. Base image: the smallest official image for your stack (-slim or
     distroless), pinned by digest. Never a full or generic distro image:
     every OS package is CVE surface, and a CVE in a package your app never
     uses still alerts, and can quarantine the site. -> agent-help images
  2. Multi-stage builds: compilers, pip/npm caches and build headers stay in
     the builder stage.
  3. Root filesystems are read-only. Declare every path the app writes in
     the manifest's writable: block.              -> agent-help writable
     Services run non-root: a registry image without a non-root USER needs
     services.<svc>.security.user (image/root need a reason).
     A user change over existing data: 'data chown <p> <svc> <uid>:<gid>'
     (snapshots, then stops the service), then deploy.
  4. All ingress goes through Caddy. Do not publish ports: in compose.
  5. smoke.sh is POSIX sh and exits 0 only when the app really works.
                                                  -> agent-help conventions
  6. Run 'validate <project>' before every deploy.
  7. Fix a CVE alert by rebuilding or slimming the image, not by
     suppressing it. Suppress only with evidence. -> agent-help cve-incident

Operating safely:
  - Check 'status' before and after changes. 'patched': put the fix in
    the repo.
  - Unknown flags are errors (exit 2) and nothing runs. --dry-run works on
    prod-deploy, stage, promote, unstage and upgrade; other commands
    refuse it.
  - QUARANTINED or STILL_RUNNING_AT_RISK in any output: stop and follow
    agent-help cve-incident. AWAITING_FIX needs nothing: no fix yet, not
    exploited, the site stays up.
  - security.posture = CVE downtime accepted: balanced (default) and
    strict only for an exploited (CISA KEV) CVE; paranoid unexploited too.
    strict alerts from Medium, 7 days to apply a fix. -> agent-help cve

Deploying a bundle-based project:
  1. Build locally:  boxmunge bundle ./myproject
  2. Upload:         scp -O -P 922 <bundle>.tar.gz deploy@<host>:
  3. Verify:         stage <project>    (check https://staging.<project host>)
  4. Go live:        promote <project>
  Or skip staging:   prod-deploy <project>

Git projects work but are being reworked; prefer bundles.
                                                  -> agent-help operations

Secrets:  secrets set <project> DB_URL="postgres://..."
          secrets list <project>

Maintenance:  pause <project>   (serves a maintenance page)
              resume <project>  (on its approved digests)

First moves:  status, doctor, inbox, jobs --running, log --tail 50

Topics (agent-help <topic>):
  images        Choosing a base image (before any Dockerfile)
  conventions   Manifest, scripts and layout
  writable      The writable: manifest block
  rules         Agent guardrails and safe practices
  operations    Operational how-tos
  security      Security axes, hardening and opt-outs
  supply-chain  Digests, cooldown, tiers
  archetypes    Settings per kind of project
  cve           CVE policy reference
  cve-incident  Playbook for a CVE alert
  upgrade       Platform upgrades (never force)
  architecture  How the box is built
  identity      Sign-in for your apps (realms)
"""

# Map topic names to on-server doc filenames
AGENT_HELP_TOPICS: dict[str, str] = {
    "images": "IMAGES.md",
    "architecture": "ARCHITECTURE.md",
    "operations": "OPERATIONS.md",
    "conventions": "PROJECT_CONVENTIONS.md",
    "rules": "AGENT_RULES.md",
    "security": "SECURITY.md",
    "cve": "CVE_POLICY.md",
    "cve-incident": "CVE_INCIDENT_PLAYBOOK.md",
    "upgrade": "AGENT_UPGRADE.md",
    "supply-chain": "SUPPLY_CHAIN.md",
    "identity": "IDENTITY.md",
    "archetypes": "PROJECT_ARCHETYPES.md",
    # writable: shares the conventions doc — schema + worked examples live there
    "writable": "PROJECT_CONVENTIONS.md",
}


def _resolve_hostname() -> str:
    """The box's hostname for the examples. Help is shown whatever state
    the config is in: a wrong setting is said on stderr, and so is a config
    that cannot be loaded, which leaves the examples their <host>."""
    from boxmunge.config import ConfigError, read_config
    from boxmunge.paths import BoxPaths
    try:
        config, problems = read_config(BoxPaths())
    except ConfigError as e:
        print(f"WARNING: {e}", file=sys.stderr)
        return "<host>"
    for problem in problems:
        print(f"WARNING: {problem.message}", file=sys.stderr)
    return str(config["hostname"])


def _substitute_hostname(text: str) -> str:
    hostname = _resolve_hostname()
    return text.replace("deploy@<host>:", f"deploy@{hostname}:")


OPERATOR_HEADING = "Operator only (as root, not in the deploy shell):"
SHELL_OPERATOR_HEADING = "Operator-only (run as root):"
SHELL_OPERATOR_NOTE = ("Operator-only: not available in this shell; "
                       "run as root with sudo boxmunge-server.")


def cmd_help(args: list[str], deploy_shell: bool = False) -> None:
    """Show the overview, or one command's usage. Never runs the command.

    Usage comes from the static table in ``commands.usage``. Calling a
    handler to make it print its usage would execute every command that
    takes no required argument (audit D-01).
    """
    if len(args) > 1:
        print(f"ERROR: unexpected argument(s): {' '.join(args[1:])}",
              file=sys.stderr)
        print(usage_for("help"), file=sys.stderr)
        sys.exit(2)
    if args:
        if args[0] not in USAGE:
            print(f"ERROR: Unknown command '{args[0]}'. "
                  "Run 'help' for the command list.", file=sys.stderr)
            sys.exit(2)
        if deploy_shell:
            from boxmunge.shell import OPERATOR_ONLY_COMMANDS
            if args[0] in OPERATOR_ONLY_COMMANDS:
                print(SHELL_OPERATOR_NOTE)
        print(usage_for(args[0]))
        sys.exit(0)
    text = HELP_TEXT
    if deploy_shell:
        text = text.replace(OPERATOR_HEADING, SHELL_OPERATOR_HEADING)
    print(_substitute_hostname(text))
    sys.exit(0)


def cmd_init_host(args: list[str]) -> None:
    """init-host is the root bootstrap script, not a server command."""
    print(f"ERROR: {usage_for('init-host')}", file=sys.stderr)
    sys.exit(2)


def cmd_agent_help(args: list[str]) -> None:
    """Show agent-specific orientation, or a detailed topic."""
    if len(args) > 1:
        print(f"ERROR: unexpected argument(s): {' '.join(args[1:])}",
              file=sys.stderr)
        print(usage_for("agent-help"), file=sys.stderr)
        sys.exit(2)

    if args:
        topic = args[0].lower()
        if topic in AGENT_HELP_TOPICS:
            # Try on-server docs first, fall back to repo docs
            from boxmunge.paths import BoxPaths
            paths = BoxPaths()
            doc_file = paths.docs / AGENT_HELP_TOPICS[topic]
            if not doc_file.exists():
                print(f"ERROR: Documentation not found: {doc_file}", file=sys.stderr)
                sys.exit(1)
            print(doc_file.read_text())
            sys.exit(0)
        else:
            print(f"ERROR: Unknown topic '{topic}'. Available topics:",
                  file=sys.stderr)
            for name in sorted(AGENT_HELP_TOPICS):
                print(f"  {name}", file=sys.stderr)
            sys.exit(2)

    print(_substitute_hostname(AGENT_HELP_TEXT))
    sys.exit(0)
