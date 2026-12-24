# boxmunge

A minimalist, agent-friendly VPS hosting framework for multiple Docker Compose web projects with automatic HTTPS.

---

## Quick Reference

```
help                 see all commands
agent-help <topic>   AI agent documentation
version              show installed boxmunge version
status               dashboard of all projects
doctor               verify host health
health               run platform-wide health checks

inbox                list uploaded bundles
inbox clean [p]      remove uploaded bundles (asks unless --yes)
stage <project>      stage alongside production for verification
promote <project>    promote staging to production
unstage <project>    tear down staging without promoting
prod-deploy <p>      deploy directly to production
prod-deploy <p> --redeploy  deploy the installed release again (no new upload)
rollback <p>         restore previous deployment
pause <project>      take offline with maintenance page
resume <project>     bring back online (on its approved digests)
recover <project>    restart a project the health monitor stopped (same build)
project-delete <p>   destructive removal (containers + files + registry)
data adopt <p> <svc>:<path> <name>  copy an anonymous volume into a named one
data chown <p> <svc> <uid>:<gid>    snapshot, then give a service's data to its new user

diff <project>       preview changes before deploying
add-git-project      register a git-based project
project-add <name>   register a project name in the allowlist
project-list         list registered project names
secrets              manage project and host secrets

check <project>      run health checks
log [filters]        query structured ops audit log
logs <project>       tail container/host logs
domains [<project>]  every domain served and its project (one: domain <name>)
tls-log <project>    the project's certificate log from Caddy
caddy-status         each host's certificate: issued, obtaining, missing
certs retry <p>      ask Caddy again now for a missing certificate
backup <project>     run encrypted backup
restore <project>    restore from a backup snapshot
validate <project>   validate project config
test-restore <p>     check the latest backup decrypts
rehearse <project>   restore the off-site backup into a separate copy and check it
self-test            exercise deploy, backup and restore on a canary project

access whoami        which key you are using and what it may do
access request ...   ask the owner for a key, a project or a plugin's level
access add <project> give someone a key for one project (owner)

security [<project>] container security and CVE state
security scan [<p>]  run a CVE scan now
upgrade              upgrade the boxmunge platform
upgrade-howto        what to change before and after a platform upgrade
upgrade-check        is the box ready for the upgrade? (PASS/BLOCKED/CAN'T VERIFY)
```

---

## How It Works

- Projects are deployed via bundles (scp upload) or git repos
- Caddy runs in Docker as the reverse proxy, handling automatic HTTPS via Let's Encrypt
- `boxmunge` reads project manifests to generate Caddy config and orchestrate deployments
- A staging environment lets you verify changes at `staging.<host>` (each manifest host) before promoting to production
- Secrets are managed via the CLI (`secrets`), not by editing files
- Backups are encrypted (age); `test-restore` checks the latest one decrypts, and `self-test`
  exercises the whole backup and restore pipeline on a canary project, by itself every week. With an
  off-site remote set, one project a week has its off-site backup restored into a separate copy and
  checked (`rehearse`)
- Health checks run on a schedule and send alerts via Pushover on failure
- The host applies unattended security patches automatically, and alerts you when they stop
  arriving

---

## Documentation

Access documentation via `agent-help`:

| Topic | Command |
|---|---|
| System architecture | `agent-help architecture` |
| Operations guide | `agent-help operations` |
| Choosing a base image | `agent-help images` |
| Project conventions | `agent-help conventions` |
| Agent rules | `agent-help rules` |
| Application identity: passkey sign-in, gated routes, OIDC | `agent-help identity` |
| The `writable:` manifest block | `agent-help writable` |
| Container security model | `agent-help security` |
| CVE policy reference | `agent-help cve` |
| Responding to a CVE alert | `agent-help cve-incident` |
