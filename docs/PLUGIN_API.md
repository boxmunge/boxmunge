# boxmunge plugin API

This is the contract between boxmunge and its plugins: a web UI, an assistant, or any service that
runs on a box and reads or drives the platform. Installed plugins use root-owned
policy, consent and private sockets. A separate local fixture mode supports laptop development.

API version: **1.0**.

### Versioning and what your client must tolerate

`api_version` is `1.<minor>`, carried by every response, the catalog included. The minor number goes
up with any addition: new actions, new optional parameters, new result fields, new enum values, new
`details` keys, new error codes, new endpoints. The major number changes only for a breaking change,
and nothing you rely on is renamed or removed within `1.x`. So that additions never break you,
clients:

- MUST ignore result fields they do not know;
- MUST treat an enum value they do not know as "other" (for example, an unfamiliar `lifecycle`);
- MUST ignore `details` keys they do not know;
- MUST treat an error code they do not know as `failed`.

## Concepts

**Action.** A named platform operation such as `status.get` or `project.get`. Every action has a
parameter schema, a result schema and a tier. Names are `<noun>.<verb>`.

**Tier.** How much an action can change.

| Tier | Meaning |
|---|---|
| `observe` | Reads state; `project.health` also runs smoke checks, as described below |
| `operate` | Runs or changes a project within its declared configuration (subject to risk, session and pinned-plan checks) |
| `govern` | Changes policy or secrets. Never available to plugins |
| `platform` | Changes the platform itself. Never available to plugins |

**Principal.** Who is calling. A plugin's principal is `plugin:<name>`, fixed by the socket it
connects through. Nothing you send can change it. An MCP session is `agent:mcp(<client>)`, and
"not open to agents" below means not open to it. Over the deploy shell, an owner key has the
operator's authority, short of the supervisor-only actions, whoever holds it. A project key is
checked against its own projects and preset on every route
([Delegating a project](on-server/OPERATIONS.md#delegating-a-project)).

**Consent.** Project exposure has three levels, separate from the action tiers
above. The plugin cannot request access in its own schema-4 manifest.

## Project consent and box policy in 0.13.1

| Level | Includes |
|---|---|
| `observe` | App catalog and app data reads. |
| `operate` | Observe plus that project's declared app actions. |
| `manage` | Operate plus permitted platform actions on that project. |

Default platform reads need no project consent: `status.get`, `health.get`,
`jobs.list`, `job.get`, `project.get`, `backups.list`, `metrics.get`, `traffic.get`,
`shield.get`, `usage.get` and `schedule.get`. This list excludes app
catalog/data, logs, environment, config, secrets and raw files. Platform actions
are off until manage consent exists. There is no `platform` manifest key.
Appearance/theme reads remain cosmetic; only a UI-role plugin may set appearance.
Box settings, status screens and appearance are open to any plugin with role `ui`, not only the starter; view access to every project, self-update on platform upgrade and the claim window belong to the starter alone. See [How dashboards share the box](plugins/CUSTOM_DASHBOARDS.md#how-dashboards-share-the-box).

In an ordinary schema-3 project manifest, merge this block:

```yaml
plugins:
  allow:
    ops-dashboard: operate
    "*": observe
```

The named level overrides that manifest's wildcard for that plugin. Both
`operate` and `manage` inherit app reads. A manifest `"*": operate` or
`"*": manage` is refused; observe wildcard exposure includes plugins installed
later. Keys identify the apid-authenticated registered plugin, never an identity
supplied in a request. Plugin and project names share a namespace: an app
`shop` and plugin `shop-ui` are distinct names.

Root records consent from a successful deployed release in
`config/plugin-consent/<project>.json` with `release_id`, `switch_id`,
`consent`, `manifest_sha256` and `published_at`; apid never uses the deploy
user's editable live manifest. Rollback restores the restored release's consent,
and project deletion clears it. A missing, unreadable or stale snapshot supplies
no manifest consent and raises a health warning; default platform reads remain
available. Malformed consent fails deployment.

Root's `config/access.yml` adds per-project, per-plugin entries with a
visible origin. Manifest and box consent combine at the higher level, then
`config/plugin-policy.yml` caps them. A root project `"*"` entry may name a
plugin at any level and covers current and future projects. This differs from a
manifest's plugin wildcard. Removing a box entry does not revoke remaining
manifest exposure; deploy the project with its named/wildcard consent removed
too. Neither source changes nor approval can widen consent.

Box policy permits only its built-in operation lists and can narrow them; an
absent policy uses the built-in ceiling. It can disable `app_data`,
`app_action`, platform actions or reads, sensitive reads and security views. It
cannot add new operations or change their ceremony. Invalid/unreadable policy or
box-consent state denies plugin access and appears in health; a missing
access file is an error, never an allow-all default. The upgrade to 0.14.1 creates it, and `ui setup` does
on a box without one. If it goes missing later, the message says how to put it back.

`project.backup`, `project.health` and `project.resume` require manage plus a
live gate-session proof. `project.pause`, `project.rollback`, `project.restore`,
`project.deploy` require manage plus a passkey-approved pinned plan. Policy also
classifies `supply_chain.pin`, `supply_chain.unpin` and `supply_chain.approve`
at manage/passkey, but they have no complete execution plan in this tree:
invocation returns HTTP 503 `unavailable`; run them over SSH. Other platform
actions are unavailable unless explicitly classified; general project/wildcard
consent never grants box-wide actions.

Sensitive reads `project.logs` and `security.project` require a separate root
flag per plugin and project in `config/access.yml`, and the owner's
passkey sign-in session (see "Opt-in security views"). Neither manage consent nor a security flag substitutes for that
sensitive-read entry. Root enables them with `plugin access sensitive add
ops-dashboard --read logs --project shop` or `--read security` and revokes with
`sensitive remove`.

The separate root per-plugin security flag covers all `/v1/security/*` views,
`security.summary`, `supply_chain.summary`, `supply_chain.project` and ending
other sessions. Its reads run on the passkey sign-in session; ending a session
needs a fresh passkey every time. Set it with `plugin access security
ops-dashboard on` or revoke with `off`. Self sign-out requires neither flag nor
project consent. All flags remain subject to box policy.

Policy, consent and root-flag refusals use HTTP 403 and `error.code: forbidden`.
The human-readable `error.message` contains the reason and remedy, rather than a
new reserved machine-readable remedy field. For missing consent, deploy the
project's `plugins.allow` change or ask root to add box consent; for a policy
ceiling, root must adjust policy; for sensitive/security access, root sets the
named flag; a missing/expired proof or approval requires fresh ceremony (HTTP
401, `approval_required` or `approval_invalid`). Corrupt configuration needs
root repair. Display the message; never parse its wording as an outcome or
permission code.

## Plugins display; projects do work

Plugins have no outbound network access. Keep probes, scheduled collectors,
analysis and long history in an ordinary project. That project owns its network
connections, credentials and stored results. It publishes selected results as
named admin data endpoints and exposes any controls as declared actions. The
plugin reads those endpoints through apid and displays them.

For example, an `uptime` project runs a worker that checks sites once a minute
and stores recent results in its own database. Its private admin listener serves
`GET /admin/checks` as JSON. The project declares:

```yaml
admin:
  service: probe
  data:
    checks:
      path: /admin/checks
      max_bytes: 65536
```

The listener verifies signed requests with the app SDK. Give the dashboard an
observe consent covering `uptime`. It discovers `checks` through `app.catalog` and
reads it with `app.data`; it needs no network permission or copy of the probe's
credentials. See the [worked panel example](plugins/BUILD_A_DASHBOARD.md#an-uptime-panel).

An ordinary project may probe its own or a sibling's public HTTPS hostname
through Caddy and TLS, just as an outside client does. Keep normal certificate
verification enabled and point public DNS at the box. Put checks that must run
from a different location in an external monitoring service; an on-box probe
cannot prove that the box is reachable from the wider Internet.

## Transport

HTTP/1.1 with JSON bodies over a unix socket. On a box the socket is
`/run/boxmunge/api.sock` inside the plugin container. In dev mode it is wherever you say.

- POST requests must send exactly one `Content-Length`; chunked bodies are refused. The limit is 64 KiB. GET requests must have no body.
- A connection allows 30 requests per one-second window. Another request in that window gets HTTP `429` with code `invalid_params`, and the connection closes.
- Responses use `application/json`, except SSE endpoints (`text/event-stream`). JSON envelopes and SSE data always carry `api_version`.
- Keep-alive works; the server closes the connection after any malformed request.
- Each plugin transport serves at most 16 connections at once. One more gets `503 unavailable` and is
  closed. The shared host service separately allows four ordinary requests per plugin UID,
  with room for every active installed plugin to use its four requests concurrently. Eight
  separate host slots serve job verification, app signing and SSH UI commands; deploy workers
  may use six of them, leaving two available to root. Plugin traffic cannot take host slots.
- A request (headers and body) must arrive whole within 30 seconds of the server starting to
  read it, or the connection is closed. A kept-alive connection that sits idle for that long is
  closed too, so a pooled socket can be gone when you next use it.

Third-party plugins get four concurrent short requests to apid. Beyond that budget,
apid returns HTTP `503` with error code `unavailable`. Keep a small connection pool.
For reads only, retry on `503` after a short delay. Never retry an action automatically, including
after a connection reset or close: its outcome may be unknown. The `503` message
"This UID is not a registered active plugin" needs an operator to check `plugin list`
because the calling UID has no active registration.

Any language works. With curl: `curl --unix-socket ./api.sock http://boxmunge/v1/actions`. In
Node, pass `socketPath` to `http.request`.

### Response envelope

Success:

```json
{"api_version": "1.0", "ok": true, "action": "status.get", "data": {"projects": []}}
```

Failure:

```json
{"api_version": "1.0", "ok": false,
 "error": {"code": "not_found", "message": "Project not found: shop. ...", "details": {}}}
```

`details` is present only when there is more to say, for example `details.violations` on
`invalid_params`. Messages say what to do next; show them to the operator as they are.

## Endpoints

| Method and path | Served | Purpose |
|---|---|---|
| `GET /v1/actions` | yes | The catalog: permitted operations and project coverage, with schemas |
| `GET /v1/appearance` | yes | Box appearance, also available as `appearance.get`; no all-project coverage required |
| `GET /v1/themes` | yes | Built-in and installed themes, including broken entries; `themes.list`, no all-project coverage required |
| `GET /v1/themes/<id>/<asset>` | yes | Indexed custom theme bytes, checked size and SHA-256; `themes.asset`, no all-project coverage required |
| `POST /v1/actions/<name>` | yes | Invoke. Body: `{"params": {...}}` |
| `GET /v1/jobs/<id>` | yes | One job record (same as `job.get`) |
| `GET /v1/jobs/<id>/events` | operator callers | Job SSE; installed plugins currently get 403 `forbidden` because the stream calls refused `job.events` |
| `GET /v1/events` | yes | Status, health, recent-job snapshots and own approval state changes; `?metrics=1` adds [live metrics](#live-box-metrics) samples |
| `POST /v1/approvals` | yes, installed plugins | Request an approval with a fresh live-session proof |
| `GET /v1/approvals` | yes | Current states of this plugin’s own approvals for reconnect catch-up |
| `GET /v1/approvals/<id>` | yes | One of this plugin’s own approval states |
| `GET /v1/ui` | yes | Gate origin and UI mode |
| `GET /v1/apps/PROJECT/catalog` | yes, plugins | [Private app catalog](#private-app-bridge) |
| `GET /v1/apps/PROJECT/data/NAME` | yes, plugins | Private app read with optional `arguments` and `cursor` query fields |
| `POST /v1/session` | yes, installed plugins | Current session with a fresh gate proof; see [security views](#opt-in-security-views) |
| `GET /v1/security/sessions` | yes, opted-in plugins | Active sessions |
| `GET /v1/security/passkeys` | yes, opted-in plugins | Passkey metadata |
| `GET /v1/security/signins` | yes, opted-in plugins | Paged sign-in outcomes |
| `GET /v1/security/audit` | yes, opted-in plugins | Paged action log; see [security views](#opt-in-security-views) |

An endpoint that is not served yet answers `404 not_found`. Operator JSON
clients can also poll `job.events` with `after` set to the last `seq` they saw.
Installed plugins use `job.get` polling instead.

### The catalog

`GET /v1/actions` returns:

```json
{"api_version": "1.0", "ok": true,
 "data": {"principal": "plugin:webui", "mode": "dev",
          "actions": [{"name": "project.get", "tier": "observe", "summary": "...",
                       "params": {...}, "result": {...}, "job": false}]}}
```

`mode` is `installed`, `dev` (observe-only fixture), or `dev-controls` (explicit
test controls or local apps). Installed catalog coverage is computed separately
for each operation using the same decisions as admission. `project_tiers` is on
each `data.actions` entry, not on `data`: it maps the projects permitted for
that operation to its required level (`observe`, `operate` or `manage`). Default
and root-enabled reads are labelled observe; sensitive/security flags remain
separate from consent. Operations without a required project have an empty map.
It is not one global access map. `effective_tier` is retained; do not infer app
exposure from default reads or depend on an `all_tier` being present. An
operation requiring a project is omitted when no project is permitted. Catalog
coverage describes policy/consent; it does not check whether an execution plan
exists. A catalog entry is not a reusable authorization: the live check and
ceremony still apply on invocation.

Entries carry trusted `risk` (`low` or `high`). For `app.action`, the catalog
conservatively says `high`; read each declared app action's risk from
`app.catalog`. Local controls remain a demo until their consent/proof integration
lands; do not infer installed permissions from fixture success.

`job: true` marks an action that runs as a job. Project operate actions are jobs. The cosmetic `appearance.set` action
is the inline exception described under "Box appearance". Invoking a job returns HTTP 202, and
`data` is the job record (`id`, `action`, `state` `"queued"`, timestamps; see "Jobs"). For such an action the
catalog's `result` schema describes the job record's `result` field once the job succeeds.

### Invoking

```text
POST /v1/actions/project.get
{"params": {"project": "shop"}}
```

`params` is required; send `{}` for an action that takes none. The other allowed fields are
`approval` for high-risk jobs, or `session_proof` for session-only jobs. The plugin
server passes the proof received from the gate; it must never put it in a page or log.

Invoking a job action does not run it. Once the call is admitted, the server checks that the
project exists (`not_found`), writes the accepted audit record naming the new job's id, and queues
the job durably before it answers: `data` is the job record, in state `queued`. Follow it with
`job.get`; operator callers can also read `job.events`. The job runner takes the project lock and writes the outcome to the
audit log when the job ends. While a boxmunge upgrade is running, a new job is refused with
`unavailable` and a message that says the upgrade is under way, how to follow it
(`boxmunge log --component upgrade`), and to make the same call again once it finishes. Jobs
already queued run after the upgrade, on the new code.

## Schemas

`param_check` can require fields beyond a schema's `required` array: `supply_chain.pin` needs `service` and `reason`; `supply_chain.unpin` needs `service`; `supply_chain.untrust` needs `id`; `supply_chain.skip_cooldown` and `supply_chain.accept_drift` need `reason`. UIs must surface refusals rather than rely only on `required`.

Parameter and result schemas use a small JSON Schema subset: `type`, `properties`, `required`,
`additionalProperties`, `enum`, `pattern`, `minimum`, `maximum`, `minLength`, `maxLength`, `items`,
`const`, plus the annotations `description` and `secret`, and two keywords of boxmunge's own:

- `x-result-of-action: true` appears only on a job record's `result` property, beside its `action`
  property. It means the value is null or the result of the action that `action` names, matching
  that action's catalog `result` schema (an unknown action is invalid). Its `type` is
  `["object", "null"]`. A client that does not understand the keyword can
  treat `result` as any JSON value or null.
- `x-tier: "govern"` marks a parameter that weakens a control, such as resuming a project
  without its security checks. It never affects validation. `govern` is its only value, and it
  sits only on an operate action's optional parameters: a boolean, which counts when it is
  `true`, or a string, which counts when it is present. A call that uses such a parameter needs that tier rather than the action's own.
  Plugins never hold `govern`, so a plugin can call the action but not with that parameter: the
  call is refused with `forbidden`, naming the parameter and the SSH command the operator runs
  instead. Leave the parameter out, or send `false`.

- Every object schema sets `additionalProperties: false`. Unknown parameters are refused. The
  server checks every result it sends against the schema it publishes, but within `1.x` a
  published result schema may gain optional fields and enum values: read results tolerantly, as
  "Versioning" above says.
- `type` may be a list, such as `["string", "null"]`, for a value that can be null.
- `pattern` must match the **whole** string, as if written `^...$`. Anchor it yourself if you
  reuse it in JavaScript.
- `true` and `false` are never integers: `{"tail": true}` is refused.
- Action result timestamps use ISO 8601 in UTC with a trailing `Z`
  (`2026-10-14T02:30:00Z`, with microseconds when the platform recorded them).
  Approval `expires` and session view times instead use Unix seconds. Calendar dates,
  such as a suppression's `until`, are `YYYY-MM-DD`.
- Enum values are lowercase machine values (`failing`, not `FAILING`); a value that does not
  apply is `null`, never a placeholder such as `-`.
- There is no `default` keyword. Where a parameter is optional, its `description` states the
  default the server applies.

## Error codes

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_params` | 422 | Parameters or the request body fail validation; `details.violations` lists each |
| `not_found` | 404 | Unknown action, endpoint, project, job, or snapshot |
| `forbidden` | 403 | Policy, consent or root flags refuse this operation, or this server does not serve its tier; display the remedy |
| `approval_required` | 401 | A high-risk operate call arrived without an approval |
| `approval_invalid` | 401 | The approval sent cannot be used: unknown, expired, already used, or bound to another call |
| `busy` | 409 | Project lock contention or app-read slot exhaustion; back off and retry reads without parsing the message |
| `conflict` | 409 | The project's state forbids it: not yet deployed, quarantined, paused, staged |
| `stale_approval` | 409 | The project changed after the operator approved; request a new approval |
| `governed_change` | 403 | A plugin deploy would change the project's policy; the operator deploys it over SSH |
| `failed` | 500 | The action ran and failed, or box state could not be read; the message says why |
| `app_timeout` | 504 | App deadline exceeded; inspect state before repeating an action |
| `app_unreachable` | 503 | Private app listener or identity unavailable |
| `app_too_large` | 502 | App response exceeds its declared limit |
| `app_bad_response` | 502 | App returned invalid HTTP, JSON or schema |
| `app_rejected` | 502 | App refused the request or relay admission failed |
| `app_not_declared` | 404 | App endpoint is not declared; read app.catalog |
| `unavailable` | 503 | A dependency is down (Docker, the audit log), a job action has no runner yet, an upgrade is running (new jobs wait for it), a job could not be queued, or the server has too many connections open; retry shortly. A calling UID that is not an active registered plugin also gets `503`, which does not clear on retry |

A request the HTTP layer cannot parse (an over-long header line, say) gets its HTTP status, such
as 400 or 431, with the same JSON envelope and code `invalid_params`.

## Observe actions

The catalog is the authority on parameters and result fields; this table is the overview.

| Action | Parameters | Returns |
|---|---|---|
| `platform.info` | none | `api_version`, `server_version`, `build`, `min_client_version`, `schema_version`, `hostname` |
| `appearance.get` | none | `theme`, `mode`: box appearance; observe access without all-project coverage |
| `themes.list` | none | `themes`: `{id, name, version, licence, builtin}` records, with `error` for a broken installed theme |
| `themes.asset` | `id`, `asset` | Base64 `content`, fixed `content_type`, `sha256`; the GET route returns the decoded bytes |
| `status.get` | `project`? | `projects`: one row per project: `kind` (`plugin` for an installed plugin's own project, such as the dashboard's, else `project`), `status` (ok, failing, critical_stopped, unknown, quarantined, paused, pause_incomplete, awaiting_deploy (paused, handed to the next deploy by `resume --no-start`), staged (a staged release, never deployed to production), pre_registered, error), `last_check`, `deployed_at`, `quarantine` (`cve_id`, `severity`, `explanation`, `quarantined_at`), `patched` (the project runs images autofix patched, so they differ from its release: `since`, `cves`, `packages`), `autofixing` (a patch in progress: `started_at`, `cves`, `downtime`), `supply_chain` (services per protection tier, as `supply_chain.summary` `counts`; null with `supply_chain_error` naming the file when the project's supply-chain records or the host config cannot be read, which changes nothing else in the row) and `error`, null where they do not apply |
| `projects.list` | none | `projects`: registered project names; unavailable to 0.13.1 plugins |
| `health.get` | `fresh`? | `healthy`, `exit_code`, `checks` (`name`, `status` ok/warn/error/skip, `detail`, and from the [live state](#live-state) `tier` fast, slow or root and `checked_at`), `access_requests_waiting` (how many [access requests](#access-actions-keys-not-plugins) wait for the owner, null when they cannot be read); `fresh: true` runs every check now instead (seconds, not milliseconds) |
| `metrics.get` | `project`?, `after`? (seq), `limit`? (1-450, default 150) | Live CPU, memory, network and disk `samples`, box-wide and per project, oldest first; see [Live box metrics](#live-box-metrics) |
| `traffic.get` | `project`? | Web traffic per 15 min and 24 h window, box-wide and per project, with a series per window; see [Web traffic and shield](#web-traffic-and-shield) |
| `shield.get` | none | CrowdSec bans and the last day's top attack kinds in plain words, failed passkey sign-ins: counts only; see [Web traffic and shield](#web-traffic-and-shield) |
| `usage.get` | `window` (`24h`, `7d` or `30d`) | Each project's CPU seconds, requests and bytes out over the window, with the rest of the box's, for share-of-box charts; see [Usage history](#usage-history) |
| `schedule.get` | none | The box's scheduled jobs: which run now, how each last ended, when each runs next; see [Scheduled jobs](#scheduled-jobs) |
| `project.get` | `project` | `backup_type`, `backup_available` (whether the manifest enables backups), `git_manifest` (a git project's manifest path in its repository, `manifest.yml` unless registered with another; null for a bundle project), `lifecycle` (running, paused, quarantined, monitor_stopped, staged (a staged release, never deployed to production: as `status.get`), pre_registered, registered), `health`, `deploy` with history, `staging` (`active`, and the staged release's `id`, `ref` and `state`: starting, ready or retired; null when nothing is staged), `paused`, `quarantine`, `install` (an install that has not finished: `id`, `source` bundle, staged, rollback or git, `ref`, and `phase`: committed, previous_kept, installed, data_restored, hook_started or switching, or abandoning / abandoned_code while `--abandon` puts the replaced release back; null when none is open), `patches` (every patch autofix applied to the running release, in full: `service`, `base_ref`, `base_digest`, `patched_ref`, `patched_image_id`, `packages` with `before` and `after`, `cves`, `created_at`, `trigger` urgent or nightly), `autofixing` |
| `project.health` | `project` | Runs the smoke checks now: `project`, `exit_code`, `status`, `smoke`, and optional `admin` listener health |
| `project.logs` | `project`, `service`?, `tail`? (1-1000, default 100) | `lines` of container log output |
| `oplog.query` | `project`?, `component`? (`[a-z0-9_-]{1,64}`), `level`? (debug, info, warn, error; exact match), `since`? (`[0-9]{1,6}[mhd]`, e.g. `30m`, `6h`, `7d`, at most 3650 days), `tail`? (1-1000, default 50) | The newest `tail` matching `entries` of the operational log, oldest first, read across its daily archives; `detail` is compact JSON text or null |
| `domains.list` | `project`? | `projects`: one per deployed or damaged project: `state` (deployed, damaged, unreadable), `problem` (why its domains are not all known, or null) and `domains` (`domain`, `environment` production or staging, `wildcard`) |
| `domain.lookup` | `domain` | `domain` (normalised), `matches` (`project`, `environment`, `host`, `via` exact or wildcard; an exact host beats a wildcard) and `unreadable` (projects whose domains could not all be read); `not_found` when no project serves it; `conflict` for a wildcard answer while another project's domains cannot all be read |
| `project.tls_log` | `project`, `domain`? (one of the project's), `since`? (`30m`, `6h`, `7d`; default `24h`, at most `90d`) | `entries` of Caddy's certificate log naming only the project's domains (`ts`, `level`, `logger`, `msg`, `domains`, `error`, `problem`, `attempt`, `retrying_in`, `remaining`, `challenge_type`; text naming another domain is withheld), newest 500 at most; `omitted` older matches, `filtered` other lines and `warning` (why some of its entries cannot be shown, or null); `conflict` for a `domain` reached only through a wildcard while another project's domains cannot all be read; `unavailable` when docker cannot read the log |
| `security.summary` | none | Fleet CVE view: posture counts, quarantined and at-risk projects, suppressions, breaker holds, KEV catalog source and freshness, and `tier_counts` (services by protection tier, as `supply_chain.summary` `counts`; null when the host config cannot be used, listed in `unreadable` like a project or Caddy (`project` is `caddy`) whose supply-chain records cannot be read) |
| `security.project` | `project` | `status` (normal, quarantined, at_risk_running), `findings` with dispositions, `quarantine`, `active_suppressions`, `off_services`, `patches` and `autofixing` (as `project.get`), and `supply_chain` (each service's protection tier, as `supply_chain.project`; null with `supply_chain_error` naming the file when they cannot be read, the rest unchanged) |
| `supply_chain.summary` | none | `targets` (Caddy, then every deployed project, each as `supply_chain.project`), `counts` (declared services per tier, and `bases`: built services' bases per tier; null when the host config cannot be used) and `unreadable` (`target`, `error`: Caddy or a project whose records cannot be read, or null for the host config or the project registry) |
| `supply_chain.project` | `project` | `target` and `services`: `service`, `ref`, `tier` (verified, pinned, cooldown, built, untrusted), `declared` (false for a service neither the manifest nor the compose files declare any more, which only the ledger or autofix records name; not counted), `why`, `soak` (none; soaking, a newer digest waiting out the cooldown; soaked, one the next container-update applies; pending, one waiting for a decision; moved_on, the floating tag now names another digest), `clears_at` (when the soaking or soaked digest may apply), `floating_tag`, `approved_digest`, `approved_how`, `last_failed` (the digest whose apply failed, not offered again), and `base_tiers` (`ref`, `tier`) for a built service |
| `backups.list` | `project` | `snapshots`, newest first: `name`, `kind`, `taken_at`, `size`, `status` (signed, adopted, unsigned, future, untrusted, invalid, unknown) |
| `inbox.list` | `project`? | `bundles` uploaded and not yet deployed |
| `jobs.list` | `project`?, `limit`? (1-200, default 50) | `jobs`, newest first; `unreadable` (`id`, `problem`), present only when some job record cannot be read |
| `job.get` | `id` | One job record |
| `job.events` | `id`, `after`? (default 0) | `events` with `seq` greater than `after` |

`projects.list` is unavailable to 0.13.1 plugins. Use `status.get` fleet
snapshots and targeted `project.get`; use each operation's `project_tiers` for
app/platform coverage. The table describes registered action shapes, including
actions unavailable to plugins. Listing a shape is not permission to invoke it.

`project.health` runs the project's smoke checks inside its containers each time it is called:
its registry tier is observe, but it is not free of side effects, so call it when someone asks rather than
polling it. `project.get` and `status.get` report the result of the platform's own periodic checks.

`project.get.health.status` uses `ok`, `failing`, `critical_stopped` or `unknown`.
Backup `kind` is `nightly`, `predeploy`, `preupdate`, `plugin`, `manual`,
`prerestore`, `premigrate`, `prechown` or `prepause`. Job states are listed in
[Jobs](#jobs). Retain the unknown-enum tolerance above.

### Jobs

A job is the record of a long-running action. Its record has `id` (a ULID), `action`, `principal`,
`project`, `state` (`queued`, `running`, `succeeded`, `failed`), `params`, `worker`, `created_at`,
`started_at`, `finished_at`, `error` (`{code, message}` or null) and `result` (the action's result
once the job has succeeded, in the shape of that action's catalog `result` schema, as
`x-result-of-action` declares; null until then, and null when it fails).

- `params` is the call's params as compact JSON text (keys sorted, no spaces), so
  `json.loads(job["params"])` gives the object back. It is a string because record schemas are
  closed and allow no open object.
- `worker` is null until the job is claimed, then `{boot_id, pid, start_time}`: the boot, process
  id and process start time of the worker running it. Together they say whether that exact process
  is still alive, where a pid alone could have been reused or outlived by a reboot.
- A `running` job whose worker is gone is reported as `failed` with the error code `worker_lost`.
  Such a job is never re-run, since repeating half of a deploy or restore could do harm: check what
  it changed before starting it again.
- A `queued` job that has not started 2 hours after its `created_at` is failed, never run, with
  the error code `expired` (it may no longer be wanted, for example after a platform rollback or
  a job runner outage). Its message names when it was queued and the command that makes the same
  call again.

Events have `seq` (from 1), `ts` and `type`:

- `log`: a line of output, in `message`;
- `step`: a named step (`step`) that `started`, `succeeded` or `failed` (`status`), with an optional
  `message`;
- `state`: the job entered `state`.

Installed job actions publish jobs after authorization; `project.health` runs
inline. Explicit fixture controls simulate app jobs for the local demo.

## Operate actions and approvals

The registry defines these operate-tier actions for operator callers. Installed
plugins can use only the policy-classified subset described in the access model
above, with manage consent for project platform actions. Supported platform jobs
require a complete pinned execution plan; `project.health` runs inline with a
session proof. Stage, promote, unstage, rescan and certs retry are not made
available by manage consent. Each supported platform job holds the project lock
and performs its CLI operation without a dry run.

| Action | Parameters | Returns | CLI |
|---|---|---|---|
| `project.stage` | `project`, `ref`?, `no_pull`?, `dns_pending`?, `public_staging`?, `allow_security_regression`? | `ref` and `id` of the staged release | `stage` |
| `project.promote` | `project`, `no_pull`?, `dns_pending`?, `allow_security_regression`? | nothing | `promote` |
| `project.unstage` | `project` | nothing | `unstage` |
| `project.deploy` | `project`, `ref`?, `no_snapshot`?, `no_pull`?, `redeploy`?, `dns_pending`?, `accept_stale_kev`?, `allow_security_regression`? | nothing | `prod-deploy` |
| `project.rollback` | `project`, `allow_security_regression`? | nothing | `rollback` |
| `project.pause` | `project`, `reason`?, `no_snapshot`? | nothing | `pause` |
| `project.rescan` | `project` | `project`, `complete`, `findings` count, `warnings` | `security scan` |
| `project.resume` | `project`, `skip_security_checks`?, `no_start`? | nothing | `resume` |
| `project.backup` | `project` | `snapshot`, the name of the snapshot it took | `backup` |
| `project.restore` | `project`, `snapshot`? (the newest when omitted), `no_safety_snapshot`?, `allow_unsigned`?, `trust_key`? | nothing | `restore` |
| `project.rehearse` | `project`, `snapshot`? (an off-site one; the newest when omitted) | `snapshot`, `coverage` (`restore_and_checks`, or `restore_only` when the project has no smoke test), `checks` (`name`, `result`, `detail`) and `not_shown`; any outcome but a pass fails the job, naming it. A `snapshot` the remote does not hold is `invalid_params`. Not open to installed plugins | `rehearse` |
| `project.certs_retry` | `project`, `dns_pending`? | `hosts` (each `host`, `issued`, the `probe` of what Caddy serves on 127.0.0.1:443, `last_error`) and `all_issued` | `certs retry` |
| `supply_chain.pin` | `project`, `service`, `reason` | nothing | `supply-chain pin` |
| `supply_chain.unpin` | `project`, `service` | nothing | `supply-chain unpin` |
| `supply_chain.approve` | `project`, `service`? (every held service when omitted) | nothing | `supply-chain approve` |
| `supply_chain.untrust` | `project`, `id` (the trust's decision id) | nothing | `supply-chain untrust` |

stage, promote and deploy run the DNS preflight first: a host whose A or AAAA records (at any
public resolver or authoritative server) are not this box's, or whose CAA bars Let's Encrypt,
fails the job naming it, unless `dns_pending` is true. `project.certs_retry` refuses within 15
minutes of the box's last retry (any project's; a failed reload does not count), forces a Caddy reload (restarting pending issuance for every
name on the box without a certificate; issued sites are untouched) and fails when a host still
has no valid certificate after 2 minutes.

`allow_security_regression` (the reason, logged and alerted), `accept_stale_kev`, `no_snapshot`
(a later rollback would have no data to restore), `no_safety_snapshot`,
`skip_security_checks`, restore's `allow_unsigned` and `trust_key`, and stage's
`public_staging` weaken a control, so they carry `x-tier: "govern"`: a caller without govern
gets `forbidden`, naming the command the operator runs over SSH instead. `project.resume` refuses
`no_start` with `skip_security_checks` as `invalid_params`, since it starts nothing. A backup that
writes no snapshot (its backup type is `none`, the project is quarantined, or an open install
leaves unclear what to dump) fails, saying which. A blank `reason` on `project.pause` is
`invalid_params`.

Four govern actions are defined as jobs and are not open to agents; the two
supervisor-only supply-chain actions run inline as explained below: `project.recover`
(`project`; restarts the build the health monitor stopped, as `recover`),
`project.abandon_install` (`project`; undoes an open install before its hook ran, as
`prod-deploy --abandon`), `supply_chain.skip_cooldown` (`project`, `service`?, `reason`,
`digest`? (apply only if the digest the cooldown holds for `service` is this one); applies now
the digest the first-seen cooldown holds for the service, or for every soaking service when
omitted, as `supply-chain skip-cooldown`; on a CVE-quarantined project it approves the digest
without starting it, for `security resume`) and `supply_chain.accept_drift` (`project`,
`service`?, `reason`; approves the digest a drifted service runs now, or every drifted
service's when omitted, only when the drift is exactly what container-update reported, as
`supply-chain accept-drift`). All four return nothing.

`supply_chain.trust` (`project`, `name`, `issuer`, `subject_regexp`, `match_prefix`, optional
`source_repository`, `reason`, `attestation`; returns nothing; `supply-chain trust`) is a govern job that agents may run: it
trusts a publisher's keyless signing identity for the project, so a new digest it signs skips the
first-seen cooldown. It names one exact signer: `issuer` is one literal https URL, and
`subject_regexp` is either `^<the identity, metacharacters escaped>$` or a workflow identity up to
`@refs/tags/` followed by exactly `[^/@]+$`. At the issuer
`https://token.actions.githubusercontent.com`, `source_repository` (`owner/name`, the GitHub
repository whose workflow signs) is required; at any other issuer it is refused. `match_prefix` is
a canonical repository prefix
ending in `/` or one full repository, and `attestation` is 40 to 2000 characters (without
surrounding space) on one line, with at least one `https://` URL, saying what was checked and
where. `name`, `reason` and `attestation` refuse control characters. Anything else is
`invalid_params`. The job verifies the
project's images under the prefix and fails, recording nothing, when any does not verify or none
matches. The `accepted` audit record carries every parameter, the attestation included.

`supply_chain.trust_host` (`name`, `issuer`, `subject_regexp`, `match_prefix`, optional
`source_repository`, `reason`) and
`supply_chain.untrust_host` (`id`) are the host-wide forms (`supply-chain trust --host`,
`untrust --host`): govern, not open to agents, and supervisor-only as below. They have no
project, so they are not jobs: they run inline in the supervisor's process, which takes each
project's lock in turn to update its ledger.

The two supply-chain ones are also supervisor-only, as are the two host-wide trust actions. Only an operator on the supervisor route
may run them: the supervisor account running `sudo boxmunge-server ...` as root
(`operator:supervisor`), and they then run inline in that process, under the project lock,
never through the job queue. Anyone else, the deploy user's operator (`operator:ssh`, the deploy
shell) included, is refused with `forbidden`, with a message that names the command the
supervisor runs: `sudo boxmunge-server job run <action> '<params>'`. The job worker refuses a
queued supervisor-only job outright, whatever principal its record names. This keeps the
decisions from agents, the deploy shell and the API. Code already running as the deploy user
has the deploy user's authority over the deploy-owned decision and ledger files, so it is outside
this control.

High-risk calls need the operator's fresh approval:

1. `POST /v1/approvals` with `{"action": "project.pause", "params": {"project": "shop"}, "session_proof": "<fresh gate proof>"}`.
   The server resolves the call into a plan (the exact release and snapshot) and returns
   `{"approval_id", "approve_url"}`.
2. Send the operator's browser to `approve_url`. The platform's own page shows the plan, and the
   operator confirms with a passkey. Your plugin never sees the credential.
3. Wait for the matching `approval` event on the existing `/v1/events` SSE stream.
   Only this plugin's approvals are included. Each event has `approval_id`, `status` and `expires`;
   status is `pending`, `approved`, `failed`, `expired` or `unavailable`.
   Host change notifications deliver these updates; waiting needs no result polling.
   After reconnect, a single `GET /v1/approvals` provides current states. Events may overlap
   catch-up results, so handle them idempotently. Gate pages use COOP and send no popup messages.
4. Once approved, `POST /v1/actions/project.pause` with `{"params": {...}, "approval": {"approval_id": "..."}}`.
   You get a job back. Retrying the same call with the same approval returns the same job.

A plugin may have four unexpired approval records, including completed or failed ones.
The box allows 128 unexpired approvals and 32 enrollments; enrollment links last ten minutes.
Login starts are stateless and consume no slots in either store. Capacity refusals on approval
requests use `approval_invalid`; wait for records to expire before requesting another.

An approval expires two minutes after the request is created, including time
spent preparing and confirming it. It is good for one call and only for exactly
the parameters and plan the operator saw. If the project changes before the job runs, the job fails with `stale_approval`. A
deploy that would change the project's policy is `governed_change`.

The 0.13.1 policy-classified subset supports pause, resume, backup, signed
restore, app actions and pinned deploy/rollback plans. Other registered release
operations remain SSH-only for plugins.

Release plans compare the full manifest, all raw Compose documents, the resolved
model and Caddy settings. Unknown policy fields stay governed. Workers check the
code, source hash/full Git SHA, policy fingerprint and image records under the
project lock. The existing release core consumes the selected recorded digests.
Admission does not pull or build images: a registry image absent from the local
store needs an SSH pull or stage first. Unpinned build inputs, host pre_deploy
hooks, explicit redeploy, open-install recovery and Git rollback without an
isolated candidate tree stay on SSH. Existing SSH hook behavior is unchanged.
Certificate changes stay on SSH. Supply-chain operations require both explicit
classification in policy and a supported pinned plan. Ceremony never bypasses
these checks.


## Dev mode: build without a server

You need Python 3.11 or newer and a clone of this repository.

```sh
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/pip install --no-deps -e .

.venv/bin/boxmunge-apid --make-fixture ~/bm-fixture
.venv/bin/boxmunge-apid --dev --root ~/bm-fixture --socket ./api.sock --plugin webui
```

Conformance and repository tests also need the development dependencies in
`requirements-dev.txt`; follow the [contributor setup](../CONTRIBUTING.md#development-setup).
The [SDK instructions](../sdk/README.md#run-conformance-checks) separate Python-only vectors
from checks requiring Node and Go.

The fixture is a realistic box: `shop` running with a deploy history and findings, `blog` paused,
`billing` quarantined for an actively exploited CVE, `wiki` failing its smoke check with a staged release,
`newapp` registered but never deployed, plus backups, inbox bundles, an operational log, a health
report and finished jobs with events. Timestamps are relative to when you made it; make a new one
for fresh data.

Ordinary dev mode serves only directories made by `--make-fixture`, only observe actions, and only as
`plugin:<name>` with an observe grant. It writes the audit log into the fixture
(`logs/audit.jsonl`), where refused calls show up.

When a test harness or supervisor starts the server, pass `--exit-on-stdin-eof` and give it a stdin
pipe: the server stops when the pipe closes, so a supervisor that is killed outright cannot leave
it running.

### Walkthrough

```sh
S=./api.sock
curl -s --unix-socket $S http://boxmunge/v1/actions | python3 -m json.tool | head -40
curl -s --unix-socket $S -d '{"params": {}}' http://boxmunge/v1/actions/status.get
curl -s --unix-socket $S -d '{"params": {"project": "billing"}}' \
     http://boxmunge/v1/actions/project.get
curl -s --unix-socket $S -d '{"params": {"project": "shop", "service": "web", "tail": 5}}' \
     http://boxmunge/v1/actions/project.logs
curl -s --unix-socket $S -d '{"params": {"level": "error"}}' \
     http://boxmunge/v1/actions/oplog.query
JOB=$(curl -s --unix-socket $S -d '{"params": {"limit": 1}}' \
      http://boxmunge/v1/actions/jobs.list | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["jobs"][0]["id"])')
curl -s --unix-socket $S -d "{\"params\": {\"id\": \"$JOB\", \"after\": 3}}" \
     http://boxmunge/v1/actions/job.events
curl -s --unix-socket $S -d '{"params": {"project": "shop\n"}}' \
     http://boxmunge/v1/actions/project.get     # 422 invalid_params
```

`curl -d` sends a POST with `Content-Length`, which is all the server needs.

### Admission evidence and rollback

Job records retain their existing format. Newly queued non-operator jobs have an immutable,
versioned `<id>.admission.json` sidecar in `state/jobs/`, written and synced before publication.
It binds the job id, action, canonical parameters, principal and plan. The worker refuses missing,
unreadable or mismatched evidence before running anything, and rechecks admitted state under the
project lock. An old agent job without evidence must be submitted again. Operator jobs keep their
existing behavior. Retention removes evidence with its job and eventually removes orphan evidence.

A 0.12 worker reads the unchanged job format and refuses plugin principals even when a sidecar is
present. Downgrade therefore cannot turn a plugin job into an operator job.
Plugin release execution still requires one of the supported pinned plans described above.

### Passkeys and plugin lifecycle

Plugins, the UI and app keys need a remapped box. Run
`sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate` before installing plugins,
running `ui setup` or deploying a project with `admin:`. The migration that 0.12.10 runs, and
its rollback, refuse while any plugin, UI state or app key exists (an empty
`config/ui-state` directory does not count); remove plugins with `plugin remove`,
app keys with `ui app-keys remove`, and UI state with `ui teardown` on 0.13 or later
first (a box back on 0.12 has no such commands: the supervisor removes each path the
refusal names with `sudo rm -r <path>`).
Removal works on a box that is not remapped yet.

The first-run entry point is `ui enable AUTH_HOST`, from the deploy shell (root's
fixed `boxmunge-ui enable *` sudo rule), over supervisor SSH, or through
boxmunge-cli's supervisor transport. A first enable (or `--all-projects`) writes
root's `"*"` observe entry for the dashboard (origin `ui enable`) so it views
every project, including later ones, app data included; a first enable also
opens a 24-hour claim window that one passkey sign-in on any dashboard closes
(the window covers every dashboard plugin on the box, not only the starter); see
OPERATIONS.md, "Enable the optional UI". It checks DNS and any existing auth host
before changing state, then probes anonymous registry access. A release installs
`ghcr.io/boxmunge/dashboard-starter:<version>` using its own running version
(including `X.Y.Z-rc.N`), verified by digest against the `release.yml` identity
of any release tag in `boxmunge/boxmunge` (the upgrade shim's pin), with issuer
`https://token.actions.githubusercontent.com`. Development versions refuse and
print the manual `plugin install` route. It wraps the existing setup, plugin
install and enrollment steps, and a completed rerun makes no changes. Each
platform upgrade or rollback reinstalls the starter at the running version by
itself (the `dashboard-version` health check reports a failed attempt and its
automatic retry).

Allow HTTPS to `ghcr.io` and `pkg-containers.githubusercontent.com` for the image,
plus `rekor.sigstore.dev` and `tuf-repo-cdn.sigstore.dev` for its signature (the
egress table in `docs/on-server/SECURITY.md`). Enable checks all four first and
names each one it cannot reach. An unavailable image (401/403/404) is reported
separately from a connection failure;
either refusal changes nothing. The release signature binds the image to its
`ghcr.io` repository, so a copy in another registry does not verify.

`ui setup --auth-host HOST` is the underlying host-key setup command. It creates the sign-in keys and host, not the gate; the
gate is installed with the first plugin. For a box that only runs a custom dashboard, use
`plugin install --auth-host HOST` and then `ui enroll`: no starter and no claim window.
See [How dashboards share the box](plugins/CUSTOM_DASHBOARDS.md#how-dashboards-share-the-box). `ui enroll` creates a
short-lived enrollment link over SSH. `ui passkeys list` and `ui passkeys remove`
are the operator's recovery tools. The gate exposes narrow enrollment, login and
approval pages. It never gets passkey-store write access or a signing key.
Challenges are single-use. The verified credential counter and nightly digest
are durable before an approval becomes usable. Only high-risk approvals enter
that normal nightly digest; there is no per-action push or phone approval step.

Source-first installation is described in [PUBLISHING](plugins/PUBLISHING.md#private-plugins-from-source).
Root installs from private Git or a bundle; the deploy user redeploys through the
root runner. Public registry installs still verify a signed OCI digest against
an explicitly chosen publisher. Source and registry plugins share runtime and
gate protection. A schema-4 release manifest is:

```yaml
schema_version: 4
project: dashboard
plugin:
  name: dashboard
  api: ">=1.0,<2.0"
  role: ui
  routes: {host: ui}
```

`project` equals `plugin.name`; `api` is exactly `>=1.0,<2.0`; `role` is `ui`,
`assistant` or `service`. `routes` contains only `host`. Without install
`--host`, the host becomes `<routes.host>.<box hostname>`. Optional
`plugin.version` is semver and `plugin.source` contains only `dockerfile`.
Optional `services` is exactly `{ui: {port: 8000, internal: true}}`; optional
`build.network` is `default` or `none`, defaulting to `default`. Ordinary
project settings, hooks and admin declarations are refused. Schema 3 is legacy;
its old grant fields do not control 0.13.1 consent.

The image's `/boxmunge/manifest.yml` must be a regular file at most 64 KiB.
Validate with `python -m boxmunge.plugin_manifest PATH`. The runtime supplies
`BOXMUNGE_API_SOCKET` and the registered `BOXMUNGE_UI_HOST`; serve on
`0.0.0.0:8000` as the assigned numeric UID without requiring `/etc/passwd`.
The root filesystem is read-only, with persistent `/data` and a 16 MiB `/tmp`
(`noexec`, `nosuid`, `nodev`). Limits are 256 MiB memory, 64 tasks including
threads, and 0.5 CPU. Capabilities are dropped and new privileges disabled.
The image cannot override platform mounts, identity or runtime networking.

Before rolling back to 0.13.0, remove source plugins. Legacy registration grants
apply again on downgrade; grants changed there are not re-migrated on
re-upgrade. New installs carry a self-named observe placeholder for 0.13.0
readers, granting no real project in the shared namespace. See [migration
details](on-server/OPERATIONS.md#plugin-access-in-0131).

`plugin access`, `plugin remove` and `plugin heal` are SSH-only. Removal clears
box consent and root flags and reports project snapshots still naming the
plugin; those projects must redeploy to remove that exposure. Install reports
existing consent for a reused name. Health continues reporting dangling manifest
consent until it is removed. Project deletion clears its box-side and sensitive
entries too.

The gate and plugins use private ingress networks, mapped numeric UIDs and
systemd sockets. Units ship inactive. Installation, `ui setup` and app-key
provisioning refuse during upgrade health probation. Before forcing a downgrade
below 0.13, remove every plugin (`plugin remove NAME`), every app key
(`ui app-keys remove PROJECT`), remove admin declarations and redeploy, then run
`sudo boxmunge-server ui teardown --yes`. Teardown removes keys, passkeys and
sessions; reinstall/setup and re-enrollment are needed to enable them again.
Retained project files and backups require the private ownership record before
container teardown; unowned projects are left for supervisor inspection.

Provision records the identity of the project directory it creates. A retained runtime directory
alone cannot claim a project. Ordinary project registration, deployment and deletion refuse
plugin-reserved names. A missing or mismatched ownership record requires supervisor inspection;
heal never adopts such a project implicitly. Repairs report inactive or busy entries independently
and continue with other plugins. Repair failures never roll back a platform upgrade. Every slot
apply refreshes running API services and the enabled gate independently of plugin registrations.

## Application identity actions (operator only)

The registry defines these govern-tier actions for operator callers over SSH
(`boxmunge identity`). No plugin can be granted any of them, and they are
absent from the plugin catalogue. Each calls the root identity helper over SSH
only; any other route answers `unavailable`. Only `identity.realms` and
`identity.status` are open to agents (MCP). `identity.invite` and
`identity.reinvite` return a one-time bearer enrolment link, and
`identity.members` returns personal data, so none of them is ever open to an
agent.

| Action | Parameters | Returns |
|---|---|---|
| `identity.realms` | none | the realms on the box, each with its member projects |
| `identity.status` | `project` | the project's realm, client, roles and brand |
| `identity.rotate_secret` | `project`, `staging`?, `revoke_previous`?, `revoke_sessions`? | the new client's ids; the secret goes to the project's `identity.env` and is never returned |
| `identity.invite` | `realm`, `roles`?, `realm_admin`?, `ttl_seconds`?, `name_hint`? | the enrolment link, returned once, and its expiry |
| `identity.members` | `realm` | the realm's users and pending invites |
| `identity.disable` | `realm`, `user_id` | the user's state and what was ended |
| `identity.enable` | `realm`, `user_id` | the user's state |
| `identity.reinvite` | `realm`, `user_id`, `ttl_seconds`? | a new enrolment link, once |

## Access actions (keys, not plugins)

A session with a key uses these to see its own access and to ask the owner for
more (`boxmunge access`). No plugin can be granted any of them. The first three
are open to agents (MCP). A request changes nothing until the owner approves it,
at the gate's `/approvals` page with a passkey that may approve access, or with
`sudo boxmunge-server access approve`. The owner gets a notice when one is
waiting, at most once an hour for each key holder, and `health.get` says how many
are: the number only. A plugin's level on a project can be asked for this way too:
`boxmunge access request plugin <plugin> --project <project> --level <observe|operate|manage|none>`.

| Action | Parameters | Returns |
|---|---|---|
| `access.whoami` | none | the calling key, its projects and presets, and for the owner every key |
| `access.requests` | none | the requests this key's holder made and their state; for the owner, all |
| `access.request` | `change` (`key`, `project` or `plugin`), `values` | the request, its state and the next step |
| `access.approve` | `id`, `hash`, `revision` | the request's final state; the supervisor account only |

## Reference dashboards

The [starter and badge](../plugins/README.md) run locally or as reviewed plugin
images behind the gate. The starter has app panels, risk-based actions, a
confirmation modal, an approval popup and live fleet SSE snapshots. Installed
job progress has the limitation below. The [coding-agent
guide](plugins/BUILD_A_DASHBOARD.md) walks through both sides.

### Live event streams

Installed plugins can use fleet `/v1/events`. The job-stream format below is
served to operator callers; installed job streams currently return 403.

`GET /v1/jobs/<id>/events` sends SSE `job` messages with numeric `id: <seq>` and
`data: {"api_version":"1.0","ok":true,"data":{"id":"<job>","event":{...}}}`.
Reconnect with one `Last-Event-ID` header to receive only later events. Invalid, duplicate or
ahead-of-log cursors are refused before streaming. A `complete` message carries the terminal job
record, including any error; close your EventSource on it. The record is authoritative even if a
worker died before writing its last state event. Corrupt sequence gaps/duplicates fail explicitly.

`GET /v1/events` sends `snapshot` messages containing `data.status` (`status.get`), `data.health`
(`health.get`) and `data.jobs` (`jobs.list`, newest 12). Changed fleet snapshots
carry a content-hash ID only when no app-event subscription is attached. With
app events, only app frames advance the opaque app resume ID; fleet snapshots
and approval changes do not overwrite it.
A snapshot is sent when the [live state](#live-state) changes (within a second or two of a
job or project change) and is re-checked every 10 seconds. Every connection begins with a snapshot from the live state, so a
reconnect costs the box nothing; this stream is not a historical event journal,
and a fleet Last-Event-ID does not request replay. Unchanged snapshots are suppressed: ages
(`collected_at`, `checked_at`) changing alone send nothing. While the box's first health pass
is still running, a new stream's snapshot has `health: null` and `pending: ["health"]`, and
the full snapshot follows.

### Live state

The serving daemon keeps one shared copy of `status.get`, `health.get` and `jobs.list`,
whatever the number of dashboards, tabs and status screens. It runs only while something
reads it or a fleet stream is open, and stops two minutes after the last. Jobs and project
state are reloaded when their files change (checked every one to two seconds) and every 30
seconds. Health runs in tiers: quick state checks every 5 seconds, Docker, network and
log checks every 60 seconds and shortly after a job or project change. The serving daemon
never runs the root-only checks itself: their results always come from root's five-minute
health record, with `tier` root, its time as `checked_at` and its age in their detail. While
that record is missing or stale, those checks are left out and one `root-health-record`
warning says why. Each answer carries
`collected_at` (when it was last confirmed against the files it watches) and `stale`: null when current, otherwise the
reason it may be out of date (a refresh that failed, or none for a while). Old data is never
presented as current. Permissions apply per caller on every read, exactly as for a live read.
`health.get` with `fresh: true` runs every check now (the root-only ones still come from
root's record) and updates the shared copy.

`app.data` answers from a short-lived cache per plugin, project, endpoint, arguments and
cursor: up to 10 seconds old, then served with `stale: "refreshing"` while one background
read runs, or with the refresh's error as `stale`. `fetched_at` says when the app answered.
A finished job or deploy on the box, or an app event from the project, makes the next read go
to the app, so a read after an action always sees its effect.

Both streams check authorization on every read, emit a heartbeat comment every
10 seconds, provide `retry: 2000` and a `reconnect` rotation message before
closing after 60 seconds to bound connection lifetimes. EventSource reconnects
automatically. At most four streams are open per daemon, within its
16-connection transport limit. The host service admits up to 512 streams
separately from ordinary requests, and shares one state notification watcher
among subscribers. Slow receivers are disconnected after two seconds blocked
writing. Shutdown wakes streams immediately. Before HTTP 200, errors use the
usual JSON status/envelope; after headers, `api_error` messages carry an error
envelope and the stream closes. A browser should show disconnection/stale data
and retry; it must not silently show old data as live. JSON `job.events` remains
available to operator callers. Installed job SSE also calls `job.events`, which
policy refuses, so it currently returns HTTP 403 `forbidden`. Installed plugins
must poll `job.get` for the final job record; they cannot receive job-event
progress in this tree.

### Live box metrics

`metrics.get` is a default read at the observe level: any registered plugin may
call it without project consent, unless the box policy's `platform_reads` list
leaves it out. The data is box-wide: every registered project's row is included,
and a project's row needs no consent from that project (as `status.get` rows).
One sampler per box serves every caller: it reads the kernel's counters every
2 seconds (`/proc`, `/sys` and each container's cgroup v2 files; never
`docker stats`) and keeps 15 minutes of samples. On a box it runs for as long
as the host service does, watched or not, so the first read returns the last 15
minutes (less only in the first 15 minutes after the service starts). Each tick
is a few kernel-file reads per container, so running it unwatched costs little.

The result has `interval_s` (2), `window_s` (900), `since` (when this run of the
sampler started; older history does not exist), `cpus` and `samples`, oldest
first. `limit` defaults to 150 (5 minutes); on a box with very many projects an
answer holds fewer samples so it stays within the host API's response size.

| Field | Meaning |
|---|---|
| `seq` | Increases by one per sample. It starts at the host service's start time in Unix seconds, so a cursor from before a restart is always lower. A gap means you missed samples: read them with `after`. |
| `at` | When the sample was taken (UTC). |
| `box` | `cpu_pct` (0-100, the whole box), `mem_used_bytes`, `mem_total_bytes`, `net_rx_bytes_per_s`, `net_tx_bytes_per_s` (physical interfaces), `disk_read_bytes_per_s`, `disk_write_bytes_per_s` (physical disks), `disk_used_bytes`, `disk_total_bytes` (the root filesystem) |
| `projects` | One row per registered project: `project`, `containers` (running), `cpu_pct` (share of the whole box, comparable with `box.cpu_pct`), `mem_bytes` (as `docker stats`), `net_rx_bytes_per_s`, `net_tx_bytes_per_s`, `disk_read_bytes_per_s`, `disk_write_bytes_per_s`, `unavailable`: its production containers. `staging`: `null` while no container of its staging copy runs, else the same fields (`containers` to `unavailable`) for those containers |
| `unavailable` | `{metric, reason}` for each box metric (`cpu`, `memory`, `network`, `disk_io`, `disk_space`) or `projects` that could not be read |

A value the box cannot measure is `null` with a reason, never `0`. Reasons are
short and stable: `source unreadable`, `containers not mapped to projects`,
`mapping containers`, `no previous reading`, `counter went backwards`,
`no CPU time elapsed`, `container started`, `no running containers` and
`CPU count unknown`; a project row joins its reasons with `; `. The details
(files, containers, Docker's message) go to the box's operational log, at most
once a day per source, never to plugins. A missing or malformed kernel file
nulls that metric; a project row's problems null only the fields they touch.
Rates are `null` for one sample after a container starts or restarts or a
counter goes backwards. A project with nothing running has `containers: 0` and
`null` values with reason `no running containers`; its staging copy may still
run, under `staging`. A staging copy belongs to its project (compose project
`<name>-staging`), never a row of its own, unless a project is registered under
that very name. When Docker cannot say which
containers belong to which project, `projects` is empty and `unavailable` names
`projects`. If the sampler itself fails, `metrics.get` answers `failed` for
30 seconds and then starts a fresh run, with an empty history. Each failure in
a row doubles that wait, up to 10 minutes; a good reading resets it.

Charts: read history once with `metrics.get`, then open
`GET /v1/events?metrics=1`. That is the fleet stream with one extra `metrics`
message per new sample, whose `data` is one sample. Metrics messages carry no
SSE `id`, so the fleet and app resume IDs are unchanged. After a reconnect,
compare `seq` with the last one you drew and fill any gap with `metrics.get`
`after`. Each poll is an ordinary `metrics.get` read, so a grant or policy
change applies within one interval. If metrics fail on an open stream, it sends
one `metrics-error` message (`code`, `message`) and no more metrics on that
connection; fleet snapshots continue. Sizes: about 0.3 KB per sample for the box
plus about 0.25 KB per project row (twice that while its staging copy runs). Pass `project` to keep one project's row.
Any other query on an event stream is refused with `invalid_params`.

### Web traffic and shield

`traffic.get` and `shield.get` are default reads at the observe level, like
`metrics.get`: counts, scenario names and project names only. Addresses,
countries and networks are never in them; they are in the security view
`GET /v1/security/shield` (see [Opt-in security views](#opt-in-security-views)).
One watcher per box serves every caller. Nothing is read per request.

**Traffic** comes from Caddy's own per-host metrics, which boxmunge turns on and
serves on a unix socket in Caddy's own config volume only (never a port). The watcher reads them every
10 seconds. Caddy keeps no history, so the watcher keeps 15 minutes in 10-second
steps and 24 hours in 1-minute steps. It runs for as long as the API worker runs
(it feeds the [usage history](#usage-history)); in a process that records no
usage it starts at the first read and runs until 24 hours after the last one.
`since` says when this run began. Each window's
`covered_s` says how many of its seconds the history holds. A request counts
under its project when its host is one of the project's manifest `hosts`. Other
hosts (the UI, an override's extra names, requests for a host the box does not
serve) count only in `box`. While a project's staging site is up, requests to
its `staging.<host>` names count under that project's `staging`, never its
production figures.

The result has `step_s` (10), `since`, `windows` and `unavailable`. Each window
has `window` (`15m` or `24h`), `seconds`, `box`, `projects` (one row per
project with hosts: its production hosts' figures, and `staging`, `null` unless
its staging site is up, else the same summary fields for the staging hosts) and
`series` (production hosts only):

| Field | Meaning |
|---|---|
| `requests`, `rps` | Requests finished in the window, and per second of `covered_s` |
| `status` | `2xx`, `3xx`, `4xx`, `5xx` counts |
| `bytes_out` | Response body bytes |
| `p50_ms`, `p95_ms` | Latency estimated from Caddy's duration buckets (5 ms to 10 s); `null` with no requests |
| `covered_s` | Seconds of the window the history covers; with `0`, every value above is `null` |
| `series` | Points oldest first: 10-second points for `15m`, hourly points for `24h`. Each has `at`, `covered_s`, `box` and `projects`, each with `requests`, `5xx`, `bytes_out` |

A Caddy config reload (every deploy) restarts Caddy's counters; the watcher
notices and loses nothing but requests finished in the moment between a read and
the reload. If Caddy cannot be read, `unavailable` holds `{source: "caddy",
reason}`. The values already gathered stay, and the next good read covers the
gap. Reasons: `Caddy metrics not enabled` (the Caddyfile's metrics settings
are not in place yet; `sudo boxmunge-server _caddy-metrics-apply`),
`source unreadable`, `source output too large`, `unexpected source format`,
`first reading pending` (the first two readings take 10 seconds), and
`{source: "projects"}` `hosts not mapped to projects`. Pass `project` to keep
one project's rows.

**Shield** reads CrowdSec every 60 seconds while a `shield.get` came in the last
15 minutes. It runs `cscli decisions list -l 0` (every active local ban) and
`cscli alerts list --since 24h -l 2000` (the newest 2000 of the last day's
alerts). It also counts failed passkey sign-ins in
the audit log over 24 hours. The result:

| Field | Meaning |
|---|---|
| `checked_at` | When the sources were last read; `null` before the first read, which a first `shield.get` starts at once |
| `bans` | `active` (bans in force), `new_24h` (bans issued), `alerts_24h` (attacks detected), `capped` (true when the day had 2000 alerts or more: the two 24 h counts are of the newest 2000) |
| `scenarios_24h` | Up to 8 `{scenario, label, alerts}`, most alerts first; `label` is plain words, e.g. `crowdsecurity/ssh-bf` is "SSH password guessing". A scenario that is not `author/name` (a manual ban's free text) is `manual` ("Manual ban") or `other` ("Other") |
| `passkey_failures` | `count_24h`, and `since`: the count is whole from then (later than 24 hours ago when the audit log was rotated or is longer than the watcher reads on start) |
| `firewall` | Packets the firewall dropped, counts only, and what they are (see below) |
| `unavailable` | `{source, reason}` for `bans`, `alerts` or `passkeys`; that source's fields are `null` |

Reasons: `CrowdSec not installed`, `source unreadable`, `source output too large`,
`unexpected source format` and `first reading pending`.

**Firewall drops.** Reading nftables' counters needs a privilege the API worker
does not have, so root's five-minute health tick reads them (`nft -j -t list
ruleset`, `iptables-save -c` and `ip6tables-save -c`, each at most 10 seconds) and keeps 24 hours of five-minute points in a
record of its own; the watcher reads that record with the other shield sources.
`firewall` has `as_of` (when root last wrote the record; `null` when there is
none), one object per source, and its own `unavailable`. The sources are `ufw`
(UFW's rules that drop or reject: invalid packets, deny and limit rules; plus
UFW's default deny, the `filter` tables' INPUT and FORWARD chain policy, counted
while it is DROP) and `crowdsec` (the rules that drop CrowdSec's bans on the
input and forward hooks). Each has:

| Field | Meaning |
|---|---|
| `packets_5m`, `bytes_5m` | Dropped between root's last two readings, normally 5 minutes apart |
| `interval_s` | The seconds between those two readings |
| `per_min` | `packets_5m` per minute of `interval_s` |
| `packets_24h`, `bytes_24h` | Dropped over the last 24 hours the record covers |
| `covered_s` | Seconds of the last 24 hours the record covers (at most 86400) |

A rule replaced (a reboot, `ufw reload`, a bouncer restart) starts its counter
again; its drops are counted from zero, never as a negative. A source in
`firewall.unavailable` has `null` values and `covered_s` 0. Its reasons:
`UFW not active`, `CrowdSec firewall tables not loaded`, `no previous reading`
(the first reading after the record or the source started), `source unreadable`
(nft could not be read), `source output too large`, `unexpected source format`,
`firewall counters not recorded yet` (no record: root's health timer has not run
yet), `firewall record stale` (not written in 15 minutes), `firewall record not
trusted` (not root's alone), `firewall record dated in the future` and
`first reading pending`. If the watcher itself fails, both reads answer `failed`
for 30 seconds and then start a fresh run. The preview adapters relay
`/api/traffic` (`project`?) and `/api/shield`.

**What the drops are.** `firewall.detail` comes from a second record root's
tick refreshes every 15 minutes, counts only, never an address:

| Field | Meaning |
|---|---|
| `as_of` | When root last wrote the record; `null` when there is none |
| `ports` | `{logged, unparsed, top}`: UFW's `[UFW BLOCK]` and `[UFW LIMIT BLOCK]` kernel log lines of the last 24 hours this boot (`journalctl -k`, at most 20 seconds and 16 MiB), and the 5 most blocked `{proto, port, count}` (`port` is `null` for ICMP and other protocols without one); `unparsed` counts UFW lines without `PROTO`, left out of `top`. UFW rate-limits its log, so these are a sample of the drops, not every one |
| `bans` | `{total, top}`: CrowdSec's active bans, and the 8 largest groups `{scenario, label, origin, count}`, counted read-only in CrowdSec's database. `origin`: `crowdsec` (detected on this box), `community` (the community blocklist), `lists` (subscribed blocklists), `manual` (cscli or the console) or `other`; `scenario` and `label` as in `scenarios_24h` |
| `unavailable` | `{source, reason}` for `ports` or `bans`; that field is `null` |

Reasons: `source unreadable`, `source output too large`, `unexpected source
format` (a ban whose end time cannot be read),
`CrowdSec not installed`, `firewall detail not recorded yet`, `firewall detail
record stale` (not written in 45 minutes), `firewall detail record not
trusted`, `firewall detail record dated in the future` and `first reading
pending`.

### Scheduled jobs

`schedule.get` is a default read at the observe level. systemd's timers start
boxmunge's periodic work and a few of the OS's own; root's five-minute health
tick asks systemd about each (one `systemctl show` with explicit properties,
`TZ=UTC` and `LC_ALL=C`, at most 10 seconds) and keeps the answer in a record the API worker reads. The
answer is as of that tick: a job that started or ended since shows as it was
then. The health tick itself is not listed; `as_of` is its last run.

| Field | Meaning |
|---|---|
| `as_of` | When root last wrote the record; `null` when there is none |
| `jobs` | Running jobs first, then by next run. Each: `unit` (the systemd service), `label` (plain words), `kind` (`boxmunge` or `os`: AIDE's `dailyaidecheck`, `apt-daily`, `apt-daily-upgrade`, listed only when installed), `state`, `started_at` (while running), `last`, `last_trigger_at` (when its timer last fired; kept across reboots, unlike `last`), `next_at` (`null` while its timer is stopped) |
| `state` | `running`; `scheduled` (its timer waits); `off` (its timer is stopped: it runs only when started by hand); `missing` (a boxmunge timer systemd does not know) |
| `last` | The last run since boot, `null` if none or while running: `started_at`, `ended_at`, `ok`, `result` (systemd's, with `_` for `-`: `success`, `exit_code`, `signal`, `core_dump`, `timeout`, `watchdog`, `start_limit_hit`, `resources`, `oom_kill`, `exec_condition`, `protocol` or `other`) and `exit_status` (the exit code, or the signal's number) |
| `unavailable` | `null`, or why `jobs` is empty or old: `source unreadable`, `source output too large`, `unexpected source format` (a time systemd printed in another form than `@<seconds>` for `*Timestamp` or `Tue 2026-12-22 02:01:08 UTC` for a timer's next and last run, a unit missing from its answer), `schedule not recorded yet`, `schedule record stale` (not written in 15 minutes; the last `jobs` are kept), `schedule record not trusted`, `schedule record dated in the future` |

The nightly maintenance job runs the CVE scan and then the container update,
each allowed to fail without failing the job: their own alerts report them.
The preview adapters relay `/api/schedule`.

### Usage history

`usage.get` is a default read at the observe level, like `metrics.get`: each
project's share of the box's CPU time and web traffic over `24h`, `7d` or `30d`
(`window`, required). It answers totals, not rates: to draw a share, divide a
row by its section's sum (the projects plus `other`). The API worker records
the history from the metrics sampler and the traffic watcher. While the UI is
enabled the worker runs from boot, whether or not anyone calls the API, and
the `app-admin` health check warns when it is not running. The worker keeps
the history in `state/usage-history.json` across restarts, in 5-minute buckets for the last
24 hours and 1-hour buckets for 30 days, so a window's edge is accurate to one
bucket. It saves every 5 minutes and on a clean stop, so an unclean stop (a
killed worker, power loss) loses up to the last 5 minutes. A process other
than the worker answers from the saved file, reread when it changes; if it
cannot read the file, `usage.get` answers `unavailable` rather than empty
figures. **The history starts at the upgrade that added it** (0.13.5): until it
has run a full window, `covered_s` is less than the window.

| Field | Meaning |
|---|---|
| `window` | The window asked for |
| `since` | When this history began: the upgrade, or a fresh start after the file could not be used (the reason is in the operational log, the old file kept beside it as `usage-history.json.corrupt-<time>`) |
| `covered_s` | The larger of the two sections' `covered_s` |
| `cpu.projects` | `{project, env, cpu_seconds}`: CPU seconds the project's containers used (one CPU busy for one second is 1); `env` is `production`, or `staging` for its staging copy. One row per project environment with figures, by project then `env` |
| `cpu.other_seconds` | Box busy CPU time no listed project used: the platform, the kernel, the hypervisor's steal, and any project not listed |
| `cpu.total_busy_seconds` | The box's busy CPU time; the projects plus `other_seconds` |
| `cpu.cpus` | The box's CPU count; `null` before the first reading |
| `cpu.covered_s` | Seconds of the window the CPU history covers. A 2-second step is left out whole when any counter in it cannot be trusted (unreadable, went backwards, or a container started in it), and while the worker was not running |
| `traffic.projects` | `{project, env, requests, bytes_out}` for requests to the project's manifest `hosts` (`production`) or, while its staging site is up, its `staging.<host>` names (`staging`). A plugin's project row also counts its UI host, such as the dashboard's |
| `traffic.platform_requests`, `traffic.platform_bytes_out` | boxmunge's own hosts that belong to no plugin: the sign-in (auth) host |
| `traffic.other_requests`, `traffic.other_bytes_out` | Requests for hosts nothing on the box serves (mostly scanners and bots probing the address, or an override's own host) and any project not listed. Before 0.13.5 rc.7, the sign-in and plugin UI hosts counted here too: history recorded then keeps them in `other` |
| `traffic.covered_s` | Seconds of the window the traffic history covers; steps taken while Caddy or the host map could not be read are left out |

Only registered projects are listed; a deleted project's figures count in
`other` until they age out. A plugin sees only the projects it may read; the
rest count in `other` too, so the sections still add up to the box. A
project's staging rows go with it: a plugin that may read a project sees both. The
preview adapters relay `/api/usage?window=24h` (`7d`, `30d`).

## Risk and the gate trust boundary

The gate is trusted platform code. It controls the page on which the operator uses a passkey.
A passkey proves that the operator touched their authenticator for a server challenge. It does
not prove which words the browser displayed. Keep plugin HTML, scripts and styles off that origin.
The gate uses its own static files and a strict Content-Security-Policy. Its container has a
read-only root filesystem and no passkey store or admission signing key.

Action definitions and plugin policy fix ceremony; plugins cannot lower it in
request parameters. Restore, rollback, deploy and pause need a fresh passkey.
Resume, backup and smoke checks use the current login session. App actions need
a fresh passkey unless the project declares `risk: low`; missing or unknown app
risk means high risk. Stage, unstage, promote and rescan remain unavailable to
plugins in this access model.

A routine action needs a fresh, plugin-specific proof from the gate. Apid verifies its MAC
(a message authentication code), expiry, one-use nonce and live session. Proofs last at most
60 seconds. Using one does not extend the session. Sessions end after 12 idle hours or seven days,
and removing their passkey revokes them. Audit records name the session used for routine actions.

In an installed plugin backend, read the gate-injected
`X-Boxmunge-Session-Proof` request header and forward its value as top-level
`session_proof` when making that request's apid action, approval or session call.
Treat it as a short-lived, single-use secret: do not return it to JavaScript,
log it, cache it or reuse it for another call. The fixture injects this
automatically, so verify forwarding separately in the installed adapter.
See [`request_api` and its handler callers](../plugins/dev_server.py).

These admission components now support signed plugin jobs. Workers check the signature, current
grant revision, project scope and active passkey or session. The admission deadline applies
when the worker first verifies its claimed job, before waiting for its project lock. A root-private
receipt binds that acceptance to the signed admission and worker identity. Checks after the wait
and before app signing still enforce revocations. An approved action keeps the same
job id on retry; a terminal job is never started again. Actions whose release or image plan is
incomplete for a given target refuse plugin execution and name the SSH command to use.

## Private app bridge

`app.catalog` takes `project` and returns named data endpoints and actions. Each
action has a description, trusted `risk` and `params_schema` as JSON text.
A project whose manifest has no `admin` block returns empty `data` and `actions`
lists; naming one of its endpoints in `app.data` or `app.action` is `app_not_declared` (404).
`app.data` takes `project`, `name`, optional `arguments` as a JSON object string,
and an optional `cursor`. Its `json` result is a JSON string: parse it once to get the app's bounded data. On a serving daemon it also has `fetched_at` and `stale` (see [Live state](#live-state)). Reads use the per-plugin app concurrency cap; they do not hold the project lock during socket I/O.

`app.action` takes `project`, `name` and `arguments` as a JSON string. It is a
plugin-only job. Arguments must match the manifest's closed object schema.
The job result also has `json` as JSON text. Names select declared paths; no
caller can supply a URL, HTTP header or signing identity. Convenience reads:
`GET /v1/apps/PROJECT/catalog`, `GET /v1/apps/PROJECT/data/NAME`.

Apid pins the live release, declaration, arguments, project UUID and key before
approval. The worker holds the project lock and asks a separate private apid
socket to recheck its PID, grant, admission and plan before signing. App private
keys stay root-owned outside projects. Only public verification files and a
private socket directory are mounted into the declared service. The platform sets
`BOXMUNGE_ADMIN_SOCKET=/run/boxmunge-admin/admin.sock` and
`BOXMUNGE_ADMIN_KEYS=/run/boxmunge-admin-keys/keys.json`. The socket directory is
writable; the public-key directory is read-only. Production deploy sets up app
keys automatically after deciding the service's numeric non-root container user
(UID 1..65535, GID 0..65535) from Compose, the manifest or the image's `USER`.
Later deploys repair the socket directory or update changed IDs with the same
key. Projects choosing the same UID share a host UID but never a mounted directory.
Staging gets no production admin socket. Root commands `ui app-keys provision`,
`ui app-keys rotate`, `ui app-keys remove` and `ui app-keys heal` remain for repair
and rare maintenance; partial key setups require explicit repair.

Requests expire within 60 seconds. Apps must verify the Ed25519 signature and
atomically claim its nonce in durable storage before acting. Python, Node and Go
SDKs share the same conformance vectors. See [SDK instructions](../sdk/README.md) and the optional
[sample endpoint](../sample-project/admin/README.md). Data timeouts are 100–15000 ms and action timeouts are 100–5000 ms;
responses 1–1048576 bytes, and arguments at most 16384 bytes. Defaults are 2000 ms
and 65536 bytes. Redirects, compressed responses and non-JSON replies fail.

JSON nesting is limited to 16 levels for app arguments, replies and event data.
Object member names must be unique, strings must be valid UTF-8, and numbers
must be finite. Arguments additionally use integers within JavaScript's exact
integer range, never floating-point numbers. Every argument object member name,
including nested ones, must be nonempty visible ASCII (`!` through `~`).
The 16 KiB argument limit applies before and after canonical JSON encoding. An
SDK writer successfully encoding an event frame does not guarantee relay admission; refused frames produce a
counted `dropped` marker.

### Admin declaration

Admin endpoint names match `[a-z][a-z0-9_]{0,62}`; declare at most 32 data
endpoints and 32 actions. Named data paths must be distinct from one another,
as must action paths. Paths are simple absolute paths of at most 256
characters, with no query, escapes, duplicate slashes or parent-directory steps.
Action descriptions are printable one-line strings of 1–200 characters.
Parameter and response schemas use only the subset in [Schemas](#schemas).
Unknown manifest fields are refused.

| Declaration | Required fields | Optional fields |
|---|---|---|
| `admin` | `service` (an existing manifest service) | `socket` (only `admin.sock`), `data`, `actions`, `events` |
| `admin.data.NAME` | `path` | `timeout_ms`, `max_bytes`, `response_schema`, `params_schema` |
| `admin.actions.NAME` | `path`, `description`, `params_schema` | `timeout_ms`, `max_bytes`, `response_schema`, `risk`, `summary` |
| `admin.events` | `path` | `max_event_bytes` (1–16384, default 4096), `max_rate` (1–50 per second, default 10) |

`params_schema` must be a closed object without secret fields. Missing or
unknown action risk means high; use `risk: low` only for an intended routine
action. A summary is a printable template of 1–500 characters whose placeholders
name required parameters. See [parameters and summaries](#declared-parameters-summaries-and-return-paths).

Check a manifest without Docker before shipping it, from the repository
environment with development dependencies installed. For the fixture created
in [local testing](plugins/DEV_TESTING.md), after starting its controls:

```sh
python -m boxmunge.admin_manifest .cache/dev-box/projects/shop/manifest.yml
```

Replace the path with your app's complete manifest. This checks its admin
contract and schema subset; deployment still performs the Compose and image
checks.

A durable claim is written before an action is sent. The same job is never sent
again, including after a timeout or crash. Inspect job and app state over SSH
before asking for a new action after an unknown outcome.

`--dev --dev-controls` explicitly enables synthetic app counters and software
approvals in a marked fixture directory. It is not authentication. Ordinary
`--dev` stays observe-only. Installed APIs never expose the fixture approval route.


### Host API identities and private UI state

Each plugin API transport runs as the plugin's dedicated numeric host user, without Docker
access or host capabilities. The host service maps its kernel peer identity to the current
plugin registration and checks every request again. The transport cannot select another
principal or supply an execution plan.

Passkeys, browser sessions, the login MAC key and replay receipts, enrollment/approval records,
admission claim receipts, the nightly approval digest and app delivery records are private to the root services under `config/ui-state/` (mode 0700; records mode 0600).
Job workers ask the local host service to verify their admissions. SSH enrollment and key
removal use that service too. Admissions expire after at most two minutes; a queued job whose
admission expired before claim needs a new request. A claimed job may finish its bounded lock
wait after that deadline, while live grant and credential checks remain in force. Receiver SDK replay storage records both request nonces
and approval ids, shared durably by every app worker.

If an earlier development build left UI records directly under `state/`, the services refuse
to import them. As supervisor, move those copies aside, then run `ui enroll` and sign in again.
The error names the files to move. Do this before enabling the UI services after an upgrade.

Browser login begins on the plugin host. Its HttpOnly `__Host-boxmunge-login-nonce` cookie
is bound into the root-MACed, two-minute stateless login challenge and exchange code; the
exchange requires that binding. Login starts reserve no pending ceremony slots. Replay state
is separate from approvals and grows only after a valid passkey assertion, with expired
entries pruned. The gate still rate-limits login attempts per resolved client address (IPv6
/64), including behind a configured trusted CDN. Signed-out top-level navigation redirects
to login; older browsers without Fetch Metadata headers qualify when accepting text/html.
Prefetch/prerender requests carrying Sec-Purpose receive 401 without replacing the nonce.
The gate clears this nonce when it sets the session cookie. Plugin responses cannot set cookies
or register service workers. SSH operators can inspect and revoke browser sessions with
`ui sessions list` and `ui sessions revoke <id>`; listed IDs are hashes, never session cookies.

Plugin-requested `project.backup` snapshots have kind `plugin`, with their own retention of three
unpaired snapshots per project. They never count against or prune the five operator `manual`
snapshots. Nightly and other safety snapshots keep their existing separate retention rules.
The `backups.list` result reports the kind, and ordinary signed restore can select a plugin snapshot.


Deploying `admin:` now sets up its app keys; no manual provisioning step is
needed. For a repair command that supplies `--uid` and `--gid`, use the service's
numeric non-root **container** IDs, for example `--uid 1000 --gid 1000`.
The platform adds the verified remap offset; operators must not add it themselves.

The Go receiver's replay interface is
`Claim(scope, value string, expires int64) (bool, error)`. It must atomically
insert a unique unexpired pair into one durable store shared by all workers:
true/nil means inserted, false/nil means already claimed, and any storage error
denies the request. Store Unix-second expiry; keep nonce claims under key-ID
scope until signed `expires + 5`, and approval claims under
`approval:<audience>` until request `timestamp + 86400`. Crash/restart must not
lose claims. The signed request still expires after 60 seconds; 24-hour approval
retention does not extend request validity. Preserve live replay state across
app-data restores (for example in separately retained storage). Refuse verified
traffic while restore leaves claims uncertain and reconcile before reopening;
never clear claims while accepting live requests. See
[request signing](plugins/APP_REQUEST_SIGNING.md) and [SDK code](../sdk/go/verify.go).

### Persistent plugin storage and paged app data

Every installed plugin receives its own persistent Docker volume at `/data`,
writable by its mapped UID and mode 0700. It has no project files or secrets
beside it. Removal retains this volume; `plugin remove NAME --purge` deletes
it explicitly. Retained data is bound to the reviewed publisher, including
across removal and reinstall. A different publisher requires operator inspection
and deletion of that retained volume before installation. After inspecting or
backing it up, use `docker volume rm boxmunge-plugin-NAME-data` over SSH;
this also removes retained data after an earlier plain plugin removal.

The default limit is 256 MiB. Operators may raise it at install with
`--data-limit-mib N` (256–1048576 MiB); updates keep the previous limit when
this flag is omitted. Boxmunge uses Docker's portable local volume driver,
which provides no per-volume hard write quota. Health warns at 80% of allocated
disk bytes and continues warning at the limit. New plugin API requests and
starts then refuse with a message explaining how to free space or raise the
limit. Each volume also permits at most **100,000 entries**, including files,
directories, symlinks and the `/data` root; hard-linked names count separately.
Health warns at 80,000 entries and continues warning above 100,000. Free entries
to recover; raising the byte limit does not raise the entry limit.
These plugin-controlled limits do not trigger release rollback during probation.

Admission reads cached measurements while four shared background workers
refresh them every 30 seconds. Volume inspection allows two five-second Docker
calls; the usage helper allows another 30 seconds.
After an apid restart or watch reset, a request with no sample waits on its own
handler thread for up to 40 seconds for the first background measurement, then
refuses if still unmeasured. A failed measurement wakes these waiters immediately
and names its cause. Queueing or slow helper cleanup can exhaust the wait even
when a measurement will eventually succeed. A sample more than 120 seconds old
refuses at once.
Requests continue using a valid last successful sample during refresh or
temporary measurement errors. Many slow, very large volumes can delay other
plugins' figures past the freshness bound; those plugins refuse requests until
the next measurement. Setup and health measure directly.
Ownership repair changes entries whose owner or group differs from the plugin UID,
after checking the byte and entry limits. These periodic admission limits
cannot stop an already running plugin from writing directly to `/data`; they
are neither hard byte nor inode quotas. Operators must retain host disk and
inode headroom.

The plugin project's ordinary encrypted, signed backups include a tar archive
of `/data`, made by the fixed platform helper without tools from the plugin
image. There is no command yet that restores such an archive: `restore <plugin>`
refuses and changes nothing. Backups contain volume-relative paths. Live files should use
application-level consistency (for example SQLite transactions/checkpoints).
Removal retains project files and backups for inspection even with `--purge`.

For large data reads, return one JSON object with your page data and an optional
`next_cursor` string. Apid preserves the full validated JSON value and also returns
`next_cursor` beside `json`. Send that exact value in the next `app.data`
request's `cursor`, or in `GET /v1/apps/PROJECT/data/NAME?cursor=...` using normal
query encoding. Cursors are opaque UTF-8 strings of at most 512 bytes, including
empty strings; omit `next_cursor` to mark the final page. Apid signs the exact
encoded query. The dashboard kit appends pages through **Load more**. Each page
must fit the endpoint's `max_bytes` (64 KiB default, 1 MiB maximum). See the
[sample history endpoint](../sample-project/admin/README.md).


Key order, whitespace, escapes and number spellings may change during JSON
re-encoding. Never compare or authenticate original response bytes using
`app.data.json`. `max_bytes` counts HTTP response payload bytes read after
transfer framing, before JSON decoding/canonicalisation: headers/chunk framing
and outer apid string escapes do not count; escapes in the app payload do.
Content-Encoding other than identity is refused. Build each page within budget,
putting the cursor at the last included row. An oversized body is discarded;
`app_too_large` cannot return its content or an app-owned explanation.

Every page must supply schema-valid `arguments`, even with a cursor. Repeat
the same filters; restart without a cursor when they change. Bind cursor/filter
consistency on the app server when relevant. The starter reads arguments from
the live textarea; it does not freeze first-page filters. App final pages omit
`next_cursor`; security log pages instead use null at the current end (below).

App notifications can be pushed through the existing plugin SSE stream. See
[app event declarations, SDK writers, resume and measured delivery guarantees](plugins/APP_EVENTS.md).


For a slow read, **page it, or declare a longer timeout** in the data endpoint's
`timeout_ms` (2000 default, 15000 maximum). The timeout applies to the connect
phase and the response phase separately, so a call can take up to about twice
the declared value end to end. Long reads consume the same two
concurrent app-read slots per plugin; a third read refuses promptly with HTTP
409 `busy`, also used for project locks. Retry reads with bounded backoff for
either case; do not parse messages to distinguish them.
They do not hold the project lock during socket I/O. Action timeouts remain
limited to 5000 ms. Set a realistic data deadline; pagination is usually better
for long histories and large payloads.

### App failures and listener health

App relay failures have `error: {code, project, endpoint, message}`. Display the
message directly. Codes are `app_timeout` (deadline), `app_unreachable` (private
listener/identity unavailable), `app_too_large` (declared response limit),
`app_bad_response` (invalid HTTP/JSON/schema), `app_rejected` (app refused the
request or relay admission failed), and `app_not_declared` (missing declaration).
A project with no production app to read answers `conflict` (409) with
`details.state`: `staged` (only a staged release, never made live),
`not_deployed`, `paused`, `quarantined` or `stopped` (stopped by the health
monitor). Its message is plain and complete; show it as a state, not a fault.
`app.catalog` says so for `staged` and `not_deployed`; `app.data` says so when
the listener cannot be reached while production is meant to be down. Staged
releases cannot be read: staging has no admin listener of its own.
Authorization, parameter and approval refusals keep the normal API codes.
For forwarded JSON responses, the dashboard starter's proxy preserves apid's HTTP
status: 202 for a job start and apid's own 4xx/5xx for errors, with `ok` matching
the status. Adapter validation uses 400/403/405, adapter capacity uses 503, and
upstream transport or envelope failures use 502. A refused SSE open becomes 502
with a bounded message; after streaming begins, failures use `api_error`.
Failed app jobs expose the same context through `job.get` and `jobs.list`;
the stored job format remains compatible with earlier readers. Never retry an
action automatically after an unknown outcome: inspect the job and app first.

An action outcome is unknown after a timeout, lost reply, unreachable listener
after possible delivery, bad/oversized response, or `app_rejected` after possible
delivery. Codes alone cannot prove non-execution: `app_rejected` also covers
pre-send refusals. A complete received pre-dispatch authorization/validation or
queue refusal can prove nothing was dispatched; an absent response cannot.
The complete apid HTTP 429 `invalid_params` rate response is pre-dispatch:
reconnect/back off, retry reads, and require deliberate action resubmission.
A proxy's 429, connection reset or missing response has no such guarantee.

Non-2xx app response bodies are not forwarded as business messages. To expose
a business refusal, declare a bounded app-owned `response_schema`, for example
an object with required boolean `refused` and string `reason` (`maxLength: 160`,
`additionalProperties: false`), and return a 2xx JSON value:

```json
{"refused":true,"reason":"The reporting period is closed."}
```

This is successful transport: a data call exposes the value in `data.json`,
or a successful app-action job in `result.json`. Parse that string and map the
app's own schema to a visible message. `refused` is not a platform-reserved field
or proof of non-execution; your endpoint defines its business semantics.

`check PROJECT --json` and `project.health` include an `admin` result when the
manifest declares a listener. A dead or incorrectly owned listener warns with
the SDK startup and key-provisioning remedy. The probe only opens and closes a
checked private connection; it sends no endpoint request or action.

### Declared parameters, summaries and return paths

Data endpoints may declare the same closed, non-secret `params_schema` as actions.
Send `arguments` as a JSON object string to `app.data` (also accepted by its GET
convenience route). apid validates it before opening the listener and sends its
canonical JSON as the signed `arguments` query parameter, alongside any opaque
`cursor`. The complete encoded target is limited to 8192 bytes; use short filters
and pagination for larger reads. The installed plugin transport additionally
limits its complete request target to 2048 characters, so the GET convenience
route may refuse earlier. Use `POST /v1/actions/app.data` with `arguments` and
`cursor` inside `params` for longer filters; the resulting signed app target
still has the 8192-byte limit. Omit arguments when no schema is declared.

An action may declare `summary: "End session for {user} on {site}"`. Placeholders
name required parameters; attributes, conversions and format specifications are
refused. apid fills the pinned plan from validated values, using JSON quoting to
make embedded newlines visible. The gate displays the summary beside description
using `textContent`, so markup is escaped as text. The rendered summary is bounded
to 4096 characters and the template to 500.

`POST /v1/approvals` accepts optional `return_to`, a local path (optionally with
query and fragment) beginning with one `/`, at most 2048 characters. Hostnames,
schemes, backslashes, whitespace and non-ASCII characters are refused, including
after percent decoding. apid binds the path to the requesting plugin's registered
hostname in the approval record. After approval, the gate returns there only if
that hostname is still current. Approval state still arrives on `/v1/events`;
return navigation supplies no authorization. Without `return_to` the gate page
closes its window after approval if a script opened it, and otherwise links back
to the plugin's dashboard. The starter omits it, so its passkey popup closes
instead of loading a second copy of the dashboard.

### Opt-in security views

Root enables the per-plugin security flag with `plugin access security NAME on`
and revokes it with `off`. The flag gives box-wide security visibility beyond
project consent; policy still caps it. It never permits passkey enrollment or
removal, which remain SSH-only govern commands. The legacy registration
`security_view` migrates only with unrestricted all-project operate and no named
observe exceptions. Otherwise root must opt in because the flag also permits
ending sessions.

#### Reads run on the sign-in session

The owner's passkey sign-in unlocks the sensitive reads for that browser
session: no second passkey per read and no timer. The reads are `project.logs`
and `security.project` (each needs its root sensitive-read entry for that plugin
and project), and `security.summary`, `supply_chain.summary`,
`supply_chain.project` and the `/v1/security/*` views (each needs the root
security flag, and include the sessions and passkeys listings). In plain terms:
a plugin granted these reads can read them whenever a browser signed in to it
with a passkey is using it. Nothing else is unlocked: every change, `sessions.end`, status
screen and settings changes, and passkey or session management still need their
own fresh passkey approval.

On every read apid checks, in this order:

1. The plugin's current grant, box policy and the root flag or sensitive-read
   entry, exactly as for any other call. A refusal is HTTP 403 `forbidden` and
   does not consume the proof.
2. A fresh gate session proof. The gate mints one on each authenticated request
   (`X-Boxmunge-Session-Proof`; Caddy strips any copy the browser sends). It is
   HMAC-bound to the session, this plugin and a 60-second expiry, and is single
   use. apid accepts it only while that session is live on the plugin's current
   hostname: not signed out, not ended, not idle- or absolute-expired, and its
   passkey still enrolled. A missing proof is HTTP 401 `approval_required`. A
   stale, reused, other-plugin, other-host or ended-session proof is HTTP 401
   `approval_invalid`.
3. The grant again after the handler, so a narrowed grant withholds the result.

Sign-out, ending the session (`sessions.end`, or `ui sessions` over SSH),
removing its passkey, or removing the plugin ends the unlock at once. A grant,
flag or sensitive-read change applies to the next read, because each read checks
the live grant. apid audits each read twice, as `accepted` and then as the
outcome. The record carries the action, its parameters and `_ui_session` (the
session id hash); for a view the action is `security.summary` with `params.view`.
A refused read (missing, stale or replayed proof, or a refused grant or flag) is
audited as `refused` with its code and message, rate-limited per plugin like
other refusals. A failed read records the error code; an unexpected error
records only its exception type, never its text.

The per-read passkey approval path still works. Request an approval for the
exact action and parameters (for a view, `security.summary` with
`{"view":"<view>"}`), then pass `approval: {approval_id}` (for actions) or the
GET query field `approval_id` (for views). That read consumes the approval and
is audited with `_passkey` instead of `_ui_session`.

| Endpoint | Result |
| --- | --- |
| `POST /v1/session` with `{session_proof}` | The requesting plugin's current operator session: `id`, `host`, `created`, `last_used`, `expires` (Unix seconds). No extra permission; fresh single-use gate proof required. |
| `/v1/security/sessions` | Active sessions and expiry, never cookies or exchange codes. |
| `/v1/security/passkeys` | Credential identifiers, labels, creation and last-use times; no public/private key material. |
| `/v1/security/signins` | Completed sign-in attempts: timestamp, hostname and outcome. |
| `/v1/security/audit` | The apid action log, already redacted at write time. |
| `/v1/security/shield` | `checked_at`, `bans` (active bans: `value` (the address or range), `scope`, `scenario`, `label`, `until`, `origin`, `country`, `network`) and `alerts_24h` (newest first: `at`, `value`, `scenario`, `label`, `country`, `network`), at most 500 each and `null` with a reason in `unavailable` when CrowdSec cannot be read. No pagination. |

Read a view on the session with `POST /v1/security/<view>` and the body
`{"session_proof":"…"}`, which must have no other field. Use `GET
/v1/security/<view>?approval_id=…` with a passkey approval instead. Any other
method is refused. Sensitive actions use `POST /v1/actions/<name>` with `params`
and either `session_proof` or `approval`. When both are sent, the approval is
used.

The two log views accept `limit` (1–200, default 50) and opaque `cursor` as
query fields. They scan at most that many log records per page and stop
scanning after 512 KiB, so a filtered sign-in page can be empty. `next_cursor`
is null at the current end. Reads start oldest-first when no cursor is supplied.
Reading a fixed number of pages does not guarantee recent sign-ins on a busy
log. `cursor` always marks the last complete line for later catch-up. A
rotated/truncated log refuses its old cursor: restart without one. Incomplete
appends are retried on the next request. A line over 256 KiB asks the operator
to inspect it over SSH.

#### Browser adapter routes

The starter adapter (`plugins/routes.py`, `plugins/dev_server.py`) exposes these
same-origin GET routes. Each forwards the gate's proof from that request, so the
page needs no proof handling:

| Route | Calls | Query fields |
| --- | --- | --- |
| `/api/logs` | `project.logs` | `project` (required), `service` (manifest service name), `tail` (1–1000) |
| `/api/security` | `security.project` | `project` (required) |
| `/api/security/{sessions,passkeys,shield}` | that view | none, or `approval_id` |
| `/api/security/{signins,audit}` | that view | `cursor` (≤512 bytes), `limit` (1–200), optional `approval_id` |

Each field may appear at most once. Unknown fields, malformed values and
duplicate proof headers are refused with HTTP 400 before apid is called. Status
screen requests never reach these routes.

To find out whether a view is available, read the action catalog
(`/api/catalog`, which is `GET /v1/actions`). It lists `project.logs` and
`security.project` only when root has enabled them for this plugin, and
`project_tiers` names the projects where they are enabled. `security.summary`
appears only while the security flag is on, and that also enables
`/api/security/*`. The catalog `risk: "high"` on these reads describes the
optional approval path. On the session they need no passkey. If a view is
listed but its read is refused, the refusal says why:

- 403 `forbidden`: root turned it off since the catalog was read. Re-read the
  catalog.
- 401 `approval_required` or `approval_invalid`: the sign-in session ended.
  Reload so the gate signs the owner in again.

Over SSH, `boxmunge security PROJECT` and the `supply-chain` views give the same
data in the deploy shell or as root.

Status screens use five inline, high-risk UI-role actions, each requiring a
fresh, single-use passkey approval through the normal approval flow. They do
not require the root security flag. All but ending also require permission
to read the bound project with `project.get`. Ending remains available after the
plugin loses that project permission.

- `walls.create` takes `{layout, label, project?, days?, allow?}`. The starter sends no
  `project` any more: a view's panels name their own projects. `project` and the
  `X-Boxmunge-Wall: <layout>@<project>` form serve only screens made from a
  project template before 0.13.6, and go in 0.14. Labels have 1–40
  printable characters without control or bidi characters; `days` is 7, 30,
  90 or 365 (default 30), and 365 only with `allow`. `allow` is the screen's
  network limit (below). The host comes from the caller's active registration.
  It returns `{id, url}`: a single-use pairing link valid for ten minutes.
  First creation turns on status screens unless root explicitly denied them.
- `walls.extend` takes `{id, days?}` and returns `{}`. It sets expiry to now
  plus the chosen 7, 30, 90 or 365 days (365 only for a screen with a network
  limit), without changing the browser cookie. Ended or expired status screens
  cannot be extended.
- `walls.allow` takes `{id, allow}` and returns `{}`. It replaces the screen's
  network limit; an empty list removes it. Removing it brings an end date more
  than 90 days away to 90 days from now, and the approval's plan says so.
- `walls.link` takes `{id}` and returns `{id, url}`: a fresh single-use pairing
  link, valid for ten minutes, for an existing screen. Name, view, network limit
  and end date stay as they are, and displays already paired stay paired. A
  screen has one unused link at a time, so a new one replaces an earlier unused
  link, and at most 10 paired displays; at 10, `walls.link` is refused. An
  unused New link lapses without ending the screen. `walls.end` unpairs every
  display of the screen.
- `walls.end` takes `{id}` and returns `{}`. Use a listing's 64-character hex
  id for one status screen, or `"all"` for all on the caller's host. This leaves
  owner sessions and status screen support enabled.

The starter browser adapter requests these approvals with `POST /api/approval`,
`{"action":"walls.create|walls.extend|walls.allow|walls.link|walls.end","params":{...},"return_to":"/…"}`
(`return_to` is optional). It forwards to `POST /v1/approvals`; the gate shows
apid's canonical plan and obtains the passkey approval. Approval state events
and reconnect catch-up use the existing flow.

After approval, the browser sends `{"params":{...},"approval_id":"<id>"}` to
one of these fixed endpoints:

| Browser POST | Upstream POST | Inline result in `data` |
| --- | --- | --- |
| `/api/status-screens/create` | `/v1/actions/walls.create` | `{id, url}` |
| `/api/status-screens/extend` | `/v1/actions/walls.extend` | `{}` |
| `/api/status-screens/allow` | `/v1/actions/walls.allow` | `{}` |
| `/api/status-screens/link` | `/v1/actions/walls.link` | `{id, url}` |
| `/api/status-screens/end` | `/v1/actions/walls.end` | `{}` |

The adapter validates the action's public fields and forwards
`{"params":{...},"approval":{"approval_id":"<id>"}}` with the current
gate session proof. It returns the upstream response envelope unchanged.
End always invokes `walls.end`; `/api/session-end` remains for owner sessions.
These inline results are never jobs. The starter's
`bmExecuteStatusScreen(action, params, approvalId)` helper returns the `data`
object unchanged; the status screen UI calls it after the gate approval.

A UI-role dashboard lists its own status screens with `walls.list`, a low-risk
read that needs a fresh login `session_proof` and no passkey. Like the actions
above it does not need the root security flag; a plugin without the UI role is
refused. Call it as `POST /v1/actions/walls.list` with
`{"params": {}, "session_proof": "<fresh gate proof>"}`. Call it when the
screens panel opens and after a create, extend or end; never on a timer. A
successful listing is not audited; a refused or failed one is. It returns:

```json
{"walls": [{"id": "<64 hex>", "label": "Office TV", "layout": "office",
            "project": null, "created": 1765000000, "expires": 1767592000,
            "last_seen": 1765003200, "allow": ["81.187.83.0/24"], "displays": 1}],
 "support": "on"}
```

The starter exposes this read as `POST /api/status-screens` with an empty
JSON object. Its bounded adapter adds `params: {}` and the gate's fresh session
proof, with no approval. The Status screens list refreshes when opened, after
each create, extend or end, and on manual refresh. The separate “View sessions
with passkey” control retains the general sessions security view.

Only live screens bound to the caller's own registration host are listed,
oldest first; other plugins' screens never appear. Ended, expired, idle and
passkey-removed screens are dropped rather than listed as ended. `id` is the
value `walls.extend` and `walls.end` take. Times are Unix seconds; `last_seen`
is rounded down to the minute. `allow` is the network limit (`[]` for none) and
`displays` the number of paired displays. `support` is `on`, `denied` (root switched
status screens off for this plugin, so no screens remain) or `unset` (no screen
created yet). The listing never includes pairing codes, screen cookies or their
hashes, or passkey identifiers.

**Network limit.** `allow` lists up to 16 IPv4 or IPv6 ranges, such as
`["81.187.83.0/24", "2001:db8:5::/48"]`; a bare address means that one address.
Each range is checked strictly and stored in its standard form: a range with
address bits after its prefix (`81.187.83.5/24`), a range broader than /8 (IPv4)
or /16 (IPv6), an IPv4 range written in IPv6 form (`::ffff:…`), a zone id and a
repeated range are refused with a sentence saying what to write instead. A
limited screen's cookie, and its pairing link, work only from an address in the
list; from anywhere else the display shows "This status screen is limited to
other networks", with the address the box sees, and checks again every minute.
The display keeps its pairing and a refused link stays unused. An IPv4 client
seen as `::ffff:a.b.c.d` counts as its IPv4 address. The address is the one
Caddy reports as `{client_ip}`, never a client-sent `X-Forwarded-For`. Behind a
CDN that is the visitor only once `cdn.trusted_proxies` is set in boxmunge.yml
(OPERATIONS.md); without it every display appears as the CDN's edge, and a limit
naming your own network refuses it. A stored limit the box cannot read stops
every status screen until the store is fixed, rather than dropping the limit.

A pairing link also works in a browser signed in as the owner, which then holds
both identities: `/wall/` and `/api/wall/` routes act only as the screen, every
other route only as the owner, and pairing leaves the owner session untouched.

Status screens also appear with `kind: "wall"` in the passkey-gated Sessions view.
Extend and End refuse ids belonging to another plugin host, both when approval
is requested and when the approved action executes. Root's
`sudo boxmunge-server plugin wall <plugin> off` denies future creation and ends
existing status screens; only root's corresponding `on` clears that denial.
`ui teardown` deletes ui-state, including root's status screen denials.
Screen cookies last 400 days and renew on valid responses when fewer than
30 days remain; the record's expiry, idle limit and revocation still govern.

For screen-capable plugin authors, the trusted request hand-off for status screens
is `X-Boxmunge-Wall: <layout>[@<project>]` together with
`X-Boxmunge-Wall-Expires: <ISO-8601 UTC date-time>`. The expiry is the record's
server expiry, formatted as `YYYY-MM-DDTHH:MM:SSZ` with optional fractional
seconds, and reflects extensions on subsequent checks. It is independent of the
400-day browser cookie. Caddy strips all client-sent copies before forward-auth
and forwards only the gate's values, once each; owner requests carry neither
header. The gate accepts exactly the four apid `wall.check` fields
`{layout, project, plugin, expires}` and fails closed on malformed expiry values
or missing or extra fields. Never infer the expiry from cookies. The starter
serving step will use this expiry from seven days before it to render
“This status screen stops on <date>. Extend it from the dashboard.”

The starter's `/api/wall/layout` display document omits each panel's `source`,
including project and app names. It retains display fields (id, type, title,
position and rendering options); the server resolves sources from the bound
layout. The screen adapts projected app rows directly, without source metadata.
It validates grid and panel numbers before setting CSS and explains broken panels.
HTTP 401, 403 and 410 stop polling. Unreadable responses show a plain message;
transient failures back off, then stop after five failed polls with a reload prompt.

A screen can also show three box reads, through closed projections of at most
50 rows with fixed fields and plain reason words: `metrics.get` (`project?`,
`limit?`), `traffic.get` (`project?`; no firewall or shield counts) and `usage.get`
(`window`: `24h`, `7d` or `30d`; staging is folded into the `other` figures), and
the `donut` panel type. Series from `metrics.get` and `traffic.get` are
downsampled across the whole window. `GET /api/layouts` reports each panel's
screen verdict, computed by the code that enforces it, so an editor never keeps
its own copy of the safe list.

Screen reads have their own two-request lane and four-request backlog, separate
from owner reads. Successful wall-safe panel projections are coalesced and reused
for ten seconds per layout, project, panel and layout revision. Raw reads and
errors are never cached. Compiled custom themes are shared for sixty seconds,
keyed by theme and upstream ETags. Built-in themes have no generated stylesheet;
`/wall/theme/<builtin>.css` returns 404.

apid cannot tell screen traffic apart from the plugin's other traffic: it sees the
plugin's own identity and grant. So a plugin's status-screen safety depends on its
own code. The owner's passkey approval that switches status screens on for a
plugin is the consent to that. The starter's screen routes use only the safe
observe reads (never logs, security reads or actions, even when the plugin's grant
includes them; some boxes give the dashboard sensitive grants), refuse every
`/api` route except the two screen routes while `X-Boxmunge-Wall` is present,
and never call the editor or save endpoints. In 0.14 the route gate or the IdP
should move projection enforcement server-side.

`sessions.end` takes `{id}` (a 64-character lowercase hex session hash) from the
session listing and is always a high-risk job requiring the root security flag
and a fresh passkey approval, independently of project consent. Use the normal
approval/SSE flow, then invoke it with that approval id (`/api/session-end` in
the browser adapter). Root verifies the worker identity, signed admission,
current permission and credential before changing the private session store. No
project lock applies to a gate session; the store has its own stable lock.
Duplicate worker delivery is refused. Ending a session never removes its
passkey.

### Box settings: off-site backup and alerts

A UI-role dashboard can show and change the box's off-site backup remote and its
Pushover alert keys. Secrets are write-only: no action returns one, and the
server redacts them before the result schema check. This is the same redaction
`backup-remote show` uses, and it applies to every plugin, including one that holds
the security views. Plugins without the UI role are refused.

`settings.get` and `settings.test_alerts` use a fresh login `session_proof`, as
`walls.list` does, and no passkey. `settings.get` returns:

```json
{"offsite": {"configured": true, "inline": false, "remote": "offsite",
             "backend": "b2", "bucket": "my-bucket", "path": "box1.example.com",
             "region": null, "provider": null, "endpoint": null,
             "key_id": "****0001", "key": "set", "max_age": "35d",
             "lifecycle_external": false, "default_path": "box1.example.com",
             "last_success": "2026-12-18T03:00:12Z", "failing_since": null},
 "alerts": {"configured": true, "user_key": "****wxyz", "app_token": "set"}}
```

The key ID and user key show at most their last four characters, as `"****abcd"`,
or as `"**** (short; hidden)"` when the value is short. The secret key and the
application token show only as `"set"` or `null`. A remote written as an inline
rclone connection string, which can carry keys, is reported only as `inline: true`.
`default_path` is the path inside the bucket that the dashboard should suggest.
`settings.test_alerts` sends a test alert to every configured channel and returns
`{"sent": true, "channels": [{"name": "pushover", "type": "pushover", "delivered": true,
"reason": null}]}`, one entry per channel. `sent` is true when at least one channel took
the alert; `reason` says why a channel did not, with no URL path or secret. It fails with
`failed` if no channel took the alert, and with `invalid_params` if none is configured.

`settings.get` also returns `channels`, every usable channel (Pushover first when its
keys are set, then the entries of `alerts.channels`), and `broken`:

```json
{"channels": [{"name": "phone", "type": "ntfy", "target": "https://ntfy.sh", "allow_private": false,
               "secrets": {"topic": "****k9x2", "token": null, ...},
               "last": {"at": "2026-12-19T04:00:00Z", "ok": true, "reason": null,
                        "retry_after": null}},
              {"name": "ops", "type": "discord", "target": "https://discord.com", "allow_private": false,
               "secrets": {"webhook_url": "https://discord.com ****AbCd", ...}, "last": null}],
 "broken": [{"name": "hook", "problem": "webhook_url must use https ..."}]}
```

`target` is the non-secret place the channel sends to (`scheme://host` of the server or webhook,
the Telegram chat ID), or `null` for Pushover; it is for display. A change form fills in
`server` (an ntfy channel's whole server URL, with its port and path) and `chat_id` (a
Telegram channel's), each `null` for other types. `secrets` always has every secret field of
every type (`user_key`, `app_token`, `topic`, `token`, `bot_token`, `webhook_url`,
`hmac_secret`); each is `null` when the channel has none, or shows only its last four
characters, as `"****abcd"` (`"**** (short; hidden)"` when short); `webhook_url` shows
its scheme and host before that. `last` is root's record of the channel's last attempt, or
`null` before the first; when that record cannot be read or trusted, or is missing for a
channel in a boxmunge.yml unchanged for a day, `last` is `null` and
`last_problem` says why and how to fix it (otherwise `null`), and the other channels are
shown as usual. `broken` lists entries that cannot be used and why, so a client can offer to
fix or remove them. The Pushover-only `alerts` key is unchanged.

`settings.test_alert_channel` takes `{name}`, sends a test alert to that one channel, and
returns `{name, type, sent: true}`. It uses a login `session_proof` and no passkey. A
channel that does not take the alert is `failed`, with the reason; an unknown or broken
`name` is `invalid_params`.

The four writes above are high-risk and run inline. Each needs a fresh, single-use
passkey approval through the normal approval flow, and none needs project
consent or the security flag:

- `settings.set_offsite` takes `{backend: "b2"|"s3", bucket, path, key_id, key}`
  plus exactly one of `max_age` (like `"35d"` or `"8w"`) or
  `lifecycle_external: true`. For S3 it also takes `region`, and optionally
  `provider` and `endpoint`. The remote is checked live first, within about ten
  seconds: the server lists the bucket, then writes, reads back and deletes a test
  file. If any step fails, nothing is saved and the error says why with the keys
  struck out. A path that already holds another box's files is refused, because two
  boxes on one path expire each other's snapshots. It returns
  `{remote, replaced, left_behind}`. `left_behind` is true when the key could
  not delete the test file, which is allowed only with `lifecycle_external`. For
  a slower remote, use `backup-remote set` over SSH.
- `settings.clear_offsite` takes `{}`. Backups stop going off-site, and snapshots
  already there stay. It returns `{section_removed}`; only boxmunge's own
  `[offsite]` rclone section is removed.
- `settings.set_alerts` takes `{user_key, app_token}`, each 30 letters and digits.
  A test notification is sent with the new keys first, and nothing is saved
  unless Pushover accepts it. It returns `{replaced}`.
- `settings.clear_alerts` takes `{}` and turns alerts off, after which health's
  `alerts` check warns. It returns `{was_set}`.

Two more writes manage the other alert channels, with the same approval flow and the
same redaction (each secret is a keyed hash in the approval):

- `settings.set_alert_channel` takes `{name, type}` plus that type's fields: ntfy
  `topic` (required), `server`, `token`, `allow_private`; telegram `bot_token`, `chat_id`;
  discord and slack `webhook_url`; webhook `webhook_url`, `hmac_secret` (64 hex),
  `allow_private`. An existing `name` is replaced. A test alert is sent to the new
  channel first, and nothing is saved unless it is delivered. It returns `{replaced}`.
  Bad fields are `invalid_params`; a URL that breaks the network rules (https only,
  `allow_private` for private addresses, never loopback or link-local) is refused the same way.
- `settings.clear_alert_channel` takes `{name}` and removes that channel. It returns
  `{type}`, the removed channel's type; a name no channel has is `failed`. Pushover is
  cleared with `settings.clear_alerts`, not here (`pushover` is `invalid_params`).

An approval binds the parameters with each secret replaced by a keyed hash. The
approval page, the ceremony store and the nightly digest never hold a secret.
The approval page shows the bucket, path, retention, S3 region, provider and
endpoint, the key ID and Pushover user key by their last four characters, and
names the remote or keys the change replaces.
The approval also binds the settings as they were when it was granted. If
boxmunge.yml or rclone.conf changes before the action runs, for example by
`backup-remote set` at the terminal, the call fails with `stale_approval` and
nothing is written. If another settings change is running, the call fails with
`busy`. The audit log records the call with the secrets as `<redacted>`, and the
operations log records what changed, never a key.

The apid worker cannot write root's configuration. It hands each approved write
to `boxmunge-setupd`, a socket-activated root helper. The helper serves a closed set of typed
operations and accepts connections only from the apid worker. It refuses an
unknown operation or a parameter outside the operation's schema, and it re-checks
both bindings under the settings lock before running the same code as
`backup-remote set`. These checks catch a worker bug, swapped parameters or a
settings change made after approval. They do not authenticate the passkey
itself: the helper trusts the worker to have verified it. The lane stays narrow
because its operations, schemas and limits are fixed.

### Sign out of the current browser

Self sign-out is a gate operation on the **plugin origin**, independent of
project consent and remote `sessions.end`. These routes are intercepted before
the plugin backend. From the plugin page:

```javascript
async function signOut() {
  const csrfReply = await fetch("/__boxmunge/csrf", {
    credentials: "same-origin", cache: "no-store", redirect: "manual"
  });
  if (!csrfReply.ok) throw new Error("Sign-out token unavailable; sign in again.");
  const {csrf} = await csrfReply.json();
  const reply = await fetch("/__boxmunge/logout", {
    method: "POST", credentials: "same-origin", redirect: "manual",
    headers: {"X-CSRF-Token": csrf}
  });
  if (!reply.ok) throw new Error("Sign-out failed. Try again.");
  location.replace("/");
}
```

`GET /__boxmunge/csrf` checks the current host-bound session, returns HTTP 200
with JSON `{"csrf":"<token>"}`, and sets `__Host-boxmunge-csrf` as Secure,
HttpOnly, SameSite=Strict, Path=/, Max-Age=604800 (seven days). Each GET replaces
the cookie token. This is a double-submit token: there is no separate server-side
expiry or single-use consumption. It remains reusable while it matches the
cookie; another token fetch can invalidate a token held by another tab. It is
not the single-use, 60-second gate session proof.

`POST /__boxmunge/logout` requires the exact HTTPS plugin Origin, a matching
`X-CSRF-Token` and cookie, and absent or same-origin `Sec-Fetch-Site`. On success
it revokes the presented session, returns HTTP 200 with JSON `{}`, and clears
`__Host-boxmunge-session` with Max-Age=0. It does not redirect or clear the CSRF
cookie. The client navigates afterward; opening `/` without a session starts
the gate sign-in flow. Do not treat a followed login page or manual opaque
redirect as logout success. Gate responses are JSON with Cache-Control=no-store;
browser check/session errors become 400 `{"error":"…"}`, upstream busy or
connection failures 503, and a gate contract error 500. None uses apid's `ok`
envelope. Preserve a visible failure if a request fails.

Installed code is in `gate/app.py` and `gate/security.py`. The loopback gate's
`--dashboard-origin` is a return destination, not a backend proxy; installed
logout/proof forwarding needs its own test. The existing demo does not supply
these two production logout routes.

### Box appearance

Apid's root side stores `{theme, mode}` as private box state. The built-in theme
ids are `graphite` (default), `fathom`, `sodium` and `phosphor`, derived from the
single shipped token source. Modes are `dark` (default when unset), `light`, and
`auto`. Auto follows the browser's device colour preference; explicit dark or
light does not. Each browser can override the mode locally and switch glass off.

Every installed plugin can read `appearance.get` with `{}` or `GET /v1/appearance`
at observe tier, including a plugin with only named-project coverage. Appearance
does not disclose project data. Write with:

```text
POST /v1/actions/appearance.set
{"params":{"theme":"fathom","mode":"dark"},"session_proof":"<gate proof>"}
```

Only a plugin with role `ui` may write, using its fresh live-session proof.
This is an operate-tier, session-only action: it needs no passkey, project scope,
or all-project grant. The synchronous response is HTTP 200 with the stored
`{theme, mode}`; it creates no job. Apid checks the UI role, consumes the session
proof, and records the accepted call and outcome in the usual action audit log.
A theme id must be built-in or installed and valid at the moment of writing;
broken or missing IDs and unknown modes are refused. For a custom selection,
apid holds `ui/.themes.lock`, validates every indexed asset, then takes
`config/ui-state/appearance.lock` through the write. Theme removal takes the
same locks in the same order and refuses the selected theme. The root-owned host
API validates and writes the selection; the unprivileged plugin frontend relays
the request. The root-created theme lock stays root-owned with mode 0600.
Root readers open it read-only without changing its permissions; non-root readers
skip the lock and rely on atomic directory publication and indexed digest checks.
No plugin gets write access to the installed theme store.

The gate reads appearance directly from apid's root side. Plugin headers,
responses and assets cannot supply its theme. The gate and starter ship their
own local CSS, fonts and fixed icons, generated from the same built-in tokens.
The appearance read preserves a custom ID even if its installed files later
become unreadable. A missing or broken selected custom theme makes health ERR
and doctor FAIL, naming `ui theme list` (deploy shell) and a repair. The
gate uses graphite and logs the failure once; login, enrolment and approvals
remain available. The starter uses graphite and shows a persistent status
banner naming the selected ID and a command that shows the reason. The stored selection is
retained for inspection. See [THEMES.md](plugins/THEMES.md) for tokens and the fixed markup.
Unreadable appearance state fails the read with `failed` and
`details: {"reason":"appearance_unreadable"}`. Doctor fails and health warns,
naming the file and its repair: a root-owned 0600 file in a root-owned
0700 directory. Damaged operator preferences do not trigger upgrade rollback.
When a non-root caller cannot read the private state, health skips the check
and doctor asks for a root check with an INFO row. Gate pages use graphite/dark
for that specific error, keeping login, enrollment and approval available
without hiding the state error.

### Theme delivery

`GET /v1/themes` returns the usual envelope with `data.themes`, containing the
four built-ins and every installed theme. Each record has `id`, `name`, `version`,
`licence` and `builtin`. Built-in version `"1"` identifies the shipped token
format. An installed theme with an unreadable index or an asset failing structure,
size or SHA-256 checks also has `error` and cannot be selected; metadata unavailable
from its index is empty. Catalog reads, health, selection and asset serving verify
the recorded SHA-256 digests. Catalog, health and selection checks reuse a bounded
per-process cache of asset digests while device, inode, nanosecond modification
time and size remain unchanged. File trust and size checks still run on every
read, and asset delivery always hashes the bytes it sends.
The gate socket and every admitted plugin peer may read this catalog and its
assets without project coverage, with the same admission as appearance reads.
Unknown plugin peers are refused before the store is read.

`GET /v1/themes/<id>/<asset>` serves only an installed custom theme's indexed
assets from the root-held store. Public paths are `tokens.css`, `fonts.css`,
`theme.css`, `fonts/<name>.woff2`, and `tex/<name>.png` or `.webp`. Names are
single ASCII filename segments, beginning with a letter or digit; traversal,
encoded path segments, extra directories, built-in IDs, unknown IDs and
unlisted assets receive HTTP 404 with a JSON reason. Reads open directories
and regular files descriptor-relative without following links, check ownership
and modes, and verify the indexed size and SHA-256 before sending bytes. The
response cap is 1 MiB per asset. Content types are fixed: `text/css`,
`font/woff2`, `image/png`, `image/webp`; sniffing is disabled.

An asset response has a SHA-256 `ETag` and a `Content-Location` ending in
`?sha256=<digest>`. The ID URL uses `Cache-Control: no-cache` because an install
can replace that ID. The digest URL uses
`Cache-Control: public, max-age=31536000, immutable`; a mismatched digest is 404.
Both forms still check the stored bytes on every server read.

The gate fetches the catalog, compiled `tokens.css`, generated `fonts.css` and
its WOFF2 files through its private apid client. It serves the selected files
at `/theme/tokens.css`, `/theme/fonts.css` and `/theme/fonts/<name>.woff2` on its
own origin. Its apid socket refuses custom `theme.css` and textures with a
JSON 404 reason. It never requests or serves those assets.
Built-ins continue to use the shipped assets; the gate CSP is unchanged.
A transient apid failure keeps the last successful theme and assets for the
same selection and logs the failure. With no successful load, the gate uses
the default and logs the failure. A missing or broken theme, or an asset
failing its size, type or SHA-256 contract, uses the default with a log.

The starter exposes `GET /api/themes` and `GET /api/themes/<id>/<asset>` on its
read lane, with the same byte cap and content types. Its picker reads the
catalog and a custom selection loads `tokens.css`, `fonts.css` and checked
`theme.css` from these same-origin routes. Relative font and texture URLs stay
under that theme's route, so CSP remains `'self'`. Saving still invokes the
existing session-only `appearance.set` flow. Its persistent `role="status"`
banner for a failed selection reads:

```text
Theme '<id>' couldn't be loaded; showing the default. Run `sudo boxmunge-server ui theme list` for the reason.
```

Only stylesheet loads drive this selection banner. A font or texture that
fails to load does not raise it; the browser falls back to the next font in
the stack, or leaves the texture absent.

If the catalog request fails, the built-in picker remains available and the
persistent banner outside the welcome panel reads:

```text
Couldn't load the theme list; showing built-in themes only. Run `sudo boxmunge-server health` for the reason.
```

### Planned: project evidence reports

`security.report_evidence` is **planned, not implemented in 0.13**. A project
will report evidence about a client address over its own apid socket: signal
type, count, time window and sanitised context. Each report will be signed and
bound to its reporting project. Reports will be aggregated; individual reports
will not be sent on the event stream, which can drop events on overflow.
Projects will send evidence only and never issue bans. Boxmunge policy will
decide the response and how far it reaches. No endpoint or action is available
for this name in 0.13.
