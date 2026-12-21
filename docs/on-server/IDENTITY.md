# boxmunge Application Identity

Sign-in for the people who use your apps: passkeys, invitation only, one login across several apps, and route protection with no code in the app.

---

## TL;DR

- Identity is **opt-in per project**. A box where no manifest has an `identity:` block runs no identity service, and nothing in this document applies to it.
- Add `identity:` to `manifest.yml` (with `schema_version: 5`). The first deploy that does so starts the identity service, creates a **realm** (a group of users), and gives you a sign-in site at `https://<auth_host>/r/<realm>`.
- Invite the first admin: `boxmunge identity invite <realm> --realm-admin`. Open the printed link in a browser and register a passkey.
- Two things you can then use, together or separately:
  - **A gated route.** `gate:` on a route makes Caddy let only realm members through. The app needs no code and sees no identity header.
  - **OIDC login for the app.** boxmunge registers the app as an OIDC client and writes its credentials to `identity.env`. Use a maintained OIDC client library (see `examples/identity-oidc/`).
- Projects that name the **same realm** share users and sessions: sign in to one app and you are signed in to the others, even on a different domain (see "Single sign-on across your apps").
- The identity service is for the **users of your apps**. It never signs in operators, plugins or status screens; those keep using the dashboard gate.

---

## What you get

| Piece | What it does |
|---|---|
| Identity service | One signed container image run as three containers (`front`, `signer`, `admin`) on the box, serving many realms. Passkeys only; there are no passwords and no email. |
| Realm | A box-level set of users, roles, sign-in pages and signing keys. Projects join a realm. |
| Auth host | The hostname where people sign in and register passkeys, for example `auth.example.com`. You point DNS at the box; boxmunge issues its certificate. |
| Route gate | Caddy `forward_auth` on routes you mark `gate:`. Only realm members (optionally holding given roles) reach the app. |
| OIDC client | The app signs people in through the standard authorization code flow with PKCE. boxmunge delivers the client id, secret and issuer. |

Identity is a new capability; nothing about existing projects changes until you add the block.

---

## Quick start

An agent with deploy access can do all of this from the manifest and the deploy shell.

1. **Choose names.** An auth host (`auth.example.com` is the usual pattern: `auth.` plus your app's domain) and, optionally, a realm name. Without `realm:` the realm is named after the project.
2. **Point DNS** for the auth host at the box. Deploy runs the DNS preflight on it and, if the record is missing, prints the exact record to add.
3. **Edit `manifest.yml`.** Set `schema_version: 5` and add:

   ```yaml
   schema_version: 5
   identity:
     auth_host: auth.example.com
     roles: [member, admin]
     oidc:                         # optional: only if the app does its own login
       service: web
       callback_paths: [/auth/callback]
       post_logout_paths: [/]
   services:
     web:
       port: 8000
       routes:
         - path: /
         - path: /admin*
           gate: {roles: [admin]}   # optional: protect a route with no app code
   ```

4. **Deploy as usual** (`prod-deploy <project>`). The output says:
   - `Started the identity service (first project using it).`
   - `Realm shop at https://auth.example.com/r/shop. Invite the first admin: boxmunge identity invite shop --realm-admin`
5. **Invite the first admin.** `boxmunge identity invite shop --realm-admin` prints a one-time link ending in `#tngiv_...`. Give it to the person (it is shown once and expires after 72 hours by default; `--ttl` changes that). They open it and register a passkey. Keep the whole link, including the part after `#`: that part is the secret and is never sent to a server.
6. **Invite everyone else** from the realm's admin page (signed in as the realm admin), or with `boxmunge identity invite <realm> [--role R]...`.
7. **If the app uses OIDC**, read `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `OIDC_APP_ORIGIN` from the service's environment (see "OIDC login for an app").

The two sample projects in `examples/identity-oidc/` and `examples/identity-sso-second/` are complete, deployable bundles showing steps 3 to 7.

---

## The `identity:` manifest block

```yaml
schema_version: 5
identity:
  auth_host: auth.example.com     # required
  realm: shop                     # optional; default: the project name
  brand: {...}                    # optional; the realm's look (see "Branding your sign-in pages")
  roles: [member, admin]          # role definitions only
  oidc:                           # optional
    service: web
    callback_paths: [/auth/callback]
    post_logout_paths: [/]
services:
  web:
    routes:
      - path: /
      - path: /admin*
        gate: {roles: [admin]}    # or `gate: true` for any realm member
```

| Field | Rule |
|---|---|
| `schema_version` | **5.** `identity:` and a route `gate:` are refused at any lower schema, naming `schema_version: 5`. Projects skip schema 4: it is refused with "use schema_version 5". Schema 3 manifests keep working unchanged, and an upgrade never rewrites a manifest. |
| `auth_host` | Required. A valid hostname, not a wildcard, not one of any project's hosts and not a reserved host. **It cannot be changed after the realm exists**: passkeys and the sign-in issuer are bound to it. Changing it is refused at deploy. |
| `realm` | Optional. Lower-case letters, digits and single hyphens (`[a-z0-9][a-z0-9-]{0,62}`, no `--`, no trailing `-`). `platform`, `boxmunge`, `admin` and `system` are reserved. Default: the project name. A retired realm's name can never be used again. |
| `roles` | The role names this project knows about. Declaring a role assigns it to nobody. |
| `oidc.service` | The compose service that receives the OIDC variables. |
| `oidc.callback_paths` | Paths on this project's hosts that are valid OIDC redirect URIs. Matched byte for byte. |
| `oidc.post_logout_paths` | Paths where the user may be sent after sign-out. |
| route `gate` | `true` (any realm member) or `{roles: [..]}` (every listed role required). Each listed role must be one the project declares in `roles`. Routes under `/__boxmunge/` are reserved. |

Every refusal names the field and the fix. Example: "Route /admin* is gated but the manifest has no identity block. Add identity.auth_host (for example auth.example.com), or remove gate."

Other rules:

- An unknown top-level key is refused at schema 5 (it is only a warning below 5), so a typo such as `idenitty:` cannot silently leave a route public.
- Plugin manifests may not contain `identity:` or `gate:`. Plugin hosts use the operator gate.
- A project with `identity:` and a `caddy.staging.override.conf` is refused. A project with gated routes and a production `caddy.override.conf` is refused, because the override replaces the generated site and the gate would not apply: "caddy.override.conf replaces the generated site, so the gate on /admin* would not apply. Remove the override or the gate."
- Removing `identity:` from the manifest and deploying is how a project **leaves** its realm (see "Leaving a realm").

---

## Gated routes

`gate:` on a route makes Caddy ask the identity service before passing a request to the app.

| Situation | Result |
|---|---|
| Signed-in realm member with every required role | The request reaches the app. |
| Not signed in, a page load (a browser `GET` navigation) | `302` to the realm's sign-in. After sign-in the person returns to the page they asked for. |
| Not signed in, anything else (an `fetch`, a `POST`) | `401` with JSON `{"error":"sign_in_required", ...}`. |
| Signed in but missing a role | `403` page naming the missing role and telling the person to ask a realm administrator. |
| Identity service down, route not registered, realm paused for a restore | `503`. The gate **fails closed**: the request never reaches the app. |

What the app sees:

- **No identity headers.** The gate is access control only. If the app needs to know who the person is, use OIDC. This keeps the model simple: an app that trusted an identity header would only be safe if nothing else could reach it.
- Client-sent `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Uri`, `X-Forwarded-Method` and any `X-Boxmunge-*` headers are removed on gated hosts before the check.
- The gate's own cookies (`__Host-bm-gate` and `__Host-bm-gate-txn`) are removed from the `Cookie` header sent to the app, and an app that tries to set a cookie with either name has it dropped. The app's other cookies are untouched.
- Paths such as `/admin*` also cover case and encoding variants (`/Admin`, `/%61dmin`, `//admin`): they stay gated.

**Staging.** A gated route stays gated on `staging.<host>`. The staging site is registered as its own gated host in the same realm, with its own OIDC client labelled `<project>-staging` and its own secret in `identity-staging.env`. A production secret never sits in staging next to copied production data.

**Sign-out of a gated site.** `/__boxmunge/gate/signout` on any gated host shows a confirmation page; confirming ends the person's realm session (they are signed out of every app in the realm).

Before go-live, each deploy probes the result through Caddy: a request with no cookie must get the sign-in redirect (not an error), the realm's discovery document must show the expected issuer, and the cookie handling above must hold. A failure fails the deploy and names the fix.

---

## OIDC login for an app

If the app wants to know who is signed in, it uses OIDC. Use a **maintained OIDC client library** for your language (the samples use Authlib for Python); do not hand-roll the protocol.

### What boxmunge gives the app

The service named in `oidc.service` gets these environment variables, from `projects/<project>/identity.env` (staging: `identity-staging.env`):

| Variable | Value |
|---|---|
| `OIDC_ISSUER` | `https://<auth_host>/r/<realm>`. The discovery document is at `<issuer>/.well-known/openid-configuration`. |
| `OIDC_CLIENT_ID` | `cl_<ULID>`. |
| `OIDC_CLIENT_SECRET` | The client secret, delivered only here. |
| `OIDC_APP_ORIGIN` | The scheme plus the project's primary host (for example `https://shop.example.com`); in `identity-staging.env` it is the `staging.` host. |

`identity.env` is written by boxmunge and injected by the generated compose overlay. Do not list it in `compose.yml`, do not edit it, and do not commit it. It is never copied by backup, restore, the staging data copy or an upgrade stash, so an old secret can never overwrite a rotated one.

Build redirect URIs as `OIDC_APP_ORIGIN` plus a path from `callback_paths` or `post_logout_paths`; nothing else needs configuring.

### Settings your client library needs

| Setting | Value |
|---|---|
| Flow | Authorization code, with **PKCE (S256)**. Other methods are refused. |
| Client type | Confidential: authenticate at the token endpoint with `client_secret_basic` or `client_secret_post`. |
| Scopes | `openid` (required), `profile` (adds `name`), `offline_access` (long-lived refresh, see below). |
| Redirect URI | Exactly one of your declared `callback_paths` on your host. No wildcards, no normalisation. |
| Signing | ES256; verify with the realm's JWKS (`<issuer>/jwks`). Libraries do this from discovery. |
| Validate | `iss`, `aud` (your client id), `exp`, `nonce`, and the `iss` response parameter. |
| Access tokens | JWTs with `typ: at+jwt`, valid for 300 seconds. Resource servers must check `typ`, so an ID token is never accepted as an access token. |
| Not supported | Implicit and hybrid flows, `request` objects, `claims`, `response_mode` other than `query`, `prompt` values other than `none` and `login`. |

### Claims

| Claim | Meaning |
|---|---|
| `sub` | A 26-character ID for the person in this realm. Opaque, stable, never reused, not derived from any name. **Key your users on `(iss, sub)`.** |
| `name` | Display name (needs the `profile` scope). |
| `roles` | Roles the person holds that **your project declares**, sorted. Always present, possibly empty. |
| `sid`, `auth_time`, `amr` | Realm session id, time of the last passkey ceremony, and an authenticator hint. |

`sub` is **shared**: every app in a realm sees the same `sub` for the same person (it is not pairwise). That is what lets two apps recognise one user. Do not treat it as secret.

### Tokens, refresh and sign-out

- Access and ID tokens last 300 seconds. Apps refresh with the refresh token; each refresh returns a new refresh token and the old one stops working. **Presenting an already-used refresh token revokes that token's family** (not the person's realm session).
- Without `offline_access`, refresh tokens end when the realm session ends. With it they last 30 days idle, 90 days absolute, and survive sign-out.
- **Treat a failed refresh as a sign-out.** The realm session may have ended in another app, or the user may have been disabled. Clear your app session and send the person to log in again. Both samples do this.
- **Sign out:** redirect the browser to the `end_session_endpoint` in the discovery document with `id_token_hint`, `client_id` and a `post_logout_redirect_uri` from your declared `post_logout_paths`. With a valid hint and the person's realm cookie, the realm session ends, and with it every session-bound refresh family and gate session. Without a valid hint, the service shows a confirmation page and nothing ends until the person confirms, so a link on another site cannot sign anyone out.
- Other apps in the realm keep their own app sessions until their next refresh or sign-in, which then fails and prompts.
- **Silent sign-in is redirect-based.** There is no hidden-iframe `prompt=none` (third-party cookie blocking breaks it). Redirect to `/authorize`; if the realm session is live it returns immediately with no prompt.

### Rotating and revoking

- `boxmunge identity rotate-secret <project> [--staging]` mints a new secret into `identity.env` (`identity-staging.env` with `--staging`). The old one keeps working for an hour so the app can restart. `--revoke-previous` ends that grace (use it if the secret leaked). `--revoke-sessions` also ends every refresh family so everyone signs in again.
- A suspected key leak is root-only: `sudo boxmunge-server identity keys-rotate --retire-previous-now`.
- Redeploy or restart the service after a rotation so it reads the new `identity.env`.

---

## Single sign-on across your apps

Projects that declare the **same `identity.realm`** are **member projects** of one realm. They share its users, roles, sessions and auth host. Someone signed in to one app is signed in to the others with no passkey prompt, including through a gated route, **across different registrable domains** (for example `shop.example.com` and `community.example.org`).

How it works, and why it is safe:

- Every passkey ceremony (registering, signing in, adding a device) happens on the auth host and nowhere else. Apps never see a passkey; they only redirect to the auth host.
- When a signed-in person opens a second app, the app redirects to the auth host. The realm session is already live, so it redirects straight back, authorised.
- A gated route on any member host works the same way.
- Every realm user can sign in to every member app by default. **Roles narrow access** inside an app. Per-app user lists do not exist.

### Joining a realm

To join an existing realm, the second project writes the realm name explicitly and the **same** `auth_host`:

```yaml
identity:
  auth_host: auth.example.com   # identical in every member project
  realm: shop
  roles: [member]
```

- Without an explicit `realm:`, a project may only **create** a realm of its own name. If one already has members, deploy stops: "Realm forum already has member projects blog, shop. To join it, write identity.realm: forum; otherwise choose another realm name."
- A different `auth_host` or a different brand (see below) from another member is refused, naming both projects.
- Each member project has **its own OIDC client and secret**. A project may use only the roles its own manifest declares.
- Joining prints a notice, writes an audit line and sends a Pushover notice. If a role you declare already exists in the realm the notice says so: "Role admin already exists in realm shop and is assigned to 3 users; forum will see them as admin."
- Several realms can share one auth host. They then share its origin, and a person signed in to one realm is still prompted for another.

### Leaving a realm

Remove `identity:` and deploy. At the end of a healthy deploy, the project's OIDC client is removed, the roles only it declared are retired, its `identity.env` files are deleted, and the output says so. Users and their `sub` are untouched; if the project re-joins later it gets a new client and the same users.

- The **last** member project cannot leave by deploy or `project-delete`: "shop is the last project in realm shop; leaving would retire the realm and its 12 users for good. Run: sudo boxmunge-server identity retire shop (asks you to type the realm name), or keep identity:."
- Moving a project from one realm to another is not supported. Leave, then join.
- A rollback or restore never changes membership. A rollback that would join, leave or change realm is refused: "This rollback would change shop's realm membership. Deploy the change instead." (`--leave-realm` runs a normal leave.)

### Roles in a shared realm

The realm's active roles are the union of the roles its member projects declare. A role no member declares any longer is **disabled**, not deleted: it stops appearing in tokens and cannot be assigned, but its assignments are kept. Declaring it again turns it back on with its assignments (deploy says so and sends a notice). That makes a typo or a failed deploy harmless. Disabled roles are purged after 30 days, with a health warning 7 days ahead; `sudo boxmunge-server identity prune <realm>` purges them at once.

Nothing is ever removed because it was left out. Removals happen only when a deploy commits a leave, or when the owner runs a named command.

---

## Branding your sign-in pages

A realm has **one brand**, shared by every member project. It styles the sign-in, invite, account, realm-admin, sign-out and error pages on the auth host, and the gated-route sign-out page.

```yaml
identity:
  brand:
    text:
      en:
        tab_title: "Shop"
        sign_in_heading: "Sign in to Shop"
    colors:                       # all six keys, lower-case #rrggbb
      accent: "#0b6e4f"
      accent_text: "#ffffff"
      background: "#f7f5f0"
      surface: "#ffffff"
      text: "#1d1d1b"
      muted_text: "#5c5c57"
    colors_dark: {...}            # same six keys, used when the browser prefers dark
    font: system-serif            # system-sans (default), system-serif, system-rounded, system-mono
    radius: small                 # none, small, medium (default), large
    logo: {path: identity/logo.svg, alt: "Shop"}
    favicon: identity/favicon.png
```

- **Images** are files in the project bundle. The path must stay inside the bundle, must not be a symlink, and each file is at most 64 KiB. PNG, JPEG, WebP and SVG are accepted. The logo displays at most 48 pixels high.
- **Text slots** (optional): `tab_title` (60 characters), `sign_in_heading` (80), `sign_in_intro`, `invite_heading`, `invite_intro`, `signed_out_message` (280 each). One language per realm. Text is always shown as plain text, never as markup.
- **No custom CSS, web fonts or external URLs.** Colours, one of four system font stacks and a corner radius are the whole palette.
- **Contrast.** boxmunge shows a `low_contrast` notice at deploy and in `identity status` when text on its background falls below a 4.5:1 ratio (WCAG). It is advice and never blocks a deploy. Check the four pairs: `text` on `background`, `text` on `surface`, `muted_text` on `surface`, `accent_text` on `accent`.
- **Hex colours** are stored lower-case; upper-case input is lowered.

**The agreement rule.** The brand belongs to the realm, not to one project. Member projects that declare `brand` must declare an identical one (compared by canonical digest, with each image counted by its content hash). A mismatch is refused, naming the projects. A member that **omits** `brand` leaves the realm's current brand unchanged. To return a realm to the built-in look, the owner runs `sudo boxmunge-server identity brand clear <realm>`.

Images are uploaded by the deploy that carries the brand, and unreferenced images are removed on the next successful apply. A realm holds at most 16 images.

---

## Day-to-day commands

Run these in the deploy shell (they reach the identity service only through boxmunge's root helper).

| Command | What it does |
|---|---|
| `boxmunge identity realms` | List realms: auth host, member projects, user count, state. |
| `boxmunge identity status [<project>]` | The project's realm, client, brand and any contrast advice. |
| `boxmunge identity invite <realm> [--role R]... [--realm-admin] [--ttl D]` | Print a one-time invite link. `--realm-admin` lets the person run the realm's admin page. Terminal only. |
| `boxmunge identity members <realm>` | List the realm's users (personal data; terminal only, never in MCP or logs). |
| `boxmunge identity disable \| enable \| reinvite <realm> <user-id>` | `<user-id>` is the opaque id shown by `identity members`, never an email. Disable a user (refuses the last active realm admin), re-enable one, or issue a fresh invite to re-enrol a user who lost their passkeys. |
| `boxmunge identity rotate-secret <project> [--staging] [--revoke-previous] [--revoke-sessions]` | Rotate the project's client secret (`--staging` rotates the staging client's). See above. |

Root-only commands, run as `sudo boxmunge-server identity <verb>`: `reconcile <realm>`, `retire <realm>`, `prune <realm>`, `restore <realm> <snapshot>` (and `--pre-upgrade`), `keys-rotate`, `brand clear <realm>`, `enable` and `disable`.

If a realm has **no admin who can sign in** (for example after a restore), invite one: `boxmunge identity invite <realm> --realm-admin`. Health shows this as a warning with the same hint.

---

## Backup and restore

- **Nightly and before every identity upgrade**, boxmunge snapshots each realm (`export.snapshot`) and, immediately after, exports its **journal** (an append-only, hash-chained log of every change, including revocations). Both are age-encrypted with the box's backup key and stored under `_identity/<realm>/`. The journal and the latest `(sequence, hash)` head are shipped off-box as their own stream, every 5 minutes when anything changed and at least daily, so a revocation is not lost with the box. Journals are kept by a fixed rule: the latest copy replaces the previous only if it extends it; if it does not, both are kept and health reports an error.
- With **no off-box destination** configured, the journal is kept on the box only, and a restore onto a rebuilt box will need the owner to accept a journal gap (they must type the realm name; it is never automatic).
- **A project restore never touches identity.** It restores the app's data and prints "Realm shop was not restored; its users are current." On a rebuilt box with no identity data it instead prints how to restore the realm.
- **`sudo boxmunge-server identity restore <realm> <snapshot>`** is a deliberate, separate step. It lists the member projects, pauses every realm on the box briefly (the three containers stop), places the snapshot, replays the off-box journal, and **finalises** before anything is served. Finalising replaces every signing key and invalidates every client secret, so afterwards boxmunge issues a new secret to every member project and restarts its OIDC service. People who joined after the snapshot are listed and must be invited again. A person who was disabled stays disabled: a restore never undoes a revocation.
- **`config/identity/realms.json` is derived state.** boxmunge rebuilds it with `identity reconcile`. It is not in any backup or upgrade stash, and **restoring it from a backup is wrong**. If it is lost or stale, deploys stop with a message naming `identity reconcile <realm>`, and nothing is removed.
- Whole-machine rollback by a hosting provider (restoring a snapshot of the entire VPS) returns the identity data to an earlier state too. Comparing against the off-box journal is the way to notice; see TRUST_MODEL.md.

---

## Upgrades and rollback

- Upgrading boxmunge on a box that does not use identity changes nothing about identity: no container, no site, no prompt.
- Before the identity service's own image is switched, boxmunge snapshots every realm and exports each journal. An automatic rollback never restores unattended: each realm is judged on its own. A realm whose data was not migrated simply serves. A realm whose migration had committed is paused fail-closed, and health and Pushover give the exact command: `sudo boxmunge-server identity restore <realm> --pre-upgrade` (this ends sessions since the upgrade, rotates every app secret and restarts the apps).
- **Rolling boxmunge back with identity in use.** Rolling back to 0.13.4 or later is safe: the older code refuses to regenerate such a project, its site keeps working, and its gated routes answer `503` rather than reaching the app. A target of 0.13.2 or 0.13.3 is refused with the list of affected projects and nothing changed; the safe paths are to remove `identity:` and route `gate:` and redeploy, or to roll back only to 0.13.4 or later. An operator can force past it with `--accept-ungated-identity-routes`, which writes an audit line and sends an alert, and which means exactly this: the first time that old release regenerates such a project's site, **its gated routes become public**.
- While an upgrade is in probation, deploying `identity:` or a gated route is refused: "Managed identity can be deployed once this upgrade leaves probation (<time>)."

---

## Health

`boxmunge health` and `doctor` report one line per realm, for example `shop (auth.example.com): forum, shop, 41 users, ok`. No secrets or user names appear. Every error and warning names its fix. The main ones:

| Level | Condition | Fix |
|---|---|---|
| error | Identity containers down, wrong image digest or contract | The line names the command. |
| error | A realm is paused (`awaiting_finalise`, `store_too_new`) | `identity restore` as printed. |
| error | Journal or key consistency check fails; journal copy does not extend the last | Treat as a possible tampering signal; the line names the realm and sequence. |
| error | A gated route missing from the adapted Caddy config, or hidden by an override | Remove the override, or the gate, and redeploy. |
| error | `realms.json` disagrees with the identity service | `sudo boxmunge-server identity reconcile <realm>`. |
| warning | Journal shipping more than 15 minutes late (error after 24 hours) | Check the backup destination. |
| warning | Open or stuck membership change; an undeployed member project; disabled roles due for purge | The line names the project. |
| warning | No admin who can sign in | `boxmunge identity invite <realm> --realm-admin`. |
| warning | Auth-host certificate or DNS problem | Fix the DNS record named. |

**If the identity service is down:** gated routes answer `503`, ungated routes keep working, OIDC logins in apps fail with the app's own error, and health shows an error with the fix.

---

## Limits and what identity does not do

- 64 realms per box, 32 clients per realm, 256 gated routes per realm, 64 roles per realm, 16 brand images per realm.
- **Not included:** passwords, email, public sign-up, federation with outside sign-in providers, per-app user lists, identity headers passed to apps, and moving a project between realms.
- **Separate trust domains.** The application identity service never authenticates operators, plugins, the dashboard or status screens. The dashboard gate (`config/ui.json`) is unchanged by identity.
- **Passkeys are bound to the auth host.** The passkey's relying party is the exact `auth_host`, so it works on that host and only there. Pick the hostname you want to keep.
- The identity service holds the personal data of your users (display names and passkey records). Listing users is a terminal-only, deploy-shell operation, and the list is never returned over MCP.
- TRUST_MODEL.md covers how the identity service is isolated from apps and from the operator side.
