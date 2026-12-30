# boxmunge Application Identity

Sign-in for the people who use your apps: passkeys, invitation only, one login across several apps, and route protection with no code in the app.

---

## TL;DR

- Identity is **opt-in per project**. A box where no manifest has an `identity:` block runs no identity service, and nothing in this document applies to it.
- Add `identity:` to `manifest.yml` (with `schema_version: 5`). The first deploy that does so starts the identity service, creates a **realm** (a group of users), and gives you a sign-in site at `https://<auth_host>/r/<realm>`.
- People enrol from a one-time invite link, `https://<auth_host>/r/<realm>/invite#nbmiv_...`; the first link is for a realm admin, who registers a passkey and invites the others.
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

4. **Deploy as usual** (`prod-deploy <project>`). The first deploy that declares `identity:` starts the identity service, creates the realm and gives it its sign-in site at `https://<auth_host>/r/<realm>`. Deploy production first: a staging copy joins the realm production created.
5. **Enrol the first admin.** Enrolment is by invite link: a one-time `<issuer>/invite#nbmiv_...` URL. The part after `#` is the secret and is never sent to a server, so keep the whole link. The first link is a realm-admin link; whoever opens it registers a passkey and can then invite everyone else from the realm's admin page. A link expires after 72 hours by default. The deploy output names the command that creates it.
6. **Invite everyone else** from the realm's admin page.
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
| Identity service down, route not registered, realm paused | `503`. The gate **fails closed**: the request never reaches the app. |

What the app sees:

- **No identity headers.** The gate is access control only. If the app needs to know who the person is, use OIDC. This keeps the model simple: an app that trusted an identity header would only be safe if nothing else could reach it.
- Client-sent `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Uri`, `X-Forwarded-Method` and any `X-Boxmunge-*` headers are removed on gated hosts before the check.
- The gate's own cookies (`__Host-bm-gate` and `__Host-bm-gate-txn`) are removed from the `Cookie` header sent to the app, and an app that tries to set a cookie with either name has it dropped. The app's other cookies are untouched. In the other direction, the identity service gets only the cookies it reads (names starting `__Host-nbm-` or `__Host-bm-gate`), never the app's own.
- Paths such as `/admin*` also cover case and encoding variants (`/Admin`, `/%61dmin`, `//admin`): they stay gated.

**Staging.** A gated route stays gated on `staging.<host>`. The staging site is registered as its own gated host in the same realm, with its own OIDC client labelled `<project>-staging` and its own secret in `identity-staging.env`. A production secret never sits in staging next to copied production data.

**Sign-out of a gated site.** `/__boxmunge/gate/signout` on any gated host shows a confirmation page; confirming ends the person's realm session (they are signed out of every app in the realm).

**Gate probe.** After Caddy loads the new site and before the deploy is recorded, a probe checks the result through Caddy: a request with no cookie must get the sign-in redirect (not an error), the realm's discovery document must show the expected issuer, and the cookie handling above must hold. If it fails, the project's site is replaced with the maintenance page (`503`) and the deploy fails, naming the fix. Separately, identity deploys are refused until the running Caddy build has passed the gate probe. The first identity deploy on a Caddy build runs that probe itself, right after it starts the identity service, so a new box needs no manual step; if the probe takes longer than the deploy can wait, the deploy says to run it again in a minute. A failed probe is not re-run by later deploys: fix what it names, then run `sudo /opt/boxmunge/bin/boxmunge-identity probe` (the refusal names it).

**Route order.** Caddy tries a site's routes longest path first, so a longer route inside a gated prefix takes its requests with its own gate or none. For example, `/admin/public` takes requests before a gated `/admin*`. Validation warns and names both routes; gate the longer route the same way or move it outside the prefix.

**Staging.** Staging joins the realm only after production has: "Deploy production first". Staging applies never send the brand: a brand change reaches the realm only through the production deploy or promote. A failed `stage` removes the staging client and `identity-staging.env`.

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
| Validate | `iss`, `aud` (your client id), `exp`, `nonce`, and the `iss` response parameter on the callback (RFC 9207), compared with the issuer from discovery. Some libraries do not check it for you; the samples check it themselves. |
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
- **Serialise refresh per session.** Two requests that refresh at once present the same refresh token, and the second reuse revokes the whole family. Take a per-session lock around refresh and re-check the expiry inside it. Both samples do this.
- **Treat `invalid_grant` as a sign-out.** The realm session may have ended in another app, or the user may have been disabled. Clear your app session and send the person to log in again. A network error or an identity-service outage is not a sign-out: fail that request and keep the session.
- **Sign out:** use a POST with a CSRF token from your own app (a plain link would let any site sign people out), then redirect the browser to the `end_session_endpoint` in the discovery document with `id_token_hint`, `client_id` and a `post_logout_redirect_uri` from your declared `post_logout_paths`. With a valid hint and the person's realm cookie, the realm session ends, and with it every session-bound refresh family and gate session. Without a valid hint, the service shows a confirmation page and nothing ends until the person confirms, so a link on another site cannot sign anyone out.
- Other apps in the realm keep their own app sessions until their next refresh or sign-in, which then fails and prompts.
- **Silent sign-in is redirect-based.** There is no hidden-iframe `prompt=none` (third-party cookie blocking breaks it). Redirect to `/authorize`; if the realm session is live it returns immediately with no prompt.

### Rotating and revoking

- The client secret is minted into `identity.env` (`identity-staging.env` for the staging client). A rotated secret keeps its predecessor valid for an hour so the app can restart; the revoke options end that grace, or every refresh family, at once.
- Restart the service after a rotation so it reads the new `identity.env`. A rollback never restores `identity.env`: it belongs to the box, and the current secret stays.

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
- Joining prints a notice, writes an audit line and sends a Pushover notice if Pushover is configured. If a role you declare already exists in the realm the notice says so: "Role admin already exists in realm shop and is assigned to 3 users; forum will see them as admin."
- Several realms can share one auth host. They then share its origin, and a person signed in to one realm is still prompted for another.

### Leaving a realm

Remove `identity:` and deploy. At the end of a healthy deploy, the project's OIDC client is removed, the roles only it declared are retired, its `identity.env` files are deleted, and the output says so. Users and their `sub` are untouched; if the project re-joins later it gets a new client and the same users.

- The **last** member project cannot leave by deploy or `project-delete`: "shop is the last project in realm shop; leaving would retire the realm and its 12 users for good. Run: sudo boxmunge-server identity retire shop (asks you to type the realm name), or keep identity:."
- Moving a project from one realm to another is not supported. Leave, then join.
- A rollback never changes membership. A rollback that would join, leave or change realm is refused: "This rollback would change shop's realm membership. Deploy the change instead." (`--leave-realm` runs a normal leave.)

### Roles in a shared realm

The realm's active roles are the union of the roles its member projects declare. A role no member declares any longer is **disabled**, not deleted: it stops appearing in tokens and cannot be assigned, but its assignments are kept. Declaring it again turns it back on with its assignments (deploy says so and sends a notice). That makes a typo or a failed deploy harmless. `sudo boxmunge-server identity prune <realm>` purges disabled roles and their assignments.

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
- **Contrast.** boxmunge shows a `low_contrast` notice when text on its background falls below a 4.5:1 ratio (WCAG). It is advice and never blocks a deploy. Check the four pairs: `text` on `background`, `text` on `surface`, `muted_text` on `surface`, `accent_text` on `accent`.
- **Hex colours** are stored lower-case; upper-case input is lowered.

**The agreement rule.** The brand belongs to the realm, not to one project. Member projects that declare `brand` must declare an identical one (compared by canonical digest, with each image counted by its content hash). A mismatch is refused, naming the projects. A member that **omits** `brand` leaves the realm's current brand unchanged.

Images are uploaded by the deploy that carries the brand, and unreferenced images are removed on the next successful apply. A realm holds at most 16 images.

---

## Commands

Day to day, the realm admin page handles invites. These commands cover the rest; `help identity` has the exact forms. The first group runs in the deploy shell (and over SSH); `identity realms` and `identity status` are also MCP tools. `invite` and `members` are terminal-only: an invite link is an enrolment credential, and the user list is personal data.

| Command | What it does |
|---|---|
| `identity realms` | Each realm: state, auth host, user count, member projects. |
| `identity status <project>` | The project's realm, state, roles, OIDC clients and brand, with contrast advice for the brand's colours. |
| `identity invite <realm> [--role R]... [--realm-admin] [--ttl SECONDS]` | A one-time enrolment link, printed once with its `#` fragment, its expiry and roles. It is not stored. |
| `identity members <realm>` | Users (by opaque id) and pending invites. In a realm with thousands of members the list can be too large to show; it then says so. |
| `identity disable <realm> <user-id>` / `enable` | Stop or allow a user's sign-in; disabling ends their sessions and refresh tokens. `<user-id>` is the id `members` shows, never an email. |
| `identity reinvite <realm> <user-id> [--ttl SECONDS]` | A lost authenticator: removes the user's passkeys and sessions and prints a new enrolment link. |
| `identity rotate-secret <project> [--staging] [--revoke-previous] [--revoke-sessions]` | A new client secret, written to `identity.env` (`identity-staging.env` with `--staging`) and never shown. `--revoke-previous` stops the old secret at once and also voids the enrolments that client started and nobody finished. |

**Leaks.** `rotate-secret --revoke-previous` for a leaked client secret (the old one stops working at once, and so do the enrolments that client started and nobody finished); `--revoke-sessions` also ends every sign-in family of that client, so everyone signs in again; root `keys-rotate --retire-previous-now` for a suspected signing-key leak.

**A realm that is not ready.** `identity realms` and `identity status` show the realm's state and, for any state but `ready`, say what to do. `store_not_migrated` means a data upgrade failed at start-up: the identity service retries at every start, and if it persists you can roll the realm back with `sudo boxmunge-server identity restore <realm> --pre-upgrade` or upgrade again. `starting` means the identity service is finishing its start-up work, normally for seconds; deploys, restores and image switches wait for it, and `boxmunge health` warns if it takes more than 10 minutes. A single realm can also be `starting` later on, when the service could not check its data at that moment; it tries again by itself, the other realms carry on, and `boxmunge health` warns, with the reason, if it is still so at the next check. An image switch to a newer release needs a snapshot of every realm, so it waits up to three minutes for that realm and then stops with nothing switched; run `sudo boxmunge-server upgrade --apply` again once health no longer reports it.

**A realm that is set aside.** `start_up_failed` means the identity service stopped by itself twice while it was starting this realm, so it starts without it and serves the others. The realm's data is kept; its visitors see a maintenance page, and changes to it, its snapshots and image switches to a newer release wait. To try it again, run `sudo boxmunge-server identity retry-start-up`: it restarts only the part that does admin operations, which pause briefly, and sign-in continues. Being killed counts as stopping, so if the box ran out of memory (exit code 137 in `sudo docker inspect boxmunge-idp-admin`), free some first. If the realm is set aside again, restore it from a snapshot; a restart of the whole box also makes the service try it again.

**An operation in progress.** A deploy, a member change or a restore leaves a record of itself while it runs, and the identity service finishes one that was interrupted. `boxmunge health` names it in passing the first time it sees it, and warns when the same operation is still there at the next check: until it ends, deploys, invites and other changes to the realm are refused, and so are the sign-ins of a member whose access it is removing. Most finish by themselves. Two don't:

- **A restore** (`restore.finalise`) is only finished by running the restore again. That can take two runs: the first may stop because the realm's data changed. This also holds for a realm that serves sign-ins and whose restore file you have removed.
- **A retire** that stopped after the realm went offline is finished by `sudo boxmunge-server identity retire <realm>`. The realm can't be restored any more, though its state reads `awaiting_finalise`.

An identity service from before contract 2.12 doesn't name the operation; health then says so.

**Records the identity service can't read.** `/opt/boxmunge/identity/witness/` holds up to three small files per realm: `<realm id>.gen`, `<realm id>.head` and, during an operation, `<realm id>.intent`. If the part of the service that answers sign-ins can't read one, it refuses the whole realm with "temporarily unavailable", and it refuses every realm if it can't search the directory; visitors may then see the page for a realm that is being restored, though no restore runs. Its own reports can still call the realm `ready`, so `boxmunge health` looks at the directory and the files itself, and the sign-in alert names them too. The files are only ever changed by hand (a `chmod`, a `chown`, a copy put back). What to do:

- **The directory's owner or mode is wrong:** `sudo systemctl restart boxmunge-idp.service` sets both again. If the service can only not write there, sign-in goes on and changes fail; health warns, and no alert is sent.
- **The directory is missing:** don't restart the service or the box before you have put it back, with what was in it. A start makes it again, but empty, and then every realm has to be restored.
- **A file's owner or mode is wrong:** run the commands health prints. They contain this box's own numbers for the owner and group: the identity service's own messages give 64103 and 64100, which are only right inside its containers. The mode is 0640. A restart does not change the files.
- **The service gets an error although the owner and mode look right:** look for an access list (`sudo ls -ld <directory> <record>` shows a `+` after the mode where there is one), for disk errors and for too many open files, then restart the service. Leave the record where it is until you have done that. If the error for a record of an operation (`.intent`) is still there once the disk has been seen to, that record is lost. The realm stays refused while it is there, and a restore stops at it too, so health also prints the commands that move it out of the way. Once it is moved, sign-in works again, and that can include someone whose removal had not finished, or an old client secret. The record can't tell you whose, so have the removal ready to run again at once. The operation it recorded stays unfinished and may be half done: do it again. If the realm then awaits finalise, restore it, which loses everything since the snapshot.
- **The record of an operation is itself damaged** (the service calls it "not a valid intent record"): health prints the commands that move it to `/root/`. The same goes here: access that was being removed can work again until you remove it again.

While the service can't read a realm's records it can also report the realm as `awaiting_finalise` or its data as altered. Health leaves that out while the unreadable record can be the reason, because a restore would lose data for nothing; if the data really is altered, health then says so. Where the record can't be the reason, or that isn't certain, the altered data stays an error whose fix begins with putting the record right.

Health reports all of these as warnings, because rolling an upgrade back would cure none of them.

**A realm's store is three files.** Each realm's data is a `.sqlite` file together with its `-wal` and `-shm` files. Changes can sit in the `-wal` for a while, so a copy of the `.sqlite` file alone is not a complete copy of the realm: never copy it by itself, and never open a live store with the `sqlite3` command. Use the snapshots boxmunge takes of each realm instead; `sudo boxmunge-server identity restore <realm>` without a snapshot name lists them.

**A realm held at `awaiting_finalise` with `store_schema_tampered`.** This is rare. The realm's store failed its checks, so the service holds the realm and does not serve it. Most often the identity service was killed (a power loss, say) and its separate record of the realm was lost as well, so it can no longer tell that the data is the realm's own. The only way out is to put the realm back from its latest snapshot: `sudo boxmunge-server identity restore <realm> <snapshot>`, with the newest snapshot, the first one listed. **Changes made since that snapshot are lost**, including people who joined and passkeys added after it. After the restore, follow its prompts and, if it stops near its end, "A restore that stopped near its end" below.

The owner's steps run as root (`sudo boxmunge-server identity ...`); the deploy shell refuses them and prints the command:

| Command | What it does |
|---|---|
| `identity reconcile <realm>` | Rebuild the realm's record on the box from the identity service. |
| `identity retire <realm>` | End a realm for good. You type the realm name; the name can never be used again. A retire that stopped part-way is finished by running it again (no name to type then). The journal that records the retirement is copied off the box straight away; if that copy fails, the output says so and the next five-minute run tries again. The identity service drops a retired realm's signing keys itself; if that step fails, it repeats it at its next tick and whenever it starts. boxmunge can't confirm that it is done; restarting `boxmunge-idp.service` makes the identity service run it at once. |
| `identity prune <realm>` | Purge the realm's disabled roles and their assignments. |
| `identity restore <realm> (<snapshot> \| --pre-upgrade) [--incident-cut N] [--yes]` | Put a realm back from a snapshot, or from just before the last upgrade, and finish it. Every realm pauses while the identity service restarts. Without a snapshot name it lists them, each with the lowest `--incident-cut` it allows: a cut needs a snapshot taken at or before that journal entry, and any other is refused before anything stops. If something may be missing afterwards, it asks you about each thing on its own. What you accept counts once the restore finishes. The last step can take several minutes on a large realm; a line every minute says it is still working. A restore that was interrupted (the box restarted, say) is not continued by itself: health names the realm, and you run the same restore again. If it had begun to finish, the new run says so and finishes it with the answers you gave then; only something it hasn't asked you yet is asked. That needs the same `--incident-cut` as then (or none, if you gave none). If it had got further, past replaying the journal, the new run starts the finish over and may ask you again. With another `--incident-cut` the new run stops while the earlier one can still go on, names both, and the realm stays paused: either run it with the earlier choice, which brings the realm back as that choice asks and serves it, or restore another snapshot, which ends the earlier restore. After either you can restore this snapshot with the cut you want. If the restore stopped once the realm was back but before its apps had their new secrets, see "A restore that stopped near its end" below. |
| `identity offbox-adopt <realm>` | Make the realm's off-box records this box's own after a rebuild or a rollback, and accept the loss of instance-journal entries that health reports. It says what you accept, and you type the realm name. |
| `identity keys-rotate <realm> [--retire-previous-now]` | A new signing key at once. The old key stays valid for 24 hours unless `--retire-previous-now`, which also retires a key still in its 24 hours from an earlier rotation. |
| `identity brand clear <realm>` | Return the realm to the built-in look. A member project whose manifest still declares `brand` puts it back at its next deploy; remove `brand` there to keep it cleared. |
| `identity journal-quota <realm> <MiB>` | How large the realm's journal may grow, 64 to 65536 MiB (1024 unless set). Later deploys keep it. |
| `identity retry-start-up` | Try the realms that were set aside at start-up again (`start_up_failed`). It takes no realm: every such realm is tried. Nothing is restarted when there is none. |

**Journal size and disk space.** Every change in a realm is written to its journal, which never shrinks. `boxmunge health` warns when a journal reaches three quarters of its quota, and again when it is over. Over the quota, the identity service refuses new access in that realm (sign-ups, enabling a user, new passkeys, new roles) with `503`; removing access still works. Check that the realm's activity is expected, then raise the quota. The same refusals apply to every realm while the disk holding the journals has under 1 GiB free; free some space or grow the disk, and the service resumes by itself.

`rollback <project> --leave-realm` lets a rollback to a release without `identity:` take the project out of its realm; a rollback never changes a project's realm otherwise.

---

## Membership state

**`config/identity/realms.json` is derived state.** boxmunge rebuilds it with `sudo boxmunge-server identity reconcile <realm>`. It is not in any backup or upgrade stash, and **restoring it from a backup is wrong**. If it is lost or stale, deploys stop with a message naming `identity reconcile <realm>`, and nothing is removed. Only `sudo boxmunge-server identity retire <realm>` (which asks you to type the realm name) ends a realm for good.

---

## Upgrades and rollback

- Upgrading boxmunge on a box that does not use identity changes nothing about identity: no container, no site, no prompt.
- **Rolling boxmunge back with identity in use.** Releases before 0.14.0 don't run the identity service, so **sign-in stops for every realm on the box** until you upgrade again. With 0.13.4 or later the gated routes stay closed: they answer `503` rather than reaching the app, the older code refuses to regenerate such a project, and its other routes keep working. Accounts and sign-in data are kept, and upgrading again starts the service by itself. The downgrade names the realms in its output and sends an alert.
- **A rollback brings the identity service back to the older release's image.** Fresh snapshots are tried first. If they can't be taken (the newer service is unhealthy, or the off-box store is down), the switch goes ahead: it changes no realm data, and the snapshots from before the upgrade stand in. This also holds when the rollback passes over several releases. One line and one alert give the reason, the time of each of those snapshots, and any realm that has none because it was created since the upgrade. They also say when boxmunge couldn't check whether the older image would change a realm's stored data (the newer service was down, say).
- **An upgrade or a rollback also rewrites the sign-in hosts' Caddy sites** in the form that release uses, when it differs. If Caddy doesn't take them, the previous sites stay, the upgrade continues, and a warning and an alert give the reason: fix it, then run `sudo boxmunge-server identity reconcile <realm>`.
- **Some rollbacks still need the fresh snapshots:** one to an image that never served on this box, one from an image that was installed before boxmunge recorded which release installed it, and one where the older release's image would migrate a realm's stored data (a realm created or restored since, under an image that keeps it in an earlier form). When the snapshots can't be taken there, the image stays as it is and the notification says why.
- **If the identity service could not be moved back,** the rollback of the platform is still complete, and its notification says the service was left behind and why. Identity backups may not run until it is moved: fix what the reason names, then run `sudo systemctl restart boxmunge-idp.service`.
- **An upgrade that switches the image needs a snapshot of every realm.** A realm that is set aside, over 4 GiB, or on a disk too slow to copy it in 100 seconds has none, so the switch stops with the current image running and the message names the realm and what to do.
- Finish a realm restore before you upgrade: a realm that is awaiting finalise can't be snapshotted, so an upgrade that switches the identity image can't finish and rolls back. Once a restore goes ahead (after your confirmation and its checks, before the identity service stops), it ends an upgrade's probation and so accepts the release, as a project restore does; a refused or cancelled restore leaves probation as it was. A restore that was interrupted is a health warning, not an error, and boxmunge sends no alert for it. If it stopped while the identity service was down, sign-in stays down for every realm on the box until you run it again; if the service had started again, only the restored realm waits. Nothing finishes it by itself: watch the restore to its end, and if it was interrupted, run the same restore again.
- While an upgrade is in probation, deploying `identity:` or a gated route is refused: "Managed identity can be deployed once this upgrade leaves probation (<time>)."

---

## How the identity service runs on the box

**A restore that stopped near its end.** Health says that a realm serves sign-ins but its last restore did not record that it finished, and names the file the restore left. The realm's data is back and every session has ended; what may be missing is what comes after that: a new OIDC secret for each member app and, on a box rebuilt without its journals, the realm's roles, brand and clients. If no restore of the realm is running, don't start with another restore. (If you put the realm's earlier data back by hand after an interrupted restore, the realm serves that data, not the snapshot's, its sessions may still be valid, and the same steps apply.) In this order:

1. **Bring the record on the box up to date,** whether or not the apps work: `sudo boxmunge-server identity reconcile <realm>`. It changes nothing in the identity service; without it, deploys that use the realm are refused.
2. **Check.** Sign in to the app of each member project (`identity realms` lists them). Nothing else tells whether an app has its new secret: `identity status` shows that a client has one, not whether the app has the same one.
3. **Give each project whose app doesn't sign in a new secret:** `identity rotate-secret <project>`, then run the redeploy it prints, because an app reads its secret when its container is made. For a staging copy, add `--staging` and stage again. If `rotate-secret` says that the project is not a member of the realm, its client is gone: deploy the project, which brings back its client, secret and roles, and the brand if it declares one. Start with the project whose manifest has no `identity.realm`; if its deploy says that the realm already has member projects, write `identity.realm: <realm>` there.
4. **Remove the file health names,** once every app signs in: `sudo rm /opt/boxmunge/identity/backups/finalise-<realm>.json`.

Two things the restore would have told you: people who joined after the snapshot aren't in the realm any more (`identity members <realm>` shows who is) and need a new invite, as passkeys added since need adding again; and if no realm admin can sign in, `identity invite <realm> --realm-admin` makes one. If health also reports off-box records or missing brand images, its line names the command. Run the restore again only if all this doesn't help, or if a step is still refused after ten minutes because an interrupted operation "is still being finished" and health names no other cause, such as a full disk or a journal at its quota: an interrupted deploy or member change finishes by itself, but a restore's last operation doesn't, whatever that message says. Once the file is gone, health still warns while the restore's operation is open, although the realm serves sign-ins: then run the restore again, which may take two runs. If the restore is refused because the realm's data changed, run it once more. Everything since its snapshot is lost once more, such as sign-ups and passkeys added.

- **It starts with the first project that uses identity.** That deploy prints "Started the identity service (first project using it)." There is nothing to enable or disable by hand. Retiring the last realm (`sudo boxmunge-server identity retire <realm>`) copies the journals once more and stops it; the next identity deploy starts it again.
- **Three containers from one image**, the compose project `boxmunge-idp`: `boxmunge-idp-signer`, `boxmunge-idp-admin` and `boxmunge-idp-front`. They start in that order, each healthy before the next, and stop the other way round, front first. systemd runs them as `boxmunge-idp.service`. Every container is read-only, has no capabilities, and runs as one of the uids 64100 to 64103 inside the user-namespace remap. Only front has a network: `boxmunge-idp-ingress`, which only Caddy shares. The signer, which holds the realms' private keys, is kept out of swap; on a kernel without swap accounting (`docker info` then says "No swap limit support") Docker can't do that and starts it anyway. Restarting it never restarts Caddy.
- **Where its files are.** `/opt/boxmunge/identity/` holds its data, configuration, journal and signing keys, each owned by the container that writes it. `/run/boxmunge-idp/` holds its sockets. The admin socket is the only way to manage it, and only root reaches it.
- **The proxy token.** `/opt/boxmunge/caddy/idp/proxy-token` is made at the first start. Caddy sends it with every request to front, and front refuses any request without it. Caddy and front can read it; the deploy user can't. Every box has the empty `caddy/idp/` directory, so Caddy's mount of it works before identity is used.
- **The image is pinned by digest.** Each boxmunge release names one identity service image by digest in its signed release, and the box checks it before it runs: its contract label, and its release signature. An image that fails either check doesn't run, and the message names the fix. On an upgrade, the new image is fetched and checked before the switch, so an image the box can't fetch or trust stops the upgrade with the current one still running.
- **An image switch** (an upgrade or a rollback that changes the pinned image) first snapshots every realm and copies the journals off the box, printing "Snapshotting realm 3 of 7: community…". If that fails, an upgrade keeps the current image running and says why (a realm whose restore isn't finished is named, with the restore command that finishes it); a rollback goes ahead with the snapshots from before the upgrade, except in the cases under [Upgrades and rollback](#upgrades-and-rollback). Every realm pauses for a few seconds while the containers swap. A realm whose data the newer image already upgraded stays paused after a rollback, and health and an alert give the exact restore command. Nothing is ever restored without you.
- **The gate probe** runs once a day (`boxmunge-identity-probe.timer`) and after Caddy starts on an upgrade. When it fails, identity deploys stop until it passes. An upgrade runs a failed probe (and a failed journal run) once more after it has moved the services, so a failure that has passed by then doesn't roll the upgrade back; one that fails again does. Two things don't: work of the journal run that hasn't been retried yet, because the service is still starting, say (health warns of it, and calls it an error if the retry fails), and an identity error that health already reported before the upgrade. If Caddy moved to a new digest just before, put the previous one back with `sudo boxmunge-server supply-chain caddy-revert`. That approves the earlier digest in the supply-chain ledger, marks the newer one so it isn't offered again, probes the earlier digest first, recreates Caddy, probes again and writes an audit line. While a realm's restore is unfinished its gates can't answer, so the daily run and the second probe leave that realm out and say so (every realm, while the identity service is down). Such a run counts as a pass nowhere: it records a failure, but no success. After a `caddy-revert`, identity deploys may meanwhile go ahead on the check of the earlier digest alone. Run the probe once the restore has finished.

---

## When the identity service is down

Gated routes answer `503` (they fail closed), ungated routes keep working, and OIDC logins in apps fail with the app's own error.

You do not have to look: from 0.14.1 root's five-minute check sends an alert when the service or a realm has stopped serving sign-ins for two checks in a row, once a day while it lasts, and a notice when it works again. It names the realm's sign-in host and projects and gives the fix the `identity` row of `health` shows. See "Sign-in alert" in OPERATIONS.md.

---

## Limits and what identity does not do

- 64 realms per box, 32 clients per realm, 256 gated routes per realm, 64 roles per realm, 16 brand images per realm.
- **Snapshots hold realms up to 4 GiB.** A realm's sign-in history is kept for good (about 20 million sign-ins fill 4 GiB), and `boxmunge health` warns before a realm gets there. Past it, back up the whole `/opt/boxmunge/identity/` directory with the service stopped.
- **Sign-in is limited per address and per network** (an IPv4 /24 or an IPv6 /48 gets four times what one address does). A visitor over the limit sees a page that says how long to wait: reload the sign-in page after that, or, coming back from sign-in to a gated route, open the app's address again. When the service is busy, its page reloads by itself. Behind a CDN, set `cdn` in `boxmunge.yml` (see OPERATIONS.md, "Hosts behind a CDN"); without it all visitors share the limits of the CDN's addresses. People behind one shared address, such as an office, share its limits too: a gated page with up to 90 files loads in one go, but while a realm is slow to answer, some files of a second page can answer 503, and those visitors can see the busy page on the box's other gated sites as well.
- **An invitation link can be opened without using it up.** Enrolment starts only when the person presses the button that creates the passkey; some browsers need a second press.
- **Admin pages share a small part of the service's memory** (512 KiB of answers per realm at a time, 1.5 MiB for all realms). When several load at once, one can answer `503`: reload it a moment later. Sign-in is not affected.
- **Not included:** passwords, email, public sign-up, federation with outside sign-in providers, per-app user lists, identity headers passed to apps, and moving a project between realms.
- **Separate trust domains.** The application identity service never authenticates operators, plugins, the dashboard or status screens. The dashboard gate (`config/ui.json`) is unchanged by identity.
- **Passkeys are bound to the auth host.** The passkey's relying party is the exact `auth_host`, so it works on that host and only there. Pick the hostname you want to keep.
- The identity service holds the personal data of your users (display names and passkey records). Listing users is a terminal-only, deploy-shell operation, and the list is never returned over MCP.
- TRUST_MODEL.md covers how the identity service is isolated from apps and from the operator side.
