# niobiumm contract v2

Status: Contract 2.12. Additive schema changes and store schema 4 (see "Changes in 2.3" and "Changes in 2.4"). Every file in this directory is frozen: `contract/FROZEN.sha256` holds each file's SHA-256, and a test fails on any difference. Any change is a new contract version.

Contract 2.1: an additive erratum to contract 2 (see "Changes in 2.1"). It changes no schema; the image label and `health.contract` stay `2`.

Contract 2.2: a rename plus the resource budget, with no semantic change (see "Changes in 2.2"). The image label and `health.contract` stay `2`.

Contract 2.3: a clarification of the cookie-strip vector 9 and the text rule, and changes to what revocation, rotation and enrolment leave behind, a journal quota and a journal free-space floor, restore refinements, and a per-client count for `/revoke` (see "Changes in 2.3"). Schema and store changes: additive schema changes (the health warning codes, the `journal_quota_mib` limit key and the `journal.export` result members); store schema 4, migrated forward automatically when `admin` starts, with an older binary refusing the newer store as `store_too_new` without changing it; the journal and witness formats are unchanged. The image label and `health.contract` stay `2`.

Contract 2.4: restore refinements; gate cookies hidden by quoting, enrolment cancel and replacement, `max_age` at completion, and client-authentication counters (see "Changes in 2.4"). Schema changes are additive: `export.snapshot` gains `taken_seq`, `realm.tombstone` gains `instance_journal_head`, and `restore.finalise` gains the optional argument `expected_instance_head`. The store, journal and witness formats are unchanged. The image label and `health.contract` stay `2`.

Contract 2.5: the store check behind `starting` and the realm warning `store_unsettled` (see "Changes in 2.5"). Additive; the image label and `health.contract` stay `2`.

Contract 2.6: `admin`'s placeholder beside each store, no start-up fold of a `-wal`, bounds on store checks, counted refresh-family revocation lines, refresh-token generations, journal flush pacing while held and a per-flush budget, restore and role-lifecycle refinements, `front`'s per-address, per-`/48` and per-realm request and answer shares, and the realm state `start_up_failed` (see "Changes in 2.6"). Schema changes are additive: the op `realm.retry_start_up`, the realm state `start_up_failed`, the realm warnings `realm_start_up_failed` and `store_unreadable`, and the error code `snapshot_changed`. The store schema and the journal and witness formats are unchanged (some `admin` lines gain `details` members). The image label and `health.contract` stay `2`.

Contract 2.7: `admin`'s run directory on the host's tmpfs, start-up notes that can't be written, stops that cut start-up work short, store checks across a checkpoint cut short and on filesystems that compress, finalise and tombstone on a realm set aside, refresh-token retry window and family recency, and `front`'s full rate counts and admin answer total (see "Changes in 2.7"). Schema changes are additive: the error code `store_settling`, and `health` also allows the instance warning `realm_start_up_failed`, which carries a `realm_id`. The store schema, the journal and witness formats and the `starting` and `set-aside` formats are unchanged. The image label and `health.contract` stay `2`.

Contract 2.8: `export.snapshot` copies in bounded steps within 100 seconds, without the realm's lock and at most two at a time, answers the new code `export_too_slow` when the disk is too slow (warned of as `store_export_slow`), refuses a store past 4 GiB with the new permanent code `store_too_large` and is warned of from 3 GiB (`store_near_export_limit`); store checks read `meta` from page 2; ops and the export flush keep clear of the journal space reserve; unsynced creation and tombstone lines are settled by the next start; start-up ends are counted per realm in a new run-directory file `ends`, and ends outside any realm's step set nothing aside; a run directory `admin` refuses is warned of (`admin_run_dir_refused`); `restore.finalise` has no deadline, is resumed only by its next call and stops for a stop; reports read the stores for at most 6 seconds together; `front` shares a realm's store queue between sources, makes room for a request's rate keys before counting, holds one admin page per realm at a time and shows a page load that finds no place a page that reloads itself; enrolment ceremonies start on a press, refresh families and gate cookies are judged more strictly (see "Changes in 2.8"). Additive; the image label and `health.contract` stay `2`.

Contract 2.9: `front`'s rate counts charge dropped keys to the shared count of the network that added them and never drop a signed-in member's key; a realm's store queue keeps places for newcomers, waits briefly for a place before answering busy and gives an authenticated app client its own place; the enrolment page starts its ceremony only from its create button or a submit of its form, and a signed-out browser's sign-in page carries an enrolment's transaction only for a ceremony this browser started; a resumed `restore.finalise` asks again to accept staged changes not yet journaled, and one interrupted before its keys are replaced is ended over the store it replaced; start-up cuts a final partial line off `instance.jsonl` (see "Changes in 2.9"). Additive; the image label and `health.contract` stay `2`.

Contract 2.10: `admin`'s permanent `-wal` and `-shm` beside each store, which `front` waits for, a `-wal` held to 64 MiB and never removed, `admin`'s fold of each flushed realm when it stops (exiting within 26 s of the signal), and a side file owned by another user reported as `store_unsettled` / `store_unreadable` naming the `chown` (see "Changes in 2.10"). No schema changes; the image label and `health.contract` stay `2`.

Contract 2.11: `front`'s share for the gate check, discovery and JWKS waits for its share rather than its realm's store (12 at once per address, 116 waiting), with an IPv6 `/48` holding 12 at once and 88 waiting (see "Changes in 2.11"). No schema changes; the image label and `health.contract` stay `2`.

Contract 2.12: `front` refuses the sign-ins, sessions and token grants that an open member or client removal is ending, and every sign-in of a realm whose intent record it can't read; health names the open op and reports a record it can't read (`intent_unreadable`), also during start-up; start-up recovery looks for records by name when the witness directory can't be listed; `realm.tombstone` stops `front` serving the realm before its commit point; and the journal-space rules for key changes and removals (see "Changes in 2.12"). Additive: one new realm warning code; the image label and `health.contract` stay `2`.

## Changes from contract 1

This directory is a complete copy of contract 1 with these changes applied. Everything not listed here is unchanged.

- §2.1: the `niobiumm.contract` image label is `2`.
- §1: the `nbmen_` prefix (app enrolment token).
- §4.1: the `/enrol` endpoint.
- §4.2: `nbm_enrolment_endpoint` in the discovery document.
- §4.3: the `enrolment` authorization parameter and the enrolment page.
- §4.4: the optional `enrolment` member of a code-grant response; the gate client can't authenticate at `/enrol` either.
- §4.10 (new): `POST /r/<realm>/enrol`.
- §6.5: `clients[].enrolment`, `spec.limits`, and their diff and journaling rules; the `clients_updated` example gains `enrolment`; the only `warnings` code is now described as "in contract 2".
- §6.16: the `health` example shows `"contract": 2` and `"store_schema": 2`; the realm state `store_not_migrated` and the warning code `migration_failed`.
- §9.1, §9.4: the realm state `store_not_migrated` (a failed start-up migration; the witness is untouched and admin retries at every start); `realm_not_ready` covers it.
- §6.12: `pending_invites` lists admin invites only.
- §6.19: audit actor kind `client`.
- §9.4: a realm using `enrolment` or `limits` can't be read by a contract-1 image.
- §9.5 (new): journal lines, with `schemas/journal.realm_line.json`, `schemas/journal.instance_line.json` and `schemas/journal.defs.json`, and the chain rules a schema can't express.
- §10: the admin socket `v` stays `1`; `health.contract` is `2`.
- Schemas: `realm.apply.args.json`, `realm.apply.result.json`, `health.result.json`, `common.json` (`$defs/limits`, the realm state `store_not_migrated`) and `index.json` change; `journal.defs.json`, `journal.realm_line.json` and `journal.instance_line.json` are new; every `$id` base is `https://niobiumm.example/contract/v2/`.

## Changes in 2.1

Contract 2.1 amends this document in place. It is additive: no schema changes, the `niobiumm.contract` image label and `health.contract` stay `2`, and nothing is removed except the two superseded lines named below (§4.3 and §5.1 row 5). A control plane that pinned contract 2 sees no change in any admin-socket shape.

- §4.3: `/authorize` accepts the gate client with a `redirect_uri` that is one of its own callbacks (§5.2) and refuses it with any other, so the gate's sign-in redirect can use it. §5.2 states the rule. Supersedes the line "If `client_id` is unknown (or names the gate client)…".
- §5.1: a check of an existing, valid gate session never depends on the signer's health. Only the sign-in redirect (row 6 on navigation) and the callback (§5.3) consult it, and they answer `503` with a page saying sign-in is briefly unavailable. Row 5 no longer lists "signer down". Supersedes the old row 5.
- §5.1: row 6 also clears the gate cookie when the cookie was well formed but names no live gate session.
- §5.3: a transaction that is valid but whose `state` is missing or wrong is refused with the transaction cookie kept, because nothing was spent; every other `400` failure clears it, and the `503` answers keep it.
- §5.4: the sign-out text is made exact: what `GET` shows without a live gate session, and what `POST` does with a stale one.
- §7.1: the vectors are also published as `vectors/cookie-strip.json`.

## Changes in 2.2

Contract 2.2 is two things and nothing else: a rename, and the resource budget. It makes no semantic change. Every shape, value, length, permission, limit and behaviour is as in 2.1, and the `niobiumm.contract` image label and `health.contract` stay `2`.

- The rename: the project is now niobiumm, and every name derived from the old project name uses `niobiumm` (long form) or `nbm` (short form). That covers the image label prefix `niobiumm.` and the entrypoint `/niobiumm` (§2.1); the mount and socket directories `/var/lib/niobiumm/…`, `/run/niobiumm/…` and `/etc/niobiumm/` (§2.3; file and socket names are unchanged); the token prefixes `nbmcs_`, `nbmrt_`, `nbmac_`, `nbmiv_` and `nbmen_` (§1), which keep their length; the cookie prefix `__Host-nbm-` (§7); the discovery member `nbm_enrolment_endpoint` (§4.2); and the schema `$id` base `https://niobiumm.example/contract/v2/`. A schema's `$id` is the only change to any file in `schemas/`. A control plane renames and changes nothing else.
- §2.5 (new): the per-role resource budget (fixed thread counts, minimum and recommended `pids_limit`, recommended `mem_limit`), published as `resource-budget.json`, with its schema `resource-budget.schema.json` beside it (outside `schemas/`).

## Changes in 2.3

Contract 2.3 adds to 2.2 and removes no field or shape. It carries additive schema changes (the health warning codes, the `journal_quota_mib` limit key and the `journal.export` result members); store schema 4, migrated forward automatically when `admin` starts, with an older binary refusing the newer store as `store_too_new` without changing it; the journal and witness formats are unchanged. The `niobiumm.contract` image label and `health.contract` stay `2`.

- §7.1 vector 9 has one outcome. A stripper tokenises the `Cookie` header exactly as `front` does: it splits on every `;` whatever quoting surrounds it, trims, takes the name as the text before the first `=`, and removes every pair whose name is a gate cookie name. `a="x;__Host-bm-gate=y"` therefore reaches the app as `a="x`. Before 2.3 the row also allowed passing that line through unchanged, which would let a gate cookie hidden inside a quoted value reach the app. `front` for its part reads no gate cookie from a request whose `Cookie` headers, read as one line joined with `; `, hold a double-quoted region spanning a `;`; other cookies are read whatever quoting another pair holds.
- The text rule (§6.5) applies to: the realm's `display_name`; a member's display name at invite or enrolment sign-up; passkey names; `name_hint` on `invite.create`, on the admin page's invite form and on `/enrol`; and the brand's `logo.alt` and text slots (§6.21). It also refuses bidirectional marks, embeddings, overrides and isolates (U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to U+2069), U+200B, U+2060 to U+2064, U+FEFF, U+2028, U+2029 and U+FFF9 to U+FFFB, in addition to control characters. Zero-width joiners and non-joiners are still allowed, but the text must contain at least one visible character: one that is not whitespace, not a Unicode Default_Ignorable_Code_Point, and not U+2800, U+3164, U+115F, U+1160 or U+FFA0.
- §6.5: an auth host never carries gate routes. `realm.apply` refuses with `conflict` a gate route whose host is this realm's `auth_host` or any other realm's `auth_host` (`field` `/clients/<i>/gate_routes/<j>/host`), and an `auth_host` that already has gate routes in another realm (`field` `/auth_host`). The `error_description` names the host and, where there is one, the other realm. This is in addition to the existing one-realm-per-gate-host refusal, which keeps its code and `field`.
- §4.3: an enrolment token is accepted by one `/authorize` request. That request detaches the token from the enrolment, and the sign-up continues through that browser's authorization transaction until it finishes or the transaction expires; its pages can be reloaded. The same token presented again is refused like a used link. To send the user back after **Cancel** or an expired transaction, the app creates a new enrolment. A link pre-fetcher that opens the URL uses up the token, so an app should send the user through a page of its own that starts `/authorize` on a click. Supersedes "`/authorize` does not consume the enrolment, so reloading the page doesn't burn it" and the last sentence of the **Cancel** option.
- §4.10: one client holds at most its share of `live_enrolments_per_realm`: the cap divided evenly between the clients that have `enrolment`, rounded up. Over its share, `/enrol` answers `429` with `Retry-After` and `temporarily_unavailable`, as for the realm cap.
- §6.5: an apply that leaves an existing client with no `redirect_uris` (gate-only) removes its secret and revokes its refresh families, journaled as a detection-only `client.secret_rotated` entry and one `family.revoked` entry per family. A client with no `redirect_uris` never authenticates at `/token`, `/revoke` or `/enrol`. An apply that removes a client, or removes a client's `enrolment`, voids that client's outstanding enrolments; giving it `enrolment` again revives none of them.
- §6.10: `revoke_previous: true` also voids every outstanding enrolment the client created.
- §6.15: `retire_previous_now: true` also retires any key still `retiring` from an earlier rotation, and deletes its private key, so only the two new keys remain in JWKS.
- §2.3, §6.5, §6.16: a realm journal has a quota, the new `spec.limits` key `journal_quota_mib` (MiB; default 1,024, range 64-65,536). Raising it is how the owner resumes grants for a realm whose journal has reached it; the marker follows the new quota as soon as the apply commits. `witness/<realm_id>.journal-full` exists while the journal is over it, and the realm warnings `journal_near_quota` and `journal_over_quota` report it. While it is over, `front` refuses changes that grant access; it never refuses one that removes access, and no admin-socket op is refused for it.
- §6.20, §9.3 check 3: `restore.finalise` refuses with `conflict` a snapshot whose attested head is after `replay_until_seq` (field `/args/replay_until_seq`), and a snapshot whose attested head is after the cut of an earlier `journal.rejected` but before that entry (field `/args/realm`). Such a snapshot already holds what was written after the cut. Restore an older snapshot, or one taken after that finalise.
- §6.20, §9.3 check 3: changes staged in the replaced store that may not have reached the journal are a gap. Without `accept_journal_gap`, finalise refuses with `conflict` at `/args/accept_journal_gap`; with it, the result says `journal: "gap"` and the journal is not re-anchored.
- §9.2 and §6.18: before stopping the containers, the control plane calls `journal.export` (which flushes) and checks that `health.realms[].journal_pending` is 0 for the realm, so nothing staged is left behind with the replaced store. The restore steps start with that call and check, and say when to go on only with the owner's consent. The `journal.export` result gains `flush` and `flush_message` on each realm entry and a `not_copied` list.
- §6.17, §9.2: `export.snapshot` writes its copy in WAL mode, as one file with nothing beside it. A snapshot taken by an earlier version (rollback-journal mode) shows as `awaiting_finalise` once put back, and `restore.finalise` puts it in WAL mode automatically before its checks. A store not in WAL mode in a realm that is not awaiting finalise is refused.
- §9.3 step 4: an interrupted operation other than a finalise, a tombstone or a realm creation, left open on a realm awaiting finalise, no longer blocks `restore.finalise`. Finalise appends the operation's recorded journal lines when they still chain onto the journal, so step 7 replays them, and keeps its record beside the intent as `<realm_id>.intent.superseded-<UTC stamp>`.
- §9.3 steps 7 and 11: with `replay_until_seq`, finalise always appends `journal.rejected`, with an empty `rejected` list when nothing was rejected, and splits a long list over several `journal.rejected` entries with the same `after_seq`. A replay already reads every `journal.rejected`, so readers see no difference.
- §9.2 step 3 also removes a `<realm_id>.sqlite-journal`. A store is always in WAL mode, so `admin` and `front` refuse to open a store with a rollback journal beside it (the realm is not ready) rather than play the journal back.
- §2.3, §6.16: the journal and witness filesystems have a free-space floor (1 GiB). `witness/journal-space-low` exists while either has less free space than that, or while `admin` cannot measure it, and the instance warning `journal_space_low` reports it. While it exists, `front` refuses changes that grant access in every realm, as for a realm over its journal quota. Once free space is under 4 GiB, `admin` keeps a 64 MiB reserve file, `journal/space-reserve`, which it deletes when free space falls under 64 MiB so that changes that remove access still fit, and writes again once free space is back above the floor. The control plane never touches either file.
- §6.16: new instance warning `signer_audit_counts_only`: the signer audit holds 7 days of records and counts signatures per realm, key and kind instead of recording each one. Signing continues. §4.7: revoking an access token that is no longer live answers `200` and writes nothing. While the realm's journal is held (free space low, over quota, or a full outbox), revoking a live access token revokes its whole refresh family instead, which RFC 7009 allows. `front` also drops a request body that, after a 2-second grace, arrives slower than 1 KiB/s on average.
- §4.7: `/revoke` requests count towards the client's `/token` request volume (one count of 300 a minute for both routes). Over it, `/revoke` answers `429` with `Retry-After`, as `/token` does.
- §6.1: `restore.finalise` may take up to 30 seconds, as `export.snapshot` may, and the client timeout for it is 45 seconds. `restore.finalise` holds the instance configuration lock for its whole run, so `realm.apply`, `realm.tombstone`, realm creation and the finalise of other realms queue behind it; reads and other realms' member ops do not.

## Changes in 2.4

Contract 2.4 adds to 2.3 and removes no field or shape. Its schema changes are additive; the store, journal and witness formats are unchanged. The `niobiumm.contract` image label and `health.contract` stay `2`.

- §6.5: a shortened session lifetime (`spec.session`) applies to sessions that already exist. In the apply's commit, each open session's idle expiry moves in to its last use plus `idle_seconds`, and its absolute expiry to its creation plus `absolute_seconds`. A longer lifetime never extends an existing session.
- §6.5: a role that an apply creates starts with no assignments, even when a role of the same name was purged earlier.
- §6.11: redeeming an invite grants only the roles it names that are active at redemption and that existed when the invite was made.
- §4.10 and every `front` change that grants access: the change is decided under one configuration revision. When the realm's configuration changed while the request was in flight, the change is judged again under the new revision, and refused (`503`, retry) only when what it depends on changed (for `/enrol`, the client or a role it names) or the configuration file does not yet hold that revision.
- §6.12: `member.list` answers for at most 10,000 members and pending invites together, and only while its answer fits in one 524,288-byte line (§6.1); past either limit it refuses with `cap_exceeded`, with no `field`. With long display names or many roles per member, the line limit is reached well below 10,000.
- §9.4: a realm whose journal is `journal_too_new` is served as maintenance by `front`, as `awaiting_finalise` is; with the instance journal too new, every realm is.
- §6.9: a tombstoned realm stops being served before its keys are dropped. When the signer step fails, the error says the realm is no longer served, and `admin` repeats the clean-up on its next tick as well as at start-up.
- §9.1: a store's `journal_head` must be the witness head, `seq` and `hash` both. It is ahead of the witness head only while a journal commit is open (`witness/<realm_id>.intent` exists and records that head as one of its lines). Any other head, ahead of the witness or at its `seq` with another hash, puts the realm in `awaiting_finalise`, as a head behind the witness always has; `front` and `admin` both check this. Supersedes "`front` could move it forward, which detects nothing": `front` moving its own store's head now takes only its own realm offline, whichever way it moves it. Start-up recovery likewise refuses a store whose head is neither the witness head nor the interrupted operation's last line.
- §6.17: the result gains `taken_seq`, the `seq` of the copy's `snapshot.taken` entry, present whenever the copy attests a journal head. A copy of a realm in `awaiting_finalise` attests nothing and has no `taken_seq`; it is made only for a store that was put back (its `data_generation` differs from the witness's, or there is no witness). A realm that reads as `awaiting_finalise` while its store still carries the witness's generation (for example a journal head the witness never recorded, or a store that couldn't be read) is refused with `realm_not_ready`, and nothing is copied or journaled. Admin logs one line for each copy that attests nothing.
- §6.20, §9.3 check 3: a snapshot is placed in the journal by its `snapshot.taken` entry, not by the head it attests. `restore.finalise` refuses with `conflict` at `/args/replay_until_seq` a snapshot whose `taken_seq` is after `replay_until_seq`, and at `/args/realm` one whose `taken_seq` is after the cut of an earlier `journal.rejected` but before that entry. To cut at a snapshot, use a `replay_until_seq` at or after its `taken_seq`. Supersedes the 2.3 bullet that compared the attested head.
- §6.20, §9.3 check 3: `accept_journal_gap` never waives a cut. A store whose place in the journal can't be verified (a raw copy, a copy that attests nothing, a snapshot whose `snapshot.taken` or attested head is not in the journal) is refused with `conflict` at `/args/replay_until_seq` when a cut is asked for, with or without `accept_journal_gap`; restore an attested `export.snapshot` whose `taken_seq` is at or before the cut. Such a store is also refused at `/args/realm` when the journal holds a `journal.rejected` from an earlier finalise, unless its `data_generation` is the one the witness recorded at the latest seal (a copy made after every earlier finalise). `journal.rejected` is only written for a cut the replay applied.
- §6.20, §9.3 check 3: a realm journal with entries but no witness head is a gap when the realm's generation witness or configuration file is still on the box. The `message` says the witness head is missing; with `accept_journal_gap` the result says `journal: "gap"` and the journal is re-anchored. A rebuilt box, with an empty witness directory and no configuration file, is unchanged.
- §6.9, §6.18, §6.20, §9.2: `realm.tombstone`'s result gains `instance_journal_head` `{seq, hash}`, the tombstone's own instance-journal entry. The control plane keeps the newest instance head it has seen off-box (the instance entry of each `journal.export`, and the `instance_journal_head` of each later `realm.tombstone`) and passes it to `restore.finalise` as the new optional `expected_instance_head`. When given, `instance.jsonl` must hold exactly that entry, otherwise finalise is refused with `conflict` at `/args/expected_instance_head`. On a rebuilt box the control plane puts back only an `instance.jsonl` copy that holds that entry, unless the owner explicitly accepted that newer entries are missing; it then puts back the newest copy it has and omits `expected_instance_head`. `restore.finalise` refuses any snapshot of a tombstoned realm when the instance journal holds the tombstone, which this check makes sure of. The argument is checked first and is not one a resumed finalise must repeat.
- §9.2 step 3: a `<realm_id>.sqlite-wal` holding frames beside a store whose main file doesn't carry the witness generation is never opened in place. At start-up `admin` reads the store and that `-wal` from a private copy: when they hold the generation and journal head the witness recorded (a `-wal` an earlier release left after a finalise and an unclean stop), the copy is folded and renamed over the store and the realm is ready with nothing lost. The fold runs only while no other process has the store open, and no process can open it until the fold is done; a store `front` already has open is not folded. Otherwise the `-wal` doesn't belong to the store and is left untouched: the realm stays `awaiting_finalise`, `front` doesn't serve it, and `restore.finalise` refuses with `conflict` at `/args/realm`, naming the file. `admin` now moves every `-wal` frame into the main file when finalise seals, before the witness records the new generation.
- §6.20: the `field` of each `restore.finalise` refusal about its arguments is stable: `/args/accept_journal_gap` (a gap, or changes that may not have reached the journal), `/args/expected_journal_head` (the journal doesn't hold that entry; `/args/expected_journal_head/hash` for a malformed hash), `/args/expected_instance_head` (the instance journal doesn't hold that entry; `/args/expected_instance_head/hash` for a malformed hash) and `/args/replay_until_seq` (a cut that can't be applied to this store, or a `replay_until_seq` of 0). A control plane may key its prompts on them.
- §6.20: `users_joined_after_snapshot` and `passkeys_added_after_snapshot` are counted inside the store, so a long journal costs admin no memory for them.
- §5.1, §5.3, §7.1: `front` reads no gate cookie from a request in which a parser honouring double quotes (a quote opening anywhere or only at the start of a value, with or without backslash escapes) would still be inside a quoted value where a gate cookie's pair begins. The check, the callback and gate sign-out answer such a request with a `400` page (`data-page="gate-cookie-unreadable"`) asking the member to clear the site's cookies; nothing is started or written. Quoting that opens only after every gate pair no longer hides a gate cookie. A stripper's duty under vector 9 is unchanged.
- §7.1: a proxy should forward to `front` only the `Cookie` pairs whose names start with `__Host-nbm-` or `__Host-bm-gate`, split on every `;` as in vector 9; `front` then sees no app quoting and its own check does not trigger. Such a proxy must still remove every gate cookie pair from the request it sends to the app, as vector 9 requires: filtering what `front` receives does not replace that.
- §4.3: the enrolment page's Cancel is a `POST` from the page, checked against `Origin` and the page's transaction; a cross-site request cannot cancel a sign-up. An `/authorize` without `enrolment`, in a browser whose pending transaction carries a live enrolment, sends the browser (`303`) back to the enrolment page, where the sign-up can be finished or cancelled, instead of replacing it. An `/authorize` answered with an error leaves the enrolment token usable.
- §4.3: a session authenticated in a later second than the pending transaction began satisfies it, `max_age` included, however long the browser takes to continue; `max_age=0` is judged as `prompt=login`.
- §4.4, §4.7, §4.10: the client-authentication failure counters, per client and per address, never refuse a request whose secret verifies, and the per-client request volume counts only such requests.
- §3.3, §7: `front` refuses a request head (request line and every header, the proxy's own included) over 32 KiB with `431` and logs `head_too_large`. A browser sends every cookie it holds for a host, including cookies another host under the same parent domain set with a `Domain` attribute, so such cookies can push its requests to the auth host and to gated hosts over that size. The control plane should forward to `front`, on `/r/*`, `/__boxmunge/gate/*` and the `forward_auth` subrequest, only the `Cookie` pairs whose names start with `__Host-nbm-` or `__Host-bm-gate`; every cookie `front` reads has one of those prefixes, and a `__Host-` cookie can only be set by its own host. An auth host on a registrable domain of its own, shared with no member app, avoids the case too.
- §3.3: `front` keeps each client address (the `X-Forwarded-For` address; for IPv6 its `/56` prefix) to a share of its capacity: at most 16 requests at once and 16 more waiting up to 2 seconds. The gate check, discovery and JWKS (`GET`s with small answers) have a separate share per address of 32 at once and 96 waiting, so a page that loads many gated assets at once is served. A token, revocation, enrolment or userinfo request whose client secret or access token verifies counts against its app client's share (32 at once, 32 waiting) instead of its address's, so apps that reach `front` from one address are not limited together. A share whose answers waiting to be written reach 512 KiB, or all answers together reaching 2 MiB, takes no new request until they are written; an answer already being prepared is always sent. Over its share a request gets `503` with `Retry-After: 1`, `temporarily_unavailable` on the token, revocation, enrolment and userinfo endpoints. An answer the peer stops reading closes its connection after at most 30 seconds. When `front` has no connection place left, its 4 oldest connections are closed once idle. A proxy that reuses its upstream connections needs no change.
- §3.3: every request has 8 seconds from when `front` takes it to reach the point where it commits a change. Each wait before that point (its share, a body or request place, the realm's store and its write lock, a running admin operation, the signer) ends by then, and a request that runs out is refused with `503` and `Retry-After: 1` before it changes anything. A request is served within 9 seconds in all, so a proxy that waits 10 seconds for `front` to start answering never times out a change `front` made.
- §2.3, §9.2: `admin` gives `data/` and `data/realms/` the sticky bit at start-up (mode 3770), and adds it to an existing directory of its own that lacks it. A store in `data/realms/` must be a regular file owned by `admin`'s user, which §9.2 step 3's "with the data directory's ownership" already gives a put-back snapshot; a store owned by anyone else is not opened, and the realm is not ready until its ownership is corrected. `admin` builds a new store, and converts a put-back store to WAL mode, in a directory named `.admin-work.<16 hex>` that it makes inside `data/realms/` and removes when done; start-up removes any it left.
- §2.3: `/run/niobiumm/admin` may also hold `starting`, an empty file `admin` keeps while its start-up work on the stores runs. If it is still there at the next start, `admin` binds its socket first and finishes that work afterwards.
- §6.3, §6.6, §6.16, §9.1: while `admin` finishes its start-up work after binding its socket, every realm reports the new state `starting`, `health` carries the new instance warning `admin_starting`, and every op other than `ping`, `health`, `realm.status` and `realm.list` is refused with the new error code `admin_starting`, which is retryable. A control plane waits while a realm is `starting` (it is not a failure, and not `store_not_migrated`) and retries a refused op once it has passed. A stop (`SIGTERM`) during the start-up work ends it and removes `starting`, so only a start-up that ended without a stop (the process killed, or the host losing power) leaves the file behind.
- §9.1: a put-back store not in WAL mode with a `-wal` or `-shm` beside it is not opened, and `restore.finalise` refuses it with `conflict` naming the file, as for a `-journal`.
- §6.13, §6.14, §9.5: `member.disable` and `member.reinvite` journal one `user.disabled` or `user.reinvited` line that stands for every session, family and invite they end, with the counts in its `details` (`sessions_ended`, `families_revoked`, `invites_voided`, and `passkeys_removed` for a reinvite). They no longer write a `session.ended`, `family.revoked` or `invite.voided` line per holding. Results are unchanged. Event kinds and line shapes are unchanged.
- §9.5: while a realm's journal is over its quota, or the journal filesystem is under its free-space floor, the detection-only events `front` stages (`session.ended`, `signout.everywhere`, `family.revoked`, `jti.denied`, `invite.voided`) are counted in one `journal.refused` line per commit, with reasons `held_<event>`, instead of journaled one by one. The store changes they record still happen. Events with a replay effect are journaled as before. The health warning `journal_refused` is not raised for these counts.
- §6.16: the journal space reserve is released only for an admin op's journal commit, never for a plain flush of staged rows.
- §6.16 (`intent_open`): while a realm has an unfinished admin operation (health `intent_open`) other than a plain flush, `front` refuses changes that grant access in that realm with `realm_not_ready`; changes that remove access still go through, without waiting. A change that may grant access (a passkey finish, an enrolment claim) first waits up to 5 seconds while the operation's intent record is under 30 seconds old (an operation that may still be running). The realm admin page refuses its own writes, removals included, with `admin_busy` while such an operation is open, and its script retries them; it never waits. A rolled-forward `member.disable` or `member.reinvite` ends what the member gained during the interruption without further journal lines (audit `user.holdings_ended`). A rolled-forward `client.rotate` with `revoke_previous`, or a configuration write that leaves a client without `enrolment`, voids that client's outstanding enrolments, as the uninterrupted op does.
- §2.3: `data/` is owner 64103 (`admin`), group 64100, mode 3770, created by the control plane. `data/realms/` is created by `admin` with the same owner, group and mode. `admin` adds a missing sticky bit to either itself, and exits at start-up when either is owned by another user, naming the path, the owner it found and the owner expected: the owner of a directory can remove any file in it whatever its sticky bit, so only `admin` may own them. A control plane must not create `data/realms/` with any other owner. A store owned by another user is refused with a message naming the `chown` that fixes it.
- §4.5, §6.12: the text rule (§6.5) applies when a display name is written. A member's display name stored before the current rule (by an earlier release, or in a restored snapshot) is never refused when read: `member.list`, the pages and the `name` claim show it without its control and layout characters, cut to 64 characters, or as `(name not shown)` when nothing visible is left. It never stops sign-in, refresh or `member.list`.
- §6.16 (`admin_starting`): when start-up work that runs after the socket is bound fails, `admin` keeps every realm `starting` and runs the work again every 60 seconds until it succeeds; the warning's `message` then says that it failed and why.
- A member holds at most 64 live realm sessions. A sign-in past that ends the member's oldest live sessions (reason `superseded`).

This document is the interface between niobiumm (the identity provider) and the control plane that runs it. Today that control plane is boxmunge. The JSON Schemas in `schemas/` are normative for the admin socket. Where this prose and a schema disagree, that is a bug: report it, and don't pick one.

Everything a control plane needs in order to run, provision, back up, restore and health-check the IdP is in this document. Nothing outside it may be relied on.

Examples use `example.com`, `auth.example.com`, `shop.example.com` and `forum.example.org`.

---

## 1. Conventions

- **Times.** In the admin socket protocol, times are RFC 3339 UTC strings with second precision and a `Z` suffix (`2026-12-19T10:00:00Z`). In tokens they are JWT NumericDate (integer seconds).
- **Durations** are integer seconds.
- **Identifiers.**
  - Every ULID in this contract is 26 characters of **lowercase** Crockford base32 (`^[0-7][0-9a-hjkmnp-tv-z]{25}$`).
  - `realm_id`: `rlm_` followed by a ULID.
  - `client_id`: `cl_` followed by a ULID.
  - `user_id`: a ULID with no prefix. It is the OIDC `sub` and is opaque.
  - `invite_id`: `inv_` followed by a ULID.
  - Hex values (`sha256`, `data_generation`, hashes) are lowercase.
  - `kid`: the RFC 7638 JWK thumbprint (SHA-256, base64url, no padding).

  None of these is ever derived from a name, an email address, a key or a session, and none is ever reused.
- **Names.**

  | Name | Pattern | Other rules |
  |---|---|---|
  | Realm slug (`realm`) | `^[a-z0-9][a-z0-9-]{0,62}$` | No `--`, no trailing `-`. Reserved, so refused: `platform`, `boxmunge`, `admin`, `system`. |
  | Client label | Same pattern | Same `--` and trailing-`-` rules as the slug. The reserved realm names don't apply. Unique and immutable within the realm. |
  | Role name | `^[a-z][a-z0-9_-]{0,31}$` | |
  | Route id | `^[a-z0-9][a-z0-9._-]{0,63}$` | |

- **Opaque secrets** start with a type prefix, so that leak scanners and the IdP's own log-scan test can recognise them. After the prefix comes 43 base64url characters (256 bits from the OS CSPRNG).

  | Prefix | Secret |
  |---|---|
  | `nbmcs_` | client secret |
  | `nbmrt_` | refresh token |
  | `nbmac_` | authorization code |
  | `nbmiv_` | invite token |
| `nbmen_` | app enrolment (§4.10) |

  Session and gate cookie values have no prefix: they never leave the cookie jar.
- **Hosts** are lowercase ASCII DNS names, IDNs in A-label form. Not an IP literal, not a wildcard, no port, no trailing dot.
- **Strictness.** On the **admin socket**, both sides refuse unknown fields in every request and every response. A contract change is a new contract version with a new vendored copy; there is no tolerant parsing in either direction. The **OIDC and gate HTTP endpoints** follow their RFCs instead: they ignore parameters they don't recognise (`login_hint`, `ui_locales`, `acr_values`, `display` and so on), except for the parameters §4.3 explicitly refuses.

## 2. Image and runtime

### 2.1 Image

- One OCI image, multi-arch (`linux/amd64`, `linux/arm64`). Distroless: no shell and no package manager. Statically linked.
- Signed and pinned by digest through the control plane's release chain.
- Labels:
  - `org.opencontainers.image.version`: the IdP's semantic version.
  - `niobiumm.contract`: `2`.
  - `org.opencontainers.image.licenses`: the licence.
- The entrypoint is `/niobiumm`, a single binary. Its first argument selects the role: `front`, `signer`, `admin` or `healthcheck <role>`. No other configuration exists: no environment variables and no config file. All paths below are fixed.

### 2.2 Containers

The image runs as **three containers**. All of them use the same image digest.

| | `front` | `signer` | `admin` |
|---|---|---|---|
| Command | `front` | `signer` | `admin` |
| User (uid:gid) | `64101:64100` | `64102:64102` | `64103:64100` |
| Network | `boxmunge-idp-ingress` only | `none` | `none` |
| Listens | TCP `0.0.0.0:7441` | `/run/niobiumm/signer/signer.sock` | `/run/niobiumm/admin/admin.sock` |
| Memory limit (suggested) | 96 MiB | 32 MiB | 64 MiB |
| PIDs limit | 64 | 16 | 32 |

- The memory and PIDs limits are the recommended values of §2.5, which also gives each role's minimum `pids_limit`.
- `front` and `admin` share group `64100` for the data directory. `admin` is the **only** writer of the config, journal, witness and export directories. `front` reads config and witness, and never mounts the journal. `signer` shares nothing with the others except the signer socket directory.
- Every container runs with:
  - `read_only: true`;
  - `cap_drop: [ALL]`, with no capabilities added;
  - `security_opt: [no-new-privileges:true]`;
  - no tmpfs, because nothing writes outside the mounts below.
- The runtime default seccomp profile is required. The image may later ship a tighter profile as an additive change.
- **Start order:** `signer`, then `admin`, then `front`. `front` and `admin` retry the signer socket for up to 30 seconds and then exit non-zero, naming the socket.

### 2.3 Mounts

Paths are inside the containers. The control plane chooses the host paths and sets their ownership to the mapped uids and gids.

| Path | front | signer | admin | Contents | Backed up? |
|---|---|---|---|---|---|
| `/var/lib/niobiumm/data` | rw | | rw | `realms/<realm_id>.sqlite` (with `-wal` and `-shm`), one file per realm: members, passkeys, role assignments, invites, sessions, tokens, audit. Also `outbox-pending/<realm_id>`, the empty marker files `front` touches to ask `admin` to flush the journal. The control plane creates `data/` itself with owner 64103, group 64100 and mode 3770. `admin` creates `data/realms/` with the same owner, group and mode; a control plane must not create `data/realms/` with any other owner. | **Only** through `export.snapshot`. A raw copy of a live file is not a backup. |
| `/var/lib/niobiumm/config` | ro | | rw | `registry.json` (the derived slug and gate-host index) and `<realm_id>.json`: the realm's configuration. It holds the realm settings (the brand included), roles, clients, secret hashes, redirect URIs, gate routes and public keys. Also `assets/<realm_id>/<sha256>`, the brand image files stored by `asset.put` (§6.22). Only `admin` writes any of it. | **Never.** The configuration is derived: `restore.finalise` rebuilds it from the journal's `realm.applied` entries (§9.3). Brand images are not in the journal; the control plane keeps their source files and puts them again after a rebuild (§6.22). |
| `/var/lib/niobiumm/journal` | | | rw | `instance.jsonl`, plus `<realm_id>.jsonl` per realm. `admin` is the only writer. Also `space-reserve`, a file of zeros that holds room for changes that remove access (§6.16); it is not part of the journal. | Its own off-box stream, through `journal.export`. Never restored together with realm data. |
| `/var/lib/niobiumm/witness` | ro | | rw | `<realm_id>.gen` (the data generation), `<realm_id>.head` (the journal's last `seq` and `hash` as `admin` last wrote them), and `<realm_id>.intent` (`admin`'s record of an operation in progress, present only during one), and `<realm_id>.journal-full` (empty, present while the realm journal is over its quota, §6.16). Also `journal-space-low` (empty, present while free space for the journal is under the floor, §6.16) | **Never.** |
| `/var/lib/niobiumm/keys` | | rw | | Private signing keys | **Never.** A restore always replaces keys (§9). |
| `/var/lib/niobiumm/export` | | | rw | Output of `export.snapshot`, `journal.export` and `audit.export` | The control plane collects files from here and deletes them. |
| `/run/niobiumm/signer` | ro | rw | ro | `signer.sock` (mode 0660, group 64100; signer is a member through supplementary group 64100). `front` and `admin` mount it read-only, so they can connect but can't replace the socket. `admin` also checks, with `SO_PEERCRED`, that the socket it connected to belongs to uid 64102. | n/a |
| `/run/niobiumm/admin` | | | rw | `admin.sock` (mode 0600, owner 64103), and `admin`'s start-up files `starting`, `set-aside` and `ends` (§6.23, "Changes in 2.8"). The control plane binds here a directory on the host's tmpfs (below the host's `/run`), owned by 64103, mode 0700: its contents survive the `admin` container being stopped, removed and recreated, and are gone after a host reboot or power cut. | n/a |
| `/etc/niobiumm/proxy-token` | ro (file) | | | 64 lowercase hex characters and a newline, mode 0440 | The control plane owns it. |

Note on the signer socket: `signer` runs with supplementary group `64100` only so that it can create the socket with group access. It mounts nothing else that belongs to that group.

**Trust rule.** `front` can write everything in the data directory, so `admin` treats the stores as **untrusted input**:
- it opens them with SQLite's defensive settings and verifies their schema;
- it never takes the set of realms, a journal position, a journal line's time or origin, or any configuration from a store.

Those come only from the admin-written config, journal and witness directories.

`front` refuses to start, and exits non-zero with a message naming the path, if any of these is wrong: the proxy-token file is missing or not 64 hex characters, a mount is missing, or a mount is not writable where this table says rw.

### 2.4 Health

- `GET /healthz` on `front:7441` returns `200` with body `ok` when `front` can reach the signer and open the data directory. Otherwise it returns `503` with a one-line reason. It is the only path that needs no proxy token, and it reveals nothing else.
- `/niobiumm healthcheck <role>` is the Docker `HEALTHCHECK` command for each container. It exits 0 when healthy.
  - For `front` it requests `/healthz`.
  - For `signer` it connects to the signer socket and sends the signer's internal `ping`.
  - For `admin` it sends a full envelope, `{"v":1,"id":"healthcheck","op":"ping","actor":"healthcheck","args":{}}`, and expects `{"pong":true}`.

### 2.5 Resource budget

Each role's thread counts are fixed in the binary. They never depend on the host's CPU count, so a role's process count is the same on a 2-CPU and a 64-CPU box. Every thread counts against the container's `pids_limit`, and so does a running `healthcheck` process (2 threads: its main thread and one blocking thread). The machine-readable copy is `resource-budget.json`, valid against `resource-budget.schema.json`; the two must agree.

| | `signer` | `admin` | `front` |
|---|---|---|---|
| Runtime | current-thread | current-thread | multi-thread |
| Worker threads | 0 | 0 | 2 |
| Blocking threads, at most | 2 | 8 | 16 |
| Other threads | main 1, health check 2 | main 1, health check 2 | main 1, health check 2 |
| Minimum `pids_limit` | 5 | 11 | 21 |
| Recommended `pids_limit` | 16 | 32 | 64 |
| Recommended `mem_limit` | 32 MiB | 64 MiB | 96 MiB |

- The minimum is main + workers + blocking + one health check. Below it a role can fail to start or to run a health check. The recommended values leave room for a `docker exec` and an overlapping health check, and are what §2.2 lists.
- The blocking threads run SQLite (at most 4 jobs at once per process; up to twice that many threads while jobs hand over) and, in `front`, brand image reads. Above the limit, jobs queue.
- No CPU limit is needed. A control plane may add one; it does not change the thread counts.

## 3. Network surface of `front`

### 3.1 Proxy token

Every request to `front` except `GET /healthz` must carry `X-Idp-Proxy: <the 64 hex chars>`. A missing or wrong token gets `403` with an empty body. The comparison is constant-time.

### 3.2 What the reverse proxy must route

`front` serves three kinds of path. The reverse proxy (Caddy) must route exactly these and nothing else:

| Site | Path | Proxied to `front` as |
|---|---|---|
| The realm's auth host (`auth_host`) | `/r/*` | Unchanged. `Host` is preserved. |
| A gate host: any host registered in a gate route, including `staging.` hosts registered as their own routes | `/__boxmunge/gate/*` | Unchanged. `Host` is preserved. |
| A protected host's gated routes | `forward_auth` subrequest | `GET /gate/check?route=<route_id>` |

- `/r/*` includes the brand image path, `/r/<realm>/brand/<sha256>` (§6.21).
- Everything else on an auth host is answered `404` by the proxy, not by `front`.
- `front` refuses with `404` any `/r/<realm>/*` request whose `Host` is not that realm's `auth_host`.
- `front` refuses with `404` any `/__boxmunge/gate/*` request whose `Host` is not a gate host.
- **A gate host belongs to exactly one realm.** `realm.apply` refuses a gate route whose host already has gate routes in another realm (§6.5).

### 3.3 Headers `front` reads from the proxy

| Header | Used for |
|---|---|
| `X-Forwarded-For` | Client IP. **The proxy must overwrite it with exactly one address**: the client address as the proxy determines it (for Caddy, `header_up X-Forwarded-For {client_ip}`, which also accounts for a configured trusted CDN). `front` uses that single address. A missing value, or a value with more than one entry, is a proxy misconfiguration: `front` refuses with `503` on the gate, `400` elsewhere, and logs it. It never guesses. |
| `X-Forwarded-Proto` | Must be `https`. Any other value is refused: `400` from `/r/*`, `503` from the gate. |
| `X-Forwarded-Host`, `X-Forwarded-Method`, `X-Forwarded-Uri` | Gate check only (§5). The proxy must strip any client-sent copies before `forward_auth` sets its own. |
| `Cookie`, `Accept`, `Sec-Fetch-Mode`, `Origin` | As described in §5 and §7. |

### 3.4 Headers `front` never sends to apps

`front` never emits `X-Boxmunge-*` headers. A `200` from the gate check carries no identity headers. The proxy should still strip client-sent `X-Boxmunge-*` on gated hosts (a control-plane rule, listed here for completeness).

## 4. OIDC provider

### 4.1 Issuer and endpoints

The issuer is `https://<auth_host>/r/<realm>`. It never changes for the life of the realm.

| Endpoint | Path under the issuer | Methods |
|---|---|---|
| Discovery | `/.well-known/openid-configuration` | GET |
| JWKS | `/jwks` | GET |
| Authorization | `/authorize` | GET |
| Token | `/token` | POST (`application/x-www-form-urlencoded`) |
| Userinfo | `/userinfo` | GET, POST (`Authorization: Bearer`) |
| Revocation (RFC 7009) | `/revoke` | POST |
| End session (RP-initiated logout 1.0) | `/end-session` | GET, POST |
| Enrolment (back channel) | `/enrol` | POST (`application/json`) |

The pages under the issuer (sign-in, invite, account, realm admin) are described in the spec. They are not contract, except that the invite link has the shape `<issuer>/invite#<nbmiv_ token>`.

### 4.2 Discovery document

The discovery document contains exactly these members, with exactly these values (URLs are built from the issuer). `nbm_enrolment_endpoint` is listed in every realm's document; a client still needs `enrolment` configured (§6.5) to use it:

```json
{
  "issuer": "https://auth.example.com/r/shop",
  "authorization_endpoint": "https://auth.example.com/r/shop/authorize",
  "token_endpoint": "https://auth.example.com/r/shop/token",
  "userinfo_endpoint": "https://auth.example.com/r/shop/userinfo",
  "jwks_uri": "https://auth.example.com/r/shop/jwks",
  "end_session_endpoint": "https://auth.example.com/r/shop/end-session",
  "revocation_endpoint": "https://auth.example.com/r/shop/revoke",
  "nbm_enrolment_endpoint": "https://auth.example.com/r/shop/enrol",
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["ES256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "code_challenge_methods_supported": ["S256"],
  "scopes_supported": ["openid", "profile", "offline_access"],
  "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "sid", "azp", "name", "roles"],
  "prompt_values_supported": ["none", "login"],
  "authorization_response_iss_parameter_supported": true,
  "request_parameter_supported": false,
  "request_uri_parameter_supported": false,
  "claims_parameter_supported": false
}
```

### 4.3 Authorization request

**Required:** `response_type=code`, `client_id`, `redirect_uri`, `scope` (which must contain `openid`), `code_challenge`, and `code_challenge_method=S256`.

**Optional:** `state` and `nonce` (each at most 512 bytes), `prompt` (`none` or `login`), `max_age`, and `enrolment`.

**Ignored:** any other parameter (§1).

**Refused:**
- `request`, `request_uri`, `claims`, `registration`, `response_mode` other than `query`, and `code_challenge_method=plain`;
- any repeated parameter;
- any parameter longer than 2,048 bytes.

**Errors before the client and redirect URI are validated.** If `client_id` is unknown, or names the gate client with a `redirect_uri` other than one of its own callbacks (§5.2), or `redirect_uri` doesn't match exactly, the IdP shows an error page and **never redirects**. A realm that isn't `ready` answers every `/r/<realm>/*` path with the `503` maintenance page instead (§9.1); it never redirects either.

**Errors after that.** Once the client and redirect URI are validated, errors redirect to `redirect_uri` with `error`, `error_description`, `state` and `iss`. Error codes:
- `invalid_request`
- `unsupported_response_type`
- `invalid_scope`
- `access_denied`: the user is disabled.
- `login_required`: `prompt=none` with no live realm session, or `max_age` exceeded under `prompt=none`.

**`enrolment=nbmen_…`** carries an enrolment the app created at `/enrol` (§4.10). Like every parameter it is at most 2,048 bytes and must not be repeated. A repeated or oversized `enrolment` is `invalid_request`, like any other parameter; the refusal below applies to a single `enrolment` within the limit.
- It is checked **after** the client and redirect URI are validated, so every error here redirects with `state` and `iss`.
- `prompt=none` together with `enrolment` → `invalid_request`.
- An enrolment that is unknown, expired, already consumed, voided, or created by a different client → `access_denied` with `error_description` "The sign-up link has expired or was already used." The answer is one and the same for all of these cases.
- `/authorize` accepts the enrolment token once and detaches it from the enrolment; the sign-up then continues through that browser's authorization transaction, whose pages can be reloaded. The token presented again is refused as above. The enrolment is consumed only when the enrolment (or the existing-member sign-in below) finishes.
- Instead of the sign-in page, the user sees the **enrolment page**, branded like every realm page. It offers three options:
  1. **Create a passkey.** The invite ceremony, with the display name pre-filled from the enrolment's `name_hint`.
  2. **Sign in with an existing passkey.** The normal sign-in ceremony. On success the enrolment is consumed and its roles are added to the existing member (never removed). The app receives that member's existing `sub`.
  3. **Cancel.** Redirects to `redirect_uri` with `error=access_denied`, `error_description` "The user cancelled the sign-up.", `state` and `iss`. To send the user back, the app creates a new enrolment.
- On success authorization continues exactly as after a sign-in, and the code is bound as above.
- With a live realm session in the browser, the page offers to continue as that member (option 2 without a ceremony, unless `max_age` or `prompt=login` requires one) or to create a new passkey instead (option 1, which ends that session).

**Matching.** `redirect_uri` is compared as an exact byte string with a registered URI. There is no normalisation.

**Success.** The browser is redirected to `redirect_uri?code=<nbmac_…>&state=<state>&iss=<issuer>`. The code is single-use, valid for 60 seconds, and bound to the client, the exact `redirect_uri`, the code challenge, the nonce, the realm session and the `auth_time`.

**Silent sign-on.** A live realm session satisfies `/authorize` with no ceremony, unless `prompt=login` is present or `max_age` has passed since `auth_time`. Silent sign-on is redirect-based only: every response carries `X-Frame-Options: DENY` and `frame-ancestors 'none'`.

### 4.4 Token endpoint

**Client authentication** is `client_secret_basic` or `client_secret_post`; exactly one must be present.
- An empty secret, a missing secret, or both methods at once → `invalid_client`. A `client_id` form parameter alongside Basic is accepted only when it equals the Basic user.
- The gate client can never authenticate at `/token`, `/revoke` or `/enrol`: it is `invalid_client`.
- An unknown client, a wrong secret or a client with no current secret → `invalid_client` (`401` with `WWW-Authenticate: Basic`).
- A client's secret is valid if it matches the current secret, or the previous secret within 3,600 seconds of a rotation.
- Failures are throttled per client and per client IP (see the spec on abuse controls). A throttled request returns `429` with `Retry-After`.

**`grant_type=authorization_code`.** Requires `code`, `redirect_uri` (identical to the one in the authorization request) and `code_verifier`.
- The code is consumed atomically before anything else is checked, so it is single-use even when the request fails.
- If the authenticated client is not the code's client, the result is `invalid_grant`, and any refresh family already issued from that code is revoked.
- Response: `access_token`, `token_type: "Bearer"`, `expires_in: 300`, `id_token`, `refresh_token` and `scope`.
- When the code came from an enrolment (§4.3), the response also carries a top-level `"enrolment": {"outcome": "new" | "existing"}`: `new` when the person created a passkey, `existing` when they signed in with one. The member is not part of the signed ID token, whose claims are unchanged. Any other code exchange has no `enrolment` member.

**`grant_type=refresh_token`.** Requires `refresh_token`; `scope` is optional and may only narrow the grant.
- The token's family must belong to the authenticated client. Otherwise the result is `invalid_grant`, and the presented token's family is revoked.
- Every successful use rotates: the old token is marked used, and a new one is returned.
- **Presenting a token that has already been used revokes its whole family** and returns `invalid_grant`. The realm session is not ended.
- A refresh against a disabled user, an ended session (for session-bound grants), a revoked family or an expired family returns `invalid_grant`.
- Response: `access_token`, `token_type`, `expires_in`, `id_token`, `refresh_token` and `scope`.

**Refresh families.** Every code exchange creates a refresh family. There are two kinds:

| Kind | Created when | Lifetime | Ends when |
|---|---|---|---|
| Session-bound | `offline_access` was not granted | Until the realm session ends. Each successful refresh counts as activity on that session. | The realm session ends (sign-out, idle or absolute expiry), "sign out everywhere", user disable, reinvite, or reuse detection |
| Offline | `offline_access` was granted | Idle 30 days, absolute 90 days | Only "sign out everywhere", user disable, reinvite, removal of the passkey whose session created the grant, reuse detection, client removal, `client.rotate` with `revoke_families`, or restore finalise |

Other `grant_type` values → `unsupported_grant_type`.

### 4.5 Tokens

All tokens are signed with **ES256** by the realm's active key. `kid` is in the header.

**ID token** (header `typ: "JWT"`). Claims:

| Claim | Value |
|---|---|
| `iss` | The issuer. |
| `sub` | The `user_id`. |
| `aud` | The `client_id`. |
| `azp` | The `client_id`. |
| `exp` | `iat` + 300. |
| `iat` | Time of issue. |
| `auth_time` | Time of the last passkey ceremony. |
| `nonce` | Only if one was sent. |
| `amr` | `["hwk","user"]` when the credential is not backup-eligible, otherwise `["swk","user"]`. |
| `sid` | The realm session's public id. Present for session-bound and offline grants alike: it is the session the grant came from. |
| `name` | The display name. Only if `profile` was granted. |
| `roles` | Always present. The user's roles ∩ the client's `allowed_roles` ∩ the realm's active roles, sorted. It may be empty. |

**Access token** (header `typ: "at+jwt"`, RFC 9068). Claims:

| Claim | Value |
|---|---|
| `iss`, `sub` | As for the ID token. |
| `aud`, `client_id` | The `client_id`. |
| `exp` | `iat` + 300. |
| `iat` | Time of issue. |
| `jti` | 26-character ULID. |
| `scope` | The granted scope. |
| `auth_time` | As for the ID token. |
| `roles` | As for the ID token. |
| `gid` | The refresh family's public id. |
| `sid` | Only for session-bound grants. |

Resource servers must check `typ` is `at+jwt`, so an ID token is never accepted as an access token.

### 4.6 Userinfo

- Requires a bearer access token: a valid signature from a key in the realm's JWKS, `typ` `at+jwt`, `iss` equal to this realm's issuer, not expired, and `jti` not revoked.
- The server also checks that the user is active, the family `gid` is live, and the session `sid` is live if the token has one. A failure returns `401` with `WWW-Authenticate: Bearer error="invalid_token"`.
- Returns `{sub, name, roles}`. `name` is included only when `profile` was granted.

### 4.7 Revocation

- Uses the same client authentication as the token endpoint. `token_type_hint` is accepted and only used as a hint.
- **A refresh token** revokes its whole family.
- **An access token** (a JWT that carries `jti`) is added to the deny list until its `exp`.
- A token that belongs to another client, is unknown or is malformed still gets `200`, as RFC 7009 requires, and nothing is revoked.

### 4.8 End session

- **Parameters:** `id_token_hint`, `post_logout_redirect_uri`, `state` and `client_id`.
- **With a valid `id_token_hint`:**
  - "Valid" means the signature verifies against the realm JWKS, including retiring keys. The token may be expired. Its `iss` must be this issuer.
  - If `client_id` is given, it must equal the hint's `aud`.
  - The realm session ends **only if the browser presents that realm's session cookie and it is the session named by the hint's `sid`**. That ends the session, every session-bound refresh family tied to it, and every gate session tied to it. If the cookie is missing or names a different session, the confirmation page below is shown instead. A leaked ID token therefore can't sign anyone else out.
  - If `post_logout_redirect_uri` exactly matches one registered for the hint's `aud`, the browser is redirected there with `state`. Otherwise a "You are signed out" page is shown.
- **Without a valid hint:** a confirmation page is shown. Signing out happens only on a POST from that page, which checks that `Origin` is the auth host and carries a form token. After it, the same redirect rule applies, using `client_id` if one was given.
- Offline families survive end-session. They end only in the ways listed for them in §4.4.

### 4.9 JWKS

- Contains the realm's `next`, `active` and `retiring` public keys as EC P-256 JWKs with `kid`, `use: "sig"` and `alg: "ES256"`. Retired keys are never listed.
- Sent with `Cache-Control: max-age=300`.
- **Rotation overlap.** A new key is listed as `next` for at least 24 hours before it becomes `active`. The old `active` key stays listed as `retiring` for 24 hours afterwards. Both 24-hour periods are far longer than the 300-second lifetime of any token.
- After a restore finalise, every key that was present in the restored data is retired at once, with no overlap (§9).

### 4.10 `POST /r/<realm>/enrol`

A back-channel call from the app's server, never from a browser. It is `application/json`.

**Client authentication** is as at `/token` (§4.4): `client_secret_basic`, or `client_secret_post` as `client_id` and `client_secret` members of the JSON body; exactly one method. The same throttling applies, and failures are `invalid_client`. A client without `enrolment` configured (§6.5) gets `403` `unauthorized_client`.

**Request body** (unknown members refused):

```json
{"roles": ["member"], "name_hint": "Sam", "ttl_seconds": 900}
```

| Member | Rule |
|---|---|
| `roles` | Optional (default: all of the client's `enrolment.roles`). A subset of `enrolment.roles`, each an active role. Otherwise `invalid_request` with `field`. |
| `name_hint` | Optional, 1-64 characters, the display-name text rule. Refused when the client's `enrolment.name_hint` is `false`. It only pre-fills the name field. |
| `ttl_seconds` | Optional, default 900, range 300 to 1,209,600 (14 days). |

**Response** `201`:

```json
{"enrolment": "nbmen_…", "expires_at": "2026-12-21T10:15:00Z"}
```

The value is returned once; only its hash is stored. It is single-use and **bound to the client that created it**: it works only in an `/authorize` request with the same `client_id`. At consumption the roles granted are the enrolment's roles, intersected with the client's current `enrolment.roles` and the active roles; a client that no longer has `enrolment` makes the enrolment fail as in §4.3.

**Errors** are `{"error": <OAuth error code>, "error_description": <sentence>, "field": <RFC 6901 pointer or null>}`. Every problem with the body is `invalid_request` with `field` naming the member: an unknown or malformed member, a `roles` entry outside `enrolment.roles` or not active, a `name_hint` that is out of length or sent when `enrolment.name_hint` is `false`, and a `ttl_seconds` outside its range. The gate client is `invalid_client`.

**Limits:** per-client and per-realm limits come from the realm's `limits` (§6.5): `enrolments_per_client_per_10min` and `live_enrolments_per_realm`, of which one client holds at most an even share (the cap divided by the number of clients with `enrolment`, rounded up). Over any of these, the answer is `429` with `Retry-After` and the `error` value `temporarily_unavailable`. A realm that isn't `ready` answers `503`.

## 5. Gate endpoints

### 5.1 Check: `GET /gate/check?route=<route_id>`

Reached only through `forward_auth`. Inputs:
- `X-Forwarded-Host`: the protected host. The IdP gives `staging.` no special meaning: a staging host is gated only if it was registered as a gate host itself.
- `X-Forwarded-Method`, `X-Forwarded-Uri` and `X-Forwarded-Proto`.
- The `__Host-bm-gate` cookie.
- `Accept` and `Sec-Fetch-Mode`, to classify the request.

**Classification.** A request counts as **navigation** when the method is `GET` or `HEAD`, and also either `Sec-Fetch-Mode` is `navigate`, or `Sec-Fetch-Mode` is absent and `Accept` contains `text/html`. Everything else is **non-navigation**.

**Lookup.** `(X-Forwarded-Host, route)` names one gate route in exactly one realm, and that realm is the only one consulted.

Answers, in order of evaluation. The first that applies wins:

| # | Condition | Response |
|---|---|---|
| 1 | Proxy token missing or wrong | `403`, empty body |
| 2 | `X-Forwarded-Proto` is not `https`, or a required header is missing | `503` page: "This page's sign-in check is misconfigured." |
| 3 | Unknown `(host, route)`, or the realm is tombstoned | `503` page that names nothing internal: "Sign-in for this page isn't set up yet." |
| 4 | The realm is awaiting finalise, or its store is newer than this IdP | `503` maintenance page: "Sign-in is paused while this site's accounts are being restored." |
| 5 | Internal error (store, configuration or registry unreadable) | `503` maintenance page |
| 6 | No valid gate session for this host | Navigation: `302` to `/authorize` (§5.2). Non-navigation: `401` with JSON `{"error":"sign_in_required","message":"Sign in at https://<host>/ to continue."}` |
| 7 | Valid gate session, but the user is disabled or the realm session has ended | As row 6, and the stale gate session is deleted |
| 8 | Valid gate session, but the user lacks one of the route's roles | `403` page naming the realm's display name and the missing role(s), saying "Ask an administrator of <display name> for access", with a link to the account page |
| 9 | Valid gate session, user active, all roles held | `200`, empty body, with no identity headers |

**Validity.** A gate session is valid when all of these hold:
- the cookie's hash matches a gate session for this exact host and this realm;
- the realm session it is bound to is live;
- it has not expired, which happens when its realm session's absolute expiry passes.

A successful check counts as activity on the realm session.

**The signer.** The signer's state never changes the answer for a valid gate session: signed-in users keep working while the signer is down. While it is down, row 6 for navigation (and row 7, which answers as row 6) and the callback (§5.3) answer `503` with the page "Sign-in is briefly unavailable" and `Retry-After: 5`, and create nothing. Row 6 for non-navigation is the `401` regardless.

**Clearing the cookie.** Row 6 answers with `Set-Cookie` clearing `__Host-bm-gate` (`Max-Age=0`, the attributes of §5.3) when the request carried a well-formed gate cookie that names no live gate session, as row 7 does. It sets nothing when there was no gate cookie or it was malformed.

The check never answers `200` on any error path. Every non-`200` answer carries `Cache-Control: no-store`.

### 5.2 Gate sign-in redirect

For row 6 or 7 on navigation, `front` **writes nothing to any store**:
1. Builds a gate transaction holding the host, the route, the realm, the return path, a PKCE verifier, `state`, `nonce` and an expiry 10 minutes ahead. The return path is `X-Forwarded-Uri`; it must start with a single `/` and must not start with `//` or `/\`, otherwise `/` is used, and it is truncated to 1,024 bytes.
2. Sets it as a host-only cookie, `__Host-bm-gate-txn` (`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age=600`). The cookie is integrity-protected with HMAC-SHA256 under a key that `front` generates at start-up and holds only in memory. A restart of `front` invalidates open transactions; the user just clicks again.
3. Answers `302` to `<issuer>/authorize`, using the realm's internal **gate client** and `redirect_uri=https://<host>/__boxmunge/gate/callback`, with PKCE S256, a `state` and a `nonce`.

The gate client is managed by the IdP. It is never listed among a realm's clients, never returned by `mint_for`, and not counted towards the 32-client cap. Its redirect URIs are exactly `https://<h>/__boxmunge/gate/callback` for every host `h` that has gate routes in the realm.

`/authorize` accepts the gate client only with those callback URIs.

### 5.3 Callback: `GET /__boxmunge/gate/callback`

Requires all of:
- a valid, unexpired `__Host-bm-gate-txn` cookie whose `state` matches;
- the transaction's host equals `Host`;
- `iss` equals the realm issuer.

The code is exchanged in-process, with the same checks as `/token`. On success, `front`:
- creates a gate session bound to `(host, realm, realm session)`;
- sets `__Host-bm-gate` (`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` = the realm session's remaining absolute lifetime);
- clears the txn cookie;
- answers `303` to the stored return path.

On any failure it shows a plain error page with a "Try again" link to `/`, and sets no session.

The page is `400`, and it clears the transaction cookie, with one exception: when the transaction is valid but the `state` is missing or doesn't match, nothing has been spent, so the transaction cookie is **kept** (a stale or forged callback can't end another tab's live sign-in). While the signer is down the callback answers `503` (§5.1, "The signer"), redeems nothing and keeps the transaction cookie, so "Try again" works once the signer is back.

### 5.4 Sign-out: `/__boxmunge/gate/signout`

- `GET` shows a confirmation page.
- `GET` shows that page only when the gate cookie names a live gate session; otherwise it answers `200` with a notice that there is nothing to end, and a link to `/`. It writes nothing and sets no cookie.
- `POST` requires `Origin: https://<Host>` and the page's form token. It deletes the gate session, **ends the realm session** (realm-wide sign-out, and with it every gate session and session-bound family tied to it), clears the cookie, and answers `303` to `/`.
- The form token is bound to the gate cookie. A `POST` for a stale gate session (no live row) deletes that row and clears the cookie, and ends nothing else. A `POST` with a wrong `Origin`, a missing or mismatched token or no gate cookie answers `403` and changes nothing.

## 6. Admin socket

### 6.1 Transport

- A Unix stream socket at `/run/niobiumm/admin/admin.sock`, mode 0600. There is no network listener. Being able to connect is the authorisation; the socket holds no per-realm credentials, because only the host's root can reach it.
- **Framing.** Each request and each response is one UTF-8 JSON object followed by `\n`. A connection carries requests one after another, each answered before the next is read.
  - Maximum line: 524,288 bytes. A longer line gets a `request_too_large` refusal, and then the connection is closed.
  - A connection with no complete request for 30 seconds is closed.
- **Concurrency.** Mutating ops, `export.snapshot` and `journal.export` run one at a time per realm, in arrival order. The two exports change no realm data, but they flush and append to the journal, so they are serialised with writes; `export.snapshot` of a ready realm lets the realm go while its store is copied ("Changes in 2.8"), and at most two `export.snapshot` ops run at once across all realms. Reads (`*.status`, `*.list`, `health`, `audit.export`) do not wait for writes. `restore.finalise` also holds the instance configuration lock for its whole run, so `realm.apply` (including the one that creates a realm), `realm.tombstone` and `restore.finalise` of other realms queue behind it; reads and other realms' member ops do not.
- **Client timeout.** The control plane should time out after 10 seconds, after at least 120 seconds for `export.snapshot`, and should allow at least 15 minutes for `restore.finalise`. Every op in this contract completes within 5 seconds for a realm within budget, except `export.snapshot`, which answers within 100 seconds, and `restore.finalise`, which has no deadline: its time grows with the store's size. An op that waits on the instance configuration lock (see Concurrency) also waits for a `restore.finalise` that holds it.

### 6.2 Envelope

Request:
```json
{"v": 1, "id": "<string, 1-64 chars>", "op": "<op name>", "actor": "<string, 1-128 chars>", "args": { } }
```
- `actor` is opaque. It is recorded in the audit and never parsed. Example: `operator:ssh`; later `pr_01j…`.
- `args` is required, and is `{}` for ops with no arguments.

Success response:
```json
{"v": 1, "id": "<echoed>", "ok": true, "result": { } }
```

Refusal response:
```json
{"v": 1, "id": "<echoed, or null if unparseable>", "ok": false,
 "error": {"code": "<code>", "field": "<JSON Pointer into the request, or null>", "message": "<plain sentence>", "fix": "<plain sentence>"}}
```
- `field` is an RFC 6901 JSON Pointer into the request object, for example `/args/spec/clients/1/redirect_uris/0`.
- `message` says what is wrong, and `fix` says what to do. Both are complete sentences with no jargon. Neither ever contains a secret.

A refused op changes nothing. Every mutating op is atomic: it either applies completely or not at all.

### 6.3 Common error codes

| Code | Meaning |
|---|---|
| `bad_json` | The line is not a JSON object. |
| `request_too_large` | The line exceeds 524,288 bytes. |
| `unsupported_version` | `v` is not 1. |
| `unknown_op` | `field` = `/op`. |
| `unknown_field` | `field` points at the unknown member. |
| `missing_field` | A required field is absent. |
| `invalid_value` | A pattern, range or type was violated. `message` names the rule. |
| `realm_not_found` | The realm does not exist. |
| `realm_tombstoned` | The slug belonged to a realm that was retired. It can never be reused. |
| `realm_not_ready` | The realm is `awaiting_finalise`, `store_too_new`, `store_not_migrated` or `journal_too_new`, and the op isn't allowed in that state. |
| `revision_conflict` | `expected_revision` does not match. `message` includes the current revision. |
| `cap_exceeded` | A count limit was exceeded, whether a per-array limit (for example a 17th redirect URI) or a per-realm total. `message` names the cap and the current count. |
| `conflict` | The request contradicts current state. `message` says how. |
| `internal` | An unexpected failure. `message` carries a reference id that is also in the IdP log. Nothing was changed. |
| `admin_starting` | `admin` is serving while it finishes its start-up work on the stores, and the op needs them. Nothing was changed. Retry once `realm.status` no longer reports `starting` (§9.1). While `health`'s `admin_starting` warning says the work failed, or the realm carries `store_unreadable`, it doesn't pass by itself: deal with the cause the message gives. |
| `snapshot_changed` | `restore.finalise` only, `field` = `/args/realm`: the put-back store doesn't hold the members, passkeys and roles its `export.snapshot` recorded. Nothing was changed. `accept_journal_gap` doesn't waive it; put the snapshot back as exported (§9.2 step 3). |
| `store_settling` | `export.snapshot` only, `field` = `/args/realm`: the export did not get its turn within its 100 seconds (the realm's lock, its checks or the flush ahead of the copy), the realm changed while its store was copied, or `admin` is stopping (§6.17). Nothing was kept. Retryable: retry up to 3 times, 10 seconds apart; if it is still refused, tell the owner (the realm is busy or its store is being written heavily). |
| `store_too_large` | `export.snapshot` only, `field` = `/args/realm`: the store is larger than the 4 GiB a store is copied up to; `message` names its size in bytes and the cap. Nothing was copied. Not retryable: tell the owner, who backs up the data volume as a whole for that realm. |
| `export_too_slow` | `export.snapshot` and `restore.finalise`, `field` = `/args/realm`. `export.snapshot`: the copy, or the steps after it, did not finish within the op's 100 seconds at the rate the data disk reached; `message` names the store's size in bytes and that rate. Nothing was kept. Not retryable in the same run: tell the owner (`health` warns with `store_export_slow`), who backs up the data volume as a whole for that realm or gives `admin`'s data a faster disk. `restore.finalise`: the store's integrity check did not finish within its 10 minutes; `message` names the store's size in bytes and the time it ran. Nothing was changed, and the store is not found damaged: run `restore.finalise` again when the disk is less busy, or give `admin`'s data a faster disk. |

**Mapping schema failures to codes.** The JSON Schemas are normative, and a validation failure maps to a code as follows:
- an `op` value that isn't in the enum → `unknown_op`;
- `additionalProperties` → `unknown_field`;
- `required` → `missing_field`;
- `maxItems` on any array → `cap_exceeded`;
- anything else → `invalid_value`.

`field` points at the offending member.

**Realm state codes.** An op the realm's current state doesn't allow is refused with `realm_not_ready` when the state is `awaiting_finalise`, `store_too_new`, `store_not_migrated`, `journal_too_new` or `start_up_failed` (where only `restore.finalise` and `realm.tombstone` are taken, and `realm.retry_start_up` brings the realm back, §6.23). While every realm is `starting` (§9.1), an op other than `ping`, `health`, `realm.status` and `realm.list` is refused with `admin_starting` instead. `restore.finalise` on a `ready` realm is refused with `conflict`.

### 6.4 Ops

| Op | Mutates | Bumps revision | Summary |
|---|---|---|---|
| `realm.apply` | yes | when the spec changes | Create or update a realm declaratively; optionally mint one client secret. |
| `realm.status` | no | | Full state of one realm. |
| `realm.list` | no | | One summary row per realm. |
| `realm.prune` | yes | yes | Purge disabled roles and their assignments. |
| `realm.tombstone` | yes | n/a | Retire a realm for good. |
| `client.rotate` | yes | no | Rotate one client's secret. |
| `invite.create` | yes | no | Create an invitation link. |
| `member.list` | no | | List the realm's users. |
| `member.disable` | yes | no | Disable a user and end everything they hold. |
| `member.enable` | yes | no | Re-enable a disabled user. |
| `member.reinvite` | yes | no | Wipe a user's passkeys and sessions and issue an invite bound to that user. |
| `keys.rotate` | yes | no | Emergency rotation: a new key becomes active immediately. |
| `export.snapshot` | no (serialised) | | Online backup of one realm's store into `/var/lib/niobiumm/export`. |
| `journal.export` | no (serialised) | | Copy every journal into `/var/lib/niobiumm/export`. |
| `audit.export` | no | | Write a realm's audit records after a sequence number as JSON lines. |
| `restore.finalise` | yes | yes | Finalise a restored realm (§9). |
| `asset.put` | yes | no | Store one brand image for a realm (§6.22). |
| `realm.retry_start_up` | yes | no | Release every realm set aside at start-up, so `admin`'s next start runs its start-up work again (§6.23). |
| `health` | no | | Instance and per-realm health. |
| `ping` | no | | Liveness: `{"pong": true}`. |

### 6.5 `realm.apply`

`args`:
```json
{
  "realm": "shop",
  "expected_revision": 3,
  "spec": {
    "auth_host": "auth.example.com",
    "display_name": "Shop",
    "session": {"idle_seconds": 864000, "absolute_seconds": 2592000},
    "brand": {
      "colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
                 "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"},
      "font": "system-serif", "radius": "small",
      "logo": {"sha256": "3f1c…", "alt": "Shop"},
      "text": {"en": {"sign_in_heading": "Sign in to Shop"}}
    },
    "roles": ["admin", "member"],
    "clients": [
      {
        "label": "shop",
        "redirect_uris": ["https://shop.example.com/auth/callback", "https://staging.shop.example.com/auth/callback"],
        "post_logout_redirect_uris": ["https://shop.example.com/"],
        "allowed_roles": ["admin", "member"],
        "gate_routes": [
          {"host": "shop.example.com", "route_id": "web-admin", "roles": ["admin"]},
          {"host": "staging.shop.example.com", "route_id": "web-admin", "roles": ["admin"]}
        ]
      }
    ],
    "remove_clients": ["cl_01jf…"],
    "retire_roles": ["moderator"]
  },
  "mint_for": "shop"
}
```

**Field rules:**

| Field | Rule |
|---|---|
| `expected_revision` | Required. `0` means "the realm must not exist yet". Otherwise it must equal the current revision, or the op is refused with `revision_conflict`. |
| `spec.auth_host` | Required. Immutable after creation: a different value is refused with `conflict` ("The auth host of realm shop is auth.example.com and can't change; changing it would invalidate every passkey."). |
| `spec.display_name` | Required. 1-64 characters after NFC normalisation, with no control characters. May change. |
| `spec.session` | Optional. When omitted on create, the defaults are 864,000 seconds idle and 2,592,000 absolute; when omitted on update, the current values are kept. Bounds: 3,600 ≤ idle ≤ absolute ≤ 7,776,000. When present, both `idle_seconds` and `absolute_seconds` are required. |
| `spec.brand` | Optional. The realm's look: colours, font, corner radius, logo, favicon and page text (§6.21). When omitted on create, the built-in look applies; when omitted on update, the current brand is kept. When present, it **replaces** the whole brand. `{}` is present: it replaces the brand with the built-in look. |
| `spec.roles` | Optional (default `[]`). **Additive.** Every listed role becomes active: created if new, re-enabled if disabled (its assignments come back), unchanged if already active. Roles not listed are left as they are. |
| `spec.clients` | Optional (default `[]`). Every entry must carry all of `label`, `redirect_uris`, `post_logout_redirect_uris`, `allowed_roles` and `gate_routes`, each possibly empty, because a listed client's fields replace the stored ones and an omitted field would be ambiguous. Matched to existing clients by `label`. A listed label that doesn't exist yet creates a new client with a new `client_id`. For a listed label that already exists, **`redirect_uris`, `post_logout_redirect_uris`, `allowed_roles` and `gate_routes` replace that client's previous values**. Clients not listed are left untouched. |
| `clients[].redirect_uris` | 0-16 entries. Each is an absolute `https://` URL with a host (§1 rules), no port, no userinfo, no query, no fragment, and a path that starts with `/` and contains no `//`, `\`, `/./`, `/../`, percent-encoded `.` or `/`, or control characters. Printable ASCII only (hosts in A-label form), at most 512 characters. No duplicates within the list. No `*` anywhere. |
| `clients[].post_logout_redirect_uris` | Same rules as `redirect_uris`, 0-16 entries. |
| `clients[].allowed_roles` | Each must be an active role after this apply. |
| `clients[].enrolment` | Optional: `{"roles": […], "name_hint": true}`. Absent means the client can't create enrolments. **Omitted on a listed client means none (§6.5 replace rule): the client loses it.** Only a client with at least one `redirect_uri` may have it, so never a gate-only client and never the gate client. `roles` is required (an `enrolment` object without it is refused): 0-16 entries, no duplicates (a duplicate is refused), each in the same client's `allowed_roles`; these are the only roles the client may grant, and realm-admin can never be granted this way. `name_hint`: boolean, default `true`. |
| `spec.limits` | Optional. Abuse limits as realm settings; each key optional, integer, `invalid_value` outside its range. **Omitted on update keeps the current value; present, it replaces the whole block, and an omitted key means its default.** See the table below. |
| `clients[].gate_routes` | Each `(host, route_id)` is unique within the realm. **A gate host belongs to one realm:** a route whose host already has gate routes in another realm is refused with `conflict`, naming that realm. The route's `roles` must be a subset of this client's `allowed_roles`; otherwise the op is refused with `invalid_value` and `field` pointing at the role. Each route carries `host`, `route_id` and `roles` (all required; an empty `roles` means any active realm user). At most 256 routes per client and per realm in total. |
| `spec.remove_clients` | Optional. A list of `client_id` values. Each client is removed: its secret is destroyed, its families are revoked, and its gate routes are removed. A `client_id` that doesn't exist is refused with `conflict`. A `client_id` whose client's label also appears in `spec.clients` is refused with `conflict`. |
| `spec.retire_roles` | Optional. Each named active role becomes **disabled**: it is no longer issued in tokens and no longer assignable, but its assignments are kept and `disabled_at` is recorded. A role that also appears in `spec.roles` is refused. A role still named in any client's `allowed_roles` after this apply is refused, naming the client. |
| `mint_for` | Optional. A label present in `spec.clients` or already existing. A new secret is minted for that client only. If the client already had a secret, this rotates it: the previous secret stays valid for 3,600 seconds. A client in `spec.clients` that is new and has at least one `redirect_uri` **must** be named in `mint_for`, otherwise the op is refused with `missing_field` (a confidential client is never left without a secret). Naming a client that has no `redirect_uris` (a gate-only client, which has no secret) is refused with `conflict`. |

**`spec.limits` keys:**

| Key | Default | Range |
|---|---|---|
| `enrolments_per_client_per_10min` | 1,000 | 10-100,000 |
| `live_enrolments_per_realm` | 20,000 | 100-200,000 |
| `ceremony_starts_per_ip_per_min` | 300 | 10-10,000 |
| `ceremonies_per_ip` | 200 | 10-10,000 |
| `ceremonies_per_realm` | 20,000 | 1,000-200,000 |
| `failures_per_ip_per_10min` | 300 | 10-10,000 |
| `authorize_per_ip_per_min` | 600 | 10-10,000 |
| `journal_quota_mib` | 1,024 | 64-65,536 |

Fixed, and not settings: three open ceremonies per browser cookie, ten failures per browser, and every `/token`, userinfo and gate limit.

**Caps.** These are refused with `cap_exceeded`:
- 32 clients per realm (not counting the gate client);
- 256 gate routes per realm;
- 64 roles per realm, active and disabled together;
- the serialised `args` larger than 262,144 bytes.

**Revision.** The revision increments by one when the apply changes anything in the stored spec: realm fields (the brand included), roles, clients, gate routes, removals or retirements. An apply that changes nothing leaves the revision unchanged and returns an empty diff. `mint_for` on its own does not change the revision.

**Journaling.** Creating a realm, and every apply that changes the configuration, writes one `realm.applied` journal entry carrying the new revision and the **complete resulting configuration**: realm settings including the brand (image hashes, never image bytes), every role with its state and `disabled_at`, and every client, the gate client included, with its `client_id`, label, redirect URIs, post-logout redirect URIs, allowed roles and gate routes. Secrets and keys are never included. Restore replays it, so a restore can never bring back an older, wider configuration (§9.3). A `mint_for` journals a detection-only `client.secret_rotated` entry. `clients[].enrolment` and `spec.limits` appear in the entry only when set, and `limits` holds only the keys the owner gave. A realm that uses neither writes a configuration and a `realm.applied` entry byte-identical to contract 1, and the journal line version `jv` stays `1`.

`result`:
```json
{
  "realm_id": "rlm_01jf…",
  "issuer": "https://auth.example.com/r/shop",
  "created": false,
  "revision": 4,
  "diff": {
    "realm": {"display_name": {"from": "Shop", "to": "Shop & Co"},
              "session": {"from": {"idle_seconds": 864000, "absolute_seconds": 2592000},
                          "to": {"idle_seconds": 604800, "absolute_seconds": 2592000}},
              "brand": {"changed": ["colors.accent", "logo"]}},
    "roles_created": ["member"],
    "roles_reenabled": [{"name": "moderator", "assigned_users": 3}],
    "roles_retired": [{"name": "editor", "assigned_users": 1}],
    "roles_existing": [{"name": "admin", "assigned_users": 2}],
    "clients_created": [{"label": "shop", "client_id": "cl_01jf…"}],
    "clients_updated": [{"label": "blog", "client_id": "cl_01je…", "fields": ["redirect_uris", "gate_routes", "enrolment"]}],
    "clients_removed": [{"label": "old", "client_id": "cl_01jd…"}]
  },
  "secret": {"label": "shop", "client_id": "cl_01jf…", "client_secret": "nbmcs_…"},
  "assets_removed": 1,
  "warnings": [{"code": "low_contrast", "field": "/spec/brand/colors/muted_text",
                "message": "Muted text on the surface colour has a contrast of 3.1:1; WCAG AA asks for 4.5:1.",
                "fix": "Darken muted_text or lighten surface."}]
}
```

- `diff` members are always present; an unchanged category is an empty list, and `realm` is `{}` when unchanged.
- `roles_existing` lists every role named in `spec.roles` that was already active, with its assignment count. This is what lets the control plane print the role-collision notice.
- `diff.realm.limits` is `{"from": {…}, "to": {…}}` (only the keys the owner gave, each side) when `spec.limits` changed. `clients_updated[].fields` can name `enrolment`.
- `diff.realm.brand`, when the brand changed, lists the changed paths (`colors.accent`, `colors_dark`, `font`, `radius`, `logo`, `favicon`, `text`). A whole block that was added or removed is named once.
- `assets_removed` counts stored brand images this apply deleted because the brand no longer names them (§6.22). It isn't journaled and doesn't change the revision.
- `warnings` lists things worth telling the operator that don't stop the apply. Each has `code`, `field`, `message` and `fix`. The only code in contract 2 is `low_contrast` (§6.21). The list is empty when there's nothing to say.
- `secret` is `null` unless `mint_for` was given. It is the **only** place a client secret ever appears, and it appears exactly once.

### 6.6 `realm.status`

`args: {"realm": "shop"}`. `result`:

```json
{
  "realm_id": "rlm_…", "realm": "shop", "issuer": "https://auth.example.com/r/shop",
  "auth_host": "auth.example.com", "display_name": "Shop",
  "state": "ready",
  "revision": 4,
  "session": {"idle_seconds": 864000, "absolute_seconds": 2592000},
  "brand": {"colors": {"accent": "#0b6e4f", "…": "…"}, "font": "system-serif", "radius": "small",
            "logo": {"sha256": "3f1c…", "alt": "Shop"}, "text": {"en": {"sign_in_heading": "Sign in to Shop"}}},
  "brand_assets_missing": [],
  "roles": [{"name": "admin", "state": "active", "disabled_at": null, "assigned_users": 2}],
  "clients": [{
    "label": "shop", "client_id": "cl_…",
    "redirect_uris": ["…"], "post_logout_redirect_uris": ["…"],
    "allowed_roles": ["admin"],
    "gate_routes": [{"host": "shop.example.com", "route_id": "web-admin", "roles": ["admin"]}],
    "has_secret": true, "secret_rotated_at": "2026-12-19T10:00:00Z", "previous_secret_valid_until": null
  }],
  "users": {"active": 41, "disabled": 2, "invited": 1},
  "realm_admins": 2, "realm_admins_signable": 2,
  "keys": {"active_kid": "…", "next_kid": "…", "active_since": "…"},
  "created_at": "…", "finalised_at": null
}
```

`state` is `ready`, `awaiting_finalise`, `store_too_new`, `store_not_migrated`, `journal_too_new`, `starting` or `start_up_failed` (§9.1).
- `starting_reason` (from 2.8, optional) says why `state` is `starting`, and is null otherwise: `admin_starting`, `store_not_read_in_time` or `store_unsettled` ("Changes in 2.8").
- `realm_id`, `realm`, `state`, `issuer` and `auth_host` are never null.
- In any state other than `ready`, every other field may be `null` when the store can't be read.
- In `ready`, only these may be null: `disabled_at` (an active role), `secret_rotated_at` (a client that never had a secret), `previous_secret_valid_until` (no previous secret valid), `finalised_at` (never restored).
- `brand` is the stored brand exactly as applied (`{}` for the built-in look). `brand_assets_missing` lists the `sha256` of every image the brand names that isn't stored (§6.22); it is normally empty.
- `realm_admins` counts users whose state is `active` and who hold the realm-admin flag. `realm_admins_signable` counts those of them who also have at least one passkey, so they can sign in now.
  - When `realm_admins_signable` is 0, nobody can administer the realm from its admin page.
  - The control plane recovers with `invite.create` and `realm_admin: true`, which always works. Other routes depend on the case: `member.enable` for an admin who still has passkeys, or `member.reinvite` for one who has none (§6.14 never refuses a user with no passkeys).
  - The live disable guard (§6.13) counts active admins, not signable ones. It can therefore let the only signable admin be disabled while another admin is mid-reinvite. That is temporary, recoverable the same way, and reported by `no_signable_admin`.
  - Health reports it as `no_signable_admin`.
  - A restore or rollback can cause it, because journal replay doesn't apply the live last-admin guard.

### 6.7 `realm.list`

`args: {}`. `result: {"realms": [{"realm_id", "realm", "auth_host", "display_name", "state", "revision", "clients": <count>, "users_active": <count>}]}`, sorted by `realm`; each row also carries `starting_reason` as `realm.status` does (from 2.8, optional).

`realm_id`, `realm`, `auth_host` and `state` are never null. `display_name`, `revision`, `clients` and `users_active` are `null` when the state isn't `ready` and the store can't be read.

### 6.8 `realm.prune`

`args: {"realm": "shop", "roles": ["editor"]}`. `roles` is optional; when omitted, every disabled role is purged. When present it must have at least one entry: an empty list is refused with `invalid_value`.
- Each named role must be disabled, or the op is refused with `conflict`.
- Purging deletes the role and all its assignments, and is journaled.
- Refused with `conflict` ("The clock reads earlier than the last journal entry…") if the current time is earlier than the timestamp of the realm journal's last entry.

`result: {"purged": [{"name", "assignments_removed"}], "revision"}`.

### 6.9 `realm.tombstone`

`args: {"realm": "shop", "confirm": "shop"}`. `confirm` must equal `realm`.

The IdP:
1. writes the tombstone to `instance.jsonl` (the slug and `realm_id`, never to be reused);
2. ends every session, family and gate session;
3. deletes the realm's store file, its config file, its witness files and its keys.

The realm journal is kept. On a realm set aside at start-up (`start_up_failed`, §9.1), whose unfinished operation nothing retries, that operation's record is dropped first.

`result: {"realm_id", "tombstoned_at"}`.

After this:
- the slug is refused by `realm.apply` with `realm_tombstoned`;
- `restore.finalise` refuses any snapshot of this realm;
- the realm's issuer URLs return `404`.

### 6.10 `client.rotate`

`args: {"realm": "shop", "label": "shop", "revoke_previous": false, "revoke_families": false}`. Both flags are optional (default `false`).
- `revoke_previous: true` makes the previous secret invalid at once, with no grace period, and voids every outstanding enrolment the client created (§4.10). Use it when a secret has leaked.
- `revoke_families: true` also revokes every refresh family of this client, so every user of the app must sign in again (silently, while their realm session lives).

Journaled as a detection-only `client.secret_rotated` entry.

`result: {"label", "client_id", "client_secret", "previous_secret_valid_until", "families_revoked"}`. Unless `revoke_previous` is set, the previous secret stays valid for 3,600 seconds. `previous_secret_valid_until` is `null` when no previous secret remains valid (a first mint, `revoke_previous`, or after finalise invalidated secrets). `families_revoked` is `0` unless `revoke_families` was set.

Refused with `conflict` for a client with no `redirect_uris` (a gate-only client has no secret).

### 6.11 `invite.create`

`args: {"realm": "shop", "roles": ["member"], "realm_admin": false, "ttl_seconds": 259200, "name_hint": "Sam"}`.

| Field | Rule |
|---|---|
| `roles` | Optional (default `[]`). Every entry must be an active role. |
| `realm_admin` | Optional (default `false`). |
| `ttl_seconds` | Optional (default 259,200, 72 hours). Range 600-1,209,600. |
| `name_hint` | Optional. 1-64 characters. It pre-fills the display name, which the invitee may change. |

`result: {"invite_id", "url": "https://auth.example.com/r/shop/invite#nbmiv_…", "expires_at"}`.

- The URL is returned once and never stored. Only its hash is stored.
- The invite is single-use. Redeeming it creates the user and their first passkey in one transaction.

### 6.12 `member.list`

`args: {"realm": "shop"}`. `result`:

```json
{"members": [{"user_id": "…", "display_name": "…", "state": "active", "roles": ["…"], "realm_admin": false,
              "passkeys": 2, "last_sign_in_at": "…", "created_at": "…"}],
 "pending_invites": [{"invite_id": "…", "roles": ["…"], "realm_admin": false, "expires_at": "…", "for_user_id": null}]}
```

- `pending_invites` lists admin invites only. App enrolments (§4.10) are never listed.
- `state` is `active` or `disabled`.
- `last_sign_in_at` is `null` for a member who hasn't signed in since enrolling through a reinvite.
- Sorted by `created_at`.
- This is personal data. The control plane must not log the result.

### 6.13 `member.disable` / `member.enable`

`args: {"realm": "shop", "user_id": "…"}`.

- **Disable** sets the user to `disabled` and, in one transaction, ends every realm session, refresh family and gate session the user holds, **voids every pending invite bound to the user** (including a reinvite), and deletes any passkey ceremony the user has in progress. It is journaled.
  - Refused with `conflict` if the user is the last active realm admin.
- **Enable** sets the user back to `active` and is journaled. Nothing that disable ended comes back.

`result: {"user_id", "state", "sessions_ended", "families_revoked", "invites_voided"}`. All counts are `0` for enable.

### 6.14 `member.reinvite`

`args: {"realm": "shop", "user_id": "…", "ttl_seconds": 259200}`. `ttl_seconds` is optional, with the same default (259,200) and range (600-1,209,600) as in `invite.create`.

Refused with `conflict` for a disabled user ("Sam is disabled. Enable them first, then send the new invitation."). Also refused with `conflict` when the user is the **last signable realm admin** (an active realm admin with at least one passkey, and no other such admin exists), because the reinvite would wipe the only passkeys that can administer the realm ("Invite another admin first"). A user with no passkeys can always be reinvited.

In one transaction, this deletes every passkey the user has, ends every session, family and gate session, deletes any passkey ceremony the user has in progress, voids any pending invite for that user, and creates a new invite bound to this `user_id`. It is journaled.
- The user keeps their `user_id` (so `sub` is unchanged), roles, realm-admin flag, display name and state.
- They can't sign in until they redeem the invite. Redemption succeeds only while the user is still `active`, and it never changes the user's state.

`result: {"invite_id", "url", "expires_at", "passkeys_removed", "sessions_ended", "families_revoked"}`.

### 6.15 `keys.rotate`

`args: {"realm": "shop", "retire_previous_now": false}`. `retire_previous_now` is optional (default `false`).

A new key becomes `active` at once, and a fresh `next` key is generated.
- By default the previous active key becomes `retiring` for 24 hours, so tokens already issued keep validating.
- With `retire_previous_now: true` it is retired at once: it is removed from JWKS and its private key is deleted. So is any key still `retiring` from an earlier rotation. Use it when the key must stop working at once. Every token it signed stops validating as soon as relying parties refetch JWKS.

Journaled as a detection-only `keys.rotated` entry.

`result: {"active_kid", "retiring_kid", "next_kid"}`. `retiring_kid` is `null` with `retire_previous_now`.

### 6.16 `health`

`args: {}`. `result`:

```json
{
  "version": "0.1.0", "contract": 2, "store_schema": 2,
  "signer": "ok",
  "warnings": [{"code": "unknown_store", "message": "…"}],
  "journal_writable": true,
  "realms": [{"realm": "shop", "realm_id": "rlm_…", "state": "ready", "store_schema": 2,
              "active_kid": "…", "journal_last_seq": 812, "journal_last_at": "…",
              "journal_pending": 0, "journal_head_ok": true, "keys_consistent": true,
              "warnings": [{"code": "journal_refused", "message": "…"}],
              "key_rotation_due_at": "…"}]
}
```

`signer` is `ok`, `throttled` or `unreachable`. `state` is `ready`, `awaiting_finalise`, `store_too_new`, `store_not_migrated`, `journal_too_new`, `starting` or `start_up_failed` (§9.1).
- `journal_last_seq` is `0` for an empty journal. `journal_last_at` is then `null`.
- `store_schema`, `active_kid` and `key_rotation_due_at` are `null` when the store can't be read.
- `journal_pending` is the number of journal lines staged in the store but not yet appended. It should be `0` within seconds.
- `journal_head_ok` is `false` if the journal no longer extends the head recorded in the witness, which means it was truncated or changed. That is an error the control plane must raise.
- `keys_consistent` is `false` if the public keys in the realm's configuration differ from the keys the signer holds. That is also an error the control plane must raise.
- `journal_pending`, `journal_head_ok` and `keys_consistent` are `null` when they can't be checked.
- `warnings` lists other conditions for the control plane to show, each with a plain-sentence `message`. The codes are:
  - `journal_refused`: staged events were refused;
  - `store_schema_tampered`: the realm is also `awaiting_finalise`;
  - `migration_failed`: the realm is also `store_not_migrated`; the message names the realm and the migration's target version;
  - `unknown_store`: a store file belongs to no known realm;
  - `intent_open`: an interrupted operation is being resumed;
  - `signer_throttled`;
  - `no_signable_admin`: the realm has no active realm admin with a passkey (§6.6);
  - `brand_asset_missing`: the brand names an image that isn't stored. Pages render without it until the control plane puts it again (§6.22).
  - `journal_near_quota`: the realm journal holds three quarters or more of its quota (`journal_quota_mib`, §6.5; 1 GiB by default);
  - `journal_over_quota`: the realm journal is over its quota. Changes that grant access (sign-up, enabling a member, adding a passkey, assigning a role, granting realm admin) are refused with `503` until it is under; changes that remove access, and every admin-socket op, still work. A journal never shrinks, so the remedy is to raise `journal_quota_mib` with `realm.apply`, after checking what grew it (`journal.export`).
  - `realm_start_up_failed`: two starts of `admin` ended during this realm's start-up work (any of its steps) before the whole start-up work finished, so the realm is set aside (`start_up_failed`, §9.1); the message names the step and the way back, `realm.retry_start_up` and a restart of `admin` (§6.23), and says when the realm is already released for the next start.
  - `store_unsettled`: `admin` could not read the realm's store for now (its main file could not be read steadily, the store was locked or unreadable, or a read ran past its time limit), so the realm is also `starting` and its ops are refused with `admin_starting` until a read succeeds; the message gives the reason.
  - `store_not_read_in_time`: this report's time for the stores (6 seconds together) ran out before the realm's store was read, so the realm shows as `starting` in this report only; it says nothing about the store and its ops are not affected ("Changes in 2.8").
  - `store_unreadable`: in place of `store_unsettled` once reads of the store have kept failing for 30 seconds with no success. The realm stays `starting` and returns to its usual state by itself once a read succeeds; the message gives the reason.
  - `store_near_export_limit`: the store holds three quarters or more (3 GiB) of the 4 GiB `export.snapshot` copies up to (§6.17); the message names its size in bytes and the cap. Past the cap `export.snapshot` answers `store_too_large`.
  - `store_export_slow`: the realm's last `export.snapshot` ran out of its 100 seconds (`export_too_slow`) or took more than half of them; the message names the store's size in bytes, how long it took and the rate in MB/s.

  The list may be empty. Unknown codes are a contract change.
- The top-level `warnings` list carries instance-level conditions with the same shape. It may be empty. The codes are:
  - `unknown_store`, which names the file but belongs to no realm;
  - `journal_space_low`: the journal or witness filesystem has less than 1 GiB free, or its free space can't be measured. Changes that grant access are refused with `503` in every realm until it is back above that; changes that remove access, and every admin-socket op, still work. To clear it, free space on that filesystem or grow it.
  - `signer_audit_counts_only`: the signer audit holds 7 days of records and counts signatures per realm, key and kind instead of recording each one. Signing continues; per-signature detail resumes once the oldest records age out.
  - `admin_starting`: `admin` is serving while it finishes its start-up work on the stores (§9.1); every realm is `starting` until it is done, and no realm reports `migration_failed` before then.
  - `admin_run_dir_refused`: `admin` does not use its run directory (§2.3: not a real directory owned by `admin`'s user, or writable by group or others), so the ends of its starts are not counted and no realm is set aside (§6.23); the message names the directory and why.

The IdP never refuses `health`.

### 6.17 `export.snapshot`

`args: {"realm": "shop"}`.

The IdP writes a consistent online backup, made with SQLite's backup API, to `/var/lib/niobiumm/export/<realm_id>-<UTC yyyymmddThhmmssZ>.sqlite`, with mode 0640 and group 64100.

**The copy's `data_generation` is then overwritten with a fresh random value that is never written to any witness.** A snapshot placed back into the data directory is therefore always detected as a restore (§9.1), even on the box that took it.

Before copying, `admin` flushes the journal. After copying, it writes into the copy, alongside the fresh generation, the **journal head it attests**: the `seq` and `hash` of the realm journal's last line once the flush before the copy ends. Since 2.8 other lines may follow it before `snapshot.taken`; the copy holds nothing written after the head it attests. `admin` also journals `snapshot.taken {generation_sha256, head}`, where `generation_sha256` is the hash of the copy's fresh generation; its `details.content` records a digest of the copy's members, passkeys and role assignments. Finalise trusts a snapshot's attested head **only** if the journal holds a `snapshot.taken` entry with the hash of that snapshot's generation and the same head. A head that `front` wrote into a live store, which then reached a raw copy, is never trusted.

`result: {"file", "bytes", "sha256", "realm_id", "realm", "store_schema", "journal_head": {"seq", "hash"}, "taken_at"}`. `file` is the name relative to the export directory, and `sha256` is the hash of the final file.

Answers within 100 seconds (§6.1). Allowed in `awaiting_finalise` (a snapshot of a restored, not yet finalised realm is still a valid backup). Refused with `realm_not_ready` for `store_too_new`, `store_not_migrated` and `journal_too_new`.

### 6.18 `journal.export`

`args: {}`.

Copies `instance.jsonl` and every `<realm_id>.jsonl` to the export directory as `journal-<name>-<UTC stamp>.jsonl`.

`admin` first flushes every pending journal line. `result: {"files": [{"file", "journal", "last_seq", "last_hash", "sha256", "bytes"}]}`. `journal` is `"instance"` or a `realm_id`, and the `<name>` in the file name is the same value. `last_hash` is the hash of the last entry (64 zeros for an empty journal).

Each realm is handled on its own:
- Every `ready` realm is flushed, whatever state the other realms are in. Each realm entry has `flush`: `"done"`, `"not_ready"` (the realm is not `ready`, or has an unfinished operation, so nothing was flushed) or `"failed"` (the flush was tried and failed). When it isn't `"done"`, `flush_message` says why, and the journal is copied as it stands. The instance entry has no `flush`.
- A realm journal that can't be read is left out of `files` and listed in `not_copied` as `{"journal", "message", "fix"}`, with its `flush` and `flush_message`. The other journals are still exported.
- The call fails as a whole only when the export directory or the instance journal fails. No file from a failed call stays published.

Each journal is hash-chained (see the spec). The copy is taken under the journal's append lock, so each file is a consistent prefix. **The control plane keeps the latest `(last_seq, last_hash)` for each realm off-box with the copy.** It is the `expected_journal_head` for a later restore (§6.20).

**Freshness.** The journal copies off the box bound what a dead box can lose: revocations made after the last export can't be replayed onto a backup restored to a new box. The control plane must call `journal.export`, and ship the result off-box whenever an off-box destination is configured:
- within 15 minutes of any realm's `health.realms[].journal_last_seq` advancing past the last exported value;
- and in any case at least once every 24 hours;
- and immediately after taking pre-upgrade snapshots (§9.4).

Polling `health` every 5 minutes satisfies the first rule.

**Retention (the minimum the restore guarantees need).** A realm journal is append-only and hash-chained, so a newer export contains every older one as a prefix. Keeping every copy is therefore not required. The control plane must keep, off-box, for each journal:
1. **The latest copy.** It replaces the previous latest **only after verifying that it extends it**: the new copy holds the previous copy's `last_seq` line with the previous `last_hash`. If it doesn't, the journal was truncated or changed on the box. The control plane then keeps both copies, never replaces the old one, and raises an error.
2. **The last copy taken before a re-anchor, kept for as long as any snapshot taken before that re-anchor is kept.** A re-anchor is a journal whose first line is `journal.started`. The new journal doesn't extend the old one, so rule 1's check fails by design; the control plane recognises the `journal.started` line that names the superseded file's `last_seq` and `last_hash`, and keeps the old copy alongside it.
3. **Nothing else is required.** Extra checkpoints, such as one daily copy for N days, are allowed and harmless, but restore never needs them. If no off-box destination is configured, the control plane must tell the operator plainly that a restore onto a rebuilt box will need `accept_journal_gap`, losing revocations made after the backup.

### 6.19 `audit.export`

`args: {"realm": "shop", "after_seq": 0}`. `after_seq` is optional (default 0) and must be ≥ 0.

Writes the realm's audit records with `seq > after_seq`, in order, to `audit-<realm_id>-<UTC stamp>.jsonl`, at most 100,000 records per call.

`result: {"file", "first_seq", "last_seq", "records", "more": <bool>}`. When `records` is 0, no file is written: `file`, `first_seq` and `last_seq` are `null`.

Each record is `{seq, at, actor: {kind, id}, event, target, source_ip, request_id, details, prev_hash, hash}`. The actor `kind` is `user`, `admin_socket`, `system` or `client` (an app acting at `/enrol`, with its `client_id` as `id`). No record ever contains a secret, a token, a code, an invite token, an enrolment token or ceremony data.

### 6.20 `restore.finalise`

`args`:
```json
{"realm": "shop",
 "expected_journal_head": {"seq": 812, "hash": "…"},
 "accept_journal_gap": false,
 "replay_until_seq": null}
```

| Field | Rule |
|---|---|
| `expected_journal_head` | Optional. The `(last_seq, last_hash)` from the control plane's latest `journal.export` of this realm. When given, the local journal must contain exactly that entry at that `seq`. Otherwise finalise is refused with `conflict` ("The revocation journal for shop doesn't match the last off-box copy at entry 812."). The control plane sends it whenever it has one. `seq` 0 with a hash of 64 zeros means the journal was empty at the last export. |
| `accept_journal_gap` | Optional (default `false`). Without it, finalise is refused with `conflict` when the realm journal is **missing**, when the snapshot has no attested journal head, or when the journal doesn't contain the snapshot's attested head (for example an off-box copy older than the snapshot). The `message` says which, and the `fix` says: "Put back the newest off-box copy of the journal, or confirm that revocations after <time> can't be re-applied and run finalise with accept_journal_gap." The control plane sets the flag only after the operator has explicitly confirmed. |
| `replay_until_seq` | Optional (default `null`, meaning no cut). For recovery after a suspected incident involving `front`, used with a snapshot from before the incident. Entries after this `seq` are still replayed, **except** entries whose origin is `front` and which grant access: `user.created`, `user.enabled`, `credential.added`, `role.assigned` and `realm_admin.granted`. Those are recorded as rejected (§9.3 step 7). Everything `admin` wrote, and every reduction of access, is always replayed. So the operator's own response to the incident (disables, removals, configuration changes) survives, and nothing `front` granted during the incident does. |

Valid only when the realm's state is `awaiting_finalise`:
- on a `ready` realm it is refused with `conflict` ("Realm shop isn't waiting for a restore to be finalised.");
- on `store_too_new`, `store_not_migrated` or `journal_too_new` it is refused with `realm_not_ready`.

The steps are in §9.3.

`result`:
```json
{"realm_id": "rlm_…", "restore_epoch": "2026-12-19T10:00:00Z",
 "journal": "complete",
 "journal_entries_replayed": 37, "journal_entries_skipped": 4, "journal_entries_rejected": 0,
 "revision": 9, "configuration": "journal",
 "users_disabled_by_replay": 1, "passkeys_removed_by_replay": 2, "clients_removed_by_replay": 0,
 "users_joined_after_snapshot": 3, "passkeys_added_after_snapshot": 5,
 "sessions_ended": 52, "secrets_invalidated": 2, "keys_retired": 3,
 "realm_admins_signable": 1, "brand_assets_missing": [],
 "active_kid": "…"}
```

- `journal` is one of:
  - `complete`: the journal covers the snapshot and everything since;
  - `missing`: there was no journal, and `accept_journal_gap` was given;
  - `gap`: the journal ended before the snapshot, and `accept_journal_gap` was given.
- `revision` is the new configuration revision: one more than the highest revision in the `realm.applied` entries read, or 1 if there were none. Finalise always appends a `realm.applied` for the rebuilt configuration. The control plane uses it as the next `expected_revision`.
- `configuration` is `journal` when the configuration was rebuilt from a `realm.applied` entry. It is `requires_apply` when the journal held none (only possible with a gap or missing journal). The realm then comes up with no clients, no gate routes and the built-in brand (`{}`, so `brand_assets_missing` is empty). The control plane must put every brand image with `asset.put` and then send one `realm.apply` with its full spec, with no other apply in between (a `mint_for`-only apply included), because any apply removes images the current `{}` brand doesn't name. A store's own copy of the configuration is never used, because `front` could have written it.
- `users_joined_after_snapshot` counts journaled `user.created` entries whose user isn't in the restored store; those people must be re-invited.
- `passkeys_added_after_snapshot` counts `credential.added` entries whose credential isn't in the store; those passkeys must be added again.
- `realm_admins_signable` is as in §6.6. When it is 0, the control plane must tell the operator, and print the recovery command.
- `brand_assets_missing` is as in §6.6. After a rebuild on a new box it lists every image the brand names; the control plane puts each one again with `asset.put`. No `realm.apply` is needed, because the brand refers to images by hash.
- The new `data_generation` is never returned (it is internal).

### 6.21 The brand

A realm has one brand. It sets how every IdP page for that realm looks: the sign-in, invite, account, admin, end-session and error pages on the auth host, and the gate sign-out page on the realm's gate hosts. A page that can't tell which realm it belongs to (an unknown slug, for example) uses the built-in look.

The brand is the box owner's configuration, like everything else on the admin socket. Its rules exist to catch mistakes and to keep the page markup and CSS well-formed, not to defend against the owner. It is a closed set of values; there is no custom CSS, no web font and no external URL.

```json
{
  "colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
             "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"},
  "colors_dark": {"accent": "#4fc39a", "accent_text": "#0b1f17", "background": "#121412",
                  "surface": "#1c1f1c", "text": "#ecebe6", "muted_text": "#a7a69f"},
  "font": "system-serif",
  "radius": "small",
  "logo": {"sha256": "3f1c…", "alt": "Shop"},
  "favicon": {"sha256": "9a0b…"},
  "text": {"en": {"tab_title": "Shop", "sign_in_heading": "Sign in to Shop",
                  "sign_in_intro": "Use the passkey you set up when you joined.",
                  "invite_heading": "Welcome to Shop", "invite_intro": "…",
                  "signed_out_message": "You're signed out of Shop."}}
}
```

Every member is optional, and `{}` is the built-in look.

| Field | Rule |
|---|---|
| `colors` | The light palette. When present, all six keys are required. Each value is `#` and six **lowercase** hex digits. `accent` colours buttons, links and focus rings; `accent_text` is text on the accent; `background` is the page; `surface` is cards and forms; `text` and `muted_text` are body and secondary text. |
| `colors_dark` | The dark palette, same keys and rules. It is used when the browser prefers a dark scheme. When `colors` is given and `colors_dark` isn't, pages are light only. When neither is given, the built-in light and dark palettes apply. |
| `font` | One of `system-sans` (the default), `system-serif`, `system-rounded` and `system-mono`. Each names a fixed stack of fonts already on the visitor's device; nothing is downloaded. |
| `radius` | Corner radius: `none` (0), `small` (4 px), `medium` (8 px, the default) or `large` (16 px). |
| `logo` | `sha256` (required) names an image stored with `asset.put` (§6.22); `alt` is optional, 1-120 characters under the same text rule as the `text` slots, and defaults to the realm's `display_name`. Shown at the top of every page, at most 48 CSS pixels high. Without a logo, the `display_name` is shown as text. |
| `favicon` | `sha256` (required) names a stored image. Without one, pages have no favicon. |
| `text` | Page text, keyed by a language tag (`^[a-z]{2,3}(-[A-Za-z0-9]{1,8})*$`). **v1 accepts at most one language.** The tag goes on each configured string's `lang` attribute; the built-in copy stays English, with `<html lang="en">`. Later versions may accept several languages and choose by `Accept-Language`, without changing this shape. |
| `text.<lang>.*` | All optional: `tab_title` (1-60 characters; pages are titled "<page> – <tab_title>", default the `display_name`), `sign_in_heading` (1-80), `sign_in_intro` (1-280), `invite_heading` (1-80), `invite_intro` (1-280), `signed_out_message` (1-280). Each slot replaces the built-in copy in that place. The same text rule as `display_name` applies: lengths count characters after NFC normalisation, and control characters are refused. Text is always rendered as escaped plain text, never as markup. |

- An image `sha256` that isn't stored for this realm is refused with `conflict`, `field` pointing at it, and the fix "Store the image with asset.put first." Only a brand supplied in `spec.brand` is checked. An apply that omits `brand` keeps the current one unchecked, so a kept brand naming images lost in a restore never blocks, for example, a `mint_for`-only apply.
- `asset.put` needs a `ready` realm, so a realm can't be created with a brand that names images. Create the realm, put the images, then apply the brand.
- **Contrast.** For each palette given, `realm.apply` computes the WCAG 2.x contrast ratio (relative luminance, `(L1 + 0.05) / (L2 + 0.05)`) of four pairs: `text` on `background`, `text` on `surface`, `muted_text` on `surface`, and `accent_text` on `accent`. A pair below 4.5:1 adds a `low_contrast` warning to the result (§6.5). It is advice; the apply goes ahead.
- **How it renders.** Colours, font and radius become CSS custom properties in the page's own stylesheet. Text never goes into CSS. Configured text sits in fixed places in the page and can't change its layout.

**Serving images.** `front` serves a stored image at `GET https://<auth_host>/r/<realm>/brand/<sha256>`, only while the realm's current brand names it; any other hash is `404`. This route is public, so unlike the rest of the brand it is treated as untrusted input:
- `<sha256>` must match `^[0-9a-f]{64}$` before any lookup, and the file path is built only from the realm's `realm_id` and that hash.
- **Pages embed images in two ways only:** the logo as `<img>` and the favicon as `<link rel="icon">`. Never as `<object>`, `<embed>`, `<iframe>` or inline SVG.

The response carries:
- `Content-Type`: detected from the file with the same rule as `asset.put` (§6.22); no type is stored;
- `Cache-Control: public, max-age=31536000, immutable` (the URL changes whenever the image does);
- `X-Content-Type-Options: nosniff`;
- `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`. An SVG opened directly therefore can't run script.

The gate sign-out page refers to images by this absolute URL, and its `img-src` adds `https://<auth_host>`.

### 6.22 `asset.put`

Stores one brand image for a realm, so that `realm.apply` can refer to it by hash.

`args: {"realm": "shop", "data": "<base64>"}`. `data` is standard base64 with padding (RFC 4648 §4).

- The decoded file is at most 65,536 bytes; a larger one is refused with `invalid_value`.
- The type is detected from the content, in this order, and anything else is refused with `invalid_value` ("This isn't a PNG, JPEG, WebP or SVG file."):
  - **PNG:** the 8-byte PNG signature `89 50 4E 47 0D 0A 1A 0A`;
  - **JPEG:** starts with `FF D8 FF`;
  - **WebP:** `RIFF`, four length bytes, then `WEBP`;
  - **SVG:** valid UTF-8 whose first element, after an optional byte-order mark, whitespace, an optional XML declaration, comments and an optional DOCTYPE, is named `svg`.

  The IdP decodes nothing beyond that check; browsers render the image.
- `sha256` is the SHA-256 of the decoded bytes.
- The realm must be `ready`; otherwise `realm_not_ready`.
- At most 16 images are stored per realm. A 17th is refused with `cap_exceeded`, with the fix "Run realm.apply; it removes images the brand doesn't name."
- **Cleanup.** Every successful `realm.apply`, including one that changes nothing, deletes the stored images that the resulting brand doesn't name. Deletion happens after the apply commits. A failure is logged and reported in the apply's audit record, never undoes the apply, and leaves extra files that the next apply removes. The usual order is therefore `asset.put` for every image, then `realm.apply`. An image put for a later apply is removed by any apply in between; the later apply is then refused with `conflict` ("asset.put first"), and putting the image again fixes it.
- It is idempotent: putting the same bytes again changes nothing, and succeeds even at the 16-image cap.
- It writes an audit record (`brand.asset_stored`, with the hash, type and size). The images an apply removes are listed in that apply's audit record.
- It isn't journaled and doesn't change the revision. Images live in the configuration directory (§2.3), are written atomically and fsynced, and are never part of a snapshot. The control plane keeps the source files.

`result: {"sha256": "3f1c…", "media_type": "image/png", "bytes": 18234, "stored": true}`. `stored` is `false` when the image was already there. `media_type` is one of `image/png`, `image/jpeg`, `image/webp` and `image/svg+xml`.

### 6.23 `realm.retry_start_up`

`args: {}`. Releases every realm that is set aside at start-up (`start_up_failed`, §9.1) for `admin`'s next start: its line in `/run/niobiumm/admin/set-aside` becomes `retry <step> <realm_id>`. The running `admin` does no work on it: the realm stays `start_up_failed`, `front` keeps showing its maintenance page, and its warning says it is released. The next start of `admin` drops the line and runs the realm's start-up work (the store's migration, its unfinished operation, the registry, and the flush of what `front` staged before the realm was set aside) under the start-up note, with a fresh count: the realm is set aside again only after two starts end during its start-up work before the whole start-up work finishes. Restart `admin` after the call. So a step that ends `admin` always ends a start, where it is counted, never the `admin` serving every realm.

`result: {"retried": ["rlm_…"]}`: the realms set aside, now released; empty (and nothing done) when none is set aside. A repeated call before the restart returns them again and changes nothing.

Refused with `admin_starting` while every realm is `starting`.

## 7. Cookies `front` sets

| Cookie | Host | Scope and lifetime |
|---|---|---|
| `__Host-nbm-s-<realm>` | auth host | The realm session. `Secure; HttpOnly; SameSite=Lax; Path=/`. `Max-Age` = the remaining absolute lifetime. The `s-` prefix keeps session cookie names apart from every other cookie, whatever the slug. |
| `__Host-nbm-pre` | auth host | Pre-authentication: a random value that binds a passkey ceremony and form tokens to the browser. 600 seconds. |
| `__Host-nbm-authz-<realm>` | auth host | A pending authorization request while the user signs in, HMAC-protected like the gate transaction. It is named per realm so that realms sharing an auth host don't overwrite each other's. 600 seconds. Every transaction cookie's payload names its realm, host and purpose, and `front` refuses a mismatch. |
| `__Host-bm-gate` | protected host | The gate session (§5.3). |
| `__Host-bm-gate-txn` | protected host | The gate transaction (§5.2). |

**Requirements for the control plane on gated hosts:**
- strip `__Host-bm-gate` and `__Host-bm-gate-txn` from the `Cookie` header that reaches the app, and keep all other cookies;
- strip any `Set-Cookie` from the app's responses that would set a cookie with either of those names, so an app can't plant or fix a gate session.

### 7.1 Cookie-strip test vectors

The control plane's proxy configuration must pass all of these. Cookie names are case-sensitive (RFC 6265), and `front` looks up the gate cookies by exact name. Case variants are therefore different cookies and pass through. (Browsers apply the `__Host-` prefix rules case-insensitively, but that only constrains how such cookies are set. It doesn't make a variant name readable as the gate cookie.)

**Request `Cookie` → what the app receives:**

| # | Input | App receives |
|---|---|---|
| 1 | `__Host-bm-gate=abc` | (no `Cookie` header, or an empty one) |
| 2 | `a=1; __Host-bm-gate=abc; b=2` | `a=1; b=2` |
| 3 | `__Host-bm-gate=abc;b=2` | `b=2` |
| 4 | `a=1;   __Host-bm-gate  =abc ;b=2` | `a=1; b=2` (whitespace around the name and before `=` is tolerated) |
| 5 | `__Host-bm-gate-txn=x; __Host-bm-gate=y` | (no cookies) |
| 6 | `__Host-bm-gatex=1; __Host-bm-gate-other=2` | `__Host-bm-gatex=1; __Host-bm-gate-other=2` (only the two exact names are stripped) |
| 7 | `__host-bm-gate=1; __HOST-BM-GATE=2` | both pass through unchanged. They are different cookie names, and `front` reads only the exact-case names `__Host-bm-gate` and `__Host-bm-gate-txn`, so they can never act as a gate session. |
| 8 | Two `Cookie` header lines: `a=1; __Host-bm-gate=x` and `__Host-bm-gate-txn=y; b=2` (HTTP/2 splits cookies like this) | `a=1` and `b=2`, as separate lines or joined; no gate cookie in either |
| 9 | `a="x;__Host-bm-gate=y"` (a quoted value containing the name) | `a="x` (the gate pair is stripped: a stripper splits on every `;`, whatever quoting surrounds it) |

**App `Set-Cookie` → what reaches the browser:**

| # | App sends | Browser receives |
|---|---|---|
| 10 | `Set-Cookie: __Host-bm-gate=evil; Path=/; Secure; HttpOnly` | removed |
| 11 | `Set-Cookie: __Host-bm-gate-txn=evil; Path=/; Secure` | removed |
| 12 | Three `Set-Cookie` lines: `a=1`, `__Host-bm-gate=evil`, `b=2` | `a=1` and `b=2` only |
| 13 | `Set-Cookie:  __Host-bm-gate =evil` (extra whitespace) | removed |
| 14 | `Set-Cookie: app_session=1; Path=/` | unchanged |

These vectors are also published as `vectors/cookie-strip.json`. The tables above win any difference.

## 8. Rate limits visible to clients

A throttled request gets `429` with `Retry-After` (seconds) and a plain-sentence page or JSON body. The thresholds are in the spec and are not contract. The gate check is never rate-limited.

## 9. Restore and finalise

### 9.1 Detecting a restore

Each realm store holds a random `data_generation` (32 hex characters). `witness/<realm_id>.gen` holds the same value.

A journaled change commits to the store first, with its journal event staged inside the same transaction. `admin`, the only journal writer, then:
- assigns the line's `seq`;
- stamps `at` with its own clock and `origin` (`front` or `admin`);
- appends the line;
- writes that head into the store as the store's `journal_head`, and then into the witness. The store is written first, so a crash between the two can never make a live store look like an older copy.

A store whose `journal_head` is behind the witness head is therefore an older copy. (`front` could move it forward, which detects nothing, or back, which only takes its own realm offline.) Staged events that `admin` refuses to append are discarded and recorded as an admin-origin `journal.refused` entry. Health warns about them, and they never take the realm offline.

At start-up, and every time a process opens a realm store, the IdP checks both values. (Stores are only ever replaced while the IdP is stopped, per §9.2.) The realm enters **`awaiting_finalise`** if:
- the witness is missing;
- `data_generation` doesn't match the witness; or
- the store's `journal_head` `seq` is lower than the `seq` in `witness/<realm_id>.head`.

The third check catches an older store put back by means other than `export.snapshot`, such as a raw file copy or a filesystem rollback of the data directory alone.

In `awaiting_finalise`:
- every `/r/<realm>/*` page shows the maintenance page with `503`;
- token, userinfo and revoke endpoints return `503`;
- the gate answers row 4;
- the admin socket accepts only `realm.status`, `realm.list`, `health`, `export.snapshot`, `journal.export`, `audit.export` and `restore.finalise` for that realm.

A store whose schema is newer than the binary enters **`store_too_new`**. It is served like `awaiting_finalise`, except that the admin socket accepts only `realm.status`, `realm.list`, `health` and `journal.export` for it, because the store can't be read safely. That refuses `restore.finalise` too, with the fix "Upgrade the identity service, or restore a snapshot taken by this version."

A store whose schema is older than the binary, because its start-up migration failed (§9.4), enters **`store_not_migrated`**. The store is intact and unchanged, and the realm's generation witness is not touched. The admin socket accepts only `realm.status`, `realm.list`, `health` and `journal.export` for it; every other op, `restore.finalise` included, is refused with `realm_not_ready`. Health reports `store_not_migrated` with the warning `migration_failed`, which names the realm and the target version of the migration. Admin retries the migration at every start, and a successful retry makes the realm `ready` with no other action.

Every journal line carries `jv`, the journal format version. A realm journal with an entry whose `jv` is newer than the binary understands puts the realm in **`journal_too_new`**. It is handled like `store_too_new`, including the restricted set of admin ops, with the fix "Upgrade the identity service; this journal was written by a newer version." The instance journal is checked the same way: if it is too new, every realm is `journal_too_new`.

Journal entries are never rewritten. A change to the journal format therefore can't be rolled back past; the only way forward is to upgrade again.

`admin` normally does its start-up work on the stores (migrations, interrupted operations, the journal flush) before it binds its socket. When the previous start-up ended before that work was done without being stopped (`/run/niobiumm/admin/starting` is still there, §2.3), it binds first and does the work afterwards. Until the work is done, every realm reports **`starting`** in `realm.status`, `realm.list` and `health`, `health` carries the instance warning `admin_starting`, and every op except `ping`, `health`, `realm.status` and `realm.list` is refused with `admin_starting`. `starting` is not a failure: wait for it to pass (it lasts as long as the start-up work, usually seconds), then read the state again. It does not pass by itself while the `admin_starting` warning says the work failed (it is retried every 60 seconds), or while a realm carries `store_unreadable`: the message names the cause to deal with. How `front` serves a realm does not depend on it.

A realm is **`start_up_failed`** (set aside) after two starts of `admin` ended, without a stop, during its start-up work (any of its steps) before the whole start-up work finished (§6.23, "Changes in 2.6" and "Changes in 2.8"). `front` treats it as not ready (it reads `awaiting_finalise` in the registry and shows the maintenance page); what the realm holds is kept. `realm.retry_start_up` releases it for `admin`'s next start, which brings it back; `restore.finalise` and `realm.tombstone` also end it.

Wherever this contract lists realm states (`realm.status`, `realm.list`, `health`), the full set is `ready`, `awaiting_finalise`, `store_too_new`, `store_not_migrated`, `journal_too_new`, `starting` and `start_up_failed`.

### 9.2 How the control plane restores a realm

1. Call `journal.export`, which flushes every ready realm, and ship its files off-box as usual. Then call `health` and check that `health.realms[].journal_pending` is 0 for the realm being restored. Nothing the old store staged is then left out of the journal.
   Proceed only with the owner's explicit consent if any of these happens:
   - `journal_pending` is `null` for that realm, because it is not ready, its store is damaged or it is `store_too_new`, or it is above 0;
   - `journal.export` reports that realm with a `flush` other than `"done"`, or lists it in `not_copied`;
   - `journal.export` is refused and `journal_pending` is not 0 for that realm. A refused export with `journal_pending` 0 needs no consent: nothing is waiting to be journaled.

   Staged changes may then never reach the journal. `restore.finalise` reports the gap and needs `accept_journal_gap` (§6.20).
2. Stop all three containers.
3. Remove `data/realms/<realm_id>.sqlite` and its `<realm_id>.sqlite-wal`, `<realm_id>.sqlite-shm` and `<realm_id>.sqlite-journal` files if present, then place the snapshot file at that path with the data directory's ownership.
4. **On a box whose journal directory is empty or missing that realm's journal** (a rebuilt box): place the newest off-box copies of `instance.jsonl` and `<realm_id>.jsonl`. On a box that still has its journals, leave them alone. They are always at least as new as any off-box copy, and finalise checks them against the witness head and against `expected_journal_head`.
5. Start the containers. The realm is now `awaiting_finalise`, because the snapshot's `data_generation` never matches a witness.
6. Call `restore.finalise`, passing the latest off-box `expected_journal_head`.

### 9.3 What `restore.finalise` does

**Checks.** If any check fails, the realm stays `awaiting_finalise` and nothing changes.
1. Refuse with `realm_tombstoned` if `instance.jsonl` holds a tombstone for this `realm_id` or slug.
2. Verify the realm journal's hash chain from its first line. Then check that the journal extends the head in `witness/<realm_id>.head`, if present, and matches `expected_journal_head`, if given. A broken chain or a mismatch is refused with `conflict` ("The revocation journal for shop is damaged or was changed at entry N.", fix: "Restore the journal from the newest off-box copy, then run finalise again."). The store also runs `PRAGMA integrity_check` and refuses on failure.
3. Refuse, unless `accept_journal_gap` was given (§6.20): a missing journal; a snapshot with no attested journal head, or one without a matching `snapshot.taken` entry (a raw copy, not an `export.snapshot`); a journal that doesn't contain the attested head's line, with that `hash`; or an attested head that lies in a superseded file, because the revocations between that file's end and the re-anchor are unknown. Each of these is a gap.
4. If `witness/<realm_id>.intent` records an interrupted finalise, resume it from its recorded step instead of starting over. Every step below is idempotent given that record.

**Then, in order:**
5. Run forward schema migrations if the snapshot's store is older than the binary.
6. Set `restore_epoch` to now. Delete every realm session, refresh family, authorization code, gate session, ceremony and pending invite (pending invites are voided; reinvite as needed). Clear the store's staged journal lines.
7. **Replay the realm journal**: the entries after the snapshot's attested journal head, in order, reading superseded journal files where the history continues in them, and applying `replay_until_seq` as §6.20 says. Each entry applies if its subject exists; otherwise it is skipped and counted. `realm.applied` entries restore the configuration as journaled, including clients created after the snapshot, which keep their `client_id`. The entry types and their effects are in the spec. With `replay_until_seq`, a `journal.rejected {after_seq, rejected: [seq…]}` entry is prepared; it is appended in step 11. Every later replay skips the listed entries and every `front`-origin access-granting entry after `after_seq` and before the `journal.rejected` entry itself.
8. **Rebuild the realm's configuration** from the last replayed `realm.applied` entry, or else the last one at or before the attested head. If the journal holds none (only possible with a gap or missing journal), the configuration starts empty and the result says `requires_apply`. Role assignments stay in the store, but a role the control plane's `realm.apply` creates starts with no assignments (§6.5), so members are given those roles again. A `realm.applied` entry for the rebuilt configuration is prepared; it is appended in step 11. **Every client secret is invalidated**, current and previous. Each client needs `client.rotate` or `mint_for` before OIDC works again.
9. **Replace every key.** Every key named in the restored data is retired at once and removed from JWKS. The signer generates a new `active` key and a new `next` key, and deletes every private key it holds for this realm that is not one of the new two.
10. **Re-anchor the journal.**
   - If the journal was complete, it simply continues.
   - If it was missing or had a gap, `admin` moves the old journal file aside as `<realm_id>.jsonl.superseded-<UTC stamp>` and starts a new journal. Its first entry is `journal.started {superseded_file, superseded_last_seq, superseded_last_hash}`. The superseded file is kept, and later replays read it (step 7).
11. Append, in one journal commit, `journal.rejected` (if any), the rebuilt `realm.applied`, and `restore.finalised`. Write the new journal head into the store and the witness, and remove the intent record. Write the configuration file. Write a new `data_generation` to the store and then to the witness, and update the witness head. Every write is fsynced. Write an audit record.

The realm becomes `ready`.

**The guarantee.** After finalise, nothing revoked, ended or narrowed before the restore is in effect, whatever the journal recorded:
- no session, refresh token, code, gate cookie, or access token issued before the restore;
- no secret delivered before the restore;
- no disabled user, removed passkey, removed client, retired or unassigned role, narrowed client or gate-route configuration, or shortened session lifetime.

If the journal was missing or had a gap, this holds only up to the journal's coverage, which the operator confirmed explicitly.

### 9.4 Upgrades and rolling the IdP back

- Store schema migrations are run by `admin` at start-up, before `front` serves the realm. Until then, `front` treats a store older than its binary as not ready and answers `503`. Migrations are forward-only, and the store's schema version is readable from the store alone (`health.realms[].store_schema`).
- **Every migration is atomic.** Each store's migration runs in one SQLite transaction, with nothing that can't be rolled back (no `VACUUM`, no file swaps), and `user_version` is set inside it. A failed or interrupted migration therefore leaves **that store** at its old schema, still openable by the old binary. The realm is then `store_not_migrated` (its generation witness is untouched), and admin retries the migration at every start. Atomicity is per store, not per upgrade: with several realms, some may have migrated before another failed. When rolling back the image, a realm whose store is at the old schema just runs. A realm whose store migrated shows `store_too_new` under the old image and needs the §9.2 restore from its pre-upgrade snapshot. The control plane decides per realm, from `health.realms[].store_schema` and `state`. Health reports a failed migration as the realm state `store_not_migrated` and the warning `migration_failed`, naming the realm and the migration's target version.
- **Before switching to a new IdP image, the control plane takes `export.snapshot` of every realm.** It never copies store files raw.
- **Rolling back to an older IdP image is a realm restore** of those pre-upgrade snapshots, per §9.2, for every realm, followed by `restore.finalise` and re-delivery of every member client's secret. The journals are never rolled back. Finalise replays everything revoked since the upgrade, so a rollback can lose sessions and changes made since the upgrade, but never revives a revocation. The control plane's rollback output says that sessions since the upgrade were ended.
- If the control plane rolls the image back without restoring, the older binary sees a store newer than itself and refuses to serve that realm (`store_too_new`). Health says so. This fails closed and is the last line of defence, not the procedure.
- A realm whose configuration uses `clients[].enrolment` or `spec.limits` can't be read by a contract-1 image. Rolling back across contract 2 is the restore above; remove both with `realm.apply` first.
- The journal format version (`jv`) changes only together with a contract version bump. An older binary refuses a newer journal clearly (`journal_too_new`) rather than misreading it.

### 9.5 Journal lines

A journal file is `journal/<realm_id>.jsonl` (one realm) or `journal/instance.jsonl` (`realm.created` and `realm.tombstoned` for every realm). Each line is one JSON object. `schemas/journal.realm_line.json` and `schemas/journal.instance_line.json` describe a line, and `schemas/journal.defs.json` holds the shared definitions. The schemas are normative for the shape of a line: the envelope (`jv`, `seq`, `at`, `origin`, `realm_id`, `event`, `subject`, `actor`, `details`, `prev`, `hash`, all required, nothing else), each event's `subject` and the `actor` and `details` shapes. A line `origin` is `front` only for the 15 events front may stage (`user.created`, `user.disabled`, `user.enabled`, `user.reinvited`, `credential.added`, `credential.removed`, `role.assigned`, `role.unassigned`, `realm_admin.granted`, `realm_admin.revoked`, `session.ended`, `signout.everywhere`, `family.revoked`, `jti.denied`, `invite.voided`). A `front` line carries `actor` `{"kind":"front"}` and `details` `{"claimed":{"at":…,"actor":…}}`: front's claims, kept as claims. Every other line is `admin`-origin.

The rules a schema can't express (also listed under `x-prose-only-rules` in `schemas/index.json`):

- **Serialisation.** A line is canonical JSON: object keys sorted by their UTF-8 bytes at every depth, no whitespace, UTF-8, one line per object, each terminated by `\n`.
- **Hash.** `hash` is the lowercase hex of `sha256(prev_hash_bytes || canonical_json(line without "hash"))`, where `prev_hash_bytes` are the 32 bytes `prev` spells in hex and the line without `"hash"` has every other member, `prev` included.
- **Sequence.** `seq` is contiguous within a file, and each line's `prev` is the previous line's `hash`.
- **First line of a realm journal.** Either `realm.created` with `seq` 1 and `prev` of 64 zeros, or `journal.started` (a re-anchored journal): its `seq` is `superseded_last_seq + 1` and its `prev` is `superseded_last_hash`. When the three `superseded_*` members are all null there is no earlier file, so `seq` is 1 and `prev` is 64 zeros.
- **First line of the instance journal.** `seq` 1 and `prev` of 64 zeros.
- **Realm.** Every line of a realm journal has the first line's `realm_id`. In the instance journal a line's `realm_id` equals its subject's `realm_id`.
- **`credential_id`.** Base64url without padding, at most 1364 characters, and a length of 1 modulo 4 never occurs.
- **`journal.started` `superseded_file`.** At most 255 bytes (the schema's `maxLength` counts characters).
- **`jv`.** The schemas describe `jv` 1. A reader that meets a larger `jv` refuses the file: the realm becomes `journal_too_new`.

## 10. Versioning

- The admin socket `v` is `1` in contract 2 as well. `health.contract` is `2`. Discovery, endpoint and cookie shapes are part of this contract.
- Any change to this document, or to any schema, is a new contract version. Boxmunge vendors a byte-identical copy and pins its sha256 to the IdP image it pins.
- The IdP refuses `v` values it does not implement.

## Changes in 2.5

Contract 2.5 adds to 2.4 and removes no field or shape.

- §6.16, §9.1: `admin` reads a store's main file to check that a `-wal` with frames beside it is the store's own (§9.2 step 3) at start-up, in `restore.finalise`, and whenever the store file or its witness generation has changed since its last successful check in this process; routine ops on a checked realm do not read it again. Until a check succeeds (the main file can't be read steadily, for example while `front` checkpoints), the realm reports `starting` and its ops are refused with the retryable `admin_starting`. Only a main file that doesn't carry the witness generation makes the realm `awaiting_finalise`.
- §6.16: a realm that is `starting` because `admin` could not check its store carries the new realm warning `store_unsettled`, whose message gives the reason (the file and the error).

## Changes in 2.6

Contract 2.6 adds to 2.5 and removes no field or shape. The store schema and the journal and witness formats are unchanged; a refresh token keeps its prefix and length and now carries its family's id and generation (§4.4 below); some `admin` lines gain `details` members, and the witness directory may also hold `admin`'s `<realm_id>.finalise-members` while a finalise is open.

- §2.3: `data/realms/` also holds `<realm_id>.sqlite-journal` beside each store: an empty regular file owned by `admin` (64103), in the data directory's group, mode 0440. It is `admin`'s placeholder and is permanent: the sticky data directory (mode 3770) keeps any other user from removing or replacing it, so no other file can take that name, and SQLite reads an empty file there as no journal. `admin` makes it before it opens a store, at start-up and whenever it is missing, so a missing placeholder never on its own makes a realm not ready. §9.2 step 3 still removes it with the store's other files when a snapshot is put back. When a realm is tombstoned, or a creation is undone, its placeholder stays until `admin`'s next start, which removes each placeholder that has neither a live realm nor a store beside it. Any other file at that name is never read as a journal. Every later release accepts the file as `admin` makes it.
- §9.2 step 3: `admin` no longer folds a `-wal` into a store at start-up (the 2.4 note on a `-wal` an earlier release left after a finalise and an unclean stop). A `-wal` with frames beside a store whose main file doesn't carry the witness generation is left untouched (apart from a resuming finalise's own changes, §9.3 steps 5–8 below): the realm is `awaiting_finalise`, and `restore.finalise` refuses with `conflict` naming the file and saying to put the snapshot back without it. Redoing the restore (§9.2) brings the realm back. Every `admin` path that opens a store, `export.snapshot` of a realm awaiting finalise and recovery of an interrupted op included, makes this check first.
- §6.16, §9.1: a check of a store's main file ends within 2 seconds. A check that fails is not repeated for 5 seconds. A check that could not finish is never a finding: only a check that completed and found another generation makes the realm `awaiting_finalise` (with `store_schema_tampered`). A schema check of the main file that fails the same way on reads at least 500 ms apart, with the file unchanged between them (device, inode, change time and length), is a completed check too.
- §6.16, §9.1: one read of a realm (`realm.status`, `realm.list`, `health`, the tick) spends at most 20 seconds on its store. A read that could not finish (over 20 seconds, a store locked by another connection, a main file that can't be opened or read for now) makes the realm `starting` with the realm warning `store_unsettled` and a reason for as long as it lasts, never `awaiting_finalise`. Once reads have kept failing for 30 seconds with no success, the new realm warning `store_unreadable` replaces `store_unsettled` (a failure more than 30 seconds after the previous one starts a new count); the realm stays `starting` and comes back by itself once a read succeeds. `export.snapshot` refuses a store that reports more pages than its main file and `-wal` can hold, each counted as its length but at most four times the disk space it takes. `admin` does not open a store whose `-wal` is larger than 256 MiB and twice the disk space of the main file: the realm reads `starting` with `store_unsettled`, whose message gives the `-wal`'s size, until it is checkpointed.
- §6.5, §6.10, §9.5: `client.rotate` with `revoke_families`, and a `realm.apply` that removes a client or its secret, revoke the client's refresh families in one step and write no `family.revoked` line per family. `client.rotate` with `revoke_families`, and an apply for each secret it removes, write one `client.secret_rotated` line whose `details` carry `families_revoked` (the count); the apply's `realm.applied` line names the clients it removes in `details.clients_removed`. Results are unchanged. Event kinds and line shapes are unchanged.
- §9.5: a disable or reinvite from the realm admin page stages one `user.disabled` or `user.reinvited` line that stands for every session, family and invite it ends, as the socket's ops do, and no `session.ended`, `family.revoked` or `invite.voided` per holding.
- §9.5: while a realm's journal is held, the flusher's flush (the one `front`'s markers drive) whose rows would all be counted waits until the newest journal line is 60 seconds old or a full batch is staged, so one `journal.refused` line covers the interval, while the tick, `journal.export`, start-up, shutdown and ops journal them at once; a repeated `user.reinvited` of one member in a commit, with no `credential.added` for them between, is counted with reason `held_user_reinvited`.
- §9.5: a plain flush of staged rows stops while free space for the journal is under 128 MiB (twice the space reserve) and leaves the rows staged; ops and recovery still commit, and recovery may release the space reserve to finish an interrupted commit. A flush checks free space and the realm's journal quota again every 16 commits, and stops after 60 seconds with the rest left staged for the next flush. A realm with nothing staged is not reported as unflushed while the space stop holds. A key change (`keys.rotate`, and the tick's key steps) whose drain of staged rows passes 60 seconds is refused with `conflict` and can be retried.
- §4.4: a code exchange removes the member's least recently used working refresh families for that client beyond 128 (an offline family is used when it is refreshed), with their tokens, at once; their tokens are refused with `invalid_grant`, as a revoked family's are.
- §1, §4.4: the 43 characters after `nbmrt_` encode the family's secret id (128 random bits, carried only in that family's tokens), the token's generation and 96 random bits. A refresh token issued by an earlier release is refused with `invalid_grant`. A token of an older generation than its family's current one is a reuse whenever it is presented outside the retry window (days later included): the family is revoked (`reuse`) as before. The retry window is the 30 seconds after a rotation; within it:
  - The rotated token presented again (a reply lost on the way back, or two refreshes at once) is a retry, served once: it gets a second token of the current generation beside the current one, not in its place. Both stay valid until one of them rotates; the other is then of an older generation.
  - The rotated token presented again after its one retry was served is refused with `invalid_grant`: nothing is issued and the family stays live.
  - The other token of a generation, presented after its sibling rotated, is refused with `invalid_grant`: nothing is issued and the family stays live.
  - After the window, both of these are a reuse and revoke the family. So several tabs waking at once, or a tab and a retry after a lost reply, never end the family; a copy of a token gets at most the one retry; and a token that comes back after the window still ends the family.
  - `front` keeps a family's current token, a retry's token beside it and the previous generation's token: at most three rows per family, however often it refreshes. A token of a newer generation than the family's, or of its current generation with another value, is refused with `invalid_grant` and revokes nothing. `/revoke` with any token of the family (older generations included) revokes it. A rotation whose token is not delivered is still undone, so the client's retry with the same token is served; when a retry's token was already delivered beside it, only the undelivered token goes and the family stays live.
  - Apps should run one refresh at a time per session and keep the refresh token in storage that every tab or worker of the app shares, because a token that comes back after the window ends the family.
  - Limit: when a copy of a token takes the one retry and rotates its token first, the app's own token of that generation, presented within 30 seconds of that rotation, is refused without ending the family; the family ends once the app's token comes back after the window. An app that drops its token after `invalid_grant` and signs in again leaves the family to expire.
- §6.16, §9.1, §2.3, §6.9, §6.23: a realm's start-up work that fails with an error never ends `admin`: the realm reports what its files read as (`store_not_migrated`, an unfinished operation that is retried, a flush that is retried), as before. Start-up work that fails before `admin` serves no longer ends it either: it binds its socket and runs the work again every 60 seconds, with every realm `starting` and the reason in `admin_starting`, as after a start that serves first. While one realm's own start-up step runs (`migration`, `recovery` or `flush`), nothing else works on the stores (the flusher, the tick and recovery's retry start once the start-up work is done, and reports read no store until then), and `/run/niobiumm/admin/starting` holds the one line `doing <step> <realm_id> <ends>`, where `<ends>` counts the starts in a row before this one that ended during that same step (`0` or `1`). At every other moment of the start-up work the file is empty, so an empty `starting` left after `admin` ended means it ended outside any realm's step, which charges no realm. A stop ends the start-up work before it removes the file. A start that ends without a stop during a realm's step charges that step once; the next start serves first and runs it again, and the step finishing clears the count. A second end in a row during the same step of the same realm sets the realm aside: it reports the new state `start_up_failed` and the new realm warning `realm_start_up_failed`, which names the step; `admin` does no work on it (no start-up work, tick, recovery or flush, and reports don't open its store); the registry gives it `awaiting_finalise`, so `front` shows its maintenance page and stages nothing new for it, while what it already staged stays; its ops other than `restore.finalise` and `realm.tombstone` are refused with `realm_not_ready`. `realm.retry_start_up` (new op, §6.23) releases every realm set aside, and `admin`'s next start runs its start-up work again. `realm.tombstone` on such a realm drops its unfinished operation's record first. `restore.finalise` on it ends an interrupted finalise left open there and starts from the checks only once a snapshot is put back (the realm reads `awaiting_finalise`); otherwise it refuses with `conflict`, keeps the record, and names `realm.retry_start_up`, after which the next start's recovery finishes it. `start_up_failed` is not a passing state: the other realms come up as usual and `starting` ends once their work is done. A realm is set aside for as long as the run directory keeps /run/niobiumm/admin/set-aside (a tmpfs clears it at reboot), which holds one `aside <step> <realm_id>` (or, once released, `retry <step> <realm_id>`) line per realm. With every realm-step crash charged twice, a control plane that starts `admin` again after each unclean end needs at most two starts per realm, plus one, before no realm is `starting`. The control plane never writes either file.
- §6.23, §9.1, stopping and restarting `admin` (it is stopped with SIGTERM, then SIGKILL after the stop timeout):
  - A stop during start-up work first rewrites `/run/niobiumm/admin/starting` as `stopping`, followed by the step it interrupts if one runs (`stopping <step> <realm_id> <ends>`), then, when this start carries a count of one for a step other than that one, `carry <step> <realm_id>` naming it (for example `stopping migration <realm_id> 0 carry flush <other_realm_id>`, or `stopping carry flush <realm_id>` between steps), before anything else. The work then ends, `admin` waits for the store work it already started, and removes the file. A SIGKILL that lands before that, however slow the step, leaves `stopping`, which charges no realm and changes no count: a count of one that a step had stays, whichever step the stop interrupted, if any, until that step finishes or a stop finishes (a finished stop removes the file, and with it the count). So stopping `admin` any number of times during one slow migration never sets a realm aside.
  - After `admin` ended, `starting` reads: absent when it was not in its start-up work (a clean stop, or an end after the work was done); empty when it ended during the work outside any realm's step (charges no realm); `doing <step> <realm_id> <ends>` when it ended without a stop during that realm's step (charged once at the next start, which serves first); `stopping …` when a stop was cut short (charges nothing). `admin`'s exit code: `0` after a stop it finished (the file is then absent); `1` when it refused to start or failed while serving, with the reason on stderr (a box-wide condition; a file left by an earlier start is unchanged, since `admin` empties or creates `starting` only as its start-up work begins); `134` for a crash (a panic aborts); `137` when killed (the stop timeout, or the kernel's out-of-memory killer). `admin` does the counting itself at its next start; a control plane only reads the file to report.
  - `realm.retry_start_up` runs nothing in the serving `admin`; the next start runs the released realms' work with a fresh count of two. It is idempotent: `retried` lists every realm set aside, those already released included, and `{"retried": []}` means there is nothing to restart. Calling it again changes nothing more: the next start drops the released lines before it reads `starting`, so each released realm runs with a fresh count of two.
  - While start-up work runs, `realm.retry_start_up` is refused with `admin_starting`, like every op other than `ping`, `health`, `realm.list` and `realm.status`, because the start-up work rewrites the set-aside file.
  - Every release from contract 2.6 on reads the `aside` and `retry` lines any other such release wrote, so a realm released before `admin`'s image is changed runs its start-up work at the new image's first start.
  - A line of the set-aside file that `admin` can't read is ignored, with a line on stderr, and the next rewrite of the file drops it: the realm it named is not held aside, and its start-up work runs again with a fresh count.
  - The counts live in the run directory and survive any number of unclean ends, and stops cut short, until a reboot clears it, so a control plane may stop starting `admin` (after two starts per realm, plus one, or a time limit) and start it again later: the counts and set-aside realms carry on from where they were. A stop that finishes removes `starting`, and with it a count of one; set-aside realms stay.
  - `restore.finalise` (when it succeeds) and `realm.tombstone` on a set-aside realm remove its line from the set-aside file, released or not.
- §6.17, §9.3 check 3: `snapshot.taken` records in its `details.content` a digest of the copy's members (id, user handle, state, realm-admin flag), passkeys (owner, credential id, key) and role assignments. Finalise places a store at such an entry only while the store holds those rows; otherwise it refuses with the new error code `snapshot_changed` at `/args/realm`, whatever `accept_journal_gap` and `replay_until_seq` say, and the `fix` says to put the snapshot back as exported (§9.2 step 3). Entries without `details.content` place a store by generation and head as before. An entry whose `details.content.v` is another digest version (written by a newer release) can't be checked: finalise refuses with `conflict` at `/args/realm` and names the version. Finalise also seals only a store that still holds the rows check 2 read, and, once steps 6–7 committed, the rows they left: rows added while it runs end it with `snapshot_changed` (its intent goes; put the snapshot back as exported and run it again). `admin` keeps the two digests in `witness/<realm_id>.finalise-members` (lines `checked <hex>` and `replayed <restore_epoch> <hex>`) while a finalise is open; an earlier release ignores the file, and a finalise resumed without it is not sealed.
- §9.3 step 6: the reset also clears the store's attested head, so a store an interrupted finalise has reset is never placed again by a later one; put the snapshot back to finalise again.
- §9.3 step 7: every replay skips each `front`-origin access-granting entry inside an earlier cut's window (after its `after_seq`, before its `journal.rejected` entry), listed or not. A cut lists at most 65,536 seqs explicitly.
- §9.3 steps 5–8: a finalise interrupted at or before `replayed`, or during its sealing commit, resumes from its recorded step also when its own changes are still in the store's `-wal`: while the store's main file still carries the generation check 2 recorded and the state the `-wal` holds carries it or the generation the seal writes, `admin` checkpoints those changes into the store in place. Any other `-wal` is left untouched and the resume ends the finalise as before.
- §9.3 step 8: a rebuilt configuration that names a gate host another realm holds, or whose auth host another realm uses as a gate host, is not written: `restore.finalise` refuses with `conflict` at `/args/realm`, naming the host and the realm, and the finalise stays open to resume once that realm lets the host go. `admin` does not retry it by itself (a start of `admin` tries it once): run `restore.finalise` again with the same arguments once the host is free.
- §6.5, §9.3 steps 7–8: a role that a replayed `realm.applied` creates starts with no assignments, as in the live apply and in the recovery of an apply interrupted before its commit. The 2.4 rule holds after a `requires_apply` finalise as well.
- §6.8, §6.11, §6.5: purging a role (`realm.prune`, and its replay and recovery) also removes it from every pending invite and enrolment, which keep their other roles. `realm.apply` that creates a role is refused with `conflict` at `/args/spec/roles` while the host clock reads earlier than the realm journal's last entry.
- §3.3, §7: `front`'s refusals of a request before its handler, beyond 2.4's: a `GET` or `HEAD` that carries a body gets `400`. Each address's requests with a body have their own share while the body is read, 8 at once and 8 waiting; a token, revocation, enrolment or userinfo `POST` then moves to its address's share of 16 (16 waiting) until its client authenticates, so apps behind one address keep that room for their back channel. An IPv6 source also counts under its `/48`: at most 16 requests with a body (16 waiting), 32 other requests (32 waiting) and 48 gate checks, discovery and JWKS requests (48 waiting) at once for all its `/56`s together, and 1 MiB of answers waiting to be written. One realm's admin pages hold at most 1 MiB of answer bytes between them, reserved or waiting to be written; a further admin page load of that realm gets `503` with `Retry-After: 1` and `front` logs `realm_answers_full`. Only the part of an answer `front` still holds counts against these figures. The 30 seconds an answer may wait on a peer that stops reading cover the whole answer. Every refusal here is `503` with `Retry-After: 1` (`temporarily_unavailable` on the token, revocation, enrolment and userinfo endpoints) unless stated.
- §6.5 (`ceremonies_per_ip`, `ceremony_starts_per_ip_per_min`): at `ceremonies_per_ip`, a new anonymous ceremony replaces the address's oldest live anonymous one instead of being refused. A signed-in member's reauthentication and passkey-add starts count against `ceremony_starts_per_ip_per_min` per member, not per address. When the process's in-memory rate counts have no room for a new key, the request gets `429`. `/enrol` answers `503` with `realm_not_ready` (retry) when the client entry or a named role changed while the enrolment was being written.

## Changes in 2.7

Contract 2.7 adds to 2.6 and removes no field or shape. The `starting` and `set-aside` formats are unchanged.

- §1, §4.4 (refresh tokens): the retry window covers only the family's latest rotation; a token two or more generations older than the current one is a reuse at any time, within 30 seconds of its own rotation included. A request whose clock reads earlier than the latest rotation (two refreshes at once that reach the store in the other order, or the host clock stepped back), by less than 30 seconds, is within the window; one that reads 30 seconds or more earlier is outside it, so a rotation stamped while the clock ran ahead keeps no token in the window for as long as that lasts.
- §2.3: `/run/niobiumm/admin` is a bind mount of a directory on the host's tmpfs (below the host's `/run`), owned by 64103 with mode 0700. Its contents survive the `admin` container being stopped, removed and recreated, and are gone after a host reboot or power cut; so a realm set aside stays set aside across restarts of `admin` until `realm.retry_start_up` and a restart, `restore.finalise` or `realm.tombstone`, or a host reboot. §2.2's "no tmpfs" is unchanged: no container mounts a tmpfs of its own (one would empty the directory at every stop). `deploy/prepare-mounts.sh` takes the directory as a second argument and refuses one that is not on a tmpfs below `/run`; `deploy/compose.yaml` binds it from `NBM_ADMIN_RUN_DIR`. The directory itself goes at a reboot, and `admin` can't start while its bind source is missing, so the host makes it again at every boot before the containers start: the deployment does this with `deploy/tmpfiles.d/niobiumm.conf` (systemd-tmpfiles) or `deploy/prepare-mounts.sh --run-dir <dir>`, which makes only that directory and leaves one already there as 64103:64103 0700, contents included.
- §3.3, §7: the admin pages of every realm together hold at most 1.5 MiB of answer bytes, reserved or waiting to be written; a further admin page load gets `503` with `Retry-After: 1` and `front` logs `admin_answers_full`. The last 512 KiB of the 2 MiB is only ever taken by requests that reserve nothing, so admin pages never cause `503` for sign-in, token, JWKS or gate requests.
- §4.4 (refresh tokens): under the 2.6 limit (a copy of a token takes the one retry and rotates first), nothing is recorded about the copy (no `token.reuse_detected` or `family.revoked` line, and no journal line) until the app's own token comes back after the window and ends the family.
- §4.4 (refresh tokens): for the limit of 128 working families per member and client, a family's last use is its latest rotation, or its creation before its first refresh, for offline and session-bound families alike, so a session-bound family that is being refreshed is not removed before unused ones.
- §4.4 (refresh tokens): when a rotation and a retry of the same token both go undelivered and the rotation is undone first, undoing the retry puts back only the presented token; the other token of that generation and the previous token are not restored (undone in the other order, all of them are). An app holding one of those tokens gets `invalid_grant` and signs in again.
- §6.3, §6.17: the new error code `store_settling` (`field` = `/args/realm`, retryable) is how `export.snapshot` refuses a store that reports more pages than its files can hold (§6.16, §6.17 bullet below); nothing was copied. A control plane retries it up to 3 times, 10 seconds apart, and if it is still refused tells the owner; the `message` and `fix` say so. Callers match the code, never the message text. `audit.export` never returns it.
- §6.5: corrects the 2.6 sentence on in-memory rate counts. A request with a new key gets `429` only when the process's in-memory rate counts have no room for it (`front` logs `rate_memory_full`). When one realm's count for a limiter is full and every key it holds is at its limit, those keys stay refused until their window ends, and a request with a new key is let through uncounted; `front` logs `rate_table_capped`, naming the realm and the limiter, at most once a minute. For the three limiters whose requests write to the store (ceremony starts, authorize and the gate callback), a request from an address with a new key is instead counted in one of 256 shared counts the realm's limiter keeps, chosen by a hash of the address's network (its IPv4 `/24` or IPv6 `/48`), each of a sixteenth of the request's limit a window (at least 1), and gets `429` past it until the window ends. A network shares its count with the other networks that hash to it, so the networks of one source reach only a few of the counts, and a full count refuses new addresses of every network that hashes to it; together the counts admit at most about 16 times the limit (at least 256) more requests a window. A request counted only under a member's key (authorize's count of the codes a member is issued, a signed-in member's ceremony starts) is let through uncounted, as for the other limiters. Ceremony starts, authorize and the gate callback count a request under its address key (the IPv4 address or the IPv6 `/64`) and its network key (the IPv4 `/24` or the IPv6 `/48`), the network key at four times the limit, together or not at all, so a request its network count refuses uses up nothing of its address count; an IPv4-mapped IPv6 address counts as its IPv4 address. Filling a realm's count for one of these limiters so takes about 164 networks, and reaching nine in ten of its shared counts about 600 more: a client spread over that many separate networks can still use up a realm's shared counts for new addresses for the rest of the window, a flood of the scale that loads the whole server, which per-realm limits are not meant to absorb.
- §6.9, §6.23: `realm.tombstone` on a realm set aside at start-up, or whose finalise waits for a host (§9.3 step 8), moves the unfinished operation's record aside as `witness/<realm_id>.intent.retiring` instead of removing it, and removes it, with `<realm_id>.finalise-members`, in the tombstone's clean-up. A tombstone refused before its commit point, or undone at the next start, puts the record back; a start of `admin` also puts back a live realm's `<realm_id>.intent.retiring` that has no `<realm_id>.intent` beside it. A tombstone that stopped before its commit point on a realm still set aside at the next start is undone by the next `realm.tombstone`, which runs again with the record still aside. Earlier releases ignore the file. A finalise that waits for a host is reported in `intent_open` and in the `conflict` of the realm's other ops with the host and the realm holding it, and is not retried automatically.
- §6.16, §6.23: the `realm_start_up_failed` warning, the refusal of a set-aside realm's ops and `admin`'s start-up log say that an end includes `admin` being killed, by the box running out of memory too; to free memory first; and that if `admin` was killed (exit 137, usually its memory limit), to raise its memory limit before `realm.retry_start_up` and a restart.
- §6.16, §9.1, §9.2 step 3: a checkpoint cut short (a crash or power loss while SQLite copies `-wal` frames into the main file) is not a finding. While a `-wal` with frames is beside a store, a main file that fails its schema check, or can't be read steadily, is not judged alone: when its `meta` row (read from the file, or from page 2 when SQLite can't read the file) carries the witness generation, `admin` opens the store keeping its `-wal`, which checks the store with its frames, finishes the checkpoint and checks the main file again; a `meta` row that can't be read makes the realm `starting` with `store_unsettled` (then `store_unreadable`), never `awaiting_finalise`. This corrects the 2.6 sentence that counted a schema check failing on reads 500 ms apart as a completed check: it is one only when no `-wal` with frames is beside the store, or when the store with its frames fails too. A finalise that resumes also finishes its own checkpoint when the cut left the main file carrying the generation its seal writes.
- §6.16: `store_unreadable` replaces `store_unsettled` once reads have kept failing for 30 seconds with no read finishing in between, however far apart the failed reads are (a control plane that reads every few minutes sees it too). This replaces the 2.6 sentence "a failure more than 30 seconds after the previous one starts a new count".
- §6.16, §6.17: the store's size is measured as the bytes of its files that are not holes (`SEEK_DATA`/`SEEK_HOLE`), not the disk space they take, so filesystems that compress (ZFS with lz4 or zstd) or count space late measure a store by what it holds. `export.snapshot` refuses a store that reports more pages than its main file and `-wal` can hold, each counted as its length but at most four times the data it holds, with `store_settling` (retry; it names the sizes), never as a store that failed its integrity check. `admin` does not open a store whose `-wal` is larger than 256 MiB and twice its main file's data. The measure reads at most 4,096 extents of a file and counts the rest of it as data for `export.snapshot`'s bound and as no data for the `-wal` bound, so a main file of many holes never lifts the `-wal` bound; it refuses, without reading it, a name that is not a regular file. This replaces "at most four times the disk space it takes" and "twice the disk space of the main file" in 2.6.
- §6.17, §9.3: rows added to the put-back store between finalise's last check and its sealing commit end the finalise with `snapshot_changed` and remove its intent, on a resume as on a first call (it was `internal` before). Any other store under the seal still ends it with `internal`.
- §6.23, §9.1: a `starting` or `set-aside` file that can't be written never stops `admin`'s start-up work and never ends `admin`. A step whose note can't be written runs unnoted (the file is emptied, or removed when it can't be), so an end there charges no realm; a realm whose two ends set it aside is held aside in that start when the set-aside file can't be rewritten, and the reason is on stderr. Ops that remove access stay available.
- §6.23, §9.1 (correcting 2.6): a stop that finishes removes `starting` and drops a carried count of one; only an unclean end, or a stop cut short, keeps it. The two 2.6 sentences that said a count survives any stop now say so. A stop that cuts start-up work short keeps `starting` as `stopping …` until its final flush is done, then removes it, so an end during that flush charges no realm and keeps the count. A stop after start-up work has finished does not wait for store work in progress (an export, say) before its final flush.
- §6.23, §9.1: `docker stop` or `docker rm` of an `admin` container that has already exited writes nothing (no process runs to receive a signal), so the `starting` and `set-aside` files and the count they carry stay as that exit left them. Only a `SIGTERM` that a running `admin` receives and finishes is a clean stop.
- §6.23, §9.1: `admin`'s exit code is also `1` after a stop it finished whose final flush did not complete for some realm; stderr names those realms, and their staged events stay for the next start's flush.
- §6.23: a start of `admin` drops the set-aside line of a realm that is no longer live (tombstoned) whose clean-up finished (no `witness/<realm_id>.intent` is open) or whose open intent record is later than the set-aside file and not later than the current time (a `realm.tombstone` run on the set-aside realm, whose clean-up recovery then finishes), and of a realm a `restore.finalise` sealed after the line was written (its witness generation file's time is later than the set-aside file's and not later than the current time), when `admin` ended before it removed the line itself. A realm no longer live whose open intent record is older than the set-aside file (the clean-up whose recovery set it aside) stays set aside, as its `realm_start_up_failed` instance warning says, until `realm.retry_start_up` and a restart of `admin`. A `realm.tombstone` on a set-aside realm that fails after its commit point (the signer can't drop the keys, say) also releases the realm, so `admin`'s tick retries the clean-up.
- §6.23: a release before contract 2.6 ignores the set-aside file. After a rollback to such a release and a later upgrade, a realm set aside before the rollback is still set aside, unless that release finalised or tombstoned it (previous bullet), until `realm.retry_start_up` and a restart of `admin`, or a host reboot.
- §6.23, §9.3: `restore.finalise` on a realm set aside at start-up ends an interrupted finalise left open there only when a snapshot was put back again since (the store's `meta` row carries neither the seal's new generation nor the generation check 2 recorded with that finalise's restore epoch); otherwise it refuses with `conflict`, keeps the record and names `realm.retry_start_up`. This corrects the 2.6 parenthesis "(the realm reads `awaiting_finalise`)", which holds for the whole of an open finalise. On a set-aside realm whose files read as ready, its `conflict` names `realm.retry_start_up` and a restart of `admin`.
- §6.23: `health` lists each realm set aside at start-up that is no longer live (its tombstone, or the undoing of its creation, was being finished) as an instance warning `realm_start_up_failed` (a code `health`'s schema now also allows among its instance warnings) naming the realm id and `realm.retry_start_up`. That instance warning carries the realm's id in a `realm_id` member, which no other instance warning has. Each realm set aside is reported once: one that is still live (listed by `realm.list`) carries `realm_start_up_failed` in its own realm warnings only, never as an instance warning. The registry gives `front` the realms `admin` holds aside, including one held aside in a start whose set-aside file could not be written.

## Changes in 2.8

Contract 2.8 adds to 2.7 (the new error codes `store_too_large` and `export_too_slow`, the new realm warnings `store_near_export_limit` and `store_export_slow`, the new instance warning `admin_run_dir_refused`, and a new run-directory file `ends`) and removes no field or shape.

**Export and store checks.**

- §6.16, §6.17: `export.snapshot` copies a store of at most 4 GiB (its page count times its page size, as SQLite reports them inside the copy's read transaction). How the cap compares with a realm's own size, roughly: the tables a realm's limits bound stay under 1 GiB at their largest settings (200,000 ceremonies of at most 2 KiB, about 400 MiB; 200,000 live enrolments of a few hundred bytes, about 100 MiB; 50,000 rate buckets, about 5 MiB). Members are counted by what `member.list` answers for, at most 10,000. Each holds at most 64 sessions of about 300 bytes (about 19 KiB) and a few passkeys and role grants (a few KiB). Each also holds refresh families of about 500 bytes with their at most three tokens, up to 128 per client and 32 clients; a member with a few working families on each client holds about 64 KiB. Together that is about 0.85 GiB for 10,000 members. Clients (32), roles (64), gate routes (256) and the configuration copy are small. The journal is a separate file (its quota does not count here). That leaves more than 2 GiB for the audit history. A sign-in's audit row takes about 216 bytes of store once checkpointed (measured), so the full 4 GiB holds about 19.9 million sign-ins, and the 2 GiB left beside the bounded tables about 10 million: 10,000 members signing in twice a day for well over a year. The audit history is never purged, so it is the one part of a store that grows without a limit. A store past the cap by legitimate growth (a very large realm after years of sign-ins) cannot be exported; nothing in 2.8 trims the audit history. Otherwise a store reaches the cap only when its files inflate its page count (holes read as zero pages). Every refresh cap reached at once (128 families on each of 32 clients for each of 10,000 members) would pass the cap, but no realm reaches that through ordinary use. A larger store is refused before anything is copied with the new error code `store_too_large` (`field` = `/args/realm`, not retryable: a retry is refused the same way), whose message names the store's size in bytes and the cap. 2.7 said the store's size is measured as the bytes of its files that are not holes (`SEEK_DATA`/`SEEK_HOLE`, at most 4,096 extents) and that `export.snapshot` refuses a store reporting more pages than its main file and `-wal` hold, each counted as its length but at most four times the data it holds; that measure is gone. Filesystems that compress (ZFS with lz4 or zstd) or count space late need nothing special: nothing measures disk space or data.
- §6.1, §6.17: `export.snapshot` has 100 seconds from the request's arrival for all of its work: waits for the realm's lock and a store thread, its checks, the flush ahead of the copy, putting a put-back store in WAL mode, the copy, the copy's digests, the `snapshot.taken` commit and publishing. The control plane's client timeout for `export.snapshot` is at least 120 seconds; this replaces the 45 seconds of 2.4 (§6.1 now says so), and the answer always comes before that. The copy is read from one read transaction of the store, in steps of 256 pages, so `front`'s writes during the copy neither restart nor block it. Work that waits on others answers `store_settling` (retryable, the 2.7 advice stands: up to 3 times, 10 seconds apart, then tell the owner): the realm's lock or its checks not reached in time, the flush ahead of the copy not done in time, a realm that changed while its store was copied, or `admin` stopping. A copy, or a step after it (the digests and the rows journaled ahead of `snapshot.taken`), that has not finished by then is stopped, its partial file removed, and the op answers the new code `export_too_slow`. A journal commit is never stopped part way: the deadline is asked between commits. To finish within 100 seconds, a 4 GiB store needs about 90 MB/s of reads on the data disk (the copy reads the store, and the copy's SHA-256 reads the copy back) and 45 MB/s of writes; a 1 GiB store about 22 MB/s of reads and 11 MB/s of writes. A page cache that still holds the copy saves the second read. Nothing is kept on any refusal. `store_settling` (§6.3) therefore no longer means that the copy did not finish in time; 2.7's "more pages than its files hold data for" no longer occurs, and a store past the cap answers `store_too_large`.
- §6.1, §6.17: `export.snapshot` holds the realm's lock (§6.1: one mutating op at a time per realm) and the journal only for the flush ahead of the copy and, after the copy, for `snapshot.taken` and publishing. Once the copy's read transaction holds the store it copies, both are let go: the realm's other ops, the flush and `front`'s sign-ins and staging go on while the store is copied, and nothing they write is in the copy. The copy still attests the head the flush returned, and `details.content` is the digest of the copy itself. `snapshot.taken` is journaled once the lock is taken again, after checking that the realm is the one copied (the same store generation, still `ready`, no open intent, the journal not replaced); a realm that changed is refused with `store_settling`. Other entries may therefore come between the attested head and the copy's `taken_seq`: the copy holds nothing written after its attested head, so placing it by `taken_seq` (2.4) stays on the safe side, and replay from the attested head applies those entries. 2.7 held the realm's lock for the whole copy.
- §6.3, §6.17: the new error code `export_too_slow` (`field` = `/args/realm`) is how `export.snapshot` refuses a copy that ran out of its 100 seconds, in the copy or in the steps after it. The message names the store's size in bytes and the rate the copy reached. Nothing was kept. Retrying in the same run does not help, since the data disk is slower than the store's size needs: tell the owner, who backs up the data volume as a whole for that realm or gives `admin`'s data a faster disk.
- §6.16 (`health`): the new realm warning `store_export_slow` is raised when the realm's last `export.snapshot` ran out of its 100 seconds (`export_too_slow`) or finished after more than half of them (50 seconds); its message names the store's size in bytes, how long the export took and the rate in MB/s. An export of the realm that finishes within half the time clears it. `admin` keeps it in memory only: a restart of `admin` clears it until the next slow export.
- §6.17, §6.23: a stop (`SIGTERM`) during `export.snapshot` ends the copy at its next step and removes its partial file; the op answers `store_settling`. `admin` waits up to 5 seconds for running exports before its final flush, within its stop time, and charges no realm (an export is not start-up work). A client that disconnects during an export does not end it: the op still ends by its deadline, and a copy that does not finish leaves no partial file in the export directory.
- §6.17, §9.2: in `awaiting_finalise`, a put-back store not in WAL mode is measured (page count times page size, read by SQLite under `admin`'s read guard) before it is put in WAL mode, and one past 4 GiB is refused with `store_too_large` before anything copies it.
- §6.16: `admin` does not open a store whose `-wal` is larger than 256 MiB and twice the main file's length, counting at most 4 GiB of that length. 2.7 said "twice its main file's data". Both sizes are read from the file names alone (`lstat`).
- §6.16, §6.17, §9.2: a store whose `meta` table is not rooted at page 2 fails its checks, like a store whose schema differs: every store has it there, since `meta` is the first table its schema creates. A store's `meta` row read without SQL (for a checkpoint cut short, §6.16) comes only from page 2, and only from a main file whose header declares no reserved bytes at the end of each page. `admin` runs no SQL against the store's tables for that read. When SQLite can read the main file's schema, the schema must root `meta` at page 2 and page 2 must hold the row; otherwise the store's `-wal` is left as it is and the 2.7 finding stands. Page 2 alone answers only when the schema can't be read. 2.7 read the row with SQL first, falling back to page 2 when that read failed.
- §6.17: the copy is read with `admin`'s own connection settings. Once closed, it is checked again as `admin` reads a store's main file: its checks pass, its `meta` row carries the new generation, and page 2 holds the same row. A copy that fails this is not published (`conflict`, as for any copy that fails its checks).
- §6.3, §6.17: the new error code `store_too_large` (`field` = `/args/realm`) is how `export.snapshot` refuses a store past the 4 GiB it copies up to. It is permanent: retrying does not help, and the owner backs up the data volume as a whole for that realm instead. The message names the store's size in bytes and the cap.
- §6.16 (`health`): the new realm warning `store_near_export_limit` is raised once a store holds three quarters of that cap (3 GiB) or more, measured as `export.snapshot` measures it: page count times page size, as SQLite reports them when `admin` reads the store (frames not yet checkpointed included, holes in its files not counted); its message names the size in bytes and the cap.
- §6.17, §9.5: the flush that `export.snapshot` runs before its copy is a plain flush: it journals staged rows only while free space for the journal stays at or above the flush stop (twice the space reserve) and never releases the reserve. If rows stay staged for want of room, the op answers `conflict` (retry once there is room) and nothing is exported. Only the `snapshot.taken` commit may use the reserve, as any op's commit may, and rows staged ahead of it (those staged while the store was copied) follow the op rule below. 2.7 said `export.snapshot` flushes every staged row first.
- §2.3: a directory at `<realm_id>.sqlite-journal` is removed by `admin` when it is empty and replaced by the placeholder; one with entries makes the store be refused as failing its checks, like any other file at that name, instead of the realm staying `starting`.

**Admin ops and the journal.**

- §6.16, §9.5: an admin op journals the rows staged ahead of its own lines only while free space for the journal stays at or above the space reserve's size (64 MiB, whether or not the reserve file is still there). If more than one batch (256 rows or 256 KiB) would still be waiting ahead of it, the op is refused with `conflict` (retry once there is room) and the rows stay staged for the next flush, so the reserve is never spent on them. Free space is measured again before each batch, so rows staged while the op ran follow the same rule. 2.3 and 2.7 said ops still commit under the floor and the flush stop; that still holds unless such a backlog waits on a filesystem with less than 64 MiB free beyond the reserve.
- §6.9: a `realm.tombstone` whose `realm.tombstoned` line reached `instance.jsonl` but could not be synced answers `internal` and keeps `witness/<realm_id>.intent`. The next start of `admin` finishes the tombstone if the line is in the file and undoes it if not; until then the realm's mutating ops are refused as for any open intent.
- §6.5, §6.9: `admin` syncs `instance.jsonl` as it opens it at start, before anything is decided from its lines. When that sync fails, a creation or tombstone whose intent is still open is not finished or undone (it is retried, its ops refused as for any open intent, and the log says why), and no realm is created or tombstoned, until a start syncs the file. A creation or tombstone refused because an earlier append to `instance.jsonl` could not be synced is undone at once, as its line was never written.
- §6.16, §6.17, §9.2: `admin` reads a store's main file outside SQLite (the header of a put-back store, its copy into WAL mode, the `meta` row from page 2) only while it has no connection open on that store, and opens none on it meanwhile; it waits up to 2 seconds for its own connections to close. When they don't, the read is not made: a check reads the store again at its next pass, and `restore.finalise` of a realm set aside answers `realm_not_ready` (retry in a few seconds; nothing was changed) where it would otherwise have had to judge whether a snapshot was put back again.
- §6.5 (`realm.apply` creating a realm): a creation whose `realm.created` line reached `instance.jsonl` but could not be synced answers `internal` and keeps the realm's keys, files and `witness/<realm_id>.intent`. The next start of `admin` finishes the creation if the line is in the file and undoes it if not. 2.7 undid the creation at once, even when the line might be on disk.
- §6.1, §6.20: `restore.finalise` has no deadline, and its time grows with the store's size (its checks read the whole store, then it replays the journal, migrates and checkpoints). The control plane should allow it at least 15 minutes; this replaces the 45 seconds and the "up to 30 seconds" of 2.4 and §6.1. It holds the instance configuration lock for its whole run, so for that long `realm.apply` (including the one that creates a realm), `realm.tombstone` and `restore.finalise` of other realms wait for it, and so do the parts of `admin`'s own work that take that lock: the tick's registry rebuild (the rest of that tick waits with it), the roll-forward of an interrupted op, and start-up work retried by `realm.retry_start_up`. Reads, `export.snapshot`, `journal.export` and member ops do not wait. A caller whose timeout is shorter than such a wait may give up on an op that still runs afterwards: it should read the outcome (`realm.status`, `realm.list`) before sending the op again.

- §6.16, §6.17, §9.2 (adding to the bullet on reads outside SQLite above): while `admin` reads a store's main file outside SQLite (the copy of a put-back store into WAL mode can take minutes), an open of that store by `admin` waits at most 2 seconds, then is refused for a retry instead of waiting for the read to end: a report reads the realm as `starting` with `store_unsettled`, and an op answers `realm_not_ready` with a fix that says to retry in a few seconds (it was `internal`).
- §6.16, §9.1 (correcting the 2.6 bullet "one read of a realm spends at most 20 seconds on its store"): `health`, `realm.list` and `realm.status` spend at most 6 seconds together on the realms' stores, so they answer within 8 seconds whatever holds a store; one realm's read takes at most 5.5 seconds of the time still left (past a store's own longest wait, 5 seconds for a lock), and each report starts one realm further on in its reading order, after the realms the last report did not read in time, so neither slug order nor a slow store keeps a realm unread from one report to the next. A store whose own wait runs out (a lock held past 5 seconds, a main file held past 2 seconds) within its read's time is a store fault: `store_unsettled`, counting toward `store_unreadable`. A read with less time left than its store's own wait is classed by the report's time; the next report reads that realm first, so with several faulty stores a realm's warning can alternate between `store_unsettled` and `store_not_read_in_time` from one report to the next, while its `store_unreadable` clock keeps running. A single store whose read takes more than 5.5 seconds reads as not read in time. A realm whose read the report's time cut short reads as `starting` in that report only, with the new realm warning `store_not_read_in_time` in `health` (not `store_unsettled`): it says nothing about the store, the realm's ops are not affected, and it never counts toward `store_unreadable`. `realm.status` and each `realm.list` row carry the new field `starting_reason`: null unless `state` is `starting`, then `admin_starting` (start-up work runs), `store_not_read_in_time` or `store_unsettled` (the store could not be read for now); it is optional in the schemas, since answers of earlier releases lack it. A caller detects start-up by `health`'s instance warning `admin_starting` (or `starting_reason`), never by `state` `starting` alone. A read that ran out of time keeps its read slot until its store work has stopped, so reads never take every store thread. The tick's reads keep 20 seconds each.
- §6.17: `export.snapshot` of a realm awaiting finalise holds the realm's lock for its whole copy, so a `restore.finalise` or another export of the realm waits for it (within its own deadline) instead of finding the store held. At most two `export.snapshot` ops run at once across all realms, so their copies never take every store thread; a third waits within its 100 seconds and answers `store_settling` if neither ends in time. An export holds no copy turn while it waits for its realm's lock, and no lock while it waits for a turn, so exports waiting for a realm locked for long (its `restore.finalise`) don't hold up other realms' exports. When the op runs out of time after its copy (taking the realm's lock again, or its checks), it answers `export_too_slow` if the copy and its digests used half of the 100 seconds or more, and `store_settling` otherwise; `health` raises `store_export_slow` either way.
- §6.20, §9.3 check 2: the store's integrity check (`PRAGMA integrity_check`, in `restore.finalise`'s checks and in its copy of a put-back store into WAL mode) may run for up to 10 minutes, far past the 120 seconds any other statement of `admin` may run. One that runs out of time, in the checks or in the copy into WAL mode, answers `export_too_slow` at `/args/realm` naming the store's size and the time it ran, and changes nothing; it never reads as a damaged store or as `internal`. In `export.snapshot` of a realm awaiting finalise, the copy into WAL mode cut by the export's 100 seconds answers as any export out of time (`export_too_slow` in the export's words, and `store_export_slow`), and one cut by a stop answers the stop's refusal.
- §6.20, §6.23, §9.3: a stop (`SIGTERM`) during `restore.finalise` ends it within the stop time. Its statements and its copy into WAL mode stop at their next check, no further step starts, and the op answers `internal` saying `admin` is stopping. Steps already done stay done and its `witness/<realm_id>.intent` stays, whichever step the stop met (the migration included: an interrupted migration is answered as the stop, never as a store that can't be migrated), so the realm stays `awaiting_finalise` and the next call with the same arguments goes on from there; a stop before the intent is written leaves nothing, and the next call starts from its checks. Nothing is charged to the realm (a client op is not start-up work). The final flush leaves a realm with an open or running finalise alone (also before its intent is written), so the stop no longer reports a missed flush for it or exits 1. Store work still running when `admin` has finished its stop is given 5 seconds, then abandoned.
- §9.3 step 4, §6.23 (correcting 2.4 to 2.7): a start of `admin` no longer resumes an interrupted `restore.finalise`. 2.7 and earlier said start-up recovery resumes it from its recorded step and finishes it as `system` (and, for a finalise waiting for a host, that a start tries it once). Now the intent stays open: the realm stays `awaiting_finalise` and `admin` serves at once, without reading the store; `health`'s `intent_open` says the finalise waits to be called again; the realm's mutating ops are refused with `conflict` naming it; and `realm.tombstone` moves its record aside, as for a finalise waiting for a host. `restore.finalise` with the same arguments resumes it from its recorded step, and the finalise's records name that call's actor. So no slow check at start can end `admin` or be charged to the realm. A finalise cut short after its sealing commit already reads as the realm it sealed (usually `ready`), its intent still open; its ops are refused the same way until the call finishes it. A call with other arguments ends the open finalise when a snapshot was put back since (the store's main file carries neither the finalise's new generation nor, once steps 6–7 reached it, its restore epoch; a finalise cut short before then, a cut-short checkpoint after steps 6–7 included, keeps its record and recorded counts) and runs with its own arguments; otherwise it is refused with `conflict` at `/args`, whose fix now says to finish the open finalise with its recorded arguments first.

**Start-up.**

- §6.23, §9.1 (correcting 2.6 and 2.7): ends of `admin` during its start-up work are counted per realm, not per step. A start that ends without a stop while `starting` names one of a realm's steps (`migration`, `recovery` or `flush`) adds one to that realm's count, whichever of its steps it was and whatever ended in between; the counts go when the whole start-up work finishes (a realm's own steps finishing clears nothing, so ends alternating between realms are not reset by each other), and a realm's count when it is set aside; a count of two sets the realm aside. 2.6 and 2.7 said a realm is set aside only after two starts in a row end during the same step of the same realm, and that the step finishing clears the count; now two ends during any of its steps before the whole start-up work finishes set it aside, and one end months before a start whose work finished counts for nothing. `<ends>` in `doing <step> <realm_id> <ends>` (and `stopping <step> <realm_id> <ends>`) is that realm's count (`0` or `1`).
- §6.23, §9.1: an end during the start-up work outside any realm's step (an empty `starting`) charges no realm and sets nothing aside: no store is open there, so `front` can't cause it and setting realms aside would not cure it. `admin` exits 1 as for any such end, `front` keeps serving, and the log and `health`'s `admin_starting` warning name `admin`'s own start-up work. As in 2.6, such ends are bounded by the control plane's own restart bound.
- §6.23: the counts are kept in a new file `/run/niobiumm/admin/ends`, one `<realm_id> <n>` line per realm with a count; with nothing counted there is no file, and it goes when the whole start-up work is done. A start writes the count of the end it found as its start-up work begins, so a start that exits before then (exit 1) changes nothing and the next one counts the same end once. A note whose `<ends>` is one less than that realm's count in `ends` names an end already counted (a start wrote the count and ended before it emptied the note), and is not counted again. The control plane never writes it; a line `admin` can't read is ignored with a line on stderr. A line `outside <n>` is ignored.
- §6.23 (correcting 2.7): a stop that finishes removes `starting` but no longer drops a count: counts stay until the realm's start-up work finishes (2.7 said a finished stop drops a carried count of one). `stopping` no longer carries `carry <step> <realm_id>`: 2.7's `stopping <step> <realm_id> <ends> carry <step> <realm_id>` and `stopping carry <step> <realm_id>` are gone, since counts live in `ends`.
- §6.23, §9.1 (correcting 2.6 and 2.7): ends during realms' steps are bounded at two per realm: a control plane that starts `admin` again after each unclean end sees at most two such ends per realm before the whole start-up work finishes or every realm is set aside, so at most 2 × realms + 1 starts for ends during realms' steps. Ends outside any realm's step, and stops a kill cut short (`stopping`), are counted by nothing in `admin`; they are bounded by the control plane's own restart bound, as in 2.6.
- §2.3, §6.23: `admin` uses its run directory only when it is a real directory owned by `admin`'s user (64103 in the deployment) and not writable by group or others (the deployment makes it 64103:64103 0700 on the host's tmpfs), and `starting`, `set-aside` and `ends` only when each is a regular file owned by that user with one link; it follows no symbolic link, and creates each `.new` file afresh (any left there is removed first). A directory or file it refuses is named on stderr and treated as one that can't be read or written: no end is counted, nothing is held aside from it, and `admin` serves. `deploy/prepare-mounts.sh` refuses a run directory any of whose ancestors others can write (sticky or not), or that exists owned by anyone but root or 64103; it makes the directory with `mkdir` (removing an empty one first), hands it to 64103:64103 0700 and checks it is still empty. `--run-dir` still keeps one already there as 64103:64103 0700, contents included.
- §6.16, §6.23: when the registry can't be rebuilt while realms are held aside, `admin` marks those realms `awaiting_finalise` in the registry as it is, so `front` serves none of them, and gives a configured realm that it marked so earlier but that is no longer held aside (released, finalised or tombstoned since) its usual state again; start-up tries three times, the tick retries, and so does each retry of failed start-up work (the tick does not run before the start-up work is done). Every rebuild, an op's included, updates what `health` says. While even the marking fails, each realm held aside has its `realm_start_up_failed` warning say that `front` still serves it, and why.
- §6.16, §6.23: the new instance warning `admin_run_dir_refused` is raised while `admin` does not use its run directory (the bullet above names what it takes); while it lasts, the ends of `admin`'s starts are not counted and no realm is set aside. Its message names the directory and why.

**Front's limits.**

- §6.5 (rate counts): a realm's full count makes room for every new key of a request before it counts any, and never by dropping another key of the same request; when only the request's own keys could be dropped, its new key is handled as in a count whose keys are all at their limit (let through uncounted, or counted in a shared count for the three limiters whose requests write). For ceremony starts, authorize and the gate callback, dropping keys is free until the counts of the keys dropped in the window add up to the limit times the keys the realm's count holds (with the default share of 819 keys and a limit of 10, 8,190): what bringing every key held to its limit takes, the bar at which 2.7 turned to the shared counts. Past that, a request whose new key took room by dropping keys is also counted once in its shared count, and gets `429` once that count is spent, until the window ends. So reaching the shared counts' refusals takes at least as many requests a window as in 2.7, and two addresses taking turns at dropping each other's keys get at most that many requests through between them a window before both meet their shared counts. 2.7 said a request with a new key is counted in a shared count only when every key the realm's count holds is at its limit; it now is also when its key took the room of other keys past the free drops. The `rate_table_capped` line is logged for both.
- §3.3, §7 (front's limits): at most 32 requests may hold or wait for one realm's store connection (it was 64), so two busy realms hold at most half of `front`'s 128 request places. The 32 places are shared out between sources, a source being an IPv4 address or an IPv6 `/48` as `front` resolves it from the proxy's `X-Forwarded-For`: a source takes any free place while it holds fewer than 4; past that, only while it is the only source in the queue and 8 places stay free (so up to 24), or, with other sources in the queue, while fewer than 16 places are held. Behind a CDN without a trusted proxy, or a shared NAT, every client is one source and still uses up to 24 places while nobody else waits. A request that finds no place gets `503` with `Retry-After: 1` at once, as before (a page load gets the busy page below). Work a request hands to a task that goes on once the request stops waiting (a refresh rotation or code exchange, and the undo of one not delivered) keeps that request's source. Work outside a request (start-up, background ticks) meets only the 32.
- §3.3, §7 (admin answer bytes): one realm's admin pages, reserved or waiting to be written, count at most 512 KiB between them (2.7: 1 MiB), so a realm's next admin page is reserved only once its earlier pages are written, and a second load meanwhile gets `503` with `Retry-After: 1` and `realm_answers_full`. With the 1.5 MiB total for every realm, two realms always leave room for a third realm's page. An answer counted against a realm, or larger than 8 KiB, whose connection takes no part of it for 15 seconds is let go: its bytes and place stop counting, the connection is ended, and `front` logs `answer_write_stalled` (at most once a minute).
- §3 (`front`'s pages): a browser's page load (`GET` or `HEAD` not asking for JSON) that finds no place gets a page saying the service is busy for a moment, still `503` with `Retry-After: 1`, which reloads itself after a second, at most three times in 30 seconds per tab. This covers a second admin page load in a realm while its first is being written (`realm_answers_full`), and a page load its realm's store queue has no place for. Form posts and JSON callers get the refusal they got before. For a gate check (§5) the method is the forwarded one (`X-Forwarded-Method`, one header): a gated `POST`, or a check without one readable forwarded method, gets the plain refusal, never the page that reloads itself.

**Sign-in, enrolment, invitations, tokens and cookies.**

- §6.5: an invitation made on the realm admin page is used only while the member who made it is still an active realm admin when the sign-up that uses it commits; otherwise the sign-up fails as for an invitation that is no longer valid.
- §4.3: the 2.4 bullet on an `/authorize` without `enrolment` sending the browser back to the enrolment page applies only when this browser has started a ceremony for that very enrolment from its page (the registration, or the sign-in that claims it). The enrolment page starts its registration ceremony only once the person starts pressing or typing in the form, never on load and not while it sits idle (a press that finds it still starting waits for it, and goes on to the authenticator while the browser still counts the press as fresh, so one press is enough where the browser says so through `navigator.userActivation`; elsewhere the press asks for another), so a transaction that a navigation alone set, from any site, is replaced by the next `/authorize` like any other; a ceremony of another page, or for another enrolment, does not hold it either.
- §4.3: when the realm's configuration revision moves while an enrolment finish or claim is in flight, each role it grants is judged again against the client's `enrolment.roles` in the revision now in force; a role no longer listed there refuses the request with `realm_not_ready` (retryable, nothing consumed), and the retry grants what the new revision allows.
- §4.4 (refresh tokens): corrects the 2.7 bullet on a rotation and a retry of the same token that both go undelivered. 2.7 said the retry's undo then leaves the other token of that generation unrestored and the app signs in again; now a rotation whose generation held two tokens (one from a served retry), undone while a retry's token stands beside its own, revokes the family (`not_delivered`, journaled as `family.revoked`) instead, so no token handed out is dropped silently. When the rotated generation held one token, the retry's undo puts back the presented token as before; only the previous token is not restored.
- §5.1, §5.3, §7.1: besides the quote readings of 2.4 and 2.7, `front` reads no gate cookie from a request where a `Cookie` pair before a gate pair holds a double quote and has no `=` outside a backslash escape (parsers differ on whether such a pair is a name), or where a parser that also ends a cookie at a `,` outside a quoted value (taking a cookie with no `=` as a value or as a name) would still be inside a quoted value where a gate pair begins. A `,` by itself refuses nothing: an app cookie holding raw JSON such as `prefs={"a":1,"b":2}`, whose quotes close inside its own pair however it is split, is read past as before. Under the reading where a backslash escapes everywhere, an escaped `;` or `=` neither ends nor names a pair. Such a request gets the same `400` page and `gate_cookie_unreadable` log line, naming the pair (a pair with no `=` as a cookie with no name). A stripper's duty under vector 9 is unchanged.

## Changes in 2.9

Contract 2.9 adds to 2.8 and removes no field or shape. No schema changes; the store schema and the journal and witness formats are unchanged. The image label and `health.contract` stay `2`.

**Front's limits.**

- §6.5 (rate counts), correcting the 2.8 bullet on dropping keys: for ceremony starts, authorize and the gate callback, a dropped key's count is no longer lost or summed for the realm's whole count. It is added to the dropped tally of the shared count whose request added that key. Dropping keys is free for the requests of a shared count until its tally reaches the per-key limit (the lowest limit given to the realm's count in the window); past that, every new key of a request of that shared count is also counted in its shared count, however its room was found, and gets `429` once that count is spent, until the window ends. Taking turns at dropping each other's keys never resets a count: a network's keys are dropped and admitted again for free about its per-key limit a window. This replaces 2.8's "the limit times the keys the realm's count holds" (8,190 with the defaults).
- §6.5 (rate counts): a signed-in member's key in those three limiters is never dropped to make room, and needs no room in the realm's share, only room in `front`'s key budget for every realm, as the realm's members bound those keys. Such a request is always counted: it gets `429` past its limit, or when the whole key budget is full and nothing of the realm's can be dropped. 2.8 let a request counted only under a member's key through uncounted when the realm's count was full.
- §3.3, §7 (front's limits), correcting the 2.8 bullet on the store queue: a realm's store queue keeps 8 of its 32 places for sources that hold none. A source's first place is taken while fewer than 32 are held, its 2nd to 4th while fewer than 24; past 4, as in 2.8, only while fewer than 24 are held when it is the only source in the queue, or fewer than 16 with other sources in it. 2.8 let a source take any free place while it held fewer than 4, so eight sources holding 4 places each left none for a newcomer.
- §3.3, §7: a request that finds no place in a realm's store queue waits up to 50 ms for one (never past its own deadline) before it gets `503` with `Retry-After: 1` (a page load gets the busy page of 2.8). At most 8 requests per realm wait at once; a further one gets the answer at once. A busy realm therefore holds at most 40 of `front`'s 128 request places, and two at most 80. 2.8 answered at once.
- §3.3, §7: an app client that authenticated (its client secret, or one of its access tokens at userinfo) is a store queue source of its own for that request, apart from its address's.
- Limits that stay: a flood from dozens of separate networks can still fill a realm's store queue, so its store-backed requests answer `503` while it lasts; a flood of that size loads the whole server, which per-realm limits are not meant to absorb. A realm with about 12,000 members active in one window can take the key budget's room past every realm's reserved slice; other realms then count in their reserved slices and make room by dropping their own keys as usual. Once a realm's members hold a counter's share of keys (819 or more active in one window), each new key in that counter reads all of the realm's keys while it holds the counter's lock, which every realm shares, so such requests take longer.

**Sign-in and enrolment.**

- §4.3: a signed-out browser's sign-in page, its finish and a signed-out `authorize/continue` carry an app enrolment's authorization transaction on only while this browser holds a live ceremony it started for that enrolment (the rule 2.8 gave `/authorize`). Otherwise they drop the transaction, clear its cookie, and the sign-in goes to the account page. A signed-in browser's confirm page (and its `authorize/continue`) still carries the transaction on to the enrolment page, which asks the person to continue as themselves before anything is enrolled.
- §4.3, correcting the 2.8 bullet on the enrolment page: the page starts its registration ceremony only from a press of its create button (pointer down on it, Enter or Space on it, or its click) or a submit of its form (Enter in the name field), never from touching, focusing or typing in the name field or elsewhere in the form.

**Restore.**

- §6.20, §9.3: a resumed `restore.finalise` reads the staged changes not yet journaled again before it seals. When there are any and `accept_journal_gap` was not recorded, the call is refused with `conflict` at `/args/accept_journal_gap` and the open finalise is kept. The same arguments plus `accept_journal_gap: true` resume it without placing the store again: the intent records the acceptance, and the result reports `journal: "gap"`.
- §6.20, §9.3: rerun an interrupted `restore.finalise` with its original arguments while it is open. A call with other arguments (a different `expected_journal_head`, `replay_until_seq` or `accept_journal_gap`), other than adding `accept_journal_gap` in answer to the refusal at `/args/accept_journal_gap`, is refused with `conflict` at `/args`, naming the recorded arguments, and changes nothing: no step goes on, the intent and the store are left as they were, and no journal check runs. `expected_instance_head` is not part of the recorded arguments and is checked first, as in 2.4. The same snapshot placed again keeps that refusal while the open finalise is at or before its replay (steps 6–7); once it is past its replay, the same snapshot placed again ends the open finalise, and the call runs the checks with its new arguments. A store of another generation placed again always ends it. Without an open finalise, send fresh arguments.
- §6.23, §9.3: start-up recovery and the flush end an open `restore.finalise`, and log it, when the realm reads `ready` (not tampered) on a store whose `data_generation` is neither the one check 2 recorded nor the finalise's new one, and whose member rows (the digest `export.snapshot` records) match neither the rows check 2 read nor the rows steps 6–7 left: the store it replaced, put back. The next call starts from the checks. Only a finalise at or before its key listing (`keys_listed`, before the signer's keys are replaced) is ended so; one past it is kept, and the realm stays `awaiting_finalise` until the operator's next call, as in 2.8, since the signer may already hold only the new keys. A store that still holds the finalise's member rows keeps the open finalise whatever its generation and journal head; its next call ends it as for any store changed under it.
- §9.2, for a restore by hand: with all three containers stopped, remove `<realm_id>.sqlite-wal`, `<realm_id>.sqlite-shm` and `<realm_id>.sqlite-journal` before placing the snapshot, and do not start `admin` between removing the `-wal` and placing the snapshot. Write the snapshot under a temporary name in the same directory first, then rename it into place.
- Limit that stays: `front` can write every column of the store it serves, so it can make the store under an interrupted finalise (at or before its key listing) read as the store it replaced, by writing the witness generation and journal head into it and changing one member row. Start-up or the flush then ends that finalise as above, and the realm serves that store until the operator places the snapshot again and runs `restore.finalise`. As in 2.8, a store `front` rewrites takes only its own realm out of its expected state; no revocation already in the journal is lost.

**Start-up.**

- §6.23: at start, `admin` cuts a final partial line off `instance.jsonl` (no trailing newline, after the last verified line: an append that never completed) and logs the byte offset it cut at, then opens the file again. Any other damage to `instance.jsonl` still stops start-up.

## Changes in 2.10

Contract 2.10 adds to 2.9 and removes no field or shape. No schema changes; the store schema and the journal and witness formats are unchanged. The image label and `health.contract` stay `2`.

**A store's `-wal` and `-shm`.**

- §2.3, §9.2: `data/realms/` holds `<realm_id>.sqlite-wal` and `<realm_id>.sqlite-shm` beside each store: each a regular file with one name, owned by `admin` (64103), in the data directory's group, mode 0660. `admin` makes them on its first read of the store, and no process ever removes them while the store is in place: no connection checkpoints or removes them when it closes. SQLite holds the `-wal` to 64 MiB, cutting it back (truncating it, never removing it) after a checkpoint has moved every frame. `admin` moves every frame into the main file, and checks it did, wherever the main file must stand alone.
- §6.23 (stopping): when it stops, `admin` does the same for each realm whose final flush finished, one attempt per realm that never waits. The final flush ends within 20 seconds of the stop signal and the folds within 22; a fold starts only with 5 seconds left and beside a `-wal` of at most 16 MiB, so `admin` exits within 26 seconds of the signal. A realm not folded is named in `admin`'s log. A kill, a realm not folded, or `front` writing after that fold leaves committed changes in the `-wal`, and the next start reads them. A raw copy of the `.sqlite` file alone is not a complete copy; `export.snapshot` is the backup.
- §3.3: `front` opens a store only once both side files are there and are `admin`'s, so it never makes them. Until then it answers that realm's requests `503` (its usual temporarily-unavailable page), logs the warning `store_waiting` ("waiting for admin to open the store"), and checks again on the next request, with no restart. A snapshot put back as §9.2 describes is read by `admin` at start-up, so this lasts seconds.
- §6.16, §9.1: with `fs.protected_regular=2` (which a control plane may set), `admin` could not write a store whose side files `front` had made. A `-wal` or `-shm` owned by any other user, root included, is not opened: the realm reports `starting` with `store_unsettled`, then `store_unreadable` after 30 seconds, and the warning names the file, its owner and the `chown` (with the containers stopped) that fixes it; ops are refused with `admin_starting`, whose message and fix say the same. A side file with more than one name, or of another type, makes the store fail its checks.
- §6.16, §9.1: a `-wal` with frames beside a missing main file reads as a missing store (`awaiting_finalise`).
- §6.16, §9.1, §9.2 step 3, correcting the 2.7 bullet on a checkpoint cut short: `admin` opens the store keeping its `-wal`, which checks the store with its frames, finishes the checkpoint, and then reads the main file again whatever the `-wal` still holds; the store is the realm's only when that read carries the witness generation.
- §9.2 step 3 is unchanged: remove all three side files, with all three containers stopped, before placing a snapshot.
- Limit that stays: after a kill or power loss followed by losing the witness files while keeping the store, the store's own frames in its `-wal` read as another store's: the realm is `awaiting_finalise` with `store_schema_tampered`, and `restore.finalise` refuses naming the `-wal`. Putting back the witness files from a backup makes the store and its `-wal` read as the realm's again; otherwise it is a restore (§9.2), and changes only the `-wal` held are lost.

## Changes in 2.11

Contract 2.11 adds to 2.10 and removes no field or shape. No schema changes; the store schema and the journal and witness formats are unchanged. The image label and `health.contract` stay `2`.

- §3.3, §7: the gate check, discovery and JWKS have a share per client address of 12 at once and 116 waiting up to 2 seconds (2.10: 32 and 96). Requests past those 12 wait for the share rather than for their realm's store queue, so a page that loads up to 100 gated assets at once from one address is served while its realm's store is briefly busy. An IPv6 `/48` has 12 such requests at once and 88 waiting for all its `/56`s together, and 28 ordinary requests waiting (2.10, as set in 2.5: 48 and 48, and 32). This supersedes the figures in §3.3 and the `/48` figures for light and ordinary requests in the 2.5 bullet; its body figures are unchanged.
- Limit that stays: the share for gate checks, discovery and JWKS is per client address across all of a box's realms. While one realm's store is slow or stalled, visitors who share an address, such as an office network or a CDN, may get the busy page on the box's other sites until it recovers. Behind a CDN, set the trusted-proxy setting so each visitor counts as their own address.
- Limit that stays: two addresses each loading a page of many gated assets on one realm at the same moment: the first keeps 12 of the realm's store places and the second gets 4, so while the store is slow, some of the second page's checks can answer `503`.
- Limit that stays: an address's ordinary requests and requests with a body share its store-queue places with its gate checks (16 + 8 + 12 is more than the 24 a lone address gets), so a browser busy with all three at once on one slow realm can still see `503`.

## Changes in 2.12

Contract 2.12 adds to 2.11 and removes no field or shape. The schema change is additive: the realm warning `intent_unreadable`. The store schema and the journal and witness formats are unchanged; a `realm.tombstone` intent record has a new `step` value, `cut_off`. The image label and `health.contract` stay `2`.

**While an access removal is open.**

- §3.3, §6.16 (`intent_open`): `front` reads, besides `op`, the member or app client an open intent record removes access from (`args_redacted.user_id` of `member.disable` and `member.reinvite`, `args_redacted.label` of a `client.rotate` with `revoke_families`). While such a record is open, that member's passkey sign-in is refused (recorded with reason `removal_pending`; the page is the one a disabled member gets), their realm session and gate sessions count as signed out, and their authorization-code and refresh grants are refused with `invalid_grant`, whose `error_description` says their access is being removed. That client's authorization-code and refresh grants are refused the same way. `front` reads the record again inside the transaction that would grant (`admin` writes such a record only while it holds the store's write lock), so no grant commits past a removal that opened meanwhile. A refusal writes nothing but a sign-in's failure record, and is logged as `access_removal_pending`; other members and clients of the realm carry on. The op, or its roll-forward, ends what it removes, as before. This supersedes 2.3's "changes that remove access still go through, without waiting" only for these refusals.
- §3.3: when a realm's record exists but `front` can't read it (or can't look for it), `front` refuses every sign-in, realm and gate session use and token grant in that realm with `503`: the plain temporarily-unavailable page, `temporarily_unavailable` on the token endpoint. A removal record that doesn't name its subject plainly (a `member.disable` or `member.reinvite` without a string `user_id`; a `client.rotate` whose `revoke_families` is not a boolean, or is `true` without a string `label`) counts as one that can't be read. Its log line `admin_record_unreadable` names the file and the fix: for a record that can't be opened or looked for, with the containers stopped, give the witness directory owner 64103, group 64100 and mode 2750, and the record mode 0640; for one that is not a valid record, put it back from a backup of the witness directory or remove it. `front` looks for each realm's record by name and never lists the witness directory, so a directory its group can search but not list affects no realm; one it can't search refuses every realm.
- Limit that stays: with a record `front` can't read, sign-out (`/end_session`, which needs the session) answers `503` too; a member whose removal is open finds no session to sign out of, and the op's roll-forward ends it.
- Limit that stays: access tokens issued before the record opened stay valid until they expire (§4.4, 5 minutes); userinfo and bearer checks are unchanged.

**Health and start-up.**

- §6.16: `intent_open`'s message names the open op (for example "An interrupted member.disable is being resumed."). The new realm warning `intent_unreadable` reports a record that exists but can't be read, so whether an operation is open is unknown; its message gives the cause and the matching fix above. Both are reported while start-up work runs and for a realm set aside, whose stores reports still don't read (2.8). A realm whose store a report did not read in time still has its record read, for at most half a second more across all such realms; a record not read by then is not reported either way, and `store_not_read_in_time`'s message says so. An op that would be refused for an open record is refused with `conflict` for one that can't be read.
- §9.1, §6.23: a witness directory `admin` can't list no longer stops its start-up work. `admin` then looks for each realm's record by name (search permission is enough) and logs that it can't list the directory. Recovery of the other realms goes on, the start-up work finishes (`admin_starting` clears) and their ops are served. A realm whose record can't be read keeps it, reports `intent_unreadable`, and recovery's retry pass tries it again, every 60 seconds at first and about every 10 minutes while it keeps failing the same way.

**`realm.tombstone`.**

- §6.9, §10: `front` stops serving the realm (the registry is rebuilt without it, its configuration file goes and its sessions end) just before the tombstone line in `instance.jsonl`, which stays the commit point; until 2.11 this came just after it. A stop between the two leaves the realm offline and not tombstoned. Start-up then cuts it off again and leaves its intent waiting: health's `intent_open` says the realm is offline and not tombstoned and to run `realm.tombstone` again, which finishes it; its other ops are refused with `conflict`. A stop before the cut-off still undoes the tombstone, and one after the line still finishes it. A tombstone refused before the cut-off (an instance journal that could not sync) changes nothing; a failed append after it leaves the realm offline in the same way, and the answer says so. A tombstone run again on a realm an earlier run cut off (its intent waiting at step `cut_off`) starts at the cut-off and writes over that intent in place, so a stop or refusal of the run that finishes it leaves it offline and waiting, never undone and never without its intent. A realm whose configuration file is missing for any other reason is treated like any other realm: a refused tombstone of it changes nothing.

**Journal space.**

- §6.16, §9.5, beside the 2.6 key-change bullet: under 128 MiB free for the journal, the tick's scheduled key rotation journals no staged rows, writes no intent and is refused with `conflict`; the tick logs this and retries it while it is due. An operator's `keys.rotate`, and the tick's key retirement and pruning, go ahead: their commit journals at most one batch (256 rows or 256 KiB) of staged rows ahead of their own line and leaves the rest staged. `member.disable`, `member.reinvite` and `client.rotate` release the space reserve first and journal the rows waiting before them down to 16 MiB free (other ops: 64 MiB); with more than one batch still waiting there, they are refused with `conflict`. An op with at most one batch waiting commits whatever the free space. The `journal_space_low` message adds that under 128 MiB staged events and scheduled key rotations wait.
