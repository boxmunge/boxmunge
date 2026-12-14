# Signed app requests, version 1

This is the normative wire contract for a request from apid to a project's
private admin listener. It applies to data reads, event subscriptions and app
actions. The [shared vectors](../../sdk/vectors.json) are the official
conformance suite. Python, Node and Go helpers use the same suite.

The app verifies the request before reading private data or running business
code. Verification identifies the caller; the app must also enforce its own
business rules. Never expose this listener as a public TCP endpoint.

## Public keys

`BOXMUNGE_ADMIN_KEYS` names a read-only JSON file mounted by the platform:

```json
{"version":1,"project":"12345678-1234-4234-8234-123456789abc","keys":[{"id":"<64 lowercase hex characters>","public":"<unpadded base64url>"}]}
```

The project is a canonical lowercase UUID. The document has exactly these three
fields. `keys` holds one to eight entries with distinct ids. Each entry has
exactly `id` and `public`. Decode `public` to the raw 32-byte Ed25519 public key.
Its id is the lowercase SHA-256 hex digest of those bytes. Refuse another
version (including `1.0` or `1e0`), duplicate fields, case-variant field names, invalid fields, an empty or oversized key set, duplicate ids or a key
whose id does not match its bytes. The file must be a regular file, at most
16 KiB, without a symbolic link or additional hard link. Apps receive no
private signing key.

Accept any key currently in this file. Reload for each request, or watch file
changes and reload before retrying an unknown id. Rotation publishes the new
verification key before issuing signatures with it. An overlap keeps the
previous key available for at least 65 seconds after the signer switches
(60-second lifetime plus 5-second clock allowance). The Root provisioner fsyncs
the expanded public set before atomically replacing the signer. It prunes expired
retained keys on a later provision/rotation; at most eight keys can overlap, so
rapid rotations can require waiting 65 seconds. Retirement does not reset replay
claims. SDK key loaders retry an inode unlinked during atomic replacement, while
still refusing symlinks, multiple hard links and invalid files. Removing a key
revokes signatures made with it for new requests. Already verified event
streams continue until disconnected; removing a key does not terminate them.
A key id never changes the project UUID.

## Request fields

There are exactly eight signed HTTP headers. Header names are ASCII HTTP tokens
and are case insensitive. Their grammar is ``[!#$%&'*+.^_`|~0-9A-Za-z-]+``.
Refuse malformed names before case conversion.
Every header must occur once; use raw header pairs or a map that retains all
values. Refuse any other header beginning with `Boxmunge-`, any duplicate, and
any signed value outside visible ASCII (`!` through `~`) or longer than 256
bytes. Missing and empty values are invalid. Other headers are not signed.

| Header | Value |
|---|---|
| `Boxmunge-Key-Id` | Published SHA-256 key id |
| `Boxmunge-Project` | Project UUID, equal to the app's configured audience |
| `Boxmunge-Principal` | `plugin:<name>` or read-only `project:<name>` |
| `Boxmunge-Approval` | `-` for GET; the job ULID for POST (the approval id for a high-risk call) |
| `Boxmunge-Timestamp` | Unix seconds, canonical unsigned decimal |
| `Boxmunge-Expires` | Timestamp plus exactly 60 seconds |
| `Boxmunge-Nonce` | 32 random bytes, unpadded base64url |
| `Boxmunge-Signature` | 64-byte Ed25519 signature, unpadded base64url |

A name matches `[a-z0-9][a-z0-9-]{0,62}`. A ULID matches
`[0-7][0-9A-HJKMNP-TV-Z]{25}`. Decimal values match `0|[1-9][0-9]{0,15}`
and must not exceed 9007199254740991. Base64url uses only letters, digits, `-`
and `_`, without padding, whitespace or nonzero unused encoding bits.

Only GET and POST are valid. A GET has an empty body; POST bodies are at most
16 KiB. Project consumers use GET only. Verify exact body bytes before any JSON
decoding or re-encoding.

The request target is the raw absolute path and optional query, at most 8192
ASCII bytes. The path is at most 256 bytes and matches
`/(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/)*[A-Za-z0-9_.-]*`.
Refuse `//` and segments equal to `.` or `..`. Paths have no percent escapes.
A query, when present, is nonempty and uses only URI query characters:
letters, digits and `-._~!$&'()*+,;=:@/?%`. Every `%` has two following hex
digits. Refuse fragments, backslashes, spaces and control or non-ASCII bytes.
Do not decode, sort, normalize or re-encode the target before verification.
A changed cursor, filter or query encoding changes the signed message.

## Exact message

Join these eleven UTF-8 fields with a single LF byte, in this order, and add
one final LF. There is no CR, indentation, blank line or byte-order mark:

```text
boxmunge-app-v1
<key id>
<method>
<raw request target>
<lowercase SHA-256 hex digest of the raw body>
<project UUID>
<principal>
<approval id or ->
<timestamp as received>
<expires as received>
<nonce as received>
```

Verify the signature with Ed25519 over these bytes, using the published key
named by `Boxmunge-Key-Id`. This is plain Ed25519, without an extra prehash or
context. The signature header itself is not part of the message. The vector
file includes an exact message in hexadecimal.

## Clock and replay

The app uses a trustworthy clock. Reject non-finite times, an expiry that is
not timestamp plus 60, a timestamp more than five seconds in the future, or a
current time after expiry. Exactly the expiry instant is still valid. These
checks occur before inserting any replay claim.

After successful signature verification, atomically claim the pair
`(key id, nonce)` until `expires + 5`. For POST, also atomically claim
`("approval:" + project UUID, approval id)` until `timestamp + 86400`.
The second claim is independent of the nonce and signing key, so another
request or key rotation cannot reuse an approval. Return a verified identity
only after both claims succeed. A refusal or error in either claim rejects
the request. A partial claim is allowed to consume the request; it must never
allow business code to run.

Durable means a successful claim survives a process restart and an operating
system crash, and is visible to every app worker before business code starts.
Use an atomic unique insert committed with durable storage synchronization.
An in-memory set, separate per-worker stores or buffered writes are insufficient.
Keep claims through their supplied expiry; remove only older claims. A full,
unreadable, corrupt or unavailable store refuses requests. Python and Node
provide a shared SQLite store; Go provides a private file store with a stable
cross-process lock, atomic file replacement, file fsync and directory fsync.
The Go interface also accepts application-provided stores, including pure-Go
SQLite implementations.

Python `SQLiteReplay(path, capacity=8192)` and Node
`sqliteReplay(path, {capacity: 8192})` limit retained nonce and approval claims
together. Approval claims remain for 24 hours, so size capacity for daily action
volume plus active nonce claims; a full store refuses new requests. Go's
`NewFileReplay(directory, capacity)` requires a capacity of 1–65536. Go replay directories must be owned by the process
UID with mode 0700; its lock file must be a single-link, owned regular file with
mode 0600. Keep all workers on the same durable store and inspect capacity
before treating a refusal as duplicate delivery.

## Refusals and conformance

A verifier rejects any violation above, an unknown key, wrong key bytes, changed
method, target or body, a malformed signature or a failed signature check.
It must not claim replay entries for requests that fail field, time or signature
checks. Verification success is not permission to skip business validation.

Run every case and every attempt in `sdk/vectors.json`, preserving the replay
store across attempts within a case and resetting it between cases. Never use
the synthetic vector keys for a deployed app. Runtime tests also exercise store
persistence, concurrent workers, storage failure and listener lifecycle.
