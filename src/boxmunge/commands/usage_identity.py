# SPDX-License-Identifier: Apache-2.0
"""Usage text for `identity` (application identity: realms, members, invites)."""

# The root command that reverts the Caddy approval to the previous digest (P3).
CADDY_APPROVAL_REVERT = "sudo boxmunge-server supply-chain caddy-revert"

IDENTITY_USAGE: dict[str, str] = {
    "identity": f"""\
Usage: boxmunge identity realms [--json]
       boxmunge identity status <project> [--json]
       boxmunge identity invite <realm> [--role R]... [--realm-admin] [--ttl SECONDS]
       boxmunge identity members <realm> [--json]
       boxmunge identity disable <realm> <user-id>
       boxmunge identity enable <realm> <user-id>
       boxmunge identity reinvite <realm> <user-id> [--ttl SECONDS]
       boxmunge identity rotate-secret <project> [--staging] [--revoke-previous]
                                       [--revoke-sessions]
Owner's steps, as root (sudo boxmunge-server identity ...):
       boxmunge identity reconcile <realm>
       boxmunge identity retire <realm>
       boxmunge identity prune <realm>
       boxmunge identity restore <realm> (<snapshot> | --pre-upgrade)
                                 [--incident-cut N] [--yes]
       boxmunge identity offbox-adopt <realm>
       boxmunge identity keys-rotate <realm> [--retire-previous-now]
       boxmunge identity brand clear <realm>
       boxmunge identity journal-quota <realm> <MiB>
       boxmunge identity retry-start-up

Application identity: the realms (shared sign-in) that projects with an
identity: block belong to. These run over SSH and reach the identity
service through a fixed helper; nothing is stored in the shell.

realms lists each realm: its state, auth host, users and member projects.
status shows one project's realm, state, roles, OIDC clients and brand,
with any contrast advice for the brand's colours. A realm that is not
ready (awaiting_finalise, store_too_new, store_not_migrated,
journal_too_new, start_up_failed) serves no sign-in; status says why and what to do. A
realm that is starting waits for the identity service to finish its
start-up work, normally for seconds.
invite prints a one-time enrolment link, with its # fragment, its expiry
and roles. The link is a bearer credential: it is shown once and never
stored. --realm-admin makes the invitee a realm admin; --ttl is 600 to
1209600 seconds. The realm admin page handles day-to-day invites.
members lists a realm's users (by id) and pending invites. Terminal only.
disable ends a user's sessions and refresh tokens and stops new sign-ins;
enable undoes it. <user-id> is the id `members` shows, never an email.
reinvite removes a user's passkeys and sessions and prints a new invite
link, for a lost authenticator.
rotate-secret writes a new OIDC client secret into the project's
identity.env (--staging: the <project>-staging client, identity-staging.env).
The secret is never printed. The old secret stays valid for an hour unless
--revoke-previous; use it for a leaked secret. --revoke-sessions also ends
every sign-in family of that client, to force everyone to sign in again.

Owner's steps (root; they refuse in the deploy shell):
reconcile rebuilds a realm's record on the box from the identity service.
retire ends a realm for good: type the realm name to confirm. The name can
never be used again. prune purges the realm's disabled roles and their
assignments. restore puts a realm back from a snapshot (or from just
before the last upgrade with --pre-upgrade) and finishes it; it pauses
every realm while the identity service restarts. offbox-adopt makes the
realm's off-box records this box's own after a rebuild or a rollback, and
accepts the loss of instance-journal entries health reports: type the realm
name to confirm. keys-rotate starts a new signing key for a
realm; --retire-previous-now also drops the old one at once, for a
suspected key leak. brand clear returns a realm to the built-in look; a
project whose manifest still declares brand puts it back on its next
deploy. journal-quota sets how large a realm's journal may grow (64 to
65536 MiB, 1024 unless set); a journal never shrinks, and at its quota new
sign-ups and other new access are refused. retry-start-up tries every realm
again that the identity service set aside (start_up_failed); admin
operations pause briefly and sign-in for the other realms goes on. If the gate probe fails after a Caddy change, revert the Caddy
approval with: {CADDY_APPROVAL_REVERT}.""",
}
