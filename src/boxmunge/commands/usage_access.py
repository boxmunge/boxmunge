# SPDX-License-Identifier: Apache-2.0
"""Usage text for access and its helper (part of USAGE; see commands.usage)."""

ACCESS_USAGE: dict[str, str] = {
    "access": """\
Usage: boxmunge access whoami [--json]
       boxmunge access request key <project> --label <text> --public-key <key>
                [--observe] [--expires <30d|12h|YYYY-MM-DD>]
       boxmunge access request project <project> [--observe]
                [--expires <30d|12h|YYYY-MM-DD>]
       boxmunge access request plugin <plugin> --project <project>
                --level <observe|operate|manage|none>
       boxmunge access requests [--json]
       boxmunge access add <project> --label <text> --public-key <key>
                [--observe] [--expires <30d|12h|YYYY-MM-DD>] [--reinstate]
       boxmunge access revoke <id> [--reason <text>]
       boxmunge access approve <request> [--deny]
       boxmunge access verify [--repair]
       boxmunge access import-keys
       boxmunge access render

Who has access to this box. A project key is scoped for every request the
key makes: the restricted shell, MCP and the action API each check its
project on the server. It cannot run a host hook, change the project's
governed policy, or act on another project, even if it names one.

Any key:
whoami shows the key you are using and what it may do; for the owner, every
key on the box with its id. request asks the owner for a new key, for access
to a project, or for a plugin's level on a project. It changes nothing until
the owner approves it, and it expires after 7 days. The access is the
maintain preset (releases, pausing and backups, images and the signers trusted,
data, secrets and restore tests), or --observe: reading only. whoami and the
request the owner sees say what each covers.
requests lists what you asked for and what became of it; the owner sees all.

The owner:
add makes a project key at once; --public-key is the line in the .pub file.
The private key never belongs on the box. --reinstate brings back a key that
was revoked. revoke ends a key (cr_), a key holder with all its keys (pr_) or
one project of a holder (gr_).
  --reason <text>
    Plugins on this box can read the reason; do not put anything private in it.

The supervisor account only: sudo boxmunge-server access <verb>.
approve shows one request in full and asks for a typed word; --deny turns it
down. The owner can also approve in the dashboard with a passkey that may
approve access (ui passkeys approver). No key can approve, the owner's
included, because agents often hold it. verify checks the access file and its
record of revocations. --repair writes that record again after damage; it
always asks at the terminal, and --yes does not answer it.
sshd reads deploy's keys from files rendered from the access file, not from
~deploy/.ssh/authorized_keys. import-keys enrols each key in that file that is
not enrolled yet as the owner's, then renders. render writes sshd's files again,
for when health says they are out of date.

deploy's shell tells root which key is calling, and root trusts it for that.
This matters only for code that already runs as the deploy account.""",
    "access-helper": """Usage: boxmunge access-helper request|issue|revoke <credential id> <JSON object>

Internal: access request, add and revoke run it through the installed
boxmunge-access sudoers helper; nothing to run by hand. The credential is
looked up again on every call, and what it may do follows from its holder.""",
}
