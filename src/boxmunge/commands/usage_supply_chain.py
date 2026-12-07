# SPDX-License-Identifier: Apache-2.0
"""Usage text for `supply-chain`, split out of `commands.usage` to keep it short.

Merged into `usage.USAGE`; read through `usage_for` as before.
"""

SUPPLY_CHAIN_USAGE: dict[str, str] = {
    "supply-chain": """\
Usage: boxmunge supply-chain [<project>] [--json]
       boxmunge supply-chain approve <project> [<service>]
       boxmunge supply-chain pin <project> <service> --reason <text>
       boxmunge supply-chain unpin <project> <service>
       boxmunge supply-chain skip-cooldown <project> [<service>] --reason <text>
                                           [--digest <sha256:...>]
       boxmunge supply-chain accept-drift <project> [<service>] --reason <text>
       boxmunge supply-chain trust <project> <name> --issuer <url>
           --subject-regexp <^re$> --match-prefix <prefix>
           [--source-repository <owner/name>] --reason <text>
           --attestation <what was checked, and where>
       boxmunge supply-chain untrust <project> <decision id>
       boxmunge supply-chain trust --host <name> --issuer <url>
           --subject-regexp <^re$> --match-prefix <prefix>
           [--source-repository <owner/name>] --reason <text>
       boxmunge supply-chain untrust --host <decision id>

Without a verb: each registry service's protection tier, approved digest and
soak state, for Caddy and every project or for one project (read-only;
--json prints the supply_chain.summary / supply_chain.project result).
pin holds a service at its approved digest: a newer one waits, as pending,
for approve, which applies it (with backup, health check and rollback) once
it has soaked; without <service>, every held service's. unpin puts the
service back under the cooldown. trust trusts a publisher's keyless signing
identity for the project, once each of its images under --match-prefix
verifies: a new digest it signs skips the cooldown. --attestation (40-2000
characters, one line, with an https:// URL) says what was checked and where
(agent-help rules, "Trusting a publisher"). A project trust names one exact
identity: --subject-regexp is the escaped literal identity, or a workflow
identity up to @refs/tags/ then [^/@]+. At the GitHub Actions issuer it also
names --source-repository, the GitHub repository whose workflow signs (a
reusable workflow's subject is shared by every caller). untrust takes it back.
Each runs as a job and is followed to the end, like `job run`.
Operator only (as root, refused by the deploy shell): skip-cooldown applies
now the digest the cooldown holds (each soaking service's, or the one named;
--digest: only if it is still that one); accept-drift approves the digest a
drifted service runs; trust --host and untrust --host trust a publisher for
every project and Caddy, or take that back. They run inline and are
recorded with the reason.""",
}
