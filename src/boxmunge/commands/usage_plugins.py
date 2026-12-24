# SPDX-License-Identifier: Apache-2.0
"""UI and plugin command help."""
PLUGIN_USAGE = {
    "plugin-layouts": """Usage: boxmunge plugin-layouts NAME [--id LAYOUT]

Fetch edited layouts from this plugin's read-only data volume. Deploy may fetch
source plugins; root may fetch any plugin with sudo boxmunge-server plugin-layouts.
Stdout is a normalized tar of layouts/<id>.json, or one file's unchanged JSON
bytes with --id. Sizes, sha256 hashes and counts go to stderr. An absent layout
directory produces an empty tar; a missing --id is an error. Refuse the whole
fetch on unexpected entries, links, invalid JSON, more than 64 files, a file
over 256 KiB, or helper output over 17 MiB. Nothing is extracted on the server.""",
    "plugin-deploy": """Usage: boxmunge plugin-deploy NAME [--ref REF | --bundle FILE]

Queue a source plugin deploy, keeping root's name, role, host and source location.
FILE is a plain inbox filename. Wait up to 15 minutes for the root runner.""",
    "plugin-rollback": """Usage: boxmunge plugin-rollback NAME

Restore the previous image of a source or registry plugin through the root
runner, after its scan gate.""",
    "plugin-update": """Usage: boxmunge plugin-update NAME --version X.Y.Z

Queue an update of a signed registry plugin to another release; no sudo.
Root takes the image repository and publisher pin from the installed
registration, verifies the signature at exactly that version's tag, refuses a
version the pin's tag pattern does not accept, refuses any change of plugin
name or role, and scans the image before it starts. The previous image is
kept for plugin-rollback. A new publisher, image, host or role is a trust
change: root reviews it and runs sudo boxmunge-server plugin install.
Wait up to 15 minutes for the root runner.""",
    "plugin-status": """Usage: boxmunge plugin-status NAME

Show the last root runner result for a plugin request.""",
    "_plugin-runner": """Usage: boxmunge _plugin-runner [--initialize]

Internal: reconcile any interrupted swap, then drain the plugin request queue as root.
--initialize only makes and checks the spool directories during install.""",
    "plugin": """Usage: boxmunge plugin list [--json]
       sudo boxmunge-server plugin install REPOSITORY --version X.Y.Z
           --publisher-issuer URL --publisher-subject '^EXPECTED$'
           [--publisher-repository owner/repository] [--host ui.example.com]
           [--auth-host auth.example.com]  # first UI setup only
           [--data-limit-mib N]
       sudo boxmunge-server plugin install --source BUNDLE_OR_GIT_URL
           [--ref REF] [--path DIR] [--host ui.example.com] [--yes]
           [--auth-host auth.example.com] [--data-limit-mib N]
       boxmunge-server plugin access show|list [NAME]
       sudo boxmunge-server plugin access init
       sudo boxmunge-server plugin access add NAME --project PROJECT|"*"
           --level observe|operate|manage
       sudo boxmunge-server plugin access remove NAME --project PROJECT|"*"
       sudo boxmunge-server plugin access sensitive add|remove NAME
           --read logs|security --project PROJECT
       sudo boxmunge-server plugin access security NAME on|off
       sudo boxmunge-server plugin wall NAME on|off
       sudo boxmunge-server plugin remove NAME [--purge]
       sudo boxmunge-server plugin heal

--source fetches a schema-4 plugin as deploy and snapshots it as root. Before
the Dockerfile build, it shows the source, resolved commit or bundle sha256,
plugin name, role and host for terminal confirmation. --yes skips the prompt;
without a terminal, --yes is required. A refusal builds nothing.
Git accepts SSH or HTTPS URLs without credentials; HTTPS userinfo, SSH
passwords, git://, file: and hosts or repository paths starting with - are
refused. Use the deploy user's SSH key and known_hosts for private repositories.
--ref and --path select a git ref and subdirectory. Bundles are read from inbox/
unless absolute. Source conflicts with --version and --publisher-*.
Builds use the rootless worker; build.network is default or none.

Install a signed OCI image with /boxmunge/manifest.yml inside it. Publisher
flags pin the identity you reviewed. Floating releases are refused. Set up
ui first, or pass --auth-host on the first install. DNS must point at this box. Plugins get only their own socket mount
and private ingress, plus a persistent /data volume (256 MiB admission limit by default).
Access comes from box policy and each project's plugins: block. Legacy grants
are ignored. observe reads app data; operate also runs app actions; manage also
runs project platform actions with their session/passkey checks. Root project
"*" accepts any level and covers future projects. A manifest plugin "*" accepts
observe only and covers later-installed plugins. Sensitive reads need a named
project, never "*". All access changes ask for terminal confirmation.
plugin access security controls one per-plugin root flag for all /v1/security/*
views (sessions and passkeys included), security.summary, supply_chain.summary
and supply_chain.project, and ending other sessions. A plugin granted sensitive
or security reads can read them whenever a browser signed in to it with a passkey
is using it; ending a session needs a fresh passkey every time. Use plugin access
show to inspect entries and origins.
plugin wall NAME off ends status screens and records a root denial in ui-state.
ui teardown deletes ui-state, including that denial; configure support again afterwards.
Removal keeps /data unless --purge, and keeps project files/backups for inspection; heal restores host
wiring from root-owned registrations after an interrupted install or upgrade.""",
    "ui": """Usage: boxmunge ui enable auth.example.com [--all-projects]
       boxmunge ui enroll [--label NAME] [--wait]
       boxmunge ui enrollment ID
       boxmunge ui passkeys list [--json]
       boxmunge ui passkeys remove ID
       sudo boxmunge-server ui passkeys approver ID
       sudo boxmunge-server ui walls list [--json]
       sudo boxmunge-server ui walls revoke ID|--all
       sudo boxmunge-server ui walls create PLUGIN --layout ID --label LABEL
           --credential ID [--project PROJECT] [--days 7|30|90]
       sudo boxmunge-server ui walls extend ID [--days 7|30|90|365]
       boxmunge ui theme install DIR [--yes]
       boxmunge ui theme install - --yes < theme.tar
       boxmunge ui theme list
       boxmunge ui theme remove ID
       sudo boxmunge-server ui app-keys provision PROJECT [--uid UID --gid GID]
       sudo boxmunge-server ui app-keys rotate PROJECT [--uid UID --gid GID]
       sudo boxmunge-server ui app-keys heal
       sudo boxmunge-server ui setup --auth-host auth.example.com
       sudo boxmunge-server ui auth-host set auth.example.com

Before running enable, prepare two DNS names pointing only at this box: the auth
host and ui.<box-hostname> (the hostname configured in boxmunge.yml). An installed
starter keeps its existing host. enable checks both before changing anything.
Enable the UI explicitly; it stays off until configured. enable checks DNS,
sets the auth host, installs the starter published with the running release,
and prints enrollment. The deploy shell runs enable through root's narrow sudo
helper; root may run it too. A first enable, or --all-projects, lets the
dashboard view every project, including ones added later: status, health and
app data. Only logs and security findings need separate grants. A rerun never
puts back an access entry you removed. A first enable opens a 24-hour claim
window: if nobody signs in, the dashboard switches itself off (settings,
layouts, passkeys and grants are kept) and enable switches it on again with a
new window. One passkey sign-in keeps it on. Platform upgrades move the starter to the running
release by themselves. A development build has no published starter: enable refuses
without changing state; use plugin install with a reviewed version and publisher.
Status screens have separate sessions, a 14-day idle limit and a 90-day maximum
lifetime. Root's plugin wall NAME off ends them and denies dashboard creation;
only root's on clears that denial. ui walls revoke --all ends screens without
changing support or owner sessions. Creation uses an active credential id from
ui passkeys list and prints a one-use link that expires in ten minutes.
Enroll and recover passkeys over SSH. Links expire after ten minutes.
--wait checks for completion for two minutes. Removing a key revokes its sessions
and unused approvals. passkeys approver lets an enrolled passkey approve requests
for access (see access request) on the sign-in host's /approvals page. A passkey
enrolled with sudo boxmunge-server ui enroll may do so from the start. Once a
project key exists on the box, passkeys are enrolled and removed only from the
supervisor account. Changing the host requires removing all passkeys first;
enroll them again afterwards. Setup creates keys once and never replaces them.
theme install and remove run from the deploy shell through root's fixed helper;
root reads only package files the calling account owns. install - reads a tar of
the package from stdin (at most 8 MiB, files and directories only).""",
}
