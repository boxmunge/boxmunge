# Changelog

The `boxmunge` client on PyPI. It versions independently of the server
(`boxmunge-server`, released on GitHub); each release is tagged `cli-vX.Y.Z`.
The client works with boxmunge-server 0.10.0 or newer; a feature that needs a
newer server says which, and the client refuses it on an older server before
anything is sent.

## Unreleased

- `access` asks for access to a project, gives and ends project keys, and
  shows who has access. `access add <project> --label TEXT --new` makes the key
  pair on your machine, sends only the public line, and prints where the
  private key is. Needs boxmunge-server 0.14.1.
- `server-setup` shows the address you connect from, as the server sees it,
  and asks whether to exempt it from the server's automatic bans.
  `--trust-ip IP` answers without a prompt; with `--yes` alone nothing is
  exempt, and it says so. Needs boxmunge-server 0.14.1: with an older release
  the install goes ahead and says that no address was trusted.

## 0.6.0

- `server-setup` no longer needs an email address. boxmunge-server 0.12.7
  and newer run without one: Caddy registers its certificate account with no
  contact address. `--email` is still accepted, with a warning. It is passed
  to the installer, which uses it only for releases older than 0.12.7 and
  ignores it otherwise.

## 0.5.0

- `server-setup` no longer needs cosign installed. With none on your PATH it
  downloads a prebuilt, hash-pinned cosign (v2.4.1, about 110 MB, usually
  under a minute) once, keeps it in your cache directory, and says so before
  it starts, with progress while it runs. Nothing is compiled. A cosign on
  your PATH is used as before and skips the download.
- Every `server-setup` download that takes noticeable time says what it is,
  shows progress, and, if the connection stalls for 30 seconds, stops and
  tells you to re-run. The release installer's download is announced too.
- The install progress bar no longer looks hung during a slow step. On a
  terminal it shows the time spent in the current step and redraws every
  second; when output goes to a log or an agent it prints a "still working"
  line every 30 seconds instead. "Starting the installer on the server" now
  shows with a running timer from the first second, before the first step
  reports. Works with any server release.
- Reading a new server's host key is more robust. `server-setup` asks for
  one key type at a time (ed25519 first), asks again once if a connection
  was reset, keeps the keys it did get, and no longer dies silently when a
  connection is reset. When it cannot read a key it shows what each type
  said, instead of "(nothing)". The fingerprint check is unchanged: the key
  must match `--host-key-fingerprint`, or be confirmed by you at a terminal.

## 0.4.0

Console:

- `remote console` runs with a terminal (`ssh -t`), so the server's console
  draws at your terminal's size and takes keys and the mouse. Before, it ran
  without one: the display was the wrong size and quitting left your terminal
  broken (no echo, mouse movements typed as characters). It also resets your
  terminal's mouse, paste and cursor modes after the console ends, however
  it ends. With no terminal on stdin and stdout it is refused before
  anything is sent. Works with any server.

Server setup:

- `server-setup` shows the server's version-check explanation (what the box
  sends to boxmunge.dev, what is kept, what declining costs) before "Are you
  sure?", and says whether the check is on or off.
- `server-setup --no-version-check` installs with the version check turned
  off: the box never contacts the version-check service and installs no
  release automatically. Needs boxmunge-server 0.12.1 or newer. The flag is
  passed to the installer; if the release being installed predates it, the
  client says so and names the two ways forward (`--release vX.Y.Z` of a
  release that has it, or install without the flag and set
  `version_check.enabled: false` in `boxmunge.yml` as root).
- With an IP target and `--hostname`, the verified host key is recorded for
  the hostname as well as the IP, on the new ssh port, and the names recorded
  are listed.

SSH and host keys:

- ssh and scp now use `StrictHostKeyChecking=yes` instead of `accept-new`. A
  server's host key must already be in `known_hosts` (`server-setup` records
  it); an unknown or changed key fails the connection with nothing sent. If
  you never ran `server-setup` from this machine, record the key once with
  `ssh -o StrictHostKeyChecking=ask -p PORT USER@SERVER true` after checking
  its fingerprint.
- A host key failure during the handshake now explains how to verify and
  record the key, and how to remove a stale entry.
- ssh and scp put `--` before the destination, so a server name cannot be
  read as an option. `remote` refuses a command name that starts with `-`.

Project files:

- `init` checks every file it would create before writing any, and refuses
  when a nested destination's directory is a symlink or not a directory. It
  never writes through a symlink, replaces an existing `.boxmunge` instead of
  writing into it, refuses a `.boxmunge` that is a symlink or a directory,
  and says "Kept existing FILE" for files it leaves alone.
- Config discovery refuses a `.boxmunge` that another user owns or anyone can
  write, or a link that does not lead to a regular file, and names the fix
  (`chown` or `chmod o-w`). It stops at the first directory you do not own,
  and prints the path to stderr when it uses a `.boxmunge` from a parent
  directory. The "no .boxmunge found" message says where the search stopped.

Dependencies:

- The locked runtime dependencies are re-locked (`pyyaml` 6.0.4).

## 0.3.0

Deploying without an upload:

- `prod-deploy --redeploy` deploys the release already installed again, as
  strictly checked as a new deploy, and uploads nothing. Needs
  boxmunge-server 0.11.4, which refuses a plain `prod-deploy` with no new
  bundle and names this flag.
- `prod-deploy --ref REF` deploys a release the server already has (a bundle
  in its inbox, or the open install an interrupted deploy left) without
  uploading the working tree.
- `prod-deploy --abandon` undoes an interrupted install whose pre-deploy hook
  has not run. It uploads nothing. Needs boxmunge-server 0.11.0.

New flags the server's refusals name:

- `prod-deploy --accept-stale-kev` lets a CVE-quarantined project's fix
  through when the server has no usable CISA KEV catalog. Needs
  boxmunge-server 0.11.5.
- `--no-pull` on `stage`, `prod-deploy` and `promote` builds from the base
  images in the server's image store. Needs boxmunge-server 0.11.4.
- `logs --staging` shows staging's logs. Needs boxmunge-server 0.11.4.

Secrets and confirmations:

- `secrets set KEY` asks for the value without echo at a terminal, or reads
  it from standard input (`pass show myapp/token | boxmunge secrets set
  API_TOKEN`): one line of UTF-8 text, at most 64 KiB, its trailing newline
  dropped, and a second line refused rather than dropped. The value goes to
  the server on ssh's standard input, never in a command line or your shell
  history. Needs boxmunge-server 0.11.5.
- Only the command that needs it reads standard input. The handshake that
  runs first, and every ssh and scp call that sends nothing, get none, so
  they cannot swallow input meant for the command (a piped secret, an MCP
  host's first message). `remote COMMAND` passes standard input on to the
  server command.
- `rollback` and the server commands that ask before acting (`pause`,
  `resume`, `recover`, `restore`, `inbox clean`, `project-delete`) show the
  server's plan and ask at a terminal. When standard input is not a terminal
  (a script, CI) they are refused before anything is sent unless `--yes` is
  given.

Server setup and bundles:

- `server-setup` accepts arm64 (aarch64) servers.
- `server-setup` brackets a literal IPv6 target for scp, asks the host key
  scan for fewer key types and explains an empty scan. On a server whose
  earlier install could not build its boxmunge-system container, it names the
  recovery instead of saying boxmunge is already installed.
- `bundle` keeps a comment on the manifest's `id:` line when it fills the id
  in.
- The scaffold's `project.env` points at `boxmunge secrets set KEY`, which
  keeps the value out of shell history, instead of `ssh ... KEY=value`.

## 0.2.0

First PyPI release: verified `server-setup` (cosign and host-key checks), safe
bundles, a scaffold that deploys, strict argument parsing, and `scp -O`
uploads.
