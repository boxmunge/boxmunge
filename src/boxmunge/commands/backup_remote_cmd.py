# SPDX-License-Identifier: Apache-2.0
"""backup-remote: set up and show the off-site backup remote.

    backup-remote show    the remote, its retention and last sync (deploy shell allowed)
    backup-remote set     probe a remote, then write it (root: sudo boxmunge-server)

`set` asks for what it is not given, or takes every value as a flag. The
key is typed without echo, or read with --key-file or --key-stdin: never
from argv. It proves the remote first (offsite_probe), and only then
writes the rclone section and boxmunge.yml's keys, each atomically, with
the file's owner and mode kept (rclone.conf: root:deploy 0640). When the
probe fails nothing is written, and the rclone error is summarised.
"""
from __future__ import annotations

import sys
from pathlib import Path

from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.commands.backup_remote_show import run_show
from boxmunge.commands.confirm import ask, ask_secret, confirm
from boxmunge.config import ConfigError, load_config
from boxmunge.fs_walk import running_as_root
from boxmunge.offsite_remote import (
    BACKENDS, DEFAULT_MAX_AGE, DEFAULT_NAME, DEFAULT_S3_PROVIDER, RemoteError, RemoteSpec,
    check_bucket, check_endpoint, check_name, check_path, check_provider, check_region,
    check_secret,
)
from boxmunge.offsite_settings import apply, describe
from boxmunge.paths import BoxPaths
from boxmunge.retention_config import LIFECYCLE_EXTERNAL, parse_age
from boxmunge.settings_files import Refused

COMMAND = "backup-remote"
COMPONENT = "backup-remote"
SET = f"sudo boxmunge-server {COMMAND} set"
RETRY = (f"give every value as a flag: {SET} --backend b2 --bucket BUCKET --key-id ID "
         f"--key-file FILE (see: help {COMMAND})")
SET_OPTIONS = {"--backend", "--bucket", "--path", "--key-id", "--key-file", "--remote-name",
               "--max-age", "--region", "--provider", "--endpoint"}
SET_FLAGS = {"--key-stdin", "--lifecycle-external", "--yes"}


def _value(parsed, option: str, question: str, *, default: str | None = None,
           prompt: bool) -> str:
    given = parsed.get(option)
    if given is not None:
        return given.strip()
    if not prompt:
        if default is not None:
            return default
        raise Refused(f"{option} is missing, and stdin is not a terminal to ask for it. "
                      f"To proceed, {RETRY}")
    answer = ask(COMMAND, question, retry=RETRY, default=default)
    if answer is None:
        raise Refused("nothing was answered")
    if not answer:
        raise Refused(f"no value for {option}")
    return answer


def _read_key(parsed) -> str:
    if parsed.get("--key-file") is not None and parsed.has("--key-stdin"):
        usage_error(COMMAND, "give the key with --key-file or --key-stdin, not both")
    if parsed.get("--key-file") is not None:
        try:
            text = Path(parsed.get("--key-file")).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise Refused(f"the key file cannot be read: {e}") from e
    elif parsed.has("--key-stdin"):
        text = sys.stdin.read()
    else:
        if sys.stdin is None or not sys.stdin.isatty():
            raise Refused("no key was given, and stdin is not a terminal to ask for it. "
                          "Nothing was changed. Give the key with --key-file FILE or "
                          f"--key-stdin (see: help {COMMAND})")
        text = ask_secret(COMMAND, "Application key (secret)", retry=RETRY)
        if text is None:
            raise Refused("no key was given")
    return text.removesuffix("\n").removesuffix("\r")


def _retention(parsed, prompt: bool) -> tuple[str | None, bool]:
    if parsed.has("--lifecycle-external"):
        if parsed.get("--max-age") is not None:
            usage_error(COMMAND, "--max-age and --lifecycle-external exclude each other: "
                                 "boxmunge expires the archive, or the bucket does")
        return None, True
    if not prompt and parsed.get("--max-age") is None:
        raise Refused("say how long off-site snapshots are kept: --max-age (days or weeks, "
                      f"like {DEFAULT_MAX_AGE}) or --lifecycle-external (the bucket's own "
                      "lifecycle rule expires them). Without a terminal neither is assumed")
    answer = _value(parsed, "--max-age",
                    f"Keep off-site snapshots for (days or weeks, like {DEFAULT_MAX_AGE} or 8w; "
                    f"'{LIFECYCLE_EXTERNAL}' if the bucket's lifecycle rule expires them)",
                    default=DEFAULT_MAX_AGE, prompt=prompt)
    if answer == LIFECYCLE_EXTERNAL:
        return None, True
    try:
        parse_age(answer)
    except ValueError as e:
        raise Refused(f"the max age {e}") from e
    return answer, False


def gather(parsed, hostname: str) -> RemoteSpec:
    """The remote from the flags, asking at the terminal for what is missing."""
    prompt = (sys.stdin is not None and sys.stdin.isatty() and not parsed.has("--key-stdin"))
    backend = _value(parsed, "--backend", f"Backend ({' or '.join(BACKENDS)})",
                     prompt=prompt).lower()
    if backend not in BACKENDS:
        raise Refused(f"the backend must be {' or '.join(BACKENDS)} (static-key backends; "
                      f"others: see the manual route in OPERATIONS.md)")
    bucket = check_bucket(_value(parsed, "--bucket", "Bucket name", prompt=prompt))
    region = endpoint = None
    provider = DEFAULT_S3_PROVIDER
    if backend == "s3":
        region = check_region(_value(parsed, "--region", "Region (like eu-west-1)", prompt=prompt))
        provider = check_provider(parsed.get("--provider") or DEFAULT_S3_PROVIDER)
        endpoint = parsed.get("--endpoint")
        if endpoint is not None:
            endpoint = check_endpoint(endpoint)
    path = check_path(_value(parsed, "--path", f"Path inside {bucket} (this box's own)",
                             default=hostname, prompt=prompt))
    key_id = check_secret(_value(parsed, "--key-id", "Key ID", prompt=prompt), "key ID")
    key = check_secret(_read_key(parsed), "key")
    max_age, external = _retention(parsed, prompt)
    return RemoteSpec(name=check_name(parsed.get("--remote-name") or DEFAULT_NAME), backend=backend,
                      bucket=bucket, path=path, key_id=key_id, key=key, max_age=max_age,
                      lifecycle_external=external, region=region, provider=provider,
                      endpoint=endpoint)


def _occupied_check(spec: RemoteSpec, yes: bool):
    """Whether to go on into a target path that already holds entries. This
    box's own current path is expected to; any other may be another box's."""
    def for_current(current: str):
        def occupied(entries: list[str]) -> bool:
            shown = ", ".join(entries[:5]) + (f" and {len(entries) - 5} more"
                                               if len(entries) > 5 else "")
            if spec.backup_remote == current:
                print(f"{spec.bucket}/{spec.path} holds this box's off-site copies ({shown}).")
                return True
            print(f"WARNING: {spec.bucket}/{spec.path} already holds {shown}. If another box "
                  f"uses this path, the two boxes expire each other's snapshots: give each box "
                  f"its own path (--path).")
            return yes or confirm(f"{COMMAND} set")
        return occupied
    return for_current


def commit(paths: BoxPaths, spec: RemoteSpec, yes: bool) -> int:
    """Probe the remote and, only when it passes, write both files
    (offsite_settings.apply, the path the dashboard's helper takes too).
    Raises Refused."""
    def confirm_replace(replaced: list[str]) -> bool:
        print("This replaces the off-site remote set now:\n  "
              + "\n  ".join(replaced) + f"\nwith {describe(spec)}.")
        return yes or confirm(f"{COMMAND} set")

    def announce() -> None:
        print(f"Checking {spec.backend} bucket {spec.bucket}: listing it, then writing, "
              f"reading back and deleting a test file under {spec.bucket}/{spec.path}...")

    applied = apply(paths, spec, confirm=confirm_replace, occupied=_occupied_check(spec, yes),
                    announce=announce)
    if applied is None:
        return 1
    _report(spec, applied.left_behind)
    return 0


def _report(spec: RemoteSpec, left_behind: str | None) -> None:
    print(f"Off-site remote set: {describe(spec)}.")
    if left_behind:
        print(f"NOTE: the key may not delete files, so the probe's test file {left_behind} "
              f"stays; that is fine with the bucket's own lifecycle rule. Remove it from "
              f"the provider's console if you like.")
    if spec.backend == "s3" and spec.max_age:
        print("NOTE: on an S3 bucket with versioning a delete leaves a noncurrent version; "
              "give the bucket a noncurrent-version expiry rule.")
    if spec.lifecycle_external:
        print("NOTE: boxmunge does not check the bucket's lifecycle rule; give snapshots and "
              "their .sig files the same rule.")
    print("The 03:00 backup-sync copies the snapshots there; to copy them now, run "
          "backup-sync in the deploy shell.")


def run_set(paths: BoxPaths, parsed) -> int:
    if not running_as_root():
        print(f"ERROR: backup-remote set writes root's rclone.conf and boxmunge.yml. "
              f"Run it as the supervisor account: {SET}", file=sys.stderr)
        return 1
    try:
        config = load_config(paths)
        spec = gather(parsed, str(config["hostname"]))
        return commit(paths, spec, parsed.has("--yes"))
    except (Refused, RemoteError, ConfigError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def cmd_backup_remote(args: list[str]) -> None:
    verb = args[0] if args else None
    paths = BoxPaths()
    if verb == "show":
        parse_args(COMMAND, args[1:])
        sys.exit(run_show(paths))
    if verb == "set":
        parsed = parse_args(COMMAND, args[1:], options=SET_OPTIONS, flags=SET_FLAGS)
        sys.exit(run_set(paths, parsed))
    usage_error(COMMAND, f"choose show or set, not: {' '.join(args) or '(nothing)'}")
