# SPDX-License-Identifier: Apache-2.0
"""Caddy's and the containers' json-file logs, bounded by age.

Each container's log is `<id>-json.log` (the active segment, which dockerd
keeps open and writes) and rotated `<id>-json.log.N` (`.N.gz` with
compress), N=1 the newest, in `<DockerRootDir>/containers/<id>/`. Docker
rotates only by size: there is no API, signal or option to rotate by time,
and changing max-size means recreating the container. So:

- a rotated segment whose newest line is past the cutoff is removed whole
  (plan.Remove, checked by device and inode like every other removal);
- any other segment, the active one included, has its lines past the cutoff
  blanked in place (plan.Scrub, scrub.py says why that is the safe way);
- a compressed segment is never rewritten: it goes whole once its newest
  line is past the cutoff, and until then is reported;
- an uncompressed rotated segment of a container with compress on is left to
  dockerd, which is compressing it.

Blanking removes only lines past the cutoff, never a younger one, so the
daily run does it without --purge-now; --purge-now changes nothing here.

Not bounded, as a standing warning for a project's container
(SourcePlan.warnings: printed, kept in the run's record for the
retention-bounds health check, but the run does not exit 1, since
compose_service_rules lets a project choose them; for Caddy, whose settings
are boxmunge's, a problem): another log
driver than json-file (`local`), and max-file 1 with a max-size (dockerd then
truncates the active file in place when it rotates, so a planned offset
could hold new lines). Also a warning: a line dated over a day ahead of the
clock, at which blanking stops for that segment.

Refused, and reported as a problem (the run exits 1 and health warns): a LogPath
that is not exactly where dockerd keeps it, a segment that is a link, has
another hard link or is not root's, and a line that is not dockerd's format
(nothing at or after it is touched).

Holds: a box hold on `caddy` or `containers` keeps that source whole
(holding.hold_back). A project hold on `containers` keeps the project's
containers' (and its staging copy's) log lines from age-based scrubbing. A project hold on `caddy` keeps
Caddy's lines for the project's domains (domain_index), its stderr lines and
any line it cannot attribute to another project (a host no project serves
now included); while a held project's domains cannot be read, every Caddy
line is kept.
"""
from __future__ import annotations

import json
import os
import re
import zlib
from pathlib import Path

from boxmunge import domain_index
from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow
from boxmunge.holds.api import HoldSet
from boxmunge.holds.model import HoldError
from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout
from boxmunge.log_bounds.jsonfile import Entry, Unexpected, scan
from boxmunge.log_bounds.plan import DAY_SECONDS, Held, Remove, Scrub, SourcePlan
from boxmunge.paths import STAGING_SUFFIX
from boxmunge.retention.docker_logs import CADDY_CONTAINER

CADDY_SOURCE = "caddy log"
CONTAINERS_SOURCE = "container logs"
CADDY_PROJECT = "caddy"            # caddy/compose.yml's compose project (a reserved name)
CHUNK = 1 << 20
GZ_LIMIT = 2 << 30                 # decompressed bytes read from one .gz segment
_ID = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_TRUE = frozenset({"1", "t", "T", "TRUE", "true", "True"})   # Go's strconv.ParseBool
_PORT = re.compile(r"(.+):\d{1,5}")


def plan_caddy(layout: Layout, host, horizon, paths, holds: HoldSet) -> SourcePlan:
    plan = SourcePlan(CADDY_SOURCE)
    if horizon is None:
        return plan
    found = [c for c in host.docker_containers() if c.name == CADDY_CONTAINER]
    if not found:
        plan.notes.append(f"container {CADDY_CONTAINER} not found: nothing to bound")
        return plan
    _container(plan, layout, host, horizon, host.docker_root(), found[0], holds,
               _caddy_keep(paths, holds, plan), caddy=True)
    return plan


def plan_containers(layout: Layout, host, horizon, paths, holds: HoldSet) -> SourcePlan:
    plan = SourcePlan(CONTAINERS_SOURCE)
    if horizon is None:
        return plan
    containers = [c for c in host.docker_containers() if c.name != CADDY_CONTAINER]
    if containers:
        root = host.docker_root()
        for c in containers:
            _container(plan, layout, host, horizon, root, c, holds, None)
    return plan


def _label(c) -> str:
    return c.name if _NAME.fullmatch(c.name) else f"container {c.id[:12] or '?'}"


def _project_holds(holds: HoldSet, project: str | None) -> tuple[str, ...]:
    """Project holds on `containers` for the compose project's box project
    (`<name>` or its staging copy `<name>-staging`). A label that is no valid
    project name matches no hold (box holds are hold_back's)."""
    if project is None:
        return ()
    names = {project}
    if project.endswith(STAGING_SUFFIX):
        names.add(project[:-len(STAGING_SUFFIX)])
    ids: list[str] = []
    for name in sorted(names):
        try:
            ids += [h.id for h in holds.holding("containers", name) if h.project is not None]
        except HoldError:
            continue
    return tuple(dict.fromkeys(ids))


def _container(plan: SourcePlan, layout: Layout, host, horizon, root: str, c,
               holds: HoldSet, keep, *, caddy: bool = False) -> None:
    # A project's log driver and max-file are its own choice (a standing
    # warning); Caddy's are boxmunge's (caddy/compose.yml), so drift is a problem.
    unbounded = plan.problems if caddy else plan.warnings
    label = _label(c)
    if c.driver != "json-file":
        if c.driver != "none" or caddy:
            unbounded.append(f"{label}: log driver {ascii(c.driver)}: its logs are not "
                                 f"bounded by age (only json-file logs are scrubbed); give "
                                 f"it the json-file driver to bound them")
        return
    if not c.log_path:
        return                                  # never started: no log yet
    base = f"{c.id}-json.log"
    if not _ID.fullmatch(c.id) or c.log_path != f"{root}/containers/{c.id}/{base}":
        plan.problems.append(f"{label}: its LogPath {ascii(c.log_path)} is not where dockerd "
                             f"keeps it ({root}/containers/<id>/<id>-json.log); not touched")
        return
    max_file = c.options.get("max-file", "1")
    if not max_file.isdigit():
        plan.problems.append(f"{label}: max-file {ascii(max_file)} is not a number; not touched")
        return
    truncates = "max-size" in c.options and int(max_file) < 2
    compress = c.options.get("compress") in _TRUE
    where = layout.at(Path(c.log_path).parent)
    dir_fd = files.open_dir(where)
    if dir_fd is None:
        return                                  # removed since it was listed
    actions: list = []
    try:
        names = _segments(dir_fd, base)
        present = {name for _, name in names}
        for n, name in names:
            if name.endswith(".gz"):
                if f"{base}.{n}" in present:
                    plan.notes.append(f"{where / name}: dockerd is compressing it; next run")
                    continue
                _gz(plan, actions, where, dir_fd, name, layout, horizon, keep)
            elif n and compress:
                plan.notes.append(f"{where / name}: left to dockerd, which compresses it")
            elif not n and truncates:
                unbounded.append(
                    f"{label}: max-file {max_file} with a max-size: dockerd truncates its active "
                    f"log in place when it rotates, so blanking it could hit new lines; not "
                    f"bounded by age (give it max-file 2 or more)")
            else:
                _plain(plan, actions, where, dir_fd, name, n, layout, horizon, keep,
                       _canary(host, c, label) if not n else None)
    finally:
        os.close(dir_fd)
    held = _project_holds(holds, c.project)
    if held:
        plan.held += [Held(a.where, a.name, a.first, a.last, held)
                      for a in actions if a.first is not None]
        plan.notes += [f"not finished while held: a half-blanked line in {a.where / a.name}"
                       for a in actions if a.first is None]
    else:
        plan.actions += actions


def _segments(dir_fd: int, base: str) -> list[tuple[int, str]]:
    """(N, name) of the log's segments, oldest (highest N) first; 0 is the active one."""
    pattern = re.compile(re.escape(base) + r"(?:\.([1-9]\d{0,3})(\.gz)?)?")
    found = []
    for name in files.entries(dir_fd):
        m = pattern.fullmatch(name)
        if m:
            found.append((int(m.group(1) or 0), 1 if m.group(2) else 0, name))
    return [(n, name) for n, _, name in sorted(found, reverse=True)]


def _open(plan: SourcePlan, where: Path, dir_fd: int, name: str, layout: Layout):
    try:
        fd = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, None                       # rotated away meanwhile
    except NotPlainFileError as e:
        plan.problems.append(f"{where / name}: never touched: {e}")
        return None, None
    except OSError as e:
        plan.problems.append(f"{where / name}: cannot open it: {e}")
        return None, None
    st = os.fstat(fd)
    if st.st_uid != layout.owner[0]:
        os.close(fd)
        plan.problems.append(f"{where / name}: owned by uid {st.st_uid}, not root as dockerd's "
                             f"logs are; never touched")
        return None, None
    return fd, st


def _plain(plan, actions, where, dir_fd, name, n, layout, horizon, keep, canary) -> None:
    fd, st = _open(plan, where, dir_fd, name, layout)
    if fd is None:
        return
    try:
        sc = scan(_chunks(fd, st.st_size), horizon.cutoff, keep)
    finally:
        os.close(fd)
    if sc.unexpected:
        plan.problems.append(
            f"{where / name}: {sc.unexpected}: not a line as dockerd writes it, so nothing at or "
            f"after it is blanked. It may be a line an earlier run blanked only in part (it "
            f"stopped, or the power went, mid-write); it is not finished by guesswork. Lines "
            f"before it are still blanked each run; the lines after it stay until dockerd "
            f"deletes this segment, when it rotates past max-file (never, with no max-size). "
            f"Recreating the container starts a new, empty log and clears it sooner. `docker "
            f"logs` may silently stop reading the segment at that line, so lines after it can be "
            f"missing from its output meanwhile")
    if sc.young is not None and sc.young.time > horizon.now.timestamp() + DAY_SECONDS:
        plan.warnings.append(f"{where / name}: a line is dated {sc.young.raw_time}, over a day "
                             f"ahead of the clock; blanking stops there for this segment "
                             f"(check the box's clock)")
    if n and sc.whole:
        when = sc.last if sc.last is not None else st.st_mtime
        actions.append(Remove(where, name, files.ident_of(st),
                              sc.first if sc.first is not None else when, when, st.st_size))
    elif sc.runs:
        actions.append(Scrub(where, name, files.ident_of(st), tuple(sc.runs), sc.lines,
                             sc.first, sc.last, sc.kept,
                             _at(canary, sc.young) if canary and sc.young else None))
    if sc.kept:
        plan.notes.append(f"{where / name}: {sc.kept} line(s) older than the limit kept for "
                          f"a held project")


def _gz(plan, actions, where, dir_fd, name, layout, horizon, keep) -> None:
    fd, st = _open(plan, where, dir_fd, name, layout)
    if fd is None:
        return
    try:
        sc = scan(_gz_chunks(fd), horizon.cutoff, keep)
    finally:
        os.close(fd)
    if sc.unexpected:
        plan.problems.append(f"{where / name}: {sc.unexpected}; not removed (it goes once "
                             f"dockerd's rotation removes it, or remove it by hand)")
    elif sc.whole:
        when = sc.last if sc.last is not None else st.st_mtime
        actions.append(Remove(where, name, files.ident_of(st),
                              sc.first if sc.first is not None else when, when, st.st_size))
    elif sc.lines or sc.kept:
        plan.notes.append(f"kept {where / name}: compressed, so its lines are not blanked; "
                          f"removed whole once its newest line passes the limit")


def _chunks(fd: int, size: int):
    """The file's bytes up to `size` (its size when opened: dockerd appends meanwhile)."""
    offset = 0
    while offset < size:
        chunk = os.pread(fd, min(CHUNK, size - offset), offset)
        if not chunk:
            return
        offset += len(chunk)
        yield chunk


def _gz_chunks(fd: int):
    z = zlib.decompressobj(31)
    total = 0
    with os.fdopen(os.dup(fd), "rb") as f:
        while True:
            raw = f.read(CHUNK)
            try:
                out = z.decompress(raw, CHUNK) if raw else z.flush()
                while out:
                    total += len(out)
                    if total > GZ_LIMIT:
                        raise Unexpected(f"over {GZ_LIMIT >> 30} GiB decompressed")
                    yield out
                    out = z.decompress(z.unconsumed_tail, CHUNK) if z.unconsumed_tail else b""
            except zlib.error as e:
                raise Unexpected(f"not readable gzip ({e})") from e
            if not raw:
                if not z.eof:
                    raise Unexpected("its gzip stream is cut short")
                return


def _canary(host, c, label: str):
    def check(young: Entry) -> None:
        if host.docker_log_lines(c.id, young.time, young.time + 1.0) < 1:
            raise BoundsError(
                f"{label}: after blanking, `docker logs` gives no line at {young.raw_time}, "
                f"where the log holds one: docker logs may no longer read this log. Check "
                f"`sudo docker logs --since 10m {c.id[:12]}`")
    return check


def _at(check, young: Entry):
    return lambda: check(young)


def _caddy_keep(paths, holds: HoldSet, plan: SourcePlan):
    """What a project hold on `caddy` keeps of Caddy's lines (None: no such hold)."""
    held = holds.projects("caddy")
    if not held:
        return None
    index = domain_index.collect(paths)
    unknown = sorted(p for p in held
                     if (e := domain_index.project_entry(index, p)) is None or e.problem)
    if unknown:
        plan.notes.append(f"held project(s) {', '.join(unknown)}: domains unknown (not "
                          f"deployed, or their manifest cannot be read), so every Caddy line "
                          f"is kept while the hold is open")
        return lambda e: True

    def keep(e: Entry) -> bool:
        if e.stream == "stderr":
            return True
        name = _request_host(e.log)
        if name is None:
            return True
        found = domain_index.lookup(index, name)
        # A host no project serves now may be one a held project served before.
        return not found or any(m.domain.project in held for m in found)
    return keep


def _request_host(log: str) -> str | None:
    """The `request.host` of a Caddy access log line, without a port."""
    try:
        doc = json.loads(log)
    except (ValueError, RecursionError):
        return None
    request = doc.get("request") if isinstance(doc, dict) else None
    host = request.get("host") if isinstance(request, dict) else None
    if not isinstance(host, str) or not host:
        return None
    m = _PORT.fullmatch(host)
    return m.group(1) if m and not host.startswith("[") else host
