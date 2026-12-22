"""Health (root and deploy), the dashboard worker and the starter image."""
from __future__ import annotations

import json

from gate_harness import parse
from gate_harness.core import BOX, Ctx, HarnessError, Result, failed, passed, skipped

SERVER = "/opt/boxmunge/bin/boxmunge-server"
WORKER_SOCKET = "boxmunge-apid-worker.socket"
WORKER_SERVICE = "boxmunge-app-admin.service"
DASHBOARD = "boxmunge-plugin-dashboard"
STARTER_REPO = "ghcr.io/boxmunge/dashboard-starter"


def health(ctx: Ctx, user: str | None) -> parse.Health:
    """`health --json` as root, or as `user`. Exit 0 or 1 (warnings) are
    normal; 2 is errors; anything else means it did not run."""
    def run() -> parse.Health:
        cmd = ctx.run([SERVER, "health", "--json"], user=user, timeout=300)
        if cmd.rc not in (0, 1, 2):
            raise HarnessError(f"health --json as {user or 'root'} exited {cmd.rc}: {cmd.err.strip()[:160]}")
        return parse.parse_health_json(cmd.out)
    return ctx.cached(f"health:{user}", run)


def _health_result(h: parse.Health) -> Result:
    line = parse.health_summary(h)
    return failed(line) if h.named("error") else passed(line)


@BOX.check("HEALTH-ROOT")
def check_health_root(ctx: Ctx) -> Result:
    """Root's health report has no ERR row."""
    return _health_result(health(ctx, None))


@BOX.check("HEALTH-DEPLOY")
def check_health_deploy(ctx: Ctx) -> Result:
    """Deploy's health report (root's record merged) has no ERR row."""
    return _health_result(health(ctx, "deploy"))


@BOX.check("HEALTH-KEY-ROWS")
def check_key_rows(ctx: Ctx) -> Result:
    """The platform rows every gate expects are present and OK (root)."""
    h = health(ctx, None)
    rows = parse.KEY_ROWS + (("upgrade-probation",) if ctx.opts.profile == "upgrade" else ())
    problems = parse.key_row_problems(h, rows)
    ctx.note("rows checked: " + ", ".join(rows))
    if problems:
        return failed("; ".join(problems))
    return passed(f"{len(rows)} key rows OK")


@BOX.check("WORKER")
def check_worker(ctx: Ctx) -> Result:
    """The dashboard worker socket and app-admin service are active (UI enabled)."""
    enabled = ctx.run(["systemctl", "is-enabled", WORKER_SOCKET])
    if enabled.out.strip() != "enabled":
        return skipped(f"{WORKER_SOCKET} is {enabled.out.strip() or 'unknown'} (UI not enabled)")
    states = {}
    for unit in (WORKER_SOCKET, WORKER_SERVICE):
        states[unit] = ctx.run(["systemctl", "is-active", unit]).out.strip()
    line = ", ".join(f"{u}={s}" for u, s in states.items())
    return passed(line) if all(s == "active" for s in states.values()) else failed(line)


@BOX.check("STARTER-PLATFORM")
def check_starter_platform(ctx: Ctx) -> Result:
    """The dashboard runs the signed starter image built for this box's platform."""
    container = ctx.run(["docker", "inspect", "--format", "{{.Image}}", DASHBOARD])
    if not container.ok:
        return skipped(f"no {DASHBOARD} container (UI not enabled)")
    image = ctx.run(["docker", "image", "inspect", container.out.strip()])
    if not image.ok:
        raise HarnessError(f"docker image inspect {container.out.strip()} failed")
    doc = json.loads(image.out)[0]
    arch = parse.host_arch(ctx.run(["uname", "-m"]).out)
    plat = f"{doc.get('Os')}/{doc.get('Architecture')}"
    digests = [d for d in doc.get("RepoDigests") or [] if d.startswith(STARTER_REPO + "@")]
    origin = digests[0] if digests else "a local build (no ghcr RepoDigest)"
    line = f"{plat} on {arch}; {origin}"
    if plat != f"linux/{arch}":
        return failed(line)
    if not digests and not ctx.opts.source_starter:
        return failed(line + " (pass --source-starter when the gate swapped in a source build)")
    return passed(line)
