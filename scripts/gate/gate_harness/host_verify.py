"""host-verify: check a published release from the workstation: the GitHub
release and its assets, SHA256SUMS, the cosign signatures, the dashboard
starter's platforms and signature, and (optionally) the version-check answer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from gate_harness.core import (
    HOST, Ctx, HarnessError, Result, exit_code, failed, format_table, list_checks, passed,
    run_checks, skipped, write_summary,
)

ISSUER = "https://token.actions.githubusercontent.com"
STARTER = "ghcr.io/boxmunge/dashboard-starter"
VERSION_CHECK = "https://boxmunge.dev/v1/check"
SUMMED = ("boxmunge-install.sh", "boxmunge-{v}.tar.gz", "upgrade-notes.json", "sbom.json")
IDP_SBOMS = ("niobiumm-x86_64-unknown-linux-musl.cdx.json", "niobiumm-aarch64-unknown-linux-musl.cdx.json")


def idp_sboms(version: str) -> tuple[str, ...]:
    """The identity service's SBOMs, released from 0.14 on."""
    major, minor = version.split(".")[:2]
    return IDP_SBOMS if (int(major), int(minor)) >= (0, 14) else ()


def required_assets(version: str) -> list[str]:
    return [f"boxmunge-{version}.tar.gz", "boxmunge-install.sh", "boxmunge-install.sig",
            "boxmunge-install.cert", "sbom.json", "SHA256SUMS", "SHA256SUMS.sig",
            "SHA256SUMS.cert", "upgrade-notes.json", *idp_sboms(version)]


def release_view_problems(view_json: str, version: str) -> tuple[list[str], str]:
    doc = json.loads(view_json)
    names = [a["name"] for a in doc.get("assets") or []]
    problems = [f"missing asset {n}" for n in required_assets(version) if n not in names]
    if doc.get("isDraft"):
        problems.append("still a draft")
    want_pre = "-" in version
    if bool(doc.get("isPrerelease")) != want_pre:
        problems.append(f"isPrerelease={doc.get('isPrerelease')}, expected {want_pre}")
    desc = f"{doc.get('tagName')} draft={doc.get('isDraft')} prerelease={doc.get('isPrerelease')} {len(names)} assets"
    return problems, desc


def parse_sha256sums(text: str) -> dict[str, str]:
    sums = {}
    for ln in text.splitlines():
        m = re.match(r"^([0-9a-f]{64})\s+\*?(\S+)$", ln.strip())
        if not m:
            raise HarnessError(f"SHA256SUMS line does not parse: {ln!r}")
        sums[m.group(2)] = m.group(1)
    return sums


def sha256sums_problems(sums: dict[str, str], actual: dict[str, str | None], version: str) -> list[str]:
    """`actual` maps each summed file to its sha256 (None when not downloaded)."""
    problems = []
    for name in (*(n.format(v=version) for n in SUMMED), *idp_sboms(version)):
        if name not in sums:
            problems.append(f"{name} not listed")
    for name, want in sums.items():
        got = actual.get(name)
        if got is None:
            problems.append(f"{name} listed but not downloaded")
        elif got != want:
            problems.append(f"{name} sha256 {got[:12]} != listed {want[:12]}")
    return problems


def index_platforms(raw_json: str) -> set[str]:
    """os/arch of each image in an OCI index or Docker manifest list,
    attestation entries left out."""
    doc = json.loads(raw_json)
    kinds = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
    if doc.get("mediaType") not in kinds:
        raise HarnessError(f"not an image index: {doc.get('mediaType')}")
    found = set()
    for entry in doc.get("manifests") or []:
        if (entry.get("annotations") or {}).get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        p = entry.get("platform") or {}
        found.add(f"{p.get('os')}/{p.get('architecture')}")
    return found


def version_check_offers(body: str) -> dict[str, str]:
    """{kind: version} of the offers in a /v1/check answer."""
    doc = json.loads(body)
    return {k: doc[k]["version"] for k in ("security", "breakfix", "latest") if doc.get(k)}


def _v(ctx: Ctx) -> str:
    return ctx.opts.version


def _identity(ctx: Ctx) -> str:
    return f"https://github.com/{ctx.opts.repo}/.github/workflows/release.yml@refs/tags/v{_v(ctx)}"


def _downloaded(ctx: Ctx) -> Path:
    def fetch() -> Path:
        d = Path(ctx.opts.dir)
        d.mkdir(parents=True, exist_ok=True)
        argv = ["gh", "release", "download", f"v{_v(ctx)}", "--repo", ctx.opts.repo, "--dir", str(d), "--clobber"]
        for n in required_assets(_v(ctx)):
            argv += ["--pattern", n]
        cmd = ctx.run(argv, timeout=600)
        if not cmd.ok:
            raise HarnessError(f"gh release download failed: {cmd.err.strip()[:160]}")
        return d
    return ctx.cached("download", fetch)


@HOST.check("REL-VIEW")
def check_release_view(ctx: Ctx) -> Result:
    """The GitHub release is published with every asset, prerelease flag right."""
    cmd = ctx.run(["gh", "release", "view", f"v{_v(ctx)}", "--repo", ctx.opts.repo,
                   "--json", "assets,isDraft,isPrerelease,tagName"])
    if not cmd.ok:
        return failed(f"gh release view failed: {cmd.err.strip()[:120]}")
    problems, desc = release_view_problems(cmd.out, _v(ctx))
    return failed(f"{'; '.join(problems)} ({desc})") if problems else passed(desc)


@HOST.check("TAG-COMMIT")
def check_tag_commit(ctx: Ctx) -> Result:
    """The tag resolves (and names --expect-commit when given)."""
    tag = f"refs/tags/v{_v(ctx)}"
    cmd = ctx.run(["git", "ls-remote", f"https://github.com/{ctx.opts.repo}.git", tag, f"{tag}^{{}}"])
    if not cmd.ok or not cmd.out.strip():
        return failed(f"tag v{_v(ctx)} not found on the remote")
    refs = {}
    for ln in cmd.out.strip().splitlines():
        sha, name = ln.split("\t")
        refs[name] = sha
    # An annotated tag lists its commit as the peeled ref.
    sha = refs.get(f"{tag}^{{}}") or refs[tag]
    want = ctx.opts.expect_commit
    if want and not sha.startswith(want):
        return failed(f"v{_v(ctx)} is {sha}, expected {want}")
    return passed(f"v{_v(ctx)} -> {sha}")


@HOST.check("SHA256SUMS")
def check_sums(ctx: Ctx) -> Result:
    """Every SHA256SUMS entry matches the downloaded asset."""
    d = _downloaded(ctx)
    sums = parse_sha256sums((d / "SHA256SUMS").read_text())
    actual = {n: hashlib.sha256((d / n).read_bytes()).hexdigest() if (d / n).is_file() else None for n in sums}
    ctx.note(json.dumps({"listed": sums, "actual": actual}, indent=1))
    problems = sha256sums_problems(sums, actual, _v(ctx))
    return failed("; ".join(problems)) if problems else passed(f"{len(sums)} entries match")


def _verify_blob(ctx: Ctx, blob: str, sig: str) -> Result:
    d = _downloaded(ctx)
    cmd = ctx.run(["cosign", "verify-blob", "--certificate-identity", _identity(ctx),
                   "--certificate-oidc-issuer", ISSUER, "--signature", str(d / f"{sig}.sig"),
                   "--certificate", str(d / f"{sig}.cert"), str(d / blob)])
    ok = cmd.ok and "Verified OK" in cmd.out + cmd.err
    return passed(f"{blob}: Verified OK") if ok else failed(f"{blob}: rc {cmd.rc} {cmd.err.strip()[-120:]}")


@HOST.check("COSIGN-SUMS")
def check_cosign_sums(ctx: Ctx) -> Result:
    """cosign verify-blob of SHA256SUMS against the release-workflow identity."""
    return _verify_blob(ctx, "SHA256SUMS", "SHA256SUMS")


@HOST.check("COSIGN-INSTALLER")
def check_cosign_installer(ctx: Ctx) -> Result:
    """cosign verify-blob of boxmunge-install.sh against the release-workflow identity."""
    return _verify_blob(ctx, "boxmunge-install.sh", "boxmunge-install")


@HOST.check("STARTER-PLATFORMS")
def check_starter_platforms(ctx: Ctx) -> Result:
    """The dashboard starter tag is an index with linux/amd64 and linux/arm64."""
    ref = f"{STARTER}:{_v(ctx)}"
    cmd = ctx.run(["docker", "buildx", "imagetools", "inspect", "--raw", ref])
    if not cmd.ok:
        return failed(f"{ref}: {cmd.err.strip()[:120]}")
    found = index_platforms(cmd.out)
    missing = sorted({"linux/amd64", "linux/arm64"} - found)
    line = f"{ref}: {', '.join(sorted(found))}"
    return failed(f"{line}; missing {', '.join(missing)}") if missing else passed(line)


@HOST.check("STARTER-SIG")
def check_starter_sig(ctx: Ctx) -> Result:
    """cosign verify of the dashboard starter tag against the release identity."""
    ref = f"{STARTER}:{_v(ctx)}"
    cmd = ctx.run(["cosign", "verify", "--output", "json", "--certificate-oidc-issuer", ISSUER,
                   "--certificate-identity", _identity(ctx),
                   "--certificate-github-workflow-repository", ctx.opts.repo, ref])
    return passed(f"{ref}: signature verified") if cmd.ok else failed(f"{ref}: rc {cmd.rc} {cmd.err.strip()[-120:]}")


@HOST.check("VERSION-CHECK")
def check_version_check(ctx: Ctx) -> Result:
    """boxmunge.dev offers this release to a box on --version-check-from."""
    start = ctx.opts.version_check_from
    if not start:
        return skipped("no --version-check-from given (finals only, after releases.json is deployed)")
    cmd = ctx.run(["curl", "-sS", "--fail", "-m", "20", f"{VERSION_CHECK}?v={start}"])
    if not cmd.ok:
        return failed(f"version-check request failed: {cmd.err.strip()[:120]}")
    offers = version_check_offers(cmd.out)
    line = f"from {start}: " + (", ".join(f"{k}={v}" for k, v in offers.items()) or "no offer")
    return passed(line) if _v(ctx) in offers.values() else failed(line)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="host-verify", description=__doc__)
    p.add_argument("version", nargs="?", help="release version without the v, e.g. 0.13.6-rc.2")
    p.add_argument("--repo", default="boxmunge/boxmunge")
    p.add_argument("--dir", help="download directory (default: a new one under $TMPDIR)")
    p.add_argument("--evidence-dir", help="default: a new directory under $TMPDIR")
    p.add_argument("--expect-commit", help="tag commit (prefix) the tag must name")
    p.add_argument("--version-check-from", metavar="VERSION", help="ask boxmunge.dev what it offers this version")
    p.add_argument("--only", nargs="+", metavar="ID")
    p.add_argument("--skip", nargs="+", metavar="ID")
    p.add_argument("--list", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    opts = parser().parse_args(argv)
    if opts.list:
        print(list_checks(HOST))
        return 0
    if not opts.version or opts.version.startswith("v"):
        parser().error("give the version without the leading v, e.g. 0.13.6-rc.2")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = Path(tempfile.mkdtemp(prefix=f"host-verify-{opts.version}-", dir=os.environ.get("TMPDIR")))
    opts.dir = opts.dir or str(base / "assets")
    evidence = Path(opts.evidence_dir) if opts.evidence_dir else base / "evidence"
    evidence.mkdir(parents=True, exist_ok=False)
    rows = run_checks(HOST.plan("upgrade", set(), opts.only, opts.skip), Ctx(opts), evidence)
    print(format_table(rows))
    print(f"Evidence: {evidence}\nAssets: {opts.dir}")
    write_summary(evidence, rows, {"tool": "host-verify", "version": opts.version, "at": stamp})
    return exit_code(rows)
