# SPDX-License-Identifier: Apache-2.0
"""release.yml's identity service (IdP) image wiring: who holds the deploy
key, the order against SHA256SUMS, the signer, and the pre-0.14 skip.

Steps' shell runs here with stand-ins for docker and cosign where it runs at
all: no Docker, registry, network or private repository.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
TEXT = (REPO / ".github/workflows/release.yml").read_text()
WORKFLOW = yaml.safe_load(TEXT)
JOBS = WORKFLOW["jobs"]
SOURCE_JOB = JOBS["idp-source"]
PUBLISH = JOBS["publish"]["steps"]
IDENTITY = "https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v$version"


def _step(steps, name):
    (step,) = [s for s in steps if s.get("name") == name]
    return step


FETCH = _step(SOURCE_JOB["steps"], "Fetch the pinned identity service source")
SBOM = _step(SOURCE_JOB["steps"], "Generate the identity service SBOMs")
BUILD = _step(PUBLISH, "Publish the signed identity service image")
ANONYMOUS = _step(PUBLISH, "Check the identity service image pulls anonymously")
PIN = _step(PUBLISH, "Pin the identity service image in the bundle")
ATTACH = _step(PUBLISH, "Attach the identity service SBOMs")
SIGN = _step(PUBLISH, "Sign artifacts (cosign keyless)")


def test_the_deploy_key_lives_in_one_read_only_step():
    assert re.findall(r"secrets\.\w+", TEXT) == ["secrets.TUNGSTENN_NG_DEPLOY_KEY"]
    assert FETCH["env"] == {"DEPLOY_KEY": "${{ secrets.TUNGSTENN_NG_DEPLOY_KEY }}"}
    assert SOURCE_JOB["permissions"] == {"contents": "read"}
    assert SOURCE_JOB["environment"] == "release" and SOURCE_JOB["needs"] == "build"
    assert "environment" not in JOBS["publish"] and "environment" not in JOBS["build"]
    steps = SOURCE_JOB["steps"]
    checkout = steps[0]
    assert checkout["with"] == {"ref": "${{ github.sha }}", "persist-credentials": False}
    # Third-party tools are installed only after the key is gone.
    install = next(i for i, s in enumerate(steps) if "install-action" in s.get("uses", ""))
    assert steps.index(FETCH) < install < steps.index(SBOM)
    run = FETCH["run"]
    assert "StrictHostKeyChecking=yes" in run and "trap 'rm -rf \"$ssh_dir\"' EXIT" in run
    assert run.index("clone --quiet --depth 1") < run.rindex('rm -rf "$ssh_dir"') < run.index("build-idp-image.sh")
    assert "build-idp-image.sh \"$RUNNER_TEMP/tungstenn-ng\" verify" in run


def test_publish_waits_for_the_source_and_pins_before_signing():
    assert JOBS["publish"]["needs"] == ["build", "idp-source"]
    order = [PUBLISH.index(s) for s in (BUILD, ANONYMOUS, PIN, SIGN)]
    assert order == sorted(order)
    gate = _step(PUBLISH, "A published release is never re-run")
    assert PUBLISH.index(gate) < PUBLISH.index(BUILD)
    draft = next(i for i, s in enumerate(PUBLISH) if s.get("with", {}).get("draft") is True)
    public = next(i for i, s in enumerate(PUBLISH) if "--draft=false" in s.get("run", ""))
    assert draft < PUBLISH.index(ATTACH) < public
    assert 'done < dist/idp-assets.txt' in SIGN["run"]
    assert re.search(r'sha256sum [^>\n]*"\$\{idp_assets\[@\]\}" > SHA256SUMS', SIGN["run"])


def test_the_image_is_signed_and_verified_as_the_starter_is():
    run = BUILD["run"]
    starter = _step(PUBLISH, "Publish signed dashboard starter")["run"]
    builders = re.findall(r"--driver-opt image=(\S+)", run)
    assert builders and builders == re.findall(r"--driver-opt image=(\S+)", starter)
    assert run.index("idp-release.py labels") < run.index("cosign sign --yes") < run.index("cosign verify")
    assert 'cosign sign --yes "$image@$digest"' in run
    for text in (run, ANONYMOUS["run"]):
        assert f'--certificate-identity "{IDENTITY}"' in text
        assert "--certificate-github-workflow-repository boxmunge/boxmunge" in text
        assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in text
    assert '--certificate-github-workflow-sha "$GITHUB_SHA"' in run
    assert 'push "$image"' in run and ":$version" not in run


def test_no_credential_reaches_the_anonymous_check():
    assert "env" not in ANONYMOUS
    for credential in ("secrets.", "github.token", "REGISTRY_TOKEN", "login", "idp-docker"):
        assert credential not in ANONYMOUS["run"]


def test_every_idp_step_runs_strict_and_unconditionally():
    for step in (FETCH, SBOM, BUILD, ANONYMOUS, PIN, ATTACH):
        assert step["run"].startswith("set -euo pipefail\n") and "shell" not in step
        assert "if" not in step and not step.get("continue-on-error")


# --- the shell of the steps -----------------------------------------------

def _shell(step, tmp_path, tag, *, files=()):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for tool in ("docker", "cosign", "gh", "git"):
        stub = bin_dir / tool
        stub.write_text('#!/bin/sh\necho "$(basename "$0") $*" >> "$CALLS"\n')
        stub.chmod(0o755)
    runner = tmp_path / "runner"
    for rel, content in files:
        (runner / rel).parent.mkdir(parents=True, exist_ok=True)
        (runner / rel).write_text(content)
    runner.mkdir(exist_ok=True)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(runner),
           "GITHUB_REF_NAME": tag, "CALLS": str(tmp_path / "calls"), "GITHUB_SHA": "f" * 40,
           "GITHUB_ACTOR": "boxmunge", "GITHUB_REPOSITORY": "boxmunge/boxmunge", "DEPLOY_KEY": "",
           "REGISTRY_TOKEN": "t", "GH_TOKEN": "t"}
    script = tmp_path / "step.sh"
    script.write_text(step["run"])
    proc = subprocess.run(["bash", "--noprofile", "--norc", "-e", str(script)], cwd=tmp_path / "cwd",
                          capture_output=True, text=True, timeout=60, env=env)
    calls = (tmp_path / "calls").read_text().splitlines() if (tmp_path / "calls").exists() else []
    return proc, calls, runner


def _cwd(tmp_path):
    """The workspace: scripts and src from the repository, plus dist/."""
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / "scripts").symlink_to(REPO / "scripts")
    (cwd / "src").symlink_to(REPO / "src")
    return cwd


def test_before_0_14_nothing_is_fetched_built_or_pinned(tmp_path):
    cwd = _cwd(tmp_path)
    proc, calls, runner = _shell(FETCH, tmp_path, "v0.13.9")
    assert proc.returncode == 0, proc.stderr
    assert (runner / "idp-source/skip").exists() and calls == []
    proc, calls, _ = _shell(BUILD, tmp_path, "v0.13.9")
    assert proc.returncode == 0 and calls == [], proc.stderr
    proc, calls, _ = _shell(ANONYMOUS, tmp_path, "v0.13.9")
    assert proc.returncode == 0 and calls == [], proc.stderr
    (cwd / "dist").mkdir()
    subprocess.run([sys.executable, str(REPO / "scripts/build-bundle.py"), cwd / "dist/boxmunge-0.13.9.tar.gz",
                    _stage(tmp_path), "boxmunge"], check=True)
    bundle = (cwd / "dist/boxmunge-0.13.9.tar.gz").read_bytes()
    (cwd / "dist/boxmunge-install.sh").write_bytes(b"#!/bin/sh\n__PAYLOAD__\n" + base64.encodebytes(bundle))
    proc, _, _ = _shell(PIN, tmp_path, "v0.13.9")
    assert proc.returncode == 0, proc.stderr
    assert (cwd / "dist/idp-assets.txt").read_text() == ""
    assert (cwd / "dist/boxmunge-0.13.9.tar.gz").read_bytes() == bundle
    proc, calls, _ = _shell(ATTACH, tmp_path, "v0.13.9")
    assert proc.returncode == 0 and calls == [], proc.stderr


def _stage(tmp_path):
    stage = tmp_path / "stage"
    (stage / "boxmunge/src/boxmunge/identity").mkdir(parents=True)
    (stage / "boxmunge/src/boxmunge/identity/realms.py").write_text("#\n")
    return stage


def test_from_0_14_a_missing_deploy_key_stops_the_release(tmp_path):
    _cwd(tmp_path)
    proc, calls, _ = _shell(FETCH, tmp_path, "v0.14.0-rc.1")
    assert proc.returncode == 1 and "TUNGSTENN_NG_DEPLOY_KEY" in proc.stdout and calls == []


def test_a_build_without_a_skip_marker_before_0_14_is_refused(tmp_path):
    """The two jobs agree on the gate: a fetched source is never ignored."""
    _cwd(tmp_path)
    proc, _, _ = _shell(BUILD, tmp_path, "v0.13.9", files=[("idp-source/source.tar", "")])
    assert proc.returncode == 1


def test_from_0_14_the_pin_step_pins_the_digest_and_lists_the_sboms(tmp_path):
    cwd = _cwd(tmp_path)
    (cwd / "dist").mkdir()
    subprocess.run([sys.executable, str(REPO / "scripts/build-bundle.py"), cwd / "dist/boxmunge-0.14.0.tar.gz",
                    _stage(tmp_path), "boxmunge"], check=True)
    bundle = (cwd / "dist/boxmunge-0.14.0.tar.gz").read_bytes()
    (cwd / "dist/boxmunge-install.sh").write_bytes(b"#!/bin/sh\n__PAYLOAD__\n" + base64.encodebytes(bundle))
    digest = "sha256:" + "9" * 64
    sboms = [(f"idp-source/sbom/tungstenn-{t}.cdx.json", json.dumps({"t": t}))
             for t in ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")]
    proc, _, _ = _shell(PIN, tmp_path, "v0.14.0", files=[("idp/digest", digest + "\n"), *sboms])
    assert proc.returncode == 0, proc.stderr
    assert (cwd / "dist/idp-assets.txt").read_text().split() == [
        "tungstenn-ng-x86_64-unknown-linux-musl.cdx.json", "tungstenn-ng-aarch64-unknown-linux-musl.cdx.json"]
    check = subprocess.run([sys.executable, str(REPO / "scripts/idp-release.py"), "check", "--bundle",
                            cwd / "dist/boxmunge-0.14.0.tar.gz", "--installer", cwd / "dist/boxmunge-install.sh",
                            "--digest", digest], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    proc, calls, _ = _shell(ATTACH, tmp_path, "v0.14.0")
    assert proc.returncode == 0, proc.stderr
    assert calls == ["gh release upload v0.14.0 --repo boxmunge/boxmunge --clobber "
                     "dist/tungstenn-ng-x86_64-unknown-linux-musl.cdx.json "
                     "dist/tungstenn-ng-aarch64-unknown-linux-musl.cdx.json"]
