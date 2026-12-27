# SPDX-License-Identifier: Apache-2.0
"""release.yml's identity service (IdP) image wiring: the anonymous source
fetch, the order against SHA256SUMS, the signer, the provenance attestation,
and the pre-0.14 skip.

Steps' shell runs here with stand-ins for docker, cosign and git where it runs
at all: no Docker, registry or network.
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
IMAGE_JOB = JOBS["idp-image"]
SBOM_JOB = JOBS["idp-sbom"]
PUBLISH = JOBS["publish"]["steps"]
IDENTITY = "https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v$version"
GATED = "needs.build.outputs.idp == 'true'"


def _step(steps, name):
    (step,) = [s for s in steps if s.get("name") == name]
    return step


GATE = _step(JOBS["build"]["steps"], "Identity service pin gate")
BUILD = _step(IMAGE_JOB["steps"], "Build and push the identity service image")
SBOM = _step(SBOM_JOB["steps"], "Generate the identity service SBOMs")
DOWNLOAD = _step(PUBLISH, "Download the identity service SBOMs")
SIGN_IMAGE = _step(PUBLISH, "Sign the identity service image")
ANONYMOUS = _step(PUBLISH, "Check the identity service image pulls anonymously")
PIN = _step(PUBLISH, "Pin the identity service image in the bundle")
ATTACH = _step(PUBLISH, "Attach the identity service SBOMs")
SIGN = _step(PUBLISH, "Sign artifacts (cosign keyless)")


def test_the_gate_decides_in_build_and_fails_closed():
    assert JOBS["build"]["outputs"]["idp"] == "${{ steps.idp.outputs.idp }}"
    assert GATE["id"] == "idp" and "env" not in GATE
    run = GATE["run"]
    assert 'gate="$(python3 scripts/idp-release.py gate --tag "$GITHUB_REF_NAME")"' in run
    assert "true|false)" in run and "*) echo \"::error::" in run


def test_the_source_is_fetched_anonymously_by_the_gated_jobs():
    """The source is public: no secret, no environment, no credential in the fetch."""
    assert re.findall(r"secrets\.\w+", TEXT) == []
    assert "DEPLOY_KEY" not in TEXT
    for job in (IMAGE_JOB, SBOM_JOB):
        assert job["if"] == GATED and job["needs"] == "build" and "environment" not in job
        assert "id-token" not in job["permissions"] and job["permissions"]["contents"] == "read"
        fetch = _step(job["steps"], "Fetch the pinned identity service source")
        assert "env" not in fetch
        assert fetch["run"] == 'bash scripts/fetch-idp-source.sh "$RUNNER_TEMP/niobiumm"'
        assert job["steps"][0]["with"] == {"ref": "${{ github.sha }}", "persist-credentials": False}
    assert IMAGE_JOB["permissions"] == {"contents": "read", "packages": "write"}
    assert SBOM_JOB["permissions"] == {"contents": "read"}
    assert all("environment" not in job for job in JOBS.values())
    assert all("uses" not in s for s in IMAGE_JOB["steps"][1:])


def test_only_sboms_and_a_digest_leave_the_idp_jobs():
    uploads = [s for j in JOBS.values() for s in j["steps"] if "upload-artifact" in s.get("uses", "")]
    idp = [s for s in uploads if s["with"]["name"].startswith("idp")]
    assert [s["with"]["path"] for s in idp] == ["${{ runner.temp }}/idp-sbom/*.cdx.json"]
    assert IMAGE_JOB["outputs"] == {"digest": "${{ steps.image.outputs.digest }}"}
    assert "niobiumm" not in " ".join(str(s["with"]["path"]) for s in uploads)


def test_the_fetch_script_clones_anonymously_then_verifies_the_pin():
    run = (REPO / "scripts/fetch-idp-source.sh").read_text()
    assert '"https://github.com/$repo.git"' in run and "GIT_TERMINAL_PROMPT=0" in run
    assert "-c credential.helper=" in run and "ssh" not in run.lower() and "KEY" not in run
    assert run.index('--branch "$tag"') < run.index('"$dest" verify')


def test_publish_runs_only_on_a_consistent_gate():
    publish = JOBS["publish"]
    assert publish["needs"] == ["build", "idp-image", "idp-sbom"]
    cond = " ".join(publish["if"].split())
    assert cond.startswith("!cancelled() && needs.build.result == 'success' && (")
    assert ("needs.build.outputs.idp == 'false' && needs.idp-image.result == 'skipped' "
            "&& needs.idp-sbom.result == 'skipped'") in cond
    assert ("needs.build.outputs.idp == 'true' && needs.idp-image.result == 'success' "
            "&& needs.idp-sbom.result == 'success'") in cond


def test_publish_signs_and_pins_before_sha256sums():
    order = [PUBLISH.index(s) for s in (DOWNLOAD, SIGN_IMAGE, ANONYMOUS, PIN, SIGN)]
    assert order == sorted(order)
    gate = _step(PUBLISH, "A published release is never re-run")
    assert PUBLISH.index(gate) < PUBLISH.index(DOWNLOAD)
    assert DOWNLOAD["if"] == GATED
    draft = next(i for i, s in enumerate(PUBLISH) if s.get("with", {}).get("draft") is True)
    public = next(i for i, s in enumerate(PUBLISH) if "--draft=false" in s.get("run", ""))
    assert draft < PUBLISH.index(ATTACH) < public
    assert 'done < dist/idp-assets.txt' in SIGN["run"]
    assert re.search(r'sha256sum [^>\n]*"\$\{idp_assets\[@\]\}" > SHA256SUMS', SIGN["run"])


def test_the_image_is_built_and_signed_as_the_starter_is():
    run = BUILD["run"]
    starter = _step(PUBLISH, "Publish signed dashboard starter")["run"]
    builders = re.findall(r"--driver-opt image=(\S+)", run)
    assert builders and builders == re.findall(r"--driver-opt image=(\S+)", starter)
    assert run.index("build-idp-image.sh") < run.index("idp-release.py labels") < run.index('"digest=$digest"')
    assert "cosign" not in run and 'push "$image"' in run and ":$version" not in run
    assert "docker logout ghcr.io" in run and 'rm -rf "$DOCKER_CONFIG"' in run
    sign = SIGN_IMAGE["run"]
    assert 'cosign sign --yes "$image@$IDP_DIGEST"' in sign and "docker logout ghcr.io" in sign
    assert '--certificate-github-workflow-sha "$GITHUB_SHA"' in sign
    for text in (sign, ANONYMOUS["run"]):
        assert f'--certificate-identity "{IDENTITY}"' in text
        assert "--certificate-github-workflow-repository boxmunge/boxmunge" in text
        assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in text


def test_no_credential_reaches_the_anonymous_check():
    for credential in ("secrets.", "github.token", "REGISTRY_TOKEN", "login", "idp-docker"):
        assert credential not in ANONYMOUS["run"] and credential not in str(ANONYMOUS["env"])


def test_every_idp_step_runs_strict():
    for step in (GATE, BUILD, SBOM, SIGN_IMAGE, ANONYMOUS, PIN, ATTACH):
        assert step["run"].startswith("set -euo pipefail\n") and "shell" not in step
        assert "if" not in step and not step.get("continue-on-error")


# --- the shell of the steps -----------------------------------------------

def _shell(step, tmp_path, tag, *, files=(), env=None, script=None, stubs=("docker", "cosign", "gh", "git", "ssh")):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for tool in stubs:
        stub = bin_dir / tool
        stub.write_text('#!/bin/sh\necho "$(basename "$0") $*" >> "$CALLS"\n')
        stub.chmod(0o755)
    runner = tmp_path / "runner"
    runner.mkdir(exist_ok=True)
    for rel, content in files:
        (runner / rel).parent.mkdir(parents=True, exist_ok=True)
        (runner / rel).write_text(content)
    full = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(runner),
            "GITHUB_REF_NAME": tag, "CALLS": str(tmp_path / "calls"), "GITHUB_SHA": "f" * 40,
            "GITHUB_ACTOR": "boxmunge", "GITHUB_REPOSITORY": "boxmunge/boxmunge", "REGISTRY_TOKEN": "t",
            "GH_TOKEN": "t", "GITHUB_OUTPUT": str(tmp_path / "output"), "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1", **(env or {})}
    (tmp_path / "calls").unlink(missing_ok=True)
    path = tmp_path / "step.sh"
    path.write_text(script if script is not None else step["run"])
    proc = subprocess.run(["bash", "--noprofile", "--norc", "-e", str(path)], cwd=tmp_path / "cwd",
                          capture_output=True, text=True, timeout=60, env=full)
    calls = (tmp_path / "calls").read_text().splitlines() if (tmp_path / "calls").exists() else []
    return proc, calls, runner


def _cwd(tmp_path):
    """The workspace: scripts and src from the repository, plus dist/."""
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / "scripts").symlink_to(REPO / "scripts")
    (cwd / "src").symlink_to(REPO / "src")
    return cwd


def _stage(tmp_path):
    stage = tmp_path / "stage"
    (stage / "boxmunge/src/boxmunge/identity").mkdir(parents=True)
    (stage / "boxmunge/src/boxmunge/identity/realms.py").write_text("#\n")
    return stage


def _dist(tmp_path, cwd, version):
    (cwd / "dist").mkdir()
    bundle_path = cwd / f"dist/boxmunge-{version}.tar.gz"
    subprocess.run([sys.executable, str(REPO / "scripts/build-bundle.py"), bundle_path, _stage(tmp_path),
                    "boxmunge"], check=True)
    bundle = bundle_path.read_bytes()
    (cwd / "dist/boxmunge-install.sh").write_bytes(b"#!/bin/sh\n__PAYLOAD__\n" + base64.encodebytes(bundle))
    return bundle_path, bundle


def test_the_gate_step_writes_its_output(tmp_path):
    _cwd(tmp_path)
    for tag, want in (("v0.14.0-rc.1", "idp=true\n"), ("v0.13.9", "idp=false\n")):
        (tmp_path / "output").unlink(missing_ok=True)
        proc, _, _ = _shell(GATE, tmp_path, tag)
        assert proc.returncode == 0, proc.stderr
        assert (tmp_path / "output").read_text() == want


def test_a_crashing_gate_stops_the_release(tmp_path):
    """A failed or garbled gate never reads as "skip"."""
    _cwd(tmp_path)
    proc, _, _ = _shell(GATE, tmp_path, "not-a-tag")
    assert proc.returncode != 0 and not (tmp_path / "output").exists()


def test_before_0_14_publish_builds_signs_and_pins_nothing(tmp_path):
    cwd = _cwd(tmp_path)
    env = {"IDP": "false", "IDP_DIGEST": ""}
    for step in (SIGN_IMAGE, ANONYMOUS):
        proc, calls, _ = _shell(step, tmp_path, "v0.13.9", env=env)
        assert proc.returncode == 0 and calls == [], proc.stderr
    bundle_path, bundle = _dist(tmp_path, cwd, "0.13.9")
    proc, _, _ = _shell(PIN, tmp_path, "v0.13.9", env=env)
    assert proc.returncode == 0, proc.stderr
    assert (cwd / "dist/idp-assets.txt").read_text() == ""
    assert bundle_path.read_bytes() == bundle
    proc, calls, _ = _shell(ATTACH, tmp_path, "v0.13.9")
    assert proc.returncode == 0 and calls == [], proc.stderr


def test_an_unknown_gate_output_fails_every_publish_step(tmp_path):
    _cwd(tmp_path)
    for step in (SIGN_IMAGE, ANONYMOUS, PIN):
        for idp in ("", "yes", "True"):
            proc, calls, _ = _shell(step, tmp_path, "v0.14.0", env={"IDP": idp, "IDP_DIGEST": "sha256:" + "9" * 64})
            assert proc.returncode == 1 and calls == [], (step["name"], idp)


def test_a_digest_before_0_14_or_none_from_0_14_is_refused(tmp_path):
    _cwd(tmp_path)
    proc, calls, _ = _shell(SIGN_IMAGE, tmp_path, "v0.13.9", env={"IDP": "false", "IDP_DIGEST": "sha256:" + "9" * 64})
    assert proc.returncode == 1 and calls == []
    proc, calls, _ = _shell(SIGN_IMAGE, tmp_path, "v0.14.0", env={"IDP": "true", "IDP_DIGEST": ""})
    assert proc.returncode == 1 and calls == []


def test_from_0_14_the_image_is_signed_then_logged_out(tmp_path):
    _cwd(tmp_path)
    digest = "sha256:" + "9" * 64
    proc, calls, runner = _shell(SIGN_IMAGE, tmp_path, "v0.14.0", env={"IDP": "true", "IDP_DIGEST": digest})
    assert proc.returncode == 0, proc.stderr
    assert [c.split()[0:2] for c in calls] == [["docker", "login"], ["cosign", "sign"], ["cosign", "verify"],
                                              ["cosign", "attest"], ["cosign", "verify-attestation"],
                                              ["docker", "logout"]]
    assert calls[1] == f"cosign sign --yes ghcr.io/boxmunge/niobiumm@{digest}"
    predicate = runner / "idp-provenance.json"
    assert calls[3] == (f"cosign attest --yes --type slsaprovenance1 --predicate {predicate} "
                        f"ghcr.io/boxmunge/niobiumm@{digest}")
    assert f"--certificate-identity {IDENTITY.replace('$version', '0.14.0')}" in calls[4]
    assert "--certificate-github-workflow-sha " + "f" * 40 in calls[4]
    doc = json.loads(predicate.read_text())
    assert doc["runDetails"]["builder"]["id"] == IDENTITY.replace("$version", "0.14.0")
    assert doc["runDetails"]["metadata"]["invocationId"] == "https://github.com/boxmunge/boxmunge/actions/runs/7/attempts/1"
    internal = doc["buildDefinition"]["internalParameters"]
    assert internal["buildkit"].startswith("moby/buildkit:v0.35.1@sha256:")
    assert internal["provenance"] is False and internal["sbom"] is False
    assert not (runner / "idp-docker").exists()


def test_a_missing_tag_stops_the_fetch_loudly(tmp_path):
    """git (stubbed) fails the clone, as it does for a tag the public repository lacks."""
    _cwd(tmp_path)
    (tmp_path / "bin").mkdir()
    git = tmp_path / "bin/git"
    git.write_text('#!/bin/sh\necho "git $*" >> "$CALLS"\nexit 128\n')
    git.chmod(0o755)
    proc, calls, _ = _shell(None, tmp_path, "v0.14.0", stubs=("docker", "cosign", "gh", "ssh"),
                            script='bash scripts/fetch-idp-source.sh "$RUNNER_TEMP/niobiumm"\n')
    assert proc.returncode == 1 and "could not clone tag" in proc.stderr
    (call,) = calls
    tag = json.loads((REPO / "src/boxmunge/identity/image_source.json").read_text())["tag"]
    assert "https://github.com/boxmunge/niobiumm.git" in call and f"--branch {tag} " in call
    assert "-c credential.helper=" in call


def test_from_0_14_the_pin_step_pins_the_digest_and_lists_the_sboms(tmp_path):
    cwd = _cwd(tmp_path)
    bundle_path, _ = _dist(tmp_path, cwd, "0.14.0")
    digest = "sha256:" + "9" * 64
    sboms = [(f"idp-sbom/niobiumm-{t}.cdx.json", json.dumps({"t": t}))
             for t in ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")]
    proc, _, _ = _shell(PIN, tmp_path, "v0.14.0", files=sboms, env={"IDP": "true", "IDP_DIGEST": digest})
    assert proc.returncode == 0, proc.stderr
    assert (cwd / "dist/idp-assets.txt").read_text().split() == [
        "niobiumm-x86_64-unknown-linux-musl.cdx.json", "niobiumm-aarch64-unknown-linux-musl.cdx.json"]
    check = subprocess.run([sys.executable, str(REPO / "scripts/idp-release.py"), "check", "--bundle",
                            bundle_path, "--installer", cwd / "dist/boxmunge-install.sh",
                            "--digest", digest], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    proc, calls, _ = _shell(ATTACH, tmp_path, "v0.14.0")
    assert proc.returncode == 0, proc.stderr
    assert calls == ["gh release upload v0.14.0 --repo boxmunge/boxmunge --clobber "
                     "dist/niobiumm-x86_64-unknown-linux-musl.cdx.json "
                     "dist/niobiumm-aarch64-unknown-linux-musl.cdx.json"]
