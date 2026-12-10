"""Lint tests guarding the reproducible release pipeline.

This module accumulates a test per pinning discipline as the work
in docs/superpowers/plans/2026-05-31-supply-chain-release-pipeline.md
lands. Today: requirements file hash coverage. Later tasks will add
release-workflow install lint, GitHub Action SHA pinning lint,
Dependabot ecosystem-coverage lint, system-Dockerfile binary
SHA256-verification lint, and per-Dockerfile base-image digest-pin
lint. Every test asserts a single discipline so a regression on any
one surface fails loudly without obscuring the others.
"""
from __future__ import annotations

import re
import json
import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

REQUIREMENTS_FILES = [
    REPO / "requirements.txt",
    REPO / "requirements-tui.txt",
    REPO / "requirements-mcp.txt",
    REPO / "requirements-dev.txt",
    REPO / "requirements-build.txt",
    REPO / "cli" / "requirements.txt",
    REPO / "cli" / "requirements-publish.txt",
    REPO / "services" / "version-check" / "requirements.txt",
    REPO / "tests" / "integration" / "userns" / "requirements-dind.txt",
]

HASH_LINE_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")


# Top-of-block package declaration: starts at column 0, not a comment,
# and is one of:
#   name==version            (pip-compile's standard pinned form)
#   name[extra]==version     (the same, with extras, e.g. pyjwt[crypto])
#   name @ url               (PEP 508 direct URL reference)
#   -e <url-or-path>          (editable install)
PKG_DECL_RE = re.compile(
    r"^(?:"
    r"[A-Za-z][\w.\-]*(?:\[[\w,.\-]+\])?\s*==\s*\S+"   # name[extra]==version
    r"|[A-Za-z][\w.\-]*\s+@\s+\S+"    # name @ url
    r"|-e\s+\S+"                      # -e <ref>
    r")"
)


@pytest.mark.parametrize("path", REQUIREMENTS_FILES, ids=str)
def test_requirements_file_uses_hashes(path: Path) -> None:
    """Every pinned package must have at least one --hash entry between
    its declaration line and the start of the next package (or EOF).
    pip-compile emits packages without blank-line separation, so per-package
    coverage must be checked via the next-package-declaration boundary."""
    assert path.exists(), f"{path} should exist"
    lines = path.read_text().splitlines()

    # Find the file-line indices of every package declaration.
    pkg_indices = [i for i, line in enumerate(lines) if PKG_DECL_RE.match(line)]
    assert pkg_indices, f"{path} has no pinned package lines"

    # For each package, check that at least one --hash= appears in the
    # block from this declaration up to the next declaration (or EOF).
    hashless: list[str] = []
    for slot, start in enumerate(pkg_indices):
        end = pkg_indices[slot + 1] if slot + 1 < len(pkg_indices) else len(lines)
        block = "\n".join(lines[start:end])
        if not HASH_LINE_RE.search(block):
            # Name the package for the failure message — strip continuation
            # backslash and surrounding whitespace from the declaration line.
            decl = lines[start].rstrip("\\").strip()
            hashless.append(decl)

    assert not hashless, (
        f"{path}: {len(hashless)} package(s) missing --hash entries:\n  "
        + "\n  ".join(hashless)
        + "\nRun `make lock` to regenerate."
    )


def test_a_package_with_extras_is_its_own_block() -> None:
    """Otherwise `pyjwt[crypto]==...` (from requirements-mcp.txt) would be
    read as part of the package above it and borrow that package's hashes."""
    assert PKG_DECL_RE.match("pyjwt[crypto]==2.13.0 \\")


WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.yml"))


def test_workflows_discovered() -> None:
    names = {w.name for w in WORKFLOWS}
    assert {"release.yml", "ci.yml", "publish-cli.yml"} <= names, names


def _starter_publish():
    import yaml
    workflow = yaml.safe_load((REPO / '.github/workflows/release.yml').read_text())
    steps = workflow['jobs']['publish']['steps']
    stage = next(s for s in steps if s.get('name') == 'Publish signed dashboard starter')
    return workflow, steps, stage


def _anonymous_check(steps):
    return next(s for s in steps if s.get('name') == 'Check the dashboard starter pulls anonymously')


def test_starter_publish_privileges_and_order():
    workflow, steps, stage = _starter_publish()
    assert workflow['permissions'] == {'contents': 'read'}
    assert workflow['jobs']['build']['permissions'] == {'contents': 'read'}
    assert workflow['jobs']['publish']['permissions'] == {
        'contents': 'write', 'id-token': 'write', 'packages': 'write'}
    checkout = next(s for s in steps if s.get('uses', '').startswith('actions/checkout@'))
    # The commit the run started for: a moved tag cannot change what is signed.
    assert checkout['with']['ref'] == '${{ github.sha }}'
    draft = next(i for i, s in enumerate(steps) if s.get('with', {}).get('draft') is True)
    public = next(i for i, s in enumerate(steps) if '--draft=false' in s.get('run', ''))
    anonymous = _anonymous_check(steps)
    assert draft < steps.index(stage) < steps.index(anonymous) < public
    for step in (stage, anonymous):
        assert not step.get('continue-on-error') and 'if' not in step
    # No credential reaches the anonymous check.
    assert 'env' not in anonymous
    for credential in ('secrets.', 'github.token', 'REGISTRY_TOKEN', 'login', 'starter-docker'):
        assert credential not in anonymous['run']


def test_starter_image_names_its_source_repository():
    text = (REPO / 'plugins/dashboard-starter/Dockerfile').read_text()
    assert re.search(r'^LABEL org\.opencontainers\.image\.source="https://github\.com/boxmunge/boxmunge"$',
                     text, re.M)


_STUB = '''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
tool = pathlib.Path(sys.argv[0]).name
config = os.environ.get('DOCKER_CONFIG', '')
with open(os.environ['CALLS'], 'a') as f:
    f.write(json.dumps([tool, *args, {'DOCKER_CONFIG': config,
        'config_files': sorted(os.listdir(config)) if config and os.path.isdir(config) else None,
        'REGISTRY_TOKEN' : os.environ.get('REGISTRY_TOKEN')}]) + '\\n')
if tool == 'docker' and args[0] == 'login':
    assert sys.stdin.read().strip() == 'local-token'
    pathlib.Path(config).mkdir(parents=True, exist_ok=True)
    pathlib.Path(config, 'config.json').write_text('{"auths": {"ghcr.io": {}}}')
if tool == 'docker' and args[:2] == ['buildx', 'build']:
    pathlib.Path(args[args.index('--metadata-file') + 1]).write_text(
        json.dumps({'containerimage.digest': os.environ['DIGEST']}))
if tool == 'cosign' and args[0] == 'verify' and ':' + os.environ['VERSION'] in args[-1]:
    # The tag an earlier run may have pushed: signed, unsigned, or absent.
    sys.exit(0 if os.environ['EXISTING'] == 'signed' else 1)
if os.environ['FAIL'] and (args[0] == os.environ['FAIL'] or ' '.join(args[:2]) == os.environ['FAIL']):
    sys.exit(1)
'''


def _run_stage(tmp_path, step, version, *, fail='', existing='', token='local-token'):
    """Run a workflow step's actual shell with local stand-ins, without Docker or egress."""
    calls = tmp_path / 'calls.jsonl'
    calls.unlink(missing_ok=True)
    for tool in ('docker', 'cosign'):
        path = tmp_path / tool
        path.write_text(_STUB)
        path.chmod(0o755)
    env = {**os.environ, 'PATH': str(tmp_path) + os.pathsep + os.environ['PATH'],
           'GITHUB_REF_NAME': 'v' + version, 'GITHUB_ACTOR': 'boxmunge', 'RUNNER_TEMP': str(tmp_path),
           'CALLS': str(calls), 'DIGEST': 'sha256:' + 'a' * 64, 'FAIL': fail, 'EXISTING': existing,
           'VERSION': version, 'TMPDIR': str(tmp_path)}
    env.pop('DOCKER_CONFIG', None)
    env.pop('REGISTRY_TOKEN', None)
    env.update({k: v.replace('${{ github.token }}', token) for k, v in step.get('env', {}).items()})
    proc = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', step['run']],
                          cwd=REPO, capture_output=True, text=True, timeout=30, env=env)
    actual = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return proc, [c[:-1] for c in actual], [c[-1] for c in actual]


def _assert_release_identity(verify, version, ref):
    assert verify[:2] == ['cosign', 'verify'] and verify[-1] == ref
    assert verify[verify.index('--certificate-oidc-issuer') + 1] == 'https://token.actions.githubusercontent.com'
    assert verify[verify.index('--certificate-identity') + 1] == (
        f'https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v{version}')
    assert verify[verify.index('--certificate-github-workflow-repository') + 1] == 'boxmunge/boxmunge'


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
@pytest.mark.parametrize('existing', ['', 'unsigned'])
@pytest.mark.parametrize('fail', ['', 'buildx build', 'sign', 'verify'])
def test_starter_publish_builds_tagged_image_and_checks_exact_identity(tmp_path, version, existing, fail):
    _, _, stage = _starter_publish()
    proc, actual, _ = _run_stage(tmp_path, stage, version, fail=fail, existing=existing)
    tag = f'ghcr.io/boxmunge/dashboard-starter:{version}'
    # The existing tag is checked against this release's identity before any push.
    _assert_release_identity(actual[1], version, tag)
    build = next(c for c in actual if c[:3] == ['docker', 'buildx', 'build'])
    assert actual.index(build) == 2
    assert build[build.index('--file') + 1] == 'plugins/dashboard-starter/Dockerfile'
    assert build[-1] == '.' and '--push' in build
    assert build[build.index('--tag') + 1] == tag
    digest_file = tmp_path / 'dashboard-starter.digest'
    if fail:
        assert proc.returncode != 0
        assert actual[-1][1:3] == fail.split() or actual[-1][1] == fail
        assert not digest_file.exists()
        return
    assert proc.returncode == 0, proc.stderr
    image = f'ghcr.io/boxmunge/dashboard-starter@sha256:{"a" * 64}'
    assert actual[-2] == ['cosign', 'sign', '--yes', image]
    _assert_release_identity(actual[-1], version, image)
    assert digest_file.read_text() == 'sha256:' + 'a' * 64 + '\n'


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
def test_a_rerun_never_replaces_a_tag_this_release_already_signed(tmp_path, version):
    _, _, stage = _starter_publish()
    proc, actual, _ = _run_stage(tmp_path, stage, version, existing='signed')
    assert proc.returncode != 0
    assert f'ghcr.io/boxmunge/dashboard-starter:{version} is already pushed and signed' in proc.stdout
    assert 'delete that package version' in proc.stdout
    assert [c[:2] for c in actual] == [['docker', 'login'], ['cosign', 'verify']]
    assert not (tmp_path / 'dashboard-starter.digest').exists()


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
@pytest.mark.parametrize('anonymous', [True, False])
def test_the_starter_must_pull_and_verify_without_credentials(tmp_path, version, anonymous):
    _, steps, stage = _starter_publish()
    assert _run_stage(tmp_path, stage, version)[0].returncode == 0
    # The publish step logged in; the check must not see that config or the token.
    assert (tmp_path / 'starter-docker' / 'config.json').exists()
    proc, actual, seen = _run_stage(tmp_path, _anonymous_check(steps), version,
                                    fail='' if anonymous else 'verify')
    image = f'ghcr.io/boxmunge/dashboard-starter@sha256:{"a" * 64}'
    assert len(actual) == 1
    _assert_release_identity(actual[0], version, image)
    config = seen[0]['DOCKER_CONFIG']
    assert config and config != str(tmp_path / 'starter-docker') and seen[0]['config_files'] == []
    assert seen[0]['REGISTRY_TOKEN'] is None
    if anonymous:
        assert proc.returncode == 0, proc.stderr
    else:
        assert proc.returncode != 0
        assert 'does not pull and verify anonymously' in proc.stdout
        assert 'Make the package public' in proc.stdout


def test_the_anonymous_check_refuses_without_a_recorded_digest(tmp_path):
    _, steps, _ = _starter_publish()
    proc, actual, _ = _run_stage(tmp_path, _anonymous_check(steps), '0.13.0')
    assert proc.returncode != 0 and actual == []


def test_ci_selects_an_exact_go_toolchain_before_running_the_sdk() -> None:
    import yaml
    steps = yaml.safe_load((REPO / '.github/workflows/ci.yml').read_text())['jobs']['unit']['steps']
    setup = [(index, step) for index, step in enumerate(steps)
             if step.get('uses', '').startswith('actions/setup-go@')]
    assert len(setup) == 1, 'CI must install its own pinned Go toolchain'
    index, step = setup[0]
    assert re.fullmatch(r'actions/setup-go@[0-9a-f]{40}', step['uses'])
    version = step['with']['go-version']
    assert re.fullmatch(r'\d+\.\d+\.\d+', version), 'Go must use an exact version'
    minimum = re.search(r'^go (\d+)\.(\d+)', (REPO / 'sdk/go/go.mod').read_text(), re.M).groups()
    assert tuple(map(int, version.split('.')[:2])) >= tuple(map(int, minimum))
    sdk_index, sdk = next((i, s) for i, s in enumerate(steps) if s.get('name') == 'Go app SDK')
    assert index < sdk_index and not sdk.get('continue-on-error')
    assert 'GOTOOLCHAIN=local' in sdk['run'] and 'exit 1' in sdk['run']


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_uses_hash_pinned_installs(workflow: Path) -> None:
    """Every workflow must install via --require-hashes from checked-in
    requirements files. Any bare `pip install <package>` without
    --require-hashes lets unhashed transitive deps in. This matters most in
    release.yml (cosign signing) and publish-cli.yml (PyPI publication), and
    ci.yml follows the same rule so a contributor's PR cannot introduce an
    unpinned install path that later gets copied into a release workflow."""
    content = workflow.read_text()

    install_lines = [
        line.strip() for line in content.splitlines()
        if "pip install" in line and not line.lstrip().startswith("#")
    ]

    for line in install_lines:
        # Permitted forms:
        #   pip install --require-hashes -r requirements.txt
        #   pip install -e <local path> --no-deps   (editable install of THIS
        #       repo's package; deps already installed via --require-hashes)
        is_hash_pinned = "--require-hashes" in line
        # The build backend is the hash-pinned setuptools already installed,
        # never one fetched into an isolated build environment.
        is_local_no_deps = (
            re.search(r"\s-e \./?\S*\s", line + " ") is not None
            and "--no-deps" in line and "--no-build-isolation" in line
        )
        # A wheel this workflow just built, installed without resolving deps
        # (its deps come from a --require-hashes install on the line before).
        is_local_wheel = (
            "--no-deps" in line and re.search(r"\sdist/\S*\.whl\b", line) is not None
        )
        is_pip_upgrade = re.match(r"^pip install --upgrade pip(==.*)?\s*$", line)
        assert is_hash_pinned or is_local_no_deps or is_local_wheel or is_pip_upgrade, (
            f"{workflow.name} install line not hash-pinned: {line!r}"
        )


@pytest.mark.parametrize("lock", ["requirements-dev.txt", "cli/requirements-publish.txt"])
def test_build_backend_is_pinned_with_hashes_in_the_workflow_locks(lock: str) -> None:
    """The workflows build with --no-build-isolation, so the build backend must
    come from these hash-checked locks."""
    text = (REPO / lock).read_text()
    pin = re.search(r"^setuptools==\S+ \\\n(\s+--hash=sha256:[0-9a-f]{64}.*\n?)+", text, re.M)
    assert pin is not None, f"{lock} does not pin setuptools with hashes"


def test_build_requirements_are_pinned_with_hashes() -> None:
    text = (REPO / "requirements-build.txt").read_text()
    pins = re.findall(r"^([A-Za-z0-9_.-]+)==\S+ \\$", text, re.M)
    assert "setuptools" in pins
    for name in pins:
        block = re.search(rf"^{name}==.*?(?=^\S|\Z)", text, re.M | re.S).group(0)
        assert "--hash=sha256:" in block, f"{name} has no hash in requirements-build.txt"


USES_RE = re.compile(r"^\s*-?\s*uses:\s*(.+?)\s*$", re.MULTILINE)
SHA_PIN_RE = re.compile(
    # owner/repo@<40-hex-sha>      (optional whitespace then # comment for legibility)
    r"^[^/\s]+/[^/@\s]+(?:/[^@\s]+)?@[0-9a-f]{40}(\s+#.*)?$"
)


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_actions_are_sha_pinned(workflow: Path) -> None:
    """Every `uses:` in every workflow must reference a 40-char commit SHA,
    not a tag like @v5. Tag-takeover on any pinned action would compromise
    the cosign release-signing trust root or the PyPI publishing identity."""
    matches = USES_RE.findall(workflow.read_text())
    assert matches, f"{workflow.name} has no `uses:` lines"
    bad = [m for m in matches if not SHA_PIN_RE.match(m)]
    assert not bad, (
        f"{workflow.name} has tag-pinned actions: {bad}. "
        "Resolve each tag to a commit SHA and replace inline."
    )


FULL_VERSION_COMMENT_RE = re.compile(r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$")


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_action_pins_name_their_full_version(workflow: Path) -> None:
    """`# v5` beside a v5.0.1 SHA is left alone when Dependabot moves the SHA
    to v7.0.1, so the comment then names the wrong release. Dependabot keeps
    a full `# vX.Y.Z` comment in step with the SHA."""
    bad = [m for m in USES_RE.findall(workflow.read_text())
           if not FULL_VERSION_COMMENT_RE.search(m)]
    assert not bad, (
        f"{workflow.name}: pin comments must be the tag's full version, "
        f"`# vX.Y.Z` (git ls-remote --tags <repo> | grep <sha>): {bad}"
    )


def test_dependabot_covers_pinned_ecosystems() -> None:
    """Dependabot must be configured for every ecosystem we pin in this
    work: pip (requirements files), github-actions (release.yml), and
    docker (base image digests). Without dependabot, the SHA pins become
    stale-prone manual toil."""
    import yaml as _yaml  # PyYAML is already a project dep

    path = REPO / ".github" / "dependabot.yml"
    assert path.exists(), ".github/dependabot.yml must exist"
    cfg = _yaml.safe_load(path.read_text())
    assert cfg.get("version") == 2, "dependabot.yml must be version 2"

    ecosystems = {u["package-ecosystem"] for u in cfg.get("updates", [])}
    expected = {"pip", "github-actions", "docker"}
    missing = expected - ecosystems
    assert not missing, f"dependabot.yml missing ecosystems: {sorted(missing)}"


def _dependabot_updates() -> list[dict]:
    import yaml as _yaml
    return _yaml.safe_load((REPO / ".github" / "dependabot.yml").read_text())["updates"]


def test_dependabot_has_one_entry_per_ecosystem() -> None:
    """One entry per ecosystem (several `directories`) so its minor and patch
    group is one weekly pull request, not one per directory."""
    names = [u["package-ecosystem"] for u in _dependabot_updates()]
    assert sorted(names) == sorted(set(names)), names


def test_dependabot_watches_every_hash_pinned_requirements_directory() -> None:
    """Every directory holding a hash-pinned requirements file is one of the
    pip entry's directories; a directory left out is never bumped."""
    (pip,) = [u for u in _dependabot_updates() if u["package-ecosystem"] == "pip"]
    watched = set(pip["directories"])
    rels = {p.parent.relative_to(REPO).as_posix() for p in REQUIREMENTS_FILES}
    dirs = {"/" if rel == "." else f"/{rel}" for rel in rels}
    assert not dirs - watched, f"add to the pip entry's directories: {sorted(dirs - watched)}"


@pytest.mark.parametrize("update", _dependabot_updates(), ids=lambda u: u["package-ecosystem"])
def test_dependabot_waits_and_groups_minor_and_patch(update: dict) -> None:
    """A release must age before it is proposed (a compromised upload is
    usually caught and yanked within days), and minor and patch updates
    arrive as one grouped pull request; majors stay separate."""
    assert update["cooldown"]["default-days"] >= 7, update
    groups = list(update["groups"].values())
    assert [g["update-types"] for g in groups] == [["minor", "patch"]], update


def test_system_dockerfile_verifies_external_binaries() -> None:
    """system/Dockerfile downloads age and rclone over the network. Each
    download must verify SHA256 against a baked-in ARG, one per supported
    architecture, before the binary enters the build, defending against
    TLS-trust-only fetches."""
    path = REPO / "system" / "Dockerfile"
    content = path.read_text()
    for tool in ("AGE", "RCLONE"):
        for arch in ("AMD64", "ARM64"):
            assert re.search(rf"^ARG {tool}_SHA256_{arch}=[0-9a-f]{{64}}\s*$", content, re.M), \
                f"system/Dockerfile must declare ARG {tool}_SHA256_{arch}=<64-hex>"
    assert 'echo "${age_sha256}  /tmp/age.tar.gz" | sha256sum -c -' in content, \
        "system/Dockerfile must verify the age tarball against its pinned SHA256"
    assert 'echo "${rclone_sha256}  /tmp/rclone.zip" | sha256sum -c -' in content, \
        "system/Dockerfile must verify the rclone zip against its pinned SHA256"


DOCKERFILES_REQUIRING_DIGEST_PIN = [
    REPO / "system" / "Dockerfile",
    REPO / "canary" / "Dockerfile",
    REPO / "services" / "version-check" / "Dockerfile",
    REPO / "sample-project" / "frontend" / "Dockerfile",
    REPO / "sample-project" / "backend" / "Dockerfile",
    REPO / "tests" / "integration" / "fixture_project" / "Dockerfile",
    REPO / "buildkit" / "Dockerfile",
    REPO / "plugins" / "dashboard-starter" / "Dockerfile",
    REPO / "plugins" / "badge" / "Dockerfile",
]


def test_dependabot_watches_every_digest_pinned_dockerfile() -> None:
    (docker,) = [u for u in _dependabot_updates() if u["package-ecosystem"] == "docker"]
    watched = {REPO / d.lstrip("/") / "Dockerfile" for d in docker["directories"]}
    assert set(DOCKERFILES_REQUIRING_DIGEST_PIN) <= watched


def test_ci_builds_the_starter_like_the_release_without_credentials() -> None:
    import yaml
    ci = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text())
    job = ci["jobs"]["starter-image"]
    assert job["permissions"] == {"contents": "read"} and "if" not in job
    assert "secrets" not in job and "env" not in job
    checkout, build = job["steps"]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"persist-credentials": False}
    assert "env" not in build and "secrets." not in build["run"]
    args = build["run"].split()
    assert args[:3] == ["docker", "buildx", "build"]
    for forbidden in ("--push", "login", "--output", "--load", "--tag"):
        assert forbidden not in args
    # The same Dockerfile and context as the release's publish step.
    _, _, stage = _starter_publish()
    release = " ".join(stage["run"].replace("\\\n", " ").split())
    assert "docker buildx build --file plugins/dashboard-starter/Dockerfile " in release
    assert release.split("--metadata-file")[1].split()[1] == "."
    assert args[3:] == ["--file", "plugins/dashboard-starter/Dockerfile", "."]

FROM_LINE_RE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE | re.IGNORECASE)


def test_the_build_worker_pin_is_the_one_dependabot_watches() -> None:
    """project_builder.BUILDKIT_IMAGE and buildkit/Dockerfile's FROM name the
    same digest: Dependabot bumps the file, and the code must move with it."""
    from boxmunge.project_builder import BUILDKIT_IMAGE
    (ref,) = FROM_LINE_RE.findall((REPO / "buildkit" / "Dockerfile").read_text())
    assert ref.endswith("-rootless@" + BUILDKIT_IMAGE.split("@", 1)[1])
    assert BUILDKIT_IMAGE.startswith("moby/buildkit@sha256:") and ref.startswith("moby/buildkit:")


@pytest.mark.parametrize("path", DOCKERFILES_REQUIRING_DIGEST_PIN, ids=str)
def test_dockerfile_base_image_is_digest_pinned(path: Path) -> None:
    """Every internal Dockerfile must pin its base image by digest, not by
    floating tag. Tag-takeover on a base image silently changes what we ship."""
    assert path.exists(), f"{path} should exist"
    for ref in FROM_LINE_RE.findall(path.read_text()):
        if ref in ("scratch",) or ref.startswith("$"):
            continue
        assert "@sha256:" in ref, (
            f"{path}: FROM {ref!r} is not digest-pinned. Resolve the digest "
            f"and use FROM <image>:<tag>@sha256:<digest>."
        )


_DIGEST_IMAGE = re.compile(r"image:\s*[\"']?[^\s\"'@]+:[^\s\"'@]+@sha256:[0-9a-f]{64}[\"']?\s*$", re.M)


def test_floor_file_is_digest_pinned() -> None:
    text = (REPO / "caddy" / "floor" / "compose.yml").read_text()
    assert _DIGEST_IMAGE.search(text), "caddy/floor/compose.yml must pin caddy by digest"
    assert "caddy:2-alpine@sha256:" in text


def test_canary_postgres_digest_pinned() -> None:
    text = (REPO / "canary" / "compose.yml").read_text()
    assert "image: postgres:18-alpine@sha256:" in text and _DIGEST_IMAGE.search(text)


def test_dependabot_watches_the_digest_pinned_compose_files() -> None:
    (compose,) = [u for u in _dependabot_updates() if u["package-ecosystem"] == "docker-compose"]
    assert set(compose["directories"]) == {"/caddy/floor", "/canary"}
