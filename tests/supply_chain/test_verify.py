"""cosign keyless image verification (supply_chain/verify.py).

Every path that is not a clean, identity-matching cosign success must raise:
a verification that passes when it should fail is the worst outcome here.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from boxmunge.supply_chain import verify
from boxmunge.supply_chain.verify import (
    COSIGN, VERIFY_TIMEOUT_SECONDS, Identity, VerifyError, verify_image,
)

REPO = "gcr.io/distroless/static-debian13"
DIGEST = "sha256:" + "a" * 64
ISSUER = "https://accounts.google.com"
SUBJECT = "keyless@distroless.iam.gserviceaccount.com"
SUBJECT_RE = r"^keyless@distroless\.iam\.gserviceaccount\.com$"
IDENTITY = Identity(issuer=ISSUER, subject_regexp=SUBJECT_RE, match_prefix="gcr.io/distroless/")


def _entry(digest=DIGEST, issuer=ISSUER, subject=SUBJECT, reference=REPO) -> dict:
    """One verified signature, in cosign v2's `verify` output shape."""
    return {"critical": {"identity": {"docker-reference": reference},
                         "image": {"docker-manifest-digest": digest},
                         "type": "cosign container image signature"},
            "optional": {"Issuer": issuer, "Subject": subject}}


class FakeRun:
    def __init__(self, returncode=0, stdout=None, stderr="", raises=None):
        self.returncode = returncode
        self.stdout = json.dumps([_entry()]) if stdout is None else stdout
        self.stderr = stderr
        self.raises = raises
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.raises is not None:
            raise self.raises
        return subprocess.CompletedProcess(args, self.returncode, self.stdout, self.stderr)


def _verify(repository, digest, identity, **kw):
    kw.setdefault("docker_config", None)
    return verify_image(repository, digest, identity, **kw)


@pytest.fixture
def fake_run(monkeypatch):
    def install(**kw) -> FakeRun:
        fake = FakeRun(**kw)
        monkeypatch.setattr(verify.subprocess, "run", fake)
        return fake
    return install


# --- argv and process handling ---------------------------------------------

def test_argv_exact(fake_run):
    fake = fake_run()
    _verify(REPO, DIGEST, IDENTITY)
    args, kwargs = fake.calls[0]
    assert args == ["/usr/local/bin/cosign", "verify",
                    "--certificate-oidc-issuer", ISSUER,
                    "--certificate-identity-regexp", SUBJECT_RE,
                    f"{REPO}@{DIGEST}"]
    assert COSIGN == "/usr/local/bin/cosign"
    assert kwargs.get("shell", False) is False
    assert kwargs["timeout"] == VERIFY_TIMEOUT_SECONDS == 120
    assert kwargs["check"] is False


def test_timeout_is_passed_through(fake_run):
    fake = fake_run()
    _verify(REPO, DIGEST, IDENTITY, timeout=7)
    assert fake.calls[0][1]["timeout"] == 7


_PARENT_ENV = {
    "SIGSTORE_ROOT_FILE": "/tmp/evil-root.pem", "SIGSTORE_REKOR_PUBLIC_KEY": "/tmp/k",
    "COSIGN_REPOSITORY": "evil.example.com/sigs", "COSIGN_EXPERIMENTAL": "1",
    "TUF_ROOT": "/tmp/evil-tuf", "HOME": "/home/attacker", "DOCKER_CONFIG": "/tmp/evil-docker",
    "PATH": "/tmp/evil-bin:/usr/bin", "LD_PRELOAD": "/tmp/evil.so", "SSL_CERT_FILE": "/tmp/ca",
}


class HomeSpy(FakeRun):
    """Records, while cosign "runs", what its HOME holds and its mode."""

    def __call__(self, args, **kwargs):
        home = Path(kwargs["env"]["HOME"])
        self.home = (home, home.is_dir(), list(home.iterdir()), home.stat().st_mode & 0o777)
        return super().__call__(args, **kwargs)


def test_child_env_is_exactly_the_allowlist(monkeypatch):
    for key, value in _PARENT_ENV.items():
        monkeypatch.setenv(key, value)
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"):
        monkeypatch.delenv(key, raising=False)
    fake = HomeSpy()
    monkeypatch.setattr(verify.subprocess, "run", fake)
    _verify(REPO, DIGEST, IDENTITY)
    env = fake.calls[0][1]["env"]
    home, existed, contents, mode = fake.home
    assert env == {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home),
                   "SIGSTORE_NO_CACHE": "true"}
    assert "TUF_ROOT" not in env
    # A fresh, empty 0700 HOME for this verify only, deleted after it.
    assert existed and contents == [] and mode == 0o700
    assert not home.exists()


def test_each_verify_gets_its_own_home_deleted_even_on_failure(monkeypatch):
    fake = HomeSpy(returncode=1, stderr="boom")
    monkeypatch.setattr(verify.subprocess, "run", fake)
    with pytest.raises(VerifyError):
        _verify(REPO, DIGEST, IDENTITY)
    first = fake.home[0]
    assert not first.exists()
    fake.returncode = 0
    _verify(REPO, DIGEST, IDENTITY)
    assert fake.home[0] != first and not fake.home[0].exists()


def test_docker_config_and_proxies_are_passed_only_as_given(monkeypatch, tmp_path):
    for key, value in _PARENT_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.com:3128")
    monkeypatch.setenv("no_proxy", "localhost")
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    docker_config = tmp_path / "docker"
    docker_config.mkdir()
    fake = HomeSpy()
    monkeypatch.setattr(verify.subprocess, "run", fake)
    _verify(REPO, DIGEST, IDENTITY, docker_config=docker_config)
    env = fake.calls[0][1]["env"]
    assert env == {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(fake.home[0]),
                   "SIGSTORE_NO_CACHE": "true", "DOCKER_CONFIG": str(docker_config),
                   "HTTPS_PROXY": "http://proxy.example.com:3128", "no_proxy": "localhost"}


def test_docker_config_is_a_required_keyword_and_tuf_root_is_gone():
    with pytest.raises(TypeError):
        verify_image(REPO, DIGEST, IDENTITY)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        verify_image(REPO, DIGEST, IDENTITY, docker_config=None,  # type: ignore[call-arg]
                     tuf_root=Path("/x"))


def test_tuf_cdn_outage_is_an_error_naming_the_host(fake_run):
    """cosign v2.4.1 with SIGSTORE_NO_CACHE and the CDN unreachable (the
    Task 19 spike's output): an error that names tuf-repo-cdn.sigstore.dev."""
    stderr = ("Error: getting Rekor public keys: updating local metadata and targets: error "
              "updating to TUF remote mirror: tuf: failed to download 10.root.json: Get "
              "\"https://tuf-repo-cdn.sigstore.dev/10.root.json\": proxyconnect tcp: dial tcp "
              "127.0.0.1:9: connect: connection refused\nmain.go:74: error during command "
              "execution")
    fake_run(returncode=1, stdout="", stderr=stderr)
    with pytest.raises(VerifyError) as exc:
        _verify(REPO, DIGEST, IDENTITY)
    first = str(exc.value).splitlines()[0]
    assert "could not reach the sigstore TUF repository (tuf-repo-cdn.sigstore.dev)" in first
    assert "SECURITY.md#verified" in str(exc.value)


def test_pinned_cosign_is_v2_because_v3_degrades_under_no_cache():
    """Guard: cosign v3 with SIGSTORE_NO_CACHE logs "Could not fetch
    trusted_root.json from the TUF repository. Continuing with individual
    targets" and carries on (Task 19 spike, v3.1.4). verify.py's
    no-cache design and its TUF-outage detection were judged on v2 only:
    revisit both before moving the pin to v3."""
    script = (Path(__file__).resolve().parents[2] / "bootstrap" / "cosign.sh").read_text()
    pinned = re.search(r'^COSIGN_VERSION="v(\d+)\.\d+\.\d+"$', script, re.MULTILINE)
    assert pinned is not None, "bootstrap/cosign.sh no longer sets COSIGN_VERSION"
    assert pinned.group(1) == "2", (
        "bootstrap/cosign.sh pins a cosign major other than 2. Under SIGSTORE_NO_CACHE cosign "
        "v3 logs 'Could not fetch trusted_root.json from the TUF repository. Continuing with "
        "individual targets': revisit supply_chain/verify.py first")


def test_docker_config_must_be_an_existing_absolute_directory(fake_run, tmp_path):
    fake = fake_run()
    with pytest.raises(VerifyError, match="Docker config"):
        _verify(REPO, DIGEST, IDENTITY, docker_config=tmp_path / "absent")
    with pytest.raises(VerifyError, match="Docker config"):
        _verify(REPO, DIGEST, IDENTITY, docker_config=Path("rel"))
    assert fake.calls == []


def test_nonzero_exit_raises_with_stderr(fake_run):
    stderr = ("Error: no matching signatures: none of the expected identities matched "
              "what was in the certificate")
    fake_run(returncode=12, stdout="", stderr=stderr + "\n")
    with pytest.raises(VerifyError) as exc:
        _verify(REPO, DIGEST, IDENTITY)
    assert stderr in str(exc.value)
    assert f"{REPO}@{DIGEST}" in str(exc.value)


def test_unsigned_image_raises(fake_run):
    fake_run(returncode=10, stdout="", stderr="Error: no signatures found\n")
    with pytest.raises(VerifyError, match="no signatures found"):
        _verify(REPO, DIGEST, IDENTITY)


def test_nonzero_exit_with_valid_looking_output_still_raises(fake_run):
    fake_run(returncode=1, stderr="boom")
    with pytest.raises(VerifyError, match="boom"):
        _verify(REPO, DIGEST, IDENTITY)


def test_cosign_missing_raises_verify_error(fake_run):
    fake_run(raises=FileNotFoundError(2, "No such file or directory", COSIGN))
    with pytest.raises(VerifyError, match="/usr/local/bin/cosign"):
        _verify(REPO, DIGEST, IDENTITY)


def test_cosign_not_executable_raises_verify_error(fake_run):
    fake_run(raises=PermissionError(13, "Permission denied", COSIGN))
    with pytest.raises(VerifyError, match="/usr/local/bin/cosign"):
        _verify(REPO, DIGEST, IDENTITY)


def test_timeout_raises_verify_error(fake_run):
    fake_run(raises=subprocess.TimeoutExpired(cmd=[COSIGN], timeout=120))
    with pytest.raises(VerifyError, match="120"):
        _verify(REPO, DIGEST, IDENTITY)


# --- a zero exit is not enough: the output must confirm what was asked -----

@pytest.mark.parametrize("stdout", [
    "", "not json", "{}", "[]", "null", '"ok"', "[1]", '[{"critical": {}}]',
    json.dumps([{"critical": {"image": {}}, "optional": {"Issuer": ISSUER, "Subject": SUBJECT}}]),
    json.dumps([{"critical": {"image": {"docker-manifest-digest": DIGEST}}}]),
    json.dumps([{"critical": {"image": {"docker-manifest-digest": DIGEST}}, "optional": None}]),
])
def test_malformed_output_on_success_raises(fake_run, stdout):
    fake_run(stdout=stdout)
    with pytest.raises(VerifyError):
        _verify(REPO, DIGEST, IDENTITY)


def test_output_for_another_digest_raises(fake_run):
    fake_run(stdout=json.dumps([_entry(digest="sha256:" + "b" * 64)]))
    with pytest.raises(VerifyError, match="digest"):
        _verify(REPO, DIGEST, IDENTITY)


def test_output_with_wrong_issuer_raises(fake_run):
    fake_run(stdout=json.dumps([_entry(issuer="https://token.actions.githubusercontent.com")]))
    with pytest.raises(VerifyError, match="issuer"):
        _verify(REPO, DIGEST, IDENTITY)


def test_output_with_wrong_subject_raises(fake_run):
    fake_run(stdout=json.dumps([_entry(subject="attacker@example.com")]))
    with pytest.raises(VerifyError, match="subject"):
        _verify(REPO, DIGEST, IDENTITY)


def test_subject_must_match_in_full_not_by_prefix(fake_run):
    fake_run(stdout=json.dumps([_entry(subject=SUBJECT + "\n")]))
    with pytest.raises(VerifyError, match="subject"):
        _verify(REPO, DIGEST, IDENTITY)


@pytest.mark.parametrize("reference", [
    "gcr.io/distroless/static-debian12", "ghcr.io/attacker/static", "", None, 7,
])
def test_output_for_another_repository_raises(fake_run, reference):
    fake_run(stdout=json.dumps([_entry(reference=reference)]))
    with pytest.raises(VerifyError, match="docker-reference"):
        _verify(REPO, DIGEST, IDENTITY)


def test_output_without_identity_raises(fake_run):
    entry = _entry()
    del entry["critical"]["identity"]
    fake_run(stdout=json.dumps([entry]))
    with pytest.raises(VerifyError):
        _verify(REPO, DIGEST, IDENTITY)


@pytest.mark.parametrize("reference", [
    "docker.io/library/postgres", "index.docker.io/library/postgres", "docker.io/postgres",
    "registry-1.docker.io/library/postgres",
])
def test_docker_hub_reference_compares_canonically(fake_run, reference):
    hub = Identity(issuer=ISSUER, subject_regexp=SUBJECT_RE, match_prefix="docker.io/library/")
    fake_run(stdout=json.dumps([_entry(reference=reference)]))
    _verify("docker.io/library/postgres", DIGEST, hub)


def test_one_bad_signature_among_good_ones_raises(fake_run):
    fake_run(stdout=json.dumps([_entry(), _entry(subject="attacker@example.com")]))
    with pytest.raises(VerifyError):
        _verify(REPO, DIGEST, IDENTITY)


# --- refs: only a canonical repository at a sha256 digest -------------------

@pytest.mark.parametrize("repository,digest", [
    (REPO, "latest"),
    (REPO, "sha256:" + "a" * 63),
    (REPO, "sha256:" + "A" * 64),
    (REPO, "sha512:" + "a" * 128),
    (REPO, ""),
    (REPO + ":nonroot", DIGEST),
    (REPO + "@" + DIGEST, DIGEST),
    ("distroless/static-debian13", DIGEST),
    ("postgres", DIGEST),
    ("-o/evil", DIGEST),
])
def test_never_verifies_a_tag(fake_run, repository, digest):
    fake = fake_run()
    with pytest.raises(ValueError):
        _verify(repository, digest, IDENTITY)
    assert fake.calls == []


def test_repository_outside_the_identity_prefix_is_refused(fake_run):
    fake = fake_run()
    with pytest.raises(ValueError, match="match_prefix"):
        _verify("ghcr.io/attacker/static", DIGEST, IDENTITY)
    assert fake.calls == []


def test_prefix_matches_whole_path_segments_only(fake_run):
    fake = fake_run()
    with pytest.raises(ValueError):
        _verify("gcr.io/distroless-evil/static", DIGEST, IDENTITY)
    assert fake.calls == []


def test_full_repository_prefix_matches_only_itself(fake_run):
    fake = fake_run()
    exact = Identity(issuer=ISSUER, subject_regexp=SUBJECT_RE, match_prefix=REPO)
    _verify(REPO, DIGEST, exact)
    with pytest.raises(ValueError):
        _verify(REPO + "-debug", DIGEST, exact)
    assert len(fake.calls) == 1


# --- Identity validation -----------------------------------------------------

@pytest.mark.parametrize("regexp", [
    r"keyless@distroless\.iam\.gserviceaccount\.com",
    r"^keyless@distroless\.iam\.gserviceaccount\.com",
    r"keyless@distroless\.iam\.gserviceaccount\.com$",
    r"^keyless@distroless\.iam\.gserviceaccount\.com\$",
    r"^a$|^.*$",
    r"^a|b$",
    r"^(?m)a$",
    r"^$",
    "",
])
def test_unanchored_regexp_refused(regexp):
    with pytest.raises(ValueError):
        Identity(issuer=ISSUER, subject_regexp=regexp, match_prefix="gcr.io/distroless/")


@pytest.mark.parametrize("regexp", [
    r"^a{,3}$", r"^a\Z$", r"^\Aa$", r"^a\z$", r"^(?=a)a$", r"^(?!b)a$", r"^(?<=a)b$",
    r"^(?<!a)b$", r"^(a)\1$", r"^(?:a)\2$", r"^[\1]$", r"^(?P<n>a)$", r"^(?P=n)$",
])
def test_re2_divergent_constructs_refused(regexp):
    with pytest.raises(ValueError):
        Identity(issuer=ISSUER, subject_regexp=regexp, match_prefix="ghcr.io/x/")


def test_overlong_regexp_refused():
    Identity(issuer=ISSUER, subject_regexp="^" + "a" * 510 + "$", match_prefix="ghcr.io/x/")
    with pytest.raises(ValueError, match="512"):
        Identity(issuer=ISSUER, subject_regexp="^" + "a" * 511 + "$", match_prefix="ghcr.io/x/")


def test_anchored_alternation_inside_a_group_is_accepted():
    Identity(issuer=ISSUER, subject_regexp=r"^(?:a|b)@example\.com$", match_prefix="ghcr.io/x/")
    Identity(issuer=ISSUER, subject_regexp=r"^a[|]b\\$", match_prefix="ghcr.io/x/")


def test_regexp_that_does_not_compile_refused():
    with pytest.raises(ValueError):
        Identity(issuer=ISSUER, subject_regexp=r"^(unclosed$", match_prefix="ghcr.io/x/")


@pytest.mark.parametrize("issuer", [
    "http://accounts.google.com", "accounts.google.com", "https://", "https:// x",
    "HTTPS://accounts.google.com", "", "https://accounts.google.com\n",
])
def test_issuer_must_be_https(issuer):
    with pytest.raises(ValueError):
        Identity(issuer=issuer, subject_regexp=SUBJECT_RE, match_prefix="gcr.io/distroless/")


@pytest.mark.parametrize("prefix", [
    "gcr.io/distroless/", "gcr.io/distroless/static-debian13", "ghcr.io/x/",
    "docker.io/bitnami/", "docker.io/library/",
    "docker.io/library/postgres", "localhost:5000/team/", "registry.example.com:443/a/b",
])
def test_canonical_prefix_accepted(prefix):
    Identity(issuer=ISSUER, subject_regexp=SUBJECT_RE, match_prefix=prefix)


@pytest.mark.parametrize("prefix", [
    "", "/", "gcr.io/", "gcr.io", "distroless/", "postgres", "library/postgres",
    "docker.io/postgres", "index.docker.io/library/postgres", "GCR.io/distroless/",
    "gcr.io/Distroless/", "gcr.io/distroless//", "gcr.io/distroless/static:latest",
    "gcr.io/distroless/static@" + DIGEST, "gcr.io/distroless/*", " gcr.io/distroless/",
])
def test_non_canonical_prefix_refused(prefix):
    with pytest.raises(ValueError):
        Identity(issuer=ISSUER, subject_regexp=SUBJECT_RE, match_prefix=prefix)


def test_identity_is_frozen():
    with pytest.raises(Exception):
        IDENTITY.issuer = "https://evil.example.com"  # type: ignore[misc]


def test_cosign_stderr_is_one_printable_line(fake_run):
    fake_run(returncode=1, stdout="", stderr="Error: x\nshop/web: applied\x1b[2K\n")
    with pytest.raises(VerifyError) as exc:
        _verify(REPO, DIGEST, IDENTITY)
    assert "Error: x shop/web: applied [2K" in str(exc.value)
    assert "\n" not in str(exc.value)


# --- SUPPLY-02: the GitHub workflow repository -------------------------------

GH = "https://token.actions.githubusercontent.com"
GH_REPO = "ghcr.io/example/app"
# A reusable workflow: every repository that calls it gets this subject.
SHARED = ("https://github.com/slsa-framework/slsa-github-generator/.github/workflows/"
          "generator_container_slsa3.yml@refs/tags/v2.0.0")
SHARED_RE = (r"^https://github\.com/slsa-framework/slsa-github-generator/\.github/workflows/"
             r"generator_container_slsa3\.yml@refs/tags/[^/@]+$")
PINNED = Identity(GH, SHARED_RE, "ghcr.io/example/", "example/app")


def _gh_entry(source: str | None) -> dict:
    entry = _entry(issuer=GH, subject=SHARED, reference=GH_REPO)
    if source is not None:
        entry["optional"]["githubWorkflowRepository"] = source
    return entry


def test_argv_pins_the_workflow_repository(fake_run):
    fake = fake_run(stdout=json.dumps([_gh_entry("example/app")]))
    _verify(GH_REPO, DIGEST, PINNED)
    args = fake.calls[0][0]
    assert args[-3:] == ["--certificate-github-workflow-repository", "example/app",
                         f"{GH_REPO}@{DIGEST}"]


@pytest.mark.parametrize("source", ["attacker/throwaway", None])
def test_a_signature_from_another_workflow_repository_is_refused(fake_run, source):
    """The attacker's throwaway repository calls the same reusable workflow:
    same issuer, same subject, another source repository."""
    fake_run(stdout=json.dumps([_gh_entry(source)]))
    with pytest.raises(VerifyError, match="workflow repository"):
        _verify(GH_REPO, DIGEST, PINNED)


@pytest.mark.parametrize("source, issuer", [
    ("example", GH), ("example/app/x", GH), ("-x/app", GH), ("example/app", ISSUER)])
def test_source_repository_is_a_github_repository_at_the_github_issuer(source, issuer):
    with pytest.raises(ValueError, match="source_repository"):
        Identity(issuer, SHARED_RE, "ghcr.io/example/", source)
