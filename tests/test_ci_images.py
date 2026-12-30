# SPDX-License-Identifier: Apache-2.0
"""scripts/ci-images.py: the images CI's Docker Hub mirror holds, its fetch
and check of a registry, and the miss check on the mirror's access log."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("ci_images", REPO / "scripts" / "ci-images.py")
assert _spec is not None and _spec.loader is not None, "cannot load scripts/ci-images.py"
ci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci)

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def test_the_list_holds_every_source_and_only_docker_hub_images() -> None:
    refs = ci.images()
    declared = ci._images_module()  # the very file the script reads
    assert declared.IMAGES | declared.USERNS_IMAGES <= set(refs)
    assert any(r.startswith("docker:29.") and "-dind@sha256:" in r for r in refs)
    assert any(r.startswith("docker:28.") and "-dind@sha256:" in r for r in refs)
    assert any(r.startswith("alpine:") and "@sha256:" in r for r in refs)  # system/Dockerfile
    assert any(r.startswith("moby/buildkit:") for r in refs)              # buildkit/Dockerfile
    assert any(r.startswith("caddy:2-alpine@sha256:") for r in refs)      # caddy floor
    assert refs == sorted(set(refs)) and all(ci._on_docker_hub(r) for r in refs)


def test_the_key_names_the_list_and_the_week() -> None:
    assert ci.key().startswith("ci-images-") and "w" in ci.key().rsplit("-", 1)[1]


@pytest.mark.parametrize("ref, split", [
    ("busybox:1.36", ("library/busybox", "1.36")),
    ("busybox:1.36@sha256:" + "a" * 64, ("library/busybox", "sha256:" + "a" * 64)),
    ("docker.io/library/caddy:2", ("library/caddy", "2")),
    ("crowdsecurity/crowdsec:v1.6.8", ("crowdsecurity/crowdsec", "v1.6.8")),
    ("nginx", ("library/nginx", "latest")),
])
def test_split(ref: str, split: tuple[str, str]) -> None:
    assert ci.split(ref) == split


@pytest.mark.parametrize("ref, hub", [("nginx:1", True), ("moby/buildkit:v1", True),
                                      ("docker.io/x/y:1", True), ("gcr.io/x/y:1", False),
                                      ("localhost/x:1", False), ("127.0.0.1:5000/x:1", False),
                                      ("boxmunge.invalid/x/y:1", False)])
def test_on_docker_hub(ref: str, hub: bool) -> None:
    assert ci._on_docker_hub(ref) is hub


def _blob(text: str) -> tuple[str, bytes]:
    data = text.encode()
    return "sha256:" + hashlib.sha256(data).hexdigest(), data


class _Registry:
    """A registry serving one repository, recording each request."""

    def __init__(self, manifests: dict[str, tuple[str, bytes]], blobs: dict[str, bytes]):
        self.manifests, self.blobs, self.seen = manifests, blobs, []
        self.referrers: dict[str, list[str]] = {}  # what Docker Hub would list
        self.signature = ""
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self, body: bool) -> None:
                outer.seen.append((self.command, self.path))
                kind, _, ref = self.path.removeprefix("/v2/library/x/").partition("/")
                found = (outer.manifests.get(ref) if kind == "manifests"
                         else ("application/octet-stream", outer.blobs[ref])
                         if ref in outer.blobs else None)
                if found is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", found[0])
                self.send_header("Content-Length", str(len(found[1])))
                self.end_headers()
                if body:
                    self.wfile.write(found[1])

            def do_GET(self) -> None:  # noqa: N802
                self._serve(True)

            def do_HEAD(self) -> None:  # noqa: N802
                self._serve(False)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                del format, args  # quiet: the test reads `seen`

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


@pytest.fixture
def registry():
    config, config_data = _blob("config")
    layer, layer_data = _blob("layer")
    other, _ = _blob("arm64 layer")
    image = json.dumps({"mediaType": MANIFEST, "config": {"digest": config},
                        "layers": [{"digest": layer}]}).encode()
    image_digest = "sha256:" + hashlib.sha256(image).hexdigest()
    attest = json.dumps({"mediaType": MANIFEST, "config": {"digest": config},
                         "layers": []}).encode()
    attest_digest = "sha256:" + hashlib.sha256(attest).hexdigest()
    index = json.dumps({"mediaType": INDEX, "manifests": [
        {"digest": image_digest, "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": other, "platform": {"os": "linux", "architecture": "arm64"}},
        {"digest": attest_digest, "platform": {"os": "unknown", "architecture": "unknown"},
         "annotations": {"vnd.docker.reference.digest": image_digest,
                         "vnd.docker.reference.type": "attestation-manifest"}},
    ]}).encode()
    bundle, bundle_data = _blob("sigstore bundle")
    signature = json.dumps({"mediaType": MANIFEST, "config": {"digest": config},
                            "layers": [{"digest": bundle}],
                            "subject": {"digest": attest_digest}}).encode()
    signature_digest = "sha256:" + hashlib.sha256(signature).hexdigest()
    reg = _Registry({"1": (INDEX, index), image_digest: (MANIFEST, image),
                     attest_digest: (MANIFEST, attest), signature_digest: (MANIFEST, signature)},
                    {config: config_data, layer: layer_data, bundle: bundle_data})
    # What Docker Hub's referrers API lists: the signature of the attestation.
    reg.referrers = {attest_digest: [signature_digest]}
    reg.signature = signature_digest
    yield reg
    reg.server.shutdown()


def _index_digest(registry) -> str:
    return "sha256:" + hashlib.sha256(registry.manifests["1"][1]).hexdigest()


def test_walk_fetches_the_platform_image_and_its_attestation_only(registry) -> None:
    top, digests, blobs = ci.walk(registry.url, "x:1", fetch=True)
    assert top == _index_digest(registry) and len(digests) == 3 and blobs == 2
    gets = [path for method, path in registry.seen if method == "GET"]
    assert len([p for p in gets if "/manifests/" in p]) == 3   # index, image, attestation
    assert len([p for p in gets if "/blobs/" in p]) == 2       # no arm64 blob


def test_verify_heads_the_blobs(registry) -> None:
    ci.walk(registry.url, "x:1", fetch=False)
    assert {m for m, p in registry.seen if "/blobs/" in p} == {"HEAD"}


def test_a_missing_blob_fails(registry) -> None:
    registry.blobs.clear()
    with pytest.raises(OSError):
        ci.walk(registry.url, "x:1", fetch=False)


def test_a_digest_the_registry_does_not_serve_fails(registry) -> None:
    wrong = "sha256:" + "0" * 64
    registry.manifests[wrong] = registry.manifests["1"]
    with pytest.raises(RuntimeError, match="the registry served"):
        ci.walk(registry.url, f"x:1@{wrong}", fetch=False)


@pytest.fixture
def one_image(monkeypatch, registry):
    monkeypatch.setattr(ci, "images", lambda: ["x:1"])
    monkeypatch.setattr(ci, "_hub_token", lambda repo: "token")
    monkeypatch.setattr(ci, "hub_referrers",
                        lambda repo, digest, token: registry.referrers.get(digest, []))


def test_populate_records_digests_and_referrers_verify_holds_them(registry, one_image,
                                                                 tmp_path) -> None:
    record = tmp_path / "digests.json"
    assert ci._each(registry.url, record, fetch=True) == 0
    assert json.loads(record.read_text()) == {
        "images": {"x:1": _index_digest(registry)},
        "referrers": {"library/x": [registry.signature]}}
    assert ("GET", f"/v2/library/x/manifests/{registry.signature}") in registry.seen
    assert ci._each(registry.url, record, fetch=False) == 0


def test_verify_fails_on_a_referrer_the_registry_lacks(registry, one_image, tmp_path,
                                                       capsys) -> None:
    record = tmp_path / "digests.json"
    ci._each(registry.url, record, fetch=True)
    del registry.manifests[registry.signature]
    assert ci._each(registry.url, record, fetch=False) == 1
    assert "CI image referrer library/x@" in capsys.readouterr().out


def test_verify_fails_on_a_digest_other_than_recorded(registry, one_image, tmp_path,
                                                      capsys) -> None:
    record = tmp_path / "digests.json"
    record.write_text(json.dumps({"images": {"x:1": "sha256:" + "0" * 64}, "referrers": {}}))
    assert ci._each(registry.url, record, fetch=False) == 1
    assert "recorded as" in capsys.readouterr().out


def test_verify_fails_on_a_record_of_another_list(registry, one_image, tmp_path) -> None:
    record = tmp_path / "digests.json"
    record.write_text(json.dumps({"images": {"y:1": "sha256:" + "0" * 64}, "referrers": {}}))
    assert ci._each(registry.url, record, fetch=False) == 1


def _line(request: str, agent: str = "docker/29.0 go/go1.24") -> str:
    return f'172.17.0.2 - - [10/Dec/2026:10:00:00 +0000] "{request} "" "{agent}"\n'


def _log(tmp_path: Path, *lines: str) -> Path:
    path = tmp_path / "access.log"
    path.write_text("".join(lines))
    return path


SERVED = _line('GET /v2/library/x/manifests/1 HTTP/1.1" 200 12')
OURS = _line('HEAD /v2/library/x/blobs/sha256:ab HTTP/1.1" 200 0', "Python-urllib/3.12")


def test_misses_pass_when_every_request_was_served(tmp_path: Path) -> None:
    assert ci.misses(_log(tmp_path, OURS, SERVED)) == 0


@pytest.mark.parametrize("status", [404, 400, 401, 405, 416, 500, 503])
def test_misses_count_any_error_answer(tmp_path: Path, capsys, status: int) -> None:
    log = _log(tmp_path, SERVED, _line(f'HEAD /v2/library/nginx/manifests/latest HTTP/1.1" '
                                       f'{status} 0'))
    assert ci.misses(log) == 1
    assert f"answered {status} for /v2/library/nginx/manifests/latest" in capsys.readouterr().out


@pytest.mark.parametrize("request_line", [
    'GET /v2/moby/buildkit/blobs/sha256:3c2a?ns=docker.io HTTP/1.1" 404 0',
    'PUT /v2/library/x/manifests/1 HTTP/1.1" 405 0',          # any method
    'GET /v2/_catalog HTTP/1.1" 500 0',                       # any /v2/ path
])
def test_misses_match_path_and_status_loosely(tmp_path: Path, request_line: str) -> None:
    assert ci.misses(_log(tmp_path, SERVED, _line(request_line))) == 1


def test_an_error_line_without_an_agent_still_fails(tmp_path: Path) -> None:
    bare = '172.17.0.2 - - [x] "GET /v2/library/x/manifests/2 HTTP/1.1" 404 0\n'
    assert ci.misses(_log(tmp_path, SERVED, bare)) == 1


def test_a_referrers_listing_404_is_no_miss(tmp_path: Path, capsys) -> None:
    """The registry has no referrers API: the daemon lists them on Docker Hub
    (not a pull) and fetches what they name from the mirror."""
    listing = _line('GET /v2/moby/buildkit/referrers/sha256:' + "8" * 64
                    + '?ns=docker.io HTTP/1.1" 404 19')
    assert ci.misses(_log(tmp_path, SERVED, listing)) == 0
    assert "1 referrers listings went to Docker Hub" in capsys.readouterr().out


# From a CI run in which Docker Hub did not answer a listing.
FALLBACK_LOG = r"""127.0.0.1 - - [30/Dec/2026:07:27:15 +0000] "GET /v2/library/alpine/manifests/sha256:6243dec9286873e0392f0527f96c394684dc6fa12661f0bd19253dcd5561e70a?ns=docker.io HTTP/1.1" 200 838 "" "docker/29.4.2 go/go1.26.2 git-commit/d329809 kernel/7.0.0-1024-azure os/linux arch/amd64 containerd-client/2.2.3+unknown storage-driver/overlayfs UpstreamClient(Docker-Client/29.4.2 \\(linux\\))"
127.0.0.1 - - [30/Dec/2026:07:27:15 +0000] "GET /v2/library/alpine/referrers/sha256:6243dec9286873e0392f0527f96c394684dc6fa12661f0bd19253dcd5561e70a?ns=docker.io HTTP/1.1" 404 19 "" "docker/29.4.2 go/go1.26.2 git-commit/d329809 kernel/7.0.0-1024-azure os/linux arch/amd64 containerd-client/2.2.3+unknown storage-driver/overlayfs UpstreamClient(Docker-Client/29.4.2 \\(linux\\))"
time="2026-12-30T07:29:29.752463523Z" level=error msg="response completed with error" err.code="manifest unknown" err.detail="unknown tag=sha256-6243dec9286873e0392f0527f96c394684dc6fa12661f0bd19253dcd5561e70a" err.message="manifest unknown" go.version=go1.26.8 http.request.host="127.0.0.1:47301" http.request.id=01a2c5da-a298-7375-a3a5-d86216d9e2c8 http.request.method=GET http.request.remoteaddr="127.0.0.1:39752" http.request.uri="/v2/library/alpine/manifests/sha256-6243dec9286873e0392f0527f96c394684dc6fa12661f0bd19253dcd5561e70a?ns=docker.io" http.request.useragent="docker/29.4.2 go/go1.26.2 git-commit/d329809 kernel/7.0.0-1024-azure os/linux arch/amd64 containerd-client/2.2.3+unknown storage-driver/overlayfs UpstreamClient(Docker-Client/29.4.2 \\(linux\\))" http.response.contenttype=application/json http.response.duration="229.287µs" http.response.status=404 http.response.written=165 instance.id=01a2c5d7-763e-7551-a41b-45507cd0824a vars.name=library/alpine vars.reference=sha256-6243dec9286873e0392f0527f96c394684dc6fa12661f0bd19253dcd5561e70a version=3.1.2
127.0.0.1 - - [30/Dec/2026:07:29:29 +0000] "GET /v2/library/alpine/manifests/sha256-6243dec9286873e0392f0527f96c394684dc6fa12661f0bd19253dcd5561e70a?ns=docker.io HTTP/1.1" 404 165 "" "docker/29.4.2 go/go1.26.2 git-commit/d329809 kernel/7.0.0-1024-azure os/linux arch/amd64 containerd-client/2.2.3+unknown storage-driver/overlayfs UpstreamClient(Docker-Client/29.4.2 \\(linux\\))"
"""
HELD = "6243dec9286873e0392f0527f96c394684dc6fa12661f0bd19253dcd5561e70a"


def test_the_fallback_tag_of_a_listing_is_no_miss(tmp_path: Path, capsys) -> None:
    assert FALLBACK_LOG.count(f"/manifests/sha256-{HELD}?ns=docker.io HTTP") == 1
    assert ci.misses(_log(tmp_path, FALLBACK_LOG)) == 0
    assert "0 failed; 2 referrers listings went to Docker Hub" in capsys.readouterr().out


@pytest.mark.parametrize("change", [
    lambda text: text.replace(f"/manifests/sha256:{HELD}", "/manifests/sha256:" + "a" * 64),  # not served
    lambda text: text.replace(f"alpine/manifests/sha256-{HELD}", f"nginx/manifests/sha256-{HELD}"),
    lambda text: text.replace(f"/manifests/sha256-{HELD}", f"/manifests/sha256-{HELD}.sig"),
    lambda text: text.replace(f"/manifests/sha256-{HELD}", f"/manifests/sha256-{HELD[:-1]}"),
    lambda text: text.replace(f"/manifests/sha256:{HELD}?ns=docker.io HTTP/1.1\" 200",
                              f"/manifests/sha256:{HELD}?ns=docker.io HTTP/1.1\" 404"),
    lambda text: text.replace('HTTP/1.1" 404 165', 'HTTP/1.1" 500 165'),
])
def test_anything_near_a_fallback_tag_still_fails(tmp_path: Path, change) -> None:
    text = change(FALLBACK_LOG)
    assert text != FALLBACK_LOG
    assert ci.misses(_log(tmp_path, text + SERVED)) == 1


def test_a_fallback_tag_alone_does_not_show_that_a_daemon_pulled(tmp_path: Path) -> None:
    """verify served the digest; the daemon's only request is the lookup."""
    lines = FALLBACK_LOG.splitlines()
    ours = lines[0][:lines[0].index('"docker/')] + '"Python-urllib/3.14"'
    assert ci.misses(_log(tmp_path, "\n".join([ours, lines[-1]]))) == 1


def test_readiness_probes_are_no_daemon_requests(tmp_path: Path) -> None:
    """serve's curl and run-in-dind.sh's wget ask /v2/: no pull, so a log of
    only those (and verify's) vouches for nothing."""
    probes = (_line('GET /v2/ HTTP/1.1" 200 2', "curl/8.5.0"),
              _line('GET /v2/ HTTP/1.1" 200 2', "Wget"))
    assert ci.misses(_log(tmp_path, OURS, *probes)) == 1


@pytest.mark.parametrize("path, listing", [
    ("/v2/moby/buildkit/referrers/sha256:" + "8" * 64, True),
    ("/v2/moby/buildkit/referrers/sha256:" + "8" * 64 + "?ns=docker.io", True),
    ("/v2/library/x/manifests/latest/referrers/sha256:" + "8" * 64, False),
    ("/v2/library/x/referrers/latest", False),
])
def test_only_a_referrers_listing_counts_as_one(path: str, listing: bool) -> None:
    assert bool(ci.REFERRERS.match(path)) is listing


def test_misses_fail_when_no_daemon_asked_the_mirror(tmp_path: Path) -> None:
    """verify's own requests vouch for nothing: a daemon that bypassed the
    mirror leaves only those."""
    assert ci.misses(_log(tmp_path, OURS)) == 1


def test_misses_fail_on_a_log_they_cannot_read(tmp_path: Path) -> None:
    assert ci.misses(_log(tmp_path)) == 1


class _FakeDocker:
    """The canary's docker seam: a pull logs a mirror request unless bypass."""

    def __init__(self, log: Path, digest: str):
        self.log, self.digest, self.removed = log, digest, []
        self.bypass = self.bypass_build = False

    def __call__(self, *args: str, stdin: str | None = None) -> str:
        if args[:1] == ("build",):
            assert args == ("build", "--pull", "-q", "-") and stdin is not None
            assert stdin.startswith(f"FROM {ci.CANARIES[1]}\n")  # the tag
            if not self.bypass_build:
                with self.log.open("a") as f:
                    f.write(_line('HEAD /v2/library/busybox/manifests/sha256:73 HTTP/1.1" 200 0',
                                  "buildkit/v0.25"))
            return "sha256:2222"
        if args[:2] == ("pull", "-q"):
            if not self.bypass:
                with self.log.open("a") as f:
                    f.write(_line('GET /v2/library/busybox/manifests/1.36 HTTP/1.1" 200 9'))
            return ""
        if args[:2] == ("image", "inspect"):
            return f'sha256:1111 ["busybox@{self.digest}"]'
        if args[:2] == ("image", "rm"):
            self.removed.extend(args[2:])
            return ""
        raise AssertionError(f"unexpected docker {args}")


@pytest.fixture
def fake_docker(tmp_path: Path, monkeypatch):
    digest = "sha256:" + "a" * 64
    record = tmp_path / "digests.json"
    record.write_text(json.dumps({"images": dict.fromkeys(ci.CANARIES, digest),
                                  "referrers": {}}))
    docker = _FakeDocker(_log(tmp_path, OURS), digest)
    monkeypatch.setattr(ci, "_docker", docker)
    return docker, record


def test_the_canary_passes_when_the_daemon_pulls_through_the_mirror(fake_docker) -> None:
    docker, record = fake_docker
    assert ci.canary(docker.log, record) == 0
    assert docker.removed == ["-f", "sha256:1111", "sha256:2222"]  # store left as it was


def test_the_canary_fails_when_the_daemon_bypasses_the_mirror(fake_docker, capsys) -> None:
    docker, record = fake_docker
    docker.bypass = True
    assert ci.canary(docker.log, record) == 1
    assert "without asking the mirror" in capsys.readouterr().out


def test_the_canary_fails_on_other_digests(fake_docker, capsys) -> None:
    docker, record = fake_docker
    docker.digest = "sha256:" + "b" * 64
    assert ci.canary(docker.log, record) == 1
    assert "lack the recorded" in capsys.readouterr().out


def test_the_canary_fails_when_the_builder_bypasses_the_mirror(fake_docker, capsys) -> None:
    docker, record = fake_docker
    docker.bypass_build = True
    assert ci.canary(docker.log, record) == 1
    assert "the builder resolved it without asking the mirror" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["sha512:" + "a" * 128, "latest", "sha256:../../x",
                                 "sha256:" + "A" * 64, None])
def test_a_digest_from_hub_or_an_index_must_be_sha256(bad) -> None:
    with pytest.raises(RuntimeError, match="is not a sha256 digest"):
        ci._digest(bad, "a listing")
    index = {"manifests": [{"digest": bad, "platform": {"os": "linux", "architecture": "amd64"}}]}
    with pytest.raises(RuntimeError, match="is not a sha256 digest"):
        ci._children(index)


class _Listing:
    """A urlopen result for hub_referrers."""

    def __init__(self, body: dict, link: str | None = None):
        self.body, self.headers = json.dumps(body).encode(), {"Link": link} if link else {}

    def read(self, *_args) -> bytes:
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        return None


def test_hub_referrers_refuses_a_bad_digest(monkeypatch) -> None:
    listing = _Listing({"manifests": [{"digest": "sha256:../manifests/latest"}]})
    monkeypatch.setattr(ci.urllib.request, "urlopen", lambda req, timeout: listing)
    with pytest.raises(RuntimeError, match="is not a sha256 digest"):
        ci.hub_referrers("library/x", "sha256:" + "1" * 64, "token")


def test_hub_referrers_fails_on_an_error_status(monkeypatch) -> None:
    def refuse(req, timeout):
        raise ci.urllib.error.HTTPError(req.full_url, 500, "boom", {}, None)  # type: ignore[arg-type]
    monkeypatch.setattr(ci.urllib.request, "urlopen", refuse)
    with pytest.raises(ci.urllib.error.HTTPError):
        ci.hub_referrers("library/x", "sha256:" + "1" * 64, "token")


def test_populate_fails_when_the_referrers_listing_fails(registry, one_image, monkeypatch,
                                                         tmp_path, capsys) -> None:
    def refuse(repo, digest, token):
        raise ci.urllib.error.HTTPError("u", 503, "unavailable", {}, None)  # type: ignore[arg-type]
    monkeypatch.setattr(ci, "hub_referrers", refuse)
    assert ci._each(registry.url, tmp_path / "digests.json", fetch=True) == 1
    assert "HTTP Error 503" in capsys.readouterr().out


def test_referrer_recursion_is_capped(monkeypatch) -> None:
    def endless(repo, digest, token):
        return ["sha256:" + hashlib.sha256(digest.encode()).hexdigest()]
    monkeypatch.setattr(ci, "_hub_token", lambda repo: "token")
    monkeypatch.setattr(ci, "hub_referrers", endless)
    with pytest.raises(RuntimeError, match="more than 50 referrers"):
        ci.referrers("library/x", ["sha256:" + "1" * 64])


LOCAL = 'GET /v2/library/myapp-42e04510-web-local/manifests/latest?ns=docker.io HTTP/1.1" 404 0'


def test_a_deliberate_miss_is_counted_not_failed(tmp_path: Path, capsys) -> None:
    assert ci.misses(_log(tmp_path, SERVED, _line(LOCAL))) == 0
    assert "1 deliberate misses" in capsys.readouterr().out


@pytest.mark.parametrize("request_line", [
    LOCAL.replace('" 404', '" 500'),                                     # 404 only
    LOCAL.replace("myapp-42e04510", "myapp-notahex1"),                   # exact names only
    LOCAL.replace("manifests/latest", "blobs/sha256:" + "a" * 64),       # manifests only
    LOCAL.replace("myapp-42e04510-web-local", "myapp-42e04510-web-local2"),
])
def test_anything_near_a_deliberate_miss_still_fails(tmp_path: Path, request_line: str) -> None:
    assert ci.misses(_log(tmp_path, SERVED, _line(request_line))) == 1


@pytest.mark.parametrize("pattern, test_file", list(ci.DELIBERATE.items()))
def test_each_deliberate_miss_names_the_test_that_makes_it(pattern, test_file: str) -> None:
    text = (REPO / test_file).read_text()
    assert 'f"myapp-{uuid.uuid4().hex[:8]}"' in text and '-web-local"' in text
    assert pattern.match("/v2/library/myapp-0123abcd-web-local/manifests/latest")


def test_a_dash_agent_is_no_daemon(tmp_path: Path) -> None:
    assert ci.misses(_log(tmp_path, OURS, _line('GET /v2/library/x/manifests/1 HTTP/1.1" 200 1',
                                                "-"))) == 1


@pytest.mark.parametrize("path, pull", [
    ("/v2/library/x/manifests/1", True), ("/v2/moby/buildkit/blobs/sha256:ab", True),
    ("/v2/", False), ("/v2/_catalog", False), ("/v2/../x/manifests/1", False),
])
def test_only_repository_manifest_and_blob_paths_are_pulls(path: str, pull: bool) -> None:
    assert bool(ci.PULL.match(path)) is pull


@pytest.mark.parametrize("record", [
    {"images": {"x:1": "sha512:" + "a" * 128}, "referrers": {}},
    {"images": {"x:1": "sha256:" + "a" * 64}, "referrers": {"library/x": ["latest"]}},
    {"images": {"x:1": "sha256:" + "a" * 64}, "referrers": {"library/x": "sha256:"}},
    {"images": ["x:1"], "referrers": {}},
    {},
])
def test_verify_refuses_a_malformed_record(registry, one_image, tmp_path, capsys,
                                           record: dict) -> None:
    path = tmp_path / "digests.json"
    path.write_text(json.dumps(record))
    assert ci._each(registry.url, path, fetch=False) == 1
    assert "::error::CI image record:" in capsys.readouterr().out


def test_a_wrongly_typed_manifest_field_is_an_error_line(registry, one_image, tmp_path,
                                                         capsys) -> None:
    registry.manifests["1"] = (MANIFEST, json.dumps(
        {"mediaType": MANIFEST, "config": "not an object", "layers": []}).encode())
    assert ci._each(registry.url, tmp_path / "digests.json", fetch=True) == 1
    assert "::error::CI image x:1:" in capsys.readouterr().out


def test_retained_images_need_no_upstream_requests(registry, one_image, tmp_path,
                                                   monkeypatch) -> None:
    record = tmp_path / "digests.json"
    assert ci._each(registry.url, record, fetch=True) == 0
    assert ci.retain(registry.url, record) == 0
    registry.seen.clear()

    def unexpected(*args, **kwargs):
        pytest.fail("a verified image must not request Docker Hub or the proxy")

    monkeypatch.setattr(ci, "_request", unexpected)
    monkeypatch.setattr(ci, "_hub_token", unexpected)
    assert ci._each(registry.url, record, fetch=True, missing_only=True) == 0
    assert not registry.seen


@pytest.mark.parametrize("missing", ["image", "referrer", "blob"])
def test_incomplete_restored_storage_is_repaired(registry, one_image, tmp_path,
                                                 missing) -> None:
    record = tmp_path / "digests.json"
    assert ci._each(registry.url, record, fetch=True) == 0
    saved_manifests, saved_blobs = registry.manifests.copy(), registry.blobs.copy()
    if missing == "image":
        del registry.manifests["1"]
    elif missing == "referrer":
        del registry.manifests[registry.signature]
    else:
        registry.blobs.clear()
    assert ci.retain(registry.url, record) == 0
    assert json.loads(record.read_text()) == {"images": {}, "referrers": {}}
    registry.manifests, registry.blobs = saved_manifests, saved_blobs
    assert ci._each(registry.url, record, fetch=True, missing_only=True) == 0
    assert ci._each(registry.url, record, fetch=False) == 0


def test_retaining_an_old_list_prunes_removed_images(registry, one_image, tmp_path) -> None:
    record = tmp_path / "digests.json"
    assert ci._each(registry.url, record, fetch=True) == 0
    doc = json.loads(record.read_text())
    doc["images"]["removed:1"] = "sha256:" + "0" * 64
    doc["referrers"]["library/removed"] = ["sha256:" + "1" * 64]
    record.write_text(json.dumps(doc))
    assert ci.retain(registry.url, record) == 0
    assert ci._each(registry.url, record, fetch=False) == 0


def test_retaining_a_cold_cache_creates_an_empty_record(registry, tmp_path) -> None:
    record = tmp_path / "digests.json"
    assert ci.retain(registry.url, record) == 0
    assert json.loads(record.read_text()) == {"images": {}, "referrers": {}}


def test_a_changed_list_fetches_only_the_added_image(registry, one_image, tmp_path,
                                                     monkeypatch) -> None:
    record = tmp_path / "digests.json"
    assert ci._each(registry.url, record, fetch=True) == 0
    registry.manifests["2"] = registry.manifests["1"]
    monkeypatch.setattr(ci, "images", lambda: ["x:1", "x:2"])
    assert ci.retain(registry.url, record) == 0
    registry.seen.clear()
    assert ci._each(registry.url, record, fetch=True, missing_only=True) == 0
    assert ("GET", "/v2/library/x/manifests/2") in registry.seen
    assert ("GET", "/v2/library/x/manifests/1") not in registry.seen
    assert ci._each(registry.url, record, fetch=False) == 0
