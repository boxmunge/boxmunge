# SPDX-License-Identifier: Apache-2.0
"""caddy_site_guard with the pinned Caddy reading the site files: each case
where a hand-written lexer read them differently from Caddy, every form of
a reserved address, a corpus of site files with the verdict each must get,
the reload refused before Caddy validates anything, and the throwaway
container used when Caddy is stopped."""
from __future__ import annotations

import os
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest

from boxmunge import caddy_site_guard as guard, docker as docker_module
from boxmunge.paths import BoxPaths
from boxmunge.reserved_hosts import Holder
from tests.integration.conftest import skip_no_docker
from tests.integration.test_gate_container import CADDY, RESERVED_FORMS

pytestmark = [pytest.mark.integration, skip_no_docker]
LABEL = "boxmunge-test=caddy-site-guard"
AUTH = Holder("this box's passkey sign-in host (auth_host in ui.json)", "passkey sign-in", "-")
DASH = Holder("plugin dashboard's UI host (plugins.yml)", "the dashboard plugin's UI", "-")


@pytest.fixture(scope="module")
def caddy():
    """A labelled stand-in for boxmunge-caddy: the pinned image, idle, no network."""
    name = "bm-site-guard-" + uuid.uuid4().hex[:12]
    subprocess.run(["docker", "run", "-d", "--rm", "--label", LABEL, "--name", name, "--network",
                    "none", CADDY, "sleep", "3600"], check=True, capture_output=True, timeout=120)
    try:
        yield name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30)


@pytest.fixture
def check(caddy, tmp_path, monkeypatch):
    """problems() for these site files, read by the running stand-in Caddy."""
    monkeypatch.setattr(guard, "CONTAINER", caddy)
    monkeypatch.setattr(guard, "held", lambda p: {"auth.example.com": AUTH, "dash.example.com": DASH})
    paths = BoxPaths(root=tmp_path)

    def run(files: dict[str, str]):
        paths.caddy_sites.mkdir(parents=True, exist_ok=True)
        for old in paths.caddy_sites.iterdir():
            old.unlink()
        for name, text in files.items():
            (paths.caddy_sites / name).write_bytes(text.encode("utf-8"))
        subprocess.run(["docker", "exec", caddy, "rm", "-rf", "/etc/caddy/sites"], check=True,
                       capture_output=True, timeout=30)
        subprocess.run(["docker", "cp", str(paths.caddy_sites), f"{caddy}:/etc/caddy/sites"],
                       check=True, capture_output=True, timeout=30)
        return guard.problems(paths)
    run.paths = paths
    return run


# Where the lexer this replaced read a file differently from Caddy. Caddy's
# own reading decides each verdict ("refuse" also when Caddy rejects it).
LEXER_CASES = {
    "unicode-space": ("shop.example.com\u00a0auth.example.com/* {\n}\n", "refuse"),
    "bom": ("\ufeffauth.example.com/* {\n}\n", "refuse"),
    "backslash-before-quote": ('a.example.com \\"auth.example.com/*" {\n}\n', "refuse"),
    "quoted-brace": ('a.example.com {\n    respond "}" 200\n}\nauth.example.com/* {\n}\n', "refuse"),
    "import-on-a-quoted-line": ('(s) {\n    auth.example.com/* {\n    }\n}\n'
                                'a.example.com {\n    respond "x\nimport s" 200\n}\n', "allow"),
    "backslash-kept": ('a.example.com {\n    respond x\\}\n}\nauth.example.com/* {\n}\n', "refuse"),
}


@pytest.mark.parametrize("case", LEXER_CASES)
def test_caddy_s_own_reading_decides_each_case_a_lexer_got_wrong(check, case):
    text, verdict = LEXER_CASES[case]
    assert bool(check({"zz.conf": text})) == (verdict == "refuse")


@pytest.mark.parametrize("address", RESERVED_FORMS)
def test_every_form_of_the_sign_in_host_is_refused(check, address):
    found = check({"zz.conf": f'{address} {{\n    respond "x" 200\n}}\n'})
    # Alone, Caddy cannot adapt the trailing-dot form (no certificate for
    # it): refused, though no single file is named.
    assert [name for name, _ in found] == ([None] if address.endswith(".") else ["zz.conf"])


def _corpus() -> list[tuple[str, str, str]]:
    """(id, site file, verdict): at least 60."""
    corpus = []
    reserved = ["auth.example.com", "dash.example.com"]
    forms = ["{h}", "{h}/*", "{h}/login*", "https://{h}", "http://{h}", "{h}:443", "{h}:8443/x",
             "{H}", "{h}."]
    for host in reserved:
        for form in forms:
            address = form.format(h=host, H=host.upper())
            corpus.append((f"{form}-{host}", f"{address} {{\n    respond x\n}}\n", "refuse"))
    allowed = ["shop.example.com", "shop.example.com/*", "https://shop.example.com", "*.example.com",
               "*.example.com/login*", ":8080", "localhost" ":9000", "auth.example.org", "xauth.example.com",
               "auth.example.com.evil.test", "a.auth.example.com", "dash.example.com.example.net"]
    corpus += [(f"allow-{a}", f"{a} {{\n    respond ok\n}}\n", "allow") for a in allowed]
    corpus += [
        ("several-one-reserved", "a.example.com, auth.example.com {\n}\n", "refuse"),
        ("space-separated", "a.example.com auth.example.com/* {\n}\n", "refuse"),
        ("continued-line", "a.example.com,\n    auth.example.com {\n}\n", "refuse"),
        ("braceless-last", "a.example.com {\n}\nauth.example.com/*\nrespond x\n", "refuse"),
        ("snippet-arg", "(s) {\n    {args[0]} {\n    }\n}\nimport s auth.example.com/*\n", "refuse"),
        ("snippet-plain", "(s) {\n    auth.example.com/login* {\n    }\n}\nimport s\n", "refuse"),
        ("snippet-unused", "(s) {\n    auth.example.com {\n    }\n}\na.example.com {\n}\n", "allow"),
        ("nested-host-matcher", "*.example.com {\n    @a host auth.example.com\n"
                                "    respond @a x\n}\n", "refuse"),
        ("nested-other-host", "*.example.com {\n    @a host other.example.com\n"
                              "    respond @a x\n}\n", "allow"),
        ("not-host", "a.example.com {\n    @n not host auth.example.com\n    respond @n x\n}\n", "allow"),
        ("comment", "# auth.example.com/* {\na.example.com {\n}\n", "allow"),
        ("quoted-text", 'a.example.com {\n    respond "auth.example.com/* {" 200\n}\n', "allow"),
        ("heredoc-text", "a.example.com {\n    respond <<EOF\n    auth.example.com/* {\n    EOF 200\n}\n",
         "allow"),
        ("heredoc-swallow", "a.example.com {\n    respond <<EOF\n    }\n    EOF 200\n}\n"
                            "auth.example.com/* {\n}\n", "refuse"),
        ("syntax-error", "a.example.com {\n", "refuse"),
        ("unknown-directive", "a.example.com {\n    nonsense x\n}\n", "refuse"),
        ("env-default", "{$BOXMUNGE_NOT_SET:auth.example.com/*} {\n}\n", "refuse"),
        ("env-default-other", "{$BOXMUNGE_NOT_SET:other.example.com} {\n}\n", "allow"),
        ("placeholder-host", "a.example.com {\n    @h host {http.request.host}\n    respond @h x\n}\n",
         "refuse"),
        ("empty", "", "allow"),
        ("only-comment", "# nothing\n", "allow"),
        ("ipv6", "[::1]:8443 {\n}\n", "allow"),
        ("tab-separated", "a.example.com\tauth.example.com/* {\n}\n", "refuse"),
        ("crlf", "a.example.com {\r\n}\r\nauth.example.com/* {\r\n}\r\n", "refuse"),
        ("uppercase-path", "AUTH.example.com/LOGIN {\n}\n", "refuse"),
        ("two-blocks-second", "a.example.com {\n}\ndash.example.com/* {\n}\n", "refuse"),
        ("handle-path", "a.example.com {\n    handle_path /auth/* {\n        respond x\n    }\n}\n",
         "allow"),
        ("redir-to-auth", "a.example.com {\n    redir https://auth.example.com{uri}\n}\n", "allow"),
        ("proxy-to-auth", "a.example.com {\n    reverse_proxy auth.example.com" ":443\n}\n", "allow"),
        ("http-scheme-other", "http://shop.example.com {\n}\n", "allow"),
        ("snippet-arg-other", "(s) {\n    {args[0]} {\n    }\n}\nimport s shop.example.com/*\n", "allow"),
        # Caddy keeps a non-ASCII host as written (a lookalike of the sign-in
        # host, say): refused; the punycode form is the ASCII one to write.
        ("idn-lookalike", "\u0430uth.example.com/* {\n}\n", "refuse"),
        ("idn-other", "b\u00fccher.example.com {\n}\n", "refuse"),
        ("idn-punycode", "xn--bcher-kva.example.com {\n}\n", "allow"),
        ("named-matcher-dash", "a.example.com {\n    @d host dash.example.com\n    respond @d x\n}\n",
         "refuse"),
    ]
    return corpus


CORPUS = _corpus()


def test_the_corpus_is_large_enough():
    assert len(CORPUS) >= 60


@pytest.mark.parametrize("text,verdict", [(t, v) for _, t, v in CORPUS], ids=[i for i, _, _ in CORPUS])
def test_the_corpus_through_the_real_caddy(check, text, verdict):
    assert bool(check({"zz.conf": text})) == (verdict == "refuse")


def test_the_reload_is_refused_before_caddy_validates_anything(check, monkeypatch):
    check({"shop.conf": "shop.example.com {\n}\n", "zz.conf": "auth.example.com/login* {\n}\n"})
    monkeypatch.setattr(docker_module, "caddy_validate", lambda d: pytest.fail("validated"))
    monkeypatch.setattr(docker_module, "_run", lambda *a, **kw: pytest.fail("reloaded"))
    with pytest.raises(docker_module.ReservedHostSites, match="zz.conf serves auth.example.com"):
        docker_module.caddy_reload_locked(check.paths.caddy)


def test_a_stopped_caddy_s_image_reads_them_in_a_throwaway_container(monkeypatch):
    """The run path binds the sites directory: BOXMUNGE_DOCKER_BIND_TMP names
    a directory the Docker daemon can bind (Docker Desktop shares few)."""
    monkeypatch.setattr(guard, "_running", lambda: False)
    monkeypatch.setattr(guard, "_image", lambda: CADDY)
    monkeypatch.setattr(guard, "held", lambda p: {"auth.example.com": AUTH})
    with tempfile.TemporaryDirectory(dir=os.environ.get("BOXMUNGE_DOCKER_BIND_TMP")) as root:
        paths = BoxPaths(root=Path(root))
        paths.caddy_sites.mkdir(parents=True)
        (paths.caddy_sites / "a.conf").write_text("a.example.com {\n}\n")
        assert guard.problems(paths) == []
        (paths.caddy_sites / "zz.conf").write_text("auth.example.com/* {\n}\n")
        assert [name for name, _ in guard.problems(paths)] == ["zz.conf"]
    left = subprocess.run(["docker", "ps", "-aq", "--filter", "label=boxmunge.check=caddy-sites"],
                          capture_output=True, text=True, timeout=30).stdout.strip()
    assert left == ""
