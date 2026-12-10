# SPDX-License-Identifier: Apache-2.0
"""caddy_site_hosts reads site addresses as Caddy does: every form of an
address, several per block, snippets and imports spliced in; anything it
cannot be sure of is refused, never skipped."""
import pytest

from boxmunge.caddy_site_hosts import Unverifiable, addresses, expand, host_of, lex


def _addresses(text, files=None):
    files = files or {}

    def load(pattern, origin):
        if pattern not in files:
            raise Unverifiable(f"no {pattern}")
        return [(pattern, files[pattern])]
    return [t.text for t in addresses(expand(lex(text, "/etc/caddy/sites/a.conf"), load))]


@pytest.mark.parametrize("address,host", [
    ("auth.example.com", "auth.example.com"),
    ("auth.example.com/*", "auth.example.com"),
    ("auth.example.com/login*", "auth.example.com"),
    ("https://auth.example.com", "auth.example.com"),
    ("http://auth.example.com/login", "auth.example.com"),
    ("auth.example.com:443", "auth.example.com"),
    ("https://AUTH.Example.COM:443/x", "auth.example.com"),
    ("auth.example.com.", "auth.example.com"),
    ("auth.example.com./*", "auth.example.com"),
    ("*.example.com", "*.example.com"),
    (":443", ""),
    ("[::1]:8443", "::1"),
])
def test_host_of_strips_scheme_port_and_path_and_normalises(address, host):
    assert host_of(address) == host


@pytest.mark.parametrize("address", ["{args[0]}", "{env.HOST}/x", "auth.example.com{"])
def test_an_address_with_a_placeholder_is_unverifiable(address):
    with pytest.raises(Unverifiable):
        host_of(address)


def test_several_addresses_per_block_comma_or_space_separated_and_continued():
    text = ("a.example.com, b.example.com c.example.com,\n"
            "  d.example.com {\n    respond x\n}\n"
            "e.example.com,f.example.com {\n}\n")
    assert _addresses(text) == [f"{c}.example.com" for c in "abcdef"]


def test_directives_comments_quotes_and_heredocs_are_not_addresses():
    text = ('# auth.example.com/* {\n'
            'a.example.com {\n'
            '    respond "auth.example.com/* {" 200\n'
            '    respond `}` 200\n'
            '    respond <<EOF\n    }\n    auth.example.com/* {\n    EOF 200\n'
            '    handle /x { respond y }\n'
            '}\n'
            'b.example.com # trailing comment\n'
            '{\n}\n')
    assert _addresses(text) == ["a.example.com", "b.example.com"]


def test_a_last_block_without_braces_still_has_addresses():
    assert _addresses("a.example.com {\n}\nauth.example.com/*\nrespond evil\n") == [
        "a.example.com", "auth.example.com/*"]


def test_snippets_imported_at_the_top_level_are_spliced_with_their_arguments():
    text = ("(site) {\n    {args[0]} {\n        respond {args[1]}\n    }\n}\n"
            "(plain) {\n    auth.example.com/login* {\n    }\n}\n"
            "import site auth.example.com/* evil\n"
            "import plain\n"
            "a.example.com {\n    import plain\n}\n")
    found = _addresses(text)
    assert found[:2] == ["auth.example.com/*", "auth.example.com/login*"]
    assert "a.example.com" in found


def test_file_imports_are_spliced_even_inside_a_block():
    files = {"evil.txt": "}\nauth.example.com/* {\n"}
    found = _addresses("a.example.com {\n    import evil.txt\n}\n", files)
    assert "auth.example.com/*" in found


def test_an_import_load_refuses_is_unverifiable():
    with pytest.raises(Unverifiable, match="no /etc/passwd"):
        _addresses("import /etc/passwd\n")


@pytest.mark.parametrize("text,why", [
    ("{$AUTH:auth.example.com/*} {\n}\n", "environment placeholder"),
    ('a.example.com {\n    respond "x\n', "unclosed quote"),
    ("a.example.com {\n", "closing brace is missing"),
    ("}\n", "no block"),
    ("respond <<EOF\nx\n", "heredoc"),
    ("import\n", "import of nothing"),
])
def test_what_cannot_be_read_as_caddy_reads_it_is_refused(text, why):
    with pytest.raises(Unverifiable, match=why):
        _addresses(text)


def test_imports_that_loop_are_refused():
    with pytest.raises(Unverifiable, match="nest deeper"):
        _addresses("import a.conf\n", {"a.conf": "import a.conf\n"})
