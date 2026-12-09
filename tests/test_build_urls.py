# SPDX-License-Identifier: Apache-2.0

import pytest

from boxmunge.build_urls import add_problems, remote_problem
from boxmunge.compose_build import build_problems
from boxmunge.compose_images import _text_problems


@pytest.mark.parametrize('host', ['localhost', 'localhost.', 'build.localhost', 'metadata',
    '127.0.0.1', '127.1', '2130706433', '0x7f000001', '10.0.0.1', '172.16.0.1',
    '192.168.1.1', '169.254.169.254', '0.0.0.0', '[::]', '[::1]', '[fc00::1]',
    '[fe80::1]', '[::ffff:127.0.0.1]'])
def test_non_public_build_sources_are_refused(host, tmp_path):
    url = f'https://{host}/source'
    for build in ({'context': url}, {'additional_contexts': {'source': url}},
                  {'additional_contexts': [f'source={url}']}):
        assert build_problems('web', build, tmp_path, (tmp_path,))
    for text in (f'ADD {url} /target', f'ADD --checksum=sha256:abc ["{url}", "/target"]',
                 f'ONBUILD ADD {url} /target', f'ADD \\\n {url} /target'):
        assert add_problems('Dockerfile', text)
        assert _text_problems('Dockerfile', text, 'shop')


@pytest.mark.parametrize('url', ['https://example.com/a', 'git://code.example.com/repo',
    'https://8.8.8.8/source', 'https://[2606:4700:4700::1111]/source'])
def test_public_sources_remain_available(url, tmp_path):
    assert remote_problem(url) is None
    assert build_problems('web', {'context': url}, tmp_path, (tmp_path,)) == []
    assert add_problems('Dockerfile', f'ADD {url} /target') == []


def test_local_add_files_are_not_urls():
    assert add_problems('Dockerfile', 'ADD ["assets.json", "/assets.json"]') == []
    assert add_problems('Dockerfile', '# ADD http://localhost/x /x') == []


@pytest.mark.parametrize('url', ['http://[bad', 'https://example.com:bad/a', 'http:///source'])
def test_malformed_remote_sources_are_refused(url):
    assert remote_problem(url)


@pytest.mark.parametrize('escape', ['\\', '`'])
@pytest.mark.parametrize('suffix', ['', '  \t'])
@pytest.mark.parametrize('source', ['https://localhost/private', 'https://example.com/public'])
def test_add_continuations_honor_escape_directive_comments_and_spaces(escape, suffix, source):
    text = (f'# syntax=docker/dockerfile:1\n# escape={escape}\nFROM scratch\n'
            f'ADD {escape}{suffix}\n  # ignore this comment\n'
            f'  {source} {escape}{suffix}\n # another comment\n /target\n')
    problems = add_problems('Dockerfile', text)
    assert bool(problems) == ('localhost' in source)
    if problems:
        assert 'localhost' in problems[0] and 'could not be checked' not in problems[0]


@pytest.mark.parametrize('host', ['１２７.０.０.１', 'éxample.com', 'example.ｃom', 'K.example.com'])
def test_non_ascii_remote_hosts_are_refused(host):
    url = f'https://{host}/source'
    assert remote_problem(url)
    assert add_problems('Dockerfile', f'ADD {url} /target')


def test_escape_directive_after_an_instruction_is_just_a_comment():
    text = 'FROM scratch\n# escape=`\nADD \\\n https://localhost/private /target'
    assert 'localhost' in add_problems('Dockerfile', text)[0]
