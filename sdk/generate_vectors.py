# SPDX-License-Identifier: Apache-2.0
"""Reproduce the public synthetic app-signature conformance suite."""
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from boxmunge.app_envelope import encode, message, sign  # noqa: E402

KEYS = [Ed25519PrivateKey.from_private_bytes(bytes(range(32))),
        Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))]
PUBLIC = [{'id': hashlib.sha256(raw).hexdigest(), 'public': encode(raw)}
          for key in KEYS for raw in [key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)]]
PROJECT = '12345678-1234-4234-8234-123456789abc'
APPROVAL = '01JAAAAAAAAAAAAAAAAAAAAAAA'
RULES = {
    'headers': 'Exactly one of every known signed header; visible ASCII values, at most 256 bytes.',
    'method_body': 'GET or POST, empty GET body and at most 16 KiB.',
    'target': 'Simple path and bounded literal URI query; no normalization.',
    'audience': 'Canonical project UUID equal to the configured audience.',
    'principal': 'A valid plugin or read-only project identity.',
    'approval': 'GET uses a dash; POST uses a valid ULID.',
    'time': 'Canonical safe integers, exact 60-second lifetime and clock window.',
    'nonce': 'Exactly 32 canonical base64url bytes.',
    'key': 'A published 32-byte Ed25519 key with its matching SHA-256 id.',
    'signature': 'A canonical 64-byte Ed25519 signature over the exact message.',
    'replay': 'Durable nonce and key-independent approval claims both succeed.',
}


def request(*, method='POST', path='/admin/rebuild', body=b'{"count":3,"label":"caf\xc3\xa9"}',
            principal='plugin:dashboard', approval=APPROVAL, key=0, now=1000, timestamp=1000,
            nonce=bytes(range(32)), fields=None):
    headers = sign(KEYS[key], method, path, body, PROJECT, principal, approval,
                   now=timestamp, nonce=nonce)
    if fields:
        headers.update(fields)
        headers['Boxmunge-Signature'] = encode(KEYS[key].sign(message(method, path, body, headers)))
    return {'method': method, 'path': path, 'body_base64': base64.b64encode(body).decode(),
            'headers': list(map(list, headers.items())), 'audience': PROJECT, 'now': now}


cases = []


def case(name, rule, value=None, expected=False, **options):
    cases.append({'name': name, 'rule': rule, **(value or request()),
                  'expected': expected if isinstance(expected, list) else [expected], **options})


base = request()
case('valid_post', 'signature', base, True)
case('valid_get', 'method_body', request(method='GET', body=b'', approval=None), True)
case('valid_lowercase_headers', 'headers', {**base, 'headers': [[k.lower(), v] for k, v in base['headers']]}, True)
case('valid_second_key', 'key', request(key=1), True)
case('valid_query', 'target', request(method='GET', path='/admin/checks?cursor=a%2Fb%2B%3D&limit=20', body=b'', approval=None), True)
case('valid_project_reader', 'principal', request(method='GET', body=b'', approval=None, principal='project:collector'), True)
case('valid_clock_skew_boundary', 'time', request(timestamp=1005), True)
case('valid_expiry_boundary', 'time', request(now=1060), True)
for index, (name, _) in enumerate(base['headers']):
    case('missing_' + name.lower().removeprefix('boxmunge-'), 'headers',
         {**base, 'headers': base['headers'][:index] + base['headers'][index + 1:]})
case('duplicate_header', 'headers', {**base, 'headers': base['headers'] + [base['headers'][0]]})
case('duplicate_header_mixed_case', 'headers', {**base, 'headers': base['headers'] + [[base['headers'][0][0].lower(), base['headers'][0][1]]]})
case('unicode_signed_header_name', 'headers', {**base, 'headers': [['Boxmunge-\u212aey-Id', base['headers'][0][1]]] + base['headers'][1:]})
case('invalid_header_name', 'headers', {**base, 'headers': base['headers'] + [['X Invalid', 'value']]})
case('unknown_header', 'headers', {**base, 'headers': base['headers'] + [['Boxmunge-Extra', 'value']]})
for name, value in [('empty_header', ''), ('space_header', 'hello world'), ('newline_header', 'hello\nworld'),
                    ('non_ascii_header', 'caf\u00e9'), ('long_header', 'x' * 257)]:
    case(name, 'headers', request(fields={'Boxmunge-Principal': value}))
for method in ('PUT', 'get'):
    case('invalid_method_' + method, 'method_body', request(method=method))
case('get_body', 'method_body', request(method='GET', body=b'{}', approval=None))
case('valid_body_boundary', 'method_body', request(body=b'x' * 16384), True)
case('valid_target_boundary', 'target', request(path='/admin/checks?cursor=' + 'x' * (8192 - len('/admin/checks?cursor='))), True)
case('large_body', 'method_body', request(body=b'x' * 16385))
for name, target in [('relative', 'admin'), ('absolute_url', 'https://example.com/admin'),
    ('parent', '/admin/../checks'), ('dot', '/admin/./checks'), ('double_slash', '/admin//checks'),
    ('escaped_path', '/admin/%2e%2e/checks'), ('backslash', '/admin\\checks'),
    ('fragment', '/admin/checks#other'), ('empty_query', '/admin/checks?'),
    ('bad_escape', '/admin/checks?cursor=%xz'), ('short_escape', '/admin/checks?cursor=%2'),
    ('query_space', '/admin/checks?cursor=a b'), ('query_newline', '/admin/checks?cursor=a\n'),
    ('path_newline', '/admin/checks\n'), ('non_ascii', '/admin/caf\u00e9'),
    ('path_limit', '/' + 'x' * 256), ('target_limit', '/admin/checks?cursor=' + 'x' * 8192)]:
    case('invalid_target_' + name, 'target', request(path=target))
case('wrong_audience', 'audience', {**base, 'audience': '22345678-1234-4234-8234-123456789abc'})
for name, value in [('uppercase', PROJECT.upper()), ('invalid', 'not-a-uuid')]:
    case('project_' + name, 'audience', {**request(fields={'Boxmunge-Project': value}), 'audience': value})
for principal in ('operator:ssh', 'plugin:', 'plugin:Dashboard', 'plugin:' + 'x' * 64, 'project:collector'):
    case('principal_' + principal.replace(':', '_'), 'principal', request(principal=principal))
case('get_approval', 'approval', request(method='GET', body=b'', approval=APPROVAL))
for value in ('-', '81JAAAAAAAAAAAAAAAAAAAAAAA', '01JIIIIIIIIIIIIIIIIIIIIIII'):
    case('post_approval_' + value, 'approval', request(fields={'Boxmunge-Approval': value}))
for name, values in [('leading_zero', {'Boxmunge-Timestamp': '01000'}),
    ('fraction', {'Boxmunge-Timestamp': '1000.0'}), ('exponent', {'Boxmunge-Timestamp': '1e3'}),
    ('negative', {'Boxmunge-Timestamp': '-1'}), ('range', {'Boxmunge-Expires': '9007199254740992'}),
    ('lifetime', {'Boxmunge-Expires': '1061'})]:
    case('time_' + name, 'time', request(fields=values))
case('future_clock', 'time', request(timestamp=1006))
case('expired', 'time', request(now=1060.01))
for name, value in [('padding', encode(bytes(32)) + '='), ('alphabet', '*' * 43),
    ('length', encode(bytes(31))), ('unused_bits', encode(bytes(32))[:-1] + 'B')]:
    case('nonce_' + name, 'nonce', request(fields={'Boxmunge-Nonce': value}))
case('unknown_key', 'key', request(fields={'Boxmunge-Key-Id': 'f' * 64}))
case('wrong_key_bytes', 'key', base, keys=[{'id': PUBLIC[0]['id'], 'public': PUBLIC[1]['public']}])
case('missing_keys', 'key', base, keys=[])
raw = bytes(31)
id_short = hashlib.sha256(raw).hexdigest()
case('short_public_key', 'key', request(fields={'Boxmunge-Key-Id': id_short}), keys=[{'id': id_short, 'public': encode(raw)}])
for name, signature in [('length', encode(bytes(63))), ('padding', encode(bytes(64)) + '='),
    ('unused_bits', encode(bytes(64))[:-1] + 'B'), ('invalid', encode(bytes(64)))]:
    changed = copy.deepcopy(base)
    changed['headers'][-1][1] = signature
    case('signature_' + name, 'signature', changed)
case('tampered_method', 'signature', {**request(body=b'', approval=None), 'method': 'GET'})
case('tampered_body', 'signature', {**base, 'body_base64': base64.b64encode(b'{"count":4}').decode()})
case('tampered_target', 'signature', {**base, 'path': '/admin/another'})
case('tampered_query', 'signature', {**request(method='GET', path='/admin/checks?cursor=one', body=b'', approval=None), 'path': '/admin/checks?cursor=two'})
case('nonce_replay', 'replay', base, [True, False])
case('approval_replay_new_nonce', 'replay', base, [True, False], attempts=[{}, {'headers': request(nonce=bytes([2]) * 32)['headers']}])
case('approval_replay_new_key', 'replay', base, [True, False], attempts=[{}, {'headers': request(key=1)['headers']}])
for behavior in ('false', 'error', 'truthy'):
    case('replay_store_' + behavior, 'replay', base, claim=behavior)

document = {'version': 1, 'project': PROJECT, 'keys': PUBLIC}
files = [{'name': 'valid_multiple_keys', 'document': document, 'expected': True},
         {'name': 'valid_single_key', 'document': {**document, 'keys': PUBLIC[:1]}, 'expected': True}]


def key_case(name, doc=None, kind='file'):
    files.append({'name': name, 'document': doc or document, 'kind': kind, 'expected': False})


for field in ('version', 'project', 'keys'):
    key_case('missing_' + field, {k: v for k, v in document.items() if k != field})
key_case('unknown_field', {**document, 'extra': True})
key_case('wrong_version', {**document, 'version': 2})
key_case('boolean_version', {**document, 'version': True})
key_case('uppercase_project', {**document, 'project': PROJECT.upper()})
key_case('newline_project', {**document, 'project': PROJECT + '\n'})
key_case('empty_keys', {**document, 'keys': []})
key_case('many_keys', {**document, 'keys': PUBLIC * 5})
key_case('duplicate_ids', {**document, 'keys': PUBLIC[:1] * 2})
key_case('wrong_id', {**document, 'keys': [{'id': 'f' * 64, 'public': PUBLIC[0]['public']}]})
key_case('bad_public_encoding', {**document, 'keys': [{'id': PUBLIC[0]['id'], 'public': PUBLIC[0]['public'] + '='}]})
key_case('unknown_entry_field', {**document, 'keys': [{**PUBLIC[0], 'extra': True}]})
for kind in ('symlink', 'hardlink', 'fifo', 'oversize'):
    key_case(kind, kind=kind)

raw_document = json.dumps(document, separators=(',', ':'))
files.append({'name': 'raw_valid', 'raw': raw_document, 'expected': True})
for field in ('version', 'project', 'keys'):
    files.append({'name': 'raw_case_' + field, 'raw': raw_document.replace('"' + field + '":', '"' + field.upper() + '":'), 'expected': False})
for field in ('id', 'public'):
    files.append({'name': 'raw_case_' + field, 'raw': raw_document.replace('"' + field + '":', '"' + field.capitalize() + '":'), 'expected': False})
for field in ('version', 'project', 'keys'):
    duplicate = json.dumps(document[field], separators=(',', ':'))
    files.append({'name': 'raw_duplicate_' + field, 'raw': '{"' + field + '":' + duplicate + ',' + raw_document[1:], 'expected': False})
for field in ('id', 'public'):
    replacement = '"' + field + '":' + json.dumps(PUBLIC[0][field]) + ',"' + field + '":'
    files.append({'name': 'raw_duplicate_' + field, 'raw': raw_document.replace('"' + field + '":', replacement, 1), 'expected': False})
files.append({'name': 'raw_escaped_duplicate', 'raw': raw_document.replace('"version":1', '"version":1,"\\u0076ersion":1'), 'expected': False})
for version in ('1.0', '1e0'):
    files.append({'name': 'raw_version_' + version, 'raw': raw_document.replace('"version":1', '"version":' + version), 'expected': False})

suite = {'version': 2, 'keys': PUBLIC, 'canonical_message_hex': message(base['method'], base['path'],
    base64.b64decode(base['body_base64']), dict(base['headers'])).hex(), 'rules': RULES, 'cases': cases, 'key_files': files}
serialized = json.dumps(suite, indent=2, ensure_ascii=False) + '\n'
Path(__file__).with_name('vectors.json').write_text(serialized)
packaged = Path(__file__).parent / 'go/testdata/vectors.json'
packaged.parent.mkdir(exist_ok=True)
packaged.write_text(serialized)
print(json.dumps({'cases': len(cases), 'key_files': len(files)}))
