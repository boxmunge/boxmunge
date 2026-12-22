# SPDX-License-Identifier: Apache-2.0
"""Root updates an installed signed registry plugin to another release.

The deploy user names only the plugin and a version. Everything that
decides trust comes from root's registration: the image repository (from
the recorded digest reference), the publisher pin (issuer, subject and
signing repository), the role and the UI host. The image is verified at
exactly that version's tag, as plugin install verifies it, and anything
that would change who is trusted or what the plugin may do is refused with
the root install command that accepts it after review.
"""
import re
import shlex

from boxmunge.plugin_manifest import release_manifest
from boxmunge.plugin_publisher import for_version
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.verify import Identity, VerifyError

VERSION_RE = re.compile(r'([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([A-Za-z0-9.-]+))?')
TRUST_FIELDS = ('image', 'repository', 'publisher', 'issuer', 'subject', 'subject_regexp',
                'match_prefix', 'source_repository', 'host', 'role', 'name')


class Refusal(ValueError):
    """A complete, plain-language refusal: shown as is, with no retry suffix."""


def valid_version(value):
    if not isinstance(value, str) or len(value) > 128 or not VERSION_RE.fullmatch(value):
        raise ValueError('version must name a release such as 1.2.3 or 1.2.3-rc.1; '
                         'floating tags and digests are refused.')


def semver_key(version):
    """Semantic-version precedence: a pre-release sorts before its release."""
    major, minor, patch, pre = VERSION_RE.fullmatch(version).groups()
    if pre is None:
        return (int(major), int(minor), int(patch), 1, ())
    parts = tuple((0, int(part), '') if part.isdigit() else (1, 0, part) for part in pre.split('.'))
    return (int(major), int(minor), int(patch), 0, parts)


def is_starter(release):
    """The dashboard boxmunge publishes: it follows the platform release."""
    from boxmunge.ui_enable import STARTER_ISSUER, STARTER_REPOSITORY, STARTER_SUBJECT_REGEXP
    publisher = release.get('publisher') or {}
    return (repository(release) == STARTER_REPOSITORY
            or (publisher.get('issuer'), publisher.get('subject_regexp')) == (STARTER_ISSUER, STARTER_SUBJECT_REGEXP))


def ship_fixes(name, release):
    """How fixes reach this plugin: a registry release update, or a source redeploy."""
    if is_registry(release or {}):
        return f'update it with plugin-update {name} --version X.Y.Z once the publisher ships a fix'
    return f'ship fixes with plugin-deploy {name}'


def is_registry(release):
    return release.get('kind', 'registry') == 'registry'


def request_fields_refusal(extra):
    """Why a request carrying fields beyond its grammar is refused."""
    if set(extra) & set(TRUST_FIELDS):
        return ('A plugin request carries only the plugin name and a version; the image, publisher pin, '
                'host and role always come from the installed registration. Changing any of them is a '
                'trust change that root reviews and accepts with sudo boxmunge-server plugin install '
                '(docs/plugins/PUBLISHING.md).')
    return 'Request fields must be v, id, plugin, action and optionally ref, bundle or version.'


def _publisher(release):
    return Identity(**release['publisher'])


def repository(release):
    return parse_image_ref(release['image']).repository


def install_command(entry, name, version=None):
    """The root install that reproduces this registration's trust, quoted."""
    release = entry['release']
    publisher = _publisher(release)
    argv = ['sudo', 'boxmunge-server', 'plugin', 'install', repository(release),
            '--version', version or release['version'],
            '--publisher-issuer', publisher.issuer, '--publisher-subject', publisher.subject_regexp]
    if publisher.source_repository is not None:
        argv += ['--publisher-repository', publisher.source_repository]
    return shlex.join(argv + ['--host', entry['host']])


def trust_change(entry, name, what, version):
    """A refusal for a change that only root's reviewed install may accept."""
    return (f'{what} That is a trust change, so plugin-update will not make it. After reviewing the '
            f'release, root accepts it with sudo boxmunge-server plugin install: '
            f'{install_command(entry, name, version)}')


def new_publisher(name):
    return (f'To trust a different publisher pin, root removes and reinstalls the plugin after review: '
            f'sudo boxmunge-server plugin remove {name}; then sudo boxmunge-server plugin install IMAGE '
            f'--version X.Y.Z --publisher-issuer URL --publisher-subject PATTERN. Its /data volume stays '
            f'bound to the old pin, so back it up and purge it (plugin remove --purge) first.')


def signer(entry, name, version):
    """The installed pin bound to exactly this version's tag."""
    try:
        return for_version(_publisher(entry['release']), version)
    except ValueError as exc:
        raise Refusal(f'Plugin {name} cannot update to {version}: {str(exc).rstrip(". ")}. Updates keep '
                      f'the installed publisher pin; pick a version it accepts. ' + new_publisher(name)) from exc


def prepare(entry, name, version, artifact):
    """Verify and inspect `version`; return the target registry release.

    `artifact(repository, version, signer)` is plugin_artifact.inspect: it
    resolves the tag, verifies the signature at that digest, pulls it and
    reads its manifest without running it."""
    release = entry['release']
    if is_starter(release):
        raise Refusal(f'Plugin {name} is the dashboard boxmunge publishes. It follows the platform release, so '
                      f'boxmunge updates it automatically after each boxmunge upgrade; upgrade the platform '
                      f'to move it to a newer version. Nothing was changed.')
    installed = release['version']
    if not isinstance(installed, str) or not VERSION_RE.fullmatch(installed):
        raise Refusal(f'Plugin {name} records version {installed!r}, which is not a release version, so an update '
                      f'cannot be ordered against it. Nothing was changed. Root reinstalls it after review: '
                      f'{install_command(entry, name, version)}')
    if semver_key(version) < semver_key(installed):
        raise Refusal(f'Plugin {name} runs {installed}; {version} is older, and plugin-update only moves forward. '
                      f'Use plugin-rollback {name} to return to the previous image, or root installs an older '
                      f'release with sudo: {install_command(entry, name, version)}. Nothing was changed.')
    repo = repository(release)
    publisher = _publisher(release)
    if not publisher.covers(repo):
        raise Refusal(trust_change(entry, name, f'The recorded image repository {repo} is outside the '
                                   f'installed publisher pin ({publisher.match_prefix}).', version))
    bound = signer(entry, name, version)
    try:
        inspected = artifact(repo, version, bound)
    except VerifyError as exc:
        raise Refusal(f'Release {version} of {repo} is not signed by the installed publisher pin at tag '
                      f'{version} ({str(exc).strip()}). Nothing was changed. If the publisher moved to a '
                      f'new signing identity, that is a trust change. ' + new_publisher(name)) from exc
    try:
        _check_release(entry, name, version, repo, inspected)
    except Refusal as exc:
        exc.pulled = inspected['image']  # the runner removes a refused pull it does not pin
        raise
    target = {key: value for key, value in release.items() if key != 'previous'}
    return {**target, 'image': inspected['image'], 'version': version, 'previous': None}


def _check_release(entry, name, version, repo, inspected):
    """Refuse a verified release that is not a plain update of this registration."""
    release = entry['release']
    try:
        block = release_manifest(inspected['manifest'])
    except ValueError as exc:
        raise Refusal(f'Release {version} of {repo} has an invalid plugin manifest: {str(exc).rstrip(". ")}. '
                      f'Nothing was changed; ask the publisher to fix it and publish a new release.') from exc
    if block['name'] != name or inspected['manifest'].get('project') != name:
        raise Refusal(f'Release {version} names plugin {block["name"]}, not {name}. Nothing was '
                      f'changed; ask the publisher to fix the release manifest.')
    if block['role'] != release['role']:
        raise Refusal(trust_change(entry, name, f'Release {version} changes the plugin role from '
                                   f'{release["role"]} to {block["role"]}.', version))
    if inspected['image'] == release['image']:
        raise Refusal(f'Plugin {name} already runs release {version} ({inspected["image"]}). Nothing was changed.')


def scan_refusal(exc, version, unchanged, retry):
    """The update and install wording for a refused pre-start scan."""
    from boxmunge.commands.security_scan_plugins import PluginScanIncomplete
    if isinstance(exc, PluginScanIncomplete):
        return (f'The scan of release {version} did not complete ({str(exc).rstrip(". ")}). {unchanged} '
                f'Retry {retry} in a few minutes; boxmunge security scan shows whether the scanner works.')
    return f'{str(exc).rstrip(". ")}. {unchanged} Run {retry} again once the publisher ships a fixed release.'


def discard_unless_pinned(image, releases):
    """Remove a refused pull unless any of `releases` (every registration's,
    current or previous) still pins it: two plugins may share a digest."""
    from boxmunge.plugin_images import _remove
    pinned = set()
    for release in releases:
        release = release or {}
        pinned.update({release.get('image'), (release.get('previous') or {}).get('image')})
    if image not in pinned:
        _remove('image', image)


def local_image(reference):
    """The local image ID Docker holds for a registry digest reference."""
    from boxmunge.plugin_artifact import docker
    image_id = docker('image', 'inspect', '--format', '{{.Id}}', reference).decode().strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError(f'Docker returned no local image ID for {reference}.')
    return image_id


def prune(name, release, images):
    """Remove registry images this plugin no longer pins (current and previous are kept)."""
    from boxmunge.plugin_images import _remove
    repo = repository(release)
    keep = {release['image'], *([release['previous']['image']] if release.get('previous') else [])}
    for image in sorted(set(images) - keep):
        ref = parse_image_ref(image)
        if ref.repository != repo or ref.digest is None:
            raise ValueError(f'Refusing to prune {image}: not a digest of plugin {name}\'s repository {repo}.')
        _remove('image', image)
