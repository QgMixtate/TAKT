#!/usr/bin/env python3
"""Offline signed directory bundles and verified staging. Never manage live services.

Trust anchor is an operator-provided Ed25519 public key, never a key from the bundle.
Signing is explicit and separate from build; OpenSSL 3 and Python 3 are target prerequisites.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
# C52: агент — только Rust, в пакетах установки (installers/); Go-агент выведен из выпуска
BINARIES = {'surveyscan-server': 'server', 'surveyscan-collector': 'collector', 'surveyscanctl': 'cli'}
SEARCH = 'surveyscan-search'  # C33.02: необязательный компонент (C29), Rust; сборка с SURVEYSCAN_VERSION/REVISION/DIRTY
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9][a-zA-Z0-9.-]*)?')
MAX_FILES = 10000
MAX_BYTES = 512 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
    path.chmod(0o644)


def read_json(path, limit=2 * 1024 * 1024):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit,
            'bounded regular JSON file required')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), 'regular directory required')
    result = {}
    total = 0
    for path in sorted(root.rglob('*')):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode),
                'symlinks and special files are forbidden')
        name = path.relative_to(root).as_posix()
        require(all(32 < ord(c) < 127 for c in name) and '\\' not in name,
                'only printable ASCII artifact paths without whitespace are supported')
        if path.is_dir():
            require(stat.S_IMODE(info.st_mode) == 0o755, 'artifact directory must have mode 0755')
            continue
        require(stat.S_IMODE(info.st_mode) in (0o644, 0o755), 'invalid artifact mode')
        total += info.st_size
        require(total <= MAX_BYTES and len(result) < MAX_FILES, 'bundle exceeds limits')
        result[name] = {'sha256': digest(path), 'bytes': info.st_size,
                        'mode': stat.S_IMODE(info.st_mode)}
    return result


def openssl(*args):
    # Do not forward OpenSSL diagnostics: private key/provider paths are operator data.
    result = subprocess.run(['openssl', *map(str, args)], capture_output=True, timeout=30)
    require(result.returncode == 0, 'OpenSSL signature operation failed')
    return result.stdout


def sign(bundle, key):
    info = key.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and not stat.S_IMODE(info.st_mode) & 0o077, 'owner-only private signing key required')
    require_ed25519(openssl('pkey', '-in', key, '-pubout', '-outform', 'DER'))
    signature = openssl('pkeyutl', '-sign', '-rawin', '-inkey', key,
                        '-in', bundle / 'manifest.json')
    require(len(signature) == 64, 'Ed25519 signing key required')
    with (bundle / 'manifest.sig').open('xb') as stream:
        stream.write(signature)
    (bundle / 'manifest.sig').chmod(0o644)


REVOCATIONS = 'surveyscan-revocations-v1'


def revoke(output, key, revoked, previous=None):
    """Подписанный список отозванных выпусков (C33.02): updater не готовит отозванную версию; список только растёт."""
    entries = {}
    if previous is not None:
        for item in read_json(previous / 'revocations.json')['revoked']:
            entries[item['version']] = item
    for item in revoked:
        version_, _, reason = item.partition(':')
        require(VERSION.fullmatch(version_) is not None and 0 < len(reason) <= 256, 'VERSION:REASON required')
        entries.setdefault(version_, {'version': version_, 'reason': reason})
    require(not output.exists() and not output.is_symlink(), 'new output directory required')
    output.mkdir(parents=True)
    write_json(output / 'revocations.json', {'format': REVOCATIONS, 'revoked': sorted(entries.values(), key=lambda e: e['version'])})
    info = key.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not stat.S_IMODE(info.st_mode) & 0o077,
            'owner-only private signing key required')
    signature = openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', output / 'revocations.json')
    require(len(signature) == 64, 'Ed25519 signing key required')
    (output / 'revocations.sig').write_bytes(signature)
    return {'revoked': sorted(entries)}


def revoked_versions(directory, public_key):
    """Проверенный подписью набор отозванных версий."""
    signature, document = directory / 'revocations.sig', directory / 'revocations.json'
    require(signature.is_file() and not signature.is_symlink() and signature.stat().st_size == 64, 'signed revocation list required')
    require_ed25519(openssl('pkey', '-pubin', '-in', public_key, '-outform', 'DER'))
    openssl('pkeyutl', '-verify', '-pubin', '-rawin', '-inkey', public_key, '-in', document, '-sigfile', signature)
    data = read_json(document)
    require(data.get('format') == REVOCATIONS and isinstance(data.get('revoked'), list), 'unsupported revocation list')
    return {item['version'] for item in data['revoked']}


def require_ed25519(der):
    require(len(der) == 44 and der[:12] == bytes.fromhex('302a300506032b6570032100'),
            'Ed25519 key required')


def verify(bundle, public_key):
    require(bundle.is_dir() and not bundle.is_symlink(), 'bundle directory required')
    require({p.name for p in bundle.iterdir()} == {'manifest.json', 'manifest.sig', 'payload'},
            'unexpected or missing bundle entries')
    signature = bundle / 'manifest.sig'
    require(signature.is_file() and not signature.is_symlink() and signature.stat().st_size == 64,
            'Ed25519 detached signature required')
    manifest = read_json(bundle / 'manifest.json')
    return verify_payload(manifest, bundle / 'manifest.json', signature, bundle / 'payload', public_key)


def verify_payload(manifest, manifest_path, signature, payload, public_key, installed=False):
    require(signature.is_file() and not signature.is_symlink() and signature.stat().st_size == 64,
            'Ed25519 detached signature required')
    require_ed25519(openssl('pkey', '-pubin', '-in', public_key, '-outform', 'DER'))
    openssl('pkeyutl', '-verify', '-pubin', '-rawin', '-inkey', public_key,
            '-in', manifest_path, '-sigfile', signature)
    require(manifest.get('format') == 'surveyscan-release-v1', 'unsupported manifest')
    require(VERSION.fullmatch(manifest.get('version', '')) is not None, 'invalid release version')
    require(manifest.get('platform') == 'linux/amd64', 'unsupported platform')
    expected = manifest.get('files')
    require(isinstance(expected, dict), 'file inventory required')
    for name in expected:
        path = PurePosixPath(name)
        require(not path.is_absolute() and '..' not in path.parts and str(path) == name,
                'unsafe manifest path')
    actual = inventory(payload)
    reserved = {'release-manifest.json', 'release-manifest.sig'}
    require(not reserved.intersection(expected), 'reserved installed metadata paths in payload')
    if installed:
        for name in reserved:
            require(name in actual, 'missing installed signature metadata')
            actual.pop(name)
    require(actual == expected, 'artifact set, digest, size or mode mismatch')
    for name in BINARIES:
        require(actual.get('bin/' + name, {}).get('mode') == 0o755, 'missing executable component')
    has_search = 'search' in manifest.get('components', {})
    require(has_search == ('bin/' + SEARCH in actual), 'search component and binary must come together')
    if has_search:
        require(actual['bin/' + SEARCH].get('mode') == 0o755, 'missing executable component')
    require({'web/index.html', 'web/version.json', 'sbom.spdx.json', 'CHECKSUMS.sha256'} <= actual.keys(),
            'missing Web UI or release metadata')
    sums = ''.join(f'{data["sha256"]}  {name}\n' for name, data in actual.items()
                   if name != 'CHECKSUMS.sha256')
    require((payload / 'CHECKSUMS.sha256').read_text() == sums, 'checksum index mismatch')
    # Verification never invokes any executable delivered in the bundle.
    return manifest


def sbom(payload, versions, go):
    packages = []
    relationships = []
    for name in BINARIES:
        identifier = 'SPDXRef-' + name
        packages.append({'SPDXID': identifier, 'name': name, 'versionInfo': versions[name]['version'],
                         'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False,
                         'licenseConcluded': 'NOASSERTION', 'licenseDeclared': 'NOASSERTION',
                         'copyrightText': 'NOASSERTION',
                         'checksums': [{'algorithm': 'SHA256', 'checksumValue': digest(payload / 'bin' / name)}]})
        relationships.append({'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES',
                              'relatedSpdxElement': identifier})
    modules = {}
    for name in BINARIES:
        output = subprocess.check_output([str(go), 'version', '-m', str(payload / 'bin' / name)], text=True)
        for line in output.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0] == 'dep':
                module, version = fields[1:3]
                module_id = 'SPDXRef-go-' + hashlib.sha256((module + '@' + version).encode()).hexdigest()[:24]
                modules[module_id] = {'SPDXID': module_id, 'name': module, 'versionInfo': version,
                    'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False,
                    'licenseConcluded': 'NOASSERTION', 'licenseDeclared': 'NOASSERTION',
                    'copyrightText': 'NOASSERTION', 'comment': 'Go build metadata: ' + ' '.join(fields[3:])}
                relationships.append({'spdxElementId': 'SPDXRef-' + name, 'relationshipType': 'DEPENDS_ON',
                                      'relatedSpdxElement': module_id})
    packages.extend(modules.values())
    if 'search' in versions:
        packages.append({'SPDXID': 'SPDXRef-' + SEARCH, 'name': SEARCH, 'versionInfo': versions['search']['version'],
                         'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False, 'licenseConcluded': 'NOASSERTION',
                         'licenseDeclared': 'NOASSERTION', 'copyrightText': 'NOASSERTION',
                         'checksums': [{'algorithm': 'SHA256', 'checksumValue': digest(payload / 'bin' / SEARCH)}]})
        relationships.append({'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES',
                              'relatedSpdxElement': 'SPDXRef-' + SEARCH})
        import tomllib
        cargo = tomllib.loads((ROOT / 'search/Cargo.lock').read_text())
        for crate in cargo.get('package', []):
            if crate['name'] == SEARCH:
                continue
            identifier = 'SPDXRef-crate-' + hashlib.sha256((crate['name'] + '@' + crate['version']).encode()).hexdigest()[:24]
            packages.append({'SPDXID': identifier, 'name': crate['name'], 'versionInfo': crate['version'],
                             'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False, 'licenseConcluded': 'NOASSERTION',
                             'licenseDeclared': 'NOASSERTION', 'copyrightText': 'NOASSERTION',
                             'comment': 'Cargo.lock entry; source=' + crate.get('source', 'local') + '; checksum=' + crate.get('checksum', 'none')})
            relationships.append({'spdxElementId': 'SPDXRef-' + SEARCH, 'relationshipType': 'DEPENDS_ON',
                                  'relatedSpdxElement': identifier})
    lock = read_json(ROOT / 'web/package-lock.json')
    for path, data in lock['packages'].items():
        if not path:
            continue
        identifier = 'SPDXRef-npm-' + hashlib.sha256(path.encode()).hexdigest()[:24]
        packages.append({'SPDXID': identifier, 'name': path.rsplit('node_modules/', 1)[-1],
                         'versionInfo': data['version'], 'downloadLocation': 'NOASSERTION',
                         'filesAnalyzed': False, 'licenseConcluded': 'NOASSERTION',
                         'licenseDeclared': data.get('license', 'NOASSERTION'), 'copyrightText': 'NOASSERTION',
                         'comment': 'npm lock entry; inclusion in emitted JS not attested; integrity=' + data.get('integrity', 'unknown')})
        relationships.append({'spdxElementId': identifier, 'relationshipType': 'BUILD_DEPENDENCY_OF',
                              'relatedSpdxElement': 'SPDXRef-web'})
    packages.append({'SPDXID': 'SPDXRef-web', 'name': '@surveyscan/web',
                     'versionInfo': versions['web']['version'], 'downloadLocation': 'NOASSERTION',
                     'filesAnalyzed': False, 'licenseConcluded': 'NOASSERTION',
                     'licenseDeclared': 'NOASSERTION', 'copyrightText': 'NOASSERTION'})
    relationships.append({'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES',
                          'relatedSpdxElement': 'SPDXRef-web'})
    namespace = hashlib.sha256(json.dumps({'components': versions, 'packages': packages,
                                          'relationships': relationships}, sort_keys=True).encode()).hexdigest()
    epoch = subprocess.check_output(['git', 'show', '-s', '--format=%ct', 'HEAD'], cwd=ROOT, text=True).strip()
    created = datetime.fromtimestamp(int(epoch), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return {'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT',
            'name': 'surveyscan-v2', 'documentNamespace': 'https://surveyscan.invalid/spdx/' + namespace,
            'creationInfo': {'creators': ['Tool: surveyscan-release-v1'],
                             'created': created,
                             'comment': 'Dependency inventory, not vulnerability or license compliance attestation. External PG/Bao/systemd/edge are prerequisites, not bundled.'},
            'packages': packages, 'relationships': relationships}


# C52.04: файлы установки (scripts/packages.py) — только известные имена текущей версии; Go-агент в Web не раздаётся
INSTALLER_PATTERNS = [
    (r'surveyscan-(agent|collector)_(?P<v>[^_]+)_linux_amd64\.tar\.gz', 'linux', 'amd64', 'tar.gz'),
    (r'surveyscan-(agent|collector)_(?P<v>[^_]+)-1_amd64\.deb', 'linux', 'amd64', 'deb'),
    (r'surveyscan-(agent|collector)-(?P<v>[^_]+)-1\.x86_64\.rpm', 'linux', 'amd64', 'rpm'),
    (r'surveyscan-(agent|collector)_(?P<v>[^_]+)_windows_x64\.msi', 'windows', 'x64', 'msi'),
    (r'surveyscan-(agent|collector)_(?P<v>[^_]+)_windows_x64\.zip', 'windows', 'x64', 'zip'),
    (r'surveyscan-(portable)_(?P<v>[^_]+)_linux_amd64', 'linux', 'amd64', 'bin'),
    (r'surveyscan-(portable)_(?P<v>[^_]+)_windows_x64\.exe', 'windows', 'x64', 'exe'),
]


def installers_index(source, version):
    """Описание файлов установки для центра: компонент, ОС, формат; версия в имени — версия выпуска."""
    require(source.is_dir() and not source.is_symlink(), 'installers directory required')
    files = []
    for path in sorted(source.iterdir()):
        if path.name == 'SHA256SUMS':
            continue
        require(path.is_file() and not path.is_symlink(), 'regular installer files required')
        for pattern, os_, arch, fmt in INSTALLER_PATTERNS:
            m = re.fullmatch(pattern, path.name)
            if m:
                require(m.group('v') in (version, version.replace('-', '~')), 'installer version differs from the release')
                files.append({'name': path.name, 'component': m.group(1), 'os': os_, 'arch': arch, 'format': fmt})
                break
        else:
            require(False, 'unknown installer file')
    require(files, 'no installer files')
    return {'format': 'surveyscan-installers-v1', 'files': files}


def require_lf(root):
    """№264: CRLF в контрактах или миграциях меняет SHA-256 — центр откажет в migrate, Web сочтёт API несовместимым."""
    for path in [*root.glob('contracts/*.json'), *root.glob('internal/**/schema/*.sql')]:
        require(b'\r\n' not in path.read_bytes(),
                f'CRLF in {path.relative_to(root).as_posix()}; restore LF: commit your changes first, then git rm --cached -rq . && git reset --hard')


def build(output, version, distribution, web, go, search=None, installers=None):
    require_lf(ROOT)
    require(VERSION.fullmatch(version) is not None, 'semantic version required')
    require(not output.exists() and not output.is_symlink(), 'new output directory required')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.release-', dir=output.parent) as temp:
        bundle = Path(temp) / 'bundle'
        payload = bundle / 'payload'
        (payload / 'bin').mkdir(parents=True)
        versions = {}
        for name, component in BINARIES.items():
            source = distribution / name
            require(source.is_file() and not source.is_symlink(), 'regular locally built binary required')
            with source.open('rb') as stream:
                header = stream.read(20)
            require(header[:6] == b'\x7fELF\x02\x01' and header[18:20] == b'\x3e\x00',
                    'Linux amd64 ELF binary required')
            shutil.copyfile(source, payload / 'bin' / name)
            (payload / 'bin' / name).chmod(0o755)
            versions[name] = json.loads(subprocess.check_output([str(payload / 'bin' / name), 'version'], timeout=10))
            require(versions[name]['component'] == component and versions[name]['version'] == version,
                    'build all four binaries with requested VERSION first')
        if search is not None:
            require(search.is_file() and not search.is_symlink(), 'regular locally built search binary required')
            with search.open('rb') as stream:
                header = stream.read(20)
            require(header[:6] == b'\x7fELF\x02\x01' and header[18:20] == b'\x3e\x00', 'Linux amd64 ELF binary required')
            shutil.copyfile(search, payload / 'bin' / SEARCH)
            (payload / 'bin' / SEARCH).chmod(0o755)
            versions['search'] = json.loads(subprocess.check_output([str(payload / 'bin' / SEARCH), 'version'], timeout=10))
            require(versions['search'].get('component') == 'search' and versions['search'].get('version') == version,
                    'build surveyscan-search with SURVEYSCAN_VERSION set to the release version')
        versions['web'] = read_json(web / 'version.json')
        require(VERSION.fullmatch(versions['web']['version']) is not None
                and re.fullmatch('[0-9a-f]{40}', versions['web']['revision']), 'versioned Web provenance required')
        revisions = {versions[name]['revision'] for name in BINARIES}
        require(len(revisions) == 1 and re.fullmatch('[0-9a-f]{40}', revisions.pop()), 'component revision mismatch')
        require(all(v.get('source_dirty') in ('true', 'false') for v in versions.values()), 'source provenance required')
        source_revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        require(all(versions[name]['revision'] == source_revision for name in [*BINARIES, *(['search'] if search else [])]),
                'rebuild Go components after changing source revision')
        for field, name in [('openapi_sha256', 'openapi.json'), ('c09_sha256', 'c09.openapi.json'),
                            ('c12_sha256', 'c12.openapi.json')]:
            require(versions['web'].get(field) == digest(distribution / 'contracts' / name),
                    'Web/API contract mismatch; rebuild Web UI and binaries from one checkout (on Windows: LF line endings, git config core.autocrlf false)')
        for source, name in [(distribution / 'contracts', 'contracts'), (web, 'web'),
                             (ROOT / 'deploy/systemd', 'systemd')]:
            require(source.is_dir() and not source.is_symlink() and not any(p.is_symlink() for p in source.rglob('*')),
                    'regular artifact directories required')
            shutil.copytree(source, payload / name)
        if installers is not None:
            index = installers_index(installers, version)
            (payload / 'installers').mkdir()
            for item in index['files']:
                shutil.copyfile(installers / item['name'], payload / 'installers' / item['name'])
            write_json(payload / 'installers' / 'index.json', index)
        for path in payload.rglob('*'):
            path.chmod(0o755 if path.is_dir() or path.parent.name == 'bin' else 0o644)
        payload.chmod(0o755)
        schema = json.loads(subprocess.check_output([str(payload / 'bin/surveyscan-server'), 'schema-catalog'], timeout=10))
        require(schema.get('format') == 'surveyscan-schema-v1', 'compiled schema metadata required')
        write_json(payload / 'schema.json', schema)
        write_json(payload / 'sbom.spdx.json', sbom(payload, versions, go))
        files = inventory(payload)
        sums = payload / 'CHECKSUMS.sha256'
        sums.write_text(''.join(f'{data["sha256"]}  {name}\n' for name, data in files.items()))
        sums.chmod(0o644)
        write_json(bundle / 'manifest.json', {'format': 'surveyscan-release-v1', 'version': version,
            'platform': 'linux/amd64', 'components': versions, 'files': inventory(payload),
            'source_revision': source_revision,
            'source_dirty': bool(subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], cwd=ROOT)),
            'wire': {'major': 1, 'baseline_minor': 0, 'profile_minor': 1},
            'requires': ['systemd>=252', 'PostgreSQL17', 'OpenBao2.7.2', 'operator TLS/PKI and custody', 'static Web edge'],
            'scope': 'C13 candidate; systemd boot and upgrade/restore acceptance pending'})
        bundle.chmod(0o755)
        os.rename(bundle, output)
    return {'built': True, 'version': version, 'signed': False}


def install(bundle, public_key, target):
    # Empty staging only. No mutation of a live /opt or current symlink; service orchestration comes later.
    require(target.absolute() != Path('/') and not target.is_symlink(), 'empty staging root required')
    require(not target.exists() or target.is_dir() and not any(target.iterdir()), 'empty staging root required')
    manifest = verify(bundle, public_key)
    target = target.absolute()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.checked-stage-', dir=target.parent) as temp:
        work = Path(temp)
        snapshot = work / 'snapshot'
        shutil.copytree(bundle, snapshot, symlinks=True)
        # Verify the copied bytes too, before publishing anything into the target.
        copied = verify(snapshot, public_key)
        require(digest(snapshot / 'manifest.json') == digest(bundle / 'manifest.json') and copied == manifest,
                'bundle changed during staging')
        root = work / 'root'
        release = root / 'opt/surveyscan/releases' / manifest['version']
        release.parent.mkdir(parents=True)
        shutil.copytree(snapshot / 'payload', release)
        for name in ('manifest.json', 'manifest.sig'):
            shutil.copyfile(snapshot / name, release / ('release-' + name))
            (release / ('release-' + name)).chmod(0o644)
        os.symlink('releases/' + manifest['version'], root / 'opt/surveyscan/current')
        units = root / 'usr/lib/systemd/system'
        units.mkdir(parents=True)
        for unit in (release / 'systemd').glob('*.service'):
            shutil.copyfile(unit, units / unit.name)
        sysusers = root / 'usr/lib/sysusers.d'
        sysusers.mkdir(parents=True)
        shutil.copyfile(release / 'systemd/surveyscan.conf', sysusers / 'surveyscan.conf')
        for component in ('server', 'collector', 'bao'):
            (root / ('etc/surveyscan-' + component)).mkdir(parents=True)
            state = root / ('var/lib/surveyscan-' + component)
            state.mkdir(parents=True, mode=0o700)
        for directory in (root, *[p for p in root.rglob('*') if p.is_dir() and not p.is_symlink()]):
            directory.chmod(0o755)
        for component in ('server', 'collector', 'bao'):
            (root / ('var/lib/surveyscan-' + component)).chmod(0o700)
        for public in (*units.glob('*.service'), sysusers / 'surveyscan.conf'):
            public.chmod(0o644)
        shutil.copyfile(snapshot / 'manifest.json', root / 'release-manifest.json')
        shutil.copyfile(snapshot / 'manifest.sig', root / 'release-manifest.sig')
        write_json(root / 'staging-receipt.json', {'format': 1, 'version': manifest['version'],
            'manifest_sha256': digest(snapshot / 'manifest.json'), 'host_services_modified': False,
            'scope': 'verified filesystem staging; not live installation or schema upgrade'})
        # Publish only to a new/empty target, preserving existing installation/state by refusal.
        os.rename(root, target)
    return {'staged': True, 'version': manifest['version'], 'signature_verified': True,
            'services_started': False, 'live_update_supported': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('build')
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--version', required=True)
    p.add_argument('--dist', type=Path, default=ROOT / '.dist')
    p.add_argument('--web', type=Path, default=ROOT / 'web/dist')
    p.add_argument('--go', type=Path, default=Path(os.environ.get('GO', 'go')))
    p.add_argument('--search', type=Path, help='optional surveyscan-search binary (C29)')
    p.add_argument('--installers', type=Path, help='C52.04: каталог scripts/packages.py (deb, rpm, MSI, архивы, portable)')
    p = commands.add_parser('revoke')
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--key', required=True, type=Path)
    p.add_argument('--previous', type=Path, help='previous signed revocation list to extend')
    p.add_argument('--revoke', required=True, nargs='+', metavar='VERSION:REASON')
    for command in ('sign', 'verify', 'stage'):
        p = commands.add_parser(command)
        p.add_argument('--bundle', required=True, type=Path)
        p.add_argument('--key' if command == 'sign' else '--public-key', required=True, type=Path)
        if command == 'stage':
            p.add_argument('--root', required=True, type=Path)
    args = parser.parse_args()
    if args.command == 'build':
        result = build(args.output, args.version, args.dist, args.web, args.go, args.search, args.installers)
    elif args.command == 'revoke':
        result = revoke(args.output, args.key, args.revoke, args.previous)
    elif args.command == 'sign':
        sign(args.bundle, args.key)
        result = {'signed': True}
    elif args.command == 'verify':
        manifest = verify(args.bundle, args.public_key)
        result = {'verified': True, 'version': manifest['version'], 'files': len(manifest['files'])}
    else:
        result = install(args.bundle, args.public_key, args.root)
    print(json.dumps(result))


if __name__ == '__main__':
    try:
        main()
    except ValueError as e:
        # №164: причина — фиксированный текст из require() (без путей с данными и секретов)
        raise SystemExit('release operation refused: ' + str(e)[:200])
    except (OSError, KeyError, TypeError, subprocess.SubprocessError) as e:
        raise SystemExit('release operation refused (' + type(e).__name__ + '); check artifacts, trusted key and arguments')
