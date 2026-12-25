#!/usr/bin/env python3
"""C56.02 шаг 1: комплект закрытого контура — подписанный репозиторий takt-* + takt-install + SHA256SUMS с подписью.

  python3 scripts/package_bundle.py --version 0.1.0 --packages .dist/center-packages [--packages .dist/packages] \
      --key signing.asc --output .dist/bundle

Ключ — как у package_repo.py (GPG RSA без пароля, файл 0600; в выпуске — секрет CI, в git нет). Его отпечаток (не секрет)
вшивается в takt-install: распакованный комплект проверяет `./takt-install verify`. Результат в --output:
  takt-<версия>.tar.gz      — каталог takt-<версия>/ (repo/, takt-install, takt.asc, SHA256SUMS, SHA256SUMS.asc);
  takt-<версия>.tar.gz.asc  — подпись архива: `gpg --verify` до распаковки (тот же ключ, решение 25.12 — 4а)."""
import argparse, gzip, hashlib, os, shutil, subprocess, sys, tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import package_repo

ROOT = Path(__file__).resolve().parent.parent
MODULE = 'github.com/QgMixtate/surveyscan/v2'


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def build(version, packages, key, output, go='go'):
    name = f'takt-{version}'
    top = output / name
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    fpr = package_repo.build(packages, key, top / 'repo')
    revision = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    keys = os.environ.get('TAKT_LICENSE_KEYS', '')  # C56.03: те же ключи производителя, что в центре (make LICENSE_KEYS)
    flags = (f'-X main.releaseFingerprint={fpr} -X {MODULE}/internal/platform/buildinfo.Version={version} -X {MODULE}/internal/platform/license.VendorKeys={keys} '
             f'-X {MODULE}/internal/platform/buildinfo.Revision={revision}')
    subprocess.run([go, 'build', '-mod=readonly', '-trimpath', '-ldflags', flags, '-o', str(top / 'takt-install'), './cmd/takt-install'],
                   cwd=ROOT, check=True, env=dict(os.environ, CGO_ENABLED='0'))
    shutil.copy2(top / 'repo/takt.asc', top / 'takt.asc')
    files = sorted(p for p in top.rglob('*') if p.is_file())
    (top / 'SHA256SUMS').write_text(''.join(f'{sha256(p)}  {p.relative_to(top).as_posix()}\n' for p in files))
    archive = output / f'{name}.tar.gz'
    epoch = int(subprocess.run(['git', 'log', '-1', '--format=%ct'], cwd=ROOT, check=True, capture_output=True, text=True).stdout)

    def normalize(info):  # воспроизводимый архив: владелец, время
        info.uid = info.gid = 0
        info.uname = info.gname = 'root'
        info.mtime = epoch
        return info

    with package_repo.gnupg(key) as (g, signer, _):
        assert signer == fpr
        package_repo.run(*g, '--local-user', fpr, '--digest-algo', 'SHA256', '--armor', '--detach-sign',
                         '--output', str(top / 'SHA256SUMS.asc'), str(top / 'SHA256SUMS'))
        with open(archive, 'wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=epoch, filename='') as gz, \
                tarfile.open(fileobj=gz, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for p in [top, *sorted(top.rglob('*'))]:
                tar.add(p, arcname=p.relative_to(output).as_posix(), recursive=False, filter=normalize)
        package_repo.run(*g, '--local-user', fpr, '--digest-algo', 'SHA256', '--armor', '--detach-sign',
                         '--output', str(archive) + '.asc', str(archive))
    shutil.rmtree(top)
    print(f'{archive}: {len(files)} файлов, ключ {fpr}')
    return archive, fpr


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--version', required=True)
    a.add_argument('--packages', type=Path, action='append', required=True)
    a.add_argument('--key', type=Path, required=True)
    a.add_argument('--output', type=Path, required=True)
    o = a.parse_args()
    build(o.version, o.packages, o.key, o.output)


if __name__ == '__main__':
    main()
