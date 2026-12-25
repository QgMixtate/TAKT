#!/usr/bin/env python3
"""C56.01 шаг 3: подписанный репозиторий пакетов takt-* из каталога .deb/.rpm.

  python3 scripts/package_repo.py --packages .dist/center-packages [--packages …] --key signing.asc --output .dist/repo

--key — закрытый ключ GPG (RSA: gnupg 1.4 в Alt и старый apt читают только RSA) без пароля, файл только для владельца;
в git не хранится: в выпуске — секрет CI. Ключ импортируется во временный GNUPGHOME и удаляется вместе с ним.
Результат:
  takt.asc, takt.gpg — открытый ключ (armored и двоичный, для apt signed-by и rpm --import);
  deb/ — плоский репозиторий apt (Packages, Release, InRelease, Release.gpg): Debian, Ubuntu, Astra
         `deb [signed-by=/etc/apt/keyrings/takt.gpg] file:/…/deb ./`;
  rpm/ — подписанные rpm и repodata (repomd.xml.asc): Rocky, РЕД ОС (gpgcheck=1, repo_gpgcheck=1);
         Alt — те же подписанные rpm: `rpm -K` и `apt-get install ./…rpm`
         (shortcut: без репозитория apt-rpm — genbasedir есть только в Alt; сделать в C56.02, если нужен `apt-get update`)."""
import argparse, contextlib, os, shutil, stat, subprocess, sys, tempfile
from pathlib import Path


def run(*cmd, **kw):
    subprocess.run(cmd, check=True, **kw)


@contextlib.contextmanager
def gnupg(key):
    """Закрытый ключ (файл 0600) во временном GNUPGHOME: (команда gpg, отпечаток, каталог); каталог удаляется."""
    if stat.S_IMODE(key.stat().st_mode) & 0o077:
        sys.exit(f'{key}: ключ подписи должен быть доступен только владельцу (chmod 600)')
    with tempfile.TemporaryDirectory(prefix='takt-gnupg-') as home:
        g = ['gpg', '--homedir', home, '--batch', '--yes', '--pinentry-mode', 'loopback', '--passphrase', '']
        run(*g, '--quiet', '--import', str(key))
        colons = subprocess.run([*g, '--with-colons', '--list-secret-keys'], check=True, capture_output=True, text=True).stdout
        fprs = [l.split(':')[9] for l in colons.splitlines() if l.startswith('fpr:')]
        if not fprs:
            sys.exit(f'{key}: нет закрытого ключа')
        yield g, fprs[0], home


def build(packages, key, output):
    debs = sorted(p for d in packages for p in d.glob('*.deb'))
    rpms = sorted(p for d in packages for p in d.glob('*.rpm'))
    if not debs and not rpms:
        sys.exit('нет пакетов .deb и .rpm')
    if output.exists():
        shutil.rmtree(output)
    with gnupg(key) as (g, fpr, home):
        output.mkdir(parents=True)
        run(*g, '--armor', '--output', str(output / 'takt.asc'), '--export', fpr)
        run(*g, '--output', str(output / 'takt.gpg'), '--export', fpr)
        if debs:
            d = output / 'deb'
            d.mkdir()
            for p in debs:
                shutil.copy2(p, d)
            with open(d / 'Packages', 'w') as f:
                run('apt-ftparchive', 'packages', '.', cwd=d, stdout=f)
            run('gzip', '-9kn', 'Packages', cwd=d)
            release = subprocess.run(['apt-ftparchive', '-o', 'APT::FTPArchive::Release::Origin=TAKT',
                                      '-o', 'APT::FTPArchive::Release::Label=TAKT', 'release', '.'],
                                     cwd=d, check=True, capture_output=True).stdout
            (d / 'Release').write_bytes(release)
            run(*g, '--local-user', fpr, '--digest-algo', 'SHA256', '--clearsign', '--output', 'InRelease', 'Release', cwd=d)
            run(*g, '--local-user', fpr, '--digest-algo', 'SHA256', '--armor', '--detach-sign', '--output', 'Release.gpg', 'Release', cwd=d)
        if rpms:
            r = output / 'rpm'
            r.mkdir()
            for p in rpms:
                shutil.copy2(p, r)
            signed = [str(r / p.name) for p in rpms]
            run('rpmsign', '--define', f'_gpg_path {home}', '--define', f'_gpg_name {fpr}',
                '--rpmv3', '--addsign', *signed, stdout=subprocess.DEVNULL)
            run('createrepo_c', '--quiet', '--simple-md-filenames', str(r))
            run(*g, '--local-user', fpr, '--digest-algo', 'SHA256', '--armor', '--detach-sign',
                '--output', str(r / 'repodata/repomd.xml.asc'), str(r / 'repodata/repomd.xml'))
    print(f'{output}: deb {len(debs)}, rpm {len(rpms)}, ключ {fpr}')
    return fpr


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--packages', type=Path, action='append', required=True)
    a.add_argument('--key', type=Path, required=True)
    a.add_argument('--output', type=Path, required=True)
    o = a.parse_args()
    build(o.packages, o.key, o.output)


if __name__ == '__main__':
    main()
