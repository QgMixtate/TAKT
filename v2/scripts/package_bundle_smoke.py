#!/usr/bin/env python3
"""C56.02 шаг 1: комплект закрытого контура (package_bundle.py) проверяется `takt-install verify` в чистых контейнерах
без сети; подменённый, лишний файл и чужой ключ — отказ. Ключ одноразовый.

  python3 scripts/package_bundle_smoke.py --packages .dist/center-packages [--image debian:12 ...]"""
import argparse, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import package_bundle, package_repo_smoke


def verify(image, root, *args):
    r = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '-v', f'{root}:/b:ro', image,
                        '/b/takt-install', 'verify', *args], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--packages', type=Path, required=True)
    a.add_argument('--image', action='append')
    o = a.parse_args()
    failed = []
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        for name in ('good', 'evil'):
            (t / f'gnupg-{name}').mkdir(mode=0o700)
            package_repo_smoke.key(str(t / f'gnupg-{name}'), name, t / f'{name}.asc')
        archive, fpr = package_bundle.build('0.0.0-smoke', [o.packages], t / 'good.asc', t / 'out')
        _, evil = package_bundle.build('0.0.0-smoke', [o.packages], t / 'evil.asc', t / 'evil')
        subprocess.run(['gpg', '--homedir', str(t / 'gnupg-good'), '--batch', '--quiet', '--verify', f'{archive}.asc', str(archive)], check=True)
        cases = {}
        for case in ('good', 'tampered', 'extra'):
            d = t / case
            with tarfile.open(archive) as tar:
                tar.extractall(d, filter='data')
            cases[case] = next(d.iterdir())
        with open(cases['tampered'] / 'repo/deb/Packages', 'a') as f:
            f.write('\n')
        (cases['extra'] / 'repo/deb/evil.deb').write_bytes(b'x')
        for image in o.image or package_repo_smoke.IMAGES:
            rc, out = verify(image, cases['good'])
            ok = rc == 0 and fpr in out
            for case in ('tampered', 'extra'):
                ok &= verify(image, cases[case])[0] == 1
            ok &= verify(image, cases['good'], '--fingerprint', evil)[0] == 1
            print(f'{image}: {"OK" if ok else "FAIL " + out}')
            if not ok:
                failed.append(image)
    if failed:
        sys.exit('комплект: сбой на ' + ', '.join(failed))
    print('bundle smoke passed')


if __name__ == '__main__':
    main()
