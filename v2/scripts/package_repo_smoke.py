#!/usr/bin/env python3
"""C56.01 шаг 3: установка takt-cli из подписанного репозитория (package_repo.py) в чистых контейнерах без сети.

  python3 scripts/package_repo_smoke.py --packages .dist/center-packages [--image debian:12 ...]

Ключи — одноразовые, создаются здесь (настоящий ключ выпуска — секрет CI). Проверки: apt (signed-by) и dnf
(gpgcheck, repo_gpgcheck) ставят пакет из репозитория с нашим ключом и отказывают репозиторию, подписанному чужим
ключом; Alt — rpm -K принимает подпись нашим ключом и отвергает чужую, apt-get ставит подписанный rpm."""
import argparse, os, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import package_repo

IMAGES = ['debian:12', 'ubuntu:22.04', 'ubuntu:24.04', 'rockylinux:8', 'rockylinux:9', 'alt:p10', 'alt:p11']

SCRIPT = r'''
set -eu
fail() { echo "FAIL: $*"; exit 1; }
cp -a /in /srv/repo && chmod -R a+rX /srv/repo
if command -v apt-ftparchive >/dev/null 2>&1 || [ -f /etc/debian_version ]; then
  mkdir -p /etc/apt/keyrings && cp /srv/repo/good/takt.gpg /etc/apt/keyrings/takt.gpg
  A="-o Dir::Etc::sourcelist=/etc/apt/sources.list.d/takt.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
  echo "deb [signed-by=/etc/apt/keyrings/takt.gpg] file:/srv/repo/evil/deb ./" > /etc/apt/sources.list.d/takt.list
  if apt-get $A update >/tmp/out 2>&1 && apt-get $A install -y --no-install-recommends takt-cli >>/tmp/out 2>&1; then fail "apt: repo signed by another key accepted"; fi
  grep -qiE 'NO_PUBKEY|not signed|signature' /tmp/out || { cat /tmp/out; fail "apt: no signature error"; }
  rm -rf /var/lib/apt/lists/*
  echo "deb [signed-by=/etc/apt/keyrings/takt.gpg] file:/srv/repo/good/deb ./" > /etc/apt/sources.list.d/takt.list
  apt-get $A update >/tmp/out 2>&1 || { cat /tmp/out; fail "apt update"; }
  DEBIAN_FRONTEND=noninteractive apt-get $A install -y --no-install-recommends takt-cli >/tmp/out 2>&1 || { cat /tmp/out; fail "apt install"; }
  echo "OK apt signed repo"
elif command -v dnf >/dev/null 2>&1; then
  repo() { printf '[takt]\nname=TAKT\nbaseurl=file:///srv/repo/%s/rpm\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///srv/repo/good/takt.asc\n' $1 > /etc/yum.repos.d/takt.repo; }
  D="dnf -y -q --disablerepo=* --enablerepo=takt"
  repo evil
  if $D install takt-cli >/tmp/out 2>&1; then fail "dnf: repo signed by another key accepted"; fi
  dnf clean all >/dev/null 2>&1 || true
  repo good
  $D install takt-cli >/tmp/out 2>&1 || { cat /tmp/out; fail "dnf install"; }
  rpm -q --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}\n' takt-cli | grep -qi rsa || fail "installed rpm not signed"
  echo "OK dnf signed repo"
else  # Alt: apt-rpm без нашего репозитория — проверка подписи пакета
  rpm --import /srv/repo/good/takt.asc
  good=$(ls /srv/repo/good/rpm/takt-cli-*.rpm); evil=$(ls /srv/repo/evil/rpm/takt-cli-*.rpm)
  # rpm 4.13 Alt не знает тег SHA256 (273, «BAD PARAMETERS») — смотрим только строки подписи
  sig() { rpm -Kv "$1" 2>&1 | grep 'Signature' > /tmp/out || true; [ "$(grep -c ': OK$' /tmp/out)" = 2 ] && [ "$(wc -l < /tmp/out)" = 2 ]; }
  sig "$good" || { cat /tmp/out; fail "rpm -K good"; }
  if sig "$evil"; then cat /tmp/out; fail "rpm -K: another key accepted"; fi
  apt-get install -y "$good" >/tmp/out 2>&1 || rpm -U "$good" >>/tmp/out 2>&1 || { cat /tmp/out; fail "install signed rpm"; }
  echo "OK alt signed rpm"
fi
taktctl version >/dev/null || fail taktctl
'''


def key(home, name, out):
    g = ['gpg', '--homedir', home, '--batch', '--pinentry-mode', 'loopback', '--passphrase', '']
    subprocess.run([*g, '--quiet', '--quick-gen-key', f'{name} <noreply@takt.invalid>', 'rsa3072', 'sign', 'never'], check=True)
    with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as f:
        subprocess.run([*g, '--armor', '--export-secret-keys', name], check=True, stdout=f)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--packages', type=Path, required=True)
    a.add_argument('--image', action='append')
    o = a.parse_args()
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        for name in ('good', 'evil'):
            (t / f'gnupg-{name}').mkdir(mode=0o700)
            key(str(t / f'gnupg-{name}'), f'TAKT {name}', t / f'{name}.asc')
            package_repo.build([o.packages], t / f'{name}.asc', t / 'repo' / name)
        failed = []
        for image in o.image or IMAGES:
            r = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '-v', f'{t / "repo"}:/in:ro', image, 'sh', '-c', SCRIPT],
                               capture_output=True, text=True)
            print(f'{image}: {(r.stdout + r.stderr).strip().splitlines()[-1:]}')
            if r.returncode:
                print(r.stdout[-3000:], r.stderr[-3000:])
                failed.append(image)
    if failed:
        sys.exit(f'FAIL: {failed}')
    print('passed')


if __name__ == '__main__':
    main()
