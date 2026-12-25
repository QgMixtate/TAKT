#!/usr/bin/env python3
"""C56.01: пакеты центра takt-* на всех ОС — установка, обновление N−1 → N, удаление — в чистых контейнерах.

  python3 scripts/packages_os_smoke.py --old .dist/center-old --new .dist/center-packages [--image debian:12 ...]

Контейнер без сети и без systemd PID1: проверяются файлы, пользователи служб, права каталогов, запуск бинарников,
сохранение настроек при обновлении и удалении, purge (deb). Запуск служб под systemd — отдельно (QEMU, стенд).
На systemd < 241 (Rocky 8) пакеты центра должны отказать с понятным сообщением, takt-cli — ставиться; на 241–246
(Astra 1.7) — включиться вариант служб без LoadCredential (решения 24.12). Образ с systemd — --image <образ> после
`apt-get install systemd` (так в CI для Astra 1.7).
Образы Astra и РЕД ОС — из их реестров (--image registry.astralinux.ru/…), если доступны."""
import argparse, re, shutil, subprocess, sys, tempfile
from pathlib import Path

IMAGES = ['debian:12', 'ubuntu:22.04', 'ubuntu:24.04', 'rockylinux:8', 'rockylinux:9', 'alt:p10', 'alt:p11']
CENTER = ['takt-server', 'takt-openbao', 'takt-victoriametrics']

SCRIPT = r'''
set -eu
fail() { echo "FAIL: $*"; exit 1; }
if command -v dpkg >/dev/null 2>&1; then KIND=deb; else KIND=rpm; fi
pk() { ls /$1/$2[_-][0-9]*.$KIND; }
inst() { if [ $KIND = deb ]; then dpkg -i "$@"; else rpm -U "$@"; fi; }
sd=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | tr -dc 0-9 || true)
inst $(pk old takt-cli) >/dev/null
taktctl version | grep -q '"OLD"' || fail "taktctl old version"
if [ -n "$sd" ] && [ "$sd" -lt 241 ]; then
  for p in takt-server takt-openbao takt-victoriametrics; do
    if inst $(pk old $p) >/tmp/out 2>&1; then fail "$p installed on systemd $sd"; fi
    grep -q 'systemd 241' /tmp/out || fail "$p: no clear message"
  done
  echo "OK refused-center systemd=$sd"; exit 0
fi
inst $(pk old takt-server) $(pk old takt-openbao) $(pk old takt-victoriametrics) >/dev/null
/opt/takt/bin/takt-server version | grep -q '"OLD"' || fail "server old version"
/opt/takt/bin/bao version | grep -q OpenBao || fail bao
/opt/takt/bin/victoria-metrics-prod -version | grep -q victoria-metrics || fail vm
test -f /opt/takt/web/index.html && test -f /opt/takt/contracts/c09.schema.json || fail "web/contracts"
for u in takt-server takt-bao takt-victoriametrics; do
  id $u >/dev/null || fail "user $u"
  [ "$(stat -c %G:%a /etc/$u)" = "$u:750" ] || fail "/etc/$u group/mode"
  [ "$(stat -c %U:%a /var/lib/$u)" = "$u:700" ] || fail "/var/lib/$u owner/mode"
done
test -f /usr/lib/systemd/system/takt-server.service -a -f /usr/lib/systemd/system/takt-migrate.service || fail units
legacy() { [ -n "$sd" ] && [ "$sd" -lt 247 ]; }
if legacy; then  # Astra 1.7: службы без LoadCredential подменяют пакетные
  for u in takt-server takt-migrate; do
    [ "$(readlink /etc/systemd/system/$u.service)" = /usr/share/takt/systemd-legacy/$u.service ] || fail "legacy $u not linked"
  done
  ! grep -q '^LoadCredential' /etc/systemd/system/takt-server.service || fail "legacy unit has LoadCredential"
  out=$(systemd-analyze verify takt-server.service takt-migrate.service 2>&1 | grep takt- | grep -v -e 'Cannot add dependency' -e 'postgresql.service' || true)  # чужие службы контейнера (journald, BPF) — шум
  [ -z "$out" ] || fail "systemd-analyze $sd: $out"
else
  test ! -e /etc/systemd/system/takt-server.service || fail "legacy linked on systemd ${sd:-none}"
fi
echo marker > /etc/takt-server/server.env
inst $(pk new takt-cli) $(pk new takt-server) $(pk new takt-openbao) $(pk new takt-victoriametrics) >/dev/null
/opt/takt/bin/takt-server version | grep -q '"NEW"' || fail "server new version"
taktctl version | grep -q '"NEW"' || fail "taktctl new version"
grep -q marker /etc/takt-server/server.env || fail "config lost on upgrade"
if [ $KIND = deb ]; then
  dpkg -r takt-server takt-openbao takt-victoriametrics takt-cli >/dev/null
  test ! -e /opt/takt/bin/takt-server || fail "binary left after remove"
  grep -q marker /etc/takt-server/server.env || fail "config lost on remove"
  dpkg -P takt-server takt-openbao takt-victoriametrics takt-cli >/dev/null
  test ! -L /etc/systemd/system/takt-server.service || fail "legacy link left after purge"
  test ! -e /etc/takt-server || fail "purge left /etc/takt-server"
  ! id takt-server >/dev/null 2>&1 || fail "purge left user"
else
  rpm -e takt-server takt-openbao takt-victoriametrics takt-cli
  test ! -e /opt/takt/bin/takt-server || fail "binary left after erase"
  grep -q marker /etc/takt-server/server.env || fail "config lost on erase"
fi
echo "OK $KIND systemd=${sd:-none}"
'''


def version(directory):
    names = [p.name for p in Path(directory).glob('takt-server_*_amd64.deb')]
    if len(names) != 1:
        raise SystemExit(f'{directory}: нужен ровно один takt-server_*.deb')
    return re.match(r'takt-server_(.+)-1_amd64\.deb', names[0]).group(1).replace('~', '-')


def verify_units(directory):
    """systemd-analyze verify службы из пакетов на хосте (раннер CI — systemd 255): разметка и пути ExecStart."""
    with tempfile.TemporaryDirectory() as root:
        for deb in Path(directory).glob('takt-*_amd64.deb'):
            subprocess.run(['dpkg-deb', '-x', str(deb), root], check=True)
        units = Path(root, 'usr/lib/systemd/system')
        for t in ('basic', 'sysinit', 'sockets', 'timers', 'paths', 'network', 'network-online', 'local-fs', 'multi-user', 'shutdown'):
            if Path(f'/usr/lib/systemd/system/{t}.target').is_file():
                shutil.copyfile(f'/usr/lib/systemd/system/{t}.target', units / f'{t}.target')
        names = sorted(u.name for u in units.glob('takt-*.service'))
        p = subprocess.run(['systemd-analyze', f'--root={root}', '--generators=no', '--man=no', '--recursive-errors=no', 'verify', *names],
                           capture_output=True, text=True, timeout=120)
        if p.returncode != 0 or p.stdout.strip() or p.stderr.strip():
            raise SystemExit(f'systemd-analyze verify: {p.stdout}{p.stderr}')
        print(f'systemd-analyze verify: {", ".join(names)} — ok')


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--old', type=Path, required=True)
    a.add_argument('--new', type=Path, required=True)
    a.add_argument('--image', action='append')
    a.add_argument('--no-verify', action='store_true', help='без systemd-analyze на хосте')
    o = a.parse_args()
    if not o.no_verify:
        verify_units(o.new)
    old, new = version(o.old), version(o.new)
    script = SCRIPT.replace('"OLD"', f'"{old}"').replace('"NEW"', f'"{new}"')
    failed = []
    for image in o.image or IMAGES:
        p = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '-v', f'{o.old.resolve()}:/old:ro', '-v', f'{o.new.resolve()}:/new:ro',
                            image, 'sh', '-c', script], capture_output=True, text=True, timeout=900)
        last = (p.stdout.strip().splitlines() or [''])[-1]
        print(f'{image}: {last if p.returncode == 0 else "FAIL"}')
        if p.returncode != 0:
            failed.append(image)
            sys.stdout.write(p.stdout[-3000:] + p.stderr[-3000:])
    if failed:
        raise SystemExit(f'не прошли: {", ".join(failed)}')


if __name__ == '__main__':
    main()
