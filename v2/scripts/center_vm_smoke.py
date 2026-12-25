#!/usr/bin/env python3
"""C56.01 шаг 4: центр takt-* под настоящим systemd в ВМ QEMU (Debian 12, PG17), из подписанного репозитория.

  python3 scripts/center_vm_smoke.py --old .dist/center-old --new .dist/center-packages

Нужен образ surveyscan-c13-boot-tools:local (deploy/bootstand/Dockerfile, как boot.yml). Ключ репозитория, TLS,
custody Bao и пароль PG — одноразовые, живут только в ВМ и временном каталоге. Сценарий — deploy/bootstand/center_guest.py:
apt N−1 → настройка (тестовый оператор) → ready → apt N → перезагрузка → автозапуск, unseal → ready → purge.
В отчёт (.local/c56-center-vm.json) — только итог гостя; журнал serial — приватный (.local/c56-center-vm-serial.log)."""
import argparse, json, os, re, subprocess, sys, tempfile, uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import package_repo, package_repo_smoke

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / '.local'
IMAGE = 'surveyscan-c13-boot-tools:local'


def version(directory):
    debs = sorted(directory.glob('takt-server_*_amd64.deb'))
    assert len(debs) == 1, f'{directory}: нужен один takt-server_*.deb'
    return re.match(r'takt-server_(.+)_amd64\.deb', debs[0].name).group(1)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--old', type=Path, required=True)
    a.add_argument('--new', type=Path, required=True)
    o = a.parse_args()
    STATE.mkdir(exist_ok=True, mode=0o700)
    report = STATE / 'c56-center-vm.json'
    old, new = version(o.old), version(o.new)
    with tempfile.TemporaryDirectory(prefix='c56-vm-', dir=STATE) as t:
        t = Path(t)
        (t / 'gnupg').mkdir(mode=0o700)
        package_repo_smoke.key(str(t / 'gnupg'), 'TAKT VM test', t / 'key.asc')
        package_repo.build([o.old, o.new], t / 'key.asc', t / 'repo')
        # версии пакетов deb (~) и takt-server version (-) различаются только разделителем
        (t / 'repo/versions.json').write_text(json.dumps({'old': old, 'new': new, 'old_version': old.rsplit('-', 1)[0].replace('~', '-'),
                                                           'new_version': new.rsplit('-', 1)[0].replace('~', '-')}))
        out = t / 'out'
        out.mkdir(mode=0o700)
        source, runner = 'c56-export-' + uuid.uuid4().hex[:8], 'c56-vm-' + uuid.uuid4().hex[:8]
        try:
            subprocess.run(['docker', 'create', '--name', source, IMAGE], check=True, capture_output=True)
            export = subprocess.Popen(['docker', 'export', source], stdout=subprocess.PIPE)
            mounts = []
            for src, dst, ro in [(t / 'repo', '/repo', True), (ROOT / 'deploy/bootstand', '/tests', True), (out, '/out', False)]:
                mounts += ['--mount', f'type=bind,src={src},dst={dst}' + (',readonly' if ro else '')]
            with (STATE / 'c56-center-vm-prepare.log').open('wb') as log:
                r = subprocess.run(['docker', 'run', '--rm', '--name', runner, '--network=none', '-i', '-e', f'TEST_UID={os.getuid()}',
                                    '-e', f'TEST_GID={os.getgid()}', *mounts, '--entrypoint', 'python3', IMAGE, '/tests/center_prepare.py'],
                                   stdin=export.stdout, stdout=log, stderr=subprocess.STDOUT, timeout=300)
            export.stdout.close()
            assert export.wait(timeout=30) == 0 and r.returncode == 0, 'подготовка диска ВМ: .local/c56-center-vm-prepare.log'
            serial = STATE / 'c56-center-vm-serial.log'
            with serial.open('wb') as log:
                r = subprocess.run(['docker', 'run', '--rm', '--name', runner, '--network=none', '--mount', f'type=bind,src={out},dst=/vm',
                                    '--entrypoint', 'qemu-system-x86_64', IMAGE, '-accel', 'tcg,thread=multi', '-machine', 'q35,hpet=off',
                                    '-cpu', 'max', '-smp', '2', '-m', '2048', '-nographic', '-nic', 'none', '-device', 'virtio-rng-pci',
                                    '-drive', 'file=/vm/guest.raw,format=raw,if=virtio', '-kernel', '/vm/kernel', '-initrd', '/vm/initrd',
                                    '-append', 'root=/dev/vda rw console=ttyS0 init=/lib/systemd/systemd systemd.log_level=warning'],
                                   stdout=log, stderr=subprocess.STDOUT, timeout=1500)
            lines = [l.split('TAKT_CENTER_RESULT ', 1)[1] for l in serial.read_text(errors='replace').splitlines() if 'TAKT_CENTER_RESULT ' in l]
            result = json.loads(lines[-1]) if lines else {'status': 'failed', 'error': 'нет итога гостя', 'qemu_exit': r.returncode}
            if result.get('status') != 'passed':  # журналы служб одноразовой ВМ (секреты тестовые) — для разбора в CI
                print('\n'.join([l for l in serial.read_text(errors='replace').splitlines() if re.search(r' (takt-[a-z]+|bao|systemd)\[', l)][-40:]))
        finally:
            for name in (runner, source):
                subprocess.run(['docker', 'rm', '--force', '-v', name], capture_output=True)
    report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result.get('status') != 'passed':
        sys.exit(1)


if __name__ == '__main__':
    main()
