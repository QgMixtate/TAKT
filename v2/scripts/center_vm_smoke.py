#!/usr/bin/env python3
"""C56.02 шаг 2: takt-install под настоящим systemd в ВМ QEMU (Debian 12, PG17, nginx ОС, без сети), комплекты N−1 и N.

  python3 scripts/center_vm_smoke.py --old .dist/center-old --new .dist/center-packages [--license ФАЙЛ]

С --license (C56.03 шаг 4): первая установка — `install --license`, ID установки из лицензии, лицензия в центре и после
upgrade. Сборки и комплекты — с тем же одноразовым ключом производителя (TAKT_LICENSE_KEYS).

Нужен образ surveyscan-c13-boot-tools:local (deploy/bootstand/Dockerfile, как boot.yml). Ключ выпуска одноразовый;
ключи распечатывания, пароли и TLS создаёт takt-install в ВМ. Сценарий — deploy/bootstand/center_guest.py: install N−1 →
повторный install → maintain → upgrade N → перезагрузка → unseal → ready → purge.
В отчёт (.local/c56-center-vm.json) — только итог гостя; журнал serial — приватный (.local/c56-center-vm-serial.log)."""
import argparse, base64, json, os, re, shutil, subprocess, sys, tarfile, tempfile, uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import package_bundle, package_repo_smoke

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
    a.add_argument('--license', type=Path)
    o = a.parse_args()
    STATE.mkdir(exist_ok=True, mode=0o700)
    report = STATE / 'c56-center-vm.json'
    old, new = version(o.old), version(o.new)
    with tempfile.TemporaryDirectory(prefix='c56-vm-', dir=STATE) as t:
        t = Path(t)
        (t / 'gnupg').mkdir(mode=0o700)
        package_repo_smoke.key(str(t / 'gnupg'), 'TAKT VM test', t / 'key.asc')
        names = {'old': old.rsplit('-', 1)[0].replace('~', '-'), 'new': new.rsplit('-', 1)[0].replace('~', '-')}  # deb ~ → версия -
        for name, src in (('old', o.old), ('new', o.new)):
            archive, _ = package_bundle.build(names[name], [src], t / 'key.asc', t / ('build-' + name))
            with tarfile.open(archive) as tar:
                tar.extractall(t / 'bundles' / name, filter='data')
        seed = {'old_version': names['old'], 'new_version': names['new']}
        if o.license:
            shutil.copyfile(o.license, t / 'bundles/license.takt-license')
            p = json.loads(o.license.read_text())['payload']
            seed['license_tenant'] = json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))['tenant_id']
        (t / 'bundles/versions.json').write_text(json.dumps(seed))
        out = t / 'out'
        out.mkdir(mode=0o700)
        source, runner = 'c56-export-' + uuid.uuid4().hex[:8], 'c56-vm-' + uuid.uuid4().hex[:8]
        try:
            subprocess.run(['docker', 'create', '--name', source, IMAGE], check=True, capture_output=True)
            export = subprocess.Popen(['docker', 'export', source], stdout=subprocess.PIPE)
            mounts = []
            for src, dst, ro in [(t / 'bundles', '/bundles', True), (ROOT / 'deploy/bootstand', '/tests', True), (out, '/out', False)]:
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
                                    '-cpu', 'max', '-smp', '2', '-m', '3072', '-nographic', '-nic', 'none', '-device', 'virtio-rng-pci',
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
