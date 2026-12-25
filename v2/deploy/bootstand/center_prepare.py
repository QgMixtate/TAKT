"""C56.02 шаг 2, внутри контейнера инструментов: диск ВМ Debian 12 с PG17 ОС (без роли takt) и комплектами N−1 и N."""
import json
import os
from pathlib import Path
import shutil
import subprocess

root = Path('/guest')
root.mkdir()
subprocess.run(['tar', '-xf', '-', '-C', str(root), '--exclude=dev/*', '--exclude=proc/*', '--exclude=sys/*', '--exclude=run/*'], check=True)
(root / '.dockerenv').unlink(missing_ok=True)
for name in ('old', 'new'):
    shutil.copytree(next(Path('/bundles', name).iterdir()), root / 'srv/bundles' / name)  # takt-<версия>/ из архива
if Path('/bundles/license.takt-license').exists():
    shutil.copyfile('/bundles/license.takt-license', root / 'srv/bundles/license.takt-license')
shutil.copyfile('/tests/center_guest.py', root / 'usr/local/lib/center_guest.py')
(root / 'root/seed.json').write_text(Path('/bundles/versions.json').read_text())
(root / 'root/seed.json').chmod(0o600)
(root / 'etc/machine-id').write_text('')
(root / 'etc/hostname').write_text('takt-center-vm\n')
(root / 'etc/hosts').write_text('127.0.0.1 localhost takt.test\n::1 localhost\n')  # --address takt.test
(root / 'etc/fstab').write_text('/dev/vda / ext4 defaults 0 1\n')
(root / 'etc/systemd/system/serial-getty@ttyS0.service').symlink_to('/dev/null')
pg = root / 'var/lib/postgresql/data'
pg.mkdir(parents=True, exist_ok=True)
pg.chmod(0o700)
os.chown(pg, 999, 999)
# как кластер из пакета ОС: суперпользователь postgres по peer, TCP — scram; роль и базу takt создаёт takt-install
subprocess.run(['runuser', '-u', 'postgres', '--', '/usr/lib/postgresql/17/bin/initdb', '-D', str(pg), '--auth-local=peer',
                '--auth-host=scram-sha-256', '--locale=C.UTF-8'], check=True, stdout=subprocess.DEVNULL)
(root / 'etc/systemd/system/postgresql.service').write_text(
    '[Unit]\nDescription=PostgreSQL 17 (test VM)\nAfter=local-fs.target\n[Service]\nType=notify\nNotifyAccess=main\nUser=postgres\n'
    'Group=postgres\nRuntimeDirectory=postgresql\nExecStart=/usr/lib/postgresql/17/bin/postgres -D /var/lib/postgresql/data '
    '-k /run/postgresql -h 127.0.0.1\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n')
(root / 'etc/systemd/system/takt-center-proof.service').write_text(
    '[Unit]\nDescription=C56 takt-install test in VM\nWants=postgresql.service\nAfter=postgresql.service\n'
    '[Service]\nType=simple\nExecStart=/usr/bin/python3 /usr/local/lib/center_guest.py\nStandardOutput=tty\nStandardError=tty\n'
    'TTYPath=/dev/ttyS0\n[Install]\nWantedBy=multi-user.target\n')
for name in ('postgresql.service', 'takt-center-proof.service'):
    subprocess.run(['systemctl', '--root=' + str(root), 'enable', name], check=True, stdout=subprocess.DEVNULL)
subprocess.run(['systemctl', '--root=' + str(root), 'disable', 'nginx.service'], check=True, stdout=subprocess.DEVNULL)
image = Path('/out/guest.raw')
with image.open('wb') as stream:
    stream.truncate(8 * 1024 * 1024 * 1024)  # takt-install требует 4 ГиБ свободных
subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-F', '-d', str(root), str(image)], check=True)
for pattern, destination in [('vmlinuz-*', 'kernel'), ('initrd.img-*', 'initrd')]:
    shutil.copyfile(sorted((root / 'boot').glob(pattern))[-1], '/out/' + destination)
for path in Path('/out').iterdir():
    path.chmod(0o600)
    os.chown(path, int(os.environ['TEST_UID']), int(os.environ['TEST_GID']))
