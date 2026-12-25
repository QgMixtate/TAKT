"""C56.01 шаг 4, внутри контейнера инструментов: диск ВМ Debian 12 с PG17 и подписанным репозиторием takt-* (без пакетов)."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess

root = Path('/guest')
root.mkdir()
subprocess.run(['tar', '-xf', '-', '-C', str(root), '--exclude=dev/*', '--exclude=proc/*', '--exclude=sys/*', '--exclude=run/*'], check=True)
(root / '.dockerenv').unlink(missing_ok=True)
shutil.copytree('/repo', root / 'srv/takt-repo')
subprocess.run(['chmod', '-R', 'a+rX', str(root / 'srv/takt-repo')], check=True)
shutil.copyfile('/tests/center_guest.py', root / 'usr/local/lib/center_guest.py')
seed = json.loads(Path('/repo/versions.json').read_text())
seed['pg_password'] = secrets.token_urlsafe(30)  # только в этой ВМ
(root / 'root/seed.json').write_text(json.dumps(seed))
(root / 'root/seed.json').chmod(0o600)
(root / 'etc/machine-id').write_text('')
(root / 'etc/hostname').write_text('takt-center-vm\n')
(root / 'etc/fstab').write_text('/dev/vda / ext4 defaults 0 1\n')
(root / 'etc/systemd/system/serial-getty@ttyS0.service').symlink_to('/dev/null')
pg = root / 'var/lib/postgresql/data'
pg.mkdir(parents=True, exist_ok=True)
pg.chmod(0o700)
os.chown(pg, 999, 999)
password = Path('/tmp/pw')
password.write_text(seed['pg_password'] + '\n')
os.chown(password, 999, 999)
subprocess.run(['runuser', '-u', 'postgres', '--', '/usr/lib/postgresql/17/bin/initdb', '-D', str(pg), '--username=takt',
                '--pwfile=' + str(password), '--auth-local=trust', '--auth-host=scram-sha-256', '--locale=C.UTF-8'],
               check=True, stdout=subprocess.DEVNULL)
password.unlink()
(root / 'etc/systemd/system/postgresql.service').write_text(
    '[Unit]\nDescription=PostgreSQL 17 (test VM)\nAfter=local-fs.target\n[Service]\nType=notify\nNotifyAccess=main\nUser=postgres\n'
    'Group=postgres\nRuntimeDirectory=postgresql\nExecStart=/usr/lib/postgresql/17/bin/postgres -D /var/lib/postgresql/data '
    '-k /run/postgresql -h 127.0.0.1\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n')
(root / 'etc/systemd/system/takt-center-proof.service').write_text(
    '[Unit]\nDescription=C56 test operator (not takt-install)\nWants=postgresql.service\nAfter=postgresql.service\n'
    '[Service]\nType=simple\nExecStart=/usr/bin/python3 /usr/local/lib/center_guest.py\nStandardOutput=tty\nStandardError=tty\n'
    'TTYPath=/dev/ttyS0\n[Install]\nWantedBy=multi-user.target\n')
for name in ('postgresql.service', 'takt-center-proof.service'):
    subprocess.run(['systemctl', '--root=' + str(root), 'enable', name], check=True, stdout=subprocess.DEVNULL)
subprocess.run(['systemctl', '--root=' + str(root), 'disable', 'nginx.service'], check=True, stdout=subprocess.DEVNULL)
image = Path('/out/guest.raw')
with image.open('wb') as stream:
    stream.truncate(3 * 1024 * 1024 * 1024)
subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-F', '-d', str(root), str(image)], check=True)
for pattern, destination in [('vmlinuz-*', 'kernel'), ('initrd.img-*', 'initrd')]:
    shutil.copyfile(sorted((root / 'boot').glob(pattern))[-1], '/out/' + destination)
for path in Path('/out').iterdir():
    path.chmod(0o600)
    os.chown(path, int(os.environ['TEST_UID']), int(os.environ['TEST_GID']))
