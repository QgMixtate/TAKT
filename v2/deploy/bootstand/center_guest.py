"""C56.02 шаг 2: проверка takt-install в одноразовой ВМ (Debian 12, PG 17 ОС, nginx ОС, без сети). Комплекты N−1 и N:
install N−1 → ключи распечатывания не на диске, Web и вход администратора → повторный install ничего не меняет → maintain →
upgrade до N (распечатывание ключами) → перезагрузка → takt-install unseal другими 3 ключами → готов → purge."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import time

SEED = json.loads(Path('/root/seed.json').read_text())
PHASE_FILE = Path('/root/center-phase.json')
KEYS_FILE = Path('/root/test-unseal-keys.json')  # только тест: настоящему оператору ключи выдаются в терминал
CHECKS = []
PHASE = 'start'
ADDRESS = 'takt.test'
SERVER_CA = '/etc/takt-server/ca.pem'
OLD, NEW = '/srv/bundles/old', '/srv/bundles/new'
LICENSE = '/srv/bundles/license.takt-license'


def phase(name):
    global PHASE
    PHASE = name
    print('TAKT_CENTER_PHASE ' + name, flush=True)


def check(text):
    CHECKS.append(text)


def sh(*args, stdin=None, timeout=900):
    r = subprocess.run([str(a) for a in args], input=stdin, capture_output=True, text=True, timeout=timeout)
    if r.returncode:  # вывод takt-install содержит ключи и пароль — в ошибку только stderr
        raise RuntimeError(f'{Path(str(args[0])).name} {" ".join(map(str, args[1:3]))} {r.returncode}: {r.stderr[-1500:]}')
    return r.stdout


def until(f, message, seconds=180):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if f():
                return
        except (OSError, http.client.HTTPException, RuntimeError):
            pass
        time.sleep(1)
    raise RuntimeError('timeout: ' + message)


def req(host, port, path, body=None, headers=None):
    c = http.client.HTTPSConnection(host, port, context=ssl.create_default_context(cafile=SERVER_CA), timeout=30)
    c.request('GET' if body is None else 'POST', path, json.dumps(body).encode() if body is not None else None,
              {'Content-Type': 'application/json', **(headers or {})})
    r = c.getresponse()
    r.read()
    c.close()
    return r.status


def ready():
    return req('127.0.0.1', 8443, '/health/ready')


def login(password):
    return req(ADDRESS, 443, '/api/v1/auth/sessions', {'username': 'admin', 'password': password}, {'Origin': 'https://' + ADDRESS})


def licensed():
    # тенант с установленной лицензией и записью аудита от консоли (подпись проверил центр при установке)
    return sh('runuser', '-u', 'postgres', '--', 'psql', '-d', 'takt', '-tAc',
              "SELECT l.tenant_id FROM access.licenses l JOIN audit.audit_events a ON a.tenant_id=l.tenant_id AND a.action='license.uploaded' AND a.actor_ref='console'").strip()


def active(unit):
    return subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0


def main_pid(unit):
    return int(sh('systemctl', 'show', '-p', 'MainPID', '--value', unit).strip())


def version():
    return json.loads(sh('/opt/takt/bin/takt-server', 'version'))['version']


def on_disk(secret):
    r = subprocess.run(['grep', '-rlsF', secret, '/etc', '/var/lib', '/var/log', '/root', '/tmp', '/run', '/srv', '/usr/local'],
                       capture_output=True, text=True)
    return r.stdout.split()


def first_boot():
    phase('install_old')
    tenant = SEED.get('license_tenant')
    out = sh(f'{OLD}/takt-install', 'install', '--address', ADDRESS, *(['--license', LICENSE] if tenant else []))
    keys = re.findall(r'^\s+Ключ \d: (\S+)$', out, re.M)
    password = re.search(r'^\s+Пароль:\s+(\S+)$', out, re.M)
    fingerprint = re.search(r'--fingerprint ([0-9a-f]{64})', out)
    assert len(keys) == 5 and len(set(keys)) == 5 and password and fingerprint, 'install: no 5 unseal keys, admin password or fingerprint'
    password = password.group(1)
    leaks = [p for s in (*keys, password) for p in on_disk(s)]
    assert not leaks, f'unseal key or admin password written to disk: {sorted(set(leaks))}'
    check('takt-install install from the N-1 bundle: Shamir 5/3 unseal keys and admin password printed once, none of them on disk (grep /etc /var/lib /var/log /root /tmp /run /srv)')
    for u in ('takt-bao.service', 'takt-migrate.service', 'takt-server.service', 'takt-victoriametrics.service', 'nginx.service'):
        assert active(u), u + ' not active'
    assert version() == SEED['old_version'] and ready() == 200
    pid = main_pid('takt-server.service')
    status = Path(f'/proc/{pid}/status').read_text()
    uid = next(l.split()[1] for l in status.splitlines() if l.startswith('Uid:'))
    assert uid == sh('id', '-u', 'takt-server').strip() and uid != '0' and 'NoNewPrivs:\t1' in status
    assert sorted(os.listdir('/run/credentials/takt-server.service')) == ['bao_config', 'bao_token', 'machine_config', 'pg_password', 'server_key']
    check('takt-bao, takt-migrate, takt-server, takt-victoriametrics and nginx active; takt-server non-root with NoNewPrivileges and 5 LoadCredential files')
    der = ssl.PEM_cert_to_DER_cert(Path(SERVER_CA).read_text())
    assert fingerprint.group(1) == hashlib.sha256(der).hexdigest(), 'collector fingerprint is not the center CA'
    assert req(ADDRESS, 443, '/health/ready') == 200, 'Web over nginx'
    assert login(password) == 201, 'admin login over Web'
    assert login('wrong-' + password) == 401
    if tenant:
        assert f'ID установки: {tenant}' in out and licensed() == tenant, 'install --license: tenant or licence missing'
        check('takt-install install --license: the center takes the installation ID from the licence; licence stored, audit license.uploaded by console')
    check('Web over nginx at https://takt.test with the center-CA certificate (SAN from --address); first admin logs in; collector fingerprint = SHA-256 of the center CA')

    phase('install_again')
    files = {p: p.read_bytes() for p in Path('/etc/takt-server').glob('*') if p.is_file()}
    out = sh(f'{OLD}/takt-install', 'install')
    assert 'Ключ 1:' not in out and 'Пароль:' not in out and 'Вход:' in out, 'repeated install printed new secrets'
    assert {p: p.read_bytes() for p in files} == files and main_pid('takt-server.service') == pid and login(password) == 201
    check('repeated takt-install install: no new keys or password, /etc/takt-server unchanged, server not restarted')

    phase('maintain')
    assert 'токен продлён' in sh('/usr/local/sbin/takt-install', 'maintain')
    assert sh('systemctl', 'is-enabled', 'takt-install-maintain.timer').strip() == 'enabled'
    check('takt-install maintain renews the center OpenBao token; daily timer enabled')
    KEYS_FILE.write_text(json.dumps({'keys': keys, 'password': password}))
    KEYS_FILE.chmod(0o600)

    phase('upgrade_to_new')
    out = sh(f'{NEW}/takt-install', 'upgrade', stdin='\n'.join(keys[:3]) + '\n')
    assert version() == SEED['new_version'] and ready() == 200 and main_pid('takt-server.service') != pid, 'not upgraded'
    assert login(password) == 201
    assert not tenant or licensed() == tenant, 'licence lost on upgrade'
    check('takt-install upgrade from the N bundle: packages upgraded, OpenBao sealed by the package restart and unsealed with 3 keys, migrations, ready 200')
    PHASE_FILE.write_text(json.dumps({'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'checks': CHECKS}))
    os.sync()
    phase('reboot')
    sh('systemctl', 'reboot')


def second_boot(state):
    CHECKS[:] = state['checks']
    secrets = json.loads(KEYS_FILE.read_text())
    phase('after_reboot')
    assert Path('/proc/sys/kernel/random/boot_id').read_text().strip() != state['boot_id'], 'no reboot'
    until(lambda: all(active(u) for u in ('takt-bao.service', 'takt-migrate.service', 'takt-server.service', 'nginx.service')), 'autostart after reboot')
    until(lambda: ready() == 503, 'not ready while Bao sealed')
    sh('/usr/local/sbin/takt-install', 'unseal', stdin='\n'.join(secrets['keys'][2:]) + '\n')
    assert ready() == 200 and login(secrets['password']) == 201
    check('after a real reboot all services start by themselves; ready 503 while sealed; takt-install unseal with another 3 of 5 keys -> ready 200, admin login')
    phase('purge')
    subprocess.run(['apt-get', '-y', '-q', 'purge', 'takt-server'], check=True, capture_output=True)
    assert not Path('/etc/takt-server').exists() and not Path('/usr/lib/systemd/system/takt-server.service').exists()
    assert not active('takt-server.service') and active('takt-bao.service'), 'purge of takt-server'
    check('apt purge takt-server: service stopped, unit and /etc/takt-server removed, takt-bao untouched')
    print('TAKT_CENTER_RESULT ' + json.dumps({'status': 'passed', 'version': SEED['new_version'], 'checks': CHECKS}), flush=True)


try:
    second_boot(json.loads(PHASE_FILE.read_text())) if PHASE_FILE.exists() else first_boot()
except Exception as error:  # тестовые секреты в текст ошибок не попадают: только фаза, сообщение и stderr
    print('TAKT_CENTER_RESULT ' + json.dumps({'status': 'failed', 'phase': PHASE, 'error': f'{type(error).__name__}: {error}'[:1500]}), flush=True)
    for unit in ('takt-server', 'takt-migrate', 'takt-bao', 'nginx'):
        print(subprocess.run(['journalctl', '-u', unit, '-n', '15', '--no-pager'], capture_output=True, text=True).stdout, flush=True)
if PHASE != 'reboot':
    subprocess.run(['systemctl', 'poweroff'])
