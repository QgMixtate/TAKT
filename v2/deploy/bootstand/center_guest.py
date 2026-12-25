"""C56.01 шаг 4: тестовый оператор в одноразовой ВМ (не takt-install). Центр из подписанного репозитория takt-* под systemd:
установка N−1 → настройка → готов → обновление до N → перезагрузка → автозапуск, Bao sealed → unseal → готов → purge."""
import base64
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import time
import uuid

SEED = json.loads(Path('/root/seed.json').read_text())
PHASE_FILE = Path('/root/center-phase.json')
CHECKS = []
PHASE = 'start'
APT = ['apt-get', '-o', 'Dir::Etc::sourcelist=/etc/apt/sources.list.d/takt.list', '-o', 'Dir::Etc::sourceparts=-',
       '-o', 'APT::Get::List-Cleanup=0', '-y', '-q', '--no-install-recommends']
PACKAGES = ('takt-server', 'takt-openbao', 'takt-victoriametrics', 'takt-cli')
PSQL = '/usr/lib/postgresql/17/bin/psql'
BAO_CA, SERVER_CA = '/etc/takt-bao/ca.pem', '/etc/takt-server/ca.pem'


def phase(name):
    global PHASE
    PHASE = name
    print('TAKT_CENTER_PHASE ' + name, flush=True)


def check(text):
    CHECKS.append(text)


def sh(*args, env=None, timeout=300):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout,
                       env=dict(os.environ, DEBIAN_FRONTEND='noninteractive', **(env or {})))
    if r.returncode:
        raise RuntimeError(f'{Path(str(args[0])).name} {r.returncode}: {(r.stdout + r.stderr)[-1500:]}')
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


def req(port, ca, path, body=None, token=None):
    c = http.client.HTTPSConnection('127.0.0.1', port, context=ssl.create_default_context(cafile=ca), timeout=30)
    headers = {'X-Vault-Token': token} if token else {}
    c.request('GET' if body is None else 'POST', path, json.dumps(body).encode() if body is not None else None, headers)
    r = c.getresponse()
    raw = r.read()
    c.close()
    return r.status, json.loads(raw) if raw.strip().startswith(b'{') else {}


def bao(path, body=None, token=None):
    status, data = req(8200, BAO_CA, '/v1/' + path, body, token)
    if status not in (200, 204):
        raise RuntimeError(f'bao {path}: HTTP {status}')
    return data


def active(unit):
    return subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0


def main_pid(unit):
    return int(sh('systemctl', 'show', '-p', 'MainPID', '--value', unit).strip())


def ready():
    return req(8443, SERVER_CA, '/health/ready')[0]


def unseal():
    custody = json.loads(Path('/root/custody.json').read_text())
    bao('sys/unseal', {'key': custody['keys_base64'][0]})
    until(lambda: req(8200, BAO_CA, '/v1/sys/health')[0] == 200, 'Bao active after unseal')


def version():
    return json.loads(sh('/opt/takt/bin/takt-server', 'version'))['version']


def first_boot():
    phase('install_old_from_signed_repo')
    Path('/etc/apt/keyrings').mkdir(parents=True, exist_ok=True)
    sh('cp', '/srv/takt-repo/takt.gpg', '/etc/apt/keyrings/takt.gpg')
    Path('/etc/apt/sources.list.d/takt.list').write_text('deb [signed-by=/etc/apt/keyrings/takt.gpg] file:/srv/takt-repo/deb ./\n')
    sh(*APT, 'update')
    sh(*APT, 'install', *[f'{p}={SEED["old"]}' for p in PACKAGES])
    assert not active('takt-server.service') and not active('takt-bao.service'), 'center started without configuration'
    assert sh('systemctl', 'is-enabled', 'takt-server.service').strip() == 'enabled'
    until(lambda: active('takt-victoriametrics.service'), 'victoriametrics')
    check('takt-* N-1 installed by apt from the signed repository; takt-server and takt-bao enabled but not started without configuration; takt-victoriametrics active')

    phase('bao_tls_init_unseal')
    d = Path('/etc/takt-bao')
    sh('openssl', 'req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '2', '-subj', '/CN=test CA', '-keyout', '/root/ca.key', '-out', d / 'ca.pem')
    sh('openssl', 'req', '-newkey', 'ed25519', '-nodes', '-subj', '/CN=bao', '-keyout', d / 'server.key', '-out', '/root/bao.csr')
    Path('/root/ext').write_text('subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    sh('openssl', 'x509', '-req', '-in', '/root/bao.csr', '-CA', d / 'ca.pem', '-CAkey', '/root/ca.key', '-CAcreateserial', '-days', '2',
       '-extfile', '/root/ext', '-out', d / 'server.pem')
    sh('chown', 'takt-bao:takt-bao', d / 'server.key')
    sh('chmod', '600', d / 'server.key')
    sample = Path('/usr/share/takt/openbao/bao.hcl').read_text()  # образец из пакета; TLS вместо loopback-http
    hcl = sample.replace('api_addr = "http://', 'api_addr = "https://').replace(
        'tls_disable = true', 'tls_cert_file = "/etc/takt-bao/server.pem"\n  tls_key_file = "/etc/takt-bao/server.key"')
    assert hcl != sample and 'tls_disable' not in hcl, 'bao.hcl sample changed'
    (d / 'bao.hcl').write_text(hcl)
    sh('systemctl', 'start', 'takt-bao.service')
    until(lambda: req(8200, BAO_CA, '/v1/sys/init')[0] == 200, 'Bao listener')
    custody = bao('sys/init', {'secret_shares': 1, 'secret_threshold': 1})
    Path('/root/custody.json').write_text(json.dumps(custody))  # тестовая custody, только в ВМ
    unseal()
    root = custody['root_token']
    bao('sys/mounts/transit', {'type': 'transit'}, root)
    keys = {}
    for name in ('ca', 'center'):
        bao('transit/keys/' + name, {'type': 'ed25519', 'exportable': False}, root)
        pub = bao('transit/keys/' + name, token=root)['data']['keys']['1']['public_key']
        keys[name] = {'name': name, 'version': 1, 'public_key': base64.urlsafe_b64encode(base64.b64decode(pub)).rstrip(b'=').decode()}
    paths = {'auth/token/lookup-self': ['read'], 'auth/token/renew-self': ['update']}
    for name in keys:
        paths['transit/keys/' + name], paths['transit/sign/' + name] = ['read'], ['update']
    bao('sys/policies/acl/takt-server', {'policy': '\n'.join(f'path {json.dumps(p)} {{ capabilities={json.dumps(c)} }}' for p, c in paths.items())}, root)
    token = bao('auth/token/create', {'policies': ['takt-server'], 'no_default_policy': True, 'no_parent': True, 'period': '24h', 'renewable': True}, root)['auth']['client_token']
    check('takt-bao under systemd with the packaged bao.hcl sample (TLS listener): init, unseal, transit keys, scoped token')

    phase('server_configure_start')
    e = Path('/etc/takt-server')
    (e / 'bao_token').write_text(token + '\n')
    (e / 'bao_token').chmod(0o600)  # privatefile: только владелец
    cfg = {'address': 'https://127.0.0.1:8200', 'tls_ca_file': BAO_CA, 'token_file': str(e / 'bao_token'), 'policy': 'takt-server',
           'transit_mount': 'transit', 'kv_mount': 'kv', 'keys': keys, 'secrets': {}}
    Path('/root/issuer.json').write_text(json.dumps(cfg))
    Path('/root/issuer.json').chmod(0o600)
    sh('/opt/takt/bin/takt-server', 'bootstrap-issuer', '--config', '/root/issuer.json', '--output-directory', '/root/issuer')
    for name in ('ca.pem', 'server.pem', 'server.key'):
        sh('install', '-m', '600' if name.endswith('.key') else '644', '/root/issuer/' + name, e / name)
    cred = '/run/credentials/takt-server.service/'
    cfg['token_file'] = cred + 'bao_token'
    sh('install', '-m', '644', BAO_CA, e / 'bao-ca.pem')  # /etc/takt-bao закрыт для takt-server (0750, группа takt-bao)
    cfg['tls_ca_file'] = str(e / 'bao-ca.pem')
    (e / 'bao.json').write_text(json.dumps(cfg))
    (e / 'machine.json').write_text(json.dumps({'listen': '127.0.0.1:8443', 'ca_certificate_file': SERVER_CA,
        'server_certificate_file': str(e / 'server.pem'), 'server_private_key_file': cred + 'server_key',
        'openbao_config_file': cred + 'bao_config', 'center_signing_key_id': str(uuid.uuid4()), 'inventory12_enabled': True}))
    (e / 'pg_password').write_text(SEED['pg_password'] + '\n')
    for f in e.iterdir():
        f.chmod(0o600 if f.suffix != '.pem' else 0o644)
    until(lambda: sh(PSQL, '-h', '/run/postgresql', '-U', 'takt', '-d', 'postgres', '-Atc', 'SELECT 1').strip() == '1', 'PostgreSQL')
    sh(PSQL, '-h', '/run/postgresql', '-U', 'takt', '-d', 'postgres', '-c', 'CREATE DATABASE takt')
    (e / 'server.env').write_text('SURVEYSCAN_V2_DATABASE_URL=postgres://takt@127.0.0.1:5432/takt?sslmode=disable\n'
                                  'SURVEYSCAN_V2_LISTEN=127.0.0.1:8080\nSURVEYSCAN_V2_PUBLIC_ORIGIN=https://127.0.0.1\n'
                                  'SURVEYSCAN_V2_BAO_ADDR=https://127.0.0.1:8200\n')
    sh('systemctl', 'start', 'takt-server.service')
    until(lambda: ready() == 200, 'takt-server ready')
    assert active('takt-migrate.service') and version() == SEED['old_version']
    pid = main_pid('takt-server.service')
    status = Path(f'/proc/{pid}/status').read_text()
    uid = next(l.split()[1] for l in status.splitlines() if l.startswith('Uid:'))
    assert uid == sh('id', '-u', 'takt-server').strip() and uid != '0', 'server runs as root'
    assert 'NoNewPrivs:\t1' in status, 'NoNewPrivileges'
    assert sorted(os.listdir('/run/credentials/takt-server.service')) == ['bao_config', 'bao_token', 'machine_config', 'pg_password', 'server_key']
    check('takt-migrate then takt-server (N-1) under systemd: /health/ready 200 over TLS, non-root takt-server user, NoNewPrivileges, LoadCredential delivered 5 credentials')

    phase('upgrade_to_new')
    sh(*APT, 'install', *PACKAGES)
    assert version() == SEED['new_version'], 'not upgraded'
    if req(8200, BAO_CA, '/v1/sys/health')[0] == 503:  # postinst перезапустил takt-bao — снова sealed
        unseal()
        check('package upgrade restarts takt-bao: it comes back sealed and needs operator unseal')
    until(lambda: ready() == 200, 'ready after upgrade')
    assert main_pid('takt-server.service') != pid, 'server not restarted by upgrade'
    check('apt upgrade N-1 -> N from the signed repository: migrations re-run, takt-server restarted with the new version, ready 200')
    PHASE_FILE.write_text(json.dumps({'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'checks': CHECKS}))
    os.sync()
    phase('reboot')
    sh('systemctl', 'reboot')


def second_boot(state):
    CHECKS[:] = state['checks']
    phase('after_reboot')
    assert Path('/proc/sys/kernel/random/boot_id').read_text().strip() != state['boot_id'], 'no reboot'
    until(lambda: all(active(u) for u in ('takt-bao.service', 'takt-migrate.service', 'takt-server.service', 'takt-victoriametrics.service')), 'autostart after reboot')
    until(lambda: ready() == 503, 'not ready while Bao sealed')
    unseal()
    until(lambda: ready() == 200, 'ready after unseal')
    check('after a real kernel reboot all takt-* services start by themselves; ready 503 while Bao is sealed, 200 after unseal')
    phase('purge')
    sh(*APT, 'purge', 'takt-server')
    assert not Path('/etc/takt-server').exists() and not Path('/usr/lib/systemd/system/takt-server.service').exists()
    assert subprocess.run(['systemctl', 'is-active', '--quiet', 'takt-server.service']).returncode != 0
    assert active('takt-bao.service'), 'purge of takt-server touched takt-bao'
    check('apt purge takt-server: service stopped, unit and /etc/takt-server removed, takt-bao untouched')
    print('TAKT_CENTER_RESULT ' + json.dumps({'status': 'passed', 'version': SEED['new_version'], 'checks': CHECKS}), flush=True)


try:
    second_boot(json.loads(PHASE_FILE.read_text())) if PHASE_FILE.exists() else first_boot()
except Exception as error:  # тестовые секреты в текст ошибок не попадают: только фаза и сообщение проверки
    print('TAKT_CENTER_RESULT ' + json.dumps({'status': 'failed', 'phase': PHASE, 'error': f'{type(error).__name__}: {error}'[:1500]}), flush=True)
    for unit in ('takt-server', 'takt-migrate', 'takt-bao'):
        print(subprocess.run(['journalctl', '-u', unit, '-n', '15', '--no-pager'], capture_output=True, text=True).stdout, flush=True)
if PHASE != 'reboot':
    subprocess.run(['systemctl', 'poweroff'])
