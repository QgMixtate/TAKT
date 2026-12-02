"""Rust-агент для smoke-сценариев (C52: Go-агент выведен): сборка один раз и установка по коду регистрации через
collector обвязки machine_smoke — тот же путь, что у установщиков (register → prepare → enroll)."""
import hashlib, json, os, ssl, subprocess
from pathlib import Path
from dev import ROOT

RUST = ROOT / 'agent-rs'
_built = []


def binary():
    """Путь к release-сборке Rust-агента (SURVEYSCAN_RUST_AGENT — готовый бинарник, например .dist/rust/linux)."""
    if os.environ.get('SURVEYSCAN_RUST_AGENT'):
        return os.environ['SURVEYSCAN_RUST_AGENT']
    if not _built:
        subprocess.run(['cargo', 'build', '--release', '--locked', '--quiet', '--bin', 'surveyscan-agent'], cwd=RUST, check=True, timeout=1500)
        _built.append(True)
    return str(RUST / 'target/release/surveyscan-agent')


def portable():
    """Rust-portable (C52.03): SURVEYSCAN_RUST_PORTABLE или release-сборка."""
    if os.environ.get('SURVEYSCAN_RUST_PORTABLE'):
        return os.environ['SURVEYSCAN_RUST_PORTABLE']
    subprocess.run(['cargo', 'build', '--release', '--locked', '--quiet', '--bin', 'surveyscan-portable'], cwd=RUST, check=True, timeout=1500)
    return str(RUST / 'target/release/surveyscan-portable')


def code(s, uses=1, platform='linux/amd64', comment='smoke'):
    headers = {'Origin': s['origin'], 'Cookie': s['cookie'], 'X-CSRF-Token': s['session']['csrf_token']}
    body = {'source_kind': 'agent', 'site_id': s['site'], 'collector_source_id': s['collector_source'], 'inventory_platform': platform,
            'max_uses': uses, 'ttl_hours': 1, 'comment': comment}
    status, out, _ = s['request'](s['tls_port'], s['plain'], 'POST', '/api/v1/registration-codes', body, headers)
    assert status == 201, ('registration code', status, out)
    return out['code']


def register(s, name, registration=None, expect=0, **settings):
    """Установка в <directory>/<name>: agent.json и state. settings — интервалы и лимит очереди в agent.json
    (inventory_seconds, heartbeat_seconds, jitter_percent, spool_limit_bytes)."""
    base = Path(s['directory']) / name
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(s['ca_file']).read_text())).hexdigest()
    env = dict(os.environ, SURVEYSCAN_REGISTRATION_CODE=registration or code(s))
    p = subprocess.run([binary(), 'register', '--collector', f"https://127.0.0.1:{s['collector_port']}", '--fingerprint', fp,
                        '--config', str(base / 'agent.json'), '--state', str(base / 'state')], env=env, capture_output=True, text=True, timeout=180)
    assert p.returncode == expect, (name, p.returncode, p.stdout[-300:], p.stderr[-300:])
    if expect:
        return None
    config = base / 'agent.json'
    if settings:
        cfg = json.loads(config.read_text())
        cfg.update(settings)
        config.write_text(json.dumps(cfg))
    source = json.loads((base / 'state' / 'preparation.json').read_text())['source_id']
    return {'binary': binary(), 'config': str(config), 'state': base / 'state', 'spool': base / 'state' / 'spool', 'source': source}


def run(agent, *args, timeout=60, env=None):
    return subprocess.run([agent['binary'], *args, '--config', agent['config']], capture_output=True, text=True, timeout=timeout,
                          env=dict(os.environ, **(env or {})))
