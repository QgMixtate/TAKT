#!/usr/bin/env python3
"""Облачный демо-стенд «Демо-компания» (только показ, НЕ проверка): настоящий центр и collector (обвязка machine_smoke),
VictoriaMetrics (SURVEYSCAN_METRICS_URL, по умолчанию http://127.0.0.1:8428), наполнение scripts/demo_company.py
через настоящий приём, затем Web UI и снимки разделов (web/scripts/company_shots.mjs) в OUT.

  python3 scripts/demo_company_stand.py [OUT]            # снимки 1440 px в OUT (по умолчанию .local/demo-company)
  SURVEYSCAN_DEMO_HOLD=600 python3 scripts/demo_company_stand.py   # после снимков держать стенд N секунд
"""
import http.client, http.server, json, os, signal, ssl, subprocess, sys, threading, time, urllib.parse
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dev import ROOT
from machine_smoke import main as harness, freeport
from web_smoke import POLICY
import demo_company

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / '.local/demo-company'
OUT.mkdir(parents=True, exist_ok=True)
BROWSER = f'http://127.0.0.1:{freeport()}'
os.environ.setdefault('SURVEYSCAN_METRICS_URL', 'http://127.0.0.1:8428')


def serve_ui(center_port, ca_file):
    context = ssl.create_default_context(cafile=ca_file)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(ROOT / 'web/dist'), **k)

        def log_message(self, *a):
            pass

        def end_headers(self):
            self.send_header('Content-Security-Policy', POLICY)
            self.send_header('Cache-Control', 'no-store')
            super().end_headers()

        def dispatch(self):
            if self.path.startswith('/api/') or self.path.startswith('/health/'):
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                headers = {k: v for k, v in self.headers.items() if k.lower() not in ('host', 'connection', 'content-length')}
                c = http.client.HTTPSConnection('127.0.0.1', center_port, context=context, timeout=60)
                try:
                    c.request(self.command, self.path, body=body, headers=headers)
                    r = c.getresponse()
                    raw = r.read()
                    self.send_response(r.status)
                    for k, v in r.getheaders():
                        if k.lower() not in ('connection', 'content-length', 'transfer-encoding'):
                            self.send_header(k, v)
                    self.send_header('Content-Length', str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                finally:
                    c.close()
            elif self.path in ('/contracts/openapi.json', '/contracts/c09.openapi.json'):  # Web сверяет версию API
                raw = (ROOT / '.dist/contracts' / self.path.rsplit('/', 1)[1]).read_bytes()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            elif self.command == 'GET':
                super().do_GET()
            else:
                self.send_error(405)
        do_GET = do_POST = do_DELETE = do_PATCH = do_PUT = dispatch

    server = http.server.ThreadingHTTPServer(('127.0.0.1', urllib.parse.urlsplit(BROWSER).port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def scenario(**s):
    password = (s['directory'] / 'password').read_text().strip()
    center = demo_company.Center(f"https://127.0.0.1:{s['tls_port']}", BROWSER, s['ca_file'], print)
    center.login('admin', password)
    # служебная площадка обвязки (synthetic) не входит в компанию: удаляется, если пуста, иначе переименовывается
    try:
        center.api('POST', f"/api/v1/sites/{s['site']}/delete", {})
    except RuntimeError:
        cur = next(x for x in center.api('GET', '/api/v1/sites')['items'] if x['site_id'] == s['site'])
        center.api('PATCH', f"/api/v1/sites/{s['site']}", {'revision': cur['revision'], 'name': 'Стенд (служебная)'})
    try:
        run(s, center, password)
    finally:  # collector'ы демо запускаются отдельной группой процессов — останавливаются при любом исходе
        demo_company.stop(s['directory'] / 'demo')


def run(s, center, password):
    started = time.monotonic()
    out = demo_company.Demo(center, s['directory'] / 'demo', str(ROOT / '.dist/surveyscan-collector'), print).run(demo_company.plan(), 70)
    out['seconds'] = round(time.monotonic() - started)
    (OUT / 'demo-summary.json').write_text(json.dumps(out, ensure_ascii=False, indent=1))
    print(json.dumps(out, ensure_ascii=False))
    server = serve_ui(s['tls_port'], s['ca_file'])
    try:
        path = s['directory'] / 'shots-input.json'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump({'origin': BROWSER, 'username': 'admin', 'password': password}, f)
        env = dict(os.environ)
        env.setdefault('PLAYWRIGHT_BROWSERS_PATH', '/opt/pw-browsers')
        subprocess.run(['node', str(ROOT / 'web/scripts/company_shots.mjs'), str(path), str(OUT)], cwd=ROOT / 'web', env=env, check=False, timeout=900)
        hold = int(os.environ.get('SURVEYSCAN_DEMO_HOLD', '0'))
        if hold:
            print(f'стенд открыт: {BROWSER} (admin, пароль — {s["directory"]}/password), {hold} с')
            time.sleep(hold)
    finally:
        server.shutdown()


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # остановка стенда — с уборкой процессов
    harness(agent_scenario=scenario, browser_origin=BROWSER, inventory12=True)
