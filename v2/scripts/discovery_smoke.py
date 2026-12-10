#!/usr/bin/env python3
"""C51.02 + C58.02 — сквозное обнаружение: настоящие центр и collector (обвязка machine_smoke).

Администратор заводит подсеть 127.0.0.0/30 для collector площадки через Web API, оператор-администратор запускает
обнаружение; collector без ручной настройки забирает задание (mTLS), выполняет пробы TCP/ARP/ICMP с пределами
D-13 и сдаёт подписанный результат; центр отмечает найденные узлы. C58.02: collector при старте сам сообщает свои
сети (интерфейсы, маршруты, ARP) — центр заводит сегменты площадки и предложения «включить?». Отчёт — .local/c51-discovery-smoke.json.
"""
import http.client, json, ssl, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from machine_smoke import main as harness  # noqa: E402
from dev import STATE  # noqa: E402

checks = []


def scenario(**s):
    ctx = ssl.create_default_context(cafile=s['ca_file'])

    def req(method, path, body=None, headers=None):
        c = http.client.HTTPSConnection('127.0.0.1', s['center_port'], context=ctx, timeout=30)
        c.request(method, path, body=None if body is None else json.dumps(body), headers={'Origin': s['origin'], 'Content-Type': 'application/json', **(headers or {})})
        r = c.getresponse(); raw = r.read(); c.close()
        return r.status, (json.loads(raw) if raw[:1] in (b'{', b'[') else None), r.getheader('Set-Cookie')

    status, session, cookie = req('POST', '/api/v1/auth/sessions', {'username': 'admin', 'password': s['password']})
    assert status == 201
    h = {'Cookie': cookie.split(';', 1)[0], 'X-CSRF-Token': session['csrf_token']}
    collector, site = s['sql']("SELECT source_id::text||' '||site_id::text FROM sources.sources WHERE source_kind='collector' AND state='active' LIMIT 1").split()
    status, net, _ = req('POST', '/api/v1/discovery/networks', {'site_id': site, 'collector_id': collector, 'name': 'loopback', 'cidr': '127.0.0.0/30', 'probes': ['tcp', 'arp', 'icmp']}, h)
    assert status == 201, (status, net)
    status, net2, _ = req('POST', '/api/v1/discovery/networks', {'site_id': site, 'collector_id': collector, 'name': 'wide', 'cidr': '10.0.0.0/16', 'probes': ['tcp']}, h)
    assert status == 422, status
    checks.append('network created from Web API for the site collector; /16 refused by D-13')
    status, run, _ = req('POST', f"/api/v1/discovery/networks/{net['network_id']}/runs", {}, h)
    assert status == 202, status
    started = time.time()
    while time.time() - started < 120:
        status, runs, _ = req('GET', f"/api/v1/discovery/networks/{net['network_id']}/runs", headers={'Cookie': h['Cookie']})
        last = runs['items'][0]
        if last['state'] in ('done', 'failed'):
            break
        time.sleep(2)
    assert last['run_id'] == run['run_id'] and last['state'] == 'done', last
    elapsed = time.time() - started
    status, hosts, _ = req('GET', f"/api/v1/discovery/networks/{net['network_id']}/hosts", headers={'Cookie': h['Cookie']})
    ips = sorted(x['ip'] for x in hosts['items'])
    assert ips == ['127.0.0.1', '127.0.0.2'], hosts
    icmp = [x['ip'] for x in hosts['items'] if x['icmp']]
    checks.append(f"collector claimed the job without manual config, ran probes and submitted a signed result in {elapsed:.0f}s: addresses {last['addresses']}, found {last['found']}, new {last['new_hosts']}, errors {last['errors']}, icmp {icmp}")
    audit = s['sql']("SELECT count(*) FROM audit.audit_events WHERE action LIKE 'discovery.%'")
    assert int(audit) >= 2
    checks.append('network creation and run request audited')
    # C58.02: collector при старте сам сообщил свои сети (подписанный отчёт SURVEYSCAN-NETWORKS-V1) → сегменты площадки
    started = time.time()
    while time.time() - started < 90:
        status, nets, _ = req('GET', f"/api/v1/collectors/{collector}/networks", headers={'Cookie': h['Cookie']})
        if status == 200:
            break
        time.sleep(2)
    assert status == 200 and nets['interfaces'] and nets['platform'] == 'linux', (status, nets)
    reasons = sorted({x['reason'] for x in nets['ignored']})
    assert any(i['kind'] == 'loopback' for i in nets['interfaces']) and 'loopback' in reasons, nets
    status, segs, _ = req('GET', f"/api/v1/segments?collector={collector}&origin=reported", headers={'Cookie': h['Cookie']})
    assert status == 200, status
    status, props, _ = req('GET', f"/api/v1/segments/proposals?collector={collector}&state=all", headers={'Cookie': h['Cookie']})
    assert status == 200, status
    assert all(x['origin'] == 'reported' and x['active'] for x in segs['items']), segs
    checks.append(f"collector reported its own networks without manual config: {len(nets['interfaces'])} interfaces, {len(nets['routes'])} routes, "
                  f"{len(nets['neighbors'])} neighbours; segments enabled {segs['total']} {[x['cidr'] for x in segs['items']]}, "
                  f"proposed {props['total']} {[(x['cidr'], x['reason']) for x in props['items']]}, ignored reasons {reasons}")
    status, _, _ = req('GET', '/api/v1/segments?origin=bogus', headers={'Cookie': h['Cookie']})
    assert status == 400, status
    # C58.03: «Сканировать сейчас» одного адреса внутри сегмента — настоящий collector сканирует только его
    def wait_run(run_id):
        t0 = time.time()
        while time.time() - t0 < 120:
            status, runs, _ = req('GET', f"/api/v1/discovery/runs?network={net['network_id']}&limit=20", headers={'Cookie': h['Cookie']})
            row = next(x for x in runs['items'] if x['run_id'] == run_id)
            if row['state'] in ('done', 'failed'):
                return row
            time.sleep(2)
        raise AssertionError('run did not finish: ' + run_id)
    status, scan, _ = req('POST', '/api/v1/discovery/scan', {'target': '127.0.0.2', 'probes': ['tcp']}, h)
    assert status == 202 and scan['addresses'] == 1 and scan['range_from'] == '127.0.0.2', (status, scan)
    row = wait_run(scan['run_id'])
    assert row['state'] == 'done' and row['addresses'] == 1 and row['found'] == 1 and row['range_from'] == '127.0.0.2', row
    status, out, _ = req('POST', '/api/v1/discovery/scan', {'target': '10.255.255.1'}, h)
    assert status == 422 and out['code'] == 'OUTSIDE_SEGMENTS', (status, out)
    checks.append(f"scan now of one address inside the segment: real collector probed 1 address, found {row['found']}; address outside segments refused (OUTSIDE_SEGMENTS)")
    status, all_, _ = req('POST', '/api/v1/discovery/scan-all', {'collector_id': collector}, h)
    assert status == 202 and all_['queued'] >= 1, (status, all_)
    t0 = time.time()
    while time.time() - t0 < 180:
        status, runs, _ = req('GET', f"/api/v1/discovery/runs?collector={collector}&trigger=all&state=open", headers={'Cookie': h['Cookie']})
        if runs['total'] == 0:
            break
        time.sleep(3)
    status, runs, _ = req('GET', f"/api/v1/discovery/runs?collector={collector}&trigger=all", headers={'Cookie': h['Cookie']})
    assert runs['total'] == all_['queued'] and all(x['state'] in ('done', 'failed') for x in runs['items']), runs
    checks.append(f"discover all for the collector: {all_['segments']} segments, queued {all_['queued']}, finished {[ (x['cidr'], x['state'], x['found']) for x in runs['items']]}")
    # C58.04: «Взять в учёт» — настоящий collector оформляет узел подписанным наблюдением через свой spool
    status, devs, _ = req('GET', f"/api/v1/discovery/devices?network={net['network_id']}&q=127.0.0.2", headers={'Cookie': h['Cookie']})
    d0 = devs['items'][0] if devs.get('items') else {}
    # C58.15: автосбор сегмента включён по умолчанию — узел без учётки в области сразу берётся в учёт минимальной записью
    auto = d0.get('auto_state') in ('no_credential', 'no_method') and d0.get('disposition') == 'taken'
    assert status == 200 and devs['total'] == 1 and (d0['disposition'] == 'new' or auto), (status, devs)
    if not auto:
        status, took, _ = req('POST', '/api/v1/discovery/devices/take', {'items': [{'network_id': net['network_id'], 'ip': '127.0.0.2'}]}, h)
        assert status == 200 and took['items'][0]['code'] in ('REQUESTED', 'IN_REGISTRY'), (status, took)
    else:
        checks.append(f"auto collect: 127.0.0.2 without a credential in scope taken into account automatically ({d0['auto_state']})")
    t0 = time.time()
    while time.time() - t0 < 150:
        status, devs, _ = req('GET', f"/api/v1/discovery/devices?network={net['network_id']}&q=127.0.0.2", headers={'Cookie': h['Cookie']})
        if devs['items'][0]['take_state'] == 'observed':
            break
        time.sleep(3)
    dev = devs['items'][0]
    assert dev['take_state'] == 'observed' and dev['disposition'] == 'taken' and dev['asset_uid'], dev
    kind = s['sql'](f"SELECT s.source_kind FROM assets.source_records r JOIN sources.sources s USING(tenant_id,source_id) WHERE r.source_local_id='discovered:{net['network_id']}:127.0.0.2'")
    assert kind == 'collector', kind
    checks.append(f"take into account: the real collector spooled a signed C03 observation (origin collector) and the centre created asset {dev['asset_uid']} in {time.time() - t0:.0f}s")
    report = {'package': 'C51', 'task': 'C51.02+C58.02+C58.03+C58.04', 'status': 'passed', 'count': len(checks), 'checks': checks}
    (STATE / 'c51-discovery-smoke.json').write_text(json.dumps(report, ensure_ascii=False, indent=1) + '\n')
    print(json.dumps(report, ensure_ascii=False))


harness(web_scenario=scenario)
