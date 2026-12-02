#!/usr/bin/env python3
"""C08 (Rust-агент, C52): три автоматических цикла инвентаря 1.2 и heartbeat живого хоста; PKI и isolated PG из C07."""
import json,time,socket
from pathlib import Path
from machine_smoke import main as machine_harness
from dev import STATE
import rustagent

def live_agent(**s):
 checks=s['checks'];request=s['request'];sql=s['sql'];start=s['start']
 headers={'Origin':s['origin'],'Cookie':s['cookie'],'X-CSRF-Token':s['session']['csrf_token']}
 a=rustagent.register(s,'agent',inventory_seconds=60,heartbeat_seconds=30,jitter_percent=0,spool_limit_bytes=1048576);source=a['source']
 checks.append('rust agent installs by registration code through the site collector (prepare, register, enroll)')
 process=start('agent',[a['binary'],'run','--config',a['config']]);deadline=time.monotonic()+200
 while time.monotonic()<deadline:
  assert process.poll() is None,'live agent exited'
  if int(sql('SELECT count(*) FROM inventory.observations'))>=3:break
  time.sleep(.5)
 else:raise RuntimeError('three automatic inventory cycles did not commit')
 # Факты хоста остаются во временной БД и не копируются в отчёт.
 assert sql('SELECT count(*) FROM assets.assets')=='1'
 assert sql('SELECT count(DISTINCT asset_uid) FROM assets.observation_links')=='1'
 uid=sql('SELECT asset_uid::text FROM assets.assets');status,card,_=request(s['tls_port'],s['plain'],'GET','/api/v1/assets/'+uid,headers={'Cookie':s['cookie']})
 assert status==200 and card['observed_hostname']==socket.gethostname() and card['observed_os'],card
 checks.append('three scheduled live Linux host inventories (1.2) update one stable asset UID through real API')
 assert int(sql(f"SELECT count(*) FROM sources.heartbeat_receipts WHERE source_id='{source}'"))>=3;assert sql(f"SELECT count(*) FROM sources.heartbeat_state WHERE last_contact_at IS NOT NULL AND source_id='{source}'")=='1'
 checks.append('independent challenge-bound heartbeats accepted while inventory has separate sequence')
 end=time.monotonic()+15
 while list(a['spool'].glob('*.pending')) and time.monotonic()<end:time.sleep(.2)
 assert not list(a['spool'].glob('*.pending')) and len(list(a['spool'].glob('*.receipt')))>=3
 checks.append('agent spool trims only after verified signed center results')
 p=rustagent.run(a,'run',timeout=30);assert p.returncode!=0 and 'already in use' in p.stderr,(p.returncode,p.stderr[-300:])
 checks.append('exclusive local state lock rejects simultaneous second agent')
 before=int(sql('SELECT count(*) FROM inventory.observations'))
 process.terminate();process.wait(timeout=8)
 restarted=start('agent-restarted',[a['binary'],'run','--config',a['config']]);end=time.monotonic()+40
 while int(sql('SELECT count(*) FROM inventory.observations'))<=before and time.monotonic()<end:time.sleep(.2)
 assert int(sql('SELECT count(*) FROM inventory.observations'))>before and sql('SELECT count(*) FROM assets.assets')=='1'
 assert json.loads((a['state']/'sequences.json').read_text())['inventory']==str(before+1)
 checks.append('restart preserves keys, source, monotonic counters and asset UID')
 restarted.terminate();restarted.wait(timeout=8)
 status,_,_=request(s['tls_port'],s['plain'],'POST',f'/api/v1/sources/{source}/revocations',{'reason_code':'TEST_REVOKE'},headers);assert status==200
 p=rustagent.run(a,'heartbeat');assert p.returncode!=0,p.stdout
 checks.append('revoked source is refused by the collector')
 report={'package':'C08','status':'passed','checks':checks,'count':len(checks),'target':'compiled Rust agent (Linux) + collector + server; real host read-only inventory 1.2, verified TLS/mTLS, PostgreSQL; 30s heartbeats and 60s inventory','private_data':'host facts/keys confined to temporary database/files, removed after run; report has no host values','unrun':['24h soak','production PKI','Windows','full disk/outage matrix']}
 (STATE/'agent-smoke.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':machine_harness(agent_scenario=live_agent,inventory12=True,collector_inventory12=True)
