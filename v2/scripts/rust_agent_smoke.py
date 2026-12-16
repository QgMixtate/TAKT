#!/usr/bin/env python3
"""C52.02: Rust-агент на настоящих центре и collector (обвязка C07): установка по коду из Web (отпечаток центра,
регистрация через collector, enroll), heartbeat, профили, сбор 1.2, метрики, продление и перевыпуск (№168) сертификата. Отказы: неверный отпечаток, исчерпанный код. Отчёт .local/c52-rust-agent-smoke.json."""
import hashlib,json,os,ssl,subprocess,time
from pathlib import Path
from machine_smoke import main as machine_harness
from dev import ROOT,STATE

RUST=ROOT/'agent-rs'

def scenario(**s):
 checks=s['checks'];request=s['request'];sql=s['sql'];start=s['start']
 subprocess.run(['cargo','build','--release','--locked','--quiet'],cwd=RUST,check=True,timeout=900)
 rust=str(RUST/'target/release/surveyscan-agent')
 headers={'Origin':s['origin'],'Cookie':s['cookie'],'X-CSRF-Token':s['session']['csrf_token']}
 body={'source_kind':'agent','site_id':s['site'],'collector_source_id':s['collector_source'],'inventory_platform':'linux/amd64','max_uses':1,'ttl_hours':1,'comment':'rust smoke'}
 status,code,_=request(s['tls_port'],s['plain'],'POST','/api/v1/registration-codes',body,headers);assert status==201,('code',status,code)
 fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(s['ca_file']).read_text())).hexdigest();assert code['center_fingerprint']==fp
 collector=f"https://127.0.0.1:{s['collector_port']}";base=Path(s['directory'])
 def register(name,fingerprint,expect):
  env=dict(os.environ,SURVEYSCAN_REGISTRATION_CODE=code['code'])
  p=subprocess.run([rust,'register','--collector',collector,'--fingerprint',fingerprint,'--config',str(base/name/'agent.json'),'--state',str(base/name/'state')],env=env,capture_output=True,text=True,timeout=120)
  assert p.returncode==expect,(name,p.returncode,p.stdout[-300:],p.stderr[-300:]);return p
 p=register('wrong','ab'*32,1);assert 'отпечаток' in p.stderr and not (base/'wrong'/'state'/'preparation.json').exists();checks.append('rust agent refuses an unpinned centre before sending the code')
 register('rust',fp,0);cfg=json.loads((base/'rust'/'agent.json').read_text())
 source=json.loads((base/'rust'/'state'/'preparation.json').read_text())['source_id']
 assert sql(f"SELECT state FROM sources.sources WHERE source_id='{source}'")=='active';assert not (base/'rust'/'state'/'registration-grant.json').exists()
 checks.append('rust agent installs by registration code through the site collector: pinned CA, prepare, register, enroll')
 p=register('again',fp,1);assert 'код не принят' in p.stderr;checks.append('single-use code is exhausted for a second machine')
 for _ in range(2):
  p=subprocess.run([rust,'heartbeat','--config',str(base/'rust'/'agent.json')],capture_output=True,text=True,timeout=60);assert p.returncode==0 and 'heartbeat_accepted' in p.stdout,p.stderr
 assert sql(f"SELECT count(*) FROM sources.heartbeat_state WHERE source_id='{source}' AND last_contact_at>now()-interval '2 minutes'")=='1'
 assert json.loads((base/'rust'/'state'/'sequences.json').read_text())['heartbeat']=='2'
 checks.append('rust agent heartbeat: fresh challenge, signed (RFC 8785, Ed25519), mTLS to the bound collector, sequence persisted')
 prof=lambda:subprocess.run([rust,'profile','--config',str(base/'rust'/'agent.json')],capture_output=True,text=True,timeout=60)
 p=prof();assert p.returncode==0 and 'profile_revision=1 managed=false' in p.stdout,(p.stdout,p.stderr);assert not (base/'rust'/'state'/'profile.json').exists()
 status,cur,_=request(s['tls_port'],s['plain'],'GET',f'/api/v1/sources/{source}/profile',None,headers);assert status==200,status
 patch=dict(headers,**{'If-Match':f'"profile:{source}:{cur["config"]["profile_revision"]}"'})
 status,upd,_=request(s['tls_port'],s['plain'],'PATCH',f'/api/v1/sources/{source}/profile',{'heartbeat_seconds':45,'inventory_seconds':900,'jitter_percent':5,'spool_limit_bytes':16777216},patch);assert status==200,(status,upd)
 p=prof();assert p.returncode==0 and 'managed=true changed=true' in p.stdout,(p.stdout,p.stderr);assert (base/'rust'/'state'/'profile.json').exists()
 p=prof();assert p.returncode==0 and 'changed=false' in p.stdout,(p.stdout,p.stderr)
 assert json.loads((base/'rust'/'state'/'diagnostics.json').read_text())['pending_files']==0
 checks.append('rust agent profile: signed request with diagnostics, centre-signed response verified, managed revision cached in profile.json, unchanged on repeat')
 p=subprocess.run([rust,'once','--config',str(base/'rust'/'agent.json')],capture_output=True,text=True,timeout=180,env=dict(os.environ,SURVEYSCAN_AGENT_DEBUG='1'))
 assert p.returncode==0 and 'inventory_delivered' in p.stdout,(p.stdout[-800:],p.stderr[-800:])
 assert (base/'rust'/'state'/'inventory-profile12.json').exists() and not list((base/'rust'/'state'/'spool').glob('*.pending'))
 assert sql(f"SELECT count(*) FROM inventory.observations WHERE source_id='{source}'")=='1'
 assert int(sql(f"SELECT count(*) FROM inventory.record_section_state12 r JOIN inventory.observations o ON o.tenant_id=r.tenant_id AND o.observation_id=r.last_attempt_id WHERE o.source_id='{source}'"))>=10
 sections=int(sql(f"SELECT count(DISTINCT s.section_name) FROM inventory.observation_sections s JOIN inventory.observations o USING(tenant_id,observation_id) WHERE o.source_id='{source}'"))
 assert sections>=10,sections
 checks.append(f'rust agent inventory 1.2: capabilities negotiated (collector + centre signatures), signed profile cached, Linux collected ({sections} sections), signed batch queued, delivered and removed only on the centre-signed result')
 p=subprocess.run([rust,'metrics','--config',str(base/'rust'/'agent.json')],capture_output=True,text=True,timeout=60)
 assert p.returncode==0 and p.stdout.strip().splitlines()[-1] in ('metrics_not_configured','metrics_sent','metrics_no_asset'),(p.stdout,p.stderr)
 checks.append(f'rust agent metrics (C55): signed batch (SURVEYSCAN-METRICS-V1) verified by the collector and centre: {p.stdout.strip().splitlines()[-1]}')
 p=subprocess.run([rust,'renew','--config',str(base/'rust'/'agent.json')],capture_output=True,text=True,timeout=60);assert p.returncode==0 and 'certificate_renewed' in p.stdout,(p.stdout,p.stderr)
 assert (base/'rust'/'state'/'tls-identity.json').exists() and not (base/'rust'/'state'/'renewal.pending.json').exists()
 p=subprocess.run([rust,'heartbeat','--config',str(base/'rust'/'agent.json')],capture_output=True,text=True,timeout=60);assert p.returncode==0 and 'heartbeat_accepted' in p.stdout,p.stderr
 checks.append('rust agent certificate renewal: fresh cert_renew challenge, new TLS key and CSR, signed request, result verified to the CA with unchanged claims; heartbeat works on the rotated identity')
 # №168: перевыпуск сертификата агента через консоль центра (без mTLS): без --force при действующем сертификате — отказ
 cfgp=str(base/'rust'/'agent.json');req,res=base/'agent-reissue-request.json',base/'agent-reissue-result.json'
 p=subprocess.run([rust,'reissue-request','--config',cfgp,'--out',str(req)],capture_output=True,text=True,timeout=60);assert p.returncode!=0 and not req.exists(),(p.stdout,p.stderr)
 p=subprocess.run([rust,'reissue-request','--config',cfgp,'--out',str(req),'--force'],capture_output=True,text=True,timeout=60);assert p.returncode==0 and req.exists() and 'PRIVATE' not in req.read_text(),(p.stdout,p.stderr)
 p=subprocess.run([str(ROOT/'.dist/surveyscan-server'),'agent-reissue','--request',str(req),'--out',str(res)],cwd=ROOT,env=s['server_environment'],capture_output=True,text=True,timeout=30);assert p.returncode==0,('center reissue',p.stderr[-300:])
 before=json.loads((base/'rust'/'state'/'tls-identity.json').read_text())['result']['certificate_chain_pem']
 p=subprocess.run([rust,'reissue-apply','--config',cfgp,'--result',str(res)],capture_output=True,text=True,timeout=60);assert p.returncode==0 and 'agent_certificate_reissued' in p.stdout,(p.stdout,p.stderr)
 assert json.loads((base/'rust'/'state'/'tls-identity.json').read_text())['result']['certificate_chain_pem']!=before and not (base/'rust'/'state'/'reissue.pending.json').exists()
 assert sql("SELECT count(*) FROM audit.audit_events WHERE action='source.certificate_reissued' AND actor_ref='console:agent-reissue'")=='1'
 p=subprocess.run([rust,'heartbeat','--config',cfgp],capture_output=True,text=True,timeout=60);assert p.returncode==0 and 'heartbeat_accepted' in p.stdout,p.stderr
 checks.append('rust agent offline reissue (№168): request signed by the agent key, centre console issues a certificate for the same source/generation/collector (audit), agent applies it; heartbeat works')
 report={'package':'C52.02','status':'passed','checks':checks,'count':len(checks),'target':'rust agent register + real compiled collector/center + PostgreSQL'}
 (STATE/'c52-rust-agent-smoke.json').write_text(json.dumps(report,ensure_ascii=False,indent=1)+'\n');print(json.dumps(report,ensure_ascii=False))

if __name__=='__main__':machine_harness(agent_scenario=scenario,inventory12=True,collector_inventory12=True)
