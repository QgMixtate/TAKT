#!/usr/bin/env python3
"""C52-01 (Windows, CI windows-2022): все 12 разделов сбора Rust-агента на этом хосте — допустимый статус, строки в
основных разделах. Раньше разделы сверялись с Go-агентом (совпадали); Go-агент выведен (C52)."""
import json,subprocess,sys

rust=sys.argv[1]
SECTIONS=['identity','os','network','hardware','software','updates','services','users_groups','routes_ports','resources','protection','neighbors']
MUST_HAVE_ROWS={'identity','os','network','hardware','software','services','users_groups','resources'}

def section(name):
    p=subprocess.run([rust,'inventory-section',name],capture_output=True,text=True,timeout=180)
    if p.returncode!=0:raise SystemExit(f'{name}: exit {p.returncode} {p.stderr[-400:]}')
    return json.loads(p.stdout.strip().splitlines()[-1])

checks=[]
for name in SECTIONS:
    s=section(name)
    assert s.get('name')==name and s.get('status'),(name,s.get('status'))
    if name in MUST_HAVE_ROWS:
        assert s['status'] in ('complete','partial') and s['records'],(name,s['status'],s.get('reason_code'))
    checks.append(f"{name}: {s['status']}, {len(s['records'])} records")
whole=subprocess.run([rust,'collect12'],capture_output=True,text=True,timeout=300)
assert whole.returncode==0,whole.stderr[-400:]
snap=json.loads(whole.stdout)
assert sorted(x['name'] for x in snap['sections'])==sorted(SECTIONS) and snap['identity_candidates'],'collect12'
checks.append('collect12: 12 sections and identity candidates')
print(json.dumps({'package':'C52-01 windows','status':'passed','checks':checks},ensure_ascii=False))
