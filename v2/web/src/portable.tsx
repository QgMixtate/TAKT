import {useEffect,useMemo,useState} from 'react';
import {api,ApiError,errorMessage,type PortableDiscoveryHost,type PortableEncryption,type PortableReport,type PortableScope,type Source,type SourceScreenRow} from './api';
import {Drop,n,plural} from './mk';

// C23: portable-аудит из Web — команда init с подставленными площадкой и сегментом, регистрация открытого ключа
// вставкой вывода init (ключ подписи остаётся на ПК), загрузка пакета и итог импорта.
const fields=['tenant_id','site_id','scope_id','source_id','generation_id','key_id','public_key'] as const;
type Parsed=Partial<Record<typeof fields[number],string>>;
export function parseInit(text:string):Parsed{const out:Parsed={};for(const line of text.split(/\r?\n/)){const m=/^\s*([a-z_]+)=(\S+)\s*$/.exec(line);if(m&&(fields as readonly string[]).includes(m[1]))out[m[1] as typeof fields[number]]=m[2]}return out}
// №123: причина отказа импорта видна в Web (код — для поддержки)
const rejectText:Record<string,string>={SCHEMA_INVALID:'данные пакета не прошли проверку формата',SOURCE_NOT_AUTHORIZED:'носитель не зарегистрирован в центре или отозван',SEQUENCE_CONFLICT:'нарушен порядок пакетов носителя'};
const b64url=(t:string)=>{let b='';for(const c of new TextEncoder().encode(t))b+=String.fromCharCode(c);return btoa(b).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};

// №133: буфер обмена недоступен (HTTPS с непризнанным сертификатом, политика браузера) — выделить строку для Ctrl+C
async function copyPrep(text:string):Promise<boolean>{
 try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(text);return true}}catch{/* запасной путь ниже */}
 const t=document.getElementById('prep-line') as HTMLTextAreaElement|null;if(!t)return false;t.focus();t.select();
 try{return document.execCommand('copy')}catch{return false}
}
// C58 (макеты 52–53): четыре шага — подготовить пакет, собрать, загрузить, результат; ниже — носители.
// Результат носителя: сводка загрузки и устройства подсети с исходом «в учёте / в сверке / не в учёте».
type Step=1|2|3|4;
const stepDef:[Step,string,string][]=[[1,'Подготовить пакет','площадка и сегмент, строка подготовки'],[2,'Собрать','запуск на ПК без установки'],[3,'Загрузить','архив .zip с носителя'],[4,'Результат','устройства, учёт, сверка']];
type Outcome='all'|'updated'|'new'|'review';
const hostOutcome=(h:PortableDiscoveryHost):Exclude<Outcome,'all'>=>h.asset_uid?'updated':h.outcome==='collected'&&h.observation_id?'review':'new';
const outcomeView:Record<Exclude<Outcome,'all'>,[string,string]>={updated:['в учёте · обновлён','h-green'],review:['в сверке','h-yellow'],new:['не в учёте','']};
const day=(v:string|null)=>v?new Date(v).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}):'';
type CarrierView='all'|'wait'|'done'|'off';
const carrierViews:[CarrierView,string][]=[['all','Все пакеты'],['wait','Ждут сбора'],['done','Приняты'],['off','Отключённые']];
const carrierState=(r:SourceScreenRow):Exclude<CarrierView,'all'>=>r.state==='revoked'||r.state==='disabled'?'off':r.last_collect_at?'done':'wait';

export function PortablePanel({csrf,tenant,sources,onChanged,onExpired,onOpenReconcile,onOpenAsset}:{csrf:string;tenant:string;sources:Source[];onChanged:()=>void;onExpired:()=>void;onOpenReconcile?:()=>void;onOpenAsset?:(uid:string)=>void}){
 const [step,setStep]=useState<Step>(1),[scopes,setScopes]=useState<PortableScope[]>([]),[scope,setScope]=useState(''),[initText,setInitText]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[note,setNote]=useState<string|null>(null);
 const [source,setSource]=useState(''),[file,setFile]=useState<File|null>(null),[report,setReport]=useState<PortableReport|null>(null),[enc,setEnc]=useState<PortableEncryption|null>(null),[encOK,setEncOK]=useState(false);
 const [rows,setRows]=useState<SourceScreenRow[]>([]),[reload,setReload]=useState(0),[cview,setCview]=useState<CarrierView>('all'),[q,setQ]=useState(''),[site,setSite]=useState('');
 const [hosts,setHosts]=useState<PortableDiscoveryHost[]|null>(null),[oc,setOc]=useState<Outcome>('all');
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 useEffect(()=>{api.portableScopes().then(p=>{setScopes(p.items);setEnc(p.encryption);setEncOK(p.encryption_available);if(p.items[0])setScope(p.items[0].scope_id)}).catch(fail)},[]);
 useEffect(()=>{api.sourcesScreen({kind:'portable'}).then(p=>setRows(p.items)).catch(fail)},[reload]);
 useEffect(()=>{setHosts(null);setOc('all');if(!source)return;api.portableDiscovery(source).then(p=>setHosts(p.hosts)).catch(fail)},[source,reload]);
 const chosen=scopes.find(s=>s.scope_id===scope);
 const args=chosen?`--tenant ${tenant} --site ${chosen.site_id} --scope ${chosen.scope_id}`+(enc?` --center-key ${enc.public_key}`:''):'';
 // C52.04: строка подготовки для мастера на носителе — те же значения, что в командах (без секретов)
 const prep=chosen?'takt-portable:v1:'+b64url(JSON.stringify({tenant,site:chosen.site_id,scope:chosen.scope_id,...(enc?{center_key:enc.public_key}:{}),site_name:chosen.site_name,scope_name:chosen.namespace})):'';
 const parsed=parseInit(initText);const ready=!!(parsed.site_id&&parsed.scope_id&&parsed.source_id&&parsed.generation_id&&parsed.public_key);
 const portables=sources.filter(s=>s.source_kind==='portable');
 const rowOf=(id:string)=>rows.find(r=>r.source_id===id);
 const carrierName=(id:string)=>rowOf(id)?.name||id.slice(0,8)+'…';
 const changed=()=>{setReload(x=>x+1);onChanged()};
 async function register(){setBusy(true);setError(null);setNote(null);try{const r=await api.registerPortable(csrf,{site_id:parsed.site_id!,scope_id:parsed.scope_id!,source_id:parsed.source_id!,generation_id:parsed.generation_id!,public_key:parsed.public_key!});setNote('Источник зарегистрирован: '+r.source_id.slice(0,8)+'… Соберите пакет на ПК и загрузите архив.');setSource(r.source_id);setInitText('');setStep(3);changed()}catch(e){fail(e)}finally{setBusy(false)}}
 async function encrypt(){if(!confirm('Включить шифрование пакетов ключом центра? Выключить его потом нельзя.'))return;setBusy(true);setError(null);try{setEnc(await api.enablePortableEncryption(csrf));setNote('Шифрование включено: строка подготовки содержит ключ центра. Пакеты читаются только центром.')}catch(e){fail(e)}finally{setBusy(false)}}
 function pick(f:File|null){setFile(f);setReport(null);setError(null);setNote(null)}
 async function upload(){if(!file||!source)return;setBusy(true);setError(null);setReport(null);try{setReport(await api.importPortable(csrf,source,file));setStep(4);changed()}catch(e){fail(e)}finally{setBusy(false)}}
 const disp=(k:string)=>report?report.records.filter(r=>r.disposition===k).length:0;
 const rejected=report?[...new Set(report.records.filter(x=>x.disposition==='rejected'&&x.reason_code).map(x=>x.reason_code as string))]:[];
 const byOc=useMemo(()=>{const c={updated:0,new:0,review:0};for(const h of hosts??[])c[hostOutcome(h)]++;return c},[hosts]);
 const shownHosts=(hosts??[]).filter(h=>oc==='all'||hostOutcome(h)===oc);
 const sites=[...new Set(rows.map(r=>r.site_name).filter(Boolean))].sort();
 const ql=q.trim().toLowerCase();
 const list=rows.filter(r=>(cview==='all'||carrierState(r)===cview)&&(!site||r.site_name===site)&&(!ql||(r.name+' '+r.site_name+' '+r.source_id).toLowerCase().includes(ql)))
  .sort((a,b)=>(b.last_collect_at??b.last_contact_at??'').localeCompare(a.last_collect_at??a.last_contact_at??''));
 const done=(k:Step)=>k<step||(k===4&&!!report);
 const commands=chosen?<details className="cmds"><summary>Без мастера — команды для носителя (Linux и Windows)</summary><pre className="mono cmd">{`./surveyscan-portable init --state ./ss-portable ${args}\n./surveyscan-portable collect --state ./ss-portable --out ./ss-portable-audit.zip`}</pre><pre className="mono cmd">{`.\\surveyscan-portable.exe init --state .\\ss-portable ${args}\n.\\surveyscan-portable.exe collect --state .\\ss-portable --out .\\ss-portable-audit.zip`}</pre></details>:null;
 const total=Math.max(report?.discovery?.hosts??0,hosts?.length??0,report?.records.length??0);
 return <div className="mk pa portable-page">
  <div className="ttl"><h1>Автономный аудит <small>{n(rows.length)} {plural(rows.length,'носитель','носителя','носителей')}</small></h1></div>
  <div className="body"><div className="content">
   <div className="pa-steps" role="tablist" aria-label="Шаги автономного аудита">{stepDef.map(([k,t,d])=><button key={k} role="tab" aria-selected={step===k} className={(step===k?'on':'')+(done(k)&&step!==k?' done':'')} onClick={()=>setStep(k)}><span className="num">{done(k)&&step!==k?'✓':k}</span><span><b>{t}</b><small>{d}</small></span></button>)}</div>
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}{note?<div className="map-notice ok" role="status">{note}</div>:null}
   {step===1?<section className="card"><h3>Подготовить пакет<span className="sp"/><small className="muted">шаг 1 из 4</small></h3><div className="pa-grid">
    <div><div className="lbl">Площадка и сегмент</div><Drop block variant="inp" aria="Площадка и сегмент" label={chosen?chosen.site_name+' · '+chosen.namespace:'нет сегментов'} value={scope} options={scopes.map(s=>[s.scope_id,s.site_name+' · '+s.namespace] as [string,string])} onChange={setScope}/></div>
    <div style={{gridColumn:'span 2'}}><div className="lbl">Строка подготовки · вставить в мастер на носителе (секретов нет)</div><textarea id="prep-line" className="inp mono pa-prep" aria-label="Строка подготовки носителя" readOnly rows={1} value={prep} onFocus={e=>e.currentTarget.select()}/></div>
    <label className="pa-tgl"><input type="checkbox" role="switch" checked={!!enc} disabled={!!enc||!encOK||busy} onChange={()=>void encrypt()}/> Шифровать пакет ключом центра{!enc&&!encOK?<small className="muted"> — недоступно: нет хранилища секретов</small>:null}</label>
    <div className="muted">Программа носителя — <span className="mono">surveyscan-portable</span>: «Источники → Установка», без установки на ПК</div>
    <div className="pa-act"><button className="btn" disabled={!prep} onClick={()=>void copyPrep(prep).then(ok=>setNote(ok?'Строка подготовки скопирована.':'Браузер не дал доступ к буферу обмена: строка выделена — нажмите Ctrl+C.'))}>Копировать строку</button><button className="btn p" onClick={()=>setStep(2)}>Готово, перейти к сбору</button></div>
   </div>{commands?<div className="pad13">{commands}</div>:null}</section>:null}
   {step===2?<section className="card"><h3>Собрать<span className="sp"/><small className="muted">шаг 2 из 4</small></h3><div className="pad13 pa-col">
    <p className="muted" style={{margin:0}}>На ПК запустите программу с носителя (от администратора), вставьте строку подготовки — мастер выполнит init и сбор (1–3 минуты), результат — подписанный архив. Вывод init вставьте ниже: центр запомнит открытый ключ носителя, ключ подписи остаётся на носителе.</p>
    <textarea aria-label="Вывод init" className="inp mono" rows={5} value={initText} onChange={e=>setInitText(e.target.value)} placeholder={'tenant_id=…\nsite_id=…\nscope_id=…\nsource_id=…\ngeneration_id=…\nkey_id=…\npublic_key=…'}/>
    {initText&&!ready?<p className="muted" style={{margin:0}}>Не хватает строк: {['site_id','scope_id','source_id','generation_id','public_key'].filter(k=>!parsed[k as keyof Parsed]).join(', ')}</p>:null}
    <div className="pa-act"><button className="btn" onClick={()=>setStep(3)}>Носитель уже зарегистрирован</button><button className="btn p" disabled={!ready||busy} onClick={()=>void register()}>Зарегистрировать источник</button></div>{commands}</div></section>:null}
   {step===3||step===4?<div className={step===4?'pa-two':''}>
    <section className="card"><h3>Загрузить{step===3?<><span className="sp"/><small className="muted">шаг 3 из 4</small></>:null}</h3><div className="pad13 pa-col">
     {step===3?<div><div className="lbl">Носитель</div><Drop block variant="inp" aria="Носитель" label={source?carrierName(source):'выберите…'} value={source} options={[['','выберите…'],...portables.map(s=>[s.source_id,carrierName(s.source_id)] as [string,string])]} onChange={v=>{setSource(v);setReport(null)}}/></div>:null}
     <label className="dropzone" onDragOver={e=>e.preventDefault()} onDrop={e=>{e.preventDefault();pick(e.dataTransfer.files?.[0]??null)}}><span>Перетащите архив аудита (.zip) или <u>выберите файл</u></span><input className="visually-hidden" aria-label="Файл пакета" type="file" accept=".zip,application/zip" onChange={e=>{pick(e.target.files?.[0]??null);e.target.value=''}}/></label>
     {file?<div className="pa-file"><span>{file.name}</span>{report?<span><span className={'hdot '+(rejected.length?'h-red':'h-green')}/> загружен · {rejected.length?'отклонено: '+rejected.map(c=>rejectText[c]??c).join(', '):'подпись верна · принято: '+disp('applied')}{report.encrypted?' · был зашифрован':''}</span>:<span className="muted">{busy?'загружается…':'не загружен'}</span>}</div>:null}
     {step===3?<div className="pa-act"><small className="muted">Проверяется подпись носителя; повтор того же архива не создаёт дубль</small><button className="btn p" disabled={!file||!source||busy} onClick={()=>void upload()}>{busy?'Загружаем…':'Загрузить и импортировать'}</button></div>:null}
     {report&&!report.complete?<p className="muted" style={{margin:0}}>Обработка не завершена: осталось {report.remaining}.</p>:null}
    </div></section>
    {step===4?<section className="card"><h3>Результат · {source?carrierName(source):'—'}{source&&rowOf(source)?.last_collect_at?' · '+day(rowOf(source)!.last_collect_at):''}</h3>{source?<table className="pa-kv"><tbody>
     <tr><td>Устройств найдено</td><td>{n(total)}</td></tr><tr><td>Обновлено в реестре</td><td>{n(report?disp('applied'):byOc.updated)}</td></tr>
     <tr><td>Новые, не в учёте</td><td>{n(byOc.new)}</td></tr><tr><td>Передано в «Сверку»</td><td>{n(report?disp('recorded_pending_resolution'):byOc.review)}</td></tr><tr><td>Отклонено</td><td>{n(disp('rejected'))}</td></tr>
    </tbody></table>:<p className="muted pad13">Выберите носитель в таблице ниже или загрузите архив.</p>}</section>:null}
   </div>:null}
   {step===4&&source?<>
    <div className="toolbar">{([['all','Все',hosts?.length??0],['updated','Обновлены',byOc.updated],['new','Не в учёте',byOc.new],['review','В сверке',byOc.review]] as [Outcome,string,number][]).map(([k,l,c])=><button key={k} className={'chip sm'+(oc===k?' on':'')} aria-pressed={oc===k} onClick={()=>setOc(k)}>{l} <b>{n(c)}</b></button>)}</div>
    <div className="card"><table><thead><tr><th>Адрес</th><th>Тип / ОС</th><th>Порты</th><th>Исход</th><th>Причина</th></tr></thead><tbody>
     {shownHosts.map(h=>{const o=hostOutcome(h);const [t,c]=outcomeView[o];return <tr key={h.ip} className={h.asset_uid&&onOpenAsset?'click':''} onClick={()=>h.asset_uid&&onOpenAsset?.(h.asset_uid)}><td className="mono">{h.ip}</td><td>{kindName[h.kind]??h.kind}</td><td>{h.ports.join(' ')||'—'}</td><td>{c?<span className={'hdot '+c}/>:null} <span className={c?'':'muted'}>{t}</span></td><td className="muted">{h.reason==='LOCAL_HOST'?'этот ПК — собран локально':o==='new'?(outcomeName[h.outcome]??h.outcome)+(h.reason?' · '+h.reason:''):h.profile??''}</td></tr>})}
    </tbody></table>{hosts&&!shownHosts.length?<p className="muted pad13">{hosts.length?'Нет устройств с таким исходом.':'Устройств нет: пакет без обнаружения подсети собирает только этот ПК.'}</p>:null}</div>
    <div className="pa-act" style={{justifyContent:'flex-start'}}>{onOpenReconcile?<button className="btn" onClick={onOpenReconcile}>Открыть в «Сверке»</button>:null}</div>
   </>:null}
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+(carrierViews.find(v=>v[0]===cview)?.[1]??'')} value={cview} options={carrierViews} onChange={setCview}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск носителей" placeholder="Носитель, площадка" value={q} onChange={e=>setQ(e.target.value)}/>
     <button className="btn" onClick={()=>{setStep(1);setSource('');setReport(null);setFile(null);setNote(null)}}>+ Новый пакет</button>
    </div>
    <div className="toolbar"><Drop variant="chip" aria="Площадка" label={'Площадка: '+(site||'все')} value={site} options={[['','все'],...sites.map(x=>[x,x] as [string,string])]} onChange={setSite}/>{site||q||cview!=='all'?<button className="btn s" style={{border:0,background:'none',color:'var(--muted)'}} onClick={()=>{setSite('');setQ('');setCview('all')}}>Сбросить</button>:null}</div>
   </div>
   <div className="card"><table><thead><tr><th>Носитель</th><th>Площадка</th><th>Собрано</th><th>Результат</th><th>Связь</th></tr></thead><tbody>
    {list.map(r=>{const st=carrierState(r);return <tr key={r.source_id} className={'click'+(r.source_id===source?' sel':'')} onClick={()=>{setSource(r.source_id);setReport(null);setFile(null);setStep(st==='wait'?3:4)}}>
     <td>{r.name||<span className="mono">{r.source_id.slice(0,8)}…</span>}</td><td>{r.site_name||'—'}</td>
     <td>{r.last_collect_at?day(r.last_collect_at)+' · '+n(r.hosts)+' '+plural(r.hosts,'устройство','устройства','устройств'):<span className="muted">{r.last_contact_at?'подготовлен '+day(r.last_contact_at):'подготовлен'}</span>}</td>
     <td>{st==='done'?<><span className="hdot h-green"/> принято</>:st==='off'?<span style={{color:'var(--bad)'}}><span className="hdot h-red"/> отключён</span>:<span className="muted">ждёт сбора</span>}</td>
     <td className="muted">{r.last_contact_at?new Date(r.last_contact_at).toLocaleString('ru-RU'):'—'}</td></tr>})}
   </tbody></table>{!list.length?<p className="muted pad13">{rows.length?'Ничего не найдено.':'Носителей нет — подготовьте пакет (шаг 1).'}</p>:null}</div>
  </div></div>
 </div>;
}

const outcomeName:Record<string,string>={collected:'собран',no_access:'доступа нет',no_profile:'нет профиля учётки',unreachable:'недоступен',skipped:'пропущен аудитором'};
const kindName:Record<string,string>={linux_ssh:'Linux (SSH)',windows_winrm:'Windows (WinRM)',network_snmp:'сетевое устройство',unknown:'не определён'};
