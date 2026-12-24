import {matchCollector} from './install_collector';
import {useEffect,useMemo,useState} from 'react';
import {Th,n} from './mk';
import {api,c58,ApiError,errorMessage,type C58Collector,type CollectCredential,type Segment,type InstallerList,type PortableScope,type RegistrationCode,type RemoteCheck,type RemoteInstall,type Source} from './api';
import {Drawer} from './discovery';
import {DownloadsPanel,InstallPanel,installProblem} from './install';

// 16.12 (макеты 49–50, приняты пользователем): «Источники → Установка». Карточки «Установить удалённо» (последняя
// установка, идёт сейчас) и «Файлы установки», таблица «Коды регистрации». Панель «Установить удалённо»: агент или
// коллектор, WinRM / SSH, адреса и диапазоны, администратор, пароль (не сохраняется), площадка; «Установить · N» и
// «Проверить доступ». Ход пакета (макет 50): шаги подключение → копирование → установка службы → регистрация →
// первый сбор, фильтры по состоянию, «Повторить для ошибок» (панель с адресами ошибок; пароль — заново), «Остановить».
const plural=(x:number,one:string,few:string,many:string)=>{const m=x%10,h=x%100;return m===1&&h!==11?one:m>=2&&m<=4&&(h<12||h>14)?few:many};
const p2=(v:number)=>String(v).padStart(2,'0');
const hm=(v:string)=>{const d=new Date(v);return p2(d.getHours())+':'+p2(d.getMinutes())};
const when=(v:string)=>{const d=new Date(v),now=new Date();return (d.toDateString()===now.toDateString()?'сегодня':p2(d.getDate())+'.'+p2(d.getMonth()+1))+' '+hm(v)};
const ipNum=(s:string)=>{const m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);if(!m)return -1;const p=m.slice(1).map(Number);return p.some(x=>x>255)?-1:((p[0]*256+p[1])*256+p[2])*256+p[3]};
const ipStr=(v:number)=>[v>>>24,(v>>>16)&255,(v>>>8)&255,v&255].join('.');

// expand — адреса и диапазоны как на сервере (10.10.4.60-10.10.4.69 или 10.10.4.60-69); null — ошибка или больше 64.
export function expand(text:string):string[]|null{
 const out:string[]=[];
 for(const f of text.split(/[\s,;]+/).filter(Boolean)){
  const [a,b]=f.split('-',2),from=ipNum(a);if(from<0)return null;
  let to=from;if(b!==undefined){to=ipNum(b.includes('.')?b:a.slice(0,a.lastIndexOf('.')+1)+b);if(to<from)return null}
  for(let x=from;x<=to;x++){const s=ipStr(x);if(!out.includes(s))out.push(s);if(out.length>64)return null}
 }
 return out.length?out:null;
}

type Batch={id:string;items:RemoteInstall[];at:string;component:RemoteInstall['component'];kind:RemoteInstall['kind'];site:string;done:number;failed:number;running:number};
const batches=(items:RemoteInstall[]):Batch[]=>{const m=new Map<string,RemoteInstall[]>();for(const x of items){const k=x.batch_id||x.install_id;m.set(k,[...(m.get(k)??[]),x])}
 return [...m.entries()].map(([id,xs])=>({id,items:xs,at:xs.reduce((a,x)=>x.requested_at<a?x.requested_at:a,xs[0].requested_at),component:xs[0].component,kind:xs[0].kind,site:xs[0].site_name,done:xs.filter(x=>x.state==='done').length,failed:xs.filter(x=>x.state==='failed').length,running:xs.filter(x=>x.state==='running').length}))
  .sort((a,b)=>a.at<b.at?1:a.at>b.at?-1:0)};

const kindName={ssh:'SSH',winrm:'WinRM',smb:'SMB'},kindPort={ssh:22,winrm:5986,smb:445};
type Seg='done'|'cur'|'bad'|'';
const stepIdx:Record<string,number>={prepare:0,connect:0,check:0,download:1,upload:1,install:2,installed:3,verify:3,verified:4};
// progress — пять отрезков «Хода» и текст состояния строки (макет 50)
function progress(x:RemoteInstall):{segs:Seg[];text:string;cls:''|'ok'|'bad'|'muted';group:'done'|'running'|'failed'|'queued'}{
 const segs=(k:number,last:Seg):Seg[]=>[0,1,2,3,4].map(i=>i<k?'done':i===k?last:'');
 if(x.state==='done')return x.first_collect_at?{segs:segs(5,''),text:'установлен · первый сбор '+hm(x.first_collect_at),cls:'ok',group:'done'}:{segs:segs(4,'cur'),text:'установлен · ждём первый сбор',cls:'ok',group:'done'};
 if(x.state==='failed'){const p=x.problem??'failed';
  const text=p==='host_unreachable'?'нет доступа по '+kindName[x.kind]+' ('+x.port+')':p==='not_admin'||p==='install_failed'&&x.kind==='ssh'?'недостаточно прав':p==='auth_failed'?'учётка отклонена':installProblem(p);
  return {segs:p==='stopped'||p==='center_interrupted'&&x.step==='queued'?segs(-1,''):segs(stepIdx[x.step??'']??0,'bad'),text,cls:p==='stopped'?'muted':'bad',group:'failed'}}
 if(!x.step||x.step==='queued')return {segs:segs(-1,''),text:'в очереди',cls:'muted',group:'queued'};
 const k=stepIdx[x.step]??0;
 return {segs:segs(k,'cur'),text:['подключение','копирование файла','установка службы','регистрация по коду','первый сбор'][k],cls:'',group:'running'};
}
const segColor:Record<Seg,string>={done:'var(--ok)',cur:'var(--blue)',bad:'var(--bad)','':'#E9EDF2'};
const Bars=({s}:{s:Seg[]})=><span style={{display:'inline-flex',gap:6}} aria-hidden="true">{s.map((c,i)=><i key={i} style={{width:26,height:5,borderRadius:3,background:segColor[c]}}/>)}</span>;

const fileRows:[string,(f:InstallerList['files'][number])=>boolean][]=[['Агент Windows',f=>f.component==='agent'&&f.os==='windows'],['Агент Linux',f=>f.component==='agent'&&f.os==='linux'],['Коллектор',f=>f.component==='collector'],['Автономный аудит',f=>f.component==='portable']];

export function InstallPage({tabs,csrf,sources,seed,onSeedUsed,onExpired}:{tabs:React.ReactNode;csrf:string;sources:Source[];seed?:{site:string;n:number;addresses?:string;kind?:'ssh'|'winrm'}|null;onSeedUsed?:()=>void;onExpired:()=>void}){
 const [items,setItems]=useState<RemoteInstall[]|null>(null),[codes,setCodes]=useState<RegistrationCode[]>([]),[files,setFiles]=useState<InstallerList|null>(null),[sites,setSites]=useState<PortableScope[]>([]);
 const [error,setError]=useState<unknown>(null),[tick,setTick]=useState(0),[panel,setPanel]=useState<{addresses:string;component?:RemoteInstall['component'];kind?:RemoteInstall['kind'];site?:string}|null>(null),[open,setOpen]=useState(''),[drawer,setDrawer]=useState<''|'files'|'codes'>(''),[note,setNote]=useState('');
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 useEffect(()=>{if(seed){setPanel({addresses:seed.addresses??'',component:seed.addresses?'agent':'collector',kind:seed.kind,site:seed.site});onSeedUsed?.()}},[seed?.n]); // №233: из «Обнаружения» — агент на выбранные адреса; семя одноразовое
 useEffect(()=>{api.remoteInstalls().then(p=>{setItems(p.items);setError(null)}).catch(fail)},[tick]);
 useEffect(()=>{api.registrationCodes().then(p=>setCodes(p.items)).catch(fail);api.installers().then(setFiles).catch(()=>undefined);api.portableScopes().then(p=>setSites([...new Map(p.items.map(s=>[s.site_id,s])).values()])).catch(()=>undefined)},[tick===0,drawer]);
 const list=useMemo(()=>batches(items??[]),[items]);
 const running=list.some(b=>b.running>0);
 useEffect(()=>{if(!running)return;const t=setTimeout(()=>setTick(x=>x+1),3000);return()=>clearTimeout(t)},[running,items]);
 const siteName=(id:string)=>sites.find(s=>s.site_id===id)?.site_name??'—';
 const last=list[0],live=list.filter(b=>b.running>0);
 const cur=list.find(b=>b.id===open);
 return <div className="mk plat">
  {tabs}
  <div className="body"><div className="content">
   {error?<div className="err" role="alert">{errorMessage(error)}</div>:null}
   {note?<div className="notice" role="status">{note}</div>:null}
   {cur?<BatchView b={cur} csrf={csrf} onError={fail} onBack={()=>setOpen('')} onRetry={xs=>setPanel({addresses:xs.join('\n'),component:cur.component,kind:cur.kind,site:cur.items[0].site_id})} onStopped={m=>{setNote(m);setTick(x=>x+1)}}/>:<>
   <div style={{display:'grid',gridTemplateColumns:'minmax(0,1.35fr) minmax(0,1fr)',gap:14}}>
    <div className="card" aria-label="Удалённая установка">
     <h3>Установить удалённо<span className="r" style={{display:'flex',alignItems:'center',gap:10}}>агент или коллектор по SSH / WinRM<button className="btn" style={{color:'var(--blue)',borderColor:'var(--blue)'}} onClick={()=>setPanel({addresses:''})}>Установить удалённо…</button></span></h3>
     <div className="lst">
      <div className={last?'click':''} role={last?'button':undefined} tabIndex={last?0:undefined} onClick={()=>last&&setOpen(last.id)} style={last?{cursor:'pointer'}:undefined}>Последняя установка<b>{last?when(last.at)+' · '+n(last.items.length)+' '+plural(last.items.length,'хост','хоста','хостов')+' · '+n(last.done)+' успешно':'ещё не было'}</b></div>
      <div className={live.length?'click':''} role={live.length?'button':undefined} tabIndex={live.length?0:undefined} onClick={()=>live[0]&&setOpen(live[0].id)} style={live.length?{cursor:'pointer'}:undefined}>Идёт сейчас<b>{live.length?n(live.length)+' '+plural(live.length,'задание','задания','заданий'):'нет'}</b></div>
     </div>
    </div>
    <div className="card" aria-label="Сводка файлов установки">
     <h3>Файлы установки<span className="r">{files?.release_version?'выпуск '+files.release_version:files&&!files.available?'нет в выпуске':''}</span></h3>
     <div className="lst">{fileRows.map(([label,f])=>{const k=files?.files.filter(f).length??0;return <div key={label} role="button" tabIndex={0} style={{cursor:'pointer'}} onClick={()=>setDrawer('files')}>{label}<b>{k?n(k)+' '+plural(k,'файл','файла','файлов'):'—'}</b></div>})}</div>
    </div>
   </div>
   <div className="card" aria-label="Сводка кодов регистрации">
    <h3>Коды регистрации<span className="r"><button className="btn" onClick={()=>setDrawer('codes')}>Новый код…</button></span></h3>
    <table><thead><tr><Th label="Код"/><Th label="Вид"/><Th label="Площадка"/><Th label="Установок"/></tr></thead><tbody>
     {codes.filter(c=>c.state==='active'||c.used>0).slice(0,50).map(c=><tr key={c.code_id} className={c.state==='active'?'':'muted'}><td>{c.comment||'код '+c.code_id.slice(0,8)}{c.state!=='active'?<span className="muted"> · {c.state==='exhausted'?'исчерпан':c.state==='expired'?'истёк':'отозван'}</span>:null}</td><td>{c.source_kind==='agent'?'агент':'коллектор'}</td><td>{siteName(c.site_id)}</td><td>{n(c.used)} из {n(c.max_uses)}</td></tr>)}
     {!codes.length?<tr className="empty-row"><td colSpan={4}>Кодов пока нет: «Новый код…» или «Установить удалённо…» (код создаётся сам)</td></tr>:null}
    </tbody></table>
   </div></>}
  </div></div>
  {panel?<RemoteSide key={panel.addresses+panel.site+(panel.kind??'')} init={panel} csrf={csrf} sites={sites} onClose={()=>setPanel(null)} onError={fail} onStarted={(id,count)=>{setPanel(null);setNote('Установка запущена: '+n(count)+' '+plural(count,'адрес','адреса','адресов')+'. Введённый пароль в центре не сохраняется.');setOpen(id);setTick(x=>x+1)}}/>:null}
  {drawer==='files'?<Drawer eyebrow="Установка" title="Файлы установки" onClose={()=>setDrawer('')}><DownloadsPanel onExpired={onExpired}/></Drawer>:null}
  {drawer==='codes'?<Drawer eyebrow="Установка" title="Коды регистрации" onClose={()=>setDrawer('')}><InstallPanel embedded csrf={csrf} sources={sources} onExpired={onExpired}/></Drawer>:null}
 </div>;
}

type Filter='all'|'done'|'running'|'failed'|'queued';
function BatchView({b,csrf,onError,onBack,onRetry,onStopped}:{b:Batch;csrf:string;onError:(e:unknown)=>void;onBack:()=>void;onRetry:(addresses:string[])=>void;onStopped:(m:string)=>void}){
 const [f,setF]=useState<Filter>('all'),[sort,setSort]=useState('state'),[desc,setDesc]=useState(true),[busy,setBusy]=useState(false);
 const rows=b.items.map(x=>({x,p:progress(x)}));
 const count=(g:Filter)=>g==='all'?rows.length:rows.filter(r=>r.p.group===g).length;
 const rank={failed:3,running:2,queued:1,done:0};
 const ipKey=(a:string)=>a.split('.').map(v=>v.padStart(3,'0')).join('.');
 const shown=rows.filter(r=>f==='all'||r.p.group===f).sort((a,c)=>{const k=(r:typeof a)=>sort==='addr'?ipKey(r.x.address):sort==='host'?(r.x.host??'~'):rank[r.p.group]+':'+ipKey(r.x.address);const x=k(a),y=k(c);const v=x<y?-1:x>y?1:0;return sort==='state'?(desc?-v:v)*(rank[a.p.group]===rank[c.p.group]?-1:1):desc?-v:v});
 const onSort=(k:string)=>{if(k===sort)setDesc(!desc);else{setSort(k);setDesc(k==='state')}};
 const pill=(g:Filter,label:string,color?:string)=><button key={g} className={'kpi'+(f===g?' on':'')} style={{borderRadius:999}} onClick={()=>setF(f===g&&g!=='all'?'all':g)}>{label} <b style={{color:color&&count(g)?color:undefined}}>{n(count(g))}</b></button>;
 const failed=rows.filter(r=>r.p.group==='failed'&&r.x.problem!=='stopped').map(r=>r.x.address);
 const queued=count('queued');
 return <>
  <div className="card" aria-label="Пакет установки"><h3 style={{borderBottom:0}}>
   <button className="a" aria-label="К установке" onClick={onBack} style={{color:'var(--muted)'}}>←</button>
   Установка {b.component==='agent'?'агента':'коллектора'} · {kindName[b.kind]} · {b.site||'—'}
   <span style={{fontWeight:400,color:'var(--muted)',fontSize:12.5}}>начата {when(b.at)} · {n(b.items.length)} {plural(b.items.length,'хост','хоста','хостов')}</span>
   <span className="r">Шаги: подключение → копирование → установка службы → регистрация → первый сбор</span></h3></div>
  <div className="kpis" role="toolbar" aria-label="Состояние установок" style={{padding:0,background:'none',border:0}}>{pill('all','Все')}{pill('done','Установлено')}{pill('running','Идёт')}{pill('failed','Ошибка','var(--bad)')}{pill('queued','В очереди')}</div>
  <div className="card" style={{overflow:'hidden'}}><table aria-label="Ход установки"><thead><tr><Th k="addr" label="Адрес" {...{sort,desc,onSort}}/><Th k="host" label="Хост" {...{sort,desc,onSort}}/><Th label="Ход"/><Th k="state" label="Состояние" {...{sort,desc,onSort}}/></tr></thead><tbody>
   {shown.map(({x,p})=><tr key={x.install_id}><td className="mono">{x.address}</td><td>{x.host??'—'}</td><td><Bars s={p.segs}/></td>
    <td title={x.problem?installProblem(x.problem):undefined} style={{color:p.cls==='bad'?'var(--bad)':p.cls==='muted'?'var(--muted)':undefined}}>{p.cls==='ok'||p.cls==='bad'?<i className="dot" style={{background:p.cls==='ok'?'var(--ok)':'var(--bad)'}}/>:<i className="dot" style={{background:'transparent'}}/>}{p.text}</td></tr>)}
   {!shown.length?<tr className="empty-row"><td colSpan={4}>Нет установок с таким состоянием</td></tr>:null}
  </tbody></table></div>
  <div style={{display:'flex',gap:8}}>
   <button className="btn" disabled={!failed.length} onClick={()=>onRetry(failed)}>Повторить для ошибок</button>
   <button className="btn" disabled={busy||!queued} onClick={()=>{setBusy(true);api.stopRemoteBatch(csrf,b.id).then(r=>onStopped('Остановлено: '+n(r.stopped)+' в очереди; начатые установки завершатся')).catch(onError).finally(()=>setBusy(false))}}>Остановить</button>
  </div>
 </>;
}

function RemoteSide({init,csrf,sites,onClose,onError,onStarted}:{init:{addresses:string;component?:RemoteInstall['component'];kind?:RemoteInstall['kind'];site?:string};csrf:string;sites:PortableScope[];onClose:()=>void;onError:(e:unknown)=>void;onStarted:(batch:string,count:number)=>void}){
 const [component,setComponent]=useState<RemoteInstall['component']>(init.component??'agent'),[kind,setKind]=useState<RemoteInstall['kind']>(init.kind??'winrm'),[addresses,setAddresses]=useState(init.addresses);
 const [user,setUser]=useState(''),[password,setPassword]=useState(''),[useKey,setUseKey]=useState(false),[key,setKey]=useState('');
 const [creds,setCreds]=useState<CollectCredential[]>([]),[cred,setCred]=useState(''),[allowDC,setAllowDC]=useState(false); // №276
 const [scope,setScope]=useState(init.site??''),[manual,setManual]=useState('');
 const [custom,setCustom]=useState<{id:string;url:string}|null>(null);
 const [busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null),[checks,setChecks]=useState<RemoteCheck[]|null>(null);
 const [cols,setCols]=useState<C58Collector[]|null>(null),[nets,setNets]=useState<Segment[]|null>(null);
 const [colError,setColError]=useState(false),[netError,setNetError]=useState(false);
 const [centerURL,setCenterURL]=useState(''),[centerEdit,setCenterEdit]=useState<string|null>(null);
 useEffect(()=>{
  c58.collectors().then(p=>{setCols(p.items);if(p.total>p.items.length)setNetError(true)}).catch(()=>setColError(true));
  c58.segments().then(p=>{if(p.total>p.items.length)setNetError(true);else setNets(p.items)}).catch(()=>setNetError(true));
  api.collectCredentials().then(p=>setCreds(p.items.filter(c=>c.active&&c.purpose==='install'))).catch(()=>{});
  api.registrationCodes().then(p=>setCenterURL(p.center_url??'')).catch(()=>{});
 },[]);
 const list=useMemo(()=>expand(addresses),[addresses]),count=list?.length??0;
 const active=useMemo(()=>(cols??[]).filter(c=>c.state==='active'&&sites.some(s=>s.site_id===c.site_id)),[cols,sites]);
 const auto=useMemo(()=>!list||!cols||!nets||netError?null:matchCollector(list,nets,active,scope),[list,cols,nets,netError,active,scope]);
 const chosen=active.find(c=>c.collector_id===(manual||auto?.id)&&(!scope||c.site_id===scope));
 const site=scope||(component==='agent'?chosen?.site_id||active[0]?.site_id:'')||sites[0]?.site_id||'';
 const collectors=active.filter(c=>c.site_id===site);
 const otherSites=[...new Map(active.filter(c=>c.site_id!==site).map(c=>[c.site_id,c.site_name])).entries()];
 const collector=chosen?.collector_id??'';
 const url=component==='collector'?centerEdit??(centerURL||location.origin):
  custom&&custom.id===collector?custom.url:chosen?.address?'https://'+chosen.address+':8443':'';
 function chooseSite(id:string){
  setScope(id);setCustom(null);
  const local=active.filter(c=>c.site_id===id);
  setManual(id&&local.length===1?local[0].collector_id:'');
 }
 useEffect(()=>{setChecks(null)},[component,site,collector,url,kind,cred]);
 useEffect(()=>{setCred('');setAllowDC(false);if(kind!=='ssh')setUseKey(false)},[kind]);
 const body=()=>({component,site_id:site,collector_source_id:component==='agent'?collector:undefined,addresses:list??[],method:kind,port:kindPort[kind],...(cred?{credential_id:cred}:{username:user.trim(),...(useKey?{private_key:key}:{password})}),...(kind!=='ssh'&&allowDC?{allow_domain_controller:true}:{}),register_url:url.trim()});
 const authOk=!!cred||!!user.trim()&&(useKey?!!key.trim():!!password);
 const ok=!!list&&authOk&&!!site&&(component==='collector'||!!collector)&&/^https:\/\//.test(url.trim());
 const go=async(f:()=>Promise<void>)=>{setBusy(true);setErr(null);try{await f()}catch(e){setErr(e);onError(e)}finally{setBusy(false)}};
 const seg=<T extends string>(aria:string,v:T,opts:[T,string][],set:(v:T)=>void)=><div className="seg" role="group" aria-label={aria}>{opts.map(([k,l])=><button key={k} type="button" className={v===k?'on':''} aria-pressed={v===k} onClick={()=>set(k)}>{l}</button>)}</div>;
 const field=(label:React.ReactNode,el:React.ReactNode)=><label style={{display:'flex',flexDirection:'column',gap:5,fontSize:12,color:'var(--text-2)'}}>{label}{el}</label>;
 const saved=creds.filter(c=>c.kind===(kind==='ssh'?'ssh':'winrm')),dcs=checks?.filter(c=>c.domain_controller)??[];
 const badCheck=checks?.filter(c=>!c.ok).length??0;
 return <div className="side-r slide" role="complementary" aria-label="Установить удалённо" style={{width:440}}>
  <div className="dh"><h2>Установить удалённо</h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">агент или коллектор · по WinRM, SMB или SSH</div>
  <form className="card" style={{padding:'12px 14px',display:'flex',flexDirection:'column',gap:12,overflow:'visible'}} autoComplete="off" onSubmit={e=>e.preventDefault()}>
   <div style={{display:'flex',flexDirection:'column',gap:5,fontSize:12,color:'var(--text-2)'}}>Установить{seg('Установить',component,[['agent','Агент'],['collector','Коллектор']],setComponent)}</div>
   <div style={{display:'flex',flexDirection:'column',gap:5,fontSize:12,color:'var(--text-2)'}}>Способ{seg('Способ',kind,[['winrm','WinRM'],['smb','SMB'],['ssh','SSH']],setKind)}</div>
   {field('Адреса · '+(list?n(count):addresses.trim()?'ошибка':'0'),<textarea className="inp mono" rows={4} aria-label="Адреса" value={addresses} onChange={e=>{setAddresses(e.target.value);setChecks(null);setAllowDC(false)}} placeholder={'10.10.4.57\n10.10.4.60-10.10.4.69'} style={{borderColor:addresses.trim()&&!list?'var(--bad)':undefined}}/>)}
   {saved.length?field('Учётка',<select className="inp" aria-label="Учётка" value={cred} onChange={e=>setCred(e.target.value)}>
    <option value="">Ввести вручную</option>
    {saved.map(c=><option key={c.credential_id} value={c.credential_id}>{c.name} · {c.username}</option>)}
   </select>):<div className="muted" style={{fontSize:12}}>Сохранённых учёток «для установки» {kind==='ssh'?'по SSH':'Windows'} нет: их заводят в «Источники → Учётные данные».</div>}
   {cred?null:<>{field('Администратор ('+(kind==='ssh'?'SSH — с sudo':kindName[kind]+' — локальный администратор')+')',<input className="inp" aria-label="Администратор" value={user} onChange={e=>setUser(e.target.value)} autoComplete="off" placeholder={kind==='ssh'?'root или пользователь с sudo':'DOMAIN\\admin'}/>)}
   {useKey?field(<span style={{display:'flex',justifyContent:'space-between'}}>Закрытый ключ SSH · не сохраняется<button type="button" className="a" onClick={()=>setUseKey(false)}>пароль</button></span>,<textarea className="inp mono" rows={4} aria-label="Закрытый ключ SSH" value={key} onChange={e=>setKey(e.target.value)}/>)
    :field(<span style={{display:'flex',justifyContent:'space-between'}}>Пароль · не сохраняется{kind==='ssh'?<button type="button" className="a" onClick={()=>setUseKey(true)}>ключ SSH</button>:null}</span>,<input className="inp" type="password" aria-label="Пароль" value={password} onChange={e=>setPassword(e.target.value)} autoComplete="new-password"/>)}</>}
   {field('Площадка',<select className="inp" aria-label="Площадка" value={site} onChange={e=>chooseSite(e.target.value)}>{sites.map(s=><option key={s.site_id} value={s.site_id}>{s.site_name}</option>)}</select>)}
   {component==='agent'?<>
    {field('Коллектор',<select className="inp" aria-label="Коллектор" value={manual} onChange={e=>{setManual(e.target.value);setCustom(null);setScope('')}}>
     <option value="">Автоматически по IP{!manual&&chosen?' · '+(chosen.name||chosen.address||chosen.collector_id.slice(0,8)):''}</option>
     {active.map(c=><option key={c.collector_id} value={c.collector_id}>{c.site_name} · {c.name||c.collector_id.slice(0,8)} · {c.address||'без адреса'}{c.online?'':' · нет связи'}</option>)}
    </select>)}
    {scope||manual||custom?<button type="button" className="a" onClick={()=>chooseSite('')}>Подобрать по IP на всех площадках</button>:null}
    {colError?<div role="alert">Не удалось загрузить коллекторы. Откройте форму повторно.</div>:
     !manual&&list?<div className="note" role="status">{netError?'Не удалось получить полный список подсетей. Выберите коллектор вручную.':!auto?'Загрузка подсетей…':auto.reason??'Коллектор подобран по подсети.'}</div>:null}
    {cols&&!collectors.length?<div className="note" role="status">На площадке нет активного коллектора — агент регистрируется через коллектор своей площадки.{otherSites.length?<> Коллектор есть: {otherSites.map(([id,name],i)=><span key={id}>{i?', ':''}<button type="button" className="a" onClick={()=>chooseSite(id)}>{name}</button></span>)}</>:' Сначала установите коллектор.'}</div>:null}
    {field('Адрес коллектора',<input className="inp mono" aria-label="Адрес коллектора" value={url} disabled={!chosen} placeholder="https://адрес:8443" onChange={e=>{setManual(collector);setCustom({id:collector,url:e.target.value})}}/>)}
   </>:field('Адрес центра для коллектора'+(centerURL?'':' · центр не знает свой адрес — укажите машинный (TLS) порт'),<input className="inp mono" aria-label="Адрес центра" value={url} onChange={e=>{setCenterEdit(e.target.value);setChecks(null)}} placeholder="https://10.170.108.20:39345"/>)}
   {kind!=='ssh'?<label style={{display:'flex',gap:8,alignItems:'center',fontSize:12.5}}><input type="checkbox" checked={allowDC} onChange={e=>setAllowDC(e.target.checked)}/>Разрешить установку на контроллер домена</label>:null}
  </form>
  {err?<div className="err" role="alert">{err instanceof ApiError&&err.status===409&&err.code!=='CREDENTIAL_NOT_ALLOWED'?'На один из адресов установка уже идёт или в выпуске нет пакетов этого компонента.':errorMessage(err)}</div>:null}
  <div style={{display:'flex',gap:8}}>
   <button className="btn p" disabled={busy||!ok} onClick={()=>void go(async()=>{const r=await api.startRemoteBatch(csrf,body());setPassword('');setKey('');onStarted(r.batch_id,r.count)})}>Установить · {n(count)}</button>
   <button className="btn" disabled={busy||!list||!authOk} onClick={()=>void go(async()=>{setChecks(null);const r=await api.checkRemoteInstall(csrf,body());setChecks(r.items)})}>{busy&&!checks?'Проверка…':'Проверить доступ'}</button>
  </div>
  {dcs.length&&!allowDC?<div className="note" role="alert">{dcs.map(c=>c.address).join(', ')} — {dcs.length>1?'контроллеры':'контроллер'} домена. Установка на {dcs.length>1?'них':'него'} не пойдёт, пока вы не разрешите её отметкой выше.</div>:null}
  {checks?<div className="card" aria-label="Проверка доступа"><h3>Проверка доступа<span className="r">{badCheck?n(badCheck)+' без доступа':'доступ есть на всех'}</span></h3><div className="lst">
   {checks.map(c=><div key={c.address}><span className="mono">{c.address}</span><b style={{color:c.ok?'var(--ok)':'var(--bad)'}}>{c.ok?'доступ есть'+(c.domain_controller?' · контроллер домена':''):c.problem==='host_unreachable'?'нет доступа по '+kindName[kind]+' ('+kindPort[kind]+')':c.problem==='not_admin'?'недостаточно прав':c.problem==='center_unreachable'?'центр '+(url.trim()||centerURL)+' не отвечает с хоста: машинный TLS-порт, брандмауэр':c.problem==='timeout'?'проверка не уложилась в 45 с':installProblem(c.problem)}</b></div>)}
  </div></div>:null}
 </div>;
}
