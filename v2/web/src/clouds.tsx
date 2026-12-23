import {useEffect,useMemo,useState} from 'react';
import {api,ApiError,errorMessage,type CloudAccount,type CloudCheck,type CloudProvider,type CollectCredential,type CollectKind,type PlatformSourceList,type PlatformSourceRow} from './api';
import {useLoad} from './ui';
import {Drop,Th,n,plural,seen,since} from './mk';

// C58.14 (итоговый макет 36 «Источники → Платформы»): все источники платформ — цели коллекторов (vSphere, zVirt,
// Proxmox, Kubernetes, Redfish), облака РФ (Yandex Cloud, VK Cloud, SberCloud; собирает центр) и Active Directory.
// Сводка (платформы, облака, ВМ, ошибки сбора), представление, поиск, «Тип», таблица; по облаку — панель справа:
// подключение (тип, учётные данные, каталоги или проекты, расписание), «Собрано», «Собрать сейчас», «Проверить подключение».

const typeName:Record<PlatformSourceRow['platform'],string>={vsphere:'VMware vSphere',ovirt:'zVirt',proxmox:'Proxmox VE',redfish:'Redfish (BMC)',kubernetes:'Kubernetes',
 yandex_cloud:'Yandex Cloud',vk_cloud:'VK Cloud',sber_cloud:'SberCloud',ad:'Active Directory',kvm:'KVM',hyperv:'Hyper-V'};
const letter:Record<PlatformSourceRow['platform'],string>={vsphere:'V',ovirt:'Z',proxmox:'P',redfish:'R',kubernetes:'K',yandex_cloud:'Y',vk_cloud:'K',sber_cloud:'S',ad:'A',kvm:'K',hyperv:'H'};
const providers:[CloudProvider,string][]=[['yandex_cloud','Yandex Cloud'],['vk_cloud','VK Cloud'],['sber_cloud','SberCloud']];
const schedules:[string,string][]=[['900','каждые 15 мин'],['3600','каждый час'],['21600','каждые 6 ч'],['86400','раз в сутки']];
const scheduleName=(s:number)=>schedules.find(([k])=>Number(k)===s)?.[1]??('каждые '+Math.round(s/60)+' мин');
// причина ошибки сбора — коротко, как в макете («ключ отклонён»)
export function reasonText(code:string|null,provider?:string){
 if(!code)return '';
 if(code==='auth_failed')return provider==='yandex_cloud'?'ключ отклонён':provider==='vk_cloud'||provider==='sber_cloud'?'пароль отклонён':'вход отклонён';
 if(code.startsWith('partial:'))return 'собрано не всё: '+code.slice(8).split(',').map(x=>x.split(':')[0]).join(', ');
 return ({scope_denied:'нет доступа к каталогу',no_scope:'каталоги не заданы',forbidden:'нет прав на чтение',not_found:'не найдено',timeout:'нет ответа',unreachable:'облако недоступно',
  secret_missing:'секрет учётки не найден',secrets_unavailable:'хранилище секретов недоступно',not_kubernetes:'не API Kubernetes',cert_changed:'сертификат сменился'} as Record<string,string>)[code]??code;
}
const lastCell=(r:PlatformSourceRow)=>r.state==='error'?<span className="bad-t"><span className="dot" style={{background:'var(--bad)'}}/>{reasonText(r.error,r.platform)}</span>
 :r.state==='stale'?<span className="warn-t"><span className="dot" style={{background:'#D4A019'}}/>{r.last_collected_at?since(r.last_collected_at)+' назад':'нет сбора'}</span>
 :r.state==='pending'?<span className="t2"><span className="dot" style={{background:'var(--muted)'}}/>ждёт сбора</span>
 :r.state==='disabled'?<span className="t2"><span className="dot" style={{background:'var(--line)'}}/>отключено</span>
 :<span><span className="dot" style={{background:'var(--ok)'}}/>{seen(r.last_collected_at)}</span>;
const siteText=(r:PlatformSourceRow)=>r.kind==='cloud'?'облако':r.kind==='directory'?'все':r.site??'—';
type View='all'|'clouds'|'problems';

export function PlatformsPage({csrf,isAdmin,canRun,onExpired,tabs,onCredential,onOpenDiscovery,onOpenTargets,onOpenHooks}:{onCredential:(kind:CollectKind)=>void;onOpenDiscovery:()=>void;onOpenTargets:()=>void;onOpenHooks:()=>void;csrf:string;isAdmin:boolean;canRun:boolean;onExpired:()=>void;tabs:React.ReactNode}){
 const [list,error,reload]=useLoad<PlatformSourceList>(()=>api.platformSources(),[],onExpired);
 const [view,setView]=useState<View>('all'),[q,setQ]=useState(''),[type,setType]=useState(''),[pick,setPick]=useState(''),[creating,setCreating]=useState(false),[guide,setGuide]=useState<PlatformKindGuide|null>(null);
 const [sort,setSort]=useState('last'),[desc,setDesc]=useState(true);
 const onSort=(k:string)=>{if(k===sort)setDesc(!desc);else{setSort(k);setDesc(k==='last')}};
 const types=useMemo(()=>[...new Set((list?.items??[]).map(x=>x.platform))],[list]);
 const rows=useMemo(()=>{const s=q.trim().toLowerCase();return (list?.items??[]).filter(x=>(view==='all'||view==='clouds'&&x.kind==='cloud'||view==='problems'&&(x.state==='error'||x.state==='stale'))&&(!type||x.platform===type)
  &&(!s||x.name.toLowerCase().includes(s)||typeName[x.platform].toLowerCase().includes(s)))
  .sort((a,b)=>{const key=(x:PlatformSourceRow):string|number=>sort==='last'?(x.state==='error'?-2:x.last_collected_at?Date.parse(x.last_collected_at):-1):sort==='type'?typeName[x.platform]:sort==='site'?siteText(x):x.name.toLowerCase();
   const ka=key(a),kb=key(b),c=typeof ka==='number'?ka-(kb as number):ka.localeCompare(kb as string);return desc?-c:c})},[list,view,type,q,sort,desc]);
 if(error)return <div className="mk">{tabs}<div className="content"><div className="err" role="alert">{errorMessage(error)}</div></div></div>;
 const cur=list?.items.find(x=>x.id===pick);
 const s=list?.summary;
 const kpi=(v:View,val:number,label:string,cls='')=><button className={'kpi'+(view===v?' on':'')+cls} onClick={()=>setView(view===v&&v!=='all'?'all':v)}><b>{n(val)}</b>{label}</button>;
 return <div className="mk plat">
  {tabs}
  <div className="kpis" role="toolbar" aria-label="Сводка платформ">
   {kpi('all',s?.platforms??0,plural(s?.platforms??0,'платформа','платформы','платформ'))}
   {kpi('clouds',s?.clouds??0,plural(s?.clouds??0,'облако','облака','облаков'))}
   <span className="kpi"><b>{n(s?.vms??0)}</b>ВМ</span>
   {kpi('problems',s?.errors??0,plural(s?.errors??0,'ошибка сбора','ошибки сбора','ошибок сбора'),s?.errors?' m':'')}
  </div>
  <div className="body"><div className="content">
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+({all:'Все платформы',clouds:'Облака',problems:'С ошибками'} as const)[view]} value={view} options={[['all','Все платформы'],['clouds','Облака'],['problems','С ошибками']]} onChange={setView}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск платформ" placeholder="Название, тип" value={q} onChange={e=>setQ(e.target.value)}/>
     {isAdmin?<><Drop variant="inp" aria="Подключить платформу" label="+ Платформа" value={guide??''} options={[...(Object.entries(guides) as [PlatformKindGuide,Guide][]).map(([k,g])=>[k,g.name] as [string,string]),['cloud','Облако: Yandex, VK, Sber']]} onChange={v=>{setPick('');setCreating(v==='cloud');setGuide(v==='cloud'?null:v as PlatformKindGuide)}}/></>:null}
    </div>
    <div className="toolbar">
     <span className="chip">{type?'Тип: '+typeName[type as PlatformSourceRow['platform']]:'Тип: все'}{type?<button className="chip-x" aria-label="Убрать фильтр типа" onClick={()=>setType('')}>×</button>:<span aria-hidden="true" style={{paddingLeft:4}}>×</span>}</span>
     <Drop variant="chip" aria="Фильтр типа" label="+ Фильтр" value={type} options={[['','все типы'],...types.map(t=>[t,typeName[t]] as [string,string])]} onChange={setType}/>
     <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} onClick={()=>{setType('');setQ('');setView('all')}}>Сбросить</button>
    </div>
   </div>
   <div className="card" style={{overflow:'hidden'}}><table><thead><tr><Th k="name" label="Платформа" {...{sort,desc,onSort}}/><Th k="last" label="Последний сбор" {...{sort,desc,onSort}}/><Th k="type" label="Тип" {...{sort,desc,onSort}}/><Th k="site" label="Площадка" {...{sort,desc,onSort}}/><th style={{textAlign:'right'}}>ВМ</th></tr></thead><tbody>
    {rows.map(x=><tr key={x.id} className={'click'+(pick===x.id?' sel':'')} aria-selected={pick===x.id} onClick={()=>{setCreating(false);setGuide(null);setPick(pick===x.id?'':x.id)}}>
     <td><span className="ico">{letter[x.platform]}</span>{x.name}</td><td>{lastCell(x)}</td><td>{typeName[x.platform]}</td><td>{siteText(x)}</td><td style={{textAlign:'right'}}>{x.vms?n(x.vms):'—'}</td></tr>)}
    {!list?<tr className="empty-row"><td colSpan={5}>Загрузка…</td></tr>:!rows.length?<tr className="empty-row"><td colSpan={5}>{list.items.length?'По фильтру платформ нет':<>Платформ нет.{isAdmin?<> Подключить: {(Object.entries(guides) as [PlatformKindGuide,Guide][]).map(([k,g],i)=><span key={k}>{i?', ':''}<button className="a" onClick={()=>setGuide(k)}>{g.name}</button></span>)}</>:null}</>}</td></tr>:null}
   </tbody></table></div>
  </div></div>
  {guide?<GuidePanel k={guide} onClose={()=>setGuide(null)} onCredential={onCredential} onOpenDiscovery={onOpenDiscovery}/>
   :creating?<CloudPanel key="new" csrf={csrf} isAdmin={isAdmin} canRun={canRun} onExpired={onExpired} onClose={()=>setCreating(false)} onChanged={(id)=>{reload();if(id){setCreating(false);setPick(id)}}}/>
   :cur?.kind==='cloud'?<CloudPanel key={cur.id} id={cur.id} row={cur} csrf={csrf} isAdmin={isAdmin} canRun={canRun} onExpired={onExpired} onClose={()=>setPick('')} onChanged={()=>reload()}/>
   :cur?<SourcePanel row={cur} csrf={csrf} canRun={canRun} onExpired={onExpired} onClose={()=>setPick('')} onChanged={reload} onOpenTargets={onOpenTargets} onOpenHooks={onOpenHooks}/>:null}
 </div>;
}

// №267: как подключить платформу, куда агента не поставить: учётка только для чтения, остальное делает коллектор
type PlatformKindGuide='vsphere'|'ovirt'|'proxmox'|'kubernetes'|'redfish';
type Guide={name:string;account:string;gets:string};
const guides:Record<PlatformKindGuide,Guide>={
 vsphere:{name:'VMware vCenter / ESXi',account:'В vCenter (или на отдельном ESXi) заведите учётку с ролью «Только чтение» (Read-only) на корень, с распространением на дочерние объекты.',gets:'версию и оборудование хостов ESXi, кластеры, хранилища, все ВМ и на каком хосте каждая работает'},
 ovirt:{name:'zVirt / oVirt',account:'В engine заведите учётку с ролью ReadOnlyAdmin.',gets:'хосты, кластеры, хранилища, ВМ и на каком хосте каждая работает'},
 proxmox:{name:'Proxmox VE',account:'Создайте API-токен с ролью PVEAuditor на «/».',gets:'узлы, хранилища, ВМ и контейнеры'},
 kubernetes:{name:'Kubernetes',account:'Создайте ServiceAccount с правами только на чтение (ClusterRole view и чтение узлов).',gets:'узлы, пространства имён и образы'},
 redfish:{name:'Серверы через BMC (Redfish)',account:'На iLO, iDRAC или другом BMC заведите учётку с ролью ReadOnly.',gets:'модель, серийный номер, процессоры, память и диски сервера без агента и ОС'}};
function GuidePanel({k,onClose,onCredential,onOpenDiscovery}:{k:PlatformKindGuide;onClose:()=>void;onCredential:(kind:CollectKind)=>void;onOpenDiscovery:()=>void}){
 const g=guides[k];
 return <div className="side-r slide" role="complementary" aria-label={'Подключить '+g.name} style={{width:440}}>
  <div className="dh"><h2>{g.name}</h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">агент не нужен: коллектор площадки читает API платформы</div>
  <div className="card"><h3>1. Учётка в самой платформе</h3><p className="pad13" style={{margin:0}}>{g.account}</p></div>
  <div className="card"><h3>2. Учётка в каталоге</h3><div className="pad13"><p style={{margin:'0 0 10px'}}>Добавьте её здесь. Коллектор сам попробует её на найденных адресах своих сегментов.</p><button className="btn p" onClick={()=>onCredential(k)}>Добавить учётку</button></div></div>
  <div className="card"><h3>3. Сбор</h3><div className="pad13"><p style={{margin:'0 0 10px'}}>Начнётся сам, если в сегменте включён автосбор. Чтобы не ждать, выберите адрес в «Обнаружении» и нажмите «Собрать подробно».</p><button className="btn" onClick={onOpenDiscovery}>Открыть «Обнаружение»</button></div></div>
  <div className="card"><h3>Что появится</h3><p className="pad13" style={{margin:0}}>В каталог попадут {g.gets}. Платформа появится в этом списке.</p></div>
 </div>;
}

const stateTag=(r?:PlatformSourceRow)=>!r||r.state==='pending'?<span className="tag">ждёт сбора</span>:r.state==='ok'?<span className="tag g">сбор идёт</span>:r.state==='stale'?<span className="tag y">устарело</span>:r.state==='error'?<span className="tag m">ошибка</span>:<span className="tag">отключено</span>;

// Панель цели коллектора или каталога AD: что собрано и «Собрать сейчас» (подключение — в «Целях сбора»).
function SourcePanel({row,csrf,canRun,onExpired,onClose,onChanged,onOpenTargets,onOpenHooks}:{onOpenTargets:()=>void;onOpenHooks:()=>void;row:PlatformSourceRow;csrf:string;canRun:boolean;onExpired:()=>void;onClose:()=>void;onChanged:()=>void}){
 const [note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[busy,setBusy]=useState(false);
 async function collect(){setBusy(true);setErr(null);try{await api.collectTargetNow(row.id,csrf);setNote('Сбор запрошен: коллектор выполнит его в ближайшие минуты');onChanged()}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="side-r slide" role="complementary" aria-label={'Платформа '+row.name} style={{width:420}}>
  <div className="dh"><h2>{row.name}</h2>{stateTag(row)}<button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{[typeName[row.platform],siteText(row)==='все'?'все площадки':siteText(row)].join(' · ')}</div>
  <div className="card"><h3>Собрано</h3><div className="lst">
   <div>Последний сбор<b>{row.last_collected_at?seen(row.last_collected_at):'не было'}</b></div>
   {row.kind!=='directory'?<div>ВМ<b>{n(row.vms)}</b></div>:null}
   {row.error?<div>Ошибка<b className="bad-t">{reasonText(row.error,row.platform)}</b></div>:null}
  </div></div>
  {row.kind==='target'?<p className="note">Адрес, учётка и доверие к сертификату — в <button className="a" onClick={onOpenTargets}>«Целях сбора»</button>.</p>:row.kind==='hypervisor'?<p className="note">Снимок гипервизора присылает сам хост: цель сбора SSH (virsh --readonly) или агент.</p>:<p className="note">Каталог AD синхронизирует центр по настройкам <button className="a" onClick={onOpenHooks}>«Интеграции → Каталог»</button>.</p>}
  {note?<div className="note" role="status">{note}</div>:null}{err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  {row.kind==='target'&&canRun?<div className="toolbar"><button className="btn p" disabled={busy} onClick={()=>void collect()}>Собрать сейчас</button></div>:null}
 </div>;
}

// Панель облака: существующее (id) — правки сохраняются сразу; новое — «Сохранить».
function CloudPanel({id,row,csrf,isAdmin,canRun,onExpired,onClose,onChanged}:{id?:string;row?:PlatformSourceRow;csrf:string;isAdmin:boolean;canRun:boolean;onExpired:()=>void;onClose:()=>void;onChanged:(id?:string)=>void}){
 const [acc,setAcc]=useState<CloudAccount|null>(null),[creds,setCreds]=useState<CollectCredential[]>([]);
 const [provider,setProvider]=useState<CloudProvider>('yandex_cloud'),[name,setName]=useState(''),[cred,setCred]=useState(''),[scopes,setScopes]=useState<string[]>([]),[interval,setIntervalS]=useState(3600);
 const [adding,setAdding]=useState(false),[scopeIn,setScopeIn]=useState(''),[newCred,setNewCred]=useState(false);
 const [note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[busy,setBusy]=useState(false),[check,setCheck]=useState<CloudCheck|null>(null);
 const fail=(e:unknown)=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 useEffect(()=>{if(!id)return;let live=true;api.cloudAccount(id).then(a=>{if(!live)return;setAcc(a);setProvider(a.provider);setName(a.name);setCred(a.credential_id);setScopes(a.scopes);setIntervalS(a.interval_seconds)}).catch(fail);return()=>{live=false}},[id]);
 const loadCreds=()=>{if(isAdmin)api.collectCredentials().then(r=>setCreds(r.items.filter(c=>c.active))).catch(()=>{})};
 useEffect(loadCreds,[isAdmin]);
 const own=creds.filter(c=>c.kind===provider);
 const credLabel=(c?:{name:string;username:string})=>c?(provider==='yandex_cloud'?'сервисный аккаунт '+c.username+' · ключ сохранён':c.username+' · пароль сохранён'):'не выбраны';
 const curCred=own.find(c=>c.credential_id===cred)??(acc&&acc.credential_id===cred?{name:acc.credential_name,username:acc.credential_username}:undefined);
 const scopeWord=provider==='yandex_cloud'?['Каталоги','каталог','каталога','каталогов','+ Каталог','ID или имя каталога']:['Проекты','проект','проекта','проектов','+ Проект','ID проекта'];
 async function patch(body:{credential_id?:string;scopes?:string[];interval_seconds?:number;active?:boolean}){
  if(!acc)return;setBusy(true);setErr(null);try{const a=await api.patchCloudAccount(csrf,acc.account_id,{revision:acc.revision,...body});setAcc(a);setScopes(a.scopes);setCred(a.credential_id);setIntervalS(a.interval_seconds);onChanged()}catch(e){fail(e)}finally{setBusy(false)}}
 const setScopeList=(next:string[])=>{setScopes(next);if(acc&&next.length)void patch({scopes:next})};
 async function save(){setBusy(true);setErr(null);try{const a=await api.createCloudAccount(csrf,{provider,name:name.trim(),credential_id:cred,scopes,interval_seconds:interval});onChanged(a.account_id)}catch(e){fail(e)}finally{setBusy(false)}}
 async function collect(){if(!acc)return;setBusy(true);setErr(null);try{const a=await api.collectCloudNow(csrf,acc.account_id);setAcc(a);setNote('Сбор запрошен: центр начнёт его в течение минуты');onChanged()}catch(e){fail(e)}finally{setBusy(false)}}
 async function test(){setBusy(true);setErr(null);setCheck(null);try{setCheck(await api.checkCloud(csrf,{provider,name:name||'check',credential_id:cred,scopes}))}catch(e){fail(e)}finally{setBusy(false)}}
 const c=acc?.counts??{};
 const title=acc?providers.find(([k])=>k===acc.provider)![1]+' · '+acc.name:'Новое облако';
 const sub=acc?['Облако',acc.org?(acc.provider==='yandex_cloud'?'организация «'+acc.org+'»':'аккаунт «'+acc.org+'»'):'',n(acc.scopes.length)+' '+plural(acc.scopes.length,scopeWord[1],scopeWord[2],scopeWord[3])].filter(Boolean).join(' · '):'Облако собирает центр по HTTPS: нужен доступ центра к API облака';
 if(id&&!acc)return <div className="side-r slide" role="complementary" aria-label="Облако" style={{width:420}}><div className="dh"><h2>{row?.name??'Облако'}</h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>{err?<div className="err" role="alert">{errorMessage(err)}</div>:<p className="muted" role="status">Загрузка…</p>}</div>;
 return <div className="side-r slide" role="complementary" aria-label={'Облако '+title} style={{width:420}}>
  <div className="dh"><h2>{title}</h2>{acc?stateTag(row):null}<button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{sub}</div>
  <div className="card"><h3>Подключение</h3><div className="frm">
   {!acc?<div><div className="lbl">Название</div><input className="inp" style={{width:'100%'}} aria-label="Название облака" placeholder="prod" value={name} onChange={e=>setName(e.target.value)} maxLength={128}/></div>:null}
   <div><div className="lbl">Тип</div><div className="seg" role="radiogroup" aria-label="Тип облака">{providers.map(([k,l])=><button key={k} role="radio" aria-checked={provider===k} className={provider===k?'on':''} disabled={!!acc&&provider!==k} onClick={()=>{if(!acc){setProvider(k);setCred('')}}}>{l}</button>)}</div></div>
   <div><div className="lbl">Учётные данные</div>
    {isAdmin?<Drop variant="inp" block aria="Учётные данные облака" label={credLabel(curCred)} value={cred} options={[...own.map(x=>[x.credential_id,x.name+' · '+x.username] as [string,string]),['+new','+ Новые учётные данные…']]}
     onChange={v=>{if(v==='+new'){setNewCred(true);return}setCred(v);if(acc)void patch({credential_id:v})}}/>:<div className="inp">{credLabel(curCred)}</div>}
    {newCred?<NewCredential provider={provider} csrf={csrf} onCancel={()=>setNewCred(false)} onError={fail} onCreated={x=>{setNewCred(false);setCreds(cs=>[...cs,x]);setCred(x.credential_id);if(acc)void patch({credential_id:x.credential_id})}}/>:null}
   </div>
   <div><div className="lbl">{scopeWord[0]}</div><div className="toolbar" style={{gap:6}}>
    {scopes.map(s=><span key={s} className="chip" title={s}>{acc?.scope_names[s]||s}{isAdmin?<button className="chip-x" aria-label={'Убрать '+s} disabled={busy||scopes.length===1&&!!acc} onClick={()=>setScopeList(scopes.filter(x=>x!==s))}>×</button>:null}</span>)}
    {isAdmin?(adding?<form onSubmit={e=>{e.preventDefault();const v=scopeIn.trim();if(v&&!scopes.includes(v))setScopeList([...scopes,v]);setScopeIn('');setAdding(false)}}><input className="inp" autoFocus style={{width:170}} aria-label={scopeWord[5]} placeholder={scopeWord[5]} value={scopeIn} onChange={e=>setScopeIn(e.target.value)} onBlur={()=>{if(!scopeIn.trim())setAdding(false)}}/></form>
     :<button className="chip d" onClick={()=>setAdding(true)}>{scopeWord[4]}</button>):null}
   </div></div>
   <div><div className="lbl">Расписание</div>{isAdmin?<Drop variant="inp" block aria="Расписание сбора" label={scheduleName(interval)} value={String(interval)} options={schedules} onChange={v=>{setIntervalS(Number(v));if(acc)void patch({interval_seconds:Number(v)})}}/>:<div className="inp">{scheduleName(interval)}</div>}</div>
  </div></div>
  {acc?<div className="card"><h3>Собрано</h3><div className="lst big">
   <div>ВМ<b>{n(c.vms??0)}</b></div><div>Диски<b>{n(c.disks??0)}</b></div><div>Сети и подсети<b>{n(c.networks??0)} · {n(c.subnets??0)}</b></div>
   <div>Группы безопасности<b>{n(c.security_groups??0)}</b></div><div>Внешние адреса<b>{n(c.addresses??0)}</b></div>
  </div></div>:null}
  {acc?.last_error?<div className={acc.last_error.startsWith('partial:')?'note':'err'} role="alert">{acc.last_error.startsWith('partial:')?'Снимок неполный — ':'Сбор не удался: '}{reasonText(acc.last_error,acc.provider)}{acc.last_error==='auth_failed'?(acc.provider==='yandex_cloud'?'. Выпустите новый ключ сервисного аккаунта и замените его в «Учётках сбора».':'. Проверьте пароль и права пользователя.'):''}</div>:null}
  {acc?.state==='disabled'?<p className="note">Облако отключено: сбор не идёт.</p>:null}
  {check?<div className={check.ok?'note':'err'} role="status">{check.ok?'Подключение работает: '+check.scopes.map(x=>x.name||x.id).join(', ')+(check.org?' · '+check.org:''):'Подключение не удалось: '+reasonText(check.error,provider)}</div>:null}
  {note?<div className="note" role="status">{note}</div>:null}{err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div className="toolbar">
   {acc?(canRun&&acc.state==='active'?<button className="btn p" disabled={busy} onClick={()=>void collect()}>Собрать сейчас</button>:null)
    :<button className="btn p" disabled={busy||!name.trim()||!cred||!scopes.length} onClick={()=>void save()}>Сохранить</button>}
   {isAdmin?<button className="btn" disabled={busy||!cred||!scopes.length} onClick={()=>void test()}>Проверить подключение</button>:null}
   {acc&&isAdmin?<button className="a" style={{marginLeft:'auto',fontSize:12,color:'var(--muted)'}} disabled={busy} onClick={()=>void patch({active:acc.state!=='active'})}>{acc.state==='active'?'Отключить':'Включить'}</button>:null}
  </div>
 </div>;
}

// Новые учётные данные облака прямо из панели: Yandex — файл ключа сервисного аккаунта, VK/SberCloud — логин и пароль.
function NewCredential({provider,csrf,onCreated,onCancel,onError}:{provider:CloudProvider;csrf:string;onCreated:(c:CollectCredential)=>void;onCancel:()=>void;onError:(e:unknown)=>void}){
 const [user,setUser]=useState(''),[secret,setSecret]=useState(''),[busy,setBusy]=useState(false);
 const ya=provider==='yandex_cloud';
 async function go(){setBusy(true);try{
  let login=user.trim();if(ya&&!login){try{login=JSON.parse(secret).service_account_id??''}catch{/* не JSON — сервер откажет */}}
  onCreated(await api.createCollectCredential(csrf,{name:(ya?'Yandex ':provider==='vk_cloud'?'VK ':'Sber ')+login,kind:provider,username:login,secret:ya?{private_key:secret}:{password:secret}}))}catch(e){onError(e)}finally{setBusy(false)}}
 return <form className="note" style={{display:'flex',flexDirection:'column',gap:6,marginTop:6}} autoComplete="off" onSubmit={e=>{e.preventDefault();void go()}}>
  <input className="inp" aria-label={ya?'Сервисный аккаунт':'Логин'} placeholder={ya?'сервисный аккаунт (имя для списка)':provider==='vk_cloud'?'пользователь VK Cloud (почта)':'аккаунт/IAM-пользователь'} value={user} onChange={e=>setUser(e.target.value)} required={!ya}/>
  {ya?<><input type="file" accept=".json,application/json" aria-label="Файл авторизованного ключа" onChange={e=>{const f=e.target.files?.[0];if(f&&f.size<=16384)void f.text().then(setSecret);e.target.value=''}}/>
   <textarea className="inp mono" rows={3} aria-label="Авторизованный ключ (JSON)" placeholder='{"id":"aje…","service_account_id":"aje…","private_key":"…"}' value={secret} onChange={e=>setSecret(e.target.value)} required/></>
   :<input className="inp" type="password" aria-label="Пароль" placeholder="пароль" value={secret} onChange={e=>setSecret(e.target.value)} required autoComplete="new-password"/>}
  <div className="toolbar"><button className="btn s p" disabled={busy||!secret}>Сохранить учётку</button><button type="button" className="btn s" onClick={onCancel}>Отмена</button></div>
  <span className="t2" style={{fontSize:11.5}}>Ключ и пароль уходят только в хранилище секретов центра и больше не показываются.</span>
 </form>;
}
