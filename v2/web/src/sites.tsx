import {Fragment,useEffect,useMemo,useState} from 'react';
import {api,ApiError,UserError,c58,errorMessage,type C58Collector,type CollectorNetworks,type InfraTree,type Segment,type SegmentProposal,type Site,type SiteEvent,type SiteSchedule,type SiteSystem,type Subject,type QualityField} from './api';
import {useLoad} from './ui';
import {Drop,Th,hm,n,plural,seen,since,useOutside} from './mk';
import {PartsDialog} from './segment_parts';

// C58.07 — «Площадки» точно по итоговому макету 13 (decisions/final-mockups/13-ploshchadki.png): слева список площадок
// (поиск по имени, коду, адресу; «Состояние ▾», «Ответственный ▾», «без коллектора»; сортировка по площадке и хостам),
// справа карточка: путь, имя и состояние, «Переименовать», «Установить коллектор…», «Обнаружить на площадке» (главная),
// шесть фактов, вкладки «Коллекторы и сегменты», «Помещения и стойки · N», «Системы · N», «История».

const stateTag:Record<Site['state'],[string,string]>={ok:['g','состояние: норма'],warning:['y','состояние: внимание'],failure:['m','состояние: авария'],unknown:['','нет коллектора']};
const stateDot:Record<Site['state'],string>={ok:'ok',warning:'wa',failure:'ba',unknown:'gr'};
const stateName:Record<string,string>={'':'любое',ok:'норма',warning:'внимание',failure:'авария',unknown:'нет коллектора'};
const reasonName:Record<SegmentProposal['reason'],string>={routed:'найдена за маршрутизатором',too_wide:'шире /22 — включить частями',other_collector:'уже у другого коллектора'};
const credName:Record<string,string>={ssh:'SSH',winrm:'WinRM',snmp:'SNMPv3',vsphere:'vSphere',ovirt:'oVirt',proxmox:'Proxmox',redfish:'Redfish',kubernetes:'Kubernetes',yandex_cloud:'Yandex Cloud',vk_cloud:'VK Cloud',sber_cloud:'SberCloud'};
const credList=(c:string[])=>c.length?c.map(x=>credName[x]??x).join(', '):'—';
const critName:Record<SiteSystem['criticality'],string>={unknown:'не задана',low:'низкая',medium:'средняя',high:'высокая',critical:'критичная'};
const actionName:Record<string,string>={'scope.site_created':'Площадка создана','scope.site_updated':'Площадка изменена','discovery.site_schedule_changed':'Расписание обнаружения изменено',
 'discovery.network_created':'Сегмент заведён','discovery.network_changed':'Сегмент изменён','discovery.segment_accepted':'Сеть включена','discovery.segment_rejected':'Сеть — не сканировать',
 'discovery.run_requested':'Обнаружение запущено','discovery.scan_requested':'«Сканировать сейчас»','discovery.run_cancelled':'Обнаружение отменено'};
const ARP=(nets:CollectorNetworks|null|undefined,cidr:string)=>{if(!nets)return 0;const [a,b]=cidr.split('/');const bits=Number(b);const ip=(s:string)=>s.split('.').reduce((x,o)=>x*256+Number(o),0);const base=ip(a),size=2**(32-bits);return nets.neighbors.filter(x=>x.ip.includes('.')&&ip(x.ip)>=base&&ip(x.ip)<base+size).length};
// время расписания площадки: «02:00» (местное, хранится в UTC), иначе период
export function schedLabel(s?:SiteSchedule){
 if(!s||!s.active||!s.schedule_minutes)return 'вручную';
 if(s.at_minute!=null){const d=new Date();d.setUTCHours(Math.floor(s.at_minute/60),s.at_minute%60,0,0);return hm(d.toISOString())}
 return s.schedule_minutes===60?'каждый час':s.schedule_minutes%1440===0?(s.schedule_minutes===1440?'ежедневно':'еженедельно'):'каждые '+s.schedule_minutes/60+' ч';
}

export function SitesView({csrf,isAdmin,canRun,onExpired,onOpenInstall,onOpenSystem,onOpenDiscovery,onCrumbs}:{csrf:string;isAdmin:boolean;canRun:boolean;onExpired:()=>void;onOpenInstall?:(site:string)=>void;onOpenSystem?:(uid:string)=>void;onOpenDiscovery?:()=>void;onCrumbs?:(c:string[])=>void}){
 const [cardTab,setCardTab]=useState<CardTab>('segments');
 const [ver,setVer]=useState(0),[q,setQ]=useState(''),[typed,setTyped]=useState(''),[state,setState]=useState(''),[fallback,setFallback]=useState(''),[noCollector,setNoCollector]=useState(false);
 const [sort,setSort]=useState('assets'),[desc,setDesc]=useState(true),[open,setOpen]=useState('');
 const [note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[busy,setBusy]=useState(false),[form,setForm]=useState<'create'|'edit'|''>('');
 useEffect(()=>{const t=setTimeout(()=>setQ(typed.trim()),300);return()=>clearTimeout(t)},[typed]);
 const [sites,error]=useLoad(()=>c58.sites({q:q||undefined,state:state||undefined,fallback:fallback||undefined,has:noCollector?'empty':undefined,sort,order:desc?'desc':'asc'}),[q,state,fallback,noCollector,sort,desc,ver],onExpired);
 const [all]=useLoad(()=>c58.sites(),[ver],onExpired);
 const [cols]=useLoad(()=>c58.collectors(),[ver],onExpired);
 const list=(sites?.items??[]).filter(s=>!noCollector||s.collectors===0);
 useEffect(()=>{if(sites&&!list.some(s=>s.site_id===open)&&list[0])setOpen(list[0].site_id)},[sites]);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),8000);return()=>clearTimeout(t)},[note]);
 const site=(sites?.items??[]).find(s=>s.site_id===open)??(all?.items??[]).find(s=>s.site_id===open);
 useEffect(()=>{onCrumbs?.(site?[site.name]:[])},[site?.name]);
 const teams=useMemo(()=>{const m=new Map<string,string>();for(const s of all?.items??[])m.set(s.fallback_subject_id,s.fallback_name);return [...m.entries()]},[all]);
 async function act(fn:()=>Promise<string>){setBusy(true);setErr(null);try{setNote(await fn());setVer(x=>x+1)}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(k!=='name')}};
 const sub=(s:Site,sel:boolean)=>{
  if(!s.collectors)return 'нет коллектора';
  const off=s.collectors_offline?' · нет связи '+since(s.offline_since):'';
  return sel?s.collectors+' '+plural(s.collectors,'коллектор','коллектора','коллекторов')+' · '+s.networks+' '+plural(s.networks,'сегмент','сегмента','сегментов')+off:s.collectors+' · '+s.networks+off;
 };
 return <div className="mk"><div className="body">
  <div className="sites-col" aria-label="Список площадок">
   <div style={{padding:'12px 14px',display:'flex',gap:8,alignItems:'center',position:'relative'}}><b style={{fontSize:14}}>Площадки · {all?n(all.total):'…'}</b>
    {isAdmin?<button className="btn s" style={{marginLeft:'auto'}} aria-expanded={form==='create'} onClick={()=>setForm(form==='create'?'':'create')}>+ Площадка</button>:null}
    {form==='create'?<SiteForm csrf={csrf} onClose={()=>setForm('')} onSaved={s=>{setForm('');setOpen(s.site_id);setNote('Площадка «'+s.name+'» создана — можно ставить коллектор');setVer(x=>x+1)}} onExpired={onExpired} style={{left:14,top:44}}/>:null}
   </div>
   <div style={{padding:'0 14px 6px'}}><input className="inp" type="search" aria-label="Поиск площадки" placeholder="Поиск: площадка, код, адрес" value={typed} onChange={e=>setTyped(e.target.value)}/></div>
   <div style={{padding:'0 14px 10px',display:'flex',gap:5,flexWrap:'wrap'}}>
    <Drop variant="chip-sm" aria="Состояние площадки" label={state?'Состояние: '+stateName[state]:'Состояние'} value={state} options={Object.entries(stateName) as [string,string][]} onChange={setState}/>
    <Drop variant="chip-sm" aria="Ответственная группа" label={fallback?'Ответственный: '+(teams.find(t=>t[0]===fallback)?.[1]??'…'):'Ответственный'} value={fallback} options={[['','любой'],...teams]} onChange={setFallback}/>
    <button className={'chip sm'+(noCollector?'':' d')} aria-pressed={noCollector} onClick={()=>setNoCollector(!noCollector)}>без коллектора</button>
   </div>
   {error?<div className="err" role="alert" style={{margin:'0 14px 10px'}}>{errorMessage(error)}</div>:null}
   <table style={{fontSize:12.5}}><thead><tr><Th k="name" label="Площадка" sort={sort} desc={desc} onSort={onSort}/><Th k="assets" label="Хостов" sort={sort} desc={desc} onSort={onSort} style={{textAlign:'right'}}/></tr></thead>
    <tbody>{list.map(s=>{const sel=s.site_id===open;return <tr key={s.site_id} className={'click'+(sel?' sel':'')} aria-selected={sel} onClick={()=>setOpen(s.site_id)}>
     <td><span className={'dot '+stateDot[s.state]}/><b style={{fontWeight:sel?600:500}}>{s.name}</b><div className="muted" style={{fontSize:12,marginLeft:13}}>{sub(s,sel)}</div></td>
     <td className="mono t2" style={{textAlign:'right',verticalAlign:'top'}}>{n(s.assets)}</td></tr>})}
     {sites&&!list.length?<tr className="empty-row"><td colSpan={2}>Площадок по фильтру нет</td></tr>:null}</tbody></table>
  </div>
  <div style={{flex:1,display:'flex',flexDirection:'column',minWidth:0}}>
   {site?<SiteCard key={site.site_id} csrf={csrf} site={site} isAdmin={isAdmin} canRun={canRun} busy={busy} ver={ver} collectors={(cols?.items??[]).filter(c=>c.site_id===site.site_id)} act={act}
     note={note} err={err} form={form==='edit'} onForm={v=>setForm(v?'edit':'')} onSaved={x=>{setForm('');setNote('Сохранено: '+x.name);setVer(v=>v+1)}} onDeleted={name=>{setForm('');setOpen('');setNote('Площадка «'+name+'» удалена');setVer(v=>v+1)}}
     onOpenInstall={onOpenInstall} onOpenSystem={onOpenSystem} onOpenDiscovery={onOpenDiscovery} onPickSite={id=>{setOpen(id);setForm('')}} tab={cardTab} setTab={setCardTab} onExpired={onExpired}/>
    :sites&&!(all?.items.length)?<div className="content"><div className="card" style={{padding:24}}><b>Площадок нет</b><p className="muted" style={{marginTop:6}}>Создайте площадку, затем установите на ней коллектор.</p></div></div>:null}
  </div>
 </div></div>;
}

const blockerName:Record<string,string>={collectors:'коллекторы',agents:'агенты',assets:'активы',networks:'сегменты',infra_objects:'помещения и стойки',history:'история источников',last_site:'это единственная площадка'};

function SiteForm({csrf,site,onClose,onSaved,onDeleted,onExpired,style}:{csrf:string;site?:Site;onClose:()=>void;onSaved:(s:Site)=>void;onDeleted?:(name:string)=>void;onExpired:()=>void;style:React.CSSProperties}){
 const [name,setName]=useState(site?.name??''),[code,setCode]=useState(site?.code??''),[address,setAddress]=useState(site?.address??''),[team,setTeam]=useState(site?.fallback_subject_id??''),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const [teams]=useLoad<{items:Subject[]}>(()=>api.subjects('team'),[],onExpired);
 const ref=useOutside(true,onClose);
 const changed=!site||name.trim()!==site.name||team!==site.fallback_subject_id||code.trim()!==site.code||address.trim()!==site.address;
 async function save(){setBusy(true);setErr(null);try{
  if(site){const p:{name?:string;fallback_subject_id?:string;code?:string;address?:string}={};if(name.trim()!==site.name)p.name=name.trim();if(team!==site.fallback_subject_id)p.fallback_subject_id=team;if(code.trim()!==site.code)p.code=code.trim();if(address.trim()!==site.address)p.address=address.trim();onSaved(await c58.patchSite(csrf,site.site_id,site.revision,p))}
  else onSaved(await c58.createSite(csrf,name.trim(),team,{code:code.trim()||undefined,address:address.trim()||undefined}))
 }catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="pop" ref={ref} role="dialog" aria-label={site?'Изменить площадку':'Новая площадка'} style={{width:340,...style}}>
  <b style={{fontSize:13.5}}>{site?'Площадка '+site.name:'Новая площадка'}</b>
  <div><div className="lbl">Название</div><input className="inp" aria-label="Название площадки" value={name} maxLength={128} onChange={e=>setName(e.target.value)} placeholder="Филиал Казань"/></div>
  <div style={{display:'flex',gap:8}}><div style={{flex:1}}><div className="lbl">Код</div><input className="inp" aria-label="Код площадки" value={code} maxLength={32} onChange={e=>setCode(e.target.value)} placeholder="KZN-1"/></div>
   <div style={{flex:1.6}}><div className="lbl">Ответственная группа</div><select className="inp" aria-label="Ответственная группа" value={team} onChange={e=>setTeam(e.target.value)}><option value="">выберите…</option>{(teams?.items??[]).filter(t=>t.active).map(t=><option key={t.subject_id} value={t.subject_id}>{t.name}</option>)}</select></div></div>
  <div><div className="lbl">Адрес</div><input className="inp" aria-label="Адрес площадки" value={address} maxLength={256} onChange={e=>setAddress(e.target.value)} placeholder="Казань, ул. Баумана, 1"/></div>
  {site&&onDeleted?(site.blockers.length?<div className="muted" style={{fontSize:12}}>Удалить нельзя: {site.blockers.map(b=>blockerName[b]??b).join(', ')}</div>
   :<div><button className="a" style={{color:'var(--bad)',fontSize:12.5}} disabled={busy} onClick={()=>{if(window.confirm('Удалить пустую площадку «'+site.name+'»?'))void (async()=>{setBusy(true);setErr(null);try{await c58.deleteSite(csrf,site.site_id,site.revision);onDeleted(site.name)}catch(e){setErr(e)}finally{setBusy(false)}})()}}>Удалить площадку</button></div>):null}
  {err?<div className="err" role="alert">{err instanceof ApiError&&err.status===409?'Площадка с таким названием уже есть':err instanceof ApiError&&err.status===412?'Площадку изменили — обновите страницу':errorMessage(err)}</div>:null}
  <div style={{display:'flex',gap:8,justifyContent:'flex-end'}}><button className="btn s" onClick={onClose}>Отмена</button><button className="btn s p" disabled={busy||!name.trim()||!team||!changed} onClick={()=>void save()}>{site?'Сохранить':'Создать'}</button></div>
 </div>;
}

type CardTab='segments'|'quality'|'rooms'|'systems'|'history';

function SiteCard({csrf,site,isAdmin,canRun,busy,ver,collectors,act,note,err,form,onForm,onSaved,onDeleted,onOpenInstall,onOpenSystem,onOpenDiscovery,onPickSite,tab,setTab,onExpired}:{onOpenDiscovery?:()=>void;onPickSite?:(id:string)=>void;tab:CardTab;setTab:(t:CardTab)=>void;onDeleted:(name:string)=>void;csrf:string;site:Site;isAdmin:boolean;canRun:boolean;busy:boolean;ver:number;collectors:C58Collector[];act:(fn:()=>Promise<string>)=>Promise<void>;note:string;err:unknown;form:boolean;onForm:(v:boolean)=>void;onSaved:(s:Site)=>void;onOpenInstall?:(site:string)=>void;onOpenSystem?:(uid:string)=>void;onExpired:()=>void}){
 const [byArea,setByArea]=useState(false);
 const online=collectors.filter(c=>c.online).length,total=collectors.length;
 const colFact=!total?'нет':total+' · '+(online===total?(total===1?'в сети':total===2?'оба в сети':'все в сети'):'без связи: '+(total-online));
 const [cls,t]=stateTag[site.state];
 return <>
  <div className="hdr">
   <div className="path">Площадка{site.organization?' · компания «'+site.organization+'»':''}{site.code?' · '+site.code:''}</div>
   <h1>{site.name} <span className={'tag '+cls}>{t}</span>
    <span className="acts" style={{position:'relative'}}>
     {isAdmin?<button className="btn" aria-expanded={form} onClick={()=>onForm(!form)}>Переименовать</button>:null}
     {isAdmin&&onOpenInstall?<button className="btn" onClick={()=>onOpenInstall(site.site_id)}>Установить коллектор…</button>:null}
     {canRun?<button className="btn p" disabled={busy||!site.networks} onClick={()=>void act(async()=>{const r=await c58.scanAll(csrf,{site_id:site.site_id});return 'Обнаружение на площадке: сегментов в очереди '+r.queued+(r.busy?', уже идёт: '+r.busy:'')})}>Обнаружить на площадке</button>:null}
     {form?<SiteForm csrf={csrf} site={site} onClose={()=>onForm(false)} onSaved={onSaved} onDeleted={onDeleted} onExpired={onExpired} style={{right:0,top:40,fontFamily:'Inter',fontSize:13,fontWeight:400}}/>:null}
    </span></h1>
   <div className="facts">
    <div><small>Адрес</small>{site.address||<span className="muted">не указан</span>}</div>
    <div><small>Ответственная группа</small>{site.fallback_name||'—'}</div>
    <div><small>Коллекторы</small>{colFact}</div>
    <div><small>Сегменты</small>{site.networks}{site.networks_waiting?' · '+site.networks_waiting+' '+plural(site.networks_waiting,'ждёт','ждут','ждут')+' решения':''}</div>
    <div><small>Помещения / стойки</small>{site.rooms} / {site.racks}</div>
    <div><small>Хостов · систем</small>{n(site.assets)} · {n(site.systems)}</div>
   </div>
   <div className="tabs" role="tablist" aria-label="Разделы площадки">
    {([['segments','Коллекторы и сегменты'],['quality','Качество данных'],['rooms','Помещения и стойки · '+site.racks],['systems','Системы · '+site.systems],['history','История']] as [CardTab,string][]).map(([k,l])=><button key={k} role="tab" aria-selected={tab===k} className={tab===k?'on':''} onClick={()=>{setTab(k);}}>{l}</button>)}
   </div>
  </div>
  <div className="body"><div className="content">
   {note?<div className="note" role="status">{note}</div>:null}{err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
   {tab==='segments'?<SegmentsCard csrf={csrf} site={site} isAdmin={isAdmin} canRun={canRun} busy={busy} ver={ver} collectors={collectors} act={act} onExpired={onExpired}/>:null}
   {tab==='quality'?<QualityCard site={site} byArea={byArea} onOpenArea={()=>setByArea(true)} onCloseArea={()=>setByArea(false)} onPickSite={onPickSite} onOpenDiscovery={onOpenDiscovery} onExpired={onExpired}/>:null}
   {tab==='rooms'?<RoomsCard site={site} onExpired={onExpired}/>:null}
   {tab==='systems'?<SystemsCard site={site} onOpenSystem={onOpenSystem} onExpired={onExpired}/>:null}
   {tab==='history'?<HistoryCard site={site} ver={ver} onExpired={onExpired}/>:null}
  </div></div>
 </>;
}

function SegmentsCard({csrf,site,isAdmin,canRun,busy,ver,collectors,act,onExpired}:{csrf:string;site:Site;isAdmin:boolean;canRun:boolean;busy:boolean;ver:number;collectors:C58Collector[];act:(fn:()=>Promise<string>)=>Promise<void>;onExpired:()=>void}){
 const [collector,setCollector]=useState(''),[cred,setCred]=useState(''),[onlyNew,setOnlyNew]=useState(false),[filter,setFilter]=useState(''),[sort,setSort]=useState('new'),[desc,setDesc]=useState(true);
 const [closed,setClosed]=useState<Record<string,boolean>>({}),[cut,setCut]=useState(false),[adding,setAdding]=useState(false),[hideOff,setHideOff]=useState(true),[edit,setEdit]=useState<Segment|null>(null);
 const [tick,setTick]=useState(0);
 const [segs]=useLoad(()=>c58.segments({site:site.site_id,credential:cred||undefined}),[site.site_id,cred,ver,tick],onExpired);
 // №255: пока идёт обнаружение — обновлять раз в 10 с, иначе «идёт · Остановить» остаётся после окончания
 useEffect(()=>{if(!(segs?.items??[]).some(g=>g.last_run_state==='running'||g.last_run_state==='queued'))return;const t=setTimeout(()=>setTick(x=>x+1),10000);return()=>clearTimeout(t)},[segs]);
 const [props]=useLoad(()=>c58.proposals({site:site.site_id}),[site.site_id,ver],onExpired);
 const [sched]=useLoad<{items:SiteSchedule[]}>(()=>c58.siteSchedules(site.site_id),[site.site_id,ver],onExpired);
 const [nets,setNets]=useState<Record<string,CollectorNetworks|null>>({});
 useEffect(()=>{for(const c of collectors)if(!(c.collector_id in nets))c58.collectorNetworks(c.collector_id).then(x=>setNets(m=>({...m,[c.collector_id]:x}))).catch(()=>setNets(m=>({...m,[c.collector_id]:null})))},[collectors.map(c=>c.collector_id).join()]);
 const when=schedLabel(sched?.items[0]);
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(k==='new'||k==='devices')}};
 const match=(g:Segment)=>(!filter||(g.name+' '+g.cidr).toLowerCase().includes(filter.toLowerCase()))&&(!onlyNew||g.new_hosts>0)&&(g.active||!hideOff);
 const key=(g:{name:string;cidr?:string;devices:number;fresh:number})=>sort==='name'?g.name.toLowerCase():sort==='cidr'?(g.cidr??'').split(/[./]/).map(x=>x.padStart(3,'0')).join('.'):sort==='devices'?g.devices:g.fresh;
 const cmp=(a:ReturnType<typeof key>,b:ReturnType<typeof key>)=>(a<b?-1:a>b?1:0)*(desc?-1:1);
 const groups=collectors.filter(c=>!collector||c.collector_id===collector).map(c=>{
  const own=(segs?.items??[]).filter(g=>g.collector_id===c.collector_id&&match(g)).map(g=>({g,name:g.name,cidr:g.cidr,devices:g.present_hosts,fresh:g.new_hosts})).sort((a,b)=>cmp(key(a),key(b)));
  return {c,own,devices:own.reduce((x,s)=>x+s.devices,0),fresh:own.reduce((x,s)=>x+s.fresh,0),name:c.name}}).sort((a,b)=>sort==='cidr'?0:cmp(key(a),key(b)));
 const ignored=Object.values(nets).flatMap(x=>x?.ignored??[]);
 const ignoredText=(x:{cidr:string;interface:string;reason:string})=>x.reason==='loopback'||x.reason==='virtual_interface'||x.reason==='down'?(x.interface||x.cidr):x.cidr+(x.reason==='too_wide'?' (шире /22)':x.reason==='link_local'?' (link-local)':x.reason==='ipv6'?' (IPv6)':x.reason==='default_route'?' (маршрут по умолчанию)':'');
 const [wide,setWide]=useState<SegmentProposal|null>(null);
 // №207: остановить идущее/ожидающее обнаружение, отключить/включить, удалить сегмент без узлов
 const stop=(g:Segment)=>act(async()=>{const r=(await api.discoveryRuns(g.network_id)).items.find(x=>x.state==='queued'||x.state==='running');if(!r)return 'Обнаружение по «'+g.name+'» уже закончилось';await api.cancelDiscovery(g.network_id,r.run_id,csrf);return 'Обнаружение по «'+g.name+'» остановлено'+(r.state==='running'?': коллектор доработает текущий проход, результат центр не примет':'')});
 const toggle=(g:Segment)=>act(async()=>{await api.patchDiscoveryNetwork(g.network_id,csrf,{revision:g.revision,active:!g.active});return 'Сегмент «'+g.name+'» '+(g.active?'отключён: не обследуется, узлы сохранены':'включён')});
 const drop=(g:Segment)=>{if(g.present_hosts+g.missing_hosts>0||!confirm('Удалить сегмент «'+g.name+'» ('+g.cidr+')?'))return;void act(async()=>{await api.deleteDiscoveryNetwork(g.network_id,csrf);return 'Сегмент «'+g.name+'» ('+g.cidr+') удалён'})};
 const decide=(p:SegmentProposal,accept:boolean)=>{if(accept&&p.reason==='too_wide'){setWide(p);return Promise.resolve()}return act(async()=>{if(accept){await c58.acceptProposal(csrf,p.proposal_id,p.revision);return 'Сеть '+p.cidr+' включена'}await c58.rejectProposal(csrf,p.proposal_id,p.revision);return 'Сеть '+p.cidr+' не сканируется'})};
 return <div className="card" style={{overflow:'hidden'}}>
  {edit?<SegmentEdit csrf={csrf} seg={edit} onClose={()=>setEdit(null)} onSaved={t=>{setEdit(null);void act(async()=>t)}}/>:null}
  {wide?<PartsDialog p={wide} onClose={()=>setWide(null)} onAccept={async parts=>{await c58.acceptProposal(csrf,wide.proposal_id,wide.revision,parts);setWide(null);void act(async()=>'Включено: '+parts.join(', '))}}/>:null}
  <h3>Коллекторы → сегменты<span className="r" style={{display:'flex',gap:6,alignItems:'center'}}>
   <Drop variant="chip-sm" aria="Коллектор" label={collector?'Коллектор: '+(collectors.find(c=>c.collector_id===collector)?.name??'…'):'Коллектор'} value={collector} options={[['','все'],...collectors.map(c=>[c.collector_id,c.name] as [string,string])]} onChange={setCollector}/>
   <Drop variant="chip-sm" aria="Учётные данные" label={cred?'Учётные данные: '+(cred==='none'?'нет':credName[cred]):'Учётные данные'} value={cred} options={[['','любые'],['ssh','SSH'],['winrm','WinRM'],['snmp','SNMPv3'],['none','нет учёток']]} onChange={setCred}/>
   <button className="chip sm" aria-pressed={!hideOff} style={!hideOff?{background:'#E6F1F8',fontWeight:600}:undefined} onClick={()=>setHideOff(!hideOff)}>отключённые</button>
   <button className="chip sm" aria-pressed={onlyNew} style={onlyNew?{background:'#E6F1F8',fontWeight:600}:undefined} onClick={()=>setOnlyNew(!onlyNew)}>с новыми</button>
   <input className="chip sm" aria-label="Поиск сегмента" placeholder="Поиск: сеть, имя" value={filter} onChange={e=>setFilter(e.target.value)} style={{width:filter?140:118,outline:'none'}}/>
   {isAdmin&&(segs?.items??[]).some(g=>g.active)?(()=>{const act_=(segs?.items??[]).filter(g=>g.active),on=act_.filter(g=>g.auto_collect).length;
    // C58.15: автосбор найденных узлов — цели по портам и учёткам в области, без учётки — минимальная запись
    return <Drop variant="chip-sm" aria="Автосбор" label={'Автосбор: '+(on===act_.length?'вкл':on===0?'выкл':'частично')} value={on===act_.length?'on':on===0?'off':''} options={[['on','включить на всех сегментах'],['off','выключить на всех сегментах']]}
     onChange={v=>void act(async()=>{for(const g of act_)if(g.auto_collect!==(v==='on'))await api.patchDiscoveryNetwork(g.network_id,csrf,{revision:g.revision,auto_collect:v==='on'});return v==='on'?'Автосбор включён: обнаруженные устройства собираются сами':'Автосбор выключен: устройства — только вручную'})}/>})():null}
   {isAdmin&&collectors.length?<span style={{position:'relative'}}><button className="chip sm d" aria-expanded={adding} onClick={()=>setAdding(!adding)}>+ Сегмент вручную</button>
    {adding?<SegmentForm csrf={csrf} site={site} collectors={collectors} onClose={()=>setAdding(false)} onSaved={(t,c)=>{setAdding(false);setFilter('');setOnlyNew(false);setCred('');setCollector('');setClosed(x=>({...x,[c]:false}));void act(async()=>t)}}/>:null}</span>:null}
  </span></h3>
  <table><thead><tr><Th k="name" label="Коллектор / сегмент" sort={sort} desc={desc} onSort={onSort}/><Th k="cidr" label="Сеть" sort={sort} desc={desc} onSort={onSort}/><Th k="devices" label="Устройств" sort={sort} desc={desc} onSort={onSort}/><Th k="new" label="Не в учёте" sort={sort} desc={desc} onSort={onSort}/><th>Учётные данные</th><th>Обнаружение</th></tr></thead>
   <tbody>{groups.map(({c,own,devices,fresh})=>{const shut=closed[c.collector_id];const ps=(props?.items??[]).filter(p=>p.collector_id===c.collector_id);return <Fragment key={c.collector_id}>
    <tr className="grp"><td><button className="a" style={{color:'var(--text)',fontWeight:600}} aria-expanded={!shut} onClick={()=>setClosed(x=>({...x,[c.collector_id]:!shut}))}>{shut?'▸':'▾'}</button> <span className={'dot '+(c.online?'ok':'ba')}/>{c.name} <span>· {[c.address,c.os_name??(c.platform==='windows'?'Windows':c.platform==='linux'?'Linux':null)].filter(Boolean).join(' · ')}</span>{c.online?null:<span style={{color:'var(--bad)'}}> · нет связи {since(c.last_contact_at)}</span>}</td>
     <td/><td className="mono">{n(devices)}</td><td className="mono" style={fresh?{color:'var(--bad)'}:undefined}>{n(fresh)}</td><td style={{fontWeight:400}}>{c.credentials}</td>
     <td style={{fontWeight:400}}>{canRun&&c.segments?<button className="a" disabled={busy} onClick={()=>void act(async()=>{const r=await c58.scanAll(csrf,{collector_id:c.collector_id});return c.name+': сегментов в очереди '+r.queued+(r.busy?', уже идёт: '+r.busy:'')})}>Сканировать</button>:<span className="muted">{c.segments?'':'сегментов нет'}</span>}</td></tr>
    {shut?null:own.map(({g})=>{const going=g.last_run_state==='running'||g.last_run_state==='queued',empty=g.present_hosts+g.missing_hosts===0;return <tr key={g.network_id} style={g.active?undefined:{opacity:.6}}><td style={{paddingLeft:30}} title={g.stale?'коллектор больше не сообщает эту сеть':undefined}>{g.name}{g.active?null:<span className="t2"> · отключён</span>}{g.stale?<span style={{color:'#86600A'}}> · не сообщается</span>:null}</td><td className="mono">{g.cidr}</td><td className="mono">{n(g.present_hosts)}</td><td className="mono" style={g.new_hosts?{color:'var(--bad)'}:undefined}>{n(g.new_hosts)}</td><td>{credList(g.credentials)}</td><td className="t2">{!g.active?'не обследуется':going?(g.last_run_state==='queued'?'в очереди':'идёт'):g.schedule_minutes?'каждые '+g.schedule_minutes+' мин':when}{g.auto_collect?null:<span style={{color:'#86600A'}}> · без автосбора</span>}
     {going&&canRun?<> · <button className="a" disabled={busy} onClick={()=>void stop(g)}>Остановить</button></>:null}
     {isAdmin?<div style={{display:'flex',flexWrap:'wrap',gap:'0 10px',marginTop:2}}><button className="a" disabled={busy} onClick={()=>setEdit(g)}>Изменить</button><button className="a" disabled={busy} onClick={()=>void toggle(g)}>{g.active?'Отключить':'Включить'}</button><button className="a" disabled={busy||!empty||going} title={!empty?'В сегменте есть найденные узлы — удалить нельзя, только отключить':going?'Сначала остановите обнаружение':undefined} onClick={()=>drop(g)}>Удалить</button></div>:null}</td></tr>})}
    {shut?null:ps.map(p=>{const arp=ARP(nets[c.collector_id],p.cidr);return <tr key={p.proposal_id} style={{background:'#FFFBEF'}}><td style={{paddingLeft:30,color:'#86600A'}}>{reasonName[p.reason]}</td><td className="mono">{p.cidr}</td><td className="muted" colSpan={2}>{[p.via?'через '+p.via:'',arp?arp+' ARP':''].filter(Boolean).join(' · ')}</td>
     <td colSpan={2}>{isAdmin?<><button className="btn s o" disabled={busy} onClick={()=>void decide(p,true)}>Включить</button> <button className="btn s" disabled={busy} onClick={()=>void decide(p,false)}>Не сканировать</button></>:<span className="muted">решает администратор</span>}</td></tr>})}
   </Fragment>})}
   {collectors.length?<tr className="grp"><td colSpan={2} style={{maxWidth:'none'}}><button className="a" style={{color:'var(--text)',fontWeight:600}} aria-expanded={cut} onClick={()=>setCut(!cut)}>{cut?'▾':'▸'} Отсечено автоматически · {ignored.length}</button></td><td colSpan={4} style={{fontWeight:400}} className="t2">{cut?null:ignored.map(ignoredText).join(' · ')}</td></tr>:null}
   {cut?ignored.map((x,i)=><tr key={i}><td style={{paddingLeft:30}}>{x.interface||'—'}</td><td className="mono">{x.cidr}</td><td className="t2" colSpan={4}>{ignoredText(x)}</td></tr>):null}
   {!collectors.length?<tr className="empty-row"><td colSpan={6}>На площадке нет коллектора — установите коллектор, он сам сообщит свои сети, и центр заведёт сегменты</td></tr>:null}
  </tbody></table>
 </div>;
}

// «+ Сегмент вручную» (решение пользователя 10.12): сеть, которую коллектор сам не сообщил (за маршрутизатором без
// ARP и т. п.), — IPv4 не шире /22, обследует выбранный коллектор площадки (C51, POST /api/v1/discovery/networks).
// №245: IPv4-сети пересекаются, когда совпадают по более короткой маске
const cidrsMeet=(a:string,b:string)=>{const p=(x:string)=>{const [ip,m]=x.trim().split('/');return {v:ip.split('.').reduce((s,o)=>s*256+Number(o),0),m:Number(m)}};const x=p(a),y=p(b),size=2**(32-Math.min(x.m,y.m));return Math.floor(x.v/size)===Math.floor(y.v/size)};
function SegmentForm({csrf,site,collectors,onClose,onSaved}:{csrf:string;site:Site;collectors:C58Collector[];onClose:()=>void;onSaved:(t:string,collector:string)=>void}){
 const ref=useOutside(true,onClose);
 const [name,setName]=useState(''),[cidr,setCidr]=useState(''),[collector,setCollector]=useState(collectors[0]?.collector_id??''),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const [have,setHave]=useState<Segment[]>([]);useEffect(()=>{c58.segments({site:site.site_id}).then(p=>setHave(p.items)).catch(()=>undefined)},[site.site_id]);
 // №204: почему «Добавить» неактивна — пишется под полями
 const mask=/^\s*\d{1,3}(?:\.\d{1,3}){3}\/(\d{1,2})\s*$/.exec(cidr);
 const why=!name.trim()?'Укажите название сегмента':!cidr.trim()?'Укажите сеть, например 10.10.20.0/24':!mask?'Сеть — адрес IPv4 с маской, например 10.10.20.0/24':Number(mask[1])<22?'Сеть шире /22: заведите её несколькими сегментами /22 или уже':!collector?'Выберите коллектор':'';
 const near=why?[]:have.filter(g=>cidrsMeet(g.cidr,cidr));
 async function save(){const m=/^\s*\d{1,3}(?:\.\d{1,3}){3}\/(\d{1,2})\s*$/.exec(cidr);if(!m){setErr(new UserError('Сеть — адрес IPv4 с маской, например 10.10.20.0/24'));return}if(Number(m[1])<22){setErr(new UserError('Сеть шире /22: заведите её несколькими сегментами /22 или уже'));return}setBusy(true);setErr(null);try{const x=await api.createDiscoveryNetwork(csrf,{site_id:site.site_id,collector_id:collector,name:name.trim(),cidr:cidr.trim(),probes:['tcp','arp','icmp'],schedule_minutes:null});onSaved('Сегмент «'+x.name+'» ('+x.cidr+') заведён',collector)}catch(e){setErr(e)}finally{setBusy(false)}}
 return <div className="pop" ref={ref} role="dialog" aria-label="Новый сегмент" style={{position:'fixed',left:'50%',top:'18vh',transform:'translateX(-50%)',zIndex:60,width:340,fontWeight:400,color:'var(--text)',fontSize:13,boxShadow:'0 12px 40px rgba(16,24,40,.18)'}}>
  <b style={{fontSize:13.5}}>Сегмент вручную</b>
  <div><div className="lbl">Название</div><input className="inp" aria-label="Название сегмента" value={name} maxLength={128} onChange={e=>setName(e.target.value)} placeholder="Офис, 2 этаж"/></div>
  <div style={{display:'flex',gap:8}}><div style={{flex:1}}><div className="lbl">Сеть (не шире /22)</div><input className="inp" aria-label="Сеть" value={cidr} onChange={e=>setCidr(e.target.value)} placeholder="10.10.20.0/24"/></div>
   <div style={{flex:1,minWidth:0}}><div className="lbl">Коллектор</div><Drop block variant="inp" aria="Коллектор сегмента" label={collectors.find(c=>c.collector_id===collector)?.name??'…'} value={collector} options={collectors.map(c=>[c.collector_id,c.name] as [string,string])} onChange={setCollector}/></div></div>
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:why&&(name||cidr)?<div className="t2" role="status">{why}</div>:near.length?<div className="warn-t" role="status">Пересекается с {near.slice(0,3).map(g=>'«'+g.name+'» ('+g.cidr+')').join(', ')}{near.length>3?' и ещё '+(near.length-3):''} — адреса будут обследоваться дважды</div>:null}
  <div style={{display:'flex',gap:8,justifyContent:'flex-end'}}><button className="btn s" onClick={onClose}>Отмена</button><button className="btn s p" disabled={busy||!!why} title={why||undefined} onClick={()=>void save()}>Добавить</button></div>
 </div>;
}

// №207: изменить название, сеть (только у сегмента без узлов и без идущего обнаружения) и своё расписание сегмента
function SegmentEdit({csrf,seg,onClose,onSaved}:{csrf:string;seg:Segment;onClose:()=>void;onSaved:(t:string)=>void}){
 const ref=useOutside(true,onClose);
 const [name,setName]=useState(seg.name),[cidr,setCidr]=useState(seg.cidr),[mins,setMins]=useState(seg.schedule_minutes?String(seg.schedule_minutes):''),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const empty=seg.present_hosts+seg.missing_hosts===0,going=seg.last_run_state==='running'||seg.last_run_state==='queued';
 const mask=/^\s*\d{1,3}(?:\.\d{1,3}){3}\/(\d{1,2})\s*$/.exec(cidr),m=Number(mins.trim()),cidrChanged=cidr.trim()!==seg.cidr;
 const why=!name.trim()?'Укажите название':!mask?'Сеть — адрес IPv4 с маской, например 10.10.20.0/24':Number(mask[1])<22?'Сеть шире /22: заведите несколькими сегментами':cidrChanged&&!empty?'В сегменте есть найденные узлы — сеть менять нельзя: заведите новый сегмент, этот отключите':cidrChanged&&going?'Идёт обнаружение — сначала остановите его':mins.trim()!==''&&(!Number.isInteger(m)||m<60||m>10080)?'Расписание — от 60 до 10080 мин или пусто (по расписанию площадки)':'';
 async function save(){setBusy(true);setErr(null);try{const body:{revision:string;name?:string;cidr?:string;schedule_minutes?:number}={revision:seg.revision};
  if(name.trim()!==seg.name)body.name=name.trim();if(cidrChanged)body.cidr=cidr.trim();const sm=mins.trim()===''?0:m;if(sm!==(seg.schedule_minutes??0))body.schedule_minutes=sm;
  const x=await api.patchDiscoveryNetwork(seg.network_id,csrf,body);onSaved('Сегмент «'+x.name+'» ('+x.cidr+') изменён')}catch(e){setErr(e)}finally{setBusy(false)}}
 return <div className="pop" ref={ref} role="dialog" aria-label="Изменить сегмент" style={{position:'fixed',left:'50%',top:'18vh',transform:'translateX(-50%)',zIndex:60,width:360,fontWeight:400,color:'var(--text)',fontSize:13,boxShadow:'0 12px 40px rgba(16,24,40,.18)'}}>
  <b style={{fontSize:13.5}}>Сегмент «{seg.name}»</b>
  <div><div className="lbl">Название</div><input className="inp" aria-label="Название сегмента" value={name} maxLength={128} onChange={e=>setName(e.target.value)}/></div>
  <div style={{display:'flex',gap:8}}><div style={{flex:1}}><div className="lbl">Сеть (не шире /22)</div><input className="inp" aria-label="Сеть" value={cidr} disabled={!empty} title={empty?undefined:'В сегменте есть узлы — сеть не меняется'} onChange={e=>setCidr(e.target.value)}/></div>
   <div style={{flex:1}}><div className="lbl">Своё расписание, мин</div><input className="inp" aria-label="Расписание, мин" type="number" min={60} max={10080} value={mins} placeholder="как у площадки" onChange={e=>setMins(e.target.value)}/></div></div>
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:why?<div className="t2" role="status">{why}</div>:!empty?<div className="t2">Сеть не меняется: в сегменте есть узлы.</div>:null}
  <div style={{display:'flex',gap:8,justifyContent:'flex-end'}}><button className="btn s" onClick={onClose}>Отмена</button><button className="btn s p" disabled={busy||!!why} title={why||undefined} onClick={()=>void save()}>Сохранить</button></div>
 </div>;
}

function RoomsCard({site,onExpired}:{site:Site;onExpired:()=>void}){
 const [infra]=useLoad<InfraTree>(()=>api.infraTree(site.site_id,false),[site.site_id],onExpired);
 const rows=(infra?.items??[]).filter(x=>x.kind==='room'||x.kind==='rack');
 const dot=(c:string)=>c==='red'?'ba':c==='yellow'?'wa':c==='green'?'ok':'gr';
 return <div className="card" style={{overflow:'hidden'}}><h3>Помещения и стойки<span className="r">{site.rooms} / {site.racks}</span></h3>
  <table><thead><tr><th>Помещение / стойка</th><th>Юниты</th><th>Сведения</th></tr></thead><tbody>
   {rows.map((x,i)=>x.kind==='room'?<tr key={i} className="grp"><td>{x.name}</td><td/><td style={{fontWeight:400}} className="t2">{x.detail}</td></tr>
    :<tr key={i}><td style={{paddingLeft:30}}><span className={'dot '+dot(x.color)}/>{x.name}</td><td className="mono t2">{x.units}</td><td className="t2">{x.detail}</td></tr>)}
   {infra&&!rows.length?<tr className="empty-row"><td colSpan={3}>Помещений нет — «Состояние» → ось «Инфраструктура» → «+ Помещение»</td></tr>:null}
  </tbody></table></div>;
}

function SystemsCard({site,onOpenSystem,onExpired}:{site:Site;onOpenSystem?:(uid:string)=>void;onExpired:()=>void}){
 const [page]=useLoad(()=>c58.siteSystems(site.site_id,{limit:500}),[site.site_id],onExpired);
 return <div className="card" style={{overflow:'hidden'}}><h3>Системы с хостами на площадке<span className="r">{page?n(page.total):'…'}</span></h3>
  <table><thead><tr><th>Система</th><th>Критичность</th><th>Среды</th><th>Компонентов</th><th>Хостов на площадке</th></tr></thead><tbody>
   {(page?.items??[]).map(s=><tr key={s.service_uid} className={onOpenSystem?'click':''} onClick={()=>onOpenSystem?.(s.service_uid)}><td><a>{s.name}</a></td><td>{s.criticality==='high'||s.criticality==='critical'?<span className="tag crit" style={{background:'#E8ECF4',color:'#1F2E48',fontWeight:600}}>{critName[s.criticality]}</span>:<span className="t2">{critName[s.criticality]}</span>}</td><td className="t2">{s.environments}</td><td className="mono">{n(s.components)}</td><td className="mono">{n(s.hosts)}</td></tr>)}
   {page&&!page.items.length?<tr className="empty-row"><td colSpan={5}>Хосты площадки не привязаны к системам</td></tr>:null}
  </tbody></table></div>;
}

function HistoryCard({site,ver,onExpired}:{site:Site;ver:number;onExpired:()=>void}){
 const [page]=useLoad(()=>c58.siteHistory(site.site_id,{limit:200}),[site.site_id,ver],onExpired);
 return <div className="card" style={{overflow:'hidden'}}><h3>История площадки<span className="r">{page?n(page.total):'…'}</span></h3>
  <table><thead><tr><th>Время</th><th>Автор</th><th>Событие</th><th>Объект</th></tr></thead><tbody>
   {(page?.items??[]).map((e:SiteEvent,i)=><tr key={i}><td className="t2">{seen(e.occurred_at)}</td><td>{e.actor==='schedule'?'по расписанию':e.actor}</td><td>{actionName[e.action]??e.action}</td><td className="t2">{e.object_label||(e.object_type==='site'?site.name:e.object_type)}</td></tr>)}
   {page&&!page.items.length?<tr className="empty-row"><td colSpan={4}>Событий пока нет</td></tr>:null}
  </tbody></table></div>;
}

export const useSitesCount=(onExpired:()=>void)=>{const [s]=useLoad(()=>c58.sites(),[],onExpired);return useMemo(()=>s?.total,[s])};

// C58.11 (итоговый макет 25): «Качество данных» площадки — полнота, корректность, актуальность; полнота по полям,
// заполненность сегментов обнаружения; справа — «По площадкам» (выбор строки открывает ту площадку).
const fieldName:Record<QualityField['field'],string>={system:'Система',accountable:'Ответственный',site_segment:'Площадка и сегмент',rack:'Стойка (физические)',criticality:'Критичность системы'};
const qColor=(v:number|null)=>v===null?'var(--text-2)':v>=90?'var(--ok)':v>=80?'#86600A':'var(--bad)';
const fillColor=(v:number)=>v>=95?'var(--bad)':v>=80?'#86600A':'var(--ok)';
const pc=(v:number|null)=>v===null?'—':v+' %';
function Meter({v,color}:{v:number;color:string}){return <><span className="meter"><i style={{width:Math.max(0,Math.min(100,v))+'%',background:color}}/></span> <span className="mono">{v} %</span></>}
function QualityCard({site,byArea,onOpenArea,onCloseArea,onPickSite,onOpenDiscovery,onExpired}:{site:Site;byArea:boolean;onOpenArea:()=>void;onCloseArea:()=>void;onPickSite?:(id:string)=>void;onOpenDiscovery?:()=>void;onExpired:()=>void}){
 const [q,err]=useLoad(()=>c58.siteQuality(site.site_id),[site.site_id],onExpired);
 const [all]=useLoad(()=>c58.sitesQuality(),[],onExpired);
 const s=q?.site;
 const dis=s?s.discrepancies:0,dup=s?s.duplicates:0;
 return <>
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div style={{display:'grid',gridTemplateColumns:'repeat(3,1fr)',gap:12}}>
   <div className="tile"><small>Полнота</small><b style={{color:qColor(s?.completeness??null)}}>{s?pc(s.completeness):'…'}</b><div className="t2" style={{fontSize:12}}>заполнены система, ответственный, площадка</div></div>
   <div className="tile"><small>Корректность</small><b style={{color:qColor(s?.correctness??null)}}>{s?pc(s.correctness):'…'}</b><div className="t2" style={{fontSize:12}}>{n(dis)} {plural(dis,'расхождение','расхождения','расхождений')}, {n(dup)} {plural(dup,'дубль','дубля','дублей')}</div></div>
   <div className="tile"><small>Актуальность</small><b style={{color:qColor(s?.freshness??null)}}>{s?pc(s.freshness):'…'}</b><div className="t2" style={{fontSize:12}}>сбор не старше 24 ч</div></div></div>
  <div className="card" style={{overflow:'hidden'}}><h3>Полнота по полям<span className="r"><button className="a" onClick={onOpenArea}>сравнить площадки →</button></span></h3><table><thead><tr><th>Поле</th><th>Заполнено</th><th style={{textAlign:'right'}}>Пусто</th></tr></thead><tbody>
   {(s?.fields??[]).map(f=>{const v=f.total?Math.round(f.filled*100/f.total):null;return <tr key={f.field}><td>{fieldName[f.field]}</td><td>{v===null?<span className="t2">{f.field==='rack'?'нет физических хостов':f.field==='criticality'?'нет хостов в системах':'нет хостов'}</span>:<Meter v={v} color={qColor(v)}/>}</td><td className="mono" style={{textAlign:'right'}}>{n(f.total-f.filled)}</td></tr>})}
   {s&&!s.hosts?<tr className="empty-row"><td colSpan={3}>На площадке нет хостов в реестре</td></tr>:null}</tbody></table></div>
  <div className="card" style={{overflow:'hidden'}}><h3>Заполненность сегментов{onOpenDiscovery?<span className="r"><a onClick={onOpenDiscovery}>все адреса →</a></span>:null}</h3><table><thead><tr><th>Сегмент</th><th>Сеть</th><th>Занято адресов</th><th style={{textAlign:'right'}}>Свободно</th><th style={{textAlign:'right'}}>Адреса без хоста в реестре</th></tr></thead><tbody>
   {(q?.segments??[]).map(g=>{const v=Math.round(g.used*100/g.capacity);return <tr key={g.network_id}><td>{g.name}</td><td className="mono">{g.cidr}</td><td><Meter v={v} color={fillColor(v)}/></td><td className="mono" style={{textAlign:'right'}}>{n(g.free)}</td><td className="mono" style={{textAlign:'right'}}>{g.unregistered?<span className="n">{n(g.unregistered)}</span>:0}</td></tr>})}
   {q&&!q.segments.length?<tr className="empty-row"><td colSpan={5}>Сегментов обнаружения нет — «Коллекторы и сегменты»</td></tr>:null}</tbody></table></div>
  {byArea?<div className="side-r slide" role="complementary" aria-label="По площадкам" style={{width:330}}><button className="drawer-x" aria-label="Закрыть" onClick={onCloseArea}>×</button>
   <b style={{fontSize:14}}>По площадкам</b>
   <table style={{fontSize:12.5}}><thead><tr><th>Площадка</th><th>Полнота</th><th>Корр.</th></tr></thead><tbody>
    {(all?.items??[]).map(x=><tr key={x.site_id} className={'click'+(x.site_id===site.site_id?' sel':'')} aria-selected={x.site_id===site.site_id} onClick={()=>onPickSite?.(x.site_id)}><td style={{textAlign:'left'}}>{x.name}</td>
     <td style={{color:x.completeness!==null&&x.completeness<90?qColor(x.completeness):undefined}}>{pc(x.completeness)}</td><td style={{color:x.correctness!==null&&x.correctness<90?qColor(x.correctness):undefined}}>{pc(x.correctness)}</td></tr>)}</tbody></table></div>:null}
 </>;
}
