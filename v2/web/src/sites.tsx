import {Fragment,useEffect,useMemo,useState} from 'react';
import {api,ApiError,c58,errorMessage,type C58Collector,type CollectorNetworks,type InfraTree,type Segment,type SegmentProposal,type Site,type SiteSchedule,type Subject} from './api';
import {fmt,useLoad} from './ui';

// C58.06 — «Площадки» по макету 23 (decisions/C58-mockups): список площадок (поиск, «без коллектора», сортировка),
// «+ Площадка» и «Переименовать» (администратор, №156), «Обнаружить на площадке» и расписание; коллекторы → сегменты,
// сети, ждущие решения («Включить» / «Не сканировать»), отсечённые автоматически; помещения и стойки справа.

const blockerName:Record<string,string>={collectors:'коллекторы',agents:'агенты',assets:'активы',networks:'сегменты',infra_objects:'помещения и стойки',history:'история источников',last_site:'это единственная площадка'};
const reasonName:Record<SegmentProposal['reason'],string>={routed:'найдена за маршрутизатором',too_wide:'шире /22 — включить частями',other_collector:'уже у другого коллектора'};
const ignoredName:Record<string,string>={loopback:'loopback',link_local:'link-local',ipv6:'IPv6',virtual_interface:'виртуальный интерфейс',point_to_point:'точка-точка',default_route:'маршрут по умолчанию',down:'интерфейс выключен',too_wide:'шире /8'};
const schedules:[number|null,string][]=[[null,'вручную'],[60,'каждый час'],[360,'каждые 6 ч'],[1440,'ежедневно'],[10080,'еженедельно']];
const ago=(v:string|null)=>{if(!v)return '—';const m=Math.floor((Date.now()-new Date(v).getTime())/60000);return m<60?m+' мин назад':m<2880?Math.floor(m/60)+' ч назад':new Date(v).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})};

export function SitesView({csrf,isAdmin,canRun,onExpired,onOpenInstall}:{csrf:string;isAdmin:boolean;canRun:boolean;onExpired:()=>void;onOpenInstall?:()=>void}){
 const [n,setN]=useState(0),[q,setQ]=useState(''),[noCollector,setNoCollector]=useState(false),[sortAssets,setSortAssets]=useState(true),[open,setOpen]=useState('');
 const [note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[busy,setBusy]=useState(false),[creating,setCreating]=useState(false);
 const [sites,error]=useLoad(()=>c58.sites({q:q||undefined,sort:sortAssets?'assets':'name',order:sortAssets?'desc':'asc'}),[q,sortAssets,n],onExpired);
 const [cols]=useLoad(()=>c58.collectors(),[n],onExpired);
 useEffect(()=>{if(!open&&sites?.items[0])setOpen(sites.items[0].site_id)},[sites]);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),8000);return()=>clearTimeout(t)},[note]);
 const list=(sites?.items??[]).filter(s=>!noCollector||s.collectors===0);
 const offline=(id:string)=>(cols?.items??[]).filter(c=>c.site_id===id&&!c.online).length;
 const site=(sites?.items??[]).find(s=>s.site_id===open);
 async function act(fn:()=>Promise<string>){setBusy(true);setErr(null);try{setNote(await fn());setN(x=>x+1)}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="sites-screen">
  <aside className="panel sites-list" aria-label="Площадки">
   <div className="panel-head"><h2>Площадки · {sites?fmt(sites.total):'…'}</h2>{isAdmin?<button className="button small" onClick={()=>setCreating(true)}>+ Площадка</button>:null}</div>
   <input type="search" aria-label="Поиск площадки" placeholder="Поиск: площадка, ответственная группа" value={q} onChange={e=>setQ(e.target.value)}/>
   <div className="systems-toolbar"><button className={'chip'+(noCollector?'':' add')} aria-pressed={noCollector} onClick={()=>setNoCollector(!noCollector)}>без коллектора</button>
    <button className="link small" onClick={()=>setSortAssets(!sortAssets)}>{sortAssets?'по числу хостов ↓':'по имени ↑'}</button></div>
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   {list.map(s=><button key={s.site_id} className={'site-item'+(s.site_id===open?' active':'')} onClick={()=>setOpen(s.site_id)}>
    <span><span className={'hdot '+(!s.collectors?'h-grey':offline(s.site_id)?'h-red':'h-green')}/> <b>{s.name}</b><small>{s.collectors?s.collectors+' колл. · '+s.networks+' сегм.'+(offline(s.site_id)?' · нет связи: '+offline(s.site_id):''):'нет коллектора'}</small></span><span className="muted">{fmt(s.assets)}</span></button>)}
   {sites&&!list.length?<p className="muted small">Площадок по фильтру нет.</p>:null}
  </aside>
  <section className="site-card">
   {note?<div className="notice" role="status">{note}</div>:null}{err?<div className="error" role="alert">{errorMessage(err)}</div>:null}
   {creating?<SiteForm csrf={csrf} onClose={()=>setCreating(false)} onSaved={s=>{setCreating(false);setOpen(s.site_id);setNote('Площадка «'+s.name+'» создана — можно ставить коллектор');setN(x=>x+1)}} onExpired={onExpired}/>:null}
   {site?<SiteCard key={site.site_id+n} csrf={csrf} site={site} isAdmin={isAdmin} canRun={canRun} busy={busy} collectors={(cols?.items??[]).filter(c=>c.site_id===site.site_id)} act={act} onOpenInstall={onOpenInstall} onExpired={onExpired} onDeleted={()=>{setOpen('');setN(x=>x+1)}}/>:sites&&!sites.items.length?<div className="empty"><span>⌂</span><h3>Площадок нет</h3><p>Создайте площадку, затем установите на ней коллектор.</p></div>:null}
  </section>
 </div>;
}

function SiteForm({csrf,site,onClose,onSaved,onExpired}:{csrf:string;site?:Site;onClose:()=>void;onSaved:(s:Site)=>void;onExpired:()=>void}){
 const [name,setName]=useState(site?.name??''),[team,setTeam]=useState(site?.fallback_subject_id??''),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const [teams]=useLoad<{items:Subject[]}>(()=>api.subjects('team'),[],onExpired);
 async function save(){setBusy(true);setErr(null);try{onSaved(site?await c58.patchSite(csrf,site.site_id,site.revision,{...(name.trim()!==site.name?{name:name.trim()}:{}),...(team!==site.fallback_subject_id?{fallback_subject_id:team}:{})}):await c58.createSite(csrf,name.trim(),team))}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="panel scan-form" role="form" aria-label={site?'Изменить площадку':'Новая площадка'}>
  <label className="field grow"><span>Название площадки</span><input aria-label="Название площадки" value={name} maxLength={128} onChange={e=>setName(e.target.value)} placeholder="Филиал Казань"/></label>
  <label className="field"><span>Ответственная группа (резерв)</span><select aria-label="Ответственная группа" value={team} onChange={e=>setTeam(e.target.value)}><option value="">выберите команду…</option>{(teams?.items??[]).filter(t=>t.active).map(t=><option key={t.subject_id} value={t.subject_id}>{t.name}</option>)}</select></label>
  <button className="button" onClick={onClose}>Отмена</button><button className="button primary" disabled={busy||!name.trim()||!team||(!!site&&name.trim()===site.name&&team===site.fallback_subject_id)} onClick={()=>void save()}>{site?'Сохранить':'Создать'}</button>
  {err?<div className="error" role="alert">{err instanceof ApiError&&err.status===409?'Площадка с таким названием уже есть':err instanceof ApiError&&err.status===412?'Площадку изменили — обновите страницу':errorMessage(err)}</div>:null}
 </div>;
}

function SiteCard({csrf,site,isAdmin,canRun,busy,collectors,act,onOpenInstall,onExpired,onDeleted}:{csrf:string;site:Site;isAdmin:boolean;canRun:boolean;busy:boolean;collectors:C58Collector[];act:(fn:()=>Promise<string>)=>Promise<void>;onOpenInstall?:()=>void;onExpired:()=>void;onDeleted:()=>void}){
 const [editing,setEditing]=useState(false),[filter,setFilter]=useState(''),[onlyNew,setOnlyNew]=useState(false),[cut,setCut]=useState(false);
 const [segs]=useLoad(()=>c58.segments({site:site.site_id}),[site.site_id],onExpired);
 const [props]=useLoad(()=>c58.proposals({site:site.site_id}),[site.site_id],onExpired);
 const [sched]=useLoad<{items:SiteSchedule[]}>(()=>c58.siteSchedules(site.site_id),[site.site_id],onExpired);
 const [infra]=useLoad<InfraTree>(()=>api.infraTree(site.site_id,false),[site.site_id],onExpired);
 const [nets,setNets]=useState<Record<string,CollectorNetworks|null>>({});
 useEffect(()=>{if(!cut)return;for(const c of collectors)if(!(c.collector_id in nets))c58.collectorNetworks(c.collector_id).then(x=>setNets(m=>({...m,[c.collector_id]:x}))).catch(()=>setNets(m=>({...m,[c.collector_id]:null})))},[cut]);
 const s=sched?.items[0],online=collectors.filter(c=>c.online).length,waiting=(props?.items??[]).length;
 const match=(g:Segment)=>(!filter||(g.name+' '+g.cidr).toLowerCase().includes(filter.toLowerCase()))&&(!onlyNew||g.new_hosts>0);
 const decide=(p:SegmentProposal,accept:boolean)=>act(async()=>{if(accept){let parts:string[]|undefined;if(p.reason==='too_wide'){const v=window.prompt('Сеть '+p.cidr+' шире /22. Какие части включить (через запятую, каждая не шире /22)?','');if(!v)return 'Отменено';parts=v.split(',').map(x=>x.trim()).filter(Boolean)}await c58.acceptProposal(csrf,p.proposal_id,p.revision,parts);return 'Сеть '+p.cidr+' включена'}await c58.rejectProposal(csrf,p.proposal_id,p.revision);return 'Сеть '+p.cidr+' не сканируется'});
 const [tab,setTab]=useState<'segments'|'rooms'>('segments');
 const rooms=(infra?.items??[]).filter(x=>x.kind==='room'||x.kind==='rack');
 const ignored=Object.values(nets).flatMap(x=>x?.ignored??[]);
 return <>
  <div className="site-card-head"><h1>{site.name}</h1><span className="spacer"/>
   {isAdmin?<button className="button" onClick={()=>setEditing(!editing)}>Переименовать</button>:null}
   {isAdmin&&onOpenInstall?<button className="button" onClick={onOpenInstall}>Установить коллектор…</button>:null}
   {isAdmin&&!site.blockers.length?<button className="button" disabled={busy} onClick={()=>{if(window.confirm('Удалить пустую площадку «'+site.name+'»?'))void act(async()=>{await c58.deleteSite(csrf,site.site_id,site.revision);onDeleted();return 'Площадка удалена'})}}>Удалить</button>:null}
   {canRun?<><select aria-label="Расписание площадки" disabled={busy||!s} value={String(s?.active?s.schedule_minutes:null)} onChange={e=>{if(s){const m=e.target.value==='null'?null:Number(e.target.value);void act(async()=>{await c58.setSiteSchedule(csrf,site.site_id,s.revision,m);return 'Расписание площадки: '+schedules.find(x=>x[0]===m)?.[1]})}}}>{schedules.map(([m,l])=><option key={String(m)} value={String(m)}>Расписание: {l}</option>)}</select>
    <button className="button primary" disabled={busy||!site.networks} onClick={()=>void act(async()=>{const r=await c58.scanAll(csrf,{site_id:site.site_id});return 'Обнаружение на площадке: сегментов '+r.queued+(r.busy?', уже идёт: '+r.busy:'')})}>Обнаружить на площадке</button></>:null}
  </div>
  {editing?<SiteForm csrf={csrf} site={site} onClose={()=>setEditing(false)} onSaved={x=>void act(async()=>{setEditing(false);return 'Сохранено: '+x.name})} onExpired={onExpired}/>:null}
  <div className="panel site-facts" style={{padding:'14px 16px'}}>
   <div><span>Ответственная группа</span>{site.fallback_name||'—'}</div>
   <div><span>Коллекторы</span>{collectors.length?collectors.length+' · '+(online===collectors.length?'все в сети':'без связи: '+(collectors.length-online)):'нет — установите коллектор'}</div>
   <div><span>Сегменты</span>{site.networks}{waiting?<span className="amber-text"> · {waiting} ждут решения</span>:null}</div>
   <div><span>Помещения и стойки</span>{site.infra_objects}</div>
   <div><span>Хостов · агентов</span>{fmt(site.assets)} · {fmt(site.agents)}</div>
   {site.blockers.length&&isAdmin?<div><span>Удалить нельзя</span><small className="muted">{site.blockers.map(b=>blockerName[b]??b).join(', ')}</small></div>:null}
  </div>
  <div className="card-tabs-bar site-tabs" role="tablist" aria-label="Разделы площадки"><button role="tab" aria-selected={tab==='segments'} className={tab==='segments'?'active':''} onClick={()=>setTab('segments')}>Коллекторы и сегменты</button><button role="tab" aria-selected={tab==='rooms'} className={tab==='rooms'?'active':''} onClick={()=>setTab('rooms')}>Помещения и стойки · {site.infra_objects}</button></div>
  <div className="site-columns">
   {tab==='segments'?<>
   <div className="table-panel dense"><div className="systems-toolbar" style={{padding:'10px 12px'}}><b>Коллекторы → сегменты</b><span className="spacer"/>
    <button className={'chip'+(onlyNew?'':' add')} aria-pressed={onlyNew} onClick={()=>setOnlyNew(!onlyNew)}>с новыми</button>
    <input className="toolbar-search" aria-label="Поиск сегмента" placeholder="Поиск: сеть, имя" value={filter} onChange={e=>setFilter(e.target.value)}/></div>
    <div className="table-scroll"><table className="systems-table segments-table"><thead><tr><th>Коллектор / сегмент</th><th>Сеть</th><th className="num">Устройств</th><th className="num">Не в учёте</th><th>Обнаружение</th></tr></thead>
     <tbody>{collectors.map(c=><Fragment key={c.collector_id}>
      <tr className="collector-line"><td><span className={'hdot '+(c.online?'h-green':'h-red')}/> {c.name}<span className="muted"> {c.address?'· '+c.address:''}{c.platform?' · '+(c.platform==='windows'?'Windows':'Linux'):''}</span>{c.online?null:<span className="problem-text small"> · нет связи</span>}</td><td/><td className="num">{fmt(c.devices)}</td><td className="num problem-text">{c.new_hosts||''}</td>
       <td>{canRun&&c.segments?<button className="link" disabled={busy} onClick={()=>void act(async()=>{const r=await c58.scanAll(csrf,{collector_id:c.collector_id});return c.name+': сегментов в очереди '+r.queued})}>Сканировать</button>:<span className="muted">{c.segments?'':'сегментов нет'}</span>}</td></tr>
      {(segs?.items??[]).filter(g=>g.collector_id===c.collector_id&&match(g)).map(g=><tr key={g.network_id} className={g.active?'':'muted'}><td style={{paddingLeft:28}}>{g.name}{!g.active?' · выключен':''}{g.stale?<span className="amber-text"> · не сообщается</span>:null}</td><td className="mono">{g.cidr}</td><td className="num">{fmt(g.present_hosts)}</td><td className="num problem-text">{g.new_hosts||''}</td><td className="time">{g.last_run_at?ago(g.last_run_at)+(g.last_run_state==='failed'?' · ошибка':''):'ещё не было'}</td></tr>)}
      {(props?.items??[]).filter(p=>p.collector_id===c.collector_id).map(p=><tr key={p.proposal_id} className="proposal-line"><td style={{paddingLeft:28}} className="amber-text">{reasonName[p.reason]}</td><td className="mono">{p.cidr}</td><td className="muted">{p.via?'через '+p.via:''}</td>
       <td colSpan={2}>{isAdmin?<span className="proposal-actions"><button className="button small primary-sm" disabled={busy} onClick={()=>void decide(p,true)}>Включить</button><button className="button small" disabled={busy} onClick={()=>void decide(p,false)}>Не сканировать</button></span>:<span className="muted small">решает администратор</span>}</td></tr>)}
     </Fragment>)}
     {collectors.length?<tr><td colSpan={5}><button className="link plain" aria-expanded={cut} onClick={()=>setCut(!cut)}>{cut?'▾':'▸'} Отсечено автоматически{cut?' · '+ignored.length:''}</button>{cut?<div className="muted small">{ignored.length?ignored.map(x=>(x.interface?x.interface+' ':'')+x.cidr+' ('+(ignoredName[x.reason]??x.reason)+')').join(' · '):'ничего не отсечено или коллекторы ещё не сообщили сети'}</div>:null}</td></tr>:null}
     </tbody></table></div>
    {!collectors.length?<div className="empty"><span>⌁</span><h3>На площадке нет коллектора</h3><p>Установите коллектор — он сам сообщит свои сети, и центр заведёт сегменты.</p></div>:null}
   </div>
   </>:<section className="panel collectors-panel rooms-panel" aria-label="Помещения и стойки"><div className="panel-head"><h2>Помещения и стойки</h2></div>
    {rooms.length?rooms.map((x,i)=><div key={i} className={x.kind==='room'?'collector-row':'segment-row'} style={x.kind==='rack'?{paddingLeft:14}:undefined}>{x.kind==='room'?<b>{x.name}</b>:<><span><span className={'hdot h-'+(x.color==='red'?'red':x.color==='yellow'?'yellow':x.color==='green'?'green':'grey')}/> {x.name}</span><span className="muted">{x.units||x.detail}</span></>}</div>):<p className="muted small">Помещений нет — «Состояние» → ось «Инфраструктура» → «+ Помещение».</p>}
   </section>}
  </div>
 </>;
}

export const useSitesCount=(onExpired:()=>void)=>{const [s]=useLoad(()=>c58.sites(),[],onExpired);return useMemo(()=>s?.total,[s])};
