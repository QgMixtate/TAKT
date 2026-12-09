import {useEffect,useMemo,useState} from 'react';
import {api,ApiError,c58,errorMessage,type C58Collector,type DeviceKind,type DeviceOutcome,type DeviceQuery,type DeviceRef,type RSMComponentRow,type Segment,type SegmentProposal,type SiteSchedule} from './api';
import {fmt,useLoad} from './ui';

// C58.06 — «Обнаружение» по макету 22 (decisions/C58-mockups): сводка, «Сканировать сейчас» (адрес, диапазон, подсеть —
// только внутри сегментов), «Обнаружить всё» и расписание, обнаруженные устройства с фильтрами и групповыми
// действиями («Взять в учёт», «Привязать к системе…» — всплывающим окном, «Собрать подробно», «Ещё»), справа —
// коллекторы и сегменты по площадкам с сетями, ждущими решения.

const kindName:Record<DeviceKind,[string,string]>={windows:['С','Windows'],linux:['С','Linux'],network:['К','сетевое (SNMP)'],web:['В','веб-интерфейс'],unknown:['?','нет данных']};
const views:[string,string,Partial<DeviceQuery>][]=[['new','Не в учёте',{disposition:'new',state:'present'}],['all','Все',{}],['taken','В учёте',{disposition:'taken'}],['ignored','Не учитывать',{disposition:'ignored'}],['missing','Пропали',{state:'missing'}]];
const day=(v:string)=>{const d=new Date(v),t=new Date();return d.toDateString()===t.toDateString()?'сегодня '+d.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'}):d.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})};
const ago=(v:string|null)=>{if(!v)return '';const m=Math.floor((Date.now()-new Date(v).getTime())/60000);return m<60?m+' мин':m<2880?Math.floor(m/60)+' ч':Math.floor(m/1440)+' дн'};
const codeName:Record<string,string>={REQUESTED:'ждёт коллектор',IN_REGISTRY:'уже в реестре',BOUND:'привязан',TAKE_PENDING:'уже ждёт коллектор',IGNORED:'не учитывается',NOT_FOUND:'не найдено',TAKEN:'уже в учёте',NOT_IGNORED:'не было в «Не учитывать»',NO_METHOD:'нет SSH/WinRM/SNMP',NO_CREDENTIAL:'нет учётных данных в области коллектора',TARGET_EXISTS:'цель уже есть',INVALID:'ошибка',QUEUED:'в очереди',AGENT_PRESENT:'агент уже есть',INSTALL_RUNNING:'установка уже идёт'};
const summary=(items:DeviceOutcome[])=>{const m=new Map<string,number>();for(const o of items){const k=o.result==='done'?(o.code?codeName[o.code]??o.code:'выполнено'):codeName[o.code??'']??o.code??o.result;m.set(k,(m.get(k)??0)+1)}return [...m.entries()].map(([k,v])=>k+': '+v).join(' · ')};
const schedules:[number|null,string][]=[[null,'вручную'],[60,'каждый час'],[360,'каждые 6 ч'],[1440,'ежедневно'],[10080,'еженедельно']];
const reasonName:Record<SegmentProposal['reason'],string>={routed:'найдена за маршрутизатором',too_wide:'шире /22 — включить частями',other_collector:'уже у другого коллектора'};

export function DevicesTab({csrf,isAdmin,canRun,onExpired,onOpenAsset}:{csrf:string;isAdmin:boolean;canRun:boolean;onExpired:()=>void;onOpenAsset?:(uid:string)=>void}){
 const [view,setView]=useState('new'),[q,setQ]=useState(''),[typed,setTyped]=useState(''),[site,setSite]=useState(''),[kind,setKind]=useState<DeviceKind|''>(''),[seen,setSeen]=useState(''),[port,setPort]=useState(''),[network,setNetwork]=useState(''),[addMenu,setAddMenu]=useState(false);
 const [sort,setSort]=useState('ip'),[desc,setDesc]=useState(false),[offset,setOffset]=useState(0),[n,setN]=useState(0);
 const [sel,setSel]=useState<DeviceRef[]>([]),[busy,setBusy]=useState(false),[note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[bind,setBind]=useState(false),[more,setMore]=useState(false),[side,setSide]=useState(false);
 const [target,setTarget]=useState(''),[scanCollector,setScanCollector]=useState('');
 useEffect(()=>{const t=setTimeout(()=>{setQ(typed.trim());setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const v=views.find(x=>x[0]===view)!;
 const query:DeviceQuery={...v[2],q:q||undefined,site:site||undefined,kind,network:network||undefined,port:port?Number(port):undefined,seen_from:seen?new Date(Date.now()-Number(seen)*86400000).toISOString().replace(/\.\d+Z$/,'Z'):undefined,sort,order:desc?'desc':'asc',offset,limit:100};
 const [page,error]=useLoad(()=>c58.devices(query),[JSON.stringify(query),n],onExpired);
 const [all]=useLoad(()=>c58.devices({limit:1}),[n],onExpired);
 const [fresh]=useLoad(()=>c58.devices({disposition:'new',state:'present',limit:1}),[n],onExpired);
 const [cols]=useLoad(()=>c58.collectors(),[n],onExpired);
 const [segs]=useLoad(()=>c58.segments({state:'active'}),[n],onExpired);
 const [props]=useLoad(()=>c58.proposals(),[n],onExpired);
 const [scheds]=useLoad(()=>c58.siteSchedules(),[n],onExpired);
 useEffect(()=>{setSel([])},[JSON.stringify(query)]);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),9000);return()=>clearTimeout(t)},[note]);
 const items=page?.items??[];
 const key=(d:DeviceRef)=>d.network_id+'|'+d.ip,isSel=(d:DeviceRef)=>sel.some(x=>key(x)===key(d));
 async function act(fn:()=>Promise<string>){setBusy(true);setErr(null);try{setNote(await fn());setN(x=>x+1)}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const device=(action:'take'|'collect'|'ignore'|'unignore'|'install',extra={})=>act(async()=>{const r=await c58.deviceAction(csrf,action,sel,extra);setSel([]);setMore(false);return summary(r.items)});
 const offline=(cols?.items??[]).filter(c=>!c.online).length;
 const sortBy=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(false)}setOffset(0)};
 const th=(k:string,label:string)=><th aria-sort={sort===k?(desc?'descending':'ascending'):undefined}><button className="th-sort" onClick={()=>sortBy(k)}>{label}{sort===k?(desc?' ↓':' ↑'):''}</button></th>;
 // расписание: одно значение для площадки фильтра (или для всех площадок)
 const targetScheds=(scheds?.items??[]).filter(s=>!site||s.site_id===site);
 const schedNow=targetScheds.length&&targetScheds.every(s=>(s.active?s.schedule_minutes:null)===(targetScheds[0].active?targetScheds[0].schedule_minutes:null))?(targetScheds[0].active?targetScheds[0].schedule_minutes:null):undefined;
 const setSchedule=(m:number|null)=>act(async()=>{for(const s of targetScheds)if((s.active?s.schedule_minutes:null)!==m)await c58.setSiteSchedule(csrf,s.site_id,s.revision,m);return 'Расписание: '+schedules.find(x=>x[0]===m)?.[1]+(site?'':' — для всех площадок')});
 const siteName=(cols?.items??[]).find(c=>c.site_id===site)?.site_name??(segs?.items??[]).find(s=>s.site_id===site)?.site_name;
 const chips=<>
  {site?<span className="chip">Площадка: {siteName??'…'} <button className="chip-x" aria-label="Убрать фильтр площадки" onClick={()=>setSite('')}>×</button></span>:null}
  {network?<span className="chip">Сегмент: {(segs?.items??[]).find(s=>s.network_id===network)?.name??'…'} <button className="chip-x" aria-label="Убрать фильтр сегмента" onClick={()=>setNetwork('')}>×</button></span>:null}
  {kind?<span className="chip">Тип: {kindName[kind][1]} <button className="chip-x" aria-label="Убрать фильтр типа" onClick={()=>setKind('')}>×</button></span>:null}
  {seen?<span className="chip">Отвечал: {seen} дн <button className="chip-x" aria-label="Убрать фильтр ответа" onClick={()=>setSeen('')}>×</button></span>:null}
  {port?<span className="chip">Порт: {port} <button className="chip-x" aria-label="Убрать фильтр порта" onClick={()=>setPort('')}>×</button></span>:null}</>;
 return <div className="discovery-devices">
  <div className="count-strip" role="toolbar" aria-label="Сводка обнаружения">
   <button className={'count'+(view==='all'?' active':'')} onClick={()=>{setView('all');setOffset(0)}}><b>{all?fmt(all.total):'…'}</b> обнаружено</button>
   <button className={'count'+(view==='new'?' active':'')+(fresh?.total?' warn':'')} onClick={()=>{setView('new');setOffset(0)}}><b>{fresh?fmt(fresh.total):'…'}</b> не в учёте</button>
   <button className="count" aria-expanded={side} onClick={()=>setSide(true)}><b>{cols?fmt(cols.total):'…'}</b> коллекторов{offline?<span className="problem-text"> · {offline} без связи</span>:null}{props?.items.length?<span className="amber-text"> · {props.items.length} сет. ждут</span>:null} ›</button>
   <span className={'count'+(props?.total?' amber':'')}><b>{props?fmt(props.total):'…'}</b> сети ждут решения</span>
   <span className="spacer"/>
   {canRun?<><select aria-label="Расписание обнаружения" value={schedNow===undefined?'mixed':String(schedNow)} disabled={busy||!targetScheds.length} onChange={e=>{if(e.target.value!=='mixed')void setSchedule(e.target.value==='null'?null:Number(e.target.value))}}>
    {schedNow===undefined?<option value="mixed">Расписание: по площадкам</option>:null}{schedules.map(([m,l])=><option key={String(m)} value={String(m)}>Расписание: {l}</option>)}</select>
    <button className="button primary" disabled={busy} onClick={()=>void act(async()=>{const r=await c58.scanAll(csrf,site?{site_id:site}:{});return 'Обнаружение поставлено: сегментов '+r.queued+(r.busy?', уже идёт: '+r.busy:'')})}>Обнаружить всё</button></>:null}
  </div>
  <div className="discovery-grid">
   <section className="discovery-main">
    {canRun?<form className="panel scan-form" onSubmit={e=>{e.preventDefault();if(!target.trim())return;void act(async()=>{const r=await c58.scan(csrf,target.trim(),scanCollector||undefined);setTarget('');return 'Сканирование поставлено: '+r.network_name+' ('+r.cidr+'), адресов '+r.addresses})}}>
     <label className="field grow"><span>Сканировать адрес, диапазон или подсеть · только внутри сегментов</span><input aria-label="Адрес, диапазон или подсеть" placeholder="10.10.4.50-10.10.4.80" value={target} onChange={e=>setTarget(e.target.value)}/></label>
     <label className="field"><span>Коллектор</span><select aria-label="Коллектор для сканирования" value={scanCollector} onChange={e=>setScanCollector(e.target.value)}><option value="">авто (чей сегмент)</option>{(cols?.items??[]).map(c=><option key={c.collector_id} value={c.collector_id}>{c.name}{c.address?' · '+c.address:''}</option>)}</select></label>
     <button className="button primary" disabled={busy||!target.trim()}>Сканировать сейчас</button>
    </form>:null}
    <div className="systems-toolbar">
     <select className="view-select" aria-label="Представление" value={view} onChange={e=>{setView(e.target.value);setOffset(0)}}>{views.map(([k,l])=><option key={k} value={k}>Представление: {l}</option>)}</select>
     <input className="toolbar-search" aria-label="Поиск устройств" placeholder="Поиск: адрес, диапазон, подсеть, имя, MAC" value={typed} onChange={e=>setTyped(e.target.value)}/>
    </div>
    <div className="systems-toolbar">{chips}
     <span className="menu-anchor"><button className="chip add" aria-expanded={addMenu} onClick={()=>setAddMenu(!addMenu)}>+ Фильтр</button>{addMenu?<div className="popover filter-menu">
      <label>Площадка<select value={site} onChange={e=>{setSite(e.target.value);setAddMenu(false);setOffset(0)}}><option value="">любая</option>{[...new Map((segs?.items??[]).map(s=>[s.site_id,s.site_name])).entries()].map(([id,name])=><option key={id} value={id}>{name}</option>)}</select></label>
      <label>Тип<select value={kind} onChange={e=>{setKind(e.target.value as DeviceKind|'');setAddMenu(false);setOffset(0)}}><option value="">любой</option>{(Object.keys(kindName) as DeviceKind[]).map(k=><option key={k} value={k}>{kindName[k][1]}</option>)}</select></label>
      <label>Отвечал за последние<select value={seen} onChange={e=>{setSeen(e.target.value);setAddMenu(false);setOffset(0)}}><option value="">когда угодно</option><option value="1">1 день</option><option value="7">7 дней</option><option value="30">30 дней</option></select></label>
      <label>Открыт порт<select value={port} onChange={e=>{setPort(e.target.value);setAddMenu(false);setOffset(0)}}><option value="">любой</option>{[22,80,135,161,443,445,3389,5985,5986].map(p=><option key={p} value={String(p)}>{p}</option>)}</select></label>
     </div>:null}</span>
     {site||network||kind||seen||port?<button className="link" onClick={()=>{setSite('');setNetwork('');setKind('');setSeen('');setPort('');setOffset(0)}}>Сбросить</button>:null}
    </div>
    {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}{err?<div className="error" role="alert">{errorMessage(err)}</div>:null}{note?<div className="notice" role="status">{note}</div>:null}
    {sel.length&&canRun?<div className="bulk-bar"><b>Выбрано: {sel.length}</b>
     <button className="button small primary-sm" disabled={busy} onClick={()=>void device('take')}>Взять в учёт</button>
     <button className="button small" disabled={busy} aria-expanded={bind} onClick={()=>setBind(true)}>Привязать к системе…</button>
     {isAdmin?<button className="button small" disabled={busy} onClick={()=>void device('collect')}>Собрать подробно</button>:null}
     <span className="menu-anchor"><button className="button small" aria-expanded={more} onClick={()=>setMore(!more)}>Ещё ▾</button>{more?<div className="popover menu">
      <button className="menu-item" onClick={()=>{const r=window.prompt('Почему не учитывать эти устройства? (видно в списке «Не учитывать»)')?.trim();if(r)void device('ignore',{reason:r})}}>Не учитывать…</button>
      <button className="menu-item" onClick={()=>void device('unignore')}>Вернуть в «не в учёте»</button>
      {isAdmin?<button className="menu-item" onClick={()=>{if(window.confirm('Установить агент на '+sel.length+' устройств(а) с коллектора учётными данными «для установки»?'))void device('install')}}>Установить агент…</button>:null}
     </div>:null}</span>
     <button className="link" onClick={()=>setSel([])}>Снять выбор</button>
    </div>:null}
    {bind?<BindDialog isAdmin={isAdmin} csrf={csrf} count={sel.length} newCount={items.filter(d=>isSel(d)&&!d.asset_uid).length} onClose={()=>setBind(false)} onDone={(text)=>{setBind(false);setSel([]);setNote(text);setN(x=>x+1)}} items={sel} onExpired={onExpired}/>:null}
    <div className="table-panel dense"><div className="table-scroll"><table className="systems-table devices-table"><thead><tr>
     {canRun?<th className="check"><input type="checkbox" aria-label="Выбрать все на странице" checked={!!items.length&&items.every(isSel)} onChange={e=>setSel(e.target.checked?items.map(d=>({network_id:d.network_id,ip:d.ip})):[])}/></th>:null}
     {th('ip','Адрес')}{th('ptr','Имя')}{th('kind','ОС / устройство')}<th>Порты</th>{th('network','Сегмент')}{th('first_seen','Впервые')}{th('disposition','Учёт')}</tr></thead>
     <tbody>{items.map(d=><tr key={key(d)} className={isSel(d)?'selected':''}>
      {canRun?<td className="check"><input type="checkbox" aria-label={'Выбрать '+d.ip} checked={isSel(d)} onChange={e=>setSel(s=>e.target.checked?[...s,{network_id:d.network_id,ip:d.ip}]:s.filter(x=>key(x)!==key(d)))}/></td>:null}
      <td className="mono">{d.ip}{d.state==='missing'?<small className="problem-text"> · пропал</small>:null}</td>
      <td><span className="kind-badge" title={kindName[d.kind][1]}>{kindName[d.kind][0]}</span> {d.asset_uid&&onOpenAsset?<button className="asset-link plain" onClick={()=>onOpenAsset(d.asset_uid!)}>{d.ptr_name??'—'}</button>:d.ptr_name??<span className="muted">—</span>}</td>
      <td>{d.kind==='unknown'?<span className="muted">нет данных</span>:kindName[d.kind][1]}{d.mac?<small className="muted mono"> · {d.mac}</small>:null}</td>
      <td className="mono">{d.ports.length?d.ports.join(' '):(d.icmp?'пинг':'—')}</td>
      <td title={d.cidr}>{d.network_name}</td>
      <td className="time">{day(d.first_seen)}</td>
      <td>{d.disposition==='ignored'?<span className="badge state-unknown" title={d.disposition_reason??''}><i/>не учитывать</span>:d.take_state==='requested'?<span className="badge state-pending"><i/>ждёт коллектор</span>:d.asset_uid?<span className="badge state-ok"><i/>в учёте{d.systems.length?' · '+d.systems.join(', '):''}</span>:<span className="badge state-unavailable"><i/>не в учёте</span>}</td>
     </tr>)}</tbody></table></div>
     {page&&!items.length?<div className="empty"><span>⌖</span><h3>{all?.total?'Совпадений нет':'Устройств пока нет'}</h3><p>{all?.total?'Измените представление, поиск или фильтры.':'Включите сегменты коллекторов и нажмите «Обнаружить всё».'}</p></div>:!page?<div className="empty" role="status">Загрузка…</div>:null}</div>
    <div className="systems-footer"><span>Показаны {page&&items.length?fmt(offset+1)+'–'+fmt(offset+items.length):'0'} из {fmt(page?.total??0)} · 100 на странице</span><span className="spacer"/>
     <button className="button small" disabled={!offset} onClick={()=>setOffset(Math.max(0,offset-100))}>← Назад</button><button className="button small" disabled={!page||offset+items.length>=page.total} onClick={()=>setOffset(offset+100)}>Дальше →</button></div>
   </section>
   {side?<div className="drawer-shade" onClick={()=>setSide(false)}><div className="side-drawer" onClick={e=>e.stopPropagation()}><CollectorsPanel onClose={()=>setSide(false)} csrf={csrf} isAdmin={isAdmin} collectors={cols?.items??[]} segments={segs?.items??[]} proposals={props?.items??[]} schedules={scheds?.items??[]} network={network} onNetwork={id=>{setNetwork(id);setOffset(0);setSide(false)}} onChanged={(t)=>{setNote(t);setN(x=>x+1)}} onError={e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}}/></div></div>:null}
  </div>
 </div>;
}

// Выезжает справа по «N коллекторов» (×/Esc) — коллекторы и сегменты по площадкам; сети, ждущие решения, — «Включить · Нет».
export function CollectorsPanel({onClose,csrf,isAdmin,collectors,segments,proposals,schedules,network,onNetwork,onChanged,onError,title='Коллекторы и сегменты'}:{onClose?:()=>void;csrf:string;isAdmin:boolean;collectors:C58Collector[];segments:Segment[];proposals:SegmentProposal[];schedules:SiteSchedule[];network?:string;onNetwork?:(id:string)=>void;onChanged:(note:string)=>void;onError:(e:unknown)=>void;title?:string}){
 const [open,setOpen]=useState<Record<string,boolean>>({});
 useEffect(()=>{if(!onClose)return;const k=(e:KeyboardEvent)=>{if(e.key==='Escape')onClose()};window.addEventListener('keydown',k);return()=>window.removeEventListener('keydown',k)},[onClose]);
 const sites=useMemo(()=>{const m=new Map<string,{name:string;cols:C58Collector[]}>();for(const c of collectors){const s=m.get(c.site_id)??{name:c.site_name,cols:[]};s.cols.push(c);m.set(c.site_id,s)}return [...m.entries()]},[collectors]);
 async function decide(p:SegmentProposal,accept:boolean){try{if(accept){let parts:string[]|undefined;if(p.reason==='too_wide'){const v=window.prompt('Сеть '+p.cidr+' шире /22. Какие части включить (через запятую, каждая не шире /22)?','');if(!v)return;parts=v.split(',').map(x=>x.trim()).filter(Boolean)}await c58.acceptProposal(csrf,p.proposal_id,p.revision,parts);onChanged('Сеть '+p.cidr+' включена')}else{await c58.rejectProposal(csrf,p.proposal_id,p.revision);onChanged('Сеть '+p.cidr+' не сканируется')}}catch(e){onError(e)}}
 return <aside className="panel collectors-panel" aria-label={title}><header className="panel-head"><h2>{title}</h2>{onClose?<button className="open-card" aria-label="Закрыть" onClick={onClose}>×</button>:null}</header>
  {!collectors.length?<p className="muted small">Коллекторов нет. Установите коллектор на площадке («Источники» → «Установка»): он сам сообщит свои сети.</p>:null}
  {sites.map(([sid,s])=>{const opened=open[sid]??true,sched=schedules.find(x=>x.site_id===sid);return <div key={sid} className="site-block">
   <button className="tree-item site-head" aria-expanded={opened} onClick={()=>setOpen(o=>({...o,[sid]:!opened}))}><span className="caret">{opened?'▾':'▸'}</span><b>{s.name}</b><span className="muted">{s.cols.length} колл.{sched?.active&&sched.schedule_minutes?' · по расписанию':''}</span></button>
   {opened?s.cols.map(c=><div key={c.collector_id} className="collector-block">
    <div className="collector-row"><span className={'hdot '+(c.online?'h-green':'h-red')} aria-label={c.online?'на связи':'нет связи'}/><b>{c.name}</b>{c.address?<span className="muted"> · {c.address}</span>:null}{c.online?<span className="status muted">{c.last_run_at?'обнаружение '+ago(c.last_run_at)+' назад':'ещё не сканировал'}</span>:<span className="status problem-text">нет связи{c.last_contact_at?' '+ago(c.last_contact_at):''}</span>}</div>
    {segments.filter(g=>g.collector_id===c.collector_id).map(g=><button key={g.network_id} className={'tree-item child segment-row'+(network===g.network_id?' active':'')} title={g.stale?'коллектор больше не сообщает эту сеть':''} onClick={()=>onNetwork?.(network===g.network_id?'':g.network_id)}><span>{g.name} <span className="muted mono">{g.cidr}</span>{g.stale?<span className="amber-text"> · не сообщается</span>:null}</span><span>{fmt(g.present_hosts)}{g.new_hosts?<span className="problem-text"> · {g.new_hosts} новых</span>:null}</span></button>)}
    {proposals.filter(p=>p.collector_id===c.collector_id).map(p=><div key={p.proposal_id} className="proposal-row"><span className="amber-text">{reasonName[p.reason]}<br/><span className="mono">{p.cidr}</span>{p.via?<span className="muted"> · через {p.via}</span>:null}</span><span className="spacer"/>{isAdmin?<><button className="link" onClick={()=>void decide(p,true)}>Включить</button> · <button className="link" onClick={()=>void decide(p,false)}>Нет</button></>:<span className="muted small">решает администратор</span>}</div>)}
   </div>):null}
  </div>})}
 </aside>;
}

// «Привязать N устройств»: система → среда → компонент; новые сначала берутся в учёт (актив — наблюдением коллектора).
function BindDialog({isAdmin,csrf,count,newCount,items,onClose,onDone,onExpired}:{isAdmin:boolean;csrf:string;count:number;newCount:number;items:DeviceRef[];onClose:()=>void;onDone:(t:string)=>void;onExpired:()=>void}){
 const [q,setQ]=useState(''),[comp,setComp]=useState(''),[detail,setDetail]=useState(false),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const [list]=useLoad(()=>api.rsmComponents(q,0),[q],onExpired);
 const systems=useMemo(()=>{const m=new Map<string,{name:string;envs:Map<string,RSMComponentRow[]>}>();for(const c of list?.items??[]){const s=m.get(c.service_uid)??{name:c.system_name,envs:new Map()};s.envs.set(c.environment_name,[...(s.envs.get(c.environment_name)??[]),c]);m.set(c.service_uid,s)}return m},[list]);
 const [sys,setSys]=useState(''),[env,setEnv]=useState('');
 const envs=sys?[...(systems.get(sys)?.envs.keys()??[])]:[],comps=sys&&env?systems.get(sys)?.envs.get(env)??[]:[];
 useEffect(()=>{const k=(e:KeyboardEvent)=>{if(e.key==='Escape')onClose()};window.addEventListener('keydown',k);return()=>window.removeEventListener('keydown',k)},[]);
 async function go(){setBusy(true);setErr(null);try{const r=await c58.deviceAction(csrf,'bind',items,{component_id:comp});let t='Привязка: '+summary(r.items);if(detail){const d=await c58.deviceAction(csrf,'collect',items);t+=' · собрать подробно: '+summary(d.items)}onDone(t)}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="drawer-shade" onClick={onClose}><section className="popover bind-dialog" role="dialog" aria-modal="true" aria-label={'Привязать '+count+' устройств'} onClick={e=>e.stopPropagation()}>
  <h3>Привязать {count} устройств{count===1?'о':count<5?'а':''}</h3>
  <label className="field"><span>Найти компонент или систему</span><input aria-label="Найти компонент" value={q} onChange={e=>setQ(e.target.value)} placeholder="1С, СУБД, веб…"/></label>
  <label className="field"><span>Система</span><select aria-label="Система" value={sys} onChange={e=>{setSys(e.target.value);setEnv('');setComp('')}}><option value="">выберите…</option>{[...systems.entries()].map(([id,s])=><option key={id} value={id}>{s.name}</option>)}</select></label>
  <div className="form-row"><label className="field"><span>Среда</span><select aria-label="Среда" value={env} disabled={!sys} onChange={e=>{setEnv(e.target.value);setComp('')}}><option value="">выберите…</option>{envs.map(x=><option key={x} value={x}>{x}</option>)}</select></label>
   <label className="field"><span>Компонент</span><select aria-label="Компонент" value={comp} disabled={!env} onChange={e=>setComp(e.target.value)}><option value="">выберите…</option>{comps.map(c=><option key={c.component_id} value={c.component_id}>{c.name}</option>)}</select></label></div>
  {newCount?<p className="muted small">Сначала будут взяты в учёт ({newCount} не в учёте): актив создаёт наблюдение коллектора, привязка — сразу после него.</p>:null}
  {isAdmin?<label className="inline-check"><input type="checkbox" checked={detail} onChange={e=>setDetail(e.target.checked)}/> собрать подробно (учётки сбора в области коллектора)</label>:null}
  {err?<div className="error" role="alert">{errorMessage(err)}</div>:null}
  <div className="form-actions"><button className="button" onClick={onClose}>Отмена</button><button className="button primary" disabled={busy||!comp} onClick={()=>void go()}>Привязать</button></div>
 </section></div>;
}
