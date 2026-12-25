import {Fragment,useEffect,useMemo,useRef,useState} from 'react';
import {api,ApiError,c58,errorMessage,type C58Collector,type CollectCredential,type CollectKind,type Device,type DeviceKind,type DeviceOutcome,type DeviceQuery,type DeviceRef,type RSMComposition,type RunRow,type ScanResult,type Segment,type SegmentProposal,type SiteSchedule} from './api';
import {useLoad} from './ui';
import {Cb,Drop,Th,hm,n,plural,seen,since,span,useOutside} from './mk';
import {useRequiredFields} from './fields';
import {PartsDialog} from './segment_parts';
import {schedLabel} from './sites';
import {CollectSide} from './collect_side';

// C58.07 — «Обнаружение» точно по итоговому макету 14 (decisions/final-mockups/14-obnaruzhenie.png): заголовок и полоса
// счётчиков (обнаружено, не в учёте, коллекторов, сети ждут решения), справа расписание и «Обнаружить всё» (главная);
// строка «Сканировать адрес, диапазон или подсеть» (коллектор, учётные данные, «собрать подробно»); фильтры по шаблону 19
// («Представление ▾», поиск, «Группировать ▾», «Сохранить», чипы, «+ Фильтр», «Сбросить»); полоса выбранных с групповыми
// действиями и «все N по фильтру»; таблица устройств; «Коллекторы и сегменты» — выезжающая панель («×»/Esc).

const kindName:Record<DeviceKind,[string,string]>={windows:['С','Windows'],linux:['С','Linux'],network:['К','сетевое устройство (SNMP)'],web:['В','веб-интерфейс'],unknown:['?','нет данных']};
type View={key:string;label:string;q:Partial<DeviceQuery>;mine?:boolean};
const builtin:View[]=[{key:'new',label:'Не в учёте',q:{disposition:'new',state:'present'}},{key:'all',label:'Все',q:{}},{key:'taken',label:'В учёте',q:{disposition:'taken'}},{key:'ignored',label:'Не учитывать',q:{disposition:'ignored'}},{key:'missing',label:'Пропали',q:{state:'missing'}},{key:'nocred',label:'Нет учётки',q:{auto:'problem'}}]; // C58.15: где автосбору не хватило учётки
const groups:[string,string][]=[['network','сегмент'],['site','площадка'],['disposition','учёт'],['kind','тип'],['','нет']];
const codeName:Record<string,string>={REQUESTED:'ждёт коллектор',IN_REGISTRY:'уже в реестре',BOUND:'привязан',TAKE_PENDING:'уже ждёт коллектор',IGNORED:'не учитывается',NOT_FOUND:'не найдено',TAKEN:'уже в учёте',NOT_IGNORED:'не было в «Не учитывать»',NO_METHOD:'нет SSH/WinRM/SNMP',NO_CREDENTIAL:'нет учётных данных в области коллектора',TARGET_EXISTS:'цель уже есть',INVALID:'ошибка',QUEUED:'в очереди',AGENT_PRESENT:'агент уже есть',INSTALL_RUNNING:'установка уже идёт'};
const summary=(items:DeviceOutcome[])=>{const m=new Map<string,number>();for(const o of items){const k=o.result==='done'?(o.code?codeName[o.code]??o.code:'выполнено'):codeName[o.code??'']??o.code??o.result;m.set(k,(m.get(k)??0)+1)}return [...m.entries()].map(([k,v])=>k+': '+v).join(' · ')};
const reasonName:Record<SegmentProposal['reason'],string>={routed:'найдена за маршрутизатором',too_wide:'шире /22 — включить частями',other_collector:'уже у другого коллектора'};
const periods:[string,string][]=[['','вручную'],['60','каждый час'],['360','каждые 6 ч'],['1440','ежедневно'],['10080','еженедельно']];
const savedKey='takt.discovery.views';
const loadSaved=():View[]=>{try{return JSON.parse(localStorage.getItem(savedKey)??'[]')}catch{return []}};
const ip4=(s:string)=>s.split('.').reduce((x,o)=>x*256+Number(o),0);
export const inCidr=(a:string,cidr:string)=>{const [b,m]=cidr.split('/');const size=2**(32-Number(m));const x=ip4(a),base=ip4(b);return x>=base&&x<base+size};
const firstAddr=(t:string)=>{const m=t.trim().match(/^(\d+\.\d+\.\d+\.\d+)/);return m?m[1]:''};
const utcAt=(at:number)=>{const d=new Date();d.setUTCHours(Math.floor(at/60),at%60,0,0);return d.toISOString()};
const ALL_LIMIT=5000;

export function DevicesTab({csrf,isAdmin,canRun,head,onExpired,onOpenAsset,onOpenSites,onInstallAgent,onCredential}:{onCredential?:(kind:CollectKind)=>void;csrf:string;isAdmin:boolean;canRun:boolean;head?:React.ReactNode;onExpired:()=>void;onOpenAsset?:(uid:string)=>void;onOpenSites?:()=>void;onInstallAgent?:(x:{addresses:string;kind:'ssh'|'winrm';site:string})=>void}){
 const [saved,setSaved]=useState<View[]>(loadSaved);
 const [view,setView]=useState('new'),[q,setQ]=useState(''),[typed,setTyped]=useState(''),[group,setGroup]=useState('network');
 const [site,setSite]=useState(''),[kind,setKind]=useState<DeviceKind|''>(''),[since7,setSince]=useState(''),[port,setPort]=useState(''),[network,setNetwork]=useState('');
 const [sort,setSort]=useState('first_seen'),[desc,setDesc]=useState(true),[offset,setOffset]=useState(0),[limit,setLimit]=useState(100),[ver,setVer]=useState(0);
 const [sel,setSel]=useState<DeviceRef[]>([]),[allSel,setAllSel]=useState(false),[busy,setBusy]=useState(false),[note,setNote]=useState(''),[err,setErr]=useState<unknown>(null);
 const [bind,setBind]=useState(false),[more,setMore]=useState(false),[side,setSide]=useState(false),[addMenu,setAddMenu]=useState(false);
 const [scan,setScan]=useState<RunRow|null>(null),[scanOpen,setScanOpen]=useState(false),[tick,setTick]=useState(0); // макеты 63–64: панель хода/итога сканирования
 useEffect(()=>{const t=setTimeout(()=>{setQ(typed.trim());setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const v=[...builtin,...saved].find(x=>x.key===view)??builtin[0];
 const seenFrom=since7?new Date(Date.now()-Number(since7)*86400000).toISOString().replace(/\.\d+Z$/,'Z'):undefined;
 const filter:DeviceQuery={...v.q,q:q||undefined,site:site||undefined,kind,network:network||undefined,port:port?Number(port):undefined,seen_from:seenFrom};
 const query:DeviceQuery={...filter,group:group||undefined,sort,order:desc?'desc':'asc',offset,limit};
 const [page,error]=useLoad(()=>c58.devices(query),[JSON.stringify(query),ver],onExpired);
 const [all]=useLoad(()=>c58.devices({limit:1}),[ver],onExpired);
 const [fresh]=useLoad(()=>c58.devices({disposition:'new',state:'present',limit:1}),[ver],onExpired);
 const [cols]=useLoad(()=>c58.collectors(),[ver],onExpired);
 const [segs]=useLoad(()=>c58.segments({state:'active'}),[ver],onExpired);
 const [props]=useLoad(()=>c58.proposals(),[ver],onExpired);
 const [scheds]=useLoad(()=>c58.siteSchedules(),[ver],onExpired);
 const [open]=useLoad(()=>c58.runs({state:'open',limit:20}),[ver,tick],onExpired);
 const [last]=useLoad(()=>c58.runs({limit:1}),[ver],onExpired);
 // ход — опрос раз в 5 с, пока что-то идёт или открыта панель идущего запуска
 const polling=!!open?.total||scanOpen&&!!scan&&(scan.state==='queued'||scan.state==='running');
 useEffect(()=>{if(!polling)return;const t=setInterval(()=>setTick(x=>x+1),5000);return()=>clearInterval(t)},[polling]);
 // №256: представление «Сканирование …» — подсеть и диапазон запуска; живёт и после «Свернуть», пока не выбрано другое
 const showScan=(r:RunRow)=>{const range=scanRange(r);setScan(r);setScanOpen(true);setSide(false);setView('all');setNetwork(r.network_id);setTyped(range);setQ(range);setOffset(0)};
 const scanView=!!scan&&network===scan.network_id;
 const leaveScan=()=>{if(!scan||!scanView)return;setNetwork('');if(typed===scanRange(scan)){setTyped('');setQ('')}};
 const running=useRef(0);useEffect(()=>{if(!open)return;if(open.total<running.current)setVer(x=>x+1);running.current=open.total},[open?.total]); // запуск закончился при свёрнутой панели — обновить список
 const fresh213=(open?.items??[]).filter(r=>r.trigger==='new_segment');
 useEffect(()=>{setSel([]);setAllSel(false)},[JSON.stringify(filter)]);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),9000);return()=>clearTimeout(t)},[note]);
 const items=page?.items??[];
 const key=(d:DeviceRef)=>d.network_id+'|'+d.ip,isSel=(d:DeviceRef)=>allSel||sel.some(x=>key(x)===key(d));
 const one=!allSel&&sel.length===1?items.find(isSel):undefined; // «Настроить сбор…» — для одного устройства
 const [setup,setSetup]=useState<Device|null>(null);
 const count=allSel?Math.min(page?.total??0,ALL_LIMIT):sel.length;
 async function act(fn:()=>Promise<string>){setBusy(true);setErr(null);try{setNote(await fn());setVer(x=>x+1)}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 // «все N по фильтру» — адреса по фильтру страницами по 500, действие — пачками по 500 (до 5 000)
 async function refs():Promise<DeviceRef[]>{if(!allSel)return sel;const out:DeviceRef[]=[];for(let o=0;o<ALL_LIMIT;o+=500){const p=await c58.devices({...filter,sort:'ip',offset:o,limit:500});out.push(...p.items.map(d=>({network_id:d.network_id,ip:d.ip})));if(p.items.length<500)break}return out}
 const [withFields,fieldsDialog]=useRequiredFields();
 async function batched(action:Parameters<typeof c58.deviceAction>[1],list:DeviceRef[],extra:Parameters<typeof c58.deviceAction>[3]={}){const out:DeviceOutcome[]=[];for(let i=0;i<list.length;i+=500){const part=await withFields(fields=>c58.deviceAction(csrf,action,list.slice(i,i+500),{...extra,...(fields?{fields}:{})}));out.push(...part.items)}return out}
 const device=(action:'take'|'collect'|'ignore'|'unignore'|'install',extra={})=>act(async()=>{const r=await batched(action,await refs(),extra);setSel([]);setAllSel(false);setMore(false);return summary(r)});
 const offline=(cols?.items??[]).filter(c=>!c.online).length;
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(k==='first_seen'||k==='last_seen')}setOffset(0)};
 // расписание — для площадки фильтра или для всех площадок
 const targetScheds=(scheds?.items??[]).filter(s=>!site||s.site_id===site);
 const same=(a:SiteSchedule,b:SiteSchedule)=>(a.active?a.schedule_minutes:null)===(b.active?b.schedule_minutes:null)&&schedLabel(a)===schedLabel(b);
 const schedText=!targetScheds.length?'вручную':targetScheds.every(s=>same(s,targetScheds[0]))?(()=>{const s=targetScheds[0];const l=schedLabel(s);return s.active&&s.at_minute!=null?(s.schedule_minutes===1440?'ежедневно ':'еженедельно ')+l:l})():'по площадкам'
 // №255: сегменты со своим расписанием идут мимо расписания площадки
 const ownSched=(segs?.items??[]).filter(g=>(!site||g.site_id===site)&&g.schedule_minutes).length;
 const schedFull=schedText+(ownSched?' · своё у '+ownSched+' сегм.':'');
 const siteName=(cols?.items??[]).find(c=>c.site_id===site)?.site_name??(segs?.items??[]).find(s=>s.site_id===site)?.site_name;
 const clear=()=>{setSite('');setNetwork('');setKind('');setSince('');setPort('');setTyped('');setOffset(0)};
 function saveView(){const name=window.prompt('Название представления (видно только вам, в этом браузере)','')?.trim();if(!name)return;const x:View={key:'mine:'+Date.now(),label:name,q:{...v.q,site:site||undefined,kind,network:network||undefined,port:port?Number(port):undefined},mine:true};const next=[...saved,x];setSaved(next);try{localStorage.setItem(savedKey,JSON.stringify(next))}catch{/* без хранилища — до перезагрузки */}setView(x.key);setNote('Представление «'+name+'» сохранено')}
 const chip=(label:string,clearFn:()=>void,aria:string)=><span className="chip">{label} <button className="chip-x" aria-label={aria} onClick={()=>{clearFn();setOffset(0)}}>×</button></span>;
 const pageRefs=()=>items.map(x=>({network_id:x.network_id,ip:x.ip}));
 const toggle=(d:Device,on:boolean)=>{const base=allSel?pageRefs():sel;setAllSel(false);setSel(on?[...base.filter(x=>key(x)!==key(d)),{network_id:d.network_id,ip:d.ip}]:base.filter(x=>key(x)!==key(d)))};
 const shown=offset+items.length;
 return <div className="mk">
  {head??<div className="ttl"><h1>Обнаружение <small>{all?n(all.total):''}</small></h1></div>}
  <div className="kpis" role="toolbar" aria-label="Сводка обнаружения">
   <button className={'kpi'+(view==='all'?' on':'')} onClick={()=>{leaveScan();setView('all');setOffset(0);setVer(x=>x+1)}}><b>{all?n(all.total):'…'}</b>обнаружено</button>
   <button className={'kpi m'+(view==='new'?' on':'')} onClick={()=>{leaveScan();setView('new');setOffset(0);setVer(x=>x+1)}}><b>{fresh?n(fresh.total):'…'}</b>не в учёте</button>
   <button className="kpi" aria-expanded={side} onClick={()=>setSide(true)}><b>{cols?n(cols.total):'…'}</b>{plural(cols?.total??0,'коллектор','коллектора','коллекторов')}{offline?<> · <span style={{color:'var(--bad)'}}>{offline} без связи</span></>:null}</button>
   <button className="kpi w" onClick={()=>setSide(true)}><b>{props?n(props.total):'…'}</b>{plural(props?.total??0,'сеть ждёт','сети ждут','сетей ждут')} решения</button>
   <button className={'kpi'+(scanOpen?' on':'')} aria-expanded={scanOpen} onClick={()=>{const r=open?.items.find(x=>x.run_id===scan?.run_id)??open?.items[0]??last?.items[0];if(r)showScan(r)}}><b>{open?n(open.total):'…'}</b>{plural(open?.total??0,'сканирование идёт','сканирования идут','сканирований идёт')}</button>
   <div style={{marginLeft:'auto',display:'flex',gap:8,paddingBottom:8}}>
    {canRun?<ScheduleDrop label={schedFull} scheds={targetScheds} disabled={busy} site={site} onSet={(m,at)=>act(async()=>{for(const s of targetScheds)await c58.setSiteSchedule(csrf,s.site_id,s.revision,m,at);return 'Расписание обнаружения'+(site?'':' всех площадок')+': '+(m?periods.find(p=>p[0]===String(m))?.[1]+(at!=null?' '+hm(utcAt(at)):''):'вручную')})}/>:null}
    {canRun?<button className="btn p" disabled={busy} onClick={()=>void act(async()=>{const r=await c58.scanAll(csrf,site?{site_id:site}:{});return 'Обнаружение поставлено: сегментов '+r.queued+(r.busy?', уже идёт: '+r.busy:'')})}>Обнаружить всё</button>:null}
   </div>
  </div>
  <div className="body"><div className="content">
   {fresh213.map(r=><div key={r.run_id} className="note"><span className="dot ok"/><b>{(cols?.items??[]).find(c=>c.collector_id===r.collector_id)?.name??'коллектор'} подключён</b> <span className="t2">сегмент {r.cidr} включён · <button className="a" onClick={()=>showScan(r)}>сканирование запущено</button></span></div>)}
   {canRun?<ScanCard onStarted={x=>void c58.runs({network:x.network_id,limit:1}).then(p=>{if(p.items[0])showScan(p.items[0])}).catch(()=>{})} csrf={csrf} isAdmin={isAdmin} busy={busy} collectors={cols?.items??[]} segments={segs?.items??[]} act={act} onExpired={onExpired}/>:null}
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+(scan&&scanView?'Сканирование '+scanTarget(scan):v.label)} value={view} options={[...builtin,...saved].map(x=>[x.key,x.mine?'Моё: '+x.label:x.label] as [string,string])} onChange={k=>{leaveScan();setView(k);const s=saved.find(x=>x.key===k);if(s){setSite(s.q.site??'');setKind((s.q.kind??'') as DeviceKind|'');setNetwork(s.q.network??'');setPort(s.q.port?String(s.q.port):'')}setOffset(0)}}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск устройств" placeholder="Поиск: адрес, имя, ОС, порт" value={typed} onChange={e=>setTyped(e.target.value)}/>
     <Drop aria="Группировать" label={'Группировать: '+(groups.find(g=>g[0]===group)?.[1]??'нет')} value={group} options={groups} onChange={g=>{setGroup(g);setOffset(0)}}/>
     <button className="btn s" onClick={saveView}>Сохранить</button>
    </div>
    <div className="toolbar">
     {site?chip('Площадка: '+(siteName??'…'),()=>setSite(''),'Убрать фильтр площадки'):null}
     {scan&&scanView?chip('Подсеть: '+scan.cidr,leaveScan,'Убрать фильтр подсети'):network?chip('Сегмент: '+((segs?.items??[]).find(s=>s.network_id===network)?.name??'…'),()=>setNetwork(''),'Убрать фильтр сегмента'):null}
     {kind?chip('Тип: '+kindName[kind][1],()=>setKind(''),'Убрать фильтр типа'):null}
     {since7?chip('Впервые: '+since7+' дн',()=>setSince(''),'Убрать фильтр «Впервые»'):null}
     {port?chip('Порт: '+port,()=>setPort(''),'Убрать фильтр порта'):null}
     <AddFilter open={addMenu} setOpen={setAddMenu} sites={[...new Map((segs?.items??[]).map(s=>[s.site_id,s.site_name])).entries()]} segments={segs?.items??[]}
      onSite={x=>{setSite(x);setOffset(0)}} onNetwork={x=>{setNetwork(x);setOffset(0)}} onKind={x=>{setKind(x);setOffset(0)}} onSince={x=>{setSince(x);setOffset(0)}} onPort={x=>{setPort(x);setOffset(0)}}/>
     <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} onClick={clear}>Сбросить</button>
    </div>
   </div>
   {error?<div className="err" role="alert">{errorMessage(error)}</div>:null}{err?<div className="err" role="alert">{errorMessage(err)}</div>:null}{note?<div className="note" role="status">{note}</div>:null}
   {count&&canRun?<div className="actbar"><Cb on label="Снять выбор" onChange={()=>{setSel([]);setAllSel(false)}}/> <b>Выбрано {n(count)}</b>
    {!allSel&&page&&page.total>sel.length?<span className="muted">· <button className="a" onClick={()=>setAllSel(true)}>все {n(page.total)} по фильтру</button></span>:allSel?<span className="muted">· все по фильтру{(page?.total??0)>ALL_LIMIT?' (первые '+n(ALL_LIMIT)+')':''}</span>:null}
    <button style={{marginLeft:12,borderColor:'var(--blue)',color:'var(--blue)',fontWeight:600}} className="btn s" disabled={busy} onClick={()=>void device('take')}>Взять в учёт</button>
    <span style={{position:'relative'}}><button className="btn s o" disabled={busy} aria-expanded={bind} onClick={()=>setBind(!bind)}>Привязать к системе…</button>
     {bind?<BindPop isAdmin={isAdmin} count={count} newCount={allSel?undefined:items.filter(d=>isSel(d)&&!d.asset_uid).length} onClose={()=>setBind(false)} onExpired={onExpired}
      onBind={(component,detail)=>act(async()=>{const list=await refs();const r=await batched('bind',list,{component_id:component});let t='Привязка: '+summary(r);if(detail)t+=' · собрать подробно: '+summary(await batched('collect',list));setBind(false);setSel([]);setAllSel(false);return t})}/>:null}</span>
    {isAdmin?<button className="btn s" disabled={busy} onClick={()=>void device('collect')}>Собрать подробно</button>:null}
    {isAdmin&&onInstallAgent&&!allSel?<button className="btn s" disabled={busy} title="Источники → Установка → «Установить удалённо» с адресами выбранных; способ — по найденным портам" onClick={()=>{
     // №233: способ по портам (5985/5986 — WinRM, 22 — SSH), площадка — первого выбранного
     const ds=items.filter(isSel);const win=ds.filter(d=>d.ports.includes(5985)||d.ports.includes(5986)).length,ssh=ds.filter(d=>d.ports.includes(22)).length;
     onInstallAgent({addresses:ds.map(d=>d.ip).join('\n'),kind:ssh>win?'ssh':'winrm',site:ds[0]?.site_id??''})}}>Установить агент</button>:null}
    <MoreMenu open={more} setOpen={setMore} isAdmin={isAdmin} count={count} onIgnore={r=>void device('ignore',{reason:r})} onUnignore={()=>void device('unignore')} onInstall={()=>void device('install')} onSetup={one?()=>{setSide(false);setScanOpen(false);setMore(false);setSetup(one)}:undefined}/>
   </div>:null}
   <div className="card" style={{overflow:'hidden'}}>
    <table><thead><tr><th style={{width:30}}/>
     <Th k="ip" label="Адрес" sort={sort} desc={desc} onSort={onSort}/><Th k="ptr" label="Имя" sort={sort} desc={desc} onSort={onSort}/><Th k="kind" label="ОС / устройство" sort={sort} desc={desc} onSort={onSort}/><th>Открытые порты</th>
     <Th k="network" label="Сегмент" sort={sort} desc={desc} onSort={onSort}/><Th k="first_seen" label="Впервые" sort={sort} desc={desc} onSort={onSort}/><Th k="disposition" label="Учёт" sort={sort} desc={desc} onSort={onSort}/></tr></thead>
     <tbody>{items.map(d=><Row key={key(d)} d={d} sel={isSel(d)} canRun={canRun} onSel={on=>toggle(d,on)} onOpenAsset={onOpenAsset} onCredential={onCredential}/>)}
      {page&&!items.length?<tr className="empty-row"><td colSpan={8}>{all?.total?'Совпадений нет — измените представление, поиск или фильтры':'Устройств пока нет — включите сегменты коллекторов и нажмите «Обнаружить всё»'}</td></tr>:!page?<tr className="empty-row"><td colSpan={8}>Загрузка…</td></tr>:null}</tbody></table>
    <div className="t2" style={{padding:'8px 12px',fontSize:12,display:'flex',alignItems:'center',gap:4}}>Показаны {page?(items.length&&offset?n(offset+1)+'–'+n(shown):n(shown)):'…'} из {n(page?.total??0)} ·
     <Drop aria="Строк на странице" style={{border:0,padding:0,fontWeight:400,fontSize:12,color:'var(--text-2)',background:'none'}} label={limit+' на странице'} value={String(limit)} options={[['50','50 на странице'],['100','100 на странице'],['200','200 на странице'],['500','500 на странице']]} onChange={x=>{setLimit(Number(x));setOffset(0)}}/>
     {offset?<> · <button className="a" onClick={()=>setOffset(Math.max(0,offset-limit))}>← назад</button></>:null}
     {page&&shown<page.total?<> · <button className="a" onClick={()=>setOffset(offset+limit)}>дальше →</button></>:null}</div>
   </div>
  </div>
  {fieldsDialog}{scan&&scanOpen?<ScanPanel withFields={withFields} key={scan.run_id} run={scan} tick={tick} csrf={csrf} isAdmin={isAdmin} canRun={canRun} collectors={cols?.items??[]} busy={busy} act={act} onClose={()=>setScanOpen(false)} onRun={showScan} onFinished={()=>setVer(x=>x+1)} onExpired={onExpired}/>:null}
  {setup?<CollectSide key={setup.network_id+setup.ip} d={setup} siteCollectors={(cols?.items??[]).filter(c=>c.site_id===setup.site_id).map(c=>c.collector_id)} csrf={csrf} onClose={()=>setSetup(null)} onSaved={t=>{setSetup(null);setSel([]);setNote(t);setVer(x=>x+1)}} onExpired={onExpired} onCredential={onCredential}/>:null}
  {side?<CollectorsDrawer csrf={csrf} isAdmin={isAdmin} collectors={cols?.items??[]} segments={segs?.items??[]} proposals={props?.items??[]} network={network} onClose={()=>setSide(false)} onOpenSites={onOpenSites}
    onNetwork={id=>{setNetwork(network===id?'':id);setOffset(0);setSide(false)}} onChanged={t=>{setNote(t);setVer(x=>x+1)}} onError={e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}}/>:null}
  </div>
 </div>;
}

// C58.15: почему автосбор не собирает узел подробно (учёт — минимальной записью)
const methodName:Record<string,string>={ssh:'SSH',winrm:'WinRM',snmp:'SNMP',vsphere:'vSphere',ovirt:'zVirt',proxmox:'Proxmox',redfish:'BMC',kubernetes:'Kubernetes'};
export const autoNote=(d:Device)=>{const k=d.auto_kind?methodName[d.auto_kind]??d.auto_kind:'';const silent=d.agent_silent_since?'агент не отвечает с '+new Date(d.agent_silent_since).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}):'';return [silent,autoReason(d,k)].filter(Boolean).join(' · ')};
const autoReason=(d:Device,k:string)=>d.auto_state==='no_credential'||d.auto_state==='platform_no_credential'?'нет учётки '+k:d.auto_state==='credentials_failed'?'учётки '+k+' не подошли':d.auto_state==='no_method'?'нет способа сбора':'';
// needsCredential — сбор ждёт учётку: её можно добавить прямо отсюда
export const needsCredential=(d:Device)=>!!d.auto_kind&&(d.auto_state==='no_credential'||d.auto_state==='platform_no_credential'||d.auto_state==='credentials_failed');
function Row({d,sel,canRun,onSel,onOpenAsset,onCredential}:{onCredential?:(kind:CollectKind)=>void;d:Device;sel:boolean;canRun:boolean;onSel:(on:boolean)=>void;onOpenAsset?:(uid:string)=>void}){
 const [letter,os]=kindName[d.kind];
 const tag=d.disposition==='ignored'?<span className="tag" title={d.disposition_reason??''}>не учитывать</span>:d.take_state==='requested'?<span className="tag y">ждёт коллектор</span>:d.asset_uid?<span className="tag g">в учёте{d.systems.length?' · '+d.systems.join(', '):''}</span>:<span className="tag m">не в учёте</span>;
 return <tr className={sel?'sel':''}>
  <td>{canRun?<Cb on={sel} label={'Выбрать '+d.ip} onChange={onSel}/>:null}</td>
  <td className="mono">{d.ip}{d.state==='missing'?<span className="muted"> · пропал</span>:null}</td>
  <td><span className="ico" title={os}>{letter}</span>{d.ptr_name?(d.asset_uid&&onOpenAsset?<button className="a" style={{color:'var(--text)'}} onClick={()=>onOpenAsset(d.asset_uid!)}>{d.ptr_name}</button>:d.ptr_name):<span className="muted">—</span>}</td>
  <td title={d.mac??undefined}>{os}</td>
  <td className="mono t2">{d.ports.length?d.ports.join(' '):(d.icmp?'пинг':'—')}</td>
  <td className="t2" title={d.cidr}>{d.network_name}</td>
  <td className="t2">{seen(d.first_seen)}</td>
  <td>{tag}{autoNote(d)?<span className="t2" style={{fontSize:12}}> · {autoNote(d)}{onCredential&&needsCredential(d)?<> · <button className="a" style={{fontSize:12}} onClick={()=>onCredential(d.auto_kind as CollectKind)}>добавить</button></>:null}</span>:null}</td>
 </tr>;
}

// «Расписание: ежедневно 02:00 ▾» — период и время (местное; хранится в UTC)
function ScheduleDrop({label,scheds,disabled,site,onSet}:{label:string;scheds:SiteSchedule[];disabled:boolean;site:string;onSet:(m:number|null,at:number|null)=>void}){
 const [open,setOpen]=useState(false);const ref=useOutside(open,()=>setOpen(false));
 const cur=scheds[0];const [period,setPeriod]=useState(''),[time,setTime]=useState('02:00');
 useEffect(()=>{if(!open)return;setPeriod(cur?.active&&cur.schedule_minutes?String(cur.schedule_minutes):'');setTime(cur?.at_minute!=null?hm(utcAt(cur.at_minute)):'02:00')},[open]);
 const timed=period==='1440'||period==='10080';
 const atUTC=()=>{const [h,m]=time.split(':').map(Number);const d=new Date();d.setHours(h,m,0,0);return d.getUTCHours()*60+d.getUTCMinutes()};
 return <div className="drop" ref={ref}>
  <button type="button" className="sel-in" style={{fontWeight:400}} disabled={disabled||!scheds.length} aria-expanded={open} aria-label="Расписание обнаружения" onClick={()=>setOpen(!open)}>Расписание: {label} ▾</button>
  {open?<div className="pop" role="dialog" aria-label="Расписание обнаружения" style={{right:0,top:'calc(100% + 4px)',width:280}}>
   <b style={{fontSize:13.5}}>Расписание {site?'площадки':'всех площадок'}</b>
   <div style={{display:'flex',gap:8}}><div style={{flex:1.4}}><div className="lbl">Период</div><select className="inp" aria-label="Период" value={period} onChange={e=>setPeriod(e.target.value)}>{periods.map(([k,l])=><option key={k} value={k}>{l}</option>)}</select></div>
    <div style={{flex:1}}><div className="lbl">Время</div><input className="inp" type="time" aria-label="Время запуска" value={time} disabled={!timed} onChange={e=>setTime(e.target.value)}/></div></div>
   <div style={{display:'flex',gap:8,justifyContent:'flex-end'}}><button className="btn s" onClick={()=>setOpen(false)}>Отмена</button><button className="btn s p" onClick={()=>{setOpen(false);onSet(period?Number(period):null,timed?atUTC():null)}}>Сохранить</button></div>
  </div>:null}
 </div>;
}

// «Сканировать адрес, диапазон или подсеть · только внутри сегментов» — коллектор (авто — чей сегмент), учётные данные
// (из сегмента или выбранная), «собрать подробно» (цели сбора найденным узлам — администратор).
function ScanCard({csrf,isAdmin,busy,collectors,segments,act,onExpired,onStarted}:{onStarted:(r:ScanResult)=>void;csrf:string;isAdmin:boolean;busy:boolean;collectors:C58Collector[];segments:Segment[];act:(fn:()=>Promise<string>)=>Promise<void>;onExpired:()=>void}){
 const [target,setTarget]=useState(''),[collector,setCollector]=useState(''),[cred,setCred]=useState(''),[detail,setDetail]=useState(isAdmin);
 const [creds]=useLoad<{items:CollectCredential[]}>(()=>isAdmin?api.collectCredentials():Promise.resolve({items:[]}),[isAdmin],onExpired);
 const addr=firstAddr(target);
 const seg=useMemo(()=>addr?segments.filter(s=>s.active&&inCidr(addr,s.cidr)&&(!collector||s.collector_id===collector)).sort((a,b)=>Number(b.cidr.split('/')[1])-Number(a.cidr.split('/')[1]))[0]:undefined,[addr,collector,segments]);
 const colName=(id:string)=>collectors.find(c=>c.collector_id===id)?.name??'коллектор';
 const autoLabel=seg?'авто: '+colName(seg.collector_id)+' (сегмент '+seg.name+')':'авто (чей сегмент)';
 const inScope=(c:CollectCredential)=>c.active&&c.purpose==='collect'&&(c.scope.all||!seg||c.scope.collector_ids.includes(seg.collector_id)||c.scope.network_ids.includes(seg.network_id));
 const scoped=(creds?.items??[]).filter(inScope);
 const credLabel=cred?((creds?.items??[]).find(c=>c.credential_id===cred)?.name??'…'):'из сегмента'+(isAdmin?': '+scoped.length:'');
 return <form className="card" style={{padding:'12px 14px',display:'flex',gap:12,alignItems:'flex-end',overflow:'visible',minHeight:62}} onSubmit={e=>{e.preventDefault();if(!target.trim())return;void act(async()=>{const r=await c58.scan(csrf,target.trim(),collector||undefined,detail&&isAdmin?{credential_id:cred||undefined}:undefined);setTarget('');onStarted(r);return 'Сканирование поставлено: '+r.network_name+' ('+r.cidr+'), адресов '+n(r.addresses)+(detail&&isAdmin?' · затем собрать подробно':'')})}}>
  <div style={{flex:1.6,minWidth:0}}><div className="lbl">Сканировать адрес, диапазон или подсеть <span style={{color:'var(--text-2)'}}>· только внутри сегментов</span></div><input className="inp" aria-label="Адрес, диапазон или подсеть" placeholder="10.10.4.50-10.10.4.80" value={target} onChange={e=>setTarget(e.target.value)}/></div>
  <div style={{flex:1,minWidth:0}}><div className="lbl">Коллектор</div><Drop block variant="inp" aria="Коллектор для сканирования" style={{whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}} label={collector?colName(collector):autoLabel} value={collector} options={[['','авто (чей сегмент)'],...collectors.map(c=>[c.collector_id,c.name+(c.address?' · '+c.address:'')] as [string,string])]} onChange={setCollector}/></div>
  <div style={{flex:1,minWidth:0}}><div className="lbl">Учётные данные</div><Drop block variant="inp" aria="Учётные данные для сбора" disabled={!isAdmin} style={{whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}} label={credLabel} value={cred} options={[['','из сегмента (подходящая по портам)'],...scoped.map(c=>[c.credential_id,c.name+' · '+c.kind.toUpperCase()] as [string,string])]} onChange={setCred}/></div>
  {isAdmin?<label style={{paddingBottom:8,whiteSpace:'nowrap',display:'flex',gap:5,alignItems:'center'}}><Cb on={detail} label="Собрать подробно после сканирования" onChange={setDetail}/> собрать подробно</label>:null}
  {/* №176: ширины и высота формы не зависят от ввода — кнопка не уезжает из-под курсора */}<button className="btn o" style={{flex:'none'}} disabled={busy||!target.trim()}>Сканировать сейчас</button>
 </form>;
}

function AddFilter({open,setOpen,sites,segments,onSite,onNetwork,onKind,onSince,onPort}:{open:boolean;setOpen:(v:boolean)=>void;sites:[string,string][];segments:Segment[];onSite:(v:string)=>void;onNetwork:(v:string)=>void;onKind:(v:DeviceKind|'')=>void;onSince:(v:string)=>void;onPort:(v:string)=>void}){
 const ref=useOutside(open,()=>setOpen(false));
 const pick=(fn:()=>void)=>{fn();setOpen(false)};
 return <div className="drop" ref={ref}><button type="button" className="chip d" aria-expanded={open} onClick={()=>setOpen(!open)}>+ Фильтр</button>
  {open?<div className="pop" role="dialog" aria-label="Добавить фильтр" style={{left:0,top:'calc(100% + 4px)',width:300}}>
   <div><div className="lbl">Площадка</div><select className="inp" aria-label="Площадка" defaultValue="" onChange={e=>pick(()=>onSite(e.target.value))}><option value="">выберите…</option>{sites.map(([id,name])=><option key={id} value={id}>{name}</option>)}</select></div>
   <div><div className="lbl">Сегмент</div><select className="inp" aria-label="Сегмент" defaultValue="" onChange={e=>pick(()=>onNetwork(e.target.value))}><option value="">выберите…</option>{segments.map(s=><option key={s.network_id} value={s.network_id}>{s.name} · {s.cidr}</option>)}</select></div>
   <div style={{display:'flex',gap:8}}><div style={{flex:1}}><div className="lbl">Тип</div><select className="inp" aria-label="Тип" defaultValue="" onChange={e=>pick(()=>onKind(e.target.value as DeviceKind))}><option value="">выберите…</option>{(Object.keys(kindName) as DeviceKind[]).map(k=><option key={k} value={k}>{kindName[k][1]}</option>)}</select></div>
    <div style={{flex:1}}><div className="lbl">Впервые</div><select className="inp" aria-label="Впервые за" defaultValue="" onChange={e=>pick(()=>onSince(e.target.value))}><option value="">выберите…</option><option value="1">1 дн</option><option value="7">7 дн</option><option value="30">30 дн</option></select></div></div>
   <div><div className="lbl">Открыт порт</div><select className="inp" aria-label="Открыт порт" defaultValue="" onChange={e=>pick(()=>onPort(e.target.value))}><option value="">выберите…</option>{[22,80,135,161,443,445,3389,5985,5986,9100].map(p=><option key={p} value={String(p)}>{p}</option>)}</select></div>
  </div>:null}</div>;
}

function MoreMenu({open,setOpen,isAdmin,count,onIgnore,onUnignore,onInstall,onSetup}:{onSetup?:()=>void;open:boolean;setOpen:(v:boolean)=>void;isAdmin:boolean;count:number;onIgnore:(r:string)=>void;onUnignore:()=>void;onInstall:()=>void}){
 const ref=useOutside(open,()=>setOpen(false));
 return <div className="drop" ref={ref}><button type="button" className="btn s" aria-expanded={open} onClick={()=>setOpen(!open)}>Ещё ▾</button>
  {open?<div className="menu" role="menu">{isAdmin&&onSetup?<button role="menuitem" onClick={onSetup}>Настроить сбор…</button>:null}<button role="menuitem" onClick={()=>{const r=window.prompt('Причина «не учитывать» (видна в представлении «Не учитывать»)')?.trim();setOpen(false);if(r)onIgnore(r)}}>Не учитывать…</button>
   <button role="menuitem" onClick={()=>{setOpen(false);onUnignore()}}>Вернуть в «не в учёте»</button>
   {isAdmin?<><div className="sep"/><button role="menuitem" onClick={()=>{setOpen(false);if(window.confirm('Установить агент на '+n(count)+' устройств(а) с коллектора учётными данными «для установки»?'))onInstall()}}>Установить агент учёткой сегмента…</button></>:null}</div>:null}</div>;
}

// «Привязать N устройств»: система → среда → компонент; «сначала взять в учёт» (новые — после наблюдения коллектора),
// «собрать подробно» (администратор)
function BindPop({isAdmin,count,newCount,onClose,onBind,onExpired}:{isAdmin:boolean;count:number;newCount?:number;onClose:()=>void;onBind:(component:string,detail:boolean)=>void;onExpired:()=>void}){
 const ref=useOutside(true,onClose);
 const [sys,setSys]=useState(''),[env,setEnv]=useState(''),[comp,setComp]=useState(''),[take,setTake]=useState(true),[detail,setDetail]=useState(false);
 const [systems]=useLoad(()=>api.rsmSystems({limit:500}),[],onExpired);
 const [compo]=useLoad<RSMComposition|null>(()=>sys?api.rsmComposition(sys,'','',false):Promise.resolve(null),[sys],onExpired);
 const envs=compo?.environments??[],comps=envs.find(e=>e.environment_id===env)?.components??[];
 return <div className="pop" ref={ref} role="dialog" aria-label={'Привязать '+count+' устройств'} style={{left:0,top:'calc(100% + 6px)',width:340}}>
  <b style={{fontSize:13.5}}>Привязать {n(count)} {plural(count,'устройство','устройства','устройств')}</b>
  <div><div className="lbl">Система</div><Drop block variant="inp" aria="Система" label={(systems?.items??[]).find(s=>s.service_uid===sys)?.name??'выберите…'} value={sys} options={(systems?.items??[]).map(s=>[s.service_uid,s.name] as [string,string])} onChange={x=>{setSys(x);setEnv('');setComp('')}}/></div>
  <div style={{display:'flex',gap:8}}><div style={{flex:1,minWidth:0}}><div className="lbl">Среда</div><Drop block variant="inp" aria="Среда" disabled={!sys} label={envs.find(e=>e.environment_id===env)?.name??'…'} value={env} options={envs.map(e=>[e.environment_id,e.name] as [string,string])} onChange={x=>{setEnv(x);setComp('')}}/></div>
   <div style={{flex:1.6,minWidth:0}}><div className="lbl">Компонент</div><Drop block variant="inp" aria="Компонент" disabled={!env} style={{whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}} label={comps.find(c=>c.component_id===comp)?.name??'выберите…'} value={comp} options={comps.map(c=>[c.component_id,c.name] as [string,string])} onChange={setComp}/></div></div>
  <div style={{fontSize:12,display:'flex',gap:5,alignItems:'center',flexWrap:'wrap'}} className="t2"><Cb on={take} label="Сначала взять в учёт" onChange={setTake}/> сначала взять в учёт{newCount!=null?' ('+newCount+' не в учёте)':''}{isAdmin?<> · <Cb on={detail} label="Собрать подробно" onChange={setDetail}/> собрать подробно</>:null}</div>
  <div style={{display:'flex',gap:8,justifyContent:'flex-end'}}><button className="btn s" onClick={onClose}>Отмена</button><button className="btn s p" disabled={!comp||!take} title={!take?'Привязать можно только узел в учёте: новые берутся в учёт наблюдением коллектора':undefined} onClick={()=>onBind(comp,detail)}>Привязать</button></div>
 </div>;
}

// «Коллекторы и сегменты» — выезжает по счётчику коллекторов или сетей (×/Esc); первые две площадки раскрыты
function CollectorsDrawer({csrf,isAdmin,collectors,segments,proposals,network,onClose,onOpenSites,onNetwork,onChanged,onError}:{csrf:string;isAdmin:boolean;collectors:C58Collector[];segments:Segment[];proposals:SegmentProposal[];network:string;onClose:()=>void;onOpenSites?:()=>void;onNetwork:(id:string)=>void;onChanged:(t:string)=>void;onError:(e:unknown)=>void}){
 useEffect(()=>{const k=(e:KeyboardEvent)=>{if(e.key==='Escape')onClose()};window.addEventListener('keydown',k);return()=>window.removeEventListener('keydown',k)},[]);
 const sites=useMemo(()=>{const m=new Map<string,{name:string;cols:C58Collector[]}>();for(const c of collectors){const s=m.get(c.site_id)??{name:c.site_name,cols:[]};s.cols.push(c);m.set(c.site_id,s)}return [...m.entries()]},[collectors]);
 const [open,setOpen]=useState<Record<string,boolean>>({}),[rest,setRest]=useState(false);
 const [wide,setWide]=useState<SegmentProposal|null>(null);
 async function decide(p:SegmentProposal,accept:boolean){if(accept&&p.reason==='too_wide'){setWide(p);return}try{if(accept){await c58.acceptProposal(csrf,p.proposal_id,p.revision);onChanged('Сеть '+p.cidr+' включена')}else{await c58.rejectProposal(csrf,p.proposal_id,p.revision);onChanged('Сеть '+p.cidr+' не сканируется')}}catch(e){onError(e)}}
 const shown=rest?sites:sites.slice(0,2),hidden=rest?[]:sites.slice(2);
 const hiddenCols=hidden.reduce((x,[,s])=>x+s.cols.length,0);
 return <div className="side-r slide" role="complementary" aria-label="Коллекторы и сегменты">
  {wide?<PartsDialog p={wide} onClose={()=>setWide(null)} onAccept={async parts=>{await c58.acceptProposal(csrf,wide.proposal_id,wide.revision,parts);setWide(null);onChanged('Включено: '+parts.join(', '))}}/>:null}
  <button className="drawer-x" aria-label="Закрыть" onClick={onClose}>×</button>
  <div style={{display:'flex',alignItems:'center'}}><b style={{fontSize:14}}>Коллекторы и сегменты</b>{onOpenSites?<button className="a" style={{marginLeft:'auto',fontSize:12.5}} onClick={onOpenSites}>Все площадки →</button>:null}</div>
  {!collectors.length?<p className="note">Коллекторов нет. Установите коллектор на площадке («Источники» → «Установка»): он сам сообщит свои сети.</p>:null}
  <table style={{fontSize:12.5}}><tbody>
   {shown.map(([sid,s])=>{const opened=open[sid]??true;return <Fragment key={sid}>
    <tr className="grp"><td><button className="a" style={{color:'var(--text)',fontWeight:600}} aria-expanded={opened} onClick={()=>setOpen(o=>({...o,[sid]:!opened}))}>{opened?'▾':'▸'} {s.name}</button></td><td style={{fontWeight:400}} className="t2">{s.cols.length} {plural(s.cols.length,'коллектор','коллектора','коллекторов')}</td></tr>
    {opened?s.cols.map(c=><Fragment key={c.collector_id}>
     <tr><td><span className={'dot '+(c.online?'ok':'ba')}/><b style={{fontWeight:600}}>{c.name}</b> <span className="muted">{c.address?'· '+c.address:''}</span></td>
      {c.online?<td className="t2">{c.last_done_at?hm(c.last_done_at)+(c.last_done_seconds!=null?' · '+span(c.last_done_seconds):''):'ещё не было'}</td>:<td style={{color:'var(--bad)'}}>нет связи {since(c.last_contact_at)}</td>}</tr>
     {segments.filter(g=>g.collector_id===c.collector_id).map(g=><tr key={g.network_id} className={'click'+(network===g.network_id?' sel':'')} onClick={()=>onNetwork(g.network_id)} title="Показать устройства сегмента"><td style={{paddingLeft:24}}>{g.name} <span className="muted">{g.cidr}</span></td><td className="t2">{n(g.present_hosts)}{g.new_hosts?<> · <span style={{color:'var(--bad)'}}>{g.new_hosts} {plural(g.new_hosts,'новый','новых','новых')}</span></>:null}</td></tr>)}
     {proposals.filter(p=>p.collector_id===c.collector_id).map(p=><tr key={p.proposal_id}><td style={{paddingLeft:24,color:'#86600A'}}>{reasonName[p.reason]} <span className="mono">{p.cidr}</span></td><td>{isAdmin?<><button className="a" onClick={()=>void decide(p,true)}>Включить</button> · <button className="a" style={{color:'var(--text-2)'}} onClick={()=>void decide(p,false)}>Нет</button></>:<span className="muted">решает администратор</span>}</td></tr>)}
    </Fragment>):null}
   </Fragment>})}
   {hidden.length?<tr className="grp click" onClick={()=>setRest(true)}><td>▸ Ещё {hidden.length} {plural(hidden.length,'площадка','площадки','площадок')}</td><td style={{fontWeight:400}} className="t2">{hiddenCols} {plural(hiddenCols,'коллектор','коллектора','коллекторов')}</td></tr>:null}
  </tbody></table>
 </div>;
}

// макеты 63–64 (№219): что сканируется и каким коллектором, ход с «Остановить», итог со ссылками на действия
const probeName:Record<string,string>={icmp:'ping',arp:'ARP',tcp:'TCP 22 135 443 3389 5985 +8'}; // shortcut: порты — sources.DiscoveryPorts (13), при их смене поправить подпись
// диапазон запуска; '' — вся подсеть (сервер хранит её без границ)
const scanRange=(r:RunRow)=>!r.range_from||!r.range_to?'':r.range_from===r.range_to?r.range_from:r.range_from+'-'+r.range_to;
const scanTarget=(r:RunRow)=>scanRange(r)||r.cidr;
function ScanPanel({withFields,run,tick,csrf,isAdmin,canRun,collectors,busy,act,onClose,onRun,onFinished,onExpired}:{withFields:ReturnType<typeof useRequiredFields>[0];run:RunRow;tick:number;csrf:string;isAdmin:boolean;canRun:boolean;collectors:C58Collector[];busy:boolean;act:(fn:()=>Promise<string>)=>Promise<void>;onClose:()=>void;onRun:(r:RunRow)=>void;onFinished:()=>void;onExpired:()=>void}){
 const [fresh]=useLoad(()=>c58.runs({network:run.network_id,limit:1}),[run.run_id,tick],onExpired);
 const r=fresh?.items[0]?.run_id===run.run_id?fresh.items[0]:run;
 const going=r.state==='queued'||r.state==='running';
 const [was]=useState(going);
 useEffect(()=>{if(was&&!going)onFinished()},[going]);
 useEffect(()=>{const k=(e:KeyboardEvent)=>{if(e.key==='Escape')onClose()};window.addEventListener('keydown',k);return()=>window.removeEventListener('keydown',k)},[]);
 const col=collectors.find(c=>c.collector_id===r.collector_id)?.name??'коллектор';
 const start=r.started_at??r.requested_at,total=r.addresses??0,done=r.progress_done??0;
 const left=r.state==='running'&&done>0&&total>done?Math.max(1,Math.round((Date.now()-Date.parse(start))/done*(total-done)/60000)):null;
 const cancelled=r.errors.includes('cancelled');
 const target=scanTarget(r);
 const who=r.requested_by==='collector'?'новый сегмент':r.trigger==='schedule'||r.trigger==='site_schedule'?'по расписанию':'';
 const take=()=>act(async()=>{const p=await c58.devices({network:r.network_id,q:scanRange(r)||undefined,disposition:'new',state:'present',sort:'ip',limit:500});const out=await withFields(fields=>c58.deviceAction(csrf,'take',p.items.map(d=>({network_id:d.network_id,ip:d.ip})),fields?{fields}:{}));return 'Взять в учёт: '+summary(out.items)});
 const row=(k:string,v:React.ReactNode)=><tr><td style={{whiteSpace:'nowrap'}}>{k}</td><td className="muted">{v}</td></tr>;
 return <div className="side-r slide" role="complementary" aria-label={(going?'Сканирование ':'Итог ')+target} style={{width:440}}>
  <div className="dh"><h2 style={{whiteSpace:'normal',overflowWrap:'anywhere'}}>{going?'Сканирование':'Итог'} · {target}</h2><span className={'tag'+(going?' b':r.state==='done'?' g':' m')}>{going?(r.state==='queued'?'в очереди':'идёт'):r.state==='done'?'завершено':cancelled?'остановлено':'ошибка'}</span><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{going?[(col.startsWith('коллектор')?'':'коллектор ')+col,r.state==='queued'?'ждёт коллектор':'запущено '+hm(start),who].filter(Boolean).join(' · '):hm(start)+'–'+(r.finished_at?hm(r.finished_at):'…')+' · '+col}</div>
  {going?<div className="card" style={{overflow:'hidden'}}>
   <div style={{padding:'12px 14px 4px'}}><div style={{display:'flex',fontSize:13.5}}><b>{total?n(done)+' из '+n(total)+' адресов':r.state==='queued'?'Ждёт коллектор':'Начинается…'}</b>{left?<span className="t2" style={{marginLeft:'auto'}}>осталось ~{left} мин</span>:null}</div>
    <div className="meter" role="progressbar" aria-label="Ход сканирования" aria-valuemin={0} aria-valuemax={total} aria-valuenow={done} style={{display:'block',width:'100%',marginTop:8}}><i style={{width:(total?Math.min(100,done*100/total):0)+'%',background:'var(--blue)'}}/></div></div>
   <table className="panel-table"><tbody>
    {row('Найдено',n(r.progress_found??0)+' · новых '+n(r.progress_new??0))}
    {row('Проверки',r.probes.map(p=>probeName[p]??p).join(', '))}
    {row('Сегмент',r.network_name)}
    {row('Учётные данные',r.collect?(r.collect_credential??'из сегмента')+' · после сканирования':'без сбора')}
   </tbody></table></div>
  :<div className="card" style={{overflow:'hidden'}}><table className="panel-table"><tbody>
    {cancelled?<>{row('Остановлено на',total?n(done)+' из '+n(total)+' адресов':'не начиналось')}
     {row('Ответили до остановки',n(r.progress_found??0)+' · новых '+n(r.progress_new??0)+' · не сохранены')}</>
    :<>{row('Ответили',n(r.found??0)+' из '+n(total))}
     {row('Новые, не в учёте',n(r.new_hosts??0))}
     {row('Пропали с прошлого раза',n(r.missing??0))}
     {r.collect||r.collected?row('Подробный сбор',['собрано '+n(r.collected_ok??0)+' из '+n(r.collected??0),r.collected_kinds.length?'по '+r.collected_kinds.map(k=>methodName[k]??k).join(', '):'',r.collect_credential??''].filter(Boolean).join(' · ')):null}</>}
    {r.state==='failed'&&!cancelled?row('Ошибки',r.errors.join(', ')||'—'):null}
   </tbody></table></div>}
  {canRun?<div className="toolbar">{going
   ?<><button className="btn p" disabled={busy} onClick={()=>void act(async()=>{await api.cancelDiscovery(r.network_id,r.run_id,csrf);return 'Сканирование '+target+' остановлено'})}>Остановить</button><button className="btn" onClick={onClose}>Свернуть</button></>
   :<><button className="btn p" disabled={busy||!r.new_hosts} onClick={()=>void take()}>Взять в учёт · {n(r.new_hosts??0)}</button><button className="btn" disabled={busy} onClick={()=>void act(async()=>{const x=await c58.scan(csrf,target,r.collector_id,r.collect&&isAdmin?{credential_id:r.collect_credential_id??undefined}:undefined);const p=await c58.runs({network:x.network_id,limit:1});if(p.items[0])onRun(p.items[0]);return 'Сканирование '+target+' поставлено'})}>Повторить</button></>}</div>:null}
 </div>;
}
