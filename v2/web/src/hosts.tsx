import {LabelChips,useLabels} from './labels';
import {Fragment,useEffect,useMemo,useState,type ReactNode} from 'react';
import {api,ApiError,errorMessage,type HostCoverage,type HostSupport,type HostQuery,type HostRegistryPage,type HostTree,type RegistryHost,type Subject,type HostMainUser,type HostMonitor,type HostMetrics,type MetricSeries,type Alarm,type Threshold,type AssetField,type HostView,type Label} from './api';
import {TicketDialog} from './cards';
import {fieldText,fieldValues,useAssetFields,withField} from './fields';
import {fmt,useLoad} from './ui';
import {RulesSide,SubscriptionSide} from './views';

// C53.04 (макеты 1, 2, 5 — «Реестр — плотный»): счётчики на сервере, дерево группировки (площадка → сегмент,
// команда → ответственный, система → компонент, ОС → версия), фильтры-чипы, сортировка по колонкам, выбор колонок,
// группировка страницы, 100/250/500 строк, выгрузка CSV по фильтру и массовые действия по выбору или по фильтру.
type TreeBy='site'|'owner'|'system'|'os';
type Col='state'|'ip'|'os'|'class'|'site'|'freshness'|'data'|'sources'|'owner'|'system'|'last'|'user'|'department';
const colNames:Record<Col,string>={state:'Состояние',ip:'IP',os:'ОС',class:'Тип',site:'Площадка',freshness:'Актуальность',data:'Данные',sources:'Источник',owner:'Ответственный',system:'Система',last:'Сбор',user:'Основной пользователь',department:'Подразделение'};
const defaultCols:Col[]=['ip','os','freshness','sources','owner','system']; // итоговый макет 07
const sortOf:Partial<Record<Col|'name',string>>={name:'name',ip:'ip',os:'os',freshness:'freshness',owner:'owner',system:'system',last:'last',user:'user',department:'department',state:'state'};
const treeNames:Record<TreeBy,string>={site:'Площадка → сегмент',owner:'Команда → ответственный',system:'Система → среда → компонент',os:'ОС → версия'};
const familyNames:Record<string,string>={windows:'Windows',linux:'Linux',macos:'macOS',network:'Сетевые ОС',other:'Другие',unknown:'ОС не определена'};
export const classNames:Record<string,string>={server:'сервер',workstation:'рабочая станция',virtual_machine:'виртуальная машина',network_device:'сетевое устройство',printer:'принтер',unknown:'не определён'};
const freshNames:Record<string,[string,string]>={fresh:['актуально','state-ok'],stale:['устарело','state-unavailable'],unknown:['нет сведений','state-unknown'],partial:['неполные','state-partial']};
const srcNames:Record<string,string>={agent:'агент',collector:'коллектор',portable:'автономный аудит',ssh:'SSH',winrm:'WinRM',snmp:'SNMP'};
const filterKeys=['q','label','site','segment','class','os_family','os','owner','team','system','component','freshness','alarm','asset','fields'] as const;
export type Filter=Partial<Record<typeof filterKeys[number],string>>;
// №246: фильтр, с которым «Хосты» открываются из других разделов; labels — подписи чипов
export type HostsInit={filter:Filter;labels:Record<string,string>;support?:'ended'|'soon'|'ok'|'unknown'};
// «Смирнова Ольга Викторовна» → «Смирнова О. В.» (макет 31)
const shortName=(n:string)=>{const [f,...r]=n.trim().split(/\s+/);return r.length?f+' '+r.map(x=>x[0]+'.').join(' '):n};
const when=(v:string|null)=>v?new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'}):'—';
const roleNames:Record<string,string>={accountable:'Ответственный',business_owner:'Бизнес-владелец',technical:'Технический ответственный',custodian:'Пользователь (хранитель)'};

// «Представление» (макет 5): готовые наборы фильтров и свои, сохранённые в браузере.
type View={name:string;filter:Filter;labels?:Record<string,string>;cols?:Col[];sort?:string;desc?:boolean;server?:HostView};
const presets:View[]=[{name:'Все',filter:{}},{name:'С тревогами',filter:{alarm:'open'},labels:{alarm:'авария, предупреждение'},cols:['ip','os','state'],sort:'state',desc:true},{name:'Устарели',filter:{freshness:'stale'}},{name:'Рабочие места',filter:{class:'workstation'},labels:{class:'рабочее место'},cols:['os','user','department']},{name:'Серверы без свежего сбора',filter:{class:'server',freshness:'stale'}},{name:'Неполные данные',filter:{freshness:'partial'}},{name:'Без ответственного',filter:{owner:'none'},labels:{owner:'резерв площадки'}},{name:'Вне систем',filter:{system:'none'},labels:{system:'вне систем'}},{name:'Нет сведений о сборе',filter:{freshness:'unknown'}}];
function loadViews():View[]{try{const v=JSON.parse(localStorage.getItem('takt.hosts.views')??'[]');if(Array.isArray(v))return v.filter(x=>x&&typeof x.name==='string'&&x.filter&&typeof x.filter==='object')}catch{/* хранилище недоступно */}return []}
const sameFilter=(a:Filter,b:Filter)=>{const k=(f:Filter)=>JSON.stringify(Object.entries(f).filter(([x,v])=>x!=='q'&&v).sort());return k(a)===k(b)};
const age=(v:string|null)=>{if(!v)return '';const h=Math.floor((Date.now()-new Date(v).getTime())/3600000);return h<1?'':h<48?h+' ч':Math.floor(h/24)+' дн'};

function loadCols():Col[]{try{const v=JSON.parse(localStorage.getItem('takt.hosts.cols.v2')??'null');if(Array.isArray(v)&&v.every(x=>x in colNames))return v as Col[]}catch{/* хранилище недоступно */}return defaultCols}

// Макет 61: колонка «Состояние» — худшая открытая тревога («CPU 97 %»), окно тишины/обслуживания или «норма» у хоста с агентом.
const alarmNames:Record<string,string>={open:'авария, предупреждение',crit:'авария',warn:'предупреждение'};
const metricShort:Record<string,string>={cpu_pct:'CPU',memory_pct:'память',disk_used_pct:'диск',unreachable:'нет ответа',service_down:'служба'};
// сегодня — только время, иначе дата и время
const until=(v:string)=>{const d=new Date(v),t=d.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});return d.toDateString()===new Date().toDateString()?t:d.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})+' '+t};
export function alarmText(a:NonNullable<HostMonitor['alarm']>){return a.metric==='unreachable'?'нет ответа':a.metric==='service_down'?'служба '+(a.label||'остановлена'):metricShort[a.metric]+' '+Math.round(a.value)+'\u00a0%'}
function HostStateCell({h}:{h:RegistryHost}){
 const m=h.monitor;
 // №251: окно — со временем окончания и не вместо тревоги, а рядом с ней
 const win=m?.window?<span className="muted">{m.window.kind==='maintenance'?'обслуживание':'тишина'} до {until(m.window.until)}</span>:null;
 if(m?.alarm)return <span><span className={m.alarm.severity==='crit'?'problem-text':'amber-text'}><span className={'hdot h-'+(m.alarm.severity==='crit'?'red':'yellow')}/> {alarmText(m.alarm)}</span>{win?<> · {win}</>:null}</span>;
 if(win)return win;
 return h.sources.includes('agent')?<span><span className="hdot h-green"/> норма</span>:<span className="muted">—</span>;
}

// подписи отбора: «Сегмент: db-prod»; name — для «Убрать фильтр …»
const keyNames:Record<string,string>={site:'Площадка',segment:'Сегмент',class:'Тип',os_family:'ОС',os:'Версия ОС',owner:'Ответственный',team:'Команда',system:'Система',component:'Компонент',freshness:'Актуальность',label:'Метка',alarm:'Состояние',asset:'Хосты'};
export function filterTexts(f:Filter,labels:Record<string,string>,orgLabels:Label[],fields:AssetField[]):{key:string;name:string;text:string;field?:boolean}[]{
 const value=(k:string,v:string)=>labels[k]??(k==='label'?orgLabels.find(l=>l.label_id===v)?.name??'…':k==='freshness'?freshNames[v]?.[0]:k==='class'?classNames[v]??v:k==='alarm'?alarmNames[v]??v:v);
 return [...filterKeys.filter(k=>k!=='q'&&k!=='fields'&&f[k]).map(k=>({key:k,name:k,text:keyNames[k]+': '+value(k,f[k]!)})),
  ...Object.entries(fieldValues(f.fields)).map(([id,v])=>{const own=fields.find(x=>x.field_id===id);return {key:id,name:own?.name??'поле',text:(own?.name??'Поле удалено')+': '+fieldText(own,v,labels[id]),field:true}})];
}

export function HostsScreen({csrf,canWrite,isAdmin,refresh,initial,retired,exchange,onOpenAsset,onOpenMonitoring,onOpenSystem,onExpired}:{retired:ReactNode;exchange:ReactNode;initial?:HostsInit;onRefresh:()=>void;csrf:string;canWrite:boolean;isAdmin:boolean;refresh:number;onOpenAsset:(uid:string)=>void;onOpenMonitoring?:(uid:string)=>void;onOpenSystem?:(uid:string)=>void;onExpired:()=>void}){
 const [filter,setFilter]=useState<Filter>(initial?.filter??{}),[labels,setLabels]=useState<Record<string,string>>(initial?.labels??{}),[typed,setTyped]=useState('');
 const [sort,setSort]=useState('name'),[desc,setDesc]=useState(false),[offset,setOffset]=useState(0),[limit,setLimit]=useState<100|250|500>(100);
 const [by,setBy]=useState<TreeBy>('site'),[open,setOpen]=useState<Record<string,boolean>>({}),[cols,setCols]=useState<Col[]>(loadCols),[colMenu,setColMenu]=useState(false),[group]=useState<''|'os'|'system'|'site'>(''),[viewCols,setViewCols]=useState<Col[]|null>(null),[panel,setPanel]=useState<string|null>(null),[tab,setTab]=useState<'list'|'views'|'coverage'|'support'|'retired'|'exchange'>(initial?.support?'support':'list');
 const [sel,setSel]=useState<string[]>([]),[allByFilter,setAllByFilter]=useState(false),[n,setN]=useState(0),[note,setNote]=useState(''),[busy,setBusy]=useState(false),[actError,setActError]=useState<unknown>(null);
 const [views,setViews]=useState<View[]>(loadViews),[addMenu,setAddMenu]=useState(false),[treeQ]=useState('');
 const [viewsOpen,setViewsOpen]=useState(false),[covGap,setCovGap]=useState(''),[server,setServer]=useState<HostView[]>([]),[viewSide,setViewSide]=useState<{kind:'rules'|'sub';view:View}|null>(null);
 useEffect(()=>{api.hostViews().then(r=>setServer(r.items)).catch(()=>undefined)},[refresh]);
 const [assign,setAssign]=useState(false),[role,setRole]=useState('accountable'),[subject,setSubject]=useState(''),[ticket,setTicket]=useState(false);
 useEffect(()=>{const t=setTimeout(()=>{setFilter(f=>({...f,q:typed.trim()||undefined}));setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const query:HostQuery={...filter,sort,dir:desc?'desc':'asc',offset,limit};
 const [page,error]=useLoad<HostRegistryPage>(()=>api.hosts(query),[JSON.stringify(query),n,refresh],onExpired);
 const [tree,treeError]=useLoad<HostTree>(()=>api.hostsTree(by),[by,n,refresh],onExpired);
 const [subjects]=useLoad<{items:Subject[]}>(()=>assign?api.subjects():Promise.resolve({items:[]}),[assign],onExpired);
 useEffect(()=>{setSel([]);setAllByFilter(false)},[JSON.stringify(filter)]);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),6000);return()=>clearTimeout(t)},[note]);
 const c=page?.counters;
 function set(key:keyof Filter,value:string|undefined,label?:string){setFilter(f=>({...f,[key]:value||undefined}));if(label)setLabels(l=>({...l,[key]:label}));setOffset(0)}
 function pickTree(k1:string,l1:string,k2?:string,l2?:string,k3?:string,l3?:string){
  const f:Filter={q:filter.q};const L:Record<string,string>={};
  if(by==='site'){f.site=k1;L.site=l1||'без площадки';if(k2!==undefined){f.segment=k2;L.segment=l2||'без сегмента'}}
  if(by==='owner'){if(k1)f.team=k1;L.team=l1||'без команды';if(k2){f.owner=k2;L.owner=l2||'—'}}
  if(by==='system'){f.system=k1;L.system=k1==='none'?'вне систем':l1;if(k2)f.component=k2,L.component=(l2??k2)+' (среда)';if(k3)f.component=k3,L.component=(l3??k3)+' · '+(l2??'')}
  if(by==='os'){f.os_family=k1;L.os_family=familyNames[k1]??k1;if(k2)f.os=k2,L.os=l2||'—'}
  setFilter(f);setLabels(L);setOffset(0);
 }
 function applyView(v:View){setFilter({q:filter.q,...v.filter});setLabels(v.labels??{});setViewCols(v.cols??null);if(v.sort){setSort(v.sort);setDesc(!!v.desc)}setOffset(0)}
 function saveViews(next:View[]){setViews(next);try{localStorage.setItem('takt.hosts.views',JSON.stringify(next))}catch{/* хранилище недоступно */}}
 function saveView(){const name=window.prompt('Название представления (сохраняется в этом браузере)')?.trim();if(!name)return;const f=Object.fromEntries(Object.entries(filter).filter(([k,v])=>k!=='q'&&v)) as Filter;
  const old=server.find(v=>v.name.toLowerCase()===name.toLowerCase());if(old){void act(async()=>{setServer((await api.updateHostView(csrf,old.view_id,{name:old.name,filter:f as Record<string,string>,labels,revision:old.revision})).items);return 'Представление сохранено'});return}
  saveViews([...views.filter(v=>v.name!==name),{name,filter:f,labels}])}
 // макеты 29–30: представление с правилами или подпиской хранится на центре и общее для всех; его фильтр главнее местного
 const onServer=(v:View):View=>{const s=server.find(x=>x.name.toLowerCase()===v.name.toLowerCase());return s?{...v,filter:s.filter,labels:s.labels,server:s}:v};
 const own=[...views.map(onServer),...server.filter(s=>![...presets,...views].some(v=>v.name.toLowerCase()===s.name.toLowerCase())).map(s=>({name:s.name,filter:s.filter,labels:s.labels,server:s} as View))];
 const allViews=[...presets.map(onServer),...own];const same=allViews.filter(v=>sameFilter(v.filter,filter)),curView=same.find(v=>v.server)??same[0];
 const sideView=viewSide&&onServer(viewSide.view);
 const viewButton=(kind:'rules'|'sub',label:string,count:number)=>curView?<button className="button" aria-expanded={viewSide?.kind===kind} onClick={()=>setViewSide(viewSide?.kind===kind?null:{kind,view:curView})}>{label}{count?' · '+count:''}</button>:null;
 function deleteView(v:View){if(!v.server){saveViews(views.filter(x=>x.name!==v.name));return}
  if(!window.confirm('Подтвердите: удалить представление «'+v.name+'» с правилами и подпиской.'))return;
  void act(async()=>{setServer((await api.deleteHostView(csrf,v.server!.view_id,v.server!.revision)).items);if(views.some(x=>x.name===v.name))saveViews(views.filter(x=>x.name!==v.name));setViewSide(null);return 'Представление удалено'})}
 const canDelete=!!curView&&(curView.server?canWrite:own.includes(curView));
 function toggleCol(col:Col){const base=viewCols??cols;const next=base.includes(col)?base.filter(x=>x!==col):[...base,col];setViewCols(null);setCols(next);try{localStorage.setItem('takt.hosts.cols.v2',JSON.stringify(next))}catch{/* хранилище недоступно */}}
 function sortBy(key:string){if(sort===key)setDesc(!desc);else{setSort(key);setDesc(false)}setOffset(0)}
 const target=()=>allByFilter?{filter:Object.fromEntries(Object.entries(filter).filter(([,v])=>v)) as Record<string,string>}:{asset_uids:sel};
 async function act(fn:()=>Promise<string>){setBusy(true);setActError(null);try{setNote(await fn());setN(x=>x+1)}catch(e){setActError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const items=page?.items??[];
 const shownCols=viewCols??cols;
 const chosenCount=allByFilter?Math.min(page?.total??0,1000):sel.length;
 const groups=useMemo(()=>{if(!group)return [['',items]] as [string,RegistryHost[]][];const m=new Map<string,RegistryHost[]>();for(const h of items){const k=group==='os'?(h.os||'ОС не определена'):group==='system'?(h.system_name||'вне систем'):(h.site_name||'без площадки');m.set(k,[...(m.get(k)??[]),h])}return [...m.entries()]},[items,group]);
 const orgLabels=useLabels(),assetFields=useAssetFields();
 const chips=filterTexts(filter,labels,orgLabels,assetFields).map(c=><span key={c.key} className={'chip'+(c.key==='freshness'&&filter.freshness==='stale'?' chip-warn':c.key==='freshness'&&filter.freshness==='partial'?' chip-amber':'')}>{c.text} <button aria-label={'Убрать фильтр '+c.name} onClick={()=>c.field?set('fields',withField(filter.fields,c.key,undefined)):set(c.key as keyof Filter,undefined)}>×</button></span>);
 const th=(key:'name'|Col,label:string,cls='')=>{const s=sortOf[key];return <th className={cls} aria-sort={s&&sort===s?(desc?'descending':'ascending'):undefined}>{s?<button className="th-sort" onClick={()=>sortBy(s)}>{label}<span className={'sort-mark'+(sort===s?' on':'')}>{sort===s?(desc?' ▼':' ▲'):' ⇅'}</span></button>:label}</th>};
 const cell:Record<Col,(h:RegistryHost)=>ReactNode>={
  state:h=><HostStateCell h={h}/>,
  ip:h=><span className="mono">{h.ip||'—'}</span>,os:h=>h.os||<span className="muted">нет сведений</span>,class:h=>classNames[h.asset_class]??h.asset_class,site:h=><>{h.site_name}{h.segment?<small className="muted"> · {h.segment}</small>:null}</>,
  freshness:h=>{const k=h.freshness==='fresh'&&h.sections_ok<h.sections_total?'partial':h.freshness;const a=age(h.last_inventory_at);return <span className={'fresh-dot f-'+k} title={freshNames[k][0]}><i/>{a||freshNames[k][0]}</span>},

  data:h=><span className={h.sections_total&&h.sections_ok<h.sections_total?'problem-text':''}>{h.sections_total?h.sections_ok+'/'+h.sections_total:'—'}</span>,
  sources:h=>h.sources.length?h.sources.map(s=>srcNames[s]??s).join(', '):<span className="muted">—</span>,
  owner:h=>h.site_fallback?<span className="amber-text" title={'Назначена резервная команда площадки'+(h.accountable_name?': '+h.accountable_name:'')}>не назначен</span>:h.accountable_name||<span className="amber-text">не назначен</span>,
  system:h=><>{h.system_uid?<button className="link plain" onClick={()=>onOpenSystem?.(h.system_uid!)}>{h.system_name}</button>:h.platforms.length?null:<span className="muted">вне систем</span>}{h.platforms.map(x=><button key={x.service_uid} className="chip-mini link plain" title="Система-платформа (не привязка к компоненту)" onClick={e=>{e.stopPropagation();onOpenSystem?.(x.service_uid)}}>◆ {x.name}</button>)}</>,
  last:h=><span className="time">{when(h.last_inventory_at)}</span>,
  user:h=>h.main_user_state==='unmatched'?<span className="amber-text">не определён</span>:h.main_user_state==='none'||!h.main_user_name?<span className="muted">нет входов</span>:shortName(h.main_user_name),
  department:h=>h.main_user_department||<span className="muted">—</span>};
 return <div className="hosts-screen">
  <div className="hosts-grid">
   <div className="hosts-side">
    <label className="tree-by-box"><select aria-label="Дерево группировки" value={by} onChange={e=>{setBy(e.target.value as TreeBy);setOpen({})}}>{(Object.keys(treeNames) as TreeBy[]).map(k=><option key={k} value={k}>Дерево: {treeNames[k].toLowerCase()}</option>)}</select></label>
   <aside className="hosts-tree panel" aria-label="Дерево хостов">
    {treeError?<div className="error" role="alert">{errorMessage(treeError)}</div>:null}
    <div className="tree"><button className={'tree-item'+(Object.keys(filter).filter(k=>k!=='q'&&filter[k as keyof Filter]).length===0?' active':'')} onClick={()=>{setFilter({q:filter.q});setOffset(0)}}><span>{by==='site'?'▾ Все площадки':by==='system'?'▾ Все системы':by==='owner'?'▾ Все команды':'▾ Все ОС'}</span><span className="muted">{c?fmt(c.total):''}</span></button>
     {(tree?.nodes??[]).map(n1=>{const l1=by==='os'?(familyNames[n1.label]??n1.label):by==='system'&&n1.key==='none'?'Вне систем':n1.label||(by==='owner'?'Без команды':'—');
      const tq=treeQ.trim().toLowerCase(),selfHit=!tq||l1.toLowerCase().includes(tq),kids=tq&&!selfHit?n1.children.filter(n2=>(n2.label||'').toLowerCase().includes(tq)):n1.children;if(tq&&!selfHit&&!kids.length)return null;const opened=open[n1.key]||(!!tq&&!selfHit);const active=(by==='site'&&filter.site===n1.key)||(by==='owner'&&filter.team===n1.key)||(by==='system'&&filter.system===n1.key)||(by==='os'&&filter.os_family===n1.key);return <div key={n1.key}>
      <button className={'tree-item'+(active&&!filter.segment&&!filter.owner&&!filter.component&&!filter.os?' active':'')} onClick={()=>pickTree(n1.key,l1)}><span className="caret" role="button" aria-label={open[n1.key]?'Свернуть':'Развернуть'} onClick={e=>{e.stopPropagation();setOpen(o=>({...o,[n1.key]:!o[n1.key]}))}}>{opened?'▾':'▸'}</span><span>{l1}</span><span className="muted">{fmt(n1.count)}</span></button>
      {opened?kids.map(n2=>{const l2=n2.label||(by==='site'?'без сегмента':by==='owner'?'—':by==='system'?(n1.key==='none'?'—':'без компонента'):'—');const btn=<button key={n2.key} className={'tree-item child'+(active&&((by==='site'&&filter.segment===n2.key)||(by==='owner'&&filter.owner===n2.key)||(by==='system'&&filter.component===n2.key)||(by==='os'&&filter.os===n2.key))?' active':'')} onClick={()=>pickTree(n1.key,l1,n2.key,l2)}>{n2.children.length?<span className="caret" role="button" aria-label={open['e'+n2.key]?'Свернуть':'Развернуть'} onClick={e=>{e.stopPropagation();setOpen(o=>({...o,['e'+n2.key]:!(o['e'+n2.key]??true)}))}}>{(open['e'+n2.key]??true)?'▾':'▸'}</span>:null}<span>{l2}</span><span className="muted">{fmt(n2.count)}</span></button>;
       // 3c: третий уровень — компоненты среды (система → среда → компонент; хосты — в таблице справа)
       if(!n2.children.length)return btn;return <div key={n2.key} className="tree-branch">{btn}{(open['e'+n2.key]??true)?n2.children.map(n3=><button key={n3.key} className={'tree-item child2'+(active&&filter.component===n3.key?' active':'')} onClick={()=>pickTree(n1.key,l1,n2.key,l2,n3.key,n3.label)}><span>{n3.label}</span><span className="muted">{fmt(n3.count)}</span></button>):null}</div>}):null}
     </div>})}</div>
   </aside></div>
   <section className="hosts-main">
    <div className="screen-head"><h1>Хосты</h1><span className="muted">{page?fmt(page.total)+' по фильтру из '+fmt(c?.total??0):'…'}</span></div>
    <div className="card-tabs-bar page-tabs" role="tablist" aria-label="Хосты">{([['list','Список'],['views','Готовые представления'],['coverage','Покрытие'],['support','Поддержка'],['retired','Выведенные'],['exchange','Excel / 1С']] as const).map(([k,l])=><button key={k} role="tab" aria-selected={tab===k} className={tab===k?'active':''} onClick={()=>setTab(k)}>{l}</button>)}</div>
    {tab==='views'?<ReadyViews my={views} onOpen={(f,l,t,g)=>{setFilter({...f});setLabels(l??{});setOffset(0);setCovGap(g??'');setTab(t)}} onCopy={(name,f)=>saveViews([...views.filter(v=>v.name!==name),{name,filter:f}])} csv={f=>api.hostsCSVURL({...f})} onExpired={onExpired}/>:null}
    {tab==='support'?<SupportView initial={initial?.support} csrf={csrf} canWrite={canWrite} onOpenAsset={onOpenAsset} onExpired={onExpired}/>:null}
    {tab==='coverage'?<CoverageView key={covGap} initialGap={covGap} query={query} csrf={csrf} canWrite={canWrite} onOpenAsset={onOpenAsset} onExpired={onExpired}/>:null}
    {tab==='retired'?retired:tab==='exchange'?exchange:tab!=='list'?null:<>
    <div className="filter-row"><select className="view-select" aria-label="Представление" value={curView?.name??''} onChange={e=>{if(e.target.value==='+save'){saveView();return}if(e.target.value==='+cols'){setColMenu(true);return}if(e.target.value==='+csv'){location.href=api.hostsCSVURL(query);return}if(e.target.value==='+del'){if(curView&&canDelete)deleteView(curView);return}const v=allViews.find(x=>x.name===e.target.value);if(v)applyView(v)}}>
      {!curView?<option value="">Представление: свой фильтр ▾</option>:null}{allViews.map(v=><option key={v.name} value={v.name}>Представление: {v.name}</option>)}<option value="+cols">Колонки…</option><option value="+csv">Выгрузить CSV по фильтру</option>{curView&&canDelete?<option value="+del">Удалить «{curView.name}»</option>:null}</select>
     <input className="toolbar-search filter-search" aria-label="Поиск хостов" placeholder="Имя, IP, пользователь" value={typed} onChange={e=>setTyped(e.target.value)}/>
     <button className="button" onClick={saveView}>Сохранить</button><button className="button" aria-expanded={viewsOpen} onClick={()=>setViewsOpen(!viewsOpen)}>Представления</button>{isAdmin?viewButton('sub','Подписка',curView?.server?.recipients??0):null}{canWrite?viewButton('rules','Правила',curView?.server?.rules.filter(r=>r.enabled).length??0):null}</div>
    {viewsOpen?<div className="side-r slide mk" role="complementary" aria-label="Представления" style={{width:420,minHeight:0}}><div className="hdr"><h2 style={{margin:0,fontSize:20,flex:1}}>Представления</h2><button className="drawer-x" aria-label="Закрыть" onClick={()=>setViewsOpen(false)}>×</button></div>
     <div className="views-list"><div className="vl-cap">Мои</div>{own.length?own.map(v=><button key={v.name} className={'vl-item'+(curView?.name===v.name?' on':'')} onClick={()=>applyView(v)}><span>{v.name}</span></button>):<p className="muted pad13">Сохраните текущий фильтр кнопкой «Сохранить» — представление появится здесь (в этом браузере).</p>}
      <div className="vl-cap">Встроенные</div>{presets.map(onServer).map(v=><button key={v.name} className={'vl-item'+(curView?.name===v.name?' on':'')} onClick={()=>applyView(v)}><span>{v.name}</span></button>)}</div></div>:null}
    <div className="filter-chips">{chips}
     <span className="menu-anchor"><button className="chip add" aria-expanded={addMenu} onClick={()=>setAddMenu(!addMenu)}>+ Фильтр</button>{addMenu?<FilterPanel query={query} current={filter} onPick={(k,v,l)=>{if(assetFields.some(f=>f.field_id===k)){set('fields',withField(filter.fields,k,v));if(l)setLabels(x=>({...x,[k]:l}))}else set(k as keyof Filter,v,l);setAddMenu(false)}} onClose={()=>setAddMenu(false)} onExpired={onExpired}/>:null}</span>
     {chips.length?<button className="link plain reset-link" onClick={()=>{setFilter({q:filter.q});setLabels({});setOffset(0)}}>Сбросить</button>:null}
     {colMenu?<span className="menu-anchor"><div className="popover col-menu">{(Object.keys(colNames) as Col[]).map(k=><label key={k} className="inline-check"><input type="checkbox" checked={shownCols.includes(k)} onChange={()=>toggleCol(k)}/> {colNames[k]}</label>)}<button className="button small" onClick={()=>setColMenu(false)}>Готово</button></div></span>:null}</div>
    {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}{actError?<div className="error" role="alert">{errorMessage(actError)}</div>:null}{note?<div className="notice" role="status">{note}</div>:null}
    {canWrite&&chosenCount?<div className="bulk-bar"><b>Выбрано: {allByFilter?'все '+fmt(chosenCount)+' по фильтру':fmt(sel.length)}</b>{!allByFilter&&page&&page.total>items.length&&sel.length===items.length?<button className="link" onClick={()=>setAllByFilter(true)}>выбрать все {fmt(Math.min(page.total,1000))} по фильтру</button>:null}
     <button className="button small" disabled={busy} onClick={()=>setAssign(!assign)}>Назначить ответственного</button>
     <button className="button small primary-sm" disabled={busy} onClick={()=>void act(async()=>{const r=await api.hostsCollect(csrf,target());return 'Сбор запрошен: целей '+r.requested+', с агентом '+r.agents+(r.no_target?', без цели сбора '+r.no_target:'')})}>Собрать сейчас</button>
     <details className="more-menu"><summary className="button small">Ещё ▾</summary><div className="popover"><button className="button small" disabled={busy||allByFilter} title={allByFilter?'Обращение создаётся по выбранным на странице':''} onClick={()=>setTicket(true)}>Создать обращение</button><button className="button small" onClick={()=>{setSel([]);setAllByFilter(false)}}>Снять выбор</button></div></details>
     {assign?<span className="form-row"><select aria-label="Роль" value={role} onChange={e=>setRole(e.target.value)}>{Object.entries(roleNames).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select><select aria-label="Кого назначить" value={subject} onChange={e=>setSubject(e.target.value)}><option value="">кого…</option>{(subjects?.items??[]).filter(s=>s.active&&(role!=='custodian'||s.kind==='person')).map(s=><option key={s.subject_id} value={s.subject_id}>{s.kind==='team'?'Команда: ':''}{s.name}</option>)}</select>
      <button className="button small primary-sm" disabled={busy||!subject} onClick={()=>{if(!window.confirm('Подтвердите: назначить роль «'+roleNames[role]+'» для '+chosenCount+' хост(ов). Изменение попадёт в историю и аудит.'))return;void act(async()=>{const r=await api.hostsAssign(csrf,{...target(),role:role as 'accountable',subject_id:subject});setAssign(false);setSel([]);setAllByFilter(false);return 'Назначено: '+r.applied+(r.unchanged?', уже было так: '+r.unchanged:'')})}}>Назначить</button></span>:null}
    </div>:null}
    <div className="table-panel dense"><div className="table-scroll"><table className="systems-table hosts-table"><thead><tr>{canWrite?<th className="check"><input type="checkbox" aria-label="Выбрать все на странице" checked={!!items.length&&sel.length===items.length} onChange={e=>{setSel(e.target.checked?items.map(h=>h.asset_uid):[]);setAllByFilter(false)}}/></th>:null}{th('name','Хост')}{shownCols.map(k=><Fragment key={k}>{th(k,colNames[k])}</Fragment>)}</tr></thead>
     <tbody>{groups.map(([g,list])=><GroupRows key={g||'all'} label={g} count={list.length} span={shownCols.length+1+(canWrite?1:0)}>{list.map(h=><tr key={h.asset_uid} className={(sel.includes(h.asset_uid)||allByFilter||panel===h.asset_uid?'selected':'')+' clickable'} onClick={e=>{if(!(e.target as Element).closest('button,input,a'))setPanel(h.asset_uid)}}>
      {canWrite?<td className="check"><input type="checkbox" aria-label={'Выбрать '+h.name} checked={allByFilter||sel.includes(h.asset_uid)} onChange={e=>{setAllByFilter(false);setSel(s=>e.target.checked?[...s,h.asset_uid]:s.filter(x=>x!==h.asset_uid))}}/></td>:null}
      <td><button className="asset-link plain" aria-label={'Открыть карточку '+h.name} onClick={()=>onOpenAsset(h.asset_uid)}><strong>{h.name}</strong></button><LabelChips labels={h.labels}/></td>
      {shownCols.map(k=><td key={k} className={k==='last'?'num':''}>{cell[k](h)}</td>)}</tr>)}</GroupRows>)}</tbody></table></div>
     {page&&!items.length?<div className="empty"><span>▦</span><h3>{c?.total?'Совпадений нет':'Здесь появятся ваши хосты'}</h3><p>{c?.total?'Измените поиск или уберите фильтры.':'Зарегистрированные источники наполнят реестр после первого успешного сбора.'}</p></div>:!page?<div className="empty" role="status">Загружаем реестр…</div>:null}</div>
    <div className="systems-footer hosts-footer"><span>{page&&items.length?fmt(offset+1)+'–'+fmt(offset+items.length):'0'} из {fmt(page?.total??0)}</span><span className="spacer"/>
     {offset?<button className="link plain" onClick={()=>setOffset(Math.max(0,offset-limit))}>← Назад</button>:null}{offset?' · ':null}<select className="plain-select" aria-label="Строк на странице" value={limit} onChange={e=>{setLimit(Number(e.target.value) as 100|250|500);setOffset(0)}}><option value={100}>100 на странице</option><option value={250}>250 на странице</option><option value={500}>500 на странице</option></select>{page&&offset+items.length<page.total?<> · <button className="link plain next-link" onClick={()=>setOffset(offset+limit)}>Далее →</button></>:null}</div>
   </>}</section>
  </div>
  {viewSide&&sideView?<div className="mk" style={{display:'contents'}}>{(p=>viewSide.kind==='rules'?<RulesSide key={'r'+sideView.name} {...p}/>:<SubscriptionSide key={'s'+sideView.name} {...p}/>)({csrf,view:{name:sideView.name,filter:Object.fromEntries(Object.entries(sideView.filter).filter(([k,v])=>k!=='q'&&v)) as Record<string,string>,labels:sideView.labels??{}},saved:sideView.server,onViews:setServer,onClose:()=>setViewSide(null),onExpired})}</div>:null}
  {panel?<HostUserPanel key={panel} uid={panel} host={items.find(h=>h.asset_uid===panel)} csrf={csrf} canWrite={canWrite} onOpenAsset={onOpenAsset} onOpenMonitoring={onOpenMonitoring} onOpenSystem={onOpenSystem} onClose={()=>setPanel(null)} onChanged={()=>setN(x=>x+1)} onExpired={onExpired}/>:null}
  {ticket?<TicketDialog csrf={csrf} title={(items.find(h=>h.asset_uid===sel[0])?.name??'')+(sel.length>1?' и ещё '+(sel.length-1):'')+': '} assetUid={sel[0]} description={sel.length>1?'Хосты: '+items.filter(h=>sel.includes(h.asset_uid)).map(h=>h.name).join(', '):''} onClose={()=>setTicket(false)} onCreated={num=>{setTicket(false);setNote('Создано обращение '+num)}} onExpired={onExpired}/>:null}
 </div>;
}

function GroupRows({label,count,span,children}:{label:string;count:number;span:number;children:ReactNode}){
 const [open,setOpen]=useState(true);
 if(!label)return <>{children}</>;
 return <><tr className="group-row"><td colSpan={span}><button className="link plain" aria-expanded={open} onClick={()=>setOpen(!open)}><span className="caret">{open?'▾':'▸'}</span> <b>{label}</b></button> <span className="muted">{count}</span></td></tr>{open?children:null}</>;
}

// Итоговый макет 31: панель хоста по выбору строки — основной пользователь и входы за 30 дн (данные C58.12).
// Макет 61: панель хоста — метрики за 24 ч (линия, порог пунктиром у метрики с тревогой), тревога и компонент,
// «Открыть карточку» / «Мониторинг хоста». У рабочих мест и хостов без метрик — основной пользователь (макет 31).
const sparkLast=(s?:MetricSeries)=>{if(!s)return null;for(let i=s.points.length-1;i>=0;i--){const v=s.points[i][1];if(v!=null)return v}return null};
const toneColor={crit:'#C4251A',warn:'#C98A0E',ok:'#1E7BB0'} as const;
function Spark({s,limit,tone,flat}:{s?:MetricSeries;limit:number|null;tone:'crit'|'warn'|'ok';flat?:number|null}){
 const W=230,H=34,P=3,now=Date.now()/1000,from=now-86400;
 const x=(t:number)=>P+(t-from)/86400*(W-2*P),y=(v:number)=>H-P-Math.min(100,Math.max(0,v))/100*(H-2*P);
 let d='',gap=true;for(const [t,v] of s?.points??[]){if(v==null){gap=true;continue}d+=(gap?'M':'L')+x(t).toFixed(1)+' '+y(v).toFixed(1)+' ';gap=false}
 if(flat!=null)d='M'+P+' '+y(flat).toFixed(1)+' L'+(W-P)+' '+y(flat).toFixed(1);
 return <svg className="hp-spark" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
  {limit!=null&&tone!=='ok'?<line x1={0} x2={W} y1={y(limit)} y2={y(limit)} stroke={toneColor[tone]} strokeWidth={1.2} strokeDasharray="4 3" vectorEffect="non-scaling-stroke"/>:null}
  <path d={d} fill="none" stroke={flat!=null?'#1E9E62':toneColor[tone]} strokeWidth={1.6} vectorEffect="non-scaling-stroke"/></svg>;
}
const mins=(iso:string)=>{const m=Math.max(1,Math.round((Date.now()-Date.parse(iso))/60000));return m<120?m+' мин':m<2880?Math.round(m/60)+' ч':Math.round(m/1440)+' дн'};
function HostUserPanel({uid,host,csrf,canWrite,onOpenAsset,onOpenMonitoring,onOpenSystem,onClose,onChanged,onExpired}:{uid:string;host?:RegistryHost;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onOpenMonitoring?:(uid:string)=>void;onOpenSystem?:(uid:string)=>void;onClose:()=>void;onChanged:()=>void;onExpired:()=>void}){
 const [n,setN]=useState(0),[pick,setPick]=useState(false),[more,setMore]=useState(false),[subject,setSubject]=useState(''),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const [met]=useLoad<HostMetrics|null>(()=>api.hostMetrics(uid,'24h').catch(()=>null),[uid],onExpired);
 const [al]=useLoad<{items:Alarm[]}|null>(()=>api.alarms({asset:uid,state:'open',limit:20}).catch(()=>null),[uid],onExpired);
 const [th]=useLoad<{items:Threshold[]}|null>(()=>api.thresholds().catch(()=>null),[],onExpired);
 const hasMetrics=!!met?.configured&&met.series.length>0;
 const showUser=!hasMetrics||host?.asset_class==='workstation'||(!!host?.main_user_state&&host.main_user_state!=='none');
 const [mu,muErr]=useLoad<HostMainUser|null>(()=>showUser?api.hostMainUser(uid):Promise.resolve(null),[uid,n,showUser],onExpired);
 const [subjects]=useLoad<{items:Subject[]}>(()=>pick?api.subjects('person'):Promise.resolve({items:[]}),[pick],onExpired);
 useEffect(()=>{const h=(e:KeyboardEvent)=>{if(e.key==='Escape')onClose()};window.addEventListener('keydown',h);return()=>window.removeEventListener('keydown',h)},[onClose]);
 async function act(fn:()=>Promise<unknown>){setBusy(true);setErr(null);try{await fn();setPick(false);setMore(false);setN(x=>x+1);onChanged()}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const last=(v:string)=>{const d=new Date(v);const today=new Date();return d.toDateString()===today.toDateString()?'сегодня':d.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})};
 const how=mu?.state==='manual'?'закреплён вручную':mu?.state==='auto'?'по входам за '+mu.window_days+' дн · авто':mu?.state==='unmatched'?'не определён':'нет входов';
 const alarms=[...(al?.items??[])].sort((x,y)=>(x.severity==='crit'?0:1)-(y.severity==='crit'?0:1)||Date.parse(x.opened_at)-Date.parse(y.opened_at));
 const top=alarms[0]??null,worst=top?.severity??host?.monitor?.alarm?.severity;
 const thr=(m:string)=>th?.items.find(t=>t.metric===m&&t.scope_kind==='default')??null;
 const row=(m:'cpu_pct'|'memory_pct'|'disk_used_pct',name:string,s?:MetricSeries)=>{
  const v=sparkLast(s),a=alarms.find(x=>x.metric===m&&(m!=='disk_used_pct'||!s||x.label===''||x.label===s.label)),t=thr(m);
  const tone:'crit'|'warn'|'ok'=a?a.severity:t&&v!=null&&t.crit_value!=null&&v>=t.crit_value?'crit':t&&v!=null&&t.warn_value!=null&&v>=t.warn_value?'warn':'ok';
  const limit=tone==='crit'?(t?.crit_value??t?.warn_value??null):(t?.warn_value??t?.crit_value??null);
  return <tr key={m}><td>{name}</td><td className="hp-sp"><Spark s={s} limit={limit} tone={tone}/></td><td className={'num '+(tone==='crit'?'problem-text':tone==='warn'?'amber-text':'')}>{v==null?'—':Math.round(v)+'\u00a0%'}</td></tr>};
 const get=(m:MetricSeries['metric'])=>met?.series.find(s=>s.metric===m&&s.stat==='avg');
 const disk=(met?.series??[]).filter(s=>s.metric==='disk_used_pct').sort((a,b)=>(sparkLast(b)??0)-(sparkLast(a)??0))[0];
 const avail=met?.availability?.pct_24h??null;
 const topText=top?(top.metric==='unreachable'?'нет ответа':top.metric==='service_down'?'служба '+(top.label||'остановлена'):(top.metric==='cpu_pct'?'CPU':top.metric==='memory_pct'?'Память':'Диск '+top.label)+' выше '+(()=>{const t=thr(top.metric);const l=top.severity==='crit'?(t?.crit_value??t?.warn_value):(t?.warn_value??t?.crit_value);return l!=null?l+'\u00a0%':'порога'})())+' · '+mins(top.opened_at):'';
 return <div className="side-overlay host-user-panel" role="dialog" aria-label={'Хост '+(host?.name??'')}><button className="side-close" aria-label="Закрыть" onClick={onClose}>×</button>
  <div className="hup-head"><h2>{host?.name??'…'}{worst?<span className={'state-pill '+(worst==='crit'?'st-red':'st-yellow')}>{worst==='crit'?'авария':'предупреждение'}</span>:null}</h2><p className="muted">{[host?.os,host?.ip,host?.system_name].filter(Boolean).join(' · ')}</p></div>
  {muErr?<div className="error" role="alert">{errorMessage(muErr)}</div>:null}{err?<div className="error" role="alert">{errorMessage(err)}</div>:null}
  {hasMetrics&&met?<section className="panel hup-block" aria-label="Метрики"><h3 className="hp-h">Метрики<span className="muted">24 ч · {host?.sources.includes('agent')?'агент':'коллектор'}</span></h3><table className="hp-metrics"><tbody>
   {row('cpu_pct','ЦП',get('cpu_pct'))}{row('memory_pct','Память',get('memory_pct'))}{disk?row('disk_used_pct','Диск '+disk.label,disk):null}
   {avail!=null?<tr><td>Доступность</td><td className="hp-sp"><Spark limit={null} tone="ok" flat={avail}/></td><td className={'num'+(avail<99?' amber-text':'')}>{Math.round(avail*10)/10}{'\u00a0%'}</td></tr>:null}
  </tbody></table></section>:null}
  {hasMetrics?<section className="panel hup-block"><dl>
   <dt>Тревоги</dt><dd>{top?<button className="link plain" onClick={()=>onOpenMonitoring?.(uid)}>{topText}</button>:<span className="muted">нет</span>}</dd>
   <dt>Компонент</dt><dd>{host?.component_name&&host.system_uid?<button className="link plain" onClick={()=>onOpenSystem?.(host.system_uid!)}>{host.component_name}</button>:host?.component_name||<span className="muted">вне систем</span>}</dd></dl></section>:null}
  {showUser?<><section className="panel hup-block"><h3>Основной пользователь</h3><dl>
   <dt>Сотрудник</dt><dd>{mu?.name||(mu?.state==='unmatched'?<span className="amber-text">не определён</span>:'—')}</dd>
   <dt>Подразделение</dt><dd>{mu?.department||'—'}</dd><dt>Учётная запись</dt><dd>{mu?.account||'—'}</dd><dt>Определён</dt><dd>{mu?how:'…'}</dd></dl></section>
  <section className="panel hup-block"><h3>Входы за {mu?.window_days??30} дн</h3>{mu?.logons.length?<table className="hup-logons"><tbody>{mu.logons.map(l=><tr key={l.account}><td>{l.account}</td><td className="num">{l.days} дн</td><td className="num">{last(l.last)}</td></tr>)}</tbody></table>:<p className="muted pad">Входов нет.</p>}</section></>:null}
  {hasMetrics?<div className="hup-actions"><button className="button primary-sm" onClick={()=>onOpenAsset(uid)}>Открыть карточку</button><button className="button" onClick={()=>onOpenMonitoring?.(uid)}>Мониторинг хоста</button>
   {canWrite&&showUser?<span className="hp-more"><button className="button" aria-label="Ещё" aria-expanded={more} onClick={()=>setMore(!more)}>⋯</button>{more?<div className="hp-menu" role="menu">{mu?.state==='manual'?<button role="menuitem" disabled={busy} onClick={()=>void act(()=>api.unpinHostMainUser(csrf,uid))}>Снять закрепление пользователя</button>:<button role="menuitem" onClick={()=>{setMore(false);setPick(true)}}>Закрепить пользователя вручную</button>}</div>:null}</span>:null}</div>
  :<div className="hup-actions"><button className="button primary-sm" onClick={()=>onOpenAsset(uid)}>Открыть карточку</button>
   {canWrite?(mu?.state==='manual'?<button className="button" disabled={busy} onClick={()=>void act(()=>api.unpinHostMainUser(csrf,uid))}>Снять закрепление</button>:<button className="button" disabled={busy} onClick={()=>setPick(!pick)}>Закрепить вручную</button>):null}</div>}
  {pick?<div className="hup-pick"><select aria-label="Сотрудник" value={subject} onChange={e=>setSubject(e.target.value)}><option value="">сотрудник…</option>{(subjects?.items??[]).filter(s=>s.active).map(s=><option key={s.subject_id} value={s.subject_id}>{s.name}</option>)}</select><button className="button primary-sm" disabled={busy||!subject} onClick={()=>void act(()=>api.pinHostMainUser(csrf,uid,subject))}>Закрепить</button></div>:null}
 </div>;
}

// итоговый макет 19: панель «+ Фильтр» — каталог полей по группам и значения выбранного поля с числом хостов
// (с учётом остальных фильтров), поиск поля и значения.
const facetGroups:[string,[string,string][]][]=[['Размещение',[['site','Площадка'],['segment','Сегмент']]],['Объект',[['system','Система'],['component','Компонент'],['class','Тип устройства'],['os_family','ОС'],['os','ОС и версия']]],['Состояние',[['freshness','Актуальность данных']]],['Ответственность и сбор',[['team','Ответственная группа'],['owner','Ответственный'],['label','Метки']]]];
export function FilterPanel({title='Добавить фильтр',query,current,onPick,onClose,onExpired}:{title?:string;query:HostQuery;current:Filter;onPick:(k:string,v:string|undefined,label?:string)=>void;onClose:()=>void;onExpired:()=>void}){
 const [field,setField]=useState('os'),[fq,setFq]=useState(''),[vq,setVq]=useState(''),[pick,setPick]=useState<string|null>(null);
 const own=useAssetFields().filter(f=>f.in_filters&&f.objects.includes('host'));const ownField=own.find(f=>f.field_id===field);
 const groups:typeof facetGroups=own.length?[...facetGroups,['Поля актива',own.map(f=>[f.field_id,f.name] as [string,string])]]:facetGroups;
 const fname=groups.flatMap(g=>g[1]).find(x=>x[0]===field)?.[1]??field;
 const [d,error]=useLoad(()=>field==='label'?Promise.resolve(null):api.hostFacets(field,query),[field,JSON.stringify(query)],onExpired);
 const orgLabels=useLabels();
 const label=(v:string,l:string)=>ownField?fieldText(ownField,v,l||undefined):field==='class'?classNames[v]??v:field==='freshness'?freshNames[v]?.[0]??v:field==='os_family'?(familyNames[v]??v):field==='owner'&&v==='none'?'не назначен (резерв площадки)':field==='system'&&v==='none'?'вне систем':l||v||'—';
 const values=field==='label'?orgLabels.map(l=>({value:l.label_id,label:l.name,count:0})):(d?.items??[]).map(x=>({...x,label:label(x.value,x.label)}));
 const shown=values.filter(x=>!vq||x.label.toLowerCase().includes(vq.toLowerCase()));
 const cur=ownField?fieldValues(current.fields)[field]:(current as Record<string,string|undefined>)[field];
 const chosen=pick??cur??null;
 return <div className="mk fpanel" role="dialog" aria-label={title}>
  <div className="fp-fields"><input className="inp" aria-label="Найти поле" placeholder="Найти поле…" value={fq} onChange={e=>setFq(e.target.value)}/>
   <div className="fp-groups">{groups.map(([g,fs])=>{const list=fs.filter(x=>!fq||x[1].toLowerCase().includes(fq.toLowerCase()));return list.length?<div key={g}><div className="fp-cap">{g}</div>{list.map(([k,l])=><button key={k} className={'fp-field'+(field===k?' on':'')} onClick={()=>{setField(k);setPick(null);setVq('')}}>{l}{field===k?' ›':''}</button>)}</div>:null})}</div></div>
  <div className="fp-values"><b>{fname}</b>
   <input className="inp" aria-label="Поиск значения" placeholder="Поиск значения" value={vq} onChange={e=>setVq(e.target.value)}/>
   {error?<p className="problem-text">{errorMessage(error)}</p>:!d&&field!=='label'?<p className="muted">Загрузка…</p>:shown.length===0?<p className="muted">Значений нет.</p>:
   <div className="fp-list" role="radiogroup" aria-label={fname}>{shown.slice(0,60).map(x=><label key={x.value} className="fp-val"><input type="radio" name="fp" checked={chosen===x.value} onChange={()=>setPick(x.value)}/><span>{x.label}</span>{field!=='label'?<span className="muted">{x.count.toLocaleString('ru-RU')}</span>:null}</label>)}</div>}
   <small className="muted">Счётчики — с учётом остальных фильтров</small>
   <div className="fp-btns">{cur!=null?<button className="btn" onClick={()=>onPick(field,undefined)}>Убрать</button>:null}<button className="btn" onClick={onClose}>Отмена</button><button className="btn p" disabled={chosen==null||!ownField&&!chosen||chosen===cur} onClick={()=>{const x=values.find(v=>v.value===chosen);onPick(field,chosen??undefined,x?.label)}}>Применить</button></div>
  </div>
 </div>;
}

// итоговый макет 20: «Хосты → Покрытие» — агент, коллектор, AD, платформа, антивирус по каждому хосту, итоги по фильтру
// (процент и «нет: N»), быстрые фильтры пробелов; справа — пробелы выбранного хоста и действия.
const covCols:[string,string][]=[['agent','Агент'],['collector','Коллектор'],['ad','AD'],['platform','Платформа'],['antivirus','Антивирус']];
const gapNames:[string,string][]=[['agent','Без агента'],['antivirus','Без антивируса'],['ad','Нет в AD'],['monitoring','Нет в мониторинге'],['multi','Два и более пробела']];
function CoverageView({initialGap,query,csrf,canWrite,onOpenAsset,onExpired}:{initialGap?:string;query:HostQuery;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [gap,setGap]=useState(initialGap??''),[offset,setOffset]=useState(0),[typed,setTyped]=useState(''),[q,setQ]=useState(''),[sel,setSel]=useState<string|null>(null),[note,setNote]=useState('');
 useEffect(()=>{const t=setTimeout(()=>{setQ(typed.trim());setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const [d,error]=useLoad(()=>api.hostCoverage({...query,q:q||query.q},gap,offset),[JSON.stringify(query),q,gap,offset],onExpired);
 const mark=(v:string)=>v==='yes'?<span className="cov-yes" aria-label="есть">✓</span>:v==='no'?<span className="cov-no" aria-label="нет">—</span>:<span className="muted">н/п</span>;
 const pct=(k:string)=>{const t=d?.totals[k];if(!t||t.yes+t.no===0)return null;return Math.round(t.yes*1000/(t.yes+t.no))/10};
 const row=d?.items.find(x=>x.asset_uid===sel)??null;
 const why:Record<string,[string,string]>={agent:['Агент','не установлен'],collector:['Коллектор','не видит хост'],ad:['AD','нет в каталоге'],platform:['Платформа','нет в снимках платформ'],antivirus:['Антивирус','нет данных'],monitoring:['Мониторинг','не подключён']};
 return <div className="mk cov">
  <div className="toolbar"><input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск по покрытию" placeholder="Имя, IP, система" value={typed} onChange={e=>setTyped(e.target.value)}/></div>
  <div className="toolbar">{gapNames.map(([k,l])=><button key={k} className={'chip'+(k==='multi'?' d':'')+(gap===k?' on':'')} aria-pressed={gap===k} onClick={()=>{setGap(gap===k?'':k);setOffset(0)}}>{l} · {(d?.gaps[k]??0).toLocaleString('ru-RU')}</button>)}{gap?<button className="a" style={{fontSize:12.5,color:'var(--muted)'}} onClick={()=>setGap('')}>Сбросить</button>:null}</div>
  {error?<p className="problem-text">{errorMessage(error)}</p>:null}{note?<p className="ok-t" role="status">{note}</p>:null}
  <div className="card"><table className="cov-table"><thead><tr><th>Хост</th><th>Система</th>{covCols.map(([k,l])=><th key={k} style={{textAlign:'center'}}>{l}</th>)}</tr></thead><tbody>
   <tr className="cov-sum"><td colSpan={2}>Покрытие по фильтру · {(d?.totals.hosts?.yes??0).toLocaleString('ru-RU')} хостов</td>{covCols.map(([k])=>{const p=pct(k);return <td key={k} style={{textAlign:'center'}}>{p==null?<span className="muted">н/п</span>:<><b className={p>=95?'ok-t':'amber-text'}>{p.toLocaleString('ru-RU')}&nbsp;%</b><br/><small className="muted">нет: {(d?.totals[k]?.no??0).toLocaleString('ru-RU')}</small></>}</td>})}</tr>
   {(d?.items??[]).map(x=><tr key={x.asset_uid} className={'click'+(sel===x.asset_uid?' sel':'')} onClick={()=>setSel(x.asset_uid)}><td><button className="a" onClick={e=>{e.stopPropagation();onOpenAsset(x.asset_uid)}}>{x.name}</button></td><td>{x.system||<span className="muted">—</span>}</td>{covCols.map(([k])=><td key={k} style={{textAlign:'center'}}>{mark((x as unknown as Record<string,string>)[k])}</td>)}</tr>)}
  </tbody></table>
  <div className="pad13 muted" style={{fontSize:13}}>н/п — не применяется · 100 на странице{offset>0?<> · <button className="a" onClick={()=>setOffset(Math.max(0,offset-100))}>← Назад</button></>:null}{d&&offset+100<d.total?<> · <button className="a" onClick={()=>setOffset(offset+100)}>Далее →</button></>:null}</div></div>
  {row?<div className="side-r slide" role="complementary" aria-label={'Покрытие '+row.name} style={{width:440}}><div className="hdr"><h2 style={{margin:0,fontSize:19,flex:1}}>{row.name} · {row.gaps} {row.gaps===1?'пробел':row.gaps<5?'пробела':'пробелов'}</h2><button className="drawer-x" aria-label="Закрыть" onClick={()=>setSel(null)}>×</button></div>
   <div className="pad13" style={{display:'flex',flexDirection:'column',gap:12}}><ul className="chg-list">{Object.entries(why).map(([k,[l,bad]])=>{const v=(row as unknown as Record<string,string>)[k];return <li key={k}><span><span className={'hdot h-'+(v==='yes'?'green':v==='no'?'red':'grey')}/> {l}</span><span className={v==='no'?'':'muted'}>{v==='yes'?'есть':v==='no'?bad:'не применяется'}</span></li>})}</ul>
    <div style={{display:'flex',gap:8,flexWrap:'wrap'}}><button className="btn" onClick={()=>onOpenAsset(row.asset_uid)}>Карточка хоста</button>{canWrite?<button className="btn p" onClick={()=>void api.hostsCollect(csrf,{asset_uids:[row.asset_uid]}).then(r=>setNote('Сбор запрошен: целей '+r.requested+(r.no_target?', без цели сбора '+r.no_target+' — установите агент или заведите цель':''))).catch(e=>setNote(errorMessage(e)))}>Собрать сейчас</button>:null}</div></div></div>:null}
 </div>;
}

// итоговый макет 21: «Готовые представления» — наборы по группам со счётчиками; справа — фильтр, колонки, «Открыть»,
// «Копия в «Мои»», «Выгрузить CSV». Счётчики — сервером (реестр хостов и покрытие).
type Ready={name:string;group:string;filter:Filter;labels?:Record<string,string>;tab:'list'|'coverage';gap?:string;cols:string;count:(c:{h:HostRegistryPage|null;cov:HostCoverage|null;out:number|null})=>number|null};
const readyViews:Ready[]=[
 {group:'Актуальность',name:'Устарели',filter:{freshness:'stale'},tab:'list',cols:'Хост · ОС · Актуальность · Источник · Ответственный',count:x=>x.h?.counters.stale??null},
 {group:'Актуальность',name:'Неполные данные',filter:{freshness:'partial'},tab:'list',cols:'Хост · Данные · Источник',count:x=>x.h?.counters.partial??null},
 {group:'Актуальность',name:'Нет сведений',filter:{freshness:'unknown'},tab:'list',cols:'Хост · IP · Источник',count:x=>x.h?.counters.unknown??null},
 {group:'Покрытие',name:'Без агента',filter:{},tab:'coverage',gap:'agent',cols:'Хост · Система · Агент · Коллектор · AD · Платформа · Антивирус',count:x=>x.cov?.gaps.agent??null},
 {group:'Покрытие',name:'Нет в AD',filter:{},tab:'coverage',gap:'ad',cols:'Хост · Система · покрытие',count:x=>x.cov?.gaps.ad??null},
 {group:'Покрытие',name:'Нет в мониторинге',filter:{},tab:'coverage',gap:'monitoring',cols:'Хост · Система · покрытие',count:x=>x.cov?.gaps.monitoring??null},
 {group:'Покрытие',name:'Два и более пробела',filter:{},tab:'coverage',gap:'multi',cols:'Хост · Система · покрытие',count:x=>x.cov?.gaps.multi??null},
 {group:'Безопасность',name:'Без антивируса',filter:{},tab:'coverage',gap:'antivirus',cols:'Хост · Система · Антивирус',count:x=>x.cov?.gaps.antivirus??null},
 {group:'Учёт',name:'Хосты вне систем',filter:{system:'none'},labels:{system:'вне систем'},tab:'list',cols:'Хост · IP · ОС · Площадка',count:x=>x.out},
 {group:'Учёт',name:'Без ответственного',filter:{owner:'none'},labels:{owner:'резерв площадки'},tab:'list',cols:'Хост · Площадка · Ответственный',count:x=>x.h?.counters.without_owner??null},
 {group:'Учёт',name:'Рабочие места',filter:{class:'workstation'},labels:{class:'рабочее место'},tab:'list',cols:'Хост · ОС · Пользователь · Подразделение',count:()=>null},
 {group:'Учёт',name:'Серверы',filter:{class:'server'},labels:{class:'сервер'},tab:'list',cols:'Хост · ОС · Система · Ответственный',count:()=>null}];
function ReadyViews({my,onOpen,onCopy,csv,onExpired}:{my:View[];onOpen:(f:Filter,labels:Record<string,string>|undefined,tab:'list'|'coverage',gap?:string)=>void;onCopy:(name:string,f:Filter)=>void;csv:(f:Filter)=>string;onExpired:()=>void}){
 const [h]=useLoad(()=>api.hosts({limit:100}),[],onExpired);
 const [cov]=useLoad(()=>api.hostCoverage({},'',0).catch(()=>null),[],onExpired);
 const [out]=useLoad(()=>api.hosts({system:'none',limit:100}).then(p=>p.total).catch(()=>null),[],onExpired);
 const [sel,setSel]=useState<Ready|null>(null),[copied,setCopied]=useState('');
 const ctx={h,cov,out};
 const groups=[...new Set(readyViews.map(v=>v.group))];
 const fmtN=(n:number|null)=>n==null?'':n.toLocaleString('ru-RU');
 const filterChips=(v:Ready)=>[...Object.entries(v.filter).map(([k,val])=>(({freshness:'Актуальность',system:'Система',owner:'Ответственный',class:'Тип'} as Record<string,string>)[k]??k)+': '+(v.labels?.[k]??(k==='freshness'?freshNames[val!]?.[0]:val))),...(v.gap?['Пробел: '+(gapNames.find(g=>g[0]===v.gap)?.[1]??v.gap).toLowerCase()]:[])];
 return <div className="mk ready">
  <div className="ttl" style={{background:'none',padding:'4px 0 8px'}}><h1>Готовые представления <small>{readyViews.length} готовых · {my.length} моих</small></h1></div>
  <div className="ready-grid">{groups.map(g=>{const list=readyViews.filter(v=>v.group===g);return <section key={g} className="card"><h3>{g}<span className="sp"/><span className="muted">{list.length}</span></h3><ul className="rv-list">{list.map(v=><li key={v.name} className={sel===v?'on':''}><button className="a" onClick={()=>setSel(v)}>{v.name}</button><span className="muted">{fmtN(v.count(ctx))}</span></li>)}</ul></section>})}
   <section className="card"><h3>Мои<span className="sp"/><span className="muted">{my.length}</span></h3><ul className="rv-list">{my.map(v=><li key={v.name}><button className="a" onClick={()=>onOpen(v.filter,v.labels,'list')}>{v.name}</button></li>)}<li><span className="muted">+ Сохранить текущий — кнопкой «Сохранить» на «Списке»</span></li></ul></section></div>
  {sel?<div className="side-r slide" role="complementary" aria-label={'Представление '+sel.name} style={{width:440}}><div className="hdr"><div style={{flex:1}}><h2 style={{margin:0,fontSize:20}}>{sel.name}</h2><div className="muted">{fmtN(sel.count(ctx))}{sel.count(ctx)!=null?' хостов':''}</div></div><button className="drawer-x" aria-label="Закрыть" onClick={()=>setSel(null)}>×</button></div>
   <div className="pad13" style={{display:'flex',flexDirection:'column',gap:12}}>
    <section className="card"><h3>Фильтр</h3><div className="pad13" style={{display:'flex',flexWrap:'wrap',gap:8}}>{filterChips(sel).map(c=><span key={c} className="chip">{c}</span>)}</div></section>
    <section className="card"><h3>Колонки</h3><p className="pad13" style={{margin:0}}>{sel.cols}</p></section>
    {copied?<p className="ok-t" role="status">{copied}</p>:null}
    <div style={{display:'flex',gap:8,flexWrap:'wrap'}}><button className="btn p" onClick={()=>onOpen(sel.filter,sel.labels,sel.tab,sel.gap)}>Открыть</button>{sel.tab==='list'?<button className="btn" onClick={()=>{onCopy(sel.name,sel.filter);setCopied('Копия добавлена в «Мои»')}}>Копия в «Мои»</button>:null}{sel.tab==='list'?<a className="btn" href={csv(sel.filter)}>Выгрузить CSV</a>:null}</div></div></div>:null}
 </div>;
}

// итоговые макеты 22–23: «Хосты → Поддержка» — срок поддержки ОС по встроенному справочнику производителей;
// справа — жизненный цикл хоста. Гарантия появится с договорами (макет 38).
function SupportView({initial,csrf,canWrite,onOpenAsset,onExpired}:{initial?:string;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [state,setState]=useState(initial??'ended'),[typed,setTyped]=useState(''),[q,setQ]=useState(''),[offset,setOffset]=useState(0),[sel,setSel]=useState<string|null>(null),[ticket,setTicket]=useState(false),[note,setNote]=useState('');
 useEffect(()=>{const t=setTimeout(()=>{setQ(typed.trim());setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const [d,error]=useLoad<HostSupport>(()=>api.hostSupport(q,state,offset),[q,state,offset],onExpired);
 const c=d?.counters;
 const date=(v:string)=>new Date(v).toLocaleDateString('ru-RU');
 const cell=(x:HostSupport['items'][number])=>{if(!x.support_ends)return <span className="muted"><span className="hdot h-grey"/> срок неизвестен</span>;const days=Math.ceil((Date.parse(x.support_ends)-Date.now())/86400000);return x.state==='ended'?<span className="problem-text"><span className="hdot h-red"/> закончилась</span>:x.state==='soon'?<span><span className="hdot h-yellow"/> через {days} дн</span>:<span><span className="hdot h-green"/> {new Date(x.support_ends).getFullYear()}</span>};
 const kpis:[string,number|undefined,string,string][]=[['ended',c?.ended,'ОС без поддержки','m'],['soon',c?.soon,'поддержка заканчивается за 90 дн','w'],['unknown',c?.unknown,'срок поддержки неизвестен',''],['',undefined,'все','']];
 const row=d?.items.find(x=>x.asset_uid===sel)??null;
 const stName:Record<string,string>={ended:'закончилась',soon:'заканчивается за 90 дн',unknown:'срок неизвестен',ok:'действует'};
 return <div className="mk cov">
  <div className="kpis sup-kpis" role="toolbar" aria-label="Сводка поддержки">{kpis.map(([k,v,l,t])=><button key={k||'all'} className={'kpi '+t+(state===k?' on':'')} aria-pressed={state===k} onClick={()=>{setState(k);setOffset(0)}}>{v!==undefined?<b>{v.toLocaleString('ru-RU')}</b>:null}{l}</button>)}</div>
  <div className="toolbar"><input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск по поддержке" placeholder="Имя, ОС, IP" value={typed} onChange={e=>setTyped(e.target.value)}/></div>
  <div className="toolbar">{state?<span className="chip">Поддержка ОС: {stName[state]} <button className="chip-x" aria-label="Убрать фильтр поддержки" onClick={()=>setState('')}>×</button></span>:null}{state||typed?<button className="a" style={{fontSize:12.5,color:'var(--muted)'}} onClick={()=>{setState('');setTyped('')}}>Сбросить</button>:null}</div>
  {error?<p className="problem-text">{errorMessage(error)}</p>:null}{note?<p className="ok-t" role="status">{note}</p>:null}
  <div className="card"><table><thead><tr><th>Хост</th><th>ОС</th><th>Поддержка ОС</th><th>Оборудование</th><th>Система</th></tr></thead><tbody>
   {(d?.items??[]).map(x=><tr key={x.asset_uid} className={'click'+(sel===x.asset_uid?' sel':'')} onClick={()=>setSel(x.asset_uid)}><td><button className="a" onClick={e=>{e.stopPropagation();onOpenAsset(x.asset_uid)}}>{x.name}</button></td><td>{x.os||<span className="muted">нет сведений</span>}</td><td>{cell(x)}</td><td>{x.hardware||<span className="muted">—</span>}</td><td>{x.system||<span className="muted">—</span>}</td></tr>)}
  </tbody></table>{d&&!d.items.length?<p className="muted pad13">Хостов нет.</p>:null}
  <div className="pad13 muted" style={{fontSize:12.5}}>Сроки — встроенный справочник производителей (Windows, Ubuntu, Debian, RHEL/CentOS, VMware ESXi); для остальных ОС срок не известен и не подставляется. 100 на странице{offset>0?<> · <button className="a" onClick={()=>setOffset(Math.max(0,offset-100))}>← Назад</button></>:null}{d&&offset+100<d.total?<> · <button className="a" onClick={()=>setOffset(offset+100)}>Далее →</button></>:null}</div></div>
  {row?<div className="side-r slide" role="complementary" aria-label={'Поддержка '+row.name} style={{width:460}}><div className="hdr"><div style={{flex:1}}><h2 style={{margin:0,fontSize:20,display:'flex',gap:8,alignItems:'center',flexWrap:'wrap'}}>{row.name} {row.state==='ended'?<span className="state-pill st-red">поддержка закончилась</span>:row.state==='soon'?<span className="state-pill st-yellow">поддержка заканчивается</span>:null}</h2><div className="muted">{[row.os,row.ip,row.system].filter(Boolean).join(' · ')}</div></div><button className="drawer-x" aria-label="Закрыть" onClick={()=>setSel(null)}>×</button></div>
   <div className="pad13" style={{display:'flex',flexDirection:'column',gap:12}}><section className="card"><h3>Жизненный цикл</h3><div className="kv2 bare pad13">
    <div><span className="muted">ОС</span><span>{row.os||'нет сведений'}{row.support_ends?<> · <span className={row.state==='ended'?'problem-text':row.state==='soon'?'amber-text':''}>поддержка {row.state==='ended'?'закончилась':'до'} {date(row.support_ends)}</span></>:<span className="muted"> · срок поддержки неизвестен</span>}</span></div>
    <div><span className="muted">Оборудование</span><span>{row.hardware||'нет сведений'}</span></div>
    <div><span className="muted">Гарантия</span><span className="muted">нет данных — появится с договорами</span></div></div></section>
    <div style={{display:'flex',gap:8}}><button className="btn p" onClick={()=>onOpenAsset(row.asset_uid)}>Открыть карточку</button>{canWrite?<button className="btn" onClick={()=>setTicket(true)}>Создать обращение</button>:null}</div></div></div>:null}
  {ticket&&row?<TicketDialog csrf={csrf} title={row.name+': ОС без поддержки'} assetUid={row.asset_uid} description={'ОС '+row.os+(row.support_ends?', поддержка до '+date(row.support_ends):'')} onClose={()=>setTicket(false)} onCreated={n=>{setTicket(false);setNote('Создано обращение '+n)}} onExpired={onExpired}/>:null}
 </div>;
}
