import {KubernetesCard} from './k8s';
import {FieldsCard} from './fields';
import {LabelEditor} from './labels';
import {PlatformPanel,ago} from './platforms';
import {Drop,Th} from './mk';
import {stateName} from './itsm';
import {useEffect,useState,type ReactNode} from 'react';
import {api,ApiError,errorMessage,type RSMChange,type RSMComponentCard,type RSMEnvKind,type RSMOverview,type RSMProblems,type RSMSoftwarePage,type RSMSystemCard,type RSMSystemState,type RSMTicketList,type Subject,type TicketKind} from './api';
import {critLabel,problemsText} from './systems';
import {ComponentReserve,SystemDependencies,noReserve} from './reserve';
import {SystemComposition,ComponentHosts} from './compose';

// C53.03 — карточки системы (макет C53-mockups/7) и компонента (макет 8) — по макетам: шапка с кнопками «Экспорт»,
// «Создать обращение» / «Сравнить с эталоном», «Собрать по …», показатели, вкладки. Редактирование — вкладками
// «Состав» и «Ответственные» (система), «настроить эталон», «Правила» и «Привязать хосты» (компонент).

const envShort:Record<RSMEnvKind,string>={prod:'Прод',dr:'DR',stage:'Предпрод',test:'Тест',dev:'Разр.',other:'Другая'};
const fmt=(n:number)=>n.toLocaleString('ru-RU');
const when=(v:string|null)=>v?new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}).replace(',',''):'—';
function plural(n:number,a:string,b:string,c:string){const m10=n%10,m100=n%100;return m10===1&&m100!==11?a:m10>=2&&m10<=4&&(m100<10||m100>=20)?b:c}
function useLive<T>(load:()=>Promise<T>,deps:unknown[],onExpired:()=>void):[T|null,unknown,()=>void]{
 const [data,setData]=useState<T|null>(null),[error,setError]=useState<unknown>(null),[n,setN]=useState(0);
 useEffect(()=>{let live=true;setError(null);load().then(d=>{if(live)setData(d)}).catch(e=>{if(live){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}});return()=>{live=false}},[...deps,n]);
 return [data,error,()=>setN(x=>x+1)];
}
const Err=({e}:{e:unknown})=>e?<div className="error" role="alert">{errorMessage(e)}</div>:null;
const reasonPhrase:Record<string,string>={INVENTORY_STALE:'данные устарели',INVENTORY_LOST:'данных нет больше недели',NO_INVENTORY:'нет инвентаризации',HOST_MISSING:'пропали из подсети',RECONCILIATION_CONFLICT:'расхождение сопоставления',BASELINE_OS:'ОС не по эталону',BASELINE_SOFTWARE_MISSING:'нет ПО из эталона',BASELINE_SOFTWARE_VERSION:'версия ПО не по эталону',ALARM_CRIT:'авария по тревоге',ALARM_WARN:'тревога «внимание»'};
const changeName:Record<string,string>={'binding/created':'Хост привязан к компоненту','binding/closed':'Хост отвязан от компонента','binding/proposed':'Правило предложило привязку','binding/confirmed':'Привязка подтверждена','binding/rejected':'Предложение отклонено','binding/retargeted':'Привязка перенесена при слиянии','binding/updated':'Сменилась основная привязка','component/created':'Создан компонент','component/updated':'Изменён компонент','environment/created':'Создана среда','service/created':'Создана система','service/updated':'Изменены поля системы','service/retired':'Система выведена','binding_rule/created':'Добавлено правило автопривязки','binding_rule/retired':'Снято правило автопривязки','component_dependency/created':'Добавлена зависимость компонентов','relation/created':'Добавлена связь','relation/updated':'Изменена зависимость','relation/retired':'Снята связь'};
const assetChange:Record<string,string>={MANUAL_ASSIGNMENT:'Ответственный назначен вручную',ASSET_RESTORED:'Возвращён в учёт',SITE_FALLBACK:'Назначен ответственный площадки',MERGED_INTO_ASSET:'Поглощён другой карточкой',RELATION_CHANGED:'Изменены связи',HOSTNAME_CHANGED:'Сменилось имя ПК',ASSET_MERGE:'Слияние карточек',ASSET_SPLIT:'Разделение карточки',AUTO_STRONG_MATCH:'Автопривязка по сильному признаку',AUTO_DISCOVERED_MATCH:'Сбор дополнил найденный обнаружением узел',BUSINESS_FIELDS_CHANGED:'Изменены поля карточки',ASSET_CLASS_CHANGED:'Изменён класс',ASSET_RETIRED:'Выведен из учёта',MANUAL_RECONCILIATION:'Сверка',SOURCE_MAPPING:'Привязан источник',CSV_IMPORT:'Импорт CSV'};
function changeText(c:RSMChange){
 if(c.source==='asset'){const base=assetChange[c.object_type]??c.object_type;const d=c.detail as {from?:string[];to?:string[]};return c.object_type==='HOSTNAME_CHANGED'&&d.from&&d.to?base+': '+d.from.join(', ')+' → '+d.to.join(', '):base}
 const d=c.detail as Record<string,string>;return (changeName[c.object_type+'/'+c.action]??c.object_type+' · '+c.action)+(d.name?' «'+d.name+'»':'')+(d.pattern?': '+d.pattern:'')
}
const rank=(c:string)=>c==='red'?0:c==='yellow'?1:c==='grey'?2:3;
const colorWord:Record<string,string>={red:'авария',yellow:'внимание',green:'норма',grey:'нет данных'};
const ptext=(p:RSMProblems)=>problemsText({problems:p,computed_at:'x'} as never);
function Kpi({label,children}:{label:string;children:ReactNode}){return <div className="kpi"><small>{label}</small><strong>{children}</strong></div>}
function Tabs<T extends string>({tabs,value,onChange}:{tabs:[T,string][];value:T;onChange:(t:T)=>void}){return <div className="card-tabs-bar" role="tablist">{tabs.map(([k,l])=><button key={k} role="tab" aria-selected={value===k} className={value===k?'active':''} onClick={()=>onChange(k)}>{l}</button>)}</div>}
function Toast({text,onClose}:{text:string;onClose:()=>void}){useEffect(()=>{if(!text)return;const t=setTimeout(onClose,6000);return()=>clearTimeout(t)},[text]);return text?<p className="rsm-note" role="status">{text} <button className="link" onClick={onClose}>скрыть</button></p>:null}

function ChangesPanel({list,total,onOpenAsset,onAll}:{list:RSMChange[];total:number;onOpenAsset:(uid:string)=>void;onAll?:()=>void}){
 const [q,setQ]=useState('');const shown=list.filter(c=>!q||(changeText(c)+' '+c.asset_name).toLowerCase().includes(q.toLowerCase()));
 return <section className="panel"><header><h3>Изменения за 7 дней · {fmt(total)}</h3><input className="panel-filter" placeholder="Фильтр по изменениям" value={q} onChange={e=>setQ(e.target.value)} aria-label="Фильтр по изменениям"/>{onAll?<button className="link" onClick={onAll}>все →</button>:null}</header>
  {shown.length===0?<p className="muted pad">Изменений нет.</p>:<table className="panel-table"><thead><tr><th>Время</th><th>Изменение</th><th>Актив</th></tr></thead><tbody>{shown.map((c,i)=><tr key={i}><td>{when(c.occurred_at)}</td><td>{changeText(c)}</td><td>{c.asset_uid?<button className="link plain mono-link" onClick={()=>onOpenAsset(c.asset_uid!)}>{c.asset_name||c.asset_uid.slice(0,8)}</button>:<span className="muted">—</span>}</td></tr>)}</tbody></table>}
 </section>;
}

function SoftwarePanel({kind,id,onExpired}:{kind:'systems'|'components';id:string;onExpired:()=>void}){
 const [typed,setTyped]=useState(''),[q,setQ]=useState('');
 useEffect(()=>{const t=setTimeout(()=>setQ(typed.trim()),300);return()=>clearTimeout(t)},[typed]);
 const [d,error]=useLive<RSMSoftwarePage>(()=>api.rsmSoftware(kind,id,q),[kind,id,q],onExpired);
 return <section className="panel wide"><header><h3>ПО и версии{d?' · '+fmt(d.products.length):''}</h3><input className="panel-filter" placeholder="Фильтр по названию" aria-label="Фильтр ПО" value={typed} onChange={e=>setTyped(e.target.value)}/></header>
  <Err e={error}/>{!d?<p className="muted pad">Загрузка…</p>:d.products.length===0?<p className="muted pad">{q?'По фильтру ничего нет.':'Нет данных о ПО (собирается агентами и сбором по SSH/WinRM профиля 1.2).'}</p>:
  <table className="panel-table"><thead><tr><th>Продукт</th><th>Версии — хостов</th><th className="num">Хостов</th><th/></tr></thead><tbody>{d.products.map(p=><tr key={p.name}><td>{p.name}</td><td className="muted">{p.versions.map(v=>(v.version||'без версии')+' — '+fmt(v.hosts)).join(' · ')}</td><td className="num">{fmt(p.hosts)} из {fmt(d.hosts)}</td><td>{p.versions.length>1?<span className="pill pill-warn">расхождение версий</span>:null}</td></tr>)}</tbody></table>}
  {d?.truncated?<p className="muted small pad">Показаны первые 5000 сочетаний «продукт — версия»; уточните фильтр.</p>:null}
 </section>;
}

const ticketKind:Record<string,string>={incident:'Инцидент',request:'Запрос',change:'Изменение',problem:'Проблема'};
export function TicketsPanel({kind,id,onCreate,onExpired}:{kind:'systems'|'components'|'assets';id:string;onCreate?:()=>void;onExpired:()=>void}){
 const [d,error]=useLive<RSMTicketList>(()=>kind==='assets'?api.assetTickets(id):api.rsmTickets(kind,id),[kind,id],onExpired);
 return <section className="panel wide"><header><h3>Обращения{d?' · '+fmt(d.items.length):''}</h3>{onCreate?<button className="button small right" onClick={onCreate}>Создать обращение</button>:null}</header>
  <Err e={error}/>{!d?<p className="muted pad">Загрузка…</p>:d.items.length===0?<p className="muted pad">Обращений нет. Обращения, связанные с системой или её хостами, появятся здесь.</p>:
  <table className="panel-table"><thead><tr><th>Номер</th><th>Вид</th><th>Тема</th><th>Состояние</th><th>Создано</th></tr></thead><tbody>{d.items.map(t=><tr key={t.ticket_id} className={t.open?'':'muted'}><td className="mono-link">{t.number}</td><td>{ticketKind[t.kind]}</td><td>{t.title}</td><td>{t.open?<span className="pill pill-warn">{stateName[t.state]?.[0]??t.state}</span>:<span className="pill">{stateName[t.state]?.[0]??t.state}</span>}</td><td>{when(t.created_at)}</td></tr>)}</tbody></table>}
 </section>;
}

// «Создать обращение» — обращение ITSM со связью с системой (сервис) или активом.
export function TicketDialog({csrf,title,serviceUid,assetUid,description='',onClose,onCreated,onExpired}:{csrf:string;title:string;serviceUid?:string;assetUid?:string;description?:string;onClose:()=>void;onCreated:(number:string)=>void;onExpired:()=>void}){
 const [kind,setKind]=useState<TicketKind>('incident'),[t,setT]=useState(title),[desc,setDesc]=useState(description),[impact,setImpact]=useState(2),[urgency,setUrgency]=useState(2),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 async function submit(e:React.FormEvent){e.preventDefault();setBusy(true);setError(null);try{const d=await api.createTicket(csrf,{kind,title:t.trim(),description:desc,impact,urgency,service_uid:serviceUid,asset_uid:assetUid});onCreated(d.number)}catch(x){setError(x);if(x instanceof ApiError&&x.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="modal-shade" role="presentation" onClick={onClose}><form className="modal" role="dialog" aria-label="Создать обращение" onClick={e=>e.stopPropagation()} onSubmit={e=>void submit(e)}>
  <h2>Создать обращение</h2><Err e={error}/>
  <label>Вид<select value={kind} onChange={e=>setKind(e.target.value as TicketKind)}>{Object.entries(ticketKind).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
  <label>Тема<input value={t} onChange={e=>setT(e.target.value)} maxLength={256} required/></label>
  <label>Описание<textarea rows={4} value={desc} onChange={e=>setDesc(e.target.value)} maxLength={8000}/></label>
  <div className="row2"><label>Влияние<select value={impact} onChange={e=>setImpact(Number(e.target.value))}><option value={1}>высокое</option><option value={2}>среднее</option><option value={3}>низкое</option></select></label><label>Срочность<select value={urgency} onChange={e=>setUrgency(Number(e.target.value))}><option value={1}>высокая</option><option value={2}>средняя</option><option value={3}>низкая</option></select></label></div>
  <div className="modal-actions"><button type="button" className="button" onClick={onClose}>Отмена</button><button className="button primary-sm" disabled={busy||!t.trim()}>Создать</button></div>
 </form></div>;
}

function CollectButton({kind,id,label,csrf,canWrite,onDone,onExpired}:{kind:'systems'|'components';id:string;label:string;csrf:string;canWrite:boolean;onDone:(t:string)=>void;onExpired:()=>void}){
 const [busy,setBusy]=useState(false);
 if(!canWrite)return null;
 async function run(){setBusy(true);try{const r=await api.rsmCollect(kind,id,csrf);onDone('Сбор запрошен: целей сбора — '+r.requested+(r.recent?' (ещё '+r.recent+' уже запрошены недавно)':'')+(r.agents?'; хостов с агентом — '+r.agents+', соберут по своему расписанию':'')+(r.no_target?'; без цели сбора — '+r.no_target:''))}catch(e){onDone(errorMessage(e));if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <button className="button primary-sm" disabled={busy} onClick={()=>void run()}>{label}</button>;
}

type SysTab='overview'|'composition'|'deps'|'software'|'changes'|'tickets'|'people';
export function SystemCardPage({uid,csrf,canWrite,directions,onComponent,onOpenAsset,onOpenSystem,onExpired,onChanged,onCrumbs,onUnassigned,onRetired}:{onUnassigned:()=>void;onRetired:()=>void;uid:string;csrf:string;canWrite:boolean;directions:RSMOverview['directions'];onComponent:(id:string,from:string)=>void;onOpenAsset:(uid:string)=>void;onOpenSystem:(uid:string)=>void;onExpired:()=>void;onChanged:()=>void;onCrumbs:(c:string[])=>void}){
 const [tab,setTab]=useState<SysTab>('overview'),[ticket,setTicket]=useState(false),[note,setNote]=useState('');
 const [envF,setEnvF]=useState<RSMEnvKind|''>(''),[stateF,setStateF]=useState(''),[onlyBad,setOnlyBad]=useState(false),[allRows,setAllRows]=useState(false),[reasonF,setReasonF]=useState(''),[compF,setCompF]=useState(''),[aEnvF,setAEnvF]=useState('');
 const [d,error,reload]=useLive<RSMSystemCard>(()=>api.rsmSystemCard(uid),[uid],onExpired);
 useEffect(()=>{if(d)onCrumbs([d.system.name])},[d?.system.name]);
 if(error)return <Err e={error}/>;
 if(!d)return <p className="muted pad" role="status">Загрузка карточки…</p>;
 const s=d.system,st=d.state,pf=d.platform,fresh=st?.fresh??0,pt=problemsText(st);
 // C58.13 (макет 37): система-кластер Kubernetes — своя карточка (пространства имён, узлы, образы)
 if(pf?.platform==='kubernetes')return <KubernetesCard instance={pf.instance_id} csrf={csrf} canWrite={canWrite} onOpenSystem={onOpenSystem} onOpenAsset={onOpenAsset} onExpired={onExpired}/>;
 // №160: у системы-платформы хосты — из снимка платформы (как в списке «Систем»), а не из привязок компонентов
 const hosts=pf?(pf.platform==='ad'?pf.computers:pf.hosts):st?.hosts??0;
 const kinds=d.env_kinds;const matrix=d.matrix;
 // итоговый макет 05: шапка (критичность, состояние, «метки · N», «⋯»), 4 поля, плитки, «Состав», «Требует внимания»,
 // справа — «Зависимости» и «Последние изменения». «Зависимости», «ПО и версии», «Ответственные» — из меню «⋯».
 const dot=(c:string)=><span className={'hdot h-'+c}/>;
 const depLinks=(list:RSMSystemCard['depends_on'],dots:boolean)=>list.length?<span className="dep-links">{list.map((x,i)=><span key={x.relation_id}>{i?' · ':''}<button className="a" onClick={()=>onOpenSystem(x.service_uid)}>{dots&&x.component_name?x.component_name:x.name}</button>{dots?<> {dot(x.color)}</>:null}</span>)}</span>:<span className="muted">—</span>;
 const depsPanel=<section className="card"><h3>Зависимости</h3><div className="kv2"><div><span className="muted">Зависит от</span>{depLinks(d.depends_on,true)}</div><div><span className="muted">От неё зависят</span>{depLinks(d.dependents,false)}</div></div></section>;
 const stateWord=!st?'нет данных':st.color==='red'?'авария':st.color==='yellow'?'внимание':st.color==='green'?'норма':'нет данных';
 const freshPct=hosts&&!pf?Math.round(fresh*100/hosts):null;
 const shownKinds=envF?kinds.filter(k=>k===envF):kinds;
 const rowsAll=matrix.filter(r=>(!stateF||r.color===stateF)&&(!onlyBad||r.color==='red'||r.color==='yellow')).sort((x,y)=>rank(x.color)-rank(y.color));
 const rowsShown=allRows?rowsAll:rowsAll.filter((r,i)=>i<5||r.color==='red'||r.color==='yellow');
 const rest=rowsAll.length-rowsShown.length,restGreen=rowsAll.slice(rowsShown.length).every(r=>r.color==='green');
 const reasons=[...new Set(d.attention.map(a=>a.code))],attComps=[...new Set(d.attention.map(a=>a.component_name))],attEnvs=[...new Set(d.attention.map(a=>a.environment_name))];
 const att=d.attention.filter(a=>(!reasonF||a.code===reasonF)&&(!compF||a.component_name===compF)&&(!aEnvF||a.environment_name===aEnvF));
 const more=[['software','ПО и версии'],['people','Ответственные']] as [SysTab,string][];
 const tabList:[SysTab,string][]=[['overview','Обзор'],['composition','Состав · '+fmt(hosts)],['changes','Изменения'],['tickets','Обращения · '+fmt(d.tickets_total)],['deps','Зависимости · '+fmt(d.depends_on.length)],...more.filter(([k])=>k===tab)];
 return <div className="card-page syscard">
  <header className="card-header">
   <small className="kicker">Система{d.direction_name?' · направление «'+d.direction_name+'»':''}</small>
   <div className="card-title"><h1>{s.name}</h1><span className={'crit crit-'+s.criticality}>критичность {critLabel[s.criticality]}</span><span className={'state-pill st-'+(st?.color??'grey')}>состояние: {stateWord}</span>
    {d.labels.length?<span className="lbl-count" tabIndex={0}>метки · {d.labels.length}<span className="lbl-pop" role="tooltip">Метки: <LabelEditor kind="system" id={uid} labels={d.labels} csrf={csrf} canWrite={canWrite} onChanged={()=>reload()}/></span></span>:<LabelEditor kind="system" id={uid} labels={d.labels} csrf={csrf} canWrite={canWrite} onChanged={()=>reload()}/>}
    <span className="title-actions">{canWrite?<button className="button" onClick={()=>setTicket(true)}>Создать обращение</button>:null}
     <details className="more-menu"><summary className="button" aria-label="Ещё действия">⋯</summary><div className="popover right"><a className="menu-item" href={'/api/v1/rsm/systems/'+encodeURIComponent(uid)+'/hosts.csv'} download>Экспорт хостов (CSV)</a>{more.map(([k,l])=><button key={k} className="menu-item" onClick={e=>{setTab(k);(e.currentTarget.closest('details') as HTMLDetailsElement).open=false}}>{l}</button>)}{canWrite&&!pf?<button className="menu-item" onClick={()=>{if(window.confirm('Вывести систему «'+s.name+'» из эксплуатации? Её связи будут закрыты, хосты останутся в реестре.'))api.patchService(uid,csrf,{revision:s.revision,retire:true}).then(onRetired).catch(e=>{setNote(errorMessage(e));if(e instanceof ApiError&&e.status===401)onExpired()})}}>Вывести из эксплуатации…</button>:null}</div></details>
     <CollectButton kind="systems" id={uid} label="Собрать по системе" csrf={csrf} canWrite={canWrite} onDone={setNote} onExpired={onExpired}/></span></div>
   <div className="kpis four"><Kpi label="Владелец">{s.business_owner??<span className="amber-text">не задан</span>}</Kpi><Kpi label="Ответственный">{d.it_subject_name??<span className="muted">не задан</span>}</Kpi><Kpi label="Площадки">{d.site_names.length?d.site_names.join(', '):<span className="muted">—</span>}</Kpi><Kpi label="Окно обслуживания">{s.maintenance_window??<span className="muted">не задано</span>}</Kpi></div>
  </header>
  <Tabs<SysTab> tabs={tabList} value={tab} onChange={setTab}/>
  {tab==='overview'?<div className="mk syscard-body"><div className="syscard-main">
   <div className="tiles">
    <div className="tile-c"><small>Состояние</small><b className={'st-'+(st?.color??'grey')}>{stateWord[0].toUpperCase()+stateWord.slice(1)}</b><span>{pt||(st?'проблем нет':'появится после пересчёта')}</span></div>
    <div className="tile-c"><small>Хостов</small><b>{fmt(hosts)}</b><span>{pf?(pf.platform==='ad'?'компьютеров домена':fmt(pf.vms)+' ВМ на платформе'):fmt(d.vms)+' ВМ · '+fmt(Math.max(0,hosts-d.vms))+' '+plural(Math.max(0,hosts-d.vms),'физический','физических','физических')}</span></div>
    <div className="tile-c"><small>Актуальность</small><b>{freshPct===null?'—':freshPct+' %'}</b><span>{freshPct===null?(pf?ago(pf.last_snapshot_at):'хостов нет'):fmt(fresh)+' из '+fmt(hosts)}</span></div>
    <div className="tile-c"><small>Тревоги · обращения</small><b>{fmt(d.alarms_open)} · {fmt(d.tickets_open)}</b><span>{d.open_incident?'инцидент '+d.open_incident+' открыт':'открытых инцидентов нет'}</span></div>
   </div>
   {pf?<div className="card"><PlatformPanel system={{service_uid:uid,name:s.name,labels:[],criticality:s.criticality,platform:pf} as unknown as RSMSystemState} csrf={csrf} canWrite={canWrite} onOpenSystem={onOpenSystem} onOpenAsset={onOpenAsset} onExpired={onExpired}/></div>:null}
   <section className="card"><h3>Состав<span className="sp"/>
     <Drop variant="chip-sm" aria="Среда" label={envF?envShort[envF]:'Среда'} value={envF} options={[['','все среды'],...kinds.map(k=>[k,envShort[k]] as [RSMEnvKind,string])] as [RSMEnvKind|'',string][]} onChange={v=>setEnvF(v)}/>
     <Drop variant="chip-sm" aria="Состояние" label={stateF?colorWord[stateF]:'Состояние'} value={stateF} options={[['','любое'],['red','авария'],['yellow','внимание'],['green','норма'],['grey','нет данных']]} onChange={v=>setStateF(v)}/>
     <button className={'chip sm'+(onlyBad?' on':'')} aria-pressed={onlyBad} onClick={()=>setOnlyBad(!onlyBad)}>только проблемы</button></h3>
    {d.matrix.length===0?<p className="muted pad13">Компонентов нет — добавьте их на вкладке «Состав».</p>:<table className="panel-table"><thead><tr><th>Компонент</th>{shownKinds.map(k=><th key={k} style={{textAlign:'right'}}>{envShort[k]}</th>)}<th>Состояние</th></tr></thead><tbody>{rowsShown.map(r=><tr key={r.name}><td><button className="link plain" onClick={()=>{const first=kinds.map(k=>r.cells[k]).find(Boolean);if(first)onComponent(first.component_id,uid)}}>{r.name}</button></td>{shownKinds.map(k=><td key={k} style={{textAlign:'right'}}>{r.cells[k]?fmt(r.cells[k]!.hosts):'—'}</td>)}<td>{dot(r.color)} {ptext(r.problems)||(r.color==='green'?'норма':r.color==='grey'?'нет данных':'—')}</td></tr>)}
     {rest>0?<tr><td colSpan={shownKinds.length+2}><button className="a muted" onClick={()=>setAllRows(true)}>ещё {rest} {plural(rest,'компонент','компонента','компонентов')}{restGreen?' — все в норме':''}</button></td></tr>:null}</tbody></table>}
   </section>
   <section className="card"><h3>Требует внимания · {d.attention.reduce((n,a)=>n+a.total,0)}<span className="sp"/>
     <Drop variant="chip-sm" aria="Причина" label={reasonF?(reasonPhrase[reasonF]??reasonF):'Причина'} value={reasonF} options={[['','любая'],...reasons.map(c=>[c,reasonPhrase[c]??c] as [string,string])]} onChange={setReasonF}/>
     <Drop variant="chip-sm" aria="Компонент" label={compF||'Компонент'} value={compF} options={[['','любой'],...attComps.map(c=>[c,c] as [string,string])]} onChange={setCompF}/>
     <Drop variant="chip-sm" aria="Среда внимания" label={aEnvF?aEnvF.toLowerCase():'Среда'} value={aEnvF} options={[['','любая'],...attEnvs.map(c=>[c,c.toLowerCase()] as [string,string])]} onChange={setAEnvF}/></h3>
    {att.length===0?<p className="muted pad13">{st?'Проблем нет.':'Состояние появится после пересчёта.'}</p>:<ul className="att-list">{att.map((a,i)=>{return <li key={i}>{dot(a.color)}<span>{a.hosts.map((h,j)=><span key={h.asset_uid}>{j?', ':''}<button className="a" onClick={()=>onOpenAsset(h.asset_uid)}>{h.name||h.asset_uid.slice(0,8)}</button></span>)}{a.total>a.hosts.length?' и ещё '+(a.total-a.hosts.length):''} — {reasonPhrase[a.code]??a.code}{a.detail?': '+a.detail:''}<span className="muted"> · {a.component_name} · {a.environment_name.toLowerCase()}</span></span></li>})}</ul>}
   </section>
  </div>
  <aside className="syscard-side">{depsPanel}
   <section className="card"><h3>Последние изменения<span className="sp"/><button className="a" onClick={()=>setTab('changes')}>все →</button></h3>{d.changes.length===0?<p className="muted pad13">Изменений за 7 дней нет.</p>:<ul className="chg-list">{d.changes.slice(0,3).map((c,i)=><li key={i}><span className="muted">{new Date(c.occurred_at).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})}</span><span>{changeText(c)}{c.asset_name?' · '+c.asset_name:''}</span></li>)}</ul>}</section>
  </aside></div>:null}
  {tab==='composition'?<SystemComposition uid={uid} csrf={csrf} canWrite={canWrite} onComponent={id=>onComponent(id,uid)} onUnassigned={onUnassigned} onSettings={()=>setTab('people')} onChanged={()=>{reload();onChanged()}} onExpired={onExpired}/>:null}
  {tab==='deps'?<SystemDependencies card={d} csrf={csrf} canWrite={canWrite} onOpenSystem={onOpenSystem} onComponent={id=>onComponent(id,uid)} onSaved={t=>{setNote(t);reload()}} onExpired={onExpired}/>:null}
  {tab==='software'?<div className="card-pad"><SoftwarePanel kind="systems" id={uid} onExpired={onExpired}/></div>:null}
  {tab==='changes'?<div className="card-pad"><ChangesPanel list={d.changes} total={d.changes_total} onOpenAsset={onOpenAsset}/></div>:null}
  {tab==='tickets'?<div className="card-pad"><TicketsPanel kind="systems" id={uid} onCreate={canWrite?()=>setTicket(true):undefined} onExpired={onExpired}/></div>:null}
  {tab==='people'?<div className="card-pad"><PeopleEditor card={d} csrf={csrf} canWrite={canWrite} directions={directions} onSaved={()=>{reload();onChanged()}} onExpired={onExpired}/><FieldsCard kind="system" id={uid} csrf={csrf} canWrite={canWrite} onExpired={onExpired}/></div>:null}
  {ticket?<TicketDialog csrf={csrf} title={s.name+': '} serviceUid={uid} onClose={()=>setTicket(false)} onCreated={n=>{setTicket(false);setNote('Создано обращение '+n);reload()}} onExpired={onExpired}/>:null}
  <Toast text={note} onClose={()=>setNote('')}/>
 </div>;
}

// Вкладка «Ответственные»: владелец, ИТ, дежурные, резерв, окно обслуживания, направление.
function PeopleEditor({card,csrf,canWrite,directions,onSaved,onExpired}:{card:RSMSystemCard;csrf:string;canWrite:boolean;directions:RSMOverview['directions'];onSaved:()=>void;onExpired:()=>void}){
 const s=card.system;
 const [f,setF]=useState({owner:s.business_owner??'',it:s.it_subject_id??'',onCall:s.on_call??'',backup:s.backup_subject_id??'',window:s.maintenance_window??'',direction:s.direction_uid??'',crit:s.criticality as string});
 const [subjects,setSubjects]=useState<Subject[]>([]),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[saved,setSaved]=useState(false);
 useEffect(()=>{api.subjects('').then(p=>setSubjects(p.items)).catch(()=>setSubjects([]))},[]);
 async function save(e:React.FormEvent){e.preventDefault();setBusy(true);setError(null);setSaved(false);try{const revision=f.crit===s.criticality?s.revision:(await api.patchService(s.service_uid,csrf,{revision:s.revision,criticality:f.crit})).revision;await api.rsmPatchSystem(s.service_uid,csrf,{revision,business_owner:f.owner,it_subject_id:f.it,on_call:f.onCall,backup_subject_id:f.backup,maintenance_window:f.window,direction_uid:f.direction});setSaved(true);onSaved()}catch(x){setError(x);if(x instanceof ApiError&&x.status===401)onExpired()}finally{setBusy(false)}}
 const subj=(v:string,set:(x:string)=>void,label:string)=><label>{label}<select value={v} disabled={!canWrite} onChange={e=>set(e.target.value)}><option value="">не задан</option>{subjects.map(x=><option key={x.subject_id} value={x.subject_id}>{x.name}{x.kind==='team'?' (команда)':''}</option>)}</select></label>;
 return <section className="panel"><header><h3>Ответственные</h3></header><form className="people-form" onSubmit={e=>void save(e)}><Err e={error}/>
  <label>Владелец (бизнес)<input value={f.owner} disabled={!canWrite} onChange={e=>setF({...f,owner:e.target.value})} placeholder="например, Финансовый департамент — И. Петрова" maxLength={512}/></label>
  {subj(f.it,v=>setF({...f,it:v}),'Ответственный ИТ')}
  <label>Дежурные<input value={f.onCall} disabled={!canWrite} onChange={e=>setF({...f,onCall:e.target.value})} placeholder="например, Группа приложений, неделя 47" maxLength={256}/></label>
  {subj(f.backup,v=>setF({...f,backup:v}),'Резерв')}
  <label>Окно обслуживания<input value={f.window} disabled={!canWrite} onChange={e=>setF({...f,window:e.target.value})} placeholder="например, вс 02:00–06:00" maxLength={256}/></label>
  <label>Критичность<select value={f.crit} disabled={!canWrite} onChange={e=>setF({...f,crit:e.target.value})}>{Object.entries(critLabel).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
  <label>Направление<select value={f.direction} disabled={!canWrite} onChange={e=>setF({...f,direction:e.target.value})}><option value="">не задано</option>{directions.map(x=><option key={x.direction_uid} value={x.direction_uid}>{x.name}</option>)}</select></label>
  {canWrite?<div><button className="button primary-sm" disabled={busy}>Сохранить</button>{saved?<span className="muted small"> Сохранено.</span>:null}</div>:null}
 </form></section>;
}

type CompTab='hosts'|'baseline'|'software'|'changes'|'tickets';
export function ComponentCardPage({id,csrf,canWrite,onOpenSystem,onOpenAsset,onExpired,onCrumbs}:{id:string;csrf:string;canWrite:boolean;onOpenSystem:(uid:string)=>void;onOpenAsset:(uid:string)=>void;onExpired:()=>void;onCrumbs:(c:string[])=>void}){
 const [tab,setTab]=useState<CompTab>('hosts'),[typed,setTyped]=useState(''),[q,setQ]=useState(''),[site,setSite]=useState(''),[color,setColor]=useState(''),[offset,setOffset]=useState(0);
 const [picked,setPicked]=useState<Set<string>>(new Set()),[busy,setBusy]=useState(false),[actError,setActError]=useState<unknown>(null),[note,setNote]=useState('');
 const [manage,setManage]=useState(false),[setup,setSetup]=useState(false),[reserve,setReserve]=useState(false),[view,setView]=useState<'all'|'stale'|'dev'>('all'),[addF,setAddF]=useState(false),[sort,setSort]=useState(''),[desc,setDesc]=useState(false);
 useEffect(()=>{const t=setTimeout(()=>{setQ(typed.trim());setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const [d,error,reload]=useLive<RSMComponentCard>(()=>api.rsmComponentCard(id,{q,site,color,offset}),[id,q,site,color,offset],onExpired);
 useEffect(()=>{if(d)onCrumbs([d.system_name,d.environment.name,d.component.name])},[d?.component.name,d?.system_name]);
 if(error)return <Err e={error}/>;
 if(!d)return <p className="muted pad" role="status">Загрузка карточки…</p>;
 // №113: число хостов в шапке — по привязкам сейчас (состояние РСМ пересчитывается раз в 5 мин)
 const c=d.component,st=d.state,hosts=!q&&!site&&!color?d.matched:(st?.hosts??0),stale=(st?.problems.stale??0)+(st?.problems.no_data??0),dev=d.baseline_summary.reduce((n,b)=>n+b.deviations,0);
 // итоговый макет 06: шапка с бейджами проблем, поля «Ответственная группа / Площадки / Актуальность / Эталон»,
 // вкладка «Хосты»: «Все / Устарели / С отклонениями», представление и поиск, колонки ПО эталона, справа — отклонения и изменения.
 const keys=d.baseline_summary.map(b=>b.key).filter(k=>k!=='os');
 const cellOf=(h:RSMComponentCard['hosts'][number],k:string)=>{const b=d.baseline_summary.find(x=>x.key===k)!;const v=h.values[k];const bad=v===undefined?false:k==='os'?!v.toLowerCase().includes(b.expected.toLowerCase()):b.expected?!v.split(', ').some(x=>x.startsWith(b.expected)):false;const missing=v===undefined&&k!=='os'&&Object.keys(h.values).some(x=>x.startsWith('software:'));return {v,bad,missing}};
 const deviates=(h:RSMComponentCard['hosts'][number])=>d.baseline_summary.some(b=>{const x=cellOf(h,b.key);return x.bad||x.missing});
 async function unbind(){if(!window.confirm('Отвязать выбранные хосты ('+picked.size+') от компонента? Изменение попадёт в историю.'))return;setBusy(true);setActError(null);try{for(const h of d!.hosts.filter(x=>picked.has(x.asset_uid)&&x.binding_id))await api.rsmUnbind(h.binding_id,csrf);setPicked(new Set());reload()}catch(e){setActError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const baselineSummary=d.baseline_summary.map(b=>(b.key==='os'?'':b.label+' ')+(b.expected||'есть')).join(' · ');
 const devHosts=d.hosts.filter(deviates).length;
 const age=(h:RSMComponentCard['hosts'][number])=>h.last_inventory_at?Date.now()-Date.parse(h.last_inventory_at):Infinity;
 let rows=d.hosts.filter(h=>view!=='dev'||deviates(h));
 if(sort){const key=(h:RSMComponentCard['hosts'][number]):string|number=>sort==='name'?h.name:sort==='ip'?(h.ip||'').split('.').map(x=>x.padStart(3,'0')).join('.'):sort==='site'?(h.site||''):sort==='fresh'?age(h):(h.values[sort]??'');rows=[...rows].sort((x,y)=>{const a=key(x),b=key(y);const r=typeof a==='number'&&typeof b==='number'?a-b:String(a).localeCompare(String(b),'ru');return desc?-r:r})}
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(k==='fresh')}};
 const freshShort=(h:RSMComponentCard['hosts'][number])=>{if(!h.last_inventory_at)return 'нет данных';const days=Math.floor(age(h)/86400000);return days<1?'сегодня':days+' дн'};
 const pickView=(v:'all'|'stale'|'dev')=>{setView(v);setColor(v==='stale'?'red':'');setOffset(0)};
 const views:[typeof view,string][]=[['all','Все'],['stale','Устарели'],['dev','С отклонениями']];
 return <div className="card-page syscard">
  <header className="card-header">
   <small className="kicker">Компонент · <button className="link plain" onClick={()=>onOpenSystem(d.service_uid)}>{d.system_name}</button> · среда {d.environment.name.toLowerCase()}</small>
   <div className="card-title"><h1>{c.name}</h1>{stale?<span className="state-pill st-red">{fmt(stale)} {plural(stale,'устарел','устарели','устарели')}</span>:null}{dev?<span className="state-pill st-yellow">отклонение от эталона</span>:null}{noReserve(c.min_hosts,st)?<span className="state-pill st-yellow">резерва нет</span>:!stale&&!dev&&st?<span className={'state-pill st-'+st.color}>{colorWord[st.color]}</span>:null}
    {d.labels.length?<span className="lbl-count" tabIndex={0}>метки · {d.labels.length}<span className="lbl-pop" role="tooltip">Метки: <LabelEditor kind="component" id={id} labels={d.labels} csrf={csrf} canWrite={canWrite} onChanged={()=>reload()}/></span></span>:null}
    <span className="title-actions">{canWrite?<button className="button" onClick={()=>{setTab('hosts');setManage(true)}}>+ Хосты</button>:null}<button className="button" onClick={()=>setTab('baseline')}>Сравнить с эталоном</button>
     <details className="more-menu"><summary className="button" aria-label="Ещё действия">⋯</summary><div className="popover right"><a className="menu-item" href={'/api/v1/rsm/components/'+encodeURIComponent(id)+'/hosts.csv'} download>Экспорт хостов (CSV)</a>{canWrite?<button className="menu-item" onClick={e=>{setTab('hosts');setManage(true);(e.currentTarget.closest('details') as HTMLDetailsElement).open=false}}>Хосты и правила</button>:null}<button className="menu-item" onClick={e=>{setReserve(true);(e.currentTarget.closest('details') as HTMLDetailsElement).open=false}}>Резервирование</button>{!d.labels.length&&canWrite?<div className="menu-item">Метки: <LabelEditor kind="component" id={id} labels={d.labels} csrf={csrf} canWrite={canWrite} onChanged={()=>reload()}/></div>:null}</div></details>
     <CollectButton kind="components" id={id} label="Собрать по компоненту" csrf={csrf} canWrite={canWrite} onDone={setNote} onExpired={onExpired}/></span></div>
   <div className="kpis four"><Kpi label="Ответственная группа">{d.it_subject_name??<span className="muted">не задана</span>}</Kpi><Kpi label="Площадки">{d.sites.length?d.sites.map(x=>(x.name||'—')+' · '+x.count).join(', '):'—'}</Kpi><Kpi label="Актуальность">{hosts&&st?fmt(st.fresh)+' из '+fmt(hosts):'—'}</Kpi><Kpi label="Эталон">{baselineSummary||<span className="muted">не задан</span>}</Kpi></div>
  </header>
  <Tabs<CompTab> tabs={[['hosts','Хосты · '+fmt(hosts)],['baseline','Отклонения от эталона'],['software','ПО'],['changes','История'],['tickets','Обращения'+(d.tickets_total?' · '+fmt(d.tickets_total):'')]]} value={tab} onChange={setTab}/>
  <Err e={actError}/>
  {tab==='hosts'?<div className="mk syscard-body"><div className="syscard-main">
   <div className="tabs comp-views" role="toolbar" aria-label="Хосты компонента">{views.map(([k,l])=><button key={k} className={view===k?'on':''} aria-pressed={view===k} onClick={()=>pickView(k)}>{k==='stale'?<b>{fmt(stale)} </b>:k==='dev'?<b>{fmt(devHosts)} </b>:null}{l}</button>)}</div>
   <div className="toolbar"><Drop aria="Представление" label={'Представление: '+views.find(v=>v[0]===view)![1]} value={view} options={views} onChange={pickView}/>
    <input className="inp" style={{flex:1,width:'auto',minWidth:160}} aria-label="Фильтр хостов" placeholder="Хост, IP" value={typed} onChange={e=>setTyped(e.target.value)}/></div>
   <div className="toolbar">{site?<span className="chip">Площадка: {site||'—'} <button className="chip-x" aria-label="Убрать фильтр площадки" onClick={()=>{setSite('');setOffset(0)}}>×</button></span>:null}{color&&view!=='stale'?<span className="chip">Состояние: {colorWord[color]} <button className="chip-x" aria-label="Убрать фильтр состояния" onClick={()=>{setColor('');setOffset(0)}}>×</button></span>:null}
    <div className="drop"><button type="button" className="chip d" aria-expanded={addF} onClick={()=>setAddF(!addF)}>+ Фильтр</button>{addF?<div className="pop" role="dialog" aria-label="Фильтр хостов компонента" style={{left:0,top:'calc(100% + 4px)',width:260}}>
     <div><div className="lbl">Площадка</div><select className="inp" aria-label="Площадка" value={site} onChange={e=>{setSite(e.target.value);setOffset(0);setAddF(false)}}><option value="">все</option>{d.sites.map(x=><option key={x.name} value={x.name}>{x.name||'—'}</option>)}</select></div>
     <div><div className="lbl">Состояние</div><select className="inp" aria-label="Состояние" value={color} onChange={e=>{setColor(e.target.value);setView('all');setOffset(0);setAddF(false)}}><option value="">любое</option><option value="red">устарело / пропал</option><option value="yellow">требует внимания</option><option value="grey">нет данных</option><option value="green">актуально</option></select></div></div>:null}</div>
    {site||color||typed||view!=='all'?<button className="a" style={{fontSize:12.5,marginLeft:4,color:'var(--muted)'}} onClick={()=>{setSite('');setColor('');setTyped('');setView('all');setOffset(0)}}>Сбросить</button>:null}</div>
   {picked.size&&canWrite?<div className="bulk-bar">Выбрано: {picked.size} <button className="button small" disabled={busy} onClick={()=>void unbind()}>Отвязать от компонента</button> <button className="link" onClick={()=>setPicked(new Set())}>снять выбор</button></div>:null}
   <div className="card">
    {rows.length===0?<p className="muted pad13">{hosts===0?canWrite?<>Хостов нет. <button className="a" onClick={()=>setManage(true)}>Добавить хосты или правило</button></>:'Хостов нет.':'По фильтру хостов нет.'}</p>:
    <table className="hosts-table"><thead><tr><th style={{width:36}}>{canWrite?<input type="checkbox" aria-label="Выбрать все" checked={rows.every(h=>picked.has(h.asset_uid))} onChange={e=>setPicked(e.target.checked?new Set(rows.map(h=>h.asset_uid)):new Set())}/>:null}</th><Th k="name" label="Хост" sort={sort} desc={desc} onSort={onSort}/><Th k="ip" label="IP" sort={sort} desc={desc} onSort={onSort}/><Th k="site" label="Площадка" sort={sort} desc={desc} onSort={onSort}/><Th k="fresh" label="Актуальность" sort={sort} desc={desc} onSort={onSort}/>{keys.map(k=><Th key={k} k={k} label={d.baseline_summary.find(b=>b.key===k)!.label} sort={sort} desc={desc} onSort={onSort}/>)}</tr></thead>
     <tbody>{rows.map(h=><tr key={h.asset_uid}><td>{canWrite?<input type="checkbox" aria-label={'Выбрать '+(h.name||h.asset_uid)} checked={picked.has(h.asset_uid)} onChange={e=>{const n=new Set(picked);if(e.target.checked)n.add(h.asset_uid);else n.delete(h.asset_uid);setPicked(n)}}/>:null}</td>
      <td><button className="a" onClick={()=>onOpenAsset(h.asset_uid)}>{h.name||h.asset_uid.slice(0,8)}</button>{h.is_primary?null:<small className="muted"> · общий</small>}</td>
      <td>{h.ip||'—'}</td><td>{h.site||'—'}</td><td><span className={'hdot h-'+h.color}/> {freshShort(h)}</td>
      {keys.map(k=>{const x=cellOf(h,k);return <td key={k} className={x.missing?'problem-text':x.v===undefined?'muted':x.bad?'amber-text':''}>{x.v??(x.missing?'нет':'—')}</td>})}</tr>)}</tbody></table>}
    <div className="pad13 muted" style={{fontSize:13}}>{fmt(rows.length)} из {fmt(d.matched)}{d.next_offset!=null?<> · <button className="a" onClick={()=>setOffset(d.next_offset!)}>следующие →</button></>:null}{offset>0?<> · <button className="a" onClick={()=>setOffset(Math.max(0,offset-100))}>← предыдущие</button></>:null}</div>
   </div>
   {d.placement.length?(()=>{const risky=d.placement.filter(g=>g.hosts.length>=2&&d.placement_hosts>=2);const host=(u:string)=>d.hosts.find(h=>h.asset_uid===u)?.name??u.slice(0,8);return <section className="card"><h3>Размещение хостов<span className="sp"/><small className="muted">ВМ на {d.placement.length} {d.placement.length===1?'гипервизоре':'гипервизорах'}</small></h3>
     <table><thead><tr><th>Гипервизор</th><th>Кластер</th><th>Хостов</th><th>Хосты</th></tr></thead><tbody>{d.placement.map(g=><tr key={g.platform+g.hypervisor}><td>{g.hypervisor_asset_uid?<button className="a" onClick={()=>onOpenAsset(g.hypervisor_asset_uid!)}>{g.hypervisor}</button>:g.hypervisor}</td><td>{g.cluster??'—'}</td><td className={g.hosts.length>=2?'problem-text':''}>{g.hosts.length}</td><td className="muted">{g.hosts.slice(0,4).map(host).join(', ')}{g.hosts.length>4?' …':''}</td></tr>)}</tbody></table>
     {risky.length?<p className="pad13 problem-text"><span className="hdot h-red"/> {risky.map(g=>g.hosts.length+' из '+d.placement_hosts+' хостов — на одном гипервизоре '+g.hypervisor).join('; ')}: его отказ остановит их одновременно.</p>:null}</section>})():null}
  </div>
  <aside className="syscard-side"><BaselineSide d={d} onSetup={canWrite?()=>setSetup(true):undefined}/><CompRecent id={id} onAll={()=>setTab('changes')} onExpired={onExpired}/></aside>
   {manage&&canWrite?<ComponentHosts id={id} name={c.name} csrf={csrf} onClose={()=>setManage(false)} onChanged={reload} onExpired={onExpired}/>:null}</div>:null}
  {tab==='baseline'?<div className="card-pad"><BaselinePanel d={d} wide onSetup={canWrite?()=>setSetup(true):undefined}/></div>:null}
  {tab==='software'?<div className="card-pad"><SoftwarePanel kind="components" id={id} onExpired={onExpired}/></div>:null}
  {tab==='changes'?<div className="card-pad"><ComponentChanges id={id} onOpenAsset={onOpenAsset} onExpired={onExpired}/></div>:null}
  {tab==='tickets'?<div className="card-pad"><TicketsPanel kind="components" id={id} onExpired={onExpired}/></div>:null}
  {reserve?<div className="mk"><ComponentReserve id={id} csrf={csrf} canWrite={canWrite} onClose={()=>setReserve(false)} onSaved={()=>{setReserve(false);setNote('Правило сохранено — состояние пересчитается в течение 5 минут');reload()}} onOpenAsset={onOpenAsset} onExpired={onExpired}/></div>:null}
  {setup?<BaselineDialog d={d} csrf={csrf} onClose={()=>setSetup(false)} onSaved={()=>{setSetup(false);setNote('Эталон сохранён — отклонения пересчитаются при следующем пересчёте состояния');reload()}} onExpired={onExpired}/>:null}
  <Toast text={note} onClose={()=>setNote('')}/>
 </div>;
}

function ComponentChanges({id,onOpenAsset,onExpired}:{id:string;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [d,error]=useLive(()=>api.rsmComponentChanges(id),[id],onExpired);
 if(error)return <Err e={error}/>;
 return d?<ChangesPanel list={d.changes} total={d.total} onOpenAsset={onOpenAsset}/>:<p className="muted pad">Загрузка…</p>;
}

// итоговый макет 06: «Отклонения от эталона» справа — значение и число хостов, цвет по расхождению.
function BaselineSide({d,onSetup}:{d:RSMComponentCard;onSetup?:()=>void}){
 const total=d.matched;
 return <section className="card"><h3>Отклонения от эталона<span className="sp"/>{onSetup?<button className="a" onClick={onSetup}>настроить эталон</button>:null}</h3>
  {d.baseline_summary.length===0?<p className="muted pad13">Эталон не задан{onSetup?<> — <button className="a" onClick={onSetup}>задать</button></>:null}.</p>:
  <div className="kv2">{d.baseline_summary.map(b=>{const okv=b.values.filter(v=>b.key==='os'?v.name.toLowerCase().includes(b.expected.toLowerCase()):!b.expected||v.name.split(', ').some(x=>x.startsWith(b.expected)));const badv=b.values.filter(v=>!okv.includes(v));const ok=okv.reduce((n,v)=>n+v.count,0);const missing=Math.max(0,total-ok-badv.reduce((n,v)=>n+v.count,0)-b.no_data);
   return <div key={b.key}><span>{b.key==='os'?'ОС':b.label}</span>{badv.length?<span className="amber-text">{badv.map(v=>v.name+' — '+fmt(v.count)+' '+plural(v.count,'хост','хоста','хостов')).join(' · ')}</span>:missing&&b.key!=='os'?<span className="problem-text">нет — {fmt(missing)} {plural(missing,'хост','хоста','хостов')}</span>:<span className="ok-t">{(b.expected||okv[0]?.name||'есть')+' — '+fmt(ok)+' из '+fmt(total)}</span>}</div>})}</div>}
 </section>;
}
function CompRecent({id,onAll,onExpired}:{id:string;onAll:()=>void;onExpired:()=>void}){
 const [d]=useLive(()=>api.rsmComponentChanges(id),[id],onExpired);
 return <section className="card"><h3>Последние изменения<span className="sp"/><button className="a" onClick={onAll}>история →</button></h3>{!d?<p className="muted pad13">Загрузка…</p>:d.changes.length===0?<p className="muted pad13">Изменений нет.</p>:<ul className="chg-list">{d.changes.slice(0,3).map((c,i)=><li key={i}><span className="muted">{new Date(c.occurred_at).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})}</span><span>{changeText(c)}{c.asset_name?' · '+c.asset_name:''}</span></li>)}</ul>}</section>;
}

function BaselinePanel({d,wide,onSetup}:{d:RSMComponentCard;wide?:boolean;onSetup?:()=>void}){
 return <section className={'panel'+(wide?' wide':'')}><header><h3>Отклонения от эталона</h3>{onSetup?<button className="link right" onClick={onSetup}>настроить эталон</button>:null}</header>
  {d.baseline_summary.length===0?<p className="muted pad">Эталон не задан{onSetup?<> — <button className="link" onClick={onSetup}>задать</button></>:null}.</p>:
  <table className="panel-table baseline"><tbody>{d.baseline_summary.map(b=><tr key={b.key}><td>{b.key==='os'?'ОС':b.label}</td><td className="values">{b.values.map(v=>v.name+' — '+fmt(v.count)).join(' · ')||'—'}{b.no_data?<small className="muted"> · нет данных — {fmt(b.no_data)}</small>:null}</td><td>{b.deviations?<span className="pill pill-warn">{fmt(b.deviations)} откл.</span>:<span className="pill pill-ok">ок</span>}</td></tr>)}</tbody></table>}
  <p className="muted small pad">Антивирус, обновления ОС, открытые порты и локальные администраторы — в эталоне вместе с мониторингом (C55).</p>
 </section>;
}

// «настроить эталон»: роль, критичность, ОС и ПО с версиями.
function BaselineDialog({d,csrf,onClose,onSaved,onExpired}:{d:RSMComponentCard;csrf:string;onClose:()=>void;onSaved:()=>void;onExpired:()=>void}){
 const b=d.component.baseline as {os?:string;software?:Record<string,string>};
 const [role,setRole]=useState(d.component.role??''),[critical,setCritical]=useState(d.component.critical),[os,setOs]=useState(b.os??'');
 const [sw,setSw]=useState<[string,string][]>(Object.entries(b.software??{}).length?Object.entries(b.software??{}):[['','']]);
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 async function save(e:React.FormEvent){e.preventDefault();setBusy(true);setError(null);const baseline:Record<string,unknown>={...(d.component.baseline as Record<string,unknown>)};if(os.trim())baseline.os=os.trim();else delete baseline.os;const software=Object.fromEntries(sw.filter(([n])=>n.trim()).map(([n,v])=>[n.trim(),v.trim()]));if(Object.keys(software).length)baseline.software=software;else delete baseline.software;
  try{await api.rsmPatchComponent(d.component.component_id,csrf,{revision:d.component.revision,role,critical,baseline});onSaved()}catch(x){setError(x);if(x instanceof ApiError&&x.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="modal-shade" role="presentation" onClick={onClose}><form className="modal" role="dialog" aria-label="Эталон компонента" onClick={e=>e.stopPropagation()} onSubmit={e=>void save(e)}>
  <h2>Эталон компонента</h2><Err e={error}/>
  <label>Роль<input value={role} onChange={e=>setRole(e.target.value)} placeholder="например, кластер серверов 1С" maxLength={256}/></label>
  <label className="check-row"><input type="checkbox" checked={critical} onChange={e=>setCritical(e.target.checked)}/> критичный компонент (красный компонент красит среду)</label>
  <label>ОС (подстрока)<input value={os} onChange={e=>setOs(e.target.value)} placeholder="например, Windows Server 2022"/></label>
  <fieldset><legend>ПО и версии (версия — начало строки версии; пусто — достаточно наличия)</legend>{sw.map(([n,v],i)=><div key={i} className="row2"><input aria-label={'ПО '+(i+1)} value={n} onChange={e=>setSw(sw.map((x,j)=>j===i?[e.target.value,x[1]]:x))} placeholder="1С:Предприятие"/><input aria-label={'Версия '+(i+1)} value={v} onChange={e=>setSw(sw.map((x,j)=>j===i?[x[0],e.target.value]:x))} placeholder="8.3.24"/></div>)}<button type="button" className="link" onClick={()=>setSw([...sw,['','']])}>+ ещё ПО</button></fieldset>
  <div className="modal-actions"><button type="button" className="button" onClick={onClose}>Отмена</button><button className="button primary-sm" disabled={busy}>Сохранить</button></div>
 </form></div>;
}
