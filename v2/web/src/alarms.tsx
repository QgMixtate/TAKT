import {useState} from 'react';
import type {HostsInit} from './hosts';
import {api,c58,ApiError,type Alarm,type AlarmDetail,type AlarmMetric,type AlarmQuery,type IncidentRule,type Label,type MonitoringSettings,type MonitoringOverview,type MonitoringTargetKind,type MonitoringWindow,type Threshold,type WindowObject} from './api';
import {Err,PageTabs,Panel,useLoad,when} from './ui';
import {Acts,Cb,Drop,Th,n,plural,since} from './mk';
import {FilterBar,useFilter,useRows,type FDef,type FView} from './filters';

// C55.02 (макеты 18–19): «Работа → Тревоги» — список, карточка тревоги справа, подтвердить/заглушить;
// «Администрирование → Мониторинг» — пороги и правило «тревога → инцидент»; тревоги хоста — во вкладке «Мониторинг».

export const metricName:Record<AlarmMetric,string>={cpu_pct:'ЦП, загрузка',memory_pct:'Память',disk_used_pct:'Диск, заполнение',service_down:'Служба из эталона',unreachable:'Доступность'};
const eventName:Record<string,string>={opened:'открыта',escalated:'авария',deescalated:'снижена до «внимание»',acknowledged:'подтверждена',silenced:'заглушена',suppressed:'подавлена',released:'снова активна',incident:'инцидент',incident_linked:'в общий инцидент',notified:'уведомление',closed:'закрыта'};

// №279: срок окна в истории записан в UTC («до 24.12 09:30 UTC») — показать по часам пользователя
const localTime=(s:string,at:string)=>s.replace(/(\d\d)\.(\d\d) (\d\d:\d\d) UTC/,(_,d,m,t)=>when(new Date(at).getUTCFullYear()+'-'+m+'-'+d+'T'+t+':00Z'));
const span=(from:string,to?:string|null)=>{const s=Math.max(0,Math.round(((to?Date.parse(to):Date.now())-Date.parse(from))/1000));return s<3600?Math.max(1,Math.round(s/60))+' мин':s<172800?Math.round(s/3600)+' ч':Math.round(s/86400)+' дн'};
export const alarmTitle=(a:Alarm)=>a.rule+(a.label?' · '+a.label:'');
function alarmState(a:Alarm){
 if(a.state==='closed')return 'закрыта · '+span(a.opened_at,a.closed_at);
 if(a.suppressed_by)return 'подавлена окном '+a.suppressed_by.number;
 if(a.window?.kind==='maintenance')return 'подавлена окном обслуживания';
 if(a.window?.kind==='silence'&&a.silenced_until)return 'окно тишины до '+when(a.silenced_until);
 if(a.silenced_until)return 'заглушена до '+when(a.silenced_until);
 if(a.acknowledged_at)return 'подтверждена';
 return 'открыта';
}
const dot=(a:Alarm)=>a.state==='closed'?'green':a.suppressed_by||a.window?.kind==='maintenance'?'grey':a.severity==='crit'?'red':'yellow';

// итоговый макет 15: карточка тревоги справа — объект, источник, открыта, правило, инцидент, «Влияние», действия, история.
function AlarmSide({id,csrf,canWrite,onOpenAsset,onOpenTickets,onClose,onChanged,onExpired}:{id:string;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onOpenTickets?:()=>void;onClose:()=>void;onChanged:()=>void;onExpired:()=>void}){
 const [fresh,setFresh]=useState<AlarmDetail|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const [loaded,lerr]=useLoad(()=>api.alarm(id),[id],onExpired);
 const d=fresh?.alarm.alarm_id===id?fresh:loaded;
 const act=(p:Promise<AlarmDetail>)=>{setBusy(true);setError(null);p.then(x=>{setFresh(x);onChanged()}).catch(setError).finally(()=>setBusy(false))};
 const a=d?.alarm;
 return <div className="side-r slide" role="complementary" aria-label={'Тревога '+(a?alarmTitle(a):'')} style={{width:520}}>
  <div className="hdr"><div style={{flex:1,minWidth:0}}><div className="muted" style={{fontSize:12.5}}>Тревоги / {a?.host_name||'хост'}</div>
   {a?<h2 style={{margin:'6px 0 0',fontSize:20,display:'flex',gap:10,alignItems:'center',flexWrap:'wrap'}}>{alarmTitle(a)} <span className={'state-pill '+(a.state==='closed'?'st-green':a.severity==='crit'?'st-red':'st-yellow')}>{a.state==='closed'?'закрыта':a.severity==='crit'?'авария':'внимание'}</span></h2>:null}</div>
   <button className="drawer-x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  {!d||!a?(lerr?<Err e={lerr}/>:<p className="muted pad13">Загрузка…</p>):<div className="pad13" style={{display:'flex',flexDirection:'column',gap:14}}>
   <div className="kv2 bare">
    <div><span className="muted">Объект</span><span><button className="a" onClick={()=>onOpenAsset(a.asset_uid)}>{a.host_name||a.asset_uid}</button></span></div>
    <div><span className="muted">Источник</span><span>{metricName[a.metric]} · {a.metric==='service_down'||a.metric==='unreachable'?(a.last_value>=1?'нарушение':'норма'):Math.round(a.last_value*10)/10+' %'}</span></div>
    <div><span className="muted">Открыта</span><span>{when(a.opened_at)} · {a.state==='open'?'длится '+span(a.opened_at):'закрыта '+when(a.closed_at)}</span></div>
    <div><span className="muted">Правило</span><span>«{a.rule}»</span></div>
    <div><span className="muted">Инцидент</span><span>{a.incident?<>{onOpenTickets?<button className="a" onClick={onOpenTickets}>{a.incident.number}</button>:a.incident.number} · {a.incident.state}</>:'—'}</span></div>
    {a.suppressed_by?<div><span className="muted">Подавлена</span><span>окно обслуживания {a.suppressed_by.number}</span></div>:a.window?<div><span className="muted">{a.window.kind==='maintenance'?'Подавлена':'Заглушена'}</span><span>{a.window.kind==='maintenance'?'окно обслуживания':'окно тишины'+(a.silenced_until?' до '+when(a.silenced_until):'')}</span></div>:null}
    {a.acknowledged_at?<div><span className="muted">Подтверждена</span><span>{a.acknowledged_by??''} · {when(a.acknowledged_at)}</span></div>:null}
   </div>
   <section className="card"><h3>Влияние</h3><div className="pad13" style={{fontSize:13.5,lineHeight:1.6}}>{a.systems.length?<>системы: {a.systems.map((x,i)=><span key={x.system_uid+i}>{i?', ':''}<b className={x.criticality==='critical'||x.criticality==='high'?'problem-text':''}>{x.system_name}</b> ({x.component_name})</span>)}</>:<span className="muted">хост вне систем — влияние на системы не определено</span>}</div></section>
   {canWrite&&a.state==='open'?<Acts items={[{label:a.acknowledged_at?'Подтверждена':'Подтвердить',primary:true,disabled:busy||!!a.acknowledged_at,run:()=>act(api.alarmAck(a.alarm_id,csrf,a.revision))},
    {label:'Заглушить на 1 ч',disabled:busy,run:()=>act(api.alarmSilence(a.alarm_id,csrf,a.revision,60))},
    !!a.incident&&!!onOpenTickets&&{label:'Открыть инцидент',run:()=>onOpenTickets!()}]}/>:null}
   <Err e={error}/>
   <section className="card"><h3>История</h3><ul className="chg-list">{d.events.map((e,i)=><li key={i}><span className="muted">{when(e.at)}</span><span>{eventName[e.kind]??e.kind}{e.detail?' ('+localTime(e.detail,e.at)+')':''}</span></li>)}</ul></section>
  </div>}
 </div>;
}

// AlarmsView — «Работа → Тревоги» (итоговый макет 15).
export function AlarmsView({seed,csrf,canWrite,onOpenAsset,onOpenTickets,onExpired}:{seed?:string;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onOpenTickets?:()=>void;onExpired:()=>void}){
 const [q,setQ]=useState<AlarmQuery>({state:'open'}),[n,setN]=useState(0),[open,setOpen]=useState<string|null>(seed||null),[text,setText]=useState(''),[addF,setAddF]=useState(false);
 const [page,error]=useLoad(()=>api.alarms(q),[JSON.stringify(q),n],onExpired);
 const c=page?.counters;
 const view=(state:AlarmQuery['state'],extra:Partial<AlarmQuery>={})=>()=>setQ({state,criticality:q.criticality,...extra});
 const kpis:[string,number|undefined,string,string,boolean,()=>void][]=[['open',c?.open,'открыты','m',q.state==='open'&&!q.severity&&!q.view,view('open')],['crit',c?.crit,'в аварии','m',q.severity==='crit',view('open',{severity:'crit'})],['warn',c?.warn,'предупреждения','w',q.severity==='warn',view('open',{severity:'warn'})],['inc',c?.with_incident,'с инцидентом','',q.view==='incident',view('open',{view:'incident'})],['sup',c?.suppressed,'подавлены окнами','',q.view==='suppressed',view('open',{view:'suppressed'})],['closed',c?.closed_24h,'закрыты за 24 ч','',q.state==='closed',view('closed')]];
 const tl=text.trim().toLowerCase();
 const items=(page?.items??[]).filter(a=>!tl||(alarmTitle(a)+' '+a.host_name+' '+a.systems.map(x=>x.system_name+' '+x.component_name).join(' ')).toLowerCase().includes(tl));
 const chipF=!!(q.criticality||q.severity||q.view); // №230: строка «Показаны N из M · по фильтру» и при фильтре-чипе
 const critLabel:Record<string,string>={medium:'средняя и выше',high:'высокая и выше',critical:'критичная'};
 return <div className="mk alarms-mk">
  <div className="ttl"><h1>Тревоги <small>{c?c.open:''}</small></h1></div>
  <div className="kpis" role="toolbar" aria-label="Сводка тревог">{kpis.map(([k,v,l,t,on,fn])=><button key={k} className={'kpi '+t+(on?' on':'')} aria-pressed={on} onClick={fn}><b>{v??'…'}</b>{l}</button>)}</div>
  <div className="body"><div className="content">
   <div className="toolbar"><Drop aria="Представление" label={'Представление: '+({open:'Открытые',closed:'Закрытые',all:'Все'} as Record<string,string>)[q.state??'open']} value={q.state??'open'} options={[['open','Открытые'],['closed','Закрытые'],['all','Все']]} onChange={v=>setQ({state:v as AlarmQuery['state'],criticality:q.criticality})}/>
    <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск тревог" placeholder="Тревога, объект, система" value={text} onChange={e=>setText(e.target.value)}/></div>
   <div className="toolbar">{q.criticality?<span className="chip">Критичность системы: {critLabel[q.criticality]} <button className="chip-x" aria-label="Убрать фильтр критичности" onClick={()=>setQ({...q,criticality:undefined})}>×</button></span>:null}
    <div className="drop"><button type="button" className="chip d" aria-expanded={addF} onClick={()=>setAddF(!addF)}>+ Фильтр</button>{addF?<div className="pop" role="dialog" aria-label="Фильтр тревог" style={{left:0,top:'calc(100% + 4px)',width:260}}><div><div className="lbl">Критичность системы</div><select className="inp" aria-label="Критичность системы" value={q.criticality??''} onChange={e=>{setQ({...q,criticality:(e.target.value||undefined) as AlarmQuery['criticality']});setAddF(false)}}><option value="">любая</option><option value="medium">средняя и выше</option><option value="high">высокая и выше</option><option value="critical">критичная</option></select></div></div>:null}</div>
    {q.criticality||text||q.severity||q.view||q.state!=='open'?<button className="a" style={{fontSize:12.5,marginLeft:4,color:'var(--muted)'}} onClick={()=>{setText('');setQ({state:'open'})}}>Сбросить</button>:null}</div>
   <Err e={error}/>
   <div className="card">{page&&items.length===0?<div className="pad13"><b>{q.state==='open'?'Открытых тревог нет':'Тревог нет'}</b><p className="muted">Тревога открывается по порогу и закрывается сама, когда метрика вернулась в норму (с гистерезисом). Пороги и правила — «Мониторинг».</p></div>:
    <table className="alarms-table"><thead><tr><th>Тревога</th><th>Объект</th><th>Система · компонент</th><th>Начало</th><th>Инцидент</th><th>Состояние</th></tr></thead><tbody>
    {items.map(a=><tr key={a.alarm_id} className={'click'+(open===a.alarm_id?' sel':'')} onClick={()=>setOpen(a.alarm_id)}>
     <td><span className={'hdot h-'+dot(a)}/> {alarmTitle(a)}</td>
     <td>{a.host_name||a.asset_uid.slice(0,8)}</td>
     <td>{a.systems[0]?a.systems[0].system_name+' · '+a.systems[0].component_name:<span className="muted">вне систем</span>}{a.systems.length>1?<span className="muted"> +{a.systems.length-1}</span>:null}</td>
     <td>{a.state==='closed'?when(a.opened_at)+'–'+when(a.closed_at).slice(-5):when(a.opened_at)+' · '+span(a.opened_at)}</td>
     <td>{a.incident?<span className="a">{a.incident.number}</span>:'—'}</td>
     <td className={a.state==='open'&&!a.acknowledged_at&&!a.suppressed_by&&!a.window?'problem-text':'muted'}>{alarmState(a)}</td></tr>)}
    </tbody></table>}</div>
   {page&&(page.total>page.items.length||items.length<page.items.length||chipF)?<p className="muted">Показаны {items.length} из {chipF&&q.state==='open'&&c?Math.max(c.open,page.total):page.total}{chipF?' · по фильтру':''}{items.length<page.items.length?' · по поиску':''}.</p>:null}
  </div></div>
  {open?<AlarmSide key={open} id={open} csrf={csrf} canWrite={canWrite} onOpenAsset={onOpenAsset} onOpenTickets={onOpenTickets} onClose={()=>setOpen(null)} onChanged={()=>setN(x=>x+1)} onExpired={onExpired}/>:null}
 </div>;
}

// HostAlarms — правая колонка вкладки «Мониторинг» хоста: открытые тревоги этого хоста.
export function HostAlarms({asset,onExpired}:{asset:string;onExpired:()=>void}){
 const [page,error]=useLoad(()=>api.alarms({state:'open',asset,limit:50}),[asset],onExpired);
 return <Panel title={'Тревоги хоста'+(page?' · '+page.total:'')} flush>{error?<div className="pad"><Err e={error}/></div>:!page?<p className="muted pad">Загрузка…</p>:page.items.length===0?<p className="muted pad">Открытых тревог нет.</p>:
  <table className="panel-table"><tbody>{page.items.map(a=><tr key={a.alarm_id}><td className="wrap"><span className={'hdot h-'+dot(a)}/> {alarmTitle(a)}<div className="muted">с {when(a.opened_at)}{a.incident?' · инцидент '+a.incident.number:''}{a.acknowledged_at?' · подтверждена':''}{a.suppressed_by?' · подавлена окном '+a.suppressed_by.number:a.window?' · '+(a.window.kind==='maintenance'?'подавлена окном обслуживания':'окно тишины'):''}</div></td><td className="muted">{span(a.opened_at)}</td></tr>)}</tbody></table>}</Panel>;
}

const thr=(v:number|null,m:number)=>v==null?'—':'> '+v+' %'+(m?' · '+m+' мин':'');
function thresholdText(t:Threshold,level:'warn'|'crit'){
 if(t.metric==='service_down'||t.metric==='unreachable')return level==='warn'?'—':(t.metric==='service_down'?'остановлена':'нет ответа')+(t.crit_minutes?' '+t.crit_minutes+' мин':'');
 return level==='warn'?thr(t.warn_value,t.warn_minutes):thr(t.crit_value,t.crit_minutes);
}
const num=(s:string)=>s.trim()===''?null:Number(s);


// MonitoringAdminView — «Администрирование → Мониторинг» (макеты 58–60): вкладки «Обзор», «Пороги и правила»,
// «Тревога → инцидент», «Тишина и обслуживание»; правка порога и окна — в панели справа.
type MonTab='overview'|'rules'|'incident'|'windows';
const monTabs:[MonTab,string][]=[['overview','Обзор'],['rules','Пороги и правила'],['incident','Тревога → инцидент'],['windows','Тишина и обслуживание']];
let lastMonTab:MonTab='overview'; // вкладка помнится до перезагрузки страницы, без web storage
const critWord:Record<string,string>={any:'все хосты с адресом',low:'системы: критичность низкая и выше',medium:'системы: критичность средняя и выше',high:'системы: критичность высокая и выше',critical:'системы: критичность критичная'};

// MonGo — куда ведут строки «Мониторинга»: цели сбора, платформы, тревоги, интеграции
export type MonGo=(to:'targets'|'platforms'|'alarms'|'hooks')=>void;

export function MonitoringAdminView({csrf,onExpired,onOpenAsset,onOpenHosts,onGo}:{onGo:MonGo;csrf:string;onExpired:()=>void;onOpenAsset:(uid:string)=>void;onOpenHosts:(f:HostsInit)=>void}){
 const [tab,setTabS]=useState<MonTab>(lastMonTab);
 const setTab=(t:MonTab)=>{lastMonTab=t;setTabS(t)};
 const [n,setN]=useState(0);
 const [data,lerr]=useLoad(()=>api.thresholds(),[n],onExpired);
 return <div className="mk mon-admin">
  <div className="ttl"><h1>Мониторинг</h1></div>
  <PageTabs tabs={monTabs} value={tab} onChange={setTab} label="Разделы мониторинга"/>
  {lerr?<div className="body"><div className="content"><Err e={lerr}/></div></div>:null}
  {tab==='overview'?<MonOverview onGo={onGo} settings={data?.settings??null} csrf={csrf} onSaved={()=>setN(x=>x+1)} onOpenAsset={onOpenAsset} onOpenHosts={onOpenHosts} onExpired={onExpired}/>
   :tab==='rules'?<MonRules data={data} csrf={csrf} onExpired={onExpired} onChanged={()=>setN(x=>x+1)}/>
   :tab==='incident'?<MonIncident csrf={csrf} onExpired={onExpired} onGo={onGo}/>
   :<MonWindows csrf={csrf} onExpired={onExpired}/>}
 </div>;
}

type ThrData={items:Threshold[];settings:MonitoringSettings;metrics_configured:boolean}|null;

// макет 58: строки «Сбор метрик» — состояние источника из сводки центра; «Агенты» открывают панель молчащих.
type SrcState='m'|'w'|'g'|'off';
type SrcRow={key:string;title:string;state:SrcState;text:string;objects:number|null;scope:string};
const stRank:Record<SrcState,number>={m:3,w:2,g:1,off:0};
const stDot:Record<SrcState,string>={m:'red',w:'yellow',g:'green',off:'grey'};
const stCls:Record<SrcState,string>={m:'problem-text',w:'amber-text',g:'',off:'muted'};
const kindSum=(o:MonitoringOverview,kinds:MonitoringTargetKind[])=>o.targets.filter(t=>kinds.includes(t.kind)).reduce((s,t)=>({total:s.total+t.total,errors:s.errors+t.errors,auth:s.auth+t.auth_errors}),{total:0,errors:0,auth:0});
function targetRow(o:MonitoringOverview,key:string,title:string,kinds:MonitoringTargetKind[],scope:string):SrcRow{
 const x=kindSum(o,kinds);
 if(!x.total)return {key,title,state:'off',text:'не настроено',objects:0,scope};
 if(x.auth)return {key,title,state:'w',text:x.auth+' '+plural(x.auth,'ошибка','ошибки','ошибок')+' входа',objects:x.total,scope};
 if(x.errors)return {key,title,state:'w',text:x.errors+' '+plural(x.errors,'ошибка','ошибки','ошибок')+' сбора',objects:x.total,scope};
 return {key,title,state:'g',text:'норма',objects:x.total,scope};
}
function overviewRows(o:MonitoringOverview):SrcRow[]{
 const ag=o.agents,pr=o.probe;
 return [
  {key:'agents',title:'Агенты',state:ag.silent==null?'off':ag.silent?'m':'g',text:ag.silent==null?'нет хранилища метрик':ag.silent?ag.silent+' молчат':'норма',objects:ag.total,scope:'CPU, память, диски, службы — все хосты с агентом'},
  {key:'probe',title:'Доступность ping / TCP',state:!pr.enabled?'off':pr.unreachable?'w':'g',text:!pr.enabled?'выключено':pr.unreachable?pr.unreachable+' без ответа':'норма',objects:pr.objects,scope:critWord[pr.min_criticality]},
  targetRow(o,'platforms','vCenter / zVirt',['vsphere','ovirt','proxmox','kubernetes'],'все платформы'),
  targetRow(o,'remote','SSH / WinRM без агента',['ssh','winrm'],'цели сбора SSH и WinRM'),
  targetRow(o,'redfish','Redfish (BMC)',['redfish'],'все цели Redfish'),
  targetRow(o,'snmp','SNMP',['snmp'],'сетевые устройства и ИБП'),
  {key:'external',title:'Внешний источник · metrics_url',state:o.metrics_configured?'g':'off',text:o.metrics_configured?'подключён':'не настроен',objects:null,scope:o.metrics_host??'—'}];
}
const gb=(b:number)=>b>=1e9?n(Math.round(b/1e9))+' ГБ':b>=1e6?n(Math.round(b/1e6))+' МБ':n(Math.round(b/1e3))+' КБ';
const retention=(r:string)=>{const m=/^(\d+)([dwy]?)$/.exec(r);return m?m[1]+' '+({'':'мес','d':'дн','w':'нед','y':'г'} as Record<string,string>)[m[2]]:r};

function MonOverview({onGo,settings,csrf,onSaved,onOpenAsset,onOpenHosts,onExpired}:{onGo:MonGo;settings:MonitoringSettings|null;csrf:string;onSaved:()=>void;onOpenAsset:(uid:string)=>void;onOpenHosts:(f:HostsInit)=>void;onExpired:()=>void}){
 const [k,setK]=useState(0);
 const [o,err]=useLoad(()=>api.monitoringOverview(),[k],onExpired);
 const [side,setSide]=useState<''|'agents'|'probe'|'external'>('');
 const toggle=(k:typeof side)=>setSide(side===k?'':k);
 const [sort,setSort]=useState<{k:string;desc:boolean}>({k:'state',desc:true});
 const onSort=(key:string)=>setSort(s=>({k:key,desc:s.k===key?!s.desc:key!=='title'}));
 const rows=o?overviewRows(o):[];
 const dir=sort.desc?-1:1;
 const shown=[...rows].sort((a,b)=>dir*(sort.k==='title'?a.title.localeCompare(b.title,'ru'):sort.k==='objects'?(a.objects??-1)-(b.objects??-1):stRank[a.state]-stRank[b.state]));
 const silent=o?.agents.silent??null;
 const st=o?.storage;
 return <>
  <div className="kpis" role="toolbar" aria-label="Сводка мониторинга">
   <button className="kpi" onClick={()=>onOpenHosts({filter:{},labels:{}})}><b>{o?n(o.monitored):'…'}</b>{o?plural(o.monitored,'объект','объекта','объектов'):'объектов'} под мониторингом</button>
   {silent!=null?<button className={'kpi'+(silent?' m':'')+(side==='agents'?' on':'')} aria-pressed={side==='agents'} disabled={!silent} onClick={()=>toggle('agents')}><b>{n(silent)}</b>молчат</button>:null}
   <button className={'kpi'+(o?.open_alarms?' w':'')} onClick={()=>onGo('alarms')}><b>{o?n(o.open_alarms):'…'}</b>{o?plural(o.open_alarms,'открытая тревога','открытые тревоги','открытых тревог'):'открытых тревог'}</button>
   {o?o.metrics_configured?<span className="kpi"><b>VictoriaMetrics</b>{[st?.size_bytes!=null?gb(st.size_bytes):'',st?.retention?'хранение '+retention(st.retention):''].filter(Boolean).join(' · ')||'подключено'}</span>:<button className={'kpi w'+(side==='external'?' on':'')} onClick={()=>toggle('external')}><b>Хранилище</b>не настроено — metrics_url</button>:null}
  </div>
  <div className="body"><div className="content">
   <Err e={err}/>
   <section className="card"><h3>Сбор метрик</h3>
    <table className="src-table mon-src"><thead><tr><Th k="title" label="Источник" sort={sort.k} desc={sort.desc} onSort={onSort}/><Th k="state" label="Состояние" sort={sort.k} desc={sort.desc} onSort={onSort}/><Th k="objects" label="Объектов" sort={sort.k} desc={sort.desc} onSort={onSort} style={{textAlign:'right'}}/><th>Область мониторинга</th></tr></thead><tbody>
     {!o?<tr className="empty-row"><td colSpan={4}>Загрузка…</td></tr>:null}
     {shown.map(r=>{const sel=side===r.key;
      return <tr key={r.key} className={'click'+(sel?' sel':'')} aria-selected={sel} onClick={()=>r.key==='agents'?silent?toggle('agents'):o&&!o.metrics_configured?toggle('external'):onOpenHosts({filter:{},labels:{}}):r.key==='probe'||r.key==='external'?toggle(r.key):onGo(r.key==='platforms'?'platforms':'targets')}>
       <td>{r.title}</td><td className={stCls[r.state]}><span className={'hdot h-'+stDot[r.state]}/> {r.text}</td><td className="num">{r.objects==null?'—':n(r.objects)}</td><td className="muted ell">{r.scope}</td></tr>})}
    </tbody></table></section>
  </div></div>
  {side==='probe'&&settings?<ProbePanel s={settings} csrf={csrf} onExpired={onExpired} onClose={()=>setSide('')} onDone={()=>{setSide('');setK(x=>x+1);onSaved()}}/>:null}
  {side==='external'&&o?<div className="side-r slide" role="complementary" aria-label="Хранилище метрик" style={{width:420}}>
   <div className="dh"><h2>Хранилище метрик</h2><span className={'tag'+(o.metrics_configured?' g':'')}>{o.metrics_configured?'подключено':'не настроено'}</span><button className="x" aria-label="Закрыть" onClick={()=>setSide('')}>×</button></div>
   {o.metrics_configured?<div className="card"><div className="kv2 bare pad13"><div><span className="muted">Адрес</span><span>{o.metrics_host}</span></div>{st?.size_bytes!=null?<div><span className="muted">Занято</span><span>{gb(st.size_bytes)}</span></div>:null}{st?.retention?<div><span className="muted">Хранение</span><span>{retention(st.retention)}</span></div>:null}</div></div>
    :<div className="card"><div className="pad13" style={{lineHeight:1.6}}>Без хранилища метрик нет графиков, загрузки ЦП, памяти и дисков и тревог по ним. Доступность ping/TCP работает и без него.<ol style={{margin:'8px 0 0',paddingLeft:18}}><li>На сервере центра установите VictoriaMetrics (служба на 127.0.0.1:8428).</li><li>В настройках центра server.json укажите <code>"metrics_url": "http://127.0.0.1:8428"</code>.</li><li>Перезапустите службу центра.</li></ol></div></div>}
  </div>:null}
  {side==='agents'&&o&&silent?<SilentPanel o={o} onClose={()=>setSide('')} onOpenAsset={onOpenAsset} onOpenHosts={onOpenHosts} onCheck={()=>setK(x=>x+1)}/>:null}
 </>;
}

const probeWho:Record<MonitoringSettings['probe_min_criticality'],string>={any:'все хосты с адресом',low:'хосты систем: критичность низкая и выше',medium:'хосты систем: средняя и выше',high:'хосты систем: высокая и выше',critical:'хосты систем: критичная'};
function ProbePanel({s,csrf,onExpired,onClose,onDone}:{s:MonitoringSettings;csrf:string;onExpired:()=>void;onClose:()=>void;onDone:()=>void}){
 const [on,setOn]=useState(s.probe_enabled),[who,setWho]=useState(s.probe_min_criticality),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const save=()=>{setBusy(true);setErr(null);api.saveMonitoringSettings(csrf,{...s,probe_enabled:on,probe_min_criticality:who}).then(onDone).catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 return <div className="side-r slide" role="complementary" aria-label="Проверка доступности" style={{width:420}}>
  <div className="dh"><h2>Доступность ping / TCP</h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">раз в минуту с коллектора площадки</div>
  <div className="card"><div className="frm">
   <div className="chk-line"><Cb on={on} label="Проверять доступность" onChange={setOn}/> Проверять доступность</div>
   <div><div className="lbl">Проверяемые хосты</div><Drop variant="inp" block aria="Проверяемые хосты" disabled={!on} label={probeWho[who]} value={who} options={Object.entries(probeWho) as [typeof who,string][]} onChange={setWho}/></div>
  </div></div>
  <Err e={err}/>
  <Acts items={[{label:'Сохранить',primary:true,disabled:busy,run:save},{label:'Отмена',run:onClose}]}/>
 </div>;
}

function SilentPanel({o,onClose,onOpenAsset,onOpenHosts,onCheck}:{o:MonitoringOverview;onClose:()=>void;onOpenAsset:(uid:string)=>void;onOpenHosts:(f:HostsInit)=>void;onCheck:()=>void}){
 const [all,setAll]=useState(false);
 const ag=o.agents,silent=ag.silent??0;
 const list=all?ag.items:ag.items.slice(0,3);
 const more=silent-list.length;
 return <div className="side-r slide" role="complementary" aria-label="Молчащие агенты" style={{width:440}}>
  <div className="dh"><h2>Агенты · молчат {n(silent)} <span className="tag m">нет метрик</span></h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">нет метрик дольше 10 мин</div>
  <div className="card" style={{overflow:'hidden'}}><table className="panel-table"><tbody>
   {list.map(x=><tr key={x.asset_uid}><td><button className="a" onClick={()=>onOpenAsset(x.asset_uid)}>{x.name||x.asset_uid.slice(0,8)}</button></td><td>{x.site_name??'—'}</td><td>{since(x.last_metric_at??x.last_contact_at)||'нет данных'}</td></tr>)}
   {more>0?<tr><td colSpan={3} style={{textAlign:"left"}}>{!all&&ag.items.length>list.length?<button className="a muted" onClick={()=>setAll(true)}>ещё {n(more)}</button>:<span className="muted">ещё {n(more)}</span>}</td></tr>:null}
  </tbody></table></div>
  <div className="card" style={{overflow:'hidden'}}><table className="panel-table"><tbody>
   <tr><td>Связь с центром есть</td><td className="muted">{n(ag.contact)} · служба метрик остановлена</td></tr>
   <tr><td>Связи нет</td><td className="muted">{n(ag.no_contact)}</td></tr>
  </tbody></table></div>
  <div className="toolbar"><button className="btn p" disabled={!ag.items.length} onClick={()=>onOpenHosts({filter:{asset:ag.items.map(x=>x.asset_uid).join(',')},labels:{asset:'молчащие агенты · '+n(ag.items.length)}})}>Показать в «Хостах»</button><button className="btn" onClick={onCheck}>Проверить</button></div>
 </div>;
}

const scopeText=(t:Threshold)=>t.scope_kind==='default'?'по умолчанию':objKind[t.scope_kind].toLowerCase()+' «'+(t.scope_name??'?')+'»';
type ThrPick={t:Threshold|null};

function MonRules({data,csrf,onExpired,onChanged}:{data:ThrData;csrf:string;onExpired:()=>void;onChanged:()=>void}){
 const [pick,setPick]=useState<ThrPick|null>(null),[saved,setSaved]=useState('');
 const tfs=useFilter('monitoring.thresholds');
 const tviews:FView<Threshold>[]=[['all','Все правила',null],['default','По умолчанию',t=>t.scope_kind==='default'],['override','Переопределения',t=>t.scope_kind!=='default'],['changed','Изменённые',t=>!t.built_in]];
 const tdefs:FDef<Threshold>[]=[{key:'scope',label:'Область',get:t=>t.scope_kind,name:v=>v==='default'?'по умолчанию':objKind[v as WindowObject['kind']].toLowerCase()},{key:'metric',label:'Метрика',get:t=>t.metric,name:v=>metricName[v as AlarmMetric]??v}];
 const tr=useRows(data?.items??[],tfs,tviews,tdefs,t=>metricName[t.metric]+' '+scopeText(t));
 const key=(t:Threshold)=>t.metric+'|'+t.scope_kind+'|'+(t.scope_id??'');
 return <>
  <div className="body"><div className="content">
   {saved?<p className="ok-t" role="status">{saved}</p>:null}
   <FilterBar fs={tfs} views={tr.views} fields={tr.fields} placeholder="Метрика, система, компонент, метка, хост" aria="Поиск порогов" total={tr.shown.length} extra={<button className="btn" onClick={()=>{setSaved('');setPick({t:null})}}>+ Порог</button>}/>
   <div className="card" style={{overflow:'hidden'}}><table className="panel-table thr-table"><thead><tr><th>Метрика</th><th>Область</th><th>Предупреждение</th><th>Авария</th></tr></thead><tbody>
    {!data?<tr className="empty-row"><td colSpan={4}>Загрузка…</td></tr>:!tr.shown.length?<tr className="empty-row"><td colSpan={4}>Совпадений нет — измените представление, поиск или фильтры</td></tr>:null}
    {tr.shown.map((t,i)=>{const sel=!!pick?.t&&key(pick.t)===key(t);return <tr key={(t.rule_id??'builtin')+i} className={'click'+(sel?' sel':'')} aria-selected={sel} onClick={()=>{setSaved('');setPick(sel?null:{t})}}>
     <td>{metricName[t.metric]}</td><td>{scopeText(t)}{t.scope_kind==='default'&&!t.built_in?<span className="muted"> · изменено</span>:null}</td><td className="amber-text">{thresholdText(t,'warn')}</td><td className="problem-text">{thresholdText(t,'crit')}</td></tr>})}
   </tbody></table></div>
  </div></div>
  {pick?<ThrPanel key={pick.t?key(pick.t):'new'} t={pick.t} csrf={csrf} onExpired={onExpired} onClose={()=>setPick(null)} onDone={msg=>{setPick(null);setSaved(msg);onChanged()}}/>:null}
 </>;
}

const holdOpts:[string,string][]=[['0','сразу'],['1','1 мин'],['3','3 мин'],['5','5 мин'],['10','10 мин'],['15','15 мин'],['30','30 мин'],['60','60 мин']];
const holdName=(m:number)=>m?m+' мин':'сразу';

function ThrPanel({t,csrf,onExpired,onClose,onDone}:{t:Threshold|null;csrf:string;onExpired:()=>void;onClose:()=>void;onDone:(msg:string)=>void}){
 const [metric,setMetric]=useState<AlarmMetric>(t?.metric??'cpu_pct'),[obj,setObj]=useState<WindowObject|null>(t&&t.scope_kind!=='default'?{kind:t.scope_kind,id:t.scope_id!,name:t.scope_name??'?'}:null),[all,setAll]=useState(t?.scope_kind==='default'),[adding,setAdding]=useState(false);
 const [warn,setWarn]=useState(t?.warn_value==null?'':String(t.warn_value)),[crit,setCrit]=useState(t?.crit_value==null?'':String(t.crit_value)),[hold,setHold]=useState(String(t?.crit_minutes??15)),[warnHold,setWarnHold]=useState(String(t?.warn_minutes??t?.crit_minutes??15));
 const [busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const [hosts]=useLoad(()=>obj?.kind==='component'||obj?.kind==='label'?api.hosts({[obj.kind]:obj.id,limit:100}).catch(()=>null):Promise.resolve(null),[obj?.kind,obj?.id],onExpired);
 const state=metric==='service_down'||metric==='unreachable';
 const title=metricName[metric]+' · '+(all?'по умолчанию':obj?.name??'новый порог');
 const sub=all?'все хосты, для которых нет своего порога':[obj?objKind[obj.kind].toLowerCase():'выберите, для кого действует порог',hosts?hosts.total+' '+plural(hosts.total,'хост','хоста','хостов'):''].filter(Boolean).join(' · ');
 const run=(p:Promise<unknown>,msg:string)=>{setBusy(true);setErr(null);p.then(()=>onDone(msg)).catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 // №250: у предупреждения и аварии свой срок срабатывания
 const save=()=>{const h=Number(hold)||0,wh=Number(warnHold)||0;run(api.saveThreshold(csrf,{metric,scope_kind:all?'default':obj!.kind,scope_id:all?null:obj!.id,warn_value:state?null:num(warn),warn_minutes:state?0:wh,crit_value:state?1:num(crit),crit_minutes:h}),'Порог сохранён.')};
 const pct=(v:string,set:(x:string)=>void,aria:string)=><span className="inp pfx"><span className="muted">&gt;</span><input aria-label={aria} type="number" min={0} max={100} value={v} onChange={e=>set(e.target.value)}/><span className="muted">%</span></span>;
 return <div className="side-r slide" role="complementary" aria-label={'Порог '+title} style={{width:420}}>
  <div className="dh"><h2>{title}</h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{sub}</div>
  <div className="card"><div className="frm">
   {!t?<div><div className="lbl">Метрика</div><Drop variant="inp" block aria="Метрика" label={metricName[metric]} value={metric} options={(Object.keys(metricName) as AlarmMetric[]).map(m=>[m,metricName[m]] as [AlarmMetric,string])} onChange={setMetric}/></div>:null}
   <div><div className="lbl">Область</div>
    {!t?<div className="seg" role="radiogroup" aria-label="Область"><button role="radio" aria-checked={!all} className={all?'':'on'} onClick={()=>setAll(false)}>Объект</button><button role="radio" aria-checked={all} className={all?'on':''} onClick={()=>setAll(true)}>По умолчанию</button></div>:null}
    {all?t?<span className="chip on">по умолчанию</span>:null:<div className="toolbar" style={{gap:6,flexWrap:'wrap',marginTop:t?0:8}}>
     {obj?<span className="chip on">{objKind[obj.kind]}: {obj.name}{!t?<button className="chip-x" aria-label={'Убрать '+obj.name} onClick={()=>setObj(null)}>×</button>:null}</span>
      :<div className="drop" style={{display:'block'}}><button type="button" className="chip d" aria-expanded={adding} onClick={()=>setAdding(!adding)}>+ Объект</button>{adding?<ObjectPicker first="system" onExpired={onExpired} onClose={()=>setAdding(false)} onPick={o=>{setObj(o);setAdding(false)}}/>:null}</div>}</div>}
    <p className="muted" style={{margin:'6px 0 0',fontSize:12.5}}>Действует самый точный: хост → компонент → метка → среда → система → стойка → площадка → по умолчанию.</p></div>
   {!state?<div className="two"><div><div className="lbl">Предупреждение</div>{pct(warn,setWarn,'Предупреждение, %')}</div><div><div className="lbl">Авария</div>{pct(crit,setCrit,'Авария, %')}</div></div>
    :<div><div className="lbl">Авария</div><div className="inp">{metric==='service_down'?'служба остановлена':'нет ответа'}</div></div>}
   {!state?<div className="two"><div><div className="lbl">Срабатывает через</div><Drop variant="inp" block aria="Предупреждение срабатывает через" label={holdName(Number(warnHold))} value={warnHold} options={holdOpts} onChange={setWarnHold}/></div><div><div className="lbl">Срабатывает через</div><Drop variant="inp" block aria="Авария срабатывает через" label={holdName(Number(hold))} value={hold} options={holdOpts} onChange={setHold}/></div></div>
    :<div><div className="lbl">Срабатывает через</div><Drop variant="inp" block aria="Срабатывает через" label={holdName(Number(hold))} value={hold} options={holdOpts} onChange={setHold}/></div>}
  </div></div>
  <Err e={err}/>
  <Acts items={[{label:'Сохранить',primary:true,disabled:busy||!all&&!obj,run:save},{label:'Отмена',run:onClose},
   !!t?.rule_id&&{label:t.scope_kind==='default'?'Вернуть встроенный':'Убрать переопределение',disabled:busy,run:()=>run(api.retireThreshold(t.rule_id!,csrf),t.scope_kind==='default'?'Порог возвращён к встроенному.':'Переопределение убрано.')}]}/>
 </div>;
}

// ——— «Тревога → инцидент» (№268): список правил, сверху вниз, первое подошедшее берёт тревогу
const sevWord:Record<IncidentRule['severity'],string>={crit:'только авария',warn:'предупреждение и авария'};
const minCrit:Record<IncidentRule['min_criticality'],string>={any:'любая, и хосты вне систем',low:'низкая и выше',medium:'средняя и выше',high:'высокая и выше',critical:'критичная'};
const closeWord:Record<IncidentRule['on_close'],string>={none:'ничего не делать',comment:'написать комментарий',resolve:'решить, когда закрылась последняя'};
const level=['','1 — высокое','2 — среднее','3 — низкое'];
const mins=(m:number)=>!m?'сразу':m<60?m+' мин':m%1440===0?m/1440+' дн':m%60===0?m/60+' ч':m+' мин';
const opts=(list:number[],cur:number,name:(m:number)=>string=mins):[string,string][]=>[...new Set([...list,cur])].sort((a,b)=>a-b).map(m=>[String(m),name(m)]);
function ruleWhen(r:IncidentRule){
 return [r.severity==='crit'?'авария':'предупреждение или авария',r.metrics.length?r.metrics.map(m=>metricName[m]).join(', '):'любая метрика',r.objects.length?r.objects.map(o=>o.name).join(', '):'',r.min_criticality!=='any'?'критичность системы: '+minCrit[r.min_criticality]:'',r.hold_minutes?'длится '+mins(r.hold_minutes):''].filter(Boolean).join(' · ');
}
function ruleThen(r:IncidentRule){
 return ['инцидент, влияние '+r.impact+' / срочность '+r.urgency,r.assignee==='system'?'ответственному за систему':r.assignee==='subject'?r.subject_name??'исполнитель':'',r.merge_minutes?'один на систему за '+mins(r.merge_minutes):'на каждую тревогу'].filter(Boolean).join(' · ');
}
const newRule:IncidentRule={rule_id:'',name:'',enabled:true,severity:'crit',metrics:[],min_criticality:'any',objects:[],hold_minutes:5,impact:2,urgency:2,merge_minutes:60,during_maintenance:false,on_close:'comment',assignee:'none',subject_id:null,subject_name:null,incidents_30d:0,revision:null};

function MonIncident({csrf,onExpired,onGo}:{csrf:string;onExpired:()=>void;onGo:MonGo}){
 const [n,setN]=useState(0),[pick,setPick]=useState<IncidentRule|null>(null),[saved,setSaved]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const [list,lerr]=useLoad(()=>api.incidentRules(),[n],onExpired);
 const [hooks]=useLoad(()=>api.webhooks().catch(()=>null),[],onExpired);
 const alarmHooks=(hooks?.items??[]).filter(h=>h.active&&h.event_types.some(t=>String(t).startsWith('alarm')));
 const run=(p:Promise<unknown>,msg:string)=>{setBusy(true);setError(null);setSaved('');p.then(()=>{setSaved(msg);setN(x=>x+1)}).catch(e=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 const items=list?.items??[];
 const move=(i:number,d:number)=>{const ids=items.map(r=>r.rule_id);[ids[i],ids[i+d]]=[ids[i+d],ids[i]];run(api.orderIncidentRules(csrf,ids),'Порядок сохранён.')};
 return <>
  <div className="body"><div className="content">
   <Err e={error??lerr}/>{saved?<p className="ok-t" role="status">{saved}</p>:null}
   <div className="toolbar"><span className="muted" style={{flex:1}}>Правила проверяются сверху вниз; тревогу берёт первое подошедшее.</span><button className="btn" onClick={()=>{setSaved('');setPick({...newRule})}}>+ Правило</button></div>
   <div className="card" style={{overflow:'hidden'}}><table className="panel-table rule-table" aria-label="Правила инцидентов"><thead><tr><th style={{width:70}}>Вкл.</th><th>Правило</th><th>Условия</th><th>Действия</th><th style={{textAlign:'right'}}>За 30 дн</th><th style={{width:90}}>Порядок</th></tr></thead><tbody>
    {!list?<tr className="empty-row"><td colSpan={6}>Загрузка…</td></tr>:!items.length?<tr className="empty-row"><td colSpan={6}>Правил нет — инциденты по тревогам не создаются. «+ Правило» добавит первое.</td></tr>:null}
    {items.map((r,i)=>{const sel=pick?.rule_id===r.rule_id;return <tr key={r.rule_id} className={'click'+(sel?' sel':'')+(r.enabled?'':' muted')} aria-selected={sel} onClick={()=>{setSaved('');setPick(sel?null:r)}}>
     <td><Cb on={r.enabled} label={(r.enabled?'Выключить':'Включить')+' правило «'+r.name+'»'} onChange={v=>{if(!busy){setPick(null);run(api.saveIncidentRule(csrf,{...r,enabled:v}),v?'Правило включено.':'Правило выключено.')}}}/></td>
     <td><b>{r.name}</b></td><td className="wrap">{ruleWhen(r)}</td><td className="wrap">{ruleThen(r)}</td><td className="num">{r.incidents_30d}</td>
     <td onClick={e=>e.stopPropagation()}><button className="btn s" aria-label={'Поднять «'+r.name+'»'} disabled={busy||!i} onClick={()=>move(i,-1)}>↑</button> <button className="btn s" aria-label={'Опустить «'+r.name+'»'} disabled={busy||i===items.length-1} onClick={()=>move(i,1)}>↓</button></td></tr>})}
   </tbody></table></div>
   <section className="card"><h3>Уведомления о тревогах<span className="sp"/><button className="a" onClick={()=>onGo('hooks')}>Настроить в «Интеграциях»</button></h3><div className="pad13" style={{fontSize:13.5,lineHeight:1.7}}>{alarmHooks.length?alarmHooks.map(h=>{const c=h.event_types.filter(t=>String(t).startsWith('alarm')).length;return <div key={h.subscription_id}><button className="a" onClick={()=>onGo('hooks')}>{new URL(h.url).host}</button> — {c} {plural(c,'событие','события','событий')} тревог</div>}):<span className="muted">Никто не получает события тревог: добавьте подписку, чтобы отправлять их в свою систему.</span>}</div></section>
  </div></div>
  {pick?<RulePanel key={pick.rule_id||'new'} rule={pick} csrf={csrf} onExpired={onExpired} onClose={()=>setPick(null)} onDone={msg=>{setPick(null);setSaved(msg);setN(x=>x+1)}}/>:null}
 </>;
}

function RulePanel({rule,csrf,onExpired,onClose,onDone}:{rule:IncidentRule;csrf:string;onExpired:()=>void;onClose:()=>void;onDone:(msg:string)=>void}){
 const [r,setR]=useState(rule),[adding,setAdding]=useState(false),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const [subs]=useLoad(()=>api.subjects(),[],onExpired);
 const set=(p:Partial<IncidentRule>)=>setR(o=>({...o,...p}));
 const run=(p:Promise<unknown>,msg:string)=>{setBusy(true);setErr(null);p.then(()=>onDone(msg)).catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 const title=rule.rule_id?rule.name:'Новое правило';
 const F=({label,children}:{label:string;children:React.ReactNode})=><div><div className="lbl">{label}</div>{children}</div>;
 const drop=<K extends 'severity'|'min_criticality'|'on_close'>(k:K,label:string,names:Record<IncidentRule[K],string>)=>F({label,children:<Drop variant="inp" block aria={label} label={names[r[k]]} value={r[k]} options={Object.entries(names) as [IncidentRule[K],string][]} onChange={v=>set({[k]:v} as Partial<IncidentRule>)}/>});
 const numDrop=(k:'hold_minutes'|'merge_minutes'|'impact'|'urgency',label:string,list:number[],name:(m:number)=>string)=>F({label,children:<Drop variant="inp" block aria={label} label={name(r[k])} value={String(r[k])} options={opts(list,r[k],name)} onChange={v=>set({[k]:Number(v)})}/>});
 const who=r.assignee==='subject'?r.subject_id??'':r.assignee;
 return <div className="side-r slide" role="complementary" aria-label={title} style={{width:460}}>
  <div className="dh"><h2>{title}</h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="card"><div className="frm">
   <div><div className="lbl">Название</div><input className="inp" aria-label="Название правила" maxLength={128} value={r.name} placeholder="Например: диски серверов БД" onChange={e=>set({name:e.target.value})} style={{width:'100%'}}/></div>
  </div></div>
  <div className="card"><h3>Условия</h3><div className="frm">
   {drop('severity','Тревога',sevWord)}
   <div><div className="lbl">Метрики{r.metrics.length?'':' · любые'}</div><div className="toolbar" style={{gap:6,flexWrap:'wrap'}}>{(Object.keys(metricName) as AlarmMetric[]).map(m=>{const on=r.metrics.includes(m);return <button key={m} type="button" className={'chip'+(on?' on':'')} aria-pressed={on} onClick={()=>set({metrics:on?r.metrics.filter(x=>x!==m):[...r.metrics,m]})}>{metricName[m]}</button>})}</div></div>
   {drop('min_criticality','Критичность системы',minCrit)}
   <div><div className="lbl">Область действия{r.objects.length?'':' · на всех хостах'}</div><ObjectChips objects={r.objects} onChange={objects=>set({objects})} adding={adding} setAdding={setAdding} onExpired={onExpired}/></div>
   {numDrop('hold_minutes','Длительность тревоги, не меньше',[0,1,3,5,10,15,30,60,240],mins)}
   <div className="chk-line"><Cb on={r.during_maintenance} label="Создавать и во время обслуживания" onChange={v=>set({during_maintenance:v})}/> Создавать и во время обслуживания</div>
  </div></div>
  <div className="card"><h3>Действия</h3><div className="frm">
   <div className="two">{numDrop('impact','Влияние',[1,2,3],m=>level[m])}{numDrop('urgency','Срочность',[1,2,3],m=>['','1 — высокая','2 — средняя','3 — низкая'][m])}</div>
   <div><div className="lbl">Исполнитель</div><Drop variant="inp" block aria="Исполнитель" label={r.assignee==='none'?'не назначать':r.assignee==='system'?'ответственному за систему':(subs?.items.find(x=>x.subject_id===r.subject_id)?.name??r.subject_name??'исполнитель')} value={who} options={[['none','не назначать'],['system','ответственному за систему'],...(subs?.items??[]).map(x=>[x.subject_id,(x.kind==='team'?'команда ':'')+x.name] as [string,string])]} onChange={v=>set(v==='none'||v==='system'?{assignee:v,subject_id:null}:{assignee:'subject',subject_id:v})}/></div>
   {numDrop('merge_minutes','Один инцидент на систему',[0,30,60,240,1440,10080],m=>m?'за '+mins(m):'нет, на каждую тревогу свой')}
   {drop('on_close','После закрытия тревоги',closeWord)}
  </div></div>
  <Err e={err}/>
  <Acts items={[{label:'Сохранить',primary:true,disabled:busy||!r.name.trim(),run:()=>run(api.saveIncidentRule(csrf,r),'Правило сохранено.')},{label:'Отмена',run:onClose},
   !!rule.rule_id&&{label:'Удалить',disabled:busy,run:()=>{if(window.confirm('Удалить правило «'+rule.name+'»? Созданные инциденты останутся.'))run(api.retireIncidentRule(rule.rule_id,csrf),'Правило удалено.')}}]}/>
 </div>;
}

// ObjectChips — выбранные объекты и «+ Объект» (окна, правила)
function ObjectChips({objects,onChange,adding,setAdding,onExpired}:{objects:WindowObject[];onChange:(v:WindowObject[])=>void;adding:boolean;setAdding:(v:boolean)=>void;onExpired:()=>void}){
 return <div className="toolbar" style={{gap:6,flexWrap:'wrap'}}>
  {objects.map(o=><span key={o.kind+o.id} className="chip on">{objKind[o.kind]}: {o.name}<button className="chip-x" aria-label={'Убрать '+o.name} onClick={()=>onChange(objects.filter(x=>!(x.kind===o.kind&&x.id===o.id)))}>×</button></span>)}
  {objects.length<50?<div className="drop" style={{display:'block'}}><button type="button" className="chip d" aria-expanded={adding} onClick={()=>setAdding(!adding)}>+ Объект</button>
   {adding?<ObjectPicker onExpired={onExpired} onClose={()=>setAdding(false)} onPick={o=>{if(!objects.some(x=>x.kind===o.kind&&x.id===o.id))onChange([...objects,o]);setAdding(false)}}/>:null}</div>:null}
 </div>;
}

// ——— «Тишина и обслуживание» (макет 60)
const p2=(v:number)=>String(v).padStart(2,'0');
const dm=(d:Date)=>p2(d.getDate())+'.'+p2(d.getMonth()+1);
const tm=(d:Date)=>p2(d.getHours())+':'+p2(d.getMinutes());
const weekday=['каждое воскресенье','каждый понедельник','каждый вторник','каждую среду','каждый четверг','каждую пятницу','каждую субботу'];
export function windowPeriod(w:MonitoringWindow){
 const a=new Date(w.starts_at),b=new Date(w.ends_at);
 if(w.repeat==='daily')return (a.getHours()<6||a.getHours()>=22?'каждую ночь ':'каждый день ')+tm(a)+'–'+tm(b);
 if(w.repeat==='weekly')return weekday[a.getDay()]+' '+tm(a)+'–'+tm(b);
 if(w.state==='active'&&a.getTime()<=Date.now())return 'до '+dm(b)+' · '+tm(b);
 return b.getTime()-a.getTime()<=86400000?dm(a)+' · '+tm(a)+'–'+tm(b):dm(a)+' · '+tm(a)+' – '+dm(b)+' · '+tm(b);
}
const repeatName:Record<MonitoringWindow['repeat'],string>={once:'разово',daily:'ежедневно',weekly:'еженедельно'};
const winKind:Record<MonitoringWindow['kind'],string>={maintenance:'обслуживание',silence:'тишина'};
const winState:Record<MonitoringWindow['state'],string>={active:'действует',planned:'запланировано',ended:'завершено'};
const objKind:Record<WindowObject['kind'],string>={site:'Площадка',rack:'Стойка',system:'Система',environment:'Среда',component:'Компонент',label:'Метка',host:'Хост'};

function MonWindows({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 const [n,setN]=useState(0),[pick,setPick]=useState<MonitoringWindow|'new'|null>(null),[saved,setSaved]=useState('');
 const [list,err]=useLoad(()=>api.monitoringWindows(),[n],onExpired);
 const fs=useFilter('monitoring.windows');
 const views:FView<MonitoringWindow>[]=[['all','Все окна',null],['active','Действуют',w=>w.state==='active'],['planned','Запланированы',w=>w.state==='planned'],['ended','Завершённые',w=>w.state==='ended']];
 const defs:FDef<MonitoringWindow>[]=[{key:'state',label:'Состояние',get:w=>w.state,name:v=>winState[v as MonitoringWindow['state']]??v},{key:'kind',label:'Вид',get:w=>w.kind,name:v=>winKind[v as MonitoringWindow['kind']]??v},{key:'repeat',label:'Повтор',get:w=>w.repeat,name:v=>repeatName[v as MonitoringWindow['repeat']]??v}];
 const rows=useRows(list?.items??[],fs,views,defs,w=>w.objects.map(o=>o.name).join(' ')+' '+w.author);
 const kpi=(v:string,val:number|undefined,label:string)=><button className={'kpi'+(fs.view===v?' on':'')} aria-pressed={fs.view===v} onClick={()=>fs.setView(fs.view===v?'all':v)}><b>{val??'…'}</b>{label}</button>;
 const pickId=pick&&pick!=='new'?pick.window_id:null;
 return <>
  <div className="kpis" role="toolbar" aria-label="Сводка окон">
   {kpi('active',list?.active,plural(list?.active??0,'действует','действуют','действуют'))}
   {kpi('planned',list?.planned,'запланировано')}
   <span className="kpi"><b>{list?.suppressed_7d??'…'}</b>{plural(list?.suppressed_7d??0,'тревога подавлена','тревоги подавлено','тревог подавлено')} за 7 дн</span>
  </div>
  <div className="body"><div className="content">
   <Err e={err}/>{saved?<p className="ok-t" role="status">{saved}</p>:null}
   <FilterBar fs={fs} views={rows.views} fields={rows.fields} placeholder="Объект, автор" aria="Поиск окон" total={rows.shown.length} extra={<button className="btn" onClick={()=>{setSaved('');setPick('new')}}>+ Окно</button>}/>
   <div className="card" style={{overflow:'hidden'}}><table className="panel-table win-table" aria-label="Окна тишины и обслуживания"><thead><tr><th>Объекты</th><th>Вид</th><th>Период</th><th>Повтор</th><th>Автор</th></tr></thead><tbody>
    {!list?<tr className="empty-row"><td colSpan={5}>Загрузка…</td></tr>:!rows.shown.length?<tr className="empty-row"><td colSpan={5}>{list.items.length?'Совпадений нет — измените представление, поиск или фильтры':'Окон нет: «+ Окно» — обслуживание (тревоги не открываются) или тишина (без уведомлений)'}</td></tr>:null}
    {rows.shown.map(w=><tr key={w.window_id!} className={'click'+(pickId===w.window_id?' sel':'')+(w.state==='ended'?' muted':'')} aria-selected={pickId===w.window_id} onClick={()=>{setSaved('');setPick(pickId===w.window_id?null:w)}}>
     <td>{w.objects.map(o=>o.name).join(' · ')}</td><td><span className="tag">{winKind[w.kind]}</span></td><td>{windowPeriod(w)}</td><td>{repeatName[w.repeat]}</td><td>{w.author}</td></tr>)}
   </tbody></table></div>
  </div></div>
  {pick?<WindowPanel key={pickId??'new'} w={pick==='new'?null:pick} csrf={csrf} onExpired={onExpired} onClose={()=>setPick(null)} onDone={msg=>{setPick(null);setSaved(msg);setN(x=>x+1)}}/>:null}
 </>;
}

export const localInput=(d:Date)=>d.getFullYear()+'-'+p2(d.getMonth()+1)+'-'+p2(d.getDate())+'T'+p2(d.getHours())+':'+p2(d.getMinutes());
function nextHour(h:number){const d=new Date();d.setMinutes(0,0,0);d.setHours(d.getHours()+h);return d}

function WindowPanel({w,csrf,onExpired,onClose,onDone}:{w:MonitoringWindow|null;csrf:string;onExpired:()=>void;onClose:()=>void;onDone:(msg:string)=>void}){
 const [kind,setKind]=useState<MonitoringWindow['kind']>(w?.kind??'maintenance'),[objects,setObjects]=useState<WindowObject[]>(w?.objects??[]);
 const [start,setStart]=useState(localInput(w?new Date(w.starts_at):new Date())),[end,setEnd]=useState(localInput(w?new Date(w.ends_at):nextHour(2))),[repeat,setRepeat]=useState<MonitoringWindow['repeat']>(w?.repeat??'once');
 const [adding,setAdding]=useState(false),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 const run=(p:Promise<unknown>,msg:string)=>{setBusy(true);setErr(null);p.then(()=>onDone(msg)).catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 const save=()=>{const a=new Date(start),b=new Date(end);if(isNaN(a.getTime())||isNaN(b.getTime())){setErr(new Error('Укажите начало и конец окна'));return}
  run(api.saveWindow(csrf,{window_id:w?.window_id??null,kind,objects,starts_at:a.toISOString(),ends_at:b.toISOString(),repeat,state:w?.state??'planned',author:w?.author??'',suppressed_7d:w?.suppressed_7d??0,revision:w?.revision??null}),'Окно сохранено.')};
 const title=w?(w.kind==='maintenance'?'Окно обслуживания':'Окно тишины'):'Новое окно';
 return <div className="side-r slide" role="complementary" aria-label={title} style={{width:420}}>
  <div className="dh"><h2>{title}</h2>{w?<span className={'tag'+(w.state==='active'?' y':'')}>{winState[w.state]}</span>:null}<button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{kind==='maintenance'?'тревоги не открываются, инциденты не создаются':'тревоги открываются заглушёнными, без уведомлений'}</div>
  <div className="card"><div className="frm">
   <div><div className="lbl">Вид</div><div className="seg" role="radiogroup" aria-label="Вид окна">{([['maintenance','Обслуживание'],['silence','Тишина']] as [MonitoringWindow['kind'],string][]).map(([k,l])=><button key={k} role="radio" aria-checked={kind===k} className={kind===k?'on':''} onClick={()=>setKind(k)}>{l}</button>)}</div></div>
   <div><div className="lbl">Объекты</div><ObjectChips objects={objects} onChange={setObjects} adding={adding} setAdding={setAdding} onExpired={onExpired}/></div>
   <div className="two"><div><div className="lbl">Начало</div><input className="inp" type="datetime-local" aria-label="Начало" value={start} onChange={e=>setStart(e.target.value)} style={{width:'100%'}}/></div>
    <div><div className="lbl">Конец</div><input className="inp" type="datetime-local" aria-label="Конец" value={end} onChange={e=>setEnd(e.target.value)} style={{width:'100%'}}/></div></div>
   <div><div className="lbl">Повтор</div><Drop variant="inp" block aria="Повтор" label={repeatName[repeat]} value={repeat} options={[['once','разово'],['daily','ежедневно'],['weekly','еженедельно']]} onChange={setRepeat}/></div>
  </div></div>
  <Err e={err}/>
  <Acts items={[{label:'Сохранить',primary:true,disabled:busy||!objects.length,run:save},{label:'Отмена',run:onClose},
   !!w?.window_id&&{label:'Снять',disabled:busy,run:()=>{if(window.confirm('Снять окно? Его тревоги снова станут активными.'))run(api.retireWindow(w.window_id!,csrf),'Окно снято: тревоги снова активны.')}}]}/>
 </div>;
}

// ObjectPicker — выбор объекта окна: площадка, стойка, система, компонент, метка, хост.
type PickKind=WindowObject['kind'];
export function ObjectPicker({onPick,onClose,onExpired,first='site',kinds=['site','rack','system','component','label','host']}:{first?:PickKind;kinds?:PickKind[];onPick:(o:WindowObject,system?:string)=>void;onClose:()=>void;onExpired:()=>void}){
 const [kind,setKind]=useState<WindowObject['kind']>(first),[q,setQ]=useState('');
 const ql=q.trim().toLowerCase(),has=(s:string)=>!ql||s.toLowerCase().includes(ql);
 const [opts,err]=useLoad<(WindowObject&{system?:string})[]>(async()=>{
  if(kind==='site')return (await c58.sites()).items.filter(x=>has(x.name)).map(x=>({kind,id:x.site_id,name:x.name}));
  if(kind==='rack')return (await api.infraTree('',false)).items.filter(x=>x.kind==='rack'&&x.object_id&&has(x.name)).map(x=>({kind,id:x.object_id!,name:x.name}));
  if(kind==='system')return (await api.rsmSystems({q:ql||undefined,limit:50})).items.map(x=>({kind,id:x.service_uid,name:x.name}));
  if(kind==='component')return (await api.rsmComponents(ql,0)).items.map(x=>({kind,id:x.component_id,system:x.service_uid,name:x.system_name+' › '+x.name+(x.environment_name?' ('+x.environment_name+')':'')}));
  if(kind==='label')return (await api.labels()).items.filter((x:Label)=>has(x.name)).map((x:Label)=>({kind,id:x.label_id,name:x.name}));
  return (await api.hosts({q:ql||undefined,limit:100})).items.map(x=>({kind,id:x.asset_uid,name:x.name}));
 },[kind,ql],onExpired);
 // №249: выбор объекта — в потоке панели, по её ширине (абсолютный выезжал вправо за край)
 return <div className="pop" role="dialog" aria-label="Выбор объекта" style={{position:'static',width:'100%',marginTop:8,boxSizing:'border-box'}}>
  <div className="seg" role="radiogroup" aria-label="Вид объекта" style={{flexWrap:'wrap'}}>{kinds.map(k=><button key={k} role="radio" aria-checked={kind===k} className={kind===k?'on':''} onClick={()=>setKind(k)}>{objKind[k]}</button>)}</div>
  <input className="inp" autoFocus style={{width:'100%',margin:'8px 0'}} aria-label="Поиск объекта" placeholder="Название" value={q} onChange={e=>setQ(e.target.value)} onKeyDown={e=>{if(e.key==='Escape')onClose()}}/>
  <Err e={err}/>
  <div className="pick-list">{!opts?<p className="muted">Загрузка…</p>:!opts.length?<p className="muted">Ничего не найдено</p>:opts.slice(0,30).map(o=><button key={o.id} className="menu-item" onClick={()=>onPick({kind:o.kind,id:o.id,name:o.name},o.system)}>{o.name}</button>)}</div>
 </div>;
}
