import {FilterBar,filterRows,useFilter,useRows,type FDef,type FField} from './filters';
import {useAnnouncements} from './announce';
import {createContext,useContext,useEffect,useMemo,useState,type ReactNode} from 'react';
import {api,ApiError,errorMessage,type Alarm,type HostMetrics,type InfraCard,type InfraNode,type RSMColor,type RSMNodeSummary,type RSMSummaryKind,type RSMOverview,type RSMReason,type RSMSystemDetail,type RSMSystemState} from './api';
import {reasonText} from './rsm';
import type {HostsInit} from './hosts';
import {useLoad} from './ui';
import {Acts,Drop,n,plural,since,seen} from './mk';
import {InfraAxis as InfraManage,infraKindName} from './infra';

// Итоговые макеты 01 «Состояние» (ось «Системы»: площадка → система → среда → компонент → хост → метрика; справа —
// метрика с графиком и порогом, «Создать инцидент», «Открыть хост», «Заглушить на 1 ч») и 02 «Состояние · Ось:
// Инфраструктура» (помещение → стойка → устройство; справа — стойка по юнитам, «Влияние при отключении», «Сейчас»).
// Цвет — из РСМ (актуальность, присутствие, эталон, конфликты) и тревог мониторинга (C55).

const dotBg:Record<RSMColor,string>={red:'var(--bad)',yellow:'#D4A019',green:'var(--ok)',grey:'#A9B3C1'};
const Dot=({c}:{c:RSMColor})=><span className="dot" style={{background:dotBg[c]}}/>;
const critWord:Record<string,string>={unknown:'не задана',low:'низкая',medium:'средняя',high:'высокая',critical:'критичная'};
const colorTag:Record<RSMColor,[string,string]>={red:['m','авария'],yellow:['y','внимание'],green:['g','норма'],grey:['','нет данных']};
const hostsN=(v:number)=>n(v)+' '+plural(v,'хост','хоста','хостов');
const rank:Record<RSMColor,number>={grey:0,green:1,yellow:2,red:3};
type Counts={green:number;yellow:number;red:number;grey:number};
const colorOf=(c:Counts):RSMColor=>c.red?'red':c.yellow?'yellow':c.green?'green':'grey';

type Step={level:string;name:string;color:RSMColor;id?:string};
type MetricSel={metric:string;label:string;title:string;value:number|null;series:[number,number|null][];alarm:Alarm|null;host:string};
type Scope={kind:RSMSummaryKind;id:string;site?:string};
type Sel={key:string;path:Step[];reasons:RSMReason[];asset_uid?:string;service_uid?:string;component_id?:string;metric?:MetricSel;scope?:Scope;sub?:string};
const Ctx=createContext<{sel:Sel|null;pick:(s:Sel)=>void;onlyBad:boolean;dirs?:Map<string,string>}>({sel:null,pick:()=>{},onlyBad:true});
const keyOf=(p:Step[])=>p.map(x=>x.level+':'+x.name).join('/');

// Строка дерева: «−/+ ● уровень  Имя  пояснение» (макет 01, одна колонка «Объект»)
function TRow({depth,level,color,name,sub,step,trail,extra,children,load,tone,startOpen}:{depth:number;level:string;color:RSMColor;name:string;sub?:string;step?:Step;trail:Step[];extra?:Omit<Sel,'key'|'path'>;children?:ReactNode;load?:()=>void;tone?:string;startOpen?:boolean}){
 const [open,setOpen]=useState(!!startOpen);
 const {sel,pick}=useContext(Ctx);
 const path=[...trail,step??{level,name,color}];const key=keyOf(path)+(extra?.metric?':'+extra.metric.metric+extra.metric.label:'');
 useEffect(()=>{if(open)load?.()},[open]);
 const can=children!==undefined||!!load;
 return <><tr className={'click'+(sel?.key===key?' sel':'')+(tone?' '+tone:'')} onClick={e=>{if((e.target as HTMLElement).closest('.tg'))return;pick({key,path,reasons:[],...extra})}}>
  <td><span className="st-row" style={{paddingLeft:depth*27}}>
   <span className="tg-w">{can?<button className="tg" aria-expanded={open} aria-label={(open?'Свернуть ':'Развернуть ')+level+' '+name} onClick={()=>setOpen(!open)}>{open?'−':'+'}</button>:null}</span>
   <Dot c={color}/><span className="lv">{level}</span><b>{name}</b>{sub?<span className="t2"> {sub}</span>:null}</span></td></tr>
  {open?children:null}</>;
}

// «+ ● хосты  21 в норме» — зелёные одной строкой в режиме «Только не зелёные»
function GreenGroup({depth,level,count,names,children}:{depth:number;level:string;count:number;names?:string;children:ReactNode}){
 const [open,setOpen]=useState(false);
 if(!count)return null;
 return <><tr><td><span className="st-row" style={{paddingLeft:depth*27}}><span className="tg-w"><button className="tg" aria-expanded={open} aria-label={'Развернуть '+level+' в норме'} onClick={()=>setOpen(!open)}>{open?'−':'+'}</button></span>
  <Dot c="green"/><span className="lv">{level}</span><b>{names!==undefined?'ещё '+n(count)+' в норме':n(count)+' в норме'}</b>{names?<span className="t2"> {names}</span>:null}</span></td></tr>{open?children:null}</>;
}

type Nav={onOpenSystem:(uid:string)=>void;onOpenComponent:(id:string,sys:string)=>void;onOpenAsset:(uid:string)=>void;onExpired:()=>void};

const metricTitle:Record<string,string>={cpu_pct:'CPU, загрузка',memory_pct:'Память',disk_used_pct:'Диск'};
function metricRows(m:HostMetrics,alarms:Alarm[]){
 const out:{metric:string;label:string;title:string;value:number|null;series:[number,number|null][];alarm:Alarm|null;color:RSMColor}[]=[];
 for(const s of m.series){
  if(!metricTitle[s.metric]||(s.stat!=='value'&&s.stat!=='avg'))continue;
  if(out.some(x=>x.metric===s.metric&&x.label===s.label))continue;
  const last=[...s.points].reverse().find(p=>p[1]!=null);
  const alarm=alarms.find(a=>a.metric===s.metric&&(s.metric!=='disk_used_pct'||!a.label||a.label===s.label))??null;
  const title=s.metric==='disk_used_pct'?'Диск '+(s.label||'')+', заполнено':metricTitle[s.metric];
  out.push({metric:s.metric,label:s.label,title,value:last?.[1]??null,series:s.points,alarm,color:alarm?(alarm.severity==='crit'?'red':'yellow'):'green'});
 }
 return out.sort((a,b)=>rank[b.color]-rank[a.color]);
}

function HostNode({h,depth,trail,sys,comp,nav}:{h:{asset_uid:string;name:string;ip:string;color:RSMColor;reasons:RSMReason[]};depth:number;trail:Step[];sys:string;comp:string;nav:Nav}){
 const [m,setM]=useState<HostMetrics|null>(null),[al,setAl]=useState<Alarm[]>([]),[err,setErr]=useState<unknown>(null);
 const load=()=>{if(m)return;Promise.all([api.hostMetrics(h.asset_uid,'1h'),api.alarms({asset:h.asset_uid,state:'open',limit:50})]).then(([x,a])=>{setM(x);setAl(a.items)}).catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)nav.onExpired()})};
 const step:Step={level:'хост',name:h.name,color:h.color};
 const rows=m&&m.configured?metricRows(m,al):[];
 return <TRow depth={depth} level="хост" color={h.color} name={h.name} sub={h.ip} trail={trail} load={load} extra={{reasons:h.reasons,asset_uid:h.asset_uid,service_uid:sys,component_id:comp}}>
  {err?<tr><td><div className="err">{errorMessage(err)}</div></td></tr>:!m?<tr><td className="t2" style={{paddingLeft:(depth+1)*27+40}}>Загрузка…</td></tr>
   :rows.length?rows.map(r=><TRow key={r.metric+r.label} depth={depth+1} level="метрика" color={r.color} name={r.title} sub={r.value==null?'нет данных':Math.round(r.value)+' %'} trail={[...trail,step]} tone={r.color==='red'?'bad':undefined}
     extra={{reasons:[],asset_uid:h.asset_uid,service_uid:sys,metric:{metric:r.metric,label:r.label,title:r.title,value:r.value,series:r.series,alarm:r.alarm,host:h.name}}}/>)
   :h.reasons.length?h.reasons.map((r,i)=><TRow key={i} depth={depth+1} level="показатель" color={h.color} name={reasonText(r)} trail={[...trail,step]} extra={{reasons:[r],asset_uid:h.asset_uid,service_uid:sys}}/>)
   :<tr><td className="t2" style={{paddingLeft:(depth+1)*27+40}}>{m.configured?'Метрик нет':'Мониторинг хоста не настроен — цвет из инвентаризации'}</td></tr>}
 </TRow>;
}

function ComponentHosts({id,sys,depth,site,trail,nav}:{id:string;sys:string;depth:number;site?:string;trail:Step[];nav:Nav}){
 const {onlyBad}=useContext(Ctx);
 const [card,err]=useLoad(()=>api.rsmComponentCard(id,{site}),[id,site],nav.onExpired);
 if(err)return <tr><td><div className="err">{errorMessage(err)}</div></td></tr>;
 if(!card)return <tr><td className="t2" style={{paddingLeft:depth*27+40}}>Загрузка…</td></tr>;
 const bad=card.hosts.filter(h=>h.color!=='green'),good=card.hosts.filter(h=>h.color==='green');
 const node=(h:typeof card.hosts[number])=><HostNode key={h.asset_uid} h={h} depth={depth} trail={trail} sys={sys} comp={id} nav={nav}/>;
 return <>{(onlyBad?bad:card.hosts).map(node)}
  {onlyBad?<GreenGroup depth={depth} level="хосты" count={good.length}>{good.map(node)}</GreenGroup>:null}
  {card.matched>card.hosts.length?<tr><td className="t2" style={{paddingLeft:depth*27+40}}>Показаны {card.hosts.length} из {n(card.matched)} — все в карточке компонента</td></tr>:null}</>;
}

function SystemNode({s,color,depth,trail,site,counts,nav}:{s:RSMSystemState;color:RSMColor;depth:number;trail:Step[];site?:string;counts?:Counts;nav:Nav}){
 const {onlyBad,dirs}=useContext(Ctx);const dirName=s.direction_uid?dirs?.get(s.direction_uid):undefined;
 const [d,setD]=useState<RSMSystemDetail|null>(null),[err,setErr]=useState<unknown>(null);
 const load=()=>{if(!d)api.rsmSystem(s.service_uid).then(setD).catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)nav.onExpired()})};
 const step:Step={level:'система',name:s.name,color};
 return <TRow depth={depth} level="система" color={color} name={s.name} sub={'критичность '+(critWord[s.criticality]??s.criticality)+(counts?' · '+hostsN(counts.green+counts.yellow+counts.red+counts.grey):'')} trail={trail} load={load} extra={{reasons:s.state.reasons,service_uid:s.service_uid,scope:{kind:'system',id:s.service_uid,site},sub:'система'+(dirName?' · '+dirName:'')}}>
  {err?<tr><td><div className="err">{errorMessage(err)}</div></td></tr>:!d?<tr><td className="t2" style={{paddingLeft:(depth+1)*27+40}}>Загрузка…</td></tr>:<>
   {d.environments.map(e=>{const ec=e.state?.color??'grey';if(onlyBad&&ec==='green'&&!d.environments.every(x=>(x.state?.color??'grey')==='green'))return null;const es:Step={level:'среда',name:e.name,color:ec};
    return <TRow key={e.environment_id} depth={depth+1} level="среда" color={ec} name={e.name} sub={e.state?hostsN(e.state.hosts):''} trail={[...trail,step]} startOpen={ec!=='green'} extra={{reasons:e.state?.reasons??[],service_uid:s.service_uid,scope:{kind:'environment',id:e.environment_id,site},sub:'среда · '+s.name}}>
     {e.components.filter(c=>!onlyBad||(c.state?.color??'grey')!=='green'||e.components.every(x=>(x.state?.color??'grey')==='green')).map(c=>{const cc=c.state?.color??'grey';
      return <TRow key={c.component_id} depth={depth+2} level="компонент" color={cc} name={c.name} sub={c.state?hostsN(c.state.hosts):''} trail={[...trail,step,es]} startOpen={cc!=='green'} extra={{reasons:c.state?.reasons??[],service_uid:s.service_uid,component_id:c.component_id,scope:{kind:'component',id:c.component_id,site},sub:'компонент · '+s.name+' · '+e.name}}>
       <ComponentHosts id={c.component_id} sys={s.service_uid} depth={depth+3} site={site} trail={[...trail,step,es,{level:'компонент',name:c.name,color:cc}]} nav={nav}/></TRow>})}
     {onlyBad?<GreenGroup depth={depth+2} level="компоненты" count={e.components.filter(c=>(c.state?.color??'grey')==='green').length&&!e.components.every(x=>(x.state?.color??'grey')==='green')?e.components.filter(c=>(c.state?.color??'grey')==='green').length:0}>
      {e.components.filter(c=>(c.state?.color??'grey')==='green').map(c=><TRow key={c.component_id} depth={depth+2} level="компонент" color="green" name={c.name} sub={c.state?hostsN(c.state.hosts):''} trail={[...trail,step,es]} extra={{reasons:[],service_uid:s.service_uid,component_id:c.component_id,scope:{kind:'component',id:c.component_id,site},sub:'компонент · '+s.name+' · '+e.name}}>
       <ComponentHosts id={c.component_id} sys={s.service_uid} depth={depth+3} site={site} trail={[...trail,step,es,{level:'компонент',name:c.name,color:'green'}]} nav={nav}/></TRow>)}</GreenGroup>:null}
    </TRow>})}
   {onlyBad?<GreenGroup depth={depth+1} level="среды" count={d.environments.some(x=>(x.state?.color??'grey')!=='green')?d.environments.filter(x=>(x.state?.color??'grey')==='green').length:0}>
    {d.environments.filter(x=>(x.state?.color??'grey')==='green').map(e=><TRow key={e.environment_id} depth={depth+1} level="среда" color="green" name={e.name} sub={e.state?hostsN(e.state.hosts):''} trail={[...trail,step]} extra={{reasons:[],service_uid:s.service_uid,scope:{kind:'environment',id:e.environment_id,site},sub:'среда · '+s.name}}/>)}</GreenGroup>:null}
  </>}
 </TRow>;
}

// Правая панель: метрика (график и порог) или узел дерева (причины, путь цвета, действия)
function Spark({points,limit}:{points:[number,number|null][];limit:number|null}){
 const pts=points.filter(p=>p[1]!=null) as [number,number][];
 if(pts.length<2)return <p className="t2">Ряд за час пуст — данные появятся после следующего опроса.</p>;
 const W=520,H=150,x0=pts[0][0],x1=pts[pts.length-1][0],max=Math.max(100,...pts.map(p=>p[1]));
 const X=(t:number)=>(t-x0)/(x1-x0||1)*W,Y=(v:number)=>H-v/max*H;
 return <svg viewBox={`0 0 ${W} ${H}`} className="spark" role="img" aria-label="График за последний час">
  {limit!=null?<line x1={0} x2={W} y1={Y(limit)} y2={Y(limit)} stroke="#C4251A" strokeDasharray="6 5" strokeWidth={1.5}/>:null}
  <polyline fill="none" stroke="#1F2E48" strokeWidth={1.8} points={pts.map(p=>X(p[0]).toFixed(1)+','+Y(p[1]).toFixed(1)).join(' ')}/></svg>;
}

// Итоговый макет 57: сводка выбранного узла — полоса цветов хостов, актуальность, тревоги, эталон, расхождения,
// три худших хоста по ЦП/памяти/диску; «Карточка системы» (или компонента), «Хосты · N», в «⋯» — «Тревоги».
const pct=(v:number|null,l:string)=>v==null?<span className="t2">—</span>:<span className={l==='crit'?'bad-t':l==='warn'?'warn-t':''}>{Math.round(v)} %</span>;
// №246: «Хосты · N» открывает «Хосты» с фильтром узла (направления в фильтрах «Хостов» нет — без фильтра)
function hostsOf(sel:Sel,scope:Scope):HostsInit{
 const f:HostsInit={filter:{},labels:{}},at=(lv:string)=>sel.path.find(s=>s.level===lv)?.name;
 const site=scope.kind==='site'?scope.id:sel.path.find(s=>s.level==='площадка')?.id; // №269: scope.site — имя площадки, фильтру нужен id
 if(site){f.filter.site=site;const nm=at('площадка');if(nm)f.labels.site=nm}
 const sys=scope.kind==='system'?scope.id:scope.kind==='environment'||scope.kind==='component'?sel.service_uid:undefined;
 if(sys){f.filter.system=sys;const nm=at('система');if(nm)f.labels.system=nm}
 if(scope.kind==='component')f.filter.component=sel.path[sel.path.length-1].name;
 return f}
function SummarySide({sel,scope,nav,onClose,onOpenAlarms,onOpenReconcile,onOpenHosts}:{sel:Sel;scope:Scope;nav:Nav;onClose:()=>void;onOpenAlarms?:()=>void;onOpenReconcile?:()=>void;onOpenHosts?:(f:HostsInit)=>void}){
 const [x,err]=useLoad<RSMNodeSummary>(()=>api.rsmSummary(scope.kind,scope.id,scope.site),[scope.kind,scope.id,scope.site??''],nav.onExpired);
 const me=sel.path[sel.path.length-1];
 const seg=(v:number,c:string)=>v&&x?.hosts?<span style={{flex:v,background:c}}/>:null;
 return <div className="side-r slide sm-side" role="complementary" aria-label={'Сводка: '+me.level+' '+me.name} style={{width:440}}>
  <div className="dh"><h2 className="sm-h">{me.name} {/* №247: значок — цвет узла по правилам РСМ, как у точки в дереве; худшие хосты видны в полосе */}<span className={'tag '+colorTag[me.color][0]}>{colorTag[me.color][1]}</span></h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{sel.sub??me.level}{x?' · '+hostsN(x.hosts):''}</div>
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:!x?<p className="t2">Загрузка…</p>:<>
   <div className="card sm-card">
    <div className="sm-bar" aria-hidden="true">{x.hosts?<>{seg(x.green,'var(--ok)')}{seg(x.yellow,'#D4A019')}{seg(x.red,'var(--bad)')}{seg(x.grey,'#A9B3C1')}</>:<span style={{flex:1,background:'#E3E8EF'}}/>}</div>
    <div className="sm-leg"><span><Dot c="green"/>{n(x.green)} норма</span><span><Dot c="yellow"/>{n(x.yellow)} предупреждение</span><span><Dot c="red"/>{n(x.red)} авария</span>{x.grey?<span><Dot c="grey"/>{n(x.grey)} нет данных</span>:null}</div>
    <div className="lst big">
     <div><span>Актуальность</span><b>{x.hosts?Math.round(x.fresh/x.hosts*100)+' %'+(x.stale?' · '+n(x.stale)+' '+plural(x.stale,'устарел','устарели','устарели'):''):'хостов нет'}</b></div>
     <div><span>Тревоги</span>{x.alarms&&onOpenAlarms?<button className="a" onClick={onOpenAlarms}>{n(x.alarms)} {plural(x.alarms,'открыта','открыты','открыто')}{x.alarms_crit?' · '+n(x.alarms_crit)+' '+plural(x.alarms_crit,'авария','аварии','аварий'):''}</button>:<b>{x.alarms?n(x.alarms)+' открыто':'нет'}</b>}</div>
     <div><span>Не по эталону</span><b>{x.baseline?hostsN(x.baseline):'нет'}</b></div>
     <div><span>Расхождения</span>{x.conflicts&&onOpenReconcile?<button className="a" onClick={onOpenReconcile}>{n(x.conflicts)} в «Сверке»</button>:<b>{x.conflicts?n(x.conflicts):'нет'}</b>}</div>
    </div>
   </div>
   {x.worst.length?<div className="card"><div className="sm-wh"><h3>Худшие хосты</h3><span className="t2">ЦП · память · диск</span></div><table className="sm-worst"><tbody>
    {x.worst.map(w=><tr key={w.asset_uid}><td><Dot c={w.color}/><button className="a" onClick={()=>nav.onOpenAsset(w.asset_uid)}>{w.name}</button></td><td>{pct(w.cpu,w.cpu_level)}</td><td>{pct(w.memory,w.memory_level)}</td><td>{pct(w.disk,w.disk_level)}</td></tr>)}
   </tbody></table></div>:null}
  </>}
  <Acts items={[scope.kind==='component'&&!!sel.service_uid?{label:'Карточка компонента',primary:true,run:()=>nav.onOpenComponent(scope.id,sel.service_uid!)}
    :sel.service_uid?{label:'Карточка системы',primary:true,run:()=>nav.onOpenSystem(sel.service_uid!)}:null,
   !!onOpenHosts&&{label:'Хосты'+(x?' · '+n(x.hosts):''),run:()=>onOpenHosts(hostsOf(sel,scope))},
   !!onOpenAlarms&&{label:'Тревоги',run:onOpenAlarms}]}/>
 </div>;
}

function Side({sel,company,csrf,canWrite,nav,onClose,onRules}:{sel:Sel;company:RSMColor;csrf:string;canWrite:boolean;nav:Nav;onClose:()=>void;onRules?:()=>void}){
 const [note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[busy,setBusy]=useState(false);
 useEffect(()=>{setNote('');setErr(null)},[sel.key]);
 const me=sel.path[sel.path.length-1],system=sel.path.find(x=>x.level==='система');
 const fail=(e:unknown)=>{setErr(e);if(e instanceof ApiError&&e.status===401)nav.onExpired()};
 const m=sel.metric;
 const title=m?m.title+' · '+m.host:'Состояние: '+(system?system.name+' — ':'')+me.name+(sel.reasons.length?' ('+reasonText(sel.reasons[0])+')':'');
 async function incident(){setBusy(true);setErr(null);try{const t=await api.createTicket(csrf,{kind:'incident',title,description:'Создано из раздела «Состояние». Путь: '+sel.path.map(x=>x.level+' '+x.name).join(' → ')+(m?.alarm?'\nТревога: '+m.alarm.rule:'')+(sel.reasons.length?'\nПричины: '+sel.reasons.map(reasonText).join('; '):''),
  impact:me.color==='red'?1:2,urgency:me.color==='red'?1:2,...(sel.service_uid?{service_uid:sel.service_uid}:{}),...(sel.asset_uid?{asset_uid:sel.asset_uid}:{})});setNote('Инцидент '+t.number+' создан')}catch(e){fail(e)}finally{setBusy(false)}}
 async function silence(){if(!m?.alarm)return;setBusy(true);setErr(null);try{await api.alarmSilence(m.alarm.alarm_id,csrf,m.alarm.revision,60);setNote('Тревога заглушена на 1 ч')}catch(e){fail(e)}finally{setBusy(false)}}
 async function collect(){if(!sel.asset_uid)return;setBusy(true);try{const r=await api.assetCollect(sel.asset_uid,csrf);setNote(r.auto_targets?'Заведена цель сбора — сбор начнётся в течение минуты':r.requested?'Сбор запрошен':r.agents?'У хоста агент — соберёт по расписанию':r.auto_missing?.length?'Нет учётки сбора для хоста в области коллектора':'У хоста нет цели сбора')}catch(e){fail(e)}finally{setBusy(false)}}
 const limit=m?.alarm?Number((/> ([\d.,]+) %/.exec(m.alarm.rule)?.[1]??'').replace(',','.'))||null:null;
 const mins=m?.alarm?/дольше (\d+) мин/.exec(m.alarm.rule)?.[1]:null;
 const chain:{c:RSMColor;text:string}[]=[];
 for(let i=sel.path.length-1;i>0;i--){const a=sel.path[i],b=sel.path[i-1];chain.push({c:b.color,text:a.level+' '+a.name+' → '+b.level+' '+b.name})}
 if(sel.path.length)chain.push({c:company,text:sel.path[0].level+' '+sel.path[0].name+' → компания'});
 return <div className="side-r slide" role="complementary" aria-label={m?'Метрика '+m.title:me.level+' '+me.name} style={{width:440}}>
  <div className="dh"><h2 style={{fontSize:16}}>{m?m.title.replace(', загрузка','').replace(', заполнено','')+' · '+m.host:me.level+' · '+me.name}</h2>{m&&onRules?<button className="a" style={{marginLeft:'auto'}} onClick={onRules}>правило</button>:null}<button className="x" style={m&&onRules?{marginLeft:10}:undefined} aria-label="Закрыть" onClick={onClose}>×</button></div>
  {m?<>
   <div className="st-big"><b className={m.alarm?.severity==='crit'?'bad-t':m.alarm?'warn-t':''}>{m.value==null?'—':Math.round(m.value)+' %'}</b>{m.alarm?<span> выше порога{limit!=null?' '+limit+' %':''} уже {since(m.alarm.opened_at)}</span>:<span className="t2"> в норме</span>}</div>
   <Spark points={m.series} limit={limit}/>
   <p className="t2">{m.alarm?'Порог '+(limit!=null?limit+' %':'')+(mins?' дольше '+mins+' мин':'')+' · источник — агент':'Тревоги по метрике нет · источник — агент'}</p>
  </>:<>
   <div className="sub"><span className={'tag '+colorTag[me.color][0]}>{colorTag[me.color][1]}</span>{sel.path.length>1?' '+sel.path.slice(0,-1).map(x=>x.name).join(' · '):''}</div>
   {sel.reasons.length?<div className="card"><h3>Причины цвета</h3><div className="lst">{sel.reasons.map((r,i)=><div key={i}><span><Dot c={me.color}/>{reasonText(r)}</span></div>)}</div></div>:me.color!=='green'?<p className="t2">Цвет поднимается от дочерних — раскройте строку.</p>:null}
   {chain.length?<div className="card"><h3>Распространение состояния</h3><div className="lst">{chain.map((x,i)=><div key={i}><span><Dot c={x.c}/>{x.text}</span></div>)}</div></div>:null}
  </>}
  {note?<div className="note" role="status">{note}</div>:null}{err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <Acts items={[canWrite&&me.color!=='green'&&!!(sel.service_uid||sel.asset_uid)&&{label:'Создать инцидент',primary:true,disabled:busy,run:()=>void incident()},
   !!sel.asset_uid&&{label:'Открыть хост',run:()=>nav.onOpenAsset(sel.asset_uid!)},
   canWrite&&!!m?.alarm&&{label:'Заглушить на 1 ч',disabled:busy,run:()=>void silence()},
   !m&&!!sel.component_id&&!!sel.service_uid&&{label:'Карточка компонента',run:()=>nav.onOpenComponent(sel.component_id!,sel.service_uid!)},
   !m&&!!sel.service_uid&&!sel.component_id&&!sel.asset_uid&&{label:'Карточка системы',run:()=>nav.onOpenSystem(sel.service_uid!)},
   !m&&canWrite&&!!sel.asset_uid&&{label:'Собрать сейчас',disabled:busy,run:()=>void collect()}]}/>
 </div>;
}

type Slice='site'|'direction';
export function HealthScreen({csrf,canWrite,onOpenSystem,onOpenComponent,onOpenAsset,onExpired,onOpenRules,onOpenAlarms,onOpenReconcile,onOpenHosts}:{csrf:string;canWrite:boolean;onOpenRules?:()=>void;onOpenAlarms?:()=>void;onOpenReconcile?:()=>void;onOpenHosts?:(f:HostsInit)=>void}&Nav){
 const nav:Nav={onOpenSystem,onOpenComponent,onOpenAsset,onExpired};
 const ann=useAnnouncements({csrf,canWrite,onExpired});
 const [axis,setAxis]=useState<'systems'|'infra'>('systems'),[sel,setSel]=useState<Sel|null>(null);
 // Шаблон 19: «Представление» — только не зелёные / все; чипы — разрез, критичность, направление, цвет.
 const fs=useFilter('state','bad'),onlyBad=fs.view!=='all',slice:Slice=fs.vals.slice==='direction'?'direction':'site',q=fs.q;
 const [ov]=useLoad<RSMOverview>(()=>api.rsmOverview(),[],onExpired);
 const [systems,setSystems]=useState<RSMSystemState[]|null>(null);
 useEffect(()=>{let live=true;(async()=>{const all:RSMSystemState[]=[];for(let off=0;off<10000;off+=500){const p=await api.rsmSystems({limit:500,offset:off});all.push(...p.items);if(p.next_offset==null)break}if(live)setSystems(all)})().catch(e=>{if(e instanceof ApiError&&e.status===401)onExpired()});return()=>{live=false}},[]);
 const [sites,sitesErr]=useLoad(()=>api.rsmSiteHealth(),[],onExpired);
 useEffect(()=>setSel(null),[slice,axis]);
 const company:RSMColor=ov?.state?.color??'grey';
 const dirMap=useMemo(()=>new Map((ov?.directions??[]).map(d=>[d.direction_uid,d.name])),[ov]);
 const byUid=useMemo(()=>new Map((systems??[]).map(s=>[s.service_uid,s])),[systems]);
 const ql=q.trim().toLowerCase();
 const critOf=(s:RSMSystemState)=>s.criticality==='high'||s.criticality==='critical'?'high':'low';
 const sdefs:FDef<RSMSystemState>[]=[{key:'crit',label:'Критичность',get:critOf,name:v=>v==='high'?'высокая и выше':'ниже высокой'},{key:'dir',label:'Направление',get:x=>x.direction_uid||'-',name:v=>v==='-'?'без направления':(ov?.directions??[]).find(d=>d.direction_uid===v)?.name??v},
  {key:'color',label:'Цвет',get:x=>x.state.color,name:v=>({green:'зелёный',yellow:'жёлтый',red:'красный',grey:'нет данных'} as Record<string,string>)[v]??v}];
 const sr=useRows(systems??[],{...fs,q:''},[['all','Все',null],['bad','Только не зелёные',x=>x.state.color!=='green']],sdefs,()=>'');
 const crit=!!fs.vals.crit||!!fs.vals.dir||!!fs.vals.color;
 const okSet=useMemo(()=>new Set(filterRows(systems??[],{...fs,q:''},[],sdefs,()=>'').map(x=>x.service_uid)),[systems,fs.vals,ov]);
 const okSys=(s:RSMSystemState)=>(!ql||s.name.toLowerCase().includes(ql))&&okSet.has(s.service_uid);
 const fields:FField[]=[{key:'slice',label:'Разрез',options:[['site','по площадкам'],['direction','по направлениям']]},...sr.fields];
 // №78/№90: на площадке система не «краснее», чем по правилам РСМ
 const capped=(s:RSMSystemState,c?:Counts):RSMColor=>{const own=c?colorOf(c):s.state.color;return c&&own!=='grey'&&rank[own]>rank[s.state.color]&&s.state.color!=='grey'?s.state.color:own};
 const siteRows=(sites?.items??[]).map(st=>{const list=st.systems.map(x=>({x,full:byUid.get(x.service_uid)})).filter(v=>v.full&&okSys(v.full)) as {x:typeof st.systems[number];full:RSMSystemState}[];
  const colors=list.map(v=>capped(v.full,v.x));const color:RSMColor=colors.length?colors.reduce((a,b)=>rank[b]>rank[a]?b:a,'grey' as RSMColor):colorOf(st);return {st,list,color}}).filter(v=>!ql&&!crit||v.list.length);
 const badSites=siteRows.filter(v=>v.color!=='green'),goodSites=siteRows.filter(v=>v.color==='green');
 // №278: пустая площадка (ни хостов, ни систем) — «нет данных», а не «не в норме»
 const notOk=badSites.filter(v=>v.st.hosts||v.st.systems.length).length;
 const critAll=(systems??[]).filter(s=>critOf(s)==='high'),critBad=critAll.filter(s=>s.state.color!=='green').length;
 const sysList=(list:{full:RSMSystemState;color:RSMColor;counts?:Counts}[],depth:number,trail:Step[],site?:string)=>{
  const bad=list.filter(v=>v.color!=='green'),good=list.filter(v=>v.color==='green');
  const node=(v:typeof list[number])=><SystemNode key={v.full.service_uid+(site??'')} s={v.full} color={v.color} depth={depth} trail={trail} site={site} counts={v.counts} nav={nav}/>;
  return <>{(onlyBad?bad:list).map(node)}{onlyBad?<GreenGroup depth={depth} level="системы" count={good.length}>{good.map(node)}</GreenGroup>:null}</>};
 const siteNode=(v:typeof siteRows[number],i:number)=>{const step:Step={level:'площадка',name:v.st.name,color:v.color,id:v.st.site_id};
  return <TRow key={v.st.site_id} depth={0} level="площадка" color={v.color} name={v.st.name} sub={hostsN(v.st.hosts)+' · '+n(v.st.systems.length)+' '+plural(v.st.systems.length,'система','системы','систем')} trail={[]} startOpen={i===0&&v.color!=='green'} extra={{reasons:[],scope:{kind:'site',id:v.st.site_id},sub:'площадка · '+n(v.st.systems.length)+' '+plural(v.st.systems.length,'система','системы','систем')}}>
   {sysList(v.list.map(x=>({full:x.full,color:capped(x.full,x.x),counts:x.x})),1,[step],v.st.name)}</TRow>};
 const dirRows=(ov?.directions??[]).map(d=>{const list=(systems??[]).filter(x=>x.direction_uid===d.direction_uid&&okSys(x));if((ql||crit)&&!list.length)return null;const color=d.state?.color??'grey';const step:Step={level:'направление',name:d.name,color};
  return <TRow key={d.direction_uid} depth={0} level="направление" color={color} name={d.name} sub={n(list.length)+' '+plural(list.length,'система','системы','систем')} trail={[]} extra={{reasons:d.state?.reasons??[],scope:{kind:'direction',id:d.direction_uid},sub:'направление · '+n(list.length)+' '+plural(list.length,'система','системы','систем')}}>{sysList(list.map(s=>({full:s,color:s.state.color})),1,[step])}</TRow>});
 const noDir=(systems??[]).filter(x=>!x.direction_uid&&okSys(x));
 const head=company==='red'?'авария':company==='yellow'?'внимание':company==='green'?'всё в норме':'нет данных';
 const cnt={green:0,yellow:0,red:0,grey:0} as Counts;for(const s of systems??[])cnt[s.state.color]++;
 const axisSeg=<div className="seg dark" role="group" aria-label="Ось"><button className={axis==='systems'?'on':''} aria-pressed={axis==='systems'} onClick={()=>setAxis('systems')}>Ось: Системы</button><button className={axis==='infra'?'on':''} aria-pressed={axis==='infra'} onClick={()=>setAxis('infra')}>Ось: Инфраструктура</button></div>;
 return <Ctx.Provider value={{sel,pick:v=>{ann.close();setSel(v)},onlyBad,dirs:dirMap}}><div className="mk state">
  {axis==='systems'?<div className="hdr" style={{paddingBottom:12}}>
   <h1><span className="st-sun" style={{background:dotBg[company]}}/> Компания: {head} <span className="t2" style={{fontSize:14,fontWeight:400,fontFamily:'Inter,sans-serif'}}>не в норме: площадок {n(notOk)} из {n(siteRows.length)}, критичных систем {n(critBad)} из {n(critAll.length)}</span><span className="acts">{axisSeg}</span></h1>
  </div>:<div className="hdr" style={{paddingBottom:0}}><h1>Состояние<span className="acts">{axisSeg}</span></h1>
   <div className="kpis" style={{padding:'4px 0 0',border:0}}><span className="kpi"><b>{n(cnt.green)}</b>систем в норме</span><span className="kpi w"><b>{n(cnt.yellow)}</b>с предупреждением</span><span className="kpi m"><b>{n(cnt.red)}</b>в аварии</span></div></div>}
  {axis==='infra'?<InfraAxis csrf={csrf} canWrite={canWrite} nav={nav} onOpenSystems={()=>setAxis('systems')} onOpenAlarms={onOpenAlarms}/>:<div className="body"><div className="content">
   {ann.strips}
   <FilterBar fs={fs} views={sr.views} fields={fields} placeholder="Система, хост, метрика" aria="Поиск в дереве состояния" action={ann.button}/>
   {sitesErr?<div className="err" role="alert">{errorMessage(sitesErr)}</div>:null}
   <div className="card" style={{overflow:'hidden'}}><table className="st-table"><thead><tr><th>Объект</th></tr></thead><tbody>
    {slice==='site'?<>{(onlyBad?badSites:siteRows).map(siteNode)}{onlyBad?<GreenGroup depth={0} level="площадки" count={goodSites.length} names={goodSites.map(v=>v.st.name).join(', ')}>{goodSites.map(siteNode)}</GreenGroup>:null}</>
     :<>{dirRows}{noDir.length?<TRow depth={0} level="направление" color={noDir.reduce((a,s)=>rank[s.state.color]>rank[a]?s.state.color:a,'grey' as RSMColor)} name="Без направления" sub={n(noDir.length)+' '+plural(noDir.length,'система','системы','систем')} trail={[]} extra={{reasons:[],scope:{kind:'direction',id:''},sub:'направление · '+n(noDir.length)+' '+plural(noDir.length,'система','системы','систем')}}>{sysList(noDir.map(s=>({full:s,color:s.state.color})),1,[{level:'направление',name:'Без направления',color:'grey'}])}</TRow>:null}</>}
    {systems&&!systems.length?<tr className="empty-row"><td>Систем пока нет — заведите первую в «Системах»</td></tr>:null}
    {systems&&slice==='site'&&sites&&!siteRows.length&&systems.length?<tr className="empty-row"><td>{ql||crit?'По фильтру ничего нет':'Площадок с системами нет'}</td></tr>:null}
    {onlyBad&&slice==='site'&&sites&&siteRows.length&&!badSites.length?<tr className="empty-row"><td>Всё в норме — выберите «Представление: Все», чтобы раскрыть дерево</td></tr>:null}
   </tbody></table></div>
  </div>{ann.panel??(sel?.scope&&!sel.metric&&!sel.asset_uid?<SummarySide key={sel.key} sel={sel} scope={sel.scope} nav={nav} onClose={()=>setSel(null)} onOpenAlarms={onOpenAlarms} onOpenReconcile={onOpenReconcile} onOpenHosts={onOpenHosts}/>:sel?<Side sel={sel} company={company} csrf={csrf} canWrite={canWrite} nav={nav} onClose={()=>setSel(null)} onRules={onOpenRules}/>:null)}</div>}
 </div></Ctx.Provider>;
}

// Макет 02: ось «Инфраструктура» — помещение → стойка → устройство; справа — стойка по юнитам
const infraReason=(x:InfraNode)=>[x.units?x.units:'',x.detail,x.counts?.rack?n(x.counts.rack)+' '+plural(x.counts.rack,'стойка','стойки','стоек'):'',x.counts?.host?hostsN(x.counts.host):'',x.counts?.vm?n(x.counts.vm)+' ВМ':''].filter(Boolean).join(' · ');
function InfraAxis({csrf,canWrite,nav,onOpenSystems,onOpenAlarms}:{csrf:string;canWrite:boolean;nav:Nav;onOpenSystems:()=>void;onOpenAlarms?:()=>void}){
 const [site,setSite]=useState(''),[onlyBad,setOnlyBad]=useState(true),[sel,setSel]=useState<string|null>(null),[closed,setClosed]=useState<Record<number,boolean>>({}),[manage,setManage]=useState(false);
 const [tree,terr]=useLoad(()=>api.infraTree(site,onlyBad),[site,onlyBad,manage],nav.onExpired);
 const items=tree?.items??[];
 const visible:boolean[]=[];const stack:number[]=[];
 items.forEach((x,i)=>{while(stack.length&&items[stack[stack.length-1]].depth>=x.depth)stack.pop();visible[i]=!stack.some(j=>closed[j]);stack.push(i)});
 const hasKids=(i:number)=>i+1<items.length&&items[i+1].depth>items[i].depth;
 const siteName=tree?.sites.find(s=>s.site_id===site)?.name;
 if(manage)return <div className="body"><div className="content"><div className="toolbar"><button className="a" onClick={()=>setManage(false)}>← К дереву инфраструктуры</button></div><div className="legacy"><InfraManage csrf={csrf} canWrite={canWrite} onOpenAsset={nav.onOpenAsset} onExpired={nav.onExpired}/></div></div></div>;
 return <div className="body"><div className="content">
  <div className="toolbar">
   <Drop aria="Разрез инфраструктуры" label="Площадка → помещение → стойка → устройство" value="rack" options={[['rack','Площадка → помещение → стойка → устройство']]} onChange={()=>{}}/>
   <Drop aria="Показывать" label={'Показывать: '+(onlyBad?'только не зелёные':'все')} value={onlyBad?'bad':'all'} options={[['bad','только не зелёные'],['all','все']]} onChange={v=>setOnlyBad(v==='bad')}/>
   {site?<span className="chip">Площадка: {siteName}<button className="chip-x" aria-label="Убрать фильтр площадки" onClick={()=>setSite('')}>×</button></span>
    :<Drop variant="chip" aria="Площадка" label="+ Площадка" value="" options={(tree?.sites??[]).map(s=>[s.site_id,s.name] as [string,string])} onChange={v=>{setSite(v);setSel(null)}}/>}
   {canWrite?<button className="btn s" style={{marginLeft:'auto'}} onClick={()=>setManage(true)}>Помещения, стойки, CSV…</button>:null}
  </div>
  {terr?<div className="err" role="alert">{errorMessage(terr)}</div>:null}
  <div className="card" style={{overflow:'hidden'}}><table className="st-table"><thead><tr><th style={{width:'27%'}}>Уровень</th><th>Объект</th></tr></thead><tbody>
   {items.map((x,i)=>visible[i]?<tr key={i} className={(x.object_id||x.asset_uid?'click':'')+(x.object_id&&sel===x.object_id?' sel':'')} onClick={e=>{if((e.target as HTMLElement).closest('.tg'))return;if(x.object_id)setSel(x.object_id);else if(x.asset_uid)nav.onOpenAsset(x.asset_uid)}}>
    <td><span className="st-row" style={{paddingLeft:x.depth*27}}><span className="tg-w">{hasKids(i)?<button className="tg" aria-label={(closed[i]?'Развернуть ':'Свернуть ')+x.name} onClick={()=>setClosed({...closed,[i]:!closed[i]})}>{closed[i]?'+':'−'}</button>:null}</span><Dot c={x.color}/><span className="t2">{infraKindName[x.kind]??x.kind}</span></span></td>
    <td><b>{x.name}</b> <span className="t2">{infraReason(x)}</span></td></tr>:null)}
   {tree&&!items.length?<tr className="empty-row"><td colSpan={2}>{onlyBad?'Все объекты в норме':'Объектов инфраструктуры пока нет — «Помещения, стойки, CSV…». Кластеры и гипервизоры появятся из платформ'}</td></tr>:null}
  </tbody></table></div>
 </div>{sel?<RackSide key={sel} id={sel} nav={nav} onClose={()=>setSel(null)} onOpenSystems={onOpenSystems} onOpenAlarms={onOpenAlarms}/>:null}</div>;
}

function RackSide({id,nav,onClose,onOpenSystems,onOpenAlarms}:{id:string;nav:Nav;onClose:()=>void;onOpenSystems:()=>void;onOpenAlarms?:()=>void}){
 const [card,err]=useLoad<InfraCard>(()=>api.infraCard(id),[id],nav.onExpired);
 if(!card)return <div className="side-r slide rk-side" style={{width:600}}><div className="dh"><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>{err?<div className="err">{errorMessage(err)}</div>:<p className="t2">Загрузка…</p>}</div>;
 const o=card.object,h=o.height_u??42,imp=card.impact;
 const rows=Array.from({length:h},(_,i)=>h-i);
 const at=(u:number)=>card.units.find(x=>x.unit_to===u);
 const covered=(u:number)=>card.units.some(x=>u>=x.unit_from&&u<x.unit_to);
 return <div className="side-r slide rk-side" role="complementary" aria-label={infraKindName[o.kind]+' '+o.name} style={{width:600}}>
  <div className="dh"><span className="t2" style={{fontSize:12.5}}>{card.site_name}{card.room_name?' · '+card.room_name:''} / {infraKindName[o.kind]}</span><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <h2 className="rk-h">{o.kind==='rack'?'Стойка ':''}{o.name} <span className={'tag '+colorTag[card.color][0]}>{colorTag[card.color][1]}</span></h2>
  <div className="sub">{o.kind==='rack'?h+'U · занято '+card.used_u+'U':o.kind==='room'?n(card.racks.length)+' '+plural(card.racks.length,'стойка','стойки','стоек'):(o.model||'')+(card.placed_in?' · стойка '+card.placed_in.name+', U'+card.placed_in.unit_from+(card.placed_in.unit_to!==card.placed_in.unit_from?'–'+card.placed_in.unit_to:''):'')}{o.note?' · '+o.note:''}</div>
  <div className="rk-grid">
   {o.kind==='rack'?<div className="rk" aria-label={'Стойка '+o.name+' по юнитам'}>{rows.map(u=>{if(covered(u))return null;const x=at(u);const span=x?x.unit_to-x.unit_from+1:1;
    return <div key={u} className="rk-u" style={{height:span*19.5}}><span className="rk-n">{u}</span>{x?<div className={'rk-i rk-'+x.color}>{x.asset_uid?<button className="a" style={{color:'inherit'}} onClick={()=>nav.onOpenAsset(x.asset_uid!)}>{x.name}{x.model?' · '+x.model:''}</button>:<span>{(x.kind&&x.kind!=='other'&&!x.name.toLowerCase().includes((infraKindName[x.kind]??'').toLowerCase())?(infraKindName[x.kind]??'')+' ':'')}{x.name}{x.model?' '+x.model:''}</span>}</div>:<div className="rk-e"/>}</div>})}</div>
    :o.kind==='room'?<div className="card"><h3>Стойки</h3><div className="lst">{card.racks.map(r=><div key={r.object_id}><span><Dot c={r.color}/>{r.name}</span><b>{r.detail}</b></div>)}</div></div>:null}
   <div style={{display:'flex',flexDirection:'column',gap:12}}>
    {o.kind==='rack'||o.kind==='room'?<div className="card"><h3>Влияние при отключении {o.kind==='rack'?'стойки':'помещения'}</h3><div className="pad13">
     {imp.hosts_total===0?<span className="t2">Хостов нет</span>:<>затронуты <b>{hostsN(imp.hosts_total)}</b> ({imp.physical_hosts} физ.{imp.vms?' + '+imp.vms+' ВМ':''})</>}
     {imp.systems.length?<><br/>системы: {imp.systems.map((s,i)=><span key={s.system_uid+s.component_id}>{i?', ':''}<b className={s.criticality==='high'||s.criticality==='critical'?'bad-t':''}>{s.system_name}</b>{s.criticality==='high'||s.criticality==='critical'?' ('+critWord[s.criticality]+')':''}</span>)}<br/><button className="a" onClick={onOpenSystems}>Показать в «Системах» →</button></>:null}</div></div>:null}
    <div className="card"><h3>Сейчас</h3><div className="pad13">{card.alarms.length?<>{card.alarms.slice(0,5).map(a=><div key={a.alarm_id} style={{marginBottom:6}}><Dot c={a.severity==='crit'?'red':'yellow'}/>{a.host_name}: {a.rule}{a.label?' · '+a.label:''} <span className="t2">({seen(a.opened_at)})</span></div>)}
      {onOpenAlarms?<button className="a" onClick={onOpenAlarms}>Тревоги {o.kind==='rack'?'стойки':''} · {card.alarms.length} →</button>:null}</>:<span className="t2">Открытых тревог нет</span>}</div></div>
   </div>
  </div>
 </div>;
}
