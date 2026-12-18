import {useState} from 'react';
import {api,type Alarm,type AlarmDetail,type AlarmMetric,type AlarmQuery,type Label,type MonitoringSettings,type RSMComponentRow,type Threshold} from './api';
import {Err,Panel,useLoad,when} from './ui';
import {Acts,Drop} from './mk';
import {FilterBar,useFilter,useRows,type FDef,type FView} from './filters';

// C55.02 (макеты 18–19): «Работа → Тревоги» — список, карточка тревоги справа, подтвердить/заглушить;
// «Администрирование → Мониторинг» — пороги и правило «тревога → инцидент»; тревоги хоста — во вкладке «Мониторинг».

export const metricName:Record<AlarmMetric,string>={cpu_pct:'ЦП, загрузка',memory_pct:'Память',disk_used_pct:'Диск, заполнение',service_down:'Служба из эталона',unreachable:'Доступность'};
const eventName:Record<string,string>={opened:'открыта',escalated:'авария',deescalated:'снижена до «внимание»',acknowledged:'подтверждена',silenced:'заглушена',suppressed:'подавлена',incident:'инцидент',incident_linked:'в общий инцидент',notified:'уведомление',closed:'закрыта'};

const span=(from:string,to?:string|null)=>{const s=Math.max(0,Math.round(((to?Date.parse(to):Date.now())-Date.parse(from))/1000));return s<3600?Math.max(1,Math.round(s/60))+' мин':s<172800?Math.round(s/3600)+' ч':Math.round(s/86400)+' дн'};
export const alarmTitle=(a:Alarm)=>a.rule+(a.label?' · '+a.label:'');
function alarmState(a:Alarm){
 if(a.state==='closed')return 'закрыта · '+span(a.opened_at,a.closed_at);
 if(a.suppressed_by)return 'подавлена окном '+a.suppressed_by.number;
 if(a.silenced_until)return 'заглушена до '+when(a.silenced_until);
 if(a.acknowledged_at)return 'подтверждена';
 return 'открыта';
}
const dot=(a:Alarm)=>a.state==='closed'?'green':a.suppressed_by?'grey':a.severity==='crit'?'red':'yellow';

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
    <div><span className="muted">Открыта</span><span>{when(a.opened_at)} · {a.state==='open'?'держится '+span(a.opened_at):'закрыта '+when(a.closed_at)}</span></div>
    <div><span className="muted">Правило</span><span>«{a.rule}»</span></div>
    <div><span className="muted">Инцидент</span><span>{a.incident?<>{onOpenTickets?<button className="a" onClick={onOpenTickets}>{a.incident.number}</button>:a.incident.number} · {a.incident.state}</>:'—'}</span></div>
    {a.suppressed_by?<div><span className="muted">Подавлена</span><span>окно обслуживания {a.suppressed_by.number}</span></div>:null}
    {a.acknowledged_at?<div><span className="muted">Подтверждена</span><span>{a.acknowledged_by??''} · {when(a.acknowledged_at)}</span></div>:null}
   </div>
   <section className="card"><h3>Влияние</h3><div className="pad13" style={{fontSize:13.5,lineHeight:1.6}}>{a.systems.length?<>системы: {a.systems.map((x,i)=><span key={x.system_uid+i}>{i?', ':''}<b className={x.criticality==='critical'||x.criticality==='high'?'problem-text':''}>{x.system_name}</b> ({x.component_name})</span>)}</>:<span className="muted">хост вне систем — влияние на системы не определено</span>}</div></section>
   {canWrite&&a.state==='open'?<Acts items={[{label:a.acknowledged_at?'Подтверждена':'Подтвердить',primary:true,disabled:busy||!!a.acknowledged_at,run:()=>act(api.alarmAck(a.alarm_id,csrf,a.revision))},
    {label:'Заглушить на 1 ч',disabled:busy,run:()=>act(api.alarmSilence(a.alarm_id,csrf,a.revision,60))},
    !!a.incident&&!!onOpenTickets&&{label:'Открыть инцидент',run:()=>onOpenTickets!()}]}/>:null}
   <Err e={error}/>
   <section className="card"><h3>История</h3><ul className="chg-list">{d.events.map((e,i)=><li key={i}><span className="muted">{when(e.at)}</span><span>{eventName[e.kind]??e.kind}{e.detail?' ('+e.detail+')':''}</span></li>)}</ul></section>
  </div>}
 </div>;
}

// AlarmsView — «Работа → Тревоги» (итоговый макет 15).
export function AlarmsView({csrf,canWrite,onOpenAsset,onOpenTickets,onExpired}:{csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onOpenTickets?:()=>void;onExpired:()=>void}){
 const [q,setQ]=useState<AlarmQuery>({state:'open'}),[n,setN]=useState(0),[open,setOpen]=useState<string|null>(null),[text,setText]=useState(''),[addF,setAddF]=useState(false);
 const [page,error]=useLoad(()=>api.alarms(q),[JSON.stringify(q),n],onExpired);
 const c=page?.counters;
 const view=(state:AlarmQuery['state'],extra:Partial<AlarmQuery>={})=>()=>setQ({state,criticality:q.criticality,...extra});
 const kpis:[string,number|undefined,string,string,boolean,()=>void][]=[['open',c?.open,'открыты','m',q.state==='open'&&!q.severity&&!q.view,view('open')],['crit',c?.crit,'в аварии','m',q.severity==='crit',view('open',{severity:'crit'})],['warn',c?.warn,'предупреждения','w',q.severity==='warn',view('open',{severity:'warn'})],['inc',c?.with_incident,'с инцидентом','',q.view==='incident',view('open',{view:'incident'})],['sup',c?.suppressed,'подавлены окном обслуживания','',q.view==='suppressed',view('open',{view:'suppressed'})],['closed',c?.closed_24h,'закрыты за 24 ч','',q.state==='closed',view('closed')]];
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
   <div className="card">{page&&items.length===0?<div className="pad13"><b>{q.state==='open'?'Открытых тревог нет':'Тревог нет'}</b><p className="muted">Тревога открывается по порогу и закрывается сама, когда метрика вернулась в норму (с гистерезисом). Пороги — «Администрирование → Мониторинг».</p></div>:
    <table className="alarms-table"><thead><tr><th>Тревога</th><th>Объект</th><th>Система · компонент</th><th>С какого времени</th><th>Инцидент</th><th>Состояние</th></tr></thead><tbody>
    {items.map(a=><tr key={a.alarm_id} className={'click'+(open===a.alarm_id?' sel':'')} onClick={()=>setOpen(a.alarm_id)}>
     <td><span className={'hdot h-'+dot(a)}/> {alarmTitle(a)}</td>
     <td>{a.host_name||'—'}</td>
     <td>{a.systems[0]?a.systems[0].system_name+' · '+a.systems[0].component_name:<span className="muted">вне систем</span>}{a.systems.length>1?<span className="muted"> +{a.systems.length-1}</span>:null}</td>
     <td>{a.state==='closed'?when(a.opened_at)+'–'+when(a.closed_at).slice(-5):when(a.opened_at)+' · '+span(a.opened_at)}</td>
     <td>{a.incident?<span className="a">{a.incident.number}</span>:'—'}</td>
     <td className={a.state==='open'&&!a.acknowledged_at&&!a.suppressed_by?'problem-text':'muted'}>{alarmState(a)}</td></tr>)}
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
  <table className="panel-table"><tbody>{page.items.map(a=><tr key={a.alarm_id}><td><span className={'hdot h-'+dot(a)}/> {alarmTitle(a)}<div className="muted">с {when(a.opened_at)}{a.incident?' · инцидент '+a.incident.number:''}{a.acknowledged_at?' · подтверждена':''}{a.suppressed_by?' · подавлена окном '+a.suppressed_by.number:''}</div></td><td className="muted">{span(a.opened_at)}</td></tr>)}</tbody></table>}</Panel>;
}

const thr=(v:number|null,m:number)=>v==null?'—':'> '+v+' %'+(m?' '+m+' мин':'');
function thresholdText(t:Threshold,level:'warn'|'crit'){
 if(t.metric==='service_down'||t.metric==='unreachable')return level==='warn'?'—':(t.metric==='service_down'?'остановлена':'нет ответа')+(t.crit_minutes?' '+t.crit_minutes+' мин':'');
 return level==='warn'?thr(t.warn_value,t.warn_minutes):thr(t.crit_value,t.crit_minutes);
}
const num=(s:string)=>s.trim()===''?null:Number(s);

// MonitoringAdminView — «Администрирование → Мониторинг» (макет 19): пороги и правило «тревога → инцидент».
export function MonitoringAdminView({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 // итоговый макет 16: счётчики, «Источники метрик», «Пороги» (правка — по «Изменить» / «+ Порог»), справа — правило
 // «Тревога → инцидент» (читаемо, «Изменить правило») и интеграции, получающие события тревог.
 const [n,setN]=useState(0),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[saved,setSaved]=useState('');
 const [data,lerr]=useLoad(()=>api.thresholds(),[n],onExpired);
 const [labels]=useLoad(()=>api.labels(),[],onExpired);
 const [comps]=useLoad(()=>api.rsmComponents('',0),[],onExpired);
 const [hooks]=useLoad(()=>api.webhooks().catch(()=>null),[],onExpired);
 const [form,setForm]=useState({metric:'cpu_pct' as AlarmMetric,scope:'default',scope_id:'',warn:'',warn_min:'0',crit:'',crit_min:'0'});
 const [formOpen,setFormOpen]=useState(false),[ruleEdit,setRuleEdit]=useState(false);
 const [settings,setSettings]=useState<MonitoringSettings|null>(null);
 const s=settings??data?.settings??null;
 const act=(p:Promise<unknown>,msg:string,after?:()=>void)=>{setBusy(true);setError(null);setSaved('');p.then(()=>{setSaved(msg);setSettings(null);setN(x=>x+1);after?.()}).catch(setError).finally(()=>setBusy(false))};
 const state=form.metric==='service_down'||form.metric==='unreachable';
 const submit=()=>act(api.saveThreshold(csrf,{metric:form.metric,scope_kind:form.scope as Threshold['scope_kind'],scope_id:form.scope==='default'?null:form.scope_id||null,
  warn_value:state?null:num(form.warn),warn_minutes:state?0:Number(form.warn_min)||0,crit_value:state?1:num(form.crit),crit_minutes:Number(form.crit_min)||0}),'Порог сохранён.',()=>setFormOpen(false));
 const edit=(t:Threshold)=>{setForm({metric:t.metric,scope:t.scope_kind,scope_id:t.scope_id??'',warn:t.warn_value==null?'':String(t.warn_value),warn_min:String(t.warn_minutes),crit:t.crit_value==null?'':String(t.crit_value),crit_min:String(t.crit_minutes)});setFormOpen(true)};
 const critWord:Record<string,string>={any:'все хосты с адресом',low:'системы: критичность низкая и выше',medium:'системы: критичность средняя и выше',high:'системы: критичность высокая и выше',critical:'системы: критичность критичная'};
 const sources:[string,string,string,string][]=[['Агенты','ЦП, память, диски, сеть, службы эталона','все хосты с агентом Linux','5 мин'],...(s?[['Доступность ping/TCP','ping + TCP 22/80/443/445/3389',s.probe_enabled?critWord[s.probe_min_criticality]:'выключено','1 мин'] as [string,string,string,string]]:[])];
 const tfs=useFilter('monitoring.thresholds');
 const scopeName=(t:Threshold)=>t.scope_kind==='default'?'по умолчанию':(t.scope_kind==='component'?'компонент «':'метка «')+(t.scope_name??'?')+'»';
 const tviews:FView<Threshold>[]=[['all','Все пороги',null],['default','По умолчанию',t=>t.scope_kind==='default'],['override','Переопределения',t=>t.scope_kind!=='default'],['changed','Изменённые',t=>!t.built_in]];
 const tdefs:FDef<Threshold>[]=[{key:'metric',label:'Метрика',get:t=>t.metric,name:v=>metricName[v as AlarmMetric]??v},{key:'scope',label:'Область',get:t=>t.scope_kind,name:v=>({default:'по умолчанию',component:'компонент',label:'метка'} as Record<string,string>)[v]??v}];
 const tr=useRows(data?.items??[],tfs,tviews,tdefs,t=>metricName[t.metric]+' '+scopeName(t));
 const alarmHooks=(hooks?.items??[]).filter(h=>h.active&&h.event_types.some(t=>String(t).startsWith('alarm')));
 return <div className="mk mon-admin">
  <div className="ttl"><h1>Мониторинг</h1></div>
  <div className="kpis"><span className="kpi on"><b>{sources.filter(x=>x[2]!=='выключено').length}</b>{sources.filter(x=>x[2]!=='выключено').length===1?'источник':'источника'}</span><span className="kpi"><b>{(data?.items??[]).length}</b>порогов</span>{data?.metrics_configured?<span className="kpi"><b>VictoriaMetrics</b>· хранение рядом с центром</span>:data?<span className="kpi w"><b>Хранилище</b>не настроено — metrics_url, OPERATIONS §19</span>:null}</div>
  <div className="body"><div className="content">
   <Err e={lerr}/><Err e={error}/>{saved?<p className="ok-t" role="status">{saved}</p>:null}
   <section className="card"><h3>Источники метрик<span className="sp"/><small className="muted">кого мониторить — фильтром источника</small></h3>
    <table className="src-table"><thead><tr><th>Источник</th><th>Фильтр — кого мониторить</th><th>Частота</th></tr></thead><tbody>{sources.map(([t,d,f,fr])=><tr key={t}><td className="wrap"><div>{t}</div><small className="muted">{d}</small></td><td>{t.startsWith('Доступность')?<button type="button" className="chip" title="Изменить, кого проверять" aria-label={'Кого проверять: '+f} onClick={()=>{setRuleEdit(true);window.setTimeout(()=>document.querySelector<HTMLSelectElement>('select[aria-label="Кого проверять"]')?.focus(),0)}}>{f} ▾</button>:<span className="chip">{f}</span>}</td><td>{fr}</td></tr>)}</tbody></table></section>
   <section className="card"><h3>Пороги<span className="sp"/><small className="muted">по умолчанию + переопределения на компонент или метку</small><button className="btn s" onClick={()=>{setForm({metric:'cpu_pct',scope:'component',scope_id:'',warn:'',warn_min:'0',crit:'',crit_min:'0'});setFormOpen(true)}}>+ Порог</button></h3>
    <div style={{padding:'10px 12px 0'}}><FilterBar fs={tfs} views={tr.views} fields={tr.fields} placeholder="Метрика, компонент или метка" aria="Поиск порогов" total={tr.shown.length}/></div>
    <table className="panel-table"><thead><tr><th>Метрика</th><th>Внимание (жёлтый)</th><th>Авария (красный)</th><th>Область действия</th><th/></tr></thead><tbody>
     {data&&!tr.shown.length?<tr><td colSpan={5} className="muted">Совпадений нет — измените представление, поиск или фильтры</td></tr>:null}{tr.shown.map((t,i)=><tr key={(t.rule_id??'builtin')+i}><td>{metricName[t.metric]}</td><td className="amber-text">{thresholdText(t,'warn')}</td><td className="problem-text">{thresholdText(t,'crit')}</td>
      <td>{t.scope_kind==='default'?'по умолчанию'+(t.built_in?'':' (изменено)'):(t.scope_kind==='component'?'компонент «':'метка «')+(t.scope_name??'?')+'»'}</td>
      <td style={{textAlign:'right',whiteSpace:'nowrap'}}><button className="a" onClick={()=>edit(t)}>Изменить</button>{t.rule_id?<> · <button className="a" disabled={busy} onClick={()=>act(api.retireThreshold(t.rule_id!,csrf),t.scope_kind==='default'?'Порог возвращён к встроенному.':'Переопределение убрано.')}>{t.scope_kind==='default'?'Сбросить':'Убрать'}</button></>:null}</td></tr>)}
    </tbody></table>
    {formOpen?<form className="thr-form" onSubmit={e=>{e.preventDefault();submit()}}>
     <label>Метрика<select className="inp" aria-label="Метрика" value={form.metric} onChange={e=>setForm({...form,metric:e.target.value as AlarmMetric})}>{(Object.keys(metricName) as AlarmMetric[]).map(m=><option key={m} value={m}>{metricName[m]}</option>)}</select></label>
     <label>Область<select className="inp" aria-label="Область действия" value={form.scope} onChange={e=>setForm({...form,scope:e.target.value,scope_id:''})}><option value="default">по умолчанию</option><option value="component">компонент</option><option value="label">метка</option></select></label>
     {form.scope==='component'?<label>Компонент<select className="inp" aria-label="Компонент" value={form.scope_id} onChange={e=>setForm({...form,scope_id:e.target.value})}><option value="">—</option>{(comps?.items??[]).map((c:RSMComponentRow)=><option key={c.component_id} value={c.component_id}>{c.system_name} · {c.environment_name} · {c.name}</option>)}</select></label>:null}
     {form.scope==='label'?<label>Метка<select className="inp" aria-label="Метка" value={form.scope_id} onChange={e=>setForm({...form,scope_id:e.target.value})}><option value="">—</option>{(labels?.items??[]).map((l:Label)=><option key={l.label_id} value={l.label_id}>{l.name}</option>)}</select></label>:null}
     {!state?<><label>Внимание, %<input className="inp" aria-label="Внимание, %" type="number" min={0} max={100} value={form.warn} onChange={e=>setForm({...form,warn:e.target.value})}/></label>
      <label>дольше, мин<input className="inp" aria-label="Внимание дольше, мин" type="number" min={0} max={1440} value={form.warn_min} onChange={e=>setForm({...form,warn_min:e.target.value})}/></label>
      <label>Авария, %<input className="inp" aria-label="Авария, %" type="number" min={0} max={100} value={form.crit} onChange={e=>setForm({...form,crit:e.target.value})}/></label></>:null}
     <label>авария дольше, мин<input className="inp" aria-label="Авария дольше, мин" type="number" min={0} max={1440} value={form.crit_min} onChange={e=>setForm({...form,crit_min:e.target.value})}/></label>
     <span className="thr-btns"><button className="btn p" disabled={busy||form.scope!=='default'&&!form.scope_id}>Сохранить порог</button><button type="button" className="btn" onClick={()=>setFormOpen(false)}>Отмена</button></span>
     <small className="muted" style={{gridColumn:'1/-1'}}>Тревога закрывается, когда значение ниже порога на 5 п. п. Переопределение компонента сильнее метки; из нескольких одного уровня действует строже.</small>
    </form>:null}
   </section>
  </div>
  <aside className="syscard-side mon-side-r"><h2 style={{margin:'0 0 4px',fontSize:20}}>Тревога → инцидент</h2>
   {s?<section className="card"><h3>Правило «Критичные системы»<span className="sp"/>{!ruleEdit?<button className="a" onClick={()=>setRuleEdit(true)}>Изменить правило</button>:null}</h3>
    {!ruleEdit?<div className="kv2 bare pad13">
     <div><span className="muted">Условие</span><span>{s.incident_enabled?<>авария на хосте системы с критичностью <b>{({medium:'средняя',high:'высокая',critical:'критичная'} as Record<string,string>)[s.incident_min_criticality]}</b> и выше</>:<span className="muted">выключено — инциденты по тревогам не создаются</span>}</span></div>
     <div><span className="muted">Держится</span><span>&gt; {s.incident_hold_minutes} мин (не мигает)</span></div>
     <div><span className="muted">Создать</span><span>инцидент, влияние {s.incident_impact} / срочность {s.incident_urgency}, группа — ответственный системы</span></div>
     <div><span className="muted">Один инцидент</span><span>на систему за 1 ч (новые тревоги — в него)</span></div>
     <div><span className="muted">Не создавать</span><span>во время окна обслуживания</span></div>
     <div><span className="muted">Закрыть тревогу</span><span>— инцидент получает комментарий, не закрывается сам</span></div>
     <div><span className="muted">Доступность</span><span>{s.probe_enabled?'ping/TCP раз в минуту — '+critWord[s.probe_min_criticality]:'не проверяется'}</span></div>
    </div>:<form className="pad13 rule-form" onSubmit={e=>{e.preventDefault();act(api.saveMonitoringSettings(csrf,s),'Правило сохранено.',()=>setRuleEdit(false))}}>
     <label className="chk-line"><input type="checkbox" checked={s.incident_enabled} onChange={e=>setSettings({...s,incident_enabled:e.target.checked})}/> Создавать инцидент по аварии</label>
     <label>Критичность системы не ниже<select className="inp" value={s.incident_min_criticality} onChange={e=>setSettings({...s,incident_min_criticality:e.target.value as MonitoringSettings['incident_min_criticality']})}><option value="medium">средняя</option><option value="high">высокая</option><option value="critical">критичная</option></select></label>
     <label>Авария держится, мин<input className="inp" type="number" min={0} max={1440} value={s.incident_hold_minutes} onChange={e=>setSettings({...s,incident_hold_minutes:Number(e.target.value)})}/></label>
     <label>Влияние / срочность<span style={{display:'flex',gap:8}}><select className="inp" aria-label="Влияние" value={s.incident_impact} onChange={e=>setSettings({...s,incident_impact:Number(e.target.value)})}>{[1,2,3].map(x=><option key={x}>{x}</option>)}</select><select className="inp" aria-label="Срочность" value={s.incident_urgency} onChange={e=>setSettings({...s,incident_urgency:Number(e.target.value)})}>{[1,2,3].map(x=><option key={x}>{x}</option>)}</select></span></label>
     <label className="chk-line"><input type="checkbox" checked={s.probe_enabled} onChange={e=>setSettings({...s,probe_enabled:e.target.checked})}/> Доступность ping/TCP раз в минуту с коллектора площадки</label>
     <label>Кого проверять<select className="inp" aria-label="Кого проверять" value={s.probe_min_criticality} onChange={e=>setSettings({...s,probe_min_criticality:e.target.value as MonitoringSettings['probe_min_criticality']})}><option value="any">все хосты с адресом</option><option value="low">системы: критичность низкая и выше</option><option value="medium">системы: средняя и выше</option><option value="high">системы: высокая и выше</option><option value="critical">системы: критичная</option></select></label>
     <span style={{display:'flex',gap:8}}><button className="btn p" disabled={busy}>Сохранить правило</button><button type="button" className="btn" onClick={()=>{setSettings(null);setRuleEdit(false)}}>Отмена</button></span>
    </form>}</section>:null}
   <section className="card"><h3>Интеграции</h3><div className="pad13" style={{fontSize:13.5,lineHeight:1.7}}>{alarmHooks.length?alarmHooks.map(h=><div key={h.subscription_id}>{new URL(h.url).host} — {h.event_types.filter(t=>String(t).startsWith('alarm')).length} {h.event_types.length===1?'событие':'событий'} тревог</div>):<span className="muted">Подписок на события тревог нет — «Администрирование → Интеграции».</span>}</div></section>
  </aside></div>
 </div>;
}
