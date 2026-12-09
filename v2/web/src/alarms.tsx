import {useState} from 'react';
import {api,type Alarm,type AlarmDetail,type AlarmMetric,type AlarmQuery,type Label,type MonitoringSettings,type RSMComponentRow,type Threshold} from './api';
import {Err,Panel,Split,Strip,useLoad,when} from './ui';

// C55.02 (макеты 18–19): «Работа → Тревоги» — список, карточка тревоги справа, подтвердить/заглушить;
// «Администрирование → Мониторинг» — пороги и правило «тревога → инцидент»; тревоги хоста — во вкладке «Мониторинг».

export const metricName:Record<AlarmMetric,string>={cpu_pct:'ЦП, загрузка',memory_pct:'Память',disk_used_pct:'Диск, заполнение',service_down:'Служба из эталона',unreachable:'Доступность'};
const critName:Record<string,string>={unknown:'не задана',low:'низкая',medium:'средняя',high:'высокая',critical:'критичная'};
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

// AlarmSide — карточка тревоги справа (макет 18): объект, правило, инцидент, действия, история.
function AlarmSide({id,csrf,canWrite,onOpenAsset,onChanged,onExpired}:{id:string;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onChanged:()=>void;onExpired:()=>void}){
 const [fresh,setFresh]=useState<AlarmDetail|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const [loaded,lerr]=useLoad(()=>api.alarm(id),[id],onExpired);
 const d=fresh?.alarm.alarm_id===id?fresh:loaded;
 if(!d)return lerr?<Err e={lerr}/>:<p className="muted">Загрузка…</p>;
 const a=d.alarm;
 const act=(p:Promise<AlarmDetail>)=>{setBusy(true);setError(null);p.then(x=>{setFresh(x);onChanged()}).catch(setError).finally(()=>setBusy(false))};
 return <>
  <div><p className="sub">Тревоги / {a.host_name||'хост'}</p><h2>{alarmTitle(a)} <span className={'pill '+(a.state==='closed'?'pill-ok':a.severity==='crit'?'pill-bad':'pill-warn')}>{a.state==='closed'?'закрыта':a.severity==='crit'?'авария':'внимание'}</span></h2></div>
  <dl className="kv">
   <dt>Объект</dt><dd><button className="text-link" onClick={()=>onOpenAsset(a.asset_uid)}>{a.host_name||a.asset_uid}</button></dd>
   <dt>Система</dt><dd>{a.systems.length?a.systems.map(s=>s.system_name+' · '+s.component_name+' ('+critName[s.criticality]+')').join('; '):'вне систем'}</dd>
   <dt>Открыта</dt><dd>{when(a.opened_at)} · {a.state==='open'?'держится '+span(a.opened_at):'закрыта '+when(a.closed_at)}</dd>
   <dt>Значение</dt><dd>{a.metric==='service_down'||a.metric==='unreachable'?(a.last_value>=1?'нарушение':'норма'):Math.round(a.last_value*10)/10+' %'}</dd>
   <dt>Инцидент</dt><dd>{a.incident?a.incident.number+' · '+a.incident.state:'—'}</dd>
   {a.suppressed_by?<><dt>Подавлена</dt><dd>окно обслуживания {a.suppressed_by.number}</dd></>:null}
  </dl>
  {canWrite&&a.state==='open'?<div className="row-actions">
   <button className="button primary" disabled={busy||!!a.acknowledged_at} onClick={()=>act(api.alarmAck(a.alarm_id,csrf,a.revision))}>{a.acknowledged_at?'Подтверждена':'Подтвердить'}</button>
   <button className="button" disabled={busy} onClick={()=>act(api.alarmSilence(a.alarm_id,csrf,a.revision,60))}>Заглушить на 1 ч</button>
  </div>:null}
  <Err e={error}/>
  <Panel title="История" flush><table className="panel-table"><tbody>{d.events.map((e,i)=><tr key={i}><td className="muted">{when(e.at)}</td><td>{eventName[e.kind]??e.kind}{e.detail?' — '+e.detail:''}</td></tr>)}</tbody></table></Panel>
 </>;
}

// AlarmsView — «Работа → Тревоги».
export function AlarmsView({csrf,canWrite,onOpenAsset,onExpired}:{csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [q,setQ]=useState<AlarmQuery>({state:'open'}),[n,setN]=useState(0),[open,setOpen]=useState<string|null>(null);
 const [page,error]=useLoad(()=>api.alarms(q),[JSON.stringify(q),n],onExpired);
 const c=page?.counters;
 const set=(p:Partial<AlarmQuery>)=>setQ({...q,...p});
 const view=(state:AlarmQuery['state'],extra:Partial<AlarmQuery>={})=>()=>setQ({state,criticality:q.criticality,...extra});
 return <>
  <Strip label="Тревоги" items={[
   {key:'open',n:c?.open??null,label:'открыты',active:q.state==='open'&&!q.severity&&!q.view,onClick:view('open')},
   {key:'crit',n:c?.crit??null,label:'в аварии',tone:'warn',active:q.severity==='crit',onClick:view('open',{severity:'crit'})},
   {key:'warn',n:c?.warn??null,label:'предупреждения',tone:'amber',active:q.severity==='warn',onClick:view('open',{severity:'warn'})},
   {key:'inc',n:c?.with_incident??null,label:'с инцидентом',active:q.view==='incident',onClick:view('open',{view:'incident'})},
   {key:'sup',n:c?.suppressed??null,label:'подавлены окном обслуживания',active:q.view==='suppressed',onClick:view('open',{view:'suppressed'})},
   {key:'closed',n:c?.closed_24h??null,label:'закрыты за 24 ч',active:q.state==='closed',onClick:view('closed')}]}/>
  <Split side={open?<AlarmSide key={open} id={open} csrf={csrf} canWrite={canWrite} onOpenAsset={onOpenAsset} onChanged={()=>setN(x=>x+1)} onExpired={onExpired}/>:undefined}>
   <div className="filter-row">
    <label>Представление <select aria-label="Представление" value={q.state} onChange={e=>setQ({state:e.target.value as AlarmQuery['state'],criticality:q.criticality})}><option value="open">Открытые</option><option value="closed">Закрытые</option><option value="all">Все</option></select></label>
    <label>Критичность системы <select aria-label="Критичность системы" value={q.criticality??''} onChange={e=>set({criticality:e.target.value as AlarmQuery['criticality']})}><option value="">любая</option><option value="medium">средняя и выше</option><option value="high">высокая и выше</option><option value="critical">критичная</option></select></label>
   </div>
   <Err e={error}/>
   {page&&page.items.length===0?<div className="empty"><h3>{q.state==='open'?'Открытых тревог нет':'Тревог нет'}</h3><p className="muted">Тревога открывается по порогу и закрывается сама, когда метрика вернулась в норму (с гистерезисом). Пороги — «Администрирование → Мониторинг».</p></div>:null}
   {page&&page.items.length>0?<section className="panel"><table className="panel-table alarms-table"><thead><tr><th>Тревога</th><th>Объект</th><th>Система · компонент</th><th>С какого времени</th><th>Инцидент</th><th>Состояние</th></tr></thead><tbody>
    {page.items.map(a=><tr key={a.alarm_id} className={open===a.alarm_id?'selected':''} onClick={()=>setOpen(a.alarm_id)}>
     <td><span className={'hdot h-'+dot(a)}/> <button className="text-link" onClick={e=>{e.stopPropagation();setOpen(a.alarm_id)}}>{alarmTitle(a)}</button></td>
     <td><button className="text-link" onClick={e=>{e.stopPropagation();onOpenAsset(a.asset_uid)}}>{a.host_name||'—'}</button></td>
     <td>{a.systems[0]?a.systems[0].system_name+' · '+a.systems[0].component_name:<span className="muted">вне систем</span>}{a.systems.length>1?<span className="muted"> +{a.systems.length-1}</span>:null}</td>
     <td>{when(a.opened_at)} · {span(a.opened_at,a.closed_at)}</td>
     <td>{a.incident?a.incident.number:'—'}</td>
     <td className={a.state==='open'&&!a.acknowledged_at&&!a.suppressed_by?'problem-text':'muted'}>{alarmState(a)}</td></tr>)}
   </tbody></table></section>:null}
   {page&&page.total>page.items.length?<p className="muted">Показаны {page.items.length} из {page.total}.</p>:null}
  </Split>
 </>;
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
 const [n,setN]=useState(0),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[saved,setSaved]=useState('');
 const [data,lerr]=useLoad(()=>api.thresholds(),[n],onExpired);
 const [labels]=useLoad(()=>api.labels(),[],onExpired);
 const [comps]=useLoad(()=>api.rsmComponents('',0),[],onExpired);
 const [form,setForm]=useState({metric:'cpu_pct' as AlarmMetric,scope:'default',scope_id:'',warn:'',warn_min:'0',crit:'',crit_min:'0'});
 const [settings,setSettings]=useState<MonitoringSettings|null>(null);
 const s=settings??data?.settings??null;
 const act=(p:Promise<unknown>,msg:string)=>{setBusy(true);setError(null);setSaved('');p.then(()=>{setSaved(msg);setSettings(null);setN(x=>x+1)}).catch(setError).finally(()=>setBusy(false))};
 const state=form.metric==='service_down'||form.metric==='unreachable';
 const submit=()=>act(api.saveThreshold(csrf,{metric:form.metric,scope_kind:form.scope as Threshold['scope_kind'],scope_id:form.scope==='default'?null:form.scope_id||null,
  warn_value:state?null:num(form.warn),warn_minutes:state?0:Number(form.warn_min)||0,crit_value:state?1:num(form.crit),crit_minutes:Number(form.crit_min)||0}),'Порог сохранён.');
 const edit=(t:Threshold)=>setForm({metric:t.metric,scope:t.scope_kind,scope_id:t.scope_id??'',warn:t.warn_value==null?'':String(t.warn_value),warn_min:String(t.warn_minutes),crit:t.crit_value==null?'':String(t.crit_value),crit_min:String(t.crit_minutes)});
 return <Split side={<>
   <h2>Тревога → инцидент</h2>
   {s?<form className="form-grid" onSubmit={e=>{e.preventDefault();act(api.saveMonitoringSettings(csrf,s),'Правило сохранено.')}}>
    <label className="check"><input type="checkbox" checked={s.incident_enabled} onChange={e=>setSettings({...s,incident_enabled:e.target.checked})}/> Создавать инцидент C47 по аварии</label>
    <label>Критичность системы не ниже <select value={s.incident_min_criticality} onChange={e=>setSettings({...s,incident_min_criticality:e.target.value as MonitoringSettings['incident_min_criticality']})}><option value="medium">средняя</option><option value="high">высокая</option><option value="critical">критичная</option></select></label>
    <label>Авария держится, мин <input type="number" min={0} max={1440} value={s.incident_hold_minutes} onChange={e=>setSettings({...s,incident_hold_minutes:Number(e.target.value)})}/></label>
    <label>Влияние / срочность <span className="inline"><select aria-label="Влияние" value={s.incident_impact} onChange={e=>setSettings({...s,incident_impact:Number(e.target.value)})}>{[1,2,3].map(x=><option key={x}>{x}</option>)}</select><select aria-label="Срочность" value={s.incident_urgency} onChange={e=>setSettings({...s,incident_urgency:Number(e.target.value)})}>{[1,2,3].map(x=><option key={x}>{x}</option>)}</select></span></label>
    <p className="muted">Один инцидент на систему за 1 ч (новые тревоги — комментарием); во время окна обслуживания C49 не создаётся; закрытие тревоги — комментарий, инцидент не закрывается сам.</p>
    <h2>Доступность ping/TCP</h2>
    <label className="check"><input type="checkbox" checked={s.probe_enabled} onChange={e=>setSettings({...s,probe_enabled:e.target.checked})}/> Проверять раз в минуту с коллектора площадки</label>
    <label>Кого проверять <select aria-label="Кого проверять" value={s.probe_min_criticality} onChange={e=>setSettings({...s,probe_min_criticality:e.target.value as MonitoringSettings['probe_min_criticality']})}><option value="any">все хосты с адресом</option><option value="low">системы: критичность низкая и выше</option><option value="medium">системы: средняя и выше</option><option value="high">системы: высокая и выше</option><option value="critical">системы: критичная</option></select></label>
    <p className="muted">ICMP, если нет ответа — TCP 22/80/443/445/3389 (отказ соединения тоже значит «жив»). Порог «нет ответа» — в таблице порогов.</p>
    <button className="button primary" disabled={busy}>Сохранить правило</button>
   </form>:null}
   <Panel title="Интеграции"><p>Подписка в «Администрирование → Интеграции» на события «Тревога открыта», «Тревога: авария», «Тревога закрыта».</p></Panel>
   <p className="muted">Хранение — VictoriaMetrics рядом с центром; пишет и читает только центр.</p>
  </>}>
  <Err e={lerr}/><Err e={error}/>{saved?<p className="ok-text" role="status">{saved}</p>:null}
  <Panel title="Пороги" right={<span className="muted">по умолчанию + переопределения на компонент или метку</span>} flush>
   <table className="panel-table"><thead><tr><th>Метрика</th><th>Внимание (жёлтый)</th><th>Авария (красный)</th><th>Область действия</th><th/></tr></thead><tbody>
    {(data?.items??[]).map((t,i)=><tr key={(t.rule_id??'builtin')+i}><td>{metricName[t.metric]}</td><td className="amber-text">{thresholdText(t,'warn')}</td><td className="problem-text">{thresholdText(t,'crit')}</td>
     <td>{t.scope_kind==='default'?'по умолчанию'+(t.built_in?'':' (изменено)'):(t.scope_kind==='component'?'компонент «':'метка «')+(t.scope_name??'?')+'»'}</td>
     <td className="actions"><button className="text-link" onClick={()=>edit(t)}>Изменить</button>{t.rule_id?<button className="text-link" disabled={busy} onClick={()=>act(api.retireThreshold(t.rule_id!,csrf),t.scope_kind==='default'?'Порог возвращён к встроенному.':'Переопределение убрано.')}>{t.scope_kind==='default'?'Сбросить':'Убрать'}</button>:null}</td></tr>)}
   </tbody></table>
  </Panel>
  <Panel title="Задать порог">
   <form className="filter-row threshold-form" onSubmit={e=>{e.preventDefault();submit()}}>
    <label>Метрика <select aria-label="Метрика" value={form.metric} onChange={e=>setForm({...form,metric:e.target.value as AlarmMetric})}>{(Object.keys(metricName) as AlarmMetric[]).map(m=><option key={m} value={m}>{metricName[m]}</option>)}</select></label>
    <label>Область <select aria-label="Область действия" value={form.scope} onChange={e=>setForm({...form,scope:e.target.value,scope_id:''})}><option value="default">по умолчанию</option><option value="component">компонент</option><option value="label">метка</option></select></label>
    {form.scope==='component'?<label>Компонент <select aria-label="Компонент" value={form.scope_id} onChange={e=>setForm({...form,scope_id:e.target.value})}><option value="">—</option>{(comps?.items??[]).map((c:RSMComponentRow)=><option key={c.component_id} value={c.component_id}>{c.system_name} · {c.environment_name} · {c.name}</option>)}</select></label>:null}
    {form.scope==='label'?<label>Метка <select aria-label="Метка" value={form.scope_id} onChange={e=>setForm({...form,scope_id:e.target.value})}><option value="">—</option>{(labels?.items??[]).map((l:Label)=><option key={l.label_id} value={l.label_id}>{l.name}</option>)}</select></label>:null}
    {!state?<><label>Внимание, % <input aria-label="Внимание, %" type="number" min={0} max={100} value={form.warn} onChange={e=>setForm({...form,warn:e.target.value})}/></label>
     <label>дольше, мин <input aria-label="Внимание дольше, мин" type="number" min={0} max={1440} value={form.warn_min} onChange={e=>setForm({...form,warn_min:e.target.value})}/></label>
     <label>Авария, % <input aria-label="Авария, %" type="number" min={0} max={100} value={form.crit} onChange={e=>setForm({...form,crit:e.target.value})}/></label></>:null}
    <label>авария дольше, мин <input aria-label="Авария дольше, мин" type="number" min={0} max={1440} value={form.crit_min} onChange={e=>setForm({...form,crit_min:e.target.value})}/></label>
    <button className="button primary" disabled={busy||form.scope!=='default'&&!form.scope_id}>Сохранить порог</button>
   </form>
   <p className="muted">Тревога закрывается, когда значение ниже порога на 5 п. п. Переопределение компонента сильнее метки; из нескольких одного уровня действует строже.</p>
  </Panel>
 </Split>;
}

