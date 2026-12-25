import {useEffect,useMemo,useState} from 'react';
import {Drop,Th,n,seen} from './mk';
import {api,ApiError,errorMessage,c58,type CollectCredential,type CollectKind,type RemoteTarget,type TargetLabel} from './api';
import {collectPending,collectUnanswered,errName} from './discovery';
import {collectorLabel} from './ui';

// 16.12 (макет 47, принят пользователем): «Источники → Цели сбора». Сводка: всего / с ошибкой / ждут первого сбора /
// отключены; представление, поиск «адрес, хост, учётные данные», фильтры «Коллектор», «Способ» (шаблон 19), сортировка.
// Панель цели: хост и состояние, «адрес · способ · коллектор», «поле — значение»; «Проверить сейчас», «Удалить…», ⋯.
type State='ok'|'error'|'waiting'|'off';
type View='all'|State;
const views:[View,string][]=[['all','Все цели'],['error','С ошибкой'],['waiting','Ждут первого сбора'],['ok','Собираются'],['off','Отключённые']];
const method:{[k in CollectKind]:string}={ssh:'SSH',winrm:'WinRM',snmp:'SNMP v3',vsphere:'vSphere',ovirt:'zVirt / oVirt',proxmox:'Proxmox VE',redfish:'Redfish',kubernetes:'Kubernetes',yandex_cloud:'Yandex Cloud',vk_cloud:'VK Cloud',sber_cloud:'SberCloud'};
export const targetState=(t:RemoteTarget):State=>t.state==='disabled'?'off':t.last_error?'error':t.last_collected_at?'ok':'waiting';
const authCodes=/auth_failed|access_denied|kerberos_login|kerberos_refused|second_factor/;
const netCodes=/unreachable|timeout|host_unreachable/;
// короткая причина для таблицы: подробная — в панели
const errShort=(e:string)=>e==='collector:waiting_profile'?'ждёт профиль 1.2':e==='collector:delivery_pending'?'данные не доставлены':/command_timeout/.test(e)?'вход выполнен, команда '+(e.split('command_timeout:')[1]??'')+' не ответила':/login_timeout/.test(e)?'вход не завершился':authCodes.test(e)?'ошибка входа':netCodes.test(e)?'нет ответа':/host_key_changed|cert_changed|tls_/.test(e)?'сменился ключ или сертификат':/unsupported_platform|not_platform/.test(e)?'не тот способ сбора':'ошибка сбора';
const plural=(x:number,one:string,few:string,many:string)=>{const m=x%10,h=x%100;return m===1&&h!==11?one:m>=2&&m<=4&&(h<12||h>14)?few:many};
const p2=(v:number)=>String(v).padStart(2,'0');
const schedule=(t:RemoteTarget)=>{const s=t.interval_seconds,at=t.last_collected_at?new Date(t.last_collected_at):null;
 const hm=at?' '+p2(at.getHours())+':'+p2(at.getMinutes()):'';
 return s%86400===0?(s===86400?'ежедневно':'раз в '+s/86400+' дн')+hm:s%3600===0?'каждые '+s/3600+' ч':'каждые '+Math.round(s/60)+' мин'};

export function TargetsPage({tabs,csrf,isAdmin,canRun,version,onExpired}:{tabs:React.ReactNode;csrf:string;isAdmin:boolean;canRun:boolean;version:number;onExpired:()=>void}){
 const [items,setItems]=useState<RemoteTarget[]|null>(null),[labels,setLabels]=useState<Record<string,TargetLabel>>({}),[error,setError]=useState<unknown>(null);
 const [view,setView]=useState<View>('all'),[q,setQ]=useState(''),[col,setCol]=useState(''),[kind,setKind]=useState(''),[pick,setPick]=useState('');
 const [sort,setSort]=useState('collect'),[desc,setDesc]=useState(true),[cols,setCols]=useState<[string,string][]>([]),[note,setNote]=useState('');
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 const load=()=>{api.remoteTargets().then(p=>{setItems(p.items);setError(null)}).catch(fail);api.targetLabels().then(p=>setLabels(Object.fromEntries(p.items.map(x=>[x.target_id,x])))).catch(()=>undefined)};
 useEffect(load,[version]);
 useEffect(()=>{c58.collectors().then(p=>setCols(p.items.map(c=>[c.collector_id,c.name] as [string,string]))).catch(()=>undefined)},[]);
 useEffect(()=>{if(!items?.some(t=>t.state==='pending'||(t.state==='active'&&!t.last_collected_at)||collectPending(t)))return;const t=setInterval(load,5000);return ()=>clearInterval(t)},[items]);
 const all=items??[];
 const count=(s:State)=>all.filter(t=>targetState(t)===s).length;
 const host=(t:RemoteTarget)=>labels[t.target_id]?.host??null,cred=(t:RemoteTarget)=>labels[t.target_id]?.credential_name??'',colName=(t:RemoteTarget)=>labels[t.target_id]?.collector_name??cols.find(([k])=>k===t.collector_id)?.[1]??'';
 const shown=useMemo(()=>{const s=q.trim().toLowerCase();
  const rank:Record<State,number>={error:3,waiting:2,ok:1,off:0};
  const key=(t:RemoteTarget):string|number=>sort==='address'?t.address.split('.').map(x=>x.padStart(3,'0')).join('.'):sort==='host'?host(t)??'':sort==='method'?method[t.kind]:sort==='cred'?cred(t):(t.last_collected_at?Date.parse(t.last_collected_at):0)+rank[targetState(t)]*1e14;
  return all.filter(t=>(view==='all'||targetState(t)===view)&&(!col||t.collector_id===col)&&(!kind||t.kind===kind)&&(!s||t.address.includes(s)||(host(t)??'').toLowerCase().includes(s)||cred(t).toLowerCase().includes(s)))
   .sort((a,b)=>{const x=key(a),y=key(b);const c=x<y?-1:x>y?1:0;return desc?-c:c})},[all,labels,view,col,kind,q,sort,desc]);
 const onSort=(k:string)=>{if(k===sort)setDesc(!desc);else{setSort(k);setDesc(k==='collect')}};
 const kpi=(v:View,num:number,label:string,cls='')=><button key={v} className={'kpi'+(view===v?' on':'')+(num&&cls?cls:'')} onClick={()=>setView(view===v&&v!=='all'?'all':v)}><b>{n(num)}</b>{label}</button>;
 const kinds=[...new Set(all.map(t=>t.kind))];
 const cur=all.find(t=>t.target_id===pick);
 const filters=!!(col||kind||q||view!=='all');
 return <div className="mk plat">
  {tabs}
  <div className="kpis" role="toolbar" aria-label="Сводка целей сбора">
   {kpi('all',all.length,' '+plural(all.length,'цель','цели','целей')+' сбора')}{kpi('error',count('error'),' с ошибкой',' m')}{kpi('waiting',count('waiting'),count('waiting')%10===1&&count('waiting')%100!==11?' ждёт первого сбора':' ждут первого сбора',' w')}{kpi('off',count('off'),count('off')%10===1&&count('off')%100!==11?' отключена':' отключены')}
  </div>
  <div className="body"><div className="content">
   {error?<div className="err" role="alert">{errorMessage(error)}</div>:null}
   {note?<div className="notice" role="status">{note}</div>:null}
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+(views.find(([k])=>k===view)?.[1]??'')} value={view} options={views} onChange={setView}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск целей" placeholder="Адрес, хост, учётные данные" value={q} onChange={e=>setQ(e.target.value)}/>
    </div>
    <div className="toolbar">
     <Drop variant="chip" aria="Коллектор" label={'Коллектор: '+(col?cols.find(([k])=>k===col)?.[1]??'':'все')} value={col} options={[['','все'],...cols]} onChange={setCol}/>{col?<button className="chip-x" aria-label="Убрать фильтр коллектора" onClick={()=>setCol('')}>×</button>:null}
     <Drop variant="chip" aria="Способ" label={'Способ: '+(kind?method[kind as CollectKind]:'все')} value={kind} options={[['','все'],...kinds.map(k=>[k,method[k]] as [string,string])]} onChange={setKind}/>{kind?<button className="chip-x" aria-label="Убрать фильтр способа" onClick={()=>setKind('')}>×</button>:null}
     <Drop variant="chip" aria="Добавить фильтр" label="+ Фильтр" value="" options={[['','—'],...views.filter(([k])=>k!=='all').map(([k,l])=>[k,'Состояние: '+l.toLowerCase()] as [string,string])]} onChange={v=>{if(v)setView(v as View)}}/>
     <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} disabled={!filters} onClick={()=>{setCol('');setKind('');setQ('');setView('all')}}>Сбросить</button>
    </div>
   </div>
   <div className="card" style={{overflow:'hidden'}}><table><thead><tr><Th k="address" label="Адрес" {...{sort,desc,onSort}}/><Th k="collect" label="Последний сбор" {...{sort,desc,onSort}}/><Th k="host" label="Хост" {...{sort,desc,onSort}}/><Th k="method" label="Способ" {...{sort,desc,onSort}}/><Th k="cred" label="Учётные данные" {...{sort,desc,onSort}}/></tr></thead><tbody>
    {shown.map(t=><tr key={t.target_id} className={'click'+(pick===t.target_id?' sel':'')} aria-selected={pick===t.target_id} onClick={()=>setPick(pick===t.target_id?'':t.target_id)}>
     <td>{t.address}</td><td><CollectCell t={t}/></td><td>{host(t)??'—'}</td><td>{method[t.kind]}</td><td>{cred(t)||'—'}</td></tr>)}
    {!items?<tr className="empty-row"><td colSpan={5}>Загрузка…</td></tr>:!shown.length?<tr className="empty-row"><td colSpan={5}>{all.length?'По фильтру целей нет':'Целей пока нет: в «Обнаружении» нажмите «Собрать подробно» у найденного устройства'}</td></tr>:null}
   </tbody></table></div>
  </div></div>
  {cur?<TargetSide key={cur.target_id} t={cur} host={host(cur)} cred={cred(cur)} collector={colName(cur)} csrf={csrf} isAdmin={isAdmin} canRun={canRun} onError={fail} onClose={()=>setPick('')} onChanged={load} onRemoved={msg=>{setPick('');setNote(msg);load()}}/>:null}
 </div>;
}

export function CollectCell({t}:{t:RemoteTarget}){
 const s=targetState(t);
 if(s==='off')return <span className="muted">отключена</span>;
 if(collectPending(t))return <span className="muted"><i className="dot" style={{background:'var(--muted)'}}/>сбор запрошен…</span>;
 if(s==='error')return <span style={{color:'var(--bad)'}}><i className="dot" style={{background:'var(--bad)'}}/>{errShort(t.last_error??'')}</span>;
 if(collectUnanswered(t))return <span style={{color:'var(--warn-text)'}}><i className="dot" style={{background:'var(--warn)'}}/>запрошен {seen(t.collect_requested_at)}, ответа нет</span>;
 if(s==='waiting')return <span style={{color:'var(--warn-text)'}}><i className="dot" style={{background:'var(--warn)'}}/>ждёт первого сбора</span>;
 return <span><i className="dot" style={{background:'var(--ok)'}}/>{seen(t.last_collected_at)}</span>;
}

const shut=(e:React.MouseEvent)=>{(e.currentTarget.closest('details') as HTMLDetailsElement|null)?.removeAttribute('open')};

function TargetSide({t,host,cred,collector,csrf,isAdmin,canRun,onError,onClose,onChanged,onRemoved}:{t:RemoteTarget;host:string|null;cred:string;collector:string;csrf:string;isAdmin:boolean;canRun:boolean;onError:(e:unknown)=>void;onClose:()=>void;onChanged:()=>void;onRemoved:(msg:string)=>void}){
 const [busy,setBusy]=useState(false),[dialog,setDialog]=useState(false),[err,setErr]=useState<unknown>(null);
 const [edit,setEdit]=useState<{revision:string;choices:CollectCredential[];selected:string}|null>(null);
 const [saved,setSaved]=useState('');
 const s=targetState(t);
 const run=async(f:()=>Promise<unknown>,after:()=>void=onChanged)=>{setBusy(true);setErr(null);try{await f();after()}catch(e){setErr(e);onError(e)}finally{setBusy(false)}};
 const patch=(body:{disabled:boolean;reset_host_key?:boolean;reset_tls_cert?:boolean})=>run(()=>api.patchRemoteTarget(t.target_id,csrf,{revision:t.revision,...body}));
 const chooseCredential=()=>run(async()=>{
  setSaved('');
  const {items}=await api.collectCredentials();
  const choices=items.filter(c=>c.active&&c.purpose==='collect'&&c.kind===t.kind&&c.credential_id!==t.credential_id&&
   (c.scope.all||c.scope.collector_ids.includes(t.collector_id)||(t.network_id!==null&&c.scope.network_ids.includes(t.network_id))));
  setEdit({revision:t.revision,choices,selected:''});
 },()=>{});
 const saveCredential=()=>{
  if(!edit?.selected||edit.revision!==t.revision)return;
  void run(async()=>{
   const updated=await api.patchRemoteTarget(t.target_id,csrf,{revision:edit.revision,credential_id:edit.selected});
   if(updated.credential_id!==edit.selected)throw new Error('Учётные данные не изменились.');
   setEdit(null);
   setSaved(updated.credential_id);
  });
 };
 const tag=s==='off'?<span className="tag">отключена</span>:s==='error'?<span className="tag m">{errShort(t.last_error??'')}</span>:s==='waiting'?<span className="tag y">ждёт первого сбора</span>:<span className="tag g">собирается</span>;
 const tls=['winrm','vsphere','ovirt','proxmox','redfish','kubernetes'].includes(t.kind)&&t.tls_cert_origin==='first_use';
 return <div className="side-r slide" role="complementary" aria-label={'Цель '+(host??t.address)} style={{width:420}}>
  <div className="dh"><h2>{host??t.address}</h2>{tag}<button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{[t.address+(t.port&&![22,5986,161,443].includes(t.port)?':'+t.port:''),method[t.kind],collector].filter(Boolean).join(' · ')}</div>
  <div className="card"><div className="lst">
   <div>Учётные данные<b>{cred||'—'}</b>{isAdmin&&s!=='off'&&!edit?<button className="a" disabled={busy} onClick={chooseCredential}>Изменить</button>:null}</div>
   {t.last_error&&s!=='off'?<div>Ошибка<b style={{whiteSpace:'normal',textAlign:'right'}}>{errName(t.last_error)}</b></div>:null}
   <div>Успешный сбор<b>{t.last_collected_at?seen(t.last_collected_at):'не было'}</b></div>
   <div>Расписание<b>{s==='off'?'не собирается':schedule(t)}</b></div>
  </div></div>
  {isAdmin&&edit?<div className="card" style={{padding:14,display:'grid',gap:10}}>
   {edit.revision!==t.revision||s==='off'?<div role="alert">Цель изменилась. Отмените выбор и откройте его заново.</div>:edit.choices.length?
    <><label>Новые учётные данные<select className="inp" disabled={busy} value={edit.selected} onChange={e=>setEdit({...edit,selected:e.target.value})}>
     <option value="">Выберите запись</option>
     {edit.choices.map(c=><option key={c.credential_id} value={c.credential_id}>{c.name}</option>)}
    </select></label>
    <div className="muted">Выбранная запись закрепится за этой целью. При ошибке входа автоматической замены не будет.</div>
    <button className="btn p" disabled={busy||!edit.selected} onClick={saveCredential}>Сохранить и собрать</button></>:
    <div role="status">Нет других активных записей для {method[t.kind]}. Проверьте назначение и область в разделе «Учётные данные».</div>}
   <button className="btn" disabled={busy} onClick={()=>{setEdit(null);setErr(null)}}>Отмена</button>
  </div>:null}
  {saved&&saved===t.credential_id?<div role="status">Учётные данные изменены. Повторный сбор запрошен.</div>:null}
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  {!edit?<>
  <div style={{display:'flex',gap:8}}>
   {canRun&&s!=='off'?<button className="btn p" disabled={busy||collectPending(t)} onClick={()=>void run(()=>api.collectTargetNow(t.target_id,csrf))}>{collectPending(t)?'Сбор запрошен…':'Проверить сейчас'}</button>:null}
   {isAdmin?<button className="btn r" disabled={busy} onClick={()=>{setErr(null);setDialog(true)}}>Удалить…</button>:null}
   {isAdmin?<details className="more-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right">
    <button className="menu-item" onClick={e=>{shut(e);void patch({disabled:s!=='off'})}}>{s==='off'?'Включить сбор':'Отключить сбор'}</button>
    {t.kind==='ssh'&&t.host_key_sha256?<button className="menu-item" onClick={e=>{shut(e);if(confirm('Сбросить запомненный ключ хоста '+t.address+'? Делайте это, только если ключ сменился законно.'))void patch({disabled:s==='off',reset_host_key:true})}}>Сбросить ключ хоста</button>:null}
    {tls?<button className="menu-item" onClick={e=>{shut(e);if(confirm('Сбросить запомненный сертификат '+t.address+'? Делайте это, только если сертификат сменился законно.'))void patch({disabled:s==='off',reset_tls_cert:true})}}>Сбросить сертификат</button>:null}
   </div></details>:null}
  </div>
  </>:null}
  {dialog?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={'Удалить цель '+t.address}>
   <h2>Удалить цель {host??t.address}</h2>
   <ul className="risk"><li>{collector?collectorLabel(collector):'коллектор'} перестаёт собирать {t.address}</li><li>собранные данные остаются в реестре</li><li>автосбор для адреса выключается</li></ul>
   {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
   <div className="modal-btns end"><button className="btn" onClick={()=>setDialog(false)}>Отмена</button><button className="btn rf" disabled={busy} onClick={()=>void run(()=>api.deleteRemoteTarget(t.target_id,csrf,t.revision).then(r=>{setDialog(false);onRemoved('Цель '+r.address+' удалена'+(r.auto_excluded?'; автосбор для адреса выключен':''))}),()=>undefined)}>Удалить цель</button></div>
  </div></div>:null}
 </div>;
}
