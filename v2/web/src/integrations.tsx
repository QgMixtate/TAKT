import {useEffect,useState} from 'react';
import {Panel,Pill,Split,StateDot} from './ui';
import {FilterBar,useFilter,useRows,type FDef,type FView} from './filters';
import type {Subject} from './api';
import {api,ApiError,errorMessage,type CSVImportResult,type DirectorySettingsView,type DirectoryTestResult,type DirectoryWebSettings,type DirectorySyncStatus,type SyncRun,type WebhookDelivery,type WebhookEventType,type WebhookList,type WebhookSubscription} from './api';

// C31.02 — интеграции в Web: синхронизация оргструктуры из Active Directory (только чтение) и CSV ручных полей активов.
const time=(v:string)=>new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'});
const expired=(e:unknown,onExpired:()=>void)=>{if(e instanceof ApiError&&e.status===401)onExpired()};


const presets:Record<string,Partial<DirectoryWebSettings>>={
 ad:{user_filter:'(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))',guid_attribute:'objectGUID',login_attribute:'sAMAccountName',changed_attribute:'whenChanged'},
 openldap:{user_filter:'(objectClass=inetOrgPerson)',guid_attribute:'entryUUID',login_attribute:'uid',changed_attribute:'modifyTimestamp'}};

// C31.05 — настройка синхронизации в Web: пароль только записывается (в хранилище секретов центра), обратно не показывается.
export function DirectorySettingsForm({csrf,onExpired,onSaved,onClose}:{csrf:string;onExpired:()=>void;onSaved:()=>void;onClose:()=>void}){
 const [view,setView]=useState<DirectorySettingsView|null>(null),[s,setS]=useState<DirectoryWebSettings>({url:'',base_dn:'',bind_dn:'',...presets.ad,interval_minutes:15}),[password,setPassword]=useState('');
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[test,setTest]=useState<DirectoryTestResult|null>(null);
 useEffect(()=>{api.directorySettings().then(v=>{setView(v);if(v.settings)setS(v.settings)}).catch(e=>{setError(e);expired(e,onExpired)})},[]);
 if(!view)return error?<div className="error" role="alert">{errorMessage(error)}</div>:null;
 if(view.source==='config')return <div className="notice">Синхронизация задана в конфигурации центра (блок <code>ldap_sync</code>) — здесь только просмотр. <button className="text-link" onClick={onClose}>Закрыть</button></div>;
 if(!view.secrets_available)return <div className="notice">Центр не может хранить пароль служебной учётки: не включено хранилище секретов интеграций (OpenBao, раздел <code>integrations_path</code>) — см. руководство администратора, раздел «Установка». <button className="text-link" onClick={onClose}>Закрыть</button></div>;
 const body=()=>({revision:view.revision??'',settings:{...s,interval_minutes:Number(s.interval_minutes)||undefined},...(password?{password}:{})});
 const set=(k:keyof DirectoryWebSettings)=>(e:{target:{value:string}})=>setS({...s,[k]:e.target.value});
 async function act(fn:()=>Promise<void>){setBusy(true);setError(null);try{await fn()}catch(e){setError(e);expired(e,onExpired)}finally{setBusy(false)}}
 return <form className="directory-form" onSubmit={e=>{e.preventDefault();void act(async()=>{await api.saveDirectorySettings(csrf,body());setPassword('');onSaved();onClose()})}}>
  <h3>Подключение к Active Directory</h3>
  <label>Адрес контроллера<input aria-label="Адрес контроллера" placeholder="ldaps://dc01.corp.example:636" value={s.url} onChange={set('url')}/></label>
  <label>Базовый DN (base DN)<input aria-label="Base DN" placeholder="DC=corp,DC=example" value={s.base_dn} onChange={set('base_dn')}/></label>
  <label>Учётка только для чтения (DN)<input aria-label="Bind DN" placeholder="CN=svc-surveyscan-read,OU=Service,DC=corp,DC=example" value={s.bind_dn} onChange={set('bind_dn')}/></label>
  <label>Пароль учётки<input aria-label="Пароль учётки" type="password" autoComplete="new-password" placeholder={view.password_set?'сохранён — оставьте пустым, чтобы не менять':'обязательно при первой настройке'} value={password} onChange={e=>setPassword(e.target.value)}/></label>
  <label>Тип каталога<select aria-label="Тип каталога" value={s.guid_attribute==='entryUUID'?'openldap':'ad'} onChange={e=>setS({...s,...presets[e.target.value]})}><option value="ad">Active Directory</option><option value="openldap">OpenLDAP / совместимый</option></select></label>
  <label>Фильтр людей<input aria-label="Фильтр людей" value={s.user_filter??''} onChange={set('user_filter')}/></label>
  <label>Группы как команды (фильтр, необязательно)<input aria-label="Фильтр групп" placeholder="(&(objectClass=group)(cn=IT-*))" value={s.group_filter??''} onChange={set('group_filter')}/></label>
  <label>Кто попадает в оргструктуру<select aria-label="Кто попадает в оргструктуру" value={s.people??'all'} onChange={e=>setS({...s,people:e.target.value as 'all'|'selected'})}><option value="all">все пользователи AD</option><option value="selected">только добавленные во вкладке «Пользователи AD»</option></select></label>
  <label>Имя контроллера в сертификате (если адрес — IP)<input aria-label="Имя в сертификате" placeholder="dc01.corp.example" value={s.tls_server_name??''} onChange={set('tls_server_name')}/></label>
  <label>Сертификат CA контроллера (PEM, если не доверен системой)<textarea aria-label="Сертификат CA" rows={3} placeholder="-----BEGIN CERTIFICATE-----" value={s.ca_certificate_pem??''} onChange={set('ca_certificate_pem')}/></label>
  <label>Интервал, минут<input aria-label="Интервал" type="number" min={1} max={1440} value={s.interval_minutes??15} onChange={e=>setS({...s,interval_minutes:Number(e.target.value)})}/></label>
  {test?<div className={test.ok?'notice':'error'} role="status">{test.ok?`Подключение работает: найдено людей ${test.people_found}, команд ${test.teams_found}. Ничего не изменено.`:'Не удалось: '+test.error}</div>:null}
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <div className="org-form"><button type="button" className="button small secondary" disabled={busy||!s.url||!s.base_dn||!s.bind_dn} onClick={()=>void act(async()=>setTest(await api.testDirectory(csrf,body())))}>Проверить подключение</button>
   <button className="button small" disabled={busy||!s.url||!s.base_dn||!s.bind_dn||(!view.password_set&&!password)}>Сохранить</button>
   {view.revision?<button type="button" className="button small secondary" disabled={busy} onClick={()=>{if(window.confirm('Подтвердите: отключить синхронизацию с AD. Люди из каталога останутся, но обновляться не будут.'))void act(async()=>{await api.deleteDirectorySettings(csrf,view.revision!);onSaved();onClose()})}}>Отключить</button>:null}
   <button type="button" className="text-link" onClick={onClose}>Отмена</button></div>
 </form>;
}


// ISSUES №145 — вкладка «Каталог AD/LDAP» в «Оргструктуре»: подключение, расписание, последняя синхронизация,
// ошибки и замечания, кто пришёл и кто выбыл (по прогонам; поимённо — выбывшие люди каталога).
export function DirectoryTab({csrf,onExpired,onSynced}:{csrf:string;onExpired:()=>void;onSynced:()=>void}){
 const [status,setStatus]=useState<DirectorySyncStatus|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[editing,setEditing]=useState(false),[left,setLeft]=useState<Subject[]>([]),[n,setN]=useState(0);
 useEffect(()=>{api.directorySync().then(setStatus).catch(e=>{setError(e);expired(e,onExpired)});api.subjects('person',true).then(p=>setLeft(p.items.filter(s=>s.origin==='ldap'&&!s.active))).catch(e=>expired(e,onExpired))},[n]);
 async function run(mode:'full'|'auto'){setBusy(true);setError(null);try{await api.runDirectorySync(csrf,mode);onSynced()}catch(e){setError(e);expired(e,onExpired)}finally{setBusy(false);setN(x=>x+1)}}
 if(!status)return error?<div className="error" role="alert">{errorMessage(error)}</div>:<p className="muted" role="status">Загрузка…</p>;
 if(editing)return <Panel title="Подключение к каталогу"><DirectorySettingsForm csrf={csrf} onExpired={onExpired} onSaved={()=>{setN(x=>x+1);onSynced()}} onClose={()=>setEditing(false)}/></Panel>;
 if(!status.configured)return <Panel title="Каталог AD/LDAP"><div className="empty"><h3>Каталог не подключён</h3><p>Люди и команды ведутся в «Оргструктуре» вручную. После подключения сотрудники, команды из групп и выбытие будут приходить из Active Directory или OpenLDAP (только чтение).</p><button className="button primary-sm" onClick={()=>setEditing(true)}>Подключить каталог</button></div>{error?<div className="error" role="alert">{errorMessage(error)}</div>:null}</Panel>;
 const last=status.runs[0],lastOk=status.runs.find(r=>r.status==='succeeded'),problems=last?.counters.problems??[];
 const came=(r:SyncRun)=>(r.counters.created??0)+(r.counters.reactivated??0);
 const side=<>
  <Panel title="Выбыли из каталога" flush>{left.length?<table className="panel-table"><tbody>{left.slice(0,50).map(s=><tr key={s.subject_id}><td>{s.name}<small className="muted mono"> {s.directory_login??''}</small></td><td className="muted">{s.synced_at?time(s.synced_at):''}</td></tr>)}</tbody></table>:<p className="muted pad">Выбывших нет.</p>}
   {left.length>50?<p className="muted pad">и ещё {left.length-50}</p>:null}</Panel>
  <p className="muted">Выбывший из каталога не входит в ТАКТ; его роли по активам и системам передаются команде (резерв площадки). Людей и команды с отметкой «AD» здесь не переименовывают и не отключают.</p>
 </>;
 return <Split side={side}>
  <div className="dir-strip">
   <div><span>Подключение</span><b>{status.source??'—'}</b><small>{status.teams_enabled?'команды — из групп':'без команд из групп'}</small></div>
   <div><span>Расписание</span><b>каждые {status.interval_minutes} мин</b><small>полная — раз в {status.full_sync_hours} ч</small></div>
   <div><span>Последняя синхронизация</span><b className={last?.status==='failed'?'problem-text':''}>{last?time(last.started_at):'не было'}</b><small>{last?(last.status==='failed'?'ошибка':'успешно')+' · '+(last.mode==='full'?'полная':'изменения'):''}{last&&lastOk&&last!==lastOk?' · последняя успешная '+time(lastOk.started_at):''}</small></div>
   <div><span>Ошибки и замечания</span><b className={last?.status==='failed'||problems.length?'problem-text':''}>{last?.status==='failed'?'ошибка':problems.length?problems.length+' замеч.':'нет'}</b><small>в последнем прогоне</small></div>
  </div>
  <div className="form-row dir-actions"><button className="button primary-sm" disabled={busy} onClick={()=>void run('auto')}>{busy?'Синхронизация…':'Синхронизировать сейчас'}</button><button className="button small" disabled={busy} onClick={()=>void run('full')}>Полная синхронизация</button><button className="button small" onClick={()=>setEditing(true)}>Настройки подключения</button></div>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  {last?.status==='failed'||problems.length?<Panel title="Ошибки и замечания последнего прогона">{last?.status==='failed'?<p className="problem-text">{last.error??'Ошибка без описания'}</p>:null}{problems.length?<ul className="plain-list">{problems.map((x,i)=><li key={i}>{x}</li>)}</ul>:null}</Panel>:null}
  <Panel title={'Синхронизации · '+status.runs.length} flush>{status.runs.length?<div className="table-scroll"><table className="panel-table"><thead><tr><th>Время</th><th>Режим</th><th>Итог</th><th className="num">Людей</th><th className="num">Команд</th><th className="num">Пришли</th><th className="num">Изменено</th><th className="num">Выбыли</th><th className="num">Передано ролей</th></tr></thead><tbody>
   {status.runs.map(r=><tr key={r.run_id}><td>{time(r.started_at)}</td><td>{r.mode==='full'?'полная':'изменения'}</td><td>{r.status==='failed'?<Pill tone="red">ошибка</Pill>:<Pill tone="green">успешно</Pill>}{r.counters.problems?.length?<small className="amber-text"> {r.counters.problems.length} замеч.</small>:null}</td><td className="num">{r.counters.people_seen??0}</td><td className="num">{r.counters.teams_seen??0}</td><td className="num">{came(r)}</td><td className="num">{r.counters.updated??0}</td><td className="num">{r.counters.deactivated??0}</td><td className="num">{r.counters.assignments_reassigned??0}</td></tr>)}
  </tbody></table></div>:<p className="muted pad">Синхронизаций ещё не было.</p>}</Panel>
 </Split>;
}

const statusNames:Record<string,string>={applied:'будет применено',unchanged:'без изменений',stale_revision:'карточку уже изменили',not_found:'актив не найден',invalid:'ошибка в поле'};

export function CSVPanel({csrf,canWrite,onExpired,onImported}:{csrf:string;canWrite:boolean;onExpired:()=>void;onImported:()=>void}){
 const [text,setText]=useState(''),[name,setName]=useState(''),[result,setResult]=useState<CSVImportResult|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[done,setDone]=useState('');
 async function send(dry:boolean){setBusy(true);setError(null);setDone('');try{const r=await api.importCSV(csrf,text,dry);if(dry)setResult(r);else{setResult(null);setText('');setName('');setDone(`Применено строк: ${r.counts.applied}. Остальные — без изменений или с замечаниями (${r.counts.stale_revision+r.counts.not_found+r.counts.invalid}).`);onImported()}}catch(e){setError(e);expired(e,onExpired)}finally{setBusy(false)}}
 const issues=result?.results.filter(r=>r.status!=='applied'&&r.status!=='unchanged')??[];
 return <section className="table-panel csv-panel"><div className="table-toolbar"><h2>Обмен с Excel / 1С</h2><a className="button small secondary" href="/api/v1/assets/export.csv" download>⇩ Выгрузить CSV</a></div>
  <p className="muted">В файле можно менять имя, назначение, критичность, теги и класс. Пустая ячейка — не менять; «-» в классе — снять. Строка применяется, только если карточку не меняли после выгрузки.</p>
  {canWrite?<div className="org-form"><label className="button small secondary">Выбрать файл…<input type="file" accept=".csv,text/csv" hidden onChange={e=>{const f=e.target.files?.[0];setResult(null);setDone('');if(f){setName(f.name);void f.text().then(setText)}}}/></label>{name?<span className="mono">{name}</span>:null}<button className="button small" disabled={busy||!text} onClick={()=>void send(true)}>Проверить</button>{result&&result.counts.applied>0?<button className="button small" disabled={busy} onClick={()=>{if(window.confirm(`Подтвердите: применить ${result.counts.applied} строк. Изменения попадут в историю и аудит.`))void send(false)}}>Применить</button>:null}</div>:null}
  {result?<div role="status">Проверка: применится {result.counts.applied}, без изменений {result.counts.unchanged}, устарело {result.counts.stale_revision}, не найдено {result.counts.not_found}, ошибок {result.counts.invalid}.
   {issues.length?<div className="table-scroll"><table><thead><tr><th>Строка</th><th>Актив</th><th>Итог</th></tr></thead><tbody>{issues.slice(0,100).map(r=><tr key={r.line}><td>{r.line}</td><td className="mono">{r.asset_uid}</td><td>{statusNames[r.status]}{r.field?' «'+r.field+'»':''}</td></tr>)}</tbody></table></div>:null}</div>:null}
  {done?<div className="notice" role="status">{done}</div>:null}
  {error?<div className="error" role="alert">{error instanceof ApiError&&error.code==='INVALID_INPUT'?'Файл не похож на выгрузку ТАКТ (первая строка «#surveyscan-assets-csv;v1»).':errorMessage(error)}</div>:null}
 </section>;
}

// C31.03 — исходящие уведомления (webhook): подписки, секрет подписи (показывается один раз), доставки и ручной повтор.
const eventNames:Record<string,string>={'ticket.created.v1':'Новое обращение','ticket.state_changed.v1':'Смена состояния обращения','ticket.assigned.v1':'Назначение обращения','ticket.sla_warning.v1':'SLA: скоро нарушение','ticket.sla_breached.v1':'SLA: нарушение срока','asset.created.v1':'Новый актив','asset.facts_changed.v1':'Изменение актива','responsibility.assigned.v1':'Смена ответственного','observation.recorded.v1':'Получены данные сбора','source.contact_updated.v1':'Связь источника','source.profile_updated.v1':'Профиль источника','alarm.opened.v1':'Тревога открыта','alarm.escalated.v1':'Тревога: авария','alarm.closed.v1':'Тревога закрыта'};
const deliveryNames:Record<string,string>={pending:'в очереди',delivered:'доставлено',dead:'не доставлено'};

export function WebhooksView({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 // C53.07 (макет «Интеграции»): получатели и журнал доставок слева, новый получатель и синхронизация с AD справа.
 const [list,setList]=useState<WebhookList|null>(null),[url,setUrl]=useState(''),[types,setTypes]=useState<WebhookEventType[]>(['asset.facts_changed.v1','responsibility.assigned.v1']);
 const [secret,setSecret]=useState(''),[open,setOpen]=useState(''),[dstate,setDstate]=useState<''|'pending'|'delivered'|'dead'>(''),[deliveries,setDeliveries]=useState<WebhookDelivery[]>([]),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const load=()=>{api.webhooks().then(l=>{setList(l);setOpen(o=>o||(l.items.find(x=>x.dead)??l.items[0])?.subscription_id||'')}).catch(e=>{setError(e);expired(e,onExpired)})};
 useEffect(load,[]);
 const fs=useFilter('hooks');
 const hviews:FView<WebhookSubscription>[]=[['all','Все получатели',null],['active','Включённые',s=>s.active],['dead','Есть сбои',s=>s.dead>0],['off','Выключенные',s=>!s.active]];
 const hdefs:FDef<WebhookSubscription>[]=[{key:'event',label:'Событие',get:s=>s.event_types,name:v=>eventNames[v]??v},{key:'state',label:'Состояние',get:s=>!s.active?'off':s.dead?'dead':'ok',name:v=>({off:'выключена',dead:'есть сбои',ok:'доставляется'} as Record<string,string>)[v]??v},{key:'queue',label:'Очередь',get:s=>s.pending?'yes':'no',name:v=>v==='yes'?'есть в очереди':'пусто'}];
 const hr=useRows(list?.items??[],fs,hviews,hdefs,s=>s.url+' '+s.event_types.map(t=>eventNames[t]??t).join(' '));
 useEffect(()=>{setDeliveries([]);if(open)api.webhookDeliveries(open,dstate).then(p=>setDeliveries(p.items)).catch(e=>{setError(e);expired(e,onExpired)})},[open,dstate,list]);
 async function act(fn:()=>Promise<unknown>){setBusy(true);setError(null);try{await fn();load()}catch(e){setError(e);expired(e,onExpired)}finally{setBusy(false)}}
 if(!list)return error?<div className="error" role="alert">{errorMessage(error)}</div>:null;
 const sel=list.items.find(x=>x.subscription_id===open);
 const side=<>
  <div><h2>Новый получатель</h2><p className="sub">Каждый запрос подписан (HMAC-SHA256); при сбое — повторы с нарастающей паузой.</p></div>
  {!list.enabled?(list.can_enable?<div className="notice" role="status">Интеграции выключены. Центр создаст ключ подписи сам и будет хранить его в защищённом хранилище. <button className="button small" disabled={busy} onClick={()=>void act(async()=>setList(await api.enableWebhooks(csrf)))}>Включить уведомления</button></div>
   :<div className="notice" role="status">Интеграции недоступны: не включено хранилище секретов интеграций центра (OpenBao, раздел <code>integrations_path</code>) — см. руководство администратора, раздел «Установка».</div>):null}
  {secret?<div className="notice" role="status"><strong>Секрет подписи — сохраните его сейчас, больше он не показывается:</strong><div className="mono secret">{secret}</div>Получатель проверяет заголовок <code>X-SurveyScan-Signature: v1=HMAC-SHA256(секрет, timestamp + "." + тело)</code> и отбрасывает повторы по <code>X-SurveyScan-Event-Id</code>.<div><button className="button small" onClick={()=>setSecret('')}>Сохранил</button></div></div>:null}
  {list.enabled?<form className="form-grid" onSubmit={e=>{e.preventDefault();void act(async()=>{const r=await api.createWebhook(csrf,{url:url.trim(),event_types:types});setSecret(r.signing_secret);setUrl('')})}}>
   <label>Адрес (HTTPS)<input aria-label="Адрес получателя" placeholder="https://itsm.example/hook" value={url} onChange={e=>setUrl(e.target.value)}/></label>
   <fieldset className="checks"><legend>События</legend>{list.event_types.map(t=><label key={t} className="inline-check"><input type="checkbox" checked={types.includes(t)} onChange={e=>setTypes(e.target.checked?[...types,t]:types.filter(x=>x!==t))}/> {eventNames[t]??t}</label>)}</fieldset>
   <div className="form-row"><button className="button primary-sm" disabled={busy||!url.trim()||!types.length}>Подписать</button><span className="muted">Секрет подписи покажется один раз</span></div></form>:null}
 </>;
 return <><div className="screen-head"><h1>Интеграции</h1><span className="muted">{list.items.length}</span></div><Split wide side={side}>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <Panel title={'Получатели · '+list.items.length} flush>{list.items.length?<div style={{padding:'10px 12px 0'}}><FilterBar fs={fs} views={hr.views} fields={hr.fields} placeholder="Адрес или событие" aria="Поиск получателей" total={hr.shown.length}/></div>:null}{list.items.length?<div className="table-scroll"><table className="panel-table"><thead><tr><th>Получатель</th><th>События</th><th className="num">Доставлено</th><th className="num">В очереди</th><th className="num">Не доставлено</th><th>Состояние</th><th/></tr></thead><tbody>{!hr.shown.length?<tr><td colSpan={7} className="muted">Совпадений нет — измените представление, поиск или фильтры</td></tr>:null}{hr.shown.map(s=><tr key={s.subscription_id} className={s.subscription_id===open?'selected':''}><td className="mono">{s.url}</td><td>{s.event_types.map(t=>eventNames[t]??t).join(', ')}</td><td className="num">{s.delivered}</td><td className="num">{s.pending}</td><td className={'num'+(s.dead?' problem-text':'')}>{s.dead}</td><td><StateDot tone={!s.active?'grey':s.dead?'red':'green'}>{!s.active?'выключена':s.dead?'есть сбои':'доставляется'}</StateDot></td>
   <td><button className="link" onClick={()=>setOpen(s.subscription_id)}>Доставки</button> · <button className="link" disabled={busy} onClick={()=>void act(()=>api.patchWebhook(s.subscription_id,csrf,{revision:s.revision,active:!s.active}))}>{s.active?'Выключить':'Включить'}</button></td></tr>)}</tbody></table></div>:<p className="muted pad">Получателей нет. Добавьте адрес в блоке «Новый получатель» — ITSM, мониторинг или SIEM начнут получать события реестра.</p>}</Panel>
  {sel?<Panel title={'Доставки · '+sel.url} right={<select aria-label="Итог доставки" value={dstate} onChange={e=>setDstate(e.target.value as typeof dstate)}><option value="">Итог: все</option><option value="delivered">доставлено</option><option value="pending">в очереди</option><option value="dead">не доставлено</option></select>} flush>
   {deliveries.length?<div className="table-scroll"><table className="panel-table"><thead><tr><th>Время</th><th>Событие</th><th>Итог</th><th className="num">Попыток</th><th>Ответ</th><th/></tr></thead><tbody>{deliveries.map(d=><tr key={d.event_id}><td>{time(d.occurred_at)}</td><td>{eventNames[d.event_type]??d.event_type}<small className="mono"> {d.event_id.slice(0,8)}</small></td><td><Pill tone={d.state==='dead'?'red':d.state==='pending'?'amber':'green'}>{deliveryNames[d.state]}{d.state==='pending'&&d.next_attempt_at?', повтор '+time(d.next_attempt_at):''}</Pill></td><td className="num">{d.attempts}</td><td className="muted">{d.last_error??(d.last_status?String(d.last_status):'—')}</td><td>{d.state==='dead'?<button className="link" disabled={busy} onClick={()=>{if(window.confirm('Подтвердите: отправить событие повторно. Действие попадёт в аудит.'))void act(()=>api.retryWebhook(open,d.event_id,csrf))}}>Повторить</button>:null}</td></tr>)}</tbody></table></div>:<p className="muted pad">Доставок пока нет.</p>}</Panel>:null}
  <p className="muted">Недоставленное после всех повторов можно отправить вручную; повтор и изменения подписок записываются в аудит.</p>
 </Split></>;
}
