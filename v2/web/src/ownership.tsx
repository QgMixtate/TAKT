import {useEffect,useState} from 'react';
import {DirectoryPeopleTab} from './directory_people';
import {Panel,StateDot} from './ui';
import {FilterBar,useFilter,useRows,type FDef,type FView,type FOpt} from './filters';
import {CenterAdminsTab} from './admins';
import {api,ApiError,errorMessage,type LoginRole,type SubjectLoginDetail,type AssetAssignments,type OrgOverview,type RoleName,type Subject,type WorklistItem,type WorklistPage,type Ticket} from './api';

// C27 — ответственность в Web: роли актива и история передач, рабочие списки и массовое назначение, оргструктура.
export const roleNames:Record<RoleName,string>={accountable:'Ответственный',business_owner:'Бизнес-владелец',technical:'Технический ответственный',custodian:'Пользователь (хранитель)'};
const reasonNames:Record<string,string>={SITE_FALLBACK:'резервная команда площадки',MANUAL_ASSIGNMENT:'назначено оператором',SUBJECT_DEACTIVATED:'прежний ответственный выбыл',ASSET_MERGE:'при слиянии карточек'};
const scopes:[string,string][]=[['mine','На мне'],['team','На моих командах'],['unassigned','Не распределено'],['attention','Требует передачи']];
const time=(v:string)=>new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'});
const confirmAction=(what:string)=>window.confirm('Подтвердите: '+what+'. Изменение попадёт в историю и аудит.');
const expired=(e:unknown,onExpired:()=>void)=>{if(e instanceof ApiError&&e.status===401)onExpired()};

function useSubjects(onExpired:()=>void,inactive=false):[Subject[],()=>void]{
 const [items,setItems]=useState<Subject[]>([]),[n,setN]=useState(0);
 useEffect(()=>{let live=true;api.subjects('',inactive).then(p=>{if(live)setItems(p.items)}).catch(e=>expired(e,onExpired));return()=>{live=false}},[n,inactive]);
 return [items,()=>setN(x=>x+1)];
}
function SubjectSelect({subjects,role,value,onChange,label}:{subjects:Subject[];role:RoleName;value:string;onChange:(v:string)=>void;label:string}){
 return <select aria-label={label} value={value} onChange={e=>onChange(e.target.value)}><option value="">Выберите…</option>{subjects.filter(s=>s.active&&(role!=='custodian'||s.kind==='person')).map(s=><option key={s.subject_id} value={s.subject_id}>{s.kind==='team'?'Команда: ':''}{s.name}{s.site_fallback?' (резервная)':''}</option>)}</select>;
}

export function AssignmentsTab({asset,csrf,onExpired}:{asset:string;csrf:string;onExpired:()=>void}){
 const [data,setData]=useState<AssetAssignments|null>(null),[error,setError]=useState<unknown>(null),[n,setN]=useState(0);
 const [subjects]=useSubjects(onExpired);
 const [role,setRole]=useState<RoleName>('accountable'),[subject,setSubject]=useState(''),[note,setNote]=useState(''),[busy,setBusy]=useState(false);
 useEffect(()=>{let live=true;setError(null);api.assignments(asset).then(d=>{if(live)setData(d)}).catch(e=>{if(live){setError(e);expired(e,onExpired)}});return()=>{live=false}},[asset,n]);
 async function act(body:{role:RoleName;subject_id:string|null},what:string){if(!data||!confirmAction(what))return;setBusy(true);setError(null);try{setData(await api.assign(asset,csrf,{...body,note:note.trim()||undefined,expected_version:data.version}));setSubject('');setNote('')}catch(e){setError(e);expired(e,onExpired);setN(x=>x+1)}finally{setBusy(false)}}
 if(!data)return error?<div className="error" role="alert">{errorMessage(error)}</div>:<p role="status">Загружаем…</p>;
 const byRole=Object.fromEntries(data.active.map(a=>[a.role,a]));
 return <div className="tab-body">
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <dl className="roles">{(Object.keys(roleNames) as RoleName[]).map(r=><div key={r}><dt>{roleNames[r]}</dt><dd>{byRole[r]?<>{byRole[r].subject_kind==='team'?'Команда: ':''}{byRole[r].subject_name}<small>с {time(byRole[r].valid_from)} · {reasonNames[byRole[r].reason_code]??byRole[r].reason_code}</small>{r!=='accountable'?<button className="text-link" disabled={busy} onClick={()=>void act({role:r,subject_id:null},'снять роль «'+roleNames[r]+'»')}>Снять</button>:null}</>:<span className="muted">не назначен</span>}</dd></div>)}</dl>
  <div className="relation-form"><select aria-label="Роль" value={role} onChange={e=>{setRole(e.target.value as RoleName);setSubject('')}}>{(Object.keys(roleNames) as RoleName[]).map(r=><option key={r} value={r}>{roleNames[r]}</option>)}</select>
   <SubjectSelect subjects={subjects} role={role} value={subject} onChange={setSubject} label="Кому передать"/>
   <input aria-label="Основание" placeholder="Основание (необязательно)" value={note} maxLength={1024} onChange={e=>setNote(e.target.value)}/>
   <button className="button small" disabled={busy||!subject} onClick={()=>void act({role,subject_id:subject},'передать роль «'+roleNames[role]+'»')}>Передать</button></div>
  <h4>История передач</h4>
  <table className="mini-table"><thead><tr><th>Роль</th><th>Исполнитель</th><th>Период</th><th>Основание</th></tr></thead><tbody>{data.history.map((h,i)=><tr key={i}><td>{roleNames[h.role]}</td><td>{h.subject_name}</td><td>{time(h.valid_from)} — {h.valid_to?time(h.valid_to):'сейчас'}</td><td>{reasonNames[h.reason_code]??h.reason_code}{h.note?<small>{h.note}</small>:null}<small className="mono">{h.actor_ref}</small></td></tr>)}</tbody></table>
 </div>;
}

export function WorklistView({csrf,canWrite,onOpenAsset,onNavigate,onExpired}:{csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onNavigate?:(view:string)=>void;onExpired:()=>void}){
 // C53.07 (макет «Мои задачи»): показатели по спискам, обращения на мне и требующее передачи, затем список с массовым назначением.
 const fs=useFilter('worklist','mine'),scope=fs.view,setScope=fs.setView;
 const [items,setItems]=useState<WorklistItem[]>([]),[next,setNext]=useState<string|null>(null),[error,setError]=useState<unknown>(null),[notice,setNotice]=useState(''),[loading,setLoading]=useState(false),[n,setN]=useState(0);
 const [selected,setSelected]=useState<string[]>([]),[role,setRole]=useState<RoleName>('accountable'),[subject,setSubject]=useState(''),[busy,setBusy]=useState(false);
 const [subjects]=useSubjects(onExpired);
 const [sum,setSum]=useState<Record<string,WorklistPage|null>>({}),[tickets,setTickets]=useState<Ticket[]|null>(null);
 useEffect(()=>{for(const [k] of scopes)api.worklist(k).then(p=>setSum(x=>({...x,[k]:p}))).catch(e=>{setSum(x=>({...x,[k]:null}));expired(e,onExpired)});api.tickets({mine:true}).then(p=>setTickets(p.items.filter(t=>t.state!=='closed'&&t.state!=='resolved'))).catch(e=>{setTickets([]);expired(e,onExpired)})},[n]);
 async function load(cursor:string|null){setLoading(true);setError(null);try{const p=await api.worklist(scope,cursor);setItems(x=>cursor?[...x,...p.items]:p.items);setNext(p.next_cursor)}catch(e){setError(e);expired(e,onExpired)}finally{setLoading(false)}}
 useEffect(()=>{setSelected([]);void load(null)},[scope,n]);
 async function bulk(){
  const chosen=items.filter(i=>selected.includes(i.asset_uid));if(!chosen.length||!subject||!confirmAction('назначить роль «'+roleNames[role]+'» для '+chosen.length+' актив(ов)'))return;
  setBusy(true);setError(null);setNotice('');
  try{const r=await api.bulkAssign(csrf,{role,subject_id:subject,items:chosen.map(i=>({asset_uid:i.asset_uid,expected_version:i.version}))});setNotice('Назначено: '+r.applied+(r.unchanged?', уже было так: '+r.unchanged:'')+'.');setSubject('');setN(x=>x+1)}
  catch(e){if(e instanceof ApiError&&e.status===412){setNotice('Некоторые активы изменились, пока вы выбирали: ничего не изменено, список обновлён — повторите.');setN(x=>x+1)}else{setError(e);expired(e,onExpired)}}
  finally{setBusy(false)}
 }
 const accountable=(i:WorklistItem)=>i.assignments.find(a=>a.role==='accountable');
 const count=(k:string)=>sum[k]===undefined?'…':sum[k]===null?'—':sum[k]!.items.length+(sum[k]!.next_cursor?'+':'');
 const kpiNote:Record<string,string>={mine:'вы — ответственный',team:'на ваших командах',unassigned:'без ответственного',attention:'ответственный выбыл'};
 const name=(i:WorklistItem)=>i.display_name??i.observed_hostname??'Без имени';
 // Шаблон 19: представление — список (сервер), поиск и «+ Фильтр» — по загруженным строкам.
 const wdefs:FDef<WorklistItem>[]=[{key:'acc',label:'Ответственный',get:i=>accountable(i)?.subject_name??'нет ответственного'},{key:'roles',label:'Другие роли',get:i=>{const r=i.assignments.filter(a=>a.role!=='accountable').map(a=>roleNames[a.role as RoleName]??a.role);return r.length?r:['нет']}},
  {key:'reason',label:'Причина',get:i=>reasonNames[accountable(i)?.reason_code??'']??null}];
 const wr=useRows(items,fs,[],wdefs,i=>name(i)+' '+(i.observed_hostname??'')+' '+i.asset_uid);
 const shown=wr.shown;
 const wviews:FOpt[]=scopes.map(([k,v])=>[k,v,sum[k]?sum[k]!.items.length:undefined]);
 const hour=new Date().getHours(),hello=hour<5?'Доброй ночи':hour<12?'Доброе утро':hour<18?'Добрый день':'Добрый вечер';
 return <>
  <div className="greet"><h2>{hello}</h2><p className="muted">{sum.mine===undefined?'Считаем вашу зону ответственности…':'Вы отвечаете за '+count('mine')+' акт. лично и '+count('team')+' — через команды; нераспределённых: '+count('unassigned')+'.'}</p></div>
  <div className="kpi-cards">{scopes.map(([k,v])=><button key={k} className={(k==='attention'?'amber':'')+(scope===k?' active':'')} aria-pressed={scope===k} onClick={()=>setScope(k)}><small>{v}</small><b>{count(k)}</b><span>{kpiNote[k]}</span></button>)}
   <button className={tickets?.length?'warn':''} onClick={()=>onNavigate?.('tickets')}><small>Обращения на мне</small><b>{tickets?tickets.length:'…'}</b><span>открытые</span></button></div>
  <div className="two-col">
   <Panel title={'Обращения на мне · '+(tickets?.length??'…')} right={<button className="link" onClick={()=>onNavigate?.('tickets')}>все →</button>} flush>{tickets&&tickets.length?<ul className="task-list">{tickets.slice(0,5).map(t=><li key={t.ticket_id}><StateDot tone={t.priority<=2?'red':t.priority===3?'amber':'grey'}/><b>{t.number}</b><span className="muted">{t.title}</span><span className="right"><button className="link" onClick={()=>onNavigate?.('tickets')}>Открыть</button></span></li>)}</ul>:<p className="muted pad">{tickets?'Открытых обращений на вас нет.':'Загрузка…'}</p>}</Panel>
   <Panel title={'Требует передачи · '+count('attention')} right={<button className="link" onClick={()=>setScope('attention')}>все →</button>} flush>{sum.attention&&sum.attention.items.length?<ul className="task-list">{sum.attention.items.slice(0,5).map(i=><li key={i.asset_uid}><StateDot tone="amber"/><b>{name(i)}</b><span className="muted">{accountable(i)?.subject_name??'нет ответственного'}{reasonNames[accountable(i)?.reason_code??'']?' · '+reasonNames[accountable(i)!.reason_code]:''}</span><span className="right"><button className="link" onClick={()=>onOpenAsset(i.asset_uid)}>Карточка</button></span></li>)}</ul>:<p className="muted pad">{sum.attention===undefined?'Загрузка…':'Передавать нечего.'}</p>}</Panel>
  </div>
  <Panel title={(scopes.find(s=>s[0]===scope)?.[1]??'')+' · '+count(scope)} flush>
  <div style={{padding:'10px 16px 0'}}><FilterBar fs={fs} views={wviews} fields={wr.fields} placeholder="Актив, имя хоста" aria="Поиск в списке" total={shown.length}/></div>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  {notice?<div className="notice" role="status">{notice}</div>:null}
  {canWrite&&items.length?<div className="bulk-bar"><span>Выбрано: {selected.length}</span><select aria-label="Роль для назначения" value={role} onChange={e=>{setRole(e.target.value as RoleName);setSubject('')}}>{(Object.keys(roleNames) as RoleName[]).map(r=><option key={r} value={r}>{roleNames[r]}</option>)}</select><SubjectSelect subjects={subjects} role={role} value={subject} onChange={setSubject} label="Назначить на"/><button className="button small primary-lite" disabled={busy||!selected.length||!subject} onClick={()=>void bulk()}>Назначить выбранным</button></div>:null}
  {!items.length&&!loading?<div className="empty"><span>✓</span><h3>Список пуст</h3><p>{scope==='mine'?'На вас не назначено активов — или ваш вход ещё не связан с человеком в оргструктуре.':'Здесь пока ничего нет.'}</p></div>:null}
  {items.length?<div className="table-scroll"><table className="panel-table"><thead><tr>{canWrite?<th><input type="checkbox" aria-label="Выбрать все" checked={!!shown.length&&shown.every(i=>selected.includes(i.asset_uid))} onChange={e=>setSelected(e.target.checked?shown.map(i=>i.asset_uid):[])}/></th>:null}<th>Актив</th><th>Ответственный</th><th>Другие роли</th></tr></thead><tbody>{shown.map(i=><tr key={i.asset_uid}>{canWrite?<td><input type="checkbox" aria-label={'Выбрать '+(i.display_name??i.observed_hostname??i.asset_uid)} checked={selected.includes(i.asset_uid)} onChange={e=>setSelected(s=>e.target.checked?[...s,i.asset_uid]:s.filter(x=>x!==i.asset_uid))}/></td>:null}<td><button className="link plain" onClick={()=>onOpenAsset(i.asset_uid)}><b>{name(i)}</b></button></td><td>{accountable(i)?.subject_name??'—'}<small className="muted"> {reasonNames[accountable(i)?.reason_code??'']??''}</small></td><td>{i.assignments.filter(a=>a.role!=='accountable').map(a=>roleNames[a.role]+': '+a.subject_name).join('; ')||'—'}</td></tr>)}</tbody></table></div>:null}
  {next?<div className="pager"><button className="button small" disabled={loading} onClick={()=>void load(next)}>Показать ещё</button></div>:null}
  </Panel>
 </>;
}

// №159 (макеты 20–21): «Вход в ТАКТ» в карточке сотрудника — роль, вход разрешён/запрещён, последний вход и сессии;
// учётка AD (пароль проверяет каталог) или локальная с разовым паролем, который показывается один раз.
export const loginRoleNames:Record<LoginRole,string>={admin:'администратор',operator:'оператор',viewer:'просмотр',requester:'заявитель (портал)'};
function when(t:string|null){return t?new Date(t).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'}):'ещё не входил(а)'}
// итоговые макеты 17–18: блок «Вход в ТАКТ» карточки сотрудника; разрешение входа и разовый пароль — модальным окном.
function LoginPanel({person,csrf,onExpired,onChanged}:{person:Subject;csrf:string;onExpired:()=>void;onChanged:()=>void}){
 const [d,setD]=useState<SubjectLoginDetail|null>(null),[error,setError]=useState<unknown>(null),[busy,setBusy]=useState(false),[otp,setOtp]=useState<string|null>(null);
 const [open,setOpen]=useState(false),[role,setRole]=useState<LoginRole>('viewer'),[login,setLogin]=useState('');
 const ad=person.origin==='ldap'&&!!person.directory_login;
 useEffect(()=>{setD(null);setOtp(null);setOpen(false);setError(null);api.subjectLogin(person.subject_id).then(setD).catch(e=>{setError(e);expired(e,onExpired)})},[person.subject_id]);
 async function run(fn:()=>Promise<SubjectLoginDetail>,ask?:string){if(ask&&!confirmAction(ask))return;setBusy(true);setError(null);try{const r=await fn();setD(r);if(r.one_time_password){setOtp(r.one_time_password);setOpen(true)}else setOpen(false);onChanged()}catch(e){setError(e);expired(e,onExpired)}finally{setBusy(false)}}
 const l=d?.login;
 const roles=(dir:boolean)=>(Object.keys(loginRoleNames) as LoginRole[]).filter(r=>r!=='requester'||dir);
 const modal=open?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={'Разрешить вход в ТАКТ — '+person.name}>
  <h2>{otp?'Разовый пароль':'Разрешить вход в ТАКТ'} — {person.name}</h2>
  {!otp?<form className="kv-form" onSubmit={e=>{e.preventDefault();void run(()=>api.createSubjectLogin(person.subject_id,csrf,ad?{kind:'directory',role}:{kind:'local',role,username:login.trim()}))}}>
   <span className="muted">Учётная запись</span><span><span className={'plat-tag'+(ad?'':' grey')}>{ad?'учётная запись AD':'локальная (сотрудника нет в AD)'}</span></span>
   {ad?<><span className="muted">Способ входа</span><span>логин <b>{person.directory_login}</b> и пароль AD — проверяет каталог, в ТАКТ пароль не хранится</span></>:<><span className="muted">Логин</span><input className="inp" aria-label="Логин входа" value={login} onChange={e=>setLogin(e.target.value)} placeholder="например, a.ershova"/></>}
   <span className="muted">Роль</span><select className="inp" aria-label="Роль" value={role} onChange={e=>setRole(e.target.value as LoginRole)}>{roles(ad).map(r=><option key={r} value={r}>{loginRoleNames[r]}</option>)}</select>
   {error?<div className="error" role="alert" style={{gridColumn:'1/-1'}}>{errorMessage(error)}</div>:null}
   <span/><span className="modal-btns"><button className="btn p" disabled={busy||(!ad&&!login.trim())}>{ad?'Разрешить вход':'Создать и показать разовый пароль'}</button><button type="button" className="btn" onClick={()=>setOpen(false)}>Отмена</button></span>
  </form>:<div role="status">
   <p><b>Разовый пароль</b> — показан один раз, передайте сотруднику:</p>
   <div className="otp-row"><span className="otp mono">{otp}</span><button className="btn" onClick={()=>void navigator.clipboard?.writeText(otp)}>Копировать</button></div>
   <p className="muted">Действует 24 ч и только для первого входа: сразу после входа ТАКТ попросит задать свой пароль (не короче 16 символов). В журнал аудита пишется факт выдачи, сам пароль — нигде не хранится и не логируется.</p>
   <div className="modal-btns end"><button className="btn" onClick={()=>{setOtp(null);setOpen(false)}}>Закрыть</button></div>
  </div>}
 </div></div>:null;
 if(!d)return <section className="card"><h3>Вход в ТАКТ</h3>{error?<div className="error pad13" role="alert">{errorMessage(error)}</div>:<p className="muted pad13">Загрузка…</p>}</section>;
 if(!l)return <section className="card"><h3>{person.name} — без входа</h3><div className="pad13">{person.active?<button className="btn p" onClick={()=>{setOpen(true);setOtp(null);setLogin(person.username??'')}}>Разрешить вход в ТАКТ…</button>:<span className="muted">Сотрудник выбыл — вход недоступен.</span>}</div>{modal}</section>;
 return <section className="card login-card"><h3>Вход в ТАКТ <span className={'plat-tag'+(l.auth_source==='directory'?'':' grey')}>{l.auth_source==='directory'?'учётная запись AD':'локальная учётная запись'}</span></h3>
  {error?<div className="error pad13" role="alert">{errorMessage(error)}</div>:null}
  <div className="kv-form pad13">
   <span className="muted">{l.auth_source==='directory'?'Способ входа':'Логин'}</span><span>{l.auth_source==='directory'?<>логин <b>{person.directory_login}</b> и пароль AD — проверяет каталог, в ТАКТ пароль не хранится</>:<b>{l.username}</b>}</span>
   <span className="muted">Роль</span><span><select className="inp narrow" aria-label="Роль входа" value={l.role} disabled={busy} onChange={e=>void run(()=>api.patchSubjectLogin(person.subject_id,csrf,{revision:l.revision,role:e.target.value as LoginRole,enabled:l.enabled}),'изменить роль «'+person.name+'» на «'+loginRoleNames[e.target.value as LoginRole]+'» (его сессии завершатся)')}>{roles(l.auth_source==='directory').map(r=><option key={r} value={r}>{loginRoleNames[r]}</option>)}</select></span>
   <span className="muted">Вход</span><span><label className="switch"><input type="checkbox" checked={l.enabled} disabled={busy} onChange={e=>void run(()=>api.patchSubjectLogin(person.subject_id,csrf,{revision:l.revision,role:l.role,enabled:e.target.checked}),(e.target.checked?'разрешить':'запретить')+' вход «'+person.name+'»')}/><i/></label> {l.enabled?'разрешён':'запрещён'}</span>
   {l.password_change_required?<><span/><span><span className="state-pill st-yellow">разовый · ждёт смены при первом входе</span></span></>:null}
   <span className="muted">Последний вход</span><span>{when(l.last_login_at)}{l.sessions?<> · {l.sessions} {l.sessions===1?'сессия':l.sessions<5?'сессии':'сессий'} · <button className="a" disabled={busy} onClick={()=>void run(()=>api.endSubjectSessions(person.subject_id,csrf),'завершить все сессии «'+person.name+'»')}>Завершить сессии</button></>:null}</span>
   {l.auth_source==='local'?<><span/><span><button className="a" disabled={busy} onClick={()=>void run(()=>api.resetSubjectPassword(person.subject_id,csrf),'сбросить пароль «'+person.name+'»: будет выдан новый разовый, прежний пароль и все сессии отменяются')}>Сбросить пароль…</button> <span className="muted">— новый разовый; старый пароль и все сессии отменяются</span></span></>:null}
  </div>
  <p className="muted pad13" style={{fontSize:12.5,margin:0}}>{l.auth_source==='directory'?'Роль даёт только администратор ТАКТ — группы AD на права не влияют. Если учётку отключат в AD, вход прекратится при следующей синхронизации.':'Пароль сотрудник задаёт сам при первом входе.'}</p>
  {modal}
 </section>;
}

export function OrgView({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 // итоговые макеты 17–18: «Оргструктура N» и счётчики, слева — команды, в центре — сотрудники и команды с поиском и
 // фильтром «Вход в ТАКТ», справа — карточка сотрудника с блоком «Вход в ТАКТ». Каталог AD/LDAP — отдельным видом.
 const [inactive,setInactive]=useState(false),[tab,setTab]=useState<'people'|'directory'|'admins'>('people');
 const [subjects,reload]=useSubjects(onExpired,inactive);
 const [org,setOrg]=useState<OrgOverview|null>(null),[n,setN]=useState(0);
 useEffect(()=>{api.orgOverview().then(setOrg).catch(e=>expired(e,onExpired))},[n]);
 const refresh=()=>{reload();setN(x=>x+1)};
 const [group,setGroup]=useState<string>('all'),[sel,setSel]=useState<string|null>(null),[adding,setAdding]=useState(false);
 const [kind,setKind]=useState<'person'|'team'>('person'),[name,setName]=useState(''),[contact,setContact]=useState(''),[username,setUsername]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[notice,setNotice]=useState(''),[addTo,setAddTo]=useState('');
 async function act(fn:()=>Promise<unknown>,what:string,done?:(r:unknown)=>void){if(!confirmAction(what))return;setBusy(true);setError(null);setNotice('');try{const r=await fn();done?.(r);refresh()}catch(e){setError(e);expired(e,onExpired)}finally{setBusy(false)}}
 const teams=subjects.filter(s=>s.kind==='team'),people=subjects.filter(s=>s.kind==='person');
 const members=org?.members??{},inTeam=new Set(Object.values(members).flat());
 const cnt=(m:Record<string,number>|undefined,id:string)=>m?.[id]??0;
 const teamsOf=(id:string)=>teams.filter(t=>(members[t.subject_id]??[]).includes(id));
 const base=group==='all'?people:group==='teams'?teams:group==='none'?people.filter(p=>!inTeam.has(p.subject_id)):group==='login'?people.filter(p=>p.login!==null):people.filter(p=>(members[group]??[]).includes(p.subject_id));
 const fs=useFilter('org.people');
 const oviews:FView<Subject>[]=[['all','Все',null],['yes','Вход разрешён',s=>!!s.login&&s.login.enabled],['no','Без входа',s=>!s.login],['off','Вход запрещён',s=>!!s.login&&!s.login.enabled],['otp','Ждут смены пароля',s=>!!s.login?.password_change_required]];
 const odefs:FDef<Subject>[]=[{key:'origin',label:'Источник',get:s=>s.kind==='team'?'team':s.origin==='ldap'?'ad':'local',name:v=>({team:'команда',ad:'AD',local:'локальная'} as Record<string,string>)[v]??v},
  {key:'role',label:'Роль входа',get:s=>s.login?.role,name:v=>loginRoleNames[v as LoginRole]??v},
  {key:'team',label:'Команда',get:s=>teamsOf(s.subject_id).map(t=>t.subject_id),name:v=>teams.find(t=>t.subject_id===v)?.name??v},
  {key:'assets',label:'Активы',get:s=>cnt(org?.assets,s.subject_id)?'yes':'no',name:v=>v==='yes'?'есть активы':'без активов'},
  {key:'state',label:'Состояние',get:s=>s.active?'active':'left',name:v=>v==='active'?'действует':'выбыл'}];
 const orows=useRows(base,fs,oviews,odefs,s=>s.name+' '+(s.directory_login??s.username??'')+' '+teamsOf(s.subject_id).map(t=>t.name).join(' '));
 const list=[...orows.shown].sort((x,y)=>x.name.localeCompare(y.name,'ru'));
 const person=subjects.find(s=>s.subject_id===sel)??null;
 const [rename,setRename]=useState<string|null>(null);
 const withLogin=people.filter(p=>p.login).length,admins=people.filter(p=>p.login?.role==='admin').length,otpWait=people.filter(p=>p.login?.password_change_required).length;
 const item=(key:string,label:string,count:number,sub=false)=><button key={key} className={'org-item'+(group===key?' on':'')+(sub?' sub':'')} onClick={()=>{setGroup(key);setSel(null)}}><span>{label}</span><span className="muted">{count}</span></button>;
 const loginCell=(s:Subject)=>s.kind==='team'?<span className="muted">нет входа</span>:s.login?<span><span className={'hdot h-'+(!s.login.enabled?'grey':s.login.password_change_required||s.login.role==='viewer'?'yellow':'green')}/> {loginRoleNames[s.login.role]}{s.login.enabled?'':' · вход запрещён'}{s.login.password_change_required?' · ждёт смены пароля':''}</span>:<span className="muted">—</span>;
 const tabs=<div className="tabs" role="tablist" aria-label="Разделы оргструктуры" style={{borderBottom:'1px solid var(--line)',marginTop:6}}>{([['people','Сотрудники и команды'],['directory','Пользователи AD'],['admins','Администраторы центра']] as const).map(([k,l])=><button key={k} role="tab" aria-selected={tab===k} className={tab===k?'on':''} onClick={()=>{setTab(k);setSel(null)}}>{l}</button>)}</div>;
 const title=(right?:React.ReactNode)=><div className="ttl"><div style={{display:'flex',alignItems:'center',gap:12}}><h1>Оргструктура <small>{people.length}</small></h1><span style={{flex:1}}/>{right}</div>{tabs}</div>;
 if(tab==='admins')return <div className="mk org-mk">{title()}<CenterAdminsTab csrf={csrf} onExpired={onExpired}/></div>;
 if(tab==='directory')return <div className="mk org-mk">{title()}<DirectoryPeopleTab csrf={csrf} onExpired={onExpired} onChanged={refresh}/></div>;
 return <div className="mk org-mk">
  {title(<button className="btn" onClick={()=>{setAdding(true);setSel(null)}}>+ Добавить</button>)}
  <div className="kpis"><button className={'kpi'+(group==='all'&&fs.view==='all'?' on':'')} onClick={()=>{setGroup('all');fs.setView('all')}}><b>{people.length}</b>сотрудников</button><button className={'kpi'+(group==='login'?' on':'')} onClick={()=>{setGroup('login');fs.setView('all')}}><b>{withLogin}</b>входят в ТАКТ</button><span className="kpi"><b>{admins}</b>{admins===1?'администратор':admins<5?'администратора':'администраторов'}</span>{otpWait?<span className="kpi w"><b>{otpWait}</b>ещё не сменил разовый пароль</span>:null}</div>
  <div className="body org-body">
   <nav className="org-left" aria-label="Подразделения и команды">{item('all','Все сотрудники',people.length)}{item('login','С входом в ТАКТ',withLogin)}{item('none','Без команды',people.filter(p=>!inTeam.has(p.subject_id)).length)}
    {item('teams','Команды',teams.filter(t=>t.active).length)}{teams.filter(t=>t.active).map(t=>item(t.subject_id,t.name+(t.site_fallback?' · резерв':''),(members[t.subject_id]??[]).length,true))}
    <label className="org-inactive"><input type="checkbox" checked={inactive} onChange={e=>setInactive(e.target.checked)}/> показывать выбывших</label></nav>
   <div className="content">
    {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}{notice?<div className="notice" role="status">{notice}</div>:null}
    <FilterBar fs={fs} views={orows.views} fields={orows.fields} placeholder="Имя, логин, команда" aria="Фильтр сотрудников" total={list.length}/>
    <div className="card"><table><thead><tr><th>Сотрудник / команда</th><th>Источник</th><th>Вход в ТАКТ (роль)</th><th style={{textAlign:'right'}}>Активов</th><th>Состояние</th></tr></thead><tbody>
     {list.map(s=><tr key={s.subject_id} className={'click'+(s.subject_id===sel?' sel':'')} onClick={()=>{setSel(s.subject_id);setAdding(false)}}><td><button className="row-name" onClick={e=>{e.stopPropagation();setSel(s.subject_id);setAdding(false)}}>{s.name}</button>{s.site_fallback?<span className="plat-tag" style={{marginLeft:6}}>резерв площадки</span>:null}</td><td>{s.kind==='team'?'команда':s.origin==='ldap'?'AD':'локальная'}</td><td>{loginCell(s)}</td><td style={{textAlign:'right'}}>{cnt(org?.assets,s.subject_id)}</td><td>{s.active?'действует':<span className="muted">выбыл</span>}</td></tr>)}
    </tbody></table>{!list.length?<p className="muted pad13">{base.length?'Совпадений нет — измените представление, поиск или фильтры':'Никого нет.'}</p>:null}</div>
   </div>
  </div>
  {person?<div className="side-r slide" role="complementary" aria-label={'Карточка: '+person.name} style={{width:520}}>
   <div className="hdr"><div style={{flex:1,minWidth:0}}><h2 style={{margin:0,fontSize:21}}>{person.name}</h2><div className="muted" style={{fontSize:13}}>{person.kind==='team'?'Команда · '+person.members+' сотрудн.'+(person.site_fallback?' · резервная команда площадки':''):'Сотрудник'}{person.origin==='ldap'?' · AD'+(person.directory_login?': '+person.directory_login:''):person.kind==='person'?' · заведён(а) в ТАКТ (не из AD)':''}{person.kind==='person'&&teamsOf(person.subject_id).length?' · '+teamsOf(person.subject_id).map(t=>t.name).join(', '):''}</div></div><button className="drawer-x" aria-label="Закрыть" onClick={()=>setSel(null)}>×</button></div>
   <div className="pad13" style={{display:'flex',flexDirection:'column',gap:14}}>
    <div className="kv2 bare"><div><span className="muted">Контакт</span><span>{person.contact||'—'}</span></div><div><span className="muted">Отвечает за</span><span>{cnt(org?.assets,person.subject_id)} активов · {cnt(org?.systems,person.subject_id)} систем</span></div>
     <div><span className="muted">Состояние</span><span>{person.active?<span className="state-pill st-green">действует</span>:<span className="state-pill">выбыл</span>}</span></div></div>
    {person.kind==='person'?<LoginPanel person={person} csrf={csrf} onExpired={onExpired} onChanged={refresh}/>:null}
    {person.kind==='person'&&person.active?<section className="card"><h3>Команды</h3><div className="pad13" style={{display:'flex',gap:8,flexWrap:'wrap'}}><select className="inp narrow" aria-label="Команда" value={addTo} onChange={e=>setAddTo(e.target.value)}><option value="">Команда…</option>{teams.filter(t=>t.active&&t.origin==='local').map(t=><option key={t.subject_id} value={t.subject_id}>{t.name}</option>)}</select>
     <button className="btn s" disabled={busy||!addTo||(members[addTo]??[]).includes(person.subject_id)} onClick={()=>void act(()=>api.member(addTo,person.subject_id,csrf,true),'включить в команду')}>Включить</button><button className="btn s" disabled={busy||!addTo||!(members[addTo]??[]).includes(person.subject_id)} onClick={()=>void act(()=>api.member(addTo,person.subject_id,csrf,false),'исключить из команды')}>Исключить</button></div></section>:null}
    {person.origin==='local'?(rename===null?<button className="a" style={{alignSelf:'flex-start'}} onClick={()=>setRename(person.name)}>Переименовать…</button>:<div style={{display:'flex',gap:8}}><input className="inp" aria-label="Новое имя" value={rename} onChange={e=>setRename(e.target.value)}/><button className="btn s" disabled={busy||!rename.trim()||rename.trim()===person.name} onClick={()=>void act(()=>api.patchSubject(person.subject_id,csrf,{revision:person.revision,name:rename.trim()}),'переименовать «'+person.name+'» в «'+rename.trim()+'»',()=>setRename(null))}>Сохранить</button><button className="a" onClick={()=>setRename(null)}>отмена</button></div>):null}
    {person.active&&!person.site_fallback&&person.origin==='local'?<section className="card"><h3>Выбытие</h3><div className="pad13"><p className="muted" style={{marginTop:0}}>Активы ({cnt(org?.assets,person.subject_id)}) перейдут резервной команде площадки; история передач сохраняется.</p><button className="btn" disabled={busy} onClick={()=>void act(()=>api.patchSubject(person.subject_id,csrf,{revision:person.revision,deactivate:true}),'отметить «'+person.name+'» выбывшим: его активы перейдут резервной команде площадки',r=>setNotice('Переназначено ролей: '+(r as {reassigned_assignments:number}).reassigned_assignments+'.'))}>Отметить выбывшим</button></div></section>
     :!person.active&&person.origin==='local'?<button className="btn" disabled={busy} onClick={()=>void act(()=>api.patchSubject(person.subject_id,csrf,{revision:person.revision,reactivate:true}),'вернуть «'+person.name+'» в работу (прежние назначения не восстанавливаются)')}>Вернуть в работу</button>
     :person.origin==='ldap'?<p className="muted">Ведётся каталогом AD: переименование и выбытие — там.</p>:null}
   </div></div>:null}
  {adding?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label="Добавить сотрудника или команду"><h2>Добавить</h2><p className="muted" style={{marginTop:0}}>Человека или команду, которые отвечают за активы</p>
   <form className="kv-form" onSubmit={e=>{e.preventDefault();void act(()=>api.createSubject(csrf,{kind,name:name.trim(),contact:contact.trim(),username:kind==='person'&&username.trim()?username.trim():undefined}),'добавить '+(kind==='team'?'команду':'человека')+' «'+name.trim()+'»',()=>{setName('');setContact('');setUsername('');setAdding(false)})}}>
    <span className="muted">Вид</span><select className="inp" aria-label="Вид" value={kind} onChange={e=>setKind(e.target.value as 'person'|'team')}><option value="person">Человек</option><option value="team">Команда</option></select>
    <span className="muted">Имя</span><input className="inp" aria-label="Имя" placeholder="ФИО или название команды" value={name} onChange={e=>setName(e.target.value)}/>
    <span className="muted">Контакт</span><input className="inp" aria-label="Контакт" placeholder="Почта или телефон" value={contact} onChange={e=>setContact(e.target.value)}/>
    {kind==='person'?<><span className="muted">Логин входа</span><input className="inp" aria-label="Логин" placeholder="необязательно" value={username} onChange={e=>setUsername(e.target.value)}/></>:null}
    <span/><span className="modal-btns"><button className="btn p" disabled={busy||!name.trim()||!contact.trim()}>Добавить</button><button type="button" className="btn" onClick={()=>setAdding(false)}>Отмена</button></span></form></div></div>:null}
 </div>;
}
