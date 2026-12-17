import {useEffect,useState} from 'react';
import {Drop} from './mk';
import {api,ApiError,errorMessage,type CenterAdmin,type CenterAdminResult} from './api';

// 16.12 (просьба пользователя №7, макет 56): «Оргструктура → Администраторы центра». Все учётки с ролью
// «Администратор»: новый — локальная учётка с разовым паролем (показан один раз), сброс пароля, отключение (последнего
// включённого — нельзя), завершение сессий и снятие прав — под «⋯». Свой пароль администратор задаёт при первом входе,
// и браузер предлагает его сохранить (форма входа с autocomplete).
type State='all'|'active'|'otp'|'off'|'revoked';
const stateNames:Record<State,string>={all:'все',active:'действует',otp:'не сменил разовый пароль',off:'отключён',revoked:'права сняты'};
// №195: подтверждение — окном Web (Esc = «Отмена», макеты 26–56), не window.confirm
type Ask={title:string;text:string;ok:string;danger?:boolean;run:()=>void};
const day=(v:string|null)=>v?new Date(v).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}):'—';
const dayTime=(v:string|null)=>v?day(v)+' · '+new Date(v).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'}):'ещё не входил';
const plural=(n:number,one:string,few:string,many:string)=>{const m=n%10,h=n%100;return m===1&&h!==11?one:m>=2&&m<=4&&(h<12||h>14)?few:many};
const okState=(a:CenterAdmin,s:State)=>s==='all'||(s==='revoked'?!a.admin:a.admin&&(s==='active'?a.enabled:s==='off'?!a.enabled:a.enabled&&a.password_change_required));

export function CenterAdminsTab({csrf,me,onExpired}:{csrf:string;me?:string;onExpired:()=>void}){
 const [items,setItems]=useState<CenterAdmin[]|null>(null),[error,setError]=useState<unknown>(null),[busy,setBusy]=useState(false),[n,setN]=useState(0);
 const [state,setState]=useState<State>('all'),[q,setQ]=useState(''),[sel,setSel]=useState<string|null>(null);
 const [adding,setAdding]=useState(false),[login,setLogin]=useState(''),[name,setName]=useState('');
 const [otp,setOtp]=useState<{title:string;password:string}|null>(null),[copied,setCopied]=useState(false),[ask,setAsk]=useState<Ask|null>(null);
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 useEffect(()=>{api.centerAdmins().then(r=>setItems(r.items)).catch(fail)},[n]);
 async function run(fn:()=>Promise<CenterAdminResult>,title?:(r:CenterAdminResult)=>string){setBusy(true);setError(null);try{const r=await fn();if(r.one_time_password&&title){setCopied(false);setOtp({title:title(r),password:r.one_time_password})}if(!r.admin)setSel(null);setN(x=>x+1);return r}catch(e){fail(e);return null}finally{setBusy(false)}}
 if(!items)return error?<div className="error" role="alert">{errorMessage(error)}</div>:<p className="muted pad13" role="status">Загрузка…</p>;
 const ql=q.trim().toLowerCase();
 const list=items.filter(a=>okState(a,state)&&(!ql||(a.username+' '+(a.name??'')).toLowerCase().includes(ql)));
 const count=(s:State)=>items.filter(a=>okState(a,s)).length;
 const a=items.find(x=>x.user_id===sel)??null;
 const lastOn=items.filter(x=>x.enabled&&x.admin).length<=1;
 const kpi=(s:State,label:string,cls='')=><button key={s} className={'kpi'+(state===s?' on':'')+cls} onClick={()=>setState(s)}><b>{count(s)}</b> {label}</button>;
 const pwd=(x:CenterAdmin)=>x.auth_source==='directory'?<span className="muted">проверяет AD</span>:x.password_change_required?<span className="amber-text"><span className="hdot h-yellow"/> разовый, не сменён</span>:<span><span className="hdot h-green"/> сменён {day(x.password_changed_at)}</span>;
 const st=(x:CenterAdmin)=>!x.admin?<span className="muted">права сняты · «Просмотр»{x.enabled?'':', отключён'}</span>:x.enabled?<span><span className="hdot h-green"/> действует</span>:<span className="muted">отключён{x.disabled_at?' '+day(x.disabled_at):''}</span>;
 return <>
  <div className="kpis" role="toolbar" aria-label="Администраторы по состоянию">{kpi('all',plural(items.filter(x=>x.admin).length,'администратор','администратора','администраторов'))}{kpi('active',plural(count('active'),'действует','действуют','действуют'))}{count('otp')?kpi('otp','не сменил разовый пароль',' w'):null}{count('off')?kpi('off',plural(count('off'),'отключён','отключены','отключены')):null}{count('revoked')?kpi('revoked','права сняты'):null}</div>
  <div className="body"><div className="content">
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   <div className="toolbar"><input className="inp" style={{flex:'1 1 240px',width:'auto',maxWidth:480}} aria-label="Поиск администраторов" placeholder="Логин, имя" value={q} onChange={e=>setQ(e.target.value)}/>
    <Drop variant="chip" aria="Состояние" label={'Состояние: '+stateNames[state]} value={state} options={(Object.keys(stateNames) as State[]).map(k=>[k,stateNames[k]])} onChange={setState}/>
    {state!=='all'||q?<button className="a" onClick={()=>{setState('all');setQ('')}}>Сбросить</button>:null}
    <span style={{flex:1}}/><button className="btn p" onClick={()=>{setAdding(true);setLogin('');setName('');setError(null)}}>+ Администратор</button></div>
   <div className="card"><table><thead><tr><th>Логин</th><th>Состояние</th><th>Пароль</th><th>Имя</th><th>Вход</th><th>Последний вход</th></tr></thead><tbody>
    {list.map(x=><tr key={x.user_id} className={'click'+(x.user_id===sel?' sel':'')} onClick={()=>setSel(x.user_id)}><td><button className="row-name" onClick={e=>{e.stopPropagation();setSel(x.user_id)}}>{x.username}</button></td><td>{st(x)}</td><td>{pwd(x)}</td><td>{x.name??<span className="muted">—</span>}</td><td>{x.auth_source==='directory'?'учётка AD':'локальная'}</td><td>{x.last_login_at?dayTime(x.last_login_at):<span className="muted">ещё не входил</span>}</td></tr>)}
   </tbody></table>{!list.length?<p className="muted pad13">Никого нет.</p>:null}</div>
  </div></div>
  {a?<div className="side-r slide" role="complementary" aria-label={'Администратор: '+a.username}>
   <div className="hdr"><div style={{flex:1,minWidth:0}}><h2 style={{margin:0,fontSize:21,display:'flex',gap:8,alignItems:'center'}}>{a.username}{a.enabled&&a.password_change_required?<span className="state-pill st-yellow">разовый пароль</span>:!a.enabled?<span className="state-pill">отключён</span>:null}</h2><div className="muted" style={{fontSize:13}}>{a.name??(a.bootstrap?'Первичный администратор':'Администратор')} · {a.auth_source==='directory'?'учётка AD':'локальная'}</div></div><button className="drawer-x" aria-label="Закрыть" onClick={()=>setSel(null)}>×</button></div>
   <div className="card"><div className="kv2"><div><span>Создан</span><span>{day(a.created_at)}</span></div><div><span>Последний вход</span><span>{dayTime(a.last_login_at)}</span></div><div><span>Сессии</span><span>{a.sessions||'нет'}</span></div></div></div>
   <div style={{display:'flex',gap:8,alignItems:'center'}}>
    {a.admin&&a.auth_source==='local'?<button className="btn p" disabled={busy} onClick={()=>setAsk({title:'Сбросить пароль «'+a.username+'»?',text:'Прежний пароль и все сессии отменяются; новый разовый пароль покажем один раз.',ok:'Сбросить пароль',run:()=>void run(()=>api.resetCenterAdmin(a.user_id,csrf),()=>'Пароль сброшен · '+a.username)})}>Сбросить пароль</button>:null}
    {a.admin?<button className="btn" disabled={busy||(a.enabled&&lastOn)} title={a.enabled&&lastOn?'Последний действующий администратор':undefined} onClick={()=>a.enabled?setAsk({title:'Отключить «'+a.username+'»?',text:'Вход прекратится, сессии завершатся. Включить можно позже.',ok:'Отключить',danger:true,run:()=>void run(()=>api.patchCenterAdmin(a.user_id,csrf,{revision:a.revision,enabled:false}))}):void run(()=>api.patchCenterAdmin(a.user_id,csrf,{revision:a.revision,enabled:true}))}>{a.enabled?'Отключить':'Включить'}</button>
     :<button className="btn p" disabled={busy} onClick={()=>setAsk({title:'Вернуть права администратора «'+a.username+'»?',text:'Учётка снова получит роль «Администратор» и будет включена.',ok:'Вернуть права',run:()=>void run(()=>api.patchCenterAdmin(a.user_id,csrf,{revision:a.revision,enabled:true,admin:true}))})}>Вернуть права</button>}
    <details className="more-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right">
     <button className="menu-item" disabled={busy||!a.sessions} onClick={()=>void run(()=>api.endCenterAdminSessions(a.user_id,csrf))}>Завершить сессии</button>
     {a.admin?<button className="menu-item" disabled={busy||a.user_id===me||(a.enabled&&lastOn)} onClick={()=>setAsk({title:'Снять права администратора с «'+a.username+'»?',text:'Учётка останется с ролью «Просмотр» и будет видна здесь с отметкой «права сняты» — права можно вернуть или учётку удалить.',ok:'Снять права',danger:true,run:()=>void run(()=>api.patchCenterAdmin(a.user_id,csrf,{revision:a.revision,enabled:a.enabled,admin:false}))})}>Снять права администратора</button>:null}
     <button className="menu-item" style={{color:'var(--bad)'}} disabled={busy||a.user_id===me||(a.admin&&a.enabled&&lastOn)} title={a.user_id===me?'Себя удалить нельзя':undefined} onClick={()=>setAsk({title:'Удалить учётку «'+a.username+'»?',text:'Вход станет невозможен, сессии завершатся, логин освободится. Сотрудник в оргструктуре и история в аудите останутся.',ok:'Удалить',danger:true,run:()=>void run(()=>api.deleteCenterAdmin(a.user_id,a.revision,csrf))})}>Удалить учётку</button>
    </div></details>
   </div>
  </div>:null}
  {adding?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label="Новый администратор">
   <h2>Новый администратор</h2><p className="muted" style={{marginTop:-8}}>Локальная учётка · разовый пароль покажем один раз</p>
   <form className="kv-form" onSubmit={async e=>{e.preventDefault();const r=await run(()=>api.createCenterAdmin(csrf,{username:login.trim(),name:name.trim()}),r=>'Администратор создан · '+(r.admin?.username??login.trim()));if(r){setAdding(false);setSel(r.admin?.user_id??null)}}}>
    <span className="muted">Логин</span><input className="inp" aria-label="Логин администратора" autoComplete="off" value={login} onChange={e=>setLogin(e.target.value)} placeholder="backup-admin"/>
    <span className="muted">Имя</span><input className="inp" aria-label="Имя администратора" value={name} onChange={e=>setName(e.target.value)} placeholder="Резервный администратор"/>
    {error?<div className="error" role="alert" style={{gridColumn:'1/-1'}}>{errorMessage(error)}</div>:null}
    <span/><span className="modal-btns"><button className="btn p" disabled={busy||!login.trim()||!name.trim()}>Создать</button><button type="button" className="btn" onClick={()=>setAdding(false)}>Отмена</button></span>
   </form></div></div>:null}
  {ask?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={ask.title}>
   <h2>{ask.title}</h2><p className="muted">{ask.text}</p>
   <div className="modal-btns end"><button className="btn" autoFocus onClick={()=>setAsk(null)}>Отмена</button><button className={'btn '+(ask.danger?'r':'p')} onClick={()=>{const f=ask.run;setAsk(null);f()}}>{ask.ok}</button></div>
  </div></div>:null}
  {otp?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={otp.title}>
   <h2>{otp.title}</h2><p className="muted" style={{marginTop:-8}}>Разовый пароль · показывается один раз</p>
   <div className="otp-box mono" role="status">{otp.password}</div>
   <div className="modal-btns end"><button className="btn" onClick={()=>{void navigator.clipboard?.writeText(otp.password).then(()=>setCopied(true),()=>undefined)}}>{copied?'Скопировано':'Копировать'}</button><button className="btn p" onClick={()=>setOtp(null)}>Готово</button></div>
  </div></div>:null}
 </>;
}
