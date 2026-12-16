import {useEffect,useState} from 'react';
import {Drop} from './mk';
import {DirectoryTab} from './integrations';
import {api,ApiError,errorMessage,type DirectoryPeoplePage,type LoginRole,type Subject} from './api';

// 16.12 (просьба пользователя №6, макет 55): «Оргструктура → Пользователи AD». Все люди каталога из последней
// синхронизации; выбранных администратор добавляет в оргструктуру — сразу в команду и, по желанию, со входом в ТАКТ
// по учётке AD (пароль проверяет каталог). Подключение и журнал синхронизаций — под «⋯ → Подключение к каталогу».
type State=''|'added'|'not_added'|'disabled';
const stateNames:Record<State,string>={'':'все',added:'в оргструктуре',not_added:'не добавлены',disabled:'отключены в AD'};
const roleNames:[LoginRole,string][]=[['viewer','Просмотр'],['requester','Заявитель'],['operator','Оператор']];
const n=(x:number)=>x.toLocaleString('ru-RU');
const plural=(x:number,one:string,few:string,many:string)=>{const m=x%10,h=x%100;return m===1&&h!==11?one:m>=2&&m<=4&&(h<12||h>14)?few:many};
const ouShort=(ou:string)=>ou.split(',')[0]?.replace(/^OU=/i,'')??ou;

export function DirectoryPeopleTab({csrf,onExpired,onChanged}:{csrf:string;onExpired:()=>void;onChanged:()=>void}){
 const [page,setPage]=useState<DirectoryPeoplePage|null>(null),[error,setError]=useState<unknown>(null),[busy,setBusy]=useState(false),[tick,setTick]=useState(0);
 const [state,setState]=useState<State>('not_added'),[ou,setOu]=useState(''),[q,setQ]=useState(''),[offset,setOffset]=useState(0);
 const [picked,setPicked]=useState<Set<string>>(new Set()),[adding,setAdding]=useState(false),[sync,setSync]=useState(false),[done,setDone]=useState<string|null>(null);
 const [teams,setTeams]=useState<Subject[]>([]),[team,setTeam]=useState(''),[login,setLogin]=useState(false),[role,setRole]=useState<LoginRole>('viewer');
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 useEffect(()=>{const t=setTimeout(()=>{api.directoryPeople({q:q.trim(),ou,state,offset}).then(p=>{setPage(p);setError(null)}).catch(fail)},q?250:0);return ()=>clearTimeout(t)},[q,ou,state,offset,tick]);
 useEffect(()=>{api.subjects('team').then(p=>setTeams(p.items.filter(t=>t.origin==='local'&&t.active))).catch(()=>undefined)},[]);
 if(sync)return <div className="body"><div className="content legacy"><button className="a" onClick={()=>{setSync(false);setTick(x=>x+1)}}>← Пользователи AD</button><DirectoryTab csrf={csrf} onExpired={onExpired} onSynced={()=>{setTick(x=>x+1);onChanged()}}/></div></div>;
 if(!page)return error?<div className="error" role="alert">{errorMessage(error)}</div>:<p className="muted pad13" role="status">Загрузка…</p>;
 const t=page.totals,items=page.items;
 const kpi=(s:State,count:number,label:string)=><button key={s||'all'} className={'kpi'+(state===s?' on':'')} onClick={()=>{setState(s);setOffset(0);setPicked(new Set())}}><b>{n(count)}</b> {label}</button>;
 const selectable=items.filter(p=>p.state==='not_added');
 const allOn=selectable.length>0&&selectable.every(p=>picked.has(p.external_id));
 const toggle=(id:string)=>setPicked(s=>{const x=new Set(s);if(x.has(id))x.delete(id);else x.add(id);return x});
 const pill=(s:DirectoryPeoplePage['items'][number]['state'])=>s==='added'?<span className="state-pill st-green">в оргструктуре</span>:s==='not_added'?<span className="state-pill">не добавлен</span>:<span className="muted">отключён в AD</span>;
 async function add(){setBusy(true);setError(null);try{const r=await api.addDirectoryPeople(csrf,{external_ids:[...picked],...(team?{team_id:team}:{}),...(login?{login_role:role}:{})});setDone('Добавлено: '+n(r.added)+(r.logins?' · вход в ТАКТ: '+n(r.logins):'')+(r.problems.length?' · без логина AD: '+r.problems.length:''));setPicked(new Set());setAdding(false);setTick(x=>x+1);onChanged()}catch(e){fail(e)}finally{setBusy(false)}}
 const view=stateNames[state]+(ou?' · '+ouShort(ou):'');
 if(page.mode===null&&!t.all)return <div className="body"><div className="content"><div className="card pad13"><h3 style={{marginTop:0}}>Каталог не подключён</h3><p className="muted">Пользователи AD появятся здесь после подключения и первой синхронизации.</p><button className="btn p" onClick={()=>setSync(true)}>Подключить каталог</button></div></div></div>;
 return <>
  <div className="kpis" role="toolbar" aria-label="Пользователи AD по состоянию">{kpi('',t.all,plural(t.all,'пользователь AD','пользователя AD','пользователей AD'))}{kpi('added',t.added,'в оргструктуре')}{kpi('not_added',t.not_added,'не добавлены')}{kpi('disabled',t.disabled,'отключены в AD')}</div>
  <div className="body"><div className="content">
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   {done?<div className="notice" role="status">{done}</div>:null}
   <div className="toolbar">
    <Drop variant="chip" aria="Представление" label={'Представление: '+view} value={state} options={(Object.keys(stateNames) as State[]).map(k=>[k,stateNames[k]])} onChange={v=>{setState(v);setOffset(0);setPicked(new Set())}}/>
    <input className="inp" style={{flex:'1 1 240px',width:'auto'}} aria-label="Поиск пользователей AD" placeholder="Имя, логин, отдел" value={q} onChange={e=>{setQ(e.target.value);setOffset(0)}}/>
    <details className="more-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right"><button className="menu-item" onClick={()=>setSync(true)}>Подключение к каталогу</button></div></details>
   </div>
   <div className="toolbar">
    {ou?<span className="chip">OU: {ouShort(ou)} <button className="chip-x" aria-label="Убрать фильтр OU" onClick={()=>{setOu('');setOffset(0)}}>×</button></span>:null}
    {state?<span className="chip">{state==='added'?'В оргструктуре: да':state==='not_added'?'В оргструктуре: нет':'Отключены в AD'} <button className="chip-x" aria-label="Убрать фильтр состояния" onClick={()=>{setState('');setOffset(0)}}>×</button></span>:null}
    {page.ous.length?<Drop variant="chip" aria="Подразделение" label="+ Фильтр" value={ou} options={[['','все подразделения'] as [string,string],...page.ous.map(o=>[o,o] as [string,string])]} onChange={v=>{setOu(v);setOffset(0)}}/>:null}
    {ou||state||q?<button className="a" style={{fontSize:12.5,color:'var(--muted)'}} onClick={()=>{setOu('');setState('');setQ('');setOffset(0)}}>Сбросить</button>:null}
   </div>
   {picked.size?<div className="sel-bar"><b>Выбрано: {n(picked.size)}</b><button className="btn" onClick={()=>{setAdding(true);setDone(null)}}>Добавить в оргструктуру</button></div>:null}
   <div className="card"><table><thead><tr><th style={{width:36}}><input type="checkbox" aria-label="Выбрать всех на странице" disabled={!selectable.length} checked={allOn} onChange={()=>setPicked(s=>{const x=new Set(s);selectable.forEach(p=>allOn?x.delete(p.external_id):x.add(p.external_id));return x})}/></th><th>Имя ▾</th><th>Оргструктура</th><th>Логин</th><th>Подразделение (OU)</th></tr></thead><tbody>
    {items.map(p=><tr key={p.external_id} className={p.state==='not_added'?'click':''} onClick={()=>p.state==='not_added'&&toggle(p.external_id)}>
     <td onClick={e=>e.stopPropagation()}><input type="checkbox" aria-label={'Выбрать '+p.name} disabled={p.state!=='not_added'} checked={picked.has(p.external_id)} onChange={()=>toggle(p.external_id)}/></td>
     <td>{p.name}</td><td>{pill(p.state)}</td><td className="mono">{p.login||'—'}</td><td>{p.ou?<button className="a" onClick={e=>{e.stopPropagation();setOu(p.ou);setOffset(0)}}>{p.ou}</button>:<span className="muted">—</span>}</td></tr>)}
   </tbody></table>{!items.length?<p className="muted pad13">Никого нет.</p>:null}</div>
   {page.total>items.length?<div className="toolbar"><span className="muted">{n(offset+1)}–{n(offset+items.length)} из {n(page.total)}</span><button className="btn" disabled={!offset} onClick={()=>setOffset(Math.max(0,offset-100))}>Назад</button><button className="btn" disabled={offset+items.length>=page.total} onClick={()=>setOffset(offset+100)}>Дальше</button></div>:null}
  </div></div>
  {adding?<div className="side-r slide" role="complementary" aria-label="Добавить в оргструктуру">
   <div className="hdr"><div style={{flex:1,minWidth:0}}><h2 style={{margin:0,fontSize:21}}>Добавить в оргструктуру</h2><div className="muted" style={{fontSize:13}}>{n(picked.size)} {plural(picked.size,'пользователь AD','пользователя AD','пользователей AD')}</div></div><button className="drawer-x" aria-label="Закрыть" onClick={()=>setAdding(false)}>×</button></div>
   <div className="card pad13" style={{display:'grid',gap:10}}>
    <label className="muted" style={{display:'grid',gap:4}}>Команда<select className="inp" aria-label="Команда" value={team} onChange={e=>setTeam(e.target.value)}><option value="">без команды</option>{teams.map(x=><option key={x.subject_id} value={x.subject_id}>{x.name}</option>)}</select></label>
    <label style={{display:'flex',gap:10,alignItems:'center'}}><span className="switch"><input type="checkbox" aria-label="Вход в ТАКТ" checked={login} onChange={e=>setLogin(e.target.checked)}/><i/></span>Вход в ТАКТ</label>
    {login?<label className="muted" style={{display:'grid',gap:4}}>Роль<select className="inp" aria-label="Роль" value={role} onChange={e=>setRole(e.target.value as LoginRole)}>{roleNames.map(([k,l])=><option key={k} value={k}>{l}</option>)}</select></label>:null}
   </div>
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   <div style={{display:'flex',gap:8}}><button className="btn p" disabled={busy||!picked.size} onClick={()=>void add()}>Добавить · {n(picked.size)}</button><button className="btn" onClick={()=>setAdding(false)}>Отмена</button></div>
  </div>:null}
 </>;
}
