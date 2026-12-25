import {useEffect,useState} from 'react';
import {api,ApiError,errorMessage,type SSOPeriod,type SSOSettings,type SSOView} from './api';
import {Dot} from './mail';
import {hm,useOutside} from './mk';
import {Seg} from './reserve';
import {Err,useLoad,when} from './ui';

// S9 (макет 80) — «Интеграции → Единый вход»: сервер входа заказчика (ADFS), сопоставление с сотрудником, данные для ADFS.
const day=(v:string)=>new Date(v).toLocaleDateString('ru-RU');
const at=(v:string)=>new Date(v).toDateString()===new Date().toDateString()?hm(v):when(v);
const results:Record<SSOView['logins'][number]['result'],string>={ok:'вход выполнен',test:'проверка пройдена',not_found:'сотрудник не найден',no_role:'нет роли в ТАКТ',directory:'каталог AD недоступен',failed:'вход не выполнен'};
const responseFields:[SSOSettings['response_field'],string][]=[['upn','UPN'],['email','e-mail'],['nameid','Name ID']];
const employeeFields:[SSOSettings['employee_field'],string][]=[['login','логин AD'],['email','e-mail']];
const empty:SSOSettings={title:'',metadata_url:'',entity_id:'',sso_url:'',certificates:[],response_field:'upn',employee_field:'login',no_role:'portal',deny_ad_password:false};

function Choice<T extends string>({label,items,value,onChange}:{label:string;items:[T,string][];value:T;onChange:(v:T)=>void}){
 const [open,setOpen]=useState(false),ref=useOutside(open,()=>setOpen(false));
 return <div><div className="lbl">{label}</div><div className="drop blk" ref={ref}><button type="button" className="inp" aria-label={label} aria-haspopup="menu" aria-expanded={open} onClick={()=>setOpen(!open)}>{items.find(x=>x[0]===value)![1]} ▾</button>
  {open?<div className="menu" role="menu">{items.map(([k,t])=><button key={k} type="button" role="menuitem" onClick={()=>{setOpen(false);onChange(k)}}>{t}</button>)}</div>:null}</div></div>;
}

export function SSOTab({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 const [loaded,loadError]=useLoad(()=>api.sso(),[],onExpired),[fresh,setFresh]=useState<SSOView|null>(null),view=fresh??loaded;
 // после «Проверить вход» администратор возвращается в эту вкладку — журнал должен быть свежим
 useEffect(()=>{const reload=()=>void api.sso().then(setFresh).catch(e=>{if(e instanceof ApiError&&e.status===401)onExpired()});window.addEventListener('focus',reload);return()=>window.removeEventListener('focus',reload)},[]);
 if(!view)return <div className="content">{loadError?<Err e={loadError}/>:<p className="muted">Загрузка…</p>}</div>;
 return <div className="content"><div className="sso-grid"><Settings key={view.revision??''} view={view} csrf={csrf} onSaved={setFresh} onExpired={onExpired}/>
  <div className="sso-col">
   <section className="card"><h3>Данные для ADFS</h3><div className="frm">
    <label><div className="lbl">Идентификатор ТАКТ</div><input className="inp" readOnly value={view.sp_entity_id} onFocus={e=>e.target.select()}/></label>
    <label><div className="lbl">Адрес ответа</div><input className="inp" readOnly value={view.sp_acs_url} onFocus={e=>e.target.select()}/></label>
    <div className="toolbar"><a className="btn s" href="/saml" download="takt-saml.xml">Скачать метаданные ТАКТ</a></div></div></section>
   <section className="card"><h3>Последние входы</h3><div className="lst">{view.logins.map(l=>{const ok=l.result==='ok'||l.result==='test';return <div key={l.at+l.name}><span className="ell">{l.name} · {at(l.at)}</span><b><Dot c={ok?'green':'red'} cls={ok?undefined:'problem-text'}>{results[l.result]}</Dot></b></div>})}
    {view.logins.length?null:<div className="muted">Входов нет</div>}</div></section>
  </div></div></div>;
}

function Settings({view,csrf,onSaved,onExpired}:{view:SSOView;csrf:string;onSaved:(v:SSOView)=>void;onExpired:()=>void}){
 const saved=view.settings,[s,setS]=useState<SSOSettings>(saved??empty),[periods,setPeriods]=useState<SSOPeriod[]>(view.periods);
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 async function act(fn:()=>Promise<void>){setBusy(true);setError(null);try{await fn()}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const load=(from:{url:string}|{xml:string})=>void act(async()=>{const m=await api.ssoMetadata(csrf,from);setPeriods(m.periods);setS({...s,metadata_url:'url' in from?from.url:'',entity_id:m.entity_id,sso_url:m.sso_url,certificates:m.certificates})});
 const put=(settings:SSOSettings,enabled:boolean)=>act(async()=>onSaved(await api.saveSso(csrf,{revision:view.revision??'',enabled,settings})));
 const now=Date.now(),sorted=[...periods].sort((a,b)=>a.not_after.localeCompare(b.not_after)),live=sorted.filter(p=>Date.parse(p.not_after)>now),cert=live[0]??sorted.at(-1),next=live[1];
 const soon=cert&&Date.parse(cert.not_after)-now<30*86400000&&!next,changed=JSON.stringify(s)!==JSON.stringify(saved),bad=!s.title.trim()||!s.entity_id;
 // окно открывается сразу по щелчку: после ответа центра браузер его уже заблокировал бы
 const test=()=>{const w=window.open('about:blank','_blank');void act(async()=>{try{const url=(await api.testSso(csrf)).url;if(w)w.location.href=url;else location.href=url}catch(e){w?.close();throw e}})};
 return <form className="sso-col" onSubmit={e=>{e.preventDefault();void put(s,view.enabled)}}>
  <section className="card"><h3>Сервер входа (ADFS){saved?<button type="button" className="r sso-state" disabled={busy} title={view.enabled?'Выключить':'Включить'} onClick={()=>{if(!view.enabled||window.confirm('Подтвердите: выключить единый вход.'))void put(saved,!view.enabled)}}><Dot c={view.enabled?'green':'grey'}>{view.enabled?'включён':'выключен'}</Dot></button>:null}</h3>
   <div className="frm"><label><div className="lbl">Метаданные</div><input className="inp" value={s.metadata_url} onChange={e=>setS({...s,metadata_url:e.target.value.trim()})}/></label>
    <div className="toolbar"><button type="button" className="btn s" disabled={busy||!s.metadata_url} onClick={()=>load({url:s.metadata_url})}>Загрузить по адресу</button>
     <label className="btn s">Загрузить файл<input type="file" accept=".xml" hidden disabled={busy} onChange={e=>{const f=e.target.files?.[0];e.target.value='';if(f)void f.text().then(xml=>load({xml}))}}/></label></div>
    <label><div className="lbl">Название на странице входа</div><input className="inp" maxLength={64} value={s.title} onChange={e=>setS({...s,title:e.target.value})}/></label></div>
   {s.entity_id?<div className="lst"><div><span>Идентификатор</span><b title={s.entity_id}>{s.entity_id}</b></div>
    {cert?<div><span>Сертификат подписи</span><b><Dot c={!live.length?'red':soon?'yellow':'green'} cls={live.length?undefined:'problem-text'}>{live.length?'до ':'истёк '}{day(cert.not_after)}</Dot></b></div>:null}
    {next?<div><span>Следующий сертификат</span><b>загружен · с {day(next.not_before)}</b></div>:null}</div>:null}</section>
  <section className="card"><h3>Сопоставление</h3><div className="frm">
   <div className="two"><Choice label="Поле ответа" items={responseFields} value={s.response_field} onChange={response_field=>setS({...s,response_field})}/><Choice label="Поле сотрудника" items={employeeFields} value={s.employee_field} onChange={employee_field=>setS({...s,employee_field})}/></div>
   <div style={{display:'flex',flexDirection:'column'}}><div className="lbl">Сотрудник без роли в ТАКТ</div><Seg label="Сотрудник без роли в ТАКТ" items={[['deny','Отказать'],['portal','Портал сотрудника']]} value={s.no_role} onChange={no_role=>setS({...s,no_role})}/></div>
   <label className="sso-check"><input type="checkbox" checked={s.deny_ad_password} onChange={e=>setS({...s,deny_ad_password:e.target.checked})}/> Вход паролем AD запрещён</label>
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   <div className="toolbar"><button className="btn s p" disabled={busy||bad}>Сохранить</button><button type="button" className="btn s" disabled={busy||!saved||changed} title={changed&&saved?'Сначала сохраните изменения':undefined} onClick={test}>Проверить вход</button></div></div></section>
 </form>;
}
