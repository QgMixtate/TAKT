import {useEffect,useState,type ReactNode} from 'react';
import {api,ApiError,c58,errorMessage,type Criticality,type MailEvent,type MailPreview,type MailRecipient,type MailRule,type MailRuleRow,type MailServerUpdate,type MailSettings,type MailTestResult,type MailView} from './api';
import {WebhooksView} from './integrations';
import {Acts,Th,hm,useOutside} from './mk';
import {Seg,Side} from './reserve';
import {SSOTab} from './sso';
import {Err,PageTabs,useLoad,when} from './ui';

// S3 (макеты 74–75) — «Администрирование → Интеграции»: получатели событий (webhook) и письма.
type Tab='hooks'|'mail'|'sso';
let lastTab:Tab='hooks';
export function IntegrationsView({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 const [tab,setTabS]=useState<Tab>(lastTab),setTab=(t:Tab)=>{lastTab=t;setTabS(t)};
 return <><div className="mk mon-admin" style={tab!=='hooks'?undefined:{flex:'none',height:'auto',minHeight:0}}><div className="ttl"><h1>Интеграции</h1></div>
   <PageTabs tabs={[['hooks','Получатели'],['mail','Почта'],['sso','Единый вход']]} value={tab} onChange={setTab} label="Разделы интеграций"/>
   {tab==='mail'?<div className="body"><MailTab csrf={csrf} onExpired={onExpired}/></div>:tab==='sso'?<div className="body"><SSOTab csrf={csrf} onExpired={onExpired}/></div>:null}</div>
  {tab==='hooks'?<div style={{flex:1,minHeight:0,overflow:'auto',padding:'0 24px'}}><WebhooksView csrf={csrf} onExpired={onExpired}/></div>:null}</>;
}

const eventNames:Record<MailEvent,string>={alarm_crit:'Тревога: авария',alarm_warn:'Тревога: предупреждение',alarm_closed:'Тревога закрыта',certificate:'Сертификат истекает за 30 дн',source_lost:'Источник: нет связи',announcement:'Объявление'};
const ruleNames:Record<MailEvent,string>={alarm_crit:'Тревоги: авария',alarm_warn:'Тревоги: предупреждение',alarm_closed:'Тревоги: закрыты',certificate:'Сертификаты: истекают за 30 дн',source_lost:'Источники: нет связи',announcement:'Объявления'};
const events=Object.keys(eventNames) as MailEvent[];
const critNames:[Criticality,string][]=[['critical','критичная'],['high','высокая'],['medium','средняя'],['low','низкая'],['unknown','не задана']];
const often={now:'сразу',daily:'раз в день · 09:00',weekly:'раз в неделю · пн 09:00'};
const ruleName=(r:MailRule)=>{const e=events.find(x=>r.events.includes(x));return e?ruleNames[e]:'Новая рассылка'};
export const recipientName=(r:MailRecipient)=>r.kind==='owner'?'ответственная группа':r.kind==='all'?'все сотрудники':r.name||r.id||'';
const cap=(s:string)=>s.charAt(0).toUpperCase()+s.slice(1);
export const Dot=({c,children,cls}:{c:string;children:ReactNode;cls?:string})=><span className={cls} style={{display:'inline-flex',alignItems:'center',gap:7}}><i className={'hdot'+(c?' h-'+c:'')} style={c?undefined:{visibility:'hidden'}}/>{children}</span>;
const today=(v:string)=>new Date(v).toDateString()===new Date().toDateString()?hm(v):when(v);

function MailTab({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 const [loaded,loadError]=useLoad(()=>api.mail(),[],onExpired),[fresh,setFresh]=useState<MailView|null>(null),view=fresh??loaded;
 const [q,setQ]=useState(''),[open,setOpen]=useState<MailRule|null>(null),[rs,setRs]=useState({k:'',d:false}),[ls,setLs]=useState({k:'at',d:true});
 useEffect(()=>{const t=window.setInterval(()=>{if(!document.hidden)api.mail().then(setFresh).catch(e=>{if(e instanceof ApiError&&e.status===401)onExpired()})},30000);return()=>window.clearInterval(t)},[]);
 if(!view)return <div className="content">{loadError?<Err e={loadError}/>:<p className="muted">Загрузка…</p>}</div>;
 const ql=q.trim().toLowerCase(),cmp=(d:boolean)=>(a:string,b:string)=>(d?-1:1)*a.localeCompare(b,'ru');
 const who=(r:MailRule)=>r.recipients.map(recipientName).join(' · ');
 const rk=(r:MailRuleRow)=>rs.k==='name'?ruleName(r):rs.k==='to'?who(r):rs.k==='often'?often[r.frequency]:rs.k==='last'?r.last_sent_at??'':rs.k==='state'?(r.active?'включена':'выключена'):'';
 const rules=view.rules.filter(r=>!ql||(ruleName(r)+' '+who(r)).toLowerCase().includes(ql)).sort((a,b)=>cmp(rs.d)(rk(a),rk(b)));
 const result=(l:MailView['letters'][number])=>l.state==='sent'?'принято сервером':l.state==='pending'?(l.error?'повтор: '+l.error:'в очереди'):(/^5\d\d/.test(l.error??'')?'отклонено: ':'не отправлено: ')+(l.error??'');
 const lk=(l:MailView['letters'][number])=>ls.k==='at'?l.at:ls.k==='subject'?l.subject:ls.k==='to'?l.recipient:result(l);
 const letters=[...view.letters].sort((a,b)=>cmp(ls.d)(lk(a),lk(b)));
 const toggle=(s:{k:string;d:boolean},set:(v:{k:string;d:boolean})=>void)=>(k:string)=>set({k,d:s.k===k?!s.d:k==='at'||k==='last'});
 const list=<div style={{display:'flex',flexDirection:'column',gap:12,minWidth:0}}>
  <div className="toolbar"><input className="inp" style={{width:300}} aria-label="Поиск рассылок" placeholder="Рассылка, получатель" value={q} onChange={e=>setQ(e.target.value)}/>
   <button className="btn s" style={open?undefined:{marginLeft:'auto'}} onClick={()=>setOpen({rule_id:'',events:[],criticality:[],sites:[],frequency:'now',recipients:[],active:true,revision:''})}>+ Рассылка</button></div>
  <div className="card"><table className="mail-rules"><thead><tr>{([['name','Рассылка'],['to','Получатели'],['often','Частота'],['state','Состояние'],...(open?[['last','Последнее письмо']]:[])] as [string,string][]).map(([k,l])=><Th key={k} k={k} label={l} sort={rs.k} desc={rs.d} onSort={toggle(rs,setRs)}/>)}</tr></thead><tbody>
   {rules.map(r=><tr key={r.rule_id} className={open?.rule_id===r.rule_id?'sel':''}><td><button className="a" onClick={()=>setOpen(r)}>{ruleName(r)}</button></td><td className="ell" title={who(r)}>{who(r)}</td><td>{often[r.frequency]}</td><td><Dot c={r.active?'green':''}>{r.active?'включена':'выключена'}</Dot></td>{open?<td>{r.last_sent_at?when(r.last_sent_at):'—'}</td>:null}</tr>)}
   {rules.length?null:<tr><td colSpan={5} className="muted">{view.rules.length?'Ничего не найдено':'Рассылок нет'}</td></tr>}</tbody></table></div>
  <h3 style={{fontSize:14}}>Журнал писем</h3>
  <div className="card"><table className="mail-log"><thead><tr>{([['at','Время'],['subject','Тема'],['to','Получатель'],['result','Результат']] as [string,string][]).map(([k,l])=><Th key={k} k={k} label={l} sort={ls.k} desc={ls.d} onSort={toggle(ls,setLs)}/>)}</tr></thead><tbody>
   {letters.map(l=><tr key={l.letter_id}><td>{today(l.at)}</td><td className="ell" title={l.subject}>{l.subject}</td><td>{l.recipient||'—'}</td><td className="ell" title={result(l)}><Dot c={l.state==='sent'?'green':l.state==='pending'?(l.error?'yellow':'grey'):'red'} cls={l.state==='failed'?'problem-text':undefined}>{result(l)}</Dot></td></tr>)}
   {letters.length?null:<tr><td colSpan={4} className="muted">Писем нет</td></tr>}</tbody></table></div>
 </div>;
 return <div className="content">
  {open?list:<div className="mail-grid">{list}<ServerCard key={view.server.revision??''} view={view} csrf={csrf} onSaved={setFresh} onExpired={onExpired}/></div>}
  {open?<RuleSide key={open.rule_id+open.revision} rule={open} row={view.rules.find(r=>r.rule_id===open.rule_id)} server={!!view.server.revision} csrf={csrf} onClose={()=>setOpen(null)} onSaved={v=>{setFresh(v);setOpen(null)}} onExpired={onExpired}/>:null}
 </div>;
}

function TestNote({r}:{r:MailTestResult|null}){return !r?null:r.ok?<div className="notice" role="status">Письмо принято сервером: {r.recipient}</div>:<div className="error" role="alert">{r.error}</div>}

function ServerCard({view,csrf,onSaved,onExpired}:{view:MailView;csrf:string;onSaved:(v:MailView)=>void;onExpired:()=>void}){
 const v=view.server,[s,setS]=useState<MailSettings>(()=>({...v.settings,base_url:v.settings.base_url||location.origin})),[password,setPassword]=useState(''),[caMenu,setCaMenu]=useState(false);
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[test,setTest]=useState<MailTestResult|null>(null);
 const caRef=useOutside(caMenu,()=>setCaMenu(false));
 const set=(k:keyof MailSettings)=>(e:{target:{value:string}})=>setS({...s,[k]:e.target.value});
 const body=():MailServerUpdate=>({revision:v.revision??'',settings:s,...(password?{password}:{})});
 async function act(fn:()=>Promise<void>){setBusy(true);setError(null);setTest(null);try{await fn()}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const input=(label:string,k:'host'|'from'|'username'|'base_url',wide?:boolean,placeholder?:string)=><label className={wide?'w':''}><div className="lbl">{label}</div><input className="inp" aria-label={label} placeholder={placeholder} value={s[k]} onChange={set(k)}/></label>;
 const bad=!s.host||!s.from||!s.base_url||!s.port||!!s.username&&(!v.secrets_available||!password&&!(v.password_set&&s.username===v.settings.username&&s.host===v.settings.host));
 const year=s.ca_pem&&s.ca_pem===v.settings.ca_pem&&v.ca_not_after?' · до '+new Date(v.ca_not_after).getFullYear():'';
 return <section className="card"><h3>Почтовый сервер {v.last_error?<span className="r problem-text" title={v.last_error}><Dot c="red">ошибка</Dot></span>:v.last_ok_at?<span className="r"><Dot c="green">работает</Dot></span>:null}</h3>
  <form className="mail-form" onSubmit={e=>{e.preventDefault();void act(async()=>onSaved(await api.saveMailServer(csrf,body())))}}>
   {input('Сервер','host')}<label><div className="lbl">Порт</div><input className="inp" aria-label="Порт" inputMode="numeric" value={s.port||''} onChange={e=>setS({...s,port:Number(e.target.value.replace(/\D/g,'').slice(0,5))})}/></label>
   <div className="w" style={{display:'flex',flexDirection:'column'}}><div className="lbl">Защита соединения</div><Seg label="Защита соединения" items={[['starttls','STARTTLS'],['tls','TLS'],['none','Без шифрования']]} value={s.security} onChange={security=>setS({...s,security,...(security==='none'?{username:''}:{})})}/></div>
   {input('Отправитель','from',true,'ТАКТ <takt@corp.local>')}
   <label><div className="lbl">Логин</div><input className="inp" aria-label="Логин" autoComplete="off" disabled={s.security==='none'} value={s.username} onChange={set('username')}/></label>
   <label><div className="lbl">Пароль</div><input className="inp" aria-label="Пароль" type="password" autoComplete="new-password" disabled={!s.username} placeholder={v.password_set&&s.username?'••••••••••':''} value={password} onChange={e=>setPassword(e.target.value)}/></label>
   <div className="w"><div className="lbl">Сертификат УЦ</div><div className="drop blk" ref={caRef}><button type="button" className="inp" aria-label="Сертификат УЦ" aria-haspopup="menu" aria-expanded={caMenu} disabled={s.security==='none'} onClick={()=>setCaMenu(!caMenu)}>{s.ca_pem?(s.ca_name||'файл')+year:'системные'} ▾</button>
    {caMenu?<div className="menu" role="menu"><button type="button" role="menuitem" onClick={()=>{setCaMenu(false);setS({...s,ca_pem:'',ca_name:''})}}>системные</button><label role="menuitem" className="menu-file">Файл PEM…<input type="file" accept=".pem,.crt,.cer" hidden onChange={e=>{const f=e.target.files?.[0];if(f)void f.text().then(t=>{setCaMenu(false);setS({...s,ca_pem:t,ca_name:f.name})})}}/></label></div>:null}</div></div>
   {input('Адрес ТАКТ для ссылок','base_url',true)}
   {!v.secrets_available&&s.username?<div className="w notice">Пароль сохранить негде: не включено хранилище секретов интеграций центра.</div>:null}
   {error||test?<div className="w">{error?<div className="error" role="alert">{errorMessage(error)}</div>:null}<TestNote r={test}/></div>:null}
   <div className="toolbar w"><button className="btn s p" disabled={busy||bad}>Сохранить</button><button type="button" className="btn s" disabled={busy||bad} onClick={()=>void act(async()=>setTest(await api.testMailServer(csrf,body())))}>Отправить пробное письмо</button></div>
  </form></section>;
}

export function Chips({items,add,open,onOpen,children}:{items:{key:string;text:string;remove:()=>void}[];add:string|null;open:boolean;onOpen:(v:boolean)=>void;children:ReactNode}){
 const ref=useOutside(open,()=>onOpen(false));
 return <div className="toolbar" ref={ref}>{items.map(x=><span key={x.key} className="chip">{x.text} <button type="button" className="chip-x" aria-label={'Убрать: '+x.text} onClick={x.remove}>×</button></span>)}
  {add?<button type="button" className="chip d" aria-expanded={open} onClick={()=>onOpen(!open)}>+ {add}</button>:null}{open?children:null}</div>;
}
export const Pick=({label,children}:{label:string;children:ReactNode})=><div className="pop" role="dialog" aria-label={label} style={{position:'static',width:'100%',boxSizing:'border-box'}}>{children}</div>;

// только поля запроса, без счётчиков строки
const pickRule=({rule_id,events,criticality,sites,frequency,recipients,active,revision}:MailRule):MailRule=>({rule_id,events,criticality,sites,frequency,recipients,active,revision});
function RuleSide({rule,row,server,csrf,onClose,onSaved,onExpired}:{rule:MailRule;row?:MailRuleRow;server:boolean;csrf:string;onClose:()=>void;onSaved:(v:MailView)=>void;onExpired:()=>void}){
 const [r,setR]=useState<MailRule>(()=>pickRule(rule));
 const [menu,setMenu]=useState<''|'event'|'cond'|'to'>(''),[cond,setCond]=useState<'crit'|'site'>('crit'),[q,setQ]=useState('');
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[test,setTest]=useState<MailTestResult|null>(null),[preview,setPreview]=useState<MailPreview|null>(null);
 const [sites]=useLoad(()=>c58.sites(),[],onExpired),[people]=useLoad(()=>menu==='to'?api.findSubjects(q.trim()):Promise.resolve(null),[menu==='to',q],onExpired);
 const siteName=(id:string)=>sites?.items.find(x=>x.site_id===id)?.name??'…',address=/^[^\s@<>]+@[^\s@<>]+$/.test(q.trim())?q.trim():'';
 const asked=JSON.stringify([r.events,r.criticality,r.sites,r.frequency]);
 useEffect(()=>{let live=true;if(!r.events.length){setPreview(null);return}api.previewMail(csrf,r).then(p=>{if(live)setPreview(p)}).catch(e=>{if(live)setError(e)});return()=>{live=false}},[asked]);
 async function act(fn:()=>Promise<void>){setBusy(true);setError(null);setTest(null);try{await fn()}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const same=(a:MailRecipient,b:MailRecipient)=>a.kind===b.kind&&(a.id??'')===(b.id??''),has=(x:MailRecipient)=>r.recipients.some(y=>same(x,y));
 const addTo=(x:MailRecipient)=>{setR({...r,recipients:[...r.recipients,x]});setMenu('');setQ('')};
 const freeEvents=events.filter(e=>!r.events.includes(e)),bad=!r.events.length||!r.recipients.length,l=preview?.letter;
 const saved=!!r.revision,toggle=()=>void act(async()=>onSaved(await api.saveMailRule(csrf,{...pickRule(rule),active:!rule.active})));
 return <Side title={ruleName(r)} badge={<span className={'tag'+(r.active?' g':'')}>{r.active?'включена':'выключена'}</span>} sub={'письма сегодня: '+(row?.sent_today??0)} onClose={onClose}>
  <section className="card"><h3>Рассылка</h3><div className="frm">
   <div><div className="lbl">Событие</div><Chips add={freeEvents.length?'Событие':null} open={menu==='event'} onOpen={v=>setMenu(v?'event':'')} items={r.events.map(e=>({key:e,text:eventNames[e],remove:()=>setR({...r,events:r.events.filter(x=>x!==e)})}))}>
    <Pick label="Событие">{freeEvents.map(e=><button key={e} type="button" className="menu-item" onClick={()=>{setR({...r,events:[...r.events,e]});setMenu('')}}>{eventNames[e]}</button>)}</Pick></Chips></div>
   <div><div className="lbl">Условия</div><Chips add="Условие" open={menu==='cond'} onOpen={v=>setMenu(v?'cond':'')} items={[...r.criticality.map(c=>({key:c,text:'Критичность: '+critNames.find(x=>x[0]===c)![1],remove:()=>setR({...r,criticality:r.criticality.filter(x=>x!==c)})})),...r.sites.map(id=>({key:id,text:'Площадка: '+siteName(id),remove:()=>setR({...r,sites:r.sites.filter(x=>x!==id)})}))]}>
    <Pick label="Условие"><Seg label="Вид условия" items={[['crit','Критичность'],['site','Площадка']]} value={cond} onChange={setCond}/><div className="pick-list" style={{marginTop:8}}>
     {cond==='crit'?critNames.filter(([k])=>!r.criticality.includes(k)).map(([k,t])=><button key={k} type="button" className="menu-item" onClick={()=>{setR({...r,criticality:[...r.criticality,k]});setMenu('')}}>{t}</button>):(sites?.items??[]).filter(x=>!r.sites.includes(x.site_id)).map(x=><button key={x.site_id} type="button" className="menu-item" onClick={()=>{setR({...r,sites:[...r.sites,x.site_id]});setMenu('')}}>{x.name}</button>)}</div></Pick></Chips></div>
   <div style={{display:'flex',flexDirection:'column'}}><div className="lbl">Частота</div><Seg label="Частота" items={[['now','Сразу'],['daily','Раз в день'],['weekly','Раз в неделю']]} value={r.frequency} onChange={frequency=>setR({...r,frequency})}/></div>
   <div><div className="lbl">Получатели</div><Chips add="Получатель" open={menu==='to'} onOpen={v=>setMenu(v?'to':'')} items={r.recipients.map((x,i)=>({key:x.kind+(x.id??''),text:cap(recipientName(x)),remove:()=>setR({...r,recipients:r.recipients.filter((_,j)=>j!==i)})}))}>
    <Pick label="Получатель"><input className="inp" autoFocus style={{width:'100%',marginBottom:8}} aria-label="Поиск получателя" placeholder="Сотрудник, группа, адрес" value={q} onChange={e=>setQ(e.target.value)}/><div className="pick-list">
     {address&&!has({kind:'address',id:address})?<button type="button" className="menu-item" onClick={()=>addTo({kind:'address',id:address})}>{address}</button>:null}
     {!q&&!has({kind:'owner'})?<button type="button" className="menu-item" onClick={()=>addTo({kind:'owner'})}>Ответственная группа</button>:null}
     {!q&&!has({kind:'all'})?<button type="button" className="menu-item" onClick={()=>addTo({kind:'all'})}>Все сотрудники</button>:null}
     {(people?.items??[]).filter(x=>!has({kind:'subject',id:x.subject_id})).sort((a,b)=>a.name.localeCompare(b.name,'ru')).map(x=><button key={x.subject_id} type="button" className="menu-item" onClick={()=>addTo({kind:'subject',id:x.subject_id,name:x.name})}>{x.name}</button>)}</div></Pick></Chips></div>
  </div></section>
  <section className="card"><h3>Просмотр письма</h3><div className="pad13">{l?<div className="mail-view"><b>{l.subject}</b><div className="muted">ТАКТ · {when(l.at)}</div><br/>{l.lines.map((x,i)=><div key={i}>{x.label?x.label+': ':''}{x.url?<a className="a" href={x.url}>{x.text}</a>:x.text}{x.extra?' · '+x.extra:''}</div>)}{l.action?<><br/><a className="a" href={l.action.url}>{l.action.text}</a></>:null}</div>:<p className="muted" style={{margin:0}}>Событий нет</p>}</div></section>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}<TestNote r={test}/>
  <Acts items={[{label:'Сохранить',primary:true,disabled:busy||bad,run:()=>void act(async()=>onSaved(await api.saveMailRule(csrf,r)))},{label:'Пробное письмо',disabled:busy||!l||!server,run:()=>void act(async()=>setTest(await api.testMailRule(csrf,r)))},
   saved&&{label:r.active?'Выключить':'Включить',disabled:busy,run:toggle},saved&&{label:'Удалить…',disabled:busy,run:()=>{if(window.confirm('Подтвердите: удалить рассылку «'+ruleName(rule)+'».'))void act(async()=>onSaved(await api.deleteMailRule(csrf,r.rule_id)))}}]}/>
 </Side>;
}
