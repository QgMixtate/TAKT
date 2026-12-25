import {useRef,useState,type ReactNode} from 'react';
import {api,ApiError,type HostView,type HostViewInput,type HostViewRule,type HostViewRuleInput,type MailRecipient,type MailTestResult,type RuleAction,type ViewSubscription,type ViewSubscriptionCard} from './api';
import {Switch,useAssetFields,withField} from './fields';
import {FilterPanel,filterTexts,type Filter} from './hosts';
import {useLabels} from './labels';
import {Chips,Pick,recipientName} from './mail';
import {Cb,Drop,hm,n,plural,seen,useOutside} from './mk';
import {Seg,Side} from './reserve';
import {Err,useLoad} from './ui';

// Макеты 29–30: «Правила» и «Подписка» представления «Хостов». Представление попадает на центр с первым правилом или подпиской.

const actionNames:[RuleAction,string][]=[['owner','Назначить ответственного'],['label','Поставить метку'],['ticket','Создать обращение']];
const priorities=(['1','2','3','4'] as const).map(p=>[p,'P'+p] as ['1'|'2'|'3'|'4',string]);
const hosts=(v:number)=>n(v)+' '+plural(v,'хост','хоста','хостов');
const ruleName=(r:HostViewRule)=>r.action==='owner'?'Ответственный'+(r.condition.segment?' по сегменту':r.condition.site?' по площадке':''):r.action==='label'?'Метка «'+(r.label_name??'удалена')+'»':'Обращение в '+(r.subject_name??'—');
const blank:HostViewRuleInput={condition:{},labels:{},action:'ticket',subject_id:null,label_id:null,priority:3,once_7d:true,enabled:true};
const inputOf=({condition,labels,action,subject_id,label_id,priority,once_7d,enabled}:HostViewRule):HostViewRuleInput=>({condition,labels,action,subject_id,label_id,priority,once_7d,enabled});

function useAct(onExpired:()=>void){
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const act=async(fn:()=>Promise<void>)=>{setBusy(true);setError(null);try{await fn()}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}};
 return {busy,error,act};
}
// представление на центре: уже есть либо заводится сейчас
async function ensure(csrf:string,view:HostViewInput,id:string|undefined,onViews:(v:HostView[])=>void):Promise<string>{
 if(id)return id;
 const {items}=await api.createHostView(csrf,view);onViews(items);
 return items.find(v=>v.name.toLowerCase()===view.name.toLowerCase())!.view_id;
}

type SideProps={view:HostViewInput;saved?:HostView;csrf:string;onViews:(v:HostView[])=>void;onClose:()=>void;onExpired:()=>void};

export function RulesSide({view,saved,csrf,onViews,onClose,onExpired}:SideProps){
 const [open,setOpen]=useState<HostViewRule|null>(null),[r,setR]=useState<HostViewRuleInput>(blank),[subject,setSubject]=useState(''),[menu,setMenu]=useState(false),[found,setFound]=useState<number|null>(null);
 const {busy,error,act}=useAct(onExpired);
 const orgLabels=useLabels(),fields=useAssetFields(),rules=saved?.rules??[];
 const edit=(x:HostViewRule|null)=>{setOpen(x);setR(x?inputOf(x):blank);setSubject(x?.subject_name??'');setFound(null);setMenu(false)};
 const change=(v:Partial<HostViewRuleInput>)=>{setR({...r,...v});if(v.condition)setFound(null)};
 const pick=(k:string,v:string|undefined,label?:string)=>{
  const own=fields.some(f=>f.field_id===k),condition={...r.condition},labels={...r.labels};
  if(own){const m=withField(condition.fields,k,v);if(m)condition.fields=m;else delete condition.fields}else if(v)condition[k]=v;else delete condition[k];
  if(v&&label)labels[k]=label;else delete labels[k];
  change({condition,labels});setMenu(false)};
 const labels=orgLabels.filter(l=>l.kind==='user');
 const save=()=>act(async()=>{const id=await ensure(csrf,view,saved?.view_id,onViews);
  onViews((await api.saveHostViewRule(csrf,id,r,open??undefined)).items);edit(null)});
 return <Side title="Правила" sub={'«'+view.name+'» · для новых строк'} onClose={onClose}>
  {rules.length?<section className="card"><h3>Правила · {rules.length}</h3><div className="lst view-rules">{rules.map(x=>{const cond=filterTexts(x.condition,x.labels,orgLabels,fields).map(c=>c.text).join(', ');
   return <div key={x.rule_id} className={open?.rule_id===x.rule_id?'sel':''}><span><Switch on={x.enabled} label={ruleName(x)} disabled={busy} onChange={enabled=>void act(async()=>{onViews((await api.saveHostViewRule(csrf,saved!.view_id,{...inputOf(x),enabled},x)).items);if(open?.rule_id===x.rule_id)edit(null)})}/> <button className="plain-cell" title={cond||'все новые строки'} onClick={()=>edit(x)}>{ruleName(x)}</button></span>
    <b className={x.enabled&&x.last_error?'problem-text':''} title={x.last_error??undefined}>{!x.enabled?'выкл.':x.last_error?'ошибка':x.last_run_at?n(x.hosts)+' · '+seen(x.last_run_at).split(' ')[0]:'0'}</b></div>})}</div></section>:null}
  <section className="card"><h3>{open?ruleName(open):'Новое правило'}{open?<span className="r"><button className="a" onClick={()=>edit(null)}>Новое правило</button></span>:null}</h3><div className="frm">
   <div><div className="lbl">Условие</div><div className="toolbar">{filterTexts(r.condition,r.labels,orgLabels,fields).map(c=><span key={c.key} className="chip">{c.text} <button type="button" className="chip-x" aria-label={'Убрать: '+c.text} onClick={()=>pick(c.key,undefined)}>×</button></span>)}
    <span className="menu-anchor"><button type="button" className="chip d" aria-expanded={menu} onClick={()=>setMenu(!menu)}>+ Условие</button></span></div>
    {menu?<div className="view-cond"><FilterPanel title="Условие" query={{...view.filter,...r.condition}} current={r.condition as Filter} onPick={pick} onClose={()=>setMenu(false)} onExpired={onExpired}/></div>:null}</div>
   <div><div className="lbl">Действие</div><Drop block variant="inp" aria="Действие" label={actionNames.find(a=>a[0]===r.action)![1]} value={r.action} options={actionNames} onChange={action=>{change({action,subject_id:null,label_id:null,priority:action==='ticket'?3:null});setSubject('')}}/></div>
   {r.action==='label'?<div><div className="lbl">Метка</div>{labels.length?<Drop block variant="inp" aria="Метка" label={labels.find(l=>l.label_id===r.label_id)?.name??'выберите'} value={r.label_id??''} options={labels.map(l=>[l.label_id,l.name])} onChange={label_id=>change({label_id})}/>:<span className="muted">Меток нет</span>}</div>
   :<div style={r.action==='ticket'?{display:'grid',gridTemplateColumns:'1fr 90px',gap:10}:undefined}><div><div className="lbl">{r.action==='ticket'?'Группа':'Ответственный'}</div><SubjectPick key={(open?.rule_id??'')+r.action} label={r.action==='ticket'?'Группа':'Ответственный'} teams={r.action==='ticket'} name={subject} onExpired={onExpired} onPick={(subject_id,name)=>{change({subject_id});setSubject(name)}}/></div>
    {r.action==='ticket'?<div><div className="lbl">Приоритет</div><Drop block variant="inp" aria="Приоритет" label={'P'+r.priority} value={String(r.priority) as '1'} options={priorities} onChange={p=>change({priority:Number(p)})}/></div>:null}</div>}
   <div className="sw-row"><Cb on={r.once_7d} label="Не чаще раза в 7 дн" onChange={once_7d=>change({once_7d})}/>Не чаще раза в 7 дн</div>
   {open?.last_error?<div className="error">{open.last_error}</div>:null}
  </div></section>
  <Err e={error}/>{found!=null?<div className="notice" role="status">Сейчас подходит: {hosts(found)}</div>:null}
  <div className="toolbar"><button className="btn s p" disabled={busy||(r.action==='label'?!r.label_id:!r.subject_id)} onClick={()=>void save()}>Сохранить</button>
   <button className="btn s" disabled={busy} onClick={()=>void act(async()=>{setFound(null);setFound((await api.checkHostView(csrf,view.filter,r.condition)).hosts)})}>Проверить</button>
   {open?<button className="btn s" disabled={busy} onClick={()=>{if(window.confirm('Подтвердите: удалить правило «'+ruleName(open)+'».'))void act(async()=>{onViews((await api.deleteHostViewRule(csrf,saved!.view_id,open)).items);edit(null)})}}>Удалить правило</button>:null}</div>
 </Side>;
}

function SubjectPick({label,teams,name,onPick,onExpired}:{label:string;teams:boolean;name:string;onPick:(id:string,name:string)=>void;onExpired:()=>void}){
 const [open,setOpen]=useState(false),[q,setQ]=useState('');const ref=useOutside(open,()=>setOpen(false));
 return <div className="drop blk" ref={ref}><button type="button" className="inp" aria-label={label} aria-expanded={open} onClick={()=>setOpen(!open)}>{name||'выберите'} ▾</button>
  {open?<Pick label={label}><People q={q} setQ={setQ} teams={teams} onExpired={onExpired} pick={(id,x)=>{onPick(id,x);setOpen(false);setQ('')}}/></Pick>:null}</div>;
}
function People({q,setQ,teams,skip,extra,pick,onExpired}:{q:string;setQ:(v:string)=>void;teams?:boolean;skip?:(id:string)=>boolean;extra?:ReactNode;pick:(id:string,name:string)=>void;onExpired:()=>void}){
 const [d]=useLoad(()=>teams?api.subjects('team'):api.findSubjects(q.trim()),[teams,teams?'':q],onExpired);
 return <><input className="inp" autoFocus style={{width:'100%',boxSizing:'border-box',marginBottom:8}} aria-label="Поиск" placeholder={teams?'Группа':extra!==undefined?'Сотрудник, группа, адрес':'Сотрудник, группа'} value={q} onChange={e=>setQ(e.target.value)}/><div className="pick-list">{extra}
  {(d?.items??[]).filter(x=>x.active&&!skip?.(x.subject_id)&&(!teams||x.name.toLowerCase().includes(q.trim().toLowerCase()))).sort((a,b)=>a.name.localeCompare(b.name,'ru')).map(x=><button key={x.subject_id} type="button" className="menu-item" onClick={()=>pick(x.subject_id,x.name)}>{x.name}</button>)}</div></>;
}

type Channel=ViewSubscription['channels'][number];
export function SubscriptionSide(p:SideProps){
 const {view,saved,onClose,onExpired}=p;
 const [d,error]=useLoad<ViewSubscriptionCard>(()=>saved?api.hostViewSubscription(saved.view_id):Promise.resolve({subscription:null,channels:[],letters:[],secrets_available:true}),[saved?.view_id],onExpired);
 return <Side title="Подписка" sub={'«'+view.name+'» · новые строки'} onClose={onClose}>{d?<SubscriptionForm key={saved?.view_id??''} {...p} card={d}/>:<Err e={error}/>}</Side>;
}
function SubscriptionForm({view,saved,csrf,card,onViews,onClose,onExpired}:SideProps&{card:ViewSubscriptionCard}){
 const s=card.subscription;
 const [f,setF]=useState<ViewSubscription>(()=>s?{...s,recipients:s.recipients??[]}:{frequency:'daily',recipients:[],channels:[],revision:''});
 const [mail,setMail]=useState(!s||!!s.recipients?.length),[menu,setMenu]=useState<''|'channel'|'to'>(''),[q,setQ]=useState(''),[name,setName]=useState(''),[url,setURL]=useState('');
 const [tests,setTests]=useState<MailTestResult[]>([]);const created=useRef(saved?.view_id);
 const {busy,error,act}=useAct(onExpired);
 const body=():ViewSubscription=>({...f,recipients:(mail?f.recipients??[]:[]).map(({kind,id})=>({kind,id})),channels:f.channels.map(c=>c.channel_id?{channel_id:c.channel_id,name:c.name}:c)});
 const list=f.recipients??[],has=(id:string)=>list.some(x=>x.id===id),bad=mail?!list.length:!f.channels.length;
 const addTo=(x:MailRecipient)=>{setF({...f,recipients:[...list,x]});setMenu('');setQ('')},address=/^[^\s@<>]+@[^\s@<>]+$/.test(q.trim())?q.trim():'';
 const addChannel=(c:Channel)=>{setF({...f,channels:[...f.channels,c]});setMenu('');setName('');setURL('')};
 const free=card.channels.filter(c=>!f.channels.some(x=>x.channel_id===c.channel_id));
 return <>
  <section className="card"><div className="frm">
   <div style={{display:'flex',flexDirection:'column'}}><div className="lbl">Частота</div><Seg label="Частота" items={[['now','Сразу'],['daily','Раз в день · 09:00'],['weekly','Раз в неделю']]} value={f.frequency} onChange={frequency=>setF({...f,frequency})}/></div>
   <div><div className="lbl">Канал</div><Chips add="Канал" open={menu==='channel'} onOpen={v=>setMenu(v?'channel':'')} items={[...(mail?[{key:'mail',text:'Почта',remove:()=>setMail(false)}]:[]),...f.channels.map(c=>({key:c.channel_id??c.name,text:'Mattermost · '+c.name,remove:()=>setF({...f,channels:f.channels.filter(x=>x!==c)})}))]}>
    <Pick label="Канал"><div className="pick-list">{!mail?<button type="button" className="menu-item" onClick={()=>{setMail(true);setMenu('')}}>Почта</button>:null}{free.map(c=><button key={c.channel_id} type="button" className="menu-item" onClick={()=>addChannel(c)}>Mattermost · {c.name}</button>)}</div>
     {!card.secrets_available?<p className="muted">Новый канал добавить нельзя: не включено хранилище секретов интеграций центра.</p>:f.channels.length<5?<div className="frm" style={{padding:0}}><label><div className="lbl">Канал Mattermost</div><input className="inp" aria-label="Канал Mattermost" placeholder="#infra" maxLength={64} value={name} onChange={e=>setName(e.target.value)}/></label>
      <label><div className="lbl">Адрес входящего вебхука</div><input className="inp" aria-label="Адрес входящего вебхука" type="password" autoComplete="off" value={url} onChange={e=>setURL(e.target.value)}/></label>
      <button type="button" className="btn s" style={{alignSelf:'flex-start'}} disabled={!name.trim()||!/^https?:\/\/\S+$/.test(url.trim())||f.channels.some(c=>c.name.toLowerCase()===name.trim().toLowerCase())} onClick={()=>addChannel({name:name.trim(),url:url.trim()})}>Добавить</button></div>:null}</Pick></Chips></div>
   {mail?<div><div className="lbl">Получатели</div><Chips add="Добавить" open={menu==='to'} onOpen={v=>setMenu(v?'to':'')} items={list.map(x=>({key:x.kind+x.id,text:recipientName(x),remove:()=>setF({...f,recipients:list.filter(y=>y!==x)})}))}>
    <Pick label="Получатель"><People q={q} setQ={setQ} skip={has} onExpired={onExpired} pick={(id,name)=>addTo({kind:'subject',id,name})} extra={address&&!has(address)?<button type="button" className="menu-item" onClick={()=>addTo({kind:'address',id:address})}>{address}</button>:null}/></Pick></Chips></div>:null}
  </div></section>
  {card.letters.length?<section className="card"><h3>Последние письма</h3><div className="lst">{card.letters.map(l=>{const t=new Date(l.at);return <div key={l.at}>{t.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})} · {hm(l.at)}<b className={l.state==='failed'?'problem-text':''} title={l.error??undefined}>+{hosts(l.hosts)}{l.state==='failed'?' · не доставлено':''}</b></div>})}</div></section>:null}
  <Err e={error}/>{tests.map(t=>t.ok?<div key={t.recipient} className="notice" role="status">Отправлено: {t.recipient}</div>:<div key={t.recipient} className="error" role="alert">{t.recipient}: {t.error}</div>)}
  <div className="toolbar"><button className="btn s p" disabled={busy||bad} onClick={()=>void act(async()=>{created.current=await ensure(csrf,view,created.current,onViews);await api.saveHostViewSubscription(csrf,created.current,body());onViews((await api.hostViews()).items);onClose()})}>Сохранить</button>
   <button className="btn s" disabled={busy||bad} onClick={()=>void act(async()=>{setTests([]);setTests((await api.testHostViewSubscription(csrf,view.name,body())).items)})}>Проверить</button>
   {s?<button className="btn s" disabled={busy} onClick={()=>{if(window.confirm('Подтвердите: удалить подписку на «'+view.name+'».'))void act(async()=>{await api.deleteHostViewSubscription(csrf,saved!.view_id,s.revision);onViews((await api.hostViews()).items);onClose()})}}>Удалить подписку</button>:null}</div>
 </>;
}
