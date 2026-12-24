import {useEffect,useState} from 'react';
import {api,ApiError,errorMessage,type Announcement,type AnnouncementInput,type AnnouncementKind,type AnnouncementList,type PortalAnnouncement} from './api';
import {ObjectPicker,localInput} from './alarms';
import {Acts,Cb,Drop,hm} from './mk';
import {Chips} from './mail';
import {Seg,Side} from './reserve';
import {useLoad} from './ui';

// S6 — объявления: полосы и панель в «Состоянии» (макет 76), полосы на портале сотрудника (макет 77).
const kinds:Record<AnnouncementKind,string>={outage:'Сбой',work:'Работы',info:'Сообщение'};
const tone:Record<AnnouncementKind,string>={outage:' r',work:'',info:' b'};
const dm=(d:Date)=>d.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'});
const sameDay=(a:Date,b:Date)=>a.toDateString()===b.toDateString();
// «с 08:41», «сегодня 22:00–23:30», «до 08.01»
export function period(a:{kind:AnnouncementKind;starts_at:string;ends_at:string|null},now=new Date()):string{
 const s=new Date(a.starts_at),at=(d:Date)=>(sameDay(d,now)?'':dm(d)+' ')+hm(d.toISOString());
 if(!a.ends_at)return 'с '+at(s);
 const e=new Date(a.ends_at);
 if(a.kind==='info')return 'до '+dm(e);
 if(sameDay(s,e))return (sameDay(s,now)?'сегодня':dm(s))+' '+hm(a.starts_at)+'–'+hm(a.ends_at);
 return s<=now?'до '+at(e):at(s)+' – '+at(e);
}

export function PortalAnnouncements({items}:{items:PortalAnnouncement[]}){
 return <>{items.map((a,i)=><section key={i} className={'ann top'+tone[a.kind]} aria-label={kinds[a.kind]+': '+a.title}><div><b>{kinds[a.kind]}: {a.title}</b>{a.text?<div className="ann-x">{a.text}</div>:null}</div><span className="t">{period(a)}{a.updated_at?' · обновлено '+(sameDay(new Date(a.updated_at),new Date())?'':dm(new Date(a.updated_at))+' ')+hm(a.updated_at):''}</span></section>)}</>;
}

// useAnnouncements — части экрана «Состояние»: полосы над фильтром, кнопка и панель.
export function useAnnouncements({csrf,canWrite,onExpired}:{csrf:string;canWrite:boolean;onExpired:()=>void}){
 const [view,setView]=useState<AnnouncementList|null>(null),[error,setError]=useState<unknown>(null),[open,setOpen]=useState<Announcement|'new'|null>(null);
 useEffect(()=>{let live=true;const load=()=>{if(!document.hidden)api.announcements().then(v=>{if(live){setView(v);setError(null)}}).catch(e=>{if(!live)return;setError(e);if(e instanceof ApiError&&e.status===401)onExpired()})};
  load();const t=window.setInterval(load,60000);return()=>{live=false;window.clearInterval(t)}},[]);
 // без «Состояния» объявление видит только тот, кто может его изменить: иначе его нечем завершить
 const items=(view?.items??[]).filter(a=>a.on_state||canWrite);
 return {close:()=>setOpen(null),
  strips:<>{error&&!view?<div className="err" role="alert">{errorMessage(error)}</div>:null}{items.map(a=>{const more=a.systems.map(s=>s.name).join(', ')||a.text;return <section key={a.announcement_id} className={'ann'+tone[a.kind]} aria-label={kinds[a.kind]+': '+a.title}><b>{kinds[a.kind]}: {a.title}</b><span className="ann-x" title={more}>{more}</span><span className="t">{a.on_state?'':a.on_portal?'только портал · ':'только письмо · '}{period(a)}</span><button className="a" onClick={()=>setOpen(a)}>Открыть</button></section>})}</>,
  button:canWrite?<button type="button" className="btn s" disabled={!view} onClick={()=>setOpen('new')}>+ Объявление</button>:null,
  panel:open&&view?<AnnouncementSide key={open==='new'?'new':open.announcement_id+open.revision} a={open==='new'?null:open} mailReady={view.mail_ready} csrf={csrf} canWrite={canWrite} onClose={()=>setOpen(null)} onSaved={v=>{setView(v);setOpen(null)}} onExpired={onExpired}/>:null};
}

function AnnouncementSide({a,mailReady,csrf,canWrite,onClose,onSaved,onExpired}:{a:Announcement|null;mailReady:boolean;csrf:string;canWrite:boolean;onClose:()=>void;onSaved:(v:AnnouncementList)=>void;onExpired:()=>void}){
 const [f,setF]=useState(()=>({kind:a?.kind??'outage' as AnnouncementKind,title:a?.title??'',text:a?.text??'',on_portal:a?.on_portal??true,on_state:a?.on_state??true,by_mail:a?.by_mail??false}));
 const [systems,setSystems]=useState(a?.systems??[]),[alarm,setAlarm]=useState(a?.alarm_id??''),[picking,setPicking]=useState(false);
 const [start,setStart]=useState(localInput(a?new Date(a.starts_at):new Date())),[end,setEnd]=useState(a?.ends_at?localInput(new Date(a.ends_at)):'');
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const [alarms]=useLoad(async()=>{const list=(await api.alarms({limit:100})).items;if(a?.alarm_id&&!list.some(x=>x.alarm_id===a.alarm_id)){const old=await api.alarm(a.alarm_id).catch(()=>null);if(old)list.unshift(old.alarm)}return list.map(x=>[x.alarm_id,'Тревога: '+x.host_name+' · '+x.rule] as [string,string])},[],onExpired);
 const s=new Date(start),e=end?new Date(end):null,bad=!f.title.trim()||isNaN(s.getTime())||!!e&&(isNaN(e.getTime())||e<=s||e<=new Date())||!f.on_portal&&!f.on_state&&!f.by_mail;
 async function act(fn:()=>Promise<AnnouncementList>){setBusy(true);setError(null);try{onSaved(await fn())}catch(x){setError(x);if(x instanceof ApiError&&x.status===401)onExpired();setBusy(false)}}
 // неизменённое время уходит как было: поле хранит минуты
 const keep=(v:string,old?:string|null)=>old&&localInput(new Date(old))===v?old:new Date(v).toISOString();
 const save=()=>{const body:AnnouncementInput={...f,systems:systems.map(x=>x.service_uid),alarm_id:alarm||null,starts_at:keep(start,a?.starts_at),ends_at:end?keep(end,a?.ends_at):null,revision:a?.revision??''};void act(()=>api.saveAnnouncement(csrf,body,a?.announcement_id))};
 const tomorrow=()=>{const d=new Date(Math.max(Date.now(),isNaN(s.getTime())?0:s.getTime()));d.setHours(d.getHours()+2);return localInput(d)};
 const where:[('on_portal'|'on_state'|'by_mail'),string,boolean,string?][]=[['on_portal','Портал сотрудника',false],['on_state','Состояние',false],['by_mail','Письмо сотрудникам',!!a?.by_mail||!mailReady&&!f.by_mail,a?.by_mail?'Письмо уже отправлено':'Нет включённой рассылки «Объявления»: Интеграции → Почта']];
 return <Side title={a?'Объявление':'Новое объявление'} sub="Публикация на портале и в «Состоянии»" onClose={onClose}>
  <fieldset className="ann-form" disabled={!canWrite}>
  <section className="card"><h3>Объявление</h3><div className="frm">
   <div style={{display:'flex',flexDirection:'column'}}><div className="lbl">Вид</div><Seg label="Вид" items={Object.entries(kinds) as [AnnouncementKind,string][]} value={f.kind} disabled={!canWrite} onChange={kind=>setF({...f,kind})}/></div>
   <label><div className="lbl">Заголовок</div><input className="inp" aria-label="Заголовок" maxLength={256} value={f.title} onChange={x=>setF({...f,title:x.target.value})}/></label>
   <label><div className="lbl">Текст</div><textarea className="inp" aria-label="Текст" rows={3} maxLength={4000} value={f.text} onChange={x=>setF({...f,text:x.target.value})}/></label>
   <div><div className="lbl">Системы</div><Chips add={systems.length<50?'Система':null} open={picking} onOpen={setPicking} items={systems.map(x=>({key:x.service_uid,text:x.name,remove:()=>setSystems(systems.filter(y=>y!==x))}))}>
    <ObjectPicker first="system" kinds={['system']} onClose={()=>setPicking(false)} onExpired={onExpired} onPick={o=>{setPicking(false);if(!systems.some(x=>x.service_uid===o.id))setSystems([...systems,{service_uid:o.id,name:o.name}])}}/></Chips></div>
   <div className="ann-when"><label><div className="lbl">Начало</div><input className="inp" type="datetime-local" aria-label="Начало" value={start} onChange={x=>setStart(x.target.value)}/></label>
    <div><div className="lbl">Окончание</div>{end?<input className="inp" type="datetime-local" aria-label="Окончание" value={end} onChange={x=>setEnd(x.target.value)}/>:<Drop variant="inp" block aria="Окончание" label="вручную" value="" options={[['','вручную'],['at','дата и время…']]} onChange={v=>{if(v)setEnd(tomorrow())}}/>}</div></div>
   <div><div className="lbl">Основание</div><Drop variant="inp" block aria="Основание" label={alarms?.find(x=>x[0]===alarm)?.[1]??(alarm?'Тревога':'не указано')} value={alarm} options={[['','не указано'],...(alarms??[])]} onChange={setAlarm}/></div></div></section>
  <section className="card"><h3>Показывать</h3><div className="frm" style={{gap:8,fontSize:12.5}}>{where.map(([k,l,off,why])=><div key={k} title={off?why:undefined} className={off&&!f[k]?'muted':''}><Cb on={f[k]} label={l} onChange={v=>{if(!off)setF({...f,[k]:v})}}/> {l}</div>)}</div></section>
  </fieldset>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <Acts items={[canWrite&&{label:a?'Сохранить':'Опубликовать',primary:true,disabled:busy||bad,run:save},{label:canWrite?'Отмена':'Закрыть',run:onClose},
   canWrite&&!!a&&{label:'Завершить…',disabled:busy,run:()=>{if(window.confirm('Подтвердите: завершить объявление «'+a.title+'».'))void act(()=>api.closeAnnouncement(csrf,a.announcement_id,a.revision))}}]}/>
 </Side>;
}
