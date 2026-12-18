import {useEffect,useState} from 'react';
import {Drop,Th,n,seen} from './mk';
import {api,ApiError,errorMessage,type SourceScreenPage,type SourceScreenRow,type SourceSummary} from './api';

// 16.12 (макеты 45–46, приняты пользователем): «Источники → Источники». Коллекторы, агенты и носители автономного
// аудита по всей организации: сводка сверху, представление, поиск, фильтры (шаблон 19), сортировка на сервере.
// Панель источника: заголовок с состоянием связи, строка «вид · площадка · версия», «поле — значение»,
// «Проверить связь» и «Удалить…», остальное — под «⋯». Удаление — окно с последствиями и подтверждением именем.
type Kind=''|SourceScreenRow['source_kind'];
type Link=''|SourceScreenRow['link'];
type View='all'|'collectors'|'agents'|'portable'|'silent'|'off';
const views:[View,string][]=[['all','Все источники'],['collectors','Коллекторы'],['agents','Агенты'],['portable','Автономный аудит'],['silent','Без связи'],['off','Отключённые']];
const viewFilter:Record<View,{kind:Kind;link:Link}>={all:{kind:'',link:''},collectors:{kind:'collector',link:''},agents:{kind:'agent',link:''},portable:{kind:'portable',link:''},silent:{kind:'',link:'silent'},off:{kind:'',link:'off'}};
const kindName:Record<SourceScreenRow['source_kind'],string>={collector:'коллектор',agent:'агент',portable:'автономный аудит'};
const kindLetter:Record<SourceScreenRow['source_kind'],string>={collector:'К',agent:'А',portable:'П'};
const linkName:Record<SourceScreenRow['link'],string>={online:'есть связь',silent:'нет связи',off:'отключён',upload:'по загрузке',pending:'ждёт регистрации'};
const plural=(x:number,one:string,few:string,many:string)=>{const m=x%10,h=x%100;return m===1&&h!==11?one:m>=2&&m<=4&&(h<12||h>14)?few:many};
const p2=(v:number)=>String(v).padStart(2,'0');
const ddmm=(v:string)=>{const d=new Date(v);return p2(d.getDate())+'.'+p2(d.getMonth()+1)};
const ago=(v:string|null)=>{if(!v)return 'нет связи';const h=Math.max(1,Math.floor((Date.now()-Date.parse(v))/3600000));return h<48?h+' ч':Math.floor(h/24)+' дн'};
const agoHours=(v:string|null)=>v?(Date.now()-Date.parse(v))/3600000:Infinity;

// «Последняя связь»: зелёная — есть связь; коллектор без связи — красная; агент молчит до трёх суток — жёлтая
// «26 ч назад», дольше — красная; носитель — «по загрузке», отключённый — серая с датой последней связи
export function linkCell(x:SourceScreenRow){
 if(x.link==='online')return <span><i className="dot" style={{background:'var(--ok)'}}/>{seen(x.last_contact_at)}</span>;
 if(x.link==='silent'){
  if(x.source_kind==='agent'&&agoHours(x.last_contact_at)<72)return <span style={{color:'var(--warn-text)'}}><i className="dot" style={{background:'var(--warn)'}}/>{ago(x.last_contact_at)} назад</span>;
  return <span style={{color:'var(--bad)'}}><i className="dot" style={{background:'var(--bad)'}}/>{x.last_contact_at?'нет связи '+ago(x.last_contact_at):'нет связи'}</span>}
 if(x.link==='off')return <span className="muted">отключён{x.last_contact_at?' '+ddmm(x.last_contact_at):''}</span>;
 return <span className="muted">{linkName[x.link]}</span>;
}
const linkTag=(x:SourceScreenRow)=>x.link==='online'?<span className="tag g">есть связь</span>:x.link==='silent'?<span className={'tag '+(x.source_kind==='agent'&&agoHours(x.last_contact_at)<72?'y':'m')}>{x.last_contact_at?'нет связи '+ago(x.last_contact_at):'нет связи'}</span>:<span className="tag">{x.link==='off'?'отключён':linkName[x.link]}</span>;
function collectCell(x:SourceScreenRow){
 if(!x.last_collect_at)return <span className="muted">не было</span>;
 const t=seen(x.last_collect_at),day=t.startsWith('сегодня')||t.startsWith('вчера')?t:t+' · '+p2(new Date(x.last_collect_at).getHours())+':'+p2(new Date(x.last_collect_at).getMinutes());
 if(x.source_kind==='collector')return <>{day} · {n(x.targets)} {plural(x.targets,'цель','цели','целей')}</>;
 if(x.source_kind==='portable')return <>{t} · {n(x.hosts)} {plural(x.hosts,'устройство','устройства','устройств')}</>;
 return <>{day}</>;
}

export function SourcesListPage({tabs,csrf,isAdmin,onExpired,profile,onProfile,profileView}:{tabs:React.ReactNode;csrf:string;isAdmin:boolean;onExpired:()=>void;profile:string|null;onProfile:(id:string|null)=>void;profileView:React.ReactNode}){
 const [view,setView]=useState<View>('all'),[kind,setKind]=useState<Kind>(''),[link,setLink]=useState<Link>(''),[site,setSite]=useState(''),[q,setQ]=useState('');
 const [sort,setSort]=useState('last_contact'),[desc,setDesc]=useState(true),[offset,setOffset]=useState(0),[tick,setTick]=useState(0);
 const [page,setPage]=useState<SourceScreenPage|null>(null),[error,setError]=useState<unknown>(null),[pick,setPick]=useState(''),[sites,setSites]=useState<[string,string][]>([]);
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 useEffect(()=>{const t=setTimeout(()=>{api.sourcesScreen({q:q.trim(),kind,link,site,sort,order:desc?'desc':'asc',offset}).then(p=>{setPage(p);setError(null)}).catch(fail)},q?250:0);return ()=>clearTimeout(t)},[q,kind,link,site,sort,desc,offset,tick]);
 useEffect(()=>{api.hostsTree('site').then(t=>setSites(t.nodes.map(x=>[x.key,x.label] as [string,string]))).catch(()=>undefined)},[]);
 const pickView=(v:View)=>{setView(v);setKind(viewFilter[v].kind);setLink(viewFilter[v].link);setOffset(0)};
 const onSort=(k:string)=>{if(k===sort)setDesc(!desc);else{setSort(k);setDesc(k==='last_contact'||k==='last_collect')}setOffset(0)};
 const t=page?.totals;
 const kpi=(v:View,label:React.ReactNode,cls='')=><button key={v} className={'kpi'+(view===v?' on':'')+cls} onClick={()=>pickView(view===v&&v!=='all'?'all':v)}>{label}</button>;
 const cur=page?.items.find(x=>x.source_id===pick);
 const siteName=sites.find(([k])=>k===site)?.[1]??'';
 const filters=!!(kind||link||site||q);
 return <div className="mk plat">
  {tabs}
  <div className="kpis" role="toolbar" aria-label="Сводка источников">
   {kpi('all',<><b>{n(t?.all??0)}</b>{plural(t?.all??0,'источник','источника','источников')}</>)}
   {kpi('collectors',<><b>{n(t?.collectors??0)}</b>{plural(t?.collectors??0,'коллектор','коллектора','коллекторов')}{t?.collectors_silent?' · '+n(t.collectors_silent)+' без связи':''}</>,t?.collectors_silent?' m':'')}
   {kpi('agents',<><b>{n(t?.agents??0)}</b>{plural(t?.agents??0,'агент','агента','агентов')}{t?.agents_silent?' · '+n(t.agents_silent)+' без связи':''}</>,t?.agents_silent?' w':'')}
   {kpi('portable',<><b>{n(t?.portable??0)}</b>{plural(t?.portable??0,'носитель','носителя','носителей')} автономного аудита</>)}
   {kpi('off',<><b>{n(t?.disabled??0)}</b>{plural(t?.disabled??0,'отключён','отключены','отключены')}</>)}
  </div>
  <div className="body"><div className="content">
   {error?<div className="err" role="alert">{errorMessage(error)}</div>:null}
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+(views.find(([k])=>k===view)?.[1]??'')} value={view} options={views} onChange={pickView}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск источников" placeholder="Имя, площадка, версия" value={q} onChange={e=>{setQ(e.target.value);setOffset(0)}}/>
    </div>
    <div className="toolbar">
     <span className="chip">{kind?'Вид: '+kindName[kind]:'Вид: все'}{kind?<button className="chip-x" aria-label="Убрать фильтр вида" onClick={()=>{setKind('');setView('all');setOffset(0)}}>×</button>:<span aria-hidden="true" style={{paddingLeft:4}}>×</span>}</span>
     {link?<span className="chip">Связь: {linkName[link]}<button className="chip-x" aria-label="Убрать фильтр связи" onClick={()=>{setLink('');setView('all');setOffset(0)}}>×</button></span>:null}
     {site?<span className="chip">Площадка: {siteName}<button className="chip-x" aria-label="Убрать фильтр площадки" onClick={()=>{setSite('');setOffset(0)}}>×</button></span>:null}
     <Drop variant="chip" aria="Добавить фильтр" label="+ Фильтр" value="" options={[['','—'],['kind:collector','Вид: коллектор'],['kind:agent','Вид: агент'],['kind:portable','Вид: автономный аудит'],['link:online','Связь: есть'],['link:silent','Связь: нет'],['link:off','Связь: отключён'],...sites.map(([k,l])=>['site:'+k,'Площадка: '+l] as [string,string])]} onChange={v=>{const [f,x]=[v.slice(0,v.indexOf(':')),v.slice(v.indexOf(':')+1)];if(f==='kind')setKind(x as Kind);if(f==='link')setLink(x as Link);if(f==='site')setSite(x);setOffset(0)}}/>
     <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} disabled={!filters} onClick={()=>{setKind('');setLink('');setSite('');setQ('');setView('all');setOffset(0)}}>Сбросить</button>
    </div>
   </div>
   <div className="card" style={{overflow:'hidden'}}><table><thead><tr><Th k="name" label="Источник" {...{sort,desc,onSort}}/><Th k="kind" label="Вид" {...{sort,desc,onSort}}/><Th k="site" label="Площадка" {...{sort,desc,onSort}}/><Th k="last_contact" label="Последняя связь" {...{sort,desc,onSort}}/><Th k="last_collect" label="Последний сбор" {...{sort,desc,onSort}}/><th>Версия</th></tr></thead><tbody>
    {(page?.items??[]).map(x=><tr key={x.source_id} className={'click'+(pick===x.source_id?' sel':'')} aria-selected={pick===x.source_id} onClick={()=>{setPick(pick===x.source_id?'':x.source_id);onProfile(null)}}>
     <td><span className="ico">{kindLetter[x.source_kind]}</span>{x.name}</td><td>{kindName[x.source_kind]}</td><td>{x.site_name||'—'}</td><td>{linkCell(x)}</td><td>{collectCell(x)}</td><td className="muted">{x.version??'неизвестна'}</td></tr>)}
    {!page?<tr className="empty-row"><td colSpan={6}>Загрузка…</td></tr>:!page.items.length?<tr className="empty-row"><td colSpan={6}>{page.totals.all?'По фильтру источников нет':'Источников пока нет: установите агент или коллектор во вкладке «Установка»'}</td></tr>:null}
   </tbody></table></div>
   {page&&page.total>page.items.length?<div className="toolbar"><span className="muted">{n(offset+1)}–{n(offset+page.items.length)} из {n(page.total)}</span><button className="btn" disabled={!offset} onClick={()=>setOffset(Math.max(0,offset-50))}>Назад</button><button className="btn" disabled={offset+page.items.length>=page.total} onClick={()=>setOffset(offset+50)}>Дальше</button></div>:null}
  </div></div>
  {cur?<SourceSide key={cur.source_id} row={cur} csrf={csrf} isAdmin={isAdmin} onExpired={onExpired} onClose={()=>{setPick('');onProfile(null)}} onRemoved={()=>{setPick('');setTick(x=>x+1)}} profileOpen={profile===cur.source_id} onProfile={()=>onProfile(profile===cur.source_id?null:cur.source_id)}>{profile===cur.source_id?profileView:null}</SourceSide>:null}
 </div>;
}

const shut=(e:React.MouseEvent)=>{(e.currentTarget.closest('details') as HTMLDetailsElement|null)?.removeAttribute('open')};
const revokeReasons:[string,string][]=[['REPLACED','заменён новой установкой'],['DECOMMISSIONED','выведен из эксплуатации'],['COMPROMISED','ключ скомпрометирован']];

function SourceSide({row,csrf,isAdmin,onExpired,onClose,onRemoved,profileOpen,onProfile,children}:{row:SourceScreenRow;csrf:string;isAdmin:boolean;onExpired:()=>void;onClose:()=>void;onRemoved:()=>void;profileOpen:boolean;onProfile:()=>void;children:React.ReactNode}){
 const [sum,setSum]=useState<SourceSummary|null>(null),[err,setErr]=useState<unknown>(null),[busy,setBusy]=useState(false),[note,setNote]=useState('');
 const [dialog,setDialog]=useState<''|'remove'|'revoke'>(''),[typed,setTyped]=useState(''),[reason,setReason]=useState('REPLACED');
 const fail=(e:unknown)=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 const load=()=>api.sourceSummary(row.source_id).then(s=>{setSum(s);return s});
 useEffect(()=>{load().catch(fail)},[row.source_id]);
 const x=sum??row;
 // «Проверить связь»: центр сам к источнику не подключается — перечитывает последнюю связь и говорит, что с ней
 async function check(){setBusy(true);setErr(null);setNote('');try{const s=await load();setNote(s.link==='online'?'Связь есть: '+seen(s.last_contact_at):s.link==='silent'?(s.last_contact_at?'Нет связи '+ago(s.last_contact_at)+': проверьте службу и сеть до центра':'Источник ещё не выходил на связь'):s.link==='upload'?'Носитель на связь не выходит: данные приходят загрузкой пакета':'Источник отключён')}catch(e){fail(e)}finally{setBusy(false)}}
 async function remove(){setBusy(true);setErr(null);try{await api.removeSource(csrf,row.source_id);setDialog('');onRemoved()}catch(e){fail(e)}finally{setBusy(false)}}
 async function revoke(){setBusy(true);setErr(null);try{await api.revokeSource(csrf,row.source_id,reason);setDialog('');setNote('Сертификат отозван: данные от источника больше не принимаются');await load()}catch(e){fail(e)}finally{setBusy(false)}}
 const what=row.source_kind==='collector'?'коллектор':row.source_kind==='agent'?'агент':'носитель';
 const consequences=sum?[...(row.source_kind==='collector'?[n(sum.targets)+' '+plural(sum.targets,'цель сбора остановится','цели сбора остановятся','целей сбора остановятся')]:[]),
  n(sum.sole_hosts)+' '+plural(sum.sole_hosts,'хост останется','хоста останутся','хостов останутся')+' без источника',
  row.state==='revoked'?'сертификат уже отозван':'сертификат '+(row.source_kind==='collector'?'коллектора':row.source_kind==='agent'?'агента':'носителя')+' отзывается']:[];
 return <div className="side-r slide" role="complementary" aria-label={'Источник '+row.name} style={{width:420}}>
  <div className="dh"><h2>{row.name}</h2>{linkTag(x)}<button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{[kindName[row.source_kind],row.site_name||'без площадки',row.version??'версия неизвестна'].join(' · ')}</div>
  <div className="card"><div className="lst">
   {row.source_kind==='collector'?<><div>Цели сбора<b>{sum?n(sum.targets)+(sum.target_errors?' · с ошибкой '+n(sum.target_errors):''):'…'}</b></div><div>Сегмент<b>{sum?sum.segments.length?sum.segments[0]+(sum.segments.length>1?' и ещё '+(sum.segments.length-1):''):'—':'…'}</b></div></>:null}
   <div>Последний сбор<b>{x.last_collect_at?seen(x.last_collect_at):'не было'}</b></div>
   <div>Хостов<b>{sum?n(sum.hosts)+(sum.sole_hosts?' · '+n(sum.sole_hosts)+' только от него':''):'…'}</b></div>
  </div></div>
  {note?<div className="notice" role="status">{note}</div>:null}
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div style={{display:'flex',gap:8}}>
   <button className="btn p" disabled={busy||row.link==='off'} title={row.link==='off'?(row.state==='revoked'?'Сертификат отозван — связи не будет':'Источник отключён — сначала включите его'):undefined} onClick={()=>void check()}>Проверить связь</button>
   {isAdmin?<button className="btn r" disabled={busy} onClick={()=>{setTyped('');setErr(null);setDialog('remove')}}>Удалить…</button>:null}
   <details className="more-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right">
    <button className="menu-item" onClick={e=>{shut(e);onProfile()}}>{profileOpen?'Скрыть профиль источника':'Профиль источника'}</button>
    {isAdmin&&row.state!=='revoked'?<button className="menu-item" onClick={e=>{shut(e);setErr(null);setDialog('revoke')}}>Вывести из работы…</button>:null}
   </div></details>
  </div>
  {children}
  {dialog==='remove'?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={'Удалить '+what+' '+row.name}>
   <h2>Удалить {what} {row.name}</h2>
   <ul className="risk">{consequences.map(c=><li key={c}>{c}</li>)}</ul>
   <label className="muted" style={{display:'grid',gap:4,marginBottom:14}}>Имя {row.source_kind==='collector'?'коллектора':row.source_kind==='agent'?'агента':'носителя'}<input className="inp" aria-label="Имя для подтверждения" autoFocus value={typed} onChange={e=>setTyped(e.target.value)} placeholder={row.name}/></label>
   {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
   <div className="modal-btns end"><button className="btn" onClick={()=>setDialog('')}>Отмена</button><button className="btn rf" disabled={busy||typed.trim()!==row.name||!sum} onClick={()=>void remove()}>Удалить {what}</button></div>
  </div></div>:null}
  {dialog==='revoke'?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={'Вывести из работы '+row.name}>
   <h2>Вывести из работы {row.name}</h2>
   <ul className="risk"><li>сертификат отзывается — данные от источника больше не принимаются</li><li>вернуть можно только новой установкой с кодом</li></ul>
   <label className="muted" style={{display:'grid',gap:4,marginBottom:14}}>Причина<select className="inp" aria-label="Причина" value={reason} onChange={e=>setReason(e.target.value)}>{revokeReasons.map(([k,l])=><option key={k} value={k}>{l}</option>)}</select></label>
   {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
   <div className="modal-btns end"><button className="btn" onClick={()=>setDialog('')}>Отмена</button><button className="btn rf" disabled={busy} onClick={()=>void revoke()}>Вывести из работы</button></div>
  </div></div>:null}
 </div>;
}
