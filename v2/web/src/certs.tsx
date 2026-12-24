import {useEffect,useState,type ReactNode} from 'react';
// «Действует до» ▼ — сначала ближайший срок (как в макете 32): стрелка показывает «по сроку», порядок — по возрастанию.
import {api,ApiError,c58,errorMessage,type CertAddress,type CertQuery} from './api';
import {useLoad} from './ui';
import {Drop,Th,n,useOutside} from './mk';

// C58.08 — «Обнаружение → Сертификаты» точно по итоговому макету 32 (decisions/final-mockups/32-sertifikaty.png):
// полоса (сертификатов, истекли, истекают за 30 дн, самоподписанные, вне систем), фильтры по шаблону 19, таблица
// «Имя в сертификате · Действует до · Адрес · Система · Издатель», по строке — панель сертификата поверх списка
// (сведения, «Другие узлы», «Создать обращение», «Открыть хост»).

const views:[string,string][]=[['all','Все'],['expired','Истекли'],['expiring','Истекают за 30 дн'],['self_signed','Самоподписанные'],['no_system','Вне систем']];
const p2=(v:number)=>String(v).padStart(2,'0');
const dmy=(v:string)=>{const d=new Date(v);return p2(d.getDate())+'.'+p2(d.getMonth()+1)+'.'+d.getFullYear()};
// срок: «истёк 02.12» (этот год) / «истёк 2023», «через 12 дн» (до 30 дн), иначе «04.2027»
export function term(v:string):{text:string;tone:'ba'|'wa'|'ok';tag:'m'|'y'|'g'}{
 const d=new Date(v),now=new Date(),days=Math.ceil((d.getTime()-now.getTime())/86400000);
 if(d<now)return {text:'истёк '+(d.getFullYear()===now.getFullYear()?p2(d.getDate())+'.'+p2(d.getMonth()+1):String(d.getFullYear())),tone:'ba',tag:'m'};
 if(days<=30)return {text:'через '+days+' дн',tone:'wa',tag:'y'};
 return {text:p2(d.getMonth()+1)+'.'+d.getFullYear(),tone:'ok',tag:'g'};
}
const fp=(sha:string)=>{const h=sha.toUpperCase().match(/../g)??[];return h.slice(0,2).join(':')+':…:'+h.slice(-2).join(':')};
const addr=(a:CertAddress)=>a.ip+':'+a.port;
const short=(p:string|null)=>p?p.split('.')[0]:'';

export function CertificatesTab({csrf,canWrite,head,onExpired,onOpenAsset}:{csrf:string;canWrite:boolean;head:ReactNode;onExpired:()=>void;onOpenAsset?:(uid:string)=>void}){
 const [view,setView]=useState('expiring'),[typed,setTyped]=useState(''),[q,setQ]=useState(''),[until,setUntil]=useState(''),[site,setSite]=useState(''),[issuer,setIssuer]=useState(''),[port,setPort]=useState('');
 const [sort,setSort]=useState('not_after'),[desc,setDesc]=useState(false),[offset,setOffset]=useState(0),[limit,setLimit]=useState(100),[pick,setPick]=useState(''),[add,setAdd]=useState(false),[note,setNote]=useState('');
 useEffect(()=>{const t=setTimeout(()=>{setQ(typed.trim());setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const query:CertQuery={view,q:q||undefined,until:until||undefined,site:site||undefined,issuer:issuer||undefined,port:port?Number(port):undefined,sort,order:desc?'desc':'asc',offset,limit};
 const [page,error]=useLoad(()=>c58.certificates(query),[JSON.stringify(query)],onExpired);
 const [sites]=useLoad(()=>c58.sites(),[],onExpired);
 const items=page?.items??[],cnt=page?.counters;
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(false)}setOffset(0)};
 const kpi=(k:string,cls:string,v:number|undefined,label:string)=><button className={'kpi'+cls+(view===k?' on':'')} onClick={()=>{setView(k);setOffset(0)}}><b>{v==null?'…':n(v)}</b>{label}</button>;
 const chip=(label:string,clear:()=>void,aria:string)=><span className="chip">{label} <button className="chip-x" aria-label={aria} onClick={()=>{clear();setOffset(0)}}>×</button></span>;
 const shown=offset+items.length;
 return <div className="mk">
  {head}
  <div className="kpis" role="toolbar" aria-label="Сводка сертификатов">
   {kpi('all','',cnt?.all,'сертификатов')}{kpi('expired',' m',cnt?.expired,'истекли')}{kpi('expiring',' w',cnt?.expiring,'истекают за 30 дн')}{kpi('self_signed','',cnt?.self_signed,'самоподписанные')}{kpi('no_system','',cnt?.no_system,'вне систем')}
  </div>
  <div className="body"><div className="content">
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+(views.find(v=>v[0]===view)?.[1]??'Все')} value={view} options={views} onChange={v=>{setView(v);setOffset(0)}}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск сертификатов" placeholder="Имя, адрес, издатель" value={typed} onChange={e=>setTyped(e.target.value)}/>
     <button className="btn s" onClick={()=>{try{localStorage.setItem('takt.certs.view',JSON.stringify(query))}catch{/* без хранилища */}setNote('Представление сохранено в этом браузере')}}>Сохранить</button>
    </div>
    <div className="toolbar">
     {until?chip('Срок: до '+until.split('-').reverse().join('.'),()=>setUntil(''),'Убрать фильтр срока'):null}
     {site?chip('Площадка: '+((sites?.items??[]).find(s=>s.site_id===site)?.name??'…'),()=>setSite(''),'Убрать фильтр площадки'):null}
     {issuer?chip('Издатель: '+issuer,()=>setIssuer(''),'Убрать фильтр издателя'):null}
     {port?chip('Порт: '+port,()=>setPort(''),'Убрать фильтр порта'):null}
     <AddFilter open={add} setOpen={setAdd} sites={(sites?.items??[]).map(s=>[s.site_id,s.name] as [string,string])} onUntil={x=>{setUntil(x);setOffset(0)}} onSite={x=>{setSite(x);setOffset(0)}} onIssuer={x=>{setIssuer(x);setOffset(0)}} onPort={x=>{setPort(x);setOffset(0)}}/>
     <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} onClick={()=>{setUntil('');setSite('');setIssuer('');setPort('');setTyped('');setOffset(0)}}>Сбросить</button>
    </div>
   </div>
   {error?<div className="err" role="alert">{errorMessage(error)}</div>:null}{note?<div className="note" role="status">{note}</div>:null}
   <div className="card" style={{overflow:'hidden'}}>
    <table><thead><tr><Th k="name" label="Имя в сертификате" sort={sort} desc={desc} onSort={onSort}/><Th k="not_after" label="Действует до" sort={sort} desc={!desc} onSort={onSort}/><Th k="address" label="Адрес" sort={sort} desc={desc} onSort={onSort}/><Th k="system" label="Система" sort={sort} desc={desc} onSort={onSort}/><Th k="issuer" label="Издатель" sort={sort} desc={desc} onSort={onSort}/></tr></thead>
     <tbody>{items.map(c=>{const t=term(c.not_after);return <tr key={c.sha256} className={'click'+(pick===c.sha256?' sel':'')} aria-selected={pick===c.sha256} onClick={()=>setPick(pick===c.sha256?'':c.sha256)}>
      <td title={c.names.join(', ')}>{c.subject||c.ip}</td>
      <td><span className={'dot '+t.tone}/>{t.tone==='ok'?t.text:<span style={{color:t.tone==='ba'?'var(--bad)':'#86600A'}}>{t.text}</span>}</td>
      <td><span className="mono t2">{addr(c)}</span></td>
      <td>{c.systems.length?c.systems.join(', '):<span className="muted">вне систем</span>}</td>
      <td><span className="t2">{c.self_signed?'самоподписанный':c.issuer||'—'}</span></td></tr>})}
      {page&&!items.length?<tr className="empty-row"><td colSpan={5}>{cnt?.all?'Совпадений нет — измените представление, поиск или фильтры':'Сертификатов пока нет — коллектор читает их при обнаружении на портах 443, 636, 5986, 8443'}</td></tr>:!page?<tr className="empty-row"><td colSpan={5}>Загрузка…</td></tr>:null}</tbody></table>
    {page&&page.total>items.length||offset?<div className="t2" style={{padding:'8px 12px',fontSize:12,display:'flex',alignItems:'center',gap:4}}>Показаны {offset?n(offset+1)+'–'+n(shown):n(shown)} из {n(page?.total??0)} ·
     <Drop aria="Строк на странице" style={{border:0,padding:0,fontWeight:400,fontSize:12,color:'var(--text-2)',background:'none'}} label={limit+' на странице'} value={String(limit)} options={[['50','50 на странице'],['100','100 на странице'],['200','200 на странице'],['500','500 на странице']]} onChange={x=>{setLimit(Number(x));setOffset(0)}}/>
     {offset?<> · <button className="a" onClick={()=>setOffset(Math.max(0,offset-limit))}>← назад</button></>:null}
     {page&&shown<page.total?<> · <button className="a" onClick={()=>setOffset(offset+limit)}>дальше →</button></>:null}</div>:null}
   </div>
  </div>
  </div>
  {pick?<CertPanel key={pick} csrf={csrf} sha={pick} canWrite={canWrite} onClose={()=>setPick('')} onExpired={onExpired} onOpenAsset={onOpenAsset} onNote={setNote}/>:null}
 </div>;
}

function CertPanel({csrf,sha,canWrite,onClose,onExpired,onOpenAsset,onNote}:{csrf:string;sha:string;canWrite:boolean;onClose:()=>void;onExpired:()=>void;onOpenAsset?:(uid:string)=>void;onNote:(t:string)=>void}){
 const [c,error]=useLoad(()=>c58.certificate(sha),[sha],onExpired);
 const [busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 useEffect(()=>{const k=(e:KeyboardEvent)=>{if(e.key==='Escape')onClose()};window.addEventListener('keydown',k);return()=>window.removeEventListener('keydown',k)},[]);
 const t=c?term(c.not_after):null;
 async function ticket(){if(!c)return;setBusy(true);setErr(null);try{const x=await api.createTicket(csrf,{kind:'incident',title:'Сертификат '+c.subject+' '+(t?.tone==='ba'?'истёк':'истекает')+' '+dmy(c.not_after),
  description:'Сертификат '+c.subject+' ('+addr(c)+(c.where.length?' и ещё '+c.where.length+' адр.':'')+'), издатель: '+(c.self_signed?'самоподписанный':c.issuer)+', действует до '+dmy(c.not_after)+'. Отпечаток SHA-256: '+c.sha256+'.',
  impact:t?.tone==='ba'?2:3,urgency:t?.tone==='ok'?3:2,...(c.asset_uid?{asset_uid:c.asset_uid}:{})});onNote('Обращение '+x.number+' создано')}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="side-r slide cert-panel" role="complementary" aria-label="Сертификат" style={{width:420}}>
  {!c?<>{error?<div className="err" role="alert">{errorMessage(error)}</div>:<div className="muted">Загрузка…</div>}<button className="drawer-x" aria-label="Закрыть" onClick={onClose}>×</button></>:<>
  <div className="dh"><h2>{c.subject||c.ip}</h2>{t?<span className={'tag '+t.tag}>{t.text}</span>:null}<button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{[addr(c),short(c.ptr_name),c.systems.join(', ')].filter(Boolean).join(' · ')}</div>
  <div className="card"><h3>Сертификат</h3><div className="lst">
   <div>Имена<b>{c.names.join(', ')||'—'}</b></div>
   <div>Издатель<b>{c.self_signed?'самоподписанный':c.issuer||'—'}</b></div>
   <div>Действует<b>{dmy(c.not_before)} — {dmy(c.not_after)}</b></div>
   <div>Алгоритм<b>{c.key} · {c.sig_hash}</b></div>
   <div>Отпечаток<b className="mono" title={c.sha256}>{fp(c.sha256)}</b></div>
   <div>Найден<b>коллектор {c.collector_name} · {dmy(c.first_seen).slice(0,5)}</b></div>
  </div></div>
  {c.where.length?<div className="card"><h3>Другие узлы</h3><div className="lst">{c.where.map(a=><div key={addr(a)}>{a.asset_uid&&onOpenAsset?<button className="a" style={{color:'var(--text)'}} onClick={()=>onOpenAsset(a.asset_uid!)}>{addr(a)}</button>:addr(a)}<b>{short(a.ptr_name)||a.systems.join(', ')||'—'}</b></div>)}</div></div>:null}
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div className="toolbar">{canWrite?<button className="btn s p" disabled={busy} onClick={()=>void ticket()}>Создать обращение</button>:null}{c.asset_uid&&onOpenAsset?<button className="btn s" onClick={()=>onOpenAsset(c.asset_uid!)}>Открыть хост</button>:null}</div>
  </>}
 </div>;
}

function AddFilter({open,setOpen,sites,onUntil,onSite,onIssuer,onPort}:{open:boolean;setOpen:(v:boolean)=>void;sites:[string,string][];onUntil:(v:string)=>void;onSite:(v:string)=>void;onIssuer:(v:string)=>void;onPort:(v:string)=>void}){
 const ref=useOutside(open,()=>setOpen(false));
 const [iss,setIss]=useState('');
 const pick=(fn:()=>void)=>{fn();setOpen(false)};
 return <div className="drop" ref={ref}><button type="button" className="chip d" aria-expanded={open} onClick={()=>setOpen(!open)}>+ Фильтр</button>
  {open?<div className="pop" role="dialog" aria-label="Добавить фильтр" style={{left:0,top:'calc(100% + 4px)',width:300}}>
   <div><div className="lbl">Срок: действует до</div><input className="inp" type="date" aria-label="Действует до" onChange={e=>{if(e.target.value)pick(()=>onUntil(e.target.value))}}/></div>
   <div><div className="lbl">Площадка</div><select className="inp" aria-label="Площадка" defaultValue="" onChange={e=>pick(()=>onSite(e.target.value))}><option value="">выберите…</option>{sites.map(([id,name])=><option key={id} value={id}>{name}</option>)}</select></div>
   <div><div className="lbl">Издатель</div><div style={{display:'flex',gap:6}}><input className="inp" aria-label="Издатель" value={iss} onChange={e=>setIss(e.target.value)} placeholder="Корпоративный УЦ"/><button className="btn s" disabled={!iss.trim()} onClick={()=>pick(()=>onIssuer(iss.trim()))}>OK</button></div></div>
   <div><div className="lbl">Порт</div><select className="inp" aria-label="Порт" defaultValue="" onChange={e=>pick(()=>onPort(e.target.value))}><option value="">выберите…</option>{[443,636,5986,8443].map(p=><option key={p} value={String(p)}>{p}</option>)}</select></div>
  </div>:null}</div>;
}
