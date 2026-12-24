import {useEffect,useState} from 'react';
import {api,ApiError,errorMessage,type Conflict,type InventoryDetail} from './api';
import {Drop,n,seen,useOutside} from './mk';

// C25.02 + C53.07 (макет «Сверка»): очередь записей источников, которые не сопоставились с активом
// автоматически. Справа — сравнение признаков записи (из её последнего наблюдения) с карточкой-кандидатом и решение.
export const reasons:Record<string,[string,string]>={IDENTITY_CONFLICT:['Признаки совпадают с несколькими активами','Сильные признаки записи указывают на существующие карточки, но свести автоматически нельзя — решает оператор.']};
const states:[Conflict['state'],string][]=[['open','открытых'],['resolved','разобрано'],['dismissed','отложено']];
const idNames:Record<string,string>={hostname:'Имя ПК',fqdn:'FQDN',mac:'MAC',machine_uuid:'Machine UUID',bios_uuid:'BIOS UUID',serial:'Серийный номер',serial_number:'Серийный номер',ip:'IP'};
type Cand={detail:InventoryDetail|null;error:unknown};
// Полоса по типам (макет «Сверка»): тип выводится из признаков записи — дубль сильного признака (MAC,
// серийный, UUID), совпадение только по IP, несопоставленная запись (кандидатов нет); «решено» и «отложено» — состояния.
type Kind='strong'|'ip'|'name'|'unmatched'|'other';
const kindNames:[Kind,string][]=[['strong','дубли MAC / серийный'],['ip','совпадение IP'],['name','совпадение имени'],['unmatched','несопоставленные'],['other','прочие']];
const strongIds=new Set(['mac','serial','serial_number','bios_uuid','machine_uuid']);
function kindOf(i:Conflict):Kind{const k=new Set((i.identifiers??[]).map(x=>x.kind));if(!i.asset_uid&&!i.candidate_asset_uids.length)return 'unmatched';if([...k].some(x=>strongIds.has(x)))return 'strong';if(k.has('ip'))return 'ip';if(k.has('hostname')||k.has('fqdn')||(!k.size&&i.observed_hostname))return 'name';return 'other'}

function candidateValues(d:InventoryDetail,kind:string):string[]{
 const a=d.asset;
 if(kind==='hostname'||kind==='fqdn')return [...new Set([a.observed_hostname,...(d.hostnames??[]).filter(h=>!h.valid_to).map(h=>h.value)].filter((x):x is string=>!!x))];
 if(kind==='mac')return d.facts.filter(f=>f.key.endsWith('.mac')).map(f=>f.value);
 if(kind==='ip')return d.facts.filter(f=>f.key.endsWith('.addresses')).flatMap(f=>{try{return (JSON.parse(f.value) as {ip:string}[]).map(x=>x.ip)}catch{return []}});
 return [];
}
const norm=(v:string)=>v.toLowerCase().replace(/[-:.]/g,'');

const kindLabel:Record<string,string>={agent:'агент',collector:'коллектор',portable:'автономный аудит',import:'импорт',csv:'импорт'};
const tagOf:Record<Kind,string>={strong:'m',ip:'b',name:'y',unmatched:'',other:''};

// Макет 51: шапка с вкладками состояний, полоса типов, фильтры по шаблону 19 и правая выезжающая панель сравнения.
export function ReconciliationView({csrf,onOpenAsset,onExpired}:{csrf:string;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [state,setState]=useState<Conflict['state']>('open'),[items,setItems]=useState<Conflict[]>([]),[counts,setCounts]=useState<Record<string,string>>({}),[loading,setLoading]=useState(true),[error,setError]=useState<unknown>(null),[notice,setNotice]=useState(''),[busy,setBusy]=useState(false),[refresh,setRefresh]=useState(0),[sel,setSel]=useState<string|null>(null),[q,setQ]=useState(''),[cand,setCand]=useState<Record<string,Cand>>({}),[pick,setPick]=useState<string|null>(null);
 const [rtype,setRtype]=useState<Kind|''>(''),[openItems,setOpenItems]=useState<Conflict[]>([]),[src,setSrc]=useState(''),[site,setSite]=useState(''),[add,setAdd]=useState(false),[sort,setSort]=useState<'rec'|'kind'|''>(''),[desc,setDesc]=useState(false),[more,setMore]=useState(false);
 useEffect(()=>{let active=true;setLoading(true);setError(null);
  Promise.all(states.map(([s])=>api.conflicts(s))).then(ps=>{if(!active)return;const c:Record<string,string>={};ps.forEach((p,i)=>{c[states[i][0]]=p.items.length+(p.next_cursor?'+':'')});setCounts(c);setOpenItems(ps[0].items);const cur=ps[states.findIndex(s=>s[0]===state)];setItems(cur.items);setSel(x=>cur.items.some(i=>i.conflict_id===x)?x:null)})
  .catch(e=>{if(active){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}}).finally(()=>{if(active)setLoading(false)});return()=>{active=false}},[state,refresh]);
 const c=items.find(i=>i.conflict_id===sel)??null;
 const uids=c?[...new Set([...(c.asset_uid?[c.asset_uid]:[]),...c.candidate_asset_uids])]:[];
 useEffect(()=>{setPick(uids[0]??null);setMore(false);for(const uid of uids)if(!cand[uid])api.inventory(uid).then(d=>setCand(x=>({...x,[uid]:{detail:d,error:null}}))).catch(e=>{setCand(x=>({...x,[uid]:{detail:null,error:e}}));if(e instanceof ApiError&&e.status===401)onExpired()})},[sel]);
 useEffect(()=>{if(!sel)return;const k=(e:KeyboardEvent)=>{if(e.key==='Escape')setSel(null)};window.addEventListener('keydown',k);return()=>window.removeEventListener('keydown',k)},[sel]);
 const moreRef=useOutside(more,()=>setMore(false));
 async function act(action:string,asset?:string){
  if(!c)return;setMore(false);const what=action==='attach'?'привязать запись к выбранной карточке':action==='create_asset'?'создать для записи новый актив':action==='confirm'?'подтвердить текущую привязку':'отложить расхождение';
  if(!window.confirm('Подтвердите: '+what+'. Решение попадёт в историю и аудит.'))return;
  setBusy(true);setError(null);setNotice('');
  try{const r=await api.resolveConflict(c.conflict_id,csrf,{action,...(asset?{asset_uid:asset}:{}),revision:c.revision});setNotice(action==='dismiss'?'Расхождение отложено.':`Готово: запись привязана к активу${r.asset_uid?' '+r.asset_uid.slice(0,8):''}, применено наблюдений: ${r.replayed_observations}.`);setSel(null);setRefresh(x=>x+1)}
  catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}
 }
 const byKind=Object.fromEntries(kindNames.map(([k])=>[k,openItems.filter(i=>kindOf(i)===k).length])) as Record<Kind,number>;
 const srcKinds=[...new Set(items.map(i=>i.source_kind).filter(Boolean))];
 const sites=[...new Map(items.filter(i=>i.site_id).map(i=>[i.site_id,i.site_name||i.site_id])).entries()];
 const ipOf=(i:Conflict)=>(i.identifiers??[]).find(x=>x.kind==='ip')?.value??'';
 const nameOf=(i:Conflict)=>i.observed_hostname||(i.identifiers??[]).find(x=>x.kind==='hostname'||x.kind==='fqdn')?.value||i.source_local_id;
 const recOf=(i:Conflict)=>{const ip=ipOf(i),nm=nameOf(i);return ip&&ip!==nm?ip+' · '+nm:nm};
 const ql=q.trim().toLowerCase();
 const shown=items.filter(i=>!rtype||kindOf(i)===rtype).filter(i=>!src||i.source_kind===src).filter(i=>!site||i.site_id===site)
  .filter(i=>!ql||[i.observed_hostname,i.source_local_id,i.namespace,...(i.identifiers??[]).map(x=>x.value),...i.candidates.map(x=>x.name)].some(v=>v&&v.toLowerCase().includes(ql)))
  .sort((a,b)=>{if(!sort)return 0;const x=sort==='rec'?recOf(a).localeCompare(recOf(b)):kindNames.findIndex(([k])=>k===kindOf(a))-kindNames.findIndex(([k])=>k===kindOf(b));return desc?-x:x});
 const onSort=(k:'rec'|'kind')=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(false)}};
 const th=(k:'rec'|'kind',label:string)=>{const on=sort===k;return <th className="srt" aria-sort={on?(desc?'descending':'ascending'):'none'} onClick={()=>onSort(k)}>{label} <span className={'ar'+(on?' on':'')}>{on?(desc?'▼':'▲'):'⇅'}</span></th>};
 const kname=(k:Kind)=>kindNames.find(([x])=>x===k)?.[1]??'';
 const kpi=(k:Kind|'',cls:string,v:number,label:string)=><button key={k||'all'} className={'kpi'+cls+(state==='open'&&rtype===k?' on':'')} onClick={()=>{setState('open');setRtype(k)}}><b>{n(v)}</b>{label}</button>;
 const chip=(label:string,clear:()=>void,aria:string)=><span className="chip">{label} <button className="chip-x" aria-label={aria} onClick={clear}>×</button></span>;
 const srcCell=(i:Conflict)=><><span>{kindLabel[i.source_kind]??(i.source_kind||i.namespace)}</span><div className="muted" style={{fontSize:12}}>{[i.site_name,i.observed_at?seen(i.observed_at):''].filter(Boolean).join(' · ')}</div></>;
 const candCell=(i:Conflict)=>!i.candidates.length?<span className="muted">нет кандидатов</span>:i.candidates.map((x,j)=><span key={x.asset_uid}>{j?', ':''}{x.name||x.ip||x.asset_uid.slice(0,8)}{x.retired?<span className="muted"> (выведен из учёта)</span>:null}</span>);
 const pd=pick?cand[pick]?.detail:null,pc=c?.candidates.find(x=>x.asset_uid===pick);
 const ids=c?.identifiers??(c?.observed_hostname?[{kind:'hostname',value:c.observed_hostname}]:[]);
 const views:[Conflict['state'],string][]=[['open','Открытые'],['dismissed','Отложенные'],['resolved','Разобранные']];
 const side=c?<div className="side-r slide" role="complementary" aria-label="Расхождение" style={{width:440}}>
  <div className="dh"><h2 title={recOf(c)}>{nameOf(c)}</h2><span className={'tag '+tagOf[kindOf(c)]}>{kname(kindOf(c))}</span><button className="x" aria-label="Закрыть" onClick={()=>setSel(null)}>×</button></div>
  <div className="sub">{[kindLabel[c.source_kind]??c.source_kind,c.site_name,c.observed_at?seen(c.observed_at):''].filter(Boolean).join(' · ')}</div>
  <div className="sub">{reasons[c.reason_code]?.[1]??c.reason_code}</div>
  {uids.length>1?<Drop aria="Кандидат для сравнения" label={'Сравнить с: '+(pc?.name||pd?.asset.observed_hostname||pick?.slice(0,8)||'')} value={pick??''} options={uids.map(u=>[u,(c.candidates.find(x=>x.asset_uid===u)?.name||cand[u]?.detail?.asset.observed_hostname||u.slice(0,8))+(u===c.asset_uid?' (текущая)':'')] as [string,string])} onChange={setPick}/>:null}
  <div className="card"><h3>Сравнение</h3>{!ids.length?<p className="muted" style={{padding:'8px 14px'}}>У записи нет признаков в ожидающих наблюдениях.</p>:<table><thead><tr><th/><th>Запись</th><th>{pick?<button className="a" onClick={()=>onOpenAsset(pick)}>{pc?.name||pd?.asset.observed_hostname||pick.slice(0,8)}</button>:'Кандидат'}</th></tr></thead><tbody>
   {ids.map((x,i)=>{const vals=pd?candidateValues(pd,x.kind):x.kind==='ip'&&pc?.ip?[pc.ip]:(x.kind==='hostname'||x.kind==='fqdn')&&pc?.name?[pc.name]:[];const same=vals.some(v=>norm(v)===norm(x.value));const known=vals.length>0;
    return <tr key={i}><td className="muted">{idNames[x.kind]??x.kind}</td><td className="mono">{x.value}</td><td>{!pick?<span className="muted">—</span>:same?<span style={{color:'var(--ok)'}} aria-label="совпадает">✓</span>:known?<span className="mono" style={{color:'var(--bad)'}}>{vals.slice(0,2).join(', ')}</span>:<span className="muted">{cand[pick]?.error?'недоступна':pd?'нет в карточке':'…'}</span>}</td></tr>})}
   {pc?.os?<tr><td className="muted">ОС</td><td className="muted">—</td><td>{pc.os}</td></tr>:null}
  </tbody></table>}</div>
  <div className="sub">{c.state!=='open'?'Расхождение '+(c.state==='resolved'?'разобрано.':'отложено.'):c.asset_uid?'Запись уже привязана к карточке; подтверждение снимет её из очереди.':'Ожидающие наблюдения ('+c.pending_observations+') применятся к выбранной карточке; решение записывается в историю актива и аудит.'}</div>
  {error?<div className="err" role="alert">{errorMessage(error)}</div>:null}
  {c.state==='open'?<div className="toolbar">
   {c.asset_uid?<button className="btn s p" disabled={busy} onClick={()=>void act('confirm')}>Подтвердить</button>:<button className="btn s p" disabled={busy||!pick} onClick={()=>pick&&void act('attach',pick)}>Привязать</button>}
   {!c.asset_uid?<button className="btn s" disabled={busy||!c.pending_observations} title={c.pending_observations?'Это другое устройство — создать новый актив':'Нет ожидающих наблюдений, по которым можно создать актив'} onClick={()=>void act('create_asset')}>Новый актив</button>:null}
   <div className="drop" ref={moreRef}><button className="btn s" aria-label="Ещё действия" aria-expanded={more} onClick={()=>setMore(!more)}>⋯</button>
    {more?<div className="menu" role="menu" style={{left:'auto',right:0}}>
     <button role="menuitem" disabled={busy} onClick={()=>void act('dismiss')}>Отложить</button>
     {c.asset_uid?null:<button role="menuitem" disabled={busy||!c.pending_observations} onClick={()=>void act('create_asset')}>Это другое устройство — новый актив</button>}
     {pick?<button role="menuitem" onClick={()=>{setMore(false);onOpenAsset(pick)}}>Открыть карточку</button>:null}
    </div>:null}</div>
  </div>:pick?<div className="toolbar"><button className="btn s" onClick={()=>onOpenAsset(pick)}>Открыть карточку</button></div>:null}
 </div>:null;
 return <div className="mk rec">
  <div className="hdr"><h1>Сверка <span className="muted" style={{fontFamily:'Inter,sans-serif',fontSize:14,fontWeight:400}}>{counts.open??'…'} открытых</span></h1>
   <div className="tabs" role="tablist" aria-label="Состояние расхождений">{views.map(([k,l])=><button key={k} role="tab" aria-selected={state===k} className={state===k?'on':''} onClick={()=>{setState(k);setRtype('');setSel(null)}}>{l}{k!=='resolved'&&counts[k]!=null?' · '+counts[k]:''}</button>)}</div></div>
  {state==='open'?<div className="kpis" role="toolbar" aria-label="Сводка расхождений">
   {kpi('','',openItems.length,'открытых')}{kpi('name','',byKind.name,'совпадение имени')}{kpi('ip','',byKind.ip,'совпадение IP')}{kpi('strong',' m',byKind.strong,'дубли MAC / серийный')}{kpi('unmatched',' w',byKind.unmatched,'несопоставленные')}{byKind.other?kpi('other','',byKind.other,'прочие'):null}
  </div>:null}
  <div className="body"><div className="content">
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+(views.find(v=>v[0]===state)?.[1]??'')} value={state} options={views} onChange={v=>{setState(v);setRtype('');setSel(null)}}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск расхождений" placeholder="Имя, IP, серийный номер" value={q} onChange={e=>setQ(e.target.value)}/>
     <button className="btn s" disabled={loading} onClick={()=>setRefresh(x=>x+1)}>Обновить</button>
    </div>
    <div className="toolbar">
     {chip('Источник: '+(src?kindLabel[src]??src:'все'),()=>setSrc(''),'Убрать фильтр источника')}
     {chip('Площадка: '+(site?sites.find(s=>s[0]===site)?.[1]??'…':'все'),()=>setSite(''),'Убрать фильтр площадки')}
     {rtype?chip('Тип: '+kname(rtype),()=>setRtype(''),'Убрать фильтр типа'):null}
     <AddFilter open={add} setOpen={setAdd} srcs={srcKinds.map(k=>[k,kindLabel[k]??k] as [string,string])} sites={sites} kinds={kindNames.map(([k,l])=>[k,l] as [string,string])} onSrc={setSrc} onSite={setSite} onKind={k=>setRtype(k as Kind)}/>
     <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} onClick={()=>{setSrc('');setSite('');setRtype('');setQ('')}}>Сбросить</button>
    </div>
   </div>
   {!c&&error?<div className="err" role="alert">{errorMessage(error)}</div>:null}{notice?<div className="note" role="status">{notice}</div>:null}
   <div className="card" style={{overflow:'hidden'}}>
    <table><thead><tr>{th('rec','Запись источника')}{th('kind','Расхождение')}<th>Кандидаты</th><th>Источник</th></tr></thead>
     <tbody>{shown.map(i=><tr key={i.conflict_id} className={'click'+(i.conflict_id===sel?' sel':'')} aria-selected={i.conflict_id===sel} onClick={()=>setSel(i.conflict_id===sel?null:i.conflict_id)}>
      <td><span className="mono">{recOf(i)}</span>{i.asset_uid?<span className="tag" style={{marginLeft:6}}>привязана</span>:null}</td>
      <td>{state==='open'?kname(kindOf(i)):state==='resolved'?'разобрано':'отложено'}</td>
      <td>{candCell(i)}</td><td>{srcCell(i)}</td></tr>)}
      {loading?<tr className="empty-row"><td colSpan={4}>Загружаем очередь…</td></tr>:!shown.length?<tr className="empty-row"><td colSpan={4}>{items.length?'Совпадений нет — измените представление, поиск или фильтры':state==='open'?'Разбирать нечего: все записи источников сопоставлены с активами автоматически':'В этом состоянии расхождений нет'}</td></tr>:null}</tbody></table>
   </div>
   <p className="muted" style={{fontSize:12}}>Автоматически сводятся только записи разных источников с единственным надёжным сильным признаком (machine UUID, BIOS UUID, серийный номер). Остальное — сюда: решение оператора записывается в историю актива и аудит.</p>
  </div></div>
  {side}
 </div>;
}

function AddFilter({open,setOpen,srcs,sites,kinds,onSrc,onSite,onKind}:{open:boolean;setOpen:(v:boolean)=>void;srcs:[string,string][];sites:[string,string][];kinds:[string,string][];onSrc:(v:string)=>void;onSite:(v:string)=>void;onKind:(v:string)=>void}){
 const ref=useOutside(open,()=>setOpen(false));
 const pick=(fn:()=>void)=>{fn();setOpen(false)};
 const sel=(label:string,opts:[string,string][],fn:(v:string)=>void)=><div><div className="lbl">{label}</div><select className="inp" aria-label={label} defaultValue="" onChange={e=>{if(e.target.value)pick(()=>fn(e.target.value))}}><option value="">выберите…</option>{opts.map(([k,l])=><option key={k} value={k}>{l}</option>)}</select></div>;
 return <div className="drop" ref={ref}><button type="button" className="chip d" aria-expanded={open} onClick={()=>setOpen(!open)}>+ Фильтр</button>
  {open?<div className="pop" role="dialog" aria-label="Добавить фильтр" style={{left:0,top:'calc(100% + 4px)',width:280}}>
   {sel('Источник',srcs,onSrc)}{sel('Площадка',sites,onSite)}{sel('Тип расхождения',kinds,onKind)}
  </div>:null}</div>;
}
