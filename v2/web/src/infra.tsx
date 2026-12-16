import {useState} from 'react';
import {api,type InfraCard,type InfraImportResult,type InfraKind,type InfraNode,type RSMColor,type RegistryHost} from './api';
import {Err,Panel,useLoad,when} from './ui';
import {alarmTitle} from './alarms';

// C55.03 (макет 17): «Состояние → Ось: Инфраструктура» — помещение → стойка → устройство/хост по юнитам, кластеры и
// гипервизоры из платформ C57; справа — карточка стойки по юнитам, «если отключится», тревоги стойки.

export const infraKindName:Record<string,string>={room:'помещение',rack:'стойка',chassis:'шасси',storage:'СХД',ups:'ИБП',switch:'коммутатор',pdu:'PDU',other:'устройство',host:'сервер',cluster:'кластер',platform:'платформа'};
const plural=(n:number,a:string,b:string,c:string)=>n+' '+(n%10===1&&n%100!==11?a:n%10>=2&&n%10<=4&&(n%100<10||n%100>=20)?b:c);
const deviceKinds:InfraKind[]=['chassis','storage','ups','switch','pdu','other'];
const colorWord:Record<RSMColor,string>={green:'норма',yellow:'жёлтый',red:'красный',grey:'нет данных'};
const critWord:Record<string,string>={unknown:'не задана',low:'низкая',medium:'средняя',high:'высокая',critical:'критичная'};
const reasonText=(n:InfraNode)=>{
 if(n.color==='green')return 'норма';
 if(n.color==='grey')return n.kind==='host'?'нет данных':deviceKinds.includes(n.kind as InfraKind)?'нет данных мониторинга (источники Redfish/SNMP — позже)':'нет данных';
 const r=n.reason;const why=r?(r.code==='ALARM_CRIT'||r.code==='ALARM_WARN'?r.detail??'тревога':r.code==='INVENTORY_STALE'||r.code==='INVENTORY_LOST'?'данные устарели':r.code==='NO_INVENTORY'?'нет инвентаризации':r.code==='HOST_MISSING'?'пропал из сети':r.code.startsWith('BASELINE')?'не по эталону':r.code==='RECONCILIATION_CONFLICT'?'расхождение сопоставления':r.code):'';
 return colorWord[n.color]+': '+(n.via?n.via+(why?' — ':''):'')+why;
};

// RackView — стойка по юнитам: занятые юниты — блоками с цветом, сверху — U max.
function RackView({card,onOpenAsset,onRemove}:{card:InfraCard;onOpenAsset:(uid:string)=>void;onRemove?:(placement:string)=>void}){
 const h=card.object.height_u??42;
 return <div className="rack" style={{gridTemplateRows:`repeat(${h},18px)`}} aria-label={'Стойка '+card.object.name+' по юнитам'}>
  {Array.from({length:h},(_,i)=>h-i).map(u=><span key={'n'+u} className="rack-u" style={{gridRow:h-u+1}}>{u}</span>)}
  {Array.from({length:h},(_,i)=>h-i).map(u=><span key={'s'+u} className="rack-slot" style={{gridRow:h-u+1}}/>)}
  {card.units.map(x=><div key={x.placement_id} className={'rack-item ri-'+x.color} style={{gridRow:`${h-x.unit_to+1} / span ${x.unit_to-x.unit_from+1}`}}>
   {x.asset_uid?<button className="text-link" onClick={()=>onOpenAsset(x.asset_uid!)}>{x.name||'хост'}</button>:<span>{infraKindName[x.kind]??''} {x.name}{x.model?' · '+x.model:''}</span>}
   {onRemove?<button className="rack-remove" aria-label={'Убрать из стойки '+(x.name||'')} title="Убрать из стойки" onClick={()=>onRemove(x.placement_id)}>×</button>:null}
  </div>)}
 </div>;
}

function InfraSide({id,csrf,canWrite,onOpenAsset,onChanged,onExpired}:{id:string;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onChanged:()=>void;onExpired:()=>void}){
 const [n,setN]=useState(0),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const [card,cerr]=useLoad(()=>api.infraCard(id),[id,n],onExpired);
 const [place,setPlace]=useState({kind:'host' as 'host'|'object',q:'',item:'',from:'1',to:'1',devKind:'storage' as InfraKind,devName:'',devModel:''});
 const [found,setFound]=useState<RegistryHost[]>([]);
 if(!card)return cerr?<Err e={cerr}/>:<p className="muted">Загрузка…</p>;
 const o=card.object;
 const act=(p:Promise<unknown>)=>{setBusy(true);setError(null);p.then(()=>{setN(x=>x+1);onChanged()}).catch(setError).finally(()=>setBusy(false))};
 const search=(q:string)=>{setPlace({...place,q,item:''});if(q.trim().length<2){setFound([]);return}api.hosts({q:q.trim(),limit:100}).then(p=>setFound(p.items.slice(0,8))).catch(()=>setFound([]))};
 const doPlace=async()=>{
  let item=place.item;
  if(place.kind==='object'){const d=await api.infraCreate(csrf,{kind:place.devKind,name:place.devName.trim(),site_id:o.site_id,model:place.devModel.trim()||undefined});item=d.object_id}
  await api.infraPlace(o.object_id,csrf,{item_kind:place.kind,item_id:item,unit_from:Number(place.from),unit_to:Number(place.to)});
  setPlace({...place,q:'',item:'',devName:'',devModel:''});setFound([]);
 };
 const imp=card.impact;
 return <>
  <div><p className="sub">{card.site_name}{card.room_name?' · '+card.room_name:''} / {infraKindName[o.kind]}</p>
   <h2>{infraKindName[o.kind]==='стойка'?'Стойка ':''}{o.name} <span className={'pill '+(card.color==='red'?'pill-bad':card.color==='yellow'?'pill-warn':card.color==='green'?'pill-ok':'')}>{card.color==='red'?'авария':card.color==='yellow'?'внимание':card.color==='green'?'норма':'нет данных'}</span></h2>
   <p className="sub">{o.kind==='rack'?o.height_u+'U · занято '+card.used_u+'U':o.kind==='room'?plural(card.racks.length,'стойка','стойки','стоек'):(o.model||'')+(card.placed_in?' · стойка '+card.placed_in.name+', U'+card.placed_in.unit_from+(card.placed_in.unit_to!==card.placed_in.unit_from?'–'+card.placed_in.unit_to:''):' · не в стойке')}</p></div>
  <div className="infra-side-grid">
   {o.kind==='rack'?<RackView card={card} onOpenAsset={onOpenAsset} onRemove={canWrite?(pid=>act(api.infraUnplace(pid,csrf))):undefined}/>:null}
   <div className="infra-side-col">
    {o.kind==='rack'||o.kind==='room'?<Panel title={'Влияние при отключении '+(o.kind==='rack'?'стойки':'помещения')}>
     {imp.hosts_total===0?<p className="muted">Хостов нет.</p>:<p>затронуты <b>{plural(imp.hosts_total,'хост','хоста','хостов')}</b> ({imp.physical_hosts} физ.{imp.vms?' + '+imp.vms+' ВМ на гипервизорах':''})</p>}
     {imp.systems.length?<p>системы: {imp.systems.map((s,i)=><span key={s.system_uid}>{i?', ':''}<b className={s.criticality==='high'||s.criticality==='critical'?'problem-text':''}>{s.system_name}</b> <span className="muted">({critWord[s.criticality]})</span></span>)}</p>:null}
    </Panel>:null}
    {o.kind==='room'?<Panel title="Стойки" flush><table className="panel-table"><tbody>{card.racks.map(r=><tr key={r.object_id}><td><span className={'hdot h-'+r.color}/> {r.name}</td><td className="muted">{r.detail}</td></tr>)}</tbody></table></Panel>:null}
    <Panel title={'Сейчас · '+card.alarms.length}>{card.alarms.length?<ul className="plain">{card.alarms.map(a=><li key={a.alarm_id}><span className={'hdot h-'+(a.severity==='crit'?'red':'yellow')}/> {a.host_name}: {alarmTitle(a)} <span className="muted">({when(a.opened_at)})</span></li>)}</ul>:<p className="muted">Открытых тревог нет.</p>}</Panel>
   </div>
  </div>
  {canWrite&&o.kind==='rack'?<Panel title="Поставить в стойку">
   <form className="form-grid" onSubmit={e=>{e.preventDefault();act(doPlace())}}>
    <label>Объект <select aria-label="Объект размещения" value={place.kind} onChange={e=>setPlace({...place,kind:e.target.value as 'host'|'object'})}><option value="host">хост реестра</option><option value="object">устройство (СХД, ИБП, коммутатор…)</option></select></label>
    {place.kind==='host'?<label>Хост <input aria-label="Хост" placeholder="имя или IP" value={place.q} onChange={e=>search(e.target.value)}/>
     {found.length&&!place.item?<span className="pick-list">{found.map(h=><button type="button" key={h.asset_uid} className="text-link" onClick={()=>{setPlace({...place,q:h.name,item:h.asset_uid});setFound([])}}>{h.name} <span className="muted">{h.ip}</span></button>)}</span>:null}</label>
    :<><label>Вид <select aria-label="Вид устройства" value={place.devKind} onChange={e=>setPlace({...place,devKind:e.target.value as InfraKind})}>{deviceKinds.map(k=><option key={k} value={k}>{infraKindName[k]}</option>)}</select></label>
      <label>Название <input aria-label="Название устройства" value={place.devName} onChange={e=>setPlace({...place,devName:e.target.value})}/></label>
      <label>Модель <input aria-label="Модель" value={place.devModel} onChange={e=>setPlace({...place,devModel:e.target.value})}/></label></>}
    <span className="inline"><label>Юнит с <input aria-label="Юнит с" type="number" min={1} max={o.height_u??42} value={place.from} onChange={e=>setPlace({...place,from:e.target.value,to:Number(e.target.value)>Number(place.to)?e.target.value:place.to})}/></label>
     <label>по <input aria-label="Юнит по" type="number" min={1} max={o.height_u??42} value={place.to} onChange={e=>setPlace({...place,to:e.target.value})}/></label></span>
    <button className="button primary" disabled={busy||(place.kind==='host'?!place.item:!place.devName.trim())}>Поставить</button>
   </form>
  </Panel>:null}
  {canWrite?<div className="row-actions">
   <button className="button" disabled={busy} onClick={()=>{if(confirm('Вывести «'+o.name+'»? Выводится только пустой объект.'))act(api.infraPatch(o.object_id,csrf,{revision:o.revision,retired:true}))}}>Вывести</button>
  </div>:null}
  <Err e={error}/>
 </>;
}

// InfraAxis — дерево и формы (заводят оператор и администратор).
export function InfraAxis({csrf,canWrite,onOpenAsset,onExpired}:{csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [site,setSite]=useState(''),[onlyBad,setOnlyBad]=useState(false),[n,setN]=useState(0),[sel,setSel]=useState<string|null>(null);
 const [closed,setClosed]=useState<Record<number,boolean>>({});
 const [form,setForm]=useState<null|'room'|'rack'|'csv'>(null);
 const [f,setF]=useState({name:'',site:'',room:'',height:'42',csv:''}),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[imported,setImported]=useState<InfraImportResult|null>(null);
 const [tree,terr]=useLoad(()=>api.infraTree(site,onlyBad),[site,onlyBad,n],onExpired);
 const items=tree?.items??[];
 const rooms=items.filter(x=>x.kind==='room');
 // свёрнутые ветви: строка скрыта, если свёрнут любой её предок
 const visible:boolean[]=[];const stack:number[]=[];
 items.forEach((x,i)=>{while(stack.length&&items[stack[stack.length-1]].depth>=x.depth)stack.pop();visible[i]=!stack.some(j=>closed[j]);stack.push(i)});
 const hasKids=(i:number)=>i+1<items.length&&items[i+1].depth>items[i].depth;
 const act=(p:Promise<unknown>,after?:()=>void)=>{setBusy(true);setError(null);p.then(()=>{setN(x=>x+1);after?.()}).catch(setError).finally(()=>setBusy(false))};
 const siteFor=f.site||site||tree?.sites[0]?.site_id||'';
 return <>
  <div className="systems-toolbar health-tools">
   <select aria-label="Площадка" value={site} onChange={e=>{setSite(e.target.value);setSel(null)}}><option value="">Все площадки (и платформы)</option>{(tree?.sites??[]).map(s=><option key={s.site_id} value={s.site_id}>{s.name}</option>)}</select>
   <select aria-label="Показывать" value={onlyBad?'bad':'all'} onChange={e=>setOnlyBad(e.target.value==='bad')}><option value="all">Показывать: все</option><option value="bad">Показывать: только не зелёные</option></select>
   <span className="spacer"/>
   {canWrite?<><button className="button" onClick={()=>setForm(form==='room'?null:'room')}>+ Помещение</button><button className="button" onClick={()=>setForm(form==='rack'?null:'rack')}>+ Стойка</button><button className="button" onClick={()=>setForm(form==='csv'?null:'csv')}>Импорт CSV</button></>:null}
  </div>
  {form==='room'||form==='rack'?<section className="panel"><form className="filter-row pad" onSubmit={e=>{e.preventDefault();act(api.infraCreate(csrf,{kind:form,name:f.name.trim(),site_id:siteFor,...(form==='rack'?{height_u:Number(f.height),...(f.room?{parent_id:f.room}:{})}:{})}).then(o=>setSel(o.object_id)),()=>{setForm(null);setF({...f,name:''})})}}>
   <label>Площадка <select aria-label="Площадка объекта" value={siteFor} onChange={e=>setF({...f,site:e.target.value})}>{(tree?.sites??[]).map(s=><option key={s.site_id} value={s.site_id}>{s.name}</option>)}</select></label>
   {form==='rack'?<label>Помещение <select aria-label="Помещение" value={f.room} onChange={e=>setF({...f,room:e.target.value})}><option value="">—</option>{rooms.map(r=><option key={r.object_id} value={r.object_id!}>{r.name}</option>)}</select></label>:null}
   <label>Название <input aria-label={form==='room'?'Название помещения':'Название стойки'} value={f.name} onChange={e=>setF({...f,name:e.target.value})}/></label>
   {form==='rack'?<label>Высота, U <input aria-label="Высота, U" type="number" min={1} max={60} value={f.height} onChange={e=>setF({...f,height:e.target.value})}/></label>:null}
   <button className="button primary" disabled={busy||!f.name.trim()||!siteFor}>{form==='room'?'Создать помещение':'Создать стойку'}</button>
  </form></section>:null}
  {form==='csv'?<section className="panel"><form className="form-grid pad" onSubmit={e=>{e.preventDefault();setBusy(true);setError(null);api.infraImport(csrf,f.csv).then(r=>{setImported(r);setN(x=>x+1)}).catch(setError).finally(()=>setBusy(false))}}>
   <label>CSV (UTF-8, «;» или «,»): <code>site;room;rack;height_u;unit_from;unit_to;kind;name;model</code>, kind — host (хост реестра по имени) или chassis, storage, ups, switch, pdu, other
    <textarea aria-label="CSV стоек" rows={6} value={f.csv} onChange={e=>setF({...f,csv:e.target.value})} placeholder={'site;room;rack;height_u;unit_from;unit_to;kind;name;model\nМосква;Машзал 2;A04;42;12;13;host;esx01;Dell R750'}/></label>
   <span className="inline"><input type="file" accept=".csv,text/csv" aria-label="Файл CSV" onChange={e=>{const file=e.target.files?.[0];if(file)file.text().then(t=>setF({...f,csv:t}))}}/><button className="button primary" disabled={busy||!f.csv.trim()}>Загрузить</button></span>
   {imported?<p role="status">Строк: {imported.rows} · создано объектов: {imported.created_objects} · размещено: {imported.placed}{imported.errors.length?' · ошибок: '+imported.errors.length:''}</p>:null}
   {imported?.errors.length?<ul className="plain problem-text">{imported.errors.slice(0,20).map(x=><li key={x.line}>строка {x.line}: {x.code}{x.detail?' — '+x.detail:''}</li>)}</ul>:null}
  </form></section>:null}
  <Err e={terr}/><Err e={error}/>
  <div className="health-grid infra-grid"><div className="panel table-scroll"><table className="panel-table health-table infra-table"><thead><tr><th>уровень</th><th>объект</th><th>почему такой цвет</th></tr></thead><tbody>
   {items.map((x,i)=>visible[i]?<tr key={i} className={(x.object_id&&sel===x.object_id?'selected ':'')+(x.object_id||x.asset_uid?'clickable':'')} onClick={()=>{if(x.object_id)setSel(x.object_id);else if(x.asset_uid)onOpenAsset(x.asset_uid)}}>
    <td style={{paddingLeft:12+x.depth*18}}>{hasKids(i)?<button className="tree-toggle" aria-label={closed[i]?'Развернуть':'Свернуть'} onClick={e=>{e.stopPropagation();setClosed({...closed,[i]:!closed[i]})}}>{closed[i]?'+':'–'}</button>:<span className="tree-toggle"/>}<span className={'hdot h-'+x.color}/> {infraKindName[x.kind]??x.kind}</td>
    <td><b>{x.name}</b>{x.units?' · '+x.units:''} <span className="muted">{[x.detail,x.counts?.rack?plural(x.counts.rack,'стойка','стойки','стоек'):'',x.counts?.host?plural(x.counts.host,'хост','хоста','хостов'):'',x.counts?.vm?x.counts.vm+' ВМ':''].filter(Boolean).join(' · ')}</span></td>
    <td className={x.color==='red'?'problem-text':x.color==='yellow'?'amber-text':'muted'}>{reasonText(x)}</td></tr>:null)}
  </tbody></table>
   {tree&&!items.length?<p className="muted pad">{onlyBad?'Все объекты в норме.':'Объектов инфраструктуры пока нет: заведите помещение и стойку или загрузите CSV. Кластеры и гипервизоры появятся из платформ (vCenter, zVirt, KVM).'}</p>:null}</div>
   <aside className="composition side-panel infra-side">{sel?<InfraSide key={sel} id={sel} csrf={csrf} canWrite={canWrite} onOpenAsset={onOpenAsset} onChanged={()=>setN(x=>x+1)} onExpired={onExpired}/>:<p className="muted">Выберите помещение, стойку или устройство — справа будет стойка по юнитам и что затронет её отключение.</p>}</aside></div>
  <p className="muted">Помещения и стойки — вручную или CSV; кластеры и гипервизоры — из платформ (C57); цвет хоста — из РСМ, стойки и помещения — худший цвет вложенного. Шасси, БП, температура (Redfish) и ИБП (SNMP) — следующими источниками.</p>
 </>;
}
