import {useState,type ReactNode} from 'react';
import {type LinkKind,type MapDocument,type MapTier,type RegistryHost} from './api';
import {classText,speedText,type MapModel,type MapPlace} from './netmap';

// Макет 62 (decisions/final-mockups/62-shema-redaktirovanie.png): режим «Редактирование» «Схемы сети» — ручной слой
// поверх наблюдаемой схемы: подпись узла, зона, ярус (ядро · распределение · доступ, «Шлюз сегмента»), связи вручную
// и подписи на схеме. Правки копятся в черновике и уходят в центр одной кнопкой «Сохранить» (C22, ревизия документа).

export type EditSel={k:'node';p:MapPlace;link?:string}|{k:'zone';id:string}|{k:'note';id:string}|null;
export const newMapId=()=>'m:'+Math.random().toString(36).slice(2,10)+Date.now().toString(36).slice(-4);
const tierName:Record<MapTier,string>={gateway:'шлюз сегмента',core:'ядро',distribution:'распределение',access:'доступ'};
const kindShort:Record<LinkKind,string>={copper:'медь',fiber:'оптика',wireless:'радио',trunk:'транк',vpn:'VPN',virtual:'виртуальная',logical:'логическая'};
const sourceShort:Record<string,string>={lldp:'LLDP',fdb:'MAC',route:'маршрут','interface-address':'интерфейс','ip-subnet':'подсеть',manual:'вручную'};

// setOverride: слить поля и убрать пустые; пустое переопределение удаляется (документ его не принимает)
export function withOverride(doc:MapDocument,id:string,patch:Partial<MapDocument['overrides'][string]>):MapDocument{
 const cur={...(doc.overrides[id]??{}),...patch} as Record<string,unknown>;
 for(const k of Object.keys(cur))if(cur[k]===undefined||cur[k]===''||cur[k]===false)delete cur[k];
 const overrides={...doc.overrides};if(Object.keys(cur).length)overrides[id]=cur as MapDocument['overrides'][string];else delete overrides[id];
 return {...doc,overrides};
}
export function placeTier(doc:MapDocument,p:MapPlace):MapTier|undefined{
 return doc.overrides[p.id]?.tier??(p.role==='core'?'core':p.role==='access'?'access':p.role==='router'?'gateway':undefined);
}

export function MapEditPanel({sel,doc,model,hosts,onClose,onChange,onSelect}:{sel:Exclude<EditSel,null>;doc:MapDocument;model:MapModel;hosts:Map<string,RegistryHost>;onClose:()=>void;onChange:(d:MapDocument)=>void;onSelect:(s:EditSel)=>void}){
 const close=<button className="drawer-x" aria-label="Закрыть" onClick={onClose}>×</button>;
 if(sel.k==='zone'){const g=doc.groups.find(x=>x.id===sel.id);if(!g)return null;return <ZonePanel key={g.id} label={g.label} members={model.places.filter(p=>doc.overrides[p.id]?.zone===g.id).length} close={close}
   onApply={label=>onChange({...doc,groups:doc.groups.map(x=>x.id===g.id?{...x,label}:x)})}
   onDelete={()=>{let d:MapDocument={...doc,groups:doc.groups.filter(x=>x.id!==g.id)};for(const [id,o] of Object.entries(doc.overrides))if(o.zone===g.id)d=withOverride(d,id,{zone:undefined});onChange(d);onSelect(null)}}/>}
 if(sel.k==='note'){const n=doc.notes.find(x=>x.id===sel.id);if(!n)return null;return <NotePanel key={n.id} text={n.text} close={close}
   onApply={text=>onChange({...doc,notes:doc.notes.map(x=>x.id===n.id?{...x,text}:x)})}
   onDelete={()=>{onChange({...doc,notes:doc.notes.filter(x=>x.id!==n.id)});onSelect(null)}}/>}
 return <NodePanelEdit key={sel.p.id} sel={sel} doc={doc} model={model} hosts={hosts} close={close} onChange={onChange} onSelect={onSelect}/>;
}

function Head({title,pill,sub,close}:{title:string;pill:string;sub:string;close:ReactNode}){
 return <><div className="ne-head"><h2>{title}</h2><span className="ne-pill">{pill}</span>{close}</div><div className="ne-sub">{sub}</div></>;
}

function NodePanelEdit({sel,doc,model,hosts,close,onChange,onSelect}:{sel:{k:'node';p:MapPlace;link?:string};doc:MapDocument;model:MapModel;hosts:Map<string,RegistryHost>;close:ReactNode;onChange:(d:MapDocument)=>void;onSelect:(s:EditSel)=>void}){
 const p=sel.p,o=doc.overrides[p.id]??{};const orig=p.base??p.label;
 const [label,setLabel]=useState(o.label??orig),[zone,setZone]=useState(o.zone??''),[tier,setTier]=useState<MapTier|undefined>(placeTier(doc,p));
 const r=p.node?.asset_uid?hosts.get(p.node.asset_uid):undefined;const ip=r?.ip??(p.node?.kind==='host'?p.node.detail:'')??'';
 const tiered=p.role!=='group'&&p.role!=='internet'; // №254: «Уровень» — у любого устройства
 const sub=p.role==='group'?['подсеть',p.sub].join(' · '):[classText[p.node?.device??'unknown']??'устройство',tier?tierName[tier]:'',ip].filter(Boolean).join(' · ');
 const rows=model.wires.filter(w=>w.a.id===p.id||w.b.id===p.id).map((w,i)=>{const other=w.a.id===p.id?w.b:w.a;const ev=w.link?.evidence[0]?.source;
  const kind=w.manual?'вручную · '+kindShort[w.kind??'logical']:[ev?sourceShort[ev]??ev:other.role==='group'?'подсеть':'',speedText(w.link?.speed_mbps)].filter(Boolean).join(' · ');
  return {key:w.manual??'w'+i,manual:w.manual,other:other.label,kind}});
 const cur=sel.link?doc.links.find(l=>l.id===sel.link):undefined;
 function apply(){onChange(withOverride(doc,p.id,{label:label.trim()&&label.trim()!==orig?label.trim():undefined,zone:zone||undefined,tier:tiered&&tier!==placeTier({...doc,overrides:{}},p)?tier:undefined}))}
 return <div className="side-r slide net-panel ne-panel" role="complementary" aria-label={'Правка: '+p.label}>
  <Head title={p.label} pill="выбран" sub={sub} close={close}/>
  <div className="ne-card ne-form">
   <label>Подпись<input className="inp" value={label} maxLength={120} onChange={e=>setLabel(e.target.value)}/></label>
   <label>Зона<select className="inp" value={zone} onChange={e=>setZone(e.target.value)}><option value="">вне зоны</option>{doc.groups.map(g=><option key={g.id} value={g.id}>{g.label}</option>)}</select></label>
   {tiered?<div className="ne-field"><span>Уровень</span><span className="seg" role="radiogroup" aria-label="Уровень">{(['core','distribution','access'] as MapTier[]).map(t=><button key={t} type="button" role="radio" aria-checked={tier===t} className={tier===t?'on':''} onClick={()=>setTier(t)}>{tierName[t]}</button>)}</span></div>:null}
  </div>
  <div className="ne-card"><h3>Связи · {rows.length}</h3><div className="ne-links" role="listbox" aria-label="Связи узла">{rows.map(x=><button key={x.key} type="button" role="option" aria-selected={sel.link===x.manual&&!!x.manual} className={sel.link&&sel.link===x.manual?'on':''} onClick={()=>onSelect({k:'node',p,link:x.manual})}><span>{x.other}</span><b>{x.kind}</b></button>)}</div>
   {cur?<label className="ne-kind">Тип связи<select className="inp" value={cur.kind} onChange={e=>onChange({...doc,links:doc.links.map(l=>l.id===cur.id?{...l,kind:e.target.value as LinkKind}:l)})}>{(Object.keys(kindShort) as LinkKind[]).map(k=><option key={k} value={k}>{kindShort[k]}</option>)}</select></label>:null}</div>
  <div className="ne-actions"><button className="btn p" onClick={apply}>Применить</button><button className="btn" disabled={!cur} onClick={()=>{if(!cur)return;onChange({...doc,links:doc.links.filter(l=>l.id!==cur.id)});onSelect({k:'node',p})}}>Удалить связь</button></div>
 </div>;
}

function ZonePanel({label:init,members,close,onApply,onDelete}:{label:string;members:number;close:ReactNode;onApply:(l:string)=>void;onDelete:()=>void}){
 const [label,setLabel]=useState(init);
 return <div className="side-r slide net-panel ne-panel" role="complementary" aria-label={'Зона '+init}>
  <Head title={'Зона · '+init} pill="выбрана" sub={members+' '+(members===1?'узел':members>1&&members<5?'узла':'узлов')} close={close}/>
  <div className="ne-card ne-form"><label>Подпись<input className="inp" value={label} maxLength={120} onChange={e=>setLabel(e.target.value)}/></label></div>
  <div className="ne-actions"><button className="btn p" disabled={!label.trim()} onClick={()=>onApply(label.trim())}>Применить</button><button className="btn" onClick={onDelete}>Удалить зону</button></div>
 </div>;
}

function NotePanel({text:init,close,onApply,onDelete}:{text:string;close:ReactNode;onApply:(t:string)=>void;onDelete:()=>void}){
 const [text,setText]=useState(init);
 return <div className="side-r slide net-panel ne-panel" role="complementary" aria-label="Подпись на схеме">
  <Head title="Подпись" pill="выбрана" sub="текст на схеме" close={close}/>
  <div className="ne-card ne-form"><label>Подпись<input className="inp" autoFocus value={text} maxLength={200} onChange={e=>setText(e.target.value)}/></label></div>
  <div className="ne-actions"><button className="btn p" disabled={!text.trim()} onClick={()=>onApply(text.trim())}>Применить</button><button className="btn" onClick={onDelete}>Удалить подпись</button></div>
 </div>;
}
