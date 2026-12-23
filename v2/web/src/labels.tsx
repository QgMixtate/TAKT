import {useEffect,useRef,useState} from 'react';
import {FilterBar,useFilter,useRows,type FDef,type FView} from './filters';
import {api,errorMessage,type Label,type LabelColor,type LabelObjectKind,type LabelRef} from './api';

// C57.04 — метки организации: плашки, выбор меток на объекте, справочник (ведёт администратор).

export const labelColors:{value:LabelColor;name:string}[]=[{value:'magenta',name:'малиновый'},{value:'blue',name:'синий'},{value:'green',name:'зелёный'},{value:'amber',name:'жёлтый'},{value:'violet',name:'фиолетовый'},{value:'teal',name:'бирюзовый'},{value:'grey',name:'серый'}];

export function LabelChips({labels}:{labels:LabelRef[]|undefined}){
 if(!labels?.length)return null;
 return <span className="label-chips">{labels.map(l=><span key={l.label_id} className={'label-chip c-'+l.color+(l.kind==='platform'?' platform':'')} title={l.kind==='platform'?'метка платформы (ставится автоматически)':'метка'}>{l.name}</span>)}</span>;
}

let cache:{at:number;items:Label[]}|null=null;
export function useLabels(version=0){
 const [items,setItems]=useState<Label[]>(cache?.items??[]);
 useEffect(()=>{if(cache&&Date.now()-cache.at<30000&&!version){setItems(cache.items);return}api.labels().then(p=>{cache={at:Date.now(),items:p.items};setItems(p.items)}).catch(()=>undefined)},[version]);
 return items;
}

// LabelEditor — плашки объекта и «＋ метка»: выбор из справочника (метки платформ не снимаются).
export function LabelEditor({kind,id,labels,csrf,canWrite,onChanged}:{kind:LabelObjectKind;id:string;labels:LabelRef[];csrf:string;canWrite:boolean;onChanged:(l:LabelRef[])=>void}){
 const [open,setOpen]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const all=useLabels().filter(l=>l.kind==='user');
 const box=useRef<HTMLSpanElement>(null);
 useEffect(()=>{if(!open)return;const close=(e:MouseEvent)=>{if(box.current&&!box.current.contains(e.target as Node))setOpen(false)};document.addEventListener('mousedown',close);return ()=>document.removeEventListener('mousedown',close)},[open]);
 const toggle=(l:Label)=>{const mine=labels.filter(x=>x.kind==='user').map(x=>x.label_id);const next=mine.includes(l.label_id)?mine.filter(x=>x!==l.label_id):[...mine,l.label_id];setBusy(true);setError(null);api.setLabels(kind,id,csrf,next).then(r=>onChanged(r.labels)).catch(setError).finally(()=>setBusy(false))};
 return <span className="label-edit" ref={box}><LabelChips labels={labels}/>{canWrite?<button className="chip add label-add" aria-expanded={open} onClick={()=>setOpen(!open)}>＋ метка</button>:null}
  {open?<div className="label-pop" role="dialog" aria-label="Метки">{all.length===0?<p className="muted label-pop-note">Меток нет — их заводит администратор («Администрирование → Метки»).</p>:all.map(l=><label key={l.label_id}><input type="checkbox" disabled={busy} checked={labels.some(x=>x.label_id===l.label_id)} onChange={()=>toggle(l)}/><span className={'label-chip c-'+l.color}>{l.name}</span></label>)}{error?<div className="error" role="alert">{errorMessage(error)}</div>:null}</div>:null}
 </span>;
}

// LabelFilter — выбор метки для фильтра списка.
export function LabelFilter({value,onChange}:{value:string;onChange:(v:string)=>void}){
 const all=useLabels();
 return <select aria-label="Метка" value={value} onChange={e=>onChange(e.target.value)}><option value="">Метка: все</option>{all.map(l=><option key={l.label_id} value={l.label_id}>{l.kind==='platform'?'◆ ':''}{l.name}</option>)}</select>;
}

// LabelsView — «Администрирование → Метки»: справочник меток организации.
export function LabelsView({csrf,onExpired,onOpenHosts}:{csrf:string;onExpired:()=>void;onOpenHosts:(l:Label)=>void}){
 const [items,setItems]=useState<Label[]>([]),[error,setError]=useState<unknown>(null),[sel,setSel]=useState<Label|'new'|null>(null);
 const load=()=>{api.labels().then(p=>{cache={at:Date.now(),items:p.items};setItems(p.items)}).catch(e=>{setError(e);if((e as {status?:number}).status===401)onExpired()})};
 useEffect(load,[]);
 const fs=useFilter('labels');
 const used=(l:Label)=>l.counts.system+l.counts.component+l.counts.host;
 const views:FView<Label>[]=[['all','Все метки',null],['user','Метки организации',l=>l.kind==='user'],['platform','Метки платформ',l=>l.kind==='platform'],['unused','Нигде не стоят',l=>used(l)===0]];
 const defs:FDef<Label>[]=[{key:'color',label:'Цвет',get:l=>l.color,name:v=>labelColors.find(c=>c.value===v)?.name??v},{key:'kind',label:'Вид',get:l=>l.kind,name:v=>v==='platform'?'платформа':'организация'},{key:'on',label:'Стоит на',get:l=>[l.counts.system?'system':'',l.counts.component?'component':'',l.counts.host?'host':''],name:v=>({system:'системах',component:'компонентах',host:'хостах'} as Record<string,string>)[v]??v}];
 const {shown,fields,views:vs}=useRows(items,fs,views,defs,l=>l.name);
 return <div className="mk"><div className="screen-head"><h1>Метки</h1><span className="muted">{items.length}</span><span className="spacer"/><button className="btn p" onClick={()=>setSel('new')}>+ Метка</button></div>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <FilterBar fs={fs} views={vs} fields={fields} placeholder="Название метки" aria="Поиск меток" total={shown.length}/>
  <div className="card"><table className="panel-table"><thead><tr><th>Метка</th><th>Вид</th><th className="num">Систем</th><th className="num">Компонентов</th><th className="num">Хостов</th></tr></thead><tbody>
   {!shown.length?<tr><td colSpan={5} className="muted">{items.length?'Совпадений нет — измените представление, поиск или фильтры':'Меток пока нет. Их ставят на системы, компоненты и хосты, а потом фильтруют по ним. Метки платформ (◆) появляются сами.'}</td></tr>:null}
   {shown.map(l=><tr key={l.label_id} className={'click'+(sel!=='new'&&sel?.label_id===l.label_id?' selected':'')} onClick={()=>setSel(l)}>
    <td><button className={'label-chip c-'+l.color+(l.kind==='platform'?' platform':'')} onClick={e=>{e.stopPropagation();setSel(l)}}>{l.name}</button></td>
    <td className="muted">{l.kind==='platform'?'платформа, ставится сама':'организация'}</td><td className="num">{l.counts.system}</td><td className="num">{l.counts.component}</td>
    <td className="num">{l.counts.host?<button className="a" title="Открыть эти хосты" onClick={e=>{e.stopPropagation();onOpenHosts(l)}}>{l.counts.host}</button>:0}</td></tr>)}</tbody></table></div>
  {sel?<LabelPanel key={sel==='new'?'new':sel.label_id+sel.revision} label={sel==='new'?null:sel} csrf={csrf} onClose={()=>setSel(null)} onSaved={()=>{setSel(null);load()}}/>:null}
 </div>;
}

function LabelPanel({label:l,csrf,onClose,onSaved}:{label:Label|null;csrf:string;onClose:()=>void;onSaved:()=>void}){
 const [name,setName]=useState(l?.name??''),[color,setColor]=useState<LabelColor>(l?.color??'blue'),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const total=l?l.counts.system+l.counts.component+l.counts.host:0,title=l?'Метка «'+l.name+'»':'Новая метка';
 const act=(p:Promise<unknown>)=>{setBusy(true);setError(null);p.then(onSaved).catch(setError).finally(()=>setBusy(false))};
 const save=()=>act(l?api.patchLabel(l.label_id,csrf,{revision:l.revision,...(l.kind==='user'&&name.trim()!==l.name?{name:name.trim()}:{}),...(color!==l.color?{color}:{})}):api.createLabel(csrf,{name:name.trim(),color}));
 return <form className="side-r slide" role="complementary" aria-label={title} onSubmit={e=>{e.preventDefault();save()}}>
  <div className="dh"><h2>{title}</h2><button type="button" className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="card frm"><label className="lbl">Название<input className="inp" aria-label="Название метки" placeholder="например, КИИ" value={name} maxLength={64} disabled={l?.kind==='platform'} onChange={e=>setName(e.target.value)}/></label>
   <div><div className="lbl">Цвет</div><span role="radiogroup" aria-label="Цвет" className="label-swatches">{labelColors.map(c=><span key={c.value} role="radio" aria-checked={color===c.value} aria-label={c.name} tabIndex={0} className={'label-swatch sw-'+c.value+(color===c.value?' on':'')} onClick={()=>setColor(c.value)} onKeyDown={e=>{if(e.key===' '||e.key==='Enter'){e.preventDefault();setColor(c.value)}}}/>)}</span></div>
   {l?.kind==='platform'?<p className="muted" style={{margin:0}}>Название даёт платформа, менять можно только цвет.</p>:null}</div>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <div className="toolbar"><button className="btn p" disabled={busy||!name.trim()||!!l&&name.trim()===l.name&&color===l.color}>{l?'Сохранить':'Добавить'}</button>
   {l?.kind==='user'?<button type="button" className="btn r" disabled={busy} onClick={()=>{if(confirm('Вывести метку «'+l.name+'»? Она будет снята со всех объектов ('+total+').'))act(api.patchLabel(l.label_id,csrf,{revision:l.revision,retired:true}))}}>Вывести</button>:null}</div>
 </form>;
}
