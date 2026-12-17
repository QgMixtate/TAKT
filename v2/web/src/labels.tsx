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
export function LabelsView({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 const [items,setItems]=useState<Label[]>([]),[error,setError]=useState<unknown>(null),[name,setName]=useState(''),[color,setColor]=useState<LabelColor>('blue'),[busy,setBusy]=useState(false),[edit,setEdit]=useState<string|null>(null),[editName,setEditName]=useState(''),[editColor,setEditColor]=useState<LabelColor>('blue');
 const load=()=>{api.labels().then(p=>{cache={at:Date.now(),items:p.items};setItems(p.items)}).catch(e=>{setError(e);if((e as {status?:number}).status===401)onExpired()})};
 useEffect(load,[]);
 const fs=useFilter('labels');
 const used=(l:Label)=>l.counts.system+l.counts.component+l.counts.host;
 const views:FView<Label>[]=[['all','Все метки',null],['user','Метки организации',l=>l.kind==='user'],['platform','Метки платформ',l=>l.kind==='platform'],['unused','Нигде не стоят',l=>used(l)===0]];
 const defs:FDef<Label>[]=[{key:'color',label:'Цвет',get:l=>l.color,name:v=>labelColors.find(c=>c.value===v)?.name??v},{key:'kind',label:'Вид',get:l=>l.kind,name:v=>v==='platform'?'платформа':'организация'},{key:'on',label:'Стоит на',get:l=>[l.counts.system?'system':'',l.counts.component?'component':'',l.counts.host?'host':''],name:v=>({system:'системах',component:'компонентах',host:'хостах'} as Record<string,string>)[v]??v}];
 const {shown,fields,views:vs}=useRows(items,fs,views,defs,l=>l.name);
 const act=(p:Promise<unknown>)=>{setBusy(true);setError(null);p.then(()=>{setEdit(null);load()}).catch(setError).finally(()=>setBusy(false))};
 return <div className="stack">{error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <div className="table-panel"><div className="table-toolbar"><h2>Метки <span>{items.length}</span></h2></div>
   <form className="labels-new" onSubmit={e=>{e.preventDefault();if(name.trim())act(api.createLabel(csrf,{name:name.trim(),color}).then(()=>setName('')))}}>
    <input aria-label="Название метки" placeholder="Новая метка, например «КИИ»" value={name} maxLength={64} onChange={e=>setName(e.target.value)}/>
    <span role="radiogroup" aria-label="Цвет" className="label-swatches">{labelColors.map(c=><span key={c.value} role="radio" aria-checked={color===c.value} aria-label={c.name} tabIndex={0} className={'label-swatch sw-'+c.value+(color===c.value?' on':'')} onClick={()=>setColor(c.value)} onKeyDown={e=>{if(e.key===' '||e.key==='Enter')setColor(c.value)}}/>)}</span>
    <button className="button primary" disabled={busy||!name.trim()}>Добавить</button></form>
   {items.length?<div style={{padding:'0 16px'}}><FilterBar fs={fs} views={vs} fields={fields} placeholder="Название метки" aria="Поиск меток" total={shown.length}/></div>:null}
   {items.length===0?<div className="empty"><h3>Меток пока нет</h3><p>Метки ставятся на системы, компоненты и хосты; по ним фильтруют «Системы» и «Хосты». Метки платформ (◆) появляются сами.</p></div>:
   <table><thead><tr><th>Метка</th><th>Систем</th><th>Компонентов</th><th>Хостов</th><th/></tr></thead><tbody>{!shown.length?<tr><td colSpan={5} className="muted">Совпадений нет — измените представление, поиск или фильтры</td></tr>:null}{shown.map(l=><tr key={l.label_id}>
    <td>{edit===l.label_id?<span className="label-swatches"><input aria-label="Новое название" value={editName} maxLength={64} onChange={e=>setEditName(e.target.value)} disabled={l.kind==='platform'}/>{labelColors.map(c=><span key={c.value} aria-label={c.name} className={'label-swatch sw-'+c.value+(editColor===c.value?' on':'')} onClick={()=>setEditColor(c.value)}/>)}</span>:<span className={'label-chip c-'+l.color+(l.kind==='platform'?' platform':'')}>{l.name}</span>}{l.kind==='platform'?<small className="muted"> ставится автоматически по платформе</small>:null}</td>
    <td>{l.counts.system}</td><td>{l.counts.component}</td><td>{l.counts.host}</td>
    <td className="actions">{edit===l.label_id?<><button className="text-link" disabled={busy} onClick={()=>act(api.patchLabel(l.label_id,csrf,{revision:l.revision,...(l.kind==='user'&&editName.trim()!==l.name?{name:editName.trim()}:{}),...(editColor!==l.color?{color:editColor}:{})}))}>Сохранить</button><button className="text-link" onClick={()=>setEdit(null)}>Отмена</button></>:<>
     <button className="text-link" onClick={()=>{setEdit(l.label_id);setEditName(l.name);setEditColor(l.color)}}>Изменить</button>
     {l.kind==='user'?<button className="text-link" disabled={busy} onClick={()=>{if(confirm('Вывести метку «'+l.name+'»? Она будет снята со всех объектов ('+(l.counts.system+l.counts.component+l.counts.host)+').'))act(api.patchLabel(l.label_id,csrf,{revision:l.revision,retired:true}))}}>Вывести</button>:null}</>}</td></tr>)}</tbody></table>}
  </div></div>;
}
