import {useEffect,useRef,useState,type ReactNode} from 'react';
import {api,ApiError,UserError,type AssetField,type AssetFieldInput,type AssetFieldKind,type FieldObject,type ObjectFieldValues} from './api';
import {Chips,Pick} from './mail';
import {Drop,Th,n} from './mk';
import {Side} from './reserve';
import {Err,useLoad} from './ui';

// Макет 34 — «Администрирование → Поля актива»: справочник полей, значения на хосте и системе, запрос обязательных
// полей при «Взять в учёт».

type Kind=AssetFieldKind|'unique';
const kinds:[Kind,string][]=[['text','Текст'],['unique','Текст · уникальное'],['list','Список'],['person','Сотрудник'],['date','Дата']];
const objectNames:Record<FieldObject,string>={host:'Хост',system:'Система'};
const kindOf=(f:AssetFieldInput):Kind=>f.unique?'unique':f.kind;
const kindName=(f:AssetFieldInput)=>kinds.find(k=>k[0]===kindOf(f))![1];
const kindText=(f:AssetFieldInput)=>f.kind==='list'?'список · '+(f.options.length<=3?f.options.join(', '):n(f.options.length)+' '+(f.options.length%10===1&&f.options.length%100!==11?'значение':f.options.length%10>=2&&f.options.length%10<=4&&(f.options.length%100<10||f.options.length%100>=20)?'значения':'значений')):kindName(f).toLowerCase();
const objectsText=(f:AssetFieldInput)=>f.objects.map(o=>objectNames[o].toLowerCase()).join(', ');
const input=({name,kind,unique,options,objects,in_filters,required}:AssetField):AssetFieldInput=>({name,kind,unique,options,objects,in_filters,required});

export function Switch({on,label,disabled,onChange}:{on:boolean;label:string;disabled?:boolean;onChange:(v:boolean)=>void}){
 return <button type="button" role="switch" aria-checked={on} aria-label={label} disabled={disabled} className={'sw'+(on?' on':'')} onClick={e=>{e.stopPropagation();onChange(!on)}}/>;
}

export function useAssetFields():AssetField[]{
 const [items,setItems]=useState<AssetField[]>([]);
 useEffect(()=>{let live=true;api.assetFields().then(p=>{if(live)setItems(p.items)}).catch(()=>undefined);return()=>{live=false}},[]);
 return items;
}
// фильтр по полям — JSON {field_id: значение}; «» — не заполнено
export const fieldValues=(raw?:string):Record<string,string>=>{try{const v:unknown=JSON.parse(raw||'{}');return v&&typeof v==='object'&&!Array.isArray(v)?v as Record<string,string>:{}}catch{return {}}};
export const withField=(raw:string|undefined,id:string,v:string|undefined)=>{const m=fieldValues(raw);if(v===undefined)delete m[id];else m[id]=v;return Object.keys(m).length?JSON.stringify(Object.fromEntries(Object.entries(m).sort())):''};
export const fieldText=(f:AssetField|undefined,v:string,label?:string)=>v===''?'не заполнено':f?.kind==='date'?v.split('-').reverse().join('.'):label??v;

export function FieldsView({csrf,onExpired}:{csrf:string;onExpired:()=>void}){
 const [items,setItems]=useState<AssetField[]|null>(null),[error,setError]=useState<unknown>(null),[busy,setBusy]=useState(false);
 const [sel,setSel]=useState<AssetField|'new'|null>(null),[q,setQ]=useState(''),[sort,setSort]=useState('filled'),[desc,setDesc]=useState(true);
 const act=(p:Promise<{items:AssetField[]}>,close?:boolean)=>{setBusy(true);setError(null);p.then(r=>{setItems(r.items);if(close)setSel(null)}).catch(e=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 useEffect(()=>act(api.assetFields()),[]);
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(k==='filled')}};
 const shown=(items??[]).filter(f=>f.name.toLowerCase().includes(q.trim().toLowerCase())).sort((a,b)=>(sort==='name'?a.name.localeCompare(b.name,'ru'):a.filled-b.filled)*(desc?-1:1));
 return <div className="mk"><div className="screen-head"><h1>Поля актива</h1><span className="muted">{items?items.length:''}</span></div>
  <div className="toolbar" style={{marginBottom:12}}><input className="inp" style={{width:420}} aria-label="Поиск полей" placeholder="Название поля" value={q} onChange={e=>setQ(e.target.value)}/><button className="btn s p" onClick={()=>{setError(null);setSel('new')}}>+ Поле</button></div>
  {!sel?<Err e={error}/>:null}
  <div className="card"><table><thead><tr><Th k="name" label="Поле" sort={sort} desc={desc} onSort={onSort}/><th>Тип</th><th>В фильтрах и CSV</th><Th k="filled" label="Заполнено" sort={sort} desc={desc} onSort={onSort} style={{textAlign:'right'}}/><th>Объекты</th></tr></thead><tbody>
   {shown.map(f=><tr key={f.field_id} className={'click'+(sel&&sel!=='new'&&sel.field_id===f.field_id?' sel':'')} onClick={()=>{setError(null);setSel(f)}}>
    <td><button className="plain-cell" style={{fontWeight:500}}>{f.name}</button></td><td className="muted">{kindText(f)}</td>
    <td><Switch on={f.in_filters} label={'В фильтрах и CSV: '+f.name} disabled={busy} onChange={in_filters=>act(api.saveAssetField(csrf,{...input(f),in_filters},f.field_id,f.revision),true)}/></td>
    <td className="mono" style={{textAlign:'right'}}>{n(f.filled)}</td><td>{objectsText(f)}</td></tr>)}
   {items&&!shown.length?<tr className="empty-row"><td colSpan={5}>{items.length?'Совпадений нет':'Полей пока нет'}</td></tr>:null}</tbody></table></div>
  {sel?<FieldPanel key={sel==='new'?'new':sel.field_id+sel.revision} field={sel==='new'?null:sel} busy={busy} error={error} onClose={()=>setSel(null)}
   onSave={b=>act(api.saveAssetField(csrf,b,sel==='new'?undefined:sel.field_id,sel==='new'?undefined:sel.revision),true)}
   onDelete={f=>{if(window.confirm('Подтвердите: удалить поле «'+f.name+'»'+(f.filled?' и его значения ('+n(f.filled)+')':'')+'.'))act(api.deleteAssetField(csrf,f.field_id,f.revision),true)}}/>:null}
 </div>;
}

function FieldPanel({field,busy,error,onClose,onSave,onDelete}:{field:AssetField|null;busy:boolean;error:unknown;onClose:()=>void;onSave:(b:AssetFieldInput)=>void;onDelete:(f:AssetField)=>void}){
 const [f,setF]=useState<AssetFieldInput>(()=>field?input(field):{name:'',kind:'text',unique:false,options:[],objects:['host'],in_filters:true,required:false});
 const [menu,setMenu]=useState<''|'option'|'object'>(''),[option,setOption]=useState(''),[all,setAll]=useState(false);
 const free=(['host','system'] as FieldObject[]).filter(o=>!f.objects.includes(o)),folded=!all&&f.options.length>4;
 const objects=(list:FieldObject[])=>setF({...f,objects:(['host','system'] as FieldObject[]).filter(o=>list.includes(o)),required:f.required&&list.includes('host')});
 const add=()=>{const v=option.trim();if(v&&!f.options.includes(v))setF({...f,options:[...f.options,v]});setOption('');setMenu('')};
 return <Side title={field?.name??'Новое поле'} sub={kindName(f).split(' · ')[0]+' · '+objectsText(f)} onClose={onClose}>
  <section className="card"><h3>Настройка</h3><div className="frm">
   <label><div className="lbl">Название</div><input className="inp" aria-label="Название" maxLength={64} value={f.name} onChange={e=>setF({...f,name:e.target.value})}/></label>
   <div><div className="lbl">Тип</div><Drop block variant="inp" aria="Тип" label={kindName(f)} value={kindOf(f)} options={kinds} onChange={k=>setF({...f,kind:k==='unique'?'text':k,unique:k==='unique',options:k==='list'?f.options:[]})}/></div>
   {f.kind==='list'?<div><div className="lbl">Значения</div>{folded?<div className="toolbar">{f.options.slice(0,3).map(o=><span key={o} className="chip">{o} <button type="button" className="chip-x" aria-label={'Убрать: '+o} onClick={()=>setF({...f,options:f.options.filter(x=>x!==o)})}>×</button></span>)}<button type="button" className="chip d" onClick={()=>setAll(true)}>ещё {f.options.length-3}</button></div>
    :<Chips add="Значение" open={menu==='option'} onOpen={v=>setMenu(v?'option':'')} items={f.options.map(o=>({key:o,text:o,remove:()=>setF({...f,options:f.options.filter(x=>x!==o)})}))}>
     <Pick label="Значение"><input className="inp" autoFocus style={{width:'100%',boxSizing:'border-box'}} aria-label="Новое значение" maxLength={128} value={option} onChange={e=>setOption(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'){e.preventDefault();add()}}}/><button type="button" className="btn s" style={{marginTop:8}} disabled={!option.trim()} onClick={add}>Добавить</button></Pick></Chips>}</div>:null}
   <div><div className="lbl">Объекты</div><Chips add={free.length?'Объект':null} open={menu==='object'} onOpen={v=>setMenu(v?'object':'')} items={f.objects.map(o=>({key:o,text:objectNames[o],remove:()=>objects(f.objects.filter(x=>x!==o))}))}>
    <Pick label="Объект">{free.map(o=><button key={o} type="button" className="menu-item" onClick={()=>{objects([...f.objects,o]);setMenu('')}}>{objectNames[o]}</button>)}</Pick></Chips></div>
   <div className="sw-row"><Switch on={f.in_filters} label="Показывать в фильтрах и выгрузке CSV" onChange={in_filters=>setF({...f,in_filters})}/>Показывать в фильтрах и выгрузке CSV</div>
   <div className="sw-row"><Switch on={f.required} label="Обязательное при взятии в учёт" disabled={!f.objects.includes('host')} onChange={required=>setF({...f,required})}/>Обязательное при взятии в учёт</div>
  </div></section>
  <Err e={error}/>
  <div className="toolbar"><button className="btn s p" disabled={busy||!f.name.trim()||!f.objects.length||f.kind==='list'&&!f.options.length} onClick={()=>onSave({...f,name:f.name.trim()})}>Сохранить</button>{field?<button className="btn s" disabled={busy} onClick={()=>onDelete(field)}>Удалить поле</button>:null}</div>
 </Side>;
}

// ввод значения по типу поля
export function FieldInput({f,value,label,disabled,empty='не задано',onChange}:{f:AssetField;value:string;label?:string;disabled?:boolean;empty?:string;onChange:(v:string,label?:string)=>void}){
 if(f.kind==='person')return <PersonInput f={f} value={value} label={label} disabled={disabled} onChange={onChange}/>;
 if(f.kind==='list')return <select className="inp" aria-label={f.name} disabled={disabled} value={value} onChange={e=>onChange(e.target.value)}><option value="">{empty}</option>{f.options.map(o=><option key={o} value={o}>{o}</option>)}</select>;
 return <input className="inp" aria-label={f.name} type={f.kind==='date'?'date':'text'} maxLength={f.kind==='date'?undefined:256} disabled={disabled} value={value} onChange={e=>onChange(e.target.value)}/>;
}
function PersonInput({f,value,label,disabled,onChange}:{f:AssetField;value:string;label?:string;disabled?:boolean;onChange:(v:string,label?:string)=>void}){
 const [open,setOpen]=useState(false),[q,setQ]=useState(''),[name,setName]=useState(label??'');
 const [people]=useLoad(()=>open?api.findSubjects(q.trim()):Promise.resolve(null),[open,q],()=>undefined);
 if(disabled)return <span>{value?label??name:'—'}</span>;
 return <Chips add={value?null:'Сотрудник'} open={open} onOpen={setOpen} items={value?[{key:value,text:name||'…',remove:()=>onChange('')}]:[]}>
  <Pick label={f.name}><input className="inp" autoFocus style={{width:'100%',boxSizing:'border-box',marginBottom:8}} aria-label="Поиск сотрудника" value={q} onChange={e=>setQ(e.target.value)}/><div className="pick-list">{(people?.items??[]).filter(x=>x.kind==='person').map(x=><button key={x.subject_id} type="button" className="menu-item" onClick={()=>{setName(x.name);onChange(x.subject_id,x.name);setOpen(false)}}>{x.name}</button>)}</div></Pick></Chips>;
}

// значения на карточке хоста («Учёт и связи») и системы («Ответственные»); полей этого вида нет — блока нет
export function FieldsCard({kind,id,csrf,canWrite,onExpired}:{kind:FieldObject;id:string;csrf:string;canWrite:boolean;onExpired:()=>void}){
 const [d,loadError]=useLoad(()=>api.objectFields(kind,id),[kind,id],onExpired);
 const [saved,setSaved]=useState<ObjectFieldValues|null>(null),[edit,setEdit]=useState<Record<string,string>>({}),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 useEffect(()=>{setSaved(null);setEdit({})},[kind,id]);
 const list=(saved??d)?.fields??[];
 if(loadError)return <Err e={loadError}/>;
 if(!list.length)return null;
 const save=()=>{setBusy(true);setError(null);api.setObjectFields(kind,id,csrf,edit).then(r=>{setSaved(r);setEdit({})}).catch(e=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 return <section className="panel"><header><h3>Поля актива</h3></header><form className="people-form mk" style={{background:'none',display:'grid',minHeight:0}} onSubmit={e=>{e.preventDefault();save()}}>
  {list.map(f=><div key={f.field_id}><div className="lbl">{f.name}</div><FieldInput f={f} value={edit[f.field_id]??f.value} label={f.value_name} disabled={!canWrite} onChange={v=>setEdit({...edit,[f.field_id]:v})}/></div>)}
  {error||canWrite?<div>{error?<Err e={error}/>:null}{canWrite?<button className="button primary-sm" disabled={busy||!Object.keys(edit).length}>Сохранить</button>:null}</div>:null}</form></section>;
}

// «Взять в учёт»: центр ответил FIELDS_REQUIRED — спросить обязательные поля и повторить действие с ними
export function useRequiredFields():[<T>(run:(fields?:Record<string,string>)=>Promise<T>)=>Promise<T>,ReactNode]{
 const [ask,setAsk]=useState<{fields:AssetField[];done:(v:Record<string,string>|null)=>void}|null>(null),[vals,setVals]=useState<Record<string,string>>({});
 const pending=useRef<((v:null)=>void)|null>(null);
 useEffect(()=>()=>pending.current?.(null),[]);
 const run=async<T,>(fn:(fields?:Record<string,string>)=>Promise<T>)=>{
  try{return await fn()}catch(e){
   if(!(e instanceof ApiError&&e.code==='FIELDS_REQUIRED'))throw e;
   const fields=(await api.assetFields()).items.filter(f=>f.required&&f.objects.includes('host'));
   setVals({});
   const v=await new Promise<Record<string,string>|null>(done=>{pending.current=done;setAsk({fields,done})});
   pending.current=null;setAsk(null);
   if(!v)throw new UserError('Не взято в учёт: обязательные поля не заполнены.');
   return fn(v);
  }};
 return [run,ask?<div className="modal-back mk" onKeyDown={e=>{if(e.key==='Escape')ask.done(null)}}><form className="modal" role="dialog" aria-label="Взять в учёт" style={{width:'min(420px,100%)'}} onSubmit={e=>{e.preventDefault();ask.done(vals)}}><h2>Взять в учёт</h2>
  {ask.fields.map(f=><div key={f.field_id}><div className="lbl">{f.name}</div><FieldInput f={f} value={vals[f.field_id]??''} onChange={v=>setVals({...vals,[f.field_id]:v})}/></div>)}
  <div className="modal-actions"><button type="button" className="btn s" onClick={()=>ask.done(null)}>Отмена</button><button className="btn s p" disabled={ask.fields.some(f=>!vals[f.field_id]?.trim())}>Взять в учёт</button></div></form></div>:null];
}
