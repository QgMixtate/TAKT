import {useEffect,useState} from 'react';
import {Drop,useOutside} from './mk';

// Шаблон фильтров 19 (final-mockups, README): «Представление ▾» · поиск · [доп.] · «Сохранить»; ниже — чипы
// «Поле: значение ×», «+ Фильтр» (каталог полей со счётчиками значений) и «Сбросить». Один компонент для всех экранов
// (decisions/filters-audit.md). Представление сохраняется в этом браузере (ключ takt.f.<экран>).

export type FOpt=[string,string,number?];
export type FField={key:string;label:string;options:FOpt[]};
export type FDef<T>={key:string;label:string;get:(r:T)=>string|string[]|null|undefined;name?:(v:string)=>string};
export type FView<T>=[string,string,((r:T)=>boolean)|null];

type Saved={view?:string;q?:string;vals?:Record<string,string>};
function load(store:string):Saved|null{try{const v=JSON.parse(localStorage.getItem('takt.f.'+store)??'null');return v&&typeof v==='object'?v as Saved:null}catch{return null}}

export function useFilter(store:string,initView='all'){
 const [saved]=useState(()=>load(store));
 const [view,setView]=useState(saved?.view??initView),[typed,setTyped]=useState(saved?.q??''),[q,setQ]=useState(saved?.q??'');
 const [vals,setVals]=useState<Record<string,string>>(saved?.vals&&typeof saved.vals==='object'?saved.vals:{}),[note,setNote]=useState('');
 useEffect(()=>{const t=setTimeout(()=>setQ(typed.trim()),250);return()=>clearTimeout(t)},[typed]);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),3000);return()=>clearTimeout(t)},[note]);
 return {store,view,setView,typed,setTyped,q,vals,note,
  set(k:string,v?:string){setVals(o=>{const n={...o};if(v==null||v==='')delete n[k];else n[k]=v;return n})},
  reset(){setTyped('');setQ('');setVals({})},
  save(){try{localStorage.setItem('takt.f.'+store,JSON.stringify({view,q:typed.trim(),vals}))}catch{/* без хранилища */}setNote('Представление сохранено в этом браузере')},
  active(){return !!typed.trim()||Object.keys(vals).length>0}};
}
export type FState=ReturnType<typeof useFilter>;

const list=(v:string|string[]|null|undefined)=>v==null||v===''?[]:Array.isArray(v)?v.filter(Boolean):[v];

// Строки после представления, поиска и чипов; skip — поле, по которому считаются счётчики каталога.
export function filterRows<T>(rows:T[],fs:FState,views:FView<T>[],defs:FDef<T>[],text:(r:T)=>string,opt:{skip?:string;noView?:boolean}={}):T[]{
 const v=opt.noView?null:views.find(x=>x[0]===fs.view)?.[2]??null,q=fs.q.toLowerCase();
 return rows.filter(r=>(!v||v(r))&&(!q||text(r).toLowerCase().includes(q))&&defs.every(d=>d.key===opt.skip||!(d.key in fs.vals)||list(d.get(r)).includes(fs.vals[d.key])));
}

// Всё для экрана со списком, загруженным целиком: отфильтрованные строки, каталог полей и представления со счётчиками.
export function useRows<T>(rows:T[],fs:FState,views:FView<T>[],defs:FDef<T>[],text:(r:T)=>string){
 const shown=filterRows(rows,fs,views,defs,text);
 const fields:FField[]=defs.map(d=>{const m=new Map<string,number>();for(const r of filterRows(rows,fs,views,defs,text,{skip:d.key}))for(const x of new Set(list(d.get(r))))m.set(x,(m.get(x)??0)+1);
  return {key:d.key,label:d.label,options:[...m.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0],'ru')).map(([v,c])=>[v,d.name?d.name(v):v,c] as FOpt)}});
 const base=filterRows(rows,fs,views,defs,text,{noView:true});
 const vs:FOpt[]=views.map(([k,l,p])=>[k,l,p?base.filter(p).length:base.length]);
 return {shown,fields,views:vs};
}

export function FilterBar({fs,views,fields,placeholder,aria,extra,action,total}:{fs:FState;views:FOpt[];fields:FField[];placeholder:string;aria:string;extra?:React.ReactNode;action?:React.ReactNode;total?:number}){
 const cur=views.find(v=>v[0]===fs.view)??views[0];
 const chips=fields.filter(f=>f.key in fs.vals).map(f=>[f,f.options.find(o=>o[0]===fs.vals[f.key])?.[1]??fs.vals[f.key]] as const);
 const n=(x:number)=>x.toLocaleString('ru-RU');
 return <div className="mk fbar">
  <div className="toolbar">
   <Drop aria="Представление" label={'Представление: '+(cur?.[1]??'Все')} value={fs.view} options={views.map(([k,l,c])=>[k,c==null?l:l+' · '+n(c)])} onChange={fs.setView}/>
   <input className="inp" style={{flex:1,width:'auto',minWidth:160}} aria-label={aria} placeholder={placeholder} value={fs.typed} onChange={e=>fs.setTyped(e.target.value)}/>
   {extra}
   <button type="button" className="btn s" onClick={fs.save}>Сохранить</button>
  </div>
  <div className="toolbar">
   {chips.map(([f,l])=><span key={f.key} className="chip">{f.label}: {l} <button type="button" className="chip-x" aria-label={'Убрать фильтр «'+f.label+'»'} onClick={()=>fs.set(f.key)}>×</button></span>)}
   {fields.length?<AddFilter fields={fields} onPick={(k,v)=>fs.set(k,v)}/>:null}
   {action}
   <button type="button" className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} onClick={fs.reset}>Сбросить</button>
   {total!=null&&fs.active()?<span className="t2" style={{fontSize:12,marginLeft:'auto'}}>найдено {n(total)}</span>:null}
  </div>
  {fs.note?<div className="note" role="status">{fs.note}</div>:null}
 </div>;
}

export function AddFilter({fields,onPick}:{fields:FField[];onPick:(k:string,v:string)=>void}){
 const [open,setOpen]=useState(false),[field,setField]=useState('');
 const ref=useOutside(open,()=>setOpen(false));
 const f=fields.find(x=>x.key===field);
 return <div className="drop" ref={ref}><button type="button" className="chip d" aria-expanded={open} onClick={()=>{setOpen(!open);setField('')}}>+ Фильтр</button>
  {open?<div className="pop fcat" role="dialog" aria-label="Добавить фильтр" style={{left:0,top:'calc(100% + 4px)',width:440,flexDirection:'row',gap:0,padding:0}}>
   <div className="fcat-l" role="listbox" aria-label="Поле">{fields.map(x=><button type="button" role="option" aria-selected={x.key===field} key={x.key} className={x.key===field?'on':''} onClick={()=>setField(x.key)}>{x.label}<span>{x.options.length}</span></button>)}</div>
   <div className="fcat-r" role="listbox" aria-label="Значение">{!f?<div className="t2" style={{padding:10,fontSize:12}}>Выберите поле слева</div>:!f.options.length?<div className="t2" style={{padding:10,fontSize:12}}>Значений нет</div>:
    f.options.map(([v,l,c])=><button type="button" role="option" aria-selected={false} key={v} onClick={()=>{onPick(f.key,v);setOpen(false)}}>{l}{c!=null?<span>{c.toLocaleString('ru-RU')}</span>:null}</button>)}</div>
  </div>:null}</div>;
}
