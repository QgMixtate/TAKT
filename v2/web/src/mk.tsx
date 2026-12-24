import {useEffect,useRef,useState,type ReactNode} from 'react';

// C58.07 — элементы экранов по итоговым макетам (13 «Площадки», 14 «Обнаружение»): выпадающий выбор «Подпись: значение ▾»
// (.sel-in / .chip / .inp), флажок .cb, заголовок столбца с сортировкой (⇅ / ▼ ▲), даты как в макетах.

export function useOutside(open:boolean,close:()=>void){
 const ref=useRef<HTMLDivElement>(null);
 useEffect(()=>{if(!open)return;const click=(e:MouseEvent)=>{if(ref.current&&!ref.current.contains(e.target as Node))close()};const key=(e:KeyboardEvent)=>{if(e.key==='Escape')close()};
  document.addEventListener('mousedown',click);document.addEventListener('keydown',key);return()=>{document.removeEventListener('mousedown',click);document.removeEventListener('keydown',key)}},[open]);
 return ref;
}

// №291: список или окно у края раскрывается в другую сторону — до правого края страницы (или прокручиваемой панели) не хватает места
export function fitPop(el:HTMLElement|null){if(!el)return;const r=el.getBoundingClientRect();if(r.right>document.documentElement.clientWidth-8&&r.width<document.documentElement.clientWidth){el.style.left='auto';el.style.right='0'}}

// Drop — кнопка с текстом и «▾», по нажатию — список вариантов; variant задаёт вид кнопки (как в макете).
export function Drop<T extends string>({label,value,options,onChange,variant='sel',block,disabled,aria,style}:{label:ReactNode;value:T;options:[T,ReactNode][];onChange:(v:T)=>void;variant?:'sel'|'chip'|'chip-sm'|'inp'|'kpi';block?:boolean;disabled?:boolean;aria:string;style?:React.CSSProperties}){
 const [open,setOpen]=useState(false),[up,setUp]=useState(false);const ref=useOutside(open,()=>setOpen(false));
 const cls=variant==='sel'?'sel-in':variant==='chip'?'chip':variant==='chip-sm'?'chip sm':variant==='inp'?'inp':'sel-in';
 return <div className={'drop'+(block?' blk':'')} ref={ref}>
  <button type="button" className={cls} style={style} disabled={disabled} aria-haspopup="listbox" aria-expanded={open} aria-label={aria} onClick={e=>{setUp(window.innerHeight-e.currentTarget.getBoundingClientRect().bottom<Math.min(330,options.length*34+16));setOpen(!open)}}>{label} ▾</button>
  {/* №249: у низа окна (панели справа) список открывается вверх, иначе его обрезает */}
  {open?<div ref={fitPop} className="menu" role="listbox" aria-label={aria} style={up?{top:'auto',bottom:'calc(100% + 4px)'}:undefined}>{options.map(([k,l])=><button type="button" role="option" aria-selected={k===value} key={k} className={k===value?'on':''} onClick={()=>{setOpen(false);onChange(k)}}>{l}</button>)}</div>:null}
 </div>;
}

export function Cb({on,onChange,label}:{on:boolean;onChange:(v:boolean)=>void;label:string}){
 return <button type="button" role="checkbox" aria-checked={on} aria-label={label} className={'cb'+(on?' on':'')} onClick={e=>{e.stopPropagation();onChange(!on)}}/>;
}

// Th — заголовок с сортировкой: не выбран — серые ⇅, выбран — розовая стрелка (▼ по убыванию, ▲ по возрастанию).
export function Th({k,label,sort,desc,onSort,style}:{k?:string;label:ReactNode;sort?:string;desc?:boolean;onSort?:(k:string)=>void;style?:React.CSSProperties}){
 if(!k||!onSort)return <th style={style}>{label}</th>;
 const on=sort===k;
 return <th className="srt" style={style} aria-sort={on?(desc?'descending':'ascending'):'none'} onClick={()=>onSort(k)}>{label} <span className={'ar'+(on?' on':'')}>{on?(desc?'▼':'▲'):'⇅'}</span></th>;
}

export const n=(v:number)=>v.toLocaleString('ru-RU');
const p2=(v:number)=>String(v).padStart(2,'0');
// «сегодня 02:00», «вчера 02:00», иначе «14.10» (таблицы — относительное время, README пака)
export function seen(v:string|null|undefined){
 if(!v)return '—';const d=new Date(v),now=new Date();const day=(x:Date)=>new Date(x.getFullYear(),x.getMonth(),x.getDate()).getTime();
 const diff=Math.round((day(now)-day(d))/86400000),hm=p2(d.getHours())+':'+p2(d.getMinutes());
 return diff===0?'сегодня '+hm:diff===1?'вчера '+hm:p2(d.getDate())+'.'+p2(d.getMonth()+1);
}
// «4 мин», «3 ч», «2 дн»
export function span(sec:number){const m=Math.round(sec/60);return m<1?'< 1 мин':m<60?m+' мин':m<2880?Math.round(m/60)+' ч':Math.round(m/1440)+' дн'}
export const since=(v:string|null|undefined)=>v?span((Date.now()-new Date(v).getTime())/1000):'';
export const hm=(v:string|null|undefined)=>{if(!v)return '';const d=new Date(v);return p2(d.getHours())+':'+p2(d.getMinutes())};
// склонение: plural(2,'коллектор','коллектора','коллекторов')
export const plural=(v:number,one:string,few:string,many:string)=>{const a=Math.abs(v)%100,b=a%10;return a>10&&a<20?many:b===1?one:b>=2&&b<=4?few:many};

// Acts — действия боковой панели (макеты 26–56): не больше двух кнопок, остальные — в «⋯».
export type Act={label:string;run:()=>void;primary?:boolean;disabled?:boolean};
export function Acts({items}:{items:(Act|null|false|undefined)[]}){
 const list=items.filter((x):x is Act=>!!x),shown=list.slice(0,2),rest=list.slice(2);
 if(!list.length)return null;
 return <div style={{display:'flex',gap:8,alignItems:'center',flexWrap:'wrap'}}>
  {shown.map(a=><button key={a.label} className={'btn'+(a.primary?' p':'')} disabled={a.disabled} onClick={a.run}>{a.label}</button>)}
  {rest.length?<details className="more-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right">{rest.map(a=><button key={a.label} className="menu-item" disabled={a.disabled} onClick={e=>{(e.currentTarget.closest('details') as HTMLDetailsElement|null)?.removeAttribute('open');a.run()}}>{a.label}</button>)}</div></details>:null}
 </div>;
}
