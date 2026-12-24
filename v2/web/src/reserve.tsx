import {useState,type ReactNode} from 'react';
import {api,ApiError,type Impact,type RSMColor,type RSMDependency,type RSMSystemCard} from './api';
import {ObjectPicker} from './alarms';
import {Acts,Drop,Th,plural} from './mk';
import {reasonText} from './rsm';
import {Err,useLoad} from './ui';

// S10 — резервирование: правило компонента (макет 72) и зависимости системы (макет 73).
const word:Record<RSMColor,string>={red:'авария',yellow:'предупреждение',green:'норма',grey:'нет данных'};
const tone:Record<RSMColor,string>={red:'problem-text',yellow:'amber-text',green:'',grey:'muted'};
const tag:Record<RSMColor,string>={red:'m',yellow:'y',green:'g',grey:''};
const State=({color,text}:{color:RSMColor;text?:string})=><><span className={'hdot h-'+color}/> <span className={tone[color]}>{text??word[color]}</span></>;
export function Seg<T extends string>({label,items,value,onChange,disabled}:{label:string;items:[T,string][];value:T;onChange:(v:T)=>void;disabled?:boolean}){
 return <div className="seg" role="radiogroup" aria-label={label} style={{alignSelf:'flex-start'}}>{items.map(([k,l])=><button key={k} type="button" role="radio" aria-checked={value===k} className={value===k?'on':''} disabled={disabled} onClick={()=>onChange(k)}>{l}</button>)}</div>;
}
// «1 из 2» — число в поле, всего — рядом
function MinInput({label,value,total,onChange,disabled}:{label:string;value:string;total:number;onChange:(v:string)=>void;disabled?:boolean}){
 return <label className="inp" style={{display:'flex',alignItems:'center',gap:5,boxSizing:'border-box',width:'100%'}}><input aria-label={label} inputMode="numeric" value={value} disabled={disabled} onChange={e=>onChange(e.target.value.replace(/\D/g,'').slice(0,6))} style={{border:0,outline:'none',padding:0,margin:0,minHeight:0,background:'none',font:'inherit',color:'inherit',width:Math.max(1,value.length)+'ch'}}/>из {total}</label>;
}
export function Side({title,badge,sub,onClose,children}:{title:string;badge?:ReactNode;sub:string;onClose:()=>void;children:ReactNode}){
 return <div className="side-r slide" role="dialog" aria-label={title} style={{width:420}} onKeyDown={e=>{if(e.key==='Escape')onClose()}}>
  <div className="hdr" style={{border:0,padding:0}}><h2 style={{margin:0,fontSize:20,display:'flex',gap:8,alignItems:'center',flexWrap:'wrap',paddingRight:34}}>{title} {badge}</h2><div className="muted" style={{fontSize:13,marginTop:6}}>{sub}</div><button className="drawer-x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div style={{display:'flex',flexDirection:'column',gap:12,paddingRight:0}}>{children}</div>
 </div>;
}
const works=(a:number,b:number,total:number)=>(a===b?(a<2?'Работает ':'Работают ')+a:'Работают '+a+'–'+b)+' из '+total;

// таблица «Состояние компонента»: сколько хостов работает → какое состояние. min=0 — правило «по доле» (половина и больше в аварии).
export function componentStates(total:number,min:number):{label:string;color:RSMColor;text?:string}[]{
 if(!total)return [];
 const floor=min||Math.floor(total/2)+1,out:{label:string;color:RSMColor;text?:string}[]=[];
 if(total>=floor)out.push({label:works(total,total,total),color:'green'});
 if(min){if(total-1>min)out.push({label:works(min+1,total-1,total),color:'yellow'});if(total>min)out.push({label:works(min,min,total),color:'yellow',text:'предупреждение · резерва нет'})}
 else if(total-1>=floor)out.push({label:works(floor,total-1,total),color:'yellow'});
 out.push({label:works(0,Math.min(total,floor-1),total),color:'red'});
 return out;
}

export function ComponentReserve({id,csrf,canWrite,onClose,onSaved,onOpenAsset,onExpired}:{id:string;csrf:string;canWrite:boolean;onClose:()=>void;onSaved:()=>void;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [d,loadError]=useLoad(()=>api.rsmComponentCard(id,{}),[id],onExpired);
 const [draft,setDraft]=useState<{rule?:'share'|'min';min?:string}>({}),[busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 if(!d)return <Side title="Резервирование" sub="" onClose={onClose}>{loadError?<Err e={loadError}/>:<p className="muted">Загрузка…</p>}</Side>;
 const c=d.component,total=d.matched,rule=draft.rule??(c.min_hosts?'min':'share'),min=draft.min??String(c.min_hosts??1),m=rule==='min'?Number(min):0;
 const bad=rule==='min'&&(m<1||m>Math.max(total,c.min_hosts??1));
 async function save(){setBusy(true);setError(null);try{await api.rsmPatchComponent(c.component_id,csrf,{revision:c.revision,min_hosts:m});onSaved()}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const color=d.state?.color??'grey';
 return <Side title="Резервирование" badge={<span className={'tag '+tag[color]}>{word[color]}</span>} sub={c.name+' · '+d.system_name+' · среда '+d.environment.name.toLowerCase()} onClose={onClose}>
  <section className="card"><h3>Правило</h3><div className="frm"><Seg label="Правило" items={[['share','По доле хостов'],['min','Минимум хостов']]} value={rule} disabled={!canWrite} onChange={r=>setDraft({...draft,rule:r})}/>
   {rule==='min'?<div><div className="lbl">Минимум работающих хостов</div><MinInput label="Минимум работающих хостов" value={min} total={total} disabled={!canWrite} onChange={v=>setDraft({...draft,min:v})}/></div>:null}</div></section>
  <section className="card"><h3>Состояние компонента</h3>{total&&!bad?<div className="lst big">{componentStates(total,m).map(x=><div key={x.label}>{x.label}<b><State color={x.color} text={x.text}/></b></div>)}</div>:<p className="muted pad13">{total?'Минимум — от 1 до '+total+'.':'Хостов нет.'}</p>}</section>
  <section className="card"><h3>Хосты · {total}</h3><div className="lst big">{[...d.hosts].sort((a,b)=>a.name.localeCompare(b.name,'ru')).map(h=><div key={h.asset_uid}><button className="a" onClick={()=>onOpenAsset(h.asset_uid)}>{h.name||h.asset_uid.slice(0,8)}</button><b><State color={h.color} text={h.color==='green'?'работает':h.color==='grey'?undefined:word[h.color]+(h.reasons[0]?' · '+reasonText(h.reasons[0]):'')}/></b></div>)}</div>{total>d.hosts.length?<p className="muted pad13">{d.hosts.length} из {total}</p>:null}</section>
  <Err e={error}/>
  <Acts items={[canWrite&&{label:'Сохранить',primary:true,disabled:busy||bad,run:()=>void save()},{label:'Отмена',run:onClose}]}/>
 </Side>;
}
// «резерва нет»: есть отказ, и следующий отказ опустит компонент ниже минимума
export const noReserve=(min:number|null,st:{hosts:number;red:number}|null)=>!!min&&!!st&&st.red>0&&st.hosts-st.red===min;

const impactName:Record<Impact,string>={required:'обязательная',reserve:'резерв',info:'информационная'};
const depName=(d:RSMDependency)=>d.component_name??d.name;
type Sort='name'|'state'|'impact'|'effect'|'system';
export function SystemDependencies({card,csrf,canWrite,onOpenSystem,onComponent,onSaved,onExpired}:{card:RSMSystemCard;csrf:string;canWrite:boolean;onOpenSystem:(uid:string)=>void;onComponent:(id:string)=>void;onSaved:(note:string)=>void;onExpired:()=>void}){
 const [q,setQ]=useState(''),[open,setOpen]=useState<string|null>(null),[closed,setClosed]=useState<Set<string>>(new Set()),[sort,setSort]=useState<Sort>('effect'),[desc,setDesc]=useState(true);
 const list=card.depends_on,ql=q.trim().toLowerCase(),weight=(c:string)=>['','grey','green','yellow','red'].indexOf(c);
 const key=(d:RSMDependency)=>sort==='name'?depName(d):sort==='state'?weight(d.color):sort==='impact'?impactName[d.impact]:sort==='effect'?weight(d.effect):d.name;
 const rows=list.filter(d=>!ql||(depName(d)+' '+d.name).toLowerCase().includes(ql)).sort((x,y)=>{const a=key(x),b=key(y),r=typeof a==='number'?a-(b as number):a.localeCompare(b as string,'ru');return (desc?-r:r)||depName(x).localeCompare(depName(y),'ru')});
 const groups=[...new Set(rows.filter(d=>d.reserve_group).map(d=>d.reserve_group!))].sort((a,b)=>a.localeCompare(b,'ru')),rest=rows.filter(d=>!d.reserve_group);
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k as Sort);setDesc(k==='state'||k==='effect')}};
 const section=(id:string,title:string,note:string,items:RSMDependency[])=>items.length?[<tr key={id} className="grp"><td colSpan={5}><button className="link plain" style={{color:'inherit'}} aria-expanded={!closed.has(id)} onClick={()=>{const n=new Set(closed);if(!n.delete(id))n.add(id);setClosed(n)}}>{closed.has(id)?'▸':'▾'} <b>{title}</b></button> <span>{note}</span></td></tr>,
  ...(closed.has(id)?[]:items.map(d=><tr key={d.relation_id} className={open===d.relation_id?'sel':''} style={{cursor:'pointer'}} onClick={()=>setOpen(d.relation_id)}>
   <td><button className="a" onClick={e=>{e.stopPropagation();if(d.component_id)onComponent(d.component_id);else onOpenSystem(d.service_uid)}}>{depName(d)}</button></td><td><State color={d.color}/></td>
   <td><button className="link plain" style={{color:'inherit'}} aria-label={'Изменить зависимость '+depName(d)} onClick={()=>setOpen(d.relation_id)}>{impactName[d.impact]}</button></td><td>{d.impact==='info'?<span className="muted">не влияет</span>:d.effect?<State color={d.effect}/>:'—'}</td><td>{d.name}</td></tr>))]:[];
 const sel=list.find(d=>d.relation_id===open);
 return <div className="card-pad mk syscard-tab">
  <div className="toolbar"><input className="inp" style={{width:300}} aria-label="Компонент, система" placeholder="Компонент, система" value={q} onChange={e=>setQ(e.target.value)}/>{canWrite?<button className="btn s" onClick={()=>setOpen('new')}>+ Зависимость</button>:null}</div>
  <div className="card">{rows.length?<table><thead><tr>{([['name','Зависит от'],['state','Состояние'],['impact','Вид'],['effect','Влияние на '+card.system.name],['system','Система']] as [Sort,string][]).map(([k,l])=><Th key={k} k={k} label={l} sort={sort} desc={desc} onSort={onSort}/>)}</tr></thead>
   <tbody>{groups.flatMap(g=>{const all=list.filter(d=>d.reserve_group===g),ok=all.filter(d=>d.color!=='red').length;return section('g:'+g,g,'резервная группа · '+plural(ok,'работает','работают','работают')+' '+ok+' из '+all.length,rows.filter(d=>d.reserve_group===g))})}{section('rest','Без резерва',String(rest.length),rest)}</tbody></table>:<p className="muted pad13">{list.length?'Совпадений нет.':'Зависимостей нет.'}</p>}</div>
  {open==='new'||sel?<DependencySide key={open} card={card} dep={sel??null} csrf={csrf} canWrite={canWrite} onClose={()=>setOpen(null)} onSaved={t=>{setOpen(null);onSaved(t)}} onExpired={onExpired}/>:null}
 </div>;
}

function DependencySide({card,dep,csrf,canWrite,onClose,onSaved,onExpired}:{card:RSMSystemCard;dep:RSMDependency|null;csrf:string;canWrite:boolean;onClose:()=>void;onSaved:(note:string)=>void;onExpired:()=>void}){
 const [target,setTarget]=useState<{system:string;component?:string;name:string}|null>(null),[picking,setPicking]=useState(!dep);
 const [impact,setImpact]=useState<Impact>(dep?.impact??'required'),[group,setGroup]=useState(dep?.reserve_group??''),[fresh,setFresh]=useState(false),[min,setMin]=useState(String(dep?.reserve_min??1));
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 const others=card.depends_on.filter(d=>d.relation_id!==dep?.relation_id),groups=[...new Set(others.filter(d=>d.reserve_group).map(d=>d.reserve_group!))];
 const g=group.trim(),total=others.filter(d=>d.reserve_group===g&&g).length+1,m=Number(min),typed=fresh||!groups.length;
 const bad=impact==='reserve'&&(!g||m<1||m>total)||!dep&&!target;
 const pick=(name:string)=>{setGroup(name);const o=others.find(d=>d.reserve_group===name);if(o?.reserve_min)setMin(String(o.reserve_min))};
 async function run(p:()=>Promise<unknown>,note:string){setBusy(true);setError(null);try{await p();onSaved(note)}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 const body=impact==='reserve'?{impact,reserve_group:g,reserve_min:m}:{impact};
 const later=' — состояние пересчитается в течение 5 минут';
 const save=()=>void run(()=>dep?api.patchDependency(dep.relation_id,csrf,body):api.createRelation(csrf,{relation_type:'depends_on',from:{kind:'service',id:card.system.service_uid},to:{kind:'service',id:target!.system},...(target!.component?{to_component_id:target!.component}:{}),...body}),(dep?'Зависимость сохранена':'Зависимость добавлена')+later);
 const spare=total-m;
 const effects:[string,ReactNode][]=impact==='info'?[['Любое состояние',<span className="muted">не влияет</span>]]:impact==='required'?[['Предупреждение',<State color="yellow"/>],['Авария',<State color="red"/>]]
  :bad&&!(g&&m>=1&&m<=total)?[]:[...(spare>0?[[total===2?'Отказ одного из двух':spare===1?'Отказ 1 из '+total:'Отказ до '+spare+' из '+total,<State color="yellow"/>] as [string,ReactNode]]:[]),[total===2&&spare===1?'Отказ обоих':spare===0?(total===1?'Отказ':'Отказ любого'):'Отказ '+(spare+1)+' и больше',<State color="red"/>]];
 return <Side title={dep?depName(dep):target?.name??'Новая зависимость'} badge={dep?<span className={'tag '+tag[dep.color]}>{word[dep.color]}</span>:undefined} sub={(dep?dep.name+' · ':'')+'зависимость '+card.system.name} onClose={onClose}>
  <section className="card"><h3>Зависимость</h3><div className="frm">
   {!dep?<div><div className="lbl">Зависит от</div><button type="button" className="inp" style={{width:'100%',textAlign:'left'}} aria-expanded={picking} onClick={()=>setPicking(!picking)}>{target?.name??'Компонент, система'} ▾</button>
    {picking?<ObjectPicker first="component" kinds={['component','system']} onClose={()=>setPicking(false)} onExpired={onExpired} onPick={(o,system)=>{const sys=o.kind==='system'?o.id:system!;if(sys===card.system.service_uid){setError(new Error('Система не может зависеть от самой себя'));return}setError(null);setTarget({system:sys,component:o.kind==='component'?o.id:undefined,name:o.name});setPicking(false)}}/>:null}</div>:null}
   <div><div className="lbl">Вид</div><Seg label="Вид зависимости" items={[['required','Обязательная'],['reserve','Резерв'],['info','Информационная']]} value={impact} disabled={!canWrite} onChange={setImpact}/></div>
   {impact==='reserve'?<><div><div className="lbl">Резервная группа</div>{typed?<input className="inp" style={{width:'100%',boxSizing:'border-box'}} aria-label="Резервная группа" maxLength={128} value={group} disabled={!canWrite} onChange={e=>setGroup(e.target.value)}/>
     :<Drop variant="inp" block aria="Резервная группа" disabled={!canWrite} label={group||'Выберите группу'} value={group} options={[...new Set([...groups,...(dep?.reserve_group?[dep.reserve_group]:[])]).values()].map(x=>[x,x] as [string,string]).concat([['','Новая группа…']])} onChange={v=>{if(v)pick(v);else{setFresh(true);setGroup('')}}}/>}</div>
    <div><div className="lbl">Минимум работающих</div><MinInput label="Минимум работающих" value={min} total={total} disabled={!canWrite} onChange={setMin}/></div></>:null}</div></section>
  <section className="card"><h3>Влияние на {card.system.name}</h3>{effects.length?<div className="lst big">{effects.map(([l,v])=><div key={l}>{l}<b>{v}</b></div>)}</div>:<p className="muted pad13">{g?'Минимум — от 1 до '+total+'.':'Укажите резервную группу.'}</p>}</section>
  <Err e={error}/>
  <Acts items={[canWrite&&{label:'Сохранить',primary:true,disabled:busy||bad,run:save},{label:'Отмена',run:onClose},canWrite&&!!dep&&{label:'Удалить…',disabled:busy,run:()=>{if(window.confirm('Удалить зависимость «'+depName(dep)+'»?'))void run(()=>api.retireRelation(dep.relation_id,csrf),'Зависимость удалена'+later)}}]}/>
 </Side>;
}
