import {useEffect,useRef,useState} from 'react';
import {api,ApiError,errorMessage,type Label,type RegistryHost,type RSMEnvKind,type RSMOverview} from './api';
import {classRuleOptions,useLoad} from './ui';
import {Cb,Drop,Th,n} from './mk';
import {envNames} from './compose';

// Макеты 65–66 (№49): мастер «Новая система» — описание → хосты → ответственные → среды и компоненты (необязательно).
// Хосты подбираются по условиям (имя, метка, вид и ОС — подходит любое); «Новые хосты по условию — в систему сами»
// заводит те же условия правилами, снятые хосты правила не вернут. Хост живёт в компоненте, поэтому без своих
// компонентов создаётся «Основной» в продуктиве.
const DRAFT='takt.system-wizard.v2';
const LIMIT=500;
const critNames:[string,string][]=[['critical','критичная'],['high','высокая'],['medium','средняя'],['low','низкая']];
const ruleKinds:[string,string][]=[['','вручную'],['hostname_glob','маска имени'],['subnet','подсеть'],['software','установлено ПО'],['asset_class','класс актива']];
const envKinds:RSMEnvKind[]=['prod','test','dev','stage','dr'];
const MAIN='Основной';
type Comp={name:string;env:RSMEnvKind;role:string;critical:boolean;ruleKind:string;rule:string;mode:'propose'|'auto'};
type Draft={step:number;name:string;dir:string;crit:string;term:string;label:string;cls:string;auto:boolean;over:Record<string,boolean>;owner:string;team:string;envs:RSMEnvKind[];comps:Comp[];into:string};
const blank:Draft={step:0,name:'',dir:'',crit:'high',term:'',label:'',cls:'',auto:true,over:{},owner:'',team:'',envs:['prod'],comps:[],into:''};
function loadDraft():Draft{try{return {...blank,...JSON.parse(localStorage.getItem(DRAFT)??'{}') as Partial<Draft>}}catch{return blank}}
const steps:[string,string][]=[['Описание','имя, направление, критичность'],['Хосты','подобрать сразу'],['Ответственные','владелец и группа'],['Среды и компоненты','необязательно']];
const nameOk=(t:string)=>/^[a-z0-9._-]+$/i.test(t); // как в правиле «по имени» на сервере
const hostName=(h:RegistryHost)=>h.name||h.ip||h.asset_uid.slice(0,8);
const ipKey=(ip:string)=>ip.split('.').map(p=>p.padStart(3,'0')).join('.');

type Found={h:RegistryHost;why:string[]};
async function findHosts(term:string,label:string,labelName:string,cls:string):Promise<{list:Found[];cut:boolean}>{
 const [kind,os]=cls.split('/'),clsName=classRuleOptions.find(o=>o[0]===cls)?.[1]??cls,t=term.toLowerCase();
 const pages=await Promise.all([
  term?api.hosts({q:term,limit:LIMIT}).then(p=>({p,why:'имя «'+term+'»',items:p.items.filter(h=>h.name.toLowerCase().includes(t))})):null, // поиск идёт и по IP, и по ОС — оставляем только имя
  label?api.hosts({label,limit:LIMIT}).then(p=>({p,why:'метка «'+labelName+'»',items:p.items})):null,
  cls?api.hosts({class:kind,...(os?{os_family:os}:{}),limit:LIMIT}).then(p=>({p,why:clsName,items:p.items})):null]);
 const m=new Map<string,Found>();let cut=false;
 for(const x of pages)if(x){cut||=x.p.total>x.p.items.length;for(const h of x.items){const f=m.get(h.asset_uid);if(f)f.why.push(x.why);else m.set(h.asset_uid,{h,why:[x.why]})}}
 return {list:[...m.values()],cut};
}

export function SystemWizard({csrf,onDone,onCancel,onExpired}:{csrf:string;onDone:(uid:string)=>void;onCancel:()=>void;onExpired:()=>void}){
 const [d,setD]=useState<Draft>(loadDraft),[saved,setSaved]=useState(false);
 const set=(p:Partial<Draft>)=>{setD(x=>({...x,...p}));setSaved(false)};
 const {step}=d,name=d.name.trim(),term=d.term.trim(),named=d.comps.filter(c=>c.name.trim());
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[log,setLog]=useState<string[]>([]),[created,setCreated]=useState(''),[applied,setApplied]=useState('');
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 const [ov]=useLoad<RSMOverview>(()=>api.rsmOverview(),[],onExpired);
 const [subjects]=useLoad(()=>api.subjects(),[],onExpired);
 const [labels]=useLoad(()=>api.labels(),[],onExpired);
 const active=(subjects?.items??[]).filter(s=>s.active),people=active.filter(s=>s.kind==='person'),groups=[...active.filter(s=>s.kind==='team'),...people];
 const userLabels:Label[]=(labels?.items??[]).filter(l=>l.kind==='user'),labelName=userLabels.find(l=>l.label_id===d.label)?.name??'';
 const [newDirs,setNewDirs]=useState<{direction_uid:string;name:string}[]>([]),[newDir,setNewDir]=useState<string|null>(null);
 const known=ov?.directions??[],dirs=[...known,...newDirs.filter(x=>!known.some(k=>k.direction_uid===x.direction_uid))],dirName=dirs.find(x=>x.direction_uid===d.dir)?.name??'';
 async function addDir(){const nm=(newDir??'').trim();if(!nm)return;setBusy(true);setError(null);try{const x=await api.rsmCreateDirection(csrf,nm);setNewDirs(v=>[...v,x]);set({dir:x.direction_uid});setNewDir(null)}catch(e){fail(e)}finally{setBusy(false)}}

 // подбор хостов
 const badTerm=!!term&&!nameOk(term),any=!!(term||d.label||d.cls)&&!badTerm;
 const key=JSON.stringify([term,d.label,labelName,d.cls]);
 const [found,setFound]=useState<{key:string;list:Found[];cut:boolean}|null>(null);
 useEffect(()=>{
  if(!any||d.label&&!labels){setFound(null);return}
  let live=true;const t=setTimeout(()=>{findHosts(term,d.label,labelName,d.cls).then(r=>{if(live){setFound({key,...r});setError(null)}}).catch(e=>{if(live)fail(e)})},300);
  return()=>{live=false;clearTimeout(t)};
 },[key,any,!labels]);
 const ready=!any||found?.key===key,list=any&&found?.key===key?found.list:[],cut=any&&!!found?.cut;
 // свободные хосты отмечены сразу, хосты других систем — нет; решение пользователя (over) важнее
 const on=(h:RegistryHost)=>d.over[h.asset_uid]??!h.system_uid;
 const picked=list.filter(x=>on(x.h)),skipped=list.filter(x=>!on(x.h));
 const [sort,setSort]=useState('name'),[desc,setDesc]=useState(false);
 const onSort=(k:string)=>{if(k===sort)setDesc(!desc);else{setSort(k);setDesc(false)}};
 const val=(h:RegistryHost)=>sort==='ip'?ipKey(h.ip):sort==='os'?h.os:hostName(h).toLowerCase();
 const rows=[...list].sort((a,b)=>val(a.h).localeCompare(val(b.h))*(desc?-1:1));
 const conds=[term&&'имя «'+term+'»',labelName&&'метка «'+labelName+'»',d.cls&&(classRuleOptions.find(o=>o[0]===d.cls)?.[1]??'')].filter(Boolean).join(', ');
 const rules=any&&d.auto?[...(term?[{kind:'hostname_glob',pattern:'*'+term.toLowerCase()+'*'}]:[]),...(d.label?[{kind:'label',pattern:d.label}]:[]),...(d.cls?[{kind:'asset_class',pattern:d.cls}]:[])]:[];

 const compsOk=d.envs.length>0&&named.every(c=>d.envs.includes(c.env)&&(!c.ruleKind||!!c.rule.trim()));
 const valid=[!!name,!badTerm&&ready&&!cut,true,compsOk],all=valid.every(Boolean);
 // компонент, куда попадут хосты: выбранный из заведённых, иначе «Основной»
 const target=named.findIndex(c=>c.name.trim()===d.into);

 // уже созданное запоминается: повтор после ошибки продолжает, а не заводит вторую систему
 const made=useRef(new Map<string,unknown>());
 async function once<T>(k:string,f:()=>Promise<T>):Promise<T>{if(!made.current.has(k))made.current.set(k,await f());return made.current.get(k) as T}
 async function create(){
  setBusy(true);setError(null);const out:string[]=[];
  try{
   const sv=await once('system',()=>api.createService(csrf,{name,criticality:d.crit})),uid=sv.service_uid;out.push('Система «'+sv.name+'» создана');
   if(d.dir||d.owner.trim()||d.team){const s=await api.rsmSystem(uid);await api.rsmPatchSystem(uid,csrf,{revision:s.system.revision,...(d.dir?{direction_uid:d.dir}:{}),...(d.owner.trim()?{business_owner:d.owner.trim()}:{}),...(d.team?{it_subject_id:d.team}:{})})}
   if(d.dir)out.push('Направление: '+(dirName||'задано'));
   const given=[d.owner.trim()&&'владелец',d.team&&'группа'].filter(Boolean); // №244: только то, что действительно задано
   out.push(given.length?'Ответственные: '+given.join(', '):'Ответственные не заданы');
   const env=(k:RSMEnvKind)=>once('env:'+k,()=>api.rsmCreateEnvironment(uid,csrf,{kind:k,name:envNames[k]}));
   if(named.length)for(const k of d.envs)await env(k);
   const ids:string[]=[];let ruleCount=0;
   for(const c of named){const nm=c.name.trim(),ck='comp:'+c.env+':'+nm,e=await env(c.env);
    const x=await once(ck,()=>api.rsmCreateComponent(e.environment_id,csrf,{name:nm,critical:c.critical}));ids.push(x.component_id);
    if(c.role.trim())await once(ck+':role:'+c.role,()=>api.rsmPatchComponent(x.component_id,csrf,{revision:x.revision,role:c.role.trim()}));
    if(c.ruleKind&&c.rule.trim()){ruleCount++;await once(ck+':'+c.ruleKind+c.rule+c.mode,()=>api.rsmCreateRule(x.component_id,csrf,{kind:c.ruleKind,pattern:c.rule.trim(),mode:c.mode}))}}
   if(named.length)out.push('Компонентов: '+named.length+', правил: '+ruleCount);
   if(picked.length||rules.length){
    const id=ids[target]??(await once('main',async()=>api.rsmCreateComponent((await env(d.envs[0]??'prod')).environment_id,csrf,{name:MAIN,critical:false}))).component_id;
    const drop=rules.length?skipped.map(x=>x.h.asset_uid):[]; // исключения — до правил, чтобы правило не успело их привязать
    if(picked.length||drop.length)await api.rsmBind(id,csrf,picked.map(x=>x.h.asset_uid),drop);
    for(const r of rules)await once('rule:'+r.kind+r.pattern,()=>api.rsmCreateRule(id,csrf,{...r,mode:'auto'}));
    out.push('Хостов: '+picked.length+(rules.length?', новые по условию ('+conds+') — сами':''));
   }
   setCreated(uid);setLog(out);try{localStorage.removeItem(DRAFT)}catch{/* нет */}
   api.rsmRecompute(csrf).catch(()=>{}); // цвет и число хостов — сразу, а не через 5 минут
  }catch(e){fail(e)}finally{setBusy(false)}
 }
 async function apply(){setBusy(true);setError(null);try{const r=await api.rsmApplyRules(csrf);setApplied('Правила применены ко всем хостам: привязано '+n(r.bound)+', предложено '+n(r.proposed)+(r.conflicts?', расхождений '+n(r.conflicts):''))}catch(e){fail(e)}finally{setBusy(false)}}

 const setComp=(i:number,p:Partial<Comp>)=>set({comps:d.comps.map((c,j)=>j===i?{...c,...p}:c)});
 const go=(i:number)=>{setError(null);set({step:i})};
 const started=made.current.has('system');
 const chip=(text:string,off:()=>void)=><span className="chip">{text}<button type="button" className="chip-x" aria-label={'Убрать условие '+text} onClick={off}>×</button></span>;
 const critSeg=<div className="seg" role="radiogroup" aria-label="Критичность">{critNames.map(([k,l])=><button key={k} type="button" role="radio" aria-checked={d.crit===k} className={d.crit===k?'on':''} disabled={started} onClick={()=>set({crit:k})}>{l}</button>)}</div>;
 const createBtn=<button className="btn p" disabled={busy||!all} onClick={()=>void create()}>{busy?'Создаём…':'Создать систему'}</button>;
 const summary=<div className="card" aria-label="Итог системы"><h3>Система</h3><div className="lst">
  <div>Название<b>{name||'—'}</b></div><div>Направление<b>{dirName||'не задано'}</b></div><div>Критичность<b>{critNames.find(c=>c[0]===d.crit)?.[1]}</b></div>
  <div>Хосты<b>{any?n(picked.length)+' · по условию '+conds:'не выбраны'}</b></div><div>Среды и компоненты<b>{named.length?named.map(c=>c.name.trim()).join(', '):'не заданы'}</b></div></div></div>;

 return <div className="mk sys-screen wz"><div className="hdr"><h1>Новая система <small>{name}</small></h1></div><div className="body"><div className="content">
  {created?<div className="card"><h3>Система создана</h3><div className="frm"><ul className="plain-list">{log.map(l=><li key={l}>{l}</li>)}</ul>{applied?<p className="ok-t" role="status">{applied}</p>:null}{error?<div className="err" role="alert">{errorMessage(error)}</div>:null}
   <div className="toolbar"><button className="btn p" onClick={()=>onDone(created)}>Открыть карточку системы</button>{named.some(c=>c.ruleKind)?<button className="btn" disabled={busy||!!applied} onClick={()=>void apply()}>Применить правила сейчас</button>:null}</div></div></div>:<>
  <div className="wz-steps">{steps.map(([a,b],i)=><button key={a} type="button" className={(i===step?'cur':i<step?'done':'')+(i===3&&step!==3?' opt':'')} aria-current={i===step?'step':undefined} disabled={busy||!valid.slice(0,i).every(Boolean)} onClick={()=>go(i)}><span className="n">{i<step?'✓':i+1}</span><span><b>{a}</b>{b}</span></button>)}</div>
  {error?<div className="err" role="alert">{errorMessage(error)}{started?' Система уже создана: исправьте и нажмите «Создать систему» ещё раз — продолжим с того же места.':''}</div>:null}

  {step===0?<div className="card"><h3>Описание</h3><div className="frm wz-form">
   <label><span className="lbl">Название</span><input className="inp" aria-label="Название" autoFocus maxLength={256} disabled={started} value={d.name} onChange={e=>set({name:e.target.value})} placeholder="например, Казначейство"/></label>
   {newDir===null?<label><span className="lbl">Направление</span><select className="inp" aria-label="Направление" value={d.dir} onChange={e=>{if(e.target.value==='+new')setNewDir('');else set({dir:e.target.value})}}><option value="">не задано</option>{dirs.map(x=><option key={x.direction_uid} value={x.direction_uid}>{x.name}</option>)}<option value="+new">+ Новое направление…</option></select></label>
    :<div><span className="lbl">Новое направление</span><div className="toolbar"><input className="inp" style={{flex:1}} autoFocus aria-label="Название направления" value={newDir} onChange={e=>setNewDir(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'){e.preventDefault();void addDir()}}} placeholder="например, Финансы"/><button className="btn" disabled={busy||!newDir.trim()} onClick={()=>void addDir()}>Создать</button><button className="a" onClick={()=>setNewDir(null)}>отмена</button></div></div>}
   <div><div className="lbl">Критичность</div>{critSeg}</div></div></div>:null}

  {step===1?<div className="card" aria-label="Хосты системы"><h3>Хосты системы<span className="r">{any?'выбрано '+n(picked.length)+' · подобрано '+n(list.length):''}</span></h3>
   <div className="toolbar" style={{padding:'10px 14px'}}><input className="inp" style={{width:320,maxWidth:'100%'}} aria-label="Имя хоста содержит" value={d.term} placeholder="Часть имени хоста, например trs" onChange={e=>set({term:e.target.value})}/>
    {term?chip('Имя содержит: '+term,()=>set({term:''})):null}{labelName?chip('Метка: '+labelName,()=>set({label:''})):null}{d.cls?chip(classRuleOptions.find(o=>o[0]===d.cls)?.[1]??'',()=>set({cls:''})):null}
    <Drop variant="chip" aria="Добавить условие" label="+ Условие" value="" options={[...userLabels.map(l=>['label:'+l.label_id,'Метка: '+l.name] as [string,string]),...classRuleOptions.map(([k,l])=>['cls:'+k,'Вид и ОС: '+l] as [string,string])]} onChange={v=>set(v.startsWith('label:')?{label:v.slice(6)}:{cls:v.slice(4)})}/>
    <label className="wz-sw"><input type="checkbox" role="switch" checked={d.auto} onChange={e=>set({auto:e.target.checked})}/>Новые хосты по условию — в систему сами</label></div>
   {badTerm?<p className="err" role="alert" style={{margin:'0 14px 10px'}}>В имени хоста — только латинские буквы, цифры, точка, дефис и подчёркивание.</p>:null}
   {cut?<p className="err" role="alert" style={{margin:'0 14px 10px'}}>Подошло больше {LIMIT} хостов, показана часть. Уточните условие или уберите его и заведите правило на шаге «Среды и компоненты».</p>:null}
   <table><thead><tr><th style={{width:34}}><Cb on={!!list.length&&!skipped.length} label="Выбрать все хосты" onChange={v=>set({over:{...d.over,...Object.fromEntries(list.map(x=>[x.h.asset_uid,v]))}})}/></th><Th k="name" label="Хост" {...{sort,desc,onSort}}/><Th k="ip" label="IP" {...{sort,desc,onSort}}/><Th k="os" label="ОС" {...{sort,desc,onSort}}/><Th label="Подобран по"/></tr></thead><tbody>
    {rows.map(({h,why})=>{const v=on(h);return <tr key={h.asset_uid} className={'click'+(v?' sel':'')} onClick={()=>set({over:{...d.over,[h.asset_uid]:!v}})}><td><Cb on={v} label={'Выбрать '+hostName(h)} onChange={x=>set({over:{...d.over,[h.asset_uid]:x}})}/></td><td>{hostName(h)}{h.system_name?<span className="muted"> · сейчас в «{h.system_name}»</span>:null}</td><td className="mono">{h.ip||'—'}</td><td>{h.os||'—'}</td><td className="muted">{why.join(', ')}</td></tr>})}
    {!rows.length?<tr className="empty-row"><td colSpan={5}>{!any?'Введите часть имени или добавьте условие. Шаг можно пропустить и добавить хосты позже.':!ready?'Подбираем…':'Под условие пока ничего не подходит'}</td></tr>:null}
   </tbody></table>
   {rules.length&&skipped.length?<p className="muted" style={{margin:0,padding:'8px 14px',fontSize:12.5}}>Снятые хосты ({n(skipped.length)}) в систему сами не попадут; добавить их можно вручную в карточке системы.</p>:null}</div>:null}

  {step===2?<div className="wz-two"><div className="card"><h3>Ответственные</h3><div className="frm">
   <label><span className="lbl">Владелец</span><input className="inp" list="wz-people" aria-label="Владелец" maxLength={256} value={d.owner} onChange={e=>set({owner:e.target.value})} placeholder="сотрудник или должность"/><datalist id="wz-people">{people.map(p=><option key={p.subject_id} value={p.name}/>)}</datalist></label>
   <label><span className="lbl">Ответственная группа</span><select className="inp" aria-label="Ответственная группа" value={d.team} onChange={e=>set({team:e.target.value})}><option value="">не задана</option>{groups.map(p=><option key={p.subject_id} value={p.subject_id}>{p.name}{p.kind==='person'?' · сотрудник':''}</option>)}</select></label>
   <div><div className="lbl">Критичность</div>{critSeg}</div></div></div>{summary}</div>:null}

  {step===3?<><div className="card"><h3>Среды</h3><div className="frm"><div className="toolbar" style={{gap:16}}>{envKinds.map(k=><label key={k} className="env-check"><input type="checkbox" checked={d.envs.includes(k)} onChange={e=>set({envs:e.target.checked?envKinds.filter(x=>x===k||d.envs.includes(x)):d.envs.filter(x=>x!==k)})}/> {envNames[k]}</label>)}</div>
    {!d.envs.length?<p className="err" role="alert">Отметьте хотя бы одну среду.</p>:null}</div></div>
   <div className="card"><h3>Компоненты<span className="r"><button className="btn" onClick={()=>set({comps:[...d.comps,{name:'',env:d.envs[0]??'prod',role:'',critical:false,ruleKind:'',rule:'',mode:'propose'}]})}>+ Компонент</button></span></h3>
    {d.comps.length?<div className="table-scroll"><table className="panel-table wizard-table"><colgroup><col style={{width:'21%'}}/><col style={{width:'14%'}}/><col style={{width:'15%'}}/><col style={{width:'8%'}}/><col/><col style={{width:'84px'}}/></colgroup><thead><tr><th>Компонент</th><th>Среда</th><th>Роль</th><th>Критичный</th><th>Правило привязки</th><th/></tr></thead><tbody>{d.comps.map((c,i)=><tr key={i}>
     <td><input aria-label="Имя компонента" value={c.name} onChange={e=>setComp(i,{name:e.target.value})} placeholder="например, База данных"/></td>
     <td><select aria-label="Среда компонента" value={c.env} onChange={e=>setComp(i,{env:e.target.value as RSMEnvKind})}>{!d.envs.includes(c.env)?<option value={c.env}>среда снята</option>:null}{d.envs.map(k=><option key={k} value={k}>{envNames[k]}</option>)}</select></td>
     <td><input aria-label="Роль" value={c.role} onChange={e=>setComp(i,{role:e.target.value})} placeholder="веб"/></td>
     <td><input type="checkbox" aria-label="Критичный" checked={c.critical} onChange={e=>setComp(i,{critical:e.target.checked})}/></td>
     <td><div className="form-row"><select aria-label="Вид правила" value={c.ruleKind} onChange={e=>setComp(i,{ruleKind:e.target.value,rule:''})}>{ruleKinds.map(([k,v])=><option key={k} value={k}>{v}</option>)}</select>{c.ruleKind?<>{c.ruleKind==='asset_class'?<select aria-label="Шаблон правила" value={c.rule} onChange={e=>setComp(i,{rule:e.target.value})}><option value="">класс…</option>{classRuleOptions.map(([k,l])=><option key={k} value={k}>{l}</option>)}</select>:<input aria-label="Шаблон правила" className="mono" value={c.rule} onChange={e=>setComp(i,{rule:e.target.value})} placeholder={c.ruleKind==='subnet'?'10.12.8.0/24':c.ruleKind==='hostname_glob'?'srv-hr-web*':'PostgreSQL'}/>}<select aria-label="Режим правила" value={c.mode} onChange={e=>setComp(i,{mode:e.target.value as Comp['mode']})}><option value="propose">предлагать</option><option value="auto">автоматически</option></select></>:null}</div></td>
     <td><button className="link" onClick={()=>set({comps:d.comps.filter((_,j)=>j!==i)})}>убрать</button></td></tr>)}</tbody></table></div>
     :<p className="muted pad13" style={{margin:0}}>Компонент — часть системы: база данных, сервер приложений, веб. Без них хосты попадут в компонент «{MAIN}», разделить можно позже.</p>}
    {picked.length||rules.length?<div className="frm"><label style={{maxWidth:360}}><span className="lbl">Хосты с шага «Хосты» — в компонент</span><select className="inp" aria-label="Хосты в компонент" value={target<0?'':d.into} onChange={e=>set({into:e.target.value})}><option value="">{MAIN} (создаётся сам)</option>{[...new Set(named.map(c=>c.name.trim()))].map(x=><option key={x} value={x}>{x}</option>)}</select></label></div>:null}</div></>:null}

  <div className="toolbar"><button className="btn" disabled={busy} onClick={()=>step?go(step-1):onCancel()}>{step?'Назад':'Отмена'}</button>
   <button className="btn" disabled={busy||!name||started} onClick={()=>{try{localStorage.setItem(DRAFT,JSON.stringify(d));setSaved(true)}catch{/* хранилище недоступно */}}}>{saved?'Черновик сохранён':'Сохранить черновик'}</button><span style={{flex:1}}/>
   {step===0?<button className="btn p" disabled={!valid[0]} onClick={()=>go(1)}>Далее · хосты</button>:step===1?<button className="btn p" disabled={!valid[1]} onClick={()=>go(2)}>Далее · ответственные</button>:step===2?<><button className="btn" disabled={busy} onClick={()=>go(3)}>Добавить среды и компоненты</button>{createBtn}</>:createBtn}</div>
  </>}
 </div></div></div>;
}
