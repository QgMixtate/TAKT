import {useState} from 'react';
import {api,ApiError,type Label,type RSMEnvKind,type RSMRule,type RSMSystemDetail} from './api';
import {Err,classRuleOptions,useLoad} from './ui';
import {Acts,Cb,Drop,n} from './mk';
import {problemsText} from './systems';

// №267 — «Состав» системы: среды и компоненты, как в каждый попадают хосты (правила или вручную), «+ Компонент» в панели
// справа, «Распределить хосты» — применить правила ко всем. «Хосты и правила» — та же настройка у готового компонента.

export const envNames:Record<RSMEnvKind,string>={prod:'Прод',dr:'DR',stage:'Предпрод',test:'Тест',dev:'Разработка',other:'Другая'};
type RuleKind='hostname_glob'|'subnet'|'software'|'asset_class'|'label';
type RuleDraft={kind:RuleKind|'';pattern:string;mode:'auto'|'propose'};
const kindName:Record<string,string>={hostname_glob:'по имени',subnet:'по подсети',software:'по установленному ПО',asset_class:'по виду и ОС',ad_ou:'по OU',label:'по метке'};
const patternOf=(r:{kind:string;pattern:string},labels:Label[]=[])=>r.kind==='label'?labels.find(l=>l.label_id===r.pattern)?.name??'метка удалена':r.kind==='asset_class'?classRuleOptions.find(x=>x[0]===r.pattern)?.[1]??r.pattern:r.pattern;
const ruleText=(r:RSMRule,labels?:Label[])=>(kindName[r.kind]??r.kind)+': '+patternOf(r,labels)+(r.mode==='propose'?' (предлагать)':'');
const applied=(r:{assets:number;bound:number;proposed:number;conflicts:number})=>'Проверено хостов: '+n(r.assets)+' · привязано '+n(r.bound)+' · предложено '+n(r.proposed)+(r.conflicts?' · подошли сразу нескольким компонентам '+n(r.conflicts):'');
const boundText=(r:{bound:number;existing:number;missing:number})=>'Привязано: '+r.bound+(r.existing?', уже были: '+r.existing:'')+(r.missing?', не найдено: '+r.missing:'');

function useRun(onExpired:()=>void):[boolean,unknown,(p:()=>Promise<void>)=>void]{
 const [busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 return [busy,err,p=>{setBusy(true);setErr(null);p().catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))}];
}

function RuleFields({v,onChange,manual,labels}:{labels:Label[];v:RuleDraft;onChange:(v:RuleDraft)=>void;manual?:boolean}){
 const kinds:[RuleDraft['kind'],string][]=[...(manual?[['','вручную — выбрать хосты'] as [RuleDraft['kind'],string]]:[]),['hostname_glob','по имени (маска)'],['asset_class','по виду и ОС'],['subnet','по подсети'],['software','по установленному ПО'],...(labels.length?[['label','по метке'] as [RuleDraft['kind'],string]]:[])];
 return <>
  <div><div className="lbl">{manual?'Как попадают хосты':'Условие'}</div><Drop variant="inp" block aria={manual?'Как попадают хосты':'Условие'} label={kinds.find(k=>k[0]===v.kind)?.[1]??''} value={v.kind} options={kinds} onChange={kind=>onChange({...v,kind,pattern:kind==='asset_class'?'server/windows':kind==='label'?labels[0].label_id:''})}/></div>
  {v.kind==='label'?<div><div className="lbl">Метка</div><Drop variant="inp" block aria="Метка" label={patternOf({kind:v.kind,pattern:v.pattern},labels)} value={v.pattern} options={labels.map(l=>[l.label_id,l.name] as [string,string])} onChange={pattern=>onChange({...v,pattern})}/></div>
   :v.kind==='asset_class'?<div><div className="lbl">Вид и ОС</div><Drop variant="inp" block aria="Вид и ОС" label={patternOf({kind:v.kind,pattern:v.pattern})} value={v.pattern} options={classRuleOptions} onChange={pattern=>onChange({...v,pattern})}/></div>
   :v.kind?<div><div className="lbl">{v.kind==='subnet'?'Подсеть':v.kind==='software'?'Название ПО (часть)':'Маска имени: * — любые символы, ? — один'}</div><input className="inp" style={{width:'100%'}} aria-label="Образец" value={v.pattern} placeholder={v.kind==='subnet'?'10.20.0.0/24':v.kind==='software'?'1С:Предприятие':'msk1-app-*'} onChange={e=>onChange({...v,pattern:e.target.value})}/></div>:null}
  {v.kind?<div><div className="lbl">Подошедшие хосты</div><div className="seg" role="radiogroup" aria-label="Подошедшие хосты">{([['auto','привязывать сами'],['propose','предлагать мне']] as ['auto'|'propose',string][]).map(([k,l])=><button key={k} type="button" role="radio" aria-checked={v.mode===k} className={v.mode===k?'on':''} onClick={()=>onChange({...v,mode:k})}>{l}</button>)}</div></div>:null}
 </>;
}

// HostPicker — хосты по имени, адресу или ОС вместо списка UID
// метки пользователя для правил «по метке»
const useLabels=(onExpired:()=>void)=>(useLoad(()=>api.labels(),[],onExpired)[0]?.items??[]).filter(l=>l.kind==='user');

function HostPicker({picked,onChange,onExpired}:{picked:Record<string,string>;onChange:(v:Record<string,string>)=>void;onExpired:()=>void}){
 const [q,setQ]=useState('');
 const [page,err]=useLoad(()=>api.hosts({q:q.trim()||undefined,limit:100}),[q.trim()],onExpired);
 const toggle=(uid:string,name:string)=>{const v={...picked};if(uid in v)delete v[uid];else v[uid]=name;onChange(v)};
 return <div><div className="lbl">Хосты{Object.keys(picked).length?' · выбрано '+Object.keys(picked).length:''}</div>
  {Object.keys(picked).length?<div className="toolbar" style={{gap:6,flexWrap:'wrap',marginBottom:8}}>{Object.entries(picked).map(([u,name])=><span key={u} className="chip on">{name}<button type="button" className="chip-x" aria-label={'Убрать '+name} onClick={()=>toggle(u,name)}>×</button></span>)}</div>:null}
  <input className="inp" style={{width:'100%'}} aria-label="Поиск хоста" placeholder="Имя, IP, ОС" value={q} onChange={e=>setQ(e.target.value)}/>
  <Err e={err}/>
  <div className="pick-list" style={{marginTop:6}}>{!page?<p className="muted">Загрузка…</p>:!page.items.length?<p className="muted">Ничего не найдено</p>:page.items.map(h=>{const name=h.name||h.ip||h.asset_uid.slice(0,8);return <div key={h.asset_uid} className="menu-item" style={{display:'flex',gap:8,alignItems:'center',cursor:'pointer'}} onClick={()=>toggle(h.asset_uid,name)}>
   <Cb on={h.asset_uid in picked} label={'Выбрать '+name} onChange={()=>toggle(h.asset_uid,name)}/><span>{name}</span><span className="muted" style={{marginLeft:'auto',fontSize:12.5}}>{h.system_name?h.system_name+' · '+h.component_name:h.ip||h.os}</span></div>})}</div>
  {page&&page.total>page.items.length?<p className="muted" style={{fontSize:12.5}}>Показаны {page.items.length} из {n(page.total)} — уточните поиск</p>:null}</div>;
}

const emptyRule:RuleDraft={kind:'hostname_glob',pattern:'',mode:'auto'};

export function SystemComposition({uid,csrf,canWrite,onComponent,onUnassigned,onSettings,onChanged,onExpired}:{uid:string;csrf:string;canWrite:boolean;onComponent:(id:string)=>void;onUnassigned:()=>void;onSettings:()=>void;onChanged:()=>void;onExpired:()=>void}){
 const [k,setK]=useState(0),[adding,setAdding]=useState<string|null>(null),[note,setNote]=useState('');
 const labels=useLabels(onExpired);
 const [d,error]=useLoad<RSMSystemDetail>(()=>api.rsmSystem(uid),[uid,k],onExpired);
 const [busy,err,run]=useRun(onExpired);
 const refresh=()=>{setK(x=>x+1);onChanged()};
 // состояние и число хостов считает центр: пересчёт запускается сразу, чтобы не ждать 5 минут
 const changed=(msg:string)=>{setAdding(null);setNote(msg);refresh();api.rsmRecompute(csrf).then(refresh).catch(()=>{})};
 const auto=!!d?.environments.some(e=>e.components.some(c=>c.rules.length));
 return <div className="mk"><div className="body"><div className="content">
  <Err e={error}/><Err e={err}/>{note?<p className="ok-t" role="status">{note}</p>:null}
  <div className="toolbar"><span className="muted" style={{flex:1}}>Компонент — роль хостов в системе. Хосты попадают в него сами по правилу при каждом сборе или добавляются вручную.</span>
   <button className="btn" onClick={onUnassigned}>Хосты вне систем</button>{canWrite?<>
   <button className="btn" onClick={onSettings}>Параметры системы</button>
   <button className="btn" disabled={busy||!auto} title={auto?'':'Сначала добавьте компоненту правило'} onClick={()=>run(async()=>{const r=await api.rsmApplyRules(csrf);changed(applied(r))})}>Распределить хосты</button>
   <button className="btn p" onClick={()=>{setNote('');setAdding('')}}>+ Компонент</button></>:null}</div>
  {!d&&!error?<p className="muted">Загрузка…</p>:null}
  {d&&!d.environments.length?<div className="card"><div className="pad13"><b>Компонентов пока нет</b><p className="muted">«+ Компонент» создаст среду (прод, тест…) и компонент и сразу наберёт в него хосты.</p></div></div>:null}
  {d?.environments.map(env=><section key={env.environment_id} className="card env-card" aria-label={'Среда '+env.name}><h3>{env.state?<span className={'hdot h-'+env.state.color}/>:null} {env.name}{env.name!==envNames[env.kind]?<small className="muted"> {envNames[env.kind].toLowerCase()}</small>:null}<span className="sp"/>{canWrite?<button className="a" onClick={()=>{setNote('');setAdding(env.environment_id)}}>+ Компонент</button>:null}</h3>
   <table className="panel-table comp-table"><thead><tr><th>Компонент</th><th>Как попадают хосты</th><th style={{textAlign:'right'}}>Хостов</th><th>Состояние</th></tr></thead><tbody>
    {!env.components.length?<tr className="empty-row"><td colSpan={4}>Компонентов нет</td></tr>:null}
    {env.components.map(c=><tr key={c.component_id} className="click" onClick={()=>onComponent(c.component_id)}>
     <td><button className="a" onClick={e=>{e.stopPropagation();onComponent(c.component_id)}}>{c.name}</button>{c.critical?<> <span className="tag m">критичный</span></>:null}</td>
     <td className="wrap">{c.rules.length?c.rules.map(r=>ruleText(r,labels)).join('; '):<span className="muted">вручную</span>}</td>
     <td className="num">{c.state?n(c.state.hosts):'—'}</td>
     <td>{c.state?<><span className={'hdot h-'+c.state.color}/> {problemsText(c.state)||(c.state.hosts?'норма':'нет хостов')}</>:<span className="muted">появится после пересчёта</span>}</td></tr>)}
   </tbody></table></section>)}
 </div></div>
 {adding!==null&&d?<NewComponent key={adding} d={d} env={adding} csrf={csrf} onClose={()=>setAdding(null)} onDone={changed} onExpired={onExpired}/>:null}</div>;
}

function NewComponent({d,env,csrf,onClose,onDone,onExpired}:{d:RSMSystemDetail;env:string;csrf:string;onClose:()=>void;onDone:(msg:string)=>void;onExpired:()=>void}){
 const labels=useLabels(onExpired);
 const kinds=(Object.keys(envNames) as RSMEnvKind[]).filter(k=>!d.environments.some(e=>e.kind===k));
 const [where,setWhere]=useState(env||d.environments[0]?.environment_id||'prod'),[name,setName]=useState(''),[critical,setCritical]=useState(false),[rule,setRule]=useState<RuleDraft>(emptyRule),[hosts,setHosts]=useState<Record<string,string>>({});
 // созданное запоминается: если правило не прошло проверку, повторное «Создать» не заводит второй компонент
 const [made,setMade]=useState<{env?:string;id?:string}>({});
 const [busy,err,run]=useRun(onExpired);
 const envs:[string,string][]=[...d.environments.map(e=>[e.environment_id,e.name] as [string,string]),...kinds.map(k=>[k,envNames[k]+' (новая среда)'] as [string,string])];
 const uids=Object.keys(hosts);
 const save=()=>run(async()=>{
  const m={...made};
  if(!m.id){
   if(!m.env)m.env=where in envNames?(await api.rsmCreateEnvironment(d.system.service_uid,csrf,{kind:where as RSMEnvKind,name:envNames[where as RSMEnvKind]})).environment_id:where;
   setMade({...m});m.id=(await api.rsmCreateComponent(m.env,csrf,{name:name.trim(),critical})).component_id;setMade({...m});
  }
  let msg='Компонент «'+name.trim()+'» создан.';
  if(rule.kind){await api.rsmCreateRule(m.id,csrf,{...rule,pattern:rule.pattern.trim()});msg+=' '+applied(await api.rsmApplyRules(csrf))}
  else if(uids.length)msg+=' '+boundText(await api.rsmBind(m.id,csrf,uids));
  onDone(msg)});
 return <div className="side-r slide" role="complementary" aria-label="Новый компонент" style={{width:460}}>
  <div className="dh"><h2>Новый компонент</h2><button className="x" aria-label="Закрыть" onClick={made.id?()=>onDone('Компонент создан без правила.'):onClose}>×</button></div>
  <div className="sub">{d.system.name}</div>
  <div className="card"><div className="frm">
   <div><div className="lbl">Название</div><input className="inp" style={{width:'100%'}} aria-label="Название компонента" autoFocus maxLength={256} disabled={!!made.id} value={name} placeholder="Например: Сервер приложений" onChange={e=>setName(e.target.value)}/></div>
   <div><div className="lbl">Среда</div><Drop variant="inp" block aria="Среда" disabled={!!made.env} label={envs.find(e=>e[0]===where)?.[1]??''} value={where} options={envs} onChange={setWhere}/></div>
   <div className="chk-line"><Cb on={critical} label="Критичный компонент" onChange={setCritical}/> Критичный: его авария красит всю систему</div>
  </div></div>
  <div className="card"><h3>Хосты</h3><div className="frm">
   <RuleFields manual labels={labels} v={rule} onChange={setRule}/>
   {rule.kind?<p className="muted" style={{margin:0,fontSize:12.5}}>Правило сразу проверит все известные хосты, а потом — каждый новый.</p>:<HostPicker picked={hosts} onChange={setHosts} onExpired={onExpired}/>}
  </div></div>
  <Err e={err}/>{made.id?<p className="muted">Компонент уже создан, осталось добавить хосты: исправьте условие и нажмите «Создать» ещё раз.</p>:null}
  <Acts items={[{label:'Создать',primary:true,disabled:busy||!name.trim()||!!rule.kind&&!rule.pattern.trim(),run:save},{label:'Отмена',run:made.id?()=>onDone('Компонент создан без правила.'):onClose}]}/>
 </div>;
}

export function ComponentHosts({id,name,csrf,onClose,onChanged,onExpired}:{id:string;name:string;csrf:string;onClose:()=>void;onChanged:()=>void;onExpired:()=>void}){
 const [k,setK]=useState(0),[rule,setRule]=useState<RuleDraft>(emptyRule),[hosts,setHosts]=useState<Record<string,string>>({}),[note,setNote]=useState('');
 const labels=useLabels(onExpired);
 const [d,error]=useLoad(()=>api.rsmComponent(id,0),[id,k],onExpired);
 const [busy,err,run]=useRun(onExpired);
 const done=(msg:string)=>{setNote(msg);setK(x=>x+1);onChanged()};
 const uids=Object.keys(hosts);
 return <div className="side-r slide" role="complementary" aria-label={'Хосты и правила: '+name} style={{width:460}}>
  <div className="dh"><h2>Хосты и правила</h2><button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{name}</div>
  <Err e={error}/><Err e={err}/>{note?<p className="ok-t" role="status">{note}</p>:null}
  <div className="card"><h3>Правила</h3><table className="panel-table"><tbody>
   {!d?<tr className="empty-row"><td>Загрузка…</td></tr>:!d.rules.length?<tr className="empty-row"><td>Правил нет: хосты добавляются только вручную</td></tr>:null}
   {d?.rules.map(r=><tr key={r.rule_id}><td className="wrap">{ruleText(r,labels)}</td><td style={{textAlign:'right'}}><button className="a" disabled={busy} aria-label={'Удалить правило '+ruleText(r,labels)} onClick={()=>{if(window.confirm('Удалить правило? Уже привязанные хосты останутся.'))run(async()=>{await api.rsmRetireRule(r.rule_id,csrf);done('Правило удалено.')})}}>Удалить</button></td></tr>)}
  </tbody></table></div>
  <div className="card"><h3>Новое правило</h3><div className="frm"><RuleFields labels={labels} v={rule} onChange={setRule}/>
   <div><button className="btn p" disabled={busy||!rule.pattern.trim()} onClick={()=>run(async()=>{await api.rsmCreateRule(id,csrf,{...rule,pattern:rule.pattern.trim()});setRule({...rule,pattern:rule.kind==='asset_class'||rule.kind==='label'?rule.pattern:''});done('Правило добавлено. '+applied(await api.rsmApplyRules(csrf)))})}>Добавить правило</button></div></div></div>
  <div className="card"><h3>Добавить вручную</h3><div className="frm"><HostPicker picked={hosts} onChange={setHosts} onExpired={onExpired}/>
   <div><button className="btn p" disabled={busy||!uids.length} onClick={()=>run(async()=>{const r=await api.rsmBind(id,csrf,uids);setHosts({});done(boundText(r))})}>Привязать{uids.length?' '+uids.length:''}</button></div></div></div>
 </div>;
}
