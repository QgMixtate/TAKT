import {FieldInput,fieldText,fieldValues,useAssetFields,withField} from './fields';
import {PlatformPanel,ago,platformProblems} from './platforms';
import {LabelChips,LabelFilter,useLabels} from './labels';
import React,{useEffect,useMemo,useState} from 'react';
import {Drop,Th} from './mk';
import {FilterBar,useFilter,useRows,type FDef,type FOpt} from './filters';
import {api,ApiError,errorMessage,type RSMColor,type RSMComposition,type RSMComponentRow,type RSMCompHost,type RSMEnvKind,type RSMNodeState,type RSMOverview,type RSMSystemPage,type RSMSystemQuery,type RSMSystemState} from './api';

// C53.02 — экран «Системы» по макету C53-mockups/6: полоса счётчиков (она же быстрые фильтры), представления,
// фильтры-чипы, группировка, выбор колонок, таблица систем (критичность, владелец, хосты, «данные актуальны»,
// проблемы) и правая панель состава выбранной системы. Все фильтры — на сервере.

export const critLabel:Record<string,string>={critical:'критичная',high:'высокая',medium:'средняя',low:'низкая',unknown:'не задана'};
const envLabel:Record<RSMEnvKind,string>={prod:'прод',dr:'DR',stage:'предпрод',test:'тест',dev:'разработка',other:'другая'};
const envTitle:Record<RSMEnvKind,string>={prod:'Прод',dr:'DR',stage:'Предпрод',test:'Тест',dev:'Разработка',other:'Другая'};
const problemLabel:[keyof RSMNodeState['problems'],string,string,string][]=[['missing','пропал','пропали','пропали'],['stale','устарел','устарели','устарели'],['no_data','без данных','без данных','без данных'],['baseline','не по эталону','не по эталону','не по эталону'],['conflict','расхождение','расхождения','расхождений'],['alarm','тревога','тревоги','тревог']];
const fmt=(n:number)=>n.toLocaleString('ru-RU');
function plural(n:number,one:string,few:string,many:string){const m10=n%10,m100=n%100;return m10===1&&m100!==11?one:m10>=2&&m10<=4&&(m100<10||m100>=20)?few:many}
export function problemsText(s:RSMNodeState|null):string{if(!s||s.computed_at.startsWith('1970'))return '';const parts=problemLabel.filter(([k])=>s.problems?.[k]).map(([k,...w])=>fmt(s.problems[k]!)+' '+plural(s.problems[k]!,...w));return parts.join(' · ')}
function useLive<T>(load:()=>Promise<T>,deps:unknown[],onExpired:()=>void):[T|null,unknown,()=>void]{
 const [data,setData]=useState<T|null>(null),[error,setError]=useState<unknown>(null),[n,setN]=useState(0);
 useEffect(()=>{let live=true;setError(null);load().then(d=>{if(live)setData(d)}).catch(e=>{if(live){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}});return()=>{live=false}},[...deps,n]);
 return [data,error,()=>setN(x=>x+1)];
}
export function CritBadge({value}:{value:string}){return <span className={'crit crit-'+value}>{critLabel[value]??value}</span>}
function Fresh({s}:{s:RSMNodeState}){if(!s.hosts||s.computed_at.startsWith('1970'))return <span className="muted">—</span>;const p=Math.round(s.fresh*100/s.hosts);return <span className="fresh"><i className={p>=95?'ok':p>=85?'warn':'bad'}><b style={{width:p+'%'}}/></i>{p}&nbsp;%</span>}

type Preset='all'|'problems'|'critical'|'no_owner';
type Filters={env:string;criticality:string[];direction:string;color:string;problems:boolean;no_owner:boolean;label:string;fields:string};
const empty:Filters={env:'',criticality:[],direction:'',color:'',problems:false,no_owner:false,label:'',fields:''};
const presets:Record<Preset,[string,Filters]>={all:['Все системы',empty],problems:['С проблемами',{...empty,problems:true}],critical:['Критичные и высокой важности',{...empty,criticality:['critical','high']}],no_owner:['Без владельца',{...empty,no_owner:true}]};
type Column='owner'|'hosts'|'fresh'|'problems';
const columnNames:Record<Column,string>={owner:'Владелец',hosts:'Хостов',fresh:'Актуальность',problems:'Проблемы'};
function savedColumns():Column[]{try{const v=JSON.parse(localStorage.getItem('takt.systems.columns')??'null');if(Array.isArray(v))return v.filter((c:string)=>c in columnNames)}catch{/* недоступно */}return ['owner','hosts','fresh','problems']}

export function SystemsScreen({csrf,canWrite,overview,actions,onOpenSystem,onOpenComponent,onOpenAsset,onUnassigned,onProposals,onExpired}:{csrf?:string;canWrite?:boolean;overview:RSMOverview|null;actions?:React.ReactNode;onOpenSystem:(uid:string)=>void;onOpenComponent:(id:string)=>void;onOpenAsset:(uid:string)=>void;onUnassigned:()=>void;onProposals:()=>void;onExpired:()=>void}){
 // итоговый макет 03: «Системы N», вкладки-счётчики, «Представление» + поиск, чипы фильтров, сортировка колонок,
 // группы по направлениям; состав выбранной системы — панелью справа поверх списка.
 const [preset,setPreset]=useState<Preset>('all'),[f,setF]=useState<Filters>(empty),[group,setGroup]=useState<'direction'|'criticality'|'label'|'none'>('direction');
 const [columns,setColumns]=useState<Column[]>(savedColumns),[menu,setMenu]=useState<''|'filter'>(''),[selected,setSelected]=useState<string|null>(null),[offset,setOffset]=useState(0);
 const [typed,setTyped]=useState(''),[q,setQ]=useState(''),[sort,setSort]=useState(''),[desc,setDesc]=useState(false);
 useEffect(()=>{const t=setTimeout(()=>{setQ(typed.trim());setOffset(0)},300);return()=>clearTimeout(t)},[typed]);
 const query:RSMSystemQuery={...f,q:q||undefined,offset,limit:500};
 const [page,error]=useLive<RSMSystemPage>(()=>api.rsmSystems(query),[JSON.stringify(query),overview?.state?.computed_at],onExpired); // после пересчёта — свежие цвета
 useEffect(()=>{if(!selected)return;const h=(e:KeyboardEvent)=>{if(e.key==='Escape')setSelected(null)};window.addEventListener('keydown',h);return()=>window.removeEventListener('keydown',h)},[selected]);
 const dirName=(uid:string|null)=>uid?overview?.directions.find(d=>d.direction_uid===uid)?.name??'Направление':'Без направления';
 const hostsOf=(s:RSMSystemState)=>s.platform?(s.platform.platform==='ad'?s.platform.computers:s.platform.hosts):s.state.hosts;
 const freshOf=(s:RSMSystemState)=>s.state.hosts?s.state.fresh/s.state.hosts:-1;
 const critRank:Record<string,number>={critical:0,high:1,medium:2,low:3,unknown:4};
 const [vmTab,setVmTab]=useState(false);const vmOut=(page?.items??[]).reduce((a,x)=>a+(x.platform&&x.platform.platform!=='ad'?x.platform.unmatched:0),0);
 const groups=useMemo(()=>{let items=(page?.items??[]).filter(x=>!vmTab||(x.platform&&x.platform.platform!=='ad'&&x.platform.unmatched>0));
  if(sort){const key=(s:RSMSystemState):string|number=>sort==='name'?s.name:sort==='crit'?critRank[s.criticality]??9:sort==='owner'?(s.business_owner??'￿'):sort==='hosts'?hostsOf(s):freshOf(s);
   items.sort((x,y)=>{const a=key(x),b=key(y);const r=typeof a==='number'&&typeof b==='number'?a-b:String(a).localeCompare(String(b),'ru');return desc?-r:r})}
  if(group==='none')return [['',items] as [string,RSMSystemState[]]];const m=new Map<string,RSMSystemState[]>();for(const s of items){const k=group==='direction'?dirName(s.direction_uid):group==='label'?(s.labels[0]?.name??'Без меток'):critLabel[s.criticality]??s.criticality;m.set(k,[...(m.get(k)??[]),s])}return [...m.entries()].sort((a,b)=>a[0]==='Без направления'?1:b[0]==='Без направления'?-1:a[0].localeCompare(b[0],'ru'))},[page,group,overview,sort,desc,vmTab]);
 const [closed,setClosed]=useState<Record<string,boolean>>({});
 const labels=useLabels(),assetFields=useAssetFields().filter(x=>x.in_filters&&x.objects.includes('system')),[fieldLabels,setFieldLabels]=useState<Record<string,string>>({});
 const set=(next:Filters)=>{setF(next);setOffset(0);setSelected(null);setPreset('all')};
 const pick=(p:Preset)=>{setVmTab(false);setPreset(p);setF(presets[p][1]);setOffset(0);setSelected(null)};
 const onSort=(k:string)=>{if(sort===k)setDesc(!desc);else{setSort(k);setDesc(k==='hosts')}};
 const c=overview?.counters;
 const tabs:[Preset,number|undefined,string][]=[['all',undefined,'Все'],['problems',c?.with_problems,'С проблемами'],['critical',c?.critical,'Критичные'],['no_owner',c?.without_owner,'Без владельца']];
 const chips:[string,()=>void][]=[];
 if(f.env)chips.push(['Среда: '+envLabel[f.env as RSMEnvKind],()=>set({...f,env:''})]);
 if(f.criticality.length)chips.push(['Критичность: '+f.criticality.map(x=>critLabel[x]).join(', '),()=>set({...f,criticality:[]})]);
 if(f.direction)chips.push(['Направление: '+(f.direction==='none'?'без направления':dirName(f.direction)),()=>set({...f,direction:''})]);
 if(f.color)chips.push(['Цвет: '+({red:'авария',yellow:'внимание',green:'норма',grey:'нет данных'} as Record<string,string>)[f.color],()=>set({...f,color:''})]);
 if(f.problems)chips.push(['Только с проблемами',()=>set({...f,problems:false})]);
 if(f.no_owner)chips.push(['Без владельца',()=>set({...f,no_owner:false})]);
 for(const [id,v] of Object.entries(fieldValues(f.fields))){const d=assetFields.find(x=>x.field_id===id);chips.push([(d?.name??'Поле удалено')+': '+fieldText(d,v,fieldLabels[id]),()=>set({...f,fields:withField(f.fields,id,undefined)})])}
 if(f.label)chips.push(['Метка: '+(labels.find(l=>l.label_id===f.label)?.name??'…'),()=>set({...f,label:''})]);
 const cols=2+columns.length;
 return <div className="mk sys-screen">
  <div className="ttl" style={{display:'flex',alignItems:'center',gap:12}}><h1>Системы <small>{c?fmt(c.systems):''}</small></h1><span style={{flex:1}}/>{overview?.proposals?<button className="a" onClick={onProposals}>{fmt(overview.proposals)} {plural(overview.proposals,'предложение','предложения','предложений')} правил →</button>:null}{actions}</div>
  <div className="kpis" role="toolbar" aria-label="Сводка систем">{tabs.map(([k,v,label])=><button key={k} className={'kpi'+(preset===k&&!vmTab?' on':'')} aria-pressed={preset===k&&!vmTab} onClick={()=>pick(k)}>{v!==undefined?<b>{fmt(v)}</b>:null}{label}</button>)}{vmOut||vmTab?<button className={'kpi m'+(vmTab?' on':'')} aria-pressed={vmTab} onClick={()=>{pick('all');setVmTab(true)}}><b>{fmt(vmOut)}</b>ВМ не в учёте</button>:null}</div>
  <div className="body"><div className="content">
   <div className="toolbar">
    <Drop aria="Представление" label={'Представление: '+(preset==='all'?'Все':presets[preset][0])} value={preset} options={(Object.keys(presets) as Preset[]).map(p=>[p,presets[p][0]] as [Preset,string])} onChange={pick}/>
    <input className="inp" style={{flex:1,width:'auto',minWidth:180}} aria-label="Поиск систем" placeholder="Система, владелец" value={typed} onChange={e=>setTyped(e.target.value)}/>
   </div>
   <div className="toolbar">
    {chips.map(([label,drop])=><span key={label} className="chip">{label} <button className="chip-x" aria-label={'Убрать фильтр '+label} onClick={drop}>×</button></span>)}
    <div className="drop"><button type="button" className="chip d" onClick={()=>setMenu(menu==='filter'?'':'filter')} aria-expanded={menu==='filter'}>+ Фильтр</button>
     {menu==='filter'?<div className="pop" role="dialog" aria-label="Фильтр систем" style={{left:0,top:'calc(100% + 4px)',width:320}}>
      <div><div className="lbl">Среда</div><select className="inp" aria-label="Среда" value={f.env} onChange={e=>set({...f,env:e.target.value})}><option value="">любая</option>{(Object.keys(envLabel) as RSMEnvKind[]).map(k=><option key={k} value={k}>{envTitle[k]}</option>)}</select></div>
      <div><div className="lbl">Критичность</div><div style={{display:'flex',flexWrap:'wrap',gap:'4px 12px'}}>{['critical','high','medium','low','unknown'].map(k=><label key={k} className="check"><input type="checkbox" checked={f.criticality.includes(k)} onChange={e=>set({...f,criticality:e.target.checked?[...f.criticality,k]:f.criticality.filter(x=>x!==k)})}/> {critLabel[k]}</label>)}</div></div>
      <div><div className="lbl">Направление</div><select className="inp" aria-label="Направление" value={f.direction} onChange={e=>set({...f,direction:e.target.value})}><option value="">любое</option><option value="none">без направления</option>{overview?.directions.map(d=><option key={d.direction_uid} value={d.direction_uid}>{d.name}</option>)}</select></div>
      <div><div className="lbl">Цвет</div><select className="inp" aria-label="Цвет" value={f.color} onChange={e=>set({...f,color:e.target.value})}><option value="">любой</option><option value="red">авария</option><option value="yellow">внимание</option><option value="grey">нет данных</option><option value="green">норма</option></select></div>
      <div><div className="lbl">Метка</div><LabelFilter value={f.label} onChange={v=>set({...f,label:v})}/></div>
      {assetFields.map(x=><div key={x.field_id}><div className="lbl">{x.name}</div><FieldInput f={x} empty="любое" value={fieldValues(f.fields)[x.field_id]??''} label={fieldLabels[x.field_id]} onChange={(v,l)=>{if(l)setFieldLabels(o=>({...o,[x.field_id]:l}));set({...f,fields:withField(f.fields,x.field_id,v||undefined)})}}/></div>)}
      <label className="check"><input type="checkbox" checked={f.no_owner} onChange={e=>set({...f,no_owner:e.target.checked})}/> Только без владельца</label>
      <div><div className="lbl">Группировать</div><select className="inp" aria-label="Группировка" value={group} onChange={e=>setGroup(e.target.value as typeof group)}><option value="direction">по направлению</option><option value="criticality">по критичности</option><option value="label">по метке</option><option value="none">без группировки</option></select></div>
      <div><div className="lbl">Колонки</div><div style={{display:'flex',flexWrap:'wrap',gap:'4px 12px'}}>{(Object.keys(columnNames) as Column[]).map(k=><label key={k} className="check"><input type="checkbox" checked={columns.includes(k)} onChange={e=>{const next=e.target.checked?[...columns,k]:columns.filter(x=>x!==k);setColumns(next);try{localStorage.setItem('takt.systems.columns',JSON.stringify(next))}catch{/* без сохранения */}}}/> {columnNames[k]}</label>)}</div></div>
      <button className="btn s" onClick={()=>setMenu('')}>Готово</button></div>:null}</div>
    {chips.length||q?<button className="a" style={{fontSize:12.5,marginLeft:4,color:'var(--muted)'}} onClick={()=>{setTyped('');set(empty)}}>Сбросить</button>:null}
   </div>
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   <div className="card">
    {page&&page.items.length===0?<div style={{padding:24}}><h3 style={{border:0,padding:0}}>Систем по фильтру нет</h3><p className="muted">Заведите систему в «Услуги и связи», затем среды и компоненты — в карточке системы или импортом.</p></div>:
    <table className="systems-table"><thead><tr><Th k="name" label="Система" sort={sort} desc={desc} onSort={onSort}/><Th k="crit" label="Критичность" sort={sort} desc={desc} onSort={onSort}/>{columns.includes('owner')?<Th k="owner" label="Владелец" sort={sort} desc={desc} onSort={onSort}/>:null}{columns.includes('hosts')?<Th k="hosts" label="Хостов" sort={sort} desc={desc} onSort={onSort} style={{textAlign:'right'}}/>:null}{columns.includes('fresh')?<Th k="fresh" label="Актуальность" sort={sort} desc={desc} onSort={onSort}/>:null}{columns.includes('problems')?<th>Проблемы</th>:null}</tr></thead>
     {groups.map(([name,items])=>{const shut=!!closed[name];return <tbody key={name||'all'}>{name?<tr className="grp click" onClick={()=>setClosed({...closed,[name]:!shut})}><td colSpan={cols}>{shut?'▸':'▾'} {name} <span>{items.length} {plural(items.length,'система','системы','систем')}</span></td></tr>:null}
      {shut?null:items.map(s=>{const pt=s.platform?platformProblems(s.platform):problemsText(s.state);return <tr key={s.service_uid} className={'click'+(selected===s.service_uid?' sel selected':'')} onClick={()=>setSelected(s.service_uid)}>
       <td><button className="row-title" onClick={e=>{e.stopPropagation();setSelected(s.service_uid)}} onDoubleClick={()=>onOpenSystem(s.service_uid)}>{s.name}</button><LabelChips labels={s.labels}/></td>
       <td><CritBadge value={s.criticality}/></td>
       {columns.includes('owner')?<td>{s.business_owner??<span className="amber-text">нет владельца</span>}</td>:null}
       {columns.includes('hosts')?<td className="num" style={{textAlign:'right'}}>{fmt(hostsOf(s))}</td>:null}
       {columns.includes('fresh')?<td>{s.platform?<span className={s.platform.complete?'muted':'problem-text'}>{ago(s.platform.last_snapshot_at)}</span>:<Fresh s={s.state}/>}</td>:null}
       {columns.includes('problems')?<td className={pt?'problem-text':'muted'}>{pt||(s.state.computed_at.startsWith('1970')?'не рассчитано':'—')}</td>:null}
      </tr>})}</tbody>})}
    </table>}
   </div>
   <div className="muted" style={{fontSize:13}}>{page&&page.items.length<(c?.systems??0)?<>Показаны {fmt(page.items.length)} из {fmt(c?.systems??0)}{JSON.stringify(f)!==JSON.stringify(empty)||preset!=='all'||vmTab?' · по фильтру':''}{q?' · по поиску':''} · </>:null}Хостов вне систем: {fmt(overview?.unassigned??0)} — <button className="a" onClick={onUnassigned}>разобрать</button>{page?.next_offset!=null?<> · <button className="a" onClick={()=>setOffset(page.next_offset!)}>следующие 500</button></>:null}{offset>0?<> · <button className="a" onClick={()=>setOffset(Math.max(0,offset-500))}>предыдущие</button></>:null}</div>
  </div></div>
  {selected?<div className="side-overlay" role="dialog" aria-label="Состав системы"><button className="side-close" aria-label="Закрыть" onClick={()=>setSelected(null)}>×</button>{page?.items.find(x=>x.service_uid===selected)?.platform?<PlatformPanel key={selected} csrf={csrf} canWrite={canWrite} system={page.items.find(x=>x.service_uid===selected)!} onOpenSystem={onOpenSystem} onOpenAsset={onOpenAsset} onExpired={onExpired}/>:<CompositionPanel key={selected+(overview?.state?.computed_at??'')} uid={selected} onOpenSystem={onOpenSystem} onOpenComponent={onOpenComponent} onOpenAsset={onOpenAsset} onExpired={onExpired}/>}</div>:null}
 </div>;
}

function shortReason(h:RSMCompHost):string{
 const r=h.reasons[0];if(!r)return h.color==='green'?'':'нет данных';
 const days=(d?:string)=>{if(!d)return '';const t=Date.parse(d);return Number.isFinite(t)?Math.max(1,Math.round((Date.now()-t)/86400000))+' дн':''};
 switch(r.code){case 'INVENTORY_STALE':case 'INVENTORY_LOST':return 'устарело '+days(r.detail);case 'NO_INVENTORY':return 'нет данных';case 'HOST_MISSING':return 'пропал из сети';case 'BASELINE_SOFTWARE_MISSING':return 'нет '+(r.detail??'ПО');case 'BASELINE_SOFTWARE_VERSION':return 'версия '+(r.detail?.split(':')[0]??'ПО');case 'BASELINE_OS':return 'ОС не по эталону';case 'RECONCILIATION_CONFLICT':return 'расхождение';case 'ALARM_CRIT':return 'авария: '+(r.detail??'');case 'ALARM_WARN':return 'внимание: '+(r.detail??'');default:return r.code}
}
const nonGreen=(s:RSMNodeState|null)=>s?s.red+s.yellow:0;
function compSummary(s:RSMNodeState|null){if(!s)return 'не рассчитано';const pt=problemsText(s);return fmt(s.hosts)+' · '+(pt||'ок')}

export function CompositionPanel({uid,onOpenSystem,onOpenComponent,onOpenAsset,onExpired}:{uid:string;onOpenSystem:(uid:string)=>void;onOpenComponent:(id:string)=>void;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const q='',[env,setEnv]=useState(''),[problems,setProblems]=useState(false),[open,setOpen]=useState<Record<string,boolean>>({});
 const [d,error]=useLive<RSMComposition>(()=>api.rsmComposition(uid,q,env,problems),[uid,q,env,problems],onExpired);
 const [allEnvs,setAllEnvs]=useState<RSMComposition['environments']>([]);
 useEffect(()=>{if(d&&!q&&!env)setAllEnvs(d.environments)},[d]);
 const isOpen=(k:string,def:boolean)=>open[k]??def;
 const toggle=(k:string,def:boolean)=>setOpen({...open,[k]:!isOpen(k,def)});
 if(error)return <aside className="composition"><div className="error" role="alert">{errorMessage(error)}</div></aside>;
 if(!d)return <aside className="composition"><p className="muted" role="status">Загрузка состава…</p></aside>;
 const sys=d.system;
 return <aside className="composition" aria-label={'Состав системы '+sys.name}>
  <div className="comp-head">
   <div className="comp-title"><h2>{sys.name}</h2><CritBadge value={sys.criticality}/><button className="link right" onClick={()=>onOpenSystem(uid)}>Карточка системы →</button></div>
   <small className="comp-meta">{sys.business_owner??'владелец не задан'}{sys.maintenance_window?' · окно '+sys.maintenance_window:''} · {fmt(d.state?.hosts??0)} {plural(d.state?.hosts??0,'хост','хоста','хостов')}{d.sites>1?' · '+d.sites+' '+plural(d.sites,'площадка','площадки','площадок'):''}</small></div>
  <div className="mk comp-tools"><div className="seg" role="group" aria-label="Среда"><button className={env===''?'on':''} aria-pressed={env===''} onClick={()=>setEnv('')}>Все среды</button>{allEnvs.map(x=><button key={x.environment_id} className={env===x.environment_id?'on':''} aria-pressed={env===x.environment_id} onClick={()=>setEnv(x.environment_id)}>{x.name.toLowerCase()}</button>)}</div>
   <Drop aria="Хосты" label={problems?'Только проблемы':'Все хосты'} value={problems?'p':'all'} options={[['all','Все хосты'],['p','Только проблемы']]} onChange={v=>setProblems(v==='p')}/></div>
  <div className="comp-tree" role="tree">
   {d.environments.length===0?<p className="muted pad">{q?'По фильтру ничего не найдено.':'Сред нет — добавьте их в карточке системы или импортом.'}</p>:null}
   {d.environments.map((e,ei)=>{const ek='e'+e.environment_id,eo=isOpen(ek,ei===0||!!q);const ng=nonGreen(e.state);return <div key={e.environment_id} role="treeitem" aria-expanded={eo}>
    <button className="tree-row env" onClick={()=>toggle(ek,ei===0||!!q)}><span className="caret">{eo?'▾':'▸'}</span><b>{e.name}</b><span className={'tree-note'+(ng?' problem-text':'')}>{fmt(e.state?.hosts??0)} {plural(e.state?.hosts??0,'хост','хоста','хостов')} · {ng?ng+' '+plural(ng,'проблема','проблемы','проблем'):'ок'}</span></button>
    {eo?e.components.map(c=>{const ck='c'+c.component_id,hasProblems=nonGreen(c.state)>0,co=isOpen(ck,hasProblems||!!q);const shownBad=c.hosts.filter(h=>h.color!=='green').length;return <div key={c.component_id} role="group">
     <button className="tree-row comp" onClick={()=>toggle(ck,hasProblems||!!q)}><span className="caret">{co?'▾':'▸'}</span><span className="tree-name" onDoubleClick={()=>onOpenComponent(c.component_id)}>{c.name}</span><span className={'tree-note'+(hasProblems?' problem-text':'')}>{compSummary(c.state)}</span></button>
     {co?<>{c.hosts.map(h=><button key={h.asset_uid} className="tree-row host" onClick={()=>onOpenAsset(h.asset_uid)}><span className={'hdot h-'+h.color}/><span className="tree-name">{h.name||h.asset_uid.slice(0,8)}{h.ip?' · '+h.ip:''}</span><span className={'tree-note'+(h.color==='green'?'':' problem-text'+(h.color==='yellow'?' amber-text':''))}>{shortReason(h)}</span></button>)}
      {c.more>0?<button className="tree-row more" onClick={()=>onOpenComponent(c.component_id)}>ещё {fmt(c.more)} {plural(c.more,'хост','хоста','хостов')}{nonGreen(c.state)<=shownBad&&!problems?' — все актуальны':''}</button>:null}
      <button className="tree-row more link-row" onClick={()=>onOpenComponent(c.component_id)}>Карточка компонента →</button></>:null}
    </div>}):null}
   </div>})}
   <button className="tree-row env" onClick={()=>toggle('deps',false)}><span className="caret">{isOpen('deps',false)?'▾':'▸'}</span><b>Зависит от</b><span className="tree-note">{d.depends_on.map(x=>x.name).join(', ')||'—'}</span></button>
   <button className="tree-row env" onClick={()=>toggle('rdeps',false)}><span className="caret">{isOpen('rdeps',false)?'▾':'▸'}</span><b>От неё зависят</b><span className="tree-note">{d.dependents.map(x=>x.name).join(', ')||'—'}</span></button>
  </div>
 </aside>;
}
export type {RSMColor};

// Раздел «Компоненты» (меню макета): компоненты всех систем, сначала проблемные, поиск по компоненту, роли, системе.
export function ComponentsScreen({onOpen,onOpenSystem,onExpired}:{onOpen:(id:string)=>void;onOpenSystem?:(uid:string)=>void;onExpired:()=>void}){
 // C53.07 (макет «Компоненты»): сводка с фильтрами, группировка по системе, эталон и отклонения, экспорт CSV.
 // Шаблон 19: представление и поиск — на сервере (счётчики сводки), «+ Фильтр» — по загруженной странице.
 const fs=useFilter('components'),q=fs.q,filter=fs.view==='all'?'':fs.view;
 const [offset,setOffset]=useState(0),[group,setGroup]=useState(true);
 useEffect(()=>setOffset(0),[q,filter]);
 const [page,error]=useLive(()=>api.rsmComponents(q,offset,filter),[q,offset,filter],onExpired);
 const c=page?.counters;const pick=(f:string)=>()=>fs.setView(filter===f||!f?'all':f);
 const base=(r:RSMComponentRow)=>[r.baseline.os?'ОС '+r.baseline.os:'',...Object.entries(r.baseline.software??{}).map(([n,v])=>n+(v?' '+v:''))].filter(Boolean).join(' · ');
 function csv(){if(!page)return;const cell=(v:string)=>'"'+v.replace(/"/g,'""')+'"';const rows=[['Компонент','Система','Среда','Роль','Критичный','Хостов','Эталон','Отклонений','Проблемы'],...cr.shown.map(r=>[r.name,r.system_name,r.environment_name,r.role??'',r.critical?'да':'нет',String(r.state?.hosts??0),base(r),String(r.state?.problems?.baseline??0),problemsText(r.state)])];
  const blob=new Blob(['\ufeff'+rows.map(x=>x.map(cell).join(';')).join('\r\n')],{type:'text/csv;charset=utf-8'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='компоненты.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}
 const defs:FDef<RSMComponentRow>[]=[{key:'system',label:'Система',get:r=>r.system_name},{key:'env',label:'Среда',get:r=>envTitle[r.environment_kind]},{key:'role',label:'Роль',get:r=>r.role??'без роли'},
  {key:'crit',label:'Критичность',get:r=>r.critical?'критичный':'обычный'},{key:'problems',label:'Проблемы',get:r=>r.state&&problemsText(r.state)?'есть':'нет'}];
 const cr=useRows(page?.items??[],{...fs,q:''},[],defs,()=>'');
 const views:FOpt[]=[['all','Все компоненты',c?.total],['critical','Критичные',c?.critical],['deviating','С отклонением от эталона',c?.deviating],['no_baseline','Без эталона',c?.no_baseline],['no_hosts','Без хостов',c?.no_hosts]];
 const rows:React.ReactNode[]=[];let last='';
 const ordered=group?[...cr.shown].sort((x,y)=>x.system_name.localeCompare(y.system_name,'ru')||x.service_uid.localeCompare(y.service_uid)):cr.shown;
 for(const r of ordered){
  if(group&&r.service_uid!==last){last=r.service_uid;const n=(page?.items??[]).filter(x=>x.service_uid===r.service_uid);rows.push(<tr key={'g'+r.service_uid} className="group-row"><td colSpan={9}><span className="caret">▾</span> <button className="link plain" onClick={()=>onOpenSystem?.(r.service_uid)}><b>{r.system_name}</b></button> <span className="muted">· {[...new Set(n.map(x=>envTitle[x.environment_kind].toLowerCase()))].join(', ')} · {n.length} {plural(n.length,'компонент','компонента','компонентов')}</span></td></tr>)}
  const st=r.state,pt=problemsText(st),dev=st?.problems?.baseline??0,b=base(r);
  rows.push(<tr key={r.component_id}><td><button className="row-title blue" onClick={()=>onOpen(r.component_id)}>{r.name}</button></td><td className="muted">{r.system_name} / {envTitle[r.environment_kind].toLowerCase()}</td><td>{r.role??<span className="muted">—</span>}</td><td>{r.critical?<span className="crit crit-high">критичный</span>:<span className="crit crit-low">обычный</span>}</td><td className="num">{fmt(st?.hosts??0)}</td><td className={b?'':'muted'}>{b||'эталон не задан'}</td><td className={'num'+(dev?' problem-text':'')}>{b?fmt(dev):'—'}</td><td>{st?<Fresh s={st}/>:<span className="muted">—</span>}</td><td className={pt?'problem-text':'muted'}>{pt||'—'}</td></tr>);
 }
 return <div className="systems-screen">
  <div className="screen-head"><h1>Компоненты</h1><span className="muted">{fmt(c?.total??0)}</span></div>
  <div className="count-strip" role="toolbar" aria-label="Сводка компонентов">{([['','компонентов',c?.total,''],['critical','критичных',c?.critical,''],['deviating','с отклонением от эталона',c?.deviating,'warn'],['no_baseline','без эталона',c?.no_baseline,'amber'],['no_hosts','без хостов',c?.no_hosts,'amber']] as [string,string,number|undefined,string][]).map(([k,l,n,tone])=><button key={k||'all'} className={'count'+((filter===k)?' active':'')+(tone&&n?' '+tone:'')} onClick={pick(k)}><b>{n===undefined?'…':fmt(n)}</b> {l}</button>)}</div>
  <div className="systems-main solo">
   <div style={{padding:'0 0 2px'}}><FilterBar fs={fs} views={views} fields={cr.fields} placeholder="Компонент, роль или система" aria="Поиск компонентов" total={cr.shown.length}
    extra={<><Drop variant="sel" aria="Группировать" label={group?'Группировать: система':'Без группировки'} value={group?'system':''} options={[['system','Группировать: система'],['','Без группировки']]} onChange={v=>setGroup(!!v)}/><button className="btn s" disabled={!page?.items.length} onClick={csv}>Экспорт CSV</button></>}/></div>
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   <div className="table-panel dense">{page&&page.items.length===0?<div className="empty"><h3>Компонентов нет</h3><p>{filter||q||fs.active()?'Нет компонентов по фильтру.':'Компоненты заводятся в карточке системы (вкладка «Состав») или импортом.'}</p></div>:
    <div className="table-scroll"><table className="systems-table"><thead><tr><th>Компонент</th><th>Система / среда</th><th>Роль</th><th>Критичность</th><th className="num">Хостов</th><th>Эталон</th><th className="num">Отклонений</th><th>Данные актуальны</th><th>Проблемы</th></tr></thead><tbody>{rows}</tbody></table></div>}</div>
   <div className="systems-footer">Показаны {fmt(cr.shown.length)} из {fmt(page?.total??0)}{page&&cr.shown.length<page.items.length?' · по фильтру':''}{page?.next_offset!=null?<> · <button className="link" onClick={()=>setOffset(page.next_offset!)}>следующие 100</button></>:null}{offset>0?<> · <button className="link" onClick={()=>setOffset(Math.max(0,offset-100))}>предыдущие</button></>:null} · клик по компоненту — карточка компонента, по системе — карточка системы</div>
  </div>
 </div>;
}
