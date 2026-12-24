import {useEffect,useState,type ReactNode} from 'react';
import {SystemsScreen,ComponentsScreen} from './systems';
import {SystemCardPage,ComponentCardPage} from './cards';
import {Split,Strip} from './ui';
import {SystemWizard} from './wizard';
import {api,ApiError,errorMessage,type AssetRSM,type RSMColor,type RSMImportResult,type RSMOverview,type RSMProposal,type RSMReason,type RSMSystemDetail,type RSMUnassignedPage} from './api';

// C54.04 — РСМ в Web: системы со светофором (сначала проблемные), карточки системы и компонента, предложения правил,
// хосты вне систем, импорт CSV; блок «Входит в системы» в карточке актива. Цвет считает центр раз в 5 минут.

const colorNames:Record<RSMColor,string>={red:'Авария',yellow:'Внимание',green:'Норма',grey:'Нет данных'};
const reasonNames:Record<string,string>={HOST_MISSING:'пропал из подсети',NO_INVENTORY:'нет инвентаризации',INVENTORY_LOST:'инвентаризация старше 7 сут',INVENTORY_STALE:'инвентаризация старше суток',RECONCILIATION_CONFLICT:'расхождение сопоставления',BASELINE_OS:'ОС не по эталону',BASELINE_SOFTWARE_MISSING:'нет ПО из эталона',BASELINE_SOFTWARE_VERSION:'версия ПО не по эталону',ALARM_CRIT:'тревога: авария',ALARM_WARN:'тревога: внимание',NO_HOSTS:'нет хостов',NO_DATA:'нет данных по хостам',HOSTS_RED:'красные хосты',HOSTS_YELLOW:'жёлтые хосты',HOSTS_NO_DATA:'хосты без данных',CRITICAL_COMPONENT_RED:'критичный компонент красный',COMPONENT_RED:'компонент красный',COMPONENT_YELLOW:'компонент жёлтый',NO_COMPONENTS:'нет компонентов',ENVIRONMENT_RED:'среда красная',NONPROD_ENVIRONMENT_RED:'непрод-среда красная',ENVIRONMENT_YELLOW:'среда жёлтая',NO_ENVIRONMENTS:'нет сред',CRITICAL_SYSTEM_RED:'важная система красная',SYSTEM_RED:'система красная',SYSTEM_YELLOW:'система жёлтая',UNASSIGNED_HOSTS:'хосты вне систем',HOSTS_BELOW_MIN:'работающих хостов меньше минимума',DEPENDENCY_RED:'авария зависимости',DEPENDENCY_YELLOW:'предупреждение зависимости',RESERVE_REDUCED:'отказ в резервной группе',RESERVE_LOST:'резервная группа не работает',MORE:'и ещё'};
const time=(v:string|null)=>v?new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'}):'—';
export const reasonText=(r:RSMReason)=>(reasonNames[r.code]??r.code)+(r.name?' «'+r.name+'»':'')+(r.detail?': '+r.detail:r.count?': '+r.count:'');

export function Dot({color,label}:{color:RSMColor;label?:boolean}){return <span className={'rsm-dot rsm-'+color} title={colorNames[color]}>{label?colorNames[color]:''}</span>}
function Reasons({list,max=3}:{list:RSMReason[];max?:number}){if(!list.length)return null;return <small className="rsm-reasons">{list.slice(0,max).map(reasonText).join(' · ')}{list.length>max?' · ещё '+(list.length-max):''}</small>}

function useLoad<T>(load:()=>Promise<T>,deps:unknown[],onExpired:()=>void):[T|null,unknown,()=>void]{
 const [data,setData]=useState<T|null>(null),[error,setError]=useState<unknown>(null),[n,setN]=useState(0);
 useEffect(()=>{let live=true;setError(null);load().then(d=>{if(live)setData(d)}).catch(e=>{if(live){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}});return()=>{live=false}},[...deps,n]);
 return [data,error,()=>setN(x=>x+1)];
}
function useAct(onExpired:()=>void):[boolean,unknown,(fn:()=>Promise<unknown>,after?:()=>void)=>Promise<void>]{
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null);
 return [busy,error,async(fn,after)=>{setBusy(true);setError(null);try{await fn();after?.()}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}];
}
const Err=({e}:{e:unknown})=>e?<div className="error" role="alert">{errorMessage(e)}</div>:null;

export type Mode={kind:'wizard'}|{kind:'components'}|{kind:'list'}|{kind:'system';uid:string}|{kind:'component';id:string;from?:string}|{kind:'proposals'}|{kind:'unassigned'}|{kind:'import'};
export function RSMView({start='list',open,csrf,canWrite,onOpenAsset,onNavigate,onCrumbs,onExpired}:{start?:'list'|'components';open?:Mode;csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onNavigate:(view:string)=>void;onCrumbs:(c:string[])=>void;onExpired:()=>void}){
 const home:Mode=start==='components'?{kind:'components'}:{kind:'list'};
 const [mode,setMode0]=useState<Mode>(open??home),[v,setV]=useState(0),[note,setNote]=useState(''),[dirName,setDirName]=useState('');
 const setMode=(m:Mode)=>{if(m.kind==='list'||m.kind==='components')onCrumbs([]);else if(m.kind==='proposals')onCrumbs(['Предложения правил']);else if(m.kind==='unassigned')onCrumbs(['Хосты вне систем']);else if(m.kind==='import')onCrumbs(['Импорт привязок']);else if(m.kind==='wizard')onCrumbs(['Новая система']);setMode0(m)};
 const [overview,error]=useLoad<RSMOverview>(()=>api.rsmOverview(),[v],onExpired);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),6000);return()=>clearTimeout(t)},[note]);
 const [busy,actError,act]=useAct(onExpired);
 const actions=canWrite?<details className="actions-menu"><summary>Действия</summary><div className="popover right">
  <button className="menu-item" disabled={busy} onClick={()=>void act(async()=>{const r=await api.rsmRecompute(csrf);setNote(r.skipped?'Пересчёт уже идёт в другом процессе':'Пересчитано: хостов '+r.hosts+', узлов '+r.nodes)},()=>setV(x=>x+1))}>Пересчитать состояние сейчас</button>
  <button className="menu-item" disabled={busy} onClick={()=>void act(async()=>{const r=await api.rsmApplyRules(csrf);setNote('Правила: хостов '+r.assets+', привязано '+r.bound+', предложено '+r.proposed+(r.conflicts?', расхождений '+r.conflicts:''))},()=>setV(x=>x+1))}>Применить правила ко всем хостам</button>
  <button className="menu-item" onClick={()=>setMode({kind:'wizard'})}>Новая система…</button>
  <button className="menu-item" onClick={()=>onNavigate('services')}>Связи систем и услуги…</button>
  <button className="menu-item" onClick={()=>setMode({kind:'import'})}>Импорт привязок CSV…</button>
  <button className="menu-item" onClick={()=>onNavigate('software')}>Учёт ПО</button>
  <form className="menu-form" onSubmit={e=>{e.preventDefault();if(!dirName.trim())return;void act(()=>api.rsmCreateDirection(csrf,dirName.trim()),()=>{setDirName('');setV(x=>x+1);setNote('Направление добавлено')})}}><label>Новое направление<input value={dirName} onChange={e=>setDirName(e.target.value)} placeholder="например, Финансы"/></label><button className="button small" disabled={busy||!dirName.trim()}>Добавить</button></form>
  {overview?.directions.length?<div className="menu-form" style={{maxHeight:220,overflowY:'auto'}}><small className="muted">Направления</small>{overview.directions.map(d=><div key={d.direction_uid} style={{display:'flex',gap:8,alignItems:'center',fontSize:13}}><span style={{flex:1,minWidth:0,overflowWrap:'anywhere'}}>{d.name}</span>
   <button className="link" aria-label={'Удалить направление «'+d.name+'»'} disabled={busy} onClick={()=>{if(window.confirm('Удалить направление «'+d.name+'»?'))void act(()=>api.rsmRetireDirection(d.direction_uid,csrf),()=>{setV(x=>x+1);setNote('Направление «'+d.name+'» удалено')})}}>удалить</button></div>)}</div>:null}
 </div></details>:null;
 return <section className="rsm">
  <Err e={error}/><Err e={actError}/>{note?<p className="rsm-note" role="status">{note} <button className="link" onClick={()=>setNote('')}>скрыть</button></p>:null}
  {mode.kind==='components'?<ComponentsScreen onOpen={id=>setMode({kind:'component',id})} onOpenSystem={uid=>setMode({kind:'system',uid})} onExpired={onExpired}/>:null}
  {mode.kind==='list'?<SystemsScreen csrf={csrf} canWrite={canWrite} overview={overview} actions={actions} onOpenSystem={uid=>setMode({kind:'system',uid})} onOpenComponent={id=>setMode({kind:'component',id})} onOpenAsset={onOpenAsset} onUnassigned={()=>setMode({kind:'unassigned'})} onProposals={()=>setMode({kind:'proposals'})} onExpired={onExpired}/>:null}
  {mode.kind==='system'?<SystemCardPage uid={mode.uid} onRetired={()=>{setNote('Система выведена из эксплуатации');setV(x=>x+1);setMode({kind:'list'})}} csrf={csrf} canWrite={canWrite} directions={overview?.directions??[]} onComponent={(id,from)=>setMode({kind:'component',id,from})} onOpenAsset={onOpenAsset} onOpenSystem={uid=>setMode({kind:'system',uid})} onExpired={onExpired} onChanged={()=>setV(x=>x+1)} onUnassigned={()=>setMode({kind:'unassigned'})} onCrumbs={onCrumbs}/>:null}
  {mode.kind==='component'?<ComponentCardPage key={mode.id} id={mode.id} csrf={csrf} canWrite={canWrite} onCrumbs={onCrumbs} onOpenSystem={uid=>setMode({kind:'system',uid})} onOpenAsset={onOpenAsset} onExpired={onExpired}/>:null}
  {mode.kind==='wizard'?<SystemWizard csrf={csrf} onDone={uid=>setMode({kind:'system',uid})} onCancel={()=>setMode(home)} onExpired={onExpired}/>:null}
  {mode.kind==='proposals'||mode.kind==='unassigned'||mode.kind==='import'?<UnassignedScreen key={mode.kind} start={mode.kind} csrf={csrf} canWrite={canWrite} onOpenAsset={onOpenAsset} onExpired={onExpired} onChange={()=>setV(x=>x+1)}/>:null}
 </section>;
}

// C53.07 (макет «Хосты вне систем · предложения · импорт»): сводка как вкладки, таблица с выбором, справа — привязка
// выбранных к компоненту (с правилом по подсети для будущих хостов) или разбор предложений, ниже — импорт CSV.
function UnassignedScreen({csrf,canWrite,start,onOpenAsset,onExpired,onChange}:{csrf:string;canWrite:boolean;start:'unassigned'|'proposals'|'import';onOpenAsset:(uid:string)=>void;onExpired:()=>void;onChange:()=>void}){
 const [tab,setTab]=useState<'unassigned'|'proposals'>(start==='proposals'?'proposals':'unassigned'),[stack,setStack]=useState<(string|null)[]>([null]),[n,setN]=useState(0),[q,setQ]=useState('');
 const [page,error]=useLoad<RSMUnassignedPage>(()=>api.rsmUnassigned(stack.at(-1)??null),[stack,n],onExpired);
 const [props,perr]=useLoad<{items:RSMProposal[]}>(()=>api.rsmProposals(),[n],onExpired);
 const [systems]=useLoad<{items:{service_uid:string;name:string}[]}>(()=>api.rsmSystems({limit:500}),[],onExpired);
 const [sel,setSel]=useState<string[]>([]),[sys,setSys]=useState(''),[env,setEnv]=useState(''),[comp,setComp]=useState(''),[rule,setRule]=useState(false),[note,setNote]=useState('');
 const [detail]=useLoad<RSMSystemDetail|null>(()=>sys?api.rsmSystem(sys):Promise.resolve(null),[sys],onExpired);
 const [busy,actError,act]=useAct(onExpired);
 const done=()=>{setSel([]);setN(x=>x+1);onChange()};
 const byAsset=new Map((props?.items??[]).map(p=>[p.binding.asset_uid,p]));
 const items=(page?.items??[]).filter(x=>!q||[x.name,x.ip,x.os??'',x.site].some(v=>v&&v.toLowerCase().includes(q.toLowerCase())));
 const envs=detail?.environments??[],comps=envs.find(e=>e.environment_id===env)?.components??[];
 const chosen=items.filter(x=>sel.includes(x.asset_uid));
 const subnet=(()=>{const ips=chosen.map(x=>x.ip??'').filter(Boolean);if(!ips.length)return '';const n24=ips.map(ip=>ip.split('.').slice(0,3).join('.'));return n24.every(x=>x===n24[0])&&ips[0].split('.').length===4?n24[0]+'.0/24':''})();
 const since=(v?:string)=>{if(!v)return '—';const d=Math.floor((Date.now()-Date.parse(v))/864e5);return d<1?'< 1 дня':d+' дн'};
 const side=tab==='unassigned'?<>
  <div><h2>Привязать выбранные ({sel.length})</h2><p className="sub">Хосты станут частью компонента; цвет системы пересчитается.</p></div>
  {canWrite?<div className="form-grid">
   <label>Система<select value={sys} onChange={e=>{setSys(e.target.value);setEnv('');setComp('')}}><option value="">выберите…</option>{(systems?.items??[]).map(x=><option key={x.service_uid} value={x.service_uid}>{x.name}</option>)}</select></label>
   <label>Среда<select value={env} disabled={!envs.length} onChange={e=>{setEnv(e.target.value);setComp('')}}><option value="">выберите…</option>{envs.map(e=><option key={e.environment_id} value={e.environment_id}>{e.name}</option>)}</select></label>
   <label>Компонент<select value={comp} disabled={!comps.length} onChange={e=>setComp(e.target.value)}><option value="">выберите…</option>{comps.map(c=><option key={c.component_id} value={c.component_id}>{c.name}</option>)}</select></label>
   <label className="inline-check"><input type="checkbox" checked={rule} disabled={!subnet} onChange={e=>setRule(e.target.checked)}/> Создать правило «подсеть {subnet||'…'}» для будущих хостов (предлагать)</label>
   <div className="form-row"><button className="button primary-sm" disabled={busy||!comp||!sel.length} onClick={()=>void act(async()=>{const r=await api.rsmBind(comp,csrf,sel);if(rule&&subnet)await api.rsmCreateRule(comp,csrf,{kind:'subnet',pattern:subnet,mode:'propose'});setNote('Привязано: '+r.bound+(r.existing?', уже были: '+r.existing:'')+(rule&&subnet?'; правило по подсети '+subnet+' создано':''));setRule(false)},done)}>Привязать</button>
    {sel.some(u=>byAsset.has(u))?<button className="button" disabled={busy} onClick={()=>void act(async()=>{for(const u of sel){const p=byAsset.get(u);if(p)await api.rsmConfirm(p.binding.binding_id,csrf)}},done)}>Подтвердить предложения</button>:null}</div>
   {!sel.length?<p className="muted">Отметьте хосты в таблице.</p>:null}</div>:<p className="muted">Привязка доступна оператору и администратору.</p>}
  <hr className="sep"/><Import csrf={csrf} canWrite={canWrite} onExpired={onExpired} compact/>
 </>:<>
  <div><h2>Предложения правил</h2><p className="sub">Хосты, подошедшие под правила «предлагать», и расхождения правил «привязывать сразу».</p></div>
  {canWrite&&sel.length?<div className="form-row"><button className="button primary-sm" disabled={busy} onClick={()=>void act(async()=>{for(const id of sel)await api.rsmConfirm(id,csrf)},done)}>Подтвердить ({sel.length})</button><button className="button" disabled={busy} onClick={()=>void act(async()=>{for(const id of sel)await api.rsmReject(id,csrf)},done)}>Отклонить</button></div>:<p className="muted">Отметьте предложения в таблице.</p>}
  <p className="muted">Отклонённую пару правило больше не предлагает.</p>
  <hr className="sep"/><Import csrf={csrf} canWrite={canWrite} onExpired={onExpired} compact/>
 </>;
 const allIds=tab==='unassigned'?items.map(x=>x.asset_uid):(props?.items??[]).map(p=>p.binding.binding_id);
 return <>
  <div className="screen-head"><h1>Хосты вне систем</h1></div>
  <Strip label="Хосты вне систем" items={[{key:'u',n:page?page.total:null,label:'хостов вне систем',tone:'warn',active:tab==='unassigned',onClick:()=>{setTab('unassigned');setSel([])}},{key:'p',n:props?props.items.length:null,label:'предложений правил',active:tab==='proposals',onClick:()=>{setTab('proposals');setSel([])}}]}/>
  <Split wide side={side}>
   <Err e={error}/><Err e={perr}/><Err e={actError}/>{note?<div className="notice" role="status">{note}</div>:null}
   {tab==='unassigned'?<>
    <div className="systems-toolbar"><input className="toolbar-search" aria-label="Фильтр хостов" placeholder="Имя, IP, ОС, площадка" value={q} onChange={e=>setQ(e.target.value)}/></div>
    {page&&page.items.length===0?<div className="empty"><span>✓</span><h3>Все хосты в системах</h3></div>:
    <div className="panel table-scroll"><table className="panel-table"><thead><tr>{canWrite?<th><input type="checkbox" aria-label="Выбрать все" checked={!!allIds.length&&sel.length===allIds.length} onChange={e=>setSel(e.target.checked?allIds:[])}/></th>:null}<th>Хост</th><th>IP</th><th>ОС</th><th>Площадка</th><th>Предложено правилом</th><th className="num">Вне систем</th></tr></thead><tbody>
     {items.map(x=>{const p=byAsset.get(x.asset_uid);return <tr key={x.asset_uid} className={sel.includes(x.asset_uid)?'selected':''}>{canWrite?<td><input type="checkbox" aria-label={'Выбрать '+(x.name||x.asset_uid)} checked={sel.includes(x.asset_uid)} onChange={e=>setSel(s=>e.target.checked?[...s,x.asset_uid]:s.filter(y=>y!==x.asset_uid))}/></td>:null}
      <td><button className="link plain mono" onClick={()=>onOpenAsset(x.asset_uid)}>{x.name||x.asset_uid.slice(0,8)}</button></td><td className="mono">{x.ip||'—'}</td><td>{x.os??<span className="muted">—</span>}</td><td>{x.site||'—'}</td>
      <td>{p?<span className="pill pill-blue">{p.component_name} · {p.system_name} / {p.environment_name.toLowerCase()}</span>:<span className="muted">нет предложения</span>}</td><td className="num">{since(x.since)}</td></tr>})}
    </tbody></table></div>}
    <div className="pager"><small className="muted">Предложения появляются, когда хост подходит под правило компонента в режиме «предлагать». Режим «автоматически» привязывает сам.</small><div><button className="button small" disabled={stack.length===1} onClick={()=>setStack(stack.slice(0,-1))}>← Назад</button><button className="button small" disabled={!page?.next_cursor} onClick={()=>setStack([...stack,page!.next_cursor])}>Далее →</button></div></div>
   </>:<>
    {props&&props.items.length===0?<div className="empty"><span>✓</span><h3>Разбирать нечего</h3><p>Хосты, попавшие под правила с режимом «предлагать», и расхождения правил появятся здесь.</p></div>:
    <div className="panel table-scroll"><table className="panel-table"><thead><tr>{canWrite?<th><input type="checkbox" aria-label="Выбрать все" checked={!!allIds.length&&sel.length===allIds.length} onChange={e=>setSel(e.target.checked?allIds:[])}/></th>:null}<th>Хост</th><th>Назначение</th><th>Дата</th>{canWrite?<th/>:null}</tr></thead><tbody>{(props?.items??[]).map(p=><tr key={p.binding.binding_id} className={sel.includes(p.binding.binding_id)?'selected':''}>
     {canWrite?<td><input type="checkbox" aria-label={'Выбрать '+(p.asset_name||p.binding.asset_uid)} checked={sel.includes(p.binding.binding_id)} onChange={e=>setSel(s=>e.target.checked?[...s,p.binding.binding_id]:s.filter(y=>y!==p.binding.binding_id))}/></td>:null}
     <td><button className="link plain mono" onClick={()=>onOpenAsset(p.binding.asset_uid)}>{p.asset_name||p.binding.asset_uid.slice(0,8)}</button></td><td>{p.system_name} / {p.environment_name} / <b>{p.component_name}</b></td><td>{time(p.binding.valid_from)}</td>
     {canWrite?<td className="actions"><button className="button small" disabled={busy} onClick={()=>void act(()=>api.rsmConfirm(p.binding.binding_id,csrf),done)}>Подтвердить</button><button className="link" disabled={busy} onClick={()=>void act(()=>api.rsmReject(p.binding.binding_id,csrf),done)}>Отклонить</button></td>:null}</tr>)}</tbody></table></div>}
   </>}
  </Split></>;
}

const importStatus:Record<string,string>={bound:'привязан',existing:'уже был',will_bind:'будет привязан',system_not_found:'нет такой системы',host_not_found:'хост не найден',host_ambiguous:'имя у нескольких хостов',invalid:'ошибка в строке'};
function Import({csrf,canWrite,onExpired,compact}:{csrf:string;canWrite:boolean;onExpired:()=>void;compact?:boolean}){
 const [text,setText]=useState(''),[result,setResult]=useState<RSMImportResult|null>(null);
 const [busy,error,act]=useAct(onExpired);
 const sample='surveyscan-rsm-bindings;1\nsystem;environment;component;host\n1С:ERP;Прод;Сервер приложений;msk1-app-*\n1С:ERP;Прод;СУБД;10.20.0.15';
 const run=(dry:boolean)=>void act(async()=>setResult(await api.rsmImport(csrf,text,dry)));
 return <div className={compact?'rsm-import compact':'table-panel'}><div className="table-toolbar"><h2>Импорт привязок CSV</h2></div>
  <p className="panel-note">Формат: первая строка <span className="mono">surveyscan-rsm-bindings;1</span>, затем заголовок <span className="mono">system;environment;component;host</span>. Хост — UID, IP, имя или маска имени (<span className="mono">*</span>, <span className="mono">?</span>). Система должна существовать; среда и компонент создаются. Excel — «Сохранить как CSV (разделитель — точка с запятой)». Сначала проверка — она ничего не меняет.</p>
  <Err e={error}/>
  <label className="dropzone" onDragOver={e=>e.preventDefault()} onDrop={e=>{e.preventDefault();const f=e.dataTransfer.files?.[0];if(f)void f.text().then(t=>{setText(t);setResult(null)})}}><span>Перетащите файл CSV сюда или <u>выберите файл</u></span><input className="visually-hidden" aria-label="Файл CSV" type="file" accept=".csv,text/csv" onChange={e=>{const f=e.target.files?.[0];if(f)void f.text().then(t=>{setText(t);setResult(null)})}}/></label>
  <details className="cmds" open={!!text}><summary>Содержимое (можно вставить текстом)</summary><textarea className="mono" rows={6} value={text} onChange={e=>{setText(e.target.value);setResult(null)}} placeholder={sample} aria-label="Содержимое CSV"/></details>
  {canWrite?<div className="rsm-actions"><button className="button small" disabled={busy||!text.trim()} onClick={()=>run(true)}>Проверить</button><button className="button small secondary" disabled={busy||!result?.dry_run} onClick={()=>{if(window.confirm('Применить импорт? Изменения попадут в историю и аудит.'))run(false)}}>Применить</button></div>:<p className="muted">Импорт доступен оператору и администратору.</p>}
  {result?<><p className="panel-note">{result.dry_run?'Проверка (ничего не изменено): ':'Применено: '}{Object.entries(result.counts).map(([k,v])=>(importStatus[k]??k)+' — '+v).join(' · ')}</p>
   <div className="table-scroll"><table><thead><tr><th>Строка</th><th>Система / среда / компонент</th><th>Хост</th><th>Итог</th></tr></thead><tbody>{result.rows.map(r=><tr key={r.line} className={['system_not_found','host_not_found','host_ambiguous','invalid'].includes(r.status)?'rsm-row-bad':''}>
    <td>{r.line}</td><td>{r.system} / {r.environment} / {r.component}{r.creates.length?<small className="muted"> · создаст: {r.creates.map(c=>c==='environment'?'среду':'компонент').join(', ')}</small>:null}</td><td className="mono">{r.host}{r.asset_uids.length>1?<small> · хостов: {r.asset_uids.length}</small>:null}</td><td>{importStatus[r.status]??r.status}{r.detail?<small> · {r.detail}</small>:null}</td></tr>)}</tbody></table></div></>:null}
 </div>;
}

// Блок карточки актива: состояние хоста и системы, в которые он входит.
export function AssetRSMBlock({asset,onExpired}:{asset:string;onExpired:()=>void}):ReactNode{
 const [data,error]=useLoad<AssetRSM>(()=>api.assetRSM(asset),[asset],onExpired);
 if(error)return <Err e={error}/>;
 if(!data)return null;
 return <div className="rsm-asset"><h3>Входит в системы</h3>
  {data.state?<p><Dot color={data.state.color} label/> <Reasons list={data.state.reasons} max={6}/></p>:null}
  {data.bindings.length===0?<p className="muted">Хост не привязан ни к одной системе — он в очереди «Вне систем».</p>:
  <ul>{data.bindings.map(b=><li key={b.binding.binding_id}><strong>{b.system_name}</strong> / {b.environment_name} / {b.component_name}{b.binding.status==='proposed'?<span className="badge state-pending"><i/>предложено правилом</span>:b.binding.is_primary?<small className="muted"> · основная</small>:<small className="muted"> · общий хост</small>}</li>)}</ul>}
 </div>;
}
