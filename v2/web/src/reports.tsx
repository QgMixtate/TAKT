import {useEffect,useMemo,useRef,useState,type ReactNode} from 'react';
import {createPortal} from 'react-dom';
import {api,ApiError,c58,errorMessage,type NetworkMap,type ReportBlock,type ReportFileBlock,type ReportTemplate} from './api';
import {AddFilter,type FField} from './filters';
import {Drop,n,plural,seen} from './mk';
import {NetMap,useNetData} from './netmap';
import {datasets,filterDefs,tableOf,type Row,type TableData} from './report_data';
import {ReportPanel,type PanelNav} from './report_panel';
import {useLoad} from './ui';

// «Отчёты» (decisions/custom-reports.md): отчёт — название и блоки по порядку. Данные и схему собирает браузер по правам
// пользователя; Word, Excel и форму пользователя делает центр (POST /reports/files) и пишет выгрузку в аудит.

type Kind=ReportBlock['kind'];
const kindName:Record<Kind,string>={heading:'Раздел',text:'Текст',number:'Число',table:'Таблица',metrics:'Показатели',map:'Схема сети',signatures:'Подписи'};
const fresh=(kind:Kind):ReportBlock=>kind==='table'?{kind,title:'Хосты',dataset:'hosts',columns:datasets.hosts.base}:kind==='number'?{kind,title:'Хосты в аварии',dataset:'hosts',filters:{alarm:['crit']}}:kind==='metrics'?{kind,title:'Хосты по ОС',dataset:'hosts',group:'os'}:kind==='signatures'?{kind,title:'Подписи',signers:[['','']]}:{kind,title:kind==='map'?'Схема сети':'',text:''};
const starter=():ReportBlock[]=>[fresh('metrics'),fresh('table'),fresh('map'),fresh('signatures')];
type Draft={id:string;name:string;blocks:ReportBlock[]};
const PREVIEW=100;

export function ReportsScreen({nav,onCrumbs,csrf,canWrite,onExpired}:{nav:PanelNav;onCrumbs:(x:string[])=>void;csrf:string;canWrite:boolean;onExpired:()=>void}){
 const [page,error,reload]=useLoad(()=>api.reportTemplates(),[],onExpired);
 const [draft,setDraft]=useState<Draft|null>(null);
 const items=page?.items??[];
 if(draft)return <ReportPage nav={nav} onCrumbs={onCrumbs} csrf={csrf} canWrite={canWrite} template={items.find(t=>t.template_id===draft.id)??null} initial={draft} onBack={()=>{setDraft(null);reload()}} onExpired={onExpired}/>;
 return <div className="mk"><div className="screen-head"><h1>Отчёты</h1><span className="muted">{items.length}</span><span className="spacer"/>{canWrite?<button className="btn p" onClick={()=>setDraft({id:'',name:'Новый отчёт',blocks:starter()})}>+ Отчёт</button>:null}</div>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <div className="card"><table><thead><tr><th>Отчёт</th><th>Блоки</th><th>Форма Word</th><th>Изменён</th></tr></thead><tbody>
   {items.map(t=><tr key={t.template_id} className="click" onClick={()=>setDraft({id:t.template_id,name:t.name,blocks:t.blocks})}><td><button className="a">{t.name}</button></td><td>{t.blocks.map(b=>b.title||kindName[b.kind]).join(', ')}</td><td>{t.form_name??'—'}</td><td>{seen(t.updated_at)}</td></tr>)}
   {!page&&!error?<tr className="empty-row"><td colSpan={4}>Загрузка…</td></tr>:page&&!items.length?<tr className="empty-row"><td colSpan={4}>{canWrite?'Отчётов пока нет: нажмите «+ Отчёт»':'Отчётов пока нет — их создаёт администратор или оператор'}</td></tr>:null}
  </tbody></table></div></div>;
}

type Built={block:ReportBlock;table?:TableData|null;image?:string;state?:string;error?:unknown};

function ReportPage({nav,onCrumbs,csrf,canWrite,template,initial,onBack,onExpired}:{nav:PanelNav;onCrumbs:(x:string[])=>void;csrf:string;canWrite:boolean;template:ReportTemplate|null;initial:Draft;onBack:()=>void;onExpired:()=>void}){
 const [name,setName]=useState(initial.name),[blocks,setBlocks]=useState(()=>initial.blocks.map((b,i)=>({...b,key:i})));
 const [saved,setSaved]=useState(template);
 // сохранённый отчёт с числами открывается панелью
 const [live,setLive]=useState(!!initial.id&&initial.blocks.some(b=>b.kind==='number'));
 useEffect(()=>{onCrumbs(name.trim()?[name]:[]);return()=>onCrumbs([])},[name,onCrumbs]);
 const nextKey=useRef(initial.blocks.length);
 const [personal,setPersonal]=useState(false),[busy,setBusy]=useState(''),[note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[dialog,setDialog]=useState<''|'form'|'delete'|'leave'>(''),[printing,setPrinting]=useState(false);
 const [images,setImages]=useState<Record<string,string>>({}),[mapError,setMapError]=useState<unknown>(null);
 const [rows,rowErrors]=useDatasets(live?[]:blocks.map(b=>b.dataset??''),onExpired);
 const plain=blocks.map(({key:_k,...b})=>{void _k;return b});
 const dirty=!saved||name!==saved.name||JSON.stringify(plain)!==JSON.stringify(saved.blocks);
 const now=useMemo(()=>new Date(),[]);
 const valuesAt=(d:Date):Record<string,string>=>({'дата':d.toLocaleDateString('ru-RU'),'время':d.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'}),'отчёт':name}),values=valuesAt(now);
 const fill=(t:string,at?:Date)=>{const v=at?valuesAt(at):values;return t.replace(/\{\{\s*([^{}]+?)\s*\}\}/g,(m,k:string)=>v[k.toLowerCase()]??m)};
 const built:Built[]=plain.map(b=>{
  if(b.kind==='table'||b.kind==='metrics'||b.kind==='number'){const d=b.dataset??'';return {block:b,error:rowErrors[d],state:rows[d]||rowErrors[d]?'':'Загрузка…',table:rows[d]?tableOf(b,rows[d],personal):null}}
  if(b.kind==='map'){const image=images[b.site??''];return {block:b,image,error:image?null:mapError,state:image||mapError?'':'Схема строится…'}}
  return {block:b}});
 const ready=built.every(b=>!b.state&&!b.error);
 const set=(i:number,patch:Partial<ReportBlock>)=>setBlocks(bs=>bs.map((b,j)=>j===i?{...b,...patch}:b));
 const move=(i:number,d:number)=>setBlocks(bs=>{const c=[...bs],[x]=c.splice(i,1);c.splice(i+d,0,x);return c});
 const run=async(what:string,fn:()=>Promise<void>)=>{setBusy(what);setErr(null);setNote('');try{await fn()}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy('')}};
 const save=()=>run('save',async()=>{const t=await api.saveReport(csrf,saved?.template_id??'',{revision:saved?.revision,name:name.trim(),blocks:plain});setSaved(t);setName(t.name);setBlocks(bs=>t.blocks.map((b,i)=>({...b,key:bs[i].key})));setNote('Отчёт сохранён')});
 const download=(format:'docx'|'xlsx'|'form')=>run(format,async()=>{
  const {file,missing}=await api.reportFile(csrf,{format,template_id:saved?.template_id,personal:personal&&built.some(usesPersonal),title:name.trim()||'Отчёт',values,blocks:built.map(b=>fileBlock(b,fill,format))});
  const a=document.createElement('a');a.href=URL.createObjectURL(file);a.download=(name.trim()||'Отчёт').replace(/[\\/:*?"<>|]/g,'_')+(format==='xlsx'?'.xlsx':'.docx');a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  setNote(missing.length?'Файл скачан. Для меток формы нет блока с таким названием: '+missing.join(', '):'Файл скачан')});
 useEffect(()=>{if(!printing)return;const root=document.documentElement;const done=()=>{root.classList.remove('print-act');setPrinting(false)};root.classList.add('print-act');window.addEventListener('afterprint',done);window.print();const t=setTimeout(done,60000);
  return()=>{clearTimeout(t);window.removeEventListener('afterprint',done);root.classList.remove('print-act')}},[printing]);
 const hasTable=built.some(b=>b.table?.columns.length);
 const maps=blocks.some(b=>b.kind==='map')?<Maps sites={[...new Set(blocks.filter(b=>b.kind==='map').map(b=>b.site??''))]} onImage={(site,png)=>setImages(m=>m[site]===png?m:{...m,[site]:png})} onError={setMapError} onExpired={onExpired}/>:null;
 const modes=<div className="seg" role="radiogroup" aria-label="Вид">{([[true,'Панель'],[false,'Отчёт']] as [boolean,string][]).map(([v,l])=><button key={l} role="radio" aria-checked={live===v} className={live===v?'on':''} onClick={()=>setLive(v)}>{l}</button>)}</div>;
 if(live)return <><ReportPanel name={name} blocks={plain} fill={fill} images={images} modes={modes} nav={nav} onExpired={onExpired}/>{maps}</>;
 return <div className="mk rep">
  <div className="screen-head"><button className="btn" onClick={()=>dirty&&canWrite?setDialog('leave'):onBack()}>← Отчёты</button>{canWrite?<input className="inp" aria-label="Название отчёта" value={name} maxLength={128} onChange={e=>setName(e.target.value)} style={{maxWidth:420,fontWeight:600}}/>:<h1>{name}</h1>}
   {canWrite?<button className="btn p" disabled={!!busy||!dirty||!name.trim()||!blocks.length} onClick={()=>void save()}>Сохранить</button>:null}<span className="spacer"/>{modes}
   <button className="btn" disabled={!!busy||!ready} onClick={()=>void download('docx')}>Word</button>
   <button className="btn" disabled={!!busy||!ready||!hasTable} onClick={()=>void download('xlsx')}>Excel</button>
   <button className="btn" disabled={!ready} onClick={()=>setPrinting(true)}>Печать / PDF</button>
   {saved?.form_name?<button className="btn" disabled={!!busy||!ready} onClick={()=>void download('form')}>По форме</button>:null}
   {canWrite&&saved?<details className="more-menu actions-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right"><button className="menu-item" onClick={()=>setDialog('form')}>Форма Word…</button><button className="menu-item" onClick={()=>setDialog('delete')}>Удалить отчёт…</button></div></details>:null}
  </div>
  {err?<div className="error" role="alert">{errorMessage(err)}</div>:null}{note?<div className="notice" role="status">{note}</div>:null}
  <div className={canWrite?'rep-grid':''}>
   {canWrite?<div className="rep-edit" aria-label="Блоки отчёта">
    {blocks.map((b,i)=><section key={b.key} className="card rep-block" aria-label={'Блок '+(i+1)+' · '+kindName[b.kind]}>
     <div className="rep-bh"><b>{kindName[b.kind]}</b><span className="spacer"/><button className="btn s" aria-label="Выше" disabled={!i} onClick={()=>move(i,-1)}>↑</button><button className="btn s" aria-label="Ниже" disabled={i===blocks.length-1} onClick={()=>move(i,1)}>↓</button><button className="btn s" aria-label="Убрать блок" onClick={()=>setBlocks(bs=>bs.filter((_,j)=>j!==i))}>×</button></div>
     <BlockEditor b={b} rows={rows[b.dataset??'']} onChange={p=>set(i,p)} onExpired={onExpired}/></section>)}
    <Drop aria="Добавить блок" label="+ Блок" value={'' as Kind} options={(Object.keys(kindName) as Kind[]).map(k=>[k,kindName[k]])} onChange={k=>setBlocks(bs=>[...bs,{...fresh(k),key:nextKey.current++}])}/>
   </div>:null}
   <div className="rep-side"><label className="rep-check"><input type="checkbox" checked={personal} onChange={e=>setPersonal(e.target.checked)}/>Персональные данные</label>
    <article className="rep-paper" aria-label="Просмотр отчёта"><ReportBody title={name} built={built} fill={fill} limit={PREVIEW}/></article></div>
  </div>
  {maps}
  {printing?createPortal(<div id="act-print-root"><div className="act-print rep-paper"><ReportBody title={name} built={built} fill={fill}/></div></div>,document.body):null}
  {dialog==='form'&&saved?<FormDialog csrf={csrf} t={saved} blocks={plain} dirty={dirty} onClose={()=>setDialog('')} onSaved={setSaved} onExpired={onExpired}/>:null}
  {dialog==='delete'&&saved?<Ask title={'Удалить отчёт «'+saved.name+'»?'} text="Настройки блоков и форма Word удаляются. Скачанные файлы остаются." action="Удалить" onClose={()=>setDialog('')} onOk={()=>{setDialog('');void run('delete',async()=>{await api.deleteReport(csrf,saved);onBack()})}}/>:null}
  {dialog==='leave'?<Ask title="Выйти без сохранения?" text="Изменения отчёта не сохранены." action="Выйти" onClose={()=>setDialog('')} onOk={onBack}/>:null}
 </div>;
}

function Ask({title,text,action,onClose,onOk}:{title:string;text:string;action:string;onClose:()=>void;onOk:()=>void}){
 return <div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={title}><h2>{title}</h2><p>{text}</p><div className="modal-btns end"><button className="btn" onClick={onClose}>Отмена</button><button className="btn rf" onClick={onOk}>{action}</button></div></div></div>;
}

// Наборы загружаются один раз на открытый отчёт и общие для всех блоков
function useDatasets(names:string[],onExpired:()=>void):[Record<string,unknown[]>,Record<string,unknown>]{
 const [rows,setRows]=useState<Record<string,unknown[]>>({}),[errors,setErrors]=useState<Record<string,unknown>>({});const asked=useRef(new Set<string>());
 const key=[...new Set(names.filter(x=>x in datasets))].sort().join();
 useEffect(()=>{for(const k of key.split(',').filter(Boolean)){if(asked.current.has(k))continue;asked.current.add(k);
  datasets[k].load().then(r=>setRows(o=>({...o,[k]:r}))).catch(e=>{setErrors(o=>({...o,[k]:e}));if(e instanceof ApiError&&e.status===401)onExpired()})}},[key,onExpired]);
 return [rows,errors];
}

const usesPersonal=(b:Built)=>!!b.table&&!!datasets[b.block.dataset??'']?.cols.some(c=>c.personal&&(b.block.kind==='table'&&(b.block.columns??[]).includes(c.key)||b.block.group===c.key));

function fileBlock({block:b,table,image}:Built,fill:(t:string)=>string,format:string):ReportFileBlock{
 const title=fill(b.title);
 if(table)return {kind:'table',title,columns:table.columns,rows:table.rows.filter(r=>format!=='xlsx'||!r.head).map(r=>r.cells)};
 if(image)return {kind:'map',title,image:image.slice(image.indexOf(',')+1)};
 if(b.kind==='signatures')return {kind:'signatures',title,rows:(b.signers??[]).map(s=>[...s])};
 return b.kind==='heading'?{kind:'heading',title,text:title}:{kind:'text',title,text:fill(b.text??'')};
}

function ReportBody({title,built,fill,limit}:{title:string;built:Built[];fill:(t:string)=>string;limit?:number}){
 // на печати: широкие таблицы и схемы — на альбомном листе; раздел — на листе своего первого блока, текст и подписи — на текущем
 let wide=false;const sheet=built.map((x,i)=>{const y=x.block.kind==='heading'?built[i+1]??x:x;if(y.table||y.block.kind==='map')wide=(y.table?.columns.length??7)>6;return wide});
 const section=(x:Built,i:number)=>{const b=x.block,t=x.table;
  const head=b.kind==='heading'?<h2>{fill(b.title)}</h2>:b.title?<h3>{fill(b.title)}</h3>:null;
  if(x.error)return <section key={i}>{head}<p className="err">{errorMessage(x.error)}</p></section>;
  if(x.state)return <section key={i}>{head}<p className="muted">{x.state}</p></section>;
  return <section key={i}>{head}
   {t?<TableView t={t} metrics={b.kind==='metrics'} limit={limit}/>:x.image?<img src={x.image} alt={'Схема сети: '+(b.title||title)}/>:b.kind==='text'?<p style={{whiteSpace:'pre-wrap'}}>{fill(b.text??'')}</p>:
    b.kind==='signatures'?<div className="rep-signs">{(b.signers??[]).map(([role,who],k)=><div key={k}><span>{role}</span><i/><span>{who}</span></div>)}</div>:null}</section>};
 // №308: соседние блоки одной ориентации — один лист, и в просмотре, и в печати; название отчёта — на первом листе
 const sheets:number[][]=[];built.forEach((_,i)=>{if(i&&sheet[i]===sheet[i-1])sheets[sheets.length-1].push(i);else sheets.push([i])});
 return <>{(sheets.length?sheets:[[]]).map((at,k)=><div key={k} className={'rep-sheet card'+(sheet[at[0]]?' rep-wide':'')}>{k?null:<h1>{title}</h1>}{at.map(i=>section(built[i],i))}</div>)}</>;
}

function TableView({t,metrics,limit}:{t:TableData;metrics:boolean;limit?:number}){
 const shown=limit?t.rows.slice(0,limit):t.rows,top=metrics?Math.max(1,...t.rows.map(r=>Number(r.cells[1]))):1;
 const cells=(r:Row)=>r.head?<th colSpan={t.columns.length} scope="colgroup">{r.cells[0]}</th>:r.cells.map((c,i)=><td key={i} className={metrics&&i?'num':''}>{metrics&&i?<span className="rep-bar"><i style={{width:Number(c)/top*100+'%'}}/><b>{c}</b></span>:c}</td>);
 return <>{!t.columns.length?<p className="muted">Выберите столбцы</p>:!t.rows.length?<p className="muted">Записей нет</p>:<div className="rep-scroll"><table><thead><tr>{t.columns.map(c=><th key={c}>{c}</th>)}</tr></thead><tbody>{shown.map((r,i)=><tr key={i} className={r.head?'rep-group':''}>{cells(r)}</tr>)}</tbody></table></div>}
  {shown.length<t.rows.length?<p className="muted">Показаны первые {n(shown.length)} — в файле и на печати {n(t.total)} {plural(t.total,'запись','записи','записей')}</p>:null}
  {limit&&t.hidden.length?<p className="muted">Скрыто без флажка «Персональные данные»: {t.hidden.join(', ')}</p>:null}</>;
}

function BlockEditor({b,rows,onChange,onExpired}:{b:ReportBlock;rows?:unknown[];onChange:(p:Partial<ReportBlock>)=>void;onExpired:()=>void}){
 const field=(label:string,x:ReactNode)=><div className="rep-f"><span>{label}</span>{x}</div>;
 const d=datasets[b.dataset??''];
 const title=field('Название',<input className="inp" aria-label="Название блока" value={b.title} maxLength={128} onChange={e=>onChange({title:e.target.value})}/>);
 if(b.kind==='heading')return title;
 if(b.kind==='text')return <>{title}{field('Текст',<textarea className="inp" aria-label="Текст блока" rows={4} maxLength={8000} value={b.text??''} onChange={e=>onChange({text:e.target.value})}/>)}</>;
 if(b.kind==='map')return <>{title}{field('Площадка',<SiteDrop value={b.site??''} onChange={v=>onChange({site:v||undefined})} onExpired={onExpired}/>)}</>;
 if(b.kind==='signatures'){const s=b.signers??[];const put=(i:number,k:0|1,v:string)=>onChange({signers:s.map((x,j)=>j===i?(k?[x[0],v]:[v,x[1]]):x)});
  return <>{title}{s.map((x,i)=><div key={i} className="toolbar" style={{flexWrap:'nowrap'}}><input className="inp" aria-label="Должность" placeholder="Должность" value={x[0]} maxLength={128} onChange={e=>put(i,0,e.target.value)}/><input className="inp" aria-label="ФИО" placeholder="ФИО" value={x[1]} maxLength={128} onChange={e=>put(i,1,e.target.value)}/><button className="btn s" aria-label="Убрать подпись" onClick={()=>onChange({signers:s.filter((_,j)=>j!==i)})}>×</button></div>)}
   <button className="a" disabled={s.length>=20} onClick={()=>onChange({signers:[...s,['','']]})}>+ Подпись</button></>}
 const cols=d?.cols??[],opts=cols.map(c=>[c.key,c.label] as [string,string]),defs=d?filterDefs(d):[];
 const fields:FField[]=defs.map(f=>{const m=new Map<string,number>();for(const r of rows??[])for(const v of f.get(r)??[])m.set(v,(m.get(v)??0)+1);return {key:f.key,label:f.label,options:[...m].sort((x,y)=>y[1]-x[1]).slice(0,200).map(([v,c])=>[v,f.name?.(v)??v,c])}});
 const filters=b.filters??{},setF=(k:string,v:string[])=>{const next={...filters,[k]:v};if(!v.length)delete next[k];onChange({filters:next})};
 const chosen=b.columns??[];
 return <>{title}
  {field('Данные',<Drop variant="inp" block aria="Данные блока" label={d?.name??'—'} value={b.dataset??''} options={Object.entries(datasets).map(([k,x])=>[k,x.name])} onChange={k=>onChange({dataset:k,title:b.title===d?.name?datasets[k].name:b.title,columns:b.kind==='table'?datasets[k].base:undefined,filters:undefined,query:undefined,sort:undefined,desc:undefined,group:b.kind==='metrics'?datasets[k].cols[1].key:undefined})}/>)}
  {b.kind==='table'?field('Столбцы',<div className="toolbar" style={{gap:6}}>{cols.map(c=>{const on=chosen.includes(c.key);return <button key={c.key} type="button" className={'chip sm'+(on?' on':' d')} aria-pressed={on} onClick={()=>onChange({columns:on?chosen.filter(x=>x!==c.key):[...chosen,c.key]})}>{c.label}</button>})}</div>):null}
  {field('Отбор',<div className="toolbar" style={{gap:6}}><input className="inp" aria-label="Поиск в данных блока" placeholder="Поиск по строкам" value={b.query??''} maxLength={128} onChange={e=>onChange({query:e.target.value||undefined})}/>
   {Object.entries(filters).flatMap(([k,vs])=>vs.map(v=>{const f=defs.find(x=>x.key===k);return <span key={k+v} className="chip sm">{f?.label??k}: {f?.name?.(v)??v} <button type="button" className="chip-x" aria-label={'Убрать отбор «'+(f?.label??k)+'»'} onClick={()=>setF(k,vs.filter(x=>x!==v))}>×</button></span>}))}
   <AddFilter fields={fields} onPick={(k,v)=>setF(k,[...new Set([...(filters[k]??[]),v])])}/></div>)}
  {b.kind==='table'?field('Порядок',<div className="toolbar" style={{gap:6}}><Drop variant="chip" aria="Сортировка" label={'Сортировка: '+(cols.find(c=>c.key===b.sort)?.label??'первый столбец')} value={b.sort??''} options={[['','первый столбец'],...opts]} onChange={v=>onChange({sort:v||undefined})}/><button type="button" className="chip" aria-label="Направление сортировки" onClick={()=>onChange({desc:b.desc?undefined:true})}>{b.desc?'по убыванию ▼':'по возрастанию ▲'}</button></div>):null}
  {b.kind==='number'?null:field(b.kind==='metrics'?'Считать по':'Группы',<Drop variant="chip" aria="Группировка" label={cols.find(c=>c.key===b.group)?.label??'без групп'} value={b.group??''} options={b.kind==='metrics'?opts.filter(([k])=>!cols.find(c=>c.key===k)?.date):[['','без групп'],...opts]} onChange={v=>onChange({group:v||undefined})}/>)}
 </>;
}

function SiteDrop({value,onChange,onExpired}:{value:string;onChange:(v:string)=>void;onExpired:()=>void}){
 const [sites]=useLoad(()=>c58.sites(),[],onExpired);
 return <Drop variant="inp" block aria="Площадка схемы" label={value?sites?.items.find(s=>s.site_id===value)?.name??'…':'Все площадки'} value={value} options={[['','Все площадки'],...(sites?.items??[]).map(s=>[s.site_id,s.name] as [string,string])]} onChange={onChange}/>;
}

// Схема рисуется тем же NetMap, что и на экране «Схема сети» (с ручной раскладкой), и превращается в PNG.
function Maps({sites,onImage,onError,onExpired}:{sites:string[];onImage:(site:string,png:string)=>void;onError:(e:unknown)=>void;onExpired:()=>void}){
 const net=useNetData(onExpired),[map,mapErr]=useLoad<NetworkMap>(()=>api.networkMap(),[],onExpired),[list,siteErr]=useLoad(()=>c58.sites(),[],onExpired);
 const failed=net.topoErr??mapErr??siteErr;
 useEffect(()=>{if(failed)onError(failed)},[failed]);
 const box=useRef<HTMLDivElement>(null);
 useEffect(()=>{if(!net.ready||!map||!list)return;
  const t=setTimeout(()=>{box.current?.querySelectorAll<HTMLElement>('[data-site]').forEach(el=>{const svg=el.querySelector('svg');if(svg)png(svg).then(x=>onImage(el.dataset.site!,x)).catch(onError)})},50);return()=>clearTimeout(t)},[net.ready,map,list,sites.join()]);
 if(!net.topo||!net.ready||!map||!list)return null;
 return <div ref={box} className="rep-maps" aria-hidden="true">{sites.map(s=><div key={s} data-site={s}><NetMap topo={net.topo!} hosts={net.hosts} alarms={net.alarms} segments={net.segments} site={s} siteName={list.items.find(x=>x.site_id===s)?.name??'Все площадки'} collector="" q="" selected="" onSelect={()=>undefined} doc={map.document}/></div>)}</div>;
}

async function png(source:SVGSVGElement):Promise<string>{
 const svg=source.cloneNode(true) as SVGSVGElement;svg.querySelectorAll('[role="radiogroup"]').forEach(x=>x.remove());
 const [x,y,w,h]=(svg.getAttribute('viewBox')??'0 0 960 400').split(/\s+/).map(Number);void x;void y;
 svg.setAttribute('xmlns','http://www.w3.org/2000/svg');svg.setAttribute('font-family','Arial, sans-serif');svg.removeAttribute('style');
 const scale=Math.min(2,8000/w,8000/h);svg.setAttribute('width',String(w*scale));svg.setAttribute('height',String(h*scale));
 const img=new Image();img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(new XMLSerializer().serializeToString(svg));await img.decode();
 const c=document.createElement('canvas');c.width=Math.round(w*scale);c.height=Math.round(h*scale);const g=c.getContext('2d')!;g.fillStyle='#fff';g.fillRect(0,0,c.width,c.height);g.drawImage(img,0,0,c.width,c.height);
 return c.toDataURL('image/png');
}

const markKey=(s:string)=>{const v=s.trim().replace(/\s+/g,' ').toLowerCase();return v.replace(/^(текст|число|таблица|показатели|схема|подписи)\s*:\s*/,'')};
function FormDialog({csrf,t,blocks,dirty,onClose,onSaved,onExpired}:{csrf:string;t:ReportTemplate;blocks:ReportBlock[];dirty:boolean;onClose:()=>void;onSaved:(t:ReportTemplate)=>void;onExpired:()=>void}){
 const [busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);const titles=new Set([...blocks.map(b=>markKey(b.title)),'дата','время','отчёт']);
 const put=(file:File|null)=>{setBusy(true);setErr(null);api.reportForm(csrf,t,file).then(onSaved).catch(e=>{setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))};
 return <div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label="Форма Word"><h2>Форма Word</h2>
  <p>В документе .docx поставьте метки — название блока в двойных фигурных скобках, каждую таблицу, схему и подписи отдельным абзацем: <code>{'{{'+(blocks.find(b=>b.title)?.title??'Хосты')+'}}'}</code>. Ещё есть <code>{'{{дата}}'}</code>, <code>{'{{время}}'}</code>, <code>{'{{отчёт}}'}</code>. Остальное оформление не меняется.</p>
  {t.form_name?<><div className="lst"><div>Файл<b>{t.form_name}</b></div>{t.form_marks.map(m=><div key={m}>{'{{'+m+'}}'}<b>{titles.has(markKey(m))?'есть блок':'нет блока с таким названием'}</b></div>)}{!t.form_marks.length?<div>Меток в форме нет</div>:null}</div></>:null}
  {dirty?<p className="muted">Сначала сохраните изменения отчёта.</p>:null}
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div className="modal-btns end">{t.form_name?<button className="btn r" disabled={busy||dirty} onClick={()=>put(null)}>Убрать форму</button>:null}<button className="btn" onClick={onClose}>Закрыть</button>
   <label className={'btn p'+(busy||dirty?' off':'')}>{t.form_name?'Заменить файл':'Выбрать файл'}<input type="file" className="sr-only" aria-label="Файл формы Word" accept=".docx" disabled={busy||dirty} onChange={e=>{const f=e.target.files?.[0];e.target.value='';if(f)put(f)}}/></label></div></div></div>;
}
