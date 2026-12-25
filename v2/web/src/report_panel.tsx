import {useEffect,useRef,useState} from 'react';
import {ApiError,errorMessage,type RegistryHost,type ReportBlock} from './api';
import {AddFilter,type FField} from './filters';
import type {HostsInit} from './hosts';
import {Drop,n} from './mk';
import {datasets,liveCol,liveFields,liveRows,MAX_ROWS,numberNote,pick,tableOf,toneOf,valuesOf,type Link,type TableData,type Tone} from './report_data';

// S4, макет 78: панель — блоки отчёта с живыми данными; щелчок открывает список хостов (или раздел набора).
export type PanelNav={onOpenHosts:(x:HostsInit)=>void;onOpenAsset:(uid:string)=>void;onOpenSystem:(uid:string)=>void;onOpenSet:(dataset:string)=>void};
// shortcut: наборы целиком грузит браузер (MAX_ROWS), при десятках тысяч хостов — счётчики на сервере
const SHOWN=8,HOSTS=200; // строк в карточке; хостов в одном отборе «Хостов» (предел сервера)
const every:[string,string][]=[['1','1 мин'],['5','5 мин'],['15','15 мин'],['0','выключено']];
const dot:Record<Tone,string>={'':'',red:'ba',yellow:'wa'};

// Отбор блока как фильтр «Хостов»: условие, которого там нет, заменяется списком самих хостов
export function hostsInit(title:string,dataset:string,rows:unknown[],wanted:Record<string,string[]>,query?:string):HostsInit{
 const uids=[...new Set(rows.map(r=>datasets[dataset].link?.(r)?.id).filter((x):x is string=>!!x))];
 const listed:HostsInit={filter:{asset:uids.slice(0,HOSTS).join()},labels:{asset:title+(uids.length>HOSTS?' · первые '+HOSTS:'')}};
 const first=rows[0] as RegistryHost|undefined,entries=Object.entries(wanted);
 if(dataset!=='hosts'||!first||query)return listed;
 if(entries.length===1&&entries[0][0]==='support'&&entries[0][1].length===1)return {filter:{},labels:{},support:entries[0][1][0] as HostsInit['support']};
 const out:HostsInit={filter:{},labels:{}};
 for(const [k,vs] of entries){const v=vs[0];
  if(k==='alarm'&&vs.length===2&&!vs.includes('none')){out.filter.alarm='open';continue}
  if(vs.length!==1||!v)return listed;
  if(k==='alarm'&&v==='crit')out.filter.alarm=v;
  else if(k==='freshness'||k==='class'||k==='os'||k==='segment')out.filter[k]=v;
  else if(k==='site'&&first.site_id&&rows.every(r=>(r as RegistryHost).site_id===first.site_id)){out.filter.site=first.site_id;out.labels.site=v}
  else if(k==='system'&&first.system_uid&&rows.every(r=>(r as RegistryHost).system_uid===first.system_uid)){out.filter.system=first.system_uid;out.labels.system=v}
  else return listed}
 return out;
}

export function ReportPanel({name,blocks:raw,fill,images,modes,nav,onExpired}:{name:string;fill:(t:string,now:Date)=>string;blocks:ReportBlock[];images:Record<string,string>;modes:React.ReactNode;nav:PanelNav;onExpired:()=>void}){
 const [vals,setVals]=useState<Record<string,string>>({}),[period,setPeriod]=useState('1'),[rows,setRows]=useState<Record<string,unknown[]>>({}),[errors,setErrors]=useState<Record<string,unknown>>({}),[at,setAt]=useState<Date|null>(null);
 const box=useRef<HTMLDivElement>(null),now=new Date();
 const blocks=raw.map(b=>({...b,title:fill(b.title,now),...(b.text?{text:fill(b.text,now)}:{})})); // №309: метки — как в «Отчёте»
 const key=[...new Set(blocks.map(b=>b.dataset??'').filter(x=>x in datasets))].sort().join();
 // история закрытых тревог не нужна, когда блоки отбирают только открытые
 const openOnly=blocks.filter(b=>b.dataset==='alarms').every(b=>b.filters?.state?.join()==='open');
 useEffect(()=>{let live=true,timer=0;
  // следующий запрос — после ответа на предыдущий; в скрытой вкладке данные не запрашиваются
  const load=async(first=false)=>{if(first||!document.hidden){
    const got=await Promise.all(key.split(',').filter(Boolean).map(async k=>{try{return [k,await datasets[k].load(openOnly),null] as const}catch(e){return [k,null,e] as const}}));
    if(!live)return;
    if(got.some(x=>x[2] instanceof ApiError&&x[2].status===401))return onExpired();
    setRows(o=>({...o,...Object.fromEntries(got.filter(x=>x[1]).map(x=>[x[0],x[1]!]))}));setErrors(Object.fromEntries(got.filter(x=>x[2]).map(x=>[x[0],x[2]])));if(got.every(x=>!x[2]))setAt(new Date())}
   if(live&&period!=='0')timer=window.setTimeout(()=>void load(),Number(period)*60000)};
  void load(true);return()=>{live=false;clearTimeout(timer)}},[key,openOnly,period]); // eslint-disable-line react-hooks/exhaustive-deps
 const fields:FField[]=liveFields.map(([k,label])=>{const m=new Map<string,[string,number]>();
  for(const d of key.split(',')){const c=liveCol(d,k);if(c)for(const r of liveRows(d,rows[d]??[],Object.fromEntries(Object.entries(vals).filter(([x])=>x!==k))))for(const v of valuesOf(c,r))m.set(v,[c.show?.(v)??v,(m.get(v)?.[1]??0)+1])}
  return {key:k,label,options:[...m].sort((a,b)=>k==='site'?a[1][0].localeCompare(b[1][0],'ru'):b[1][1]-a[1][1]).slice(0,200).map(([v,[l,c]])=>[v,l,k==='site'?undefined:c] as [string,string,number?])}});
 const set=(k:string,v?:string)=>setVals(o=>{const x={...o};if(v)x[k]=v;else delete x[k];return x});
 const label=(k:string)=>fields.find(f=>f.key===k)?.options.find(o=>o[0]===vals[k])?.[1]??vals[k];
 const cut=key.split(',').filter(k=>(rows[k]?.length??0)>=MAX_ROWS).map(k=>datasets[k].name);
 const follow=(l:Link)=>l.kind==='asset'?nav.onOpenAsset(l.id):nav.onOpenSystem(l.id);

 function card(b:ReportBlock,i:number){
  if(b.kind==='signatures')return null;
  if(b.kind==='heading')return <h2 key={i} className="w4">{b.title}</h2>;
  if(b.kind==='text')return <section key={i} className="card w4" aria-label={b.title||'Текст'}>{b.title?<h3>{b.title}</h3>:null}<p className="live-text">{b.text}</p></section>;
  if(b.kind==='map'){const src=images[b.site??''];return <section key={i} className="card w4" aria-label={b.title}><h3>{b.title}</h3>{src?<img src={src} alt={'Схема сети: '+b.title}/>:<p className="live-text muted">Схема строится…</p>}</section>}
  const d=b.dataset??'',wide=b.kind==='number'?'':' w2';
  if(!rows[d])return <section key={i} className={'card'+(wide||' big1')} aria-label={b.title}>{b.kind==='number'?<span>{b.title}</span>:<h3>{b.title}</h3>}{errors[d]?<p className="live-text err">{errorMessage(errors[d])}</p>:<p className="live-text muted">Загрузка…</p>}</section>;
  const source=liveRows(d,rows[d],vals),kept=pick(b,source,false);
  // к отбору блока добавляется отбор панели и выбранная полоса
  const wanted=(more:Record<string,string[]>={})=>{const w:Record<string,string[]>={...b.filters};for(const [k,v] of [...Object.entries(vals).map(([k,v])=>[liveCol(d,k)?.key,[v]] as [string|undefined,string[]]),...Object.entries(more)])if(k)w[k]=v;return Object.fromEntries(Object.entries(w).filter(([,v])=>v.length))};
  const open=(title:string,list:unknown[],more?:Record<string,string[]>)=>d==='hosts'||d==='alarms'?nav.onOpenHosts(hostsInit(title,d,list,wanted(more),b.query)):nav.onOpenSet(d);
  const loose=Object.keys(vals).some(k=>!liveCol(d,k))?'фильтр не применяется':'';
  if(b.kind==='number')return <button type="button" key={i} className="card big1" disabled={!kept.length} onClick={()=>open(b.title,kept)}><span>{b.title}</span><b className={dot[toneOf(b,kept)]}>{n(kept.length)}</b><span>{loose||numberNote(b,kept.length,source.length)}</span></button>;
  const t=tableOf(b,source,false)!;
  if(b.kind==='metrics'){const top=Number(t.rows[0]?.cells[1]??1),group=datasets[d].cols.find(c=>c.key===b.group),rest=t.rows.length-SHOWN;
   return <section key={i} className="card w2" aria-label={b.title}><h3>{b.title}<span className="r">{loose?loose+' · ':''}{n(t.total)}</span></h3><div className="hbs">
    {t.rows.slice(0,SHOWN).map(r=><div key={r.value} className="hb"><button type="button" className="a" title={r.cells[0]} onClick={()=>group&&open(b.title+': '+r.cells[0],kept.filter(x=>{const v=valuesOf(group,x);return r.value?v.includes(r.value):!v.length}),{[group.key]:[r.value??'']})}>{r.cells[0]}</button><i className={dot[r.tone??'']} style={{width:Number(r.cells[1])/top*100+'%'}}/><b>{n(Number(r.cells[1]))}</b></div>)}
    {rest>0?<div className="live-text muted">ещё {n(rest)}</div>:null}{!t.rows.length?<div className="live-text muted">Записей нет</div>:null}</div></section>}
  return <section key={i} className="card w2" aria-label={b.title}><h3>{b.title}<span className="r">{loose?loose+' · ':''}{t.total?<button type="button" className="a" onClick={()=>open(b.title,kept)}>все · {n(t.total)} →</button>:null}</span></h3><LiveTable b={b} t={t} onOpen={follow}/></section>;
 }
 return <div className="mk rep-live" ref={box}>
  <div className="hdr"><h1>{name}<span className="acts">{modes}<Drop aria="Обновление" label={'Обновление: '+every.find(x=>x[0]===period)![1]} value={period} options={every} onChange={setPeriod}/>
   <button className="btn" onClick={()=>void (document.fullscreenElement?document.exitFullscreen():box.current?.requestFullscreen())?.catch(()=>undefined)}>На весь экран</button></span></h1></div>
  <div className="content">
   <div className="toolbar"><Drop variant="chip" aria="Площадка" label={'Площадка: '+(vals.site??'все')} value={vals.site??''} options={[['','все'],...(fields[0].options.map(o=>[o[0],o[1]] as [string,string]))]} onChange={v=>set('site',v)}/>
    {Object.keys(vals).filter(k=>k!=='site').map(k=><span key={k} className="chip">{fields.find(f=>f.key===k)?.label}: {label(k)} <button type="button" className="chip-x" aria-label={'Убрать фильтр «'+fields.find(f=>f.key===k)?.label+'»'} onClick={()=>set(k)}>×</button></span>)}
    <AddFilter fields={fields.filter(f=>f.key!=='site'&&f.options.length)} onPick={set}/>
    <span className="t2 live-at">{cut.length?<span className="amber-text">{cut.join(', ')}: посчитаны первые {n(MAX_ROWS)} · </span>:null}{Object.keys(errors).length&&at?<span className="problem-text">данные не обновляются · </span>:null}{at?'обновлено '+at.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'}):''}</span></div>
   <div className="live-grid">{blocks.map(card)}</div>
  </div></div>;
}

function LiveTable({b,t,onOpen}:{b:ReportBlock;t:TableData;onOpen:(l:Link)=>void}){
 const d=datasets[b.dataset??''],cols=t.columns.map(l=>d.cols.find(c=>c.label===l)!);
 if(!t.columns.length||!t.rows.length)return <p className="live-text muted">{t.columns.length?'Записей нет':'Столбцы не выбраны'}</p>;
 return <table><thead><tr>{t.columns.map(c=><th key={c}>{c}</th>)}</tr></thead><tbody>{t.rows.slice(0,SHOWN).map((r,i)=>r.head?<tr key={i}><th colSpan={t.columns.length} scope="colgroup">{r.cells[0]}</th></tr>:<tr key={i}>{r.cells.map((c,k)=>{
  const tone=d.tone?.(r.src,cols[k].key)??'',link=cols[k].key===d.at?d.link?.(r.src):null;
  return <td key={k} className={cols[k].key==='reason'?'t2':''}>{tone?<span className={'dot '+dot[tone]}/>:null}{link?<button type="button" className="a" onClick={()=>onOpen(link)}>{c||'—'}</button>:c||'—'}</td>})}</tr>)}</tbody></table>;
}
