import {useEffect,useMemo,useRef,useState} from 'react';
import {createPortal} from 'react-dom';
import qrcode from 'qrcode-generator';
import {api,errorMessage,type WInventoryDetail,type WUnit,type WLocation} from './api';

// Итоговые макеты 26–27: инвентаризация склада — счётчики результата, таблица с выбором, наклейка с QR (печать из
// браузера), «Отметить найденным»; экран телефона — камера (BarcodeDetector) или ввод номера, подтверждение находки.
// QR наклейки содержит серийный номер экземпляра — его же ждёт сверка инвентаризации.

type Line=WInventoryDetail['lines'][number];
export function Qr({text,size=96}:{text:string;size?:number}){
 const svg=useMemo(()=>{const q=qrcode(0,'M');q.addData(text,'Byte');q.make();const n=q.getModuleCount();let d='';for(let r=0;r<n;r++)for(let c=0;c<n;c++)if(q.isDark(r,c))d+='M'+(c+2)+' '+(r+2)+'h1v1h-1z';return {n:n+4,d}},[text]);
 return <svg className="qr" role="img" aria-label={'QR '+text} width={size} height={size} viewBox={`0 0 ${svg.n} ${svg.n}`} shapeRendering="crispEdges"><rect width={svg.n} height={svg.n} fill="#fff"/><path d={svg.d} fill="#000"/></svg>;
}
export type LineResult='found'|'missing'|'elsewhere'|'surplus'|'unchecked';
export function lineResult(l:Line):LineResult{if(l.counted===null)return 'unchecked';if(l.result==='surplus')return 'surplus';if(l.result==='elsewhere')return 'elsewhere';if(l.result==='shortage')return 'missing';return 'found'}
export const resultRu:Record<LineResult,[string,string]>={found:['найден','green'],missing:['не найден','red'],elsewhere:['другое место','yellow'],surplus:['нет в реестре','yellow'],unchecked:['не проверен','grey']};

// «Отметить найденным» — сверка принимает полный список найденных номеров: прежние найденные + новые.
export function countSerials(cur:WInventoryDetail,add:{item_id:string;serial:string}[]){
 const map=new Map<string,{item_id:string;serial:string}>();
 for(const l of cur.lines)if(l.serial&&l.counted)map.set(l.serial.toLowerCase(),{item_id:l.item_id,serial:l.serial});
 for(const a of add)map.set(a.serial.toLowerCase(),a);
 const quantities=cur.lines.filter(l=>!l.serial&&l.counted!==null).map(l=>({item_id:l.item_id,quantity:l.counted!}));
 return {serials:[...map.values()],quantities};
}

function Labels({units,fmt}:{units:{inv:string;model:string;serial:string;place:string}[];fmt:string}){
 return createPortal(<div className={'print-labels'+(fmt==='40×25'?' small':'')} aria-hidden="true">{units.map((u,i)=><div key={i} className="label-58"><Qr text={u.serial} size={110}/><div><b>{u.inv||'без номера'}</b><div>{u.model}</div><div>{u.serial}</div><div>ТАКТ · {u.place}</div></div></div>)}</div>,document.body);
}

export function InventoryRun({cur,locName,canWrite,csrf,onUpdated,onFail}:{cur:WInventoryDetail;locName:(id:string|null)=>string;canWrite:boolean;csrf:string;onUpdated:(d:WInventoryDetail)=>void;onFail:(e:unknown)=>void}){
 const [units,setUnits]=useState<WUnit[]>([]),[fmt,setFmt]=useState('58×40'),[q,setQ]=useState(''),[res,setRes]=useState<LineResult|''>(''),[sel,setSel]=useState<Set<number>>(new Set()),[open,setOpen]=useState<number|null>(null),[busy,setBusy]=useState(false),[print,setPrint]=useState<number[]|null>(null);
 useEffect(()=>{api.wUnits({}).then(p=>setUnits(p.items)).catch(()=>setUnits([]))},[cur.inventory_id]);
 useEffect(()=>{if(!print)return;const t=setTimeout(()=>{window.print();setPrint(null)},150);return()=>clearTimeout(t)},[print]);
 const unitOf=(l:Line)=>units.find(u=>u.unit_id===l.unit_id)??units.find(u=>!!l.serial&&u.serial===l.serial)??null;
 const lines=cur.lines.map((l,i)=>({l,i,r:lineResult(l),u:unitOf(l)}));
 const counts={found:0,missing:0,elsewhere:0,surplus:0,unchecked:0} as Record<LineResult,number>;lines.forEach(x=>counts[x.r]++);
 const ql=q.trim().toLowerCase();
 const shown=lines.filter(x=>(!res||x.r===res)&&(!ql||[x.u?.inventory_no??'',x.l.item_name,x.l.serial??''].some(v=>v.toLowerCase().includes(ql))));
 const mark=async(idx:number[])=>{const add=idx.map(i=>cur.lines[i]).filter(l=>l.serial).map(l=>({item_id:l.item_id,serial:l.serial!}));if(!add.length)return;setBusy(true);try{onUpdated(await api.wCount(csrf,cur.inventory_id,countSerials(cur,add)));setSel(new Set())}catch(e){onFail(e)}finally{setBusy(false)}};
 const label=(i:number)=>{const x=lines[i];return {inv:x.u?.inventory_no??'',model:x.l.item_name,serial:x.l.serial??'',place:locName(cur.location_id)}};
 const o=open===null?null:lines[open];
 const placeOf=(x:typeof lines[number])=>x.u?.location_id&&x.u.location_id!==cur.location_id?locName(x.u.location_id):x.u?.state==='issued'?'выдан':x.l.where?(x.l.where.startsWith('issued')?'выдан':locName(x.l.where.split(':')[1]??null)):locName(cur.location_id);
 const scanUrl=location.origin+location.pathname+'#scan/'+cur.inventory_id;
 return <div className="mk inv-run">
  <div className="kpis" role="toolbar" aria-label="Результаты инвентаризации"><button className={'kpi'+(!res?' on':'')} onClick={()=>setRes('')}><b>{locName(cur.location_id)}</b>инвентаризация от {new Date(cur.started_at).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})}</button>
   {(['found','missing','elsewhere','surplus','unchecked'] as LineResult[]).map(k=><button key={k} className={'kpi'+(k==='missing'?' m':k==='elsewhere'||k==='surplus'?' w':'')+(res===k?' on':'')} aria-pressed={res===k} onClick={()=>setRes(res===k?'':k)}><b>{counts[k]}</b>{resultRu[k][0].replace('не проверен','не проверено').replace('найден','найдено').replace('не найдено','не найдено')}</button>)}</div>
  <div className="toolbar"><input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск по инвентаризации" placeholder="Инв. номер, серийный номер, модель" value={q} onChange={e=>setQ(e.target.value)}/>{cur.state==='open'&&canWrite?<a className="btn" href={scanUrl} target="_blank" rel="noreferrer">Сканировать с телефона</a>:null}</div>
  {sel.size?<div className="sel-bar"><b>Выбрано: {sel.size}</b><button className="btn s" onClick={()=>setPrint([...sel])}>Печать наклеек</button>{cur.state==='open'&&canWrite?<button className="btn s" disabled={busy} onClick={()=>void mark([...sel])}>Отметить найденным</button>:null}<button className="a" onClick={()=>setSel(new Set())}>снять выбор</button></div>:null}
  <div className="card"><table><thead><tr><th style={{width:36}}><input type="checkbox" aria-label="Выбрать все" checked={!!shown.length&&shown.every(x=>sel.has(x.i))} onChange={e=>setSel(e.target.checked?new Set(shown.map(x=>x.i)):new Set())}/></th><th>Инв. номер</th><th>Модель</th><th>Результат</th><th>Серийный номер</th><th>Место по учёту</th></tr></thead><tbody>
   {shown.map(x=><tr key={x.i} className={'click'+(open===x.i?' sel':'')} onClick={()=>setOpen(x.i)}><td onClick={e=>e.stopPropagation()}><input type="checkbox" aria-label={'Выбрать '+(x.l.serial??x.l.item_name)} checked={sel.has(x.i)} onChange={e=>{const n=new Set(sel);if(e.target.checked)n.add(x.i);else n.delete(x.i);setSel(n)}}/></td>
    <td>{x.u?.inventory_no?<span className="a">{x.u.inventory_no}</span>:<span className="muted">без номера</span>}</td><td>{x.l.item_name}{x.l.serial?'':' · '+x.l.expected+' '+x.l.unit}</td>
    <td className={x.r==='missing'?'problem-text':x.r==='elsewhere'||x.r==='surplus'?'amber-text':''}>{x.r!=='unchecked'?<span className={'hdot h-'+resultRu[x.r][1]}/>:null} {resultRu[x.r][0]}</td><td>{x.l.serial??'—'}</td><td>{placeOf(x)}</td></tr>)}
  </tbody></table>{!shown.length?<p className="muted pad13">Строк нет.</p>:null}</div>
  {o?<div className="side-r slide" role="complementary" aria-label={'Экземпляр '+(o.u?.inventory_no??o.l.serial??'')} style={{width:500}}><div className="hdr"><div style={{flex:1}}><h2 style={{margin:0,fontSize:21,display:'flex',gap:10,alignItems:'center'}}>{o.u?.inventory_no??o.l.serial??o.l.item_name} <span className={'state-pill st-'+resultRu[o.r][1]}>{resultRu[o.r][0]}</span></h2><div className="muted">{[o.l.item_name,o.l.serial,o.u?.installed_name].filter(Boolean).join(' · ')}</div></div><button className="drawer-x" aria-label="Закрыть" onClick={()=>setOpen(null)}>×</button></div>
   <div className="pad13" style={{display:'flex',flexDirection:'column',gap:12}}>
    {o.l.serial?<section className="card"><h3>Наклейка</h3><div className="pad13"><div className="label-preview"><Qr text={o.l.serial} size={120}/><div><b>{o.u?.inventory_no??'без номера'}</b><div>{o.l.item_name}</div><div>{o.l.serial}</div><div className="muted">ТАКТ · {locName(cur.location_id)}</div></div></div><div style={{display:'flex',gap:8,alignItems:'center',marginTop:10}}><label className="chip">Формат: <select aria-label="Формат наклейки" value={fmt} onChange={e=>setFmt(e.target.value)}><option>58×40</option><option>40×25</option></select> мм</label><span className="muted" style={{fontSize:12.5}}>печать из браузера на принтер этикеток</span></div></div></section>:null}
    <section className="card"><h3>Инвентаризация</h3><div className="kv2"><div><span className="muted">Место по учёту</span><span>{locName(cur.location_id)}</span></div><div><span className="muted">Результат</span><span>{resultRu[o.r][0]}{o.l.where?' · '+placeOf(o):''}</span></div><div><span className="muted">Акт</span><span>{cur.act_no}</span></div></div></section>
    <div style={{display:'flex',gap:8,flexWrap:'wrap'}}>{o.l.serial?<button className="btn p" onClick={()=>setPrint([o.i])}>Печать наклейки</button>:null}{cur.state==='open'&&canWrite&&o.l.serial&&o.r!=='found'?<button className="btn" disabled={busy} onClick={()=>void mark([o.i])}>Отметить найденным</button>:null}</div></div></div>:null}
  {print?<Labels fmt={fmt} units={print.map(label).filter(x=>x.serial)}/>:null}
 </div>;
}

// Итоговый макет 27: экран телефона — «Наведите на наклейку» (камера, если браузер умеет распознавать QR), счётчики,
// последние находки, «Ввести номер вручную»; карточка экземпляра — «Подтвердить».
type Detector={detect:(src:CanvasImageSource)=>Promise<{rawValue:string}[]>};
export function ScanPage({id,csrf,onExit}:{id:string;csrf:string;onExit:()=>void}){
 const [locations,setLocations]=useState<WLocation[]>([]);
 useEffect(()=>{api.wLocations().then(p=>setLocations(p.items)).catch(()=>setLocations([]))},[]);
 const [cur,setCur]=useState<WInventoryDetail|null>(null),[err,setErr]=useState(''),[found,setFound]=useState<{text:string;at:Date;ok:boolean}[]>([]),[pick,setPick]=useState<Line|null>(null),[manual,setManual]=useState(''),[unknown,setUnknown]=useState(''),[typing,setTyping]=useState(false),[problem,setProblem]=useState(false),[units,setUnits]=useState<WUnit[]>([]),[busy,setBusy]=useState(false),[cam,setCam]=useState<'off'|'on'|'none'>('off');
 const video=useRef<HTMLVideoElement>(null);
 useEffect(()=>{api.wInventory(id).then(setCur).catch(e=>setErr(errorMessage(e)));api.wUnits({}).then(p=>setUnits(p.items)).catch(()=>setUnits([]))},[id]);
 const unitBy=(sn:string)=>units.find(u=>u.serial.toLowerCase()===sn.toLowerCase());
 const place=(lid:string|null)=>locations.find(l=>l.location_id===lid)?.name??'—';
 const lookup=(text:string)=>{if(!cur)return;setProblem(false);const t=text.trim().toLowerCase();const l=cur.lines.find(x=>x.serial&&x.serial.toLowerCase()===t);if(l){setPick(l);setUnknown('')}else{setPick(null);setUnknown(text.trim())}};
 useEffect(()=>{const W=window as unknown as {BarcodeDetector?:new(o:{formats:string[]})=>Detector};if(!W.BarcodeDetector||!navigator.mediaDevices){setCam('none');return}
  let stop=false,stream:MediaStream|null=null;const det=new W.BarcodeDetector({formats:['qr_code','code_128','data_matrix']});
  navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'}}).then(s=>{stream=s;if(video.current){video.current.srcObject=s;void video.current.play();setCam('on')}
   const tick=async()=>{if(stop||!video.current)return;try{const r=await det.detect(video.current);if(r[0]?.rawValue)lookup(r[0].rawValue)}catch{/* кадр не распознан */}setTimeout(()=>void tick(),400)};void tick()}).catch(()=>setCam('none'));
  return()=>{stop=true;stream?.getTracks().forEach(t=>t.stop())}},[cur?.inventory_id]);
 const confirm=async(add:{item_id:string;serial:string}[])=>{if(!cur)return;setBusy(true);try{const d=await api.wCount(csrf,cur.inventory_id,countSerials(cur,add));setCur(d);setFound(f=>[{text:[unitBy(add[0].serial)?.inventory_no??add[0].serial,cur.lines.find(l=>l.serial===add[0].serial)?.item_name].filter(Boolean).join(' · '),at:new Date(),ok:true},...f].slice(0,20));setPick(null)}catch(e){setErr(errorMessage(e))}finally{setBusy(false)}};
 const n={found:0,missing:0,surplus:0,left:0};for(const l of cur?.lines??[]){const r=lineResult(l);if(r==='found')n.found++;else if(r==='missing')n.missing++;else if(r==='surplus')n.surplus++;else if(r==='unchecked')n.left++}
 return <div className="scan-page">
  <header><b>{pick?unitBy(pick.serial!)?.inventory_no??pick.serial:'Инвентаризация '+(cur?new Date(cur.started_at).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}):'')}</b><span>{pick?pick.item_name+' · '+pick.serial:cur?place(cur.location_id)+' · акт '+cur.act_no:''}</span><button aria-label="Закрыть" onClick={onExit}>×</button></header>
  {err?<p className="scan-err" role="alert">{err}</p>:null}
  {!pick?<main>
   <div className="scan-cam">{cam==='on'?null:<p>{cam==='none'?'Камера или распознавание QR в этом браузере недоступны — введите номер вручную.':'Запуск камеры…'}</p>}<video ref={video} muted playsInline style={{display:cam==='on'?'block':'none'}}/>{cam==='on'?<i/>:null}<span>Наведите на наклейку</span></div>
   <div className="scan-counts"><div><b>{n.found}</b>найдено</div><div><b className="r">{n.missing}</b>не найдено</div><div><b className="y">{n.surplus}</b>нет в реестре</div><div><b>{n.left}</b>осталось</div></div>
   {unknown?<p className="scan-unknown">Номер «{unknown}» не числится в этом месте. Сообщите администратору склада — излишек вводится списком на компьютере.</p>:null}
   <ul className="scan-list">{found.map((f,i)=><li key={i}><i className={f.ok?'g':'y'}/><div>{f.text}<small>{f.at.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'})}</small></div></li>)}</ul>
   <div className="scan-foot">{typing?<form className="scan-manual" onSubmit={e=>{e.preventDefault();lookup(manual);setManual('')}}><input autoFocus aria-label="Номер вручную" placeholder="Серийный номер" value={manual} onChange={e=>setManual(e.target.value)}/><button>Найти</button></form>:<button className="scan-wide" onClick={()=>setTyping(true)}>Ввести номер вручную</button>}</div>
  </main>:<main>
   <p className="scan-state"><span className={'state-pill st-'+resultRu[lineResult(pick)][1]}>{resultRu[lineResult(pick)][0]}</span>{unitBy(pick.serial!)?.installed_name?' в реестре: '+unitBy(pick.serial!)!.installed_name:''}</p>
   <dl className="scan-kv"><dt>Место по учёту</dt><dd>{cur?place(cur.location_id):'—'}</dd><dt>Позиция</dt><dd>{pick.item_name}</dd><dt>Серийный номер</dt><dd>{pick.serial}</dd><dt>Инв. номер</dt><dd>{unitBy(pick.serial!)?.inventory_no??'без номера'}</dd></dl>
   {problem?<p className="scan-unknown" role="status">Не подтверждайте экземпляр: опишите проблему администратору склада — расхождение останется в акте инвентаризации, его проводят на компьютере.</p>:null}
   <div className="scan-btns"><button className="p" disabled={busy} onClick={()=>void confirm([{item_id:pick.item_id,serial:pick.serial!}])}>Подтвердить</button><button onClick={()=>setProblem(true)}>Сообщить о проблеме</button><button className="scan-link" onClick={()=>setPick(null)}>Назад к сканированию</button></div>
  </main>}
 </div>;
}
