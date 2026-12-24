import {Fragment,useEffect,useMemo,useRef,useState,type ReactNode} from 'react';
import {inCidr} from './devices';
import {api,ApiError,c58,type Alarm,type LinkKind,type MapDocument,type RegistryHost,type Segment,type Topology,type TopologyLink,type TopologyNode,type TopologySwitch,type TopologyUnlinked,type UnlinkedReason} from './api';
import {collectorLabel,useLoad} from './ui';
import {Drop,n as fmt,plural,since} from './mk';

// C58.09 — «Схема сети» (L3) точно по итоговому макету 12 (decisions/final-mockups/12-shema-seti.png): ярусы
// Интернет → шлюз → ядро → доступ → подсети (с числом хостов), точка состояния у узла, переключатель «Схема · Загрузка»:
// в «Загрузке» цвет и процент — загрузка канала по счётчикам портов (отчёт L2), толщина — скорость, двойная линия — LACP,
// стрелка посередине — направление (↔ — в обе стороны), подсказка канала при наведении. По узлу — панель поверх схемы.

type Role='internet'|'router'|'firewall'|'core'|'access'|'group'|'host';
type Pt={x:number;y:number};
type Place={id:string;base?:string;role:Role;x:number;y:number;label:string;sub:string;icon:Icon;scale:number;dot?:string;count?:number;node?:TopologyNode;subnet?:string;hosts?:TopologyNode[]};
type Icon='cloud'|'router'|'firewall'|'switch'|'rack'|'bolt'|'grid'|'desk';
type Wire={a:Place;b:Place;link?:TopologyLink;dashed?:boolean;path:string;mid:Pt;vertical:boolean;ab:boolean;manual?:string;kind?:LinkKind};
// макет 62: зона — пунктирная рамка вокруг узлов, отнесённых к ней вручную
export type MapZone={id:string;label:string;x:number;y:number;w:number;h:number};
// позицию можно сохранить только узлам с ключом из C22 (host|subnet|gw|m:)
const movable=(p:Place)=>/^(host|subnet|gw|m):/.test(p.id);
export type MapTool='select'|'zone'|'link'|'note';

const C={ok:'#1E9E62',warn:'#D9A21B',bad:'#C4251A',grey:'#B8C0CC',line:'#B8C4D2',blue:'#1E7BB0',text:'#141B26',muted:'#5E6A7B'};
const soft:Record<string,string>={[C.ok]:'#E5F5ED',[C.warn]:'#FBF3DC',[C.bad]:'#FDECEA'};
const roleName:Record<Role,string>={internet:'',router:'шлюз',firewall:'МЭ',core:'ядро',access:'доступ',group:'',host:''};
const loadColor=(p:number)=>p>=85?C.bad:p>=60?C.warn:C.ok;
const width=(mbps?:number)=>!mbps?1.5:mbps>=40000?3.4:mbps>=10000?2.9:mbps>=1000?2.0:1.5;
const speedText=(m?:number)=>!m?'':m>=1000?(m/1000).toLocaleString('ru-RU')+' Гбит/с':m+' Мбит/с';
const bps=(v:number)=>v>=1e9?(v/1e9).toFixed(1).replace('.',',')+' Гбит/с':v>=1e6?Math.round(v/1e6)+' Мбит/с':Math.round(v/1e3)+' кбит/с';

function IconG({icon,x,y,scale}:{icon:Icon;x:number;y:number;scale:number}){
 const sw=(1.6/scale).toFixed(2);
 const body:Record<Icon,ReactNode>={
  cloud:<path d="M-9 6H8a5 5 0 0 0 0-10a7 7 0 0 0-13-2a5 5 0 0 0-4 12z"/>,
  router:<><circle r="10"/><path d="M-6 0H6M3-3L6 0L3 3M0-6V6M-3 3L0 6L3 3M-3-3L0-6L3-3"/></>,
  firewall:<><rect x="-11" y="-9" width="22" height="18" rx="2"/><path d="M-11-3H11M-11 3H11M-4-9V-3M5-3V3M-4 3V9"/></>,
  switch:<><rect x="-12" y="-4" width="24" height="11" rx="2"/><path d="M-8 3h2M-4 3h2M0 3h2M4 3h2M-7-10H7M4-12L7-10L4-8M7-7H-7"/></>,
  rack:<><rect x="-8" y="-11" width="16" height="22" rx="2"/><path d="M-8-4H8M-8 3H8"/><circle cx="-4" cy="-7.5" r=".9"/><circle cx="-4" cy="-.5" r=".9"/><circle cx="-4" cy="6.5" r=".9"/></>,
  bolt:<><rect x="-7" y="-11" width="14" height="22" rx="2"/><path d="M1-6L-3 1H1L-1 6"/></>,
  grid:<><rect x="-11" y="-10" width="22" height="20" rx="2"/><path d="M-7-6h5v5h-5zM2-6h5v5H2zM-7 2h5v5h-5zM2 2h5v5H2z"/></>,
  desk:<><rect x="-11" y="-9" width="22" height="14" rx="2"/><path d="M-4 9H4M0 5V9"/></>};
 return <g transform={`translate(${x},${y}) scale(${scale})`} fill="#F2F8FC" stroke={C.blue} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round">{body[icon]}</g>;
}

function Arrow({x,y,angle,color,both}:{x:number;y:number;angle:number;color:string;both:boolean}){
 return <><rect x={x-11} y={y-8} width="22" height="16" rx="8" fill="#fff" stroke={color} strokeOpacity=".5"/>
  <g transform={`translate(${x},${y}) rotate(${angle})`}><path d="M-6 0H6M3 -3.5L6.5 0L3 3.5" fill="none" stroke={color} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/>
   {both?<path d="M-3 -3.5L-6.5 0L-3 3.5" fill="none" stroke={color} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/>:null}</g></>;
}

// подпись узла не шире своей колонки: перенос по словам, лишнее — «…» (полный текст — во всплывающей подсказке)
const COL=160,CHARS=21,PER=5;
export function labelLines(text:string,max=1):string[]{
 const out:string[]=[];let cur='';
 for(const w of text.split(/\s+/).filter(Boolean)){if(cur&&(cur+' '+w).length>CHARS){out.push(cur);cur=w}else cur=cur?cur+' '+w:w}
 if(cur)out.push(cur);
 const cut=(t:string)=>t.length>CHARS?t.slice(0,CHARS-1)+'…':t;
 return out.length>max?[...out.slice(0,max-1).map(cut),cut(out.slice(max-1).join(' '))]:out.map(cut);
}

// путь между ярусами: вниз от a, по горизонтали на средней высоте, вниз к b (углы скруглены)
function elbow(a:Pt,b:Pt,ya:number,yb:number,yMid:number):{d:string;mid:Pt;vertical:boolean}{
 if(Math.abs(a.x-b.x)<1)return {d:`M${a.x} ${ya}L${b.x} ${yb}`,mid:{x:a.x,y:(ya+yb)/2},vertical:true};
 const r=9,dir=b.x>a.x?1:-1;
 return {d:`M${a.x} ${ya}L${a.x} ${yMid-r}Q${a.x} ${yMid} ${a.x+dir*r} ${yMid}L${b.x-dir*r} ${yMid}Q${b.x} ${yMid} ${b.x} ${yMid+r}L${b.x} ${yb}`,mid:{x:(a.x+b.x)/2,y:yMid},vertical:false};
}

export function NetMap({topo,hosts,alarms,segments,site,siteName,collector,q,onSelect,selected,unlinked=0,onUnlinked,doc,model:given,editing=false,tool='select',selZone='',selNote='',selLink='',onZone,onNote,onLink,onCanvas,onMove}:{topo:Topology;hosts:Map<string,RegistryHost>;alarms:Map<string,Alarm>;segments:Segment[];site:string;siteName:string;collector:string;q:string;onSelect:(p:Place|null,host?:TopologyNode)=>void;selected:string;unlinked?:number;onUnlinked?:()=>void;
 doc?:MapDocument;model?:MapModel;editing?:boolean;tool?:MapTool;selZone?:string;selNote?:string;selLink?:string;onZone?:(id:string)=>void;onNote?:(id:string)=>void;onLink?:(id:string)=>void;onCanvas?:(p:Pt)=>void;onMove?:(id:string,p:Pt)=>void}){
 const [load,setLoad]=useState(()=>topo.links.some(l=>!!l.load)) /* №199: «Загрузка» сразу — только когда есть счётчики портов */,[tip,setTip]=useState<{x:number;y:number;text:ReactNode}|null>(null);
 const box=useRef<HTMLDivElement>(null);
 // №238/№243: колесо масштабирует схему через viewBox (страница не расширяется), точка под курсором остаётся на месте; перетаскивание — сдвиг
 const [view,setView]=useState({z:1,x:0,y:0});const z=view.z;const drag=useRef<{x:number;y:number;vx:number;vy:number;k:number;moved:boolean}|null>(null);
 const dims=useRef({X:0,Y:0,W:960,H:400});
 const clampV=(v:{z:number;x:number;y:number})=>{const {X,Y,W,H}=dims.current,vw=W/v.z,vh=H/v.z;return {z:v.z,x:Math.min(Math.max(X,v.x),X+W-vw),y:Math.min(Math.max(Y,v.y),Y+H-vh)}};
 // fx,fy — доля ширины/высоты svg, где точка должна остаться на месте
 const zoomAt=(nz:number,fx=0.5,fy=0.5)=>setView(v0=>{const v=clampV(v0),{W,H}=dims.current,z2=Math.min(4,Math.max(1,Math.round(nz*100)/100));const px=v.x+fx*W/v.z,py=v.y+fy*H/v.z;return clampV({z:z2,x:px-fx*W/z2,y:py-fy*H/z2})});
 const zoomTo=(nz:number)=>zoomAt(nz);
 const nodeDrag=useRef<{id:string;x:number;y:number;ox:number;oy:number;moved:boolean}|null>(null);
 const toSvg=(cx:number,cy:number)=>{const svg=box.current?.querySelector('svg');const m=svg?.getScreenCTM();if(!m)return null;const p=new DOMPoint(cx,cy).matrixTransform(m.inverse());return {x:p.x,y:p.y}};
 useEffect(()=>{const el=box.current;if(!el)return;const h=(e:WheelEvent)=>{const svg=el.querySelector('svg');if(!svg)return;e.preventDefault();const r=svg.getBoundingClientRect();
   setView(v0=>{const v=clampV(v0),{W,H}=dims.current,z2=Math.min(4,Math.max(1,Math.round(v.z*Math.exp(-e.deltaY*0.0015)*100)/100));const fx=Math.min(1,Math.max(0,(e.clientX-r.left)/r.width)),fy=Math.min(1,Math.max(0,(e.clientY-r.top)/r.height));
    const px=v.x+fx*W/v.z,py=v.y+fy*H/v.z;return clampV({z:z2,x:px-fx*W/z2,y:py-fy*H/z2})})};
  el.addEventListener('wheel',h,{passive:false});return ()=>el.removeEventListener('wheel',h)},[]);
 const model=useMemo(()=>given??build(topo,hosts,alarms,segments,site,doc),[given,topo,hosts,alarms,segments,site,doc]);
 const {places,wires,zones,notes,W,H,total,counters}=model;
 // №280: границы — по всем узлам, и левее/выше нуля; пока узел тащат, границы стоят на месте (иначе узел убегает из-под курсора)
 const [hold,setHold]=useState<{X:number;Y:number;W:number;H:number}|null>(null);
 const b=hold??{X:model.X0,Y:model.Y0,W:W-model.X0,H:H-model.Y0};dims.current=b;
 const svgPt=(e:{clientX:number;clientY:number;currentTarget:Element})=>{const svg=(e.currentTarget as Element).closest('svg')!;const m=svg.getScreenCTM();if(!m)return {x:0,y:0};const p=new DOMPoint(e.clientX,e.clientY).matrixTransform(m.inverse());return {x:Math.round(p.x),y:Math.round(p.y)}};
 const fq=q.trim().toLowerCase();
 const hit=(p:Place)=>!!fq&&(p.label.toLowerCase().includes(fq)||p.sub.toLowerCase().includes(fq)||(p.hosts??[]).some(h=>h.label.toLowerCase().includes(fq)||(h.detail??'').includes(fq)||(hosts.get(h.asset_uid??'')?.ip??'').startsWith(fq)));
 const tipFor=(w:Wire)=>{const l=w.link;if(!l)return null;const ld=l.load;
  return <><b>{w.a.label}{l.port_a?' '+l.port_a:''} ↔ {w.b.label}{l.port_b?' '+l.port_b:''}</b><span>{[speedText(l.speed_mbps),l.lacp?'LACP ×'+l.lacp:''].filter(Boolean).join(' · ')}</span>
   {ld?<span>{(w.ab?'→ ':'← ')+fmt(Math.round(w.ab?ld.ab_pct:ld.ba_pct))+' % ('+bps(w.ab?ld.ab_bps:ld.ba_bps)+') · '+(w.ab?'← ':'→ ')+fmt(Math.round(w.ab?ld.ba_pct:ld.ab_pct))+' % ('+bps(w.ab?ld.ba_bps:ld.ab_bps)+')'}</span>:<span>загрузки нет — счётчики порта ещё не собраны</span>}
   {ld?<span className="muted-w">за {since(new Date(Date.now()-ld.window_seconds*1000).toISOString())} · {new Date(ld.at).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'})}</span>:null}</>};
 const titleW=siteName.length*9.2+28;
 return <div className="cv-wrap"><div className={'cv'+(z>1?' zoomed':'')+(editing?' editing':'')} ref={box} onMouseLeave={()=>{setTip(null);drag.current=null;nodeDrag.current=null;setHold(null)}}
  onMouseDown={e=>{const svg=box.current?.querySelector('svg');if(z>1&&e.button===0&&svg){drag.current={x:e.clientX,y:e.clientY,vx:view.x,vy:view.y,k:b.W/z/Math.max(1,svg.getBoundingClientRect().width),moved:false}}}}
  onMouseMove={e=>{const nd=nodeDrag.current;if(nd&&onMove){const pt=toSvg(e.clientX,e.clientY);if(!pt)return;if(Math.abs(pt.x-nd.x)+Math.abs(pt.y-nd.y)>4)nd.moved=true;if(nd.moved)onMove(nd.id,{x:Math.round(nd.ox+pt.x-nd.x),y:Math.round(nd.oy+pt.y-nd.y)});return}
   const d=drag.current;if(!d)return;if(Math.abs(e.clientX-d.x)+Math.abs(e.clientY-d.y)>4)d.moved=true;if(d.moved)setView(v=>clampV({z:v.z,x:d.vx-(e.clientX-d.x)*d.k,y:d.vy-(e.clientY-d.y)*d.k}))}}
  onMouseUp={()=>{setTimeout(()=>{drag.current=null;nodeDrag.current=null;setHold(null)},0)}} onClickCapture={e=>{if(drag.current?.moved||nodeDrag.current?.moved){e.stopPropagation();e.preventDefault()}}}>
  <svg viewBox={z>1?`${view.x} ${view.y} ${b.W/z} ${b.H/z}`:`${b.X} ${b.Y} ${b.W} ${b.H}`} width={b.W} height={b.H} style={{minWidth:z>1?undefined:b.W*0.9,...(hold?{overflow:'visible' as const}:{})}} role="img" aria-label={'Схема сети: '+siteName} onClick={e=>{if(editing&&tool==='note'&&onCanvas){onCanvas(svgPt(e));return}if(e.target!==e.currentTarget)return;onSelect(null)}}>
   <text x="20" y="28" style={{fontSize:14,fontWeight:700,fill:C.text}}>{siteName}</text>
   <text x={titleW} y="28" style={{fontSize:12,fill:C.muted}}>{fmt(total)} {plural(total,'хост','хоста','хостов')}{collector?' · '+collectorLabel(collector):''}</text>
   {unlinked?<g transform={`translate(${W-330},15)`} role="button" aria-label={'Без связей · '+unlinked} style={{cursor:'pointer'}} onClick={e=>{e.stopPropagation();onUnlinked?.()}}>
    <rect width={Math.max(120,84+String(unlinked).length*8)} height="24" rx="12" fill="#FBF3DC"/><text x={Math.max(120,84+String(unlinked).length*8)/2} y="16" textAnchor="middle" style={{fontSize:12,fontWeight:600,fill:'#86600A'}}>Без связей · {fmt(unlinked)}</text></g>:null}
   <g transform={`translate(${W-180},14)`} role="radiogroup" aria-label="Вид схемы">
    <rect width="150" height="26" rx="6" fill="#fff" stroke="#E3E7EE"/>
    {(['Схема','Загрузка'] as const).map((t,i)=>{const on=(i===1)===load;return <g key={t} role="radio" aria-checked={on} style={{cursor:'pointer'}} onClick={()=>setLoad(i===1)}>
     <rect x={2+i*74} y="2" width="72" height="22" rx="5" fill={on?'#EEF5FB':'#fff'}/><text x={38+i*74} y="17" textAnchor="middle" style={{fontSize:12,fontWeight:on?600:400,fill:on?C.blue:'#4A5566'}}>{t}</text></g>})}
   </g>
   {load&&!counters&&places.length?<text x={W-30} y="58" textAnchor="end" style={{fontSize:12,fill:C.muted}}>загрузки нет — счётчики портов коммутаторов (SNMP) ещё не собраны</text>:null}
   {zones.map(zn=>{const on=selZone===zn.id;return <g key={zn.id} className="zn" role={editing?'button':undefined} aria-label={'Зона · '+zn.label} onClick={e=>{e.stopPropagation();if(editing&&tool==='note'&&onCanvas)onCanvas(svgPt(e));else if(editing)onZone?.(zn.id)}} style={editing?{cursor:'pointer'}:undefined}>
    <rect x={zn.x} y={zn.y} width={zn.w} height={zn.h} rx="10" fill="#F3F7FB" stroke={C.blue} strokeWidth={on?1.8:1.2} strokeDasharray="6 4"/>
    <text x={zn.x+16} y={zn.y+zn.h-12} style={{fontSize:13,fontWeight:700,fill:C.blue}}>Зона · {zn.label}</text></g>})}
   {wires.filter(w=>w.manual).map(w=>{const on=selLink===w.manual;return <g key={w.manual} className="lk" role={editing?'button':undefined} aria-label={'Связь вручную '+w.a.label+' — '+w.b.label} onClick={e=>{if(!editing)return;e.stopPropagation();onLink?.(w.manual!)}} style={editing?{cursor:'pointer'}:undefined}>
    <path d={w.path} fill="none" stroke="transparent" strokeWidth="14"/><path d={w.path} fill="none" stroke={C.blue} strokeWidth={on?2.6:1.8} strokeDasharray="5 4"/></g>})}
   {wires.filter(w=>!w.manual).map((w,i)=>{const ld=w.link?.load;const color=load&&ld?loadColor(ld.pct):load&&(w.link?.speed_mbps||w.b.role==='group'&&!w.dashed)?C.ok:C.line;const sw=width(w.link?.speed_mbps);
    const both=!ld||Math.min(ld.ab_pct,ld.ba_pct)*3>=Math.max(ld.ab_pct,ld.ba_pct);const fwd=!ld||ld.ab_pct>=ld.ba_pct;
    const ang=w.vertical?(fwd===w.ab?90:-90):(fwd===w.ab?0:180);
    const pctW=ld&&Math.round(ld.pct)>=10?42:34;
    return <g key={i} className="lk" onMouseMove={e=>{const r=box.current!.getBoundingClientRect();const t=tipFor(w);if(t)setTip({x:e.clientX-r.left+box.current!.scrollLeft+12,y:e.clientY-r.top+box.current!.scrollTop+12,text:t})}} onMouseLeave={()=>setTip(null)}>
     <path d={w.path} fill="none" stroke="transparent" strokeWidth="14"/>
     {w.link?.lacp&&!w.vertical&&Math.abs(w.a.y-w.b.y)<1?<path d={`M${Math.min(w.a.x,w.b.x)+25} ${w.a.y-2.5}H${Math.max(w.a.x,w.b.x)-25}M${Math.min(w.a.x,w.b.x)+25} ${w.a.y+2.5}H${Math.max(w.a.x,w.b.x)-25}`} fill="none" stroke={color} strokeWidth="1.6"/>
      :<path d={w.path} fill="none" stroke={color} strokeWidth={w.link?.lacp?sw+.8:sw} strokeDasharray={w.dashed?'6 4':undefined}/>}
     {load&&w.link?<><Arrow x={w.mid.x} y={w.mid.y} angle={ang} color={color} both={both}/>
      {ld?(w.vertical?<><rect x={w.mid.x+8} y={w.mid.y-8} width={pctW} height="16" rx="8" fill={soft[color]}/><text x={w.mid.x+8+pctW/2} y={w.mid.y+3.5} textAnchor="middle" style={{fontSize:12,fontWeight:700,fill:color}}>{Math.round(ld.pct)} %</text></>
       :<><rect x={w.mid.x-pctW/2} y={w.mid.y-24} width={pctW} height="16" rx="8" fill={soft[color]}/><text x={w.mid.x} y={w.mid.y-12.5} textAnchor="middle" style={{fontSize:12,fontWeight:700,fill:color}}>{Math.round(ld.pct)} %</text></>):null}</>:null}
    </g>})}
   {places.map(p=>{const r=p.scale*13.2,on=selected===p.id||hit(p);return <g key={p.id} className="nd" role="button" aria-label={p.role==='group'?p.label+' '+p.sub:p.label} style={{cursor:editing&&tool==='select'&&movable(p)?'move':'pointer'}} onClick={e=>{e.stopPropagation();onSelect(p)}}
    onMouseDown={e=>{if(!editing||tool!=='select'||!onMove||!movable(p)||e.button!==0)return;const pt=toSvg(e.clientX,e.clientY);if(!pt)return;e.stopPropagation();nodeDrag.current={id:p.id,x:pt.x,y:pt.y,ox:p.x,oy:p.y,moved:false};setHold(b)}}>
    <rect x={p.x-44} y={p.y-r-6} width="88" height={r+60} fill="transparent"/>
    {on&&editing&&selected===p.id?<g className="handles"><rect x={p.x-r-36} y={p.y-r-14} width={2*r+72} height={r+80} fill="none" stroke={C.blue} strokeWidth="1.6"/>
     {[[p.x-r-36,p.y-r-14],[p.x+r+36,p.y-r-14],[p.x-r-36,p.y+66],[p.x+r+36,p.y+66]].map(([hx,hy],k)=><rect key={k} x={hx-5} y={hy-5} width="10" height="10" fill="#fff" stroke={C.blue} strokeWidth="1.4"/>)}</g>
     :on?<circle cx={p.x} cy={p.y} r={r+9} fill="#EEF5FB" stroke={C.blue} strokeOpacity=".35"/>:null}
    <IconG icon={p.icon} x={p.x} y={p.y} scale={p.scale}/>
    {p.dot?<circle cx={p.x+r*0.97} cy={p.y-r*0.97} r="4.5" fill={p.dot} stroke="#fff" strokeWidth="1.6"/>:null}
    {p.count!=null?(()=>{const t=fmt(p.count);const w=10+t.length*7.4;return <><rect x={p.x+8} y={p.y+10} width={w} height="17" rx="8.5" fill="#1F2E48"/><text x={p.x+8+w/2} y={p.y+22.5} textAnchor="middle" style={{fontSize:12,fontWeight:600,fill:'#fff'}}>{t}</text></>})():null}
    {(()=>{const lines=labelLines(p.label,p.role==='group'?2:1);return <>{lines.join(' ')===p.label?null:<title>{p.label}</title>}
     {lines.map((t,k)=><text key={k} x={p.x} y={p.y+39+k*15} textAnchor="middle" style={{fontSize:12.5,fontWeight:600,fill:C.text}}>{t}</text>)}
     {p.sub?<text x={p.x} y={p.y+39+lines.length*15} textAnchor="middle" style={{fontSize:12,fill:C.muted}}>{p.sub}</text>:null}</>})()}
   </g>})}
   {notes.map(nt=>{const on=selNote===nt.id;return <g key={nt.id} role={editing?'button':undefined} aria-label={'Подпись '+nt.text} onClick={e=>{if(!editing)return;e.stopPropagation();onNote?.(nt.id)}} style={editing?{cursor:'pointer'}:undefined}>
    {on?<rect x={nt.at.x-6} y={nt.at.y-16} width={nt.text.length*7.4+12} height="24" rx="4" fill="#EEF5FB" stroke={C.blue} strokeDasharray="3 2"/>:null}
    <text x={nt.at.x} y={nt.at.y} style={{fontSize:12,fontWeight:600,fill:C.muted}}>{nt.text}</text></g>})}
   {!places.length?<text x={W/2} y={H/2} textAnchor="middle" style={{fontSize:12,fill:C.muted}}>На площадке нет устройств с сетевыми данными</text>:null}
  </svg>
  {tip?<div className="tip" style={{left:tip.x,top:tip.y,flexDirection:'column',alignItems:'flex-start',maxWidth:360}}>{tip.text}</div>:null}
 </div>
 <div className="map-zoom" role="group" aria-label="Масштаб схемы"><button type="button" aria-label="Приблизить" disabled={z>=4} onClick={()=>zoomTo(z*1.25)}>+</button><button type="button" aria-label="Отдалить" disabled={z<=1} onClick={()=>zoomTo(z/1.25)}>−</button><span className="zoom-pct" aria-live="polite">{Math.round(z*100)} %</span><button type="button" aria-label="Вписать" disabled={z===1} onClick={()=>zoomTo(1)}>Вписать</button></div>
 </div>;
}

export type MapPlace=Place;
export type MapWire=Wire;
export type MapModel=ReturnType<typeof build>;
export const buildMap=build;
export {classText,speedText};

function hostDot(h:TopologyNode,hosts:Map<string,RegistryHost>,alarms:Map<string,Alarm>):string{
 const a=h.asset_uid?alarms.get(h.asset_uid):undefined;if(a)return a.severity==='crit'?C.bad:C.warn;
 const r=h.asset_uid?hosts.get(h.asset_uid):undefined;return !r?C.grey:r.freshness==='fresh'?C.ok:r.freshness==='stale'?C.warn:C.grey;
}
const worst=(dots:string[])=>dots.includes(C.bad)?C.bad:dots.includes(C.warn)?C.warn:dots.includes(C.ok)?C.ok:C.grey;

function build(topo:Topology,hosts:Map<string,RegistryHost>,alarms:Map<string,Alarm>,segments:Segment[],site:string,doc?:MapDocument){
 // макет 62: ручной слой — подпись, ярус (шлюз сегмента · ядро · распределение · доступ), зона, связи вручную, подписи на схеме
 const ov=(id:string)=>doc?.overrides[id];const nm=(n:TopologyNode)=>ov(n.id)?.label||n.label;
 const byId=new Map(topo.nodes.map(n=>[n.id,n]));
 const adj=new Map<string,{other:string;link:TopologyLink}[]>();
 for(const l of topo.links){for(const [a,b] of [[l.a,l.b],[l.b,l.a]]){const x=adj.get(a)??[];x.push({other:b,link:l});adj.set(a,x)}}
 const siteOfNode=(n:TopologyNode)=>n.site_id??(n.asset_uid?hosts.get(n.asset_uid)?.site_id:undefined);
 // подсети площадки — по большинству хостов; хосты подсети — связи host–subnet (L3)
 let subnets=topo.nodes.filter(n=>n.kind==='subnet').map(s=>{const hs=(adj.get(s.id)??[]).map(e=>byId.get(e.other)!).filter((h,i,all)=>h&&h.kind==='host'&&all.findIndex(x=>x?.id===h.id)===i);
  const votes=new Map<string,number>();for(const h of hs){const k=siteOfNode(h)??'';votes.set(k,(votes.get(k)??0)+1)}
  const best=[...votes].sort((a,b)=>b[1]-a[1])[0]?.[0]??'';return {s,hosts:hs,site:best}}).filter(x=>!site||x.site===site);
 // ISSUES №180: хост — в одной группе: сегмент обнаружения, затем самая узкая IPv4-подсеть (не /30–/32), затем остальные;
 // /16 из инвентаризации поверх /24 сегмента, IPv6 и точка-точка не дублируют хосты и не раздувают счётчик
 const segCidrs=new Set(segments.map(g=>g.cidr));
 const rank=(cidr:string)=>{const v6=cidr.includes(':');const bits=Number(cidr.split('/')[1]??0);return (segCidrs.has(cidr)?0:v6?3:bits>=30?2:1)*1000-(v6?0:bits)};
 const owner=new Map<string,string>();for(const x of [...subnets].sort((a,b)=>rank(a.s.label)-rank(b.s.label)))for(const h of x.hosts)if(!owner.has(h.id))owner.set(h.id,x.s.id);
 for(const x of subnets)x.hosts=x.hosts.filter(h=>owner.get(h.id)===x.s.id);
 subnets=subnets.filter(x=>x.hosts.length);
 const isSwitch=(n?:TopologyNode)=>{if(!n||n.kind!=='host')return false;const t=ov(n.id)?.tier;return t?t!=='gateway':n.device==='switch'};
 const isRouter=(n?:TopologyNode)=>{if(!n||n.kind!=='host')return false;const t=ov(n.id)?.tier;return t?t==='gateway':!!(n.router||n.device==='router')};
 const inSite=(n:TopologyNode)=>!site||siteOfNode(n)===site;
 const switches=topo.nodes.filter(n=>isSwitch(n)&&inSite(n));
 const routers=topo.nodes.filter(n=>isRouter(n)&&!isSwitch(n)&&inSite(n));
 const swNeighbors=(id:string)=>(adj.get(id)??[]).filter(e=>e.link.layer==='L2'&&isSwitch(byId.get(e.other))).length;
 const toRouter=(id:string)=>(adj.get(id)??[]).some(e=>isRouter(byId.get(e.other)));
 const core=switches.filter(s=>{const t=ov(s.id)?.tier;return t?t==='core'||t==='distribution':toRouter(s.id)||swNeighbors(s.id)>=2&&switches.length>2}).sort((a,b)=>a.label.localeCompare(b.label,'ru'));
 const coreIds=new Set(core.map(c=>c.id));
 const access=switches.filter(s=>!coreIds.has(s.id)).sort((a,b)=>a.label.localeCompare(b.label,'ru'));
 // подсеть — под коммутатором, к которому подключено больше всего её хостов (связи L2 по MAC)
 const subnetSwitch=new Map<string,string>();
 for(const x of subnets){const votes=new Map<string,number>();for(const h of x.hosts)for(const e of adj.get(h.id)??[])if(e.link.layer==='L2'&&isSwitch(byId.get(e.other)))votes.set(e.other,(votes.get(e.other)??0)+1);
  const best=[...votes].sort((a,b)=>b[1]-a[1])[0]?.[0];if(best)subnetSwitch.set(x.s.id,best)}
 const gws=topo.nodes.filter(n=>n.kind==='gateway'&&(adj.get(n.id)??[]).some(e=>routers.some(r=>r.id===e.other)||subnets.some(s=>s.s.id===e.other)));
 const places:Place[]=[],wires:Wire[]=[];
 // ярусы без пустых этажей (№180): нет ядра — доступ выше, нет доступа — подсети сразу под ядром/шлюзом
 const yTop=90,yCore=225,yAcc=core.length?400:225,yGrp=access.length?yAcc+145:core.length?yCore+175:gws.length||routers.length?yTop+175:yTop+60;
 // ярус 1: Интернет → шлюзы (в ряд)
 let x=90;const top:Place[]=[];
 if(gws.length||routers.length){top.push({id:'internet',role:'internet',x,y:yTop,label:'Интернет',sub:(gws.length>1?gws[0].label+' и ещё '+(gws.length-1):gws[0]?.label??''),icon:'cloud',scale:1.6});x+=COL}
 for(const r of routers){top.push({id:r.id,role:'router',x,y:yTop,base:r.label,label:nm(r),sub:roleName.router,icon:'router',scale:1.55,dot:hostDot(r,hosts,alarms),node:r});x+=COL}
 places.push(...top);
 for(let i=1;i<top.length;i++){const a=top[i-1],b=top[i];const link=topo.links.find(l=>l.layer==='L2'&&(l.a===a.id&&l.b===b.id||l.a===b.id&&l.b===a.id));
  wires.push({a,b,link,path:`M${a.x+22} ${yTop}L${b.x-22} ${yTop}`,mid:{x:(a.x+b.x)/2,y:yTop},vertical:false,ab:!link||link.a===a.id})}
 // ярус 2: ядро — первое под последним шлюзом, далее вправо
 const coreX0=top.length?top[top.length-1].x:110;
 const coreP=core.map((c,i)=>({id:c.id,role:'core' as Role,x:coreX0+i*200,y:yCore,base:c.label,label:nm(c),sub:ov(c.id)?.tier==='distribution'?'распределение':roleName.core,icon:'switch' as Icon,scale:1.55,dot:hostDot(c,hosts,alarms),node:c}));
 places.push(...coreP);
 const last=top[top.length-1];
 for(const c of coreP){const link=topo.links.find(l=>l.layer==='L2'&&(l.a===c.id||l.b===c.id)&&top.some(t=>l.a===t.id||l.b===t.id));
  const t=link?top.find(t=>link.a===t.id||link.b===t.id)!:c===coreP[0]?last:undefined;if(!t)continue;
  const e=elbow(t,c,yTop+58,yCore-27,(yTop+yCore)/2+10);wires.push({a:t,b:c,link,path:e.d,mid:e.mid,vertical:e.vertical,ab:!link||link.a===t.id})}
 for(let i=1;i<coreP.length;i++){const a=coreP[i-1],b=coreP[i];const link=topo.links.find(l=>l.layer==='L2'&&(l.a===a.id&&l.b===b.id||l.a===b.id&&l.b===a.id));
  if(link)wires.push({a,b,link,path:`M${a.x+25} ${yCore}L${b.x-25} ${yCore}`,mid:{x:(a.x+b.x)/2,y:yCore},vertical:false,ab:link.a===a.id})}
 // ярус 3–4: доступ и подсети под ним; подсети без коммутатора — под ядром/шлюзом
 const groupsOf=(sw:string)=>subnets.filter(s=>subnetSwitch.get(s.s.id)===sw);
 const orphan=subnets.filter(s=>!subnetSwitch.has(s.s.id)||!access.some(a=>a.id===subnetSwitch.get(s.s.id)));
 let gx=110;
 const groupPlace=(s:typeof subnets[number],px:number):Place=>{
  const seg=segments.find(g=>g.cidr===s.s.label&&g.site_id===s.site)??segments.find(g=>g.cidr===s.s.label);const kinds=new Map<string,number>();for(const h of s.hosts)kinds.set(h.device??'unknown',(kinds.get(h.device??'unknown')??0)+1);
  const main=[...kinds].sort((a,b)=>b[1]-a[1])[0]?.[0]??'server';
  const icon:Icon=main==='hypervisor'?'grid':main==='workstation'?'desk':main==='switch'||main==='router'?'bolt':'rack';
  // №199: роль по большинству хостов вводила в заблуждение («Гипервизоры» у обычной сети) — имя только у сегмента площадки
  const name=(seg?.name.replace(s.s.label,'').replace(/[\s·,(-]+$/,'').trim()||undefined)??(s.s.label.includes(':')?'IPv6':'Подсеть');
  return {id:s.s.id,role:'group',x:px,y:yGrp,base:name,label:ov(s.s.id)?.label||name,sub:s.s.label,icon,scale:1.2,dot:worst(s.hosts.map(h=>hostDot(h,hosts,alarms))),count:s.hosts.length,subnet:s.s.label,hosts:s.hosts,node:s.s}};
 for(const a of access){const gs=groupsOf(a.id);const span=Math.max(1,gs.length);const ax=gx+(span-1)*COL/2;
  const ap:Place={id:a.id,role:'access',x:ax,y:yAcc,base:a.label,label:nm(a),sub:roleName.access,icon:'switch',scale:1.2,dot:hostDot(a,hosts,alarms),node:a};places.push(ap);
  const up=topo.links.find(l=>l.layer==='L2'&&(l.a===a.id||l.b===a.id)&&coreP.some(c=>l.a===c.id||l.b===c.id));const cp=up?coreP.find(c=>up.a===c.id||up.b===c.id)!:coreP[0];
  if(cp){const e=elbow(cp,ap,yCore+58,yAcc-28,(yCore+yAcc)/2+20);wires.push({a:cp,b:ap,link:up,path:e.d,mid:e.mid,vertical:e.vertical,ab:!up||up.a===cp.id})}
  gs.forEach((s,i)=>{const g=groupPlace(s,gx+i*COL);places.push(g);const e=elbow(ap,g,yAcc+56,yGrp-28,(yAcc+yGrp)/2);wires.push({a:ap,b:g,path:e.d,mid:e.mid,vertical:e.vertical,ab:true})});
  gx+=span*COL}
 // подсети без коммутатора доступа — пунктиром от правого узла ядра (или шлюза): вправо на его уровне и вниз, мимо других узлов
 const parent=coreP[coreP.length-1]??top[top.length-1];
 // подсети без коммутатора — рядами по пять под шиной от шлюза: стояк идёт по границе колонок и не пересекает подписи
 const trunk=access.length?gx-COL/2:(parent?.x??0)+COL/2;
 orphan.forEach((s,i)=>{const g=groupPlace(s,gx+(i%PER)*COL);g.y=yGrp+Math.floor(i/PER)*135;places.push(g);
  if(parent)wires.push({a:parent,b:g,path:`M${parent.x+27} ${parent.y}H${trunk}V${g.y-50}H${g.x}V${g.y-28}`,mid:{x:g.x,y:g.y-39},vertical:true,ab:true,dashed:true})});
 // №254: перенесённые вручную узлы — на свои места, их связи — заново
 const moved=new Set<string>();for(const p of places){const pt=doc?.positions?.[p.id];if(pt){p.x=pt.x;p.y=pt.y;moved.add(p.id)}}
 if(moved.size)for(const w of wires){if(!moved.has(w.a.id)&&!moved.has(w.b.id))continue;const [a,b]=w.a.y<=w.b.y?[w.a,w.b]:[w.b,w.a];
  const e=b.y-a.y>90?elbow(a,b,a.y+40,b.y-28,(a.y+b.y)/2):{d:`M${a.x} ${a.y}L${b.x} ${b.y}`,mid:{x:(a.x+b.x)/2,y:(a.y+b.y)/2},vertical:false};w.path=e.d;w.mid=e.mid;w.vertical=e.vertical}
 const at=new Map(places.map(p=>[p.id,p]));
 for(const l of doc?.links??[]){const a=at.get(l.a),b=at.get(l.b);if(!a||!b)continue;const flat=Math.abs(a.y-b.y)<20,steep=Math.abs(a.x-b.x)<60;const mx=(a.x+b.x)/2+(steep&&!flat?90:0),my=flat?Math.min(a.y,b.y)-44:(a.y+b.y)/2;
  wires.push({a,b,manual:l.id,kind:l.kind,dashed:true,path:`M${a.x} ${a.y}Q${mx} ${my} ${b.x} ${b.y}`,mid:{x:mx,y:my},vertical:false,ab:true})}
 const zones:MapZone[]=[];for(const g of doc?.groups??[]){const ms=places.filter(p=>ov(p.id)?.zone===g.id);if(!ms.length)continue;
  const x0=Math.min(...ms.map(p=>p.x))-100,x1=Math.max(...ms.map(p=>p.x))+100,y0=Math.min(...ms.map(p=>p.y))-48,y1=Math.max(...ms.map(p=>p.y))+96;zones.push({id:g.id,label:g.label,x:x0,y:y0,w:x1-x0,h:y1-y0})}
 const notes=doc?.notes??[];
 const W=Math.max(840,...places.map(p=>p.x+105),...zones.map(z=>z.x+z.w+20),...notes.map(n=>n.at.x+n.text.length*7.4+20)),H=places.length?Math.max(...places.map(p=>p.y+100),...zones.map(z=>z.y+z.h+20),...notes.map(n=>n.at.y+20)):400;
 const X0=Math.min(0,...places.map(p=>p.x-90),...zones.map(z=>z.x-20),...notes.map(n=>n.at.x-20)),Y0=Math.min(0,...places.map(p=>p.y-60),...zones.map(z=>z.y-20),...notes.map(n=>n.at.y-30));
 const total=owner.size;
 const counters=topo.links.some(l=>!!l.load);
 return {places,wires,zones,notes,X0,Y0,W,H,total,counters};
}

// путь от Интернета до узла по связям (для панели узла): Интернет › шлюз › ядро › доступ
export function pathTo(topo:Topology,target:string):string[]{
 const byId=new Map(topo.nodes.map(n=>[n.id,n]));const adj=new Map<string,string[]>();
 for(const l of topo.links){(adj.get(l.a)??adj.set(l.a,[]).get(l.a)!).push(l.b);(adj.get(l.b)??adj.set(l.b,[]).get(l.b)!).push(l.a)}
 const start=topo.nodes.filter(n=>n.kind==='gateway').map(n=>n.id);const prev=new Map<string,string>();const seen=new Set(start);const qu=[...start];
 while(qu.length){const c=qu.shift()!;if(c===target)break;for(const o of adj.get(c)??[]){const n=byId.get(o);if(seen.has(o)||!n||n.kind==='subnet')continue;seen.add(o);prev.set(o,c);qu.push(o)}}
 if(!prev.has(target))return [];const out:string[]=[];let c:string|undefined=prev.get(target);while(c){const n=byId.get(c);out.unshift(n?.kind==='gateway'?'Интернет':n?.label??c);c=prev.get(c)}return out;
}

export function useNetData(onExpired:()=>void){
 const [topo,topoErr,reloadTopo]=useLoad<Topology>(()=>api.topology(),[],onExpired);
 const [reg]=useLoad<RegistryHost[]>(async()=>{const out:RegistryHost[]=[];for(let off=0;off<5000;off+=500){const p=await api.hosts({limit:500,offset:off});out.push(...p.items);if(p.items.length<500)break}return out},[],onExpired);
 const [al]=useLoad(()=>api.alarms({state:'open',limit:500}),[],onExpired);
 const [segs]=useLoad(()=>c58.segments({state:'active'}),[],onExpired);
 const [cols]=useLoad(()=>c58.collectors(),[],onExpired);
 const hosts=useMemo(()=>new Map((reg??[]).map(h=>[h.asset_uid,h])),[reg]);
 const alarms=useMemo(()=>{const m=new Map<string,Alarm>();for(const a of al?.items??[]){const x=m.get(a.asset_uid);if(!x||a.severity==='crit'&&x.severity!=='crit')m.set(a.asset_uid,a)}return m},[al]);
 return {ready:!!(topo&&reg&&al&&segs),topo,topoErr,reloadTopo,hosts,alarms,segments:segs?.items??[],collectors:cols?.items??[]};
}

export {Fragment};

// Панель узла поверх схемы (макет 12): хост — тип, IP, порт подключения, путь, система, состояние; подсеть — состав
// и хосты (выбор — панель хоста); устройство — порты связей с загрузкой. «Показать в «Хостах»», «Сканировать».
const classText:Record<string,string>={server:'сервер',workstation:'АРМ',virtual_machine:'ВМ',hypervisor:'гипервизор',router:'маршрутизатор',switch:'коммутатор',unknown:'устройство'};
export function NodePanel({csrf,place,topo,hosts,alarms,segments,onClose,onOpenAsset,onOpenHosts,onPick}:{csrf:string;place:Place;topo:Topology;hosts:Map<string,RegistryHost>;alarms:Map<string,Alarm>;segments:Segment[];onClose:()=>void;onOpenAsset:(uid:string)=>void;onOpenHosts:()=>void;onPick:(p:Place)=>void}){
 const [note,setNote]=useState('');
 const byId=new Map(topo.nodes.map(n=>[n.id,n]));
 const linksOf=(id:string)=>topo.links.filter(l=>l.a===id||l.b===id);
 const tagOf=(asset?:string)=>{const a=asset?alarms.get(asset):undefined;return a?<span className={'tag '+(a.severity==='crit'?'m':'y')}>{a.severity==='crit'?'авария':'внимание'}</span>:null};
 const close=<button className="drawer-x" aria-label="Закрыть" onClick={onClose}>×</button>;
 if(place.role==='group'){const hs=place.hosts??[];
  // паспорт подсети (C53.05): неизвестный шлюз, один IP у разных активов, хосты без свежего сбора
  const own=linksOf(place.id);const gws=own.map(l=>byId.get(l.a===place.id?l.b:l.a)).filter((g):g is TopologyNode=>g?.kind==='gateway');
  const conflicts=own.reduce((t,l)=>t+(l.conflicts?.length??0),0);const stale=hs.filter(h=>hosts.get(h.asset_uid??'')?.freshness!=='fresh').length;
  const anomalies=[...gws.filter(g=>!g.asset_uid).map(g=>'Неизвестный шлюз '+g.label+' — не найден в реестре'),...(conflicts?['Один IP у разных активов: '+conflicts+' связ.']:[]),...(stale?[stale+' '+plural(stale,'устройство','устройства','устройств')+' без свежего сбора']:[])];
  return <div className="side-r slide net-panel" role="complementary" aria-label={'Подсеть '+place.sub} style={{width:360}}>{close}
   <div style={{display:'flex',alignItems:'center',gap:8}}><h2 style={{fontFamily:'Manrope',fontSize:19,margin:0}}>{place.label}</h2></div>
   <dl className="kv"><dt>Сеть</dt><dd className="mono">{place.sub}</dd><dt>Хостов</dt><dd>{fmt(hs.length)}</dd>
    <dt>Шлюз</dt><dd>{gws.map(g=>g.label+(g.asset_uid?'':' (неизвестный)')).join(', ')||'—'}</dd></dl>
   <div className="card"><h3>Аномалии · {anomalies.length}</h3>{anomalies.length?<div className="lst">{anomalies.map((x,i)=><div key={i} className="problem-text">{x}</div>)}</div>:<p className="muted">Не найдено.</p>}</div>
   <div className="card"><h3>Хосты</h3><div className="lst">{hs.slice(0,200).map(h=>{const r=h.asset_uid?hosts.get(h.asset_uid):undefined;
    return <div key={h.id}><button className="a" style={{color:'var(--text)'}} onClick={()=>onPick({id:h.id,role:'host',x:0,y:0,label:h.label,sub:'',icon:'rack',scale:1,node:h})}>{h.label}</button><b>{r?.ip??h.detail??''}</b></div>})}</div></div>
   <div className="toolbar"><button className="btn s p" onClick={onOpenHosts}>Показать в «Хостах»</button></div>
  </div>}
 const n=place.node;const asset=n?.asset_uid;const r=asset?hosts.get(asset):undefined;const a=asset?alarms.get(asset):undefined;
 const isHost=n?.kind==='host'&&n.device!=='switch'&&!(n.router||n.device==='router');
 const access=n?linksOf(n.id).filter(l=>l.layer==='L2').map(l=>({l,o:byId.get(l.a===n.id?l.b:l.a)})).find(x=>x.o?.device==='switch'):undefined;
 const portText=access?[access.o!.label,access.l.a===n!.id?access.l.port_b:access.l.port_a,speedText(access.l.speed_mbps)].filter(Boolean).join(' · '):'—';
 const path=n?pathTo(topo,n.id):[];
 const ip=r?.ip??n?.detail??'';
 // №284: тот же адрес бывает на другой площадке — сканирует коллектор площадки узла
 const site=n?.site_id??r?.site_id;const scanner=segments.filter(g=>g.site_id===site&&inCidr(ip,g.cidr)).sort((x,y)=>Number(y.cidr.split('/')[1])-Number(x.cidr.split('/')[1]))[0]?.collector_id;
 return <div className="side-r slide net-panel" role="complementary" aria-label={place.label} style={{width:360}}>{close}
  <div style={{display:'flex',alignItems:'center',gap:8}}><h2 style={{fontFamily:'Manrope',fontSize:19,margin:0}}>{place.label}</h2>{tagOf(asset)}</div>
  <dl className="kv">
   <dt>Тип</dt><dd>{[classText[n?.device??(isHost?'server':'unknown')]??'устройство',r?.platforms?.[0]?.name?(r.platforms[0].name):'',!isHost?roleName[place.role]:''].filter(Boolean).join(' · ')}</dd>
   {ip?<><dt>IP</dt><dd className="mono">{ip}</dd></>:null}
   {isHost?<><dt>Порт</dt><dd>{portText}</dd></>:null}
   {path.length?<><dt>Путь</dt><dd>{path.join(' › ')}</dd></>:null}
   {r?<><dt>Система</dt><dd>{r.system_name?<><a>{r.system_name}</a>{r.component_name?' › '+r.component_name:''}</>:<span className="muted">вне систем</span>}</dd></>:null}
   <dt>Состояние</dt><dd>{a?<><span className={'dot '+(a.severity==='crit'?'ba':'wa')}/>{a.label} {Math.round(a.last_value)}{a.metric.endsWith('pct')||a.metric.includes('cpu')||a.metric.includes('mem')||a.metric.includes('disk')?' %':''} · {since(a.opened_at)}</>:r?<><span className={'dot '+(r.freshness==='fresh'?'ok':r.freshness==='stale'?'wa':'gr')}/>{r.freshness==='fresh'?'норма':r.freshness==='stale'?'данные устарели':'нет данных'}</>:<span className="muted">—</span>}</dd>
  </dl>
  {!isHost&&n?<div className="card"><h3>Связи</h3><div className="lst">{linksOf(n.id).filter(l=>l.layer==='L2'&&byId.get(l.a===n.id?l.b:l.a)?.device==='switch'||l.load).map((l,i)=>{const o=byId.get(l.a===n.id?l.b:l.a);
   return <div key={i}>{(l.a===n.id?l.port_a:l.port_b)??''} → {o?.label??'?'}<b>{[speedText(l.speed_mbps),l.lacp?'LACP ×'+l.lacp:'',l.load?Math.round(l.load.pct)+' %':''].filter(Boolean).join(' · ')}</b></div>})}</div></div>:null}
  {note?<div className="note" role="status">{note}</div>:null}
  <div className="toolbar">{asset?<button className="btn s p" onClick={()=>onOpenAsset(asset)}>Показать в «Хостах»</button>:<button className="btn s p" onClick={onOpenHosts}>Показать в «Хостах»</button>}
   {ip&&/^\d+\.\d+\.\d+\.\d+$/.test(ip)?<button className="btn s" onClick={()=>void c58.scan(csrf,ip,scanner).then(x=>setNote('Сканирование поставлено: '+x.network_name)).catch(e=>setNote(e instanceof Error?e.message:'Адрес вне сегментов'))}>Сканировать</button>:null}</div>
 </div>;
}

// C58.10 (макет 24): «Без связей · N» — узлы площадки без связи L2 с причиной; «Связать…» — коммутатор и порт вручную.
const reasonText:Record<UnlinkedReason,string>={no_l2:'нет LLDP и MAC в таблицах',port_unknown:'порт не найден',ping_only:'только ответ на ping',routed:'за маршрутизатором',snmp_down:'SNMP не отвечает',collector_offline:'коллектор не на связи'};
export function UnlinkedPanel({csrf,items,switches,canWrite,onClose,onLinked}:{csrf:string;items:TopologyUnlinked[];switches:TopologySwitch[];canWrite:boolean;onClose:()=>void;onLinked:(note:string)=>void}){
 const [all,setAll]=useState(false),[cur,setCur]=useState<TopologyUnlinked|null>(null),[sw,setSw]=useState(''),[port,setPort]=useState(''),[busy,setBusy]=useState(false),[err,setErr]=useState('');
 const shown=all?items:items.slice(0,6);
 const own=(u:TopologyUnlinked)=>{const x=switches.filter(s=>s.site_id===u.site_id);return x.length?x:switches};
 const pickPort=(s?:TopologySwitch)=>(s?.ports.find(p=>!p.up)??s?.ports[0])?.name??'';
 function start(u:TopologyUnlinked){const list=own(u),s=list.find(x=>x.ports.some(p=>!p.up))??list[0];setCur(u);setSw(s?.target_id??'');setPort(pickPort(s));setErr('')}
 const curSw=switches.find(s=>s.target_id===sw);
 async function link(){if(!cur||!sw||!port)return;setBusy(true);setErr('');
  try{await api.setL2Link(csrf,{...(cur.asset_uid?{asset_uid:cur.asset_uid}:{ip:cur.ip}),target_id:sw,port});onLinked(cur.label+' связан: '+(curSw?.label??'')+' · '+port);setCur(null)}
  catch(e){setErr(e instanceof ApiError&&e.status===422?'Порт не найден в отчёте коммутатора':'Не удалось связать')}finally{setBusy(false)}}
 return <div className="side-r slide net-panel" role="complementary" aria-label="Без связей" style={{width:360}}>
  <button className="drawer-x" aria-label="Закрыть" onClick={onClose}>×</button>
  <div style={{display:'flex',alignItems:'center',gap:8,paddingRight:36}}><h2 style={{fontFamily:'Manrope',fontSize:15,margin:0,flex:1}}>Без связей · {fmt(items.length)}</h2><span className="tag y">схема неполная</span></div>
  <div className="card"><div className="lst unl">{shown.map(u=><div key={u.node}><span><b>{u.label}</b><small>{u.ip} · {reasonText[u.reason]}</small></span>
   {canWrite&&switches.length?<button className="a" aria-label={'Связать '+u.label} onClick={()=>start(u)}>Связать…</button>:null}</div>)}
   {!all&&items.length>6?<div><button className="a" style={{color:'var(--text-2)'}} onClick={()=>setAll(true)}>ещё {fmt(items.length-6)}</button></div>:null}
   {!items.length?<div className="muted">Все устройства площадки связаны</div>:null}</div></div>
  {cur?<div className="card pad" role="form" aria-label={'Связать '+cur.label}><h3>Связать {cur.label}</h3>
   <Drop block variant="inp" aria="Коммутатор" label={'Коммутатор: '+(curSw?.label??'—')} value={sw} options={own(cur).map(s=>[s.target_id,s.label] as [string,string])} onChange={v=>{setSw(v);setPort(pickPort(switches.find(s=>s.target_id===v)))}}/>
   <Drop block variant="inp" aria="Порт" label={'Порт: '+(port||'—')} value={port} options={(curSw?.ports??[]).map(p=>[p.name,p.name+(p.up?'':' · свободен')] as [string,string])} onChange={setPort}/>
   {err?<div className="err" role="alert">{err}</div>:null}
   <div className="toolbar" style={{justifyContent:'flex-end'}}><button className="btn s" onClick={()=>setCur(null)}>Отмена</button><button className="btn s p" disabled={busy||!sw||!port} onClick={()=>void link()}>Связать</button></div></div>:null}
 </div>;
}
