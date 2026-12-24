import {useEffect,useState} from 'react';
import {c58,errorMessage,type Segment,type SegmentProposal} from './api';
import {useOutside} from './mk';

// №206: «Шире /22 — включить частями» — окно вместо window.prompt. Подставляет /24 с адресом коллектора на этой сети
// (адрес интерфейса из отчёта сетей коллектора), до подтверждения показывает, какие именно сегменты будут заведены.

const ip2n=(s:string)=>{const m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());if(!m)return null;const o=m.slice(1).map(Number);return o.some(x=>x>255)?null:((o[0]<<24)>>>0)+(o[1]<<16)+(o[2]<<8)+o[3]};
const n2ip=(n:number)=>[n>>>24,(n>>>16)&255,(n>>>8)&255,n&255].join('.');
type Net={base:number;bits:number};
export const parseCIDR=(s:string):Net|null=>{const [a,b]=s.trim().split('/');const n=ip2n(a??'');const bits=Number(b);if(n===null||!/^\d{1,2}$/.test(b??'')||bits>32)return null;const mask=bits?(~0<<(32-bits))>>>0:0;return {base:(n&mask)>>>0,bits}};
const show=(x:Net)=>n2ip(x.base)+'/'+x.bits;
const overlap=(a:Net,b:Net)=>contains(a,b.base)||contains(b,a.base);
const contains=(p:Net,n:number)=>p.bits===0||((n^p.base)>>>(32-p.bits))===0;
/** Часть /24 (или сама сеть, если она уже) с адресом внутри сети предложения. */
export const partWith=(parent:Net,addr:number,bits=24):Net=>{const b=Math.max(bits,parent.bits);return parseCIDR(n2ip(addr)+'/'+b)!};

export function PartsDialog({p,onClose,onAccept}:{p:SegmentProposal;onClose:()=>void;onAccept:(parts:string[])=>Promise<void>}){
 const ref=useOutside(true,onClose);
 const parent=parseCIDR(p.cidr);
 const [segs]=useState(()=>c58.segments({site:p.site_id}).catch(()=>({items:[],total:0})));
 const [existing,setExisting]=useState<{items:Segment[]}|null>(null);
 useEffect(()=>{let live=true;void segs.then(x=>{if(live)setExisting(x)});return ()=>{live=false}},[segs]);
 const [text,setText]=useState(''),[hint,setHint]=useState<string|null>(null),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null);
 useEffect(()=>{if(!existing)return;let live=true;c58.collectorNetworks(p.collector_id).then(x=>{if(!live||!parent)return;
  const own=x.interfaces.flatMap(i=>i.addresses.map(a=>({i:i.name,a:ip2n(a.split('/')[0])}))).filter(z=>z.a!==null&&contains(parent,z.a));
  // №231: уже заведённая часть (сегмент stand и т.п.) не подставляется
  const ex=(existing?.items??[]).map(x=>parseCIDR(x.cidr)).filter((z):z is Net=>!!z);
  const fresh=own.find(z=>!ex.some(e=>overlap(e,partWith(parent,z.a!))));
  if(fresh){setText(t=>t||show(partWith(parent,fresh.a!)));setHint('адрес коллектора '+n2ip(fresh.a!)+(fresh.i?' ('+fresh.i+')':''))}
  else if(own.length)setHint('часть с адресом коллектора '+n2ip(own[0].a!)+' уже заведена — укажите другие части');
  else setHint('адрес коллектора в этой сети не найден — укажите части вручную')
 }).catch(()=>{if(live)setHint('сети коллектора не получены — укажите части вручную')});return ()=>{live=false}},[p.proposal_id,existing]);
 const raw=text.split(/[,\s]+/).filter(Boolean);
 const parts=raw.map(r=>({r,n:parseCIDR(r)}));
 const dup=parts.map(x=>{const s=x.n&&(existing?.items??[]).find(g=>{const e=parseCIDR(g.cidr);return !!e&&overlap(e,x.n!)});return s?{n:x.n,s}:null}).find(Boolean)??null;
 const bad=!parent?'неверная сеть предложения':!raw.length?'укажите хотя бы одну часть':raw.length>16?'не больше 16 частей':
  parts.find(x=>!x.n)?'«'+parts.find(x=>!x.n)!.r+'» — не сеть IPv4 с маской':parts.find(x=>x.n!.bits<22)?show(parts.find(x=>x.n!.bits<22)!.n!)+' шире /22':
  parts.find(x=>!contains(parent,x.n!.base)||x.n!.bits<parent.bits)?show(parts.find(x=>!contains(parent,x.n!.base)||x.n!.bits<parent.bits)!.n!)+' вне '+p.cidr:dup?show(dup.n!)+' уже заведена: сегмент «'+dup.s.name+'» '+dup.s.cidr:null;
 const size=(x:Net)=>x.bits>=31?2**(32-x.bits):2**(32-x.bits)-2;
 async function save(){if(bad)return;setBusy(true);setErr(null);try{await onAccept(parts.map(x=>show(x.n!)))}catch(e){setErr(e)}finally{setBusy(false)}}
 return <div className="pop" ref={ref} role="dialog" aria-label="Включить частями" style={{position:'fixed',left:'50%',top:'18vh',transform:'translateX(-50%)',zIndex:60,width:400,maxWidth:'calc(100vw - 32px)',fontWeight:400,color:'var(--text)',fontSize:13,boxShadow:'0 12px 40px rgba(16,24,40,.18)'}}>
  <b style={{fontSize:13.5}}>Сеть <span className="mono">{p.cidr}</span> шире /22</b>
  <div className="t2">Сегмент не шире /22. Укажите части через запятую{hint?' · '+hint:''}.</div>
  <div><div className="lbl">Части</div><input className="inp mono" aria-label="Части сети" value={text} onChange={e=>setText(e.target.value)} placeholder="10.170.107.0/24"/></div>
  {!bad?<div className="t2" aria-label="Будут заведены">Будут заведены: {parts.map(x=><span key={x.r} className="mono" style={{marginRight:8}}>{show(x.n!)} ({n2ip(x.n!.base)}–{n2ip(x.n!.base+2**(32-x.n!.bits)-1)}, {size(x.n!)} адр.)</span>)}</div>:<div className="t2" role="status">{bad}</div>}
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div style={{display:'flex',gap:8,justifyContent:'flex-end'}}><button className="btn s" onClick={onClose}>Отмена</button><button className="btn s p" disabled={busy||!!bad} title={bad??undefined} onClick={()=>void save()}>Включить {parts.length>1?parts.length+' части':''}</button></div>
 </div>;
}
