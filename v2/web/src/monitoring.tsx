import {useState} from 'react';
import {api,errorMessage,ApiError,type HostMetrics,type MetricRange,type MetricSeries} from './api';
import {useLoad} from './ui';
import {HostAlarms} from './alarms';

// C55.01 (макет 16): вкладка «Мониторинг» карточки хоста — графики ЦП, памяти, дисков и сети из VictoriaMetrics
// (точка 5 мин от агента). Пороги, тревоги и доступность — C55.02 (правая панель макета появится с ними).
const ranges:[MetricRange,string][]=[['1h','1 ч'],['24h','24 ч'],['7d','7 дн'],['30d','30 дн'],['13mo','13 мес.']];
const palette=['#1E7BB0','#D9A21B','#1E9E62','#8a5cd0','#C4251A','#4A5566']; // итоговые макеты: розовый — только бренд

const ago=(iso:string|null)=>{if(!iso)return '—';const s=Math.max(0,Math.round((Date.now()-Date.parse(iso))/1000));return s<90?s+' с назад':s<5400?Math.round(s/60)+' мин назад':s<172800?Math.round(s/3600)+' ч назад':Math.round(s/86400)+' дн назад'};
const pct=(v:number|null|undefined)=>v==null?'—':Math.round(v)+' %';
const bps=(v:number|null|undefined)=>v==null?'—':v>=1e9?(v/1e9).toFixed(1)+' Гбит/с':v>=1e6?(v/1e6).toFixed(1)+' Мбит/с':v>=1e3?Math.round(v/1e3)+' кбит/с':Math.round(v)+' бит/с';
const last=(s?:MetricSeries)=>{if(!s)return null;for(let i=s.points.length-1;i>=0;i--){const v=s.points[i][1];if(v!=null)return v}return null};
const uptime=(sec:number|null)=>sec==null?'—':sec>=86400?Math.floor(sec/86400)+' дн':sec>=3600?Math.floor(sec/3600)+' ч':Math.floor(sec/60)+' мин';

function tick(ts:number,range:MetricRange){const d=new Date(ts*1000);return range==='1h'||range==='24h'?d.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'}):d.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})}

// Chart — линии рядов в общем масштабе; max — верх шкалы (100 для процентов, иначе по данным). Разрыв — где точки нет.
function Chart({lines,max,from,to,range,fmt,limit}:{lines:{s:MetricSeries;color:string;dash?:boolean}[];max?:number;from:number;to:number;range:MetricRange;fmt:(v:number)=>string;limit?:number|null}){
 const W=560,H=150,P=4;
 const top=max??Math.max(1,...lines.flatMap(l=>l.s.points.map(p=>p[1]??0)))*1.1;
 const x=(t:number)=>P+(t-from)/(to-from||1)*(W-2*P),y=(v:number)=>H-P-v/top*(H-2*P);
 const path=(s:MetricSeries)=>{let d='',gap=true;for(const [t,v] of s.points){if(v==null){gap=true;continue}d+=(gap?'M':'L')+x(t).toFixed(1)+' '+y(v).toFixed(1)+' ';gap=false}return d};
 const marks=[0,0.25,0.5,0.75,1].map(k=>from+(to-from)*k);
 return <div className="mon-chart">
  <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label="график">
   {[0.25,0.5,0.75].map(k=><line key={k} x1={0} x2={W} y1={H*k} y2={H*k} className="mon-grid"/>)}
   {limit!=null?<line x1={0} x2={W} y1={y(limit)} y2={y(limit)} stroke="#C4251A" strokeWidth={1.2} strokeDasharray="6 4" vectorEffect="non-scaling-stroke"/>:null}
   {lines.map((l,i)=><path key={i} d={path(l.s)} fill="none" stroke={l.color} strokeWidth={1.6} strokeDasharray={l.dash?'4 3':undefined} vectorEffect="non-scaling-stroke"/>)}
  </svg>
  <div className="mon-axis"><span className="muted">{fmt(top)}</span></div>
  <div className="mon-ticks">{marks.map((t,i)=><span key={i}>{i===4?'сейчас':tick(t,range)}</span>)}</div>
 </div>;
}

export function MonitoringTab({asset,onExpired}:{asset:string;onExpired:()=>void}){
 const [range,setRange]=useState<MetricRange>('24h');
 const [d,error]=useLoad<HostMetrics>(()=>api.hostMetrics(asset,range),[asset,range],onExpired);
 const get=(m:MetricSeries['metric'],stat:MetricSeries['stat'])=>d?.series.find(s=>s.metric===m&&s.stat===stat);
 const now=Date.now()/1000;
 const span={'1h':3600,'24h':86400,'7d':7*86400,'30d':30*86400,'13mo':395*86400}[range];
 const from=now-span;
 const disks=(d?.series??[]).filter(s=>s.metric==='disk_used_pct');
 const cpu=get('cpu_pct','avg'),mem=get('memory_pct','avg'),netIn=get('net_in_bps','avg'),netOut=get('net_out_bps','avg');
 const any=(d?.series.length??0)>0;
 // итоговый макет 11: порог пунктиром, «выше порога X % уже N мин» / «норма», справа — тревоги, службы, доступность
 const [th]=useLoad(()=>api.thresholds().catch(()=>null),[],onExpired);
 const [al]=useLoad(()=>api.alarms({state:'open',asset,limit:50}).catch(()=>null),[asset],onExpired);
 const alarmOf=(m:string)=>(al?.items??[]).filter(a=>a.metric===m).sort((x,y)=>(x.severity==='crit'?0:1)-(y.severity==='crit'?0:1))[0];
 const limitOf=(m:string)=>{const t=th?.items.find(x=>x.metric===m&&x.scope_kind==='default');if(!t)return null;const a=alarmOf(m);return a?.severity==='crit'?(t.crit_value??t.warn_value):(t.warn_value??t.crit_value)};
 const note=(m:string,v:number|null)=>{const a=alarmOf(m),lim=limitOf(m);if(a){const mins=Math.max(1,Math.round((Date.now()-Date.parse(a.opened_at))/60000));return <span className="mon-note">выше порога {lim??''}{lim!=null?'\u00a0%':''} уже {mins<120?mins+' мин':Math.round(mins/60)+' ч'}</span>}return v==null?null:<span className="mon-note">{lim!=null&&v>lim?'выше порога':'норма'}</span>};
 const tone=(m:string)=>{const a=alarmOf(m);return a?(a.severity==='crit'?' bad':' warn'):''};
 const unavailable=error instanceof ApiError&&error.code==='METRICS_UNAVAILABLE';
 return <div className="card-pad mon"><div className="mon-side"><div>
  <div className="mon-bar">
   <div className="range-btns" role="group" aria-label="Период">{ranges.map(([k,l])=><button key={k} className={range===k?'active':''} aria-pressed={range===k} onClick={()=>setRange(k)}>{l}</button>)}</div>
   {d?.configured?<span className="muted">точка 5 мин · последняя {ago(d.last_point_at)}</span>:null}
  </div>
  {error&&!unavailable?<p className="problem-text pad">{errorMessage(error)}</p>:null}
  {unavailable?<p className="muted pad">Хранилище метрик временно недоступно.</p>:null}
  {d&&!d.configured?<section className="panel"><div className="pad"><b>Мониторинг не настроен.</b> <span className="muted">Центру нужен адрес VictoriaMetrics (metrics_url в настройках центра) — см. OPERATIONS §19.</span></div></section>:null}
  {d&&d.configured&&!any?<section className="panel"><div className="pad"><b>Метрик за период нет.</b> <span className="muted">Метрики шлёт агент Linux (run12) раз в 5 мин; у хостов без агента и Windows — следующим шагом C55.</span></div></section>:null}
  {d&&any?<div className="mon-grid2">
   <section className="panel"><header><h3>ЦП, загрузка</h3><span className="muted">мин / сред / макс за {d.step_seconds/60>=60?d.step_seconds/3600+' ч':d.step_seconds/60+' мин'}</span></header>
    <div className="pad"><div className={'mon-big'+tone('cpu_pct')}>{pct(last(cpu))} {note('cpu_pct',last(cpu))}</div>
     <Chart range={range} from={from} to={now} max={100} fmt={pct} limit={limitOf('cpu_pct')} lines={cpu?[{s:cpu,color:palette[0]}]:[]}/></div></section>
   <section className="panel"><header><h3>Память</h3><span className="muted">{d.memory_total_mb!=null?'из '+(d.memory_total_mb>=1024?Math.round(d.memory_total_mb/1024)+' ГБ':Math.round(d.memory_total_mb)+' МБ'):''}</span></header>
    <div className="pad"><div className={'mon-big'+tone('memory_pct')}>{pct(last(mem))} {note('memory_pct',last(mem))}</div><Chart range={range} from={from} to={now} max={100} fmt={pct} limit={limitOf('memory_pct')} lines={mem?[{s:mem,color:palette[0]}]:[]}/></div></section>
   <section className="panel"><header><h3>Диски, заполнение</h3><span className="muted">по томам</span></header>
    <div className="pad"><div className={'mon-big'+tone('disk_used_pct')}>{pct(Math.max(...disks.map(s=>last(s)??0),0)||null)} <span className="mon-legend">{disks.map((s,i)=><span key={s.label}><i style={{background:palette[i%palette.length]}}/>{s.label}: {pct(last(s))}</span>)}</span></div>
     <Chart range={range} from={from} to={now} max={100} fmt={pct} limit={limitOf('disk_used_pct')} lines={disks.map((s,i)=>({s,color:palette[i%palette.length]}))}/></div></section>
   <section className="panel"><header><h3>Сеть</h3><span className="muted">вх / исх</span></header>
    <div className="pad"><div className="mon-big">{bps(last(netIn))} / {bps(last(netOut))} <span className="mon-legend"><span><i style={{background:palette[0]}}/>вх</span><span><i style={{background:palette[5]}}/>исх</span></span></div>
     <Chart range={range} from={from} to={now} fmt={bps} lines={[...(netIn?[{s:netIn,color:palette[0]}]:[]),...(netOut?[{s:netOut,color:palette[5]}]:[])]}/></div></section>
  </div>:null}
 </div><aside><HostAlarms asset={asset} onExpired={onExpired}/>
  {d&&d.services.length?<section className="panel"><header><h3>Службы из эталона</h3></header><table className="panel-table"><tbody>{d.services.map(x=><tr key={x.name}><td><span className={'hdot h-'+(x.running?'green':'red')}/> {x.name}</td><td className={x.running?'muted':'problem-text'}>{x.running?'работает':'остановлена'}</td></tr>)}</tbody></table></section>:null}
  {d&&(d.availability||any)?<section className="panel"><header><h3>Доступность</h3><span className="muted">{d.availability?'с коллектора · раз в 1 мин':'по данным агента'}</span></header><table className="panel-table"><tbody>{d.availability?<tr><td>ping / TCP</td><td>{d.availability.reachable?'отвечает':<span className="problem-text">нет ответа</span>}{d.availability.pct_24h!=null?' · '+Math.round(d.availability.pct_24h*10)/10+'\u00a0% за 24 ч':''}</td></tr>:null}{d.availability?<tr><td>Проверено</td><td>{ago(d.availability.last_at)}</td></tr>:null}<tr><td>Время работы</td><td>{uptime(last(get('uptime_seconds','value')))}</td></tr></tbody></table></section>:null}</aside></div></div>;
}
