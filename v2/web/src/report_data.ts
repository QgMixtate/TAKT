import {api,c58,type Alarm,type Certificate,type RegistryHost} from './api';
import {metricName} from './alarms';
import {alarmText,classNames} from './hosts';
import {n,since} from './mk';
import {reasons} from './reconciliation';
import type {FDef} from './filters';
import type {ReportBlock} from './api';

// Наборы данных своих отчётов. Строки берутся из обычных API — видно ровно то, что разрешено пользователю.
// personal — персональные данные: столбец попадает в отчёт только с флажком «Персональные данные».

type Val=string|number|boolean|null|undefined|string[];
type Col<T>={key:string;label:string;get:(r:T)=>Val;show?:(v:string)=>string;personal?:boolean;date?:boolean};
// S4, панель: tone — цвет значения столбца; link — что открывает строка (столбец at); share — подпись доли в плитке
export type Tone=''|'yellow'|'red';
export type Link={kind:'asset'|'system';id:string};
type Live<T>={tone?:(r:T,key:string)=>Tone;link?:(r:T)=>Link|null;at?:string;share?:string};
export type Dataset={name:string;load:(open?:boolean)=>Promise<unknown[]>;cols:Col<unknown>[];base:string[]}&Live<unknown>;
const ds=<T,>(name:string,load:(open?:boolean)=>Promise<T[]>,base:string[],cols:Col<T>[],live:Live<T>={})=>({name,load,base,cols,...live}) as unknown as Dataset;
const daysLeft=(v:string)=>(new Date(v).getTime()-Date.now())/864e5;
const certTerm=(c:Certificate)=>{const d=daysLeft(c.not_after);return d<0?'expired':d<=30?'expiring':'ok'};
const hostTone=(h:RegistryHost,k:string):Tone=>k==='name'||k==='alarm'?(h.monitor?.alarm?(h.monitor.alarm.severity==='crit'?'red':'yellow'):''):k==='freshness'?(h.freshness==='stale'?'yellow':''):k==='os'||k==='support'?(h.os_support==='ended'?'yellow':''):'';
const alarmTone=(a:Alarm,k:string):Tone=>['host','site','severity','state','metric','systems'].includes(k)&&a.state==='open'?(a.severity==='crit'?'red':'yellow'):'';
const colorTone=(c:string|undefined,k:string):Tone=>k==='state'&&(c==='red'||c==='yellow')?c:'';

export const MAX_ROWS=20000;
async function pages<T>(size:number,get:(offset:number)=>Promise<T[]>){const out:T[]=[];for(let o=0;o<MAX_ROWS;o+=size){const p=await get(o);out.push(...p);if(p.length<size)break}return out}
const named=(m:Record<string,string>)=>(v:string)=>m[v]??v;
const crit=named({unknown:'не задана',low:'низкая',medium:'средняя',high:'высокая',critical:'критичная'});
const color=named({red:'Авария',yellow:'Внимание',green:'Норма',grey:'Нет данных'});
const yes=(v:string)=>v==='true'?'да':'нет';

export const datasets:Record<string,Dataset>={
 hosts:ds('Хосты',()=>pages(500,async o=>(await api.hosts({limit:500,offset:o,sort:'name'})).items),['name','ip','os','site','system','freshness'],[
  {key:'name',label:'Хост',get:h=>h.name},{key:'ip',label:'IP',get:h=>h.ip},{key:'os',label:'ОС',get:h=>h.os},{key:'class',label:'Тип',get:h=>h.asset_class,show:named(classNames)},
  {key:'site',label:'Площадка',get:h=>h.site_name},{key:'segment',label:'Сегмент',get:h=>h.segment},{key:'system',label:'Система',get:h=>h.system_name},{key:'component',label:'Компонент',get:h=>h.component_name},
  {key:'freshness',label:'Актуальность',get:h=>h.freshness,show:named({fresh:'актуально',stale:'устарело',unknown:'нет сведений'})},{key:'last',label:'Сбор',get:h=>h.last_inventory_at,date:true},
  {key:'labels',label:'Метки',get:h=>h.labels.map(l=>l.name)},{key:'team',label:'Команда',get:h=>h.team_name},
  {key:'owner',label:'Ответственный',get:h=>h.accountable_name,personal:true},{key:'user',label:'Основной пользователь',get:h=>h.main_user_name||h.main_user_account,personal:true},{key:'department',label:'Подразделение',get:h=>h.main_user_department},
  {key:'alarm',label:'Состояние',get:h=>h.monitor?.alarm?.severity??'none',show:named({crit:'авария',warn:'предупреждение',none:'тревог нет'})},{key:'reason',label:'Причина',get:h=>h.monitor?.alarm?alarmText(h.monitor.alarm)+' '+since(h.monitor.alarm.opened_at):''},
  {key:'support',label:'Поддержка ОС',get:h=>h.os_support,show:named({ended:'истекла',soon:'истекает за 90 дн',ok:'действует',unknown:'срок неизвестен'})}],
  {tone:hostTone,link:h=>({kind:'asset',id:h.asset_uid}),at:'name',share:'хостов'}),
 systems:ds('Системы',()=>pages(500,async o=>(await api.rsmSystems({limit:500,offset:o})).items),['name','state','criticality','hosts'],[
  {key:'name',label:'Система',get:s=>s.name},{key:'state',label:'Состояние',get:s=>s.state.color,show:color},{key:'criticality',label:'Критичность',get:s=>s.criticality,show:crit},{key:'hosts',label:'Хостов',get:s=>s.state.hosts},
  {key:'fresh',label:'Со свежими данными',get:s=>s.state.fresh},{key:'labels',label:'Метки',get:s=>s.labels.map(l=>l.name)},{key:'owner',label:'Бизнес-владелец',get:s=>s.business_owner,personal:true}],{tone:(s,k)=>colorTone(s.state.color,k),link:s=>({kind:'system',id:s.service_uid}),at:'name',share:'систем'}),
 components:ds('Компоненты',()=>pages(100,async o=>(await api.rsmComponents('',o)).items),['name','system','environment','role','state'],[
  {key:'name',label:'Компонент',get:c=>c.name},{key:'system',label:'Система',get:c=>c.system_name},{key:'environment',label:'Среда',get:c=>c.environment_name},{key:'role',label:'Роль',get:c=>c.role},
  {key:'critical',label:'Критичный',get:c=>c.critical,show:yes},{key:'state',label:'Состояние',get:c=>c.state?.color??'grey',show:color},{key:'hosts',label:'Хостов',get:c=>c.state?.hosts??0},{key:'baseline',label:'ОС по эталону',get:c=>c.baseline.os}],{tone:(c,k)=>colorTone(c.state?.color,k),share:'компонентов'}),
 software:ds('ПО',async()=>(await api.products('')).items,['name','publisher','versions','assets'],[
  {key:'name',label:'ПО',get:p=>p.name},{key:'publisher',label:'Издатель',get:p=>p.publisher},{key:'versions',label:'Версии',get:p=>p.versions},{key:'assets',label:'Хостов',get:p=>p.assets},{key:'installations',label:'Установок',get:p=>p.installations}]),
 segments:ds('Сегменты сети',async()=>(await c58.segments()).items,['name','cidr','site','present','last'],[
  {key:'name',label:'Сегмент',get:s=>s.name},{key:'cidr',label:'Подсеть',get:s=>s.cidr},{key:'site',label:'Площадка',get:s=>s.site_name},{key:'present',label:'Узлов на связи',get:s=>s.present_hosts},{key:'missing',label:'Пропали',get:s=>s.missing_hosts},{key:'new',label:'Новых',get:s=>s.new_hosts},
  {key:'active',label:'Обнаружение включено',get:s=>s.active,show:yes},{key:'last',label:'Последнее обнаружение',get:s=>s.last_run_at,date:true}]),
 certificates:ds('Сертификаты',()=>pages(100,async o=>(await c58.certificates({limit:100,offset:o})).items),['subject','ip','until','issuer','site'],[
  {key:'name',label:'Имя',get:c=>c.names[0]||c.subject},{key:'subject',label:'Кому выдан',get:c=>c.subject},{key:'ip',label:'Адрес',get:c=>c.ip+':'+c.port},{key:'issuer',label:'Кем выдан',get:c=>c.issuer},{key:'systems',label:'Система',get:c=>c.systems},{key:'until',label:'Окончание',get:c=>c.not_after,date:true,show:v=>new Date(v).toLocaleDateString('ru-RU')},{key:'term',label:'Срок',get:certTerm,show:named({expired:'истёк',expiring:'за 30 дн',ok:'больше 30 дн'})},{key:'self',label:'Самоподписанный',get:c=>c.self_signed,show:yes},
  {key:'key',label:'Ключ',get:c=>c.key},{key:'site',label:'Площадка',get:c=>c.site_name}],
  {tone:(c,k)=>k!=='until'&&k!=='term'||certTerm(c)==='ok'?'':daysLeft(c.not_after)<(k==='term'?0:7)?'red':'yellow',link:c=>c.asset_uid?{kind:'asset',id:c.asset_uid}:null,at:'name'}),
 alarms:ds('Тревоги',open=>pages(500,async o=>(await api.alarms({state:open?'open':'all',limit:500,offset:o})).items),['opened','host','metric','severity','state'],[
  {key:'opened',label:'Открыта',get:a=>a.opened_at,date:true},{key:'host',label:'Хост',get:a=>a.host_name},{key:'site',label:'Площадка',get:a=>a.site_name},{key:'metric',label:'Метрика',get:a=>a.metric,show:named(metricName)},{key:'label',label:'Объект',get:a=>a.label},{key:'severity',label:'Уровень',get:a=>a.severity,show:named({crit:'авария',warn:'предупреждение'})},
  {key:'state',label:'Состояние',get:a=>a.state,show:named({open:'открыта',closed:'закрыта'})},{key:'closed',label:'Закрыта',get:a=>a.closed_at,date:true},{key:'rule',label:'Порог',get:a=>a.rule},{key:'systems',label:'Системы',get:a=>a.systems.map(s=>s.system_name)},{key:'incident',label:'Инцидент',get:a=>a.incident?.number}],{tone:alarmTone,link:a=>({kind:'asset',id:a.asset_uid}),at:'host'}),
 conflicts:ds('Расхождения',async()=>{const out=[];let cursor:string|null=null;do{const p=await api.conflicts('open',cursor);out.push(...p.items);cursor=p.next_cursor}while(cursor&&out.length<MAX_ROWS);return out},['host','reason','candidates','site','observed'],[
  {key:'host',label:'Хост',get:c=>c.observed_hostname},{key:'reason',label:'Причина',get:c=>c.reason_code,show:v=>reasons[v]?.[0]??v},{key:'candidates',label:'Похожие карточки',get:c=>c.candidates.map(x=>x.name)},{key:'site',label:'Площадка',get:c=>c.site_name},{key:'observed',label:'Замечено',get:c=>c.observed_at,date:true}]),
};

const list=(v:Val):string[]=>v==null||v===''?[]:Array.isArray(v)?v:[String(v)];
const day=(v:string)=>new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'}).replace(',','');
const shown=(c:Col<unknown>,r:unknown)=>list(c.get(r)).map(v=>c.show?c.show(v):c.date?day(v):v).join(', ');
const compare=(c:Col<unknown>)=>(a:unknown,b:unknown)=>{const x=c.get(a),y=c.get(b);return typeof x==='number'&&typeof y==='number'?x-y:list(x).join().localeCompare(list(y).join(),'ru',{numeric:true})};

// Поля набора для «+ Фильтр»: всё, кроме дат
export const filterDefs=(d:Dataset):FDef<unknown>[]=>d.cols.filter(c=>!c.date).map(c=>({key:c.key,label:c.label,get:r=>list(c.get(r)),name:c.show}));

// Строка таблицы; head — подзаголовок группы («ЦОД-1 · 12»)
export type Row={cells:string[];head?:boolean;tone?:Tone;value?:string;src?:unknown};
export type TableData={columns:string[];rows:Row[];total:number;hidden:string[]};

const worst=(a:Tone,b:Tone):Tone=>a==='red'||b==='red'?'red':a||b;
// Строки блока после отбора. Персональный столбец без флажка в поиске не участвует.
export function pick(b:ReportBlock,source:unknown[],personal:boolean):unknown[]{
 const d=datasets[b.dataset??''];if(!d)return [];
 const by=new Map(d.cols.map(c=>[c.key,c])),wanted=Object.entries(b.filters??{}).filter(([k,v])=>v.length&&by.has(k)),q=(b.query??'').trim().toLowerCase();
 return source.filter(r=>wanted.every(([k,v])=>{const own=list(by.get(k)!.get(r));return v.some(x=>own.includes(x))})&&(!q||d.cols.some(c=>(personal||!c.personal)&&shown(c,r).toLowerCase().includes(q))));
}
// Отбор панели: поле «Система» в разных наборах — system или systems; null — у набора такого поля нет
export const liveFields:[string,string,string[]][]=[['site','Площадка',['site']],['system','Система',['system','systems']],['os','ОС',['os']],['class','Тип',['class']],['team','Команда',['team']],['labels','Метки',['labels']]];
export function liveCol(dataset:string|undefined,key:string){const keys=liveFields.find(f=>f[0]===key)?.[2]??[];return datasets[dataset??'']?.cols.find(c=>keys.includes(c.key))}
export function liveRows(dataset:string|undefined,source:unknown[],vals:Record<string,string>):unknown[]{
 const wanted=Object.entries(vals).flatMap(([k,v])=>{const c=liveCol(dataset,k);return c?[[c,v] as const]:[]});
 return wanted.length?source.filter(r=>wanted.every(([c,v])=>list(c.get(r)).includes(v))):source;
}
export const valuesOf=(c:Col<unknown>,r:unknown)=>list(c.get(r));
// Цвет плитки: худший по полям отбора блока
export function toneOf(b:ReportBlock,rows:unknown[]):Tone{
 const d=datasets[b.dataset??''],keys=Object.keys(b.filters??{});let t:Tone='';
 if(d?.tone)for(const r of rows){for(const k of keys)t=worst(t,d.tone(r,k));if(t==='red')break}
 return t;
}
export const share=(part:number,all:number)=>{const p=all?part/all*100:0;return p.toLocaleString('ru-RU',{maximumFractionDigits:p&&p<0.1?2:p<10?1:0})+' %'};
// Подпись под числом: «0,02 % хостов», «за 30 дн», «всего»
export function numberNote(b:ReportBlock,count:number,all:number):string{
 const d=datasets[b.dataset??''],used=Object.entries(b.filters??{}).filter(([,v])=>v.length);
 if(!used.length&&!b.query)return 'всего';
 return d?.share?share(count,all)+' '+d.share:used.flatMap(([k,v])=>{const c=d?.cols.find(x=>x.key===k);return v.map(x=>c?.show?c.show(x):x)}).join(', ');
}

export function tableOf(b:ReportBlock,source:unknown[],personal:boolean):TableData|null{
 const d=datasets[b.dataset??''];if(!d)return null;
 const by=new Map(d.cols.map(c=>[c.key,c]));const open=(k:string|undefined)=>{const c=by.get(k??'');return c&&(personal||!c.personal)?c:undefined};
 let rows=pick(b,source,personal);
 const total=rows.length,group=open(b.group),hidden=d.cols.filter(c=>c.personal&&!personal&&((b.columns??[]).includes(c.key)||b.group===c.key)).map(c=>c.label);
 if(b.kind==='number')return {columns:['Количество'],total,hidden:[],rows:[{cells:[n(total)+' · '+numberNote(b,total,source.length)]}]};
 if(b.kind==='metrics'){const m=new Map<string,{n:number;tone:Tone}>();
  if(group)for(const r of rows){const own=list(group.get(r)),tone=d.tone?.(r,group.key)??'';for(const v of own.length?own:['']){const x=m.get(v);if(x){x.n++;x.tone=worst(x.tone,tone)}else m.set(v,{n:1,tone})}}
  return {columns:[group?.label??'Поле','Количество'],total,hidden,rows:[...m].sort((a,b)=>b[1].n-a[1].n||a[0].localeCompare(b[0],'ru')).slice(0,MAX_ROWS).map(([v,x])=>({cells:[v?(group!.show?group!.show(v):v):'не указано',String(x.n)],value:v,tone:x.tone}))}}
 const cols=d.cols.filter(c=>(b.columns??[]).includes(c.key)&&open(c.key)),sort=open(b.sort)??cols[0];
 if(sort){const cmp=compare(sort);rows=[...rows].sort((x,y)=>b.desc?cmp(y,x):cmp(x,y))}
 const line=(r:unknown):Row=>({cells:cols.map(c=>shown(c,r)),src:r});
 if(!group||!cols.length)return {columns:cols.map(c=>c.label),total,hidden,rows:rows.slice(0,MAX_ROWS).map(line)};
 const parts=new Map<string,unknown[]>();for(const r of rows){const k=shown(group,r)||'не указано';const p=parts.get(k);if(p)p.push(r);else parts.set(k,[r])}
 const out:Row[]=[];for(const [k,items] of [...parts].sort((a,b)=>a[0].localeCompare(b[0],'ru',{numeric:true}))){out.push({head:true,cells:[k+' · '+items.length,...cols.slice(1).map(()=>'')]},...items.map(line))}
 return {columns:cols.map(c=>c.label),total,hidden,rows:out.slice(0,MAX_ROWS)};
}
