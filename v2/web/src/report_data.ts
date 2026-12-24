import {api,c58} from './api';
import {metricName} from './alarms';
import {classNames} from './hosts';
import {reasons} from './reconciliation';
import type {FDef} from './filters';
import type {ReportBlock} from './api';

// Наборы данных своих отчётов. Строки берутся из обычных API — видно ровно то, что разрешено пользователю.
// personal — персональные данные: столбец попадает в отчёт только с флажком «Персональные данные».

type Val=string|number|boolean|null|undefined|string[];
type Col<T>={key:string;label:string;get:(r:T)=>Val;show?:(v:string)=>string;personal?:boolean;date?:boolean};
export type Dataset={name:string;load:()=>Promise<unknown[]>;cols:Col<unknown>[];base:string[]};
const ds=<T,>(name:string,load:()=>Promise<T[]>,base:string[],cols:Col<T>[])=>({name,load,base,cols}) as unknown as Dataset;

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
  {key:'owner',label:'Ответственный',get:h=>h.accountable_name,personal:true},{key:'user',label:'Основной пользователь',get:h=>h.main_user_name||h.main_user_account,personal:true},{key:'department',label:'Подразделение',get:h=>h.main_user_department}]),
 systems:ds('Системы',()=>pages(500,async o=>(await api.rsmSystems({limit:500,offset:o})).items),['name','state','criticality','hosts'],[
  {key:'name',label:'Система',get:s=>s.name},{key:'state',label:'Состояние',get:s=>s.state.color,show:color},{key:'criticality',label:'Критичность',get:s=>s.criticality,show:crit},{key:'hosts',label:'Хостов',get:s=>s.state.hosts},
  {key:'fresh',label:'Со свежими данными',get:s=>s.state.fresh},{key:'labels',label:'Метки',get:s=>s.labels.map(l=>l.name)},{key:'owner',label:'Бизнес-владелец',get:s=>s.business_owner,personal:true}]),
 components:ds('Компоненты',()=>pages(100,async o=>(await api.rsmComponents('',o)).items),['name','system','environment','role','state'],[
  {key:'name',label:'Компонент',get:c=>c.name},{key:'system',label:'Система',get:c=>c.system_name},{key:'environment',label:'Среда',get:c=>c.environment_name},{key:'role',label:'Роль',get:c=>c.role},
  {key:'critical',label:'Критичный',get:c=>c.critical,show:yes},{key:'state',label:'Состояние',get:c=>c.state?.color??'grey',show:color},{key:'hosts',label:'Хостов',get:c=>c.state?.hosts??0},{key:'baseline',label:'ОС по эталону',get:c=>c.baseline.os}]),
 software:ds('ПО',async()=>(await api.products('')).items,['name','publisher','versions','assets'],[
  {key:'name',label:'ПО',get:p=>p.name},{key:'publisher',label:'Издатель',get:p=>p.publisher},{key:'versions',label:'Версии',get:p=>p.versions},{key:'assets',label:'Хостов',get:p=>p.assets},{key:'installations',label:'Установок',get:p=>p.installations}]),
 segments:ds('Сегменты сети',async()=>(await c58.segments()).items,['name','cidr','site','present','last'],[
  {key:'name',label:'Сегмент',get:s=>s.name},{key:'cidr',label:'Подсеть',get:s=>s.cidr},{key:'site',label:'Площадка',get:s=>s.site_name},{key:'present',label:'Узлов на связи',get:s=>s.present_hosts},{key:'missing',label:'Пропали',get:s=>s.missing_hosts},{key:'new',label:'Новых',get:s=>s.new_hosts},
  {key:'active',label:'Обнаружение включено',get:s=>s.active,show:yes},{key:'last',label:'Последнее обнаружение',get:s=>s.last_run_at,date:true}]),
 certificates:ds('Сертификаты',()=>pages(100,async o=>(await c58.certificates({limit:100,offset:o})).items),['subject','ip','until','issuer','site'],[
  {key:'subject',label:'Кому выдан',get:c=>c.subject},{key:'ip',label:'Адрес',get:c=>c.ip+':'+c.port},{key:'issuer',label:'Кем выдан',get:c=>c.issuer},{key:'until',label:'Действует до',get:c=>c.not_after,date:true},{key:'self',label:'Самоподписанный',get:c=>c.self_signed,show:yes},
  {key:'key',label:'Ключ',get:c=>c.key},{key:'systems',label:'Системы',get:c=>c.systems},{key:'site',label:'Площадка',get:c=>c.site_name}]),
 alarms:ds('Тревоги',()=>pages(500,async o=>(await api.alarms({state:'all',limit:500,offset:o})).items),['opened','host','metric','severity','state'],[
  {key:'opened',label:'Открыта',get:a=>a.opened_at,date:true},{key:'host',label:'Хост',get:a=>a.host_name},{key:'metric',label:'Метрика',get:a=>a.metric,show:named(metricName)},{key:'label',label:'Объект',get:a=>a.label},{key:'severity',label:'Уровень',get:a=>a.severity,show:named({crit:'авария',warn:'предупреждение'})},
  {key:'state',label:'Состояние',get:a=>a.state,show:named({open:'открыта',closed:'закрыта'})},{key:'closed',label:'Закрыта',get:a=>a.closed_at,date:true},{key:'rule',label:'Порог',get:a=>a.rule},{key:'systems',label:'Системы',get:a=>a.systems.map(s=>s.system_name)},{key:'incident',label:'Инцидент',get:a=>a.incident?.number}]),
 conflicts:ds('Расхождения',async()=>{const out=[];let cursor:string|null=null;do{const p=await api.conflicts('open',cursor);out.push(...p.items);cursor=p.next_cursor}while(cursor&&out.length<MAX_ROWS);return out},['host','reason','candidates','site','observed'],[
  {key:'host',label:'Хост',get:c=>c.observed_hostname},{key:'reason',label:'Причина',get:c=>c.reason_code,show:v=>reasons[v]?.[0]??v},{key:'candidates',label:'Похожие карточки',get:c=>c.candidates.map(x=>x.name)},{key:'site',label:'Площадка',get:c=>c.site_name},{key:'observed',label:'Замечено',get:c=>c.observed_at,date:true}]),
};

const list=(v:Val):string[]=>v==null||v===''?[]:Array.isArray(v)?v:[String(v)];
const day=(v:string)=>new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit'}).replace(',','');
const shown=(c:Col<unknown>,r:unknown)=>list(c.get(r)).map(v=>c.date?day(v):c.show?c.show(v):v).join(', ');
const compare=(c:Col<unknown>)=>(a:unknown,b:unknown)=>{const x=c.get(a),y=c.get(b);return typeof x==='number'&&typeof y==='number'?x-y:list(x).join().localeCompare(list(y).join(),'ru',{numeric:true})};

// Поля набора для «+ Фильтр»: всё, кроме дат
export const filterDefs=(d:Dataset):FDef<unknown>[]=>d.cols.filter(c=>!c.date).map(c=>({key:c.key,label:c.label,get:r=>list(c.get(r)),name:c.show}));

// Строка таблицы; head — подзаголовок группы («ЦОД-1 · 12»)
export type Row={cells:string[];head?:boolean};
export type TableData={columns:string[];rows:Row[];total:number;hidden:string[]};

export function tableOf(b:ReportBlock,source:unknown[],personal:boolean):TableData|null{
 const d=datasets[b.dataset??''];if(!d)return null;
 const by=new Map(d.cols.map(c=>[c.key,c]));const open=(k:string|undefined)=>{const c=by.get(k??'');return c&&(personal||!c.personal)?c:undefined};
 const wanted=Object.entries(b.filters??{}).filter(([k,v])=>v.length&&by.has(k)),q=(b.query??'').trim().toLowerCase();
 let rows=source.filter(r=>wanted.every(([k,v])=>{const own=list(by.get(k)!.get(r));return v.some(x=>own.includes(x))})&&(!q||d.cols.some(c=>open(c.key)&&shown(c,r).toLowerCase().includes(q))));
 const total=rows.length,group=open(b.group),hidden=d.cols.filter(c=>c.personal&&!personal&&((b.columns??[]).includes(c.key)||b.group===c.key)).map(c=>c.label);
 if(b.kind==='metrics'){const m=new Map<string,number>();if(group)for(const r of rows)for(const v of list(group.get(r)).length?list(group.get(r)):[''])m.set(v,(m.get(v)??0)+1);
  return {columns:[group?.label??'Поле','Количество'],total,hidden,rows:[...m].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0],'ru')).slice(0,MAX_ROWS).map(([v,n])=>({cells:[v?(group!.show?group!.show(v):v):'не указано',String(n)]}))}}
 const cols=d.cols.filter(c=>(b.columns??[]).includes(c.key)&&open(c.key)),sort=open(b.sort)??cols[0];
 if(sort){const cmp=compare(sort);rows=[...rows].sort((x,y)=>b.desc?cmp(y,x):cmp(x,y))}
 const line=(r:unknown):Row=>({cells:cols.map(c=>shown(c,r))});
 if(!group||!cols.length)return {columns:cols.map(c=>c.label),total,hidden,rows:rows.slice(0,MAX_ROWS).map(line)};
 const parts=new Map<string,unknown[]>();for(const r of rows){const k=shown(group,r)||'не указано';const p=parts.get(k);if(p)p.push(r);else parts.set(k,[r])}
 const out:Row[]=[];for(const [k,items] of [...parts].sort((a,b)=>a[0].localeCompare(b[0],'ru',{numeric:true}))){out.push({head:true,cells:[k+' · '+items.length,...cols.slice(1).map(()=>'')]},...items.map(line))}
 return {columns:cols.map(c=>c.label),total,hidden,rows:out.slice(0,MAX_ROWS)};
}
