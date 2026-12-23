import {Fragment,useEffect,useState,type ReactNode} from 'react';
import {api,ApiError,errorMessage,type HostCompare,type HostOverview,type HostProfileRows} from './api';
import {Th,n} from './mk';
import {Inventory12} from './inventory12';

// Итоговые макеты 39–44 «Карточка хоста»: вкладки ПО / Пользователи и группы / Сеть / Разделы профиля / История —
// плашки-фильтры с числами, поиск, группировка, «Выгрузить CSV», таблица с группами; пустые вкладки (44) — карточка
// «сведений нет» с действием. Строки — из профиля 1.2 (GET /assets/{uid}/profile/{section}); «новое за 30 дн»,
// «удалено» и лента событий — из сравнения профиля (GET /assets/{uid}/compare).

type R=Record<string,unknown>;
type Section=HostOverview['sections'][number];
export type HostTabCtx={asset:string;d:HostOverview|null;src:(section:string)=>string;canWrite:boolean;busy:boolean;onCollect:()=>void;onTopology:()=>void;onExpired:()=>void};

const s=(v:unknown)=>v==null?'':typeof v==='string'?v:typeof v==='number'||typeof v==='boolean'?String(v):'';
const num=(v:unknown)=>typeof v==='number'?v:typeof v==='string'&&v.trim()!==''&&!isNaN(Number(v))?Number(v):null;
const low=(v:unknown)=>s(v).toLowerCase();
const day=(v:string)=>{const d=new Date(v);if(isNaN(+d))return '';const y=d.getFullYear()!==new Date().getFullYear();return d.toLocaleDateString('ru-RU',y?{day:'2-digit',month:'2-digit',year:'numeric'}:{day:'2-digit',month:'2-digit'})};
const hm=(v:string)=>new Date(v).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
const today=(v:string)=>new Date(v).toDateString()===new Date().toDateString();
const stamp=(v:string)=>{const d=new Date(v);if(isNaN(+d))return '';return today(v)?'сегодня '+hm(v):day(v)+' · '+hm(v)};
const iso=(days:number)=>new Date(Date.now()-days*86400000).toISOString().slice(0,10);
const dot=(c:'ok'|'warn'|'bad'|'grey')=><i className="dot" style={{background:c==='ok'?'var(--ok)':c==='warn'?'var(--warn)':c==='bad'?'var(--bad)':'var(--muted)'}}/>;
const plural=(v:number,a:string,b:string,c:string)=>{const m=v%100,k=v%10;return m>10&&m<20?c:k===1?a:k>1&&k<5?b:c};
function val(v:unknown):string{if(v==null)return '';if(typeof v!=='object')return String(v);const o=v as R;return s(o.version??o.value??o.name??'')}

// загрузка строк разделов профиля
function useProfile(ctx:HostTabCtx,sections:string[]){
 const [rows,setRows]=useState<Record<string,R[]>|null>(null),[error,setError]=useState<unknown>(null),[cut,setCut]=useState(false);
 useEffect(()=>{let live=true;setRows(null);setError(null);
  Promise.all(sections.map(x=>api.hostProfile(ctx.asset,x).catch(e=>{if(e instanceof ApiError&&e.status===404)return {rows:[],truncated:false} as unknown as HostProfileRows;throw e})))
   .then(ps=>{if(!live)return;setRows(Object.fromEntries(sections.map((x,i)=>[x,ps[i].rows.map(r=>r.fields)])));setCut(ps.some(p=>p.truncated))})
   .catch(e=>{if(!live)return;setError(e);if(e instanceof ApiError&&e.status===401)ctx.onExpired()});
  return ()=>{live=false}},[ctx.asset,sections.join(',')]);
 return {rows,error,cut};
}
// изменения профиля за days дней (для «новое», «удалено», ленты); наблюдения хранятся 30 дней (№87)
function useChanges(ctx:HostTabCtx,days:number){
 const [c,setC]=useState<HostCompare|null>(null);
 useEffect(()=>{let live=true;setC(null);api.hostCompare(ctx.asset,iso(Math.min(days,30))).then(x=>{if(live)setC(x)}).catch(e=>{if(e instanceof ApiError&&e.status===401)ctx.onExpired();if(live)setC({asset_uid:ctx.asset,from:'',items:[],sources:{},counters:{}})});return ()=>{live=false}},[ctx.asset,days]);
 return c;
}

// общая раскладка вкладки: плашки, поиск, действия, CSV, таблица с группами
type Pill={k:string;label:string;count:number;color?:string};
type TRow={id:string;group:string;cats:string[];cells:ReactNode[];text:string[];sort:(string|number)[]};
type Col={label:string;sort?:boolean;w?:string};
function csvSave(name:string,cols:Col[],rows:TRow[]){const cell=(v:string)=>'"'+v.replace(/"/g,'""')+'"';const body=[cols.map(c=>c.label),...rows.map(r=>r.text)].map(l=>l.map(cell).join(';')).join('\r\n');const url=URL.createObjectURL(new Blob(['\ufeff'+body],{type:'text/csv;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download=name+'.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
function TabTable({aria,pills,pill,setPill,search,extra,cols,rows,groups,defSort,csvName,empty,footer}:{aria:string;pills:Pill[];pill:string;setPill:(k:string)=>void;search:string;extra?:ReactNode;cols:Col[];rows:TRow[];groups:string[]|null;defSort:[number,boolean];csvName:string;empty:string;footer?:ReactNode}){
 const [q,setQ]=useState(''),[sort,setSort]=useState(defSort[0]),[desc,setDesc]=useState(defSort[1]),[closed,setClosed]=useState<Set<string>>(new Set());
 const shown=rows.filter(r=>(pill==='all'||r.cats.includes(pill))&&(!q||r.text.join(' ').toLowerCase().includes(q.toLowerCase()))).sort((a,b)=>{const x=a.sort[sort]??'',y=b.sort[sort]??'';const v=typeof x==='number'&&typeof y==='number'?x-y:String(x).localeCompare(String(y),'ru');return desc?-v:v});
 const onSort=(k:string)=>{const i=Number(k);if(i===sort)setDesc(!desc);else{setSort(i);setDesc(false)}};
 const order=groups?groups.filter(g=>shown.some(r=>r.group===g)):[''];
 const toggle=(g:string)=>{const x=new Set(closed);if(x.has(g))x.delete(g);else x.add(g);setClosed(x)};
 return <>
  <div className="kpis" role="toolbar" aria-label={aria} style={{padding:0,background:'none',border:0,flexWrap:'wrap'}}>{pills.map(p=><button key={p.k} className={'kpi'+(pill===p.k?' on':'')} style={{borderRadius:999}} aria-pressed={pill===p.k} onClick={()=>setPill(pill===p.k?'all':p.k)}>{p.label} <b style={{color:p.color&&p.count?p.color:undefined}}>{n(p.count)}</b></button>)}</div>
  <div className="toolbar"><input className="toolbar-search" aria-label={'Поиск: '+aria} placeholder={search} value={q} onChange={e=>setQ(e.target.value)}/>{extra}<span style={{flex:1}}/><button className="btn" disabled={!shown.length} onClick={()=>csvSave(csvName,cols,shown)}>Выгрузить CSV</button></div>
  <div className="card" style={{overflow:'hidden'}}><table aria-label={aria}><thead><tr>{cols.map((c,i)=><Th key={i} k={c.sort?String(i):undefined} label={c.label} sort={String(sort)} desc={desc} onSort={onSort} style={c.w?{width:c.w}:undefined}/>)}</tr></thead><tbody>
   {order.map(g=>{const list=shown.filter(r=>!groups||r.group===g);const open=!closed.has(g);return <Fragment key={g||'-'}>
    {groups?<tr className="group-row"><td colSpan={cols.length}><button className="link plain" aria-expanded={open} onClick={()=>toggle(g)}><span className="caret">{open?'▾':'▸'}</span> <b>{g}</b></button> <span className="muted">{list.length}</span></td></tr>:null}
    {open?list.map(r=><tr key={r.id}>{r.cells.map((c,i)=><td key={i}>{c}</td>)}</tr>):null}</Fragment>})}
   {!shown.length?<tr className="empty-row"><td colSpan={cols.length}>{q||pill!=='all'?'Ничего не найдено':empty}</td></tr>:null}
  </tbody></table></div>
  {footer?<p className="muted" style={{fontSize:13,margin:0}}>{footer}</p>:null}
 </>;
}

// итоговый макет 44: пустая вкладка — «сведений нет» и что сделать
export function EmptyTab({icon,title,text,children}:{icon:string;title:string;text:string;children?:ReactNode}){
 return <section className="card empty-tab" aria-label={title}><span className="ic" aria-hidden="true">{icon}</span><b>{title}</b><p>{text}</p>{children?<div className="acts">{children}</div>:null}</section>;
}
const Loading=({error}:{error:unknown})=>error?<div className="error" role="alert">{errorMessage(error)}</div>:<p className="muted pad13" role="status">Загрузка…</p>;
const collected=(d:HostOverview|null,name:string)=>d?.sections.find(x=>x.name===name&&x.collected_at)??null;
function noData(ctx:HostTabCtx,what:string,how:string){
 const any=(ctx.d?.sections??[]).some(x=>x.collected_at);
 return {title:what+' · сведений нет',text:any?how:'Хост виден только по сети: агента нет, цели сбора с учётными данными нет.'};
}

// ── макет 39: ПО ────────────────────────────────────────────────────────────────────────────────────────────────
const component=/(redistributable|runtime|driver|драйвер|библиотек|\.net |\.net$|visual c\+\+|framework|sdk|^lib|-lib|codec|kb\d{6,})/i;
export function SoftwareTab39(ctx:HostTabCtx){
 const {rows,error,cut}=useProfile(ctx,['software','updates','protection']);
 const ch=useChanges(ctx,30);
 const [pill,setPill]=useState('all'),[by,setBy]=useState<'vendor'|'kind'|'none'>('vendor');
 if(!rows)return <Loading error={error}/>;
 const added=new Map<string,string>(),removed:{label:string;before:unknown;at:string}[]=[];
 for(const x of ch?.items??[])if(x.section==='software'){if(x.kind==='added')added.set(low(x.label),x.at);else if(x.kind==='removed')removed.push({label:x.label,before:x.before,at:x.at})}
 const src=(sec:string)=>ctx.src(sec);
 const list:TRow[]=[];
 const kindName:Record<string,string>={app:'приложение',comp:'компонент',upd:'обновление',av:'средство защиты'};
 const row=(id:string,name:string,ver:ReactNode,verText:string,kind:string,vendor:string,inst:string,instSort:string,sup:ReactNode,supText:string,sec:string,extra:string[]=[])=>list.push({id,group:by==='vendor'?vendor||'Прочие производители':by==='kind'?kindName[kind]:'',cats:[kind,...extra],cells:[name,ver,kindName[kind],inst||'—',sup,src(sec)],text:[name,verText,kindName[kind],inst,supText,src(sec)],sort:[low(name),verText,kindName[kind],instSort,supText,src(sec)]});
 for(const [i,r] of rows.software.entries()){const name=s(r.name??r.display_name);if(!name)continue;const ver=s(r.version);const vendor=s(r.vendor??r.publisher);const inst=s(r.install_date??r.installed_on??r.installed_at);const isNew=added.get(low(name));
  const when=inst?day(inst)||inst:isNew?day(isNew):'';
  row('s'+i,name,ver||'—',ver,component.test(name)?'comp':'app',vendor,when,inst||isNew||'',isNew?<span className="badge-new">новое</span>:<span className="muted">—</span>,isNew?'новое':'','software',isNew?['new']:[])}
 const upd=rows.updates.filter(r=>s(r.id??r.hotfix_id??r.name)).map(r=>({id:s(r.id??r.hotfix_id??r.name),at:s(r.installed_on??r.installed_at??r.install_date)}));
 if(upd.length){const last=[...upd].sort((a,b)=>b.at.localeCompare(a.at))[0];
  if(pill==='upd')upd.forEach((u,i)=>row('u'+i,u.id,'—','','upd',/^kb/i.test(u.id)?'Microsoft':'',u.at?day(u.at)||u.at:'',u.at,<span className="muted">—</span>,'','updates'));
  else{list.push({id:'upd',group:by==='vendor'?(/^kb/i.test(last.id)?'Microsoft':'Прочие производители'):by==='kind'?'обновление':'',cats:['upd'],cells:['Обновления ОС',n(upd.length)+' · последнее '+last.id,'обновление',last.at?day(last.at)||last.at:'—',<span className="muted">—</span>,src('updates')],text:['Обновления ОС',upd.length+' · последнее '+last.id,'обновление',last.at,'',src('updates')],sort:['обновления ос','','обновление',last.at,'',src('updates')]})}}
 for(const [i,r] of rows.protection.entries()){const k=low(r.kind);if(k==='firewall')continue;const name=s(r.name??r.product);if(!name)continue;const on=r.enabled!==false&&low(r.state)!=='disabled';
  row('p'+i,name,s(r.version??r.product_version)||'—',s(r.version),'av',s(r.vendor)||(k==='defender'?'Microsoft':''),'','',<>{dot(on?'ok':'bad')}{on?'включено':'отключено'}</>,on?'включено':'отключено','protection')}
 removed.forEach((x,i)=>{const b=val(x.before);list.push({id:'r'+i,group:by==='none'?'':by==='kind'?'удалено':'Удалённое за 30 дн',cats:['removed'],cells:[x.label,<span className="muted">{b?'было '+b:'—'}</span>,'приложение','удалено '+day(x.at),<span className="muted">—</span>,src('software')],text:[x.label,b?'было '+b:'','приложение','удалено '+day(x.at),'',src('software')],sort:[low(x.label),b,'приложение',x.at,'',src('software')]})});
 const count=(k:string)=>k==='upd'?upd.length:list.filter(r=>r.cats.includes(k)).length;
 const total=list.filter(r=>r.id!=='upd'&&!r.cats.includes('removed')).length+upd.length;
 if(!total&&!removed.length){const e=noData(ctx,'ПО','Раздел «ПО» ещё не собирался или источник его не поддерживает.');return <EmptyTab icon="▤" title={e.title} text={e.text}>{ctx.canWrite?<button className="btn" disabled={ctx.busy} onClick={ctx.onCollect}>Собрать сейчас</button>:null}</EmptyTab>}
 const groups=by==='none'?null:by==='kind'?['приложение','компонент','обновление','средство защиты','удалено']:[...new Set(list.map(r=>r.group))].sort((a,b)=>(a==='Удалённое за 30 дн'?1:0)-(b==='Удалённое за 30 дн'?1:0)||(a==='Прочие производители'?1:0)-(b==='Прочие производители'?1:0)||list.filter(r=>r.group===b).length-list.filter(r=>r.group===a).length);
 const sec=collected(ctx.d,'software');
 return <TabTable aria="ПО хоста" pills={[{k:'all',label:'Все',count:total},{k:'app',label:'Приложения',count:count('app')},{k:'comp',label:'Компоненты и драйверы',count:count('comp')},{k:'upd',label:'Обновления',count:upd.length},{k:'av',label:'Средства защиты',count:count('av')},{k:'new',label:'Новое за 30 дн',count:count('new'),color:'var(--warn-text)'}]} pill={pill} setPill={setPill}
  search="Название, версия, производитель" extra={<label className="sel-inline">Группировать: <select aria-label="Группировать" value={by} onChange={e=>setBy(e.target.value as typeof by)}><option value="vendor">производитель</option><option value="kind">вид</option><option value="none">без групп</option></select></label>}
  cols={[{label:'ПО',sort:true},{label:'Версия',sort:true},{label:'Вид',sort:true},{label:'Установлено',sort:true},{label:'Поддержка',sort:true},{label:'Источник'}]} rows={list} groups={groups} defSort={[0,false]} csvName="po" empty="ПО нет"
  footer={sec?'Собрано: '+ctx.src('software')+' '+stamp(sec.collected_at!)+' · '+n(total)+' '+plural(total,'запись','записи','записей')+(cut?' · показаны не все':''):null}/>;
}

// ── макет 40: Пользователи и группы ────────────────────────────────────────────────────────────────────────────
const adminG=new Set(['administrators','администраторы','sudo','wheel','admin']);
const rdpG=new Set(['remote desktop users','пользователи удаленного рабочего стола','пользователи удалённого рабочего стола']);
export function UsersTab40(ctx:HostTabCtx){
 const {rows,error}=useProfile(ctx,['users_groups']);
 const ch=useChanges(ctx,30);
 const [pill,setPill]=useState('all');
 if(!rows)return <Loading error={error}/>;
 const all=rows.users_groups;
 const added=new Set((ch?.items??[]).filter(x=>x.section==='users_groups'&&x.kind==='added').map(x=>low(x.label)));
 const logons=new Map<string,string>();for(const r of all)if(low(r.kind)==='logon'){const k=low(r.name),at=s(r.last);if(at>(logons.get(k)??''))logons.set(k,at)}
 const short=(v:string)=>low(v.includes('\\')?v.split('\\').pop():v);
 const lastOf=(name:string)=>logons.get(low(name))??[...logons.entries()].find(([k])=>short(k)===short(name))?.[1]??'';
 const local=new Map<string,R>();for(const r of all)if(low(r.kind)==='user')local.set(low(r.name),r);
 const groups=new Set(all.filter(r=>low(r.kind)==='group').map(r=>low(r.name)));
 const host=low(ctx.d?.name).split('.')[0];
 const kindOf=(name:string)=>{if(name.includes('\\')){const [dom]=name.split('\\');return low(dom)===host||dom==='.'||low(dom)==='builtin'?(groups.has(short(name))?'локальная группа':'локальная учётная запись'):'учётная запись домена '+dom}return local.has(low(name))?'локальная учётная запись':groups.has(low(name))?'локальная группа':'учётная запись'};
 const list:TRow[]=[];
 const newB=(name:string)=>added.has(low(name))?<> <span className="badge-new red">новый</span></>:null;
 const push=(id:string,group:string,cat:string,name:string,kind:ReactNode,kindT:string,more:string,last:string,extra:string[]=[])=>list.push({id,group,cats:[cat,...extra,...(added.has(low(name))?['new']:[])],cells:[<>{name}{newB(name)}</>,kind,more||'—',last?stamp(last):'—',ctx.src('users_groups')],text:[name,kindT,more,last?stamp(last):'',ctx.src('users_groups')],sort:[low(name),kindT,more,last,'']});
 const seen=new Set<string>();
 all.forEach((r,i)=>{if(low(r.kind)!=='membership')return;const g=low(r.group),name=s(r.name);const cat=adminG.has(g)?'admin':rdpG.has(g)?'rdp':'';if(!cat||!name||seen.has(cat+low(name)))return;seen.add(cat+low(name));const k=kindOf(name);push('m'+i,cat==='admin'?'Администраторы':'Удалённый рабочий стол',cat,name,k,k,'напрямую через «'+s(r.group)+'»',lastOf(name))});
 all.forEach((r,i)=>{if(low(r.kind)!=='user')return;const name=s(r.name),uid=num(r.uid),sid=low(r.sid);if(!name||uid!==null&&uid>0&&uid<1000||sid&&!sid.startsWith('s-1-5-21'))return;const off=r.disabled===true||r.enabled===false||low(r.state)==='disabled';
  const pw=s(r.password_last_set??r.password_changed);const pd=pw?Math.floor((Date.now()-Date.parse(pw))/86400000):null;
  push('u'+i,'Локальные учётные записи','local',name,off?<span className="muted">отключена</span>:<>{dot('ok')}включена</>,off?'отключена':'включена',pd!==null&&!isNaN(pd)?'пароль сменён '+pd+' дн назад':uid!==null?'UID '+uid:'',lastOf(name))});
 all.forEach((r,i)=>{if(low(r.kind)!=='logon')return;const name=s(r.name),days=num(r.days);push('l'+i,'Входы за 30 дн','logon',name,s(r.logon_type??r.type)||'вход',s(r.logon_type??r.type)||'вход',days!==null?days+' '+plural(days,'день','дня','дней')+' из 30':'',s(r.last))});
 if(!list.length){const e=noData(ctx,'Пользователи и группы','Собираются агентом или по WinRM / SSH с учётными данными.');return <EmptyTab icon="◎" title={e.title} text={e.text}>{ctx.canWrite?<button className="btn" disabled={ctx.busy} onClick={ctx.onCollect}>Собрать сейчас</button>:null}</EmptyTab>}
 const c=(k:string)=>list.filter(r=>r.cats.includes(k)).length;
 return <TabTable aria="Пользователи и группы" pills={[{k:'all',label:'Все',count:list.length},{k:'admin',label:'Администраторы',count:c('admin')},{k:'rdp',label:'Удалённый рабочий стол',count:c('rdp')},{k:'local',label:'Локальные учётные записи',count:c('local')},{k:'logon',label:'Входы за 30 дн',count:c('logon')},{k:'new',label:'Новые за 30 дн',count:c('new'),color:'var(--bad)'}]} pill={pill} setPill={setPill}
  search="Пользователь, группа" cols={[{label:'Пользователь или группа',sort:true},{label:'Вид',sort:true},{label:'Подробно'},{label:'Последний вход',sort:true},{label:'Источник'}]} rows={list} groups={['Администраторы','Удалённый рабочий стол','Локальные учётные записи','Входы за 30 дн']} defSort={[3,true]} csvName="users" empty="Записей нет"/>;
}

// ── макет 41: Сеть ──────────────────────────────────────────────────────────────────────────────────────────────
const wellKnown:Record<number,string>={21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',88:'Kerberos',111:'RPC bind',123:'NTP',135:'RPC',137:'NetBIOS',139:'NetBIOS',161:'SNMP',389:'LDAP',443:'HTTPS',445:'SMB',636:'LDAPS',1433:'MS SQL',1540:'агент сервера 1С',1541:'менеджер кластера 1С',1560:'рабочие процессы 1С',3306:'MySQL',3389:'удалённый рабочий стол',5432:'PostgreSQL',5938:'TeamViewer / AnyDesk',5985:'WinRM',5986:'WinRM HTTPS',6443:'Kubernetes API',8080:'HTTP',8443:'HTTPS',9100:'node exporter',10050:'Zabbix агент'};
const anyAddr=(a:string)=>a===''||a==='0.0.0.0'||a==='::'||a==='*'||a==='[::]';
export function NetworkTab41(ctx:HostTabCtx){
 const {rows,error}=useProfile(ctx,['network','routes_ports','neighbors']);
 const ch=useChanges(ctx,30);
 const [pill,setPill]=useState('all');
 if(!rows)return <Loading error={error}/>;
 const list:TRow[]=[];
 const push=(id:string,group:string,cat:string,c:[string,string,string,string,string],state:ReactNode,stateT:string,_sec:string,extra:string[]=[])=>list.push({id,group,cats:[cat,...extra],cells:[c[0],c[1]||'—',c[2]||'—',c[3]||'—',c[4]||'—',state],text:[...c,stateT],sort:[c[0],c[1],c[2],c[3],c[4],stateT]});
 const ifName=new Map<string,string>();
 rows.network.forEach((r,i)=>{const name=s(r.name);const idx=s(r.index??r.interface_index);if(idx)ifName.set(idx,name);
  const addrs=(Array.isArray(r.addresses)?r.addresses as R[]:[]).map(a=>s(a.ip)+(num(a.prefix)!==null?'/'+num(a.prefix):'')).filter(a=>a&&!a.startsWith('127.')&&a!=='::1/128'&&!a.toLowerCase().startsWith('fe80'));
  if(name==='lo'||!addrs.length&&!s(r.mac))return;
  const sp=num(r.speed_mbps??r.link_speed_mbps??r.speed);const par=[sp?sp>=1000?sp/1000+' Гбит/с':sp+' Мбит/с':'',num(r.vlan)!==null?'VLAN '+num(r.vlan):'',num(r.mtu)!==null&&num(r.mtu)!==1500?'MTU '+num(r.mtu):''].filter(Boolean).join(' · ');
  const gw=Array.isArray(r.gateways)?(r.gateways as unknown[]).map(s).join(', '):'',dns=Array.isArray(r.dns_servers)?(r.dns_servers as unknown[]).map(s).join(', '):'';
  const st=low(r.state??r.status??r.oper_status);const up=!st||st==='up'||st==='connected'||st==='online';
  push('i'+i,'Интерфейсы','if',[name||'интерфейс',addrs.join(', '),s(r.mac),par,[gw?'шлюз '+gw:'',dns?'DNS '+dns:''].filter(Boolean).join(' · ')],<>{dot(up?'ok':'grey')}{up?'подключён':'отключён'}</>,up?'подключён':'отключён','network')});
 const newPort=new Map<string,string>();for(const x of ch?.items??[])if(x.section==='routes_ports'&&x.kind==='added')newPort.set(low(x.label),x.at);
 type P={proto:string;ports:Set<number>;addrs:Set<string>;proc:string;at:string};const ports=new Map<string,P>();
 for(const r of rows.routes_ports){const k=low(r.kind);if(k==='route')continue;const p=num(r.local_port);if(!p)continue;
  const tcp=k.startsWith('tcp');if(tcp&&!(low(r.state)==='listen'||num(r.remote_port)===0||!r.remote_port))continue;if(!tcp&&num(r.remote_port))continue;
  const proto=tcp?'TCP':'UDP',proc=s(r.process??r.process_name??r.program);const key=proto+'|'+(proc||p);let x=ports.get(key);if(!x){x={proto,ports:new Set(),addrs:new Set(),proc,at:''};ports.set(key,x)}
  x.ports.add(p);const la=s(r.local_address);x.addrs.add(anyAddr(la)?'все адреса':la);
  const lbl=[...newPort.keys()].find(l=>l.includes(String(p)));if(lbl)x.at=newPort.get(lbl)!}
 [...ports.values()].sort((a,b)=>Math.min(...a.ports)-Math.min(...b.ports)).forEach((x,i)=>{const ps=[...x.ports].sort((a,b)=>a-b);const name=x.proto+' '+ps.slice(0,4).join(', ')+(ps.length>4?' +'+(ps.length-4):'');const svc=[...new Set(ps.map(p=>wellKnown[p]).filter(Boolean))].join(', ');const addrs=x.addrs.has('все адреса')?'все адреса':[...x.addrs].slice(0,3).join(', ');
  push('p'+i,'Открытые порты','port',[name,x.at?'новый с '+day(x.at):svc,x.proc,addrs,svc&&x.at?svc:''],x.at?<>{dot('warn')}<span style={{color:'var(--warn-text)'}}>новый</span></>:<>{dot('ok')}слушает</>,x.at?'новый':'слушает','routes_ports',x.at?['new']:[])});
 rows.routes_ports.forEach((r,i)=>{if(low(r.kind)!=='route')return;const dst=s(r.destination);if(!dst||dst.startsWith('127.')||dst.startsWith('ff')||dst.startsWith('fe80')||dst.startsWith('224.')||dst==='255.255.255.255/32')return;const gw=s(r.gateway);const ifc=s(r.interface)||ifName.get(s(r.interface_index))||'';const m=num(r.metric);
  push('r'+i,'Маршруты','route',[dst,gw&&!anyAddr(gw)?'через '+gw:'напрямую',ifc,m!==null?'метрика '+m:'',''],'','','routes_ports')});
 rows.neighbors.forEach((r,i)=>{const a=s(r.address??r.ip??r.name);if(!a)return;const st=low(r.state);
  push('n'+i,'Соседи (LLDP, таблицы ARP)','nb',[s(r.system_name??r.remote_name)?s(r.system_name??r.remote_name)+(s(r.remote_port)?' · порт '+s(r.remote_port):''):a,s(r.vendor??r.platform),s(r.mac),s(r.interface)||ifName.get(s(r.interface_index))||'',s(r.protocol)?'по '+s(r.protocol).toUpperCase():'по таблице ARP'],st?<span className="muted">{st}</span>:'',st,'neighbors')});
 if(!list.length){const ps=ctx.d?.presence[0]?.ports??[];const e=noData(ctx,'Сеть','Интерфейсы, порты и маршруты собираются агентом или по WinRM / SSH.');
  return <EmptyTab icon="⇄" title={ctx.d?.presence.length?'Сеть · '+ctx.d.presence.length+' '+plural(ctx.d.presence.length,'интерфейс','интерфейса','интерфейсов')+' по обнаружению':e.title} text={ctx.d?.presence.length?'Открытые порты: '+(ps.length?ps.join(', '):'нет')+' — по сканированию '+day(ctx.d.presence[0].last_seen)+'. Маршруты и процессы — после сбора.':e.text}><button className="btn" onClick={ctx.onTopology}>Открыть на схеме</button></EmptyTab>}
 const c=(k:string)=>list.filter(r=>r.cats.includes(k)).length;
 return <TabTable aria="Сеть хоста" pills={[{k:'all',label:'Все',count:list.length},{k:'if',label:'Интерфейсы',count:c('if')},{k:'port',label:'Открытые порты',count:c('port')},{k:'new',label:'Новые порты за 30 дн',count:c('new'),color:'var(--warn-text)'},{k:'route',label:'Маршруты',count:c('route')},{k:'nb',label:'Соседи',count:c('nb')}]} pill={pill} setPill={setPill}
  search="IP, MAC, порт, процесс" extra={<button className="btn" onClick={ctx.onTopology}>Открыть на схеме</button>} cols={[{label:'Объект',sort:true},{label:'Адрес или назначение'},{label:'MAC или процесс'},{label:'Параметры'},{label:'Относится к'},{label:'Состояние'}]} rows={list} groups={['Интерфейсы','Открытые порты','Маршруты','Соседи (LLDP, таблицы ARP)']} defSort={[0,false]} csvName="network" empty="Нет записей"/>;
}

// ── макет 42: Разделы профиля ───────────────────────────────────────────────────────────────────────────────────
const secTitle:Record<string,string>={identity:'Идентификация',os:'ОС',updates:'Обновления',hardware:'Оборудование',software:'ПО',services:'Службы',users_groups:'Пользователи и группы',network:'Сеть',routes_ports:'Порты и маршруты',resources:'Диски и тома',protection:'Средства защиты',neighbors:'Соседи'};
const secOrder=['identity','os','updates','hardware','software','services','users_groups','network','routes_ports','resources','protection','neighbors'];
const fieldRu:Record<string,string>={hostname:'имя',domain:'домен',serial_number:'серийный номер',machine_uuid:'UUID',bios_uuid:'UUID BIOS',fqdn:'FQDN'};
function content(name:string,rs:R[],d:HostOverview):string{
 if(!rs.length)return name==='software'&&d.software_count?n(d.software_count):'';
 switch(name){
  case 'identity':{const f=new Set(rs.flatMap(r=>Object.keys(r)));return Object.keys(fieldRu).filter(k=>f.has(k)).map(k=>fieldRu[k]).join(', ')}
  case 'os':{const r=rs[0];return [s(r.name??r.caption),s(r.version)].filter(Boolean).join(' ')}
  case 'hardware':return [d.digest.cpus?d.digest.cpus+' CPU':'',d.digest.memory_mb?Math.round(d.digest.memory_mb/1024)+' ГБ':'',rs.filter(r=>low(r.kind)==='disk').length?rs.filter(r=>low(r.kind)==='disk').length+' '+plural(rs.filter(r=>low(r.kind)==='disk').length,'диск','диска','дисков'):''].filter(Boolean).join(' · ');
  case 'software':return n(rs.length);
  case 'services':{const off=rs.filter(r=>{const st=low(r.state);return st&&st!=='running'&&st!=='active'}).length;return n(rs.length)+(off?' · '+off+' '+plural(off,'остановлена','остановлены','остановлено'):'')}
  case 'network':return rs.length+' '+plural(rs.length,'интерфейс','интерфейса','интерфейсов');
  case 'routes_ports':{const rt=rs.filter(r=>low(r.kind)==='route').length;return [rs.length-rt?n(rs.length-rt)+' '+plural(rs.length-rt,'сокет','сокета','сокетов'):'',rt?rt+' '+plural(rt,'маршрут','маршрута','маршрутов'):''].filter(Boolean).join(' · ')}
  case 'resources':return rs.filter(r=>s(r.name)).slice(0,3).map(r=>{const b=num(r.size_bytes??r.total_bytes??r.bytes);return s(r.name)+(b?' '+Math.round(b/1073741824)+' ГБ':'')}).join(' · ')+(rs.length>3?' …':'');
  case 'protection':return rs.map(r=>s(r.name)).filter(Boolean).slice(0,2).join(' · ');
  default:return n(rs.length)+' '+plural(rs.length,'запись','записи','записей');
 }
}
export function SectionsTab42(ctx:HostTabCtx){
 const names=secOrder.filter(x=>x!=='software');
 const {rows,error}=useProfile(ctx,names);
 const [pill,setPill]=useState('all'),[open,setOpen]=useState('');
 const d=ctx.d;
 if(!d||!rows)return <Loading error={error}/>;
 const by=new Map(d.sections.map(x=>[x.name,x] as [string,Section]));
 const state=(x:Section|undefined):['ok'|'warn'|'grey'|'bad',string,string]=>{if(!x||!x.collected_at||x.status==='unknown')return ['grey','нет данных','none'];if(x.status==='unsupported'||x.status==='not_requested')return ['grey','не собирается','none'];if(x.status==='unavailable')return ['bad','недоступен','stale'];const dd=Math.floor((Date.now()-Date.parse(x.collected_at))/86400000);return dd>=1?['warn','устарел '+dd+' дн','stale']:['ok','собран','ok']};
 const list=secOrder.map(name=>{const x=by.get(name);const [c,l,cat]=state(x);const txt=x?.collected_at?content(name,rows[name]??[],d):'';const srcT=x?.source_kind?ctx.src(name):'—';return {name,x,c,l,cat,txt,srcT}});
 const shown=list.filter(r=>pill==='all'||r.cat===pill);
 const cnt=(k:string)=>list.filter(r=>r.cat===k).length;
 const stale=cnt('stale');
 return <>
  <div className="kpis" role="toolbar" aria-label="Разделы профиля" style={{padding:0,background:'none',border:0}}>{([['all','Все',list.length,''],['ok','Собраны',cnt('ok'),''],['stale','Устарели',stale,'var(--warn-text)'],['none','Нет данных',cnt('none'),'']] as [string,string,number,string][]).map(([k,l,v,c])=><button key={k} className={'kpi'+(pill===k?' on':'')} style={{borderRadius:999}} aria-pressed={pill===k} onClick={()=>setPill(pill===k?'all':k)}>{l} <b style={{color:c&&v?c:undefined}}>{v}</b></button>)}</div>
  <div className="toolbar">{ctx.canWrite?<button className="btn" disabled={ctx.busy||!stale} onClick={ctx.onCollect}>Собрать устаревшие</button>:null}</div>
  <div className="card" style={{overflow:'hidden'}}><table aria-label="Разделы профиля"><thead><tr><Th label="Раздел"/><Th label="Состояние"/><Th label="Собран"/><Th label="Источник"/><Th label="Содержание"/></tr></thead><tbody>
   {shown.map(r=><Fragment key={r.name}><tr className="clickable" aria-expanded={open===r.name} onClick={()=>setOpen(open===r.name?'':r.name)} style={{cursor:'pointer'}}><td>{secTitle[r.name]}</td><td style={{color:r.c==='warn'?'var(--warn-text)':r.c==='grey'?'var(--muted)':r.c==='bad'?'var(--bad)':undefined}}>{r.c==='grey'?<i className="dot" style={{background:'transparent'}}/>:dot(r.c)}{r.l}</td><td>{r.x?.collected_at?stamp(r.x.collected_at):'—'}</td><td>{r.srcT}</td><td className={r.txt?'':'muted'}>{r.txt||(r.x?.collected_at?'—':'не собирается этим источником')}</td></tr>
    {open===r.name?<tr><td colSpan={5} style={{background:'#FBFCFE'}}><Inventory12 asset={ctx.asset} onExpired={ctx.onExpired} only={[r.name]} bare/></td></tr>:null}</Fragment>)}
  </tbody></table></div>
 </>;
}

// ── макет 43: История — лента событий ───────────────────────────────────────────────────────────────────────────
const cat:Record<string,string>={software:'ПО',updates:'ПО',protection:'ПО',services:'ПО',users_groups:'Пользователи',network:'Сеть',routes_ports:'Сеть',neighbors:'Сеть'};
const srcRu:Record<string,string>={agent:'агент',collector:'коллектор',portable:'автономный аудит',ssh:'SSH',winrm:'WinRM',snmp:'SNMP'};
export type FeedItem={at:string;text:string;cat:'Учёт'|'Источники'};
function eventText(x:HostCompare['items'][number]):string{
 const a=val(x.after),b=val(x.before);
 if(x.section==='software')return x.kind==='added'?'Установлено '+x.label+(a&&a!==x.label?' '+a:''):x.kind==='removed'?'Удалено '+x.label+(b&&b!==x.label?' '+b:''):x.label+': '+(b||'—')+' → '+(a||'—');
 if(x.section==='users_groups')return x.kind==='added'?x.label+' — добавлен':x.kind==='removed'?x.label+' — удалён':x.label+': изменено '+x.field;
 if(x.section==='routes_ports')return (x.kind==='added'?'Открыт ':x.kind==='removed'?'Закрыт ':'Изменён ')+x.label;
 const sec=secTitle[x.section]??x.section;return sec+': '+x.label+(x.kind==='added'?' — появилось':x.kind==='removed'?' — пропало':(x.field?' · '+x.field:'')+' '+(b||'—')+' → '+(a||'—'));
}
export function HistoryFeed43({ctx,days,extra}:{ctx:HostTabCtx;days:number;extra:FeedItem[]}){
 const ch=useChanges(ctx,days);
 const [pill,setPill]=useState('all');
 if(!ch)return <Loading error={null}/>;
 const since=Date.now()-days*86400000;
 const items=[...ch.items.map((x,i)=>({id:'c'+i,at:x.at,cat:cat[x.section]??'Учёт',text:eventText(x),src:srcRu[ch.sources[x.source_id]]??'—'})),...extra.filter(x=>Date.parse(x.at)>=since).map((x,i)=>({id:'h'+i,at:x.at,cat:x.cat,text:x.text,src:'центр'}))];
 if(!items.length)return <EmptyTab icon="↺" title={'История · событий нет за '+days+' дн'} text={'Изменения появятся после второго сбора.'}/>;
 const groupOf=(at:string)=>today(at)?'Сегодня':day(at);
 const rows:TRow[]=items.map(x=>({id:x.id,group:groupOf(x.at),cats:[x.cat],cells:[hm(x.at),<span className="sec-chip">{x.cat}</span>,x.text,x.src],text:[day(x.at)+' '+hm(x.at),x.cat,x.text,x.src],sort:[x.at,x.cat,x.text,x.src]}));
 const groups=[...new Set([...items].sort((a,b)=>b.at.localeCompare(a.at)).map(x=>groupOf(x.at)))];
 const c=(k:string)=>items.filter(x=>x.cat===k).length;
 return <TabTable aria="Лента событий" pills={[{k:'all',label:'Все',count:items.length},...['ПО','Пользователи','Сеть','Учёт','Источники'].map(k=>({k,label:k,count:c(k)}))]} pill={pill} setPill={setPill}
  search="Событие, объект" cols={[{label:'Время',sort:true,w:'110px'},{label:'Раздел'},{label:'Событие'},{label:'Источник'}]} rows={rows} groups={groups} defSort={[0,true]} csvName="history" empty="Событий нет"/>;
}
