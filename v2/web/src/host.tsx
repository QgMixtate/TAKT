import {LabelEditor} from './labels';
import {Fragment,useEffect,useLayoutEffect,useRef,useState,type ReactNode} from 'react';
import {api,ApiError,c58,errorMessage,type Asset,type AssetPlatform,type CollectKind,type HostOverview,type InventoryDetail} from './api';
import {TicketDialog,TicketsPanel} from './cards';
import {CompositionPanel} from './systems';
import {ComponentsTab,RelationsTab,AssetClassBlock} from './cmdb';
import {SoftwareTab39,UsersTab40,NetworkTab41,SectionsTab42,HistoryFeed43,type HostTabCtx,type FeedItem} from './host_tabs';
import {AssignmentsTab} from './ownership';
import {MonitoringTab} from './monitoring';
import {AssetOperations} from './assetops';
import {AssetWarehouseBlock} from './warehouse';
import {AssetRSMBlock} from './rsm';
import {FieldsCard} from './fields';
import {useLoad} from './ui';
import {autoNote,needsCredential} from './devices';
import {Drop} from './mk';
import {stateName} from './itsm';
const kindRu=(k:string)=>({ssh:'SSH',winrm:'WinRM',snmp:'SNMP',vsphere:'vSphere',ovirt:'zVirt',proxmox:'Proxmox',redfish:'BMC',kubernetes:'Kubernetes'} as Record<string,string>)[k]||k;

// C53.03 — карточка хоста по макету C53-mockups/9: шапка (состояние данных, «в сети», разделы), кнопки «Создать
// обращение», «Собрать сейчас» и «⋯» (там «Открыть на схеме»: не больше двух кнопок, №196), показатели, вкладки Обзор / Разделы / ПО / Сеть / Пользователи /
// История / Источники / Обращения; «Почему устарело» — из состояния хоста, контакта источников, целей сбора и того,
// что видит обнаружение. Прежние функции карточки (класс, вывод из учёта, ответственность, связи, компоненты,
// склад, разбор сопоставления) — во вкладках «Источники» и «Учёт и связи».

export const sectionName:Record<string,string>={identity:'Идентификация',os:'ОС',network:'Сеть',hardware:'Оборудование',software:'ПО',updates:'Обновления',services:'Службы',users_groups:'Пользователи и группы',routes_ports:'Маршруты и порты',resources:'Ресурсы',protection:'Средства защиты',neighbors:'Сетевые соседи'};
const historyName:Record<string,string>={HOSTNAME_CHANGED:'Сменилось имя ПК',ASSET_MERGE:'Слияние карточек',MERGED_INTO_ASSET:'Поглощён другой карточкой',ASSET_SPLIT:'Разделение карточки',AUTO_STRONG_MATCH:'Автопривязка по сильному признаку',AUTO_DISCOVERED_MATCH:'Сбор дополнил найденный обнаружением узел',BUSINESS_FIELDS_CHANGED:'Изменены поля карточки',ASSET_CLASS_CHANGED:'Изменён класс',ASSET_RETIRED:'Выведен из учёта',ASSET_RESTORED:'Возвращён в учёт',CSV_IMPORT:'Импорт CSV',MANUAL_RECONCILIATION:'Сверка: решение оператора',RELATION_CHANGED:'Изменены связи',SITE_FALLBACK:'Назначен ответственный площадки',SOURCE_MAPPING:'Привязан источник',MANUAL_ASSIGNMENT:'Ответственный назначен вручную',SUBJECT_DEACTIVATED:'Ответственный выбыл — активы переданы',ASSET_MERGED:'Слияние карточек',OPERATOR_REQUEST:'Запрос оператора'};
const when=(v:string|null|undefined)=>v?new Date(v).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}).replace(',',''):'—';
const alarmShort:Record<string,string>={cpu_pct:'ЦП',memory_pct:'память',disk_used_pct:'диск',service_down:'служба остановлена',unreachable:'нет ответа'};
const daysAgo=(v:string|null|undefined)=>v?Math.floor((Date.now()-Date.parse(v))/86400000):null;
const fmt=(n:number)=>n.toLocaleString('ru-RU');
function Kpi({label,children}:{label:string;children:ReactNode}){return <div className="kpi"><small>{label}</small><strong>{children}</strong></div>}
const Err=({e}:{e:unknown})=>e?<div className="error" role="alert">{errorMessage(e)}</div>:null;
const sourceLabel=(kind:string|null,acq:string|null)=>kind==='portable'?'Автономный аудит':kind==='collector'?'Collector':acq==='ssh'?'SSH через коллектор':acq==='winrm'?'WinRM через коллектор':acq==='snmp'?'SNMP через коллектор':'Агент';

type Tab='vms'|'storage'|'overview'|'monitoring'|'sections'|'software'|'network'|'users'|'history'|'sources'|'tickets'|'accounting';
// №267: узел найден, но подробных данных нет — почему и что сделать прямо отсюда
function NoDataCard({asset,ip,onCredential,onInstall,onExpired}:{asset:string;ip:string;onCredential?:(kind:CollectKind)=>void;onInstall?:(x:{addresses:string;kind:'ssh'|'winrm';site:string})=>void;onExpired:()=>void}){
 const [page]=useLoad(()=>ip?c58.devices({q:ip,limit:100}):Promise.resolve(null),[ip],onExpired);
 const dev=page?.items.find(x=>x.asset_uid===asset)??page?.items.find(x=>x.ip===ip);
 const reason=dev?autoNote(dev):'';
 return <section className="card"><h3>Подробных данных нет</h3><div className="pad13">
  <p style={{margin:'0 0 10px'}}>Обнаружение узнаёт только адрес, MAC и имя. ОС, оборудование и ПО собирает агент на самом хосте или коллектор по сети — ему нужна учётка (SSH, WinRM, SNMP). ESXi, vCenter и другие платформы агента не требуют: достаточно учётки «только чтение».{reason?<> Сейчас: <b>{reason}</b>.</>:null}</p>
  {onCredential||onInstall?<div className="toolbar">{onInstall&&dev&&(dev.kind==='windows'||dev.kind==='linux')?<button className="btn p" onClick={()=>onInstall({addresses:ip,kind:dev.kind==='windows'?'winrm':'ssh',site:dev.site_id})}>Установить агента</button>:null}
   {onCredential?<button className="btn" onClick={()=>onCredential(dev&&needsCredential(dev)?dev.auto_kind as CollectKind:dev?.kind==='windows'?'winrm':dev?.kind==='network'?'snmp':'ssh')}>Добавить учётку для сбора</button>:null}
   {onCredential?<button className="btn" onClick={()=>onCredential('vsphere')}>Это ESXi или vCenter</button>:null}</div>:<p className="muted" style={{margin:0}}>Учётку или агента добавляет администратор.</p>}
 </div></section>;
}

export function HostCardPage({startTab,asset:a,inventory,csrf,canWrite,onClose,onOpenAsset,onOpenTopology,onOpenSystem,onOpenComponent,onExpired,onName,onCredential,onInstall}:{onCredential?:(kind:CollectKind)=>void;onInstall?:(x:{addresses:string;kind:'ssh'|'winrm';site:string})=>void;onName?:(name:string)=>void;asset:Asset;inventory:InventoryDetail|null;csrf:string;canWrite:boolean;onClose:()=>void;onOpenAsset:(uid:string)=>void;onOpenTopology:(focus:string)=>void;onOpenSystem:(uid:string)=>void;onOpenComponent:(id:string,system:string)=>void;onExpired:()=>void;startTab?:Tab}){
 const [tab,setTab]=useState<Tab>(startTab??'overview'),[d,setD]=useState<HostOverview|null>(null),[error,setError]=useState<unknown>(null),[n,setN]=useState(0),[ticket,setTicket]=useState(false),[note,setNote]=useState(''),[busy,setBusy]=useState(false);
 const [hostAlarms]=useLoad(()=>api.alarms({state:'open',asset:a.asset_uid,limit:20}).catch(()=>null),[a.asset_uid],onExpired);
 const topAlarm=[...(hostAlarms?.items??[])].sort((x,y)=>(x.severity==='crit'?0:1)-(y.severity==='crit'?0:1))[0];
 const [platInfo]=useLoad<AssetPlatform|null>(()=>api.assetPlatform(a.asset_uid).catch(()=>null),[a.asset_uid],onExpired);
 const close=useRef<HTMLButtonElement>(null);const closeRef=useRef(onClose);closeRef.current=onClose;
 useLayoutEffect(()=>{const previous=document.activeElement as HTMLElement|null;close.current?.focus();function key(e:KeyboardEvent){if(e.key==='Escape')closeRef.current()}document.addEventListener('keydown',key);return()=>{document.removeEventListener('keydown',key);previous?.focus()}},[]);
 useEffect(()=>{let live=true;setError(null);api.hostOverview(a.asset_uid).then(x=>{if(live)setD(x)}).catch(e=>{if(live){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}});return()=>{live=false}},[a.asset_uid,n]);
 useEffect(()=>{if(!note)return;const t=setTimeout(()=>setNote(''),6000);return()=>clearTimeout(t)},[note]);
 const name=d?.name||a.business.display_name||a.observed_hostname||'Без имени';
 useEffect(()=>{if(d?.name)onName?.(d.name)},[d?.name]);
 // №252: тревога «нет ответа» — это проверки раз в минуту, обнаружение реже: пока она открыта, «в сети» не показываем
 const noReply=(hostAlarms?.items??[]).some(x=>x.metric==='unreachable');
 const st=d?.state,reasons=st?.reasons??[],stale=reasons.find(r=>r.code==='INVENTORY_STALE'||r.code==='INVENTORY_LOST');
 // №197: состояние учитывает снимок платформы (ESXi) — берётся более позднее из двух
 const lastInv=[a.last_inventory_at,st?.last_inventory_at].filter((x):x is string=>!!x).sort().pop()??null;const ago=daysAgo(lastInv);
 const presence=d?.presence[0];const missing=reasons.some(r=>r.code==='HOST_MISSING')||presence?.state==='missing';
 const primary=d?.bindings.find(b=>b.binding.status==='active'&&b.binding.is_primary)??d?.bindings.find(b=>b.binding.status==='active');
 const sources=inventory?.sources??[];
 async function collect(){setBusy(true);try{const r=await api.assetCollect(a.asset_uid,csrf);setNote(r.auto_targets?'Заведена цель сбора по учётке из области — сбор начнётся в течение минуты':r.requested?'Сбор запрошен: целей сбора — '+r.requested:r.recent?'Сбор уже запрошен недавно — подождите пару минут':r.agents?'У хоста агент — он соберёт данные по своему расписанию':r.auto_missing?.length?'Нет учётки «'+r.auto_missing.map(kindRu).join('», «')+'» в области коллектора: задайте её в «Источники → Учётные данные» (область — сегмент хоста)':'У хоста нет цели сбора: заведите её в «Обнаружение» или соберите автономным аудитом')}catch(e){setNote(errorMessage(e));if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 // «Почему устарело»: что видно по источникам, целям и сети
 const why:{color:string;text:string;right:string}[]=[];
 // №101: если у хоста есть агент на связи, молчащий прежний (заменённый) агент — не причина устаревания
 const hostAgent=(s:typeof sources[number])=>s.source_kind==='agent'&&(!s.acquisition||s.acquisition==='agent');const liveAgent=sources.some(s=>hostAgent(s)&&s.contact_status==='recently_seen');
 for(const s of sources){if(hostAgent(s)&&!liveAgent){if(s.contact_status!=='recently_seen')why.push({color:'red',text:'Агент не выходит на связь'+(s.last_contact_at?' с '+when(s.last_contact_at):''),right:s.last_contact_at?'последняя связь':'связи не было'})}}
 const tabCtx:HostTabCtx={asset:a.asset_uid,d,src:sec=>{const x=d?.sections.find(y=>y.name===sec);return x?.source_kind?sourceLabel(x.source_kind,x.acquisition):'—'},canWrite,busy,onCollect:()=>void collect(),onTopology:()=>onOpenTopology(d?.ip||name),onExpired};
 const liveKinds=new Set((d?.targets??[]).filter(t=>t.state!=='disabled').map(t=>t.kind));
 for(const t of (d?.targets??[]).filter(t=>t.state!=='disabled'||!liveKinds.has(t.kind))){if(t.last_error)why.push({color:'red',text:'Цель '+t.kind.toUpperCase()+' '+t.address+': ошибка сбора ('+t.last_error+')',right:when(t.last_collected_at)});else if(t.state==='disabled')why.push({color:'yellow',text:'Цель '+t.kind.toUpperCase()+' '+t.address+' отключена',right:''})}
 for(const p of d?.presence??[]){why.push(p.state==='present'?{color:'yellow',text:'Обнаружение видит хост'+(p.ports.length?': порты '+p.ports.join(', ')+' открыты':''),right:when(p.last_seen)}:{color:'red',text:'Обнаружение «'+p.network_name+'» не видит хост',right:when(p.last_seen)})}
 const agentSilent=!liveAgent&&sources.some(s=>hostAgent(s)&&s.contact_status!=='recently_seen');
 const hint=agentSilent&&presence?.state==='present'&&!noReply?'Вероятно, остановлена служба агента или закрыт порт до коллектора — хост в сети, но агент не присылает данные.':missing?'Хост не найден в подсети: выключен, переехал или сменил адрес.':(d?.targets??[]).some(t=>t.last_error)?'Проверьте учётку сбора и доступность порта на хосте.':stale?'Источники давно не присылали данные; запросите сбор.':'';
 const winrm=d?.targets.find(t=>t.kind==='winrm'&&t.state!=='disabled');
 const history=[...(lastInv?[{at:lastInv,text:'Последний полный сбор'}]:[]),...(inventory?.history??[]).map(h=>{const det=h.details as {from?:string[];to?:string[]};return {at:h.occurred_at,text:(historyName[h.reason_code]??h.reason_code)+(h.reason_code==='HOSTNAME_CHANGED'&&det.from&&det.to?': '+det.from.join(', ')+' → '+det.to.join(', '):'')}})].sort((x,y)=>y.at.localeCompare(x.at));
 const feed:FeedItem[]=[...(lastInv?[{at:lastInv,text:'Полный сбор профиля',cat:'Источники' as const}]:[]),...(inventory?.history??[]).map(h=>{const det=h.details as {from?:string[];to?:string[]};return {at:h.occurred_at,cat:'Учёт' as const,text:(historyName[h.reason_code]??h.reason_code)+(h.reason_code==='HOSTNAME_CHANGED'&&det.from&&det.to?': '+det.from.join(', ')+' → '+det.to.join(', '):'')}})];
 // итоговый макет 08: шапка (актуальность, «в сети», «⋯»), поля ОС / IP / Ресурсы / Ответственная группа, вкладки
 // Обзор / ПО / Пользователи / Сеть / Разделы профиля / Мониторинг / История; «Источники», «Обращения», «Учёт и связи» — из «⋯».
 const more:[Tab,string][]=[['sources','Источники · '+sources.length],['tickets','Обращения · '+(d?.tickets_total??0)],['accounting','Учёт и связи']];
 const hv=d?.placement.hypervisor??null,isHv=!!d&&(d.placement.vms_total>0||!!hv),vm=!isHv?d?.placement.vm??null:null;
 const tabs:[Tab,string][]=[['overview','Обзор'],...(isHv?[['vms','ВМ · '+fmt(d!.placement.vms_total)],['storage','Хранилища · '+(hv?.datastores.length??0)]] as [Tab,string][]:[]),['software','ПО · '+fmt(d?.software_count??0)],['users','Пользователи и группы'],['network','Сеть'],['sections','Разделы профиля · '+(d?.sections.length??12)],['monitoring','Мониторинг'],['history','История'],...more.filter(([k])=>k===tab)];
 // №184: один сегмент обнаружения — одна строка (у хоста может быть несколько адресов в сегменте); источник — один раз
 const presenceNets=[...(d?.presence??[]).reduce((m,p)=>{const x=m.get(p.network_name);if(x){if(!x.ips.includes(p.ip))x.ips.push(p.ip);if(p.last_seen>x.last_seen)x.last_seen=p.last_seen}else m.set(p.network_name,{network_name:p.network_name,last_seen:p.last_seen,ips:[p.ip]});return m},new Map<string,{network_name:string;last_seen:string;ips:string[]}>()).values()];
 // один вид источника — одна строка: перевыпущенный агент или повторно заведённая цель SSH/WinRM дают новый source_id; показываем последний по связи
 const srcUniq=[...sources.reduce((m,s)=>{const k=s.source_kind+'|'+(s.acquisition??'');const x=m.get(k);if(!x||(s.last_contact_at??'')>(x.last_contact_at??''))m.set(k,s);return m},new Map<string,typeof sources[number]>()).values()];
 const sourcesPanel=<section className="panel"><header><h3>Источники</h3></header><ul className="src-list">{srcUniq.map(s=>{const silent=s.contact_status!=='recently_seen';const dd=daysAgo(s.last_contact_at);return <li key={s.source_id}><span className="src-badge">{s.source_kind==='portable'?'P':s.source_kind==='collector'?'C':s.acquisition&&s.acquisition!=='agent'?s.acquisition[0].toUpperCase():'A'}</span><span>{sourceLabel(s.source_kind,s.acquisition??null)}</span><span className={'src-right'+(silent&&s.source_kind==='agent'?' problem-text':'')}>{silent&&dd!==null&&dd>=1?'нет связи '+dd+' дн':s.last_contact_at?when(s.last_contact_at):'связи не было'}</span></li>})}{presenceNets.map(p=><li key={p.network_name}><span className="src-badge">D</span><span title={p.ips.join(', ')}>Обнаружение {p.network_name}</span><span className="src-right">{when(p.last_seen)}</span></li>)}{sources.length+presenceNets.length===0?<li className="muted">Источников нет</li>:null}</ul></section>;
 const g=d?.digest;
 // №184: hardware с сервера уже несёт «N CPU · N ГБ» из записей оборудования; когда есть сводка (логические CPU, память) — берём из hardware только модель
 const hwModel=(h:string|null|undefined)=>!h?'':g?.cpus||g?.memory_mb?h.split(' · ').filter(p=>!/^\d+ (CPU|ГБ)$/.test(p)).join(' · '):h;
 // №239: свежий снимок платформы (ESXi) новее сбора агентом — как в «Хостах», a.freshness 'stale' не в счёт
 const platformFresh=!!st?.last_inventory_at&&(!a.last_inventory_at||Date.parse(st.last_inventory_at)>Date.parse(a.last_inventory_at))&&ago!==null&&ago<1;
 const isStale=!!(stale||a.freshness==='stale'&&!platformFresh||ago!==null&&ago>=1); // №227: свежесть считает сервер по последнему сбору любого источника
 const resources=[d?.placement.vm?'ВМ '+(platformName[d.placement.vm.platform]??d.placement.vm.platform):d&&d.placement.vms_total>0?'гипервизор · '+d.placement.vms_total+' ВМ':hwModel(d?.hardware),g?.cpus?(d?.placement.vm?g.cpus+' vCPU':g.cpus+' CPU'):'',g?.memory_mb?Math.round(g.memory_mb/1024)+' ГБ':''].filter(Boolean).join(' · ');
 const sep=<span className="muted"> › </span>;
 const redWhy=why.filter(w=>w.color==='red');
 const alert=redWhy.length?redWhy[0].text+(hint?' — '+hint.charAt(0).toLowerCase()+hint.slice(1).replace(/\.$/,''):''):isStale&&hint?hint:'';
 const srcLine=srcUniq.map((s,i)=>{const silent=s.contact_status!=='recently_seen';const dd=daysAgo(s.last_contact_at);return <span key={s.source_id}>{i?<span className="muted"> · </span>:null}{sourceLabel(s.source_kind,s.acquisition??null).toLowerCase()} {silent&&s.source_kind==='agent'?<span className="problem-text">{dd!==null&&dd>=1?'нет связи '+dd+' дн':'нет связи'}</span>:<span className="muted">{when(s.last_contact_at)}</span>}</span>});
 const vmsOn=(d?.placement.vms??[]).filter(v=>!v.template&&v.state==='running').length,vmsOff=(d?.placement.vms??[]).filter(v=>!v.template&&v.state!=='running').length,vmsOut=(d?.placement.vms??[]).filter(v=>!v.template&&!v.asset_uid).length;
 const hvSystems=[...new Set((d?.placement.vms??[]).map(v=>v.system_name).filter((x):x is string=>!!x))];
 const dsCap=(hv?.datastores??[]).reduce((n,x)=>n+x.capacity_gb,0),dsFree=(hv?.datastores??[]).reduce((n,x)=>n+x.free_gb,0);
 const snapAgo=(v:string|null)=>{if(!v)return 'снимка нет';const m=Math.max(0,Math.round((Date.now()-Date.parse(v))/60000));return 'снимок '+(m<60?m+' мин':m<2880?Math.round(m/60)+' ч':Math.round(m/1440)+' дн')+' назад'};
 const vmTable=(list:NonNullable<typeof d>['placement']['vms'])=><table><thead><tr><th>ВМ</th><th>Питание</th><th>Ресурсы</th><th>Хост в реестре</th><th>Система · компонент</th></tr></thead><tbody>{list.map((v,i)=><tr key={v.name+i}><td>{v.name}</td><td><span className={'hdot '+(v.state==='running'?'h-green':'h-grey')}/> {v.state==='running'?'включена':'выключена'}</td><td className="muted">{[v.vcpu?v.vcpu+' vCPU':'',v.memory_mb?Math.round(v.memory_mb/1024)+' ГБ':''].filter(Boolean).join(' · ')}</td><td>{v.asset_uid?<button className="a" onClick={()=>onOpenAsset(v.asset_uid!)}>{v.name}</button>:v.template?<span className="muted">шаблон</span>:<span className="problem-text">не в учёте</span>}</td><td>{v.component_id?<button className="a" onClick={()=>onOpenComponent(v.component_id!,v.service_uid??'')}>{v.system_name} · {v.component_name}</button>:<span className="muted">—</span>}</td></tr>)}</tbody></table>;
 const vmObj=platInfo?.items.find(x=>x.object.kind==='vm'&&!x.object.removed_at)??null;
 const vmHost=vmObj?.links.find(l=>l.type==='runs_on')?.object??null;
 const vmLinks=(t:string)=>(vmObj?.links??[]).filter(l=>l.type===t&&l.direction==='out').map(l=>l.object.name).join(', ');
 const vmRes=vmObj?[vmObj.object.attrs.vcpu?vmObj.object.attrs.vcpu+' vCPU':'',vmObj.object.attrs.memory_mb?Math.round(Number(vmObj.object.attrs.memory_mb)/1024)+' ГБ':'',vmObj.object.attrs.disks?vmObj.object.attrs.disks+' диска':''].filter(Boolean).join(' · '):'';
 const ulist=(l:string[])=>l.length?l.join(', '):<span className="muted">—</span>;
 return <section className="host-page" role="dialog" aria-modal="true" aria-labelledby="card-title">
  <button className="sr-close" ref={close} aria-label="Закрыть карточку" onClick={onClose}>×</button>
  <header className="card-header">
   <small className="kicker">Хост{hv?<> · {hv.service_uid?<button className="link plain" onClick={()=>onOpenSystem(hv.service_uid!)}>{hv.system_name??hv.instance_name}</button>:hv.instance_name}{hv.cluster?<> / кластер {hv.cluster}</>:null}</>:vm&&primary?<> · <button className="link plain" onClick={()=>onOpenSystem(primary.service_uid)}>{primary.system_name}</button> / {primary.environment_name.toLowerCase()} / <button className="link plain" onClick={()=>onOpenComponent(primary.binding.component_id,primary.service_uid)}>{primary.component_name}</button></>:null}</small>
   <div className="card-title"><h1 id="card-title">{name}</h1>
    {isStale?<span className="state-pill st-red">данные устарели{ago!==null&&ago>=1?' '+ago+' дн':''}</span>:lastInv&&a.freshness==='unknown'?<span className="state-pill" title="Источник (автономный аудит, разовый сбор) не подтверждает актуальность данных">актуальность не подтверждена</span>:lastInv?<span className="state-pill st-green">данные актуальны</span>:<span className="state-pill">нет инвентаризации</span>}
    {vm?<span className="plat-tag">ВМ {platformName[vm.platform]??vm.platform} · на {vm.hypervisor}</span>:null}
    {isHv?<span className="plat-tag">гипервизор {platformName[hv?.platform??'']??''} · {fmt(d!.placement.vms_total)} ВМ</span>:null}
    {topAlarm?<span className={'state-pill '+(topAlarm.severity==='crit'?'st-red':'st-yellow')}>{alarmShort[topAlarm.metric]??topAlarm.metric}{topAlarm.metric.endsWith('_pct')?' '+Math.round(topAlarm.last_value)+'\u00a0%':''} · {(()=>{const m=Math.max(1,Math.round((Date.now()-Date.parse(topAlarm.opened_at))/60000));return m<120?m+' мин':m<2880?Math.round(m/60)+' ч':Math.round(m/1440)+' дн'})()}</span>:null}
    {presence&&missing?<span className="state-pill st-red">не в сети</span>:noReply?(topAlarm?.metric!=='unreachable'?<span className="state-pill st-red">нет ответа</span>:null):presence?<span className="state-pill st-green">в сети</span>:null}
    {d&&d.labels.length?<span className="lbl-count" tabIndex={0}>метки · {d.labels.length}<span className="lbl-pop" role="tooltip">Метки: <LabelEditor kind="host" id={a.asset_uid} labels={d.labels} csrf={csrf} canWrite={canWrite} onChanged={l=>setD({...d,labels:l})}/></span></span>:null}
    <span className="title-actions">{canWrite?<button className="button" onClick={()=>setTicket(true)}>Создать обращение</button>:null}
     <details className="more-menu"><summary className="button" aria-label="Ещё действия">⋯</summary><div className="popover right"><button className="menu-item" onClick={e=>{(e.currentTarget.closest('details') as HTMLDetailsElement).open=false;onOpenTopology(d?.ip||name)}}>Открыть на схеме</button>{more.map(([k,l])=><button key={k} className="menu-item" onClick={e=>{setTab(k);(e.currentTarget.closest('details') as HTMLDetailsElement).open=false}}>{l}</button>)}{d&&!d.labels.length&&canWrite?<div className="menu-item">Метки: <LabelEditor kind="host" id={a.asset_uid} labels={d.labels} csrf={csrf} canWrite={canWrite} onChanged={l=>setD({...d,labels:l})}/></div>:null}</div></details>
     {canWrite?<button className="button primary-sm" disabled={busy} onClick={()=>void collect()}>Собрать сейчас</button>:null}</span></div>
   {vm?<div className="kpis six"><Kpi label="ОС">{d?.os??a.observed_os??<span className="muted">нет сведений</span>}</Kpi><Kpi label="IP / MAC">{[d?.ip,d?.mac].filter(Boolean).join(' · ')||<span className="muted">нет сведений</span>}</Kpi><Kpi label="Гипервизор">{vm.hypervisor_asset_uid?<button className="link plain" onClick={()=>onOpenAsset(vm.hypervisor_asset_uid!)}>{vm.hypervisor}</button>:vm.hypervisor}{vm.cluster?' · кластер '+vm.cluster:''} ({vm.instance_name})</Kpi><Kpi label="Площадка">{[d?.site,'через '+vm.hypervisor].filter(Boolean).join(' · ')}</Kpi><Kpi label="Ресурсы ВМ">{vmRes||<span className="muted">нет сведений</span>}</Kpi><Kpi label="Ответственная группа">{inventory?.accountable.name??<span className="muted">не задана</span>}</Kpi></div>:isHv?<div className="kpis six"><Kpi label="ОС">{d?.os??a.observed_os??(hv?.version||<span className="muted">нет сведений</span>)}</Kpi><Kpi label="IP / MAC">{[d?.ip,d?.mac].filter(Boolean).join(' · ')||<span className="muted">нет сведений</span>}</Kpi><Kpi label="Платформа">{hv?<>{hv.service_uid?<button className="link plain" onClick={()=>onOpenSystem(hv.service_uid!)}>{hv.instance_name}</button>:hv.instance_name}{hv.datacenter?' · '+hv.datacenter:''}</>:<span className="muted">—</span>}</Kpi><Kpi label="Площадка">{[d?.site,g?.rack?'стойка '+g.rack:''].filter(Boolean).join(' · ')||<span className="muted">—</span>}</Kpi><Kpi label="Оборудование">{[hwModel(d?.hardware)||hv?.hardware,g?.cpus?g.cpus+' CPU':hv?.cpu_cores?hv.cpu_cores+' ядер':'',g?.memory_mb?Math.round(g.memory_mb/1024)+' ГБ':hv?.memory_mb?Math.round(hv.memory_mb/1024)+' ГБ':''].filter(Boolean).join(' · ')||<span className="muted">нет сведений</span>}</Kpi><Kpi label="Ответственная группа">{inventory?.accountable.name??<span className="muted">не задана</span>}</Kpi></div>:
   <div className="kpis four"><Kpi label="ОС">{d?.os??a.observed_os??<span className="muted">нет сведений</span>}</Kpi><Kpi label="IP">{[d?.ip,d?.domain].filter(Boolean).join(' · ')||<span className="muted">нет сведений</span>}</Kpi><Kpi label="Ресурсы">{resources||<span className="muted">нет сведений</span>}</Kpi><Kpi label="Ответственная группа">{inventory?.accountable.name??<span className="muted">не задана</span>}</Kpi></div>}
  </header>
  <div className="card-tabs-bar" role="tablist" aria-label="Разделы карточки">{tabs.map(([k,l])=><button key={k} role="tab" aria-selected={tab===k} className={tab===k?'active':''} onClick={()=>setTab(k)}>{l}</button>)}</div>
  <Err e={error}/>
  {tab==='overview'&&isHv?<div className="mk syscard-body"><div className="syscard-main">
   <section className="card"><h3>Роль в виртуализации <span className="plat-tag">гипервизор</span><span className="sp"/><small className="muted">{hv?'из '+hv.instance_name+' · '+snapAgo(hv.snapshot_at):''}</small></h3>
    <div className="role-grid"><div><small>Кластер</small><span>{hv?.cluster?<>{hv.cluster} · {hv.cluster_hosts} {hv.cluster_hosts===1?'хост':hv.cluster_hosts<5?'хоста':'хостов'}</>:'—'}</span></div>
     <div><small>ВМ</small><span><b>{fmt(d!.placement.vms_total)}</b> · {vmsOn} {vmsOn===1?'включена':'включены'} · {vmsOff} {vmsOff===1?'выключена':'выключены'}</span></div>
     <div><small>Не в учёте</small><span className={vmsOut?'problem-text':''}>{vmsOut} ВМ</span></div>
     <div><small>Системы на хосте</small><span>{hvSystems.length?hvSystems.slice(0,3).join(', ')+(hvSystems.length>3?' +'+(hvSystems.length-3):''):'—'}</span></div>
     <div><small>Хранилища</small><span>{hv&&hv.datastores.length?(hv.datastores.length>1?hv.datastores[0].name+'…'+hv.datastores.length:hv.datastores[0].name)+(dsCap?' · '+Math.round((dsCap-dsFree)*100/dsCap)+'\u00a0% занято':''):'—'}</span></div></div></section>
   <section className="card"><h3>ВМ на этом хосте<span className="sp"/><small className="muted">показаны {Math.min(6,d!.placement.vms.length)} из {fmt(d!.placement.vms_total)} · <button className="a" onClick={()=>setTab('vms')}>все ВМ →</button></small></h3>{vmTable(d!.placement.vms.slice(0,6))}</section>
  </div>
  <aside className="syscard-side">
   <section className="card"><h3>Риски размещения</h3>{d!.placement.risks.length||vmsOut?<ul className="att-list">{d!.placement.risks.map(r=><li key={r.component_id}><span className="hdot h-red"/><span>{r.hosts_here} из {r.hosts_total} хостов компонента <b>{r.component_name}</b> ({r.system_name}) работают на этом хосте — отказ {name} остановит их</span></li>)}{vmsOut?<li><span className="hdot h-yellow"/><span>{vmsOut} ВМ не в учёте — нет данных об ОС и ПО</span></li>:null}</ul>:<p className="muted pad13">Рисков нет.</p>}</section>
   <section className="card"><h3>Источники</h3><ul className="chg-list">{hv?<li><span><span className="src-badge">P</span> {hv.instance_name} (снимок платформы)</span><span className="muted">{snapAgo(hv.snapshot_at).replace('снимок ','')}</span></li>:null}{srcUniq.map(s0=><li key={s0.source_id}><span><span className="src-badge">{s0.source_kind==='collector'?'C':'A'}</span> {sourceLabel(s0.source_kind,s0.acquisition??null)}</span><span className="muted">{when(s0.last_contact_at)}</span></li>)}{presenceNets.map(p=><li key={p.network_name}><span title={p.ips.join(', ')}><span className="src-badge">D</span> Обнаружение {p.network_name}</span><span className="muted">{when(p.last_seen)}</span></li>)}</ul></section>
   <section className="card"><h3>История<span className="sp"/><button className="a" onClick={()=>setTab('history')}>вся →</button></h3>{history.length===0?<p className="muted pad13">Событий нет.</p>:<ul className="chg-list">{history.slice(0,5).map((h,i)=><li key={i}><span className="muted">{when(h.at)}</span><span>{h.text}</span></li>)}</ul>}</section>
  </aside></div>:null}
  {tab==='vms'?<div className="card-pad mk syscard-tab"><section className="card"><h3>ВМ на этом хосте · {fmt(d?.placement.vms_total??0)}{(d?.placement.vms_total??0)>(d?.placement.vms.length??0)?<small className="muted"> · показаны первые {d?.placement.vms.length}</small>:null}</h3>{d?vmTable(d.placement.vms):null}</section></div>:null}
  {tab==='storage'?<div className="card-pad mk syscard-tab"><section className="card"><h3>Хранилища</h3>{hv&&hv.datastores.length?<table><thead><tr><th>Хранилище</th><th style={{textAlign:'right'}}>Ёмкость, ГБ</th><th style={{textAlign:'right'}}>Свободно, ГБ</th><th>Занято</th></tr></thead><tbody>{hv.datastores.map(x=><tr key={x.name}><td>{x.name}</td><td style={{textAlign:'right'}}>{fmt(x.capacity_gb)}</td><td style={{textAlign:'right'}}>{fmt(x.free_gb)}</td><td>{x.capacity_gb?Math.round((x.capacity_gb-x.free_gb)*100/x.capacity_gb)+'\u00a0%':'—'}</td></tr>)}</tbody></table>:<p className="muted pad13">Хранилищ в снимке платформы нет.</p>}</section></div>:null}
  {tab==='overview'&&vm?<div className="mk syscard-body"><div className="syscard-main">
   <section className="card"><h3>Платформа<span className="sp"/><small className="muted">{vm.instance_name}{vmObj?' · в снимке '+when(vmObj.object.last_seen):''}</small></h3>
    <div className="role-grid four"><div><small>ВМ в платформе</small><span>{vmObj?vmObj.object.name+' · '+(['running','on','poweredOn'].includes(String(vmObj.object.attrs.state??''))?'включена':String(vmObj.object.attrs.state??'')==='off'?'выключена':String(vmObj.object.attrs.state??'—')):'—'}</span></div>
     <div><small>Гипервизор</small><span>{vm.hypervisor_asset_uid?<button className="a" onClick={()=>onOpenAsset(vm.hypervisor_asset_uid!)}>{vm.hypervisor}</button>:vm.hypervisor}{vmHost&&vmHost.attrs.version?' · '+String(vmHost.attrs.os??vmHost.attrs.version):''}</span></div>
     <div><small>Хранилище / сеть</small><span>{[vmLinks('uses_storage'),vmLinks('connected_to')].filter(Boolean).join(' · ')||'—'}</span></div>
     <div><small>Сопоставлено</small><span>{vmObj?'с '+new Date(vmObj.object.first_seen).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}):'—'}</span></div></div></section>
   {primary?<CompPlacement component={primary.binding.component_id} name={primary.component_name} self={a.asset_uid} onOpenAsset={onOpenAsset} onExpired={onExpired}/>:null}
  </div>
  <aside className="syscard-side flush-side">{primary?<CompositionPanel uid={primary.service_uid} onOpenSystem={onOpenSystem} onOpenComponent={id=>onOpenComponent(id,primary.service_uid)} onOpenAsset={onOpenAsset} onExpired={onExpired}/>:<section className="card"><h3>Последние изменения</h3><ul className="chg-list">{history.slice(0,5).map((h,i)=><li key={i}><span className="muted">{when(h.at)}</span><span>{h.text}</span></li>)}</ul></section>}</aside></div>:null}
  {tab==='overview'&&!isHv&&!vm?<div className="mk syscard-body"><div className="syscard-main">
   {d&&!d.os&&!a.observed_os&&!d.hardware&&!d.software_count?<NoDataCard asset={a.asset_uid} ip={d.ip??''} onCredential={onCredential} onInstall={onInstall} onExpired={onExpired}/>:null}
   <section className="card"><h3>Размещение</h3><div className="kv3">
    <div><span className="muted">Система</span><span>{primary?<><button className="a" onClick={()=>onOpenSystem(primary.service_uid)}>{primary.system_name}</button>{sep}{primary.environment_name.toLowerCase()}{sep}<button className="a" onClick={()=>onOpenComponent(primary.binding.component_id,primary.service_uid)}>{primary.component_name}</button></>:<span className="muted">вне систем</span>}{d?.placement.systems.map(x=><span key={x.service_uid}><span className="muted"> · </span><button className="a" title="Система-платформа" onClick={()=>onOpenSystem(x.service_uid)}>◆ {x.name}</button></span>)}</span></div>
    <div><span className="muted">Площадка</span><span>{d?.site||<span className="muted">—</span>}{presence?<>{sep}сегмент {presence.network_name}</>:null}{d?.placement.vm?<>{sep}гипервизор {d.placement.vm.hypervisor_asset_uid?<button className="a" onClick={()=>onOpenAsset(d.placement.vm!.hypervisor_asset_uid!)}>{d.placement.vm.hypervisor}</button>:d.placement.vm.hypervisor}{d.placement.vm.cluster?' (кластер '+d.placement.vm.cluster+')':''}</>:null}{g?.rack?<>{sep}стойка {g.rack}</>:null}</span></div>
    <div><span className="muted">Источники данных</span><span>{srcLine.length?srcLine:<span className="muted">нет</span>}{(d?.presence??[]).map(p=><span key={p.network_name+p.ip}><span className="muted"> · </span>обнаружение «{p.network_name}» — {when(p.last_seen)}</span>)}</span></div>
   </div></section>
   {alert?<div className="card alert-row"><span className="hdot h-red"/><span>{alert}</span><span className="sp"/>{winrm&&canWrite?<button className="btn s" disabled={busy} onClick={()=>void collect()}>Проверить по WinRM</button>:null}{canWrite?<button className="btn s" onClick={()=>setTicket(true)}>Создать обращение</button>:null}</div>:!lastInv?<div className="card alert-row"><span className="hdot h-grey"/><span>Инвентаризации ещё не было — запросите сбор или соберите автономным аудитом.</span></div>:null}
   {d&&d.placement.vms_total>0?<section className="card"><h3>ВМ на этом хосте<span className="sp"/><small className="muted">показаны {d.placement.vms.length} из {d.placement.vms_total}</small></h3>
    <table><thead><tr><th>ВМ</th><th>Питание</th><th>Ресурсы</th><th>Хост в реестре</th><th>Система · компонент</th></tr></thead><tbody>{d.placement.vms.map((v,i)=><tr key={v.name+i}>
     <td>{v.name}</td><td><span className={'hdot '+(v.state==='running'?'h-green':'h-grey')}/> {v.template?'шаблон':v.state==='running'?'включена':v.state==='off'?'выключена':v.state}</td>
     <td className="muted">{[v.vcpu?v.vcpu+' vCPU':'',v.memory_mb?Math.round(v.memory_mb/1024)+' ГБ':''].filter(Boolean).join(' · ')}</td>
     <td>{v.asset_uid?<button className="a" onClick={()=>onOpenAsset(v.asset_uid!)}>карточка →</button>:v.template?<span className="muted">шаблон</span>:<span className="problem-text">не в учёте</span>}</td>
     <td>{v.component_id?<button className="a" onClick={()=>onOpenComponent(v.component_id!,v.service_uid??'')}>{v.system_name} · {v.component_name}</button>:<span className="muted">—</span>}</td></tr>)}</tbody></table></section>:null}
   {d&&d.placement.risks.length?<section className="card"><h3>Риски размещения</h3><ul className="att-list">{d.placement.risks.map(r=><li key={r.component_id}><span className="hdot h-red"/><span>{r.hosts_here} из {r.hosts_total} хостов компонента <button className="a" onClick={()=>onOpenComponent(r.component_id,r.service_uid)}>{r.component_name}</button> ({r.system_name}) — на этом гипервизоре</span></li>)}</ul></section>:null}
   <div className="two-cards">
    <section className="card"><h3>ПО · {fmt(d?.software_count??0)}<span className="sp"/><button className="a" onClick={()=>setTab('software')}>все →</button></h3>{g&&g.software_top.length?<table><tbody>{g.software_top.map(x=><tr key={x.name}><td>{x.name}</td><td style={{textAlign:'right'}} className="muted">{x.version||'—'}</td></tr>)}</tbody></table>:<p className="muted pad13">{d?.software_count?'Список — на вкладке «ПО».':'Сведений о ПО нет.'}</p>}</section>
    <section className="card"><h3>Пользователи и группы<span className="sp"/><button className="a" onClick={()=>setTab('users')}>все →</button></h3>{g&&(g.users.admins.length+g.users.local.length+g.users.users.length+g.users.rdp.length||g.users.last_logon)?<table><tbody>
     <tr><td>Администраторы</td><td className="wrap">{ulist(g.users.admins)}</td></tr><tr><td>Удалённый рабочий стол</td><td className="wrap">{ulist(g.users.rdp)}</td></tr><tr><td>Пользователи</td><td className="wrap">{ulist(g.users.users)}</td></tr><tr><td>Локальные учётные записи</td><td className="wrap">{ulist(g.users.local)}</td></tr><tr><td>Последний вход</td><td>{g.users.last_logon?g.users.last_logon.name+' · '+when(g.users.last_logon.at):<span className="muted">—</span>}</td></tr></tbody></table>:<p className="muted pad13">Сведений о пользователях нет.</p>}</section>
   </div>
   <section className="card"><h3>Сеть</h3><table><thead><tr><th>Интерфейс</th><th>IP</th><th>MAC</th><th>Шлюз / DNS</th><th>Открытые порты</th></tr></thead><tbody>
    {g&&g.interfaces.length?g.interfaces.map((x,i)=><tr key={x.name+i}><td>{x.name||'—'}</td><td>{x.addresses.join(', ')}</td><td>{x.mac||'—'}</td><td>{[...x.gateways,...x.dns].join(' · ')||'—'}</td><td className="wrap">{i===0?(g.open_ports.length?g.open_ports.join(', '):presence?.ports.length?presence.ports.join(', '):'—'):''}</td></tr>):<tr><td className="muted">—</td><td>{d?.ip||'—'}</td><td>{d?.mac||'—'}</td><td>—</td><td>{presence?.ports.length?presence.ports.join(', '):'—'}</td></tr>}</tbody></table></section>
  </div>
  <aside className="syscard-side">
   <section className="card"><h3>Последние изменения<span className="sp"/><button className="a" onClick={()=>setTab('history')}>вся история →</button></h3>{history.length===0?<p className="muted pad13">Событий нет.</p>:<ul className="chg-list">{history.slice(0,5).map((h,i)=><li key={i}><span className="muted">{new Date(h.at).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})}</span><span>{h.text}</span></li>)}</ul>}</section>
   <HostTickets asset={a.asset_uid} onAll={()=>setTab('tickets')} onExpired={onExpired}/>
  </aside></div>:null}
  {tab==='monitoring'?<MonitoringTab asset={a.asset_uid} onExpired={onExpired}/>:null}
  {tab==='sections'?<div className="card-pad mk syscard-tab"><SectionsTab42 {...tabCtx}/></div>:null}
  {tab==='software'?<div className="card-pad mk syscard-tab"><SoftwareTab39 {...tabCtx}/></div>:null}
  {tab==='network'?<div className="card-pad mk syscard-tab"><NetworkTab41 {...tabCtx}/></div>:null}
  {tab==='users'?<div className="card-pad mk syscard-tab"><UsersTab40 {...tabCtx}/></div>:null}
  {tab==='history'?<HistoryMode asset={a.asset_uid} onExpired={onExpired}>{days=><><HistoryFeed43 ctx={tabCtx} days={days} extra={feed}/>
   {inventory?.hostnames?.length?<section className="card"><h3>Имена ПК</h3><table><tbody>{inventory.hostnames.map((h,i)=><tr key={i}><td className="mono-link">{h.value}</td><td className="muted">{h.valid_to?'было: '+when(h.valid_from)+' — '+when(h.valid_to):'сейчас, с '+when(h.valid_from)}</td></tr>)}</tbody></table></section>:null}</>}</HistoryMode>:null}
  {tab==='sources'?<div className="card-pad">{sourcesPanel}<PlatformPanel asset={a.asset_uid} onExpired={onExpired}/>{(d?.targets.length??0)>0?<section className="panel"><header><h3>Цели сбора</h3></header><table className="panel-table"><thead><tr><th>Вид</th><th>Адрес</th><th>Состояние</th><th>Последний сбор</th><th>Ошибка</th></tr></thead><tbody>{d!.targets.map(t=><tr key={t.target_id}><td>{t.kind.toUpperCase()}</td><td>{t.address}</td><td>{t.state==='active'?'работает':t.state==='pending'?'регистрируется':'отключена'}</td><td className="muted">{when(t.last_collected_at)}</td><td className={t.last_error?'problem-text':'muted'}>{t.last_error??'—'}</td></tr>)}</tbody></table></section>:null}
   <section className="panel"><header><h3>Сопоставление записей источников</h3></header><div className="pad"><AssetOperations asset={a.asset_uid} csrf={csrf} onOpenAsset={onOpenAsset} onExpired={onExpired}/></div></section></div>:null}
  {tab==='tickets'?<div className="card-pad"><TicketsPanel kind="assets" id={a.asset_uid} onCreate={canWrite?()=>setTicket(true):undefined} onExpired={onExpired}/></div>:null}
  {tab==='accounting'?<div className="card-pad"><section className="panel"><div className="pad"><AssetRSMBlock asset={a.asset_uid} onExpired={onExpired}/></div></section><section className="panel"><header><h3>Класс и учёт</h3></header><div className="pad"><AssetClassBlock asset={a.asset_uid} csrf={csrf} onExpired={onExpired}/><AssetWarehouseBlock asset={a.asset_uid} onExpired={onExpired}/></div></section><FieldsCard kind="host" id={a.asset_uid} csrf={csrf} canWrite={canWrite} onExpired={onExpired}/>
   <section className="panel"><header><h3>Ответственность</h3></header><div className="pad"><AssignmentsTab asset={a.asset_uid} csrf={csrf} onExpired={onExpired}/></div></section>
   <section className="panel"><header><h3>Связи</h3></header><div className="pad"><RelationsTab asset={a.asset_uid} csrf={csrf} onOpenAsset={onOpenAsset} onExpired={onExpired}/></div></section>
   <section className="panel"><header><h3>Компоненты (по данным инвентаризации)</h3></header><div className="pad"><ComponentsTab asset={a.asset_uid} onExpired={onExpired}/></div></section></div>:null}
  {ticket?<TicketDialog csrf={csrf} title={name+': '} assetUid={a.asset_uid} onClose={()=>setTicket(false)} onCreated={num=>{setTicket(false);setNote('Создано обращение '+num);setN(x=>x+1)}} onExpired={onExpired}/>:null}
  {note?<p className="rsm-note" role="status">{note} <button className="link" onClick={()=>setNote('')}>скрыть</button></p>:null}
 </section>;
}

// C57: где этот хост в платформах виртуализации, BMC и каталогах (снимки от коллектора): путь и выделенные ресурсы.
const platformName:Record<string,string>={kvm:'KVM',vsphere:'VMware',ovirt:'zVirt / oVirt',redfish:'Redfish (BMC)',ad:'Active Directory',hyperv:'Hyper-V',proxmox:'Proxmox',kubernetes:'Kubernetes',yandex_cloud:'Yandex Cloud',vk_cloud:'VK Cloud',sber_cloud:'SberCloud'};
const objKind:Record<string,string>={datacenter:'ЦОД',cluster:'кластер',host:'хост',vm:'ВМ',datastore:'хранилище',network:'сеть',pool:'пул',chassis:'шасси',bmc:'BMC',computer:'компьютер AD'};
// №161: связь читается от этого объекта; обратная (in) — своим глаголом; после глагола — двоеточие (без падежей)
const relName:Record<string,string>={runs_on:'работает на',member_of:'входит в',uses_storage:'хранится в',connected_to:'подключена к',located_in:'находится в',managed_by:'управляется'};
const relBack:Record<string,string>={runs_on:'на нём работает',member_of:'включает',uses_storage:'хранит',connected_to:'подключена к',located_in:'содержит',managed_by:'управляет'};
const attrName:Record<string,string>={vcpu:'vCPU',memory_mb:'RAM, МБ',power:'питание',state:'состояние',cpus:'CPU',version:'версия',os:'ОС гостя',disks_gb:'диски, ГБ',snapshots:'снимков',model:'модель',vendor:'производитель'};
function PlatformPanel({asset,onExpired}:{asset:string;onExpired:()=>void}){
 const [d]=useLoad<AssetPlatform|null>(()=>api.assetPlatform(asset).catch(()=>null),[asset],onExpired);
 if(!d||!d.items.length)return null;
 return <section className="panel"><header><h3>Платформа</h3></header><div className="pad">{d.items.map(it=><div key={it.object.instance_id+it.object.ref} className="platform-item">
  <p><b>{platformName[it.object.platform]??it.object.platform}</b> · {it.object.instance_name} · {objKind[it.object.kind]??it.object.kind} «{it.object.name}»{it.object.removed_at?<span className="pill pill-bad"> удалена из платформы {when(it.object.removed_at)}</span>:null}</p>
  {it.links.length?<ul className="plain-list">{it.links.map((l,i)=><li key={i}>{l.direction==='out'?relName[l.type]??l.type:relBack[l.type]??l.type}: {objKind[l.object.kind]??l.object.kind} <b>{l.object.name}</b></li>)}</ul>:null}
  <dl className="kv">{Object.entries(it.object.attrs).filter(([,v])=>v!==null&&v!=='').slice(0,10).map(([k,v])=><Fragment key={k}><dt>{attrName[k]??k}</dt><dd>{String(v)}</dd></Fragment>)}</dl>
  <small className="muted">в снимке {when(it.object.last_seen)}</small></div>)}</div></section>;
}

// итоговый макет 08: «Обращения · N» справа — открытые сверху.
function HostTickets({asset,onAll,onExpired}:{asset:string;onAll:()=>void;onExpired:()=>void}){
 const [d]=useLoad(()=>api.assetTickets(asset),[asset],onExpired);
 const list=[...(d?.items??[])].sort((x,y)=>Number(y.open)-Number(x.open));
 return <section className="card"><h3>Обращения · {d?d.items.length:'…'}<span className="sp"/>{list.length>3?<button className="a" onClick={onAll}>все →</button>:null}</h3>{!d?<p className="muted pad13">Загрузка…</p>:list.length===0?<p className="muted pad13">Обращений нет.</p>:<ul className="chg-list">{list.slice(0,3).map(t=><li key={t.ticket_id}><span><button className="a" onClick={onAll}>{t.number}</button> {t.title}</span><span className="muted">{stateName[t.state]?.[0]??t.state}</span></li>)}</ul>}</section>;
}

// итоговый макет 10: «Компонент — где работают хосты»: хост, гипервизор, кластер, состояние; этот хост — первым.
function CompPlacement({component,name,self,onOpenAsset,onExpired}:{component:string;name:string;self:string;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [d]=useLoad(()=>api.rsmComponentCard(component,{}),[component],onExpired);
 if(!d)return null;
 const where=new Map<string,{hv:string;hvUid:string|null;cluster:string|null}>();for(const g of d.placement)for(const h of g.hosts)where.set(h,{hv:g.hypervisor,hvUid:g.hypervisor_asset_uid,cluster:g.cluster});
 const hosts=[...d.hosts].sort((x,y)=>Number(y.asset_uid===self)-Number(x.asset_uid===self));
 const shown=hosts.slice(0,3),rest=hosts.slice(3);
 const restBy=new Map<string,number>();for(const h of rest){const k=where.get(h.asset_uid)?.hv??'физические';restBy.set(k,(restBy.get(k)??0)+1)}
 const fresh=(h:typeof hosts[number])=>{if(!h.last_inventory_at)return 'нет данных';const dd=Math.floor((Date.now()-Date.parse(h.last_inventory_at))/86400000);return h.color==='green'||dd<1?'актуален':'устарел '+dd+' дн'};
 return <section className="card"><h3>Компонент «{name}» — где работают хосты</h3><table><thead><tr><th>Хост</th><th>Гипервизор</th><th>Кластер</th><th>Состояние</th></tr></thead><tbody>
  {shown.map(h=>{const w=where.get(h.asset_uid);return <tr key={h.asset_uid} className={h.asset_uid===self?'sel':''}><td>{h.asset_uid===self?<><b>{h.name}</b> <span className="muted">(этот)</span></>:<button className="a" onClick={()=>onOpenAsset(h.asset_uid)}>{h.name}</button>}</td><td>{w?w.hvUid?<button className="a" onClick={()=>onOpenAsset(w.hvUid!)}>{w.hv}</button>:w.hv:<span className="muted">физический</span>}</td><td>{w?.cluster?'кластер '+w.cluster:'—'}</td><td><span className={'hdot h-'+h.color}/> {fresh(h)}</td></tr>})}
  {rest.length?<tr><td colSpan={4} className="muted">ещё {rest.length} {rest.length===1?'хост':rest.length<5?'хоста':'хостов'}: {[...restBy.entries()].map(([k,v])=>k+' — '+v).join(', ')}</td></tr>:null}</tbody></table></section>;
}

// итоговый макет 28: «История» — «Лента событий» или «Сравнение» профиля между датой «Было» и сейчас.
const secRu:Record<string,string>={identity:'Идентификация',os:'ОС',network:'Сеть',hardware:'Оборудование',software:'ПО',updates:'Обновления',services:'Службы',users_groups:'Пользователи и группы',routes_ports:'Порты и маршруты',resources:'Ресурсы',protection:'Защита',neighbors:'Соседи'};
// «Только важное» (№182, №200): конфигурация — ОС, ПО, обновления, службы, учётки, прослушиваемые порты, защита; без сети, железа,
// ресурсов, соседей. Из «изменено» важны только ОС, защита и включение/тип запуска; смена версий ПО и состояния служб — нет.
const importantSec=new Set(['software','updates','users_groups','routes_ports','os','services','protection']);
const importantField=new Set(['start_mode','enabled','disabled']);
const important=(x:{kind:string;section:string;field:string}):boolean=>importantSec.has(x.section)&&(x.kind!=='changed'||x.section==='os'||x.section==='protection'||importantField.has(x.field));
const srcRu:Record<string,string>={agent:'агент',collector:'коллектор',portable:'автономный аудит',ssh:'SSH',winrm:'WinRM',snmp:'SNMP'};
function show(v:unknown):string{if(v==null)return '—';if(typeof v==='string')return v;if(typeof v==='boolean')return v?'да':'нет';if(Array.isArray(v))return v.map(x=>typeof x==='object'&&x?((x as Record<string,unknown>).ip as string??JSON.stringify(x)):String(x)).join(', ');return typeof v==='object'?JSON.stringify(v):String(v)}
function HistoryMode({asset,onExpired,children}:{asset:string;onExpired:()=>void;children:(days:number)=>ReactNode}){
 const [mode,setMode]=useState<'feed'|'compare'>('feed'),[days,setDays]=useState(30);
 const week=new Date(Date.now()-14*86400000).toISOString().slice(0,10);
 const [from,setFrom]=useState(week),[kinds,setKinds]=useState<Set<string>>(new Set()),[onlyImp,setOnlyImp]=useState(false),[sec,setSec]=useState('');
 const [d,error]=useLoad(()=>mode==='compare'?api.hostCompare(asset,from):Promise.resolve(null),[asset,from,mode],onExpired);
 const items=(d?.items??[]).filter(x=>(!kinds.size||kinds.has(x.kind))&&(!onlyImp||important(x))&&(!sec||x.section===sec));
 const sections=[...new Set((d?.items??[]).map(x=>x.section))];
 const kindRu:Record<string,string>={added:'добавлено',changed:'изменено',removed:'удалено'};
 function csv(){const cell=(v:string)=>'"'+v.replace(/"/g,'""')+'"';const rows=[['Изменение','Раздел','Объект','Было','Стало','Время','Источник'],...items.map(x=>[kindRu[x.kind],secRu[x.section]??x.section,x.label+(x.field?' · '+x.field:''),show(x.before),show(x.after),new Date(x.at).toLocaleString('ru-RU'),srcRu[d?.sources[x.source_id]??'']??''])];const blob=new Blob(['﻿'+rows.map(r=>r.map(cell).join(';')).join('\r\n')],{type:'text/csv;charset=utf-8'});const u=URL.createObjectURL(blob);const el=document.createElement('a');el.href=u;el.download='сравнение-'+from+'.csv';el.click();setTimeout(()=>URL.revokeObjectURL(u),1000)}
 const toggle=(k:string)=>{const n=new Set(kinds);if(n.has(k))n.delete(k);else n.add(k);setKinds(n)};
 return <div className="card-pad mk syscard-tab cmp">
  <div className="toolbar"><div className="seg" role="group" aria-label="Вид истории"><button className={mode==='feed'?'on':''} aria-pressed={mode==='feed'} onClick={()=>setMode('feed')}>Лента событий</button><button className={mode==='compare'?'on':''} aria-pressed={mode==='compare'} onClick={()=>setMode('compare')}>Сравнение</button></div>
   {mode==='feed'?<label className="sel-inline">Период: <select aria-label="Период" value={days} onChange={e=>setDays(Number(e.target.value))}>{[7,30,90,365].map(v=><option key={v} value={v}>{v===365?'год':v+' дн'}</option>)}</select></label>:null}
   {mode==='compare'?<><label className="cmp-date">Было: <input type="date" aria-label="Было" title="Наблюдения хранятся 30 дней" value={from} min={new Date(Date.now()-30*86400000).toISOString().slice(0,10)} max={new Date().toISOString().slice(0,10)} onChange={e=>e.target.value&&setFrom(e.target.value)}/></label><span className="muted">→</span><span className="cmp-now">Стало: сегодня</span>
    {(['added','changed','removed'] as const).map(k=><button key={k} className={'chip'+(kinds.has(k)?' on':'')} aria-pressed={kinds.has(k)} onClick={()=>toggle(k)}>{({added:'Добавлено',changed:'Изменено',removed:'Удалено'})[k]} · {d?.counters[k]??0}</button>)}
    <button className={'chip d'+(onlyImp?' on':'')} aria-pressed={onlyImp} onClick={()=>setOnlyImp(!onlyImp)}>Только важное · {(d?.items??[]).filter(x=>important(x)&&(!kinds.size||kinds.has(x.kind))&&(!sec||x.section===sec)).length}</button><span style={{flex:1}}/><button className="btn" disabled={!items.length} onClick={csv}>Выгрузить CSV</button></>:null}</div>
  {mode==='feed'?children(days):<>
   <div className="toolbar">{sec?<span className="chip">Раздел: {secRu[sec]??sec} <button className="chip-x" aria-label="Убрать фильтр раздела" onClick={()=>setSec('')}>×</button></span>:null}<Drop variant="chip-sm" aria="Раздел" label="+ Раздел" value={sec} options={sections.map(x=>[x,secRu[x]??x] as [string,string])} onChange={setSec}/>{sec||kinds.size||onlyImp?<button className="a" style={{fontSize:12.5,color:'var(--muted)'}} onClick={()=>{setSec('');setKinds(new Set());setOnlyImp(false)}}>Сбросить</button>:null}</div>
   {error?<p className="problem-text">{errorMessage(error)}</p>:null}
   <div className="card"><table className="cmp-table"><thead><tr><th>Изменение</th><th>Раздел</th><th>Объект</th><th>Было</th><th>Стало</th><th>Дата · источник</th></tr></thead><tbody>
    {items.map((x,i)=><tr key={i} className={'k-'+x.kind}><td className={'cmp-k '+x.kind}>{kindRu[x.kind]}</td><td>{secRu[x.section]??x.section}</td><td className="wrap">{x.label}{x.field&&x.field!=='version'?' · '+x.field:''}</td><td className="wrap">{show(x.before)}</td><td className="wrap">{show(x.after)}</td><td>{new Date(x.at).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'})} · {srcRu[d?.sources[x.source_id]??'']??'источник'}</td></tr>)}
   </tbody></table>{d&&!items.length?<p className="muted pad13">{d.items.length?'По фильтру изменений нет.':'Изменений нет: источник не собирал хост до этой даты или с тех пор ничего не поменялось.'}</p>:null}{!d&&!error?<p className="muted pad13">Загрузка…</p>:null}</div>
   <p className="muted" style={{fontSize:12.5}}>По каждому источнику сравнивается его последний сбор до даты «Было» с последним сбором сейчас; раздел — если источник собрал его оба раза.</p></>}
 </div>;
}
