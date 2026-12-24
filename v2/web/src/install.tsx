import {useEffect,useState} from 'react';
import {api,ApiError,errorMessage,type InstallerFile,type InstallerList,type PortableScope,type RegistrationCode,type Source} from './api';

// C52.01: установка на площадке — код регистрации (показывается один раз) и отпечаток центра; готовые команды для
// collector (Linux/Windows) и агента (Linux/Windows, MSI для GPO). Файлы установки — из подписанного выпуска центра (C52.04).
const stateName:Record<RegistrationCode['state'],[string,string]>={active:['действует','state-ok'],exhausted:['исчерпан','state-pending'],expired:['истёк','state-unavailable'],revoked:['отозван','state-unavailable']};
const time=(v:string)=>new Date(v).toLocaleString('ru-RU');

export function InstallPanel({csrf,sources,onExpired,embedded}:{csrf:string;sources:Source[];onExpired:()=>void;embedded?:boolean}){
 const [open,setOpen]=useState(!!embedded),[items,setItems]=useState<RegistrationCode[]>([]),[fp,setFp]=useState(''),[sites,setSites]=useState<PortableScope[]>([]),[error,setError]=useState<unknown>(null),[busy,setBusy]=useState(false),[n,setN]=useState(0);
 const [kind,setKind]=useState<'collector'|'agent'>('collector'),[site,setSite]=useState(''),[collector,setCollector]=useState(''),[platform,setPlatform]=useState<'windows/amd64'|'linux/amd64'>('windows/amd64'),[uses,setUses]=useState(1),[hours,setHours]=useState(24),[comment,setComment]=useState(''),[created,setCreated]=useState<RegistrationCode|null>(null),[centerURL,setCenterURL]=useState(location.origin),[collectorURL,setCollectorURL]=useState('https://collector:8443');
 const [usesOf,setUsesOf]=useState<{id:string;items:{source_id:string;hostname:string;registered_at:string}[]}|null>(null);
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 useEffect(()=>{if(!open)return;api.registrationCodes().then(p=>{setItems(p.items);setFp(p.center_fingerprint);if(p.center_url)setCenterURL(u=>u===location.origin?p.center_url!:u)}).catch(fail)},[open,n]);
 useEffect(()=>{if(!open)return;api.portableScopes().then(p=>{setSites(p.items);if(p.items[0]&&!site)setSite(p.items[0].site_id)}).catch(fail)},[open]);
 const collectors=sources.filter(s=>s.source_kind==='collector'&&s.state==='active'&&s.site_id===site);
 useEffect(()=>{setCollector(collectors[0]?.source_id??'')},[site,sources.length]);
 const siteName=(id:string)=>sites.find(s=>s.site_id===id)?.site_name??id.slice(0,8);
 async function create(){setBusy(true);setError(null);try{const c=await api.createRegistrationCode(csrf,{source_kind:kind,site_id:site,collector_source_id:kind==='agent'?collector:undefined,inventory_platform:kind==='agent'?platform:undefined,max_uses:uses,ttl_hours:hours,comment:comment.trim()});setCreated(c);setN(x=>x+1)}catch(e){fail(e)}finally{setBusy(false)}}
 async function revoke(id:string){if(!window.confirm('Отозвать код? Новые установки по нему будут отклонены; уже установленные продолжат работать.'))return;setBusy(true);try{await api.revokeRegistrationCode(csrf,id);setN(x=>x+1)}catch(e){fail(e)}finally{setBusy(false)}}
 const code=created?.code??'КОД',f=created?.center_fingerprint??fp;
 const commands=created?(created.source_kind==='collector'?[
  ['Linux (пакет deb/rpm установлен; код — вводом, не в истории команд)',`echo ${code} | sudo surveyscan-collector-setup --center ${centerURL} --fingerprint ${f}`],
  ['Linux, массово (Ansible и т. п.): /etc/surveyscan-collector/register.env до или после установки пакета',`CENTER_URL=${centerURL}\nCENTER_FINGERPRINT=${f}\nREG_CODE=${code}`],
  ['Windows (MSI, тихая установка)',`msiexec /i surveyscan-collector_*_windows_x64.msi /qn CENTER_URL=${centerURL} REG_CODE=${code} CENTER_FINGERPRINT=${f}`]]:[
  ['Linux (пакет deb/rpm установлен; код — вводом, не в истории команд)',`echo ${code} | sudo surveyscan-agent-setup --collector ${collectorURL} --fingerprint ${f}`],
  ['Linux, массово (Ansible и т. п.): /etc/surveyscan-agent/register.env до или после установки пакета',`COLLECTOR_URL=${collectorURL}\nCENTER_FINGERPRINT=${f}\nREG_CODE=${code}`],
  ['Windows (MSI, тихая установка или GPO)',`msiexec /i surveyscan-agent_*_windows_x64.msi /qn COLLECTOR_URL=${collectorURL} REG_CODE=${code} CENTER_FINGERPRINT=${f}`]]):[];
 return <section className={embedded?'install-panel embedded':'table-panel install-panel'}><div className="table-toolbar"><h2>Установка {embedded?'по коду':<span>коды регистрации</span>}</h2>{embedded?null:<button className="button small" aria-expanded={open} onClick={()=>setOpen(!open)}>{open?'Свернуть':'Открыть'}</button>}</div>{embedded?<p className="muted">Код показывается один раз; в центре хранится только его хеш.</p>:null}
  {open?<div className="portable-body">
   {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
   {embedded?null:<DownloadsPanel onExpired={onExpired}/>}
   <p className="panel-note">Отпечаток центра (проверяется при установке): <span className="mono">{fp||'—'}</span></p>
   <div className="wh-form" aria-label="Новый код регистрации">
    <label>Вид установки<select aria-label="Вид установки" value={kind} onChange={e=>setKind(e.target.value as 'collector'|'agent')}><option value="collector">коллектор площадки</option><option value="agent">агент на ПК/сервер</option></select></label>
    <label>Площадка<select aria-label="Площадка установки" value={site} onChange={e=>setSite(e.target.value)}>{[...new Map(sites.map(s=>[s.site_id,s])).values()].map(s=><option key={s.site_id} value={s.site_id}>{s.site_name}</option>)}</select></label>
    {kind==='agent'?<><label>Через коллектор<select aria-label="Коллектор площадки" value={collector} onChange={e=>setCollector(e.target.value)}>{collectors.length?collectors.map(c=><option key={c.source_id} value={c.source_id}>{c.source_id.slice(0,8)}</option>):<option value="">нет активного коллектора</option>}</select></label>
     <label>ОС агента<select aria-label="ОС агента" value={platform} onChange={e=>setPlatform(e.target.value as 'windows/amd64'|'linux/amd64')}><option value="windows/amd64">Windows</option><option value="linux/amd64">Linux</option></select></label></>:null}
    <label>Установок по коду<input aria-label="Число установок" type="number" min={1} max={10000} value={uses} onChange={e=>setUses(Number(e.target.value))}/></label>
    <label>Действует, часов<input aria-label="Срок кода" type="number" min={1} max={720} value={hours} onChange={e=>setHours(Number(e.target.value))}/></label>
    <label className="wide">Комментарий<input aria-label="Комментарий к коду" value={comment} maxLength={256} onChange={e=>setComment(e.target.value)} placeholder="например: бухгалтерия, GPO"/></label>
    <div className="wh-submit"><button className="button primary-sm" disabled={busy||!site||(kind==='agent'&&!collector)||uses<1||hours<1} onClick={()=>void create()}>Создать код</button></div>
   </div>
   {created?<div className="map-notice ok" role="status"><p><strong>Код: <span className="mono">{created.code}</span></strong> — показывается один раз, сохраните его сейчас. Действует до {time(created.expires_at)}, установок: {created.max_uses}.</p>
    {created.source_kind==='collector'?<label>Адрес центра для коллектора<input aria-label="Адрес центра" className="mono" value={centerURL} onChange={e=>setCenterURL(e.target.value)}/></label>:<label>Адрес коллектора площадки<input aria-label="Адрес коллектора" className="mono" value={collectorURL} onChange={e=>setCollectorURL(e.target.value)}/></label>}
    {commands.map(([t,c])=><div key={t}><p className="panel-note">{t}:</p><pre className="mono cmd">{c}</pre></div>)}
    <button className="text-link" onClick={()=>setCreated(null)}>Скрыть код</button></div>:null}
   <div className="table-scroll"><table aria-label="Коды регистрации"><thead><tr><th>Создан</th><th>Вид</th><th>Площадка</th><th>Установок</th><th>Действует до</th><th>Состояние</th><th>Комментарий</th><th><span className="sr-only">Действия</span></th></tr></thead><tbody>{items.map(c=><tr key={c.code_id}>
    <td className="time">{time(c.created_at)}</td><td>{c.source_kind==='collector'?'collector':'агент'+(c.inventory_platform?(c.inventory_platform.startsWith('windows')?' (Windows)':' (Linux)'):'')}</td><td>{siteName(c.site_id)}</td>
    <td><button className="text-link" onClick={()=>void api.registrationUses(c.code_id).then(p=>setUsesOf({id:c.code_id,items:p.items})).catch(fail)}>{c.used} из {c.max_uses}</button></td>
    <td className="time">{time(c.expires_at)}</td><td><span className={'badge '+stateName[c.state][1]}><i/>{stateName[c.state][0]}</span></td><td>{c.comment||'—'}</td>
    <td>{c.state==='active'?<button className="text-link" disabled={busy} onClick={()=>void revoke(c.code_id)}>Отозвать</button>:null}</td></tr>)}</tbody></table></div>
   {usesOf?<div className="map-notice" role="status">Установки по коду: {usesOf.items.length?usesOf.items.map(u=>u.hostname+' ('+time(u.registered_at)+')').join(', '):'пока нет'} <button className="text-link" onClick={()=>setUsesOf(null)}>скрыть</button></div>:null}
  </div>:null}
 </section>;
}

// C52.04: файлы установки выпуска, который работает в центре — администратор и оператор; скачивание — в аудите.
const componentName:Record<string,string>={agent:'Агент',collector:'Collector',portable:'Автономный аудит (без установки)'};
const formatHint:Record<string,string>={msi:'MSI — тихая установка, GPO',zip:'архив .exe',deb:'Debian, Ubuntu, Astra',rpm:'RHEL, Rocky, Alma, РЕД ОС, Альт','tar.gz':'архив для любого Linux',exe:'один файл, на флешку',bin:'один файл'};
const reasonText:Record<string,string>={RELEASE_NOT_INSTALLED:'Центр запущен не из выпуска — файлов установки нет.',RELEASE_VERIFICATION_FAILED:'Файлы выпуска не прошли проверку подписи — раздача отключена, см. журнал центра.',NO_INSTALLERS_IN_RELEASE:'В выпуске нет файлов установки.'};
const size=(n:number)=>n>=1048576?(n/1048576).toFixed(1).replace('.',',')+' МБ':Math.ceil(n/1024)+' КБ';

// №118: прямой переход по ссылке Chrome не скачивает с сайта с самоподписанным сертификатом («проблема с сетью») —
// файл берётся запросом страницы, SHA-256 сверяется в браузере с подписанным списком, затем сохраняется.
async function sha256Hex(b:ArrayBuffer){if(!crypto?.subtle)return null;const d=await crypto.subtle.digest('SHA-256',b);return [...new Uint8Array(d)].map(x=>x.toString(16).padStart(2,'0')).join('')}

export function DownloadsPanel({onExpired}:{onExpired:()=>void}){
 const [list,setList]=useState<InstallerList|null>(null),[error,setError]=useState<unknown>(null),[os,setOs]=useState<'windows'|'linux'>('windows');
 const [state,setState]=useState<Record<string,string>>({});
 async function download(f:InstallerFile){
  setState(s=>({...s,[f.name]:'скачивается…'}));
  try{
   const r=await fetch('/api/v1/installers/'+encodeURIComponent(f.name),{credentials:'same-origin',headers:{Accept:'application/octet-stream'}});
   if(r.status===401){onExpired();return}
   if(!r.ok){setState(s=>({...s,[f.name]:r.status===409?'файл на сервере не совпал с подписанным выпуском — раздача отклонена':'ошибка '+r.status}));return}
   const body=await r.arrayBuffer(),sum=await sha256Hex(body);
   if(sum!==null&&sum!==f.sha256){setState(s=>({...s,[f.name]:'SHA-256 не совпал — файл не сохранён'}));return}
   const url=URL.createObjectURL(new Blob([body],{type:'application/octet-stream'})),a=document.createElement('a');
   a.href=url;a.download=f.name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
   setState(s=>({...s,[f.name]:(sum===null?'передан браузеру (SHA-256 сверьте вручную)':'SHA-256 совпал, файл передан браузеру')+(f.format==='exe'||f.format==='msi'?' — если браузер спросит, подтвердите сохранение':'')}));  // №130: Chrome может держать .exe «неподтверждённым»
  }catch{setState(s=>({...s,[f.name]:'нет связи с центром'}))}
 }
 useEffect(()=>{api.installers().then(setList).catch(e=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()})},[]);
 const files=(list?.files??[]).filter(f=>f.os===os);
 return <div className="downloads" aria-label="Файлы установки">
  <div className="table-toolbar"><h3>Скачать</h3>{list?.release_version?<span className="muted">выпуск {list.release_version} · {list.signature_verified?<span className="state-ok">подпись выпуска проверена центром</span>:<span className="state-pending">подпись проверяется при установке выпуска (ключ центру не задан)</span>}</span>:null}
   <div className="seg-tabs" style={{marginBottom:0,marginLeft:"auto"}} role="group" aria-label="ОС">{(['windows','linux'] as const).map(o=><button key={o} className={os===o?'active':''} aria-pressed={os===o} onClick={()=>setOs(o)}>{o==='windows'?'Windows':'Linux'}</button>)}</div></div>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  {list&&!list.available?<p className="panel-note">{reasonText[list.reason??'NO_INSTALLERS_IN_RELEASE']}</p>:null}
  {files.length?<div className="table-scroll"><table><thead><tr><th>Файл</th><th>Формат</th><th>Размер</th><th>SHA-256</th><th><span className="sr-only">Скачать</span></th></tr></thead><tbody>{files.map(f=><tr key={f.name}>
   <td>{componentName[f.component]}</td><td>{f.format.toUpperCase()} <span className="muted">· {formatHint[f.format]}</span></td><td>{size(f.bytes)}</td>
   <td className="mono" title={f.sha256}>{f.sha256.slice(0,12)}…{f.sha256.slice(-6)}</td>
   <td><button className="button small" onClick={()=>void download(f)}>Скачать</button>{state[f.name]?<div className={state[f.name].includes('совпал')?'state-ok':'muted'} role="status">{state[f.name]}</div>:null}</td></tr>)}</tbody></table></div>:null}
  {list?.available?<p className="muted">Файлы раздаёт центр из подписанного выпуска (не из интернета); перед отдачей SHA-256 сверяется с manifest выпуска. Windows-файлы без подписи Authenticode: при ручном запуске SmartScreen может предупредить — сверьте SHA-256.</p>:null}
 </div>;
}

// Решение 16.12: коды проблем удалённой установки (макеты 49–50 — «Источники → Установка», sources_install.tsx).
export const problemName:Record<string,string>={domain_controller:'контроллер домена: установка не начата, нужно отметить «Разрешить установку на контроллер домена»',not_admin:'недостаточно прав — нужен администратор (Windows) или sudo (Linux)',stopped:'остановлено до начала',auth_failed:'учётка отклонена — проверьте логин и пароль/ключ',host_unreachable:'хост недоступен с центра (адрес, порт, брандмауэр)',host_key_changed:'ключ SSH хоста сменился',winrm_https_required:'нужен WinRM HTTPS на порту 5986',unsupported_platform:'нужна 64-битная ОС',no_package_manager:'на хосте нет dpkg или rpm',package_unavailable:'пакет выпуска недоступен или повреждён',package_not_in_release:'в выпуске нет пакета для этой ОС',upload_failed:'не удалось скопировать пакет',upload_corrupted:'пакет повредился при копировании',install_failed:'установка не удалась: пакетный менеджер или установщик вернул ошибку — проверьте права администратора и журнал хоста',service_not_started:'служба не запустилась за 2 мин — журнал хоста',center_unreachable:'адрес центра не отвечает с хоста (адрес, машинный TLS-порт, брандмауэр)',center_fingerprint_mismatch:'по адресу центра отвечает не центр (прокси Web, другой сертификат) — укажите машинный адрес',center_url_invalid:'неверный адрес центра — нужно https://хост:порт',timeout:'превышено время установки',invalid_job:'неверные данные установки',center_interrupted:'центр перезапускался во время установки',failed:'ошибка установки',
 access_denied:'вход прошёл, но не хватает прав (администратор, «Пользователи удалённого управления»)',tls_unknown_ca:'сертификат WinRM выдан не тем CA (CA домена или администратора в цели сбора)',tls_name_mismatch:'имя в сертификате WinRM не совпадает с полным именем ПК',tls_expired:'сертификат WinRM просрочен или ещё не действует (часы)',tls_failed:'проверка сертификата WinRM не прошла',tls_cert_changed:'сертификат WinRM сменился с прошлого подключения',smb_failed:'узел ответил ошибкой SMB или диспетчера служб',winrm_failed:'WinRM ответил ошибкой выполнения PowerShell',kerberos_refused:'ПК отклонил Kerberos (права учётки, имя ПК)',kerberos_etype:'учётка или ПК без AES (RC4 не поддерживается)',kerberos_mutual:'ПК не подтвердил подлинность (Kerberos)',kerberos_unencrypted:'ПК ответил без шифрования'};
// installProblem — подпись кода отказа установки/проверки (№189: коды WinRM и Kerberos как у цели сбора).
const msiText:Record<string,string>={1603:'установщик Windows прервал установку: часто мешает агент, поставленный вручную, или прежняя версия — удалите её на хосте',1618:'на хосте уже идёт другая установка — повторите позже',1722:'действие установщика завершилось ошибкой — журнал msiexec на хосте',1925:'недостаточно прав администратора'};
export const installProblem=(p:string)=>problemName[p]??(p.startsWith('msi_')?(msiText[p.slice(4)]??'установщик Windows вернул ошибку')+' (msiexec, код '+p.slice(4)+')':p.startsWith('kerberos_login:')?'вход в домен не удался ('+p.slice(15)+'): пароль, блокировка, часы, DNS домена':p.startsWith('kerberos_ticket:')?'нет билета Kerberos для ПК ('+p.slice(16)+'): полное имя ПК, SPN HTTP/<имя>':p.startsWith('kerberos_http_')?'WinRM ответил HTTP '+p.slice(14)+' на вход Kerberos':p);
