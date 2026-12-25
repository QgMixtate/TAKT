import {useState} from 'react';
import {api,ApiError,UserError,errorMessage,type CollectCredential,type CollectKind,type Device,type RemoteTarget} from './api';
import {CollectCell,targetState} from './sources_targets';
import {Side} from './reserve';
import {useLoad} from './ui';
import {Drop,since,useOutside} from './mk';

// Макеты 81–82 (приняты 25.12, замечания стенда №305, 307, 310): «Обнаружение» → одно устройство → «Ещё ▾» → «Настроить сбор…».
// Способ, порт, учётка, отпечаток ключа и период; действующий сбор адреса заменяется одним запросом.
type Method=CollectKind|'wmi';
const main:Method[]=['ssh','winrm','wmi','snmp'],other:Method[]=['vsphere','ovirt','proxmox','redfish','kubernetes'];
const name:Partial<Record<Method,string>>={ssh:'SSH',winrm:'WinRM',wmi:'WMI',snmp:'SNMP',vsphere:'vSphere',ovirt:'zVirt',proxmox:'Proxmox',redfish:'BMC',kubernetes:'Kubernetes'};
const ports:Partial<Record<Method,number>>={ssh:22,winrm:5986,wmi:135,snmp:161,vsphere:443,ovirt:443,proxmox:8006,redfish:443,kubernetes:6443};
const periods:[string,string][]=[['3600','раз в час'],['21600','раз в 6 часов'],['86400','раз в сутки']];
const fqdn=/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
const methodOf=(t:RemoteTarget):Method=>t.winrm_transport==='wmi'?'wmi':t.kind;
const guess=(d:Device):Method=>{const p=(x:number)=>d.ports.includes(x);return p(5986)||p(5985)?'winrm':p(22)?'ssh':p(135)?'wmi':d.kind==='network'?'snmp':'ssh'};

type Props={d:Device;siteCollectors:string[];csrf:string;onClose:()=>void;onSaved:(note:string)=>void;onExpired:()=>void;onCredential?:(kind:CollectKind)=>void};
export function CollectSide(p:Props){
 const {d}=p;
 const [data,error]=useLoad(()=>Promise.all([api.remoteTargets(),api.collectCredentials()]),[d.ip],p.onExpired);
 const now=(data?.[0].items??[]).filter(t=>t.address===d.ip&&t.state!=='disabled'&&p.siteCollectors.includes(t.collector_id));
 const creds=(data?.[1].items??[]).filter(c=>c.active&&c.purpose==='collect'&&(c.scope.all||c.scope.collector_ids.includes(d.collector_id)||c.scope.network_ids.includes(d.network_id)));
 return <Side title="Настроить сбор" sub={[d.ip,d.ptr_name,d.ports.length?'порты '+d.ports.join(', '):''].filter(Boolean).join(' · ')} onClose={p.onClose}>
  {error?<div className="err" role="alert">{errorMessage(error)}</div>:data?<Form {...p} now={now} creds={creds}/>:<p className="muted">Загрузка…</p>}
 </Side>;
}

function Form({d,csrf,now,creds,onClose,onSaved,onExpired,onCredential}:Props&{now:RemoteTarget[];creds:CollectCredential[]}){
 const targetFor=(m:Method)=>now.find(t=>methodOf(t)===m)??now.find(t=>t.kind===kindOf(m));
 const portFor=(m:Method)=>{const t=now.find(x=>methodOf(x)===m);return String(t?.port??(m==='winrm'&&d.ports.includes(5985)&&!d.ports.includes(5986)?5985:ports[m]))};
 const credFor=(m:Method)=>{const list=creds.filter(c=>c.kind===kindOf(m));return (list.find(c=>c.credential_id===targetFor(m)?.credential_id)??list[0])?.credential_id??''};
 const first=now.find(t=>main.includes(methodOf(t)))??now[0];
 const [method,setMethod]=useState<Method>(first?methodOf(first):guess(d));
 const [port,setPort]=useState(portFor(method)),[cred,setCred]=useState(credFor(method)),[key,setKey]=useState(now.find(t=>t.kind==='ssh')?.host_key_sha256??'');
 const [every,setEvery]=useState(String(first?.interval_seconds??3600)),[busy,setBusy]=useState(false),[err,setErr]=useState<unknown>(null),[menu,setMenu]=useState(false);
 const ref=useOutside(menu,()=>setMenu(false));
 const pick=(m:Method)=>{setMenu(false);setMethod(m);setPort(portFor(m));setCred(credFor(m));setErr(null)};
 const kind=kindOf(method),list=creds.filter(c=>c.kind===kind),chosen=list.find(c=>c.credential_id===cred);
 // один способ на хост: SSH, WinRM, WMI и SNMP заменяют друг друга; платформа и BMC собираются рядом с хостом
 const replaced=now.filter(t=>t.kind===kind||main.includes(method)&&main.includes(methodOf(t)));
 const changes=replaced.some(t=>methodOf(t)!==method);
 const options=periods.some(([k])=>k===every)?periods:[[every,'раз в '+Math.round(Number(every)/60)+' мин'] as [string,string],...periods];
 async function save(){
  setErr(null);
  const num=Number(port),current=now.find(t=>methodOf(t)===method);
  if(!(num>=1&&num<=65535)){setErr(new UserError('Порт — число от 1 до 65535.'));return}
  if(method==='ssh'&&key.trim()&&!/^SHA256:[A-Za-z0-9+/]{43}$/.test(key.trim())){setErr(new UserError('Отпечаток — строка вида SHA256:… из 43 знаков после двоеточия.'));return}
  // WinRM по HTTP — только Kerberos, а билет выдаётся на полное имя ПК
  const kerberos=method==='winrm'&&(num===5985||current?.winrm_transport==='http_kerberos'&&num===current.port),host=(current?.winrm_transport==='http_kerberos'?current.tls_server_name:null)??d.ptr_name??'';
  if(kerberos&&!fqdn.test(host)){setErr(new UserError('WinRM через порт 5985 входит по полному имени ПК, а у адреса его нет в DNS. Укажите порт 5986 или способ WMI.'));return}
  setBusy(true);
  try{
   await api.createRemoteTarget(csrf,{collector_id:d.collector_id,network_id:d.network_id,address:d.ip,kind,port:num,credential_id:cred,interval_seconds:Number(every),replace_target_ids:replaced.map(t=>t.target_id),
    ...(method==='ssh'&&key.trim()?{host_key_sha256:key.trim()}:{}),...(method==='wmi'?{winrm_transport:'wmi' as const}:kerberos?{winrm_transport:'http_kerberos' as const,tls_server_name:host}:{})});
   onSaved('Сбор '+d.ip+': '+name[method]+' · '+num+' — запрошен');
  }catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}
 }
 return <>
  <section className="card"><h3>Подключение</h3><form className="frm" id="collect-form" noValidate onSubmit={e=>{e.preventDefault();void save()}}>
   <div><div className="lbl">Способ</div><div className="drop" ref={ref}><div className="seg" role="radiogroup" aria-label="Способ">
     {main.map(m=><button key={m} type="button" role="radio" aria-checked={method===m} className={method===m?'on':''} onClick={()=>pick(m)}>{name[m]}</button>)}
     <button type="button" className={other.includes(method)?'on':''} aria-haspopup="listbox" aria-expanded={menu} onClick={()=>setMenu(!menu)}>{other.includes(method)?name[method]:'Другой'} ▾</button></div>
    {menu?<div className="menu" role="listbox" aria-label="Другой способ" style={{left:'auto',right:0}}>{other.map(m=><button key={m} type="button" role="option" aria-selected={method===m} className={method===m?'on':''} onClick={()=>pick(m)}>{name[m]}</button>)}</div>:null}</div></div>
   <label><div className="lbl">Порт</div><input className="inp" inputMode="numeric" value={port} onChange={e=>setPort(e.target.value.replace(/\D/g,'').slice(0,5))}/></label>
   <div><div className="lbl">Учётка</div>{list.length?<Drop block variant="inp" aria="Учётка" label={chosen?.username||chosen?.name||'выберите…'} value={cred} options={list.map(c=>[c.credential_id,c.username&&c.username!==c.name?c.name+' · '+c.username:c.name] as [string,string])} onChange={setCred}/>
    :<span className="muted">нет учётки {name[method]}{onCredential?<> · <button type="button" className="a" onClick={()=>onCredential(kind)}>добавить</button></>:null}</span>}</div>
   {method==='ssh'?<label><div className="lbl">Отпечаток ключа хоста</div><input className="inp def" value={key} placeholder="запомнить при первом подключении" onChange={e=>setKey(e.target.value)}/></label>:null}
   <div><div className="lbl">Период</div><Drop block variant="inp" aria="Период" label={options.find(([k])=>k===every)?.[1]} value={every} options={options} onChange={setEvery}/></div>
  </form></section>
  <section className="card"><h3>Действующий сбор</h3><div className="lst">
   {now.map(t=><div key={t.target_id}>{name[methodOf(t)]} · {t.port}<b>{targetState(t)==='ok'?<><i className="dot ok"/>{since(t.last_collected_at)} назад</>:<CollectCell t={t}/>}</b></div>)}
   {!now.length?<div>Нет</div>:changes?<div>После сохранения<b>заменится на {name[method]}</b></div>:null}</div></section>
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div className="toolbar"><button className="btn p" form="collect-form" disabled={busy||!chosen}>Сохранить и собрать</button><button type="button" className="btn" onClick={onClose}>Отмена</button></div>
 </>;
}
function kindOf(m:Method):CollectKind{return m==='wmi'?'winrm':m}
