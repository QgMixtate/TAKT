import {useState} from 'react';
import {api,errorMessage,type PlatformObjectView,type PlatformSummary,type RSMSystemState} from './api';
import {Drop} from './mk';
import {useRequiredFields} from './fields';
import {LabelChips} from './labels';
import {fmt,useLoad} from './ui';

const plural=(n:number,a:string,b:string,c:string)=>n%10===1&&n%100!==11?a:n%10>=2&&n%10<=4&&(n%100<10||n%100>=20)?b:c;

// C57.04 (решение пользователя 02.12, макет 13): отдельного раздела «Платформы» нет — экземпляр платформы (vCenter,
// zVirt, KVM, Hyper-V, AD) — система в «Системах»; справа вместо состава РСМ — состав из снимка платформы и сверка:
// «не в учёте» (объекты без хоста в реестре) и «удалены из платформы».
export const platformName:Record<string,string>={kvm:'KVM',vsphere:'VMware vSphere',ovirt:'zVirt / oVirt',redfish:'Redfish (BMC)',ad:'Active Directory',hyperv:'Hyper-V',proxmox:'Proxmox',kubernetes:'Kubernetes',yandex_cloud:'Yandex Cloud',vk_cloud:'VK Cloud',sber_cloud:'SberCloud'};
export const ago=(v:string|null)=>{if(!v)return 'снимка ещё нет';const m=Math.max(0,Math.round((Date.now()-Date.parse(v))/60000));return m<60?'снимок '+m+' мин назад':m<2880?'снимок '+Math.round(m/60)+' ч назад':'снимок '+Math.round(m/1440)+' дн назад'};
const attr=(o:PlatformObjectView,k:string)=>{const v=o.attrs[k];return v===null||v===undefined||v===''?'':String(v)};
const hostDot=(o:PlatformObjectView)=>attr(o,'maintenance')==='true'||attr(o,'status')==='maintenance'?'h-yellow':['disconnected','notResponding','down','non_responsive'].includes(attr(o,'connection')||attr(o,'status'))?'h-red':'h-green';

export function platformProblems(p:PlatformSummary):string{
 const parts:string[]=[];
 if(p.unmatched)parts.push(p.platform==='ad'?fmt(p.unmatched)+' '+plural(p.unmatched,'ПК','ПК','ПК')+' домена не в реестре':fmt(p.unmatched)+' ВМ не обсл.');
 if(p.removed)parts.push(fmt(p.removed)+' '+plural(p.removed,'удалён','удалены','удалены'));
 if(!p.complete&&p.last_snapshot_at)parts.push('неполный снимок');
 return parts.join(' · ');
}

function Section({title,note,warn,open,onToggle,children}:{title:string;note?:string;warn?:boolean;open:boolean;onToggle:()=>void;children:React.ReactNode}){
 return <div role="treeitem" aria-expanded={open}><button className="tree-row env" onClick={onToggle}><span className="caret">{open?'▾':'▸'}</span><b>{title}</b>{note?<span className={'tree-note'+(warn?' problem-text':'')}>{note}</span>:null}</button>{open?children:null}</div>;
}

export function PlatformPanel({system,csrf,canWrite,onOpenSystem,onOpenAsset,onExpired}:{system:RSMSystemState;csrf?:string;canWrite?:boolean;onOpenSystem:(uid:string)=>void;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 // итоговый макет 04: шапка «платформа», фильтр «хост, ВМ, IP» и «Только проблемы»; у виртуализации — кластеры →
 // гипервизоры (ВМ и «не в учёте»), «Не в учёте» с «Взять в учёт», «Удалены из платформы», «ВМ по системам», «От неё зависят».
 const p=system.platform!;
 const [typed,setTyped]=useState(''),[open,setOpen]=useState<Record<string,boolean>>({}),[problems,setProblems]=useState(false),[ver,setVer]=useState(0),[note,setNote]=useState(''),[busy,setBusy]=useState(false);
 const q=typed.trim(),ql=q.toLowerCase();
 const ad=p.platform==='ad',k8s=p.platform==='kubernetes',cl=p.platform==='yandex_cloud'||p.platform==='vk_cloud'||p.platform==='sber_cloud'; // C58.14: у облака — только ВМ // C58.13: у кластера Kubernetes — узлы
 const virt=!ad&&!k8s&&!cl;
 const [comp,cerr]=useLoad(()=>virt?api.platformComposition(p.instance_id):Promise.resolve(null),[p.instance_id,ver],onExpired);
 const [hosts]=useLoad(()=>virt||ad?Promise.resolve(null):api.platformObjects(p.instance_id,{kind:'host',q}),[p.instance_id,q],onExpired);
 const [unmatched,uerr]=useLoad(()=>virt?Promise.resolve(null):api.platformObjects(p.instance_id,{unmatched:true,q}),[p.instance_id,q],onExpired);
 const [stores]=useLoad(()=>virt?api.platformObjects(p.instance_id,{kind:'datastore',q}):Promise.resolve(null),[p.instance_id,q,ver],onExpired); // №173: хранилища платформы
 const [removed]=useLoad(()=>api.platformObjects(p.instance_id,{removed:true,q}),[p.instance_id,q,ver],onExpired);
 const [deps]=useLoad(()=>api.rsmComposition(system.service_uid,'','',false).catch(()=>null),[system.service_uid],onExpired);
 const isOpen=(k:string,d:boolean)=>open[k]??d;
 const toggle=(k:string,d:boolean)=>setOpen({...open,[k]:!isOpen(k,d)});
 const match=(...xs:string[])=>!ql||xs.some(x=>x.toLowerCase().includes(ql));
 const [withFields,fieldsDialog]=useRequiredFields();
 const take=async(body:{refs?:string[];all?:boolean})=>{if(!csrf)return;setBusy(true);setNote('');try{const r=await withFields(fields=>api.platformTake(csrf,p.instance_id,{...body,...(fields?{fields}:{})}));const noSeg=r.items.filter(x=>x.code==='NO_SEGMENT').length;setNote((r.done?'Взято в учёт: '+r.done+(r.items.some(x=>x.code==='REQUESTED')?' — хост появится после наблюдения коллектора':''):'Ничего не взято')+(noSeg?' · без адреса в сегментах: '+noSeg+' — установите агента':''));setVer(x=>x+1)}catch(e){setNote(errorMessage(e))}finally{setBusy(false)}};
 const removedList=removed?.items??[];
 const dependents=deps?.dependents??[];
 const counts=ad?fmt(p.computers)+' '+plural(p.computers,'компьютер','компьютера','компьютеров'):k8s?fmt(p.hosts)+' '+plural(p.hosts,'узел','узла','узлов'):cl?fmt(p.vms)+' ВМ':fmt(p.hosts)+' '+plural(p.hosts,'хост','хоста','хостов')+' · '+fmt(p.vms)+' ВМ';
 return <aside className="composition plat-panel" aria-label={'Состав платформы '+system.name}>{fieldsDialog}
  <div className="comp-head"><small className="muted">Системы / {system.name} / состав</small>
   <div className="comp-title"><h2>{system.name}</h2><span className="plat-tag">платформа</span></div>
   <LabelChips labels={system.labels}/>
   <small className="comp-meta">{comp?.product||platformName[p.platform]||p.platform} · {ago(p.last_snapshot_at)}{p.complete||!p.last_snapshot_at?'':' (неполный)'} · {counts} · <button className="link" onClick={()=>onOpenSystem(system.service_uid)}>Карточка системы →</button></small></div>
  <div className="mk comp-tools"><input className="inp" style={{flex:1,width:'auto',minWidth:140}} aria-label="Фильтр платформы" placeholder={ad?'Фильтр: компьютер':k8s?'Фильтр: узел':'Фильтр: хост, ВМ, IP'} value={typed} onChange={e=>setTyped(e.target.value)}/>
   <Drop aria="Объекты" label={problems?'Только проблемы':'Все объекты'} value={problems?'p':'all'} options={[['all','Все объекты'],['p','Только проблемы']]} onChange={v=>setProblems(v==='p')}/></div>
  {note?<p className="muted pad" role="status">{note}</p>:null}
  <div className="comp-tree" role="tree">
   {uerr||cerr?<div className="error" role="alert">{errorMessage(uerr||cerr)}</div>:null}
   {virt?<>
    {!comp?<p className="muted pad">Загрузка…</p>:comp.clusters.length===0?<p className="muted pad">Гипервизоров в снимке нет.</p>:null}
    {(comp?.clusters??[]).map((c,ci)=>{const k='c'+ci,list=c.hosts.filter(h=>match(h.name)&&(!problems||h.maintenance||h.unmatched>0||!h.asset_uid));if((q||problems)&&!list.length)return null;
     return <Section key={k} title={[c.datacenter,c.name?'кластер '+c.name:c.datacenter?'':'Без кластера'].filter(Boolean).join(' · ')} note={c.hosts.length+' '+plural(c.hosts.length,'хост','хоста','хостов')+' · '+fmt(c.vms)+' ВМ'} open={isOpen(k,true)} onToggle={()=>toggle(k,true)}>
      {list.map(h=><button key={h.ref} className="tree-row host" onClick={()=>h.asset_uid?onOpenAsset(h.asset_uid):undefined} disabled={!h.asset_uid}>
       <span className={'hdot '+(!h.asset_uid?'h-grey':h.maintenance?'h-yellow':'h-green')}/><span className="tree-name">{h.name} · гипервизор</span>
       <span className={'tree-note'+(h.maintenance?' amber-text':!h.asset_uid?' problem-text':'')}>{h.maintenance?'обслуживание · '+fmt(h.vms)+' ВМ':!h.asset_uid?'не в учёте · '+fmt(h.vms)+' ВМ':fmt(h.vms)+' ВМ'+(h.unmatched?' · '+fmt(h.unmatched)+' не в учёте':'')}</span></button>)}
     </Section>})}
    {(()=>{const tot=comp?.unmatched_total??p.unmatched,list=(comp?.unmatched??[]).filter(v=>match(v.name,v.ip,v.host));return <Section title={'Не в учёте · '+fmt(tot)+' ВМ'} note="нет в реестре" warn={tot>0} open={isOpen('u',tot>0)} onToggle={()=>toggle('u',tot>0)}>
     {list.map(v=><div key={v.ref} className="tree-row host take-row"><span className="tree-name">{v.name}{v.ip?' · '+v.ip:''}{v.host?<span className="muted"> · на {v.host}</span>:null}</span>{canWrite?<button className="link" disabled={busy} onClick={()=>void take({refs:[v.ref]})}>Взять в учёт</button>:<span className="tree-note muted">не в учёте</span>}</div>)}
     {tot>list.length||canWrite&&tot>1?<div className="tree-row more right-note">{tot>list.length?<>ещё {fmt(tot-list.length)}</>:null}{canWrite&&tot>1?<>{tot>list.length?' · ':''}<button className="link" disabled={busy} onClick={()=>void take({all:true})}>Взять в учёт все</button></>:null}</div>:null}
    </Section>})()}
   </>:<>
    {!ad&&!cl?<Section title={'Узлы · '+fmt(p.hosts)} open={isOpen('h',true)} onToggle={()=>toggle('h',true)}>
     {(hosts?.items??[]).filter(h=>!problems||hostDot(h)!=='h-green'||!h.asset_uid).map(h=><button key={h.ref} className="tree-row host" onClick={()=>h.asset_uid?onOpenAsset(h.asset_uid):undefined} disabled={!h.asset_uid}>
      <span className={'hdot '+hostDot(h)}/><span className="tree-name">{h.name} · узел</span><span className={'tree-note'+(h.asset_uid?'':' problem-text')}>{h.asset_uid?[attr(h,'kubelet'),attr(h,'pods')?attr(h,'pods')+' подов':''].filter(Boolean).join(' · ')||'карточка →':'не в учёте'}</span></button>)}
    </Section>:null}
    <Section title={(ad?'Компьютеры домена не в реестре · ':'Не в учёте · ')+fmt(unmatched?.total??p.unmatched)} note={ad?'нет хоста с таким именем':'нет в реестре'} warn={(unmatched?.total??p.unmatched)>0} open={isOpen('u',(unmatched?.total??p.unmatched)>0)} onToggle={()=>toggle('u',(unmatched?.total??p.unmatched)>0)}>
     {(unmatched?.items??[]).slice(0,50).map(o=><div key={o.ref} className="tree-row host"><span className="hdot h-grey"/><span className="tree-name">{o.name}{attr(o,'ip')?' · '+attr(o,'ip'):''}</span><span className="tree-note">{ad?attr(o,'os')||'компьютер':k8s?attr(o,'os_image')||'узел':attr(o,'guest_os')||attr(o,'state')||'ВМ'}</span></div>)}
     {(unmatched?.total??0)>50?<p className="muted pad">ещё {fmt((unmatched?.total??0)-50)} — уточните фильтр</p>:null}
     {(unmatched?.total??0)>0?<p className="muted pad">{ad?'Компьютер есть в домене, хоста в реестре нет: заведите обнаружение подсети или установите агента.':cl?'ВМ есть в облаке, хоста в реестре нет: установите агента — ВМ сопоставится по MAC-адресу и имени.':'Узел есть в кластере, хоста в реестре нет: установите агента или соберите узел по SSH — он сопоставится автоматически.'}</p>:null}
    </Section>
   </>}
   <Section title={'Удалены из платформы · '+fmt(removed?.total??p.removed)} note={removedList[0]?removedList[0].name+(removedList[0].removed_at?' · '+new Date(removedList[0].removed_at).toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}):''):undefined} open={isOpen('r',false)} onToggle={()=>toggle('r',false)}>
    {removedList.map(o=><button key={o.ref} className="tree-row host" disabled={!o.asset_uid} onClick={()=>o.asset_uid?onOpenAsset(o.asset_uid):undefined}><span className="hdot h-grey"/><span className="tree-name">{o.name}</span><span className="tree-note">{o.removed_at?new Date(o.removed_at).toLocaleDateString('ru-RU'):''}</span></button>)}
   </Section>
   {virt?<Section title={'Хранилища · '+fmt(stores?.total??0)} note={(()=>{const l=stores?.items??[],c=l.reduce((n,o)=>n+(Number(o.attrs.capacity_gb)||0),0),f=l.reduce((n,o)=>n+(Number(o.attrs.free_gb)||0),0);return c?fmt(Math.round(c))+' ГБ · занято '+Math.round((c-f)*100/c)+'\u00a0%':'—'})()} open={isOpen('ds',false)} onToggle={()=>toggle('ds',false)}>
    {(stores?.items??[]).map(o=>{const c=Number(o.attrs.capacity_gb)||0,f=Number(o.attrs.free_gb)||0;return <div key={o.ref} className="tree-row host"><span className={'hdot '+(c&&f/c<0.1?'h-red':c&&f/c<0.2?'h-yellow':'h-green')}/><span className="tree-name">{o.name}</span><span className="tree-note">{c?fmt(Math.round(f))+' из '+fmt(Math.round(c))+' ГБ свободно':'нет сведений'}</span></div>})}
   </Section>:null}
   {virt?<Section title="ВМ по системам" note={(comp?.by_system??[]).map(x=>x.name+' '+fmt(x.vms)).join(' · ')||'—'} open={isOpen('s',false)} onToggle={()=>toggle('s',false)}>
    {(comp?.by_system??[]).map(x=><button key={x.service_uid} className="tree-row host" onClick={()=>onOpenSystem(x.service_uid)}><span className="tree-name">{x.name}</span><span className="tree-note">{fmt(x.vms)} ВМ</span></button>)}
   </Section>:null}
   <Section title="От неё зависят" note={dependents.length?dependents.slice(0,3).map(x=>x.name).join(', ')+(dependents.length>3?' +'+(dependents.length-3):''):'—'} open={isOpen('d',false)} onToggle={()=>toggle('d',false)}>
    {dependents.map(x=><button key={x.service_uid} className="tree-row host" onClick={()=>onOpenSystem(x.service_uid)}><span className="tree-name">{x.name}</span></button>)}
   </Section>
   {p.errors.length?<Section title="Замечания сбора" note={String(p.errors.length)} warn open={isOpen('e',true)} onToggle={()=>toggle('e',true)}>{p.errors.map(e=><div key={e} className="tree-row host mono problem-text">{e}</div>)}</Section>:null}
  </div>
 </aside>;
}
