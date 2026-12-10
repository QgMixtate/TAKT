import {useState} from 'react';
import {api,errorMessage,type PlatformObjectView,type PlatformSummary,type RSMSystemState} from './api';
import {CritBadge} from './systems';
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

export function PlatformPanel({system,onOpenSystem,onOpenAsset,onExpired}:{system:RSMSystemState;onOpenSystem:(uid:string)=>void;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const p=system.platform!;
 const [typed,setTyped]=useState(''),[open,setOpen]=useState<Record<string,boolean>>({}),[problems,setProblems]=useState(false);
 const q=typed.trim();
 const ad=p.platform==='ad',k8s=p.platform==='kubernetes',cl=p.platform==='yandex_cloud'||p.platform==='vk_cloud'||p.platform==='sber_cloud'; // C58.14: у облака — только ВМ // C58.13: у кластера Kubernetes — узлы, не гипервизоры и ВМ
 const [hosts]=useLoad(()=>ad?Promise.resolve(null):api.platformObjects(p.instance_id,{kind:'host',q}),[p.instance_id,q],onExpired);
 const [clusters]=useLoad(()=>ad?Promise.resolve(null):api.platformObjects(p.instance_id,{kind:'cluster'}),[p.instance_id],onExpired);
 const [unmatched,uerr]=useLoad(()=>api.platformObjects(p.instance_id,{unmatched:true,q}),[p.instance_id,q],onExpired);
 const [removed]=useLoad(()=>api.platformObjects(p.instance_id,{removed:true,q}),[p.instance_id,q],onExpired);
 const isOpen=(k:string,d:boolean)=>open[k]??d;
 const toggle=(k:string,d:boolean)=>setOpen({...open,[k]:!isOpen(k,d)});
 const hostList=(hosts?.items??[]).filter(h=>!problems||hostDot(h)!=='h-green'||!h.asset_uid);
 return <aside className="composition" aria-label={'Состав платформы '+system.name}>
  <div className="comp-head"><small className="muted">Системы / {system.name} / состав</small>
   <div className="comp-title"><h2>{system.name}</h2><CritBadge value={system.criticality}/><button className="link right" onClick={()=>onOpenSystem(system.service_uid)}>Карточка системы →</button></div>
   <LabelChips labels={system.labels}/>
   <small className="comp-meta">{platformName[p.platform]??p.platform} · {ago(p.last_snapshot_at)}{p.complete||!p.last_snapshot_at?'':' (неполный)'} · {ad?fmt(p.computers)+' '+plural(p.computers,'компьютер','компьютера','компьютеров'):k8s?fmt(p.hosts)+' '+plural(p.hosts,'узел','узла','узлов'):cl?fmt(p.vms)+' ВМ':fmt(p.hosts)+' '+plural(p.hosts,'хост','хоста','хостов')+' · '+fmt(p.vms)+' ВМ'}</small></div>
  <div className="comp-filters"><input aria-label="Фильтр платформы" placeholder={ad?'Фильтр: компьютер':k8s?'Фильтр: узел':'Фильтр: хост, ВМ'} value={typed} onChange={e=>setTyped(e.target.value)}/>
   <select aria-label="Объекты" value={problems?'p':''} onChange={e=>setProblems(e.target.value==='p')}><option value="">Все объекты</option><option value="p">Только проблемы</option></select></div>
  <div className="comp-tree" role="tree">
   {uerr?<div className="error" role="alert">{errorMessage(uerr)}</div>:null}
   {!ad&&!cl?<Section title={(k8s?'Узлы · ':'Гипервизоры · ')+fmt(p.hosts)} note={(clusters?.items??[]).length?'кластеры: '+(clusters?.items??[]).map(c=>c.name).join(', '):undefined} open={isOpen('h',true)} onToggle={()=>toggle('h',true)}>
    {hostList.length===0?<p className="muted pad">{hosts?'Нет хостов по фильтру.':'Загрузка…'}</p>:hostList.map(h=><button key={h.ref} className="tree-row host" onClick={()=>h.asset_uid?onOpenAsset(h.asset_uid):undefined} disabled={!h.asset_uid}>
     <span className={'hdot '+hostDot(h)}/><span className="tree-name">{h.name} · {k8s?'узел':'гипервизор'}</span><span className={'tree-note'+(h.asset_uid?'':' problem-text')}>{h.asset_uid?(k8s?[attr(h,'kubelet'),attr(h,'pods')?attr(h,'pods')+' подов':'']:[attr(h,'version'),attr(h,'cpu_cores')?attr(h,'cpu_cores')+' ядер':'']).filter(Boolean).join(' · ')||'карточка →':'не в учёте'}</span></button>)}
   </Section>:null}
   <Section title={(ad?'Компьютеры домена не в реестре · ':'Не в учёте · ')+fmt(unmatched?.total??p.unmatched)} note={ad?'нет хоста с таким именем':'нет в реестре'} warn={(unmatched?.total??p.unmatched)>0} open={isOpen('u',(unmatched?.total??p.unmatched)>0)} onToggle={()=>toggle('u',(unmatched?.total??p.unmatched)>0)}>
    {(unmatched?.items??[]).slice(0,50).map(o=><div key={o.ref} className="tree-row host"><span className="hdot h-grey"/><span className="tree-name">{o.name}{attr(o,'ip')?' · '+attr(o,'ip'):''}</span><span className="tree-note">{ad?attr(o,'os')||'компьютер':k8s?attr(o,'os_image')||'узел':attr(o,'guest_os')||attr(o,'state')||'ВМ'}</span></div>)}
    {(unmatched?.total??0)>50?<p className="muted pad">ещё {fmt((unmatched?.total??0)-50)} — уточните фильтр</p>:null}
    {(unmatched?.total??0)>0?<p className="muted pad">{ad?'Компьютер есть в домене, хоста в реестре нет: заведите обнаружение подсети или установите агента.':cl?'ВМ есть в облаке, хоста в реестре нет: установите агента — ВМ сопоставится по MAC-адресу и имени.':k8s?'Узел есть в кластере, хоста в реестре нет: установите агента или соберите узел по SSH — он сопоставится по BIOS UUID (systemUUID узла).':'ВМ есть в платформе, хоста в реестре нет: соберите её по SSH/WinRM («Обнаружение» → «Собирать…») или установите агента — она сопоставится по BIOS UUID.'}</p>:null}
   </Section>
   <Section title={'Удалены из платформы · '+fmt(removed?.total??p.removed)} open={isOpen('r',false)} onToggle={()=>toggle('r',false)}>
    {(removed?.items??[]).map(o=><button key={o.ref} className="tree-row host" disabled={!o.asset_uid} onClick={()=>o.asset_uid?onOpenAsset(o.asset_uid):undefined}><span className="hdot h-grey"/><span className="tree-name">{o.name}</span><span className="tree-note">{o.removed_at?new Date(o.removed_at).toLocaleDateString('ru-RU'):''}</span></button>)}
   </Section>
   {p.errors.length?<Section title="Замечания сбора" note={String(p.errors.length)} warn open={isOpen('e',true)} onToggle={()=>toggle('e',true)}>{p.errors.map(e=><div key={e} className="tree-row host mono problem-text">{e}</div>)}</Section>:null}
  </div>
 </aside>;
}
