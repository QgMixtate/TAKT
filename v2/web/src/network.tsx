import {useEffect,useMemo,useRef,useState} from 'react';
import {NetMap,NodePanel,UnlinkedPanel,buildMap,useNetData,type MapPlace,type MapTool} from './netmap';
import {MapEditPanel,newMapId,placeTier,withOverride,type EditSel} from './netedit';
import {api,c58,errorMessage,type HostRegistryPage,type MapDocument,type NetworkMap,type RSMSystemPage,type Site,type Topology,type TopologyNode} from './api';
import {Panel,Pill,fmt,useLoad} from './ui';
import {Drop} from './mk';

// C53.05 (макет «Схема сети»): уровни — площадки, L3 (подсети), L2 (коммутаторы), системы; слева дерево подсетей
// с числом узлов, справа — паспорт выбранной подсети: шлюз, состав по типам, системы, актуальность данных и аномалии
// (неизвестный шлюз, один IP у разных активов, узлы без сбора). Карта L3 — прежняя, с поиском по выбранной подсети.
// 16.12: отдельной вкладки «Площадки» нет — площадка выбирается в левой панели карты (макет 27/12).
type Level='l3'|'l2'|'systems';
const prefixOf=(cidr:string)=>{const [ip,bits]=cidr.split('/');const p=ip.split('.');const n=Number(bits);return n>=24?p.slice(0,3).join('.')+'.':n>=16?p.slice(0,2).join('.')+'.':p[0]+'.'};

export function NetworkScreen({csrf,canWrite,focus,onOpenAsset,onOpenHosts,onExpired}:{csrf:string;canWrite:boolean;focus:string;onOpenAsset:(uid:string)=>void;onOpenHosts:()=>void;onExpired:()=>void}){
 const [level,setLevel]=useState<Level>('l3'),[system,setSystem]=useState('');
 // C58.09 (макет 12): карта L3 по ярусам, площадка — чипом (по умолчанию — с наибольшим числом хостов), поиск, экспорт, панель узла
 const net=useNetData(onExpired);
 const [editing,setEditing]=useState(false),[mapSiteSel,setMapSite]=useState('·auto'),[siteMenu,setSiteMenu]=useState(false),[mq,setMq]=useState(focus),[pick,setPick]=useState<MapPlace|null>(null);
 // C58.10 (макет 24): «Без связей · N» площадки — панель справа со списком и «Связать…»
 const [unl,setUnl]=useState(false),[linkNote,setLinkNote]=useState('');
 const mapBox=useRef<HTMLDivElement>(null);
 // 16.12: созданные площадки без коллектора и хостов тоже видны в списке
 const [allSites]=useLoad<{items:Site[]}>(()=>c58.sites(),[],onExpired);
 const siteList=useMemo(()=>{const m=new Map<string,{name:string;n:number}>();for(const h of net.hosts.values()){if(!h.site_id)continue;const x=m.get(h.site_id)??{name:h.site_name,n:0};x.n++;m.set(h.site_id,x)}
  for(const c of net.collectors)if(!m.has(c.site_id))m.set(c.site_id,{name:c.site_name,n:0});for(const st of allSites?.items??[])if(!m.has(st.site_id))m.set(st.site_id,{name:st.name,n:0});
  return [...m].sort((a,b)=>b[1].n-a[1].n||a[1].name.localeCompare(b[1].name)).map(([k,v])=>[k,v.name,v.n] as [string,string,number])},[net.hosts,net.collectors,allSites]);
 const noSite=useMemo(()=>{let n=0;for(const h of net.hosts.values())if(!h.site_id)n++;return n},[net.hosts]);
 const mapSite=mapSiteSel==='·auto'?(siteList[0]?.[0]??''):mapSiteSel==='·all'?'':mapSiteSel;
 const mapSiteName=siteList.find(s=>s[0]===mapSite)?.[1]??'';
 const unlinked=(net.topo?.unlinked??[]).filter(u=>!mapSite||u.site_id===mapSite);
 const mapCollector=net.collectors.filter(c=>c.site_id===mapSite).map(c=>c.name)[0]??'';
 // макет 62: ручной слой схемы (C22) — сохранённый документ и черновик режима «Редактирование»
 const [saved,,reloadMap]=useLoad<NetworkMap>(()=>api.networkMap(),[],onExpired);
 const [draft,setDraft]=useState<MapDocument|null>(null),[tool,setTool]=useState<MapTool>('select'),[sel,setSel]=useState<EditSel>(null),[linkFrom,setLinkFrom]=useState(''),[saving,setSaving]=useState(false);
 const doc=editing&&draft?draft:saved?.document;
 const model=useMemo(()=>net.topo?buildMap(net.topo,net.hosts,net.alarms,net.segments,mapSite,doc):null,[net.topo,net.hosts,net.alarms,net.segments,mapSite,doc]);
 const dirty=!!draft&&!!saved&&JSON.stringify(draft)!==JSON.stringify(saved.document);
 const selNode=sel?.k==='node'?sel.p:null;
 const startEdit=()=>{if(!saved)return;setEditing(true);setDraft(d=>d??structuredClone(saved.document));setPick(null);setUnl(false);setTool('select')};
 // №254: номер — по видимым зонам схемы (зоны без узлов и других площадок не видны)
 const addZone=(d:MapDocument,p:MapPlace)=>{const id=newMapId();const n=(model?.zones.length??0)+1;return withOverride({...d,groups:[...d.groups,{id,label:'Зона '+n,color:'blue',at:{x:Math.round(p.x),y:Math.round(p.y)},width:200,height:120}]},p.id,{zone:id})};
 function editPick(p:MapPlace|null){if(!draft)return;
  if(!p){setSel(null);setLinkFrom('');return}
  if(tool==='link'){if(!linkFrom||linkFrom===p.id){setLinkFrom(p.id);setSel({k:'node',p});return}
   const id=newMapId();setDraft({...draft,links:[...draft.links,{id,a:linkFrom,b:p.id,kind:'logical'}]});setLinkFrom('');setTool('select');setSel({k:'node',p,link:id});return}
  if(tool==='zone'){setDraft(addZone(draft,p));setTool('select')}
  setSel({k:'node',p})}
 async function saveMap(){if(!draft||!saved)return;setSaving(true);setLinkNote('');
  try{const m=await api.saveNetworkMap(csrf,saved.revision,draft);setDraft(structuredClone(m.document));setSel(null);setLinkNote('Схема сохранена');reloadMap()}catch(e){setLinkNote(errorMessage(e))}finally{setSaving(false)}}
 useEffect(()=>{if(editing&&!draft&&saved)setDraft(structuredClone(saved.document))},[editing,draft,saved]);
 function exportSVG(){const svg=mapBox.current?.querySelector('svg');if(!svg)return;const blob=new Blob(['<?xml version="1.0" encoding="UTF-8"?>\n'+svg.outerHTML.replace('<svg ','<svg xmlns="http://www.w3.org/2000/svg" ')],{type:'image/svg+xml'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='takt-network-'+(mapSiteName||'all')+'.svg';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}
 const [topo,topoErr]=useLoad<Topology>(()=>api.topology(),[],onExpired);
 const nodes=useMemo(()=>new Map((topo?.nodes??[]).map(n=>[n.id,n])),[topo]);
 const subnets=useMemo(()=>{const out=new Map<string,{node:TopologyNode;hosts:TopologyNode[];gateways:TopologyNode[];conflicts:number}>();
  for(const n of topo?.nodes??[])if(n.kind==='subnet')out.set(n.id,{node:n,hosts:[],gateways:[],conflicts:0});
  for(const l of topo?.links??[]){const a=nodes.get(l.a),b=nodes.get(l.b);if(!a||!b)continue;const [s,o]=a.kind==='subnet'?[a,b]:b.kind==='subnet'?[b,a]:[null,null];if(!s||!o)continue;const x=out.get(s.id)!;
   if(o.kind==='gateway'||l.role==='gateway')x.gateways.push(o);else if(o.kind==='host')x.hosts.push(o);if(l.conflicts?.length)x.conflicts+=l.conflicts.length}
  return [...out.values()].sort((x,y)=>x.node.label.localeCompare(y.node.label,undefined,{numeric:true}))},[topo,nodes]);
 const [systems]=useLoad<RSMSystemPage|null>(()=>level==='systems'?api.rsmSystems({limit:500}):Promise.resolve(null),[level],onExpired);
 const [sysHosts]=useLoad<HostRegistryPage|null>(()=>system?api.hosts({system,limit:500}):Promise.resolve(null),[system],onExpired);
 const l2=(topo?.links??[]).filter(l=>l.layer==='L2');
 return <div className="network mk-net">
  <div className="mk"><div className="body"><div className="content" style={{gap:12}}>
  <div className="screen-head" style={{margin:0}}><h1>Схема сети</h1></div>
  {editing?<div className="toolbar ne-bar" role="toolbar" aria-label="Правка схемы">
   <span className="seg" role="radiogroup" aria-label="Режим схемы"><button role="radio" aria-checked={false} onClick={()=>{setEditing(false);setSel(null)}}>Просмотр</button><button role="radio" aria-checked className="on">Редактирование</button></span>
   <button className="btn" disabled={!dirty||saving} onClick={()=>{setDraft(saved?structuredClone(saved.document):null);setSel(null);setTool('select');setLinkNote('')}}>Отменить</button>
   <button className="btn p" disabled={!dirty||saving} onClick={()=>void saveMap()}>{saving?'Сохранение…':'Сохранить'}</button>
   <span className="seg" aria-label="Инструменты">{([['select','Выбрать'],['zone','+ Зона'],['link','+ Связь'],['note','+ Подпись']] as [MapTool,string][]).map(([k,l])=><button key={k} aria-pressed={tool===k} className={tool===k?'on':''} onClick={()=>{
     if(k==='zone'&&selNode&&draft){setDraft(addZone(draft,selNode));setTool('select');return}
     setTool(k);setLinkFrom(k==='link'&&selNode?selNode.id:'')}}>{l}</button>)}
    <button aria-pressed={!!selNode&&!!draft&&placeTier(draft,selNode)==='gateway'} disabled={!selNode||selNode.role==='group'||selNode.role==='internet'} onClick={()=>{if(!selNode||!draft)return;const on=draft.overrides[selNode.id]?.tier==='gateway';setDraft(withOverride(draft,selNode.id,{tier:on?undefined:'gateway'}))}}>Шлюз сегмента</button></span>
   {tool==='zone'&&!selNode?<span className="muted" role="status">Выберите узел — зона появится вокруг него</span>:tool==='note'?<span className="muted" role="status">Щёлкните по месту на схеме, где поставить подпись</span>:tool==='link'?<span className="muted" role="status">{linkFrom?'Выберите второй узел':'Выберите первый узел'}</span>:tool==='select'?<span className="muted">Узлы можно перетаскивать</span>:null}
  </div>:<div className="toolbar">
   <span className="seg" role="tablist" aria-label="Уровень схемы">{([['l3','L3'],['l2','L2'],['systems','Системы']] as [Level,string][]).map(([k,l])=><button key={k} role="tab" aria-selected={level===k} className={level===k?'on':''} onClick={()=>{setLevel(k);setEditing(false)}}>{l}</button>)}</span>
   {mapSite?<span className="chip">Площадка: {mapSiteName} <button className="chip-x" aria-label="Убрать фильтр площадки" onClick={()=>setMapSite('·all')}>×</button></span>:null}
   <span className="drop"><button className="chip d" aria-expanded={siteMenu} onClick={()=>setSiteMenu(!siteMenu)}>+ Фильтр</button>{siteMenu?<div className="menu" role="listbox" aria-label="Площадка">{siteList.map(([k,l])=><button key={k} role="option" aria-selected={mapSite===k} onClick={()=>{setMapSite(k);setSiteMenu(false)}}>Площадка: {l}</button>)}</div>:null}</span>
   <input className="inp" style={{marginLeft:'auto',width:240}} aria-label="Найти на схеме" placeholder="Хост, подсеть, IP, MAC" value={mq} onChange={e=>setMq(e.target.value)}/>
   <button className="btn" onClick={exportSVG}>Экспорт SVG</button>
   {canWrite&&level==='l3'?<span className="seg" role="radiogroup" aria-label="Режим схемы"><button role="radio" aria-checked className="on">Просмотр</button><button role="radio" aria-checked={false} disabled={!saved||!net.topo} onClick={startEdit}>Редактирование</button></span>:null}
  </div>}
  {topoErr?<div className="err" role="alert">{errorMessage(topoErr)}</div>:null}
  {linkNote?<div className="note" role="status">{linkNote}</div>:null}

  {level==='l3'&&!editing&&net.topo?<div style={{flex:1,display:'flex',gap:12,minHeight:620}}><nav className="net-sites" aria-label="Площадки и подсети"><h4>Площадки</h4>
   <button className={mapSite===''?'on':''} aria-current={mapSite===''} onClick={()=>setMapSite('·all')}><span>▾ Все площадки</span><span className="n">{fmt(net.hosts.size)}</span></button>
   {siteList.map(([k,l,n])=><button key={k} className={'sub'+(mapSite===k?' on':'')} aria-current={mapSite===k} onClick={()=>{setMapSite(k);setPick(null)}}><span>{l||'Без названия'}</span><span className="n">{fmt(n)}</span></button>)}
   {noSite?<button className="sub" disabled title="Хосты без площадки показываются в «Все площадки»"><span className="muted">Площадка не определена</span><span className="n">{fmt(noSite)}</span></button>:null}</nav>
  <div ref={mapBox} style={{flex:1,display:'flex',minWidth:0}}><NetMap topo={net.topo} hosts={net.hosts} alarms={net.alarms} segments={net.segments} site={mapSite} siteName={mapSiteName||'Все площадки'} collector={mapCollector} q={mq} doc={doc} model={model??undefined} selected={pick?.id??''} onSelect={p=>{setPick(p);if(p)setUnl(false)}} unlinked={unlinked.length} onUnlinked={()=>{setUnl(true);setPick(null)}}/></div></div>:null}
  {level==='l3'&&!editing&&unl&&net.topo?<UnlinkedPanel csrf={csrf} items={unlinked} switches={net.topo.switches??[]} canWrite={canWrite} onClose={()=>setUnl(false)} onLinked={t=>{setLinkNote(t);net.reloadTopo()}}/>:null}
  {level==='l3'&&editing&&net.topo&&model&&draft?<div style={{flex:1,display:'flex',minHeight:620,minWidth:0}}><NetMap topo={net.topo} hosts={net.hosts} alarms={net.alarms} segments={net.segments} site={mapSite} siteName={mapSiteName||'Все площадки'} collector={mapCollector} q="" doc={draft} model={model} editing tool={tool}
    selected={sel?.k==='node'?sel.p.id:''} selZone={sel?.k==='zone'?sel.id:''} selNote={sel?.k==='note'?sel.id:''} selLink={sel?.k==='node'?sel.link??'':''} onSelect={p=>editPick(p)}
    onZone={id=>setSel({k:'zone',id})} onNote={id=>setSel({k:'note',id})} onLink={id=>{const l=draft.links.find(x=>x.id===id);const p=model.places.find(x=>x.id===l?.a);if(p)setSel({k:'node',p,link:id})}}
    onCanvas={pt=>{const id=newMapId();setDraft({...draft,notes:[...draft.notes,{id,text:'Подпись',at:pt}]});setTool('select');setSel({k:'note',id})}}
    onMove={(id,pt)=>setDraft(d=>d&&{...d,positions:{...d.positions,[id]:pt}})}/></div>:null}
  {level==='l3'&&editing&&sel&&draft&&model?<MapEditPanel sel={sel} doc={draft} model={model} hosts={net.hosts} onClose={()=>setSel(null)} onChange={setDraft} onSelect={setSel}/>:null}
  {level==='l3'&&!editing&&pick&&net.topo?<NodePanel csrf={csrf} place={pick} topo={net.topo} hosts={net.hosts} alarms={net.alarms} segments={net.segments} onClose={()=>setPick(null)} onOpenAsset={onOpenAsset} onOpenHosts={onOpenHosts} onPick={setPick}/>:null}
  {level==='l2'?<div className="page-pad"><Panel title={'Связи L2 · '+l2.length} flush>{l2.length?<table className="panel-table"><thead><tr><th>Устройство</th><th>Сосед</th><th>Достоверность</th><th>Основание</th></tr></thead><tbody>{l2.map((l,i)=><tr key={i}><td>{nodes.get(l.a)?.label??l.a}</td><td>{nodes.get(l.b)?.label??l.b}</td><td><Pill tone={l.confidence==='confirmed'?'green':l.confidence==='probable'?'blue':'grey'}>{l.confidence==='confirmed'?'подтверждена':l.confidence==='probable'?'вероятна':'слабая'}</Pill></td><td className="muted">{l.evidence.map(e=>e.detail).join('; ')}</td></tr>)}</tbody></table>:<p className="muted pad">Связей L2 нет: соседи по LLDP/CDP и MAC-таблицы коммутаторов ещё не собраны (SNMP-цели коммутаторов — в «Обнаружении»).</p>}</Panel></div>:null}
  {level==='systems'?<div className="page-pad two-col"><Panel title="Подсветить систему"><Drop variant="inp" aria="Система" label={systems?.items.find(s=>s.service_uid===system)?.name??'выберите систему'} value={system} options={(systems?.items??[]).map(s=>[s.service_uid,s.name] as [string,string])} onChange={setSystem}/>
    <p className="muted">Показывает, в каких подсетях стоят хосты системы; подсеть открывается на карте L3.</p></Panel>
   <Panel title="Подсети системы" flush>{sysHosts?(()=>{const m=new Map<string,number>();for(const h of sysHosts.items){if(!h.ip)continue;const s=subnets.find(x=>h.ip.startsWith(prefixOf(x.node.label)));const k=s?s.node.id:'';m.set(k,(m.get(k)??0)+1)}return <table className="panel-table"><tbody>{[...m].map(([k,n])=><tr key={k||'none'}><td className="mono">{k?nodes.get(k)?.label:'вне известных подсетей'}</td><td className="num">{fmt(n)} хост.</td><td>{k?<button className="link" onClick={()=>{setMq(nodes.get(k)?.label??'');setLevel('l3')}}>на карте →</button>:null}</td></tr>)}</tbody></table>})():<p className="muted pad">Выберите систему.</p>}</Panel></div>:null}
  </div></div></div>
 </div>;
}
