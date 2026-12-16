import {useCallback,useEffect,useMemo,useRef,useState} from 'react';
import {api,ApiError,errorMessage,type DeviceType,type LinkKind,type MapDocument,type MapPoint,type Topology,type TopologyLink,type TopologyNode} from './api';

// Схема сети (C22, C22.04). Наблюдаемый слой строится центром из фактов инвентаризации; поверх него — общий для
// организации ручной слой: раскладка, свои устройства, связи (кабели), группы-зоны, подписи и переопределения
// типа/имени. Ручной слой хранится в центре с ревизией; правят администраторы и операторы.

type Point={x:number;y:number};
type Shown={id:string;kind:'host'|'subnet'|'gateway'|'manual'|'group';subnet?:string;members?:string[];label:string;detail?:string;asset_uid?:string;router?:boolean;device:DeviceType|'subnet'|'gateway';observed:boolean;hidden:boolean;x:number;y:number};
type Selection={kind:'node'|'link'|'group'|'note'|'olink';id:string}|null;
type Drag={kind:'pan';x:number;y:number;vx:number;vy:number}|{kind:'move';start:Point;moved:boolean;items:{node?:string;group?:string;note?:string;from:Point}[]}|{kind:'resize';group:string;start:Point;w:number;h:number};

const level:Record<string,string>={confirmed:'подтверждено',probable:'прямое наблюдение',weak:'косвенно'};
const sourceName:Record<string,string>={'interface-address':'адрес на интерфейсе',route:'маршрут/шлюз',lldp:'LLDP',fdb:'таблица MAC','ip-subnet':'общая подсеть'};
export const deviceName:Record<DeviceType,string>={server:'Сервер',workstation:'АРМ',virtual_machine:'Виртуальная машина',hypervisor:'Гипервизор',switch:'Коммутатор',router:'Маршрутизатор',firewall:'Межсетевой экран',access_point:'Точка доступа Wi-Fi',printer:'Принтер / МФУ',storage:'СХД / NAS',cloud:'Облако / Интернет',other:'Другое'};
const deviceTypes=Object.keys(deviceName) as DeviceType[];
const linkName:Record<LinkKind,string>={copper:'Медь (Ethernet)',fiber:'Оптика',wireless:'Беспроводная',trunk:'Транк VLAN',vpn:'VPN-туннель',virtual:'ВМ на гипервизоре',logical:'Логическая'};
const colorName:Record<MapDocument['groups'][number]['color'],string>={green:'Зелёная',blue:'Синяя',amber:'Жёлтая',red:'Красная',gray:'Серая',violet:'Фиолетовая'};
const emptyDoc=():MapDocument=>({positions:{},devices:[],links:[],groups:[],notes:[],overrides:{}});
const newId=()=>'m:'+Math.random().toString(36).slice(2,10)+Date.now().toString(36).slice(-4);
const clone=<T,>(v:T):T=>JSON.parse(JSON.stringify(v));
const round=(p:Point):MapPoint=>({x:Math.round(p.x),y:Math.round(p.y)});

// Значки устройств: рисуются в квадрате 24×24 с центром в (0,0), цвет — от класса узла.
// Ширина подписи-«чипа» узла (макеты 4 и 10): подсеть — моноширинным шрифтом, хост — со значком слева.
const chipWidth=(label:string,mono=false)=>Math.round(Math.max(56,label.length*(mono?7.2:6.4)+(mono?26:36)));

export function DeviceIcon({type}:{type:DeviceType|'subnet'|'gateway'}){
 switch(type){
  case 'server':return <g className="ico"><rect x={-9} y={-10} width={18} height={6} rx={1.5}/><rect x={-9} y={-3} width={18} height={6} rx={1.5}/><rect x={-9} y={4} width={18} height={6} rx={1.5}/><circle className="dot" cx={5} cy={-7} r={1}/><circle className="dot" cx={5} cy={0} r={1}/><circle className="dot" cx={5} cy={7} r={1}/></g>;
  case 'workstation':return <g className="ico"><rect x={-10} y={-9} width={20} height={13} rx={1.5}/><path d="M-4 9h8M0 4v5"/></g>;
  case 'virtual_machine':return <g className="ico"><rect x={-10} y={-9} width={20} height={14} rx={2} strokeDasharray="3 2"/><rect x={-5} y={-5} width={10} height={6} rx={1}/><path d="M-4 9h8"/></g>;
  case 'hypervisor':return <g className="ico"><rect x={-10} y={-10} width={20} height={20} rx={2}/><rect x={-7} y={-7} width={6} height={6} rx={1}/><rect x={1} y={-7} width={6} height={6} rx={1}/><rect x={-7} y={1} width={6} height={6} rx={1}/><rect x={1} y={1} width={6} height={6} rx={1} strokeDasharray="2 1.5"/></g>;
  case 'switch':return <g className="ico"><rect x={-11} y={-6} width={22} height={12} rx={2}/><path d="M-7 -1h3M-2 -1h3M3 -1h3M-7 3h3M-2 3h3M3 3h3"/><path d="M-6 -10h12M3 -12l3 2-3 2M-3 -12l-3 2 3 2"/></g>;
  case 'router':return <g className="ico"><circle r={10}/><path d="M-6 0h12M0 -6v12M4 -3l2 3-2 3M-4 -3l-2 3 2 3M-3 -4l3 -2 3 2M-3 4l3 2 3 -2"/></g>;
  case 'firewall':return <g className="ico"><rect x={-10} y={-9} width={20} height={18} rx={1.5}/><path d="M-10 -3h20M-10 3h20M-4 -9v6M4 -9v6M0 -3v6M-6 3v6M6 3v6"/></g>;
  case 'access_point':return <g className="ico"><circle className="dot" cx={0} cy={6} r={2}/><path d="M-5 1a7 7 0 0 1 10 0M-8 -3a12 12 0 0 1 16 0M-11 -7a17 17 0 0 1 22 0"/></g>;
  case 'printer':return <g className="ico"><rect x={-10} y={-3} width={20} height={9} rx={1.5}/><path d="M-6 -3v-6h12v6M-6 6v4h12v-4"/></g>;
  case 'storage':return <g className="ico"><ellipse cx={0} cy={-7} rx={9} ry={3}/><path d="M-9 -7v14a9 3 0 0 0 18 0v-14M-9 0a9 3 0 0 0 18 0"/></g>;
  case 'cloud':return <g className="ico"><path d="M-8 6h15a5 5 0 0 0 0-10a7 7 0 0 0-13-1a5 5 0 0 0-2 11z"/></g>;
  case 'gateway':return <g className="ico"><path d="M0 -10l10 10-10 10-10-10z"/></g>;
  case 'subnet':return null;
  default:return <g className="ico"><circle r={9}/><circle className="dot" r={2}/></g>;
 }
}

// Раскладка наблюдаемого слоя (ISSUES №144, макеты 4 и 10): настоящая L3-схема сверху вниз. Площадки — полосы;
// в полосе: маршрутизаторы и шлюзы — верхний ряд, подсети — ряд под ними, хосты подсети — столбцами на «шине» под
// своей подсетью (по 14 в столбце). Хосты без подсети — отдельной полосой внизу. Сохранённые позиции важнее.
export type Band={site:string;label:string;x:number;y:number;w:number;h:number};
export type Group={id:string;subnet:string;device:DeviceType;members:string[]};
export type Layout={pos:Map<string,Point>;sites:Map<string,Set<string>>;bands:Band[];groups:Group[];grouped:Set<string>};
const GROUP_AT=12;
const groupName:Record<DeviceType,string>={server:'Серверы',workstation:'АРМ',virtual_machine:'ВМ',hypervisor:'Гипервизоры',switch:'Коммутаторы',router:'Маршрутизаторы',firewall:'Межсетевые экраны',access_point:'Точки доступа',printer:'Принтеры',storage:'СХД',cloud:'Облако',other:'Прочие'};
export const groupLabel=(g:Group)=>groupName[g.device]+' · '+g.members.length;
const ROWS=14,ROW=40;
function autoLayout(t:Topology,siteOf:(subnet:string)=>{key:string;label:string}|undefined,expanded:Set<string>=new Set()):Layout{
 const byId=new Map(t.nodes.map(n=>[n.id,n]));
 const subnets=t.nodes.filter(n=>n.kind==='subnet').sort((a,b)=>a.label.localeCompare(b.label,undefined,{numeric:true}));
 const member=new Map<string,string[]>();
 for(const l of t.links)if(l.a.startsWith('host:')&&l.b.startsWith('subnet:')){const list=member.get(l.a)??[];if(!list.includes(l.b))list.push(l.b);member.set(l.a,list)}
 const gwOf=new Map<string,string>();for(const l of t.links)if(l.role==='gateway'&&l.b.startsWith('gw:'))gwOf.set(l.b,l.a);
 const single=new Map<string,string[]>(),multi:string[]=[],orphan:string[]=[];
 for(const n of t.nodes.filter(n=>n.kind==='host')){const s=(member.get(n.id)??[]).sort();if(!s.length)orphan.push(n.id);else if(s.length>1||n.router)multi.push(n.id);else single.set(s[0],[...(single.get(s[0])??[]),n.id])}
 const siteKey=(id:string)=>siteOf(id)?.key??'';
 const groups=new Map<string,{label:string;subnets:TopologyNode[]}>();
 for(const s of subnets){const k=siteKey(s.id);const g=groups.get(k)??{label:k?siteOf(s.id)!.label:'Площадка не определена',subnets:[]};g.subnets.push(s);groups.set(k,g)}
 const order=[...groups.keys()].sort((a,b)=>a===''?1:b===''?-1:groups.get(a)!.label.localeCompare(groups.get(b)!.label,'ru'));
 const pos=new Map<string,Point>(),sites=new Map<string,Set<string>>(),bands:Band[]=[],groupsOut:Group[]=[],grouped=new Set<string>();
 const mark=(id:string,site:string)=>{const s=sites.get(id)??new Set<string>();s.add(site);sites.set(id,s)};
 const label=(id:string)=>{const l=byId.get(id)?.label??id;return l.length>24?l.slice(0,23)+'…':l};
 let y0=0;
 for(const site of order){const g=groups.get(site)!;let x=0,rows=0;const rowR=y0+70,rowS=y0+170,hostY=rowS+64;
  for(const s of g.subnets){let hosts=(single.get(s.id)??[]).sort((a,b)=>label(a).localeCompare(label(b),undefined,{numeric:true}));
   // много хостов — свёртка по типу устройства («Серверы · 12»), раскрывается щелчком
   if(hosts.length>GROUP_AT&&!expanded.has(s.id)){const by=new Map<DeviceType,string[]>();for(const h of hosts){const n=byId.get(h)!;const d=(nodeDevice(n) as DeviceType)??'other';by.set(d,[...(by.get(d)??[]),h]);grouped.add(h)}
    const gs=[...by.entries()].sort((a,b)=>b[1].length-a[1].length).map(([device,members])=>({id:'grp:'+s.id+':'+device,subnet:s.id,device,members}));groupsOut.push(...gs);hosts=gs.map(x=>x.id);for(const x of gs)byId.set(x.id,{id:x.id,kind:'host',label:groupLabel(x)})}const cols=Math.max(1,Math.ceil(hosts.length/ROWS));
   const colW=Math.min(230,Math.max(120,...hosts.map(h=>chipWidth(label(h))))+44);const pill=chipWidth(s.label,true);const block=Math.max(pill+60,cols*colW+30);
   const sx=x+block/2;pos.set(s.id,{x:sx,y:rowS});mark(s.id,site);const left0=sx-pill/2+30;
   hosts.forEach((h,i)=>{const c=Math.floor(i/ROWS),r=i%ROWS;const w=chipWidth(label(h));pos.set(h,{x:left0+c*colW+w/2,y:hostY+r*ROW});mark(h,site)});
   rows=Math.max(rows,Math.min(ROWS,hosts.length));x+=block+40}
  // верхний ряд: маршрутизаторы (хосты в нескольких подсетях) и шлюзы, не найденные в реестре
  const top:[string,number][]=[];
  for(const h of multi){const xs=(member.get(h)??[]).filter(s=>siteKey(s)===site).map(s=>pos.get(s)!.x);if(!xs.length||[...(sites.get(h)??[])].length)continue;top.push([h,xs.reduce((a,b)=>a+b,0)/xs.length]);mark(h,site)}
  for(const [gw,s] of gwOf)if(siteKey(s)===site&&pos.has(s)){top.push([gw,pos.get(s)!.x]);mark(gw,site)}
  top.sort((a,b)=>a[1]-b[1]);let last=-1e9;for(const [id,cx] of top){const w=chipWidth(label(id));const px=Math.max(cx,last+w/2+24);pos.set(id,{x:px,y:rowR});last=px+w/2}
  const w=Math.max(x-40,last);const h=hostY+Math.max(1,rows)*ROW-y0+10;bands.push({site,label:g.label,x:-40,y:y0,w:w+80,h});y0+=h+70}
 // маршрутизаторы без подсетей своей площадки (на стыке площадок) уже размещены; хосты без подсети — полоса внизу
 for(const h of multi)if(!pos.has(h)){pos.set(h,{x:80,y:y0+70});mark(h,'')}
 if(orphan.length){const per=8;orphan.sort().forEach((h,i)=>{pos.set(h,{x:100+(i%per)*190,y:y0+70+Math.floor(i/per)*ROW});mark(h,'·')});bands.push({site:'·',label:'Без подсети',x:-40,y:y0,w:per*190+80,h:70+Math.ceil(orphan.length/per)*ROW+20})}
 return {pos,sites,bands,groups:groupsOut,grouped};
}

// Линия связи: подсеть ↔ хост под ней — «шина» под прямым углом (вниз от подсети, вдоль столбца, вправо к хосту);
// подсеть ↔ узел выше (маршрутизатор, шлюз) — вверх, по горизонтали, вверх; остальные связи — прямые.
function linkPath(p:Shown,q:Shown):string{
 const [s,o]=p.kind==='subnet'?[p,q]:q.kind==='subnet'?[q,p]:[null,null];
 if(!s||!o)return `M${p.x} ${p.y}L${q.x} ${q.y}`;
 const ow=chipWidth(o.label.length>24?o.label.slice(0,23)+'…':o.label);
 if(o.y>s.y+30){const left=o.x-ow/2,trunk=left-16;return `M${s.x} ${s.y+14}V${s.y+36}H${trunk}V${o.y}H${left}`}
 if(o.y<s.y-30){const mid=(s.y+o.y)/2;return `M${s.x} ${s.y-14}V${mid}H${o.x}V${o.y+13}`}
 return `M${s.x} ${s.y}L${o.x} ${o.y}`;
}

function nodeDevice(n:TopologyNode):DeviceType|'subnet'|'gateway'{
 if(n.kind==='subnet')return 'subnet';
 if(n.kind==='gateway')return 'gateway';
 const d=n.device;if(d&&d!=='unknown')return d;
 return n.router?'router':'other';
}

export type TopoScope={site?:string;subnet?:string};
export function TopologyView({csrf,canWrite,onOpenAsset,onExpired,focus='',sites,scope,initialEdit=false}:{csrf:string;canWrite:boolean;onOpenAsset:(uid:string)=>void;onExpired:()=>void;focus?:string;sites?:Map<string,{key:string;label:string}>;scope?:TopoScope;initialEdit?:boolean}){
 const [data,setData]=useState<Topology|null>(null),[error,setError]=useState<unknown>(null),[loading,setLoading]=useState(true),[refresh,setRefresh]=useState(0);
 const [doc,setDoc]=useState<MapDocument>(emptyDoc()),[revision,setRevision]=useState('0'),[savedAt,setSavedAt]=useState<string|null>(null),[dirty,setDirty]=useState(false),[saving,setSaving]=useState(false),[notice,setNotice]=useState<string|null>(null);
 const [edit,setEdit]=useState(initialEdit),[linking,setLinking]=useState<string|null|false>(false),[linkKind,setLinkKind]=useState<LinkKind>('copper'),[showHidden,setShowHidden]=useState(false);
 const [selected,setSelected]=useState<Selection>(null),[search,setSearch]=useState(focus),[view,setView]=useState({x:0,y:0,k:1}),[pointer,setPointer]=useState<Point|null>(null),[animating,setAnimating]=useState(false);
 const history=useRef<MapDocument[]>([]),drag=useRef<Drag|null>(null),svg=useRef<SVGSVGElement>(null),fitted=useRef(false),anim=useRef(0);

 useEffect(()=>{let active=true;setLoading(true);setError(null);
  Promise.all([api.topology(),api.networkMap()]).then(([t,m])=>{if(!active)return;setData(t);setDoc(m.document);setRevision(m.revision);setSavedAt(m.updated_at);setDirty(false);history.current=[]}).catch(e=>{if(active){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}}).finally(()=>{if(active)setLoading(false)});
  return()=>{active=false}},[refresh,onExpired]);
 useEffect(()=>{if(!dirty)return;const h=(e:BeforeUnloadEvent)=>{e.preventDefault()};window.addEventListener('beforeunload',h);return()=>window.removeEventListener('beforeunload',h)},[dirty]);
 useEffect(()=>()=>cancelAnimationFrame(anim.current),[]);

 const [expanded,setExpanded]=useState<Set<string>>(new Set());
 const layout=useMemo<Layout>(()=>data?autoLayout(data,id=>sites?.get(id),expanded):{pos:new Map(),sites:new Map(),bands:[],groups:[],grouped:new Set()},[data,sites,expanded]);const auto=layout.pos;
 const nodes=useMemo<Shown[]>(()=>{
  const out:Shown[]=[];
  for(const n of data?.nodes??[]){const o=doc.overrides[n.id];const p=doc.positions[n.id]??auto.get(n.id)??{x:40,y:40};
   out.push({id:n.id,kind:n.kind,label:o?.label||n.label,detail:n.detail,asset_uid:n.asset_uid,router:n.router,device:o?.type??nodeDevice(n),observed:true,hidden:!!o?.hidden,x:p.x,y:p.y})}
  for(const g of layout.groups){const p=auto.get(g.id)??{x:40,y:40};out.push({id:g.id,kind:'group',subnet:g.subnet,members:g.members,label:groupLabel(g),device:g.device,observed:true,hidden:false,x:p.x,y:p.y})}
  for(const d of doc.devices)out.push({id:d.id,kind:'manual',label:d.label,detail:[d.address,d.note].filter(Boolean).join(' · '),device:d.type,observed:false,hidden:false,x:d.at.x,y:d.at.y});
  return out},[data,doc,auto,layout]);
 const byId=useMemo(()=>new Map(nodes.map(n=>[n.id,n])),[nodes]);
 const inScope=useMemo(()=>{if(scope?.site===undefined&&!scope?.subnet)return null;const s=new Set<string>();
  if(scope.subnet){s.add(scope.subnet);for(const l of data?.links??[]){if(l.a===scope.subnet)s.add(l.b);if(l.b===scope.subnet)s.add(l.a)}}
  else for(const [id,set] of layout.sites)if(set.has(scope.site??''))s.add(id);
  for(const l of doc.links){if(s.has(l.a))s.add(l.b);if(s.has(l.b))s.add(l.a)}
  return s},[scope?.site,scope?.subnet,data,layout,doc.links]);
 const visible=useMemo(()=>nodes.filter(n=>(!n.hidden||showHidden)&&!layout.grouped.has(n.id)&&(!inScope||inScope.has(n.kind==='group'?n.subnet!:n.id))),[nodes,showHidden,inScope,layout]);
 const bands=layout.bands.filter(b=>!scope?.subnet&&(scope?.site===undefined||b.site===scope.site)&&layout.bands.length>1);
 const hiddenCount=nodes.length-nodes.filter(n=>!n.hidden).length;

 const world=useCallback((clientX:number,clientY:number):Point=>{const r=svg.current!.getBoundingClientRect();return {x:(clientX-r.left-view.x)/view.k,y:(clientY-r.top-view.y)/view.k}},[view]);
 const center=():Point=>{const r=svg.current?.getBoundingClientRect();return r?{x:(r.width/2-view.x)/view.k,y:(r.height/2-view.y)/view.k}:{x:0,y:0}};
 function fit(){if(!svg.current||!visible.length)return;const xs=[...visible.map(n=>n.x),...doc.groups.flatMap(g=>[g.at.x,g.at.x+g.width]),...doc.notes.map(n=>n.at.x)],ys=[...visible.map(n=>n.y),...doc.groups.flatMap(g=>[g.at.y,g.at.y+g.height]),...doc.notes.map(n=>n.at.y)];
  const minX=Math.min(...xs)-80,maxX=Math.max(...xs)+80,minY=Math.min(...ys)-80,maxY=Math.max(...ys)+80;const w=svg.current.clientWidth||1000,h=svg.current.clientHeight||680;
  const k=Math.min(1.4,Math.max(0.1,Math.min(w/(maxX-minX),h/(maxY-minY))));setView({k,x:(w-(maxX-minX)*k)/2-minX*k,y:(h-(maxY-minY)*k)/2-minY*k})}
 useEffect(()=>{if(data&&!fitted.current&&nodes.length){fitted.current=true;requestAnimationFrame(fit)}});
 useEffect(()=>{if(fitted.current)requestAnimationFrame(fit)},[scope?.site,scope?.subnet]);
 function zoom(f:number,cx?:number,cy?:number){const r=svg.current?.getBoundingClientRect();const px=cx??(r?r.width/2:0),py=cy??(r?r.height/2:0);setView(v=>{const k=Math.min(4,Math.max(0.06,v.k*f));return {k,x:px-(px-v.x)*k/v.k,y:py-(py-v.y)*k/v.k}})}

 // Любая правка: снимок для отмены, новая версия документа, признак несохранённых изменений.
 function change(mut:(d:MapDocument)=>void,record=true){setDoc(prev=>{if(record){history.current.push(clone(prev));if(history.current.length>80)history.current.shift()}const next=clone(prev);mut(next);return next});setDirty(true)}
 function undo(){const prev=history.current.pop();if(prev){setDoc(prev);setDirty(true)}}
 const setPos=(d:MapDocument,id:string,p:Point)=>{const dev=d.devices.find(v=>v.id===id);if(dev)dev.at=round(p);else d.positions[id]=round(p)};

 async function save(){setSaving(true);setNotice(null);
  const out=clone(doc);for(const v of out.devices)v.label=v.label.trim()||deviceName[v.type];for(const g of out.groups)g.label=g.label.trim()||'Зона';out.notes=out.notes.filter(n=>n.text.trim());
  try{const m=await api.saveNetworkMap(csrf,revision,out);setRevision(m.revision);setSavedAt(m.updated_at);setDoc(m.document);setDirty(false);setNotice('Схема сохранена');setTimeout(()=>setNotice(n=>n==='Схема сохранена'?null:n),4000)}
  catch(e){if(e instanceof ApiError&&e.status===401)onExpired();setNotice(e instanceof ApiError&&e.status===412?'Схему уже изменил другой пользователь. Нажмите «Обновить», чтобы загрузить его версию (ваши несохранённые правки будут потеряны).':errorMessage(e))}
  finally{setSaving(false)}}
 function discard(){setRefresh(n=>n+1);setSelected(null);setLinking(false)}

 function addDevice(type:DeviceType){const id=newId();const c=center();change(d=>{d.devices.push({id,type,label:deviceName[type],at:round(c)})});setSelected({kind:'node',id})}
 function addGroup(){const id=newId();const c=center();change(d=>{d.groups.push({id,label:'Новая зона',color:'green',at:round({x:c.x-200,y:c.y-140}),width:400,height:280})});setSelected({kind:'group',id})}
 function addNote(){const id=newId();const c=center();change(d=>{d.notes.push({id,text:'Подпись',at:round(c)})});setSelected({kind:'note',id})}
 function removeSelected(){if(!selected)return;const s=selected;change(d=>{
  if(s.kind==='node'){d.devices=d.devices.filter(v=>v.id!==s.id);d.links=d.links.filter(l=>l.a!==s.id&&l.b!==s.id);delete d.positions[s.id]}
  if(s.kind==='link')d.links=d.links.filter(l=>l.id!==s.id);if(s.kind==='group')d.groups=d.groups.filter(g=>g.id!==s.id);if(s.kind==='note')d.notes=d.notes.filter(n=>n.id!==s.id)});setSelected(null)}
 function nodeClick(id:string){
  if(edit&&linking!==false){if(linking===null){setLinking(id);return}if(linking!==id){const lid=newId(),a=linking;change(d=>{d.links.push({id:lid,a,b:id,kind:linkKind})});setSelected({kind:'link',id:lid})}setLinking(null);return}
  const n=byId.get(id);if(n?.kind==='group'&&n.subnet){setExpanded(e=>new Set([...e,n.subnet!]));return}
  setSelected({kind:'node',id})}

 // Авто-раскладка: силовая модель (притяжение по связям, отталкивание по сетке соседей), анимируется ~2 с.
 function relayout(){if(!data)return;cancelAnimationFrame(anim.current);
  const ids=visible.map(n=>n.id);const idx=new Map(ids.map((id,i)=>[id,i]));const P=visible.map(n=>({x:n.x,y:n.y,vx:0,vy:0}));
  const E:[number,number][]=[];for(const l of [...data.links,...doc.links]){const a=idx.get(l.a),b=idx.get(l.b);if(a!==undefined&&b!==undefined)E.push([a,b])}
  history.current.push(clone(doc));setDirty(true);setAnimating(true);let tick=0;const ticks=150,cell=160,ideal=130;
  const step=()=>{const grid=new Map<string,number[]>();P.forEach((p,i)=>{const k=Math.floor(p.x/cell)+':'+Math.floor(p.y/cell);(grid.get(k)??grid.set(k,[]).get(k)!).push(i)});
   const t=1-tick/ticks;
   P.forEach((p,i)=>{const gx=Math.floor(p.x/cell),gy=Math.floor(p.y/cell);for(let dx=-1;dx<=1;dx++)for(let dy=-1;dy<=1;dy++)for(const j of grid.get((gx+dx)+':'+(gy+dy))??[]){if(j<=i)continue;const q=P[j];let x=p.x-q.x,y=p.y-q.y;let d2=x*x+y*y;if(d2<1){x=Math.random()-.5;y=Math.random()-.5;d2=1}if(d2>cell*cell)continue;const f=ideal*ideal/d2*0.9;const d=Math.sqrt(d2);p.vx+=x/d*f;p.vy+=y/d*f;q.vx-=x/d*f;q.vy-=y/d*f}});
   for(const [a,b] of E){const p=P[a],q=P[b];const x=q.x-p.x,y=q.y-p.y;const d=Math.max(1,Math.sqrt(x*x+y*y));const f=(d-ideal)*0.06;p.vx+=x/d*f;p.vy+=y/d*f;q.vx-=x/d*f;q.vy-=y/d*f}
   P.forEach(p=>{const cap=40*t+2;const v=Math.hypot(p.vx,p.vy);const s=v>cap?cap/v:1;p.x+=p.vx*s;p.y+=p.vy*s;p.vx*=0.5;p.vy*=0.5});
   setDoc(prev=>{const next={...prev,positions:{...prev.positions},devices:prev.devices.map(v=>({...v}))};ids.forEach((id,i)=>setPos(next,id,P[i]));return next});
   if(++tick<ticks)anim.current=requestAnimationFrame(step);else{setAnimating(false);requestAnimationFrame(fit)}};
  anim.current=requestAnimationFrame(step)}

 function onPointerDown(e:React.PointerEvent<SVGSVGElement>){
  const el=(e.target as Element);const w=world(e.clientX,e.clientY);
  const handle=el.closest('[data-resize]');if(edit&&handle){const g=doc.groups.find(x=>x.id===handle.getAttribute('data-resize'))!;drag.current={kind:'resize',group:g.id,start:w,w:g.width,h:g.height};return}
  const node=el.closest('[data-node]'),group=el.closest('[data-group]'),note=el.closest('[data-note]');
  if(edit&&linking===false&&node){const id=node.getAttribute('data-node')!;const n=byId.get(id)!;drag.current={kind:'move',start:w,moved:false,items:[{node:id,from:{x:n.x,y:n.y}}]};return}
  if(edit&&note){const id=note.getAttribute('data-note')!;const n=doc.notes.find(x=>x.id===id)!;drag.current={kind:'move',start:w,moved:false,items:[{note:id,from:n.at}]};return}
  if(edit&&group&&!node){const id=group.getAttribute('data-group')!;const g=doc.groups.find(x=>x.id===id)!;const inside=(p:Point)=>p.x>=g.at.x&&p.x<=g.at.x+g.width&&p.y>=g.at.y&&p.y<=g.at.y+g.height;
   drag.current={kind:'move',start:w,moved:false,items:[{group:id,from:g.at},...visible.filter(inside).map(n=>({node:n.id,from:{x:n.x,y:n.y}})),...doc.notes.filter(n=>inside(n.at)).map(n=>({note:n.id,from:n.at}))]};return}
  if(!node&&!note&&!el.closest('[data-link]')&&(!group||!edit))drag.current={kind:'pan',x:e.clientX,y:e.clientY,vx:view.x,vy:view.y}}
 function onPointerMove(e:React.PointerEvent<SVGSVGElement>){
  const d=drag.current;if(linking)setPointer(world(e.clientX,e.clientY));if(!d)return;
  if(d.kind==='pan'){setView(v=>({...v,x:d.vx+e.clientX-d.x,y:d.vy+e.clientY-d.y}));return}
  const w=world(e.clientX,e.clientY);const dx=w.x-d.start.x,dy=w.y-d.start.y;
  if(d.kind==='resize'){change(doc=>{const g=doc.groups.find(x=>x.id===d.group);if(g){g.width=Math.max(80,Math.round(d.w+dx));g.height=Math.max(60,Math.round(d.h+dy))}},false);return}
  if(!d.moved&&Math.hypot(dx,dy)*view.k<4)return;
  if(!d.moved){d.moved=true;history.current.push(clone(doc))}
  change(doc=>{for(const it of d.items){const p={x:it.from.x+dx,y:it.from.y+dy};if(it.node)setPos(doc,it.node,p);if(it.group){const g=doc.groups.find(x=>x.id===it.group);if(g)g.at=round(p)}if(it.note){const n=doc.notes.find(x=>x.id===it.note);if(n)n.at=round(p)}}},false)}
 function onPointerUp(){const d=drag.current;drag.current=null;if(d?.kind==='resize')history.current.push(clone(doc))}
 function onKey(e:React.KeyboardEvent){if(!edit)return;if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='z'){e.preventDefault();undo()}if((e.key==='Delete'||e.key==='Backspace')&&selected&&selected.kind!=='olink'&&!(selected.kind==='node'&&byId.get(selected.id)?.observed)&&!(e.target as Element).closest('input,textarea,select')){e.preventDefault();removeSelected()}if(e.key==='Escape'){setLinking(l=>l===false?false:null);setSelected(null)}}

 const match=search.trim().toLowerCase();
 const evidenceText=useMemo(()=>{const m=new Map<string,string>();for(const l of data?.links??[]){const t=l.evidence.map(e=>e.detail).join(' ').toLowerCase();if(l.role!=='gateway')m.set(l.a,(m.get(l.a)??'')+' '+t)}return m},[data]);
 const hit=(n:Shown)=>!!match&&(n.label.toLowerCase().includes(match)||(n.detail??'').toLowerCase().includes(match)||n.id.toLowerCase().includes(match)||(evidenceText.get(n.id)??'').includes(match));
 const selNode=selected?.kind==='node'?byId.get(selected.id):undefined;
 const related=useMemo(()=>{const s=new Set<string>();if(selNode&&data){s.add(selNode.id);for(const l of [...data.links,...doc.links])if(l.a===selNode.id||l.b===selNode.id){s.add(l.a);s.add(l.b)}}return s},[selNode,data,doc.links]);
 const selLinks:TopologyLink[]=selNode&&data?data.links.filter(l=>l.a===selNode.id||l.b===selNode.id):[];
 const counts=data?{hosts:data.nodes.filter(n=>n.kind==='host').length,manual:doc.devices.length,subnets:data.nodes.filter(n=>n.kind==='subnet').length,links:doc.links.length,conflicts:data.links.filter(l=>l.conflicts?.length).length}:null;

 function exportSvg(){if(!svg.current)return;const c=svg.current.cloneNode(true) as SVGSVGElement;const g=c.querySelector('g.viewport');const b=(svg.current.querySelector('g.viewport') as SVGGElement).getBBox();
  c.setAttribute('xmlns','http://www.w3.org/2000/svg');c.setAttribute('viewBox',`${b.x-40} ${b.y-40} ${b.width+80} ${b.height+80}`);c.setAttribute('width',String(Math.round(b.width+80)));c.setAttribute('height',String(Math.round(b.height+80)));g?.setAttribute('transform','');
  c.querySelectorAll('.map-handle,.rubber').forEach(x=>x.remove());const st=document.createElementNS('http://www.w3.org/2000/svg','style');st.textContent=svgStyle();c.insertBefore(st,c.firstChild);
  const blob=new Blob([new XMLSerializer().serializeToString(c)],{type:'image/svg+xml'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='surveyscan-network.svg';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}

 const shownIds=useMemo(()=>new Set(visible.map(n=>n.id)),[visible]);
 const linkEnds=(a:string,b:string)=>{const p=byId.get(a),q=byId.get(b);if(!p||!q||!shownIds.has(a)||!shownIds.has(b))return null;return {p,q}};
 const mlink=selected?.kind==='link'?doc.links.find(l=>l.id===selected.id):undefined,mgroup=selected?.kind==='group'?doc.groups.find(g=>g.id===selected.id):undefined,mnote=selected?.kind==='note'?doc.notes.find(n=>n.id===selected.id):undefined;
 const mdev=selNode&&!selNode.observed?doc.devices.find(d=>d.id===selNode.id):undefined;

 return <section className="topology" onKeyDown={onKey}>
  {error?<div className="error" role="alert">{errorMessage(error)}</div>:null}
  <div className={'table-panel topo-panel'+(edit?' editing':'')}>
   <div className="topo-head">
    <label className="topo-search"><input aria-label="Найти на схеме" placeholder="Найти на схеме: хост, подсеть, IP" value={search} onChange={e=>setSearch(e.target.value)}/></label>
    {hiddenCount?<button className="button small" aria-pressed={showHidden} onClick={()=>setShowHidden(v=>!v)}>{showHidden?'Скрыть':'Показать'} скрытые ({hiddenCount})</button>:null}
    <span className="spacer"/>
    <button className="button small" onClick={discard} disabled={loading||saving}>↻ Обновить</button><button className="button small" onClick={exportSvg} disabled={!visible.length}>Экспорт SVG</button>
    {canWrite?<button className={'button small'+(edit?' primary-small':'')} aria-pressed={edit} onClick={()=>{setEdit(v=>!v);setLinking(false)}}>{edit?'✓ Готово':'✎ Редактировать'}</button>:null}</div>
   {edit?<div className="map-toolbar" role="toolbar" aria-label="Редактирование схемы">
    <label className="map-add"><span>+ Устройство</span><select aria-label="Добавить устройство" disabled={loading} value="" onChange={e=>{if(e.target.value)addDevice(e.target.value as DeviceType)}}><option value="">выберите тип…</option>{deviceTypes.map(t=><option key={t} value={t}>{deviceName[t]}</option>)}</select></label>
    <button className={'button small'+(linking!==false?' primary-small':'')} aria-pressed={linking!==false} onClick={()=>setLinking(l=>l===false?null:false)}>⟷ Связь</button>
    {linking!==false?<select aria-label="Тип новой связи" value={linkKind} onChange={e=>setLinkKind(e.target.value as LinkKind)}>{(Object.keys(linkName) as LinkKind[]).map(k=><option key={k} value={k}>{linkName[k]}</option>)}</select>:null}
    <button className="button small" onClick={addGroup}>▢ Зона</button><button className="button small" onClick={addNote}>✎ Подпись</button>
    <button className="button small" onClick={relayout} disabled={animating||!visible.length}>✦ Разложить</button>
    <button className="button small" onClick={undo} disabled={!history.current.length} title="Ctrl+Z">↶ Отменить</button>
    <span className="map-hint">{linking===null?'Связь: выберите первое устройство':linking?'Связь: выберите второе устройство (Esc — отмена)':'Перетаскивайте устройства, зоны и подписи; угол зоны меняет её размер'}</span>
    <span className="map-save"><button className="button small" onClick={discard} disabled={!dirty||saving}>Отменить всё</button><button className="button small primary-small" onClick={()=>void save()} disabled={!dirty||saving||animating}>{saving?'Сохраняем…':'Сохранить схему'}</button></span>
   </div>:null}
   {notice?<div className={notice==='Схема сохранена'?'map-notice ok':'map-notice'} role="status">{notice}</div>:null}
   <div className="topo-body">
    {loading&&!data?<div className="empty" role="status">Строим схему…</div>:data&&!nodes.length&&!edit?<div className="empty"><span>⌘</span><h3>Схема пока пуста</h3><p>Схема строится из адресов интерфейсов, которые сообщают агенты, цели сбора и автономный аудит. Устройства без инвентаризации (коммутаторы, межсетевые экраны) можно добавить вручную — кнопка «Редактировать».</p></div>:
    <div className="topo-canvas"><div className="topo-stage" title={"Колесо мыши — масштаб, перетаскивание фона — сдвиг, щелчок — сведения об узле, двойной щелчок по хосту — карточка"+(canWrite?". «Редактировать» — раскладка, свои устройства, кабели, зоны и подписи":"")}><svg ref={svg} className={'topo-svg'+(linking!==false?' linking':'')} role="img" aria-label="Схема сети" tabIndex={0} onWheel={e=>{const r=svg.current!.getBoundingClientRect();zoom(e.deltaY<0?1.12:0.89,e.clientX-r.left,e.clientY-r.top)}} onPointerDown={onPointerDown} onPointerMove={onPointerMove} onPointerUp={onPointerUp} onPointerCancel={onPointerUp} onPointerLeave={onPointerUp}
     onClick={e=>{if(!(e.target as Element).closest('[data-node],[data-link],[data-group],[data-note]')){setSelected(null);if(linking)setLinking(null)}}}>
     <defs><pattern id="map-grid" width={40} height={40} patternUnits="userSpaceOnUse"><path d="M40 0H0V40" className="grid-line"/></pattern></defs>
     <g className="viewport" transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
      {edit?<rect className="grid-bg map-handle" x={-1e5} y={-1e5} width={2e5} height={2e5} fill="url(#map-grid)"/>:null}
      {!edit?bands.map(b=><g key={'band'+b.site} className="topo-band"><rect x={b.x} y={b.y} width={b.w} height={b.h} rx={14}/><text x={b.x+16} y={b.y+26}>{b.label}</text></g>):null}
      {doc.groups.map(g=><g key={g.id} data-group={g.id} className={'map-group '+g.color+(selected?.id===g.id?' selected':'')} onClick={e=>{e.stopPropagation();setSelected({kind:'group',id:g.id})}}>
       <rect x={g.at.x} y={g.at.y} width={g.width} height={g.height} rx={14}/><text x={g.at.x+14} y={g.at.y+22}>{g.label}</text>
       {edit?<rect data-resize={g.id} className="map-handle resize" x={g.at.x+g.width-14} y={g.at.y+g.height-14} width={14} height={14} rx={3}/>:null}</g>)}
      {data!.links.map((l,i)=>{const e=linkEnds(l.a,l.b);if(!e)return null;const dim=selNode&&!(related.has(l.a)&&related.has(l.b));return <path key={'o'+i} d={linkPath(e.p,e.q)} className={'topo-link '+l.confidence+(l.role==='gateway'?' gateway':'')+(l.conflicts?.length?' conflict':'')+(dim?' dim':'')}/>})}
      {visible.filter(n=>n.kind==='group').map(g=>{const s=byId.get(g.subnet!);return s&&shownIds.has(s.id)?<path key={'gl'+g.id} d={linkPath(s,g)} className="topo-link probable"/>:null})}
      {doc.links.map(l=>{const e=linkEnds(l.a,l.b);if(!e)return null;const dim=selNode&&!(related.has(l.a)&&related.has(l.b));const mx=(e.p.x+e.q.x)/2,my=(e.p.y+e.q.y)/2;const ux=(e.q.x-e.p.x),uy=(e.q.y-e.p.y),len=Math.max(1,Math.hypot(ux,uy));
       return <g key={l.id} data-link={l.id} className={'map-link '+l.kind+(selected?.id===l.id?' selected':'')+(dim?' dim':'')} onClick={ev=>{ev.stopPropagation();setSelected({kind:'link',id:l.id})}}>
        <line className="hit" x1={e.p.x} y1={e.p.y} x2={e.q.x} y2={e.q.y}/>{l.kind==='trunk'?<line className="under" x1={e.p.x} y1={e.p.y} x2={e.q.x} y2={e.q.y}/>:null}<line className="stroke" x1={e.p.x} y1={e.p.y} x2={e.q.x} y2={e.q.y}/>
        {l.label?<text x={mx} y={my-6}>{l.label}</text>:null}{l.port_a?<text className="port" x={e.p.x+ux/len*38} y={e.p.y+uy/len*38-4}>{l.port_a}</text>:null}{l.port_b?<text className="port" x={e.q.x-ux/len*38} y={e.q.y-uy/len*38-4}>{l.port_b}</text>:null}</g>})}
      {linking&&pointer&&byId.get(linking)?<line className="rubber" x1={byId.get(linking)!.x} y1={byId.get(linking)!.y} x2={pointer.x} y2={pointer.y}/>:null}
      {visible.map(n=>{const dim=(selNode&&!related.has(n.id))||(match&&!hit(n));const cls='topo-node '+(n.kind==='manual'?'host manual':n.kind)+' dev-'+n.device+(n.router?' router':'')+(selected?.id===n.id?' selected':'')+(linking===n.id?' link-from':'')+(hit(n)?' hit':'')+(dim?' dim':'')+(n.hidden?' is-hidden':'');
       const label=n.label.length>24?n.label.slice(0,23)+'…':n.label;
       return <g key={n.id} data-node={n.id} className={cls} transform={`translate(${n.x},${n.y})`} tabIndex={0} role="button" aria-label={(n.kind==='subnet'?'Подсеть ':n.kind==='gateway'?'Шлюз ':(deviceName[n.device as DeviceType]??'Устройство')+' ')+n.label}
        onClick={e=>{e.stopPropagation();nodeClick(n.id)}} onDoubleClick={()=>n.asset_uid&&onOpenAsset(n.asset_uid)} onKeyDown={e=>{if(e.key==='Enter')nodeClick(n.id)}}>
        {n.kind==='subnet'?<><rect className="pill" x={-chipWidth(n.label,true)/2} y={-14} width={chipWidth(n.label,true)} height={28} rx={14}/><text className="name" y={4}>{n.label}</text></>:
         <><rect className="tile" x={-chipWidth(label)/2} y={-13} width={chipWidth(label)} height={26} rx={n.router||n.device==='router'?13:6}/><g transform={`translate(${-chipWidth(label)/2+14},0) scale(0.55)`}><DeviceIcon type={n.device}/></g>{n.kind==='manual'?<circle className="manual-mark" cx={chipWidth(label)/2-3} cy={-11} r={3.5}/>:null}<text className="name chip" x={-chipWidth(label)/2+26} y={4}>{label}{n.kind==='gateway'?' ?':''}</text></>}
       </g>})}
      {doc.notes.map(n=><g key={n.id} data-note={n.id} className={'map-note'+(selected?.id===n.id?' selected':'')} transform={`translate(${n.at.x},${n.at.y})`} onClick={e=>{e.stopPropagation();setSelected({kind:'note',id:n.id})}}>{n.text.split('\n').slice(0,8).map((line,i)=><text key={i} y={i*16}>{line}</text>)}</g>)}
     </g>
    </svg>
     <div className="topo-caption">{dirty?'есть несохранённые изменения':savedAt?'Сохранена '+new Date(savedAt).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):data?'Обновлено '+new Date(data.generated_at).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):''}{counts?` · устройств ${counts.hosts+counts.manual}${data!.truncated?' (первые 2000)':''} · подсетей ${counts.subnets}`+(counts.conflicts?` · расхождений IP ${counts.conflicts}`:''):''}</div>
     <div className="topo-zoom" role="group" aria-label="Масштаб"><button onClick={()=>zoom(1.25)} aria-label="Приблизить">+</button><button onClick={()=>zoom(0.8)} aria-label="Отдалить">−</button><button onClick={fit} aria-label="Показать всю схему" title="Показать всю схему">⤢</button></div>
     </div>
     <div className="topo-legend" aria-label="Обозначения">{(['router','switch','firewall','server','hypervisor','virtual_machine','storage','workstation','access_point','printer'] as DeviceType[]).map(t=><span key={t}><svg width={14} height={14} viewBox="-12 -12 24 24" className={'topo-node legend dev-'+t}><DeviceIcon type={t}/></svg>{deviceName[t]}</span>)}<span><i className="lg subnet"/>Подсеть</span><span><i className="lg gateway"/>Неизвестный шлюз</span><span><i className="lg line"/>Адрес на интерфейсе</span><span><i className="lg line gw"/>Маршрут</span><span><i className="lg line bad"/>Расхождение IP</span><span><i className="lg line manual"/>Вручную</span></div>
    </div>}
    {selNode||mlink||mgroup||mnote?<aside className="topo-side">
     {mdev&&edit?<div className="form-stack">
      <span className="side-caption">Устройство (добавлено вручную)</span>
      <label className="field"><span>Тип</span><select value={mdev.type} onChange={e=>change(d=>{d.devices.find(v=>v.id===mdev.id)!.type=e.target.value as DeviceType})}>{deviceTypes.map(t=><option key={t} value={t}>{deviceName[t]}</option>)}</select></label>
      <label className="field"><span>Название</span><input value={mdev.label} maxLength={120} onChange={e=>change(d=>{d.devices.find(v=>v.id===mdev.id)!.label=e.target.value||' '})}/></label>
      <label className="field"><span>Адрес</span><input value={mdev.address??''} maxLength={120} placeholder="IP, имя или расположение" onChange={e=>change(d=>{d.devices.find(v=>v.id===mdev.id)!.address=e.target.value||undefined})}/></label>
      <label className="field"><span>Заметка</span><textarea rows={3} value={mdev.note??''} maxLength={1000} onChange={e=>change(d=>{d.devices.find(v=>v.id===mdev.id)!.note=e.target.value||undefined})}/></label>
      <button className="button small danger" onClick={removeSelected}>Удалить устройство и его связи</button></div>
     :mlink&&edit?<div className="form-stack">
      <span className="side-caption">Связь</span><p className="panel-note">{byId.get(mlink.a)?.label??mlink.a} ⟷ {byId.get(mlink.b)?.label??mlink.b}</p>
      <label className="field"><span>Тип связи</span><select value={mlink.kind} onChange={e=>change(d=>{d.links.find(l=>l.id===mlink.id)!.kind=e.target.value as LinkKind})}>{(Object.keys(linkName) as LinkKind[]).map(k=><option key={k} value={k}>{linkName[k]}</option>)}</select></label>
      <label className="field"><span>Порт у «{byId.get(mlink.a)?.label??'А'}»</span><input value={mlink.port_a??''} maxLength={64} placeholder="Gi0/1, eth0…" onChange={e=>change(d=>{d.links.find(l=>l.id===mlink.id)!.port_a=e.target.value||undefined})}/></label>
      <label className="field"><span>Порт у «{byId.get(mlink.b)?.label??'Б'}»</span><input value={mlink.port_b??''} maxLength={64} onChange={e=>change(d=>{d.links.find(l=>l.id===mlink.id)!.port_b=e.target.value||undefined})}/></label>
      <label className="field"><span>Подпись</span><input value={mlink.label??''} maxLength={120} placeholder="10G, VLAN 20…" onChange={e=>change(d=>{d.links.find(l=>l.id===mlink.id)!.label=e.target.value||undefined})}/></label>
      <button className="button small danger" onClick={removeSelected}>Удалить связь</button></div>
     :mgroup&&edit?<div className="form-stack">
      <span className="side-caption">Зона</span>
      <label className="field"><span>Название</span><input value={mgroup.label} maxLength={120} onChange={e=>change(d=>{d.groups.find(g=>g.id===mgroup.id)!.label=e.target.value||' '})}/></label>
      <label className="field"><span>Цвет</span><select value={mgroup.color} onChange={e=>change(d=>{d.groups.find(g=>g.id===mgroup.id)!.color=e.target.value as typeof mgroup.color})}>{(Object.keys(colorName) as (keyof typeof colorName)[]).map(c=><option key={c} value={c}>{colorName[c]}</option>)}</select></label>
      <p className="panel-note">Перетаскивание зоны двигает всё, что внутри неё. Размер — за правый нижний угол.</p>
      <button className="button small danger" onClick={removeSelected}>Удалить зону</button></div>
     :mnote&&edit?<div className="form-stack">
      <span className="side-caption">Подпись</span>
      <label className="field"><span>Текст</span><textarea rows={4} value={mnote.text} maxLength={1000} onChange={e=>change(d=>{d.notes.find(n=>n.id===mnote.id)!.text=e.target.value||' '})}/></label>
      <button className="button small danger" onClick={removeSelected}>Удалить подпись</button></div>
     :selNode?<>
      <span className="side-caption">{selNode.kind==='subnet'?'Подсеть':selNode.kind==='gateway'?'Шлюз':deviceName[selNode.device as DeviceType]??'Устройство'}{selNode.observed?'':' · добавлено вручную'}</span><h3>{selNode.label}</h3>{selNode.detail?<p>{selNode.detail}</p>:null}
      {selNode.asset_uid?<button className="button small" onClick={()=>onOpenAsset(selNode.asset_uid!)}>Открыть карточку актива</button>:null}
      {edit&&selNode.observed&&selNode.kind!=='subnet'?<div className="form-stack">
       <label className="field"><span>Тип на схеме</span><select value={doc.overrides[selNode.id]?.type??''} onChange={e=>change(d=>{const o={...d.overrides[selNode.id]};if(e.target.value)o.type=e.target.value as DeviceType;else delete o.type;if(o.type||o.label||o.hidden)d.overrides[selNode.id]=o;else delete d.overrides[selNode.id]})}><option value="">По собранным данным</option>{deviceTypes.map(t=><option key={t} value={t}>{deviceName[t]}</option>)}</select></label>
       <label className="field"><span>Имя на схеме</span><input value={doc.overrides[selNode.id]?.label??''} maxLength={120} placeholder="Имя из реестра" onChange={e=>change(d=>{const o={...d.overrides[selNode.id]};if(e.target.value)o.label=e.target.value;else delete o.label;if(o.type||o.label||o.hidden)d.overrides[selNode.id]=o;else delete d.overrides[selNode.id]})}/></label>
      </div>:null}
      {edit&&selNode.observed?<button className="button small" onClick={()=>change(d=>{const o={...d.overrides[selNode.id]};o.hidden=!o.hidden;if(!o.hidden)delete o.hidden;if(o.type||o.label||o.hidden)d.overrides[selNode.id]=o;else delete d.overrides[selNode.id]})}>{selNode.hidden?'Показать на схеме':'Скрыть со схемы'}</button>:null}
      {selLinks.length?<h4>Связи · доказательства</h4>:null}
      {selLinks.map((l,i)=>{const other=byId.get(l.a===selNode.id?l.b:l.a);return <article key={i} className={l.conflicts?.length?'conflict':''}><strong>{other?.label??(l.a===selNode.id?l.b:l.a)}{l.role==='gateway'?' · шлюз':''}</strong><small>{l.layer} · {level[l.confidence]??l.confidence}</small>{l.evidence.map((ev,j)=><small key={j}>{sourceName[ev.source]??ev.source}: {ev.detail}{ev.origin?<span className="mono"> · источник {ev.origin.slice(0,8)}</span>:null}</small>)}{l.conflicts?.map((c,j)=><small key={j} className="conflict-text">⚠ {c}</small>)}</article>})}
      {doc.links.filter(l=>l.a===selNode.id||l.b===selNode.id).map(l=><article key={l.id}><strong>{byId.get(l.a===selNode.id?l.b:l.a)?.label??'—'}</strong><small>{linkName[l.kind]}{l.port_a||l.port_b?` · ${l.port_a??'?'} ⟷ ${l.port_b??'?'}`:''}{l.label?' · '+l.label:''} · вручную</small></article>)}
     </>:mlink||mgroup||mnote?<><span className="side-caption">{mlink?'Связь':mgroup?'Зона':'Подпись'}</span><h3>{mlink?linkName[mlink.kind]:mgroup?mgroup.label:mnote!.text}</h3>{mlink?<p>{byId.get(mlink.a)?.label} ⟷ {byId.get(mlink.b)?.label}{mlink.port_a||mlink.port_b?` · ${mlink.port_a??'?'} ⟷ ${mlink.port_b??'?'}`:''}</p>:null}{canWrite?<p className="card-note">Изменить — кнопка «Редактировать».</p>:null}</>
     :null}
    </aside>:null}
   </div>
  </div>
 </section>;
}

// Стили экспортируемого SVG (ISSUES №144): те же правила темы, что в приложении (theme.css), с подставленными
// значениями токенов — экспорт совпадает с экраном и меняется вместе с темой.
const SVG_RULE=/(^|[\s,.])(topo-|map-|ico|dev-|manual-mark)/;
function svgStyle():string{
 const root=getComputedStyle(document.documentElement);const out:string[]=[`text{font-family:${root.getPropertyValue('--sans').trim()||'sans-serif'};font-size:11px}`];
 for(const sheet of Array.from(document.styleSheets)){let rules:CSSRuleList;try{rules=sheet.cssRules}catch{continue}
  for(const r of Array.from(rules))if(r instanceof CSSStyleRule&&SVG_RULE.test(r.selectorText)&&!/topo-(svg|side|head|canvas|zoom|caption|legend|panel|body|search)|map-(toolbar|add|hint|save|notice)/.test(r.selectorText))out.push(r.cssText.replace(/var\((--[\w-]+)\)/g,(_,n:string)=>root.getPropertyValue(n).trim()||'currentColor'))}
 return out.join('\n');
}
