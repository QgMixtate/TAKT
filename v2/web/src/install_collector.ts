import type {C58Collector,Segment} from './api';

type Collector=Pick<C58Collector,'collector_id'|'site_id'|'state'>;
type Network=Pick<Segment,'collector_id'|'site_id'|'active'|'cidr'>;

function ipv4(value:string){
 const parts=value.split('.');
 if(parts.length!==4||parts.some(x=>!/^\d{1,3}$/.test(x)||Number(x)>255))return null;
 return parts.reduce((v,x)=>v*256+Number(x),0);
}

// В одной заявке только один collector_source_id. Нельзя выбирать по первому IP
// или подменять владельца более узкой сети соседним активным коллектором.
export function matchCollector(addresses:string[],segments:Network[],collectors:Collector[],site=''){
 const ids=new Set<string>();
 for(const address of addresses){
  const ip=ipv4(address);
  if(ip===null)return {reason:'Некорректный IPv4-адрес.'};
  let best=-1;
  const matches=new Map<string,Network>();
  for(const s of segments){
   if(!s.active||(site&&site!==s.site_id))continue;
   const [base,width,extra]=s.cidr.split('/');
   const network=ipv4(base),bits=Number(width);
   if(network===null||extra!==undefined||!/^\d{1,2}$/.test(width)||bits>32)continue;
   const size=2**(32-bits);
   if(bits<best||Math.floor(ip/size)!==Math.floor(network/size))continue;
   if(bits>best){matches.clear();best=bits}
   matches.set(s.collector_id,s);
  }
  if(!matches.size)return {reason:'Для '+address+' нет активной подсети.'};
  if(matches.size>1)return {reason:'Для '+address+' подходят несколько коллекторов.'};
  const match=[...matches.values()][0];
  if(!collectors.some(c=>c.state==='active'&&c.collector_id===match.collector_id&&c.site_id===match.site_id))
   return {reason:'Коллектор подсети '+match.cidr+' недоступен.'};
  ids.add(match.collector_id);
 }
 if(ids.size!==1)return {reason:'Адреса относятся к разным коллекторам. Разделите заявку или выберите коллектор вручную.'};
 return {id:[...ids][0]};
}
