import {useMemo,useState} from 'react';
import {api,ApiError,errorMessage,type K8sNamespace,type K8sView} from './api';
import {useLoad} from './ui';
import {Drop,Th,n,plural,seen} from './mk';

// C58.13 (итоговый макет 37 «Kubernetes»): карточка кластера — система-платформа. Шапка: имя, «Kubernetes <версия>»,
// критичность; вкладки «Обзор · Узлы · Пространства имён · Образы · История»; полоса счётчиков; пространства имён —
// система (по метке takt.ru/system), состояние, среда, поды, развёртывания, образы; по строке — панель справа
// (образы, узлы, «Открыть систему», «Создать обращение»). Уязвимости образов не проверяются (данных об уязвимостях
// пока нет) — счётчика и состояния «уязвимый образ» нет.

type Tab='overview'|'nodes'|'namespaces'|'images'|'history';
const critName:Record<string,string>={unknown:'не задана',low:'низкая',medium:'средняя',high:'высокая',critical:'критическая'};
const short=(img:string)=>{const s=img.split('@')[0];return s.slice(s.lastIndexOf('/')+1)};
const stateOf=(x:K8sNamespace):{text:string;dot:string;cls:string}=>x.state==='not_ready'?{text:n(x.not_ready)+' '+plural(x.not_ready,'под не готов','пода не готовы','подов не готовы'),dot:'ba',cls:'bad'}
 :x.state==='restarts'?{text:n(x.restarts)+' '+plural(x.restarts,'перезапуск','перезапуска','перезапусков'),dot:'wa',cls:'warn'}
 :x.state==='no_owner'?{text:'нет владельца',dot:'wa',cls:'warn'}:{text:'норма',dot:'ok',cls:''};
const version=(v:string)=>v.replace(/^v/,'').split('.').slice(0,2).join('.');

export function KubernetesCard({instance,csrf,canWrite,onOpenSystem,onOpenAsset,onExpired}:{instance:string;csrf:string;canWrite:boolean;onOpenSystem:(uid:string)=>void;onOpenAsset:(uid:string)=>void;onExpired:()=>void}){
 const [v,error]=useLoad<K8sView>(()=>api.kubernetes(instance),[instance],onExpired);
 const [tab,setTab]=useState<Tab>('namespaces'),[view,setView]=useState<'all'|'out'|'problems'>('all'),[q,setQ]=useState(''),[env,setEnv]=useState(''),[pick,setPick]=useState(''),[note,setNote]=useState(''),[err,setErr]=useState<unknown>(null),[busy,setBusy]=useState(false),[sort,setSort]=useState('state'),[desc,setDesc]=useState(true);
 const onSort=(k:string)=>{if(k===sort)setDesc(!desc);else{setSort(k);setDesc(k==='state'||k==='pods'||k==='workloads')}};
 const envs=useMemo(()=>[...new Set((v?.namespaces??[]).map(x=>x.environment).filter(Boolean))].sort(),[v]);
 const rows=useMemo(()=>{const s=q.trim().toLowerCase();return (v?.namespaces??[]).filter(x=>(view==='all'||view==='out'&&!x.system_uid||view==='problems'&&x.state!=='ok')&&(!env||x.environment===env)
  &&(!s||x.name.toLowerCase().includes(s)||x.system_name.toLowerCase().includes(s)||x.system_label.toLowerCase().includes(s)||x.images.some(i=>i.toLowerCase().includes(s))))
  .sort((a,b)=>{const r=(x:K8sNamespace)=>x.state==='not_ready'?3:x.state==='restarts'?2:x.state==='no_owner'?1:0;
   const key=(x:K8sNamespace):string|number=>sort==='state'?r(x):sort==='system'?(x.system_name||'\uffff'):sort==='env'?(x.environment||'\uffff'):sort==='pods'?x.pods:sort==='workloads'?x.workloads:x.name;
   const ka=key(a),kb=key(b),c=typeof ka==='number'?ka-(kb as number):ka.localeCompare(kb as string);return (desc?-c:c)||a.name.localeCompare(b.name)})},[v,view,env,q,sort,desc]);
 if(error)return <div className="mk"><div className="err" role="alert">{errorMessage(error)}</div></div>;
 if(!v)return <div className="mk"><p className="muted" role="status">Загрузка кластера…</p></div>;
 const cur=v.namespaces.find(x=>x.name===pick);
 const kpi=(t:Tab,val:number,label:string)=><button className={'kpi'+(tab===t?' on':'')} onClick={()=>setTab(t)}><b>{n(val)}</b>{label}</button>;
 async function ticket(x:K8sNamespace){setBusy(true);setErr(null);try{const st=stateOf(x);const r=await api.createTicket(csrf,{kind:'incident',title:'Kubernetes '+v!.name+' · '+x.name+': '+st.text,
  description:'Кластер '+v!.name+' ('+v!.version+'), пространство имён '+x.name+(x.system_name?' (система «'+x.system_name+'»)':'')+': '+st.text+'. Подов: '+x.pods+', развёртываний: '+x.workloads+'. Образы: '+x.images.join(', ')+'.',
  impact:x.state==='not_ready'?2:3,urgency:x.state==='not_ready'?2:3,...(x.system_uid?{service_uid:x.system_uid}:{})});setNote('Обращение '+r.number+' создано')}catch(e){setErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 return <div className="mk k8s">
  <div className="hdr" style={{paddingBottom:0}}>
   <h1>{v.name} <span className="tag">Kubernetes {version(v.version)}</span> {v.criticality!=='unknown'?<span className="tag crit" style={{fontSize:12}}>{critName[v.criticality]}</span>:null}</h1>
   <div className="tabs" role="tablist" aria-label="Разделы кластера" style={{borderBottom:'1px solid var(--line)'}}>{([['overview','Обзор'],['nodes','Узлы · '+n(v.node_count)],['namespaces','Пространства имён · '+n(v.namespace_count)],['images','Образы · '+n(v.image_count)],['history','История']] as [Tab,string][]).map(([k,l])=><button key={k} role="tab" aria-selected={tab===k} className={tab===k?'on':''} onClick={()=>setTab(k)}>{l}</button>)}</div>
  </div>
  <div className="kpis" role="toolbar" aria-label="Сводка кластера">
   <button className={'kpi'+(tab==='nodes'?' on':'')} onClick={()=>setTab('nodes')}><b>{n(v.node_count)}</b>{plural(v.node_count,'узел','узла','узлов')} · {n(v.nodes_in_registry)} {plural(v.nodes_in_registry,'хост','хоста','хостов')} в реестре</button>
   {kpi('namespaces',v.namespace_count,plural(v.namespace_count,'пространство имён','пространства имён','пространств имён'))}
   <span className="kpi"><b>{n(v.pod_count)}</b>{plural(v.pod_count,'под','пода','подов')}</span>
   {kpi('images',v.image_count,plural(v.image_count,'образ','образа','образов'))}
  </div>
  <div className="body"><div className="content">
   {note?<div className="note" role="status">{note}</div>:null}{err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
   {!v.complete&&v.errors.length?<div className="note">Снимок неполный: {v.errors.join(', ')} — проверьте права токена (get/list).</div>:null}
   {tab==='namespaces'?<>
    <div style={{display:'flex',flexDirection:'column',gap:7}}>
     <div className="toolbar">
      <Drop aria="Представление" label={'Представление: '+({all:'Все',out:'Вне систем',problems:'С проблемами'} as const)[view]} value={view} options={[['all','Все'],['out','Вне систем'],['problems','С проблемами']]} onChange={setView}/>
      <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск пространств имён" placeholder="Пространство имён, система, образ" value={q} onChange={e=>setQ(e.target.value)}/>
     </div>
     <div className="toolbar">
      <span className="chip">{env?'Среда: '+env:'Среда: все'}{env?<button className="chip-x" aria-label="Убрать фильтр среды" onClick={()=>setEnv('')}>×</button>:null}</span>
      <Drop variant="chip" aria="Фильтр среды" label="+ Фильтр" value={env} options={[['','все среды'],...envs.map(e=>[e,e] as [string,string])]} onChange={setEnv}/>
      <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} onClick={()=>{setEnv('');setQ('');setView('all')}}>Сбросить</button>
     </div>
    </div>
    <div className="card" style={{overflow:'hidden'}}><table><thead><tr><Th k="name" label="Пространство имён" {...{sort,desc,onSort}}/><Th k="system" label="Система" {...{sort,desc,onSort}}/><Th k="state" label="Состояние" {...{sort,desc,onSort}}/><Th k="env" label="Среда" {...{sort,desc,onSort}}/><Th k="pods" label="Подов" style={{textAlign:'right'}} {...{sort,desc,onSort}}/><Th k="workloads" label="Развёртываний" style={{textAlign:'right'}} {...{sort,desc,onSort}}/><th>Образы</th></tr></thead><tbody>
     {rows.map(x=>{const st=stateOf(x);const imgs=x.images.map(short);return <tr key={x.name} className={'click'+(pick===x.name?' sel':'')} aria-selected={pick===x.name} onClick={()=>setPick(pick===x.name?'':x.name)}>
      <td><a>{x.name}</a></td><td>{x.system_name||<span className="muted">вне систем</span>}</td>
      <td><span className={'dot '+st.dot}/><span className={st.cls==='bad'?'bad-t':st.cls==='warn'?'warn-t':''}>{st.text}</span></td>
      <td className="t2">{x.environment||'—'}</td><td className="mono" style={{textAlign:'right'}}>{n(x.pods)}</td><td className="mono" style={{textAlign:'right'}}>{n(x.workloads)}</td>
      <td className="t2">{imgs.length>2?imgs.slice(0,2).join(', ')+' · ещё '+n(x.image_count-2):imgs.join(', ')||'—'}</td></tr>})}
     {!rows.length?<tr className="empty-row"><td colSpan={7}>{v.namespaces.length?'По фильтру пространств имён нет':'Пространств имён нет — снимок кластера ещё не получен'}</td></tr>:null}
    </tbody></table></div></>:null}
   {tab==='nodes'?<div className="card" style={{overflow:'hidden'}}><table><thead><tr><th>Узел</th><th>Хост в реестре</th><th>Состояние</th><th>Роли</th><th>Kubelet</th><th>ОС</th><th style={{textAlign:'right'}}>Подов</th></tr></thead><tbody>
     {v.nodes.map(x=><tr key={x.name}><td>{x.name}</td><td>{x.asset_uid?<a onClick={()=>onOpenAsset(x.asset_uid!)}>в реестре</a>:<span className="warn-t">нет в реестре</span>}</td>
      <td><span className={'dot '+(x.ready?'ok':'ba')}/>{x.ready?'готов':'не готов'}</td><td className="t2">{x.roles||'—'}</td><td className="mono t2">{x.kubelet}</td><td className="t2">{x.os_image||'—'}</td><td className="mono" style={{textAlign:'right'}}>{n(x.pods)}</td></tr>)}
     {!v.nodes.length?<tr className="empty-row"><td colSpan={7}>Узлов нет</td></tr>:null}</tbody></table></div>:null}
   {tab==='images'?<div className="card" style={{overflow:'hidden'}}><table><thead><tr><th>Образ</th><th style={{textAlign:'right'}}>Подов</th><th>Пространства имён</th></tr></thead><tbody>
     {v.images.map(x=><tr key={x.image}><td className="mono" title={x.image}>{short(x.image)}</td><td className="mono" style={{textAlign:'right'}}>{n(x.pods)}</td><td className="t2">{x.namespaces.join(', ')}</td></tr>)}
     {!v.images.length?<tr className="empty-row"><td colSpan={3}>Образов нет</td></tr>:null}</tbody></table></div>:null}
   {tab==='overview'?<div style={{display:'grid',gridTemplateColumns:'repeat(3,1fr)',gap:12}}>
    <div className="tile"><small>Снимок кластера</small><b>{v.last_snapshot_at?seen(v.last_snapshot_at):'—'}</b><div className="t2" style={{fontSize:12}}>{v.complete?'полный':'неполный: '+v.errors.join(', ')}</div></div>
    <div className="tile"><small>Пространства имён в системах</small><b>{n(v.namespaces.filter(x=>x.system_uid).length)} из {n(v.namespace_count)}</b><div className="t2" style={{fontSize:12}}>метка takt.ru/system — имя системы</div></div>
    <div className="tile"><small>Узлы в реестре</small><b>{n(v.nodes_in_registry)} из {n(v.node_count)}</b><div className="t2" style={{fontSize:12}}>{n(v.nodes.filter(x=>!x.ready).length)} не готовы</div></div>
   </div>:null}
   {tab==='history'?<div className="card" style={{overflow:'hidden'}}><table><thead><tr><th>Изменение</th><th>Объект</th><th>Вид</th><th>Время</th></tr></thead><tbody>
     {v.history.map((h,i)=><tr key={i}><td className={h.change==='added'?'add':'del'}>{h.change==='added'?'появился':'удалён'}</td><td>{h.kind==='image'?short(h.name):h.name}</td><td className="t2">{({host:'узел',namespace:'пространство имён',image:'образ'} as const)[h.kind]}</td><td className="t2">{seen(h.at)}</td></tr>)}
     {!v.history.length?<tr className="empty-row"><td colSpan={4}>Изменений за 30 дней нет</td></tr>:null}</tbody></table></div>:null}
  </div></div>
  {cur?<div className="side-r slide" role="complementary" aria-label={'Пространство имён '+cur.name} style={{width:420}}>
   <div className="dh"><h2>{cur.name}</h2>{cur.state!=='ok'?<span className={'tag '+(cur.state==='not_ready'?'m':'y')}>{stateOf(cur).text}</span>:null}<button className="x" aria-label="Закрыть" onClick={()=>setPick('')}>×</button></div>
   <div className="sub">{[v.name,cur.system_name||'вне систем',cur.environment,cur.owner].filter(Boolean).join(' · ')}</div>
   <div className="card"><h3>Образы</h3><table style={{fontSize:12.5}}><tbody>{cur.images.map(i=><tr key={i}><td className="mono" title={i}>{short(i)}</td><td style={{textAlign:'right'}} className="t2">{n(v.images.find(x=>x.image===i)?.pods??0)} {plural(v.images.find(x=>x.image===i)?.pods??0,'под','пода','подов')}</td></tr>)}
    {!cur.images.length?<tr><td className="muted">образов нет</td></tr>:null}</tbody></table></div>
   <div className="card"><h3>Узлы</h3><div className="lst">{cur.nodes.map(x=><div key={x.node}>{x.node}<b>{n(x.pods)} {plural(x.pods,'под','пода','подов')}</b></div>)}{!cur.nodes.length?<div className="muted">подов нет</div>:null}</div></div>
   <div className="toolbar">{cur.system_uid?<button className="btn s p" onClick={()=>onOpenSystem(cur.system_uid!)}>Открыть систему</button>:null}{canWrite?<button className="btn s" disabled={busy} onClick={()=>void ticket(cur)}>Создать обращение</button>:null}</div>
  </div>:null}
 </div>;
}
