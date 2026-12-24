import {useEffect,useMemo,useState} from 'react';
import {Drop,Th,n} from './mk';
import {api,ApiError,errorMessage,type CollectCredential,type CollectKind,type CollectSecret,type CredentialStat} from './api';
import {CredentialForm,DomainCAPanel,Drawer,ScopeEditor} from './discovery';

// 16.12 (макет 48, принят пользователем): «Источники → Учётные данные». Сводка: всего / с отказом / отключены;
// представление, поиск «имя, пользователь», фильтр «Способ» (шаблон 19). Колонки: имя, проверка, способ, пользователь.
// Панель: имя и состояние, «способ · N целей», «поле — значение»; «Сохранить», «Удалить…», остальное под ⋯.
// Секрет не показывается никогда: только «сохранён» и вид («ключ», «пароль», «SHA256/AES») из хранилища центра.
type State='ok'|'failed'|'waiting'|'unused'|'install'|'off';
type View='all'|'failed'|'off'|'unused';
const views:[View,string][]=[['all','Все'],['failed','С отказом'],['unused','Без целей'],['off','Отключённые']];
const method:{[k in CollectKind]:string}={ssh:'SSH',winrm:'WinRM',snmp:'SNMP v3',vsphere:'vSphere',ovirt:'zVirt / oVirt',proxmox:'Proxmox VE',redfish:'Redfish',kubernetes:'Kubernetes',yandex_cloud:'Yandex Cloud',vk_cloud:'VK Cloud',sber_cloud:'SberCloud'};
const plural=(x:number,one:string,few:string,many:string)=>{const m=x%10,h=x%100;return m===1&&h!==11?one:m>=2&&m<=4&&(h<12||h>14)?few:many};
const p2=(v:number)=>String(v).padStart(2,'0');
const checked=(v:string)=>{const d=new Date(v),now=new Date();return d.toDateString()===now.toDateString()?'проверено сегодня':'проверено '+p2(d.getDate())+'.'+p2(d.getMonth()+1)};
const stateOf=(c:CollectCredential,s?:CredentialStat):State=>!c.active?'off':c.purpose==='install'?'install':s&&s.failing>0?'failed':!c.targets?'unused':s?.last_ok_at?'ok':'waiting';
const way=(c:CollectCredential,s?:CredentialStat)=>method[c.kind]+(s?.secret_form?' · '+s.secret_form:c.public_key?' · ключ':'');

export function CredentialsPage({tabs,csrf,onExpired,seed,onSeedUsed}:{seed?:CollectKind|null;onSeedUsed?:()=>void;tabs:React.ReactNode;csrf:string;onExpired:()=>void}){
 const [items,setItems]=useState<CollectCredential[]|null>(null),[stats,setStats]=useState<Record<string,CredentialStat>>({}),[available,setAvailable]=useState(true),[error,setError]=useState<unknown>(null);
 const [view,setView]=useState<View>('all'),[q,setQ]=useState(''),[kind,setKind]=useState(''),[pick,setPick]=useState(''),[note,setNote]=useState('');
 const [sort,setSort]=useState('check'),[desc,setDesc]=useState(true),[creating,setCreating]=useState(!!seed),[initial]=useState(seed??undefined),[ca,setCa]=useState(false),[busy,setBusy]=useState(false),[formErr,setFormErr]=useState<unknown>(null);
 const fail=(e:unknown)=>{setError(e);if(e instanceof ApiError&&e.status===401)onExpired()};
 const load=()=>{api.collectCredentials().then(p=>{setItems(p.items);setAvailable(p.secrets_available);setError(null)}).catch(fail);api.credentialStats().then(p=>setStats(Object.fromEntries(p.items.map(x=>[x.credential_id,x])))).catch(()=>undefined)};
 useEffect(load,[]);
 useEffect(()=>{if(seed)onSeedUsed?.()},[]); // №267: из «Обнаружения», «Платформ» и карточки — форма сразу с нужным способом
 const all=items??[];
 const st=(c:CollectCredential)=>stateOf(c,stats[c.credential_id]);
 const failed=all.filter(c=>st(c)==='failed').length,off=all.filter(c=>!c.active).length;
 const shown=useMemo(()=>{const s=q.trim().toLowerCase();
  const rank:Record<State,number>={failed:5,waiting:4,ok:3,unused:2,install:1,off:0};
  const key=(c:CollectCredential):string|number=>sort==='name'?c.name.toLowerCase():sort==='way'?way(c,stats[c.credential_id]):sort==='user'?c.username.toLowerCase():rank[st(c)]*1e14+(stats[c.credential_id]?.last_ok_at?Date.parse(stats[c.credential_id].last_ok_at!):0);
  return all.filter(c=>(view==='all'||(view==='off'?!c.active:st(c)===view))&&(!kind||c.kind===kind)&&(!s||c.name.toLowerCase().includes(s)||c.username.toLowerCase().includes(s)))
   .sort((a,b)=>{const x=key(a),y=key(b);const r=x<y?-1:x>y?1:0;return desc?-r:r})},[all,stats,view,kind,q,sort,desc]);
 const onSort=(k:string)=>{if(k===sort)setDesc(!desc);else{setSort(k);setDesc(k==='check')}};
 const kpi=(v:View,num:number,label:string,cls='')=><button key={v} className={'kpi'+(view===v?' on':'')+(num&&cls?cls:'')} onClick={()=>setView(view===v&&v!=='all'?'all':v)}><b>{n(num)}</b>{label}</button>;
 const kinds=[...new Set(all.map(c=>c.kind))];
 const cur=all.find(c=>c.credential_id===pick);
 const filters=!!(kind||q||view!=='all');
 return <div className="mk plat">
  {tabs}
  <div className="kpis" role="toolbar" aria-label="Сводка учётных данных">
   {kpi('all',all.length,' '+plural(all.length,'набор','набора','наборов')+' учётных данных')}{kpi('failed',failed,' с отказом',' m')}{kpi('off',off,off%10===1&&off%100!==11?' отключён':' отключены',' w')}
  </div>
  <div className="body"><div className="content">
   {!available?<div className="err" role="alert">Хранилище секретов центра не настроено — учётные данные сохранить нельзя.</div>:null}
   {error?<div className="err" role="alert">{errorMessage(error)}</div>:null}
   {note?<div className="notice" role="status">{note}</div>:null}
   <div style={{display:'flex',flexDirection:'column',gap:7}}>
    <div className="toolbar">
     <Drop aria="Представление" label={'Представление: '+(views.find(([k])=>k===view)?.[1]??'')} value={view} options={views} onChange={setView}/>
     <input className="inp" style={{flex:1,width:'auto'}} aria-label="Поиск учётных данных" placeholder="Имя, пользователь" value={q} onChange={e=>setQ(e.target.value)}/>
     <button className="btn p" disabled={!available} onClick={()=>{setFormErr(null);setCreating(true)}}>+ Новая учётка</button>
     <details className="more-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right">
      <button className="menu-item" onClick={e=>{shut(e);setCa(true)}}>CA домена для WinRM…</button>
     </div></details>
    </div>
    <div className="toolbar">
     <Drop variant="chip" aria="Способ" label={'Способ: '+(kind?method[kind as CollectKind]:'все')} value={kind} options={[['','все'],...kinds.map(k=>[k,method[k]] as [string,string])]} onChange={setKind}/>{kind?<button className="chip-x" aria-label="Убрать фильтр способа" onClick={()=>setKind('')}>×</button>:null}
     <Drop variant="chip" aria="Добавить фильтр" label="+ Фильтр" value="" options={[['','—'],...views.filter(([k])=>k!=='all').map(([k,l])=>[k,'Состояние: '+l.toLowerCase()] as [string,string])]} onChange={v=>{if(v)setView(v as View)}}/>
     <button className="a" style={{fontSize:12,marginLeft:4,color:'var(--muted)'}} disabled={!filters} onClick={()=>{setKind('');setQ('');setView('all')}}>Сбросить</button>
    </div>
   </div>
   <div className="card" style={{overflow:'hidden'}}><table><thead><tr><Th k="name" label="Имя" {...{sort,desc,onSort}}/><Th k="check" label="Проверка" {...{sort,desc,onSort}}/><Th k="way" label="Способ" {...{sort,desc,onSort}}/><Th k="user" label="Пользователь" {...{sort,desc,onSort}}/></tr></thead><tbody>
    {shown.map(c=><tr key={c.credential_id} className={'click'+(pick===c.credential_id?' sel':'')} aria-selected={pick===c.credential_id} onClick={()=>setPick(pick===c.credential_id?'':c.credential_id)}>
     <td>{c.name}</td><td><CheckCell c={c} s={stats[c.credential_id]}/></td><td>{way(c,stats[c.credential_id])}</td><td>{c.username||'—'}</td></tr>)}
    {!items?<tr className="empty-row"><td colSpan={4}>Загрузка…</td></tr>:!shown.length?<tr className="empty-row"><td colSpan={4}>{all.length?'По фильтру учётных данных нет':'Учётных данных пока нет: нажмите «+ Новая учётка»'}</td></tr>:null}
   </tbody></table></div>
  </div></div>
  {cur?<CredentialSide key={cur.credential_id+cur.revision} c={cur} s={stats[cur.credential_id]} csrf={csrf} onError={fail} onClose={()=>setPick('')} onChanged={msg=>{setNote(msg);load()}} onRemoved={msg=>{setPick('');setNote(msg);load()}}/>:null}
  {creating?<Drawer eyebrow="Учётные данные" title="Новая учётка" onClose={()=>setCreating(false)}><CredentialForm initial={initial} busy={busy} onSave={b=>{setBusy(true);setFormErr(null);api.createCollectCredential(csrf,b).then(c=>{setCreating(false);setNote('Учётные данные «'+c.name+'» сохранены');setPick(c.credential_id);load()}).catch(e=>{setFormErr(e);if(e instanceof ApiError&&e.status===401)onExpired()}).finally(()=>setBusy(false))}}/>{formErr?<div className="error" role="alert">{errorMessage(formErr)}</div>:null}</Drawer>:null}
  {ca?<Drawer eyebrow="Учётные данные" title="CA домена для WinRM" onClose={()=>setCa(false)}><DomainCAPanel csrf={csrf} onExpired={onExpired}/></Drawer>:null}
 </div>;
}

function CheckCell({c,s}:{c:CollectCredential;s?:CredentialStat}){
 const v=stateOf(c,s);
 if(v==='off')return <span className="muted">отключены</span>;
 if(v==='install')return <span className="muted">для установки агента</span>;
 if(v==='unused')return <span className="muted">нет целей сбора</span>;
 if(v==='failed')return <span style={{color:'var(--bad)'}}><i className="dot" style={{background:'var(--bad)'}}/>отказ на {n(s!.failing)} {plural(s!.failing,'цели','целях','целях')}</span>;
 if(v==='waiting')return <span style={{color:'var(--warn-text)'}}><i className="dot" style={{background:'var(--warn)'}}/>ещё не проверены</span>;
 return <span style={{color:'var(--ok-text, var(--ok))'}}><i className="dot" style={{background:'var(--ok)'}}/>{checked(s!.last_ok_at!)}</span>;
}

const shut=(e:React.MouseEvent)=>{(e.currentTarget.closest('details') as HTMLDetailsElement|null)?.removeAttribute('open')};

function CredentialSide({c,s,csrf,onError,onClose,onChanged,onRemoved}:{c:CollectCredential;s?:CredentialStat;csrf:string;onError:(e:unknown)=>void;onClose:()=>void;onChanged:(msg:string)=>void;onRemoved:(msg:string)=>void}){
 const [user,setUser]=useState(c.username),[busy,setBusy]=useState(false),[dialog,setDialog]=useState<''|'delete'|'secret'|'scope'>(''),[err,setErr]=useState<unknown>(null);
 const v=stateOf(c,s);
 const run=async(f:()=>Promise<unknown>,msg:string,after:(m:string)=>void=onChanged)=>{setBusy(true);setErr(null);try{await f();setDialog('');after(msg)}catch(e){setErr(e);onError(e)}finally{setBusy(false)}};
 const tag=v==='off'?<span className="tag">отключены</span>:v==='failed'?<span className="tag m">отказ на {n(s!.failing)} {plural(s!.failing,'цели','целях','целях')}</span>:v==='ok'?<span className="tag g">{checked(s!.last_ok_at!)}</span>:v==='waiting'?<span className="tag y">ещё не проверены</span>:null;
 const inUse=c.targets>0;
 const delErr=err instanceof ApiError&&err.status===409?'Учётные данные ещё используются целями сбора, облачной учётной записью или установкой агента: сначала переназначьте или удалите их.':err?errorMessage(err):null;
 return <div className="side-r slide" role="complementary" aria-label={'Учётные данные '+c.name} style={{width:420}}>
  <div className="dh"><h2>{c.name}</h2>{tag}<button className="x" aria-label="Закрыть" onClick={onClose}>×</button></div>
  <div className="sub">{[way(c,s),c.purpose==='install'?'установка агента':n(c.targets)+' '+plural(c.targets,'цель','цели','целей')+' сбора'].join(' · ')}</div>
  <form className="card" onSubmit={e=>{e.preventDefault();void run(()=>api.patchCollectCredential(c.credential_id,csrf,{revision:c.revision,username:user.trim()}),'Пользователь учётных данных «'+c.name+'» сохранён')}}><div className="lst">
   <div>Пользователь<input className="inp" aria-label="Пользователь" value={user} onChange={e=>setUser(e.target.value)} maxLength={256} required style={{width:200}}/></div>
   <div>{s?.secret_form==='SNMPv2c'?'Community SNMP':c.kind==='snmp'?'Ключи SNMP':c.public_key||s?.secret_form==='ключ'?'Закрытый ключ':'Пароль'}<b>сохранён</b></div>
   {c.public_key?<div>Открытый ключ<b className="mono" title={c.public_key} style={{maxWidth:220,overflow:'hidden',textOverflow:'ellipsis'}}>{c.public_key}</b></div>:null}
   <div>Область<b>{c.scope.all?'все коллекторы':[c.scope.collector_ids.length?c.scope.collector_ids.length+' колл.':'',c.scope.network_ids.length?c.scope.network_ids.length+' сегм.':''].filter(Boolean).join(', ')}</b></div>
   {s?.last_ok_at?<div>Успешный сбор<b>{checked(s.last_ok_at).replace('проверено ','')}</b></div>:null}
  </div>
   <button type="submit" hidden/>
  </form>
  {err&&!dialog?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div style={{display:'flex',gap:8}}>
   <button className="btn p" disabled={busy||user.trim()===c.username||!user.trim()} onClick={()=>void run(()=>api.patchCollectCredential(c.credential_id,csrf,{revision:c.revision,username:user.trim()}),'Пользователь учётных данных «'+c.name+'» сохранён')}>Сохранить</button>
   <button className="btn r" disabled={busy} onClick={()=>{setErr(null);setDialog('delete')}}>Удалить…</button>
   <details className="more-menu"><summary className="btn" aria-label="Ещё действия">⋯</summary><div className="popover right">
    <button className="menu-item" onClick={e=>{shut(e);setErr(null);setDialog('secret')}}>{c.kind==='snmp'?'Заменить ключи…':c.public_key?'Заменить ключ…':'Сменить пароль…'}</button>
    <button className="menu-item" onClick={e=>{shut(e);setDialog('scope')}}>Область…</button>
    <button className="menu-item" onClick={e=>{shut(e);if(confirm(c.active?'Отключить «'+c.name+'»?'+(inUse?' Цели ('+c.targets+') перестанут собираться.':''):'Включить «'+c.name+'»?'))void run(()=>api.patchCollectCredential(c.credential_id,csrf,{revision:c.revision,active:!c.active}),'«'+c.name+'» '+(c.active?'отключены':'включены'))}}>{c.active?'Отключить':'Включить'}</button>
   </div></details>
  </div>
  {dialog==='delete'?<div className="modal-back" role="presentation"><div className="modal mk-modal" role="dialog" aria-modal="true" aria-label={'Удалить учётные данные '+c.name}>
   <h2>Удалить учётные данные {c.name}</h2>
   <ul className="risk">{inUse?<li>их используют {n(c.targets)} {plural(c.targets,'цель','цели','целей')} сбора — удаление будет отклонено, пока цели не переназначены</li>:<li>целей сбора с ними нет</li>}<li>секрет стирается из хранилища центра</li><li>собранные данные остаются в реестре</li></ul>
   {delErr?<div className="err" role="alert">{delErr}</div>:null}
   <div className="modal-btns end"><button className="btn" onClick={()=>setDialog('')}>Отмена</button><button className="btn rf" disabled={busy} onClick={()=>void run(()=>api.deleteCollectCredential(c.credential_id,csrf,c.revision),'Учётные данные «'+c.name+'» удалены',onRemoved)}>Удалить учётные данные</button></div>
  </div></div>:null}
  {dialog==='secret'?<SecretDialog c={c} form={s?.secret_form??null} busy={busy} err={err} onCancel={()=>setDialog('')} onSave={secret=>void run(()=>api.patchCollectCredential(c.credential_id,csrf,{revision:c.revision,secret}),'Секрет «'+c.name+'» заменён')}/>:null}
  {dialog==='scope'?<Drawer eyebrow="Учётные данные" title={'Область: '+c.name} onClose={()=>setDialog('')}><ScopeEditor csrf={csrf} cred={c} onDone={t=>{setDialog('');onChanged(t)}} onExpired={()=>onError(new ApiError(401,'AUTHENTICATION_REQUIRED'))}/></Drawer>:null}
 </div>;
}

function SecretDialog({c,form,busy,err,onCancel,onSave}:{c:CollectCredential;form:string|null;busy:boolean;err:unknown;onCancel:()=>void;onSave:(s:CollectSecret)=>void}){
 const [fa,fp]=(form??'SHA256/AES').split('/');
 const [a,setA]=useState(''),[b,setB]=useState(''),[ap,setAp]=useState(['SHA','SHA256','SHA512'].includes(fa)?fa:'SHA256'),[pp,setPp]=useState(['AES256','AES256C'].includes(fp)?fp:'AES');
 const v2c=form==='SNMPv2c',snmp=c.kind==='snmp'&&!v2c,key=!!c.public_key||c.kind==='yandex_cloud'||(c.kind==='ssh'&&form==='ключ');
 return <div className="modal-back" role="presentation"><form className="modal mk-modal" role="dialog" aria-modal="true" aria-label={'Заменить секрет '+c.name} autoComplete="off" onSubmit={e=>{e.preventDefault();onSave(snmp?{auth_protocol:ap,auth_key:a,priv_protocol:pp,priv_key:b}:v2c?{community:a}:c.public_key?{generate:true}:key?{private_key:a}:{password:a})}}>
  <h2>{snmp?'Заменить ключи':c.public_key?'Заменить ключ':key?'Заменить ключ':v2c?'Заменить community':'Сменить пароль'} — {c.name}</h2>
  {c.public_key?<ul className="risk"><li>центр создаст новую пару ключей ed25519</li><li>новый открытый ключ нужно добавить в authorized_keys на узлах</li></ul>:snmp?<>
   <div className="lst"><div>Аутентификация<select className="inp" aria-label="Аутентификация" value={ap} onChange={e=>setAp(e.target.value)}><option>SHA</option><option>SHA256</option><option>SHA512</option></select></div><div>Шифрование<select className="inp" aria-label="Шифрование" value={pp} onChange={e=>setPp(e.target.value)}><option>AES</option><option>AES256</option><option value="AES256C">AES256 (Cisco)</option></select></div></div>
   <label className="lst"><div>Ключ аутентификации<input className="inp" type="password" aria-label="Ключ аутентификации" value={a} onChange={e=>setA(e.target.value)} minLength={8} required autoComplete="new-password"/></div></label>
   <label className="lst"><div>Ключ шифрования<input className="inp" type="password" aria-label="Ключ шифрования" value={b} onChange={e=>setB(e.target.value)} minLength={8} required autoComplete="new-password"/></div></label>
  </>:key?<textarea className="inp mono" rows={6} aria-label="Закрытый ключ" value={a} onChange={e=>setA(e.target.value)} required/>:
   <label className="lst"><div>{v2c?'Community':'Новый пароль'}<input className="inp" type="password" aria-label={v2c?'Community':'Новый пароль'} value={a} onChange={e=>setA(e.target.value)} required autoComplete="new-password"/></div></label>}
  {err?<div className="err" role="alert">{errorMessage(err)}</div>:null}
  <div className="modal-btns end"><button type="button" className="btn" onClick={onCancel}>Отмена</button><button className="btn p" disabled={busy}>Сохранить</button></div>
 </form></div>;
}
