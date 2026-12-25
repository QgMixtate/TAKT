import {useState} from 'react';
import {api,ApiError,type LicenseModule,type LicenseUsage} from './api';
import {Err} from './ui';

// C56.03 — «Администрирование → Лицензия»: срок, модули, использование лимитов, загрузка файла от поставщика.
const day=(v:string)=>new Date(v).toLocaleDateString('ru-RU');
export const moduleNames:[LicenseModule,string][]=[['discovery','Обнаружение'],['platforms','Платформы и облака'],['monitoring','Мониторинг и тревоги'],['warehouse','Склад'],['itsm','Обращения и портал'],['integrations','Интеграции'],['search','Поиск'],['scale','Масштаб (несколько центров)']];
const kinds:Record<LicenseUsage['kind'],string>={builtin_trial:'встроенная пробная',trial:'пробная',commercial:'коммерческая'};
const used=(n:number,limit:number)=>limit?n+' из '+limit:n+' · без ограничения';

// Полоса над разделами: «только чтение», льготный срок, 90 % лимита.
export function LicenseBanner({lic,onOpen}:{lic:LicenseUsage|null;onOpen?:()=>void}){
 if(!lic)return null;
 const text=lic.mode==='read_only'?'Срок лицензии истёк: центр в режиме «только чтение». Сбор данных продолжается.':lic.mode==='grace'?'Срок лицензии истёк '+day(lic.expires_at)+'. С '+day(lic.read_only_at)+' центр перейдёт в режим «только чтение».':lic.assets_waiting?'Достигнут лимит активов: '+lic.assets_waiting+' новых узлов ждут места в учёте.':lic.assets_warn||lic.sites_warn?'Использовано больше 90 % лимита лицензии.':'';
 if(!text)return null;
 return <div className={lic.mode==='active'?'error license-warn':'error'} role="status">{text}{onOpen?<> <button className="text-button" onClick={onOpen}>Лицензия</button></>:null}</div>;
}

export function LicenseView({lic,csrf,onChanged,onExpired}:{lic:LicenseUsage|null;csrf:string;onChanged:(l:LicenseUsage)=>void;onExpired:()=>void}){
 const [busy,setBusy]=useState(false),[error,setError]=useState<unknown>(null),[done,setDone]=useState(false);
 async function upload(f:File){setBusy(true);setError(null);setDone(false);try{onChanged(await api.putLicense(csrf,await f.text()));setDone(true)}catch(e){setError(e);if(e instanceof ApiError&&e.status===401)onExpired()}finally{setBusy(false)}}
 if(!lic)return <div className="content"><p className="muted">Загрузка…</p></div>;
 const mode=lic.mode==='read_only'?'только чтение':lic.mode==='grace'?'льготный срок до '+day(lic.read_only_at):'действует';
 return <div className="content"><div className="sso-grid">
  <section className="card"><h3>Лицензия</h3><div className="lst">
   <div><span>Вид</span><b>{kinds[lic.kind]}</b></div>
   {lic.customer?<div><span>Заказчик</span><b>{lic.customer}</b></div>:null}
   {lic.license_id?<div><span>Номер</span><b>{lic.license_id}</b></div>:null}
   <div><span>Срок</span><b>до {day(lic.expires_at)}</b></div>
   <div><span>Состояние</span><b className={lic.mode==='active'?undefined:'problem-text'}>{mode}</b></div>
   <div><span>Активы</span><b className={lic.assets_warn?'problem-text':undefined}>{used(lic.assets,lic.limits.assets)}</b></div>
   {lic.assets_waiting?<div><span>Ждут места в лимите</span><b className="problem-text">{lic.assets_waiting}</b></div>:null}
   <div><span>Площадки</span><b className={lic.sites_warn?'problem-text':undefined}>{used(lic.sites,lic.limits.sites)}</b></div>
  </div>
   <div className="toolbar"><label className="btn s">{busy?'Загрузка…':'Загрузить файл лицензии'}<input type="file" accept=".takt-license,.json" hidden disabled={busy} onChange={e=>{const f=e.target.files?.[0];e.target.value='';if(f)void upload(f)}}/></label></div>
   <Err e={error}/>{done?<p className="muted" role="status">Лицензия установлена.</p>:null}</section>
  <section className="card"><h3>Модули</h3><div className="lst"><div><span>Каталог (ядро)</span><b>включён</b></div>
   {moduleNames.map(([k,t])=><div key={k}><span>{t}</span><b className={lic.modules.includes(k)?undefined:'muted'}>{lic.modules.includes(k)?'включён':'не входит'}</b></div>)}</div></section>
  <section className="card"><h3>Для запроса лицензии</h3><div className="frm">
   <label><div className="lbl">ID установки</div><input className="inp" readOnly value={lic.tenant_id} onFocus={e=>e.target.select()}/></label>
   <label><div className="lbl">Версия центра</div><input className="inp" readOnly value={lic.center_version}/></label></div></section>
 </div></div>;
}
