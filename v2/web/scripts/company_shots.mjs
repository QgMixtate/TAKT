// Снимки демо-компании (scripts/demo_company_stand.py): «Состояние» (бывш. «Здоровье»), «Системы», карточки системы,
// компонента и хоста, «Хосты» с фильтрами, «Тревоги», «Разбор конфликтов», «Источники», «Схема сети». Только для показа.
// node scripts/company_shots.mjs input.json OUT [ширина]
import {readFileSync} from 'node:fs';
import {chromium,expect} from '@playwright/test';
const c=JSON.parse(readFileSync(process.argv[2]));const out=process.argv[3];const W=Number(process.argv[4]||process.env.SURVEYSCAN_SHOT_WIDTH||1440);
const browser=await chromium.launch({headless:true,...(process.env.SURVEYSCAN_CHROMIUM?{executablePath:process.env.SURVEYSCAN_CHROMIUM}:{})});
try{
 const ctx=await browser.newContext({viewport:{width:W,height:900},deviceScaleFactor:1});const page=await ctx.newPage();
 const shot=async(n,full=false)=>{await page.waitForTimeout(900);await page.screenshot({path:`${out}/${n}.png`,fullPage:full})};
 const safe=async(n,fn,full=false)=>{try{await fn();await shot(n,full);console.log('shot '+n)}catch(e){console.error('shot '+n+': '+e.message.split('\n')[0])}};
 await page.goto(c.origin);await expect(page.getByRole('heading',{name:'Вход',exact:true})).toBeVisible();
 await page.getByLabel('Логин').fill(c.username);await page.getByLabel('Пароль',{exact:true}).fill(c.password);await page.getByRole('button',{name:'Войти',exact:true}).click();
 const nav=page.getByRole('navigation',{name:'Разделы'});await nav.waitFor();
 const go=async(re)=>{await nav.getByRole('button',{name:re}).first().click();await page.waitForTimeout(1800)};
 const STATE=/^(Состояние|Здоровье)/;
 await safe('01-state',async()=>{await go(STATE)});
 await safe('02-state-all',async()=>{const sel=page.getByRole('combobox',{name:'Показывать'});if(await sel.count())await sel.selectOption('all');await page.waitForTimeout(800)},true);
 await safe('03-state-row',async()=>{await page.locator('.health-table tr.h-row').first().click();await page.waitForTimeout(1000)});
 await safe('03b-state-by-site',async()=>{await page.getByRole('combobox',{name:'Разрез дерева'}).selectOption('site');await page.waitForTimeout(1500)},true);
 await safe('04-systems',async()=>{await go(/^Системы/)},true);
 await safe('05-system-card',async()=>{await page.getByRole('button',{name:'1С:ERP',exact:true}).first().click();await page.waitForTimeout(900);const b=page.getByRole('button',{name:'Карточка системы →'});if(await b.count())await b.click();await page.waitForTimeout(1500)},true);
 await safe('06-component-card',async()=>{await page.getByRole('button',{name:'Сервер приложений 1С'}).first().click();await page.waitForTimeout(1500)},true);
 await safe('07-components',async()=>{await go(/^Компоненты/)},true);
 await safe('08-hosts',async()=>{await go(/^Хосты/)});
 await safe('09-hosts-by-site',async()=>{await page.getByRole('combobox',{name:'Группировать'}).selectOption('site');await page.waitForTimeout(1500)});
 await safe('09b-hosts-by-os',async()=>{await page.getByRole('combobox',{name:'Группировать'}).selectOption('os');await page.waitForTimeout(1500)});
 await safe('09c-hosts-search',async()=>{await page.getByRole('combobox',{name:'Группировать'}).selectOption('');await page.getByLabel('Поиск хостов').fill('dc2');await page.waitForTimeout(1500)});
 await page.getByLabel('Поиск хостов').fill('').catch(()=>{});
 await safe('10-host-card',async()=>{await page.locator('.asset-link',{hasText:'dc1-erp-app01'}).first().click();await page.waitForTimeout(1800)});
 await safe('11-host-monitoring',async()=>{await page.getByRole('tab',{name:/Мониторинг/}).first().click();await page.waitForTimeout(2000)});
 await page.keyboard.press('Escape');await page.waitForTimeout(500);
 await safe('12-alarms',async()=>{await go(/^Тревоги/)},true);
 await safe('13-reconcile',async()=>{await go(/^Разбор конфликтов/)},true);
 await safe('14-sources',async()=>{await go(/^Источники/)},true);
 await safe('15-topology',async()=>{await go(/^Схема сети/)});
 await safe('16-org',async()=>{await go(/^Оргструктура/)},true);
 await safe('17-tickets',async()=>{await go(/^Обращения/)});
}finally{await browser.close()}
