import {readFileSync} from 'node:fs';
import {chromium,expect} from '@playwright/test';
const c=JSON.parse(readFileSync(process.argv[2]));const out=process.argv[3];
const browser=await chromium.launch({headless:true,...(process.env.SURVEYSCAN_CHROMIUM?{executablePath:process.env.SURVEYSCAN_CHROMIUM}:{})});const errors=[];
try{
 const ctx=await browser.newContext({viewport:{width:1440,height:900},deviceScaleFactor:2});const page=await ctx.newPage();page.on('pageerror',e=>errors.push(e.message));
 const shot=async(n,full=true)=>{await page.waitForTimeout(500);await page.screenshot({path:`${out}/${n}.png`,fullPage:full})};
 await page.goto(c.origin);await expect(page.getByRole('heading',{name:'Вход в систему'})).toBeVisible();await shot('01-login');
 await page.getByLabel('Имя пользователя').fill(c.username);await page.getByLabel('Пароль',{exact:true}).fill(c.password);
 await page.getByRole('button',{name:'Войти в рабочее пространство'}).click();await expect(page.locator('.asset-link').first()).toBeVisible();await shot('02-registry');
 // карточка демо-сервера: разделы 1.2
 await page.locator('.asset-link',{hasText:'demo-app01'}).click();const card=page.getByRole('dialog');await expect(card).toBeVisible();
 await card.getByRole('tab',{name:'Инвентаризация 1.2',exact:true}).click();for(const t of ['Сеть','Программное обеспечение'])await card.locator('details.inv12>summary',{hasText:t}).click();
 await expect(card.locator('.inv12-record').first()).toBeVisible();await card.locator('.inv12-record>summary').first().click();
 await card.locator('h3',{hasText:'Инвентаризация'}).scrollIntoViewIfNeeded();await shot('03-card-inventory12',false);
 // C26: вкладки ПО и компоненты, класс актива на обзоре
 await card.getByRole('tab',{name:'ПО',exact:true}).click();await expect(card.locator('.mini-table tbody tr').first()).toBeVisible();await shot('03b-card-software',false);
 await card.getByRole('tab',{name:'Компоненты',exact:true}).click();await shot('03c-card-components',false);
 await card.getByRole('tab',{name:'Обзор',exact:true}).click();await expect(card.locator('.class-block')).toBeVisible();await shot('03d-card-overview',false);
 await page.getByRole('button',{name:'Закрыть карточку'}).click();
 // карточка реального хоста песочницы (portable-аудит)
 await page.locator('.asset-link').filter({has:page.locator('strong',{hasText:/^vm$/})}).first().click();await expect(card).toBeVisible();await card.getByRole('tab',{name:'Инвентаризация 1.2',exact:true}).click();await card.locator('details.inv12>summary',{hasText:'Маршруты и порты'}).click();await expect(card.locator('.inv12-record').first()).toBeVisible();
 await card.locator('h3',{hasText:'Инвентаризация'}).scrollIntoViewIfNeeded();await shot('04-card-real-host',false);await page.getByRole('button',{name:'Закрыть карточку'}).click();
 // схема сети
 await page.getByRole('button',{name:/Схема сети/}).click();await expect(page.locator('.topo-node').first()).toBeVisible();await shot('05-topology');
 await page.locator('.topo-node.router').first().click();await shot('06-topology-router');
 await page.getByLabel('Найти на схеме').fill('10.20.0.107');await page.locator('.topo-node',{hasText:'demo-ws-007'}).click();await shot('07-topology-conflict');
 // C22.04: редактирование схемы — своё устройство, кабель, зона, авто-раскладка, сохранение в центре
 await page.getByLabel('Найти на схеме').fill('');await page.getByRole('button',{name:'✎ Редактировать'}).click();
 await page.getByLabel('Добавить устройство').selectOption('switch');await page.locator('.topo-side').getByLabel('Название').fill('Коммутатор ядра');
 await page.getByLabel('Добавить устройство').selectOption('firewall');await page.locator('.topo-side').getByLabel('Название').fill('Межсетевой экран');
 await page.getByRole('button',{name:'⟷ Связь'}).click();
 await page.locator('.topo-node',{hasText:'Коммутатор ядра'}).dispatchEvent('click');await page.locator('.topo-node',{hasText:'demo-core-router'}).dispatchEvent('click');
 await page.getByLabel('Тип новой связи').selectOption('fiber');await page.locator('.topo-node',{hasText:'Межсетевой экран'}).dispatchEvent('click');await page.locator('.topo-node',{hasText:'demo-core-router'}).dispatchEvent('click');
 await page.locator('.topo-side').getByLabel(/Порт у «Межсетевой/).fill('port1');await page.locator('.topo-side').getByLabel('Подпись').fill('WAN 1G');
 await page.getByRole('button',{name:'⟷ Связь'}).click();await page.getByRole('button',{name:'✦ Разложить'}).click();await page.waitForTimeout(3500);
 await page.getByRole('button',{name:'▢ Зона'}).click();await page.locator('.topo-side').getByLabel('Название').fill('Серверная');await page.locator('.topo-side').getByLabel('Цвет').selectOption('blue');
 await page.getByRole('button',{name:'Сохранить схему'}).click();await expect(page.getByText('Схема сохранена')).toBeVisible();await shot('07b-topology-edit');
 await page.getByRole('button',{name:'✓ Готово'}).click();await page.getByRole('button',{name:'⤢ Вся схема'}).click();await shot('07c-topology-view');
 // разбор конфликтов: демо-хост DEMO-WS-001. совпал по имени с demo-ws-001 только слабым признаком
 await page.getByRole('button',{name:/Разбор конфликтов/}).click();await expect(page.locator('.conflict').first()).toBeVisible();await shot('08-reconcile');
 // C26: сервис, его связь с активом и поиск ПО по реестру
 const app01=(await page.evaluate(async()=>(await (await fetch('/api/v1/assets?limit=200',{credentials:'same-origin'})).json()).items)).find(a=>a.observed_hostname==='demo-app01');
 page.on('dialog',d=>void d.accept());
 await page.getByRole('button',{name:/Сервисы/}).click();await page.getByLabel('Название нового сервиса').fill('1С Бухгалтерия');await page.getByLabel('Критичность').selectOption('high');await page.getByRole('button',{name:'Создать'}).click();
 await expect(page.locator('.service-card')).toBeVisible();await page.getByLabel('UID актива').fill(app01.asset_uid);await page.getByRole('button',{name:'Добавить',exact:true}).click();
 await expect(page.locator('.service-card .relations li')).toHaveCount(1);await shot('09-services');
 await page.getByRole('button',{name:/Поиск ПО/}).click();await page.getByLabel('Название ПО').fill('lib');await page.getByRole('button',{name:'Найти'}).click();await expect(page.locator('tbody tr').first()).toBeVisible();await shot('10-software-search');
 // C27: оргструктура, массовое назначение из «Не распределено», «На мне», вкладка «Ответственность»
 await page.getByRole('button',{name:/Оргструктура/}).click();await page.getByLabel('Имя',{exact:true}).fill('Иванов Иван');await page.getByLabel('Контакт').fill('ivanov@example.test');await page.getByLabel('Логин').fill(c.username);await page.locator('.org-form').getByRole('button',{name:'Добавить'}).click();
 await expect(page.locator('tbody tr',{hasText:'Иванов Иван'})).toBeVisible();
 await page.getByLabel('Вид').selectOption('team');await page.getByLabel('Имя',{exact:true}).fill('Группа серверов');await page.getByLabel('Контакт').fill('srv@example.test');await page.locator('.org-form').getByRole('button',{name:'Добавить'}).click();
 await expect(page.locator('tbody tr',{hasText:'Группа серверов'})).toBeVisible();await page.getByLabel('Команда',{exact:true}).selectOption({label:'Группа серверов'});await page.getByLabel('Человек',{exact:true}).selectOption({label:'Иванов Иван'});await page.getByRole('button',{name:'Включить'}).click();
 await expect(page.locator('tbody tr',{hasText:'Группа серверов'})).toContainText('Команда (1)');await shot('11-org');
 await page.getByRole('button',{name:/Мои задачи/}).click();await page.getByRole('tab',{name:'Не распределено'}).click();await expect(page.locator('tbody tr').first()).toBeVisible();
 const rows=page.locator('tbody tr input[type=checkbox]');await rows.nth(0).check();await rows.nth(1).check();await page.getByLabel('Назначить на').selectOption({label:'Иванов Иван'});await page.getByRole('button',{name:'Назначить выбранным'}).click();
 await expect(page.locator('.notice')).toContainText('Назначено: 2');await page.getByRole('tab',{name:'На мне'}).click();await expect(page.locator('tbody tr')).toHaveCount(2);await shot('12-worklist-mine');
 await page.locator('tbody .asset-link').first().click();await card.getByRole('tab',{name:'Ответственность',exact:true}).click();await expect(card).toContainText('Иванов Иван');await shot('13-card-owners',false);await page.getByRole('button',{name:'Закрыть карточку'}).click();
 // C29: полнотекстовый поиск (если демо запущено с SURVEYSCAN_SEARCH_BIN — режим fulltext)
 await page.getByRole('button',{name:/Поиск\s*00/}).click();await page.getByLabel('Запрос').fill('openssl');await page.getByRole('button',{name:'Найти',exact:true}).click();await expect(page.locator('.search-hit').first()).toBeVisible();await shot('14-search');
 // C31: синхронизация оргструктуры из каталога (демо — мок OpenLDAP, не AD) и обмен CSV
 await page.getByRole('button',{name:/Оргструктура/}).click();
 await page.getByRole('tab',{name:'Каталог AD/LDAP'}).click();await page.locator('.dir-strip, .empty').first().waitFor();
 if(process.env.SURVEYSCAN_TEST_LDAP_URL){ // C31.05: подключение к каталогу из Web (демо — мок OpenLDAP, не AD)
  const fs=await import('node:fs');await page.getByRole('button',{name:'Подключить каталог'}).click();
  await page.getByLabel('Тип каталога').selectOption('openldap');await page.getByLabel('Адрес контроллера').fill(process.env.SURVEYSCAN_TEST_LDAP_URL);
  await page.getByLabel('Base DN').fill(process.env.SURVEYSCAN_TEST_LDAP_BASE_DN);await page.getByLabel('Bind DN').fill(process.env.SURVEYSCAN_TEST_LDAP_BIND_DN);
  await page.getByLabel('Пароль учётки').fill(fs.readFileSync(process.env.SURVEYSCAN_TEST_LDAP_PASSWORD_FILE,'utf8').trim());
  await page.getByLabel('Фильтр групп').fill('(&(objectClass=groupOfNames)(cn=Linux Admins))');await page.getByLabel('Сертификат CA').fill(fs.readFileSync(process.env.SURVEYSCAN_TEST_LDAP_CA_FILE,'utf8'));
  await page.getByRole('button',{name:'Проверить подключение'}).click();await expect(page.locator('.directory-form')).toContainText('Подключение работает');await shot('15a-ad-settings');
  await page.getByRole('button',{name:'Сохранить'}).click();await expect(page.locator('.dir-strip')).toBeVisible();
  await page.getByRole('button',{name:'Синхронизировать сейчас'}).click();await expect(page.locator('.dir-strip')).not.toContainText('не было');await page.getByRole('tab',{name:'Сотрудники и команды'}).click();
  await expect(page.locator('tbody tr',{hasText:'Мария Петрова'})).toContainText('AD');await shot('15-org-ad')}
 // C31.03: подписка на уведомления (получатель в демо не запущен — видны неудачные попытки и паузы)
 await page.getByRole('button',{name:/Уведомления/}).click();
 await expect(page.getByRole('heading',{name:/Подписки/})).toBeVisible();if(await page.getByRole('button',{name:'Включить уведомления'}).isVisible()){await page.getByRole('button',{name:'Включить уведомления'}).click();await expect(page.getByLabel('Адрес получателя')).toBeVisible()}
 if(await page.getByLabel('Адрес получателя').isVisible()){await page.getByLabel('Адрес получателя').fill('http://127.0.0.1:9/hook');await page.getByRole('button',{name:'Подписать'}).click();await expect(page.locator('.secret')).toBeVisible();await shot('18-webhook-secret');await page.getByRole('button',{name:'Сохранил'}).click()}
 await page.getByRole('button',{name:/Реестр активов/}).click();await expect(page.locator('.csv-panel')).toBeVisible();
 const [download]=await Promise.all([page.waitForEvent('download'),page.getByRole('link',{name:/Выгрузить CSV/}).click()]);
 const exported=await (await import('node:fs/promises')).readFile(await download.path(),'utf8');const lines=exported.split('\r\n');
 const head=lines[1].split(';'),row=lines[2].split(';');row[head.indexOf('display_name')]='Сервер из Excel';row[head.indexOf('criticality')]='high';
 const edited=[lines[0],lines[1],row.join(';')].join('\r\n')+'\r\n';
 await page.locator('.csv-panel input[type=file]').setInputFiles({name:'assets.csv',mimeType:'text/csv',buffer:Buffer.from(edited)});
 await page.getByRole('button',{name:'Проверить'}).click();await expect(page.locator('.csv-panel')).toContainText('применится 1');await shot('16-csv-check');
 await page.getByRole('button',{name:'Применить'}).click();await expect(page.locator('.csv-panel .notice')).toContainText('Применено строк: 1');await expect(page.locator('tbody')).toContainText('Сервер из Excel');await shot('17-csv-applied');
 await page.getByRole('button',{name:/Уведомления/}).click();await expect(page.getByRole('heading',{name:/Подписки/})).toBeVisible();if(await page.getByRole('button',{name:'Доставки'}).count()){await page.waitForTimeout(6000);await page.getByRole('button',{name:'Доставки'}).click();await expect(page.locator('tbody').nth(1)).toContainText('следующая попытка');await shot('19-webhook-deliveries')}
 if(errors.length)throw new Error('browser errors: '+errors.join('; '));
}finally{await browser.close()}
