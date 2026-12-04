# Макеты 22–26, версия 2 (чат 3b, 04.12): проще — один главный список на экран, без пояснительных текстов и
# лишних счётчиков; всплывающие окна допустимы; метки — только при наведении. Версия 1 — gen58v1.py.
# Меню — по проекту глоссария (decisions/glossary.md). Запуск: python3 gen58.py && node shot.js 2*.html
import pathlib
D = pathlib.Path(__file__).parent

def side(active):
    items = [("РЕЕСТР", [("Состояние", ""), ("Системы", "486"), ("Компоненты", "3 912"), ("Хосты", "1,02 млн"), ("Схема сети", ""), ("Сверка", "214")]),
             ("СБОР ДАННЫХ", [("Площадки", "6"), ("Обнаружение", "312"), ("Источники", ""), ("Автономный аудит", "")]),
             ("РАБОТА", [("Тревоги", "7"), ("Мои задачи", "17"), ("Обращения", "96"), ("Склад", "")]),
             ("АДМИНИСТРИРОВАНИЕ", [("Оргструктура", ""), ("Мониторинг", ""), ("Метки", ""), ("Интеграции", "")])]
    h = '<aside class="side"><div class="brand"><i>т</i>такт <small>каталог</small></div>'
    for g, its in items:
        h += f'<div class="grp">{g}</div>'
        for n, c in its:
            h += f'<div class="nav{" on" if n == active else ""}">{n}<b>{c}</b></div>'
    return h + '<div class="foot">Сбор идёт · 6 площадок</div></aside>'

def top(crumb):
    return f'<div class="top"><div class="crumb">{crumb}</div><div class="search">Поиск: система, компонент, хост, IP, ПО <kbd>Ctrl K</kbd></div><div class="ava">АИ</div></div>'

EXTRA = '''<style>
.cb{display:inline-block;width:13px;height:13px;border:1.5px solid #AEB7C4;border-radius:3px;vertical-align:-2px;background:#fff}
.cb.on{background:var(--blue);border-color:var(--blue);box-shadow:inset 0 0 0 2px #fff}
.inp{border:1px solid var(--line);border-radius:6px;padding:7px 10px;background:#fff;color:var(--muted)}
.pop{position:absolute;background:#fff;border:1px solid var(--line);border-radius:8px;box-shadow:0 8px 24px rgba(15,26,43,.16);padding:12px 14px;display:flex;flex-direction:column;gap:9px;z-index:4}
.tip{position:absolute;background:var(--navy);color:#fff;border-radius:6px;padding:6px 9px;font-size:12px;z-index:4;box-shadow:0 4px 12px rgba(0,0,0,.2);display:flex;gap:5px;align-items:center}
.tip .tag{font-size:11px;padding:1px 7px}
.page{padding:16px 20px;display:flex;flex-direction:column;gap:12px;flex:1;min-height:0}
.ph{display:flex;align-items:center;gap:10px}
.ph h1{font-family:Manrope;font-size:21px;font-weight:700}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:#fff}
.seg span{padding:6px 11px;font-size:12.5px;color:var(--text-2);border-right:1px solid var(--line);white-space:nowrap}.seg span:last-child{border-right:0}
.seg .on{background:#EEF5FB;color:var(--blue);font-weight:600}
.srt{color:#B8C0CC;font-size:10px}.srt.on{color:var(--magenta)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.kvl{display:grid;grid-template-columns:120px 1fr;gap:7px 12px;padding:11px 14px;font-size:13px}.kvl dt{color:var(--muted)}
tr.sub td{background:#FBFCFD}
</style>'''

def page(name, active, inner):
    (D / name).write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css">{EXTRA}</head><body>{side(active)}<div class="main">{inner}</div></body></html>')

S = ' <span class="srt">⇅</span>'
SO = ' <span class="srt on">▼</span>'

def fline(views, chips, search):
    """Общая строка фильтров: быстрые представления · поиск · чипы · + Фильтр · сохранённые представления."""
    v = ('<span class="seg">' + "".join(f'<span class="{"on" if i == 0 else ""}">{x}</span>' for i, x in enumerate(views)) + '</span>') if views else ''
    c = "".join(f'<span class="chip">{x} ×</span>' for x in chips)
    return f'<div class="toolbar">{v}<span class="inp" style="width:260px">{search}</span>{c}<span class="chip d">+ Фильтр</span><span style="margin-left:auto" class="sel-in">Представление ▾</span></div>'

# 22 — «Обнаружение»
devs = [("on", "10.10.4.57", "msk1-app-0431", "Windows Server 2022", "ЦОД-1 · app-prod", "сегодня"),
        ("on", "10.10.4.58", "msk1-app-0432", "Windows Server 2022", "ЦОД-1 · app-prod", "сегодня"),
        ("on", "10.10.4.61", "—", "Linux", "ЦОД-1 · app-prod", "сегодня"),
        ("", "10.10.6.40", "pg-bill-03", "Linux", "ЦОД-1 · db-prod", "вчера"),
        ("", "10.10.9.88", "—", "нет данных", "ЦОД-1 · office", "сегодня"),
        ("", "10.10.9.90", "—", "принтер HP", "ЦОД-1 · office", "сегодня"),
        ("", "10.20.3.14", "spb-fs-01", "Windows Server 2019", "Офис СПб · spb-srv", "01.12"),
        ("", "10.20.3.17", "spb-app-02", "Linux", "Офис СПб · spb-srv", "01.12"),
        ("", "10.30.1.5", "kzn-dc-01", "Windows Server 2022", "Филиал Казань · srv", "30.11"),
        ("", "10.30.1.9", "—", "коммутатор", "Филиал Казань · mgmt", "30.11")]
dt = "".join(f'<tr class="{"sel" if c else ""}"><td><span class="cb {c}"></span></td><td class="mono">{ip}</td><td>{n if n != "—" else "<span class=muted>—</span>"}</td><td>{os_}</td><td class="t2">{seg}</td><td class="t2">{f}</td></tr>' for c, ip, n, os_, seg, f in devs)
inner22 = top('Сбор данных / <b>Обнаружение</b>') + '''<div class="page">
 <div class="ph"><h1>Обнаружение</h1><span style="margin-left:auto;width:240px" class="inp">Адрес, диапазон или подсеть</span><span class="btn">Сканировать</span><span class="btn p">Обнаружить всё</span></div>
 ''' + fline(["Не в учёте · 312", "Все · 1 284", "Пропали · 18"], ["Площадка: ЦОД-1"], "Адрес, имя, ОС") + '''
 <div class="toolbar" style="background:#E6F1F8;border:1px solid #CFE2EF;border-radius:6px;padding:6px 10px"><b style="font-size:12.5px">Выбрано 3</b><span class="btn s p">Взять в учёт</span><span class="btn s" style="border-color:var(--blue);color:var(--blue)">Привязать к системе</span><span class="btn s">Ещё ▾</span></div>
 <div class="card" style="overflow:hidden"><table><thead><tr><th style="width:30px"><span class="cb"></span></th><th>Адрес''' + S + '''</th><th>Имя''' + S + '''</th><th>ОС / устройство''' + S + '''</th><th>Площадка · сегмент''' + S + '''</th><th>Найдено''' + SO + '''</th></tr></thead><tbody>''' + dt + '''</tbody></table></div>
</div>
<div class="pop" style="left:445px;top:228px;width:380px">
 <b style="font-size:13.5px">Привязать 3 устройства</b>
 <div class="inp" style="color:var(--text)">1С:ERP ▾</div>
 <div style="display:flex;gap:8px"><div class="inp" style="color:var(--text);flex:1">прод ▾</div><div class="inp" style="color:var(--text);flex:1.7">Сервер приложений 1С ▾</div></div>
 <div style="display:flex;gap:8px;justify-content:flex-end"><span class="btn s">Отмена</span><span class="btn s p">Привязать</span></div></div>'''
page("22-obnaruzhenie.html", "Обнаружение", inner22)

# 23 — «Площадки»
R = 'style="text-align:right"'
inner23 = top('Сбор данных / <b>Площадки</b>') + '''<div class="page">
 <div class="ph"><h1>Площадки</h1><span style="margin-left:auto" class="btn p">+ Площадка</span></div>
 ''' + fline([], [], "Площадка, коллектор, сеть") + f'''
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Площадка / коллектор{S}</th><th>Сегменты</th><th {R}>Хостов{SO}</th><th {R}>Не в учёте{S}</th><th>Состояние</th><th style="width:40px"></th></tr></thead><tbody>
  <tr class="grp"><td>▾ ЦОД-1 · Москва</td><td style="font-weight:400">5</td><td class="mono" {R}><span style="font-weight:400">4 812</span></td><td class="mono" {R}><span style="font-weight:400;color:var(--magenta)">137</span></td><td style="font-weight:400"><span class="dot ok"></span>норма</td><td style="font-weight:400"><a>⋯</a></td></tr>
  <tr class="sub"><td style="padding-left:28px"><span class="dot ok"></span>col-msk1-01</td><td class="t2">app-prod · db-prod · mgmt</td><td class="mono" {R}>317</td><td class="mono" {R}>41</td><td class="t2">сегодня 02:00</td><td><a>⋯</a></td></tr>
  <tr class="sub"><td style="padding-left:28px"><span class="dot ok"></span>col-msk1-02</td><td class="t2">office · vdi</td><td class="mono" {R}>1 142</td><td class="mono" {R}>96</td><td class="t2">сегодня 02:00</td><td><a>⋯</a></td></tr>
  <tr class="sub"><td style="padding-left:28px;color:#9A7110">новая сеть 10.30.0.0/22</td><td class="t2">за маршрутизатором</td><td></td><td></td><td><a>Включить</a> · <a class="t2">Нет</a></td><td></td></tr>
  <tr><td>▸ ЦОД-2 · Москва</td><td>4</td><td class="mono" {R}>1 206</td><td class="mono" {R}>12</td><td><span class="dot ok"></span>норма</td><td><a>⋯</a></td></tr>
  <tr><td>▸ Офис СПб</td><td>3</td><td class="mono" {R}>642</td><td class="mono" {R}>57</td><td><span class="dot ba"></span>коллектор не на связи</td><td><a>⋯</a></td></tr>
  <tr><td>▸ Филиал Казань</td><td>2</td><td class="mono" {R}>318</td><td class="mono" {R}>9</td><td><span class="dot wa"></span>внимание</td><td><a>⋯</a></td></tr>
  <tr><td>▸ Склад Подольск</td><td>1</td><td class="mono" {R}>57</td><td class="mono" {R}>0</td><td><span class="dot ok"></span>норма</td><td><a>⋯</a></td></tr>
  <tr><td>▸ Офис Новосибирск</td><td class="muted">—</td><td class="mono" {R}>0</td><td></td><td><a>Установить коллектор</a></td><td><a>⋯</a></td></tr>
 </tbody></table></div>
</div>
<div class="pop" style="left:1370px;top:196px;width:200px;gap:2px;padding:6px 0;font-size:13px">
 <div style="padding:5px 14px">Сканировать площадку</div><div style="padding:5px 14px">Помещения и стойки</div><div style="padding:5px 14px">Переименовать</div><div style="padding:5px 14px">Установить коллектор</div><div style="padding:5px 14px;color:var(--magenta)">Удалить</div></div>'''
page("23-ploshchadki.html", "Площадки", inner23)

# 24 — карточка системы
inner24 = top('Реестр / Системы / <b>1С:ERP</b>') + f'''<div class="page">
 <div class="ph"><h1>1С:ERP</h1><span class="tag m">высокая</span><span class="tag y">внимание</span><span class="tag">метки · 3</span>
  <span class="acts"><span class="btn">Создать обращение</span><span class="btn p">Собрать</span></span></div>
 <div class="t2" style="font-size:13px;margin-top:-6px">Владелец — Финансовый департамент · ИТ — Группа приложений · ЦОД-1, ЦОД-2 · 96 хостов</div>
 <div class="tabs" style="border-bottom:1px solid var(--line)"><span class="on">Состав</span><span>Зависимости</span><span>История</span><span>Обращения · 3</span></div>
 <div class="toolbar"><span class="seg"><span class="on">Все среды</span><span>прод</span><span>тест</span><span>разр.</span></span><span class="inp" style="width:260px">Компонент, хост, IP</span><span class="chip d">+ Фильтр</span></div>
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Компонент / хост{S}</th><th>Среда</th><th>ОС{S}</th><th>IP</th><th>Данные{SO}</th></tr></thead><tbody>
  <tr class="grp"><td>▾ Сервер приложений 1С <span>· 34</span></td><td></td><td></td><td></td><td style="font-weight:400;color:var(--magenta)">5 устарели</td></tr>
  <tr><td style="padding-left:28px"><a>msk1-app-0412</a></td><td>прод</td><td>Windows Server 2022</td><td class="mono">10.10.4.12</td><td><span class="dot ba"></span>4 дн назад</td></tr>
  <tr><td style="padding-left:28px"><a>msk1-app-0413</a></td><td>прод</td><td>Windows Server 2022</td><td class="mono">10.10.4.13</td><td><span class="dot ba"></span>3 дн назад</td></tr>
  <tr><td style="padding-left:28px"><a>msk1-app-0414</a></td><td>прод</td><td>Windows Server 2022</td><td class="mono">10.10.4.14</td><td><span class="dot ok"></span>сегодня</td></tr>
  <tr><td style="padding-left:28px" class="muted" colspan="5">ещё 31</td></tr>
  <tr class="grp"><td>▸ СУБД (MS SQL, кластер) <span>· 7</span></td><td></td><td></td><td></td><td style="font-weight:400;color:#9A7110">2 без антивируса</td></tr>
  <tr class="grp"><td>▸ Терминальные серверы <span>· 46</span></td><td></td><td></td><td></td><td style="font-weight:400" class="t2">в порядке</td></tr>
  <tr class="grp"><td>▸ Балансировщики <span>· 2</span></td><td></td><td></td><td></td><td style="font-weight:400" class="t2">в порядке</td></tr>
  <tr class="grp"><td>▸ Хранилище (СХД) <span>· 7</span></td><td></td><td></td><td></td><td style="font-weight:400" class="t2">в порядке</td></tr>
 </tbody></table></div>
</div>
<div class="tip" style="left:470px;top:94px">Метки: <span class="tag b">КИИ</span><span class="tag">ПДн</span><span class="tag">финансы</span></div>'''
page("24-karta-sistemy-prostaya.html", "Системы", inner24)

# 25 — карточка хоста: на обзоре сразу главное — ОС, сеть, ПО, пользователи и группы
sw = [("1С:Предприятие 8.3", "8.3.24.1342"), ("Kaspersky Endpoint Security", "12.5.0.507"), ("Microsoft SQL Server Native Client", "11.4.7462"), ("7-Zip", "23.01"), ("Microsoft Edge", "131.0.2903"), ("Zabbix Agent 2", "6.4.12")]
swt = "".join(f'<tr><td>{a}</td><td class="t2 mono" style="text-align:right">{b}</td></tr>' for a, b in sw)
ug = [("Администраторы", "Administrator, CORP\\it-admins, svc-1c"), ("Удалённый рабочий стол", "CORP\\1c-users"), ("Пользователи", "CORP\\Domain Users")]
ugt = "".join(f'<tr><td>{a}</td><td class="t2" style="white-space:normal">{b}</td></tr>' for a, b in ug)
inner25 = top('Реестр / Системы / 1С:ERP / <b>msk1-app-0412</b>') + '''<div class="page">
 <div class="ph"><h1>msk1-app-0412</h1><span class="tag g">в сети</span><span class="tag m">данные устарели 4 дн</span>
  <span class="acts"><span class="btn">Обращение</span><span class="btn">На схеме</span><span class="btn p">Собрать</span></span></div>
 <div class="t2" style="font-size:13px;margin-top:-6px"><a>1С:ERP</a> › прод › <a>Сервер приложений 1С</a> · ЦОД-1, ВМ на <a>esx01</a> · Группа приложений</div>
 <div class="tabs" style="border-bottom:1px solid var(--line)"><span class="on">Обзор</span><span>ПО · 214</span><span>Пользователи</span><span>Сеть</span><span>Мониторинг</span><span>История</span></div>
 <div class="grid2">
  <div class="card"><h3>Система</h3><dl class="kvl"><dt>ОС</dt><dd>Windows Server 2022 Standard 21H2</dd><dt>Обновления</dt><dd>KB5044284 · 18.11</dd><dt>Оборудование</dt><dd>ВМ VMware · 8 vCPU · 32 ГБ</dd><dt>Домен</dt><dd>corp.local</dd><dt>Антивирус</dt><dd>Kaspersky 12.5</dd></dl></div>
  <div class="card"><h3>Сеть</h3><dl class="kvl"><dt>IP / MAC</dt><dd class="mono">10.10.4.12 · 00:50:56:8a:21:0c</dd><dt>Шлюз / DNS</dt><dd class="mono">10.10.4.1 · 10.10.1.10</dd><dt>Сегмент</dt><dd>app-prod</dd><dt>Открытые порты</dt><dd class="mono">135 445 1540 1541 3389 5985</dd></dl></div>
  <div class="card" style="overflow:hidden"><h3>ПО · 214<span class="r"><span class="inp" style="padding:3px 8px;font-size:12px">Поиск ПО</span></span></h3><table>''' + swt + '''</table></div>
  <div class="card" style="overflow:hidden"><h3>Пользователи и группы</h3><table>''' + ugt + '''<tr><td>Последний вход</td><td class="t2">CORP\\i.petrov · 03.12 09:14</td></tr></table></div>
 </div>
</div>
<div class="tip" style="left:458px;top:94px">Агент не на связи с 15.11 · <a style="color:#9FD3F5">проверить по WinRM</a></div>'''
page("25-karta-hosta-prostaya.html", "Хосты", inner25)

# 26 — общая строка фильтров с открытым «+ Фильтр»
rows = [("msk1-app-0412", "10.10.4.12", "1С:ERP", "ЦОД-1", "Windows Server 2022", "ba", "4 дн"),
        ("msk1-app-0413", "10.10.4.13", "1С:ERP", "ЦОД-1", "Windows Server 2022", "ba", "3 дн"),
        ("msk1-sql-21", "10.10.6.21", "1С:ERP", "ЦОД-1", "Windows Server 2019", "ok", "сегодня"),
        ("pg-bill-01", "10.10.6.31", "Биллинг", "ЦОД-1", "Astra Linux 1.7", "ok", "сегодня"),
        ("crm-app-03", "10.10.7.13", "CRM", "ЦОД-1", "RED OS 7.3", "ok", "сегодня"),
        ("vdi-0142", "10.10.12.42", "VDI", "ЦОД-1", "Windows 11", "wa", "вчера")]
rt = "".join(f'<tr><td><a>{a}</a></td><td class="mono">{b}</td><td>{c}</td><td>{d}</td><td>{e}</td><td><span class="dot {f}"></span>{g}</td></tr>' for a, b, c, d, e, f, g in rows)
fields = ["Площадка", "Коллектор", "Сегмент", "Система", "Среда", "Компонент", "ОС", "ПО", "Состояние", "Актуальность", "Источник", "Ответственный", "Метки", "Найден", "Последний сбор"]
inner26 = top('Реестр / <b>Хосты</b>') + '''<div class="page">
 <div class="ph"><h1>Хосты</h1><span class="muted" style="font-size:13px">1,02 млн</span></div>
 ''' + fline(["Все", "Устарели", "Вне систем"], ["Площадка: ЦОД-1", "ОС: Windows"], "Имя, IP, MAC, ПО") + '''
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Хост''' + S + '''</th><th>IP''' + S + '''</th><th>Система''' + S + '''</th><th>Площадка''' + S + '''</th><th>ОС''' + S + '''</th><th>Данные''' + SO + '''</th></tr></thead><tbody>''' + rt + '''</tbody></table></div>
</div>
<div class="pop" style="left:900px;top:150px;width:480px;flex-direction:row;gap:0;padding:0">
 <div style="width:170px;padding:8px 0;border-right:1px solid var(--line-2);font-size:13px">''' + "".join(f'<div style="padding:4px 14px{";background:#EEF5FB;color:var(--blue);font-weight:600" if f == "ПО" else ""}">{f}</div>' for f in fields) + '''</div>
 <div style="flex:1;padding:12px 14px;display:flex;flex-direction:column;gap:8px;font-size:13px"><div class="inp">Kaspersky</div>
  <div><span class="cb on"></span> Kaspersky Endpoint 12.5 <span class="muted">· 412 806</span></div><div><span class="cb"></span> Kaspersky Endpoint 12.6 <span class="muted">· 98 120</span></div><div><span class="cb"></span> нет <span class="muted">· 2 311</span></div>
  <div style="display:flex;gap:6px;justify-content:flex-end;margin-top:auto"><span class="btn s p">Применить</span></div></div></div>'''
page("26-panel-filtrov.html", "Хосты", inner26)
