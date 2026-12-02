import pathlib
D = pathlib.Path(__file__).parent

def side(active):
    items = [("РЕЕСТР", [("Системы", "486"), ("Компоненты", "3 912"), ("Хосты", "1,02 млн"), ("Схема сети", ""), ("Разбор конфликтов", "214")]),
             ("СБОР", [("Источники", ""), ("Обследования сети", ""), ("Portable-аудит", "")]),
             ("РАБОТА", [("Мои задачи", "17"), ("Обращения", "96"), ("Склад", "")]),
             ("АДМИНИСТРИРОВАНИЕ", [("Оргструктура", ""), ("Уведомления", "")])]
    h = '<aside class="side"><div class="brand"><i>т</i>такт <small>каталог</small></div>'
    for g, its in items:
        h += f'<div class="grp">{g}</div>'
        for n, c in its:
            h += f'<div class="nav{" on" if n == active else ""}">{n}<b>{c}</b></div>'
    return h + '<div class="foot">Сбор идёт · 6 площадок</div></aside>'

def top(crumb):
    return f'<div class="top"><div class="crumb">{crumb}</div><div class="search">Поиск: система, компонент, хост, IP, ПО <kbd>Ctrl K</kbd></div><div class="ava">АИ</div></div>'

def page(name, active, inner):
    (D / name).write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css"></head><body>{side(active)}<div class="main">{inner}</div></body></html>')

# 13 — «Системы»: платформы как системы (без отдельного раздела)
srows = [
 ("g","Финансы","38 систем"),
 ("s","1С:ERP","высокая","m","Финансовый департамент","96","88","wa","5 устарели · 2 без АВ"),
 ("s","Биллинг","высокая","m","Коммерческий департамент","57","96","ok","1 конфликт IP"),
 ("s","Казначейство","высокая","m","Казначейство","24","100","ok","—"),
 ("g","Клиентский сервис","52 системы"),
 ("s","CRM","высокая","m","Коммерческий департамент","64","92","wa","2 неполные данные"),
 ("s","Портал клиентов","высокая","m","Цифровые каналы","138","99","ok","—"),
 ("g","Инфраструктура","61 система"),
 ("s sel","Виртуализация · vCenter vc01","высокая","m","ИТ-инфраструктура","3","100","ok",'<span style="color:var(--magenta)">37 ВМ не обсл.</span> · 1 удалена'),
 ("s","Виртуализация · zVirt engine","средняя","y","ИТ-инфраструктура","2","100","wa",'неполный снимок · 4 ВМ'),
 ("s","Виртуализация · KVM mvp","низкая","","ИТ-инфраструктура","1","100","ok",'1 ВМ не обсл.'),
 ("s","Active Directory","высокая","m","ИТ-инфраструктура","4","100","ok",'46 ПК домена не в реестре'),
 ("s","Резервное копирование","средняя","y","ИТ-инфраструктура","22","78","ba","12 устарели"),
 ("s","Почта","средняя","y","ИТ-инфраструктура","9","100","ok","—"),
 ("g","Рабочие места","12 систем"),
 ("s","ПК сотрудников — Москва","низкая","","ИТ-поддержка","48 211","97","ok","612 без АВ"),
]
st=""
for r in srows:
    if r[0]=="g":
        st+=f'<tr class="grp"><td colspan="6">▾ {r[1]} <span>{r[2]}</span></td></tr>'; continue
    cls,name,crit,cc,own,hosts,pct,col,prob=r
    auto = ' <span class="tag b" style="font-size:11px;padding:1px 7px">платформа</span>' if name.startswith(("Виртуализация","Active")) else ''
    colv={"ok":"var(--ok)","wa":"var(--warn)","ba":"var(--bad)"}[col]
    st+=f'<tr class="{cls.replace("s","",1).strip()}"><td><b style="font-weight:600">{name}</b>{auto}</td><td><span class="tag {cc}">{crit}</span></td><td>{own}</td><td class="mono" style="text-align:right">{hosts}</td><td><span class="bar"><i style="width:{pct}%;background:{colv}"></i></span> <span class="mono">{pct}%</span></td><td class="wrap" style="color:{"var(--magenta)" if prob!="—" else "var(--muted)"}">{prob}</td></tr>'
inner13 = top('Реестр / <b>Системы</b>') + """
<div class="kpis"><div class="kpi"><b>490</b>систем</div><div class="kpi"><b>42</b>критичных</div><div class="kpi m on"><b>38</b>с проблемами</div><div class="kpi"><b>4</b>из платформ</div><div class="kpi m"><b>42</b>ВМ не обследованы</div><div class="kpi w"><b>46</b>компьютеров AD не в реестре</div></div>
<div class="body"><div class="content">
 <div class="toolbar"><span class="sel-in">Представление: Все системы ▾</span><span class="chip">Критичность: высокая, средняя ×</span><span class="chip d">+ Фильтр</span><span style="margin-left:auto" class="sel-in">Группировать: направление ▾</span><span class="btn">Колонки</span></div>
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Система</th><th>Критичность</th><th>Владелец</th><th style="text-align:right;width:70px">Хостов</th><th>Данные актуальны</th><th style="width:230px">Проблемы</th></tr></thead><tbody>""" + st + """</tbody></table></div>
 <div class="note">Платформа (vCenter, zVirt, KVM, AD) после первого снимка становится системой с пометкой «платформа»: состав строится из снимка автоматически — ЦОД → кластер → хосты-гипервизоры (для AD — контроллеры домена). Владельца, критичность и среды задают как у обычной системы. Отдельного раздела «Платформы» нет; сверка («не обследованы», «удалены») — внутри системы платформы.</div>
</div>
<div class="side-r">
 <div class="t2" style="font-size:12px">Системы / Виртуализация · vCenter vc01 / состав</div>
 <div style="display:flex;align-items:center;gap:8px"><h2 style="font-family:Manrope;font-size:20px">Виртуализация · vc01</h2><span class="tag b">платформа</span></div>
 <div class="t2" style="font-size:12.5px">VMware vCenter 8.0 · снимок 12 мин назад · 3 хоста · 142 ВМ · <a class="u">Карточка системы →</a></div>
 <div class="toolbar"><span class="sel-in" style="flex:1;color:var(--muted);font-weight:400">Фильтр: хост, ВМ, IP</span><span class="sel-in">Только проблемы ▾</span></div>
 <table style="font-size:12.5px"><tbody>
  <tr class="grp"><td>▾ ЦОД Москва · кластер Prod</td><td style="text-align:right;font-weight:400" class="t2">3 хоста · 142 ВМ</td></tr>
  <tr><td style="padding-left:22px"><span class="dot ok"></span>esx01 · гипервизор</td><td style="text-align:right" class="t2">48 ВМ · 3 не обсл.</td></tr>
  <tr><td style="padding-left:22px"><span class="dot wa"></span>esx02 · гипервизор</td><td style="text-align:right;color:#B7860F">обслуживание · 0 ВМ</td></tr>
  <tr><td style="padding-left:22px"><span class="dot ok"></span>esx03 · гипервизор</td><td style="text-align:right" class="t2">94 ВМ · 34 не обсл.</td></tr>
  <tr class="grp"><td>▾ Не обследованы · 37 ВМ</td><td style="text-align:right;font-weight:400;color:var(--magenta)">нет в реестре</td></tr>
  <tr class="sel"><td style="padding-left:22px">crm-db-02 <span class="muted">· 10.10.6.32 · на esx01</span></td><td style="text-align:right"><a>Собирать…</a></td></tr>
  <tr><td style="padding-left:22px">vdi-gold-03 <span class="muted">· на esx03</span></td><td style="text-align:right"><a>Собирать…</a></td></tr>
  <tr><td style="padding-left:22px" class="muted" colspan="2">ещё 35 · <a>Собирать все по правилу…</a></td></tr>
  <tr class="grp"><td>▸ Удалены из платформы · 1</td><td style="text-align:right;font-weight:400" class="t2">old-bill-01 · 28.11</td></tr>
  <tr class="grp"><td>▸ ВМ по системам</td><td style="text-align:right;font-weight:400" class="t2">1С:ERP 91 · Биллинг 12 · CRM 8 …</td></tr>
  <tr class="grp"><td>▸ От неё зависят</td><td style="text-align:right;font-weight:400" class="t2">1С:ERP, Биллинг, CRM <a>+6</a></td></tr>
 </tbody></table>
 <div class="note"><b>crm-db-02</b>: ВМ есть в vCenter, хоста в реестре нет. «Собирать…» — создать цель SSH/WinRM по адресу из платформы; «Сопоставить…» — указать существующий хост; «Не учитывать» — скрыть (шаблоны, тестовые).</div>
</div></div>"""
page("13-sistemy-platformy.html", "Системы", inner13)

# 14 — карточка хоста-гипервизора
vms = [("1c-app-01", "msk1-app-0412", "1С:ERP · Сервер приложений", "ok", "включена", "8 vCPU · 32 ГБ"),
       ("1c-app-02", "msk1-app-0413", "1С:ERP · Сервер приложений", "ok", "включена", "8 vCPU · 32 ГБ"),
       ("crm-db-02", None, None, "ok", "включена", "4 vCPU · 16 ГБ"),
       ("sql-21", "msk1-sql-21", "1С:ERP · СУБД (MS SQL)", "ok", "включена", "16 vCPU · 64 ГБ"),
       ("bill-app-07", "bill-app-07", "Биллинг · Приложение", "ok", "включена", "4 vCPU · 8 ГБ"),
       ("tmpl-astra-17", None, "шаблон", "gr", "выключена", "2 vCPU · 4 ГБ")]
vt = ""
for n, host, comp, dot, st, res in vms:
    reg = f'<a>{host}</a>' if host else ('<span class="muted">шаблон</span>' if comp == "шаблон" else '<span style="color:var(--magenta)">не обследована</span>')
    c = comp if comp and comp != "шаблон" else '<span class="muted">—</span>'
    vt += f'<tr><td><b style="font-weight:500">{n}</b></td><td><span class="dot {dot}"></span>{st}</td><td class="t2">{res}</td><td>{reg}</td><td>{c}</td></tr>'
inner14 = top('Реестр / Системы / Виртуализация · vc01 / Prod / <b>esx01</b>') + '''
<div class="hdr"><div class="path">Хост · <a>Виртуализация · vc01</a> / прод / <a>Кластер Prod</a></div>
 <h1>esx01.corp.local <span class="tag b">гипервизор VMware ESXi · 48 ВМ</span><span class="tag g">в сети</span><span class="tag">11/12 разделов</span><span class="acts"><span class="btn">Создать обращение</span><span class="btn">Открыть на схеме</span><span class="btn p">Собрать сейчас</span></span></h1>
 <div class="facts"><div><small>ОС</small>VMware ESXi 8.0.2 (22380479)</div><div><small>IP / MAC</small>10.10.1.11 · 3c:ec:ef:10:22:01</div><div><small>Платформа</small><a>vCenter vc01</a> · ЦОД Москва</div><div><small>Площадка</small>ЦОД-1 · стойка A04</div><div><small>Оборудование</small>Dell R750 · 2×32 ядра · 768 ГБ</div><div><small>Ответственный</small>ИТ-инфраструктура</div></div>
 <div class="tabs"><span class="on">Обзор</span><span>ВМ · 48</span><span>Разделы · 12</span><span>Сеть</span><span>Хранилища · 4</span><span>История</span><span>Источники · 2</span><span>Обращения · 0</span></div></div>
<div class="body"><div class="content">
 <div class="card"><h3>Роль в виртуализации <span class="tag b">гипервизор</span><span class="r">из vCenter vc01 · снимок 12 мин назад</span></h3>
  <div style="display:grid;grid-template-columns:repeat(5,1fr);padding:12px 14px;gap:10px">
   <div><div class="muted" style="font-size:11.5px">Кластер</div><a>Prod</a> · 3 хоста</div>
   <div><div class="muted" style="font-size:11.5px">ВМ</div><b>48</b> · 46 включены · 2 выключены</div>
   <div><div class="muted" style="font-size:11.5px">Не обследованы</div><a style="color:var(--magenta)">3 ВМ</a></div>
   <div><div class="muted" style="font-size:11.5px">Системы на хосте</div>1С:ERP, Биллинг, CRM <a>+4</a></div>
   <div><div class="muted" style="font-size:11.5px">Хранилища</div>ds-prod-01…04 · 61 % занято</div></div></div>
 <div class="card" style="overflow:hidden"><h3>ВМ на этом хосте<span class="r">показаны 6 из 48 · <a>все ВМ →</a></span></h3><table><thead><tr><th>ВМ</th><th>Питание</th><th>Ресурсы</th><th>Хост в реестре</th><th>Система · компонент</th></tr></thead><tbody>''' + vt + '''</tbody></table></div>
</div>
<div class="side-r">
 <div class="card"><h3>Риски размещения</h3><div style="padding:10px 14px;display:flex;flex-direction:column;gap:8px;font-size:12.5px">
  <div><span class="dot ba"></span>Оба сервера приложений <b>1С:ERP</b> работают на этом хосте — отказ esx01 остановит компонент</div>
  <div><span class="dot wa"></span>3 ВМ не обследованы — нет данных об ОС и ПО</div></div></div>
 <div class="card"><h3>Источники</h3><table><tr><td><span class="tag">P</span> vCenter vc01 (снимок платформы)</td><td class="t2">12 мин</td></tr><tr><td><span class="tag">D</span> Обследование сети ЦОД-1</td><td class="t2">02:00</td></tr></table></div>
 <div class="card"><h3>История</h3><table><tr><td class="t2">28.11 03:10</td><td>ВМ crm-db-02 перенесена сюда с esx02</td></tr><tr><td class="t2">27.11 22:00</td><td>обновление ESXi 8.0.1 → 8.0.2</td></tr><tr><td class="t2">20.11 09:12</td><td>новая ВМ bill-app-07</td></tr></table></div>
</div></div>'''
page("14-karta-gipervizora.html", "Хосты", inner14)

# 15 — карточка ВМ и «Системы»
inner15 = top('Реестр / Системы / 1С:ERP / Прод / Сервер приложений 1С / <b>msk1-app-0412</b>') + '''
<div class="hdr"><div class="path">Хост · <a>1С:ERP</a> / прод / <a>Сервер приложений 1С</a></div>
 <h1>msk1-app-0412 <span class="tag b">ВМ VMware · на esx01</span><span class="tag g">в сети</span><span class="tag">12/12 разделов</span><span class="acts"><span class="btn">Создать обращение</span><span class="btn">Открыть на схеме</span><span class="btn p">Собрать сейчас</span></span></h1>
 <div class="facts"><div><small>ОС</small>Windows Server 2022 21H2</div><div><small>IP / MAC</small>10.10.4.12 · 00:50:56:8a:21:0c</div><div><small>Работает на</small><a>esx01</a> · кластер <a>Prod</a> (vc01)</div><div><small>Площадка</small>ЦОД-1 · через esx01 (A04)</div><div><small>Ресурсы ВМ</small>8 vCPU · 32 ГБ · 2 диска</div><div><small>Ответственный</small>Группа приложений</div></div>
 <div class="tabs"><span class="on">Обзор</span><span>Разделы · 12</span><span>ПО · 214</span><span>Сеть</span><span>Пользователи</span><span>История</span><span>Источники · 3</span><span>Обращения · 1</span></div></div>
<div class="body"><div class="content">
 <div class="card"><h3>Платформа<span class="r">vCenter vc01 · снимок 12 мин назад</span></h3>
  <div style="display:grid;grid-template-columns:repeat(4,1fr);padding:12px 14px;gap:10px">
   <div><div class="muted" style="font-size:11.5px">ВМ в платформе</div>1c-app-01 · включена</div>
   <div><div class="muted" style="font-size:11.5px">Гипервизор</div><a>esx01.corp.local</a> · ESXi 8.0.2</div>
   <div><div class="muted" style="font-size:11.5px">Хранилище / сеть</div>ds-prod-02 · VLAN 104 app</div>
   <div><div class="muted" style="font-size:11.5px">Сопоставлено</div>по BIOS UUID · с 14.10</div></div></div>
 <div class="card"><h3>Компонент «Сервер приложений 1С» — где работают хосты</h3>
  <table><thead><tr><th>Хост</th><th>Гипервизор</th><th>Кластер</th><th>Состояние</th></tr></thead><tbody>
  <tr class="sel"><td><b style="font-weight:500">msk1-app-0412</b> <span class="muted">(этот)</span></td><td><a>esx01</a></td><td>Prod</td><td><span class="dot ok"></span>актуален</td></tr>
  <tr><td>msk1-app-0413</td><td><a>esx01</a></td><td>Prod</td><td><span class="dot ok"></span>актуален</td></tr>
  <tr><td>msk1-app-0417</td><td><a>esx03</a></td><td>Prod</td><td><span class="dot ba"></span>устарел 2 дн</td></tr>
  <tr><td colspan="4" class="muted">ещё 21 хост: esx02 — 8, esx03 — 13</td></tr></tbody></table>
  <div class="note" style="margin:10px 14px 12px"><span class="dot ba"></span>2 из 3 серверов приложений в проде — на одном гипервизоре esx01. Правило анти-affinity в vCenter не задано.</div></div>
</div>
<div class="side-r">
 <div class="t2" style="font-size:12px">Системы / 1С:ERP / состав</div>
 <div style="display:flex;align-items:center;gap:8px"><h2 style="font-family:Manrope;font-size:20px">1С:ERP</h2><span class="tag m">высокая</span></div>
 <div class="t2" style="font-size:12.5px">96 хостов · 2 площадки · <b>91 ВМ</b> на 5 гипервизорах (vc01, zVirt) · 5 физических</div>
 <table style="font-size:12.5px"><tbody>
  <tr class="grp"><td>▾ Прод</td><td style="text-align:right;color:var(--magenta);font-weight:400">72 хоста · 5 проблем</td></tr>
  <tr><td style="padding-left:22px">▾ Сервер приложений 1С</td><td style="text-align:right;color:var(--magenta)">24 · 3 устарели</td></tr>
  <tr class="sel"><td style="padding-left:36px"><span class="dot ok"></span>msk1-app-0412 <span class="muted">· ВМ на esx01</span></td><td style="text-align:right" class="t2">ок</td></tr>
  <tr><td style="padding-left:36px"><span class="dot ok"></span>msk1-app-0413 <span class="muted">· ВМ на esx01</span></td><td style="text-align:right" class="t2">ок</td></tr>
  <tr><td style="padding-left:36px"><span class="dot ba"></span>msk1-app-0417 <span class="muted">· ВМ на esx03</span></td><td style="text-align:right;color:var(--magenta)">устарело 2 дн</td></tr>
  <tr><td style="padding-left:22px">▾ СУБД (MS SQL, кластер)</td><td style="text-align:right;color:#B7860F">4 · 2 без антивируса</td></tr>
  <tr><td style="padding-left:36px"><span class="dot wa"></span>msk1-sql-21 <span class="muted">· ВМ на esx01</span></td><td style="text-align:right;color:#B7860F">нет антивируса</td></tr>
  <tr><td style="padding-left:36px"><span class="dot wa"></span>msk1-sql-22 <span class="muted">· физический</span></td><td style="text-align:right;color:#B7860F">нет антивируса</td></tr>
  <tr class="grp"><td>▸ Платформа</td><td style="text-align:right;font-weight:400" class="t2">vc01: esx01–03 · zVirt: kvm01</td></tr>
  <tr class="grp"><td>▸ Зависит от</td><td style="text-align:right;font-weight:400" class="t2">AD, Почта, Виртуализация</td></tr>
 </tbody></table>
 <div class="note">В «Системах» у хоста — пометка «ВМ на &lt;гипервизор&gt;» или «физический»; строка «Платформа» — гипервизоры системы. Система «Виртуализация» (хосты ESXi/KVM) появляется в «Зависит от» автоматически.</div>
</div></div>'''
page("15-karta-vm-i-sistemy.html", "Системы", inner15)
print("ok")
