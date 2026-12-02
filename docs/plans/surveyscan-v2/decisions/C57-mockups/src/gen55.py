import math, random, pathlib, importlib.util
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g", D / "gen.py"); g = importlib.util.module_from_spec(spec)
import builtins
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(g); builtins.print = _p
top, page = g.top, g.page

def side(active):
    items = [("РЕЕСТР", [("Здоровье", ""), ("Системы", "486"), ("Компоненты", "3 912"), ("Хосты", "1,02 млн"), ("Схема сети", "")]),
             ("СБОР", [("Источники", ""), ("Обследования сети", ""), ("Portable-аудит", "")]),
             ("РАБОТА", [("Тревоги", "7"), ("Мои задачи", "17"), ("Обращения", "96"), ("Склад", "")]),
             ("АДМИНИСТРИРОВАНИЕ", [("Оргструктура", ""), ("Мониторинг", ""), ("Метки", ""), ("Уведомления", "")])]
    h = '<aside class="side"><div class="brand"><i>т</i>такт <small>каталог</small></div>'
    for gname, its in items:
        h += f'<div class="grp">{gname}</div>'
        for n, c in its:
            h += f'<div class="nav{" on" if n == active else ""}">{n}<b>{c}</b></div>'
    return h + '<div class="foot">Сбор идёт · 6 площадок</div></aside>'

def page55(name, active, inner):
    (D / name).write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css"></head><body>{side(active)}<div class="main">{inner}</div></body></html>')

def chart(series, w=520, h=120, thr=None, ymax=100, colors=("#1E7BB0", "#D6157A", "#1E9E62"), labels=("00:00", "06:00", "12:00", "18:00", "сейчас")):
    svg = f'<svg class="ch" viewBox="0 0 {w} {h+22}" preserveAspectRatio="none" style="display:block">'
    for i in range(5):
        y = h - h * i / 4
        svg += f'<line x1="0" x2="{w}" y1="{y:.1f}" y2="{y:.1f}" stroke="#EEF1F5"/>'
    if thr is not None:
        y = h - h * thr / ymax
        svg += f'<line x1="0" x2="{w}" y1="{y:.1f}" y2="{y:.1f}" stroke="#D6157A" stroke-dasharray="5 4" stroke-width="1.2"/><text x="4" y="{y-4:.1f}" font-size="11" fill="#D6157A">порог {thr} %</text>'
    for k, s in enumerate(series):
        pts = " ".join(f"{w*i/(len(s)-1):.1f},{h - h*v/ymax:.1f}" for i, v in enumerate(s))
        svg += f'<polyline points="{pts}" fill="none" stroke="{colors[k]}" stroke-width="1.6"/>'
    for i, l in enumerate(labels):
        x = w * i / (len(labels) - 1)
        anchor = "start" if i == 0 else "end" if i == len(labels) - 1 else "middle"
        svg += f'<text x="{x:.1f}" y="{h+16}" font-size="11" fill="#8792A2" text-anchor="{anchor}">{l}</text>'
    return svg + '</svg>'

random.seed(7)
def ser(base, amp, n=96, spike=None):
    out = []
    for i in range(n):
        v = base + amp * math.sin(i / 9) + random.uniform(-4, 4)
        if spike and spike[0] <= i <= spike[1]:
            v = spike[2] + random.uniform(-3, 3)
        out.append(max(1, min(99, v)))
    return out

cpu = ser(38, 12, spike=(80, 95, 96))
mem = ser(64, 3)
disk_c = [80 + i * 0.14 for i in range(96)]
disk_d = [41 + i * 0.02 for i in range(96)]
net_in = ser(22, 10); net_out = ser(12, 6)

hdr = '''<div class="hdr"><div class="path">Хост · <a>1С:ERP</a> / прод / <a>Сервер приложений 1С</a></div>
 <h1>msk1-app-0412 <span class="tag b">ВМ VMware · на esx01</span><span class="tag m">CPU 97 % · 25 мин</span><span class="tag">12/12 разделов</span><span class="acts"><span class="btn">Создать обращение</span><span class="btn">Открыть на схеме</span><span class="btn p">Собрать сейчас</span></span></h1>
 <div class="facts"><div><small>ОС</small>Windows Server 2022 21H2</div><div><small>IP / MAC</small>10.10.4.12 · 00:50:56:8a:21:0c</div><div><small>Работает на</small><a>esx01</a> · кластер <a>Prod</a></div><div><small>Размещение</small>ЦОД-1 · стойка A04 (через esx01)</div><div><small>Ресурсы ВМ</small>8 vCPU · 32 ГБ · 2 диска</div><div><small>Ответственный</small>Группа приложений</div></div>
 <div class="tabs"><span>Обзор</span><span class="on">Мониторинг</span><span>Разделы · 12</span><span>ПО · 214</span><span>Сеть</span><span>История</span><span>Источники · 3</span><span>Обращения · 1</span></div></div>'''

def panel(title, now, sub, svg, legend=""):
    return f'<div class="card"><h3>{title}<span class="r">{sub}</span></h3><div style="padding:8px 14px 10px"><div style="display:flex;align-items:baseline;gap:10px;margin-bottom:4px"><b style="font-family:Manrope;font-size:22px">{now}</b><span class="t2" style="font-size:12px">{legend}</span></div>{svg}</div></div>'

grid = '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' + \
    panel('CPU, загрузка', '<span style="color:var(--magenta)">97 %</span>', 'мин / сред / макс за 5 мин', chart([cpu], thr=90), 'выше порога 90 % уже 25 мин') + \
    panel('Память', '66 %', 'из 32 ГБ', chart([mem], thr=95), 'норма') + \
    panel('Диски, заполнение', '<span style="color:#B7860F">93 %</span>', 'по томам', chart([disk_c, disk_d], thr=95, colors=("#D9A21B", "#1E7BB0")), '<span style="color:#D9A21B">━</span> C: 93 % (−2 ГБ/сут, полон через ~4 дн) &nbsp; <span style="color:#1E7BB0">━</span> D: 43 %') + \
    panel('Сеть', '34 / 18 Мбит/с', 'вх / исх', chart([net_in, net_out], thr=None, colors=("#1E7BB0", "#8792A2")), '<span style="color:#1E7BB0">━</span> вх &nbsp; <span style="color:#8792A2">━</span> исх') + '</div>'

inner16 = top('Реестр / Системы / 1С:ERP / Прод / Сервер приложений 1С / <b>msk1-app-0412</b>') + hdr + '''
<div class="body"><div class="content">
 <div class="toolbar"><span class="sel-in">1 ч</span><span class="sel-in" style="background:#0F1A2B;color:#fff;border-color:#0F1A2B">24 ч</span><span class="sel-in">7 дн</span><span class="sel-in">30 дн</span><span class="sel-in">13 мес.</span><span class="muted" style="margin-left:10px;white-space:nowrap">точка 5 мин · агент TaktAgent 0.2 · пакет 40 с назад</span></div>
''' + grid + '''
</div>
<div class="side-r">
 <div class="card"><h3>Тревоги хоста<span class="r"><a>все →</a></span></h3><table>
  <tr><td><span class="dot ba"></span><b style="font-weight:500">CPU &gt; 90 % дольше 15 мин</b><div class="muted" style="font-size:11.5px">с 00:15 · инцидент <a>INC-1042</a> (авто, 1С:ERP критичная)</div></td><td class="t2">25 мин</td></tr>
  <tr><td><span class="dot wa"></span><b style="font-weight:500">Диск C: &gt; 90 %</b><div class="muted" style="font-size:11.5px">с 28.11 · подтверждена: Иванов А.</div></td><td class="t2">4 дн</td></tr></table></div>
 <div class="card"><h3>Службы из эталона<span class="r">компонент «Сервер приложений 1С»</span></h3><table>
  <tr><td><span class="dot ok"></span>1С:Предприятие 8.3 Server Agent</td><td class="t2">работает</td></tr>
  <tr><td><span class="dot ok"></span>Антивирус (Kaspersky Endpoint)</td><td class="t2">работает</td></tr>
  <tr><td><span class="dot ok"></span>Служба времени Windows</td><td class="t2">работает</td></tr></table></div>
 <div class="card"><h3>Доступность<span class="r">с collector ЦОД-1 · раз в 1 мин</span></h3><table>
  <tr><td>ping</td><td class="t2">1 мс · 100 % за 24 ч</td></tr><tr><td>TCP 1541 (кластер 1С)</td><td class="t2">открыт · 100 %</td></tr><tr><td>Время работы</td><td class="t2">41 дн</td></tr></table></div>
 <div class="note">Пороги: правила по умолчанию + переопределение на компонент/метку («Администрирование → Мониторинг»). Цвет хоста в «Здоровье» и «Системах» — из этих же правил.</div>
</div></div>'''
page55("16-monitoring-hosta.html", "Хосты", inner16)

# 17 — «Здоровье», ось «Инфраструктура» + стойка
tree = [
 (0, "ba", "помещение", "ЦОД-1 · машзал 2", "14 стоек · 412 хостов", "<span style='color:var(--magenta)'>красный: стойка A04 — БП 2 отказал</span>"),
 (1, "ba", "стойка", "A04", "42U · 11 устройств · 3 системы", "<span style='color:var(--magenta)'>красный: шасси R750 esx01 — БП 2</span>"),
 (2, "ba", "сервер", "esx01 · Dell R750 · U12–13", "гипервизор · 48 ВМ", "<span style='color:var(--magenta)'>Redfish: PSU 2 — нет питания</span>"),
 (2, "ok", "сервер", "esx02 · Dell R750 · U14–15", "гипервизор · обслуживание", "норма"),
 (2, "wa", "СХД", "Huawei OceanStor 5310 · U20–23", "4 пула · 61 % занято", "<span style='color:#B7860F'>жёлтый: диск 7 деградирован</span>"),
 (2, "ok", "ИБП", "APC SRT 6kVA · U1–4", "нагрузка 38 % · заряд 100 %", "норма"),
 (2, "ok", "коммутатор", "sw-a04-1 · U41", "48 портов", "норма"),
 (1, "ok", "стойка", "A05", "42U · 9 устройств", "норма"),
 (1, "wa", "стойка", "B02", "42U · 14 устройств", "<span style='color:#B7860F'>жёлтый: температура на входе 29 °C</span>"),
 (0, "ok", "помещение", "ЦОД-1 · машзал 1", "22 стойки · 690 хостов", "норма"),
 (0, "wa", "кластер", "vCenter vc01 · Prod", "3 гипервизора · 142 ВМ", "<span style='color:#B7860F'>жёлтый: esx02 в обслуживании, запас по памяти 18 %</span>"),
 (0, "ok", "СХД", "NetApp AFF A250", "2 пула · 48 % занято", "норма"),
]
tt = ""
for lvl, c, kind, name, info, why in tree:
    sel = ' class="sel"' if name.startswith("A04") else ""
    tt += f'<tr{sel}><td style="padding-left:{14+lvl*22}px"><span class="muted">{"−" if lvl<2 else ""}</span> <span class="dot {c}"></span><span class="muted" style="font-size:12px">{kind}</span></td><td><b style="font-weight:{600 if lvl<2 else 500}">{name}</b> <span class="muted">{info}</span></td><td class="wrap">{why}</td></tr>'
units = ""
rack = {1: ("ИБП APC SRT 6kVA", 4, "ok"), 12: ("esx01 · Dell R750", 2, "ba"), 14: ("esx02 · Dell R750", 2, "ok"), 20: ("СХД OceanStor 5310", 4, "wa"), 30: ("msk1-sql-22 · R650", 1, "wa"), 31: ("backup-01 · R740xd", 2, "ok"), 41: ("sw-a04-1", 1, "ok"), 42: ("патч-панель", 1, "gr")}
u = 42
colmap = {"ok": "#E5F5ED", "ba": "#FBE7F1", "wa": "#FBF3DC", "gr": "#EEF1F5"}
while u >= 1:
    start = None
    for s, (n, size, c) in rack.items():
        if s <= u < s + size:
            start = s; break
    if start is not None:
        n, size, c = rack[start]
        top_u = start + size - 1
        if u == top_u:
            units += f'<div style="display:flex;height:{size*13}px;border-bottom:1px solid #fff"><span style="width:22px;font-size:9px;color:#8792A2;text-align:right;padding-right:4px">{top_u}</span><div style="flex:1;background:{colmap[c]};border-left:3px solid {"#1E9E62" if c=="ok" else "#D6157A" if c=="ba" else "#D9A21B" if c=="wa" else "#B8C0CC"};font-size:10.5px;padding:0 6px;display:flex;align-items:center">{n}</div></div>'
        u -= 1
        continue
    units += f'<div style="display:flex;height:13px;border-bottom:1px solid #fff"><span style="width:22px;font-size:9px;color:#C3CAD4;text-align:right;padding-right:4px">{u}</span><div style="flex:1;background:#F7F8FB"></div></div>'
    u -= 1
inner17 = top('Реестр / <b>Здоровье</b>') + '''
<div class="kpis" style="padding-top:12px"><div class="kpi"><b>451</b>систем в норме</div><div class="kpi w"><b>31</b>с предупреждением</div><div class="kpi m"><b>4</b>в аварии</div><span style="margin-left:auto;display:flex;gap:0;padding-bottom:8px"><span class="sel-in" style="border-radius:6px 0 0 6px">Ось: Системы</span><span class="sel-in" style="border-radius:0 6px 6px 0;background:#0F1A2B;color:#fff;border-color:#0F1A2B">Ось: Инфраструктура</span></span></div>
<div class="body"><div class="content">
 <div class="toolbar"><span class="sel-in">Площадка → помещение → стойка → устройство ▾</span><span class="sel-in">Показывать: только не зелёные ▾</span><span class="chip">Площадка: Москва · ЦОД-1 ×</span><span style="margin-left:auto" class="btn">+ Стойка</span><span class="btn">Импорт CSV</span></div>
 <div class="card" style="overflow:hidden"><table><thead><tr><th style="width:240px">уровень</th><th>объект</th><th style="width:360px">почему такой цвет</th></tr></thead><tbody>''' + tt + '''</tbody></table></div>
 <div class="muted" style="font-size:12px">Объекты: помещения и стойки — вручную или CSV; кластеры, гипервизоры, хранилища — из платформ (C57); шасси, БП, температура — Redfish; ИБП — SNMP. Демо-данные.</div>
</div>
<div class="side-r" style="width:430px">
 <div class="t2" style="font-size:12px">ЦОД-1 · машзал 2 / стойка</div>
 <div style="display:flex;align-items:center;gap:8px"><h2 style="font-family:Manrope;font-size:20px">Стойка A04</h2><span class="tag m">авария</span></div>
 <div class="t2" style="font-size:12.5px">42U · занято 17U · 2 ввода питания · ИБП APC (38 %) · вход 24 °C</div>
 <div style="display:flex;gap:12px">
  <div style="width:210px;border:1px solid var(--line);border-radius:6px;padding:4px;background:#fff">''' + units + '''</div>
  <div style="flex:1;display:flex;flex-direction:column;gap:8px;font-size:12.5px">
   <div class="card"><h3>Если стойка отключится</h3><div style="padding:8px 12px;line-height:1.55">затронуты <b>63 хоста</b> (11 физ. + 52 ВМ на esx01/02)<br>системы: <b style="color:var(--magenta)">1С:ERP</b> (высокая), Биллинг, Резервное копирование<br><a>Показать в «Системах» →</a></div></div>
   <div class="card"><h3>Сейчас</h3><div style="padding:8px 12px;line-height:1.55"><span class="dot ba"></span>esx01: PSU 2 — нет питания (Redfish, 01:12)<br><span class="dot wa"></span>СХД: диск 7 деградирован<br><a>Тревоги стойки · 2 →</a></div></div>
  </div></div>
</div></div>'''
page55("17-zdorove-infrastruktura.html", "Здоровье", inner17)

# 18 — Тревоги
alerts = [
 ("ba", "CPU &gt; 90 % дольше 15 мин", "msk1-app-0412", "1С:ERP · Сервер приложений 1С", "00:15 · 25 мин", '<a>INC-1042</a>', "открыта"),
 ("ba", "Блок питания отказал (PSU 2)", "esx01 · A04", "Виртуализация · vc01", "01:12 · 12 мин", '<a>INC-1043</a>', "открыта"),
 ("ba", "Недоступен (ping, 3 мин)", "bill-db-03", "Биллинг · СУБД", "00:58 · 26 мин", '<a>INC-1041</a>', "подтверждена · Петров"),
 ("wa", "Диск C: &gt; 90 %", "msk1-app-0412", "1С:ERP · Сервер приложений 1С", "28.11 · 4 дн", "—", "подтверждена · Иванов"),
 ("wa", "Диск в массиве деградирован", "OceanStor 5310", "Инфраструктура · стойка A04", "27.11 · 5 дн", "—", "открыта"),
 ("wa", "Температура на входе &gt; 27 °C", "стойка B02", "Инфраструктура · машзал 2", "02:01 · 3 ч", "—", "открыта"),
 ("gr", "Служба «1С Server Agent» остановлена", "msk1-app-0417", "1С:ERP · Сервер приложений 1С", "вчера 22:00–22:40", "—", "подавлена окном CHG-311"),
 ("ok", "Недоступен (ping, 3 мин)", "pc-msk-1187", "ПК сотрудников — Москва", "вчера 18:20–18:31", "—", "закрыта · 11 мин"),
]
at = ""
for c, what, obj, sys, when, inc, st in alerts:
    sel = ' class="sel"' if "PSU" in what else ""
    at += f'<tr{sel}><td><span class="dot {c}"></span><b style="font-weight:500">{what}</b></td><td>{obj}</td><td class="t2 wrap">{sys}</td><td class="t2">{when}</td><td>{inc}</td><td class="t2 wrap">{st}</td></tr>'
inner18 = top('Работа / <b>Тревоги</b>') + '''
<div class="kpis"><div class="kpi on m"><b>7</b>открыты</div><div class="kpi m"><b>3</b>в аварии</div><div class="kpi w"><b>4</b>предупреждения</div><div class="kpi"><b>3</b>с инцидентом</div><div class="kpi"><b>1</b>подавлена окном изменения</div><div class="kpi"><b>38</b>закрыты за 24 ч</div></div>
<div class="body"><div class="content">
 <div class="toolbar"><span class="sel-in">Представление: Открытые ▾</span><span class="chip">Критичность системы: высокая ×</span><span class="chip">Площадка: Москва ×</span><span class="chip d">+ Фильтр</span><span style="margin-left:auto" class="sel-in">Группировать: система ▾</span></div>
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Тревога</th><th>Объект</th><th>Система · компонент</th><th>С какого времени</th><th>Инцидент (авто)</th><th>Состояние</th></tr></thead><tbody>''' + at + '''</tbody></table></div>
 <div class="muted" style="font-size:12px">Тревога открывается по порогу и закрывается сама, когда метрика вернулась в норму (с гистерезисом). На критичную систему — инцидент автоматически (правило в «Администрирование → Мониторинг»). Демо-данные.</div>
</div>
<div class="side-r">
 <div class="t2" style="font-size:12px">Тревоги / esx01</div>
 <div style="display:flex;align-items:center;gap:8px"><h2 style="font-family:Manrope;font-size:20px">Блок питания отказал</h2><span class="tag m">авария</span></div>
 <dl class="kv"><dt>Объект</dt><dd><a>esx01.corp.local</a> · Dell R750 · стойка <a>A04</a>, U12</dd><dt>Источник</dt><dd>Redfish iDRAC · PowerSupplies/2 · Status: Critical</dd><dt>Открыта</dt><dd>01:12 · держится 12 мин</dd><dt>Правило</dt><dd>«БП/вентилятор/диск BMC: Critical → авария» (по умолчанию)</dd><dt>Инцидент</dt><dd><a>INC-1043</a> · создан автоматически · группа «ИТ-инфраструктура»</dd></dl>
 <div class="card"><h3>Влияние</h3><div style="padding:8px 12px;font-size:12.5px;line-height:1.55">esx01 — гипервизор: <b>48 ВМ</b><br>системы: <b style="color:var(--magenta)">1С:ERP</b> (2 сервера приложений), Биллинг, CRM <a>+4</a><br>резерв: второй БП работает — ВМ пока доступны</div></div>
 <div style="display:flex;gap:8px;flex-wrap:wrap"><span class="btn p">Подтвердить</span><span class="btn">Заглушить на 1 ч…</span><span class="btn">Открыть инцидент</span></div>
 <div class="card"><h3>История</h3><table><tr><td class="t2">01:12</td><td>открыта (Redfish: PSU 2 Critical)</td></tr><tr><td class="t2">01:12</td><td>инцидент INC-1043 создан по правилу</td></tr><tr><td class="t2">01:13</td><td>уведомление: webhook «Дежурная смена»</td></tr></table></div>
</div></div>'''
page55("18-trevogi.html", "Тревоги", inner18)

# 19 — Администрирование → Мониторинг
src = [
 ("Агенты (Go/Rust)", "CPU, память, диски, сеть, службы эталона", "все хосты с агентом", "1 мин → 5 мин", "вкл", "48 211"),
 ("Доступность ping/TCP", "ping + порты компонента", "системы: критичность высокая, средняя", "1 мин", "вкл", "3 402"),
 ("vCenter / zVirt", "гипервизоры, кластеры, хранилища", "все платформы", "5 мин", "вкл", "5 платф."),
 ("SSH / WinRM без агента", "CPU, память, диски", "метка «без агента» · площадка ЦОД-1", "15 мин", "вкл", "212"),
 ("Redfish (BMC)", "БП, вентиляторы, температура, диски", "все цели Redfish", "5 мин", "выкл", "—"),
 ("SNMPv3", "ИБП, коммутаторы", "метка «ИБП», «ядро сети»", "5 мин", "выкл", "—"),
]
st = "".join(f'<tr><td><b style="font-weight:500">{a}</b><div class="muted" style="font-size:11.5px">{b}</div></td><td><span class="chip" style="padding:3px 8px">{c}</span></td><td class="t2">{d}</td><td>{"<span class=\'tag g\'>включено</span>" if e=="вкл" else "<span class=\'tag\'>выключено</span>"}</td><td class="t2 mono" style="text-align:right">{f}</td></tr>' for a,b,c,d,e,f in src)
thr = [("CPU, загрузка", "&gt; 80 % 15 мин", "&gt; 90 % 15 мин", "по умолчанию"), ("Память", "&gt; 90 %", "&gt; 95 % 10 мин", "по умолчанию"), ("Диск, заполнение", "&gt; 85 %", "&gt; 95 % или полон через &lt; 2 дн", "по умолчанию"),
       ("Служба из эталона", "—", "остановлена 3 мин", "по умолчанию"), ("Доступность", "потери &gt; 20 %", "нет ответа 3 мин", "по умолчанию"), ("CPU, загрузка", "&gt; 70 % 15 мин", "&gt; 85 % 15 мин", "компонент «СУБД (MS SQL)»")]
tt2 = "".join(f'<tr><td>{a}</td><td style="color:#B7860F">{b}</td><td style="color:var(--magenta)">{c}</td><td class="t2">{d}</td></tr>' for a,b,c,d in thr)
inner19 = top('Администрирование / <b>Мониторинг</b>') + '''
<div class="kpis"><div class="kpi on"><b>6</b>источников</div><div class="kpi"><b>51 830</b>объектов под мониторингом</div><div class="kpi"><b>VictoriaMetrics</b>· 41 ГБ · 5 мин 14 дн · час 13 мес.</div></div>
<div class="body"><div class="content">
 <div class="card" style="overflow:hidden"><h3>Что собирать<span class="r">фильтр: площадка, система/компонент, критичность, метка, вид источника</span></h3><table><thead><tr><th>Источник</th><th>Фильтр — кого мониторить</th><th>Частота</th><th>Состояние</th><th style="text-align:right">Объектов</th></tr></thead><tbody>''' + st + '''</tbody></table></div>
 <div class="card" style="overflow:hidden"><h3>Пороги<span class="r">по умолчанию + переопределения на компонент или метку · <a>+ правило</a></span></h3><table><thead><tr><th>Метрика</th><th>Внимание (жёлтый)</th><th>Авария (красный)</th><th>Где действует</th></tr></thead><tbody>''' + tt2 + '''</tbody></table></div>
</div>
<div class="side-r">
 <h2 style="font-family:Manrope;font-size:18px">Тревога → инцидент</h2>
 <div class="card"><h3>Правило «Критичные системы»</h3><dl class="kv" style="padding:10px 12px"><dt>Когда</dt><dd>авария на хосте/объекте системы с критичностью <b>высокая</b></dd><dt>Держится</dt><dd>&gt; 5 мин (не мигает)</dd><dt>Создать</dt><dd>инцидент C47, приоритет P2, группа — ответственный системы</dd><dt>Один инцидент</dt><dd>на систему за 1 ч (новые тревоги — в него)</dd><dt>Не создавать</dt><dd>во время окна изменения C49</dd><dt>Закрыть тревогу</dt><dd>— инцидент получает комментарий, не закрывается сам</dd></dl></div>
 <div class="card"><h3>Уведомления</h3><div style="padding:8px 12px;font-size:12.5px;line-height:1.6">webhook «Дежурная смена» — все аварии<br>webhook «Сервис-деск» — события инцидентов (как сейчас)</div></div>
 <div class="note">Хранение — VictoriaMetrics рядом с центром (решение 02.12): ставится пакетом вместе с центром, копия — в общем наборе резервного копирования; пишет и читает только центр.</div>
</div></div>'''
page55("19-admin-monitoring.html", "Мониторинг", inner19)
print("ok")
