# Макеты 26–38 (чат 3b, 09.12): принятые пункты 7 и 10–20 анализа ITAM (decisions/itam-analysis.md) в итоговом стиле.
# 26–27 наклейки QR и инвентаризация телефоном, 28 сравнение на две даты, 29 правила представления, 30 подписка,
# 31 основной пользователь, 32 сертификаты TLS, 33 доступ (области видимости), 34 поля актива, 35 уязвимости,
# 36 облака РФ, 37 Kubernetes, 38 договоры. Шапка, фильтры, таблицы, выезжающая панель — как в макетах 20–25.
# Запуск — из build_final.py (python3 build_final.py).
import pathlib, importlib.util, builtins
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g58", D / "gen58.py"); g = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(g); builtins.print = _p
top, page, fbar, S, SO = g.top, g.page, g.fbar, g.SRT, g.SRT_ON
R = 'style="text-align:right"'
BAD, WARN = "var(--magenta)", "#9A7110"   # build_final перекрашивает в аварийный красный и жёлтый

CSS = """<style>.main{position:relative}.drawer{position:absolute;top:48px;right:0;bottom:0;width:420px;background:#fff;border-left:1px solid var(--line);
box-shadow:-10px 0 28px rgba(15,26,43,.14);padding:14px 16px;display:flex;flex-direction:column;gap:12px;z-index:6;overflow:hidden}
.drawer .x{margin-left:auto;width:28px;height:28px;border-radius:6px;border:1px solid var(--line);display:grid;place-items:center;color:var(--text-2);flex:none}
tr.pick td{background:#EEF5FB}tr.pick td:first-child{box-shadow:inset 3px 0 0 var(--blue)}
.dh{display:flex;align-items:center;gap:8px}.dh h2{font-family:Manrope;font-size:19px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sub{font-size:12.5px;color:var(--text-2)}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:#fff}
.seg span{padding:6px 11px;font-size:12.5px;color:var(--text-2);border-right:1px solid var(--line);white-space:nowrap}
.seg span:last-child{border-right:0}.seg .on{background:#EEF5FB;color:var(--blue);font-weight:600}
.lst{display:flex;flex-direction:column}.lst div{display:flex;justify-content:space-between;gap:10px;padding:7px 14px;font-size:12.5px;border-bottom:1px solid var(--line-2)}
.lst div:last-child{border-bottom:0}.lst b{font-weight:400;color:var(--muted);white-space:nowrap}
.frm{display:flex;flex-direction:column;gap:10px;padding:12px 14px}.frm .inp{color:var(--text)}
.sw{display:inline-block;width:28px;height:16px;border-radius:8px;background:#C9D1DC;position:relative;vertical-align:-3px;flex:none}
.sw:after{content:"";position:absolute;top:2px;left:2px;width:12px;height:12px;border-radius:50%;background:#fff}
.sw.on{background:var(--blue)}.sw.on:after{left:14px}
.add{color:var(--ok)}.del{color:#C4251A}.chg{color:#9A7110}
tr.d-add td:first-child{box-shadow:inset 3px 0 0 var(--ok)}tr.d-del td:first-child{box-shadow:inset 3px 0 0 #C4251A}tr.d-chg td:first-child{box-shadow:inset 3px 0 0 #D9A21B}
.lbl-card{display:flex;gap:12px;align-items:center;border:1px dashed #AEB7C4;border-radius:8px;padding:10px 12px;background:#fff}
.lbl-card .t{display:flex;flex-direction:column;gap:3px;font-size:12px}.lbl-card .t b{font-family:Manrope;font-size:15px}
</style>"""

def qr(n=25, px=4):
    import random
    rnd = random.Random(7)
    on = {(x, y) for x in range(n) for y in range(n) if rnd.random() < .48}
    for ox, oy in ((0, 0), (n - 7, 0), (0, n - 7)):
        for x in range(-1, 8):
            for y in range(-1, 8):
                on.discard((ox + x, oy + y))
                if 0 <= x < 7 and 0 <= y < 7 and (x in (0, 6) or y in (0, 6) or (2 <= x <= 4 and 2 <= y <= 4)):
                    on.add((ox + x, oy + y))
    r = "".join(f'<rect x="{x*px}" y="{y*px}" width="{px}" height="{px}"/>' for x, y in on)
    return f'<svg width="{n*px}" height="{n*px}" style="flex:none" fill="#0F1A2B" shape-rendering="crispEdges">{r}</svg>'

def hdr(title, count, tabs=None, on=None):
    h = f'<div class="hdr" style="padding-bottom:0"><h1>{title} <span class="muted" style="font-size:13px;font-family:Inter;font-weight:400">{count}</span></h1>'
    if tabs:
        h += '<div class="tabs" style="border-bottom:1px solid var(--line)">' + "".join(f'<span class="{"on" if x == on else ""}">{x}</span>' for x in tabs) + '</div>'
    return h + '</div>'

def kpis(items, on=0):
    return '<div class="kpis">' + "".join(f'<div class="kpi {c}{" on" if i == on else ""}"><b>{n}</b>{t}</div>' for i, (n, t, c) in enumerate(items)) + '</div>'

def table(cols, rows, pick=None):
    h = '<div class="card" style="overflow:hidden"><table><thead><tr>' + "".join(f'<th{" " + R if c.startswith(">") else ""}>{c.lstrip(">")}</th>' for c in cols) + '</tr></thead><tbody>'
    for i, r in enumerate(rows):
        cls = r[0] if isinstance(r[0], str) and r[0].startswith("@") else ""
        cells = r[1:] if cls else r
        cls = cls[1:]
        if pick is not None and i == pick:
            cls = (cls + " pick").strip()
        h += f'<tr class="{cls}">' + "".join(f'<td{" " + R if cols[j].startswith(">") else ""}>{v}</td>' for j, v in enumerate(cells)) + '</tr>'
    return h + '</tbody></table></div>'

def drawer(title, tag, sub, body, btns):
    return (f'<div class="drawer"><div class="dh"><h2>{title}</h2>{tag}<span class="x">×</span></div><div class="sub">{sub}</div>{body}'
            '<div class="toolbar">' + "".join(f'<span class="btn s{" p" if i == 0 else ""}">{b}</span>' for i, b in enumerate(btns)) + '</div></div>')

def dot(c, t, col=None):
    return f'<span class="dot {c}"></span>' + (f'<span style="color:{col}">{t}</span>' if col else t)

def screen(name, active, crumb, inner, dr=""):
    page(name, active, CSS + top(crumb) + inner + dr)

# ---------- 26. Склад → Инвентаризация: наклейки QR ----------
inv = [("@", '<span class="cb"></span>', '<a>ИН-004127</a>', "Сервер Dell R750", "CZ2931A7K", "ЦОД-1 · стойка A-07 · U12", dot("ok", "найден"), "08.12 · Петров А."),
       ("@", '<span class="cb"></span>', '<a>ИН-004128</a>', "Сервер Dell R750", "CZ2931A7M", "ЦОД-1 · стойка A-07 · U14", dot("ok", "найден"), "08.12 · Петров А."),
       ("@", '<span class="cb on"></span>', '<a>ИН-003911</a>', "Сервер HP DL380 Gen9", "CZ2918XXXX", "ЦОД-1 · стойка A-09 · U20", dot("ba", "не найден", BAD), "—"),
       ("@", '<span class="cb"></span>', '<a>ИН-005302</a>', "Коммутатор Huawei S5735", "2102353KJ1", "ЦОД-1 · стойка A-01 · U40", dot("ok", "найден"), "08.12 · Петров А."),
       ("@", '<span class="cb"></span>', '<a>ИН-005417</a>', "Ноутбук Lenovo T14", "PF3XK21Q", "Склад Подольск · полка 3", dot("wa", "другое место", WARN), "08.12 · Сидорова Е."),
       ("@", '<span class="cb on"></span>', '<a>ИН-005418</a>', "Ноутбук Lenovo T14", "PF3XK22B", "Склад Подольск · полка 3", dot("", "не проверен"), "—"),
       ("@", '<span class="cb"></span>', '<span class="muted">без номера</span>', "Монитор Dell P2422H", "CN0W5X9V", "Склад Подольск · полка 5", dot("wa", "нет в реестре", WARN), "08.12 · Сидорова Е."),
       ("@", '<span class="cb"></span>', '<a>ИН-002210</a>', "ИБП APC SRT 3000", "AS1812141", "ЦОД-1 · стойка A-07 · U1", dot("ok", "найден"), "07.12 · Петров А."),
       ("@", '<span class="cb on"></span>', '<a>ИН-002211</a>', "ИБП APC SRT 3000", "AS1812155", "ЦОД-1 · стойка A-09 · U1", dot("", "не проверен"), "—")]
inner26 = hdr("Склад", "4 218 единиц", ["Остатки", "Выдача", "Инвентаризация"], "Инвентаризация") + kpis([("ЦОД-1 и Подольск", "инвентаризация от 07.12", ""), ("3 904", "найдено", ""), ("41", "не найдено", "m"), ("12", "другое место", "w"), ("7", "нет в реестре", "w"), ("254", "не проверено", "")], 0) + f'''
<div class="body"><div class="content">
 {fbar("Инвентаризация 07.12", ["Площадка: ЦОД-1, Склад Подольск", "Результат: все"], "Инв. номер, серийный номер, модель", '<span class="btn s">Открыть на телефоне</span>')}
 <div class="toolbar" style="background:#E6F1F8;border:1px solid #CFE2EF;border-radius:6px;padding:6px 10px"><b style="font-size:12.5px">Выбрано: 3</b><span class="btn s">Печать наклеек</span><span class="btn s">Отметить найденным</span><span class="btn s">Ещё ▾</span></div>
 {table(['<span class="cb"></span>', "Инв. номер" + S, "Модель" + S, "Результат" + SO, "Серийный номер" + S, "Место по учёту" + S, "Проверено" + S], [(r[0], r[1], r[2], r[3], r[6], r[4], r[5], r[7]) for r in inv], 2)}
</div></div>'''
dr26 = drawer("ИН-003911", '<span class="tag m">не найден</span>', "Сервер HP DL380 Gen9 · CZ2918XXXX · msk1-fs-07",
 '<div class="card"><h3>Наклейка</h3><div style="padding:12px 14px;display:flex;flex-direction:column;gap:10px"><div class="lbl-card">' + qr() + '<div class="t"><b>ИН-003911</b><span>HP DL380 Gen9</span><span class="mono">CZ2918XXXX</span><span class="t2">ТАКТ · ЦОД-1</span></div></div>'
 '<div class="toolbar"><span class="sel-in" style="font-weight:400">Формат: 58×40 мм ▾</span><span class="sel-in" style="font-weight:400">Принтер: Zebra ZD421 ▾</span></div></div></div>'
 '<div class="card"><h3>Инвентаризация</h3><div class="lst"><div>Место по учёту<b>ЦОД-1 · A-09 · U20</b></div><div>Последняя проверка<b>12.06.2026 · найден</b></div><div>Последняя связь хоста<b>сегодня 09:12</b></div><div>Ответственный<b>ИТ-инфраструктура</b></div></div></div>',
 ["Печать наклейки", "Отметить найденным", "Создать обращение"])
screen("ext-26-sklad-inventarizaciya.html", "Склад", 'Работа / Склад / <b>Инвентаризация</b>', inner26, dr26)

# ---------- 27. Инвентаризация телефоном ----------
PH = """<style>body{background:#E9EDF2;display:flex;justify-content:center;align-items:flex-start;gap:48px;padding:40px}
.ph{width:390px;height:800px;background:#fff;border-radius:36px;border:10px solid #0F1A2B;overflow:hidden;display:flex;flex-direction:column;flex:none;box-shadow:0 18px 40px rgba(15,26,43,.25)}
.pt{background:var(--navy);color:#fff;padding:14px 16px 12px;display:flex;flex-direction:column;gap:2px}.pt b{font-family:Manrope;font-size:17px}.pt span{font-size:12px;color:#B9C3D2}
.pb{flex:1;display:flex;flex-direction:column;gap:10px;padding:12px 14px;overflow:hidden}
.cam{height:300px;border-radius:14px;overflow:hidden;background:linear-gradient(160deg,#39424F,#1E242D);position:relative;display:grid;place-items:center}
.cam i{width:170px;height:170px;border:3px solid #fff;border-radius:16px;box-shadow:0 0 0 999px rgba(0,0,0,.25)}
.cam span{position:absolute;bottom:12px;color:#fff;font-size:12.5px}
.prog{display:flex;justify-content:space-between;font-size:12.5px}.prog b{font-family:Manrope;font-size:16px;display:block}
.it{display:flex;align-items:center;gap:10px;padding:9px 0;border-bottom:1px solid var(--line-2);font-size:13px}.it small{display:block;color:var(--muted);font-size:11.5px}
.big{border-radius:10px;padding:12px;text-align:center;font-weight:600;font-size:14px}.big.p{background:#D6157A;color:#fff}
</style>"""
p1 = ('<div class="ph"><div class="pt"><b>Инвентаризация 07.12</b><span>ЦОД-1 · стойка A-07</span></div><div class="pb">'
      '<div class="cam"><i></i><span>Наведите на наклейку</span></div>'
      '<div class="prog"><div><b>17</b>найдено</div><div><b style="color:var(--magenta)">1</b>не найдено</div><div><b style="color:#9A7110">1</b>нет в реестре</div><div><b>3</b>осталось</div></div>'
      '<div class="it"><span class="dot ok"></span><div style="flex:1">ИН-004128 · Dell R750<small>U14 · 09:41</small></div></div>'
      '<div class="it"><span class="dot ok"></span><div style="flex:1">ИН-004127 · Dell R750<small>U12 · 09:40</small></div></div>'
      '<div class="it"><span class="dot wa"></span><div style="flex:1">CN0W5X9V · Dell P2422H<small>нет в реестре · 09:38</small></div></div>'
      '<div class="big" style="border:1px solid var(--line);margin-top:auto">Ввести номер вручную</div></div></div>')
p2 = ('<div class="ph"><div class="pt"><b>ИН-004128</b><span>Сервер Dell R750 · CZ2931A7M</span></div><div class="pb">'
      '<div style="display:flex;gap:8px;align-items:center"><span class="tag g">найден</span><span class="t2" style="font-size:12.5px">в реестре: msk1-app-0413</span></div>'
      '<div class="card"><div class="lst"><div>Место по учёту<b>ЦОД-1 · A-07 · U14</b></div><div>Система<b>1С:ERP</b></div><div>Ответственный<b>Группа приложений</b></div><div>Последняя связь<b>сегодня 09:30</b></div><div>Гарантия<b>до 08.2028</b></div></div></div>'
      '<div class="lbl" style="margin-top:4px">Место по факту</div><div class="inp" style="color:var(--text)">ЦОД-1 · A-07 · U14 ▾</div>'
      '<div class="lbl">Фото</div><div style="display:flex;gap:8px"><div style="width:72px;height:72px;border-radius:8px;background:#C9D1DC"></div><div style="width:72px;height:72px;border-radius:8px;border:1px dashed #AEB7C4;display:grid;place-items:center;color:var(--muted);font-size:22px">+</div></div>'
      '<div class="big p" style="margin-top:auto">Подтвердить</div><div class="big" style="border:1px solid var(--line)">Сообщить о проблеме</div></div></div>')
(D / "ext-27-inventarizaciya-telefon.html").write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css">{g.EXTRA}{CSS}{PH}</head><body>{p1}{p2}</body></html>')

# ---------- 28. Сравнение на две даты (карточка хоста → История) ----------
TH = ["Обзор", "ПО · 214", "Пользователи", "Сеть", "Разделы профиля · 12", "Мониторинг", "История"]
diff = [("@d-add", '<span class="add">добавлено</span>', "ПО", "AnyDesk 8.0.9", "—", "8.0.9", "03.12 · агент"),
        ("@d-chg", '<span class="chg">изменено</span>', "ПО", "1С:Предприятие 8.3", "8.3.23.1865", "8.3.24.1548", "01.12 · агент"),
        ("@d-del", '<span class="del">удалено</span>', "ПО", "Kaspersky Endpoint Security 12.6", "12.6.0.438", "—", "02.12 · агент"),
        ("@d-add", '<span class="add">добавлено</span>', "Администраторы", "CORP\\svc-deploy", "—", "в группе", "03.12 · AD"),
        ("@d-add", '<span class="add">добавлено</span>', "Порты", "TCP 5938", "—", "открыт", "03.12 · коллектор"),
        ("@d-chg", '<span class="chg">изменено</span>', "Сеть", "Интерфейс Ethernet1 · IP", "10.10.4.112", "10.10.4.12", "29.11 · агент"),
        ("@d-chg", '<span class="chg">изменено</span>', "ОС", "Сборка", "20348.2700", "20348.2849", "27.11 · агент"),
        ("@d-del", '<span class="del">удалено</span>', "Службы", "Служба TaktAgent · автозапуск", "включён", "—", "02.12 · агент")]
inner28 = '''<div class="hdr" style="padding-bottom:0"><h1>msk1-app-0412 <span class="tag crit" style="font-size:12px">высокая</span></h1>
<div class="tabs" style="border-bottom:1px solid var(--line)">''' + "".join(f'<span class="{"on" if x == "История" else ""}">{x}</span>' for x in TH) + '''</div></div>
<div class="body"><div class="content">
 <div class="toolbar"><span class="seg"><span>Лента событий</span><span class="on">Сравнение</span></span><span class="sel-in">Было: 25.11.2026 ▾</span><span class="muted">→</span><span class="sel-in">Стало: сегодня ▾</span>
  <span class="chip">Добавлено · 3</span><span class="chip">Изменено · 3</span><span class="chip">Удалено · 2</span><span class="chip d">Только важное</span><span class="btn s" style="margin-left:auto">Выгрузить CSV</span></div>
 <div class="toolbar"><span class="chip">Раздел: ПО, Администраторы, Порты, Сеть, ОС, Службы ×</span><span class="chip d">+ Фильтр</span><span class="muted" style="font-size:12px;margin-left:4px">Сбросить</span></div>
 ''' + table(["Изменение" + S, "Раздел" + S, "Объект" + S, "Было", "Стало", "Дата · источник" + SO], diff) + '''
</div></div>'''
screen("ext-28-sravnenie-dat.html", "Хосты", 'Реестр / Хосты / <b>msk1-app-0412</b>', inner28)

# ---------- 29–30. Правила и подписка на представлении (Хосты) ----------
nu = [("10.10.4.57", "msk1-app-0431", "Windows Server 2022", "app-prod", "сегодня 02:00"), ("10.10.4.58", "msk1-app-0432", "Windows Server 2022", "app-prod", "сегодня 02:00"),
      ("10.10.4.61", '<span class="muted">—</span>', "Linux (OpenSSH 8.9)", "app-prod", "сегодня 02:00"), ("10.10.6.40", "pg-bill-03", "Linux (OpenSSH 9.2)", "db-prod", "вчера 02:00"),
      ("10.10.9.88", '<span class="muted">—</span>', "нет данных", "office", "вчера 02:00"), ("10.20.3.14", "spb-fs-01", "Windows Server 2019", "spb-srv", "01.12"),
      ("10.20.3.31", "spb-app-07", "Windows Server 2022", "spb-srv", "01.12"), ("10.30.1.12", "kzn-pc-0217", "Windows 11", "office-kzn", "30.11")]
nut = [('<span class="cb"></span>', f'<span class="mono">{a}</span>', b, c, f'<span class="t2">{d}</span>', f'<span class="t2">{e}</span>', '<span class="tag m">не в учёте</span>') for a, b, c, d, e in nu]
def hosts_view(menu):
    return hdr("Хосты", "1 024 318", ["Список", "Покрытие", "Поддержка", "Уязвимости"], "Список") + f'''
<div class="body"><div class="content">
 {fbar("Не в учёте · прод ★", ["Учёт: не в учёте", "Среда: прод"], "Имя, IP, MAC, ПО", menu)}
 {table(['<span class="cb"></span>', "IP" + S, "Хост" + S, "ОС" + S, "Сегмент" + S, "Обнаружено" + SO, "Учёт"], nut)}
</div></div>'''
MENU = '<span class="btn s">Подписка · 2</span><span class="btn s">Правила · 2</span>'
rules = ('<div class="card"><h3>Правила <span class="r t2" style="font-weight:400;font-size:12px">выполняются для новых строк</span></h3><div class="lst">'
         '<div><span><span class="sw on"></span> Назначить ответственного по сегменту</span><b>412 раз · вчера</b></div>'
         '<div><span><span class="sw on"></span> Поставить метку «проверить»</span><b>412 раз · вчера</b></div>'
         '<div><span><span class="sw"></span> Создать обращение в ИТ-поддержку</span><b>выключено</b></div></div></div>'
         '<div class="card"><h3>Новое правило</h3><div class="frm">'
         '<div><div class="lbl">Событие</div><div class="inp">в представлении появилась строка ▾</div></div>'
         '<div><div class="lbl">Условие</div><div class="toolbar"><span class="chip">Сегмент: db-prod ×</span><span class="chip d">+ Условие</span></div></div>'
         '<div><div class="lbl">Действие</div><div class="inp">Создать обращение ▾</div></div>'
         '<div><div class="lbl">Ответственная группа</div><div class="inp">Группа СУБД ▾</div></div>'
         '<div><div class="lbl">Приоритет</div><div class="inp">P3 ▾</div></div>'
         '<div style="display:flex;gap:8px;align-items:center;font-size:12.5px"><span class="cb on"></span>Не повторять для одного хоста 7 дн</div></div></div>')
screen("ext-29-pravila-predstavleniya.html", "Хосты", 'Реестр / <b>Хосты</b>', hosts_view(MENU),
       drawer("Правила", "", "Представление «Не в учёте · прод» · общее для команды ИТ-инфраструктура", rules, ["Сохранить правило", "Проверить на текущих строках"]))
subs = ('<div class="card"><h3>Подписка</h3><div class="frm">'
        '<div style="display:flex;align-items:center;gap:8px;font-size:13px"><span class="sw on"></span>Сообщать о новых строках</div>'
        '<div><div class="lbl">Как часто</div><div class="seg"><span>Сразу</span><span class="on">Раз в день · 09:00</span><span>Раз в неделю</span></div></div>'
        '<div><div class="lbl">Канал</div><div class="toolbar"><span class="chip">Почта ×</span><span class="chip">Mattermost · #infra ×</span><span class="chip d">+ Канал</span></div></div>'
        '<div><div class="lbl">Получатели</div><div class="toolbar"><span class="chip">Иванов А. ×</span><span class="chip">ИТ-инфраструктура ×</span><span class="chip d">+ Добавить</span></div></div>'
        '<div style="display:flex;align-items:center;gap:8px;font-size:12.5px"><span class="cb"></span>Не присылать, если новых строк нет</div></div></div>'
        '<div class="card"><h3>Последние письма</h3><div class="lst"><div>09.12 · 09:00<b>+5 хостов</b></div><div>08.12 · 09:00<b>+12 хостов</b></div><div>07.12 · 09:00<b>+3 хоста</b></div></div></div>')
screen("ext-30-podpiska.html", "Хосты", 'Реестр / <b>Хосты</b>', hosts_view(MENU),
       drawer("Подписка", "", "Представление «Не в учёте · прод»", subs, ["Сохранить", "Отправить пробное"]))

# ---------- 31. Основной пользователь устройства ----------
pcs = [("msk1-pc-1187", "Windows 11", "Смирнова О. В.", "Бухгалтерия", "21 из 22 дн", "сегодня 08:52"),
       ("msk1-pc-1188", "Windows 11", "Кузнецов Д. А.", "Казначейство", "19 из 22 дн", "сегодня 09:03"),
       ("msk1-pc-1190", "Windows 11", '<span style="color:#9A7110">не определён</span>', "—", "4 пользователя", "вчера 18:20"),
       ("msk1-pc-1201", "Windows 10", "Орлова Н. С.", "Кадровая служба", "22 из 22 дн", "сегодня 08:40"),
       ("msk1-nb-0412", "Windows 11", "Иванов А. И.", "ИТ-инфраструктура", "15 из 22 дн", "сегодня 10:11"),
       ("msk1-nb-0415", "Windows 11", "Павлов С. Р.", "Коммерческий департамент", "11 из 22 дн", "05.12"),
       ("spb-pc-0310", "Astra Linux 1.8", "Белова И. К.", "Клиентский сервис", "20 из 22 дн", "сегодня 09:15"),
       ("kzn-pc-0217", "Windows 11", '<span class="muted">нет входов</span>', "—", "—", "—")]
pct = [(f'<a>{a}</a>', b, c, f'<span class="t2">{d}</span>', f'<span class="mono">{e}</span>', f'<span class="t2">{f}</span>') for a, b, c, d, e, f in pcs]
inner31 = hdr("Хосты", "1 024 318", ["Список", "Покрытие", "Поддержка", "Уязвимости"], "Список") + f'''
<div class="body"><div class="content">
 {fbar("Рабочие места", ["Тип: рабочее место", "Площадка: ЦОД-1"], "Имя, IP, пользователь", '<span class="sel-in" style="font-weight:400">Основной пользователь: все ▾</span>')}
 {table(["Хост" + S, "ОС" + S, "Основной пользователь" + SO, "Подразделение" + S, "Входы за 30 дн" + S, "Последний вход" + S], pct, 0)}
</div></div>'''
dr31 = drawer("msk1-pc-1187", "", "Windows 11 · 10.10.8.211 · ПК сотрудников — Москва",
 '<div class="card"><h3>Основной пользователь</h3><div class="lst"><div>Сотрудник<b>Смирнова Ольга Викторовна</b></div><div>Подразделение<b>Бухгалтерия</b></div><div>Учётная запись<b>CORP\\o.smirnova</b></div><div>Определён<b>по входам за 30 дн · авто</b></div></div></div>'
 '<div class="card"><h3>Входы за 30 дн</h3><table style="font-size:12.5px"><tbody><tr><td>CORP\\o.smirnova</td><td class="mono" ' + R + '>21 дн</td><td class="t2" ' + R + '>сегодня</td></tr>'
 '<tr><td>CORP\\it.support</td><td class="mono" ' + R + '>2 дн</td><td class="t2" ' + R + '>03.12</td></tr><tr><td>CORP\\a.petrov</td><td class="mono" ' + R + '>1 дн</td><td class="t2" ' + R + '>21.11</td></tr></tbody></table></div>',
 ["Открыть карточку", "Закрепить вручную"])
screen("ext-31-osnovnoy-polzovatel.html", "Хосты", 'Реестр / <b>Хосты</b>', inner31, dr31)

# ---------- 32. Сертификаты TLS (Обнаружение) ----------
crt = [("portal.corp.local", "10.10.3.14:443", "Портал клиентов", "Корпоративный УЦ", dot("ba", "истёк 02.12", BAD)),
       ("crm.corp.local", "10.10.6.30:443", "CRM", "Корпоративный УЦ", dot("wa", "через 12 дн", WARN)),
       ("mail.company.ru", "10.10.5.10:443", "Почта", "GlobalSign", dot("wa", "через 27 дн", WARN)),
       ("vc01.corp.local", "10.10.1.20:443", "Виртуализация · vCenter vc01", "самоподписанный", dot("ok", "04.2027")),
       ("1c.corp.local", "10.10.4.12:443", "1С:ERP", "Корпоративный УЦ", dot("ok", "11.2027")),
       ("10.10.9.21", "10.10.9.21:443", '<span class="muted">вне систем</span>', "самоподписанный", dot("ba", "истёк 2023", BAD)),
       ("ldap.corp.local", "10.10.0.3:636", "Active Directory", "Корпоративный УЦ", dot("ok", "03.2027")),
       ("git.corp.local", "10.10.9.1:443", '<span class="muted">вне систем</span>', "Let’s Encrypt", dot("ok", "02.2027"))]
crtt = [(a, e, f'<span class="mono t2">{b}</span>', c, f'<span class="t2">{d}</span>') for a, b, c, d, e in crt]
inner32 = hdr("Обнаружение", "1 284", ["Устройства", "Сертификаты"], "Сертификаты") + kpis([("1 940", "сертификатов", ""), ("6", "истекли", "m"), ("23", "истекают за 30 дн", "w"), ("212", "самоподписанные", ""), ("38", "вне систем", "")], 2) + f'''
<div class="body"><div class="content">
 {fbar("Истекают за 30 дн", ["Срок: до 08.01.2027"], "Имя, адрес, издатель")}
 {table(["Имя в сертификате" + S, "Действует до" + SO, "Адрес" + S, "Система" + S, "Издатель" + S], crtt, 1)}
</div></div>'''
dr32 = drawer("crm.corp.local", '<span class="tag y">через 12 дн</span>', "10.10.6.30:443 · crm-app-03 · CRM",
 '<div class="card"><h3>Сертификат</h3><div class="lst"><div>Имена<b>crm.corp.local, crm</b></div><div>Издатель<b>Корпоративный УЦ</b></div><div>Действует<b>21.12.2025 — 21.12.2026</b></div><div>Алгоритм<b>RSA 2048 · SHA-256</b></div><div>Отпечаток<b class="mono">3F:A2:…:9C:11</b></div><div>Найден<b>коллектор col-msk1-01 · 09.12</b></div></div></div>'
 '<div class="card"><h3>Тот же сертификат</h3><div class="lst"><div>10.10.6.31:443<b>crm-app-04</b></div><div>10.10.6.32:8443<b>crm-api-01</b></div></div></div>',
 ["Создать обращение", "Открыть хост"])
screen("ext-32-sertifikaty.html", "Обнаружение", 'Сбор данных / <b>Обнаружение</b>', inner32, dr32)

# ---------- 33. Доступ: роли и области видимости ----------
acc = [("Иванов А. И.", "администратор", "все площадки", "все системы", "сегодня"),
       ("Петров А. В.", "оператор", "ЦОД-1, ЦОД-2", "все системы", "сегодня"),
       ("Сидорова Е. М.", "оператор", "Склад Подольск", "—", "вчера"),
       ("Группа СУБД", "оператор", "все площадки", "CRM, Биллинг, 1С:ERP", "—"),
       ("Белова И. К.", "просмотр", "Офис СПб", "все системы", "05.12"),
       ("Аудит ИБ", "просмотр", "все площадки", "все системы", "—"),
       ("Кузнецов Д. А.", "заявитель", "—", "—", "02.12")]
acct = [(f'<b style="font-weight:500">{a}</b>', f'<span class="tag">{b}</span>', c, d, f'<span class="t2">{e}</span>') for a, b, c, d, e in acc]
inner33 = hdr("Доступ", "214 сотрудников · 9 команд", ["Сотрудники и команды", "Роли"], "Сотрудники и команды") + f'''
<div class="body"><div class="content">
 {fbar("Все", ["Роль: все"], "Сотрудник, команда", '<span class="btn s">+ Выдать доступ</span>', save=False)}
 {table(["Сотрудник или команда" + S, "Роль" + S, "Площадки", "Системы", "Последний вход" + SO], acct, 1)}
</div></div>'''
dr33 = drawer("Петров А. В.", '<span class="tag">оператор</span>', "ИТ-инфраструктура · CORP\\a.petrov · вход через AD",
 '<div class="card"><h3>Область видимости</h3><div class="frm">'
 '<div><div class="lbl">Площадки</div><div class="toolbar"><span class="chip">ЦОД-1 ×</span><span class="chip">ЦОД-2 ×</span><span class="chip d">+ Площадка</span></div></div>'
 '<div><div class="lbl">Системы</div><div class="inp">все системы ▾</div></div>'
 '<div><div class="lbl">Команды</div><div class="toolbar"><span class="chip">ИТ-инфраструктура ×</span><span class="chip d">+ Команда</span></div></div></div></div>'
 '<div class="card"><h3>Видит</h3><div class="lst"><div>Хосты<b>600 604 из 1 024 318</b></div><div>Системы<b>486 из 486</b></div><div>Тревоги<b>только своих площадок</b></div></div></div>',
 ["Сохранить", "Снять доступ"])
screen("ext-33-dostup.html", "Доступ", 'Администрирование / <b>Доступ</b>', inner33, dr33)

# ---------- 34. Поля актива ----------
flds = [("Инвентарный номер", "текст · уникальное", "хост, устройство, склад", '<span class="sw on"></span>', "1 008 412"),
        ("Проект", "список · 14 значений", "хост, система", '<span class="sw on"></span>', "312 920"),
        ("Договор", "ссылка на договор", "хост, устройство", '<span class="sw on"></span>', "96 114"),
        ("МОЛ", "сотрудник", "хост, устройство, склад", '<span class="sw on"></span>', "41 220"),
        ("Класс защищённости", "список · К1–К3", "система", '<span class="sw"></span>', "212"),
        ("Дата ввода в работу", "дата", "хост, устройство", '<span class="sw on"></span>', "88 410")]
fldt = [(f'<b style="font-weight:500">{a}</b>', f'<span class="t2">{b}</span>', c, d, f'<span class="mono">{e}</span>') for a, b, c, d, e in flds]
inner34 = hdr("Поля актива", "6", None) + f'''
<div class="body"><div class="content">
 <div class="toolbar"><span class="inp" style="width:420px">Название поля</span><span class="btn s p">+ Поле</span></div>
 {table(["Поле" + S, "Тип", "В фильтрах и CSV", ">Заполнено" + SO, "Объекты"], [(a, b, d, e, c) for a, b, c, d, e in fldt], 1)}
</div></div>'''
dr34 = drawer("Проект", "", "Список · хост, система",
 '<div class="card"><h3>Настройка</h3><div class="frm">'
 '<div><div class="lbl">Название</div><div class="inp">Проект</div></div>'
 '<div><div class="lbl">Тип</div><div class="inp">Список ▾</div></div>'
 '<div><div class="lbl">Значения</div><div class="toolbar"><span class="chip">Импортозамещение ×</span><span class="chip">ЦОД-2 2026 ×</span><span class="chip">VDI ×</span><span class="chip d">ещё 11</span></div></div>'
 '<div><div class="lbl">Объекты</div><div class="toolbar"><span class="chip">Хост ×</span><span class="chip">Система ×</span><span class="chip d">+ Объект</span></div></div>'
 '<div style="display:flex;gap:8px;align-items:center;font-size:12.5px"><span class="sw on"></span>Показывать в фильтрах и выгрузке CSV</div>'
 '<div style="display:flex;gap:8px;align-items:center;font-size:12.5px"><span class="sw"></span>Обязательное при взятии в учёт</div></div></div>',
 ["Сохранить", "Удалить поле"])
screen("ext-34-polya-aktiva.html", "Поля актива", 'Администрирование / <b>Поля актива</b>', inner34, dr34)

# ---------- 35. Уязвимости (Хосты → Уязвимости) ----------
vul = [("BDU:2024-05871 · CVE-2024-38063", '<span class="tag m">критическая</span>', "Windows Server 2022 · TCP/IP", "4 210", "1С:ERP, CRM, ещё 38", dot("wa", "есть обновление", WARN)),
       ("BDU:2025-01203 · CVE-2025-21298", '<span class="tag m">критическая</span>', "Windows Server 2019 · OLE", "1 802", "Файловые серверы, ещё 12", dot("wa", "есть обновление", WARN)),
       ("BDU:2024-08816", '<span class="tag y">высокая</span>', "Astra Linux 1.7 · sudo 1.9.5", "612", "Биллинг, Kubernetes", dot("wa", "есть обновление", WARN)),
       ("BDU:2023-07740 · CVE-2023-44487", '<span class="tag y">высокая</span>', "nginx 1.22", "318", "Портал клиентов", dot("ok", "устранена на 212")),
       ("BDU:2021-06107 · CVE-2021-44228", '<span class="tag m">критическая</span>', "Apache Log4j 2.14", "41", "Шина данных", dot("ba", "нет обновления", BAD)),
       ("BDU:2024-04411", '<span class="tag">средняя</span>', "7-Zip 9.20", "2 960", "ПК сотрудников — Москва", dot("wa", "есть обновление", WARN)),
       ("BDU:2024-03190 · CVE-2024-3094", '<span class="tag m">критическая</span>', "xz-utils 5.6.0", "3", "Резервное копирование", dot("wa", "есть обновление", WARN))]
vult = [(f'<a>{a}</a>', b, c, f'<span class="mono">{d}</span>', f'<span class="t2">{e}</span>', f) for a, b, c, d, e, f in vul]
inner35 = hdr("Хосты", "1 024 318", ["Список", "Покрытие", "Поддержка", "Уязвимости"], "Уязвимости") + kpis([("1 284", "уязвимости по версиям ПО", ""), ("97", "критические", "m"), ("8 012", "хостов с критическими", "m"), ("41", "без обновления", "w")], 1) + f'''
<div class="body"><div class="content">
 {fbar("Критические · прод", ["Опасность: критическая", "Среда: прод"], "BDU, CVE, ПО, версия", '<span class="sel-in" style="font-weight:400">База: БДУ ФСТЭК + NVD · 09.12 ▾</span>')}
 {table(["Уязвимость" + S, "Опасность" + S, ">Хостов" + SO, "Устранение" + S, "ПО и версия" + S, "Системы"], [(a, b, d, f, c, e) for a, b, c, d, e, f in vult], 0)}
</div></div>'''
dr35 = drawer("BDU:2024-05871", '<span class="tag m">критическая</span>', "CVE-2024-38063 · CVSS 9.8 · Windows TCP/IP, IPv6",
 '<div class="card"><h3>Затронуто</h3><div class="lst"><div>Хостов<b>4 210 · прод 3 106</b></div><div>Систем<b>40 · высокая критичность 12</b></div><div>Версии<b>сборки до 20348.2655</b></div><div>Устранение<b>обновление KB5041160</b></div><div>Найдено<b>по версиям ПО · 14.08.2024</b></div></div></div>'
 '<div class="card"><h3>Системы</h3><table style="font-size:12.5px"><tbody><tr><td>1С:ERP</td><td class="mono" ' + R + '>72</td></tr><tr><td>CRM</td><td class="mono" ' + R + '>58</td></tr><tr><td>Active Directory</td><td class="mono" ' + R + '>12</td></tr><tr><td class="muted">ещё 37</td><td class="mono" ' + R + '>3 964</td></tr></tbody></table></div>',
 ["Показать хосты", "Создать обращение", "Принять риск"])
screen("ext-35-uyazvimosti.html", "Хосты", 'Реестр / <b>Хосты</b>', inner35, dr35)

# ---------- 36. Облака РФ (Источники → платформы) ----------
pl = [('<span class="ico">V</span>vCenter vc01', "VMware vSphere", "ЦОД-1", "48 гипервизоров · 2 140 ВМ", dot("ok", "сегодня 10:00")),
      ('<span class="ico">Z</span>zVirt zv-msk', "zVirt", "ЦОД-2", "12 гипервизоров · 410 ВМ", dot("ok", "сегодня 10:00")),
      ('<span class="ico">P</span>Proxmox pve-spb', "Proxmox VE", "Офис СПб", "6 гипервизоров · 88 ВМ", dot("ok", "сегодня 09:45")),
      ('<span class="ico">Y</span>Yandex Cloud · prod', "Yandex Cloud", "облако", "3 каталога · 214 ВМ", dot("ok", "сегодня 10:05")),
      ('<span class="ico">K</span>VK Cloud · analytics', "VK Cloud", "облако", "2 проекта · 61 ВМ", dot("wa", "6 ч назад", WARN)),
      ('<span class="ico">S</span>SberCloud · test', "SberCloud", "облако", "1 проект · 24 ВМ", dot("ba", "ключ отклонён", BAD)),
      ('<span class="ico">K</span>k8s-prod', "Kubernetes", "ЦОД-1", "18 узлов · 42 пространства имён", dot("ok", "сегодня 10:02")),
      ('<span class="ico">A</span>corp.local', "Active Directory", "все", "116 830 объектов", dot("ok", "сегодня 09:30"))]
inner36 = hdr("Источники", "", ["Агенты", "Коллекторы", "Платформы", "Импорт"], "Платформы") + kpis([("8", "платформ", ""), ("3", "облака", ""), ("2 937", "ВМ", ""), ("1", "ошибка сбора", "m")], 0) + f'''
<div class="body"><div class="content">
 {fbar("Все платформы", ["Тип: все"], "Название, тип", '<span class="btn s p">+ Платформа</span>', save=False)}
 {table(["Платформа" + S, "Последний сбор" + SO, "Тип" + S, "Площадка" + S, "Состав"], [(a, e, b, c, d) for a, b, c, d, e in pl], 3)}
</div></div>'''
dr36 = drawer("Yandex Cloud · prod", '<span class="tag g">сбор идёт</span>', "Облако · организация «Компания» · 3 каталога",
 '<div class="card"><h3>Подключение</h3><div class="frm">'
 '<div><div class="lbl">Тип</div><div class="seg"><span class="on">Yandex Cloud</span><span>VK Cloud</span><span>SberCloud</span></div></div>'
 '<div><div class="lbl">Учётные данные</div><div class="inp">сервисный аккаунт takt-reader · ключ сохранён ▾</div></div>'
 '<div><div class="lbl">Каталоги</div><div class="toolbar"><span class="chip">prod ×</span><span class="chip">shared ×</span><span class="chip">dmz ×</span><span class="chip d">+ Каталог</span></div></div>'
 '<div><div class="lbl">Расписание</div><div class="inp">каждый час ▾</div></div></div></div>'
 '<div class="card"><h3>Собрано</h3><div class="lst"><div>ВМ<b>214</b></div><div>Диски<b>402</b></div><div>Сети и подсети<b>9 · 31</b></div><div>Группы безопасности<b>47</b></div><div>Внешние адреса<b>12</b></div></div></div>',
 ["Собрать сейчас", "Проверить подключение"])
screen("ext-36-oblaka.html", "Источники", 'Сбор данных / <b>Источники</b>', inner36, dr36)

# ---------- 37. Kubernetes (карточка платформы) ----------
ns = [("billing", "Биллинг", "прод", "24", "12", "pg-operator:1.21, billing-api:4.8.2", dot("ok", "норма")),
      ("crm", "CRM", "прод", "36", "18", "crm-web:7.2.0, crm-worker:7.2.0", dot("wa", "2 перезапуска", WARN)),
      ("portal", "Портал клиентов", "прод", "18", "9", "portal:2026.12.1, nginx:1.27", dot("ok", "норма")),
      ("bus", "Шина данных", "прод", "12", "6", "kafka:3.7, log4j-bridge:2.14", dot("ba", "уязвимый образ", BAD)),
      ("monitoring", "Мониторинг", "прод", "22", "11", "prometheus:2.53, grafana:11.1", dot("ok", "норма")),
      ("ingress", '<span class="muted">вне систем</span>', "—", "6", "3", "ingress-nginx:1.11", dot("ok", "норма")),
      ("dev-sandbox", '<span class="muted">вне систем</span>', "разработка", "41", "20", "ещё 14 образов", dot("wa", "нет владельца", WARN))]
nst = [(f'<a>{a}</a>', b, f'<span class="t2">{c}</span>', f'<span class="mono">{d}</span>', f'<span class="mono">{e}</span>', f'<span class="t2">{f}</span>', h) for a, b, c, d, e, f, h in ns]
inner37 = '''<div class="hdr" style="padding-bottom:0"><h1>k8s-prod <span class="tag">Kubernetes 1.30</span> <span class="tag crit" style="font-size:12px">высокая</span></h1>
<div class="tabs" style="border-bottom:1px solid var(--line)"><span>Обзор</span><span>Узлы · 18</span><span class="on">Пространства имён · 42</span><span>Образы · 126</span><span>История</span></div></div>
''' + kpis([("18", "узлов · 18 хостов в реестре", ""), ("42", "пространства имён", ""), ("612", "подов", ""), ("126", "образов", ""), ("3", "образа с критическими уязвимостями", "m")], 1) + f'''
<div class="body"><div class="content">
 {fbar("Все", ["Среда: все"], "Пространство имён, система, образ")}
 {table(["Пространство имён" + S, "Система" + S, "Состояние" + SO, "Среда" + S, ">Подов" + S, ">Развёртываний" + S, "Образы"], [(a, b, h, c, d, e, f) for a, b, c, d, e, f, h in nst], 3)}
</div></div>'''
dr37 = drawer("bus", '<span class="tag m">уязвимый образ</span>', "k8s-prod · Шина данных · прод · Интеграция",
 '<div class="card"><h3>Образы</h3><table style="font-size:12.5px"><tbody><tr><td class="mono">kafka:3.7</td><td ' + R + '>' + dot("ok", "норма") + '</td></tr>'
 '<tr><td class="mono">log4j-bridge:2.14</td><td ' + R + '>' + dot("ba", "BDU:2021-06107", BAD) + '</td></tr><tr><td class="mono">schema-registry:7.6</td><td ' + R + '>' + dot("ok", "норма") + '</td></tr></tbody></table></div>'
 '<div class="card"><h3>Узлы</h3><div class="lst"><div>msk1-k8s-w031<b>4 пода</b></div><div>msk1-k8s-w033<b>5 подов</b></div><div>msk1-k8s-w036<b>3 пода</b></div></div></div>',
 ["Открыть систему", "Создать обращение"])
screen("ext-37-kubernetes.html", "Системы", 'Реестр / Системы / <b>k8s-prod</b>', inner37, dr37)

# ---------- 38. Договоры и стоимость ----------
ct = [("ДП-2024/118", "Поддержка Dell ProSupport", "ООО «Техносервис»", "412", "4 812 000 ₽", dot("wa", "до 31.12.2026", WARN)),
      ("ДЛ-2023/07", "Лизинг серверов Huawei", "ООО «Сбер Лизинг»", "64", "1 920 000 ₽/мес", dot("ok", "до 06.2028")),
      ("ДП-2025/031", "Техподдержка Astra Linux", "ГК «Астра»", "2 810", "3 140 000 ₽", dot("ok", "до 03.2027")),
      ("ДЛ-2025/044", "Лицензии 1С:ERP", "ООО «1С-Рарус»", "96", "6 400 000 ₽", dot("ok", "бессрочно")),
      ("ДП-2022/210", "Поддержка HP Gen9", "ООО «ИнфоТех»", "38", "860 000 ₽", dot("ba", "закончился 03.2025", BAD)),
      ("ДА-2026/002", "Аренда стоек ЦОД-2", "ООО «ДатаПро»", "6 стоек", "540 000 ₽/мес", dot("ok", "до 12.2027"))]
ctt = [(f'<a>{a}</a>', b, f'<span class="t2">{c}</span>', f'<span class="mono">{d}</span>', f'<span class="mono">{e}</span>', f) for a, b, c, d, e, f in ct]
inner38 = hdr("Договоры", "48", ["Договоры", "Стоимость"], "Договоры") + kpis([("48", "договоров", ""), ("3", "заканчиваются за 90 дн", "w"), ("2", "закончились", "m"), ("38 640 112 ₽", "стоимость в год", "")], 1) + f'''
<div class="body"><div class="content">
 {fbar("Действующие", ["Состояние: действует"], "Номер, предмет, контрагент", '<span class="btn s p">+ Договор</span>')}
 {table(["Номер" + S, "Срок" + SO, "Предмет" + S, "Контрагент" + S, ">Активов" + S, ">Сумма" + S], [(a, f, b, c, d, e) for a, b, c, d, e, f in ctt], 0)}
</div></div>'''
dr38 = drawer("ДП-2024/118", '<span class="tag y">до 31.12.2026</span>', "Поддержка Dell ProSupport · ООО «Техносервис»",
 '<div class="card"><h3>Договор</h3><div class="lst"><div>Вид<b>поддержка оборудования</b></div><div>Срок<b>01.01.2024 — 31.12.2026</b></div><div>Сумма<b>4 812 000 ₽ · 1 604 000 ₽ в год</b></div><div>Ответственный<b>Иванов А. И.</b></div><div>Документ<b><a>ДП-2024-118.pdf</a></b></div></div></div>'
 '<div class="card"><h3>Активы · 412</h3><table style="font-size:12.5px"><tbody><tr><td>Dell R750</td><td class="mono" ' + R + '>214</td></tr><tr><td>Dell R640</td><td class="mono" ' + R + '>132</td></tr><tr><td>Dell R740xd</td><td class="mono" ' + R + '>66</td></tr></tbody></table></div>'
 '<div class="card"><h3>Стоимость активов</h3><div class="lst"><div>Балансовая<b>61 800 000 ₽</b></div><div>Амортизация<b>5 лет · остаток 24 720 000 ₽</b></div></div></div>',
 ["Продлить", "Показать активы"])
screen("ext-38-dogovory.html", "Договоры", 'Работа / <b>Договоры</b>', inner38, dr38)
