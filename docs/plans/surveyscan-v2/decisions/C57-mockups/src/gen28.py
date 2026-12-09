# Макеты 28–32 (чат 3b, 09.12): идеи ведущих ITAM в нашем стиле (decisions/itam-analysis.md).
# 28 покрытие источниками, 29 готовые представления, 30 поддержка и гарантия, 31 схема — устройства без связей,
# 32 площадки — качество данных и заполненность подсетей. Запуск: python3 gen28.py && node shot.js 28-*.html 29-*.html ...
import pathlib, importlib.util, builtins, re
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g58", D / "gen58.py"); g = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(g); builtins.print = _p
for f in D.glob("2[2-6]-*.html"):
    f.unlink()
top, page, fbar, S, SO = g.top, g.page, g.fbar, g.SRT, g.SRT_ON
R = 'style="text-align:right"'
OKc, WAc, BAc = "var(--ok)", "#B7860F", "var(--magenta)"
CSS = '''<style>.cov td.c{text-align:center}.y{color:var(--ok);font-weight:700}.n{color:var(--magenta);font-weight:700}.na{color:#B8C0CC}
.vg{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.vg .card table td{font-size:12.5px}
.lib-it{display:flex;justify-content:space-between;padding:6px 14px;font-size:12.5px;border-bottom:1px solid var(--line-2)}.lib-it b{font-weight:400;color:var(--muted)}
.meter{display:inline-block;width:80px;height:7px;border-radius:4px;background:var(--line-2);overflow:hidden;vertical-align:1px}.meter i{display:block;height:100%}</style>'''

def tabs(on, items):
    return '<div class="tabs" style="border-bottom:1px solid var(--line)">' + "".join(f'<span class="{"on" if x == on else ""}">{x}</span>' for x in items) + '</div>'

# ---------- 28. «Хосты → Покрытие» ----------
SRC = ["Агент", "Коллектор", "AD", "Платформа", "Антивирус", "Мониторинг"]
rows = [("msk1-app-0412", "1С:ERP", "yyyyyy"), ("msk1-app-0413", "1С:ERP", "yyyyny"), ("msk1-sql-21", "1С:ERP", "yyyyny"),
        ("msk1-rds-101", "—", "nyynyn"), ("msk1-web-14", "Портал клиентов", "yyy-yy"), ("pg-bill-03", "—", "ny-nnn"),
        ("msk1-k8s-w031", "Kubernetes", "yy-yyy"), ("crm-db-02", "CRM", "nnynny"), ("msk1-pc-1187", "ПК сотрудников", "yyn-yn"),
        ("msk1-git-01", "—", "yynyyn")]
sym = {"y": '<span class="y">✓</span>', "n": '<span class="n">—</span>', "-": '<span class="na">н/п</span>'}
tr = ""
for h, sysn, m in rows:
    gaps = m.count("n")
    tr += f'<tr><td><a>{h}</a></td><td class="t2">{sysn}</td>' + "".join(f'<td class="c">{sym[c]}</td>' for c in m) + f'<td {R}>{"<span class=n>" + str(gaps) + "</span>" if gaps else "<span class=muted>0</span>"}</td></tr>'
tot = [("Агент", 94.1, "60 412"), ("Коллектор", 99.2, "8 210"), ("AD", 88.6, "116 830"), ("Платформа", 97.3, "3 690"), ("Антивирус", 96.0, "40 977"), ("Мониторинг", 71.4, "292 640")]
cov = "".join(f'<td class="c"><div class="mono" style="font-weight:600;color:{OKc if p >= 95 else (WAc if p >= 85 else BAc)}">{p:.1f} %</div><div class="muted" style="font-size:11px">нет: {n}</div></td>' for s_, p, n in tot)
inner28 = top('Реестр / <b>Хосты</b>') + CSS + '''<div class="hdr" style="padding-bottom:0"><h1>Хосты <span class="muted" style="font-size:13px;font-family:Inter;font-weight:400">1 024 318</span></h1>''' + tabs("Покрытие", ["Список", "Покрытие", "Поддержка"]) + '''</div>
<div class="body"><div class="content">
 ''' + fbar("Серверы · прод", ["Тип: сервер", "Среда: прод"], "Имя, IP, система") + '''
 <div class="toolbar"><span class="chip">Без агента · 3 812</span><span class="chip">Без антивируса · 2 311</span><span class="chip">Нет в AD · 7 140</span><span class="chip">Нет в мониторинге · 18 290</span><span class="chip d">Два и более пробела · 1 204</span></div>
 <div class="card cov" style="overflow:hidden"><table><thead><tr><th>Хост''' + S + '''</th><th>Система</th>''' + "".join(f'<th style="text-align:center">{x}{S}</th>' for x in SRC) + f'''<th {R}>Пробелы{SO}</th></tr>
 <tr style="background:#FAFBFC"><td colspan="2" class="t2" style="font-size:12px">Покрытие по фильтру · 64 214 хостов</td>{cov}<td></td></tr></thead><tbody>''' + tr + '''</tbody></table>
 <div class="t2" style="padding:8px 12px;font-size:12px">н/п — не применяется · 100 на странице ▾ · <a>Далее →</a></div></div>
</div>
<div class="side-r" style="width:330px">
 <b style="font-size:14px">pg-bill-03 · 4 пробела</b>
 <table style="font-size:12.5px"><tbody>
  <tr><td style="text-align:left"><span class="dot ba"></span>Агент</td><td class="t2">не установлен</td></tr>
  <tr><td style="text-align:left"><span class="dot ok"></span>Коллектор</td><td class="t2">сегодня 02:00 · db-prod</td></tr>
  <tr><td style="text-align:left"><span class="dot ba"></span>Платформа</td><td class="t2">нет в vCenter vc01</td></tr>
  <tr><td style="text-align:left"><span class="dot ba"></span>Антивирус</td><td class="t2">нет данных (нет агента)</td></tr>
  <tr><td style="text-align:left"><span class="dot ba"></span>Мониторинг</td><td class="t2">не подключён</td></tr></tbody></table>
 <div class="toolbar"><span class="btn s p">Установить агент…</span><span class="btn s">Взять на мониторинг</span></div>
</div></div>'''
page("28-pokrytie.html", "Хосты", inner28)

# ---------- 29. Готовые представления ----------
groups = [("Актуальность", [("Устарели больше 3 дней", "1 204"), ("Нет связи с агентом больше 24 ч", "612"), ("Новые устройства за 7 дней", "312"), ("Пропали из сети", "18")]),
          ("Безопасность", [("Без антивируса", "2 311"), ("Новые локальные администраторы за 7 дней", "46"), ("Открыт RDP наружу", "7"), ("ОС без поддержки", "3 980")]),
          ("Учёт", [("Хосты вне систем", "211 918"), ("Без ответственного", "58 102"), ("Без площадки", "2 318"), ("Расхождения IP", "214")]),
          ("Покрытие", [("Без агента", "3 812"), ("Нет в AD", "7 140"), ("Нет в мониторинге", "18 290"), ("Два и более пробела", "1 204")]),
          ("Жизненный цикл", [("Гарантия заканчивается за 90 дней", "86"), ("ПО без поддержки производителя", "1 412"), ("Старше 5 лет", "4 105"), ("Выведены из учёта за месяц", "37")]),
          ("Мои", [("Windows прод ЦОД-1", "614 140"), ("Серверы · прод", "64 214"), ("Общие: Дежурная смена", "—"), ("+ Сохранить текущее", "")])]
cards = ""
for t, its in groups:
    cards += f'<div class="card"><h3>{t}<span class="r">{len(its)}</span></h3>' + "".join(f'<div class="lib-it"><a{" style=color:var(--text-2)" if it.startswith("+") else ""}>{it}</a><b>{n}</b></div>' for it, n in its) + '</div>'
inner29 = top('Реестр / Хосты / <b>Готовые представления</b>') + CSS + '''<div class="body"><div class="content">
 <div class="ph" style="display:flex;align-items:center;gap:10px"><h1 style="font-family:Manrope;font-size:21px">Готовые представления</h1><span class="muted">24 готовых · 3 моих</span><span class="inp" style="margin-left:auto;width:280px">Поиск представления</span></div>
 <div class="vg">''' + cards + '''</div>
</div>
<div class="side-r" style="width:330px">
 <b style="font-size:14px">ОС без поддержки</b>
 <div class="t2" style="font-size:12.5px">3 980 хостов</div>
 <div class="card"><h3>Фильтр</h3><div style="padding:10px 14px;display:flex;gap:6px;flex-wrap:wrap"><span class="chip">Поддержка ОС: закончилась</span><span class="chip">Состояние: в учёте</span></div></div>
 <div class="card"><h3>Колонки</h3><div class="ulist" style="padding:10px 14px;font-size:12.5px">Хост · ОС · Поддержка до · Система · Ответственный</div></div>
 <div class="toolbar"><span class="btn s p">Открыть</span><span class="btn s">Копия в «Мои»</span><span class="btn s">Выгрузить CSV</span></div>
</div></div>'''
page("29-gotovye-predstavleniya.html", "Хосты", inner29)

# ---------- 30. Поддержка и гарантия ----------
hs = [("msk1-app-0412", "Windows Server 2022", "2031", "ok", "2031", "Dell R750 · ВМ", "—"),
      ("msk1-dc-02", "Windows Server 2016", "12.01.2027", "wa", "через 34 дн", "Dell R640", "08.2027"),
      ("msk1-fs-07", "Windows Server 2012 R2", "закончилась", "ba", "10.10.2023", "HP DL380 Gen9", "закончилась"),
      ("pg-bill-03", "Astra Linux 1.6", "закончилась", "ba", "06.2024", "ВМ", "—"),
      ("msk1-pg-11", "Astra Linux 1.7", "2027", "ok", "—", "ВМ", "—"),
      ("crm-app-03", "RED OS 7.3", "2028", "ok", "—", "Huawei 2288H V5", "через 61 дн"),
      ("msk1-print-01", "Windows Server 2008 R2", "закончилась", "ba", "01.2020", "ВМ", "—"),
      ("msk1-bkp-01", "RED OS 8", "2030", "ok", "—", "Dell R740xd", "закончилась")]
def stc(v):
    return BAc if v == "закончилась" else (WAc if v.startswith("через") else "var(--text)")
t30 = "".join(f'<tr><td><a>{a}</a></td><td>{b}</td><td><span class="dot {d}"></span><span style="color:{stc(c) if d != "ok" else "var(--text)"}">{c if d != "wa" else e}</span></td><td>{f}</td><td style="color:{stc(gq)}">{gq}</td></tr>' for a, b, c, d, e, f, gq in hs)
inner30 = top('Реестр / <b>Хосты</b>') + CSS + '''<div class="hdr" style="padding-bottom:0"><h1>Хосты <span class="muted" style="font-size:13px;font-family:Inter;font-weight:400">1 024 318</span></h1>''' + tabs("Поддержка", ["Список", "Покрытие", "Поддержка"]) + '''</div>
<div class="kpis"><div class="kpi m on"><b>3 980</b>ОС без поддержки</div><div class="kpi w"><b>212</b>поддержка заканчивается за 90 дн</div><div class="kpi m"><b>1 412</b>ПО без поддержки</div><div class="kpi w"><b>86</b>гарантия заканчивается за 90 дн</div></div>
<div class="body"><div class="content">
 ''' + fbar("ОС без поддержки", ["Поддержка ОС: закончилась"], "Имя, ОС, модель") + '''
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Хост''' + S + '''</th><th>ОС''' + S + '''</th><th>Поддержка ОС''' + SO + '''</th><th>Оборудование''' + S + '''</th><th>Гарантия''' + S + '''</th></tr></thead><tbody>''' + t30 + '''</tbody></table></div>
</div>
<div class="side-r" style="width:340px">
 <b style="font-size:14px">msk1-fs-07</b><span class="t2" style="font-size:12.5px">карточка хоста</span>
 <div class="card"><h3>Жизненный цикл</h3><dl class="kv" style="padding:10px 14px">
  <dt>ОС</dt><dd>Windows Server 2012 R2 · <span style="color:var(--magenta)">поддержка закончилась 10.10.2023</span></dd>
  <dt>Оборудование</dt><dd>HP DL380 Gen9 · сер. CZ2918XXXX</dd>
  <dt>Гарантия</dt><dd><span style="color:var(--magenta)">закончилась 03.2022</span></dd>
  <dt>Ввод в работу</dt><dd>04.2017 · 9 лет</dd>
  <dt>ПО без поддержки</dt><dd>3 · Java 8, 7-Zip 9.20, Office 2013</dd></dl></div>
</div></div>'''
# 30a — по умолчанию: список на всю ширину; 30b — выбрана строка: панель выезжает справа поверх списка
DRAWER_CSS = """<style>.main{position:relative}.drawer{position:absolute;top:48px;right:0;bottom:0;width:380px;background:#fff;border-left:1px solid var(--line);
box-shadow:-10px 0 28px rgba(15,26,43,.14);padding:14px 16px;display:flex;flex-direction:column;gap:12px;z-index:6}
.drawer .x{margin-left:auto;width:28px;height:28px;border-radius:6px;border:1px solid var(--line);display:grid;place-items:center;color:var(--text-2)}
tr.pick td{background:#EEF5FB}tr.pick td:first-child{box-shadow:inset 3px 0 0 var(--blue)}</style>"""
i0 = inner30.index('<div class="side-r"'); i1 = inner30.rindex('</div></div>')
drawer_body = inner30[i0:i1].replace('<div class="side-r" style="width:340px">', '').replace('<b style="font-size:14px">msk1-fs-07</b><span class="t2" style="font-size:12.5px">карточка хоста</span>', '')
full = inner30[:i0] + '</div>'
page("30a-podderzhka-spisok.html", "Хосты", DRAWER_CSS + full)
pick = full.replace('<tr><td><a>msk1-fs-07</a>', '<tr class="pick"><td><a>msk1-fs-07</a>')
drawer = ('<div class="drawer"><div style="display:flex;align-items:center;gap:8px"><h2 style="font-family:Manrope;font-size:19px">msk1-fs-07</h2>'
          '<span class="tag m">поддержка закончилась</span><span class="x">×</span></div>'
          '<div class="t2" style="font-size:12.5px">Windows Server 2012 R2 · 10.10.2.7 · Файловые серверы</div>'
          + drawer_body +
          '<div class="toolbar"><span class="btn s p">Открыть карточку</span><span class="btn s">Создать обращение</span></div></div>')
page("30b-podderzhka-vybran-host.html", "Хосты", DRAWER_CSS + pick + drawer)

# ---------- 31. Схема сети 11b + «Без связей» ----------
spec2 = importlib.util.spec_from_file_location("m", D / "gen27m.py"); M = importlib.util.module_from_spec(spec2)
builtins.print = lambda *a, **k: None
spec2.loader.exec_module(M); builtins.print = _p
src = (D / "27m-b-zagruzka.html").read_text()
for f in D.glob("27[mlzi]-*.html"):
    f.unlink()
orph = [("srv", "pg-bill-03", "10.10.6.40", "нет LLDP и MAC в таблицах"), ("arm", "msk1-pc-1187", "10.10.8.211", "порт не найден"), ("prn", "10.10.9.90", "10.10.9.90", "только ответ на ping"),
        ("unk", "10.30.0.14", "10.30.0.14", "за маршрутизатором"), ("sw", "msk1-sw-old", "10.10.1.250", "SNMP не отвечает"), ("srv", "spb-fs-01", "10.20.3.14", "коллектор не на связи"), ("srv", "ещё 1", "", "")]
rows31 = "".join(f'<tr><td style="text-align:left"><b style="font-weight:500">{n}</b><div class="muted" style="font-size:11px">{ip} · {why}</div></td><td><a>Связать…</a></td></tr>' if ip else f'<tr><td style="text-align:left" class="muted">{n}</td><td></td></tr>' for k, n, ip, why in orph)
side31 = f'''<div class="side-r" style="width:360px">
 <div style="display:flex;align-items:center;gap:8px"><b style="font-size:14px">Без связей · 7</b><span class="tag y" style="margin-left:auto">схема неполная</span></div>
 
 <div class="card"><table style="font-size:12.5px">{rows31}</table></div>
 <div class="pop" style="position:static;box-shadow:none;border-color:#CFE2EF;background:#F7FBFE">
  <b style="font-size:13px">Связать pg-bill-03</b>
  <div class="inp" style="color:var(--text)">Коммутатор: msk1-acc-04 ▾</div><div class="inp" style="color:var(--text)">Порт: Gi0/0/22 ▾</div>
  <div style="display:flex;gap:8px;justify-content:flex-end"><span class="btn s">Отмена</span><span class="btn s p">Связать</span></div></div>
</div>'''
src = re.sub(r'<div class="side-r".*?</div></div>(?=</div></body>)', side31 + '</div>', src, flags=re.S)
src = src.replace('4 812 хостов · коллектор col-msk1-01</text>', '4 812 хостов · коллектор col-msk1-01</text><g transform="translate(470,13)"><rect width="110" height="24" rx="12" fill="#FBF3DC"/><text x="55" y="16" text-anchor="middle" style="font-size:11px;font-weight:600;fill:#9A7110">Без связей · 7</text></g>', 1)
(D / "31-shema-bez-svyazey.html").write_text(src)

# ---------- 32. Площадки — качество данных и заполненность подсетей ----------
def meter(p, inv=False):
    c = (OKc if p >= 90 else (WAc if p >= 75 else BAc)) if not inv else (OKc if p < 70 else (WAc if p < 90 else BAc))
    return f'<span class="meter"><i style="width:{p}%;background:{c}"></i></span> <span class="mono">{p} %</span>'
segs = [("app-prod", "10.10.4.0/24", 212, 254, 3), ("db-prod", "10.10.6.0/24", 64, 254, 1), ("mgmt", "10.10.1.0/24", 41, 254, 0), ("office", "10.10.8.0/22", 688, 1022, 14), ("vdi", "10.10.12.0/23", 454, 510, 0)]
t32 = "".join(f'<tr><td>{n}</td><td class="mono">{net}</td><td>{meter(round(u / t * 100), True)}</td><td class="mono" {R}>{t - u}</td><td class="mono" {R}>{"<span class=n>" + str(x) + "</span>" if x else "0"}</td></tr>' for n, net, u, t, x in segs)
inner32 = top('Сбор данных / Площадки / <b>ЦОД-1 · Москва</b>') + CSS + '''<div class="hdr" style="padding-bottom:0"><div class="path">Площадка</div><h1>ЦОД-1 · Москва <span class="tag g">норма</span></h1>''' + tabs("Качество данных", ["Коллекторы и сегменты", "Качество данных", "Адреса", "Помещения и стойки"]) + '''</div>
<div class="body"><div class="content">
 <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px">
  <div class="tile"><small>Полнота</small><b style="color:var(--ok)">92 %</b><div class="t2" style="font-size:12px">заполнены система, ответственный, площадка</div></div>
  <div class="tile"><small>Корректность</small><b style="color:#B7860F">88 %</b><div class="t2" style="font-size:12px">214 расхождений, 37 дублей</div></div>
  <div class="tile"><small>Актуальность</small><b style="color:var(--ok)">96 %</b><div class="t2" style="font-size:12px">сбор не старше 24 ч</div></div></div>
 <div class="card" style="overflow:hidden"><h3>Полнота по полям<span class="r"><a>все поля →</a></span></h3><table><thead><tr><th>Поле</th><th>Заполнено</th><th ''' + R + '''>Пусто</th></tr></thead><tbody>
  <tr><td>Система</td><td>''' + meter(84) + '''</td><td class="mono" ''' + R + '''><a>770</a></td></tr>
  <tr><td>Ответственный</td><td>''' + meter(91) + '''</td><td class="mono" ''' + R + '''><a>433</a></td></tr>
  <tr><td>Площадка и сегмент</td><td>''' + meter(99) + '''</td><td class="mono" ''' + R + '''><a>12</a></td></tr>
  <tr><td>Стойка (физические)</td><td>''' + meter(72) + '''</td><td class="mono" ''' + R + '''><a>51</a></td></tr>
  <tr><td>Критичность системы</td><td>''' + meter(100) + '''</td><td class="mono" ''' + R + '''>0</td></tr></tbody></table></div>
 <div class="card" style="overflow:hidden"><h3>Заполненность сегментов<span class="r"><a>все адреса →</a></span></h3><table><thead><tr><th>Сегмент</th><th>Сеть</th><th>Занято адресов</th><th ''' + R + '''>Свободно</th><th ''' + R + '''>Адреса без хоста в реестре</th></tr></thead><tbody>''' + t32 + '''</tbody></table></div>
</div>
<div class="side-r" style="width:330px">
 <b style="font-size:14px">По площадкам</b>
 <table style="font-size:12.5px"><thead><tr><th>Площадка</th><th>Полнота</th><th>Корр.</th></tr></thead><tbody>
  <tr class="sel"><td style="text-align:left">ЦОД-1</td><td>92 %</td><td style="color:#B7860F">88 %</td></tr>
  <tr><td style="text-align:left">ЦОД-2</td><td>95 %</td><td>97 %</td></tr>
  <tr><td style="text-align:left">Офис СПб</td><td style="color:var(--magenta)">71 %</td><td>93 %</td></tr>
  <tr><td style="text-align:left">Филиал Казань</td><td style="color:#B7860F">83 %</td><td>95 %</td></tr></tbody></table>
</div></div>'''
page("32-kachestvo-dannyh.html", "Площадки", inner32)
