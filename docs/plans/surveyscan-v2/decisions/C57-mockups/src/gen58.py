# Макеты 22–26, версия 3 (чат 3b, 04.12): версия 1 без лишнего — без пояснений и легенд, метки при наведении,
# на хосте сразу ОС, ПО, пользователи и группы. Версии 1 и 2 — gen58v1.py, gen58v2.py.
# Меню и подписи — по проекту глоссария (decisions/glossary.md). Запуск: python3 gen58.py && node shot.js 2*.html
import pathlib, re
D = pathlib.Path(__file__).parent

def side(active):
    items = [("РЕЕСТР", [("Состояние", ""), ("Системы", "486"), ("Компоненты", "3 912"), ("Хосты", "1,02 млн"), ("Схема сети", ""), ("Сверка", "214")]),
             ("СБОР ДАННЫХ", [("Площадки", "6"), ("Обнаружение", "312"), ("Источники", ""), ("Автономный аудит", "")]),
             ("РАБОТА", [("Тревоги", "7"), ("Мои задачи", "17"), ("Обращения", "96"), ("Склад", ""), ("Договоры", "")]),
             ("АДМИНИСТРИРОВАНИЕ", [("Оргструктура", ""), ("Доступ", ""), ("Поля актива", ""), ("Мониторинг", ""), ("Метки", ""), ("Интеграции", "")])]
    h = '<aside class="side"><div class="brand"><i>т</i>такт <small>каталог</small></div>'
    for g, its in items:
        h += f'<div class="grp">{g}</div>'
        for n, c in its:
            h += f'<div class="nav{" on" if n == active else ""}">{n}<b>{c}</b></div>'
    return h + '<div class="foot">Сбор идёт · 6 площадок</div></aside>'

def top(crumb):
    return f'<div class="top"><div class="crumb">{crumb}</div><div class="search">Поиск: система, компонент, хост, IP, ПО <kbd>Ctrl K</kbd></div><div class="ava">АИ</div></div>'

def co(x, y, w, n, text):
    # маркер у элемента + пояснение в легенде (не закрывает экран)
    return (f'<span class="num" style="position:absolute;left:{x}px;top:{y}px;z-index:6;box-shadow:0 0 0 2px #fff">{n}</span>', f'<div style="flex:1"><span class="num">{n}</span>{text}</div>')

def legend(calls, x=228, y=930, w=1140):
    marks = "".join(c[0] for c in calls)
    return marks + f'<div class="callout" style="left:{x}px;top:{y}px;width:{w}px;display:flex;gap:16px">' + "".join(c[1] for c in calls) + '</div>'

EXTRA = '''<style>
.cb{display:inline-block;width:13px;height:13px;border:1.5px solid #AEB7C4;border-radius:3px;vertical-align:-2px;background:#fff}
.cb.on{background:var(--blue);border-color:var(--blue);box-shadow:inset 0 0 0 2px #fff}
.actbar{display:flex;align-items:center;gap:8px;background:#E6F1F8;border:1px solid #CFE2EF;border-radius:6px;padding:6px 10px;font-size:12.5px}
.inp{border:1px solid var(--line);border-radius:6px;padding:7px 10px;background:#fff;color:var(--muted)}
.lbl{font-size:11.5px;color:var(--muted);margin-bottom:3px}
.pop{position:absolute;background:#fff;border:1px solid var(--line);border-radius:8px;box-shadow:0 8px 24px rgba(15,26,43,.16);padding:12px 14px;display:flex;flex-direction:column;gap:9px;z-index:4}
.ico{display:inline-grid;place-items:center;width:20px;height:20px;border-radius:5px;background:var(--line-2);color:var(--text-2);font-size:10.5px;font-weight:600;margin-right:6px;vertical-align:-1px}
.tile{background:#fff;border:1px solid var(--line);border-radius:8px;padding:10px 14px}
.tile small{display:block;color:var(--muted);font-size:11.5px;margin-bottom:3px}.tile b{font-family:Manrope;font-size:19px}
.chain{display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:13px}.chain i{font-style:normal;color:var(--muted)}
.tip{position:absolute;background:var(--navy);color:#fff;border-radius:6px;padding:6px 9px;font-size:12px;z-index:4;box-shadow:0 4px 12px rgba(0,0,0,.2);display:flex;gap:5px;align-items:center}
.tip .tag{font-size:11px;padding:1px 7px}
.ulist{display:flex;flex-direction:column;gap:7px;padding:10px 14px;font-size:12.5px}
</style>'''

SRT = ' <span style="color:#B8C0CC;font-size:10px">⇅</span>'
SRT_ON = ' <span style="color:var(--magenta);font-size:10px">▼</span>'

def fbar(view, chips, search, extra="", save=True):
    """Общий шаблон «панель фильтров»: представление · чипы · + Фильтр · поиск · сохранить."""
    h = f'<div style="display:flex;flex-direction:column;gap:7px"><div class="toolbar"><span class="sel-in">Представление: {view} ▾</span>'
    h += f'<span class="inp" style="flex:1">{search}</span>{extra}'
    if save:
        h += '<span class="btn s">Сохранить</span>'
    h += '</div><div class="toolbar">' + "".join(f'<span class="chip">{c} ×</span>' for c in chips)
    return h + '<span class="chip d">+ Фильтр</span><span class="muted" style="font-size:12px;margin-left:4px">Сбросить</span></div></div>'

def mini(chips):
    """Компактная панель фильтров в шапке блока карточки."""
    return '<span class="r" style="display:flex;gap:6px;align-items:center">' + "".join(f'<span class="chip{" d" if c.startswith("+") else ""}" style="padding:2px 8px;font-size:11.5px">{c}</span>' for c in chips) + '</span>'

def page(name, active, inner, calls=()):
    calls = ""
    inner = re.sub(r'<div class="note"[^>]*>.*?</div>', '', inner, flags=re.S)
    (D / name).write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css">{EXTRA}</head><body>{side(active)}<div class="main">{inner}</div>{calls}</body></html>')

# 22 — «Обнаружение»
devs = [
 ("on", "10.10.4.57", "msk1-app-0431.corp.local", "С", "Windows Server 2022", "135 445 3389 5985", "app-prod · col-msk1-01", "сегодня 02:00", ("m", "не в учёте")),
 ("on", "10.10.4.58", "msk1-app-0432.corp.local", "С", "Windows Server 2022", "135 445 3389 5985", "app-prod · col-msk1-01", "сегодня 02:00", ("m", "не в учёте")),
 ("on", "10.10.4.61", "—", "С", "Linux (OpenSSH 8.9)", "22 5432", "app-prod · col-msk1-01", "сегодня 02:00", ("m", "не в учёте")),
 ("", "10.10.4.12", "msk1-app-0412.corp.local", "С", "Windows Server 2022", "135 445 3389", "app-prod · col-msk1-01", "14.10", ("g", "в учёте · 1С:ERP")),
 ("on", "10.10.6.40", "pg-bill-03", "С", "Linux (OpenSSH 9.2)", "22 5432", "db-prod · col-msk1-01", "вчера 02:00", ("m", "не в учёте")),
 ("", "10.10.1.1", "core-sw-01", "К", "Huawei VRP (SNMP)", "22 161", "mgmt · col-msk1-01", "02.11", ("g", "в учёте · Сеть ЦОД-1")),
 ("", "10.10.9.21", "—", "П", "HP LaserJet (SNMP)", "80 9100", "office · col-msk1-02", "28.11", ("", "не учитывать")),
 ("", "10.10.9.88", "—", "?", "нет данных", "443", "office · col-msk1-02", "сегодня 02:00", ("m", "не в учёте")),
 ("", "10.20.3.14", "spb-fs-01.corp.local", "С", "Windows Server 2019", "135 445", "spb-srv · col-spb-01", "01.12", ("m", "не в учёте")),
 ("", "10.20.3.30", "spb-esx-02", "Г", "VMware ESXi 8.0", "443 902", "spb-srv · col-spb-01", "01.12", ("b", "в учёте · ВМ СПб")),
]
dt = ""
for cb, ip, name, ic, os_, ports, seg, first, (sc, st) in devs:
    nm = f'<span class="muted">{name}</span>' if name == "—" else name.replace('.corp.local','')
    dt += f'<tr class="{"sel" if cb else ""}"><td><span class="cb {cb}"></span></td><td class="mono">{ip}</td><td><span class="ico">{ic}</span>{nm}</td><td>{os_}</td><td class="mono t2">{ports}</td><td class="t2">{seg.split(' · ')[0]}</td><td class="t2">{first}</td><td><span class="tag {sc}">{st}</span></td></tr>'

inner22 = top('Сбор данных / <b>Обнаружение</b>') + '''
<div class="kpis"><div class="kpi on"><b>1 284</b>обнаружено</div><div class="kpi m"><b>312</b>не в учёте</div><div class="kpi"><b>6</b>коллекторов · <span style="color:var(--magenta)">1 без связи</span></div><div class="kpi w"><b>2</b>сети ждут решения</div>
<div style="margin-left:auto;display:flex;gap:8px;padding-bottom:8px"><span class="sel-in" style="font-weight:400">Расписание: ежедневно 02:00 ▾</span><span class="btn p">Обнаружить всё</span></div></div>
<div class="body"><div class="content">
 <div class="card" style="padding:12px 14px;display:flex;gap:12px;align-items:flex-end">
  <div style="flex:1.6"><div class="lbl">Сканировать адрес, диапазон или подсеть <span style="color:var(--text-2)">· только внутри сегментов</span></div><div class="inp" style="color:var(--text)">10.10.4.50-10.10.4.80</div></div>
  <div style="flex:1"><div class="lbl">Коллектор</div><div class="inp" style="color:var(--text)">авто: col-msk1-01 (сегмент app-prod) ▾</div></div>
  <div style="flex:1"><div class="lbl">Учётные данные</div><div class="inp" style="color:var(--text)">из сегмента: 2 ▾</div></div>
  <div style="padding-bottom:8px;white-space:nowrap"><span class="cb on"></span> собрать подробно</div>
  <span class="btn p">Сканировать сейчас</span></div>
 ''' + fbar('Не в учёте', ['Площадка: ЦОД-1', 'Тип: сервер', 'Впервые: 7 дн'], 'Поиск: адрес, имя, ОС, порт', '<span class="sel-in">Группировать: сегмент ▾</span>') + '''
 <div class="actbar"><span class="cb on"></span><b>Выбрано 4</b><span class="muted">· все 312 по фильтру</span><span style="margin-left:12px" class="btn s p">Взять в учёт</span><span class="btn s" style="border-color:var(--blue);color:var(--blue)">Привязать к системе…</span><span class="btn s">Собрать подробно</span><span class="btn s">Ещё ▾</span></div>
 <div class="card" style="overflow:hidden"><table><thead><tr><th style="width:30px"></th><th>Адрес''' + SRT + '''</th><th>Имя''' + SRT + '''</th><th>ОС / устройство''' + SRT + '''</th><th>Открытые порты</th><th>Сегмент''' + SRT + '''</th><th>Впервые''' + SRT_ON + '''</th><th>Учёт''' + SRT + '''</th></tr></thead><tbody>''' + dt + '''</tbody></table>
 <div class="t2" style="padding:8px 12px;font-size:12px">Показаны 10 из 312 · 100 на странице ▾ · <a>дальше →</a></div></div>
</div>
<div class="side-r">
 <div style="display:flex;align-items:center"><b style="font-size:14px">Коллекторы и сегменты</b><a style="margin-left:auto;font-size:12.5px">Все площадки →</a></div>
 <table style="font-size:12.5px"><tbody>
  <tr class="grp"><td>▾ ЦОД-1 · Москва</td><td style="font-weight:400" class="t2">2 коллектора</td></tr>
  <tr><td><span class="dot ok"></span><b style="font-weight:600">col-msk1-01</b> <span class="muted">· 10.10.0.5</span></td><td class="t2">02:00 · 4 мин</td></tr>
  <tr><td style="padding-left:24px">app-prod <span class="muted">10.10.4.0/24</span></td><td class="t2">212 · <span style="color:var(--magenta)">38 новых</span></td></tr>
  <tr><td style="padding-left:24px">db-prod <span class="muted">10.10.6.0/24</span></td><td class="t2">64 · <span style="color:var(--magenta)">3 новых</span></td></tr>
  <tr><td style="padding-left:24px">mgmt <span class="muted">10.10.1.0/24</span></td><td class="t2">41</td></tr>
  <tr><td><span class="dot ok"></span><b style="font-weight:600">col-msk1-02</b> <span class="muted">· 10.10.9.5</span></td><td class="t2">02:00 · 2 мин</td></tr>
  <tr><td style="padding-left:24px">office <span class="muted">10.10.8.0/22</span></td><td class="t2">688</td></tr>
  <tr><td style="padding-left:24px;color:#9A7110">найдена за маршрутизатором <span class="mono">10.30.0.0/22</span></td><td><a>Включить</a> · <a class="t2">Нет</a></td></tr>
  <tr class="grp"><td>▾ Офис СПб</td><td style="font-weight:400" class="t2">1 коллектор</td></tr>
  <tr><td><span class="dot ba"></span><b style="font-weight:600">col-spb-01</b> <span class="muted">· 10.20.0.5</span></td><td style="color:var(--magenta)">нет связи 3 ч</td></tr>
  <tr><td style="padding-left:24px">spb-srv <span class="muted">10.20.3.0/24</span></td><td class="t2">57</td></tr>
  <tr class="grp"><td>▸ Ещё 4 площадки</td><td style="font-weight:400" class="t2">3 коллектора</td></tr>
 </tbody></table>
 <div class="note"><b>Откуда сегменты.</b> Коллектор сам сообщает свои сети (интерфейсы, маршруты, соседи ARP); центр заводит их сегментами площадки. Отсечено автоматически: docker0 172.17.0.0/16, loopback, сети шире /22. Сети за маршрутизатором — только после «Включить».</div>
</div></div>
<div class="pop" style="left:580px;top:332px;width:340px">
 <b style="font-size:13.5px">Привязать 4 устройства</b>
 <div><div class="lbl">Система</div><div class="inp" style="color:var(--text)">1С:ERP ▾</div></div>
 <div style="display:flex;gap:8px"><div style="flex:1"><div class="lbl">Среда</div><div class="inp" style="color:var(--text)">прод ▾</div></div><div style="flex:1.6"><div class="lbl">Компонент</div><div class="inp" style="color:var(--text)">Сервер приложений 1С ▾</div></div></div>
 <div style="font-size:12px" class="t2"><span class="cb on"></span> сначала взять в учёт (3 не в учёте) · <span class="cb on"></span> собрать подробно</div>
 <div style="display:flex;gap:8px;justify-content:flex-end"><span class="btn s">Отмена</span><span class="btn s p">Привязать</span></div></div>'''
calls22 = (co(214, 140, 0, 1, "Одна форма: <b>адрес, диапазон или подсеть</b>; коллектор выбирается по сегменту сам; вне сегментов — нельзя (C58, реш. 3)."),
           co(1436, 64, 0, 2, "<b>Обнаружить всё</b> — каждый коллектор сканирует свои сегменты; расписание рядом."),
           co(218, 302, 0, 3, "Групповые действия — на выбранные или <b>все по фильтру</b>; «Привязать» сразу берёт в учёт."),
           co(1203, 112, 0, 4, "Сегменты строятся вокруг коллекторов; сети за маршрутизатором — после «Включить»."))
page("22-obnaruzhenie.html", "Обнаружение", inner22, calls22)

# 23 — «Площадки»
sites = [("sel", "ЦОД-1 · Москва", "ok", "2 коллектора · 9 сегментов", "412 600"),
         ("", "ЦОД-2 · Москва (резерв)", "ok", "1 · 4", "188 004"),
         ("", "Офис СПб", "ba", "1 · 3 · нет связи 3 ч", "201 772"),
         ("", "Филиал Казань", "wa", "1 · 2", "141 230"),
         ("", "Склад Подольск", "ok", "1 · 1", "22 400"),
         ("", "Офис Новосибирск", "gr", "нет коллектора", "55 994")]
sl = ""
for cls, n, d, sub, h in sites:
    sl += f'<tr class="{cls}"><td><span class="dot {d}"></span><b style="font-weight:{600 if cls else 500}">{n}</b><div class="muted" style="font-size:11.5px;margin-left:13px">{sub}</div></td><td class="mono t2" style="text-align:right;vertical-align:top">{h}</td></tr>'

inner23 = top('Сбор данных / Площадки / <b>ЦОД-1 · Москва</b>') + '''
<div class="body">
<div style="width:310px;background:#fff;border-right:1px solid var(--line);flex:none;display:flex;flex-direction:column">
 <div style="padding:12px 14px;display:flex;gap:8px;align-items:center"><b style="font-size:14px">Площадки · 6</b><span class="btn s p" style="margin-left:auto">+ Площадка</span></div>
 <div style="padding:0 14px 6px"><div class="inp">Поиск: площадка, код, адрес</div></div>
 <div style="padding:0 14px 10px;display:flex;gap:5px;flex-wrap:wrap"><span class="chip" style="padding:2px 8px;font-size:11.5px">Состояние ▾</span><span class="chip" style="padding:2px 8px;font-size:11.5px">Ответственный ▾</span><span class="chip d" style="padding:2px 8px;font-size:11.5px">без коллектора</span></div>
 <table style="font-size:12.5px"><thead><tr><th>Площадка''' + SRT + '''</th><th style="text-align:right">Хостов''' + SRT_ON + '''</th></tr></thead><tbody>''' + sl + '''</tbody></table>
 <div class="note" style="margin:12px 14px">Площадка без коллектора не обнаруживает сети сама. <a>Установить коллектор…</a></div>
</div>
<div style="flex:1;display:flex;flex-direction:column;min-width:0">
<div class="hdr"><div class="path">Площадка · компания «Демо»</div>
 <h1>ЦОД-1 · Москва <span class="tag g">состояние: норма</span><span class="acts"><span class="btn">Переименовать</span><span class="btn">Установить коллектор…</span><span class="btn p">Обнаружить на площадке</span></span></h1>
 <div class="facts"><div><small>Адрес</small>Москва, ул. Электродная, 2</div><div><small>Ответственная группа</small>ИТ-инфраструктура</div><div><small>Коллекторы</small>2 · оба в сети</div><div><small>Сегменты</small>9 · 1 ждёт решения</div><div><small>Помещения / стойки</small>2 / 14</div><div><small>Хостов · систем</small>412 600 · 61</div></div>
 <div class="tabs"><span class="on">Коллекторы и сегменты</span><span>Помещения и стойки · 14</span><span>Системы · 61</span><span>История</span></div></div>
<div class="body"><div class="content">
 <div class="card" style="overflow:hidden"><h3>Коллекторы → сегменты''' + mini(['Коллектор ▾', 'Учётные данные ▾', 'с новыми', 'Поиск: сеть, имя']) + '''</h3>
 <table><thead><tr><th>Коллектор / сегмент''' + SRT + '''</th><th>Сеть''' + SRT + '''</th><th>Устройств''' + SRT + '''</th><th>Не в учёте''' + SRT_ON + '''</th><th>Учётные данные</th><th>Обнаружение</th></tr></thead><tbody>
  <tr class="grp"><td>▾ <span class="dot ok"></span>col-msk1-01 <span>· 10.10.0.5 · Astra 1.7</span></td><td></td><td class="mono">317</td><td class="mono" style="color:var(--magenta)">41</td><td style="font-weight:400">3</td><td style="font-weight:400"><a>Сканировать</a></td></tr>
  <tr><td style="padding-left:30px">app-prod</td><td class="mono">10.10.4.0/24</td><td class="mono">212</td><td class="mono" style="color:var(--magenta)">38</td><td>SSH, WinRM</td><td class="t2">02:00</td></tr>
  <tr><td style="padding-left:30px">db-prod</td><td class="mono">10.10.6.0/24</td><td class="mono">64</td><td class="mono" style="color:var(--magenta)">3</td><td>SSH</td><td class="t2">02:00</td></tr>
  <tr><td style="padding-left:30px">mgmt</td><td class="mono">10.10.1.0/24</td><td class="mono">41</td><td class="mono">0</td><td>SNMPv3</td><td class="t2">02:00</td></tr>
  <tr class="grp"><td>▾ <span class="dot ok"></span>col-msk1-02 <span>· 10.10.9.5 · Windows</span></td><td></td><td class="mono">1 142</td><td class="mono" style="color:var(--magenta)">96</td><td style="font-weight:400">2</td><td style="font-weight:400"><a>Сканировать</a></td></tr>
  <tr><td style="padding-left:30px">office</td><td class="mono">10.10.8.0/22</td><td class="mono">688</td><td class="mono" style="color:var(--magenta)">94</td><td>WinRM</td><td class="t2">02:00</td></tr>
  <tr><td style="padding-left:30px">vdi</td><td class="mono">10.10.12.0/23</td><td class="mono">454</td><td class="mono" style="color:var(--magenta)">2</td><td>WinRM</td><td class="t2">02:00</td></tr>
  <tr style="background:#FFFBEF"><td style="padding-left:30px;color:#9A7110">найдена за маршрутизатором</td><td class="mono">10.30.0.0/22</td><td class="muted" colspan="2">через 10.10.9.1 · 14 ARP</td><td colspan="2"><span class="btn s p">Включить</span> <span class="btn s">Не сканировать</span></td></tr>
  <tr class="grp"><td>▸ Отсечено автоматически · 3</td><td colspan="5" style="font-weight:400" class="t2">docker0 · lo · 10.0.0.0/8 (шире /22)</td></tr>
 </tbody></table></div>
</div>
<div class="side-r" style="width:320px">
 <div style="display:flex;align-items:center"><b style="font-size:14px">Помещения и стойки</b><span class="btn s" style="margin-left:auto">+ Помещение</span></div>
 <table style="font-size:12.5px"><tbody>
  <tr class="grp"><td>▾ Машзал 1</td><td style="font-weight:400" class="t2">8 стоек</td></tr>
  <tr><td style="padding-left:22px"><span class="dot ok"></span>A01 · 42U</td><td class="t2"><span class="bar" style="width:70px"><i style="width:81%;background:var(--blue)"></i></span> 34U</td></tr>
  <tr class="sel"><td style="padding-left:22px"><span class="dot wa"></span>A04 · 42U</td><td class="t2"><span class="bar" style="width:70px"><i style="width:62%;background:var(--blue)"></i></span> 26U</td></tr>
  <tr><td style="padding-left:22px"><span class="dot ok"></span>B12 · 42U</td><td class="t2"><span class="bar" style="width:70px"><i style="width:45%;background:var(--blue)"></i></span> 19U</td></tr>
  <tr><td style="padding-left:22px" class="muted" colspan="2">ещё 5 стоек</td></tr>
  <tr class="grp"><td>▸ Машзал 2</td><td style="font-weight:400" class="t2">6 стоек</td></tr>
 </tbody></table>
 <div class="note">Иерархия: <b>площадка → коллекторы → сегменты</b> (что и чем сканируем) и <b>площадка → помещения → стойки</b> (где стоит). Хост попадает на площадку по сегменту, в стойку — вручную или CSV.</div>
</div></div></div></div>'''
calls23 = (co(388, 62, 0, 1, "Создать и переименовать площадку — из Web (сейчас только SQL, №156)."),
           co(466, 243, 0, 2, "Площадка → коллекторы → сегменты: сети сообщает коллектор; docker, loopback и слишком широкие отсечены."),
           co(1266, 236, 0, 3, "Площадка → помещения → стойки — на этой же странице."))
page("23-ploshchadki.html", "Площадки", inner23, calls23)

# 24 — упрощённая карточка системы
inner24 = top('Реестр / Системы / <b>1С:ERP</b>') + '''
<div class="hdr"><div class="path">Система · направление «Финансы»</div>
 <h1>1С:ERP <span class="tag m">критичность высокая</span><span class="tag y">состояние: внимание</span><span class="tag">метки · 3</span><span class="acts"><span class="btn">Создать обращение</span><span class="btn">⋯</span><span class="btn p">Собрать по системе</span></span></h1>
 <div class="facts" style="grid-template-columns:repeat(4,1fr)"><div><small>Владелец</small>Финансовый департамент — И. Петрова</div><div><small>Ответственная группа</small>Группа приложений</div><div><small>Площадки</small>ЦОД-1, ЦОД-2</div><div><small>Окно обслуживания</small>вс 02:00–06:00</div></div>
 <div class="tabs"><span class="on">Обзор</span><span>Состав · 96</span><span>Изменения</span><span>Обращения · 3</span></div></div>
<div class="body"><div class="content">
 <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px">
  <div class="tile"><small>Состояние</small><b style="color:#B7860F">Внимание</b><div class="t2" style="font-size:12px">5 хостов устарели · 2 без антивируса</div></div>
  <div class="tile"><small>Хостов</small><b>96</b><div class="t2" style="font-size:12px">91 ВМ · 5 физических</div></div>
  <div class="tile"><small>Актуальность</small><b>88 %</b><div class="t2" style="font-size:12px">84 из 96</div></div>
  <div class="tile"><small>Тревоги · обращения</small><b>1 · 3</b><div class="t2" style="font-size:12px">инцидент INC-2231 открыт</div></div></div>
 <div class="card" style="overflow:hidden"><h3>Состав''' + mini(['Среда ▾', 'Состояние ▾', 'Площадка ▾', 'Метки ▾', 'только проблемы']) + '''</h3>
 <table><thead><tr><th>Компонент''' + SRT + '''</th><th style="text-align:right">Прод''' + SRT_ON + '''</th><th style="text-align:right">Тест</th><th style="text-align:right">Разработка</th><th>Состояние</th></tr></thead><tbody>
  <tr><td><a>Сервер приложений 1С</a></td><td class="mono" style="text-align:right">24</td><td class="mono" style="text-align:right">8</td><td class="mono" style="text-align:right">2</td><td><span class="dot ba"></span>5 устарели</td></tr>
  <tr><td><a>СУБД (MS SQL, кластер)</a></td><td class="mono" style="text-align:right">4</td><td class="mono" style="text-align:right">2</td><td class="mono" style="text-align:right">1</td><td><span class="dot wa"></span>2 без антивируса</td></tr>
  <tr><td><a>Терминальные серверы</a></td><td class="mono" style="text-align:right">36</td><td class="mono" style="text-align:right">8</td><td class="mono" style="text-align:right">2</td><td><span class="dot ok"></span>норма</td></tr>
  <tr><td class="muted" colspan="5">ещё 3 компонента — все в норме</td></tr></tbody></table></div>
 <div class="card"><h3>Требует внимания · 3''' + mini(['Причина ▾', 'Компонент ▾', 'Среда ▾']) + '''</h3><div class="ulist">
  <div><span class="dot ba"></span><a>msk1-app-0412</a>, <a>-0413</a>, <a>-0417</a> — данные устарели 2–4 дн <span class="muted">· Сервер приложений · прод</span></div>
  <div><span class="dot wa"></span><a>msk1-sql-21</a>, <a>-22</a> — нет антивируса <span class="muted">· СУБД · прод</span></div>
  <div><span class="dot wa"></span>2 из 3 серверов приложений в среде прод на одном гипервизоре esx01 <span class="muted">· риск размещения</span></div></div></div>
</div>
<div class="side-r" style="width:380px">
 <div class="card"><h3>Зависимости</h3><table style="font-size:12.5px">
  <tr><td class="t2" style="text-align:left">Зависит от</td><td><a>Active Directory</a> <span class="dot ok"></span> · <a>Почта</a> <span class="dot ok"></span> · <a>Резервное копирование</a> <span class="dot ba"></span></td></tr>
  <tr><td class="t2" style="text-align:left">От неё зависят</td><td><a>Казначейство</a> · <a>Документооборот</a></td></tr></table></div>
 <div class="card"><h3>Последние изменения<span class="r"><a>все →</a></span></h3><table style="font-size:12.5px">
  <tr><td class="t2" style="text-align:left">18.11</td><td>Установлено ПО Kaspersky Endpoint 12.6 · 0420</td></tr>
  <tr><td class="t2" style="text-align:left">18.11</td><td>Новый хост в компоненте · 0424</td></tr>
  <tr><td class="t2" style="text-align:left">17.11</td><td>Обновление ОС KB5044284 · 22 хоста</td></tr></table></div>
 <div class="note"><b>Было 7 вкладок, стало 4.</b> «Зависимости», «Ответственные» и «ПО и версии» — блоками в обзоре и в «Составе»; полный список изменений — во вкладке.</div>
</div></div>'''
calls24 = (co(214, 192, 0, 1, "Короткий обзор: <b>4 цифры</b> сверху, дальше — только то, что требует действия."),
           co(214, 150, 0, 2, "4 вкладки вместо 7: Обзор · Состав · Изменения · Обращения."))
inner24 += '<div class="tip" style="left:640px;top:112px">Метки: <span class="tag b">КИИ</span><span class="tag">ПДн</span><span class="tag">финансы</span></div>'
page("24-karta-sistemy-prostaya.html", "Системы", inner24, calls24)

# 25 — упрощённая карточка хоста
inner25 = top('Реестр / Системы / 1С:ERP / <b>msk1-app-0412</b>') + '''
<div class="hdr"><div class="path">Хост</div>
 <h1>msk1-app-0412 <span class="tag m">данные устарели 4 дн</span><span class="tag g">в сети</span><span class="acts"><span class="btn">Создать обращение</span><span class="btn">Открыть на схеме</span><span class="btn">⋯</span><span class="btn p">Собрать сейчас</span></span></h1>
 <div class="facts" style="grid-template-columns:repeat(4,1fr)"><div><small>ОС</small>Windows Server 2022 21H2</div><div><small>IP</small>10.10.4.12 · corp.local</div><div><small>Ресурсы</small>ВМ VMware · 8 vCPU · 32 ГБ</div><div><small>Ответственная группа</small>Группа приложений</div></div>
 <div class="tabs"><span class="on">Обзор</span><span>ПО · 214</span><span>Пользователи</span><span>Сеть</span><span>Разделы профиля · 12</span><span>Мониторинг</span><span>История</span></div></div>
<div class="body"><div class="content">
 <div class="card"><h3>Размещение</h3><div style="padding:11px 14px;display:flex;flex-direction:column;gap:9px">
  <div class="chain"><span class="muted" style="width:140px">Система</span><a>1С:ERP</a><i>›</i>прод<i>›</i><a>Сервер приложений 1С</a></div>
  <div class="chain"><span class="muted" style="width:140px">Площадка</span><a>ЦОД-1</a><i>›</i>сегмент app-prod<i>›</i>гипервизор <a>esx01</a><i>›</i>стойка <a>A04</a></div>
  <div class="chain"><span class="muted" style="width:140px">Источники данных</span>агент <span style="color:var(--magenta)">нет связи 4 дн</span><i>·</i>коллектор col-msk1-01 — сегодня 02:00</div></div></div>
 <div class="card" style="display:flex;align-items:center;gap:10px;padding:9px 14px"><span class="dot ba"></span><span>Агент не на связи с 15.11, коллектор видит хост — вероятно, остановлена служба</span><span style="margin-left:auto" class="btn s p">Проверить по WinRM</span><span class="btn s">Переустановить агент</span></div>
 <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
  <div class="card" style="overflow:hidden"><h3>ПО · 214<span class="r"><a>все →</a></span></h3><table style="font-size:12.5px"><tr><td>1С:Предприятие 8.3</td><td class="t2 mono" style="text-align:right">8.3.24.1342</td></tr><tr><td>Kaspersky Endpoint Security</td><td class="t2 mono" style="text-align:right">12.5.0.507</td></tr><tr><td>Microsoft SQL Server Native Client</td><td class="t2 mono" style="text-align:right">11.4.7462</td></tr><tr><td>7-Zip</td><td class="t2 mono" style="text-align:right">23.01</td></tr><tr><td>Microsoft Edge</td><td class="t2 mono" style="text-align:right">131.0.2903</td></tr><tr><td>Zabbix Agent 2</td><td class="t2 mono" style="text-align:right">6.4.12</td></tr></table></div>
  <div class="card" style="overflow:hidden"><h3>Пользователи и группы<span class="r"><a>все →</a></span></h3><table style="font-size:12.5px">
   <tr><td>Администраторы</td><td class="t2" style="white-space:normal">Administrator, CORP\\it-admins, <span style="color:var(--magenta)">svc-1c (новый)</span></td></tr>
   <tr><td>Удалённый рабочий стол</td><td class="t2">CORP\\1c-users</td></tr>
   <tr><td>Пользователи</td><td class="t2">CORP\\Domain Users</td></tr>
   <tr><td>Локальные учётные записи</td><td class="t2">Administrator, svc-1c, Guest (отключена)</td></tr>
   <tr><td>Последний вход</td><td class="t2">CORP\\i.petrov · 03.12 09:14</td></tr></table></div></div>
 <div class="card" style="overflow:hidden"><h3>Сеть</h3><table style="font-size:12.5px"><thead><tr><th>Интерфейс</th><th>IP</th><th>MAC</th><th>Шлюз / DNS</th><th>Открытые порты</th></tr></thead>
  <tr><td>Ethernet0</td><td class="mono">10.10.4.12/24</td><td class="mono">00:50:56:8a:21:0c</td><td class="mono">10.10.4.1 · 10.10.1.10</td><td class="mono">135 445 1540 1541 3389 5985</td></tr></table></div>
</div>
<div class="side-r" style="width:380px">
 <div class="card"><h3>Последние изменения''' + mini(['Вид ▾', 'Источник ▾', 'Период ▾']) + '''</h3><table style="font-size:12.5px">
  <tr><td class="t2" style="text-align:left">12.11</td><td>Установлено ПО 1С:Предприятие 8.3.24</td></tr><tr><td class="t2" style="text-align:left">10.11</td><td>Новый локальный администратор svc-1c</td></tr><tr><td class="t2" style="text-align:left">02.11</td><td>Перенесён в «Сервер приложений 1С»</td></tr></table></div>
 <div class="card"><h3>Обращения · 1</h3><table style="font-size:12.5px"><tr><td style="text-align:left"><a>INC-2231</a> агент не на связи</td><td class="t2">в работе</td></tr></table></div>
 <div class="note"><b>Было 10 вкладок, стало 4.</b> «Данные» — 12 разделов, ПО, сеть, пользователи одним списком с фильтром; источники — в блоке «Размещение»; обращения и история — в «Истории».</div>
</div></div>'''
calls25 = (co(214, 192, 0, 1, "<b>Размещение</b>: система, площадка, стойка, источники данных."),
           co(214, 150, 0, 2, "4 вкладки вместо 10: Обзор · Данные · Мониторинг · История."))
page("25-karta-hosta-prostaya.html", "Хосты", inner25, calls25)

# 26 — общий шаблон «панель фильтров» (решение пользователя 04.12: фильтрация везде, по максимуму)
rows = [("msk1-app-0412", "10.10.4.12", "1С:ERP › прод › Сервер приложений", "ЦОД-1 · app-prod", "Windows Server 2022", "ba", "устарели 4 дн", "агент, коллектор", "Группа приложений"),
        ("msk1-app-0413", "10.10.4.13", "1С:ERP › прод › Сервер приложений", "ЦОД-1 · app-prod", "Windows Server 2022", "ok", "актуальны", "агент", "Группа приложений"),
        ("msk1-sql-21", "10.10.6.21", "1С:ERP › прод › СУБД", "ЦОД-1 · db-prod", "Windows Server 2019", "wa", "актуальны", "агент", "Группа СУБД"),
        ("msk1-sql-22", "10.10.6.22", "1С:ERP › прод › СУБД", "ЦОД-1 · db-prod", "Windows Server 2019", "wa", "актуальны", "агент", "Группа СУБД"),
        ("msk1-app-t02", "10.10.14.2", "1С:ERP › тест › Сервер приложений", "ЦОД-1 · app-test", "Windows Server 2022", "ba", "устарели 2 дн", "коллектор", "Группа приложений"),
        ("pg-bill-01", "10.10.6.31", "Биллинг › прод › СУБД", "ЦОД-1 · db-prod", "Astra Linux 1.7", "ok", "актуальны", "агент", "Группа СУБД")]
rt = "".join(f'<tr><td><span class="cb"></span></td><td><b style="font-weight:500">{a}</b></td><td class="mono">{b}</td><td class="t2">{c}</td><td class="t2">{d}</td><td>{e}</td><td><span class="dot {f}"></span>{g}</td><td class="t2">{h}</td><td class="t2">{i}</td></tr>' for a,b,c,d,e,f,g,h,i in rows)
groups = [("Размещение", ["Площадка", "Коллектор", "Сегмент", "Помещение / стойка", "Гипервизор / кластер"]),
          ("Объект", ["Система", "Среда", "Компонент", "Тип устройства", "ОС и версия", "ПО и версия"]),
          ("Состояние", ["Состояние (цвет)", "Актуальность данных", "В сети / не в сети", "Тревоги", "Отклонение от эталона"]),
          ("Ответственность и сбор", ["Ответственная группа", "Владелец", "Источник данных", "Метки", "Учёт: в учёте / нет"]),
          ("Даты", ["Впервые обнаружен", "Последний сбор", "Последнее изменение"])]
gh = "".join(f'<div style="display:flex;flex-direction:column;gap:5px"><div class="lbl" style="font-weight:600;color:var(--text-2)">{g}</div>' + "".join(f'<div style="font-size:12.5px{";color:var(--blue);font-weight:600" if it=="ОС и версия" else ""}">{it}{" ›" if it=="ОС и версия" else ""}</div>' for it in its) + '</div>' for g, its in groups)
vals = [("on", "Windows Server 2022", "412 806"), ("on", "Windows Server 2019", "201 334"), ("", "Astra Linux 1.7", "96 120"), ("", "RED OS 7.3", "41 008"), ("", "Ubuntu 22.04", "18 772"), ("", "VMware ESXi 8.0", "312")]
vh = "".join(f'<div style="display:flex;gap:7px;font-size:12.5px"><span class="cb {c}"></span>{n}<span class="muted mono" style="margin-left:auto">{k}</span></div>' for c,n,k in vals)
inner26 = top('Реестр / <b>Хосты</b>') + '''
<div class="kpis"><div class="kpi"><b>1,02 млн</b>хостов</div><div class="kpi m on"><b>614 140</b>по фильтру</div><div class="kpi m"><b>8 412</b>устарели</div><div class="kpi"><b>23 880</b>вне систем</div></div>
<div class="body"><div class="content">
 ''' + fbar('Windows прод ЦОД-1 (моё)', ['Площадка: ЦОД-1', 'Среда: прод', 'ОС: Windows Server 2022, 2019', 'Последний сбор: > 24 ч'], 'Поиск: имя, IP, MAC, ПО, серийный', '<span class="sel-in">Группировать: система ▾</span><span class="btn s">Колонки</span>') + '''
 <div class="card" style="overflow:hidden"><table><thead><tr><th style="width:30px"><span class="cb"></span></th><th>Хост''' + SRT + '''</th><th>IP''' + SRT + '''</th><th>Система › среда › компонент''' + SRT + '''</th><th>Площадка · сегмент''' + SRT + '''</th><th>ОС''' + SRT + '''</th><th>Актуальность''' + SRT_ON + ''' <span class="muted" style="font-size:10px">1</span></th><th>Источник''' + SRT + '''</th><th>Ответственный''' + SRT + '''</th></tr></thead><tbody>''' + rt + '''</tbody></table>
 <div class="t2" style="padding:8px 12px;font-size:12px">Сортировка: актуальность ▼, затем имя (Shift+щелчок — вторая колонка) · 100 на странице ▾ · <a>дальше →</a> · <a>Выгрузить по фильтру (CSV)</a></div></div>
</div>
<div class="side-r" style="width:330px">
 <b style="font-size:14px">Представления</b>
 <table style="font-size:12.5px"><tbody>
  <tr class="grp"><td>Мои</td><td></td></tr>
  <tr class="sel"><td>Windows прод ЦОД-1</td><td class="t2">614 140</td></tr>
  <tr><td>Устарели > 3 дн, мои группы</td><td class="t2">1 204</td></tr>
  <tr class="grp"><td>Общие (команда)</td><td></td></tr>
  <tr><td>Без антивируса · прод</td><td class="t2">2 311</td></tr>
  <tr><td>Новые за неделю, не в учёте</td><td class="t2">312</td></tr>
  <tr><td>Вне систем</td><td class="t2">23 880</td></tr></tbody></table>
 <div class="note"><b>Один шаблон на все списки</b> — Обнаружение, Площадки, Системы, Хосты, Тревоги, Обращения, блоки карточек:
 представление ▾ · чипы активных фильтров · «+ Фильтр» по всем значимым полям · поиск · сортировка по любой колонке (по
 серверу, на 1 млн) · группировка · «Сохранить» (моё / общее для команды) · ссылка с фильтром копируется. В блоках карточек —
 компактный вариант (чипы в шапке блока).</div>
</div></div>
<div class="pop" style="left:640px;top:172px;width:620px;flex-direction:row;gap:0;padding:0">
 <div style="flex:1.4;padding:12px 14px;border-right:1px solid var(--line-2);display:flex;flex-direction:column;gap:10px">
  <div class="inp">Найти поле…</div>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px 14px">''' + gh + '''</div></div>
 <div style="flex:1;padding:12px 14px;display:flex;flex-direction:column;gap:8px">
  <b style="font-size:13px">ОС и версия</b><div class="inp">Поиск значения</div>''' + vh + '''
  <div class="t2" style="font-size:11.5px">Счётчики — с учётом остальных фильтров</div>
  <div style="display:flex;gap:6px;justify-content:flex-end"><span class="btn s">Не равно</span><span class="btn s p">Применить</span></div></div></div>'''
calls26 = (co(214, 118, 0, 1, "<b>Представление</b>: сохранённый набор фильтров, сортировки и колонок — моё или общее."),
           co(896, 130, 0, 2, "<b>+ Фильтр</b> — все значимые поля по группам; значения со счётчиками, «равно / не равно»."),
           co(214, 196, 0, 3, "Сортировка по любой колонке на сервере; Shift — вторая колонка."))
page("26-panel-filtrov.html", "Хосты", inner26, calls26)
