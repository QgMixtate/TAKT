# Макеты 57–66 (чат 3b, 18.12, запрос 3a по стенду C58г): 57 «Состояние» — панель-сводка выбранного узла дерева;
# 58–60 «Мониторинг» (обзор и сбор метрик, пороги и правила, тишина и обслуживание); 61 панель хоста со сводкой метрик;
# 62 «Схема сети» — редактирование; 63–64 сканирование (ход, итог); 65–66 мастер «Новая система» (упрощённый).
# Запуск — из build_final.py (после gen16.py: берёт помощники genext/gen16 и исходники 01 и 12).
import pathlib, importlib.util, builtins, re
D = pathlib.Path(__file__).parent
def load(name, file):
    spec = importlib.util.spec_from_file_location(name, D / file); m = importlib.util.module_from_spec(spec)
    _p = builtins.print; builtins.print = lambda *a, **k: None
    spec.loader.exec_module(m); builtins.print = _p
    return m
y = load("g16", "gen16.py")
x = y.x
g, top, fbar, S, SO, R = x.g, x.top, x.fbar, x.S, x.SO, x.R
hdr, kpis, table, drawer, dot, screen, chips = x.hdr, x.kpis, x.table, y.drawer, x.dot, x.screen, y.chips
BAD, WARN = x.BAD, x.WARN
CSS2 = y.CSS2
CSS3 = """<style>
.hbar{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--line-2)}.hbar i{display:block;height:8px}
.legend3{display:flex;gap:14px;font-size:12px;color:var(--text-2);margin-top:6px}
.spark{display:flex;align-items:center;gap:10px;padding:7px 14px;font-size:12.5px;border-bottom:1px solid var(--line-2)}.spark:last-child{border-bottom:0}
.spark span:first-child{width:92px;color:var(--text-2)}.spark b{margin-left:auto;font-weight:600;white-space:nowrap}
.prog2{height:8px;border-radius:4px;background:var(--line-2);overflow:hidden}.prog2 i{display:block;height:8px;background:var(--blue)}
.info{display:flex;align-items:center;gap:10px;background:#E6F1F8;border:1px solid #CFE2EF;border-radius:6px;padding:8px 12px;font-size:12.5px}
</style>"""

def sp(vals, col, w=150, h=26, thr=None):
    mx = 100
    pts = " ".join(f"{i * w / (len(vals) - 1):.0f},{h - v * h / mx:.1f}" for i, v in enumerate(vals))
    t = f'<line x1="0" x2="{w}" y1="{h - thr * h / mx:.1f}" y2="{h - thr * h / mx:.1f}" stroke="#C4251A" stroke-dasharray="3 3" stroke-width="1"/>' if thr else ""
    return f'<svg width="{w}" height="{h}" style="flex:none">{t}<polyline points="{pts}" fill="none" stroke="{col}" stroke-width="1.6"/></svg>'

def drop_side(h):
    i = h.find('<div class="side-r"')
    if i < 0: return h
    depth = 0
    for m in re.finditer(r'<div\b|</div>', h[i:]):
        depth += 1 if m.group(0) == '<div' else -1
        if depth == 0:
            return h[:i] + h[i + m.end():]
    return h

def inject(src, dst, dr, extra_css="", fix=lambda h: h):
    h = drop_side((D / src).read_text())
    h = fix(h)
    h = h.replace("</head>", x.CSS + CSS2 + CSS3 + extra_css + "</head>", 1)
    h = h.replace("</body>", dr + "</body>", 1)
    (D / dst).write_text(h)

# ---------- 57. Состояние: сводка выбранного узла ----------
dr57 = drawer("1С:ERP", '<span class="tag m">авария</span>', "система · Финансовый департамент · 96 хостов",
  '<div class="card"><div style="padding:12px 14px"><div class="hbar"><i style="width:75%;background:var(--ok)"></i><i style="width:19%;background:#D9A21B"></i><i style="width:6%;background:#C4251A"></i></div>'
  '<div class="legend3"><span><span class="dot ok"></span>72 норма</span><span><span class="dot wa"></span>18 предупреждение</span><span><span class="dot ba"></span>6 авария</span></div></div>'
  '<div class="lst"><div>Актуальность<b>88 % · 5 устарели</b></div><div>Тревоги<b><a>3 открыты · 1 авария</a></b></div><div>Не по эталону<b>2 хоста</b></div><div>Расхождения<b><a>1 в «Сверке»</a></b></div></div></div>'
  '<div class="card"><h3>Худшие хосты <span class="r">ЦП · память · диск</span></h3><table style="font-size:12.5px"><tbody>'
  '<tr><td><span class="dot ba"></span><a>msk1-app-0412</a></td><td class="mono" style="color:#C4251A">97 %</td><td class="mono">71 %</td><td class="mono" style="color:#9A7110">93 %</td></tr>'
  '<tr><td><span class="dot ba"></span><a>msk1-app-0413</a></td><td class="mono" style="color:#C4251A">92 %</td><td class="mono">64 %</td><td class="mono">58 %</td></tr>'
  '<tr><td><span class="dot wa"></span><a>msk1-sql-21</a></td><td class="mono">48 %</td><td class="mono" style="color:#9A7110">91 %</td><td class="mono">77 %</td></tr></tbody></table></div>',
  ["Карточка системы", "Хосты · 96", "Тревоги · 3"])
def sel57(h):
    return h.replace('<tr class=""><td style="padding-left:30px">', '<tr class="sel"><td style="padding-left:30px">', 1)
inject("v3-12-sostoyanie.html", "y-57-sostoyanie-svodka.html", dr57, fix=sel57)

# ---------- 58–60. Мониторинг ----------
MT = ["Обзор", "Пороги и правила", "Тревога → инцидент", "Тишина и обслуживание"]
MK = ([("51 830", "объектов под мониторингом", ""), ("312", "молчат", "m"), ("7", "открытых тревог", "w"), ("VictoriaMetrics", "41 ГБ · хранение 14 дн", "")], 1)
def mon(name, on, k, body, dr=""):
    screen(name, "Мониторинг", 'Администрирование / <b>Мониторинг</b>', CSS2 + CSS3 + hdr("Мониторинг", "", MT, on) + (kpis(*k) if k else "")
           + f'<div class="body"><div class="content">{body}</div></div>', dr)
ms = [("Агенты", "CPU, память, диски, службы", "60 409", dot("ba", "296 молчат", BAD), "1 мин"),
      ("Доступность ping / TCP", "критичность высокая, средняя", "3 912", dot("wa", "12 без ответа", WARN), "1 мин"),
      ("vCenter / zVirt", "все платформы", "3 690", dot("ok", "норма"), "5 мин"),
      ("SSH / WinRM без агента", "метка «без агента»", "1 204", dot("wa", "4 ошибки входа", WARN), "15 мин"),
      ("Redfish (BMC)", "все цели Redfish", "412", dot("ok", "норма"), "5 мин"),
      ("SNMPv3", "метки «ИБП», «ядро сети»", "203", dot("ok", "норма"), "5 мин"),
      ("Внешний источник · metrics_url", "vm.corp.local:8428", "—", dot("ok", "подключён"), "по запросу")]
mst = [(f'<b style="font-weight:500">{a}</b>', f'<span class="t2">{b}</span>', f'<span class="mono">{c}</span>', d, e) for a, b, c, d, e in ms]
dr58 = drawer("Агенты · молчат 296", '<span class="tag m">нет метрик</span>', "нет метрик дольше 10 мин",
  '<div class="card"><table style="font-size:12.5px"><tbody>'
  '<tr><td><a>msk1-app-0412</a></td><td class="t2">ЦОД-1</td><td class="mono" ' + R + '>4 дн</td></tr>'
  '<tr><td><a>spb-pc-0310</a></td><td class="t2">Офис СПб</td><td class="mono" ' + R + '>26 ч</td></tr>'
  '<tr><td><a>kzn-pc-0217</a></td><td class="t2">Казань</td><td class="mono" ' + R + '>3 ч</td></tr>'
  '<tr><td class="muted">ещё 293</td><td></td><td></td></tr></tbody></table></div>'
  '<div class="card"><div class="lst"><div>Связь с центром есть<b>214 · служба метрик остановлена</b></div><div>Связи нет<b>82</b></div></div></div>',
  ["Показать в «Хостах»", "Проверить"])
mon("y-58-monitoring-obzor.html", "Обзор", MK,
    '<div class="card"><h3>Сбор метрик</h3>' + table(["Источник" + S, "Состояние" + SO, ">Объектов" + S, "Кого мониторит", "Частота"], [(a, d, c, b, e) for a, b, c, d, e in mst], 0)[len('<div class="card" style="overflow:hidden">'):] , dr58)

th = [("CPU, загрузка", "по умолчанию", "> 80 % · 15 мин", "> 90 % · 15 мин", "все хосты"),
      ("CPU, загрузка", "компонент «Сервер приложений 1С»", "> 70 % · 15 мин", "> 85 % · 15 мин", "24 хоста"),
      ("Память", "по умолчанию", "> 90 %", "> 95 % · 10 мин", "все хосты"),
      ("Диск, заполнение", "по умолчанию", "> 85 %", "> 95 % или полон через 2 дн", "все хосты"),
      ("Доступность", "метка «ядро сети»", "потери > 5 %", "нет ответа 1 мин", "12 устройств"),
      ("Служба из эталона", "по умолчанию", "—", "остановлена 3 мин", "по эталону компонента")]
tht = [(f'<b style="font-weight:500">{a}</b>', b, f'<span style="color:#9A7110">{c}</span>', f'<span style="color:var(--magenta)">{d}</span>', f'<span class="t2">{e}</span>') for a, b, c, d, e in th]
dr59 = drawer("CPU · сервер 1С", "", "компонент · 24 хоста",
  '<div class="card"><div class="frm">'
  '<div><div class="lbl">Область</div><div class="seg"><span>По умолчанию</span><span class="on">Компонент</span><span>Метка</span></div></div>'
  '<div><div class="lbl">Компонент</div><div class="inp">1С:ERP › Сервер приложений 1С ▾</div></div>'
  '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px"><div><div class="lbl">Предупреждение</div><div class="inp">&gt; 70 %</div></div><div><div class="lbl">Авария</div><div class="inp">&gt; 85 %</div></div></div>'
  '<div><div class="lbl">Держится</div><div class="inp">15 мин ▾</div></div></div></div>',
  ["Сохранить", "Отмена"])
mon("y-59-monitoring-porogi.html", "Пороги и правила", None,
    fbar("Все правила", ["Область: все"], "Метрика, компонент, метка", '<span class="btn s p">+ Правило</span>', save=False)
    + table(["Метрика" + S, "Область" + S, "Предупреждение", "Авария", "Действует на"], tht, 1), dr59)

mw = [("ЦОД-1 · стойка A-07", "обслуживание", "20.12 · 22:00–02:00", "разово", "Петров А. В.", dot("", "запланировано")),
      ("1С:ERP · тест", "тишина", "каждую ночь 01:00–03:00", "ежедневно", "Группа приложений", dot("ok", "действует")),
      ("msk1-bkp-01", "тишина", "до 19.12 · 18:00", "разово", "Иванов А. И.", dot("ok", "действует")),
      ("Офис СПб · все", "обслуживание", "14.12 · 08:00–10:00", "разово", "Белова И. К.", '<span class="muted">завершено</span>')]
mwt = [(f'<b style="font-weight:500">{a}</b>', f'<span class="tag">{b}</span>', c, f'<span class="t2">{d}</span>', f'<span class="t2">{e}</span>', f) for a, b, c, d, e, f in mw]
dr60 = drawer("Новое окно", "", "тревоги не открываются, инциденты не создаются",
  '<div class="card"><div class="frm">'
  '<div><div class="lbl">Вид</div><div class="seg"><span class="on">Обслуживание</span><span>Тишина</span></div></div>'
  '<div><div class="lbl">Объекты</div><div class="toolbar"><span class="chip">Площадка: ЦОД-1 ×</span><span class="chip">Стойка: A-07 ×</span><span class="chip d">+ Объект</span></div></div>'
  '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px"><div><div class="lbl">Начало</div><div class="inp">20.12 · 22:00</div></div><div><div class="lbl">Конец</div><div class="inp">21.12 · 02:00</div></div></div>'
  '<div><div class="lbl">Повтор</div><div class="inp">разово ▾</div></div></div></div>',
  ["Сохранить", "Отмена"])
mon("y-60-monitoring-tishina.html", "Тишина и обслуживание", ([("2", "действуют", ""), ("1", "запланировано", ""), ("38", "тревог подавлено за 7 дн", "")], 0),
    fbar("Все окна", ["Состояние: все"], "Объект, автор", '<span class="btn s p">+ Окно</span>', save=False)
    + table(["Объекты" + S, "Вид" + S, "Период" + SO, "Повтор", "Автор", "Состояние" + S], mwt), dr60)

# ---------- 61. Хосты: панель хоста со сводкой метрик ----------
hs = [("msk1-app-0412", "10.10.4.12", "Windows Server 2022", dot("ba", "CPU 97 %", BAD), "1С:ERP"),
      ("msk1-app-0413", "10.10.4.13", "Windows Server 2022", dot("ba", "CPU 92 %", BAD), "1С:ERP"),
      ("msk1-sql-21", "10.10.6.21", "Windows Server 2022", dot("wa", "память 91 %", WARN), "1С:ERP"),
      ("msk1-dc-02", "10.10.0.3", "Windows Server 2022", dot("ok", "норма"), "Active Directory"),
      ("msk1-pg-11", "10.10.6.111", "Astra Linux 1.8", dot("wa", "диск 88 %", WARN), "Биллинг"),
      ("msk1-k8s-w031", "10.10.12.31", "Astra Linux 1.8", dot("ok", "норма"), "Kubernetes"),
      ("msk1-mq-05", "10.10.15.5", "Astra Linux 1.8", dot("ok", "норма"), "Шина данных"),
      ("msk1-bkp-01", "10.10.20.1", "RED OS 8", '<span class="muted">тишина до 19.12</span>', "Резервное копирование")]
hst = [(f'<a>{a}</a>', f'<span class="mono">{b}</span>', c, d, e) for a, b, c, d, e in hs]
dr61 = drawer("msk1-app-0412", '<span class="tag m">авария</span>', "Windows Server 2022 · 10.10.4.12 · 1С:ERP",
  '<div class="card"><h3>Метрики <span class="r">24 ч · агент</span></h3>'
  f'<div class="spark"><span>ЦП</span>{sp([35,38,30,42,40,55,62,80,94,97,96,97], "#C4251A", thr=90)}<b style="color:#C4251A">97 %</b></div>'
  f'<div class="spark"><span>Память</span>{sp([60,62,64,66,70,71,70,72,71,70,71,71], "#1E7BB0")}<b>71 %</b></div>'
  f'<div class="spark"><span>Диск C:</span>{sp([88,88,89,89,90,90,91,91,92,92,93,93], "#D9A21B", thr=95)}<b style="color:#9A7110">93 %</b></div>'
  f'<div class="spark"><span>Доступность</span>{sp([100]*12, "#1E9E62")}<b>100 %</b></div></div>'
  '<div class="card"><div class="lst"><div>Тревоги<b><a>CPU выше 90 % · 25 мин</a></b></div><div>Компонент<b><a>Сервер приложений 1С</a></b></div></div></div>',
  ["Открыть карточку", "Мониторинг хоста"])
screen("y-61-hosty-metriki.html", "Хосты", 'Реестр / <b>Хосты</b>', CSS2 + CSS3 + hdr("Хосты", "1 024 318", ["Список", "Покрытие", "Поддержка", "Уязвимости"], "Список")
       + '<div class="body"><div class="content">' + fbar("С тревогами", ["Состояние: авария, предупреждение"], "Имя, IP, MAC, ПО")
       + table(["Хост" + S, "IP" + S, "ОС" + S, "Состояние" + SO, "Система" + S], hst, 0) + '</div></div>', dr61)

# ---------- 62. Схема сети: редактирование ----------
def edit62(h):
    h = re.sub(r'<div class="toolbar"><span class="seg"><span class="">Площадки</span>.*?</div>',
        '<div class="toolbar"><span class="seg"><span>Просмотр</span><span class="on">Редактирование</span></span>'
        '<span class="seg"><span class="on">Выбрать</span><span>+ Зона</span><span>+ Связь</span><span>+ Подпись</span><span>Шлюз сегмента</span></span>'
        '<span class="btn s">Отменить</span><span class="btn s p">Сохранить</span></div>', h, count=1, flags=re.S)
    h = re.sub(r'<g transform="translate\(700,14\)">.*?</g>', '<g transform="translate(470,12)"><rect width="210" height="26" rx="6" fill="#fff" stroke="#E3E7EE"/>'
        '<text x="16" y="18" text-anchor="middle" style="font-size:14px;fill:#4A5566">−</text><text x="62" y="17" text-anchor="middle" style="font-size:11px;font-weight:600;fill:#1E7BB0">100 %</text>'
        '<text x="106" y="18" text-anchor="middle" style="font-size:14px;fill:#4A5566">+</text><text x="160" y="17" text-anchor="middle" style="font-size:11px;fill:#4A5566">Вписать</text>'
        '<line x1="32" x2="32" y1="4" y2="22" stroke="#E3E7EE"/><line x1="90" x2="90" y1="4" y2="22" stroke="#E3E7EE"/><line x1="122" x2="122" y1="4" y2="22" stroke="#E3E7EE"/></g>', h, count=1, flags=re.S)
    over = ('<defs><pattern id="grd" width="20" height="20" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#DDE3EC"/></pattern></defs>'
            '<rect x="0" y="40" width="960" height="740" fill="url(#grd)" style="pointer-events:none"/>'
            '<rect x="60" y="372" width="380" height="252" rx="10" fill="rgba(30,123,176,.05)" stroke="#1E7BB0" stroke-dasharray="6 4"/>'
            '<text x="72" y="614" style="font-size:12px;font-weight:600;fill:#1E7BB0">Зона · Серверная A</text>'
            '<rect x="550" y="196" width="80" height="88" rx="6" fill="none" stroke="#1E7BB0" stroke-width="1.5"/>'
            + "".join(f'<rect x="{cx-4}" y="{cy-4}" width="8" height="8" fill="#fff" stroke="#1E7BB0" stroke-width="1.5"/>' for cx, cy in ((550, 196), (630, 196), (550, 284), (630, 284)))
            + '<path d="M630 240 C 700 240, 760 300, 870 395" fill="none" stroke="#1E7BB0" stroke-width="2" stroke-dasharray="2 5" stroke-linecap="round"/>'
            '<rect x="700" y="262" width="74" height="20" rx="10" fill="#E6F1F8" stroke="#CFE2EF"/><text x="737" y="276" text-anchor="middle" style="font-size:11px;fill:#1E7BB0">вручную</text>'
            '<rect x="400" y="640" width="120" height="22" rx="11" fill="#FBF3DC" stroke="#E8D29A"/><text x="460" y="655" text-anchor="middle" style="font-size:11px;fill:#86600A">шлюз 10.10.4.1</text>')
    h = h.replace('<g class="lk" data-i="0">', over + '<g class="lk" data-i="0">', 1)
    return h
dr62 = drawer("msk1-core-sw02", '<span class="tag">выбран</span>', "коммутатор · ядро · 10.10.0.2",
  '<div class="card"><div class="frm">'
  '<div><div class="lbl">Подпись</div><div class="inp" style="color:var(--text)">msk1-core-sw02</div></div>'
  '<div><div class="lbl">Зона</div><div class="inp" style="color:var(--text)">Ядро ЦОД-1 ▾</div></div>'
  '<div><div class="lbl">Уровень</div><div class="seg"><span class="on">ядро</span><span>распределение</span><span>доступ</span></div></div></div></div>'
  '<div class="card"><h3>Связи · 4</h3><div class="lst"><div>msk1-core-sw01<b>LLDP · 10 Гбит/с</b></div><div>ЦОД-2<b>WAN · 1 Гбит/с</b></div><div>Офис СПб<b>вручную · VPN</b></div><div>msk1-acc-04<b>LLDP · 10 Гбит/с</b></div></div></div>',
  ["Применить", "Удалить связь"])
inject("27m-b-zagruzka.html", "y-62-shema-redaktirovanie.html", dr62, fix=edit62)

# ---------- 63–64. Обнаружение: сканирование ----------
dv = [("10.10.4.57", "msk1-app-0431", "Windows Server 2022", "135 445 3389 5985", '<span class="tag m">новое</span>'),
      ("10.10.4.58", "msk1-app-0432", "Windows Server 2022", "135 445 3389 5985", '<span class="tag m">новое</span>'),
      ("10.10.4.61", '<span class="muted">—</span>', "Linux (OpenSSH 8.9)", "22 5432", '<span class="tag m">новое</span>'),
      ("10.10.4.12", "msk1-app-0412", "Windows Server 2022", "135 445 3389", '<span class="tag g">в учёте</span>'),
      ("10.10.4.13", "msk1-app-0413", "Windows Server 2022", "135 445 3389", '<span class="tag g">в учёте</span>'),
      ("10.10.4.20", "msk1-app-0420", "Windows Server 2019", "—", '<span class="tag">не отвечает</span>')]
dvt = [(f'<span class="mono">{a}</span>', b, c, f'<span class="mono t2">{d}</span>', e) for a, b, c, d, e in dv]
DT = ["Устройства", "Сертификаты"]
def disc(name, k, info, dr):
    screen(name, "Обнаружение", 'Сбор данных / <b>Обнаружение</b>', CSS2 + CSS3 + hdr("Обнаружение", "1 284", DT, "Устройства") + kpis(*k)
           + '<div class="body"><div class="content">' + info + fbar("Сканирование 10.10.4.0/24", ["Подсеть: 10.10.4.0/24"], "Адрес, имя, ОС, порт")
           + table(["Адрес" + S, "Учёт" + SO, "Имя" + S, "ОС" + S, "Порты"], [(a_, e, b, c, d) for a_, b, c, d, e in dvt]) + '</div></div>', dr)
DK = ([("1 284", "обнаружено", ""), ("312", "не в учёте", "m"), ("6", "коллекторов", ""), ("1", "сканирование идёт", "")], 3)
info63 = '<div class="info"><span class="dot ok"></span><b>col-kzn-01 подключён</b><span class="t2">сегмент 10.30.0.0/22 включён · сканирование запущено</span><a style="margin-left:auto">Площадка Казань</a></div>'
dr63 = drawer("Сканирование · 10.10.4.0/24", '<span class="tag b">идёт</span>', "коллектор col-msk1-01 · запущено 10:20 · Петров А. В.",
  '<div class="card"><div style="padding:12px 14px;display:flex;flex-direction:column;gap:8px"><div style="display:flex;font-size:12.5px"><b style="font-weight:600">158 из 254 адресов</b><span class="t2" style="margin-left:auto">осталось ~2 мин</span></div><div class="prog2"><i style="width:62%"></i></div></div>'
  '<div class="lst"><div>Найдено<b>41 · новых 6</b></div><div>Проверки<b>ping, ARP, TCP 22 135 443 3389 5985</b></div><div>Сегмент<b>app-prod</b></div><div>Учётные данные<b>svc-winrm-msk · после сканирования</b></div></div></div>',
  ["Остановить", "Свернуть"])
disc("y-63-skanirovanie-hod.html", DK, info63, dr63)
dr64 = drawer("Итог · 10.10.4.0/24", '<span class="tag g">завершено</span>', "10:20–10:26 · col-msk1-01",
  '<div class="card"><div class="lst"><div>Ответили<b>41 из 254</b></div><div>Новые, не в учёте<b>6</b></div><div>Пропали с прошлого раза<b>2</b></div><div>Собраны подробно<b>3 · по WinRM</b></div></div></div>',
  ["Взять в учёт · 6", "Повторить"])
disc("y-64-skanirovanie-itog.html", ([("1 284", "обнаружено", ""), ("318", "не в учёте", "m"), ("6", "коллекторов", ""), ("0", "сканирований идёт", "")], 1), "", dr64)

# ---------- 65–66. Мастер «Новая система» ----------
def wsteps(cur):
    st = [("Описание", "имя, направление, критичность"), ("Хосты", "подобрать сразу"), ("Ответственные", "владелец и группа"), ("Среды и компоненты", "необязательно")]
    return '<div class="steps">' + "".join(f'<div class="st {"done" if i < cur else ("cur" if i == cur else "")}"{" style=opacity:.6" if i == 3 and cur != 3 else ""}><span class="n">{"✓" if i < cur else i + 1}</span><div><b>{a}</b>{b}</div></div>' for i, (a, b) in enumerate(st)) + '</div>'
def wiz(name, cur, body):
    screen(name, "Системы", 'Реестр / Системы / <b>Новая система</b>', CSS2 + CSS3 + hdr("Новая система", "Казначейство", None)
           + f'<div class="body"><div class="content">{wsteps(cur)}{body}</div></div>')
cand = [("@pick", '<span class="cb on"></span>', "msk1-trs-app-01", "10.10.4.71", "Windows Server 2022", "имя «trs»"),
        ("@pick", '<span class="cb on"></span>', "msk1-trs-app-02", "10.10.4.72", "Windows Server 2022", "имя «trs»"),
        ("@pick", '<span class="cb on"></span>', "msk1-trs-db-01", "10.10.6.71", "Astra Linux 1.8", "имя «trs»"),
        ("@", '<span class="cb"></span>', "msk1-trs-test-01", "10.10.40.71", "Windows Server 2022", "имя «trs»"),
        ("@", '<span class="cb"></span>', "msk1-pay-gw", "10.10.3.40", "RED OS 8", "метка «казначейство»")]
candt = [(a, b, f'<a>{c}</a>', f'<span class="mono">{d}</span>', e, f'<span class="t2">{f}</span>') for a, b, c, d, e, f in cand]
wiz("y-65-novaya-sistema-hosty.html", 1,
    '<div class="card"><h3>Хосты системы <span class="r">выбрано 3 · подобрано 5</span></h3><div style="padding:10px 14px;display:flex;flex-direction:column;gap:10px">'
    '<div class="toolbar"><span class="inp" style="width:320px;color:var(--text)">trs</span><span class="chip">Имя содержит: trs ×</span><span class="chip">Метка: казначейство ×</span><span class="chip d">+ Условие</span>'
    '<span class="sw on" style="margin-left:auto"></span><span style="font-size:12.5px">Новые хосты по условию — в систему сами</span></div></div>'
    + table(['<span class="cb"></span>', "Хост" + S, "IP" + S, "ОС" + S, "Подобран по"], candt)[len('<div class="card" style="overflow:hidden">'):]
    + '<div class="toolbar"><span class="btn s">Назад</span><span class="btn s p" style="margin-left:auto">Далее · ответственные</span></div>')
wiz("y-66-novaya-sistema-otvetstvennye.html", 2,
    '<div style="display:grid;grid-template-columns:1.3fr 1fr;gap:12px;align-items:start">'
    '<div class="card"><h3>Ответственные</h3><div class="frm">'
    '<div><div class="lbl">Владелец</div><div class="inp" style="color:var(--text)">Кузнецов Д. А. · Казначейство ▾</div></div>'
    '<div><div class="lbl">Ответственная группа</div><div class="inp" style="color:var(--text)">Группа приложений ▾</div></div>'
    '<div><div class="lbl">Критичность</div><div class="seg"><span class="on">высокая</span><span>средняя</span><span>низкая</span></div></div></div></div>'
    '<div class="card"><h3>Система</h3><div class="lst"><div>Название<b>Казначейство</b></div><div>Направление<b>Финансы</b></div><div>Хосты<b>3 · по условию «trs»</b></div><div>Среды и компоненты<b>не заданы</b></div></div></div></div>'
    '<div class="toolbar"><span class="btn s">Назад</span><span class="btn s" style="margin-left:auto">Добавить среды и компоненты</span><span class="btn s p">Создать систему</span></div>')
