# Макеты 67–71 (чат 3a, 24.12, запрос пользователя «Сначала макеты S1»): договоры и гарантия — дополнение к принятому 38.
# 67 новый договор, 68 подбор активов, 69 продление, 70 вкладка «Стоимость», 71 карточка хоста с гарантией и договорами.
# Запуск — из build_final.py (после gen18.py: берёт его помощники и данные экрана 38 из genext).
import pathlib, importlib.util, builtins
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g18", D / "gen18.py"); z = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(z); builtins.print = _p
x, y = z.x, z.y
fbar, S, SO, R = x.fbar, x.S, x.SO, x.R
hdr, kpis, table, drawer, dot, screen = x.hdr, x.kpis, x.table, y.drawer, x.dot, x.screen
BAD, WARN = x.BAD, x.WARN
CSS2 = y.CSS2 + z.CSS3 + '''<style>.f2{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px;padding:12px 14px}.f2 .w{grid-column:1/-1}
.f2 .inp,.frm .inp{color:var(--text)}.seg{flex-wrap:nowrap}.row3{display:flex;gap:8px;align-items:center}.row3 .inp{flex:1;min-width:0}</style>'''

def f(label, value, cls=""):
    return f'<div class="{cls}"><div class="lbl">{label}</div><div class="inp">{value}</div></div>'
def seg(items, on):
    return '<div class="seg">' + "".join(f'<span class="{"on" if i == on else ""}">{i}</span>' for i in items) + '</div>'
def lst(items):
    return '<div class="lst">' + "".join(f'<div>{a}<b>{b}</b></div>' for a, b in items) + '</div>'
def mono(v):
    return f'<span class="mono">{v}</span>'

# ---------- 67. Новый договор ----------
form = ('<div class="card"><h3>Договор</h3><div class="f2">'
  '<div class="w"><div class="lbl">Вид</div>' + seg(["Поддержка", "Гарантия", "Лицензии", "Лизинг", "Аренда"], "Гарантия") + '</div>'
  + f("Номер", "ГД-2026/054") + f("Контрагент", "ООО «Техносервис» ▾")
  + f("Предмет", "Гарантия Dell PowerEdge R760", "w")
  + f("Начало", "01.01.2027") + f("Окончание", "31.12.2029")
  + '<div class="w"><span class="cb"></span> <span style="font-size:12.5px">Бессрочный</span></div>'
  + f("Сумма, ₽", "2 400 000") + '<div><div class="lbl">Период оплаты</div>' + seg(["за весь срок", "в год", "в месяц"], "за весь срок") + '</div>'
  + f("Ответственный", "Иванов А. И. ▾", "w") + '</div></div>')
right = ('<div style="display:flex;flex-direction:column;gap:12px;min-width:0">'
  '<div class="card"><h3>Напоминания</h3><div class="frm"><div><div class="lbl">До окончания</div><div class="toolbar"><span class="chip">90 дн ×</span><span class="chip">30 дн ×</span><span class="chip">7 дн ×</span><span class="chip d">+ Срок</span></div></div>'
  '<div><div class="lbl">Получатели</div><div class="toolbar"><span class="chip">Иванов А. И. ×</span><span class="chip">Группа инфраструктуры ×</span><span class="chip d">+ Получатель</span></div></div></div></div>'
  '<div class="card"><h3>Документы · 2</h3>' + lst([("<a>ГД-2026-054.pdf</a>", "договор · 1,2 МБ"), ("<a>Спецификация.xlsx</a>", "приложение · 84 КБ")])
  + '<div style="padding:10px 14px"><div class="drop">Перетащите файлы или <a>выберите</a></div></div></div>'
  '<div class="card"><h3>Активы · 24<span class="r"><a>изменить →</a></span></h3>' + lst([("Dell R760", "24"), ("Подобраны", "по списку серийных номеров")]) + '</div></div>')
screen("w-67-novyy-dogovor.html", "Договоры", 'Работа / Договоры / <b>Новый договор</b>', CSS2 + hdr("Новый договор", "ГД-2026/054", None)
  + '<div class="body"><div class="content"><div style="display:grid;grid-template-columns:1.25fr 1fr;gap:12px;align-items:start">' + form + right + '</div>'
  '<div class="toolbar"><span class="btn s">Отмена</span><span class="btn s p" style="margin-left:auto">Создать договор</span></div></div></div>')

# ---------- 68. Подбор активов ----------
hs = [("@pick", 1, "msk1-esx-061", "Dell R760", "7XK42P3", "ЦОД-1 · A-11 · U20", "—"),
      ("@pick", 1, "msk1-esx-062", "Dell R760", "7XK42P4", "ЦОД-1 · A-11 · U22", "—"),
      ("@pick", 1, "msk1-esx-063", "Dell R760", "7XK42P5", "ЦОД-1 · A-11 · U24", "—"),
      ("@pick", 1, "msk1-db-31", "Dell R760", "7XK42Q1", "ЦОД-1 · A-12 · U08", "—"),
      ("@", 0, "spb-esx-07", "Dell R760", "8BC11R9", "Офис СПб · B-02 · U14", "ДП-2025/077 · до 06.2027"),
      ("@", 0, "spb-esx-08", "Dell R760", "8BC11S2", "Офис СПб · B-02 · U16", "ДП-2025/077 · до 06.2027")]
ht = [(a, f'<span class="cb{" on" if b else ""}"></span>', f'<a>{c}</a>', d, mono(e), g_, f'<span class="t2">{h}</span>') for a, b, c, d, e, g_, h in hs]
screen("w-68-dogovor-aktivy.html", "Договоры", 'Работа / Договоры / <a>ГД-2026/054</a> / <b>Активы</b>', CSS2 + hdr("Активы договора", "ГД-2026/054 · Гарантия Dell PowerEdge R760", None)
  + '<div class="body"><div class="content">'
  '<div class="toolbar">' + seg(["По списку", "По условию"], "По списку") + '<span class="btn s" style="margin-left:auto">Загрузить CSV</span></div>'
  '<div style="display:grid;grid-template-columns:320px 1fr;gap:12px;align-items:start">'
  '<div class="card"><h3>Серийные номера<span class="r">28</span></h3><div class="frm"><div class="inp mono" style="line-height:1.7;height:168px">7XK42P3<br>7XK42P4<br>7XK42P5<br>7XK42Q1<br>8BC11R9<br>8BC11S2<br>…</div>'
  '<span class="btn s" style="align-self:flex-start">Сопоставить</span></div>'
  + lst([("Найдены в реестре", "26"), ("Не найдены", f'<span style="color:{BAD}">2</span>'), ("Уже в другом договоре", f'<span style="color:{WARN}">2</span>')]) + '</div>'
  + table(['<span class="cb"></span>', "Хост" + S, "Модель" + S, "Серийный номер" + S, "Размещение" + S, "Договор" + S], ht) + '</div>'
  '<div class="toolbar"><span class="btn s">Отмена</span><span class="t2" style="margin-left:auto;font-size:12.5px">выбрано 24</span><span class="btn s p">Добавить активы · 24</span></div></div></div>')

# ---------- 69. Продление ----------
dr69 = drawer("Продлить ДП-2024/118", '<span class="tag y">осталось 7 дн</span>', "Поддержка Dell ProSupport · ООО «Техносервис»",
  '<div class="card"><h3>Новый срок</h3><div class="frm">'
  '<div>' + '<div class="lbl">Основание</div>' + seg(["Дополнительное соглашение", "Новый договор"], "Дополнительное соглашение") + '</div>'
  + f("Номер", "ДС-2 к ДП-2024/118")
  + '<div class="row3" style="gap:10px">' + f("Начало", "01.01.2027", "g1") + f("Окончание", "31.12.2027", "g1") + '</div>'
  + f("Сумма, ₽", "1 720 000") + '<div><div class="lbl">Документ</div><div class="drop" style="padding:12px">Перетащите файл или <a>выберите</a></div></div></div></div>'
  '<div class="card"><h3>История сроков</h3>' + lst([("01.01.2025 — 31.12.2026", "ДС-1 · 3 208 000 ₽"), ("01.01.2024 — 31.12.2024", "договор · 1 604 000 ₽")]) + '</div>'
  '<div class="card"><h3>Активы</h3>' + lst([("Переходят в новый срок", "412")]) + '</div>',
  ["Продлить", "Отмена"])
dr69 = dr69.replace('class="g1"', 'style="flex:1"')
screen("w-69-dogovor-prodlit.html", "Договоры", 'Работа / <b>Договоры</b>', CSS2 + x.inner38, dr69)

# ---------- 70. Стоимость ----------
cs = [("1С:ERP", "Финансы", "96", "8 420 000 ₽", "18 600 000 ₽", "7 440 000 ₽"),
      ("Биллинг", "Клиентский сервис", "142", "6 180 000 ₽", "24 900 000 ₽", "11 205 000 ₽"),
      ("Виртуализация VMware", "Инфраструктура", "214", "5 940 000 ₽", "32 100 000 ₽", "12 840 000 ₽"),
      ("Шина данных", "Интеграция", "38", "2 310 000 ₽", "9 200 000 ₽", "5 520 000 ₽"),
      ("Файловые серверы", "Инфраструктура", "26", "860 000 ₽", "3 100 000 ₽", "0 ₽"),
      ("Казначейство", "Финансы", "3", "412 000 ₽", '<span class="muted">не указана</span>', '<span class="muted">—</span>'),
      ('<span class="muted">Вне систем</span>', "—", "58", "1 120 000 ₽", "4 480 000 ₽", "896 000 ₽")]
ctab = [(f'<a>{a}</a>' if not a.startswith("<") else a, f'<span class="t2">{b}</span>', mono(c), mono(d), mono(e), mono(h)) for a, b, c, d, e, h in cs]
screen("w-70-dogovory-stoimost.html", "Договоры", 'Работа / <b>Договоры</b>', CSS2 + hdr("Договоры", "48", ["Договоры", "Стоимость"], "Стоимость")
  + kpis([("38 640 112 ₽", "договоры в год", ""), ("412 300 000 ₽", "балансовая стоимость", ""), ("168 920 000 ₽", "остаточная стоимость", ""), ("318", "активов без стоимости", "w")], 0)
  + '<div class="body"><div class="content">' + fbar("По системам", ["Год: 2026"], "Система, направление", '<span class="sel-in">Группировать: система ▾</span><span class="btn s">Выгрузить Excel</span>')
  + table(["Система" + S, "Направление" + S, ">Активов" + S, ">Договоры в год" + SO, ">Балансовая" + S, ">Остаточная" + S], ctab) + '</div></div>')

# ---------- 71. Карточка хоста: гарантия и договоры ----------
body71 = ('<div style="display:grid;grid-template-columns:1.55fr 1fr;gap:12px;align-items:start"><div style="display:flex;flex-direction:column;gap:12px;min-width:0">'
  '<div class="card"><h3>Размещение</h3><div style="padding:11px 14px;display:flex;flex-direction:column;gap:9px">'
  '<div class="chain"><span class="muted" style="width:140px">Система</span><a>Биллинг</a><i>›</i>прод<i>›</i><a>СУБД</a></div>'
  '<div class="chain"><span class="muted" style="width:140px">Площадка</span><a>ЦОД-1</a><i>›</i>сегмент db-prod<i>›</i>стойка <a>A-07</a><i>›</i>U12</div>'
  '<div class="chain"><span class="muted" style="width:140px">Источники данных</span>агент — сегодня 02:00<i>·</i>BMC — сегодня 02:10</div></div></div>'
  '<div class="card" style="overflow:hidden"><h3>Договоры · 2<span class="r"><a>привязать →</a></span></h3><table style="font-size:12.5px"><thead><tr><th>Номер</th><th>Срок</th><th>Вид</th><th>Контрагент</th></tr></thead><tbody>'
  '<tr><td><a>ДП-2024/118</a></td><td>' + dot("wa", "до 31.12.2026", WARN) + '</td><td>поддержка</td><td class="t2">ООО «Техносервис»</td></tr>'
  '<tr><td><a>ДП-2025/031</a></td><td>' + dot("ok", "до 03.2027") + '</td><td>поддержка ОС</td><td class="t2">ГК «Астра»</td></tr></tbody></table></div>'
  '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">'
  '<div class="card" style="overflow:hidden"><h3>ПО · 168<span class="r"><a>все →</a></span></h3>' + lst([("PostgreSQL", "15.8"), ("Patroni", "3.3.2"), ("Kaspersky Endpoint Security", "12.1.0"), ("Zabbix Agent 2", "6.4.12")]) + '</div>'
  '<div class="card" style="overflow:hidden"><h3>Пользователи и группы<span class="r"><a>все →</a></span></h3>' + lst([("Администраторы", "root, dba-adm"), ("Группа sudo", "dba-team"), ("Локальные учётные записи", "postgres"), ("Последний вход", "dba-adm · 23.12 18:40")]) + '</div></div>'
  '<div class="card" style="overflow:hidden"><h3>Сеть</h3><table style="font-size:12.5px"><thead><tr><th>Интерфейс</th><th>IP</th><th>MAC</th><th>Открытые порты</th></tr></thead><tbody><tr><td>eno1</td><td class="mono">10.10.6.31/24</td><td class="mono">b0:7b:25:c1:04:1a</td><td class="mono">22, 5432, 8008</td></tr></tbody></table></div></div>'
  '<div style="display:flex;flex-direction:column;gap:12px;min-width:0">'
  '<div class="card"><h3>Жизненный цикл<span class="r"><a>изменить →</a></span></h3>' + lst([("Оборудование", "Dell R750 · CZ2931A7K"), ("Инв. номер", "ИН-004127"), ("Ввод в работу", "03.2023 · 3 года"),
    ("Гарантия", dot("ba", "закончилась 03.2026", BAD)), ("Поддержка оборудования", dot("wa", "до 31.12.2026", WARN)), ("Поддержка ОС", dot("ok", "до 2027"))]) + '</div>'
  '<div class="card"><h3>Стоимость</h3>' + lst([("Балансовая", "1 450 000 ₽"), ("Остаточная", "362 500 ₽ · 5 лет"), ("Договоры в год", "5 010 ₽")]) + '</div>'
  '<div class="card"><h3>Последние изменения</h3>' + lst([("22.12", "Обновлено ПО Patroni 3.3.2"), ("18.12", "Привязан договор ДП-2025/031")]) + '</div></div></div>')
y.host_page("w-71-karta-hosta-dogovory.html", "Обзор", CSS2 + body71, crumb='Реестр / Хосты / <b>pg-bill-01</b>', name="pg-bill-01",
  tags='<span class="tag g">данные актуальны</span><span class="tag g">в сети</span>', facts=("Astra Linux 1.7", "10.10.6.31 · corp.local", "Dell R750 · 32 ядра · 256 ГБ", "Группа СУБД"),
  tabs=["Обзор", "ПО · 168", "Пользователи и группы", "Сеть", "Разделы профиля · 12", "Мониторинг", "История"])
