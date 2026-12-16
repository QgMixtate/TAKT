# Макеты 39–56 (чат 3b, 16.12, задача от пользователя через 3a): в стиле final-mockups.
# 39–44 карточка хоста: ПО, Пользователи и группы, Сеть, Разделы профиля, История, пустые состояния;
# 45–50 «Источники»: источники, удаление, цели сбора, учётные данные, удалённая установка, ход установки;
# 51 «Сверка»; 52–53 «Автономный аудит»; 54 вход; 55–56 «Оргструктура»: пользователи AD, администраторы центра.
# Запуск — из build_final.py. Помощники (шапка, таблица, панель) — из genext.py.
import pathlib, importlib.util, builtins
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("gx", D / "genext.py"); x = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(x); builtins.print = _p
g, top, fbar, S, SO, R = x.g, x.top, x.fbar, x.S, x.SO, x.R
hdr, kpis, table, drawer, dot, screen = x.hdr, x.kpis, x.table, x.drawer, x.dot, x.screen
BAD, WARN = x.BAD, x.WARN

CSS2 = """<style>
.grp-row td{background:#F6F8FB;font-weight:600;font-size:12.5px;color:var(--text)}.grp-row td small{font-weight:400;color:var(--muted);margin-left:6px}
.chips{display:flex;gap:6px;flex-wrap:wrap}.chips .c{border:1px solid var(--line);background:#fff;border-radius:14px;padding:4px 11px;font-size:12.5px;color:var(--text-2);white-space:nowrap}
.chips .c b{font-weight:600;color:var(--text);margin-left:4px}.chips .c.on{background:#EEF5FB;border-color:#CFE2EF;color:var(--blue)}.chips .c.on b{color:var(--blue)}
.chips .c.m b{color:var(--magenta)}.chips .c.w b{color:#9A7110}
.empty{display:flex;flex-direction:column;align-items:center;gap:8px;padding:34px 20px;text-align:center;color:var(--text-2);font-size:13px}
.empty .ic{width:40px;height:40px;border-radius:10px;background:var(--line-2);display:grid;place-items:center;color:var(--muted);font-size:18px}
.empty b{color:var(--text);font-size:14px}
.steps{display:flex;gap:0;background:#fff;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.steps .st{flex:1;padding:12px 16px;display:flex;gap:10px;align-items:flex-start;border-right:1px solid var(--line-2);font-size:12.5px;color:var(--text-2)}
.steps .st:last-child{border-right:0}.steps .st b{display:block;color:var(--text);font-size:13.5px;margin-bottom:2px}
.steps .n{width:24px;height:24px;border-radius:50%;flex:none;display:grid;place-items:center;font-weight:700;font-size:12px;background:var(--line-2);color:var(--text-2)}
.steps .done .n{background:#E5F5ED;color:var(--ok)}.steps .cur{background:#F6FAFD;box-shadow:inset 0 -2px 0 var(--magenta)}.steps .cur .n{background:var(--magenta);color:#fff}
.prog{display:flex;gap:4px;align-items:center}.prog i{width:22px;height:6px;border-radius:3px;background:var(--line-2)}.prog i.d{background:var(--ok)}.prog i.r{background:var(--blue)}.prog i.e{background:#C4251A}
.cmp td{white-space:normal!important;max-width:none!important}.cmp td.eq{color:var(--ok)}.cmp td.ne{color:#C4251A}
.modal-bg{position:absolute;inset:0;background:rgba(15,26,43,.38);z-index:8;display:grid;place-items:center}
.modal{width:540px;background:#fff;border-radius:10px;box-shadow:0 18px 50px rgba(15,26,43,.3);display:flex;flex-direction:column;gap:12px;padding:18px 20px}
.modal h2{font-family:Manrope;font-size:18px}.modal ul{margin:0;padding-left:18px;display:flex;flex-direction:column;gap:6px;font-size:13px}
.btn.danger{background:#C4251A;border-color:#C4251A;color:#fff;font-weight:600}
.secret{font-family:'JetBrains Mono',monospace;background:#F6F8FB;border:1px solid var(--line);border-radius:6px;padding:8px 10px;letter-spacing:.5px}
.drop{border:1.5px dashed #AEB7C4;border-radius:8px;padding:18px;text-align:center;color:var(--text-2);font-size:13px;background:#FAFBFC}
.hint{font-size:12px;color:var(--muted)}
</style>"""

_drawer = drawer
def drawer(*a):
    return _drawer(*a).replace('<span class="btn s">Удалить…</span>', '<span class="btn s" style="color:#C4251A;border-color:#F3C7C2">Удалить…</span>')

def grp(name, cnt, ncols):
    return ("@grp-row", f'▾ {name}<small>{cnt}</small>') + ("",) * (ncols - 1)

def chips(items):
    return '<div class="chips">' + "".join(f'<span class="c {c}">{t}{f"<b>{n}</b>" if n != "" else ""}</span>' for t, n, c in items) + '</div>'

# ---------- карточка хоста ----------
TABS = ["Обзор", "ПО · 214", "Пользователи и группы", "Сеть", "Разделы профиля · 12", "Мониторинг", "История"]
def host_hdr(on, name="msk1-app-0412", tags='<span class="tag m">данные устарели 4 дн</span><span class="tag g">в сети</span>',
             facts=("Windows Server 2022 21H2", "10.10.4.12 · corp.local", "ВМ VMware · 8 vCPU · 32 ГБ", "Группа приложений"), tabs=TABS, kind="Хост", main="Собрать сейчас"):
    return (f'<div class="hdr"><div class="path">{kind}</div><h1>{name} {tags}<span class="acts"><span class="btn">Создать обращение</span><span class="btn">Открыть на схеме</span><span class="btn">⋯</span><span class="btn p">{main}</span></span></h1>'
            f'<div class="facts" style="grid-template-columns:repeat(4,1fr)"><div><small>ОС</small>{facts[0]}</div><div><small>IP</small>{facts[1]}</div><div><small>Ресурсы</small>{facts[2]}</div><div><small>Ответственная группа</small>{facts[3]}</div></div>'
            '<div class="tabs">' + "".join(f'<span class="{"on" if t == on else ""}">{t}</span>' for t in tabs) + '</div></div>')

def host_page(fname, on, body, crumb='Реестр / Системы / 1С:ERP / <b>msk1-app-0412</b>', active="Хосты", **k):
    screen(fname, active, crumb, CSS2 + host_hdr(on, **k) + f'<div class="body"><div class="content">{body}</div></div>')

def tbar(search, extra=""):
    return f'<div class="toolbar"><span class="inp" style="width:360px">{search}</span>{extra}<span class="chip d">+ Фильтр</span><span class="btn s" style="margin-left:auto">Выгрузить CSV</span></div>'

# 39 — ПО
sw = [grp("Microsoft", 38, 6),
      ("Microsoft SQL Server Native Client", "11.4.7462", "приложение", "12.03.2024", dot("ok", "до 07.2025") if False else dot("ba", "закончилась 07.2025", BAD), "агент"),
      ("Microsoft Edge", "131.0.2903.112", "приложение", "04.12", dot("ok", "поддерживается"), "агент"),
      ("Microsoft Visual C++ 2015–2022 x64", "14.40.33810", "компонент", "12.03.2024", dot("ok", "поддерживается"), "агент"),
      ("Обновления Windows", "68 · последнее KB5048654", "обновление", "11.12", dot("ok", "актуальны"), "агент"),
      grp("1С", 3, 6),
      ("1С:Предприятие 8.3 (сервер)", "8.3.24.1342", "приложение", "12.11", dot("ok", "поддерживается"), "агент"),
      ("1С:Предприятие 8.3 (сервер)", '<span class="muted">было 8.3.23.1865</span>', "приложение", "удалено 12.11", '<span class="muted">—</span>', "агент"),
      grp("Лаборатория Касперского", 2, 6),
      ("Kaspersky Endpoint Security для Windows", "12.5.0.507", "средство защиты", "20.06.2025", dot("wa", "доступна 12.6", WARN), "агент"),
      grp("Прочие производители", 171, 6),
      ("7-Zip", "23.01", "приложение", "02.02.2024", dot("ok", "поддерживается"), "агент"),
      ("Zabbix Agent 2", "6.4.12", "приложение", "12.03.2024", dot("wa", "поддержка до 03.2027", WARN), "агент"),
      ("AnyDesk", "8.0.9", "приложение", "03.12", '<span class="tag y">новое</span>', "агент")]
host_page("x-39-host-po.html", "ПО · 214", f'''
 {chips([("Все", "214", "on"), ("Приложения", "121", ""), ("Компоненты и драйверы", "25", ""), ("Обновления", "68", ""), ("Средства защиты", "2", ""), ("Без поддержки", "3", "m"), ("Новое за 30 дн", "4", "w")])}
 {tbar("Название, версия, производитель", '<span class="sel-in" style="font-weight:400">Группировать: производитель ▾</span>')}
 {table(["ПО" + S, "Версия" + S, "Вид" + S, "Установлено" + SO, "Поддержка" + S, "Источник"], sw)}
 <div class="t2" style="font-size:12px">Собрано агентом 12.12 · 09:40 · 214 записей</div>''')

# 40 — Пользователи и группы
us = [grp("Администраторы", 4, 5),
      ("CORP\\it-admins", "группа AD · 7 участников", "напрямую", "—", "агент · AD"),
      ("Administrator", "локальная учётная запись", "встроенная", "01.12 · 10:02", "агент"),
      ('svc-1c <span class="tag m">новый</span>', "локальная учётная запись", "добавлен 10.11", "сегодня 02:00", "агент"),
      ("CORP\\i.petrov", "пользователь AD", "через CORP\\it-admins", "03.12 · 09:14", "AD"),
      grp("Удалённый рабочий стол", 2, 5),
      ("CORP\\1c-users", "группа AD · 214 участников", "напрямую", "—", "агент · AD"),
      ("CORP\\it-support", "группа AD · 12 участников", "напрямую", "—", "агент · AD"),
      grp("Локальные учётные записи", 3, 5),
      ("Administrator", dot("ok", "включена"), "пароль сменён 120 дн назад", "01.12 · 10:02", "агент"),
      ("svc-1c", dot("ok", "включена"), "пароль сменён 36 дн назад", "сегодня 02:00", "агент"),
      ("Guest", '<span class="muted">отключена</span>', "—", "никогда", "агент"),
      grp("Входы за 30 дн", 5, 5),
      ("CORP\\i.petrov", "интерактивный · RDP", "21 дн", "03.12 · 09:14", "агент"),
      ("CORP\\svc-backup", "служба", "30 дн", "сегодня 01:00", "агент")]
host_page("x-40-host-polzovateli.html", "Пользователи и группы", f'''
 {chips([("Все", "14", "on"), ("Администраторы", "4", ""), ("Удалённый рабочий стол", "2", ""), ("Локальные учётные записи", "3", ""), ("Входы за 30 дн", "5", ""), ("Новые за 30 дн", "1", "m")])}
 {tbar("Пользователь, группа")}
 {table(["Пользователь или группа" + S, "Вид", "Подробно", "Последний вход" + SO, "Источник"], us)}''')

# 41 — Сеть
net = [grp("Интерфейсы", 2, 6),
       ("Ethernet0", "10.10.4.12/24", "00:50:56:8a:21:0c", "10 Гбит/с · VLAN 104", "шлюз 10.10.4.1 · DNS 10.10.1.10", dot("ok", "подключён")),
       ("Ethernet1", "10.10.40.12/24", "00:50:56:8a:21:0d", "10 Гбит/с · VLAN 140", "резервное копирование", dot("ok", "подключён")),
       grp("Открытые порты", 6, 6),
       ("TCP 1540, 1541", "агент сервера 1С", "ragent.exe", "все адреса", "1С:Предприятие 8.3", dot("ok", "ожидаемый")),
       ("TCP 3389", "удалённый рабочий стол", "svchost.exe", "все адреса", "Windows", dot("ok", "ожидаемый")),
       ("TCP 5985", "WinRM", "System", "все адреса", "Windows", dot("ok", "ожидаемый")),
       ("TCP 5938", '<span style="color:#9A7110">новый с 03.12</span>', "AnyDesk.exe", "все адреса", "AnyDesk 8.0.9", dot("wa", "нет в эталоне", WARN)),
       ("TCP 135, 445", "RPC, SMB", "System", "все адреса", "Windows", dot("ok", "ожидаемый")),
       grp("Маршруты", 3, 6),
       ("0.0.0.0/0", "через 10.10.4.1", "Ethernet0", "метрика 25", "", ""),
       ("10.10.40.0/24", "напрямую", "Ethernet1", "метрика 5", "", ""),
       grp("Соседи (LLDP, таблицы MAC)", 1, 6),
       ("core-sw-01 · порт 10GE1/0/14", "Huawei S6730", "Ethernet0", "VLAN 104", "по таблице MAC", "")]
host_page("x-41-host-set.html", "Сеть", f'''
 {chips([("Все", "13", "on"), ("Интерфейсы", "2", ""), ("Открытые порты", "6", ""), ("Нет в эталоне", "1", "w"), ("Маршруты", "3", ""), ("Соседи", "1", "")])}
 {tbar("IP, MAC, порт, процесс", '<span class="btn s">Открыть на схеме</span>')}
 {table(["Объект" + S, "Адрес или назначение", "MAC или процесс", "Параметры", "Относится к", "Состояние"], net)}''')

# 42 — Разделы профиля
sec = [("Идентификация", dot("ok", "собран"), "12.12 · 09:40", "агент", "имя, домен, серийный номер, UUID"),
       ("ОС и обновления", dot("ok", "собран"), "12.12 · 09:40", "агент", "Windows Server 2022 21H2 · 68 обновлений"),
       ("Оборудование", dot("ok", "собран"), "12.12 · 09:40", "агент · vCenter", "8 vCPU · 32 ГБ · 2 диска"),
       ("ПО", dot("ok", "собран"), "12.12 · 09:40", "агент", "214"),
       ("Службы", dot("ok", "собран"), "12.12 · 09:40", "агент", "186 · 1 остановлена"),
       ("Пользователи и группы", dot("ok", "собран"), "12.12 · 09:40", "агент · AD", "14"),
       ("Сеть", dot("ok", "собран"), "12.12 · 09:40", "агент · коллектор", "2 интерфейса · 6 портов"),
       ("Средства защиты", dot("wa", "устарел 4 дн", WARN), "08.12 · 02:00", "агент", "KES 12.5 · базы от 08.12"),
       ("Диски и тома", dot("ok", "собран"), "12.12 · 09:40", "агент", "C: 120 ГБ · D: 400 ГБ"),
       ("Задания планировщика", dot("ok", "собран"), "12.12 · 09:40", "агент", "42"),
       ("Сертификаты", dot("wa", "устарел 4 дн", WARN), "08.12 · 02:00", "агент", "6 · 1 истекает"),
       ("Журналы", '<span class="dot"></span><span class="muted">нет данных</span>', "—", "—", '<span class="muted">не собирается этим источником</span>')]
host_page("x-42-host-razdely.html", "Разделы профиля · 12", f'''
 {chips([("Все", "12", "on"), ("Собраны", "9", ""), ("Устарели", "2", "w"), ("Нет данных", "1", "")])}
 {tbar("Раздел", '<span class="btn s">Собрать устаревшие</span>')}
 {table(["Раздел" + S, "Состояние" + SO, "Собран" + S, "Источник", "Содержание"], sec)}''')

# 43 — История
hist = [grp("Сегодня", 2, 5),
        ("02:00", '<span class="tag">Сеть</span>', "Открыт порт TCP 5938 (AnyDesk.exe)", "коллектор col-msk1-01", '<a>Открыть</a>'),
        ("01:58", '<span class="tag">Учёт</span>', "Агент не на связи 4 дн — данные устарели", "центр", '<a>Обращение INC-2231</a>'),
        grp("03.12", 3, 5),
        ("09:41", '<span class="tag">ПО</span>', "Установлено AnyDesk 8.0.9", "агент", ""),
        ("09:41", '<span class="tag">Пользователи</span>', "CORP\\svc-deploy добавлен в «Администраторы»", "агент · AD", ""),
        ("09:12", '<span class="tag">Источники</span>', "Агент переустановлен, версия 2.4.1", "агент", ""),
        grp("12.11", 2, 5),
        ("14:20", '<span class="tag">ПО</span>', "1С:Предприятие 8.3: 8.3.23.1865 → 8.3.24.1342", "агент", ""),
        ("10:05", '<span class="tag">Учёт</span>', "Ответственная группа: ИТ-инфраструктура → Группа приложений", "Петров А. В.", "")]
host_page("x-43-host-istoriya.html", "История", f'''
 <div class="toolbar"><span class="seg"><span class="on">Лента событий</span><span>Сравнение</span></span><span class="sel-in" style="font-weight:400">Период: 30 дн ▾</span></div>
 {chips([("Все", "38", "on"), ("ПО", "12", ""), ("Пользователи", "6", ""), ("Сеть", "7", ""), ("Учёт", "9", ""), ("Источники", "4", "")])}
 {tbar("Событие, объект")}
 {table(["Время" + SO, "Раздел", "Событие", "Источник", ""], hist)}''')

# 44 — пустые состояния (хост без агента)
def empty(icon, title, text, btn):
    return f'<div class="card"><div class="empty"><span class="ic">{icon}</span><b>{title}</b><span>{text}</span>{btn}</div></div>'
host_page("x-44-host-pustye.html", "ПО · 0", f'''
 <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
 {empty("▤", "ПО · сведений нет", "Устройство видно только по сети: агента нет, учётных данных для сбора нет.", '<span class="toolbar"><span class="btn s">Установить агент</span><span class="btn s">Добавить цель сбора</span></span>')}
 {empty("◎", "Пользователи и группы · сведений нет", "Собираются агентом или по WinRM / SSH с учётными данными.", '<span class="btn s">Добавить цель сбора</span>')}
 {empty("⇄", "Сеть · 1 интерфейс по обнаружению", "Открытые порты: 22, 443 — по сканированию 12.12. Маршруты и процессы — после сбора.", '<span class="btn s">Сканировать сейчас</span>')}
 {empty("↺", "История · событий нет за 30 дн", "Обнаружено 12.12. Изменения появятся после второго сбора.", '<span class="btn s">Показать за всё время</span>')}
 </div>''', crumb='Сбор данных / Обнаружение / <b>10.10.9.88</b>', name="10.10.9.88", active="Обнаружение", kind="Устройство", main="Взять в учёт",
 tags='<span class="tag">не в учёте</span><span class="tag g">в сети</span>', facts=("нет данных", "10.10.9.88 · office", "нет данных", '<span style="color:#9A7110">не назначена</span>'),
 tabs=["Обзор", "ПО · 0", "Пользователи и группы", "Сеть", "Разделы профиля · 1", "Мониторинг", "История"])

# ---------- Источники ----------
STABS = ["Источники", "Цели сбора", "Платформы", "Учётные данные", "Установка"]
def src_page(name, on, k, body, dr="", modal=""):
    screen(name, "Источники", 'Сбор данных / <b>Источники</b>', CSS2 + hdr("Источники", "", STABS, on) + (kpis(*k) if k else "") +
           f'<div class="body"><div class="content">{body}</div></div>', dr + modal)

srcs = [('<span class="ico">К</span>col-msk1-01', "коллектор", "ЦОД-1", dot("ok", "сегодня 10:12"), "сегодня 02:00 · 212 целей", "2.4.1"),
        ('<span class="ico">К</span>col-msk1-02', "коллектор", "ЦОД-1", dot("ok", "сегодня 10:11"), "сегодня 02:00 · 688 целей", "2.4.1"),
        ('<span class="ico">К</span>col-spb-01', "коллектор", "Офис СПб", dot("ba", "нет связи 3 ч", BAD), "сегодня 02:00 · 57 целей", "2.3.0"),
        ('<span class="ico">А</span>msk1-app-0412', "агент", "ЦОД-1", dot("ba", "нет связи 4 дн", BAD), "08.12 · 02:00", "2.4.0"),
        ('<span class="ico">А</span>msk1-dc-02', "агент", "ЦОД-1", dot("ok", "сегодня 10:05"), "сегодня 09:40", "2.4.1"),
        ('<span class="ico">П</span>Носитель kzn-01', "автономный аудит", "Филиал Казань", '<span class="muted">по загрузке</span>', "05.12 · 412 устройств", "2.4.1"),
        ('<span class="ico">А</span>spb-pc-0310', "агент", "Офис СПб", dot("wa", "26 ч назад", WARN), "вчера 09:15", "2.4.1"),
        ('<span class="ico">К</span>col-nsk-01', "коллектор", "Офис Новосибирск", '<span class="muted">отключён 01.12</span>', "30.11 · 0 целей", "2.3.0")]
src_list = fbar("Все источники", ["Вид: все"], "Имя, площадка, версия") + table(["Источник" + S, "Вид" + S, "Площадка" + S, "Последняя связь" + SO, "Последний сбор" + S, "Версия" + S], srcs, 2)
SK = ([("60 418", "источников", ""), ("6", "коллекторов · 1 без связи", "m"), ("60 409", "агентов · 128 без связи", "w"), ("3", "носителя автономного аудита", ""), ("1", "отключён", "")], 1)
dr45 = drawer("col-spb-01", '<span class="tag m">нет связи 3 ч</span>', "коллектор · Офис СПб · 10.20.0.5 · версия 2.3.0",
  '<div class="card"><h3>Сбор</h3><div class="lst"><div>Цели сбора<b>57 · SSH 12 · WinRM 41 · SNMP 4</b></div><div>Сегменты<b>spb-srv 10.20.3.0/24</b></div><div>Последний сбор<b>сегодня 02:00</b></div><div>Сертификат<b>до 14.06.2027</b></div><div>Зарегистрирован<b>02.09.2026 · код ИТ-СПб</b></div></div></div>'
  '<div class="card"><h3>Хосты от источника</h3><div class="lst"><div>Всего<b>57</b></div><div>Только от этого источника<b>9</b></div></div></div>',
  ["Проверить связь", "Переустановить", "Отключить", "Удалить…"])
src_page("x-45-istochniki.html", "Источники", SK, src_list, dr45)

modal46 = '''<div class="modal-bg"><div class="modal"><h2>Удалить коллектор col-spb-01</h2>
<div class="sub">Коллектор · Офис СПб · 57 целей сбора · последняя связь сегодня 07:12</div>
<div class="card" style="padding:12px 14px;background:#FFF8F7;border-color:#F3C7C2"><b style="font-size:13px">Последствия</b><ul style="margin-top:8px">
<li>57 целей сбора перестанут собираться; они останутся в списке без коллектора</li>
<li>сертификат коллектора будет отозван, повторно подключиться он не сможет</li>
<li>57 хостов останутся в реестре; у 9 хостов это единственный источник — их данные начнут устаревать</li>
<li>история сбора сохранится; вернуть коллектор — только новой установкой с кодом регистрации</li></ul></div>
<div><div class="lbl">Для подтверждения введите имя коллектора</div><div class="inp" style="color:var(--text)">col-spb-01</div></div>
<div class="toolbar" style="justify-content:flex-end"><span class="btn">Отмена</span><span class="btn danger">Удалить коллектор</span></div></div></div>'''
src_page("x-46-istochniki-udalit.html", "Источники", SK, src_list, "", modal46)

tg = [("10.20.3.14", "spb-fs-01", "WinRM", "svc-winrm-spb", "col-spb-01", dot("ok", "сегодня 02:00")),
      ("10.20.3.30", "spb-esx-02", "SSH", "root-esx (ключ)", "col-spb-01", dot("ok", "сегодня 02:00")),
      ("10.10.6.40", "pg-bill-03", "SSH", "svc-ssh-db", "col-msk1-01", dot("ba", "ошибка входа", BAD)),
      ("10.10.1.1", "core-sw-01", "SNMP v3", "snmp-core", "col-msk1-01", dot("ok", "сегодня 02:00")),
      ("10.10.4.57", "msk1-app-0431", "WinRM", "svc-winrm-msk", "col-msk1-01", dot("wa", "ждёт первого сбора", WARN)),
      ("10.10.9.21", '<span class="muted">—</span>', "SNMP v2c", "snmp-office", "col-msk1-02", dot("ba", "нет ответа", BAD)),
      ("10.10.0.3", "msk1-dc-02", "WinRM", "svc-winrm-msk", "col-msk1-01", '<span class="muted">отключена</span>')]
dr47 = drawer("pg-bill-03", '<span class="tag m">ошибка входа</span>', "10.10.6.40 · SSH · col-msk1-01 · db-prod",
  '<div class="card"><h3>Цель сбора</h3><div class="lst"><div>Способ<b>SSH · порт 22</b></div><div>Учётные данные<b>svc-ssh-db</b></div><div>Расписание<b>ежедневно 02:00</b></div><div>Последняя ошибка<b>сегодня 02:00 · отказ в доступе (publickey)</b></div><div>Последний успешный сбор<b>02.12</b></div><div>Добавлена<b>по обнаружению · 14.10</b></div></div></div>',
  ["Проверить сейчас", "Изменить", "Отключить", "Удалить…"])
src_page("x-47-celi-sbora.html", "Цели сбора", ([("968", "целей сбора", ""), ("3", "с ошибкой", "m"), ("12", "ждут первого сбора", "w"), ("4", "отключены", "")], 0),
  fbar("Все цели", ["Коллектор: все", "Способ: все"], "Адрес, хост, учётные данные", '<span class="btn s p">+ Цель сбора</span>') + table(["Адрес" + S, "Последний сбор" + SO, "Хост" + S, "Способ" + S, "Учётные данные" + S, "Коллектор" + S], [(a, f, b, c, d, e) for a, b, c, d, e, f in tg], 2), dr47)

cr = [("svc-winrm-msk", "WinRM · пароль", "CORP\\svc-winrm", "412", dot("ok", "проверено сегодня")),
      ("svc-winrm-spb", "WinRM · пароль", "CORP\\svc-winrm-spb", "41", dot("ok", "проверено сегодня")),
      ("svc-ssh-db", "SSH · ключ", "takt", "64", dot("ba", "отказ на 3 целях", BAD)),
      ("root-esx", "SSH · ключ", "root", "6", dot("ok", "проверено сегодня")),
      ("snmp-core", "SNMP v3 · SHA/AES", "takt-ro", "38", dot("ok", "проверено сегодня")),
      ("snmp-office", "SNMP v2c · сообщество", "—", "402", dot("wa", "v2c без шифрования", WARN))]
dr48 = drawer("svc-ssh-db", '<span class="tag m">отказ на 3 целях</span>', "SSH · ключ · используется в 64 целях",
  '<div class="card"><h3>Учётные данные</h3><div class="frm"><div><div class="lbl">Имя</div><div class="inp">svc-ssh-db</div></div>'
  '<div><div class="lbl">Пользователь</div><div class="inp">takt</div></div>'
  '<div><div class="lbl">Закрытый ключ</div><div class="secret">сохранён · не показывается</div><span class="hint">Заменить ключ — новый файл; прежний удаляется из центра.</span></div>'
  '<div><div class="lbl">Повышение прав</div><div class="inp">sudo без пароля ▾</div></div></div></div>'
  '<div class="card"><h3>Использование</h3><div class="lst"><div>Цели сбора<b>64 · db-prod, app-prod</b></div><div>Коллекторы<b>col-msk1-01</b></div></div></div>',
  ["Сохранить", "Проверить на цели", "Удалить…"])
src_page("x-48-uchetnye-dannye.html", "Учётные данные", ([("14", "наборов учётных данных", ""), ("1", "с отказом", "m"), ("2", "без шифрования", "w")], 0),
  fbar("Все", ["Способ: все"], "Имя, пользователь", '<span class="btn s p">+ Учётные данные</span>', save=False) + table(["Имя" + S, "Проверка" + SO, "Способ" + S, "Пользователь" + S, ">Целей" + S], [(a, e, b, c, d) for a, b, c, d, e in cr], 2), dr48)

inst_body = '''<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
 <div class="card"><h3>Установить удалённо <span class="r">агент или коллектор по SSH / WinRM</span><span class="btn s" style="border-color:var(--blue);color:var(--blue)">Установить удалённо…</span></h3><div class="lst"><div>Последняя установка<b>сегодня 10:20 · 12 хостов · 11 успешно</b></div><div>Идёт сейчас<b>1 задание</b></div></div></div>
 <div class="card"><h3>Файлы установки <span class="r">выпуск 2.4.1</span></h3><div class="lst"><div>Агент Windows<b>.msi · 18 МБ</b></div><div>Агент Linux<b>.deb, .rpm, архив</b></div><div>Коллектор<b>Linux · архив · 24 МБ</b></div><div>Автономный аудит<b>.exe · 12 МБ</b></div></div></div></div>
 <div class="card"><h3>Коды регистрации</h3><table><thead><tr><th>Код</th><th>Вид</th><th>Площадка</th><th>Установок</th><th>Действует до</th><th>Состояние</th></tr></thead><tbody>
 <tr><td>ИТ-МСК-1 · удалённая установка 16.12</td><td>агент</td><td>ЦОД-1</td><td class="mono">11 из 12</td><td>16.12 · 22:20</td><td>''' + dot("ok", "действует") + '''</td></tr>
 <tr><td>Бухгалтерия, GPO</td><td>агент</td><td>ЦОД-1</td><td class="mono">412 из 500</td><td>31.12</td><td>''' + dot("ok", "действует") + '''</td></tr>
 <tr><td>Коллектор Казань</td><td>коллектор</td><td>Филиал Казань</td><td class="mono">1 из 1</td><td>02.12</td><td><span class="muted">исчерпан</span></td></tr></tbody></table></div>'''
dr49 = drawer("Установить удалённо", "", "Центр создаст код регистрации на эту установку и передаст его на хосты",
  '<div class="card"><div class="frm">'
  '<div><div class="lbl">Установить</div><div class="seg"><span class="on">Агент</span><span>Коллектор</span></div></div>'
  '<div><div class="lbl">Способ</div><div class="seg"><span class="on">WinRM</span><span>SSH</span></div></div>'
  '<div><div class="lbl">Адреса · по одному в строке или диапазон</div><div class="inp" style="color:var(--text);line-height:1.6">10.10.4.57<br>10.10.4.58<br>10.10.4.60-10.10.4.69</div><span class="hint">12 адресов · из «Обнаружения» можно передать выбранные устройства</span></div>'
  '<div><div class="lbl">Учётная запись администратора (для SSH — с правом sudo)</div><div class="inp" style="color:var(--text)">CORP\\a.petrov-adm</div></div>'
  '<div><div class="lbl">Пароль</div><div class="inp">••••••••••••</div><span class="hint">Используется один раз для установки и не сохраняется в центре.</span></div>'
  '<div><div class="lbl">Площадка</div><div class="inp" style="color:var(--text)">ЦОД-1 ▾</div></div>'
  '<div><div class="lbl">Через коллектор</div><div class="inp" style="color:var(--text)">col-msk1-01 (сегмент app-prod) ▾</div></div></div></div>',
  ["Установить на 12 хостов", "Проверить доступ"])
src_page("x-49-ustanovka-udalenno.html", "Установка", None, inst_body, dr49)

pr = [("10.10.4.57", "msk1-app-0431", '<span class="prog"><i class="d"></i><i class="d"></i><i class="d"></i><i class="d"></i><i class="d"></i></span>', dot("ok", "установлен · первый сбор 10:24")),
      ("10.10.4.58", "msk1-app-0432", '<span class="prog"><i class="d"></i><i class="d"></i><i class="d"></i><i class="d"></i><i class="r"></i></span>', dot("", "регистрация по коду")),
      ("10.10.4.60", "msk1-app-0440", '<span class="prog"><i class="d"></i><i class="d"></i><i class="r"></i><i></i><i></i></span>', dot("", "установка службы")),
      ("10.10.4.61", "msk1-app-0441", '<span class="prog"><i class="d"></i><i class="r"></i><i></i><i></i><i></i></span>', dot("", "копирование файла")),
      ("10.10.4.62", '<span class="muted">—</span>', '<span class="prog"><i class="e"></i><i></i><i></i><i></i><i></i></span>', dot("ba", "нет доступа по WinRM (5985)", BAD)),
      ("10.10.4.63", "msk1-app-0443", '<span class="prog"><i class="d"></i><i class="d"></i><i class="e"></i><i></i><i></i></span>', dot("ba", "недостаточно прав", BAD)),
      ("10.10.4.64", "msk1-app-0444", '<span class="prog"><i></i><i></i><i></i><i></i><i></i></span>', '<span class="muted">в очереди</span>')]
body50 = ('<div class="card" style="padding:12px 14px;display:flex;gap:16px;align-items:center"><b style="font-size:14px">Установка агента · WinRM · ЦОД-1</b><span class="t2" style="font-size:12.5px">начата 10:20 · Петров А. В. · код ИТ-МСК-1</span>'
          '<span style="margin-left:auto" class="t2">Шаги: подключение → копирование → установка службы → регистрация → первый сбор</span></div>'
          + chips([("Все", "12", "on"), ("Установлено", "5", ""), ("Идёт", "4", ""), ("Ошибка", "2", "m"), ("В очереди", "1", "")])
          + table(["Адрес" + S, "Хост" + S, "Ход", "Состояние" + SO], pr)
          + '<div class="toolbar"><span class="btn s">Повторить для ошибок</span><span class="btn s">Остановить</span></div>')
src_page("x-50-ustanovka-hod.html", "Установка", None, body50)

# ---------- 51. Сверка ----------
rc = [("@", '<span class="mono">10.10.4.112</span> · MSK1-APP-0412', "совпадение имени", "msk1-app-0412", "агент 2.4.1", "сегодня 02:00"),
      ("@", "SRV-1C-NEW · <span class=\"mono\">CZ2931A7Q</span>", "дубли MAC / серийный", "msk1-app-0433, msk1-app-0434", "vCenter vc01", "сегодня 01:10"),
      ("@", '<span class="mono">10.10.6.21</span> · sql21', "совпадение IP", "msk1-sql-21", "коллектор col-msk1-01", "вчера"),
      ("@", "DESKTOP-7Q2LM1K", "несопоставленные", '<span class="muted">нет кандидатов</span>', "автономный аудит · kzn-01", "05.12"),
      ("@", '<span class="mono">10.20.3.31</span> · spb-app-07', "совпадение имени", "spb-app-07 (выведен из учёта)", "коллектор col-spb-01", "01.12"),
      ("@", "pg-bill-03.corp.local", "совпадение имени", "pg-bill-03", "импорт CSV", "30.11")]
dr51 = drawer("MSK1-APP-0412", '<span class="tag y">совпадение имени</span>', "запись агента 2.4.1 · сегодня 02:00 · кандидат: msk1-app-0412",
  '<div class="card cmp"><h3>Сравнение</h3><table style="font-size:12.5px"><thead><tr><th>Поле</th><th>Запись</th><th>Карточка msk1-app-0412</th></tr></thead><tbody>'
  '<tr><td>Имя ПК</td><td>MSK1-APP-0412</td><td class="eq">msk1-app-0412 ✓</td></tr>'
  '<tr><td>Серийный номер</td><td class="mono">VMware-42 1a…9c</td><td class="eq">совпадает ✓</td></tr>'
  '<tr><td>IP</td><td class="mono">10.10.4.112</td><td class="ne">10.10.4.12 ✕</td></tr>'
  '<tr><td>MAC</td><td class="mono">00:50:56:8a:21:0c</td><td class="eq">совпадает ✓</td></tr>'
  '<tr><td>ОС</td><td>Windows Server 2022</td><td class="eq">совпадает ✓</td></tr></tbody></table></div>'
  '<div class="card"><h3>Другие кандидаты</h3><div class="lst"><div>msk1-app-0413<b>имя похоже · 1 из 5 полей</b></div></div></div>',
  ["Привязать к msk1-app-0412", "Создать новый актив", "Отложить"])
screen("x-51-sverka.html", "Сверка", 'Реестр / <b>Сверка</b>', CSS2 + hdr("Сверка", "214 открытых", ["Открытые · 214", "Отложенные · 12", "Разобранные"], "Открытые · 214")
       + kpis([("214", "открытых", ""), ("96", "совпадение имени", ""), ("41", "совпадение IP", ""), ("23", "дубли MAC / серийный", "m"), ("54", "несопоставленные", "w")], 0)
       + '<div class="body"><div class="content">' + fbar("Открытые", ["Источник: все", "Площадка: все"], "Имя, IP, серийный номер")
       + table(["Запись источника" + S, "Расхождение" + S, "Кандидаты", "Источник" + S, "Время" + SO], rc, 0) + '</div></div>', dr51)

# ---------- 52–53. Автономный аудит ----------
def steps(cur):
    st = [("Подготовить пакет", "носитель и площадка, строка подготовки"), ("Собрать", "запуск на ПК без установки"), ("Загрузить", "архив .zip с носителя"), ("Результат", "устройства, учёт, сверка")]
    return '<div class="steps">' + "".join(f'<div class="st {"done" if i < cur else ("cur" if i == cur else "")}"><span class="n">{"✓" if i < cur else i + 1}</span><div><b>{a}</b>{b}</div></div>' for i, (a, b) in enumerate(st)) + '</div>'
au = [("kzn-01", "Филиал Казань · office-kzn", "05.12 · 412 устройств", dot("ok", "принято · 3 в сверке"), "Сидорова Е. М."),
      ("kzn-01", "Филиал Казань · office-kzn", "28.11 · 398 устройств", dot("ok", "принято"), "Сидорова Е. М."),
      ("pdl-01", "Склад Подольск · warehouse", "02.12 · 61 устройство", dot("wa", "ждёт разбора · 4", WARN), "Петров А. В."),
      ("nsk-01", "Офис Новосибирск · office-nsk", "подготовлен 15.12", '<span class="muted">ждёт сбора</span>', "Иванов А. И."),
      ("pdl-01", "Склад Подольск · warehouse", "20.11 · 1 пакет", dot("ba", "отклонено: нарушен порядок пакетов", BAD), "Петров А. В.")]
form52 = ('<div class="card"><h3>Подготовить пакет <span class="r">шаг 1 из 4</span></h3><div style="display:grid;grid-template-columns:1fr 1fr 1.6fr;gap:14px;padding:12px 14px;align-items:end">'
  '<div><div class="lbl">Носитель</div><div class="inp" style="color:var(--text)">nsk-01 (новый) ▾</div></div>'
  '<div><div class="lbl">Площадка и сегмент</div><div class="inp" style="color:var(--text)">Офис Новосибирск · office-nsk ▾</div></div>'
  '<div><div class="lbl">Строка подготовки · выполнить на носителе</div><div class="secret" style="font-size:12px">takt-audit.exe init --center 3F:A2…9C --site office-nsk</div></div>'
  '<div style="display:flex;gap:8px;align-items:center;font-size:12.5px"><span class="sw on"></span>Шифровать пакет ключом центра</div>'
  '<div style="font-size:12.5px">takt-audit.exe · 12 МБ · <a>Скачать</a></div>'
  '<div class="toolbar" style="justify-content:flex-end"><span class="btn s">Копировать строку</span><span class="btn s p">Готово, перейти к сбору</span></div></div></div>')
screen("x-52-avtonomnyy-audit.html", "Автономный аудит", 'Сбор данных / <b>Автономный аудит</b>', CSS2 + hdr("Автономный аудит", "3 носителя", None)
       + '<div class="body"><div class="content">' + steps(0) + form52 + fbar("Все пакеты", ["Площадка: все"], "Носитель, площадка", '<span class="btn s">+ Новый пакет</span>', save=False)
       + table(["Носитель" + S, "Площадка и сегмент" + S, "Собрано" + SO, "Результат" + S, "Подготовил" + S], au, 3) + '</div></div>')
res = [("10.30.1.12", "kzn-pc-0217", "Windows 11", "135 445 3389", dot("ok", "в учёте · обновлён")),
       ("10.30.1.14", "kzn-pc-0219", "Windows 11", "135 445", dot("ok", "в учёте · обновлён")),
       ("10.30.1.40", "DESKTOP-7Q2LM1K", "Windows 10", "135 445", dot("wa", "в сверке", WARN)),
       ("10.30.1.90", '<span class="muted">—</span>', "HP LaserJet (SNMP)", "80 9100", '<span class="muted">не в учёте</span>'),
       ("10.30.1.91", '<span class="muted">—</span>', "нет данных", "443", '<span class="muted">не в учёте</span>')]
body53 = (steps(3) + '<div style="display:grid;grid-template-columns:1fr 2fr;gap:12px">'
          '<div class="card"><h3>Загрузить</h3><div style="padding:12px 14px;display:flex;flex-direction:column;gap:10px"><div class="drop">Перетащите архив аудита (.zip) или <a>выберите файл</a></div>'
          '<div class="lst" style="border:1px solid var(--line);border-radius:6px"><div>kzn-01_2026-12-05.zip<b>' + dot("ok", "загружен · подпись верна") + '</b></div></div></div></div>'
          '<div class="card"><h3>Результат · kzn-01 · 05.12</h3><div class="lst"><div>Устройств найдено<b>412</b></div><div>Обновлено в реестре<b>396</b></div><div>Новые, не в учёте<b>13</b></div><div>Передано в «Сверку»<b>3</b></div><div>Отклонено<b>0</b></div></div></div></div>'
          + chips([("Все", "412", "on"), ("Обновлены", "396", ""), ("Не в учёте", "13", "w"), ("В сверке", "3", "w")])
          + table(["Адрес" + S, "Имя" + S, "ОС" + S, "Порты", "Исход" + SO], res)
          + '<div class="toolbar"><span class="btn s p">Взять в учёт · 13</span><span class="btn s">Открыть в «Сверке»</span></div>')
screen("x-53-avtonomnyy-audit-rezultat.html", "Автономный аудит", 'Сбор данных / Автономный аудит / <b>kzn-01 · 05.12</b>', CSS2 + hdr("kzn-01 · 05.12", "Филиал Казань · office-kzn", None)
       + '<div class="body"><div class="content">' + body53 + '</div></div>')

# ---------- 54. Вход ----------
login = '''<style>body{background:#F3F5F9;display:grid;place-items:center;min-height:100vh}
.lg{width:400px;background:#fff;border:1px solid var(--line);border-radius:12px;box-shadow:0 10px 30px rgba(15,26,43,.08);padding:28px 30px;display:flex;flex-direction:column;gap:14px}
.lg .brand2{display:flex;align-items:center;gap:8px;font-family:Manrope;font-weight:800;font-size:20px}.lg .brand2 i{font-style:normal;width:30px;height:30px;border:2.5px solid var(--magenta);border-radius:8px;display:grid;place-items:center;font-size:15px}
.lg .brand2 small{font:400 13px Inter;color:var(--muted)}.lg h1{font-family:Manrope;font-size:20px;margin-top:6px}
.big{border-radius:8px;padding:10px;text-align:center;font-weight:600;font-size:14px;background:#D6157A;color:#fff}
.lg .inp{padding:10px 12px}</style>
<div class="lg"><div class="brand2"><i>т</i>такт <small>каталог</small></div><h1>Вход</h1>
<div class="seg" style="align-self:flex-start"><span class="on">Сотрудник ИТ</span><span>Портал (учётная запись AD)</span></div>
<div><div class="lbl">Логин</div><div class="inp" style="color:var(--text)">m.aksenova</div><span class="hint">логин ТАКТ или учётная запись AD</span></div>
<div><div class="lbl">Пароль</div><div class="inp">••••••••••••</div></div>
<div class="big">Войти</div>
<div class="hint" style="text-align:center">Сессия защищена · пароль не хранится в браузере</div></div>'''
(D / "x-54-vhod.html").write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css">{g.EXTRA}{x.CSS}{CSS2}</head><body>{login}</body></html>')

# ---------- 55–56. Оргструктура ----------
OTABS = ["Сотрудники и команды", "Пользователи AD", "Администраторы центра"]
ad = [("@", '<span class="cb"></span>', "Аксенова Мария", "m.aksenova", "OU=ИТ,OU=Москва", "ИТ-инфраструктура", '<span class="tag g">в оргструктуре</span>'),
      ("@", '<span class="cb on"></span>', "Белоусов Кирилл", "k.belousov", "OU=ИТ,OU=Москва", "ИТ-инфраструктура", '<span class="tag">не добавлен</span>'),
      ("@", '<span class="cb on"></span>', "Власова Дарья", "d.vlasova", "OU=ИТ,OU=СПб", "ИТ-поддержка СПб", '<span class="tag">не добавлен</span>'),
      ("@", '<span class="cb"></span>', "Гусев Павел", "p.gusev", "OU=ИТ,OU=Москва", "ИТ-инфраструктура", '<span class="tag g">в оргструктуре</span>'),
      ("@", '<span class="cb on"></span>', "Демидов Артём", "a.demidov", "OU=ИТ,OU=Москва", "Группа СУБД", '<span class="tag">не добавлен</span>'),
      ("@", '<span class="cb"></span>', "Ершова Анна", "a.ershova", "OU=Бухгалтерия", "Бухгалтерия", '<span class="tag">не добавлен</span>'),
      ("@", '<span class="cb"></span>', "Лебедев Олег", "o.lebedev", "OU=ИТ,OU=Москва", "—", '<span class="muted">отключён в AD</span>')]
dr55 = drawer("Добавить в оргструктуру", "", "Выбрано 3 пользователя AD",
  '<div class="card"><div class="frm"><div><div class="lbl">Команда</div><div class="inp" style="color:var(--text)">по отделу из AD ▾</div><span class="hint">Белоусов К. → ИТ-инфраструктура, Власова Д. → ИТ-поддержка СПб, Демидов А. → Группа СУБД</span></div>'
  '<div style="display:flex;gap:8px;align-items:center;font-size:12.5px"><span class="sw"></span>Сразу разрешить вход в ТАКТ</div>'
  '<div><div class="lbl">Роль</div><div class="inp">Просмотр ▾</div></div></div></div>'
  '<div class="card"><h3>Каталог</h3><div class="lst"><div>Подключение<b>ldaps://dc01.corp.local · проверено 09:00</b></div><div>Синхронизация<b>каждый час · последняя 10:00</b></div></div></div>',
  ["Добавить 3", "Отмена"])
screen("x-55-org-polzovateli-ad.html", "Оргструктура", 'Администрирование / <b>Оргструктура</b>', CSS2 + hdr("Оргструктура", "214", OTABS, "Пользователи AD")
       + kpis([("2 418", "пользователей AD", ""), ("214", "в оргструктуре", ""), ("2 204", "не добавлены", ""), ("37", "отключены в AD", "")], 2)
       + '<div class="body"><div class="content">' + fbar("Не добавлены · ИТ", ["OU: ИТ", "В оргструктуре: нет"], "Имя, логин, отдел", '<span class="btn s">Синхронизировать</span>')
       + '<div class="toolbar" style="background:#E6F1F8;border:1px solid #CFE2EF;border-radius:6px;padding:6px 10px"><b style="font-size:12.5px">Выбрано: 3</b><span class="btn s">Добавить в оргструктуру</span></div>'
       + table(['<span class="cb"></span>', "Имя" + SO, "Оргструктура" + S, "Логин" + S, "Подразделение (OU)" + S, "Отдел в AD" + S], [(r[0], r[1], r[2], r[6], r[3], r[4], r[5]) for r in ad]) + '</div></div>', dr55)

adm = [("admin", "Иванов А. И.", "локальная", "сегодня 09:02", dot("ok", "сменён 14.11"), dot("ok", "действует")),
       ("p.gusev", "Гусев Павел", "учётная запись AD", "вчера 18:40", '<span class="muted">проверяет AD</span>', dot("ok", "действует")),
       ("backup-admin", "Резервный администратор", "локальная", "02.10", dot("wa", "разовый, не сменён", WARN), dot("ok", "действует")),
       ("s.kotov", "Котов Сергей", "локальная", "11.09", dot("ok", "сменён 01.09"), '<span class="muted">отключён 01.12</span>')]
modal56 = '''<div class="modal-bg"><div class="modal"><h2>Пароль сброшен · backup-admin</h2>
<div class="sub">Разовый пароль показан один раз. При первом входе администратор задаст свой пароль (не короче 16 символов).</div>
<div class="secret" style="font-size:15px;text-align:center">Kq7m-Vx2p-9Rtc-Lw4z</div>
<div class="hint">Все сессии backup-admin завершены. Действие записано в журнал аудита.</div>
<div class="toolbar" style="justify-content:flex-end"><span class="btn">Копировать</span><span class="btn p">Готово</span></div></div></div>'''
dr56 = drawer("backup-admin", '<span class="tag y">разовый пароль</span>', "Резервный администратор · локальная учётная запись",
  '<div class="card"><h3>Администратор центра</h3><div class="lst"><div>Создан<b>консолью bootstrap-admin · 02.09</b></div><div>Последний вход<b>02.10 · 14:12</b></div><div>Сессии<b>нет</b></div><div>Пароль<b>разовый, не сменён</b></div></div></div>',
  ["Сбросить пароль", "Отключить", "Завершить сессии"])
screen("x-56-org-administratory.html", "Оргструктура", 'Администрирование / <b>Оргструктура</b>', CSS2 + hdr("Оргструктура", "214", OTABS, "Администраторы центра")
       + kpis([("4", "администратора", ""), ("3", "действуют", ""), ("1", "не сменил разовый пароль", "w"), ("1", "отключён", "")], 0)
       + '<div class="body"><div class="content">' + fbar("Все", ["Состояние: все"], "Логин, имя", '<span class="btn s p">+ Администратор</span>', save=False)
       + table(["Логин" + S, "Состояние" + S, "Пароль", "Имя" + S, "Вход" + S, "Последний вход" + SO], [(a, f, e, b, c, d) for a, b, c, d, e, f in adm], 2) + '</div></div>', dr56 + modal56)
