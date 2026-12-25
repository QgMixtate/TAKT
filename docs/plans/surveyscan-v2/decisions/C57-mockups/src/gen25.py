# Макеты 72–80 (чат 3a, 24.12, решение пользователя «в работу S3, S4, S6, S9, S10»):
# 72–73 резервирование (компонент, зависимости системы), 74–75 почта (сервер, рассылка), 76–77 объявления («Состояние», портал),
# 78 панель из отчёта, 79–80 единый вход (страница входа, настройка SAML).
# Запуск — из build_final.py (после gen18.py: берёт его помощники и исходники 05, 06, 01).
import pathlib, importlib.util, builtins, re
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g18", D / "gen18.py"); z = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(z); builtins.print = _p
x, y = z.x, z.y
fbar, S, SO = x.fbar, x.S, x.SO
hdr, kpis, table, drawer, dot, screen, top = x.hdr, x.kpis, x.table, y.drawer, x.dot, x.screen, x.top
BAD, WARN = x.BAD, x.WARN
EX = '''<style>.f2{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px;padding:12px 14px}.f2 .w{grid-column:1/-1}.f2 .inp,.frm .inp{color:var(--text)}
.seg{flex-wrap:nowrap}.ann{display:flex;align-items:center;gap:10px;border-radius:8px;padding:9px 14px;font-size:13px;background:#fff;border:1px solid var(--line);border-left:4px solid #D9A21B}
.ann.r{border-left-color:#C4251A}.ann.b{border-left-color:var(--blue)}.ann .t{margin-left:auto;color:var(--text-2);font-size:12px;white-space:nowrap}
.pg{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.pg .card{min-width:0}.big1{padding:12px 14px}.big1 b{display:block;font:700 26px Manrope;margin:2px 0}.big1 span{color:var(--text-2);font-size:12.5px}
.hb{display:grid;grid-template-columns:150px 1fr 56px;gap:10px;align-items:center;padding:6px 14px;font-size:12.5px}.hb i{display:block;height:10px;border-radius:3px;background:var(--blue)}.hb b{text-align:right;font-weight:600}
.mail{margin:12px 14px;border:1px solid var(--line);border-radius:6px;padding:12px 14px;font-size:12.5px;line-height:1.6}</style>'''
CSS2 = y.CSS2 + z.CSS3 + EX

def f(label, value, cls=""):
    return f'<div class="{cls}"><div class="lbl">{label}</div><div class="inp">{value}</div></div>'
def seg(items, on):
    return '<div class="seg">' + "".join(f'<span class="{"on" if i == on else ""}">{i}</span>' for i in items) + '</div>'
def lst(items):
    return '<div class="lst">' + "".join(f'<div>{a}<b>{b}</b></div>' for a, b in items) + '</div>'
def card(title, body, r=""):
    return f'<div class="card" style="overflow:hidden"><h3>{title}' + (f'<span class="r">{r}</span>' if r else "") + f'</h3>{body}</div>'
def chips(items, add):
    return '<div class="toolbar">' + "".join(f'<span class="chip">{i} ×</span>' for i in items) + f'<span class="chip d">+ {add}</span></div>'
def content(body):
    return f'<div class="body"><div class="content">{body}</div></div>'

# ---------- 72. Компонент: резервирование ----------
def two(h):
    a, b = h.index("<tbody>") + 7, h.index("</tbody>")
    row = lambda n, ip, site, st: f'<tr><td><span class="cb"></span></td><td><a>{n}</a></td><td class="mono">{ip}</td><td>{site}</td><td>{st}</td><td>16.0.4165</td><td>KES 12.6</td></tr>'
    h = h[:a] + row("msk1-sql-22", "10.20.6.22", "ЦОД-2", dot("ok", "сегодня")) + row("msk1-sql-21", "10.10.6.21", "ЦОД-1", dot("ok", "сегодня")) + h[b:]
    h = h.replace("9 из 24 · <a>все →</a>", "2 из 2").replace("Платформа 1С", "MS SQL").replace('<span class="tag y">отклонение от эталона</span>', "")
    return re.sub(r">(3|4)</b>", ">0</b>", h)
z.inject("v3-08-karta-komponenta.html", "u-72-komponent.html", drawer("Резервирование", '<span class="tag y">предупреждение</span>', "СУБД (MS SQL, кластер) · 1С:ERP · среда прод",
  card("Правило", '<div class="frm">' + seg(["По доле хостов", "Минимум хостов"], "Минимум хостов")
    + f("Минимум работающих хостов", "1 из 2") + '</div>')
  + card("Состояние компонента", lst([("Работают 2 из 2", dot("ok", "норма")), ("Работает 1 из 2", dot("wa", "предупреждение · резерва нет", WARN)), ("Работает 0 из 2", dot("ba", "авария", BAD))]))
  + card("Хосты · 2", lst([("<a>msk1-sql-21</a>", dot("ok", "работает")), ("<a>msk1-sql-22</a>", dot("ba", "авария · нет ответа 14 мин", BAD))])),
  ["Сохранить", "Отмена"]), EX, fix=lambda h: two(h).replace("Сервер приложений 1С", "СУБД (MS SQL, кластер)").replace("3 устарели</span>", "резерва нет</span>").replace('<span class="tag m">резерва', '<span class="tag y">резерва')
  .replace("Хосты · 24", "Хосты · 2").replace("ЦОД-1 · 16, ЦОД-2 · 8", "ЦОД-1 · 1, ЦОД-2 · 1").replace("21 из 24", "2 из 2").replace("Группа приложений", "Группа СУБД").replace("1С 8.3.24", "MS SQL 2022"))

# ---------- 73. Система: зависимости ----------
dp = [("@grp-row", "▾ Active Directory<small>резервная группа · работает 1 из 2</small>", "", "", "", ""),
      ("@", "<a>AD · msk1-dc-01</a>", "Active Directory", dot("ok", "норма"), "резерв", "—"),
      ("@pick", "<a>AD · msk1-dc-02</a>", "Active Directory", dot("ba", "авария", BAD), "резерв", dot("wa", "предупреждение", WARN)),
      ("@grp-row", "▾ Без резерва<small>3</small>", "", "", "", ""),
      ("@", "<a>СУБД (MS SQL, кластер)</a>", "1С:ERP", dot("wa", "предупреждение", WARN), "обязательная", dot("wa", "предупреждение", WARN)),
      ("@", "<a>Почтовый сервер</a>", "Почта", dot("ok", "норма"), "обязательная", "—"),
      ("@", "<a>Сервер копий</a>", "Резервное копирование", dot("ba", "авария", BAD), "информационная", '<span class="muted">не влияет</span>')]
dr73 = drawer("AD · msk1-dc-02", '<span class="tag m">авария</span>', "Active Directory · зависимость 1С:ERP",
  card("Зависимость", '<div class="frm"><div><div class="lbl">Вид</div>' + seg(["Обязательная", "Резерв", "Информационная"], "Резерв") + '</div>' + f("Резервная группа", "Active Directory ▾") + f("Минимум работающих", "1 из 2") + '</div>')
  + card("Влияние на 1С:ERP", lst([("Отказ одного из двух", dot("wa", "предупреждение", WARN)), ("Отказ обоих", dot("ba", "авария", BAD))])),
  ["Сохранить", "Отмена", "Удалить…"])
screen("u-73-zavisimosti.html", "Системы", 'Реестр / Системы / <b>1С:ERP</b>', CSS2
  + '<div class="hdr"><div class="path">Система · направление «Финансы»</div><h1>1С:ERP <span class="tag crit">критичность высокая</span><span class="tag y">состояние: внимание</span></h1>'
  '<div class="tabs"><span>Обзор</span><span>Состав · 96</span><span>Изменения</span><span>Обращения · 3</span><span class="on">Зависимости · 5</span></div></div>'
  + content('<div class="toolbar"><span class="inp" style="width:300px">Компонент, система</span><span class="btn s">+ Зависимость</span></div>'
  + table(["Зависит от" + S, "Состояние" + S, "Вид" + S, "Влияние на 1С:ERP" + SO, "Система" + S], [(a, b, d, e, f_, c) for a, b, c, d, e, f_ in dp])), dr73)

# ---------- 74–75. Почта ----------
IT = ["Получатели", "Почта", "Единый вход"]
def integ(name, on, body, dr=""):
    screen(name, "Интеграции", 'Администрирование / <b>Интеграции</b>', CSS2 + hdr("Интеграции", "", IT, on) + content(body), dr)
mr = [("Тревоги: авария", "Дежурная смена · ответственная группа", "сразу", dot("ok", "включена"), "сегодня 08:41"),
      ("Тревоги: предупреждение", "ответственная группа", "раз в день · 09:00", dot("ok", "включена"), "сегодня 09:00"),
      ("Сертификаты: истекают за 30 дн", "Иванов А. И. · Группа инфраструктуры", "раз в неделю · пн 09:00", dot("ok", "включена"), "21.12 09:00"),
      ("Источники: нет связи", "Группа инфраструктуры", "сразу", dot("ok", "включена"), "19.12 22:14"),
      ("Объявления", "все сотрудники", "сразу", dot("", "выключена"), "—")]
mrt = lambda k: table(["Рассылка" + S, "Получатели" + S, "Частота" + S, "Состояние" + S, "Последнее письмо" + S][:k], [(f'<a>{a}</a>', *r)[:k] for a, *r in mr])
jr = table(["Время" + SO, "Тема" + S, "Получатель" + S, "Результат" + S], [
  ("09:00", "Предупреждения за сутки: 12", "infra@corp.local", dot("ok", "принято сервером")),
  ("08:41", "Авария: 1С:ERP — msk1-sql-22 не отвечает", "dezhurnye@corp.local", dot("ok", "принято сервером")),
  ("08:41", "Авария: 1С:ERP — msk1-sql-22 не отвечает", "p.gusev@corp.local", dot("ba", "отклонено: 550 нет такого ящика", BAD))])
srv = card("Почтовый сервер", '<div class="f2">' + f("Сервер", "mail.corp.local") + f("Порт", "587")
  + '<div class="w"><div class="lbl">Защита соединения</div>' + seg(["STARTTLS", "TLS", "Без шифрования"], "STARTTLS") + '</div>'
  + f("Отправитель", "ТАКТ &lt;takt@corp.local&gt;", "w") + f("Логин", "svc-takt-mail") + f("Пароль", "••••••••••")
  + f("Сертификат УЦ", "corp-root-ca.pem · до 2031 ▾", "w") + f("Адрес ТАКТ для ссылок", "https://takt.corp.local", "w")
  + '</div><div class="toolbar" style="padding:0 14px 12px"><span class="btn s p">Сохранить</span><span class="btn s">Отправить пробное письмо</span></div>', dot("ok", "работает"))
integ("u-74-pochta.html", "Почта", '<div style="display:grid;grid-template-columns:1.6fr 1fr;gap:12px;align-items:start"><div style="display:flex;flex-direction:column;gap:12px;min-width:0">'
  '<div class="toolbar"><span class="inp" style="width:300px">Рассылка, получатель</span><span class="btn s" style="margin-left:auto">+ Рассылка</span></div>' + mrt(4)
  + '<h3 style="font-size:14px">Журнал писем</h3>' + jr + '</div>' + srv + '</div>')
integ("u-75-rassylka.html", "Почта", '<div class="toolbar"><span class="inp" style="width:300px">Рассылка, получатель</span><span class="btn s">+ Рассылка</span></div>' + mrt(5) + '<h3 style="font-size:14px">Журнал писем</h3>' + jr,
  drawer("Тревоги: авария", '<span class="tag g">включена</span>', "письма сегодня: 6",
  card("Рассылка", '<div class="frm"><div><div class="lbl">Событие</div>' + chips(["Тревога: авария", "Тревога закрыта"], "Событие") + '</div>'
    '<div><div class="lbl">Условия</div>' + chips(["Критичность: высокая", "Площадка: ЦОД-1"], "Условие") + '</div>'
    '<div><div class="lbl">Частота</div>' + seg(["Сразу", "Раз в день", "Раз в неделю"], "Сразу") + '</div>'
    '<div><div class="lbl">Получатели</div>' + chips(["Дежурная смена", "Ответственная группа"], "Получатель") + '</div></div>')
  + card("Просмотр письма", '<div class="mail"><b>Авария: 1С:ERP — msk1-sql-22 не отвечает</b><br><span class="muted">ТАКТ · 24.12 08:41</span><br><br>Хост: <a>msk1-sql-22</a> · 10.20.6.22<br>Система: <a>1С:ERP</a> · среда прод · СУБД<br>Тревога: нет ответа ping 5 мин<br>Резерв: работает 1 из 2<br>Ответственная группа: Группа СУБД<br><br><a>Открыть тревогу</a></div>'),
  ["Сохранить", "Пробное письмо", "Удалить…"]))

# ---------- 76. Объявления в «Состоянии» ----------
AN = ('<div class="ann r"><b>Сбой: 1С:ERP работает медленно</b><span class="t2">Казначейство, Документооборот</span><span class="t">с 08:41</span><a>Открыть</a></div>'
      '<div class="ann"><b>Работы: обновление почты</b><span class="t2">Почта недоступна</span><span class="t">сегодня 22:00–23:30</span><a>Открыть</a></div>')
z.inject("v3-12-sostoyanie.html", "u-76-obyavlenie.html", drawer("Новое объявление", "", "Публикация на портале и в «Состоянии»",
  card("Объявление", '<div class="frm"><div><div class="lbl">Вид</div>' + seg(["Сбой", "Работы", "Сообщение"], "Сбой") + '</div>'
    + f("Заголовок", "1С:ERP работает медленно") + '<div><div class="lbl">Текст</div><div class="inp" style="height:62px">Отчёты формируются до 10 минут. Работаем над восстановлением.</div></div>'
    '<div><div class="lbl">Системы</div>' + chips(["1С:ERP"], "Система") + '</div>'
    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">' + f("Начало", "24.12 08:41") + f("Окончание", "вручную ▾") + '</div>'
    + f("Основание", "Тревога: msk1-sql-22 не отвечает ▾") + '</div>')
  + card("Показывать", '<div class="frm" style="gap:8px;font-size:12.5px"><div><span class="cb on"></span> Портал сотрудника</div><div><span class="cb on"></span> Состояние</div><div><span class="cb"></span> Письмо сотрудникам</div></div>'),
  ["Опубликовать", "Отмена"]), EX, fix=lambda h: h.replace('<div class="toolbar">', AN + '<div class="toolbar">', 1).replace("+ Фильтр</span>", '+ Фильтр</span><span class="btn s">+ Объявление</span>', 1))

# ---------- 77. Портал ----------
tiles = "".join(f'<div class="card" style="padding:14px 16px"><b>{a}</b><div class="t2" style="font-size:12.5px;margin-top:4px">{b}</div></div>' for a, b in
  [("Сообщить о проблеме", "Неисправность — опишите, мы разберёмся"), ("Доступ к 1С", "Новая роль или база"), ("VPN", "Удалённое подключение"), ("Принтер", "Подключение и картриджи")])
y.login("u-77-portal.html", '<div style="background:#F3F5F9;display:flex;flex-direction:column"><div style="background:var(--navy);color:#fff;padding:14px 32px;display:flex;align-items:center;gap:24px">' + y.LOGO
  + '<span>Портал сотрудника</span><span style="margin-left:auto">Аксенова Мария · Выйти</span></div><div style="width:980px;margin:26px auto;display:flex;flex-direction:column;gap:14px">'
  '<h1 style="font:700 24px Manrope">Портал сотрудника</h1>'
  '<div class="ann r" style="align-items:flex-start"><div><b>Сбой: 1С:ERP работает медленно</b><div class="t2" style="margin-top:3px">Отчёты формируются до 10 минут. Работаем над восстановлением.</div></div><span class="t">с 08:41 · обновлено 09:20</span></div>'
  '<div class="ann" style="align-items:flex-start"><div><b>Работы: обновление почты</b><div class="t2" style="margin-top:3px">Почта будет недоступна.</div></div><span class="t">сегодня 22:00–23:30</span></div>'
  '<div class="ann b" style="align-items:flex-start"><div><b>Сообщение: график работы ИТ в праздники</b><div class="t2" style="margin-top:3px">С 31.12 по 08.01 — дежурная смена.</div></div><span class="t">до 08.01</span></div>'
  '<div class="inp">Например: принтер, VPN, доступ к 1С</div><div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px">' + tiles + '</div>'
  + card("Мои обращения · 2", '<table><thead><tr><th>Номер</th><th>Тема</th><th>Состояние</th><th>Создано</th></tr></thead><tbody><tr><td><a>INC-2231</a></td><td>Медленно работает 1С</td><td>в работе</td><td>24.12 08:52</td></tr><tr><td><a>REQ-1180</a></td><td>Доступ к 1С</td><td>на согласовании</td><td>22.12 14:10</td></tr></tbody></table>') + '</div></div>', EX)

# ---------- 78. Панель из отчёта ----------
def num(t, n, s, c=""):
    return f'<div class="card big1"><span>{t}</span><b style="color:{c or "inherit"}">{n}</b><span>{s}</span></div>'
def bars(items, mx):
    return '<div style="padding:8px 0">' + "".join(f'<div class="hb"><a>{a}</a><i style="width:{v * 100 / mx:.0f}%;background:{c}"></i><b>{t}</b></div>' for a, v, t, c in items) + '</div>'
B = "var(--blue)"
screen("u-78-panel.html", "Отчёты", 'Реестр / Отчёты / <b>Инфраструктура: сводка</b>', CSS2
  + '<div class="hdr"><h1>Инфраструктура: сводка<span class="acts">' + seg(["Панель", "Отчёт"], "Панель") + '<span class="btn">Обновление: 1 мин ▾</span><span class="btn">На весь экран</span></span></h1></div>'
  + content('<div class="toolbar"><span class="chip">Площадка: все ▾</span><span class="chip d">+ Фильтр</span><span class="t2" style="margin-left:auto;font-size:12px">обновлено 09:41</span></div>'
  '<div class="pg">' + num("Хосты в аварии", "214", "0,02 % хостов", BAD) + num("Данные устарели", "1 842", "0,2 % хостов", WARN) + num("ОС без поддержки", "9 317", "0,9 % хостов", WARN) + num("Сертификаты истекают", "18", "за 30 дн", WARN) + '</div>'
  '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;align-items:start">'
  + card("Хосты по ОС", bars([("Windows Server 2022", 402, "402 118", B), ("Astra Linux 1.8", 251, "251 407", B), ("Windows 11", 198, "198 022", B), ("RED OS 8", 96, "96 310", B), ("Windows Server 2016", 9, "9 317", "#D9A21B")], 402), "1 024 318")
  + card("Тревоги по площадкам", bars([("ЦОД-1 · Москва", 118, "118", "#C4251A"), ("ЦОД-2 · Москва", 61, "61", "#C4251A"), ("Офис СПб", 24, "24", "#D9A21B"), ("Филиал Казань", 9, "9", "#D9A21B"), ("Склад Подольск", 2, "2", "#D9A21B")], 118), "214")
  + card("Хосты в аварии", '<table><thead><tr><th>Хост</th><th>Система</th><th>Причина</th></tr></thead><tbody>' + "".join(f'<tr><td>{dot("ba", f"<a>{a}</a>")}</td><td>{b}</td><td class="t2">{c}</td></tr>' for a, b, c in
      [("msk1-app-0412", "1С:ERP", "ЦП 97 % 25 мин"), ("msk1-sql-22", "1С:ERP", "нет ответа 14 мин"), ("pg-bill-03", "Биллинг", "диск 98 %"), ("msk1-mq-05", "Шина данных", "служба остановлена")]) + '</tbody></table>', "<a>все · 214 →</a>")
  + card("Сертификаты истекают", '<table><thead><tr><th>Имя</th><th>Система</th><th>Окончание</th></tr></thead><tbody>' + "".join(f'<tr><td><a>{a}</a></td><td>{b}</td><td>{dot(c, d)}</td></tr>' for a, b, c, d in
      [("portal.corp.local", "Портал клиентов", "ba", "26.12"), ("mail.corp.local", "Почта", "wa", "04.01"), ("erp.corp.local", "1С:ERP", "wa", "11.01"), ("vc01.corp.local", "Виртуализация", "wa", "19.01")]) + '</tbody></table>', "<a>все · 18 →</a>") + '</div>'))
p = D / "u-78-panel.html"; h = p.read_text()
nav = h[h.index('<div class="nav">Сверка'):]; nav = nav[:nav.index('</div>') + 6]
p.write_text(h.replace(nav, nav + '<div class="nav on">Отчёты<b></b></div>', 1))

# ---------- 79. Вход ----------
LINE = '<i style="flex:1;height:1px;background:var(--line)"></i>'
FORM = ('<div class="lgf"><h1>Вход</h1>'  # 25.12, решение пользователя: единый вход — под формой, небольшой кнопкой
  '<div><div class="lbl">Логин</div><div class="inp"> &nbsp;</div></div><div><div class="lbl">Пароль</div><div class="inp"> &nbsp;</div></div><div class="big">Войти</div>'
  f'<div style="display:flex;align-items:center;gap:10px;color:var(--text-2);font-size:12.5px">{LINE}или{LINE}</div>'
  '<div class="big" style="background:#fff;color:var(--text);border:1px solid var(--line);font-size:13px;font-weight:500;padding:8px">Войти через corp.local</div><a class="alt">Портал для сотрудников</a></div>')
y.login("u-79-vhod.html", f'<div style="display:flex;min-height:100vh"><div style="width:38%;background:var(--navy);color:#fff;display:grid;place-items:center;position:relative">{y.LOGO}<span class="ver" style="left:32px">версия 2.4.1</span></div>'
  f'<div style="flex:1;display:grid;place-items:center;background:#fff">{FORM}</div></div>')

# ---------- 80. Единый вход: настройка ----------
integ("u-80-edinyy-vhod.html", "Единый вход", '<div style="display:grid;grid-template-columns:1.25fr 1fr;gap:12px;align-items:start"><div style="display:flex;flex-direction:column;gap:12px;min-width:0">'
  + card("Сервер входа (ADFS)", '<div class="f2">' + f("Метаданные", "https://adfs.corp.local/FederationMetadata/2007-06/FederationMetadata.xml", "w")
    + '<div class="w toolbar"><span class="btn s">Загрузить по адресу</span><span class="btn s">Загрузить файл</span></div>'
    + f("Название на странице входа", "corp.local", "w") + '</div>' + lst([("Идентификатор", '<span class="mono">http://adfs.corp.local/adfs/services/trust</span>'), ("Сертификат подписи", dot("ok", "до 14.09.2027")), ("Следующий сертификат", "загружен · с 01.09.2027")]), dot("ok", "включён"))
  + card("Сопоставление", '<div class="f2">' + f("Поле ответа", "UPN ▾") + f("Поле сотрудника", "логин AD ▾")
    + '<div class="w"><div class="lbl">Сотрудник без роли в ТАКТ</div>' + seg(["Отказать", "Портал сотрудника"], "Портал сотрудника") + '</div>'
    '<div class="w" style="font-size:12.5px"><span class="cb"></span> Вход паролем AD запрещён</div></div><div class="toolbar" style="padding:0 14px 12px"><span class="btn s p">Сохранить</span><span class="btn s">Проверить вход</span></div>') + '</div>'
  '<div style="display:flex;flex-direction:column;gap:12px;min-width:0">'
  + card("Данные для ADFS", '<div class="frm">' + f("Идентификатор ТАКТ", '<span class="mono">https://takt.corp.local/saml</span>') + f("Адрес ответа", '<span class="mono">https://takt.corp.local/saml/acs</span>') + '<div class="toolbar"><span class="btn s">Скачать метаданные ТАКТ</span></div></div>')
  + card("Последние входы", lst([("Аксенова Мария · 09:12", dot("ok", "вход выполнен")), ("Гусев Павел · 08:55", dot("ok", "вход выполнен")), ("i.belov@corp.local · 08:47", dot("ba", "сотрудник не найден", BAD))])) + '</div></div>')
