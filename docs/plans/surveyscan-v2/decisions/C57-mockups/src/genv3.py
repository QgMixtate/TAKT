# Макеты v3 (чат 3b, 04.12): все прежние экраны в виде макетов 22–26 версии 3 — плотно, без пояснительных блоков,
# метки при наведении, подписи строго по глоссарию (decisions/glossary.md).
# Экраны 13–21 берутся из gen.py, gen55.py, gen159.py и чистятся; 05, 06, 08, 12 — заново (исходников C53 нет).
# Запуск: python3 genv3.py && node shot.js v3-*.html
import pathlib, re, builtins, importlib.util
D = pathlib.Path(__file__).parent

spec = importlib.util.spec_from_file_location("g58", D / "gen58.py"); g58 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g58)
spec2 = importlib.util.spec_from_file_location("g58v2", D / "gen58v2.py"); g2 = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(g2)
side, top, S, SO = g58.side, g58.top, g58.SRT, g58.SRT_ON
EXTRA = g58.EXTRA + g2.EXTRA + "<style>th{white-space:nowrap}</style>"
def _fline(views, chips, search):
    # общий шаблон (макет 26): быстрые представления полосой, ниже «Представление ▾ · поиск · Сохранить» и чипы
    import re as _re
    q = ""
    if views:
        def it(i, x):
            m = _re.match(r"(.*?) · ([\d ]+)$", x)
            body = f"<b>{m.group(2)}</b>{m.group(1)}" if m else x
            return f'<span class="{"on" if i == 0 else ""}">{body}</span>'
        q = '<div class="qv">' + "".join(it(i, x) for i, x in enumerate(views)) + '</div>'
    return q + g58.fbar(views[0].split(" · ")[0] if views else "Все", chips, search)
g58.fline = _fline

# Глоссарий: разговорные, устаревшие и сокращённые подписи → термины
TERMS = [("Обследования сети", "Обнаружение"), ("Обследование сети", "Обнаружение"), ("Portable-аудит", "Автономный аудит"),
         ("Разбор конфликтов", "Сверка"), ("Здоровье", "Состояние"), ("здоровье", "состояние"),
         ("с collector", "с коллектора"), ("collector", "коллектор"), ("Сенсор", "коллектор"),
         ("не обследованы", "не в учёте"), ("не обследована", "не в учёте"), ("не обсл.", "не в учёте"), ("Не обследованы", "Не в учёте"),
         ("Свежесть", "Актуальность"), ("свежесть", "актуальность"), ("heartbeat", "связь"),
         ("учётка AD", "учётная запись AD"), ("локальная учётка", "локальная учётная запись"), ("учёткой", "учётной записью"),
         ("Бизнес-сервис", "Услуга"), (">ок<", ">норма<"), ("откл.", "отклонение"), ("Данные актуальны", "Актуальность"),
         ("в проде", "в среде прод"), ("без АВ", "без антивируса"), ("Локальные админы", "Локальные администраторы")]

def clean(html):
    html = re.sub(r'<div class="note"[^>]*>.*?</div>', '', html, flags=re.S)
    html = re.sub(r'<div class="callout"[^>]*>.*?</div>', '', html, flags=re.S)
    for a, b in TERMS:
        html = html.replace(a, b)
    for a, b in FIX:
        html = re.sub(a, b, html, flags=re.S)
    return html


TABS_HOST = '<div class="tabs"><span class="on">Обзор</span><span>ПО · 214</span><span>Пользователи</span><span>Сеть</span><span>Разделы профиля · 12</span><span>Мониторинг</span><span>История</span></div>'
TABS_MON = TABS_HOST.replace('<span class="on">Обзор</span>', '<span>Обзор</span>').replace('<span>Мониторинг</span>', '<span class="on">Мониторинг</span>')
TABS_HV = '<div class="tabs"><span class="on">Обзор</span><span>ВМ · 48</span><span>Хранилища · 4</span><span>ПО</span><span>Сеть</span><span>Разделы профиля · 11</span><span>Мониторинг</span><span>История</span></div>'
FIX = [  # (регулярное выражение, замена) — общие для всех экранов
 (r'<span class="tag">1[12]/12 разделов</span>', ''),
 (r'<small>Ответственный</small>', '<small>Ответственная группа</small>'),
 (r'<small>Работает на</small>', '<small>Гипервизор</small>'),
 (r' / Prod / ', ' / прод / '), (r'/ Прод /', '/ прод /'), (r'/ Prod /', '/ прод /'), (r'>Prod</td>', '>кластер Prod</td>'),
 (r'<div class="tabs"><span class="on">Обзор</span><span>ВМ · 48</span>.*?</div>', TABS_HV),
 (r'<div class="tabs"><span class="on">Обзор</span><span>Разделы · 12</span>.*?</div>', TABS_HOST),
 (r'<div class="tabs"><span>Обзор</span><span class="on">Мониторинг</span>.*?</div>', TABS_MON),
 (r'точка 5 мин · агент TaktAgent 0\.2 · пакет 40 с назад', ''),
 (r'<div class="kpi"><b>4</b>из платформ</div>', ''), (r'<div class="kpi w"><b>46</b>компьютеров AD не в реестре</div>', ''),
 (r' <span class="tag b" style="font-size:11px;padding:1px 7px">платформа</span>', ''),
 (r'Собирать все по правилу…', 'Взять в учёт все'), (r'Собирать…', 'Взять в учёт'),
 (r'1 конфликт IP', '1 расхождение IP'), (r'2 неполные данные', 'неполные данные'), (r'5 устарели · 2 без антивируса', '5 устарели'),
 (r'неполный снимок · 4 ВМ', 'неполный снимок'), (r'37 ВМ не в учёте</span> · 1 удалена', '37 ВМ не в учёте</span>'), (r'46 ПК домена не в реестре', '46 компьютеров не в учёте'),
 (r'<span class="btn">Импорт CSV</span>', ''),
 (r'>уровень<', '>Уровень<'), (r'>объект<', '>Объект<'), (r'>почему такой цвет<', '>Почему такой цвет<'),
 (r'<div class="muted" style="font-size:12px">(Объекты:|Тревога открывается).*?</div>', ''),
 (r'Redfish: PSU 2 — нет питания', 'блок питания 2 — нет питания'), (r'PSU 2 — нет питания', 'блок питания 2 — нет питания'),
 (r'Блок питания отказал \(PSU 2\)', 'Блок питания 2 отказал'), (r'\(Redfish: PSU 2 Critical\)', '(Redfish: блок питания 2 — авария)'),
 (r'БП 2', 'блок питания 2'), (r'БП, вентиляторы', 'блоки питания, вентиляторы'),
 (r'подавлена окном изменения', 'подавлена окном обслуживания'), (r'подавлена<br>окном', 'подавлена окном обслуживания'),
 (r'Агенты \(Go/Rust\)', 'Агенты'), (r'инцидент C47', 'инцидент'), (r'окна изменения C49', 'окна обслуживания'), (r'C49', ''), (r'C47', ''), (r'\(C57\)', ''),
 (r'<h3>Уведомления</h3>', '<h3>Интеграции</h3>'), (r'уведомление: webhook', 'интеграция'), (r'webhook ', 'интеграция '),
 (r'5 платф\.', '5 платформ'),
 (r'<span class="muted t">админ · оператор · просмотр · заявитель</span>', ''),
 (r'<div class="muted">Для сотрудника из AD.*?</div>', ''),
 (r'Действует 24 ч и только для первого входа:.*?не логируется\\.', 'Действует 24 ч, только для первого входа.'),
 (r'>Учётка<', '>Учётная запись<'),
 (r"<td class=\"wrap\"><span style='color:var\(--magenta\)'>(?:красный: )?(.*?)</span></td>", r'<td><span class="dot ba"></span><span style="color:var(--magenta)">авария</span> <span class="t2">· \1</span></td>'),
 (r"<td class=\"wrap\"><span style='color:#B7860F'>жёлтый: (.*?)</span></td>", r'<td><span class="dot wa"></span><span style="color:#9A7110">предупреждение</span> <span class="t2">· \1</span></td>'),
 (r'esx02 в обслуживании, запас по памяти 18 %', 'esx02 в обслуживании'),
 (r'<td class="wrap">норма</td>', '<td><span class="dot ok"></span>норма</td>'),
 (r'<th style="width:360px">Почему такой цвет</th>', '<th style="width:380px">Состояние</th>'),
 (r'>Если стойка отключится<', '>Влияние при отключении стойки<'), (r'>Где действует<', '>Область действия<'), (r'<dt>Когда</dt>', '<dt>Условие</dt>'), (r'>Что собирать<', '>Источники метрик<'), (r'>Как входит<', '>Способ входа<'), (r'>Когда<', '>Условие<'),
 (r'Сотрудник без входа \(например, Белов Игорь\)', 'Белов Игорь — без входа'),
]

ACTIVE = {"Здоровье": "Состояние", "Обследования сети": "Обнаружение"}
OUT = []

def cap(name, active, inner, *a, **k):
    OUT.append(("v3-" + name, ACTIVE.get(active, active), inner))

def run(src, patch=()):
    code = (D / src).read_text()
    code = re.sub(r'^page(55)?\(', 'CAP(', code, flags=re.M)
    for a, b in patch:
        code = code.replace(a, b)
    ns = {"__file__": str(D / src), "CAP": cap, "__name__": "x"}
    _p = builtins.print; builtins.print = lambda *a, **k: None
    exec(compile(code, src, "exec"), ns); builtins.print = _p

run("gen.py")
run("gen55.py", [('spec.loader.exec_module(g)', 'g.__dict__["CAP"]=CAP; spec.loader.exec_module(g)')])
run("gen159.py", [('spec.loader.exec_module(g)', 'g.__dict__["CAP"]=CAP; spec.loader.exec_module(g)')])
# gen55 и gen159 исполняют gen.py/gen55.py повторно — оставить по одному экрану каждого имени
seen, uniq = set(), []
for n, a, i in OUT:
    if n not in seen:
        seen.add(n); uniq.append((n, a, i))
OUT[:] = uniq

def page(name, active, inner):
    OUT.append(("v3-" + name, active, inner))

R = 'style="text-align:right"'

# 05 — «Хосты» (замена макетов 1 и 5): дерево площадка → сегмент, общая панель фильтров, плотная таблица
hosts = [("msk1-app-0412", "10.10.4.12", "Windows Server 2022", "ba", "4 дн", "агент", "Группа приложений", "1С:ERP"),
         ("msk1-app-0413", "10.10.4.13", "Windows Server 2022", "ba", "4 дн", "агент", "Группа приложений", "1С:ERP"),
         ("msk1-dc-02", "10.10.0.3", "Windows Server 2022", "wa", "26 ч", "WinRM", "ИТ-инфраструктура", "Active Directory"),
         ("msk1-fs-07", "10.10.2.7", "Windows Server 2022", "ba", "9 дн", "WinRM", "ИТ-инфраструктура", "Файловые серверы"),
         ("msk1-sql-21", "10.10.6.21", "Windows Server 2022", "wa", "30 ч", "агент", "Группа СУБД", "CRM"),
         ("msk1-rds-101", "10.10.8.101", "Windows Server 2022", "ba", "3 дн", "агент", "", ""),
         ("msk1-web-14", "10.10.3.14", "Windows Server 2022", "wa", "28 ч", "WinRM", "Веб-команда", "Портал клиентов"),
         ("msk1-k8s-w031", "10.10.12.31", "Astra Linux 1.8", "ba", "5 дн", "агент", "Платформа", "Kubernetes"),
         ("msk1-k8s-w033", "10.10.12.33", "Astra Linux 1.8", "wa", "27 ч", "SSH", "Платформа", "Kubernetes"),
         ("msk1-pg-11", "10.10.6.111", "Astra Linux 1.8", "wa", "33 ч", "SSH", "Группа СУБД", "Биллинг"),
         ("msk1-mq-05", "10.10.15.5", "Astra Linux 1.8", "ba", "6 дн", "агент", "Интеграция", "Шина данных"),
         ("msk1-bkp-01", "10.10.20.1", "RED OS 8", "ba", "12 дн", "SSH", "ИТ-инфраструктура", "Резервное копирование"),
         ("msk1-mon-01", "10.10.14.10", "RED OS 8", "wa", "25 ч", "агент", "ИТ-инфраструктура", "Мониторинг"),
         ("msk1-git-01", "10.10.9.1", "RED OS 8", "ba", "4 дн", "агент", "", "")]
ht = "".join(f'<tr><td><span class="cb"></span></td><td><a>{a}</a></td><td class="mono">{b}</td><td>{c}</td><td><span class="dot {d}"></span>{e}</td><td class="t2">{f}</td><td>{g or "<span style=color:#9A7110>не назначен</span>"}</td><td>{h or "<span class=muted>вне систем</span>"}</td></tr>' for a, b, c, d, e, f, g, h in hosts)
tree = [("▾ Все площадки", "1 024 318", 0, ""), ("▾ ЦОД-1 · Москва", "412 600", 1, "sel"), ("app-prod", "212", 2, ""), ("db-prod", "64", 2, ""), ("vdi", "454", 2, ""), ("ещё 37 сегментов", "411 870", 2, ""),
        ("▸ ЦОД-2 · Москва", "188 004", 1, ""), ("▸ Офис СПб", "201 772", 1, ""), ("▸ Филиал Казань", "141 230", 1, ""), ("▸ Склад Подольск", "22 400", 1, ""), ("▸ Офис Новосибирск", "55 994", 1, ""), ("▸ Без площадки", "2 318", 1, "")]
tt = "".join(f'<tr class="{c}"><td style="padding-left:{12 + l * 16}px">{n}</td><td class="mono t2" {R}>{k}</td></tr>' for n, k, l, c in tree)
page("05-hosty.html", "Хосты", top('Реестр / <b>Хосты</b>') + f'''<div class="page" style="flex-direction:row;gap:14px;padding:16px 20px">
 <div style="width:260px;flex:none;display:flex;flex-direction:column;gap:10px"><span class="sel-in">Дерево: площадка → сегмент ▾</span>
  <div class="card" style="overflow:hidden"><table style="font-size:12.5px">{tt}</table></div></div>
 <div style="flex:1;min-width:0;display:flex;flex-direction:column;gap:10px">
  <div class="ph"><h1>Хосты</h1><span class="muted" style="font-size:13px">4 812 по фильтру из 1 024 318</span></div>
  {g58.fline(["Все", "Устарели", "Вне систем"], ["Площадка: ЦОД-1", "Актуальность: устарели"], "Имя, IP, MAC, ПО")}
  <div class="toolbar" style="background:#E6F1F8;border:1px solid #CFE2EF;border-radius:6px;padding:6px 10px"><b style="font-size:12.5px">Выбрано: все 4 812 по фильтру</b><span class="btn s">Назначить ответственного</span><span class="btn s">Привязать к системе</span><span class="btn s p">Собрать сейчас</span><span class="btn s">Ещё ▾</span></div>
  <div class="card" style="overflow:hidden"><table><thead><tr><th style="width:30px"><span class="cb"></span></th><th>Хост{S}</th><th>IP{S}</th><th>ОС{S}</th><th>Актуальность{SO}</th><th>Источник{S}</th><th>Ответственный{S}</th><th>Система{S}</th></tr></thead><tbody>{ht}</tbody></table>
  <div class="t2" style="padding:8px 12px;font-size:12px;display:flex">1–100 из 4 812<span style="margin-left:auto">100 на странице ▾ · <a>Далее →</a></span></div></div></div>
</div>''')

# 06 — «Системы»: список + состав выбранной системы
sy = [("g", "Финансы", "38 систем"), ("sel", "1С:ERP", "m", "высокая", "Финансовый департамент", "96", 88, "wa", "5 устарели · 2 без антивируса"),
      ("", "Казначейство", "m", "высокая", "Казначейство", "24", 100, "ok", ""), ("", "Зарплата и кадры", "y", "средняя", "Кадровая служба", "18", 94, "wa", "1 неполные данные"),
      ("g", "Клиентский сервис", "52 системы"), ("", "CRM", "m", "высокая", "Коммерческий департамент", "64", 92, "wa", "2 неполные данные"),
      ("", "Колл-центр", "y", "средняя", "Клиентский сервис", "311", 83, "ba", "41 устарели"), ("", "Биллинг", "m", "высокая", "Коммерческий департамент", "57", 96, "wa", "1 расхождение IP"),
      ("g", "Инфраструктура", "61 система"), ("", "Active Directory", "m", "высокая", "ИТ-инфраструктура", "12", 100, "ok", ""),
      ("", "Виртуализация · vCenter vc01", "m", "высокая", "ИТ-инфраструктура", "3", 100, "wa", "37 ВМ не в учёте"),
      ("", "Резервное копирование", "y", "средняя", "ИТ-инфраструктура", "22", 78, "ba", "12 устарели"),
      ("g", "Рабочие места", "12 систем"), ("", "ПК сотрудников — Москва", "", "низкая", "ИТ-поддержка", "48 211", 97, "wa", "612 без антивируса"),
      ("", "Печать", "", "низкая", "<span style='color:#9A7110'>нет владельца</span>", "1 912", 70, "ba", "410 устарели")]
st = ""
for r in sy:
    if r[0] == "g":
        st += f'<tr class="grp"><td colspan="6">▾ {r[1]} <span>{r[2]}</span></td></tr>'; continue
    c, n, cc, cr, ow, h, p, col, pr = r
    cv = {"ok": "var(--ok)", "wa": "var(--warn)", "ba": "var(--bad)"}[col]
    st += f'<tr class="{c}"><td><b style="font-weight:600">{n}</b></td><td><span class="tag {cc}">{cr}</span></td><td>{ow}</td><td class="mono" {R}>{h}</td><td><span class="bar" style="width:80px"><i style="width:{p}%;background:{cv}"></i></span> <span class="mono">{p} %</span></td><td style="color:{"var(--magenta)" if pr else "var(--muted)"}">{pr or "—"}</td></tr>'
page("06-sistemy.html", "Системы", top('Реестр / <b>Системы</b>') + f'''<div class="body"><div class="content">
 <div class="ph"><h1>Системы</h1><span class="muted" style="font-size:13px">486</span><span style="margin-left:auto" class="btn p">+ Система</span></div>
 {g58.fline(["Все", "С проблемами · 37", "Критичные · 42", "Без владельца · 12"], ["Критичность: высокая, средняя"], "Система, владелец")}
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Система{S}</th><th>Критичность{S}</th><th>Владелец{S}</th><th {R}>Хостов{S}</th><th>Актуальность{SO}</th><th>Проблемы</th></tr></thead><tbody>{st}</tbody></table></div>
 <div class="t2" style="font-size:12px">Хостов вне систем: 211 918 — <a>разобрать</a></div>
</div>
<div class="side-r">
 <div style="display:flex;align-items:center;gap:8px"><h2 style="font-family:Manrope;font-size:19px">1С:ERP</h2><span class="tag m">высокая</span><a style="margin-left:auto;font-size:12.5px">Карточка системы →</a></div>
 <div class="t2" style="font-size:12.5px">Финансовый департамент · Группа приложений · 96 хостов</div>
 <div class="toolbar"><span class="seg"><span class="on">Все среды</span><span>прод</span><span>тест</span></span><span class="sel-in" style="font-weight:400">Только проблемы ▾</span></div>
 <table style="font-size:12.5px"><tbody>
  <tr class="grp"><td>▾ прод</td><td style="color:var(--magenta);font-weight:400">72 хоста · 5 проблем</td></tr>
  <tr><td style="padding-left:20px">▾ Сервер приложений 1С</td><td style="color:var(--magenta)">24 · 3 устарели</td></tr>
  <tr><td style="padding-left:36px"><span class="dot ba"></span>msk1-app-0412</td><td style="color:var(--magenta)">устарели 4 дн</td></tr>
  <tr><td style="padding-left:36px"><span class="dot ba"></span>msk1-app-0413</td><td style="color:var(--magenta)">устарели 4 дн</td></tr>
  <tr><td style="padding-left:36px" class="muted">ещё 22 — актуальны</td><td></td></tr>
  <tr><td style="padding-left:20px">▾ СУБД (MS SQL, кластер)</td><td style="color:#9A7110">4 · 2 без антивируса</td></tr>
  <tr><td style="padding-left:36px"><span class="dot wa"></span>msk1-sql-21</td><td style="color:#9A7110">нет антивируса</td></tr>
  <tr><td style="padding-left:20px">▸ Терминальные серверы</td><td class="t2">36 · норма</td></tr>
  <tr class="grp"><td>▸ тест</td><td style="font-weight:400;color:var(--magenta)">18 хостов · 2 проблемы</td></tr>
  <tr class="grp"><td>▸ разработка</td><td style="font-weight:400" class="t2">6 хостов · норма</td></tr>
  <tr class="grp"><td>▸ Зависит от</td><td style="font-weight:400" class="t2">Active Directory, Почта</td></tr>
  <tr class="grp"><td>▸ От неё зависят</td><td style="font-weight:400" class="t2">Казначейство</td></tr>
 </tbody></table></div></div>''')

# 08 — карточка компонента
ch = [("msk1-app-0412", "10.10.4.12", "ЦОД-1", "ba", "4 дн", "8.3.24", "KES 12.6"), ("msk1-app-0413", "10.10.4.13", "ЦОД-1", "ba", "4 дн", "8.3.24", "KES 12.6"),
      ("msk1-app-0417", "10.10.4.17", "ЦОД-1", "ba", "2 дн", "<span style='color:#9A7110'>8.3.22</span>", "KES 12.6"), ("msk1-app-0418", "10.10.4.18", "ЦОД-1", "ok", "сегодня", "<span style='color:#9A7110'>8.3.22</span>", "KES 12.6"),
      ("msk1-app-0419", "10.10.4.19", "ЦОД-1", "ok", "сегодня", "8.3.24", "KES 12.6"), ("msk1-app-0420", "10.10.4.20", "ЦОД-1", "ok", "сегодня", "8.3.24", "KES 12.6"),
      ("msk2-app-0101", "10.20.4.1", "ЦОД-2", "ok", "сегодня", "8.3.24", "KES 12.6"), ("msk2-app-0102", "10.20.4.2", "ЦОД-2", "ok", "сегодня", "8.3.24", "KES 12.6"),
      ("msk2-app-0104", "10.20.4.4", "ЦОД-2", "ok", "сегодня", "8.3.24", "<span style='color:var(--magenta)'>нет</span>")]
ct = "".join(f'<tr><td><span class="cb"></span></td><td><a>{a}</a></td><td class="mono">{b}</td><td>{c}</td><td><span class="dot {d}"></span>{e}</td><td>{f}</td><td>{g}</td></tr>' for a, b, c, d, e, f, g in ch)
dev = [("ОС", "Windows Server 2022 — 24 из 24", ""), ("Платформа 1С", "8.3.22 — 2 хоста", "#9A7110"), ("Антивирус", "нет — 1 хост", "var(--magenta)"),
       ("Обновления ОС", "KB5044284 — 24 из 24", ""), ("Открытые порты", "как в эталоне", ""), ("Локальные администраторы", "лишний — 1 хост", "#9A7110")]
dv = "".join(f'<tr><td style="text-align:left">{a}</td><td style="{"color:" + c if c else "color:var(--ok)"}">{b}</td></tr>' for a, b, c in dev)
page("08-karta-komponenta.html", "Компоненты", top('Реестр / Системы / 1С:ERP / <b>Сервер приложений 1С</b>') + f'''
<div class="hdr"><div class="path">Компонент · <a>1С:ERP</a> · среда прод</div>
 <h1>Сервер приложений 1С <span class="tag m">3 устарели</span><span class="tag y">отклонение от эталона</span><span class="acts"><span class="btn">Сравнить с эталоном</span><span class="btn p">Собрать по компоненту</span></span></h1>
 <div class="facts" style="grid-template-columns:repeat(4,1fr)"><div><small>Ответственная группа</small>Группа приложений</div><div><small>Площадки</small>ЦОД-1 · 16, ЦОД-2 · 8</div><div><small>Актуальность</small>21 из 24</div><div><small>Эталон</small>Windows Server 2022 · 1С 8.3.24 · KES 12.6</div></div>
 <div class="tabs"><span class="on">Хосты · 24</span><span>Отклонения от эталона</span><span>ПО</span><span>История</span><span>Обращения</span></div></div>
<div class="body"><div class="content">
 {g58.fline(["Все", "Устарели · 3", "С отклонениями · 4"], [], "Хост, IP")}
 <div class="card" style="overflow:hidden"><table><thead><tr><th style="width:30px"><span class="cb"></span></th><th>Хост{S}</th><th>IP{S}</th><th>Площадка{S}</th><th>Актуальность{SO}</th><th>Платформа 1С{S}</th><th>Антивирус{S}</th></tr></thead><tbody>{ct}</tbody></table>
 <div class="t2" style="padding:8px 12px;font-size:12px">9 из 24 · <a>все →</a></div></div>
</div>
<div class="side-r">
 <div class="card"><h3>Отклонения от эталона<span class="r"><a>настроить эталон</a></span></h3><table style="font-size:12.5px">{dv}</table></div>
 <div class="card"><h3>Последние изменения<span class="r"><a>история →</a></span></h3><table style="font-size:12.5px">
  <tr><td class="t2" style="text-align:left">18.11</td><td>Установлено ПО Kaspersky Endpoint 12.6 · 0420</td></tr><tr><td class="t2" style="text-align:left">18.11</td><td>Новый хост в компоненте · 0424</td></tr></table></div>
</div></div>''')

# 12 — «Состояние», ось «Системы»: компания → площадка → система → среда → компонент → хост → метрика
rows12 = [(0, "ba", "площадка", "Москва · ЦОД-1", "210 330 хостов · 184 системы", "176 · 6 · 2", "красный: 1С:ERP, Биллинг", ""),
          (1, "ba", "система", "1С:ERP", "критичность высокая", "5 · 1", "красный: Сервер приложений 1С (прод)", ""),
          (2, "ba", "среда", "прод", "72 хоста", "4 · 1", "красный: Сервер приложений 1С", ""),
          (3, "ba", "компонент", "Сервер приложений 1С", "24 хоста", "21 · 1 · 2", "красный: 2 хоста — CPU выше порога", ""),
          (4, "ba", "хост", "msk1-app-0412", "10.10.4.12", "", "красный: CPU 97 % 25 мин", "sel"),
          (5, "ba", "метрика", "CPU, загрузка", "97 % · порог 90 % 15 мин", "", "держится 25 мин", "hot"),
          (5, "wa", "метрика", "Диск C:, заполнено", "93 % · порог 90 / 95 %", "", "жёлтый: близко к пределу", ""),
          (5, "ok", "метрика", "Память", "71 % · порог 90 %", "", "норма", ""),
          (4, "ba", "хост", "msk1-app-0413", "10.10.4.13", "", "красный: CPU 95 % 18 мин", ""),
          (4, "wa", "хост", "msk1-app-0417", "10.10.4.17", "", "жёлтый: версия 1С отличается от эталона", ""),
          (4, "ok", "хосты", "21 в норме", "", "", "", ""),
          (3, "ok", "компонент", "СУБД (MS SQL, кластер)", "4 хоста", "4", "", ""),
          (2, "ok", "среда", "тест", "18 хостов", "18", "", ""),
          (1, "ba", "система", "Биллинг", "критичность высокая", "3 · 1", "красный: СУБД — реплика отстаёт 40 мин", ""),
          (1, "wa", "система", "Колл-центр", "средняя", "12 · 3", "жёлтый: 41 рабочее место без сбора > 2 дн", ""),
          (1, "ok", "системы", "181 в норме", "", "", "", ""),
          (0, "wa", "площадка", "Санкт-Петербург", "201 772 хоста · 96 систем", "90 · 6", "жёлтый: Резервное копирование, Печать", ""),
          (0, "ba", "площадка", "Москва · ЦОД-2", "188 004 хоста · 88 систем", "85 · 2 · 1", "красный: Kubernetes — 3 узла недоступны", ""),
          (0, "ok", "площадки", "ещё 36 в норме", "Новосибирск, Казань, филиалы", "", "", "")]
SHORT12 = {"Москва · ЦОД-1": "1С:ERP, Биллинг", "1С:ERP": "Сервер приложений 1С", "прод": "Сервер приложений 1С", "Сервер приложений 1С": "2 хоста",
           "msk1-app-0412": "CPU 97 %", "CPU, загрузка": "25 мин выше порога", "Диск C:, заполнено": "близко к порогу", "msk1-app-0413": "CPU 95 %",
           "msk1-app-0417": "версия 1С не по эталону", "Биллинг": "отставание реплики СУБД", "Колл-центр": "41 рабочее место без сбора",
           "Санкт-Петербург": "Резервное копирование, Печать", "Москва · ЦОД-2": "Kubernetes: 3 узла недоступны"}
def state(col, name):
    w = {"ba": "авария", "wa": "предупреждение", "ok": "норма"}[col]
    c = {"ba": "var(--magenta)", "wa": "#9A7110", "ok": "var(--text-2)"}[col]
    d = SHORT12.get(name, "")
    return f'<span class="dot {col}"></span><span style="color:{c}">{w}</span>' + (f' <span class="t2">· {d}</span>' if d and col != "ok" else "")
t12 = ""
for lv, col, kind, name, sub, kids, why, cls in rows12:
    wc = {"ba": "var(--magenta)", "wa": "#9A7110", "ok": "var(--muted)"}[col]
    pm = "−" if lv < 5 and cls != "" or lv < 4 and rows12.index((lv, col, kind, name, sub, kids, why, cls)) < 4 else "+"
    pm = "" if kind == "метрика" else pm
    bg = ' style="background:#FCE8F2"' if cls == "hot" else ''
    t12 += f'<tr class="{"sel" if cls == "sel" else ""}"{bg}><td style="padding-left:{12 + lv * 18}px"><span class="muted" style="display:inline-block;width:14px">{pm}</span><span class="dot {col}"></span><span class="muted" style="font-size:11.5px;display:inline-block;width:74px">{kind}</span><b style="font-weight:{600 if lv < 4 else 500}">{name}</b> <span class="t2">{sub.split(" · порог")[0]}</span></td><td>{state(col, name)}</td></tr>'
chart12 = '<svg viewBox="0 0 360 110" style="width:100%;display:block"><line x1="0" x2="360" y1="30" y2="30" stroke="#D6157A" stroke-dasharray="4 3"/><text x="2" y="25" font-size="10" fill="#D6157A">порог 90 %</text><polyline fill="none" stroke="#141B26" stroke-width="1.5" points="0,70 30,66 50,72 80,60 110,64 140,52 170,46 200,30 230,22 260,20 290,22 320,19 360,20"/></svg>'
page("12-sostoyanie.html", "Состояние", top('Реестр / <b>Состояние</b>') + f'''<div class="body"><div class="content">
 <div class="ph"><span class="dot wa" style="width:14px;height:14px"></span><h1>Компания: внимание</h1><span class="t2" style="font-size:13px">2 площадки · 1 критичная система</span>
  <span style="margin-left:auto" class="seg"><span class="on">Ось: Системы</span><span>Инфраструктура</span></span></div>
 <div class="toolbar"><span class="seg"><span class="on">Только не зелёные</span><span>Все</span></span><span class="inp" style="width:260px">Система, хост, метрика</span><span class="chip d">+ Фильтр</span><span style="margin-left:auto" class="t2"><b style="color:var(--ok)">451</b> в норме · <b style="color:#9A7110">31</b> предупреждение · <b style="color:var(--magenta)">4</b> авария</span></div>
 <div class="card" style="overflow:hidden"><table><thead><tr><th>Объект</th><th style="width:330px">Состояние</th></tr></thead><tbody>{t12}</tbody></table></div>
</div>
<div class="side-r">
 <div style="display:flex;align-items:center"><b style="font-size:14px">CPU · msk1-app-0412</b><a style="margin-left:auto;font-size:12.5px">правило</a></div>
 <div><b style="font-family:Manrope;font-size:26px;color:var(--magenta)">97 %</b> <span class="t2">выше порога 90 % уже 25 мин</span></div>
 {chart12}
 <div class="t2" style="font-size:12px">Порог 90 % дольше 15 мин · источник — агент</div>
 <div class="toolbar"><span class="btn s p">Создать инцидент</span><span class="btn s">Открыть хост</span><span class="btn s">Заглушить на 1 ч</span></div>
</div></div>''')

for name, active, inner in OUT:
    html = clean(inner)
    (D / name).write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css">{EXTRA}</head><body>{side(active)}<div class="main">{html}</div></body></html>')
print("\n".join(n for n, _, _ in OUT))
