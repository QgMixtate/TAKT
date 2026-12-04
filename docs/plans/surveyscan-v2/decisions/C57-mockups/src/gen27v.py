# Схема сети — 5 вариантов (чат 3b, 04.12; граф отклонён пользователем). Запуск: python3 gen27v.py && node shot.js 27v-*.html
import pathlib, importlib.util
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g58", D / "gen58.py"); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
side, top, EXTRA = g.side, g.top, g.EXTRA
COL = {"ok": "#1E9E62", "wa": "#D9A21B", "ba": "#D6157A", "gr": "#B8C0CC"}
TINT = {"ok": "#E5F5ED", "wa": "#FBF3DC", "ba": "#FBE7F1", "gr": "#EEF1F5"}
ST = {"ok": "норма", "wa": "предупреждение", "ba": "авария"}
CSS = '''<style>.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden;background:#fff}
.seg span{padding:6px 11px;font-size:12.5px;color:var(--text-2);border-right:1px solid var(--line);white-space:nowrap}.seg span:last-child{border-right:0}
.seg .on{background:#EEF5FB;color:var(--blue);font-weight:600}
.cv{flex:1;background:#fff;border:1px solid var(--line);border-radius:8px;overflow:hidden;min-height:0}.cv svg{width:100%;height:100%;display:block}
text{font-family:Inter,sans-serif}</style>'''

def toolbar(level):
    lv = "".join(f'<span class="{"on" if x == level else ""}">{x}</span>' for x in ["Площадки", "L3", "L2", "Системы"])
    return (f'<div class="toolbar"><span class="seg">{lv}</span><span class="chip">Площадка: ЦОД-1 ×</span><span class="chip d">+ Фильтр</span>'
            f'<span class="inp" style="margin-left:auto;width:240px">Хост, подсеть, IP, MAC</span><span class="btn">Экспорт SVG</span></div>')

def panel(title, tag, kv, rows=None, rows_title=""):
    t = f'<div style="display:flex;align-items:center;gap:8px"><h2 style="font-family:Manrope;font-size:19px">{title}</h2>{tag}</div>'
    t += '<dl class="kv">' + "".join(f'<dt>{a}</dt><dd>{b}</dd>' for a, b in kv) + '</dl>'
    if rows:
        t += f'<div class="card"><h3>{rows_title}</h3><table style="font-size:12.5px">' + "".join(f'<tr><td style="text-align:left">{a}</td><td class="t2">{b}</td></tr>' for a, b in rows) + '</table></div>'
    t += '<div class="toolbar"><span class="btn s p">Показать в «Хостах»</span><span class="btn s">Сканировать</span></div>'
    return t

def page(name, level, svg, right):
    inner = top('Реестр / <b>Схема сети</b>') + f'''<div class="body"><div class="content">{toolbar(level)}
<div class="cv"><svg viewBox="0 0 960 830">{svg}</svg></div></div><div class="side-r" style="width:360px">{right}</div></div>'''
    (D / name).write_text(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><link rel="stylesheet" href="base.css">{EXTRA}{CSS}</head><body>{side("Схема сети")}<div class="main">{inner}</div></body></html>')

def T(x, y, s, size=11.5, w=400, fill="#141B26", anchor="start"):
    return f'<text x="{x}" y="{y}" text-anchor="{anchor}" style="font-size:{size}px;font-weight:{w};fill:{fill}">{s}</text>'

def dev(cx, cy, label, sub="", st="ok", dark=True, w=None, sel=False):
    w = w or max(118, len(label) * 7 + 34)
    f, tc = ("#0F1A2B", "#fff") if dark else ("#fff", "#141B26")
    s = f'<rect x="{cx-w/2}" y="{cy-17}" width="{w}" height="34" rx="6" fill="{f}" stroke="{"#D6157A" if sel else ("#0F1A2B" if dark else "#C9D2E0")}" stroke-width="{2 if sel else 1}"/>'
    s += f'<circle cx="{cx-w/2+12}" cy="{cy}" r="4" fill="{COL[st]}"/>'
    s += T(cx - w / 2 + 22, cy + (0 if sub else 4), label, 11.5, 600, tc)
    if sub:
        s += T(cx - w / 2 + 22, cy + 12, sub, 10, 400, "#8FA0B8" if dark else "#8792A2")
    return s

def L(d, c="#AEB7C4", w=1.4, dash=""):
    return f'<path d="{d}" fill="none" stroke="{c}" stroke-width="{w}" {f"stroke-dasharray=\'{dash}\'" if dash else ""}/>'

# ---------- A. Уровни: МЭ → ядро → распределение → доступ → группы хостов ----------
s = ""
s += T(20, 30, "ЦОД-1 · Москва", 14, 700) + T(150, 30, "4 812 хостов · коллектор col-msk1-01", 11.5, 400, "#8792A2")
for y, lab in [(80, "Граница"), (170, "Ядро"), (280, "Распределение"), (400, "Доступ"), (540, "Хосты")]:
    s += T(20, y + 4, lab, 10.5, 600, "#8792A2") + L(f"M110 {y}H940", "#EEF1F5", 1)
s += dev(480, 80, "msk1-fw01", "межсетевой экран", "ok")
s += L("M480 97V153", "#0F1A2B", 2) + L("M380 170H580", "#0F1A2B", 3)
s += dev(380, 170, "msk1-core-sw01", "ядро · Cisco 9500") + dev(580, 170, "msk1-core-sw02", "ядро · Cisco 9500")
s += L("M650 170H780", "#1E7BB0", 1.4, "5 4") + dev(850, 160, "ЦОД-2 · WAN 10G", "", "ok", False, 130) + L("M650 178C720 178 720 210 780 210", "#1E7BB0", 1.4, "5 4") + dev(850, 210, "Офис СПб · VPN", "", "wa", False, 130)
dists = [(250, "dist-a", "ok"), (480, "dist-b", "wa"), (740, "dist-c", "ok")]
for x, n, st in dists:
    s += L(f"M380 187V230H{x}V263") + L(f"M580 187V240H{x}V263", "#C9D2E0")
    s += dev(x, 280, f"msk1-{n}", "распределение", st)
acc = [(180, 220, "acc-01", "ok", "Серверы · 46", "wa", "10.10.0.0/24"), (320, 220, "acc-02", "ok", "Управление · 8", "ok", "10.10.9.0/28"),
       (460, 480, "acc-03", "ba", "app-prod · 212", "ba", "10.10.4.0/24"), (600, 480, "acc-04", "ok", "ВМ · 124", "ba", "10.10.1.0/24"),
       (740, 740, "acc-05", "ok", "office · 688", "ok", "10.10.8.0/22"), (880, 740, "acc-06", "ok", "vdi · 454", "ok", "10.10.12.0/23")]
for x, px, n, st, grp, gst, net in acc:
    s += L(f"M{px} 297V350H{x}V383")
    s += dev(x, 400, f"msk1-{n}", "доступ", st, True, 120, n == "acc-03")
    s += L(f"M{x} 417V512", "#D6157A" if n == "acc-03" else "#AEB7C4", 2 if n == "acc-03" else 1.4)
    s += f'<rect x="{x-62}" y="512" width="124" height="56" rx="8" fill="{TINT[gst]}" stroke="{COL[gst]}" stroke-opacity=".5"/>'
    s += T(x, 534, grp, 11.5, 600, "#141B26", "middle") + T(x, 552, net, 10.5, 400, "#4A5566", "middle")
s += f'<rect x="404" y="590" width="240" height="150" rx="8" fill="#fff" stroke="#E3E7EE"/>' + T(420, 612, "app-prod · 10.10.4.0/24", 12, 600)
for i, (h, st) in enumerate([("msk1-app-0412", "ba"), ("msk1-app-0413", "ba"), ("msk1-app-0417", "wa"), ("msk1-app-0418", "ok"), ("ещё 208 — норма", "ok")]):
    s += f'<circle cx="426" cy="{632+i*22}" r="4" fill="{COL[st]}"/>' + T(438, 636 + i * 22, h, 11.5, 600 if i == 0 else 400)
s += L("M460 568V590", "#D6157A", 1.4)
page("27v-1-urovni.html", "L3", s, panel("msk1-acc-03", '<span class="tag m">авария</span>', [("Роль", "коммутатор доступа"), ("Модель", "Huawei S5735 · 48 портов"), ("Вверх", "msk1-dist-b · порт 24"), ("Подсеть", "10.10.4.0/24 · app-prod"), ("Хостов", "212 · 2 авария, 1 предупреждение")],
     [("<span class='dot ba'></span>msk1-app-0412", "CPU 97 %"), ("<span class='dot ba'></span>msk1-app-0413", "CPU 95 %"), ("<span class='dot wa'></span>msk1-app-0417", "версия 1С")], "Требуют внимания · 3"))

# ---------- B. Шины подсетей ----------
s = T(20, 30, "ЦОД-1 · Москва · L3", 14, 700)
s += f'<rect x="40" y="60" width="34" height="720" rx="6" fill="#0F1A2B"/>' + f'<text x="57" y="420" transform="rotate(-90 57 420)" text-anchor="middle" style="font-size:12px;font-weight:600;fill:#fff">msk1-core-sw01 · ядро</text>'
buses = [("10.10.0.0/24 · серверы", "wa", 46, [("msk1-dc01", "ok"), ("msk1-dc02", "ok"), ("msk1-sql-21", "wa"), ("msk1-sql-22", "wa"), ("msk1-fs-07", "ok"), ("msk1-print-01", "ok")]),
         ("10.10.4.0/24 · app-prod", "ba", 212, [("msk1-app-0412", "ba"), ("msk1-app-0413", "ba"), ("msk1-app-0417", "wa"), ("msk1-app-0418", "ok"), ("msk1-app-0419", "ok"), ("msk1-app-0420", "ok")]),
         ("10.10.1.0/24 · ВМ", "ba", 124, [("Гипервизоры · 4", "ok"), ("ВМ · 120", "ba"), ("СХД · 2", "ok")]),
         ("10.10.9.0/28 · управление", "ok", 8, [("msk1-ilo-01", "ok"), ("msk1-ilo-02", "ok"), ("msk1-ups-01", "ok"), ("msk1-pdu-01", "ok")]),
         ("10.10.8.0/22 · office", "ok", 688, [("Рабочие места · 662", "ok"), ("Принтеры · 26", "ok")])]
for i, (net, st, cnt, hosts) in enumerate(buses):
    y = 110 + i * 140
    sel = i == 1
    s += L(f"M74 {y}H920", COL[st] if st != "ok" else "#1E7BB0", 5 if sel else 4)
    s += f'<circle cx="74" cy="{y}" r="5" fill="#fff" stroke="#0F1A2B" stroke-width="2"/>'
    s += T(90, y - 12, net, 12.5, 700, "#141B26") + T(90 + len(net) * 7.6, y - 12, f"· {cnt} хостов · шлюз .1", 11.5, 400, "#8792A2")
    for j, (h, hst) in enumerate(hosts):
        x = 150 + j * 128
        s += L(f"M{x} {y}V{y+26}", "#C9D2E0", 1.2)
        s += f'<rect x="{x-60}" y="{y+26}" width="120" height="26" rx="5" fill="#fff" stroke="{"#D6157A" if (sel and j == 0) else "#C9D2E0"}" stroke-width="{2 if sel and j == 0 else 1}"/>'
        s += f'<circle cx="{x-48}" cy="{y+39}" r="3.5" fill="{COL[hst]}"/>' + T(x - 40, y + 43, h, 10.5, 500)
    if len(hosts) == 6:
        s += T(918, y + 43, f"ещё {cnt-6}", 11, 400, "#1E7BB0", "end")
s += L("M920 250H935V60H860", "#D6157A", 1.4, "4 3") + f'<rect x="700" y="46" width="160" height="26" rx="5" fill="#FBE7F1" stroke="#D6157A" stroke-dasharray="4 3"/>' + T(780, 63, "192.0.2.1 · неизвестный шлюз", 10.5, 600, "#D6157A", "middle")
page("27v-2-shiny.html", "L3", s, panel("msk1-app-0412", '<span class="tag m">авария</span>', [("IP / MAC", "10.10.4.12 · 00:50:56:8a:21:0c"), ("Подсеть", "10.10.4.0/24 · app-prod"), ("Шлюз", "10.10.4.1 · msk1-core-sw01"), ("Порт", "msk1-acc-03 · Gi0/0/12"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")]))

# ---------- C. Блоки площадок ----------
sites = [(30, 50, "ЦОД-1 · Москва", "ba", "4 812", "col-msk1-01, col-msk1-02", [("10.10.4.0/24 app-prod", 212, "ba"), ("10.10.1.0/24 ВМ", 124, "ba"), ("10.10.0.0/24 серверы", 46, "wa"), ("10.10.8.0/22 office", 688, "ok"), ("10.10.12.0/23 vdi", 454, "ok")], True),
         (340, 50, "ЦОД-2 · Москва", "ok", "1 206", "col-msk2-01", [("10.20.4.0/24", 310, "ok"), ("10.20.6.0/24", 96, "ok"), ("10.20.8.0/22", 800, "ok")], False),
         (650, 50, "Офис СПб", "wa", "642", "col-spb-01 · нет связи 3 ч", [("10.30.3.0/24 spb-srv", 57, "wa"), ("10.30.8.0/22 офис", 585, "ok")], False),
         (30, 420, "Филиал Казань", "ok", "318", "col-kzn-01", [("10.40.1.0/24", 318, "ok")], False),
         (340, 420, "Склад Подольск", "ok", "57", "col-pod-01", [("10.50.1.0/24", 57, "ok")], False),
         (650, 420, "Офис Новосибирск", "gr", "0", "нет коллектора", [], False)]
s = ""
for a, b, lab in [((310, 150), (340, 150), "WAN 10G"), ((620, 150), (650, 150), "VPN"), ((170, 380), (170, 420), "VPN"), ((480, 380), (480, 420), "VPN")]:
    s += L(f"M{a[0]} {a[1]}L{b[0]} {b[1]}", "#1E7BB0", 2, "5 4")
for x, y, name, st, hosts, col, nets, sel in sites:
    h = 330 if y < 400 else 140
    s += f'<rect x="{x}" y="{y}" width="280" height="{h}" rx="10" fill="#fff" stroke="{"#D6157A" if sel else "#E3E7EE"}" stroke-width="{2 if sel else 1}"/>'
    s += f'<rect x="{x}" y="{y}" width="280" height="6" rx="3" fill="{COL[st]}"/>'
    s += T(x + 16, y + 32, name, 14, 700) + T(x + 264, y + 32, hosts, 13, 600, "#4A5566", "end")
    s += T(x + 16, y + 52, "коллектор: " + col, 11, 400, "#D6157A" if "нет" in col else "#8792A2")
    mx = max([c for _, c, _ in nets] or [1])
    for i, (n, c, nst) in enumerate(nets):
        yy = y + 80 + i * 46
        s += T(x + 16, yy, n, 11.5, 500) + T(x + 264, yy, str(c), 11.5, 400, "#4A5566", "end")
        s += f'<rect x="{x+16}" y="{yy+8}" width="248" height="8" rx="4" fill="#EEF1F5"/><rect x="{x+16}" y="{yy+8}" width="{max(6,248*c/mx)}" height="8" rx="4" fill="{COL[nst]}"/>'
    if not nets:
        s += T(x + 140, y + 100, "Установить коллектор →", 12, 600, "#1E7BB0", "middle")
page("27v-3-bloki-ploshchadok.html", "Площадки", s, panel("ЦОД-1 · Москва", '<span class="tag m">авария</span>', [("Хостов", "4 812 · 61 система"), ("Коллекторы", "2 · оба на связи"), ("Сегменты", "5 · 1 ждёт решения"), ("Каналы", "ЦОД-2 (WAN 10G), Офис СПб (VPN)"), ("Граница", "msk1-fw01 → msk1-core-sw01")],
     [("<span class='dot ba'></span>10.10.4.0/24 app-prod", "2 хоста — авария"), ("<span class='dot ba'></span>10.10.1.0/24 ВМ", "3 ВМ без сбора"), ("<span class='dot wa'></span>10.10.0.0/24 серверы", "2 без антивируса")], "Требуют внимания · 3"))

# ---------- D. Плитки по объёму (площадь = число хостов) ----------
tree = [("ЦОД-1 · Москва", [("office 10.10.8.0/22", 688, "ok"), ("vdi 10.10.12.0/23", 454, "ok"), ("app-prod 10.10.4.0/24", 212, "ba"), ("ВМ 10.10.1.0/24", 124, "ba"), ("серверы 10.10.0.0/24", 46, "wa"), ("упр. 10.10.9.0/28", 8, "ok")]),
        ("ЦОД-2 · Москва", [("10.20.8.0/22", 800, "ok"), ("10.20.4.0/24", 310, "ok"), ("10.20.6.0/24", 96, "ok")]),
        ("Офис СПб", [("офис 10.30.8.0/22", 585, "ok"), ("spb-srv 10.30.3.0/24", 57, "wa")]),
        ("Филиал Казань", [("10.40.1.0/24", 318, "ok")]), ("Склад Подольск", [("10.50.1.0/24", 57, "ok")])]
def sq(items, x, y, w, h):  # простая «полосовая» раскладка
    out, tot = [], sum(v for _, v, *_ in items)
    horiz = w >= h
    pos = x if horiz else y
    for it in items:
        frac = it[1] / tot
        if horiz:
            ww = w * frac; out.append((it, pos, y, ww, h)); pos += ww
        else:
            hh = h * frac; out.append((it, x, pos, w, hh)); pos += hh
    return out
s = ""
sites2 = [(n, sum(c for _, c, _ in nets), nets) for n, nets in tree]
X, Y, W, H = 10, 10, 940, 810
# два ряда: ЦОД-1 + ЦОД-2 сверху, остальные снизу
rows = [sites2[:2], sites2[2:]]
tot = sum(v for _, v, _ in sites2)
yy = Y
for r in rows:
    rh = H * sum(v for _, v, _ in r) / tot
    for (name, v, nets), sx, sy, sw, sh in sq([(n, v, nets) for n, v, nets in r], X, yy, W, rh):
        s += f'<rect x="{sx+2}" y="{sy+2}" width="{sw-4}" height="{sh-4}" rx="8" fill="#F7F8FB" stroke="#E3E7EE"/>'
        if sw > 160:
            s += T(sx + 12, sy + 22, f"{name}", 13, 700) + T(sx + sw - 12, sy + 22, f"{v:,}".replace(",", " "), 12, 600, "#4A5566", "end")
        else:
            s += T(sx + 8, sy + 22, f"{v}", 11, 700)
        for (nn, c, st), nx, ny, nw, nh in sq(sorted(nets, key=lambda q: -q[1]), sx + 8, sy + 32, sw - 16, sh - 40):
            sel = nn.startswith("app-prod")
            s += f'<rect x="{nx+2}" y="{ny+2}" width="{nw-4}" height="{nh-4}" rx="6" fill="{TINT[st]}" stroke="{"#D6157A" if sel else COL[st]}" stroke-opacity="{1 if sel else .35}" stroke-width="{2 if sel else 1}"/>'
            if nw > 70 and nh > 34:
                s += T(nx + 10, ny + 20, nn.split(" ")[0], 12, 600) + T(nx + 10, ny + 36, f"{c} хостов", 11, 400, "#4A5566")
            elif nw > 40 and nh > 18:
                s += T(nx + 6, ny + 15, str(c), 10.5, 600, "#4A5566")
    yy += rh
page("27v-4-plitki.html", "Площадки", s, panel("app-prod · 10.10.4.0/24", '<span class="tag m">авария</span>', [("Площадка", "ЦОД-1 · Москва"), ("Хостов", "212 · 2 авария, 1 предупреждение"), ("Коллектор", "col-msk1-01 · сегодня 02:00"), ("Шлюз", "10.10.4.1 · msk1-core-sw01"), ("Системы", "1С:ERP, Биллинг, CRM")],
     [("<span class='dot ba'></span>msk1-app-0412", "CPU 97 %"), ("<span class='dot ba'></span>msk1-app-0413", "CPU 95 %"), ("<span class='dot wa'></span>msk1-app-0417", "версия 1С")], "Требуют внимания · 3"))

# ---------- E. Коммутатор по портам (L2) ----------
import random
random.seed(7)
s = T(20, 30, "msk1-acc-03", 15, 700) + T(130, 30, "Huawei S5735-L48T4X · доступ · 10.10.9.23 · SNMPv3 · сегодня 02:00", 11.5, 400, "#8792A2")
s += f'<rect x="20" y="50" width="920" height="150" rx="10" fill="#0F1A2B"/>'
ports = {}
for i in range(48):
    r = random.random()
    ports[i + 1] = "ok" if r < .62 else ("gr" if r < .84 else ("wa" if r < .94 else "ba"))
ports[12] = "ba"; ports[13] = "ba"; ports[17] = "wa"
for i in range(48):
    p = i + 1
    col = (i // 2)
    x = 40 + col * 34 + (col // 6) * 12
    y = 72 if p % 2 else 122
    st = ports[p]
    sel = p == 12
    s += f'<rect x="{x}" y="{y}" width="26" height="34" rx="3" fill="{COL[st] if st != "gr" else "#2B3B57"}" stroke="{"#fff" if sel else "none"}" stroke-width="2.5"/>'
    s += f'<text x="{x+13}" y="{y+(48 if p % 2 == 0 else -6)}" text-anchor="middle" style="font-size:9px;fill:#7D8BA3">{p}</text>'
for k in range(4):
    x = 900 - 0 if False else 870 - k * 0
s += "".join(f'<rect x="{878}" y="{70+k*30}" width="44" height="22" rx="3" fill="#1E7BB0"/><text x="900" y="{85+k*30}" text-anchor="middle" style="font-size:9.5px;fill:#fff">10G {k+1}</text>' for k in range(4))
leg = [("ok", "известный хост"), ("ba", "авария у хоста"), ("wa", "неизвестный MAC"), ("gr", "порт выключен"), ("b", "аплинк")]
lx = 20
for c, t in leg:
    s += f'<rect x="{lx}" y="214" width="12" height="12" rx="2" fill="{"#1E7BB0" if c == "b" else (COL[c] if c != "gr" else "#2B3B57")}"/>' + T(lx + 18, 224, t, 11, 400, "#4A5566")
    lx += 140
rowsE = [(12, "ba", "1 Гбит/с", "104", "00:50:56:8a:21:0c", "msk1-app-0412", "1С:ERP"), (13, "ba", "1 Гбит/с", "104", "00:50:56:8a:21:0d", "msk1-app-0413", "1С:ERP"),
         (14, "ok", "1 Гбит/с", "104", "00:50:56:8a:21:11", "msk1-app-0418", "1С:ERP"), (15, "ok", "1 Гбит/с", "104", "00:50:56:8a:21:12", "msk1-app-0419", "1С:ERP"),
         (17, "wa", "100 Мбит/с", "104", "3c:52:82:4f:aa:10", "<tspan style='fill:#9A7110'>не в учёте</tspan>", "—"), (18, "gr", "—", "—", "—", "—", "—"),
         (21, "ok", "1 Гбит/с", "106", "00:50:56:8a:31:02", "bill-app-07", "Биллинг"), (24, "ok", "10 Гбит/с", "trunk", "—", "→ msk1-dist-b", "")]
s += f'<rect x="20" y="248" width="920" height="30" fill="#FAFBFC"/>'
hx = [30, 110, 260, 360, 430, 600, 770]
for x, h in zip(hx, ["Порт", "Состояние", "Скорость", "VLAN", "MAC", "Хост", "Система"]):
    s += T(x, 268, h, 11.5, 500, "#4A5566")
for i, (p, st, sp, vl, mac, host, sysn) in enumerate(rowsE):
    y = 278 + i * 34
    if p == 12:
        s += f'<rect x="20" y="{y}" width="920" height="34" fill="#EEF5FB"/><rect x="20" y="{y}" width="3" height="34" fill="#1E7BB0"/>'
    s += L(f"M20 {y+34}H940", "#EEF1F5", 1)
    vals = [f"Gi0/0/{p}", ("● " + {"ok": "норма", "ba": "авария", "wa": "неизвестный MAC", "gr": "выключен"}[st]), sp, vl, mac, host, sysn]
    for k, (x, v) in enumerate(zip(hx, vals)):
        c = COL[st] if k == 1 and st != "ok" else ("#1E7BB0" if k == 5 and "msk" in v or (k == 5 and "bill" in v) else "#141B26")
        s += f'<text x="{x}" y="{y+22}" style="font-size:12px;fill:{c}">{v}</text>'
page("27v-5-kommutator.html", "L2", s, panel("Порт Gi0/0/12", '<span class="tag m">авария</span>', [("Коммутатор", "msk1-acc-03"), ("Подключено", "<a>msk1-app-0412</a> · 00:50:56:8a:21:0c"), ("VLAN", "104 · app-prod"), ("Скорость", "1 Гбит/с · ошибок нет"), ("Хост", "CPU 97 % · 25 мин"), ("Видно с", "02.11 · LLDP и таблица MAC")]))
