# Схема сети со значками — ещё 3 варианта (чат 3b, 04.12; 1a/1b отклонены). Запуск: python3 gen27z.py && node shot.js 27z-*.html
import pathlib, importlib.util, builtins, random
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("i", D / "gen27i.py"); I = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(I); builtins.print = _p
for f in D.glob("27i-*.html"):
    f.unlink()
v, ICON, legend = I.v, I.ICON, I.legend
COL, T, panel = v.COL, v.T, v.panel
BLUE, INK = "#1E7BB0", "#1F2E48"

def glyph(cx, cy, kind, sc=1.0, color=INK, fill="none", w=1.6):
    return f'<g transform="translate({cx},{cy}) scale({sc})" fill="{fill}" stroke="{color}" stroke-width="{w/sc:.2f}" stroke-linecap="round" stroke-linejoin="round">{ICON[kind]}</g>'

def tile(cx, cy, kind, st="ok", sel=False, size=36, label="", sub="", count=None):
    h = size / 2
    s = f'<rect x="{cx-h}" y="{cy-h}" width="{size}" height="{size}" rx="{size*.25}" fill="{"#E6F1F8" if sel else "#fff"}" stroke="{BLUE if sel else "#D5DCE6"}" stroke-width="{2 if sel else 1.2}"/>'
    s += glyph(cx, cy, kind, size / 44, "#D6157A" if kind == "unk" else INK)
    if kind != "cloud":
        s += f'<circle cx="{cx+h-3}" cy="{cy-h+3}" r="4" fill="{COL[st]}" stroke="#fff" stroke-width="1.6"/>'
    if count:
        w = len(count) * 6.2 + 10
        s += f'<rect x="{cx+h-10}" y="{cy+h-10}" width="{w}" height="15" rx="7.5" fill="{INK}"/>' + T(cx + h - 10 + w / 2, cy + h + 1, count, 9.5, 600, "#fff", "middle")
    if label:
        s += T(cx, cy + h + 14, label, 10.5, 600, "#141B26", "middle")
    if sub:
        s += T(cx, cy + h + 27, sub, 9.5, 400, "#8792A2", "middle")
    return s

def line(x1, y1, x2, y2, hl=False, dash="", lab=""):
    s = f'<path d="M{x1} {y1}L{x2} {y2}" stroke="{BLUE if hl else "#AEB7C4"}" stroke-width="{2 if hl else 1.3}" fill="none" {f"stroke-dasharray=\'{dash}\'" if dash else ""}/>'
    if lab:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        w = len(lab) * 5.6 + 10
        s += f'<rect x="{mx-w/2}" y="{my-8}" width="{w}" height="16" rx="4" fill="#fff"/>' + T(mx, my + 4, lab, 9.5, 500, "#8792A2", "middle")
    return s

# ---------- Z1. Зоны ----------
def zone(x, y, w, h, title, sub, st, cnt=""):
    c = {"ok": "#D5DCE6", "wa": "#E9C94A", "ba": "#E58BB6", "gr": "#D5DCE6"}[st]
    bg = {"ok": "#FAFBFC", "wa": "#FFFBEF", "ba": "#FFF6FA", "gr": "#FAFBFC"}[st]
    s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{bg}" stroke="{c}" stroke-width="1.3"/>'
    s += f'<circle cx="{x+16}" cy="{y+18}" r="4" fill="{COL[st]}"/>' + T(x + 26, y + 22, title, 12, 700) + T(x + 26 + len(title) * 7.4, y + 22, sub, 10.5, 400, "#8792A2")
    if cnt:
        s += T(x + w - 12, y + 22, cnt, 10.5, 600, "#4A5566", "end")
    return s
s = ""
s += zone(20, 40, 150, 130, "Интернет", "", "ok") + zone(190, 40, 430, 130, "Периметр", "· DMZ 192.0.2.0/27", "ok", "3") + zone(640, 40, 300, 130, "Другие площадки", "", "wa")
s += zone(250, 215, 460, 120, "Ядро", "· L3", "ok", "2")
s += zone(20, 380, 290, 260, "Серверы", "· 10.10.0.0/24", "wa", "46") + zone(330, 380, 300, 260, "Приложения", "· 10.10.4.0/24", "ba", "212") + zone(650, 380, 290, 260, "Виртуализация", "· 10.10.1.0/24", "ba", "130")
s += zone(20, 660, 450, 130, "Пользователи", "· 10.10.8.0/22", "ok", "688") + zone(490, 660, 450, 130, "Управление", "· 10.10.9.0/28", "ok", "8")
# связи между зонами
s += line(95, 110, 250, 110, True) + line(250, 110, 380, 110, True) + line(380, 160, 380, 255, True)
s += line(530, 110, 380, 110) + f'<path d="M620 275H790V160" stroke="#AEB7C4" stroke-width="1.3" stroke-dasharray="5 4" fill="none"/>' + T(700, 268, "WAN 10G · VPN", 9.5, 500, "#8792A2", "middle")
s += line(380, 330, 165, 380) + line(380, 330, 480, 380, True) + line(600, 330, 795, 380)
s += f'<path d="M380 335V355H320V660M600 335V355H640V660" stroke="#AEB7C4" stroke-width="1.3" fill="none"/>'
# устройства
s += tile(95, 110, "cloud", label="Интернет", sub="2 провайдера")
s += tile(250, 110, "gw", "ok", False, 40, "msk1-gw01", "шлюз") + tile(380, 110, "fw", "ok", False, 40, "msk1-fw01", "МЭ") + tile(530, 110, "srv", "ok", False, 40, "proxy-01", "192.0.2.10")
s += tile(720, 110, "cloud", label="ЦОД-2", sub="WAN 10G") + tile(860, 110, "cloud", "wa", label="Офис СПб", sub="VPN · задержка")
s += tile(380, 275, "sw", "ok", False, 40, "msk1-core-sw01") + tile(600, 275, "sw", "ok", False, 40, "msk1-core-sw02") + line(400, 275, 580, 275, False, "", "LACP 2×10G")
def grid(x0, y0, items, cols=5, dx=56, dy=70):
    s = ""
    for i, (k, lab, st, sel, cnt) in enumerate(items):
        s += tile(x0 + (i % cols) * dx, y0 + (i // cols) * dy, k, st, sel, 34, lab, "", cnt)
    return s
s += grid(55, 440, [("srv", "dc01", "ok", 0, None), ("srv", "dc02", "ok", 0, None), ("srv", "sql-21", "wa", 0, None), ("srv", "sql-22", "wa", 0, None), ("srv", "fs-07", "ok", 0, None),
                    ("srv", "print-01", "ok", 0, None), ("stor", "nas-01", "ok", 0, None), ("srv", "ещё", "ok", 0, "39")])
s += grid(370, 440, [("srv", "app-0412", "ba", 1, None), ("srv", "app-0413", "ba", 0, None), ("srv", "app-0417", "wa", 0, None), ("srv", "app-0418", "ok", 0, None), ("srv", "app-0419", "ok", 0, None),
                     ("srv", "app-0420", "ok", 0, None), ("srv", "bill-07", "ok", 0, None), ("srv", "ещё", "ok", 0, "205")])
s += grid(690, 440, [("hv", "esx01", "ba", 0, None), ("hv", "esx02", "ok", 0, None), ("hv", "esx03", "ok", 0, None), ("hv", "esx04", "ok", 0, None), ("stor", "СХД-1", "wa", 0, None),
                     ("stor", "СХД-2", "ok", 0, None), ("vm", "ВМ", "ba", 0, "120")])
s += grid(60, 720, [("arm", "АРМ", "ok", 0, "662"), ("prn", "принтеры", "ok", 0, "26"), ("unk", "неизвестно", "wa", 0, "3")], 6, 80)
s += grid(530, 720, [("srv", "ilo-01", "ok", 0, None), ("srv", "ilo-02", "ok", 0, None), ("ups", "ups-01", "ok", 0, None), ("ups", "pdu-01", "ok", 0, None), ("sw", "acc-01…06", "ok", 0, None)], 6, 80)
s += legend(818)
v.page("27z-1-zony.html", "L3", s, panel("msk1-app-0412", '<span class="tag m">авария</span>', [("Тип", "сервер · ВМ VMware"), ("Зона", "Приложения · 10.10.4.0/24"), ("IP", "10.10.4.12"), ("Порт", "msk1-acc-03 · Gi0/0/12"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")]))

# ---------- Z2. Классическая схема: крупные значки без плашек, прямые линии, подписи каналов ----------
def dev(cx, cy, kind, label, sub="", st="ok", sel=False, sc=1.55, count=None):
    s = ""
    if sel:
        s += f'<circle cx="{cx}" cy="{cy}" r="30" fill="#E6F1F8"/>'
    s += glyph(cx, cy, kind, sc, "#D6157A" if kind == "unk" else BLUE, "#F2F8FC" if kind != "cloud" else "#F2F8FC", 1.6)
    if kind != "cloud":
        s += f'<circle cx="{cx+16*sc/1.55+4}" cy="{cy-16*sc/1.55}" r="4.5" fill="{COL[st]}" stroke="#fff" stroke-width="1.6"/>'
    if count:
        w = len(count) * 6.4 + 10
        s += f'<rect x="{cx+8}" y="{cy+10}" width="{w}" height="15" rx="7.5" fill="{INK}"/>' + T(cx + 8 + w / 2, cy + 21, count, 9.5, 600, "#fff", "middle")
    s += T(cx, cy + 34, label, 11, 600, "#141B26", "middle")
    if sub:
        s += T(cx, cy + 47, sub, 9.5, 400, "#8792A2", "middle")
    return s
s = T(20, 28, "ЦОД-1 · Москва", 14, 700) + T(140, 28, "4 812 хостов · коллектор col-msk1-01", 11.5, 400, "#8792A2")
P = {"inet": (80, 110), "gw": (230, 110), "fw": (380, 110), "c1": (380, 250), "c2": (580, 250), "w1": (800, 110), "w2": (860, 250)}
acc = {"a1": 110, "a2": 250, "a3": 390, "a4": 560, "a5": 710, "a6": 860}
s += line(*P["inet"], *P["gw"], True, "", "1 Гбит/с") + line(*P["gw"], *P["fw"], True) + line(380, 160, 380, 228, True, "", "10G")
s += line(*P["c1"], *P["c2"], False, "", "LACP 2×10G") + line(*P["c2"], *P["w1"], False, "5 4", "WAN 10G") + line(*P["c2"], *P["w2"], False, "5 4", "VPN")
for k, x in acc.items():
    src = P["c1"] if x < 470 else P["c2"]
    s += line(src[0], src[1] + 56, x, 378, k == "a3")
ends = [("a1", [("srv", "Серверы", "46", "wa"), ("stor", "NAS", "1", "ok")]), ("a2", [("ups", "Управление", "8", "ok")]), ("a3", [("srv", "app-prod", "212", "ba")]),
        ("a4", [("hv", "Гипервизоры", "4", "ok"), ("stor", "СХД", "2", "wa")]), ("a5", [("arm", "АРМ", "662", "ok"), ("prn", "Принтеры", "26", "ok")]), ("a6", [("vm", "VDI", "454", "ok")])]
for k, items in ends:
    x = acc[k]
    n = len(items)
    for j, (kind, lab, c, st) in enumerate(items):
        ex = x + (j - (n - 1) / 2) * 70
        s += line(x, 452, ex, 523, k == "a3")
for k, items in ends:
    x = acc[k]
    n = len(items)
    for j, (kind, lab, c, st) in enumerate(items):
        ex = x + (j - (n - 1) / 2) * 70
        s += dev(ex, 545, kind, lab, "", st, False, 1.25, c)
hosts = [("app-0412", "ba", True), ("app-0413", "ba", False), ("app-0417", "wa", False), ("app-0418", "ok", False), ("app-0419", "ok", False)]
for i, (h, st, sel) in enumerate(hosts):
    hx = 230 + i * 80
    s += line(390, 590, hx, 668, sel)
for i, (h, st, sel) in enumerate(hosts):
    s += dev(230 + i * 80, 690, "srv", h, "10.10.4." + str([12, 13, 17, 18, 19][i]), st, sel, 1.1)
s += T(650, 694, "ещё 207 →", 11, 500, BLUE)
s += dev(*P["inet"], "cloud", "Интернет", "2 провайдера", "ok", False, 1.7) + dev(*P["gw"], "gw", "msk1-gw01", "шлюз · 10.10.0.1") + dev(*P["fw"], "fw", "msk1-fw01", "МЭ")
s += dev(*P["c1"], "sw", "msk1-core-sw01", "ядро") + dev(*P["c2"], "sw", "msk1-core-sw02", "ядро") + dev(*P["w1"], "cloud", "ЦОД-2", "", "ok", False, 1.5) + dev(*P["w2"], "cloud", "Офис СПб", "", "wa", False, 1.5)
for k, x in acc.items():
    s += dev(x, 400, "sw", f"msk1-acc-0{k[1]}", "доступ", "ba" if k == "a3" else "ok", False, 1.3)
s += legend(812)
v.page("27z-2-klassika.html", "L3", s, panel("msk1-app-0412", '<span class="tag m">авария</span>', [("Тип", "сервер · ВМ VMware"), ("IP", "10.10.4.12"), ("Порт", "msk1-acc-03 · Gi0/0/12 · 1 Гбит/с"), ("Путь", "msk1-gw01 › msk1-fw01 › msk1-core-sw01 › msk1-acc-03"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")]))

# ---------- Z3. Подсети карточками, хосты сеткой значков ----------
random.seed(3)
s = ""
chain = [(60, "cloud", "Интернет"), (160, "gw", "msk1-gw01"), (260, "fw", "msk1-fw01"), (370, "sw", "core-sw01"), (470, "sw", "core-sw02")]
for i in range(len(chain) - 1):
    s += line(chain[i][0] + 18, 60, chain[i + 1][0] - 18, 60, True)
for x, k, lab in chain:
    s += tile(x, 60, k, "ok", False, 36, lab)
s += T(560, 56, "→ ЦОД-2 (WAN 10G) · Офис СПб (VPN)", 11, 500, "#8792A2")
s += f'<path d="M470 96V122M20 122H940" stroke="#AEB7C4" stroke-width="2" fill="none"/>'
cards = [("Серверы", "10.10.0.0/24", "acc-01", "wa", 46, ["srv"] * 6 + ["stor"]),
         ("app-prod", "10.10.4.0/24", "acc-03", "ba", 212, ["srv"]),
         ("Виртуализация", "10.10.1.0/24", "acc-04", "ba", 130, ["hv"] * 4 + ["stor"] * 2 + ["vm"] * 30),
         ("Пользователи", "10.10.8.0/22", "acc-05", "ok", 688, ["arm"] * 10 + ["prn"]),
         ("Управление", "10.10.9.0/28", "acc-02", "ok", 8, ["srv", "srv", "ups", "ups", "sw", "sw", "sw", "sw"]),
         ("VDI", "10.10.12.0/23", "acc-06", "ok", 454, ["vm"])]
for ci, (name, net, sw, st, cnt, kinds) in enumerate(cards):
    x = 20 + (ci % 3) * 310
    y = 140 + (ci // 3) * 335
    if ci < 3:
        s += f'<path d="M{x+145} 122V{y}" stroke="{BLUE if name == "app-prod" else "#AEB7C4"}" stroke-width="{2 if name == "app-prod" else 1.4}" fill="none"/>'
    else:
        s += f'<path d="M{x+145} {y-14}V{y}" stroke="#AEB7C4" stroke-width="1.4" fill="none"/>'
    if ci == 3:
        s += f'<path d="M940 122V461H20" stroke="#AEB7C4" stroke-width="2" fill="none"/>'
    s += f'<rect x="{x}" y="{y}" width="290" height="315" rx="10" fill="#fff" stroke="{"#1E7BB0" if name == "app-prod" else "#E3E7EE"}" stroke-width="{1.6 if name == "app-prod" else 1}"/>'
    s += f'<rect x="{x}" y="{y}" width="290" height="5" rx="2.5" fill="{COL[st]}"/>'
    s += T(x + 14, y + 28, name, 13, 700) + T(x + 276, y + 28, str(cnt), 12, 600, "#4A5566", "end")
    s += T(x + 14, y + 45, f"{net} · через msk1-{sw}", 10.5, 400, "#8792A2")
    shown = min(cnt, 39)
    for i in range(shown + (1 if cnt > 39 else 0)):
        tx = x + 28 + (i % 8) * 33
        ty = y + 78 + (i // 8) * 46
        if i == shown:
            s += f'<rect x="{tx-14}" y="{ty-14}" width="28" height="28" rx="7" fill="#F3F5F9"/>' + T(tx, ty + 4, f"+{cnt-shown}", 9.5, 600, "#4A5566", "middle")
            continue
        k = kinds[i] if i < len(kinds) else kinds[-1]
        r = random.random()
        hst = "ba" if (st == "ba" and i < 2) else ("wa" if r < .06 or (st == "wa" and i in (2, 3)) else "ok")
        sel = name == "app-prod" and i == 0
        s += tile(tx, ty, k, hst, sel, 28)
        if i < 8 and name in ("app-prod", "Серверы", "Управление"):
            lab = {"app-prod": ["0412", "0413", "0417", "0418", "0419", "0420", "0421", "0424"], "Серверы": ["dc01", "dc02", "sql21", "sql22", "fs07", "prn01", "nas01", "dc03"], "Управление": ["ilo01", "ilo02", "ups01", "pdu01", "acc01", "acc02", "acc05", "acc06"]}[name][i]
            s += T(tx, ty + 25, lab, 8.5, 500, "#4A5566", "middle")
s += legend(818)
v.page("27z-3-setka-hostov.html", "L3", s, panel("msk1-app-0412", '<span class="tag m">авария</span>', [("Тип", "сервер · ВМ VMware"), ("Подсеть", "app-prod · 10.10.4.0/24"), ("IP", "10.10.4.12"), ("Порт", "msk1-acc-03 · Gi0/0/12"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")]))
