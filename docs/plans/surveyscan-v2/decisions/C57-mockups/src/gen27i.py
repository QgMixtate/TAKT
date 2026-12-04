# Схема сети «Уровни» со значками устройств — 2 варианта (чат 3b, 04.12). Запуск: python3 gen27i.py && node shot.js 27i-*.html
import pathlib, importlib.util, builtins
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("v", D / "gen27v.py"); v = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(v); builtins.print = _p
for f in D.glob("27v-*.html"):
    f.unlink()
COL, T, panel = v.COL, v.T, v.panel
INK = "#1F2E48"

ICON = {  # пути 24×24 вокруг (0,0)
 "cloud": '<path d="M-9 6H8a5 5 0 0 0 0-10a7 7 0 0 0-13-2a5 5 0 0 0-4 12z"/>',
 "gw": '<circle r="10"/><path d="M-6 0H6M3-3L6 0L3 3M0-6V6M-3 3L0 6L3 3M-3-3L0-6L3-3"/>',
 "fw": '<rect x="-11" y="-9" width="22" height="18" rx="2"/><path d="M-11-3H11M-11 3H11M-4-9V-3M5-3V3M-4 3V9"/>',
 "sw": '<rect x="-12" y="-4" width="24" height="11" rx="2"/><path d="M-8 3h2M-4 3h2M0 3h2M4 3h2M-7-10H7M4-12L7-10L4-8M7-7H-7"/>',
 "srv": '<rect x="-8" y="-11" width="16" height="22" rx="2"/><path d="M-8-4H8M-8 3H8"/><circle cx="-4" cy="-7.5" r=".9"/><circle cx="-4" cy="-.5" r=".9"/><circle cx="-4" cy="6.5" r=".9"/>',
 "hv": '<rect x="-11" y="-11" width="22" height="22" rx="2"/><rect x="-7" y="-7" width="6" height="6"/><rect x="1" y="-7" width="6" height="6"/><rect x="-7" y="1" width="6" height="6"/><rect x="1" y="1" width="6" height="6"/>',
 "vm": '<rect x="-10" y="-8" width="20" height="16" rx="2" stroke-dasharray="3 2"/><path d="M-5 0h10"/>',
 "arm": '<rect x="-11" y="-10" width="22" height="15" rx="2"/><path d="M-5 10H5M0 5V10"/>',
 "stor": '<ellipse cx="0" cy="-7" rx="10" ry="3.5"/><path d="M-10-7V7a10 3.5 0 0 0 20 0V-7M-10 0a10 3.5 0 0 0 20 0"/>',
 "ups": '<rect x="-7" y="-11" width="14" height="22" rx="2"/><path d="M1-6L-3 1H1L-1 6"/>',
 "prn": '<rect x="-10" y="-3" width="20" height="10" rx="1.5"/><path d="M-6-3V-10H6V-3M-6 7V10H6V7"/>',
 "unk": '<circle r="10" stroke-dasharray="3 2"/>',
}

def node(cx, cy, kind, label, sub="", st="ok", sel=False, count=None, on_path=False):
    s = ""
    if sel:
        s += f'<rect x="{cx-27}" y="{cy-27}" width="54" height="54" rx="14" fill="#E6F1F8"/>'
    s += f'<rect x="{cx-22}" y="{cy-22}" width="44" height="44" rx="11" fill="#fff" stroke="{"#1E7BB0" if sel or on_path else "#D5DCE6"}" stroke-width="{2 if sel else 1.3}"/>'
    s += f'<g transform="translate({cx},{cy})" fill="none" stroke="{"#D6157A" if kind == "unk" else INK}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">{ICON[kind]}</g>'
    if kind == "unk":
        s += T(cx, cy + 4, "?", 12, 700, "#D6157A", "middle")
    if kind != "cloud":
        s += f'<circle cx="{cx+19}" cy="{cy-19}" r="5" fill="{COL[st]}" stroke="#fff" stroke-width="2"/>'
    if count:
        w = len(count) * 6.6 + 12
        s += f'<rect x="{cx+8}" y="{cy+11}" width="{w}" height="17" rx="8.5" fill="{INK}"/>' + T(cx + 8 + w / 2, cy + 23.5, count, 10.5, 600, "#fff", "middle")
    s += T(cx, cy + 40, label, 11.5, 600, "#141B26", "middle")
    if sub:
        s += T(cx, cy + 54, sub, 10.5, 400, "#8792A2", "middle")
    return s

def ortho(x1, y1, x2, y2, hl=False, ym=None, dash=""):
    ym = ym if ym is not None else (y1 + y2) / 2
    c = "#1E7BB0" if hl else "#C3CBD6"
    if abs(x1 - x2) < 1:
        d = f"M{x1} {y1}V{y2}"
    else:
        r = min(10, abs(x2 - x1) / 2)
        sx = 1 if x2 > x1 else -1
        d = f"M{x1} {y1}V{ym-r}Q{x1} {ym} {x1+sx*r} {ym}H{x2-sx*r}Q{x2} {ym} {x2} {ym+r}V{y2}"
    return f'<path d="{d}" fill="none" stroke="{c}" stroke-width="{2 if hl else 1.4}" {f"stroke-dasharray=\'{dash}\'" if dash else ""}/>'

def curve(x1, y1, x2, y2, hl=False, dash=""):
    m = (x1 + x2) / 2
    return f'<path d="M{x1} {y1}C{m} {y1} {m} {y2} {x2} {y2}" fill="none" stroke="{"#1E7BB0" if hl else "#C3CBD6"}" stroke-width="{2 if hl else 1.4}" {f"stroke-dasharray=\'{dash}\'" if dash else ""}/>'

LEG = [("srv", "сервер"), ("hv", "гипервизор"), ("vm", "ВМ"), ("arm", "АРМ"), ("sw", "коммутатор"), ("gw", "шлюз"), ("fw", "МЭ"), ("stor", "СХД"), ("ups", "ИБП"), ("prn", "принтер"), ("unk", "неизвестно")]
def legend(y):
    s, x = "", 20
    for k, t in LEG:
        s += f'<g transform="translate({x+8},{y}) scale(.6)" fill="none" stroke="{INK}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">{ICON[k]}</g>' + T(x + 20, y + 4, t, 10.5, 400, "#4A5566")
        x += 30 + len(t) * 6.4 + 14
    return s

# ---------- A. сверху вниз, ортогональные линии со скруглением ----------
s = T(20, 28, "ЦОД-1 · Москва", 14, 700) + T(140, 28, "4 812 хостов · коллектор col-msk1-01", 11.5, 400, "#8792A2")
Y0, Y1, Y2, Y3, Y4, Y5 = 75, 195, 315, 435, 560, 700
s += f'<path d="M262 {Y0}H338M382 {Y0}H458" stroke="#1E7BB0" stroke-width="2" fill="none"/>'
s += ortho(480, Y0 + 62, 380, Y1 - 22, True) + ortho(480, Y0 + 62, 580, Y1 - 22)
s += f'<path d="M402 {Y1}H558" stroke="#C3CBD6" stroke-width="3" fill="none"/>'
s += f'<path d="M602 {Y1}H690Q700 {Y1} 700 {Y1-10}V{Y0+10}Q700 {Y0} 710 {Y0}H758M700 {Y0+30}Q700 {Y0} 710 {Y0}" stroke="#1E7BB0" stroke-width="1.4" stroke-dasharray="5 4" fill="none"/><path d="M700 {Y0+10}Q700 {Y0} 690 {Y0}" fill="none"/>'
s += f'<path d="M700 {Y0+5}V{Y0}Q700 {Y0} 710 {Y0}H858" stroke="#1E7BB0" stroke-width="1.4" stroke-dasharray="5 4" fill="none"/>'
s += node(240, Y0, "cloud", "Интернет") + node(360, Y0, "gw", "msk1-gw01", "шлюз", "ok", False, None, True) + node(480, Y0, "fw", "msk1-fw01", "межсетевой экран", "ok", False, None, True)
s += node(780, Y0, "cloud", "ЦОД-2", "WAN 10G") + node(880, Y0, "cloud", "Офис СПб", "VPN")
s += node(380, Y1, "sw", "msk1-core-sw01", "ядро", "ok", False, None, True) + node(580, Y1, "sw", "msk1-core-sw02", "ядро")
dist = [(200, "dist-a", "ok"), (480, "dist-b", "wa"), (760, "dist-c", "ok")]
for x, n, st in dist:
    s += ortho(380, Y1 + 62, x, Y2 - 22, n == "dist-b", Y1 + 80) + ortho(580, Y1 + 62, x, Y2 - 22, False, Y1 + 86)
    s += node(x, Y2, "sw", f"msk1-{n}", "распределение", st, False, None, n == "dist-b")
acc = [(110, 200, "acc-01", "ok", "srv", "Серверы", "46", "wa", "10.10.0.0/24"), (290, 200, "acc-02", "ok", "ups", "Управление", "8", "ok", "10.10.9.0/28"),
       (420, 480, "acc-03", "ba", "srv", "app-prod", "212", "ba", "10.10.4.0/24"), (540, 480, "acc-04", "ok", "hv", "Гипервизоры", "4", "ok", "10.10.1.0/24"),
       (670, 760, "acc-05", "ok", "arm", "АРМ", "662", "ok", "10.10.8.0/22"), (850, 760, "acc-06", "ok", "vm", "VDI", "454", "ok", "10.10.12.0/23")]
for x, px, n, st, k, g, c, gst, net in acc:
    hl = n == "acc-03"
    s += ortho(px, Y2 + 62, x, Y3 - 22, hl, Y2 + 82) + ortho(x, Y3 + 62, x, Y4 - 22, hl)
    s += node(x, Y3, "sw", f"msk1-{n}", "доступ", st, False, None, hl)
    s += node(x, Y4, k, g, net, gst, False, c, hl)
hosts = [("srv", "msk1-app-0412", "ba", True), ("srv", "msk1-app-0413", "ba", False), ("srv", "msk1-app-0417", "wa", False), ("srv", "msk1-app-0418", "ok", False), ("srv", "msk1-app-0419", "ok", False)]
hx0 = 200
for i, (k, h, st, sel) in enumerate(hosts):
    x = hx0 + i * 120
    s += ortho(420, Y4 + 62, x, Y5 - 22, sel, Y4 + 82)
for i, (k, h, st, sel) in enumerate(hosts):
    s += node(hx0 + i * 120, Y5, k, h, "", st, sel)
s += T(hx0 + 4 * 120 + 50, Y5 + 4, "ещё 207 →", 11.5, 500, "#1E7BB0")
s += legend(812)
v.page("27i-a-uroven-sverhu.html", "L3", s, panel("msk1-app-0412", '<span class="tag m">авария</span>', [("Тип", "сервер · ВМ VMware"), ("IP", "10.10.4.12"), ("Порт", "msk1-acc-03 · Gi0/0/12"), ("Путь", "Интернет › msk1-gw01 › msk1-fw01 › msk1-core-sw01 › msk1-dist-b › msk1-acc-03"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")]))

# ---------- B. слева направо, плавные линии ----------
s = T(20, 28, "ЦОД-1 · Москва", 14, 700) + T(140, 28, "4 812 хостов · коллектор col-msk1-01", 11.5, 400, "#8792A2")
cy = 410
pos = {"inet": (50, cy), "gw": (150, cy), "fw": (250, cy), "c1": (370, cy - 80), "c2": (370, cy + 80),
       "da": (510, 175), "db": (510, cy), "dc": (510, 645), "w1": (250, 150), "w2": (250, 670)}
def P(k): return pos[k]
s += curve(72, cy, 128, cy, True) + curve(172, cy, 228, cy, True)
s += curve(272, cy, 348, cy - 80, True) + curve(272, cy, 348, cy + 80)
s += f'<path d="M370 {cy-58}V{cy+58}" stroke="#C3CBD6" stroke-width="3" fill="none"/>'
s += curve(370, cy - 102, 272, 150, False, "5 4") + curve(370, cy + 102, 272, 670, False, "5 4")
for k in ["da", "db", "dc"]:
    x, y = P(k)
    s += curve(392, cy - 80, x - 22, y, k == "db") + curve(392, cy + 80, x - 22, y)
accB = [("da", 110, "acc-01", "ok", "srv", "Серверы", "46", "wa", "10.10.0.0/24"), ("da", 240, "acc-02", "ok", "ups", "Управление", "8", "ok", "10.10.9.0/28"),
        ("db", 345, "acc-03", "ba", "srv", "app-prod", "212", "ba", "10.10.4.0/24"), ("db", 475, "acc-04", "ok", "hv", "Гипервизоры", "4", "ok", "10.10.1.0/24"),
        ("dc", 580, "acc-05", "ok", "arm", "АРМ", "662", "ok", "10.10.8.0/22"), ("dc", 710, "acc-06", "ok", "vm", "VDI", "454", "ok", "10.10.12.0/23")]
for d, y, n, st, k, g, c, gst, net in accB:
    hl = n == "acc-03"
    s += curve(P(d)[0] + 22, P(d)[1], 638, y, hl) + curve(682, y, 798, y, hl)
s += node(*P("inet"), "cloud", "Интернет") + node(*P("gw"), "gw", "msk1-gw01", "шлюз", "ok", False, None, True) + node(*P("fw"), "fw", "msk1-fw01", "МЭ", "ok", False, None, True)
s += node(*P("c1"), "sw", "msk1-core-sw01", "ядро", "ok", False, None, True) + node(*P("c2"), "sw", "msk1-core-sw02", "ядро")
s += node(*P("w1"), "cloud", "ЦОД-2", "WAN 10G") + node(*P("w2"), "cloud", "Офис СПб", "VPN")
for k, n, st in [("da", "dist-a", "ok"), ("db", "dist-b", "wa"), ("dc", "dist-c", "ok")]:
    s += node(*P(k), "sw", f"msk1-{n}", "распределение", st, False, None, k == "db")
for d, y, n, st, k, g, c, gst, net in accB:
    hl = n == "acc-03"
    s += node(660, y, "sw", f"msk1-{n}", "доступ", st, hl, None, hl)
    s += node(820, y, k, g, net, gst, False, c, hl)
s += f'<path d="M842 345H870" stroke="#1E7BB0" stroke-width="2" fill="none"/>'
s += f'<rect x="872" y="300" width="84" height="92" rx="8" fill="#fff" stroke="#D5DCE6"/>'
for i, (h, st) in enumerate([("app-0412", "ba"), ("app-0413", "ba"), ("app-0417", "wa"), ("ещё 209", "ok")]):
    s += f'<circle cx="884" cy="{318+i*20}" r="3.5" fill="{COL[st]}"/>' + T(892, 322 + i * 20, h, 10.5, 600 if i == 0 else 400)
s += legend(812)
v.page("27i-b-uroven-sleva.html", "L3", s, panel("msk1-acc-03", '<span class="tag m">авария</span>', [("Тип", "коммутатор доступа · Huawei S5735"), ("Вверх", "msk1-dist-b · порт 24"), ("Подсеть", "10.10.4.0/24 · app-prod"), ("Хостов", "212 · 2 авария, 1 предупреждение")],
     [("<span class='dot ba'></span>msk1-app-0412", "CPU 97 %"), ("<span class='dot ba'></span>msk1-app-0413", "CPU 95 %"), ("<span class='dot wa'></span>msk1-app-0417", "версия 1С")], "Требуют внимания · 3"))
