# Схема сети «Классическая» — ещё 2 варианта (чат 3b, 04.12). Запуск: python3 gen27k.py && node shot.js 27k-*.html
import pathlib, importlib.util, builtins
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("z", D / "gen27z.py"); Z = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(Z); builtins.print = _p
for f in D.glob("27z-*.html"):
    f.unlink()
v, dev, line, legend, T, panel = Z.v, Z.dev, Z.line, Z.legend, Z.T, Z.panel
SEL = panel("msk1-app-0412", '<span class="tag m">авария</span>', [("Тип", "сервер · ВМ VMware"), ("IP", "10.10.4.12"), ("Порт", "msk1-acc-03 · Gi0/0/12 · 1 Гбит/с"), ("Путь", "msk1-gw01 › msk1-fw01 › msk1-core-sw01 › msk1-acc-03"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")])
HEAD = T(20, 28, "ЦОД-1 · Москва", 14, 700) + T(140, 28, "4 812 хостов · коллектор col-msk1-01", 11.5, 400, "#8792A2")

# ---------- 7a. Слева направо ----------
s = HEAD
s += line(70, 380, 170, 380, True, "", "1 Гбит/с") + line(170, 380, 270, 380, True) + line(270, 380, 370, 300, True, "", "10G") + line(270, 380, 370, 460)
s += line(370, 300, 370, 460, False, "", "LACP")
s += line(370, 460, 270, 610, False, "5 4", "WAN 10G") + line(370, 300, 270, 150, False, "5 4", "VPN")
acc = [(100, "a1"), (225, "a2"), (350, "a3"), (475, "a4"), (600, "a5"), (725, "a6")]
for y, k in acc:
    src = (370, 300) if y < 400 else (370, 460)
    s += line(src[0] + 22, src[1], 538, y, k == "a3")
ends = {"a1": [("srv", "Серверы", "46", "wa"), ("stor", "NAS", "1", "ok")], "a2": [("ups", "Управление", "8", "ok")], "a3": [("srv", "app-prod", "212", "ba")],
        "a4": [("hv", "Гипервизоры", "4", "ok"), ("stor", "СХД", "2", "wa")], "a5": [("arm", "АРМ", "662", "ok"), ("prn", "Принтеры", "26", "ok")], "a6": [("vm", "VDI", "454", "ok")]}
for y, k in acc:
    for j, it in enumerate(ends[k]):
        s += line(582, y, 670 + j * 100, y, k == "a3" and j == 0)
hosts = [("app-0412", "ba", True), ("app-0413", "ba", False), ("app-0417", "wa", False), ("app-0418", "ok", False)]
for i, (h, st, sel) in enumerate(hosts):
    s += line(692, 350, 860, 260 + i * 60, sel)
s += dev(50, 380, "cloud", "Интернет", "2 провайдера", "ok", False, 1.5) + dev(170, 380, "gw", "msk1-gw01", "шлюз") + dev(270, 380, "fw", "msk1-fw01", "МЭ")
s += dev(370, 300, "sw", "msk1-core-sw01", "ядро") + dev(370, 460, "sw", "msk1-core-sw02", "ядро")
s += dev(250, 150, "cloud", "Офис СПб", "", "wa", False, 1.4) + dev(250, 610, "cloud", "ЦОД-2", "", "ok", False, 1.4)
for y, k in acc:
    s += dev(560, y, "sw", f"msk1-acc-0{k[1]}", "доступ", "ba" if k == "a3" else "ok", False, 1.2)
    for j, (kind, lab, c, st) in enumerate(ends[k]):
        if k == "a3":
            s += dev(670, y, kind, lab, "10.10.4.0/24", st, False, 1.2, c)
        else:
            s += dev(670 + j * 100, y, kind, lab, "", st, False, 1.2, c)
for i, (h, st, sel) in enumerate(hosts):
    s += dev(880, 260 + i * 60 - 8, "srv", h, "", st, sel, .9)
s += T(880, 520, "ещё 208 →", 11, 500, "#1E7BB0", "middle")
s += legend(818)
v.page("27k-a-klassika-sleva.html", "L3", s, SEL)

# ---------- 7b. С уровнем распределения и рамками подсетей ----------
s = HEAD
P = {"inet": (90, 95), "gw": (230, 95), "fw": (370, 95), "c1": (370, 215), "c2": (590, 215), "w1": (800, 95), "w2": (880, 215)}
s += line(*P["inet"], *P["gw"], True, "", "1 Гбит/с") + line(*P["gw"], *P["fw"], True) + line(370, 140, 370, 193, True, "", "10G")
s += line(392, 215, 568, 215, False, "", "LACP 2×10G") + line(612, 205, 780, 110, False, "5 4", "WAN 10G") + line(612, 215, 858, 215, False, "5 4", "VPN")
dist = [(200, "dist-a", "ok"), (480, "dist-b", "wa"), (760, "dist-c", "ok")]
for x, n, st in dist:
    s += line(370, 262, x, 318, n == "dist-b") + line(590, 262, x, 318)
groups = [(200, [("a1", 130, "srv", "Серверы", "46", "wa", "10.10.0.0/24"), ("a2", 270, "ups", "Управление", "8", "ok", "10.10.9.0/28")]),
          (480, [("a3", 410, "srv", "app-prod", "212", "ba", "10.10.4.0/24"), ("a4", 550, "hv", "Гипервизоры", "4", "ok", "10.10.1.0/24")]),
          (760, [("a5", 690, "arm", "АРМ", "662", "ok", "10.10.8.0/22"), ("a6", 830, "vm", "VDI", "454", "ok", "10.10.12.0/23")])]
for dx, items in groups:
    for k, x, kind, lab, c, st, net in items:
        s += line(dx, 385, x, 448, k == "a3") + line(x, 495, x, 560, k == "a3")
        col = {"ok": "#D5DCE6", "wa": "#E9C94A", "ba": "#E58BB6"}[st]
        s += f'<rect x="{x-62}" y="528" width="124" height="96" rx="10" fill="#fff" stroke="{col}" stroke-dasharray="4 3"/>'
hosts = [("app-0412", "ba", True), ("app-0413", "ba", False), ("app-0417", "wa", False), ("app-0418", "ok", False), ("app-0419", "ok", False)]
for i, (h, st, sel) in enumerate(hosts):
    s += line(410, 605, 210 + i * 100, 700, sel)
s += dev(*P["inet"], "cloud", "Интернет", "2 провайдера", "ok", False, 1.6) + dev(*P["gw"], "gw", "msk1-gw01", "шлюз") + dev(*P["fw"], "fw", "msk1-fw01", "МЭ")
s += dev(*P["c1"], "sw", "msk1-core-sw01", "ядро") + dev(*P["c2"], "sw", "msk1-core-sw02", "ядро")
s += dev(*P["w1"], "cloud", "ЦОД-2", "", "ok", False, 1.4) + dev(*P["w2"], "cloud", "Офис СПб", "", "wa", False, 1.4)
for x, n, st in dist:
    s += dev(x, 340, "sw", f"msk1-{n}", "распределение", st, False, 1.3)
for dx, items in groups:
    for k, x, kind, lab, c, st, net in items:
        s += dev(x, 470, "sw", f"msk1-acc-0{k[1]}", "", "ba" if k == "a3" else "ok", False, 1.1)
        s += dev(x, 570, kind, lab, net, st, False, 1.2, c)
for i, (h, st, sel) in enumerate(hosts):
    s += dev(210 + i * 100, 720, "srv", h, "10.10.4." + str([12, 13, 17, 18, 19][i]), st, sel, 1.0)
s += T(730, 724, "ещё 207 →", 11, 500, "#1E7BB0")
s += legend(818)
v.page("27k-b-klassika-raspredelenie.html", "L3", s, SEL)
