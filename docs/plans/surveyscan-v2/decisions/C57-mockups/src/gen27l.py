# Схема сети «Классическая» без пересечений, со стрелками направления и окнами каналов при наведении (чат 3b, 04.12).
# Запуск: python3 gen27l.py && node shot27l.js
import pathlib, importlib.util, builtins, json
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("z", D / "gen27z.py"); Z = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(Z); builtins.print = _p
for f in list(D.glob("27z-*.html")) + list(D.glob("27i-*.html")):
    f.unlink()
v, dev, legend, T, panel = Z.v, Z.dev, Z.legend, Z.T, Z.panel
BLUE = "#1E7BB0"

LINKS = []
def link(d, kind, tip, speed="1G", hl=False, both=True, lab="", lab_at=None, arrows=True):
    """kind: lan | wan | inet. both=False — трафик в одну сторону (по направлению пути)."""
    LINKS.append(dict(d=d, kind=kind, tip=tip, speed=speed, hl=hl, both=both, lab=lab, lab_at=lab_at, arrows=arrows))

def tip(title, rows):
    return {"t": title, "r": rows}

# --- узлы ---
N = {"inet": (90, 90), "gw": (240, 90), "fw": (390, 90), "c1": (390, 225), "c2": (590, 225), "d2": (830, 150), "spb": (830, 290)}
acc = [(110, "a1", "ok", "srv", "Серверы", "46", "wa", "10.10.0.0/24"), (250, "a2", "ok", "ups", "Управление", "8", "ok", "10.10.9.0/28"),
       (390, "a3", "ba", "srv", "app-prod", "212", "ba", "10.10.4.0/24"), (590, "a4", "ok", "hv", "Гипервизоры", "4", "ok", "10.10.1.0/24"),
       (730, "a5", "ok", "arm", "АРМ", "662", "ok", "10.10.8.0/22"), (870, "a6", "ok", "vm", "VDI", "454", "ok", "10.10.12.0/23")]
YA, YS, YH = 400, 545, 705

# --- каналы ---
link("M112 90H218", "inet", tip("Интернет ↔ msk1-gw01", [("Провайдер", "Ростелеком · 1 Гбит/с"), ("Порт", "msk1-gw01 Gi0/0 · внешний"), ("Загрузка", "62 % · ↓ 540 / ↑ 80 Мбит/с"), ("Обмен", "в обе стороны · NAT"), ("Чаще всего", "HTTPS 71 %, DNS 6 %, SMTP 4 %")]), "1G", True, True, "1 Гбит/с", (165, 80))
link("M262 90H368", "lan", tip("msk1-gw01 ↔ msk1-fw01", [("Порты", "Gi0/1 ↔ eth1"), ("Скорость", "1 Гбит/с"), ("Загрузка", "58 %"), ("Обмен", "в обе стороны")]), "1G", True)
link("M390 148V198", "lan", tip("msk1-fw01 ↔ msk1-core-sw01", [("Порты", "eth2 ↔ Te1/0/1"), ("Скорость", "10 Гбит/с"), ("Загрузка", "18 %"), ("Обмен", "в обе стороны"), ("Видно по", "LLDP · таблица MAC")]), "10G", True, True, "10G", (412, 172))
link("M415 225H565", "lan", tip("msk1-core-sw01 ↔ msk1-core-sw02", [("Порты", "Te1/0/47–48 ↔ Te1/0/47–48"), ("Скорость", "LACP 2 × 10 Гбит/с"), ("Загрузка", "9 %"), ("Обмен", "в обе стороны")]), "20G", False, True, "LACP 2×10G", (490, 215))
link("M615 218H700V150H805", "wan", tip("ЦОД-1 → ЦОД-2", [("Канал", "WAN 10 Гбит/с · L2VPN"), ("Порты", "core-sw02 Te1/0/40 → msk2-core Te1/0/40"), ("Загрузка", "41 % · 4,1 Гбит/с"), ("Обмен", "в основном в одну сторону: репликация СХД 3,4 Гбит/с → ЦОД-2"), ("Задержка", "1,2 мс")]), "10G", False, False, "WAN 10G", (752, 142))
link("M615 232H730V290H805", "wan", tip("ЦОД-1 ↔ Офис СПб", [("Канал", "VPN IPsec поверх Интернета · 200 Мбит/с"), ("Загрузка", "87 % · близко к пределу"), ("Обмен", "в обе стороны · ↓ 120 / ↑ 54 Мбит/с"), ("Задержка", "18 мс · потери 0,4 %"), ("Чаще всего", "1С (1541) 48 %, SMB 22 %, RDP 11 %")]), "200M", False, True, "VPN", (768, 282))
# ядро → доступ: шины без пересечений (sw01 — левая тройка, sw02 — правая)
for x, k, *_ in acc:
    by = 330 if x < 500 else 350
    hl = k == "a3"
    d = f"M{src[0] if isinstance(src, tuple) else src} 250V{by}H{x}V{YA-25}" if False else None
    sx = 390 if x < 500 else 590
    d = f"M{sx} 282V{by}" + (f"H{x}" if x != sx else "") + f"V{YA-25}"
    port = {"a1": "Te1/0/5", "a2": "Te1/0/6", "a3": "Te1/0/7", "a4": "Te1/0/5", "a5": "Te1/0/6", "a6": "Te1/0/7"}[k]
    load = {"a1": "12 %", "a2": "1 %", "a3": "34 % · ↓ 2,1 / ↑ 1,3 Гбит/с", "a4": "47 %", "a5": "28 %", "a6": "52 %"}[k]
    link(d, "lan", tip(f"{'msk1-core-sw01' if sx == 390 else 'msk1-core-sw02'} ↔ msk1-acc-0{k[1]}", [("Порты", f"{port} ↔ Te0/0/49 (аплинк)"), ("Скорость", "10 Гбит/с"), ("Загрузка", load), ("VLAN", "trunk · 104, 106" if k == "a3" else "trunk"), ("Обмен", "в обе стороны")]), "10G", hl, True, "", None, False)
for x, k, st, kind, lab, c, gst, net in acc:
    link(f"M{x} {YA+56}V{YS-25}", "lan", tip(f"msk1-acc-0{k[1]} → {lab}", [("Подсеть", net), ("Хостов", c), ("Порты", "Gi0/0/1–48 · 1 Гбит/с"), ("Загрузка", "в среднем 9 %, пик 61 %" if k == "a3" else "в среднем 6 %")]), "1G", k == "a3", True, "", None, False)
hosts = [("app-0412", "ba", True, 12), ("app-0413", "ba", False, 13), ("app-0417", "wa", False, 17), ("app-0418", "ok", False, 18), ("app-0419", "ok", False, 19)]
for i, (h, st, sel, ip) in enumerate(hosts):
    x = 210 + i * 90
    d = f"M390 {YS+58}V640" + (f"H{x}" if x != 390 else "") + f"V{YH-25}"
    link(d, "lan", tip(f"msk1-acc-03 ↔ msk1-{h}", [("Порт", f"Gi0/0/{ip}"), ("Скорость", "1 Гбит/с"), ("Загрузка", "71 % · ↓ 610 / ↑ 95 Мбит/с" if sel else "12 %"), ("MAC", f"00:50:56:8a:21:{ip:02x}"), ("Обмен", "в обе стороны")]), "1G", sel, True, "", None, False)

# --- отрисовка каналов ---
W = {"1G": 1.4, "200M": 1.4, "10G": 2.2, "20G": 3}
s = T(20, 28, "ЦОД-1 · Москва", 14, 700) + T(140, 28, "4 812 хостов · коллектор col-msk1-01", 11.5, 400, "#8792A2")
s += '''<defs><marker id="ar" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M1 1L9 5L1 9" fill="none" stroke="context-stroke" stroke-width="1.6"/></marker>
<marker id="arb" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M1 1L9 5L1 9" fill="none" stroke="#1E7BB0" stroke-width="1.6"/></marker>
<marker id="arg" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M1 1L9 5L1 9" fill="none" stroke="#8A96A8" stroke-width="1.6"/></marker></defs>'''
for i, L in enumerate(LINKS):
    c = BLUE if L["hl"] else "#AEB7C4"
    mk = "arb" if L["hl"] else "arg"
    dash = 'stroke-dasharray="6 4"' if L["kind"] == "wan" else ""
    ends = "" if not L["arrows"] else f'marker-end="url(#{mk})"' + (f' marker-start="url(#{mk})"' if L["both"] else "")
    s += f'<g class="lk" data-i="{i}">'
    s += f'<path d="{L["d"]}" fill="none" stroke="transparent" stroke-width="14"/>'
    s += f'<path class="ln" d="{L["d"]}" fill="none" stroke="{c}" stroke-width="{W[L["speed"]] + (0.6 if L["hl"] else 0)}" {dash} {ends}/>'
    s += f'<path class="fl" d="{L["d"]}" fill="none" stroke="{BLUE}" stroke-width="2.4" stroke-dasharray="2 10" opacity="0"/>'
    if L["lab"]:
        x, y = L["lab_at"] or (None, None)
        if x is None:
            import re
            nums = list(map(float, re.findall(r"-?\d+\.?\d*", L["d"])))
            x, y = (nums[0] + nums[-2 if L["d"].count("H") else 0]) / 2, nums[1] - 9
        w = len(L["lab"]) * 5.8 + 10
        s += f'<rect x="{x-w/2}" y="{y-9}" width="{w}" height="16" rx="8" fill="#fff" stroke="#E3E7EE"/>' + T(x, y + 3, L["lab"], 9.5, 600, "#4A5566", "middle")
    s += '</g>'
# --- узлы ---
s += dev(*N["inet"], "cloud", "Интернет", "Ростелеком", "ok", False, 1.6) + dev(*N["gw"], "gw", "msk1-gw01", "шлюз") + dev(*N["fw"], "fw", "msk1-fw01", "МЭ")
s += dev(*N["c1"], "sw", "msk1-core-sw01", "ядро") + dev(*N["c2"], "sw", "msk1-core-sw02", "ядро")
s += dev(*N["d2"], "cloud", "ЦОД-2", "", "ok", False, 1.4) + dev(*N["spb"], "cloud", "Офис СПб", "", "wa", False, 1.4)
for x, k, st, kind, lab, c, gst, net in acc:
    s += dev(x, YA, "sw", f"msk1-acc-0{k[1]}", "доступ", st, False, 1.2)
    s += dev(x, YS, kind, lab, net, gst, False, 1.2, c)
for i, (h, st, sel, ip) in enumerate(hosts):
    s += dev(210 + i * 90, YH, "srv", h, f"10.10.4.{ip}", st, sel, 1.0)
s += T(670, YH + 4, "ещё 207 →", 11, 500, BLUE)
# легенда линий
LG = [("обмен в обе стороны", 'marker-start="url(#arg)" marker-end="url(#arg)" stroke-width="1.6"'), ("основной поток в одну сторону", 'marker-end="url(#arg)" stroke-width="1.6"'),
      ("10 Гбит/с — толще", 'stroke-width="3"'), ("между площадками", 'stroke-width="1.6" stroke-dasharray="6 4"'), ("путь до выбранного", 'stroke-width="2.2" stroke="#1E7BB0"')]
lx = 20
for txt, attr in LG:
    st = "" if "stroke=" in attr.replace("stroke-", "") else 'stroke="#8A96A8"'
    s += f'<path d="M{lx+2} 790H{lx+36}" fill="none" {st} {attr}/>' + T(lx + 44, 794, txt, 10.5, 400, "#4A5566")
    lx += 44 + len(txt) * 6.2 + 26
s += legend(818)
# --- всплывающее окно и анимация потока ---
tips = json.dumps([dict(L["tip"], both=L["both"]) for L in LINKS], ensure_ascii=False)
s += '''<style>.lk{cursor:pointer}.lk:hover .ln{stroke:#1E7BB0}.lk.on .fl,.lk:hover .fl{opacity:1;animation:fl 1s linear infinite}
.lk.both:hover .fl{animation:fl2 1.4s linear infinite alternate}@keyframes fl{to{stroke-dashoffset:-24}}@keyframes fl2{from{stroke-dashoffset:24}to{stroke-dashoffset:-24}}
#tt{position:fixed;z-index:20;background:#fff;border:1px solid #E3E7EE;border-radius:8px;box-shadow:0 8px 24px rgba(15,26,43,.18);padding:10px 12px;font:12.5px Inter,sans-serif;color:#141B26;min-width:280px;pointer-events:none;display:none}
#tt b{display:block;font-size:13px;margin-bottom:6px}#tt dl{display:grid;grid-template-columns:92px 1fr;gap:4px 10px;margin:0}#tt dt{color:#8792A2}#tt dd{margin:0}</style>
<script><![CDATA[
const TIPS=''' + tips + ''';
const tt=document.createElement('div');tt.id='tt';document.body.appendChild(tt);
document.querySelectorAll('.lk').forEach(g=>{const t=TIPS[g.dataset.i];if(t.both)g.classList.add('both');
 g.addEventListener('mousemove',e=>{tt.innerHTML='<b>'+t.t+'</b><dl>'+t.r.map(r=>'<dt>'+r[0]+'</dt><dd>'+r[1]+'</dd>').join('')+'</dl>';tt.style.display='block';
  tt.style.left=Math.min(e.clientX+14,innerWidth-tt.offsetWidth-10)+'px';tt.style.top=(e.clientY+14)+'px'});
 g.addEventListener('mouseleave',()=>tt.style.display='none')});
]]></script>'''
v.page("27l-klassika-strelki.html", "L3", s, panel("msk1-app-0412", '<span class="tag m">авария</span>', [("Тип", "сервер · ВМ VMware"), ("IP", "10.10.4.12"), ("Порт", "msk1-acc-03 · Gi0/0/12 · 1 Гбит/с"), ("Путь", "Интернет › msk1-gw01 › msk1-fw01 › msk1-core-sw01 › msk1-acc-03"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")]))
