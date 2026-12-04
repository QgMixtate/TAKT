# Схема сети 9 целиком в новых стилях линий: 11a серые со скруглениями и шевронами, 11b + загрузка цветом, 11c точки-порты.
# Запуск: python3 gen27m.py && node shot.js 27m-*.html
import pathlib, importlib.util, builtins, re, json, math
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("l", D / "gen27l.py"); L9 = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(L9); builtins.print = _p
for f in list(D.glob("27[lzi]-*.html")):
    f.unlink()
v, dev, T, panel, legend = L9.v, L9.dev, L9.T, L9.panel, L9.legend
LINKS, N, acc, hosts, YA, YS, YH = L9.LINKS, L9.N, L9.acc, L9.hosts, L9.YA, L9.YS, L9.YH
B, G = "#1E7BB0", "#9AA5B5"
LOAD = [62, 58, 18, 9, 41, 87, 12, 1, 34, 47, 28, 52, 7, 2, 9, 5, 4, 6, 71, 12, 12, 12, 12]
def lc(p): return "#1E9E62" if p < 50 else ("#D9A21B" if p < 80 else "#D6157A")

def pts(d):
    t = re.findall(r"[MHV]|-?\d+\.?\d*", d); P = []; x = y = 0; i = 0
    while i < len(t):
        c = t[i]
        if c == "M": x, y = float(t[i+1]), float(t[i+2]); i += 3
        elif c == "H": x = float(t[i+1]); i += 2
        elif c == "V": y = float(t[i+1]); i += 2
        else: i += 1; continue
        P.append((x, y))
    return P

def rounded(P, r=9):
    if len(P) < 3: return f"M{P[0][0]} {P[0][1]}L{P[-1][0]} {P[-1][1]}"
    d = f"M{P[0][0]} {P[0][1]}"
    for i in range(1, len(P) - 1):
        (x0, y0), (x1, y1), (x2, y2) = P[i-1], P[i], P[i+1]
        l1, l2 = math.dist((x0, y0), (x1, y1)), math.dist((x1, y1), (x2, y2))
        rr = min(r, l1 / 2, l2 / 2)
        ax, ay = x1 + (x0 - x1) / l1 * rr, y1 + (y0 - y1) / l1 * rr
        bx, by = x1 + (x2 - x1) / l2 * rr, y1 + (y2 - y1) / l2 * rr
        d += f"L{ax:.1f} {ay:.1f}Q{x1} {y1} {bx:.1f} {by:.1f}"
    return d + f"L{P[-1][0]} {P[-1][1]}"

def chevron(P, both, col):
    # середина самого длинного отрезка
    seg = max(zip(P, P[1:]), key=lambda s: math.dist(*s))
    (x0, y0), (x1, y1) = seg
    mx, my = (x0 + x1) / 2, (y0 + y1) / 2
    ang = math.degrees(math.atan2(y1 - y0, x1 - x0))
    k = 'fill="none" stroke="{c}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"'.format(c=col)
    body = f'<path d="M-6 0H6M3 -3.5L6.5 0L3 3.5" {k}/>' + (f'<path d="M-3 -3.5L-6.5 0L-3 3.5" {k}/>' if both else "")
    s = f'<rect x="{mx-11}" y="{my-8}" width="22" height="16" rx="8" fill="#fff" stroke="{col}" stroke-opacity=".5"/>'
    s += f'<g transform="translate({mx},{my}) rotate({ang})">{body}</g>'
    return s

def render(name, style, load):
    s = T(20, 28, "ЦОД-1 · Москва", 14, 700) + T(140, 28, "4 812 хостов · коллектор col-msk1-01", 11.5, 400, "#8792A2")
    s += f'<g transform="translate(700,14)"><rect width="150" height="26" rx="6" fill="#fff" stroke="#E3E7EE"/><rect x="2" y="2" width="72" height="22" rx="5" fill="{"#fff" if load else "#EEF5FB"}"/><rect x="76" y="2" width="72" height="22" rx="5" fill="{"#EEF5FB" if load else "#fff"}"/>' \
         + T(38, 17, "Схема", 11, 600 if not load else 400, B if not load else "#4A5566", "middle") + T(112, 17, "Загрузка", 11, 600 if load else 400, B if load else "#4A5566", "middle") + '</g>'
    W = {"1G": 1.5, "200M": 1.5, "10G": 2.4, "20G": 2.4}
    for i, Lk in enumerate(LINKS):
        P = pts(Lk["d"]); d = rounded(P)
        col = lc(LOAD[i]) if load else (B if Lk["hl"] else G)
        w = W[Lk["speed"]] + (0.5 if Lk["hl"] else 0)
        dash = 'stroke-dasharray="6 4"' if Lk["kind"] == "wan" else ""
        s += f'<g class="lk" data-i="{i}"><path d="{d}" fill="none" stroke="transparent" stroke-width="14"/>'
        if Lk["speed"] == "20G":
            (x0, y0), (x1, y1) = P[0], P[-1]
            s += f'<path d="M{x0} {y0-2.5}H{x1}M{x0} {y0+2.5}H{x1}" fill="none" stroke="{col}" stroke-width="1.6"/>'
        else:
            s += f'<path class="ln" d="{d}" fill="none" stroke="{col}" stroke-width="{w}" {dash}/>'
        if style == "dots":
            s += f'<circle cx="{P[0][0]}" cy="{P[0][1]}" r="3.5" fill="#fff" stroke="{col}" stroke-width="1.6"/><circle cx="{P[-1][0]}" cy="{P[-1][1]}" r="3.5" fill="#fff" stroke="{col}" stroke-width="1.6"/>'
            if Lk["hl"] or i in (4,):
                s += f'<path d="{d}" fill="none" stroke="{B}" stroke-width="2.8" stroke-dasharray="1.5 9" stroke-linecap="round"><animate attributeName="stroke-dashoffset" from="21" to="0" dur="1s" repeatCount="indefinite"/></path>'
        elif Lk["arrows"]:
            s += chevron(P, Lk["both"], col)
        if load and Lk["arrows"]:
            seg = max(zip(P, P[1:]), key=lambda q: math.dist(*q)); (x0, y0), (x1, y1) = seg
            mx, my = (x0 + x1) / 2, (y0 + y1) / 2
            ox, oy = (0, -16) if y0 == y1 else (26, 0)
            c = lc(LOAD[i]); bg = {"#1E9E62": "#E5F5ED", "#D9A21B": "#FBF3DC", "#D6157A": "#FBE7F1"}[c]
            t = f"{LOAD[i]} %"; ww = len(t) * 6 + 12
            s += f'<rect x="{mx+ox-ww/2}" y="{my+oy-8}" width="{ww}" height="16" rx="8" fill="{bg}"/>' + T(mx + ox, my + oy + 3.5, t, 9.5, 700, c, "middle")
        s += '</g>'
    s += dev(*N["inet"], "cloud", "Интернет", "Ростелеком", "ok", False, 1.6) + dev(*N["gw"], "gw", "msk1-gw01", "шлюз") + dev(*N["fw"], "fw", "msk1-fw01", "МЭ")
    s += dev(*N["c1"], "sw", "msk1-core-sw01", "ядро") + dev(*N["c2"], "sw", "msk1-core-sw02", "ядро")
    s += dev(*N["d2"], "cloud", "ЦОД-2", "", "ok", False, 1.4) + dev(*N["spb"], "cloud", "Офис СПб", "", "wa", False, 1.4)
    for x, k, st, kind, lab, c, gst, net in acc:
        s += dev(x, YA, "sw", f"msk1-acc-0{k[1]}", "доступ", st, False, 1.2) + dev(x, YS, kind, lab, net, gst, False, 1.2, c)
    for i, (h, st, sel, ip) in enumerate(hosts):
        s += dev(210 + i * 90, YH, "srv", h, f"10.10.4.{ip}", st, sel, 1.0)
    s += T(670, YH + 4, "ещё 207 →", 11, 500, B)
    # легенда линий
    if load:
        LG = [("до 50 %", "#1E9E62", ""), ("50–80 %", "#D9A21B", ""), ("выше 80 %", "#D6157A", ""), ("между площадками", G, 'stroke-dasharray="6 4"'), ("агрегация", G, "dbl")]
    elif style == "dots":
        LG = [("кружок — порт", G, "dot"), ("бегущие точки — поток", B, "run"), ("10 Гбит/с — толще", G, "thick"), ("между площадками", G, 'stroke-dasharray="6 4"'), ("путь до выбранного", B, "")]
    else:
        LG = [("› поток в одну сторону", G, "one"), ("‹› обмен в обе стороны", G, "two"), ("10 Гбит/с — толще", G, "thick"), ("агрегация", G, "dbl"), ("между площадками", G, 'stroke-dasharray="6 4"'), ("путь до выбранного", B, "")]
    lx = 20
    for txt, c, a in LG:
        if a == "dbl": s += f'<path d="M{lx+2} 787.5H{lx+36}M{lx+2} 792.5H{lx+36}" stroke="{c}" stroke-width="1.6"/>'
        elif a == "thick": s += f'<path d="M{lx+2} 790H{lx+36}" stroke="{c}" stroke-width="3"/>'
        elif a in ("one", "two"): s += f'<path d="M{lx+2} 790H{lx+36}" stroke="{c}" stroke-width="1.6"/>' + chevron([(lx + 2, 790), (lx + 36, 790)], a == "two", c)
        elif a == "dot": s += f'<path d="M{lx+2} 790H{lx+36}" stroke="{c}" stroke-width="1.6"/><circle cx="{lx+2}" cy="790" r="3.5" fill="#fff" stroke="{c}" stroke-width="1.6"/><circle cx="{lx+36}" cy="790" r="3.5" fill="#fff" stroke="{c}" stroke-width="1.6"/>'
        elif a == "run": s += f'<path d="M{lx+2} 790H{lx+36}" stroke="{c}" stroke-width="2.8" stroke-dasharray="1.5 9" stroke-linecap="round"/>'
        else: s += f'<path d="M{lx+2} 790H{lx+36}" stroke="{c}" stroke-width="{2.6 if not a else 1.6}" {a}/>'
        txt2 = txt.split(" ", 1)[1] if txt[0] in "‹›" else txt
        s += T(lx + 44, 794, txt2, 10.5, 400, "#4A5566"); lx += 44 + len(txt2) * 6.1 + 16
    s += legend(818)
    tips = json.dumps([dict(Lk["tip"], both=Lk["both"]) for Lk in LINKS], ensure_ascii=False)
    s += '''<style>.lk{cursor:pointer}#tt{position:fixed;z-index:20;background:#fff;border:1px solid #E3E7EE;border-radius:8px;box-shadow:0 8px 24px rgba(15,26,43,.18);padding:10px 12px;font:12.5px Inter,sans-serif;min-width:280px;pointer-events:none;display:none}
#tt b{display:block;font-size:13px;margin-bottom:6px}#tt dl{display:grid;grid-template-columns:92px 1fr;gap:4px 10px;margin:0}#tt dt{color:#8792A2}#tt dd{margin:0}</style>
<script><![CDATA[const TIPS=''' + tips + ''';const tt=document.createElement('div');tt.id='tt';document.body.appendChild(tt);
document.querySelectorAll('.lk').forEach(g=>{const t=TIPS[g.dataset.i];g.addEventListener('mousemove',e=>{tt.innerHTML='<b>'+t.t+'</b><dl>'+t.r.map(r=>'<dt>'+r[0]+'</dt><dd>'+r[1]+'</dd>').join('')+'</dl>';tt.style.display='block';tt.style.left=Math.min(e.clientX+14,innerWidth-tt.offsetWidth-10)+'px';tt.style.top=(e.clientY+14)+'px'});g.addEventListener('mouseleave',()=>tt.style.display='none')});]]></script>'''
    v.page(name, "L3", s, panel("msk1-app-0412", '<span class="tag m">авария</span>', [("Тип", "сервер · ВМ VMware"), ("IP", "10.10.4.12"), ("Порт", "msk1-acc-03 · Gi0/0/12 · 1 Гбит/с"), ("Путь", "Интернет › msk1-gw01 › msk1-fw01 › msk1-core-sw01 › msk1-acc-03"), ("Система", "<a>1С:ERP</a> › прод › Сервер приложений 1С"), ("Состояние", "<span class='dot ba'></span>CPU 97 % · 25 мин")]))

render("27m-a-skrugleniya.html", "rec", False)
render("27m-b-zagruzka.html", "rec", True)
render("27m-c-tochki.html", "dots", False)
