# Схема сети — стили соединительных линий, лист сравнения (чат 3b, 04.12). Запуск: python3 gen27s.py && node shot.js 27s-*.html
import pathlib, importlib.util, builtins
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("z", D / "gen27z.py"); Z = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(Z); builtins.print = _p
for f in list(D.glob("27z-*.html")) + list(D.glob("27i-*.html")):
    f.unlink()
v, dev, T = Z.v, Z.dev, Z.T
G, B, OK, WA, BA = "#9AA5B5", "#1E7BB0", "#1E9E62", "#D9A21B", "#D6157A"

DEFS = f'''<defs>
<marker id="ma" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M1 1L9 5L1 9" fill="none" stroke="{G}" stroke-width="1.8"/></marker>
<marker id="mc" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto"><path d="M2 1L7 5L2 9" fill="none" stroke="{G}" stroke-width="1.8"/></marker>
<marker id="mp" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse"><circle cx="5" cy="5" r="3.5" fill="#fff" stroke="{G}" stroke-width="1.6"/></marker>
</defs>'''

def P(d, c=G, w=1.6, extra=""):
    return f'<path d="{d}" fill="none" stroke="{c}" stroke-width="{w}" stroke-linejoin="round" {extra}/>'

def pill(x, y, t, c="#4A5566", bg="#fff", bd="#E3E7EE"):
    w = len(t) * 5.7 + 12
    return f'<rect x="{x-w/2}" y="{y-8}" width="{w}" height="16" rx="8" fill="{bg}" stroke="{bd}"/>' + T(x, y + 3.5, t, 9.5, 600, c, "middle")

def frame(ox, oy, n, title, sub, rec=False):
    s = f'<rect x="{ox}" y="{oy}" width="300" height="380" rx="10" fill="#fff" stroke="{B if rec else "#E3E7EE"}" stroke-width="{1.8 if rec else 1}"/>'
    s += f'<circle cx="{ox+20}" cy="{oy+22}" r="11" fill="{B if rec else "#0F1A2B"}"/>' + T(ox + 20, oy + 26, str(n), 11, 700, "#fff", "middle")
    s += T(ox + 38, oy + 26, title, 12.5, 700) + (pill(ox + 262, oy + 22, "советую", "#fff", B, B) if rec else "")
    s += T(ox + 16, oy + 356, sub, 10.5, 400, "#4A5566")
    return s

def nodes(ox, oy):
    s = dev(ox + 110, oy + 75, "fw", "msk1-fw01", "", "ok", False, 1.1)
    s += dev(ox + 110, oy + 175, "sw", "core-sw01", "", "ok", False, 1.1)
    s += dev(ox + 245, oy + 175, "cloud", "ЦОД-2", "", "ok", False, 1.05)
    s += dev(ox + 60, oy + 285, "sw", "acc-01", "", "ok", False, 1.1) + dev(ox + 170, oy + 285, "sw", "acc-03", "", "ba", False, 1.1)
    return s

PANELS = []
# 1 — как сейчас: прямые углы, стрелки на концах
def p1(ox, oy):
    s = P(f"M{ox+110} {oy+118}V{oy+152}", G, 2.2, 'marker-start="url(#ma)" marker-end="url(#ma)"')
    s += P(f"M{ox+135} {oy+175}H{ox+222}", G, 1.6, 'stroke-dasharray="6 4" marker-end="url(#ma)"')
    s += P(f"M{ox+110} {oy+215}V{oy+235}H{ox+60}V{oy+262}") + P(f"M{ox+110} {oy+235}H{ox+170}V{oy+262}")
    return s, "Как сейчас (9)", "Стрелки на концах теснят значки."
# 2 — скругления + шеврон посередине
def p2(ox, oy):
    s = P(f"M{ox+110} {oy+118}V{oy+152}", G, 2.2)
    s += P(f"M{ox+110} {oy+124}V{oy+128}", G, 2.2, 'marker-end="url(#mc)"') + P(f"M{ox+110} {oy+146}V{oy+142}", G, 2.2, 'marker-end="url(#mc)"')
    s += P(f"M{ox+135} {oy+175}H{ox+222}", G, 1.6, 'stroke-dasharray="6 4"') + P(f"M{ox+170} {oy+175}H{ox+182}", G, 1.6, 'marker-end="url(#mc)"')
    s += P(f"M{ox+110} {oy+215}V{oy+227}Q{ox+110} {oy+235} {ox+102} {oy+235}H{ox+68}Q{ox+60} {oy+235} {ox+60} {oy+243}V{oy+262}")
    s += P(f"M{ox+110} {oy+227}Q{ox+110} {oy+235} {ox+118} {oy+235}H{ox+162}Q{ox+170} {oy+235} {ox+170} {oy+243}V{oy+262}")
    return s, "Скругления, шеврон", "Направление — › в середине линии."
# 3 — цвет и толщина по загрузке
def p3(ox, oy):
    s = P(f"M{ox+110} {oy+118}V{oy+152}", OK, 2.6) + pill(ox + 140, oy + 135, "18 %", OK, "#E5F5ED", "#BFE6D1")
    s += P(f"M{ox+135} {oy+175}H{ox+222}", WA, 2.2, 'stroke-dasharray="6 4"') + pill(ox + 178, oy + 162, "41 %", "#9A7110", "#FBF3DC", "#EBD9A6")
    s += P(f"M{ox+110} {oy+215}V{oy+235}H{ox+60}V{oy+262}", OK, 2) + P(f"M{ox+110} {oy+235}H{ox+170}V{oy+262}", BA, 2.6) + pill(ox + 196, oy + 248, "92 %", BA, "#FBE7F1", "#F2BCD7")
    return s, "Цвет и толщина — по загрузке", "Сразу видно узкие места."
# 4 — двойная линия для агрегации, порты у концов
def p4(ox, oy):
    s = P(f"M{ox+106} {oy+118}V{oy+152}") + P(f"M{ox+114} {oy+118}V{oy+152}") + pill(ox + 152, oy + 135, "2×10G", "#4A5566")
    s += T(ox + 120, oy + 128, "eth2", 9, 500, "#8792A2") + T(ox + 120, oy + 150, "Te1/0/1", 9, 500, "#8792A2")
    s += P(f"M{ox+135} {oy+175}H{ox+222}", G, 1.6, 'stroke-dasharray="6 4"') + T(ox + 140, oy + 168, "Te1/0/40", 9, 500, "#8792A2")
    s += P(f"M{ox+110} {oy+215}V{oy+235}H{ox+60}V{oy+262}") + P(f"M{ox+110} {oy+235}H{ox+170}V{oy+262}")
    s += T(ox + 66, oy + 258, "Te0/0/49", 9, 500, "#8792A2") + T(ox + 176, oy + 258, "Te0/0/49", 9, 500, "#8792A2")
    return s, "Двойная линия, порты у концов", "Агрегация и порты видны сразу."
# 5 — плавные кривые
def p5(ox, oy):
    s = P(f"M{ox+110} {oy+118}V{oy+152}", G, 2.2)
    s += P(f"M{ox+135} {oy+175}C{ox+170} {oy+175} {ox+190} {oy+175} {ox+222} {oy+175}", G, 1.6, 'stroke-dasharray="6 4"')
    s += P(f"M{ox+110} {oy+215}C{ox+110} {oy+245} {ox+60} {oy+235} {ox+60} {oy+262}") + P(f"M{ox+110} {oy+215}C{ox+110} {oy+245} {ox+170} {oy+235} {ox+170} {oy+262}")
    return s, "Плавные кривые", "Мягче, но на больших схемах путается."
# 6 — точки-порты на узле + бегущие точки
def p6(ox, oy):
    s = P(f"M{ox+110} {oy+118}V{oy+152}", G, 2.2, 'marker-start="url(#mp)" marker-end="url(#mp)"')
    s += P(f"M{ox+110} {oy+124}V{oy+146}", B, 2.6, 'stroke-dasharray="1.5 9" stroke-linecap="round"')
    s += P(f"M{ox+135} {oy+175}H{ox+222}", G, 1.6, 'stroke-dasharray="6 4" marker-start="url(#mp)"')
    s += P(f"M{ox+145} {oy+175}H{ox+215}", B, 2.6, 'stroke-dasharray="1.5 9" stroke-linecap="round"')
    s += P(f"M{ox+110} {oy+215}V{oy+235}H{ox+60}V{oy+262}", G, 1.6, 'marker-start="url(#mp)" marker-end="url(#mp)"') + P(f"M{ox+110} {oy+235}H{ox+170}V{oy+262}", G, 1.6, 'marker-end="url(#mp)"')
    return s, "Точки-порты, бегущий поток", "Кружок — порт, точки — поток."

s = DEFS + T(20, 28, "Соединительные линии — 6 вариантов на одном фрагменте", 14, 700) + T(20, 46, "МЭ → ядро → коммутаторы доступа, канал в ЦОД-2", 11.5, 400, "#8792A2")
for i, fn in enumerate([p1, p2, p3, p4, p5, p6]):
    ox, oy = 20 + (i % 3) * 315, 62 + (i // 3) * 395
    body, title, sub = fn(ox, oy)
    s += frame(ox, oy, i + 1, title, sub, i in (1, 2))
    s += body + nodes(ox, oy)
right = '''<div style="font-family:Manrope;font-size:18px;font-weight:700">Рекомендация</div>
<div class="t2" style="font-size:13px;line-height:1.55">Собрать из <b>2 + 3 + 4</b>:</div>
<div class="card"><table style="font-size:12.5px">
<tr><td style="text-align:left">Форма</td><td>прямые углы со скруглением (2)</td></tr>
<tr><td style="text-align:left">Направление</td><td>шеврон › в середине, ‹› если в обе стороны (2)</td></tr>
<tr><td style="text-align:left">Цвет</td><td>серый; при включённой «Загрузке» — зелёный / жёлтый / красный (3)</td></tr>
<tr><td style="text-align:left">Толщина</td><td>по скорости: 1G тонкая, 10G толще</td></tr>
<tr><td style="text-align:left">Агрегация</td><td>двойная линия + «2×10G» (4)</td></tr>
<tr><td style="text-align:left">Порты</td><td>у концов — при приближении, иначе в окне при наведении (4)</td></tr>
<tr><td style="text-align:left">Межплощадочные</td><td>пунктир</td></tr>
<tr><td style="text-align:left">Поток</td><td>бегущие точки — только при наведении (6)</td></tr></table></div>
<div class="t2" style="font-size:12.5px">Кривые (5) — не советую: на сотнях узлов линии сливаются.</div>'''
v.page("27s-linii.html", "L3", s, right)
