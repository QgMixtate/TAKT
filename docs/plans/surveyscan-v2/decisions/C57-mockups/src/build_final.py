# Итоговый набор макетов (чат 3b, 09.12): прогон всех генераторов + единый проход оформления.
# Розовый — только бренд (главная кнопка, выбранное), авария — красный; серый текст и жёлтый — по контрасту ≥ 4,5:1;
# одна шапка (заголовок → вкладки → полоса счётчиков), один шаблон фильтров (макет 26), единые демо-цифры,
# «88 %» с пробелом, одна главная кнопка на экран, боковая панель — выезжающая, с «×».
# Запуск: python3 build_final.py → ../../final-mockups/*.png (+ 1280/)
import pathlib, subprocess, re, importlib.util, builtins, shutil
D = pathlib.Path(__file__).parent
OUT = D.parent.parent / "final-mockups"
PY = "python3"

def run(script):
    subprocess.run([PY, script], cwd=D, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

# порядок важен: gen28 удаляет 22–26 и 27m, genv3 перезаписывает 22–26 версией 2, gen58 — последним
run("gen28.py"); run("genv3.py"); run("gen27m.py"); run("gen58.py"); run("genext.py"); run("gen16.py"); run("gen18.py"); run("gen24.py"); run("gen25.py"); run("gen26.py")

spec = importlib.util.spec_from_file_location("g58", D / "gen58.py"); g58 = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(g58); builtins.print = _p
fbar = g58.fbar

BAD, BAD_SOFT, WARN, OK, MUTED = "#C4251A", "#FDECEA", "#86600A", "#147A4A", "#5E6A7B"
CSS = f'''<style>
:root{{--muted:{MUTED};--bad:{BAD};--bad-soft:{BAD_SOFT};--ok:{OK};--warn:#D9A21B}}
.tag.m{{background:var(--bad-soft);color:var(--bad)}}.kpi.m b{{color:var(--bad)}}.kpi.w b,.tag.y{{color:{WARN}}}
.tag.crit{{background:#E8ECF4;color:#1F2E48;font-weight:600}}.tag.g{{color:{OK}}}
.side-r{{position:relative;box-shadow:-10px 0 28px rgba(15,26,43,.10)}}
.drawer-x{{position:absolute;top:12px;right:12px;width:26px;height:26px;border-radius:6px;border:1px solid var(--line);display:grid;place-items:center;color:var(--text-2);background:#fff;font-size:14px;z-index:3}}
.side-r>*:first-child+*{{padding-right:30px}}
.qv{{display:flex;gap:22px;font-size:13px;border-bottom:1px solid var(--line)}}.qv span{{padding:2px 0 8px;color:var(--text-2)}}.qv span b{{font-weight:600;color:var(--text);margin-right:4px}}
.qv .on{{border-bottom:2px solid var(--magenta);color:var(--text);font-weight:600}}
.ttl{{background:#fff;padding:14px 20px 4px;flex:none}}.ttl h1{{font-family:Manrope;font-size:21px;font-weight:700;display:flex;align-items:baseline;gap:8px}}.ttl h1 small{{font:400 13px Inter;color:var(--muted)}}
.inp{{color:var(--muted)}}
.body{{position:relative}}.side-r.drawer{{position:absolute;top:0;right:0;bottom:0;z-index:5}}
td{{white-space:nowrap;max-width:260px;overflow:hidden;text-overflow:ellipsis}}.side-r td,td.wrap{{white-space:normal;max-width:none}}
@media (max-width:1400px){{td,th{{padding:7px 8px}}td{{max-width:150px}}div[style*='width:260px;flex:none']{{display:none!important}}}}.card{{overflow-x:auto}}
.seg{{flex:none}}.seg span{{white-space:nowrap}}.toolbar{{flex-wrap:wrap}}.card h3{{flex-wrap:wrap;row-gap:6px}}.card h3 .r{{flex-wrap:wrap;justify-content:flex-end}}
td.mono,td[style*="text-align:right"]{{white-space:nowrap}}
@media (max-height:820px){{.nav{{padding:4px 8px}}.grp{{margin:9px 8px 3px}}}}
</style>'''

# итоговые имена в порядке меню; "пред" — предложения из анализа ITAM (ждут выбора)
FILES = [
 ("v3-12-sostoyanie.html", "01-sostoyanie", "Состояние", ""),
 ("v3-17-zdorove-infrastruktura.html", "02-sostoyanie-infrastruktura", "Состояние", ""),
 ("v3-06-sistemy.html", "03-sistemy", "Системы", "486"),
 ("v3-13-sistemy-platformy.html", "04-sistemy-platformy", "Системы", "486"),
 ("24-karta-sistemy-prostaya.html", "05-karta-sistemy", "", ""),
 ("v3-08-karta-komponenta.html", "06-karta-komponenta", "", ""),
 ("v3-05-hosty.html", "07-hosty", "", ""),
 ("25-karta-hosta-prostaya.html", "08-karta-hosta", "", ""),
 ("v3-14-karta-gipervizora.html", "09-karta-gipervizora", "", ""),
 ("v3-15-karta-vm-i-sistemy.html", "10-karta-vm", "", ""),
 ("v3-16-monitoring-hosta.html", "11-monitoring-hosta", "", ""),
 ("27m-b-zagruzka.html", "12-shema-seti", "", ""),
 ("23-ploshchadki.html", "13-ploshchadki", "", ""),
 ("22-obnaruzhenie.html", "14-obnaruzhenie", "Обнаружение", "1 284"),
 ("v3-18-trevogi.html", "15-trevogi", "Тревоги", "7"),
 ("v3-19-admin-monitoring.html", "16-admin-monitoring", "Мониторинг", ""),
 ("v3-20-vhod-v-takt-ad.html", "17-orgstruktura-vhod-ad", "Оргструктура", "214"),
 ("v3-21-vhod-v-takt-lokalnaya.html", "18-orgstruktura-lokalnaya", "Оргструктура", "214"),
 ("26-panel-filtrov.html", "19-panel-filtrov", "Хосты", "1 024 318"),
 ("28-pokrytie.html", "20-pred-hosty-pokrytie", "", ""),
 ("29-gotovye-predstavleniya.html", "21-pred-gotovye-predstavleniya", "", ""),
 ("30a-podderzhka-spisok.html", "22-pred-hosty-podderzhka", "", ""),
 ("30b-podderzhka-vybran-host.html", "23-pred-hosty-podderzhka-vybran", "", ""),
 ("31-shema-bez-svyazey.html", "24-pred-shema-bez-svyazey", "", ""),
 ("32-kachestvo-dannyh.html", "25-pred-kachestvo-dannyh", "", ""),
 ("ext-26-sklad-inventarizaciya.html", "26-sklad-inventarizaciya", "", ""),
 ("ext-27-inventarizaciya-telefon.html", "27-inventarizaciya-telefon", "", ""),
 ("ext-28-sravnenie-dat.html", "28-sravnenie-dat", "", ""),
 ("ext-29-pravila-predstavleniya.html", "29-pravila-predstavleniya", "", ""),
 ("ext-30-podpiska.html", "30-podpiska", "", ""),
 ("ext-31-osnovnoy-polzovatel.html", "31-osnovnoy-polzovatel", "", ""),
 ("ext-32-sertifikaty.html", "32-sertifikaty", "", ""),
 ("ext-33-dostup.html", "33-dostup", "", ""),
 ("ext-34-polya-aktiva.html", "34-polya-aktiva", "", ""),
 ("ext-35-uyazvimosti.html", "35-uyazvimosti", "", ""),
 ("ext-36-oblaka.html", "36-oblaka", "", ""),
 ("ext-37-kubernetes.html", "37-kubernetes", "", ""),
 ("ext-38-dogovory.html", "38-dogovory", "", ""),
 ("x-39-host-po.html", "39-karta-hosta-po", "", ""),
 ("x-40-host-polzovateli.html", "40-karta-hosta-polzovateli", "", ""),
 ("x-41-host-set.html", "41-karta-hosta-set", "", ""),
 ("x-42-host-razdely.html", "42-karta-hosta-razdely", "", ""),
 ("x-43-host-istoriya.html", "43-karta-hosta-istoriya", "", ""),
 ("x-44-host-pustye.html", "44-karta-hosta-pustye", "", ""),
 ("x-45-istochniki.html", "45-istochniki", "", ""),
 ("x-46-istochniki-udalit.html", "46-istochniki-udalit", "", ""),
 ("x-47-celi-sbora.html", "47-istochniki-celi-sbora", "", ""),
 ("x-48-uchetnye-dannye.html", "48-istochniki-uchetnye-dannye", "", ""),
 ("x-49-ustanovka-udalenno.html", "49-istochniki-ustanovka-udalenno", "", ""),
 ("x-50-ustanovka-hod.html", "50-istochniki-ustanovka-hod", "", ""),
 ("x-51-sverka.html", "51-sverka", "", ""),
 ("x-52-avtonomnyy-audit.html", "52-avtonomnyy-audit", "", ""),
 ("x-53-avtonomnyy-audit-rezultat.html", "53-avtonomnyy-audit-rezultat", "", ""),
 ("x-54a-vhod.html", "54-vhod", "", ""),
 ("x-55-org-polzovateli-ad.html", "55-orgstruktura-polzovateli-ad", "", ""),
 ("x-56-org-administratory.html", "56-orgstruktura-administratory", "", ""),
 ("y-57-sostoyanie-svodka.html", "57-sostoyanie-svodka", "", ""),
 ("y-58-monitoring-obzor.html", "58-monitoring-obzor", "", ""),
 ("y-59-monitoring-porogi.html", "59-monitoring-porogi", "", ""),
 ("y-60-monitoring-tishina.html", "60-monitoring-tishina", "", ""),
 ("y-61-hosty-metriki.html", "61-hosty-metriki", "", ""),
 ("y-62-shema-redaktirovanie.html", "62-shema-redaktirovanie", "", ""),
 ("y-63-skanirovanie-hod.html", "63-obnaruzhenie-skanirovanie-hod", "", ""),
 ("y-64-skanirovanie-itog.html", "64-obnaruzhenie-skanirovanie-itog", "", ""),
 ("y-65-novaya-sistema-hosty.html", "65-novaya-sistema-hosty", "", ""),
 ("y-66-novaya-sistema-otvetstvennye.html", "66-novaya-sistema-otvetstvennye", "", ""),
 ("w-67-novyy-dogovor.html", "67-novyy-dogovor", "", ""),
 ("w-68-dogovor-aktivy.html", "68-dogovor-aktivy", "", ""),
 ("w-69-dogovor-prodlit.html", "69-dogovor-prodlit", "", ""),
 ("w-70-dogovory-stoimost.html", "70-dogovory-stoimost", "", ""),
 ("w-71-karta-hosta-dogovory.html", "71-karta-hosta-dogovory", "", ""),
 ("u-72-komponent.html", "72-komponent-rezervirovanie", "", ""),
 ("u-73-zavisimosti.html", "73-sistema-zavisimosti", "", ""),
 ("u-74-pochta.html", "74-integracii-pochta", "", ""),
 ("u-75-rassylka.html", "75-pochta-rassylka", "", ""),
 ("u-76-obyavlenie.html", "76-sostoyanie-obyavlenie", "", ""),
 ("u-77-portal.html", "77-portal-obyavleniya", "", ""),
 ("u-78-panel.html", "78-panel-iz-otcheta", "", ""),
 ("u-79-vhod.html", "79-vhod-edinyy", "", ""),
 ("u-80-edinyy-vhod.html", "80-integracii-edinyy-vhod", "", ""),
 ("t-81-sbor-ssh.html", "81-obnaruzhenie-nastroit-sbor", "Обнаружение", "1 284"),
 ("t-82-sbor-wmi.html", "82-obnaruzhenie-sbor-wmi", "Обнаружение", "1 284"),
]

NUM = [  # единые демо-цифры: 6 площадок, 1 024 318 хостов, 486 систем
 ("<b>490</b>систем", "<b>486</b>систем"), ("<b>38</b>с проблемами", "<b>37</b>с проблемами"),
 ("4 812 хостов · коллектор", "412 600 хостов · коллектор"), ("210 330 хостов · 184 системы", "412 600 хостов · 184 системы"),
 ("ещё 36 в норме", "ещё 3 в норме"), ("Новосибирск, Казань, филиалы", "Казань, Подольск, Новосибирск"),
 ("Санкт-Петербург", "Офис СПб"), ("2 площадки из 40", "2 площадки из 6"),
]

SRT_ON = g58.SRT_ON
PH = "@@SRTON@@"

def recolor_attr(m):
    a = m.group(0)
    a = a.replace("var(--magenta)", "var(--bad)").replace("#D6157A", BAD).replace("#d6157a", BAD)
    a = a.replace("#B7860F", WARN).replace("#9A7110", WARN).replace("#FBE7F1", BAD_SOFT)
    a = a.replace("#8792A2", MUTED)
    return a

def drop_side(html):
    i = html.find('<div class="side-r"')
    if i < 0: return html
    depth, j = 0, i
    for m in re.finditer(r'<div\b|</div>', html[i:]):
        depth += 1 if m.group(0) == '<div' else -1
        if depth == 0:
            j = i + m.end(); break
    return html[:i] + html[j:]

def fix(html, title, count, is_card=False, no_side=False):
    if no_side: html = drop_side(html)
    html = html.replace(SRT_ON, PH)
    html = re.sub(r'style="[^"]*"|(?:fill|stroke)="#[0-9A-Fa-f]{6}"', recolor_attr, html)
    html = html.replace(PH, SRT_ON)
    # критичность — не авария: свой нейтральный ярлык
    html = re.sub(r'<span class="tag m"([^>]*)>(критичность высокая|высокая)</span>', r'<span class="tag crit"\1>\2</span>', html)
    # проценты: «88 %»
    html = re.sub(r'>([^<>]*)<', lambda m: '>' + re.sub(r'(\d)%', r'\1 %', m.group(1)) + '<', html)
    html = html.replace('<td class="mono">135 445 1540 1541 3389 5985</td>', '<td>135, 445, 1540, 1541, 3389, 5985</td>')
    for a, b in NUM:
        html = html.replace(a, b)
    html = re.sub(r'<text[^>]*>порог [^<]*</text>', '', html)
    html = html.replace("#FCE8F2", BAD_SOFT)
    # порог на графиках — справа, с белой подложкой
    html = re.sub(r'<text x="4" y="([\d.]+)" font-size="11" fill="[^"]+">порог ([^<]+)</text>',
                  rf'<text x="516" y="\1" text-anchor="end" font-size="11" fill="{BAD}" stroke="#fff" stroke-width="4" paint-order="stroke">порог \2</text>', html)
    # фильтры — общий шаблон 26
    html = html.replace('<div class="toolbar"><span class="sel-in">Представление: Все системы ▾</span><span class="chip">Критичность: высокая, средняя ×</span><span class="chip d">+ Фильтр</span><span style="margin-left:auto" class="sel-in">Группировать: направление ▾</span><span class="btn">Колонки</span></div>',
                        fbar("Все системы", ["Критичность: высокая, средняя"], "Система, владелец", '<span class="sel-in">Группировать: направление ▾</span><span class="btn s">Колонки</span>'))
    html = html.replace('<div class="toolbar"><span class="sel-in">Представление: Открытые ▾</span><span class="chip">Критичность системы: высокая ×</span><span class="chip">Площадка: Москва ×</span><span class="chip d">+ Фильтр</span><span style="margin-left:auto" class="sel-in">Группировать: система ▾</span></div>',
                        fbar("Открытые", ["Критичность системы: высокая", "Площадка: Москва"], "Тревога, объект, система", '<span class="sel-in">Группировать: система ▾</span>'))
    # одна главная кнопка на экран
    html = html.replace('<span style="margin-left:12px" class="btn s p">Взять в учёт</span>', '<span style="margin-left:12px;border-color:var(--blue);color:var(--blue);font-weight:600" class="btn s">Взять в учёт</span>')
    SEC = 'style="border-color:var(--blue);color:var(--blue)"'
    for lab in ("Проверить по WinRM", "+ Площадка", "Включить", "Сканировать сейчас"):
        html = re.sub(r'(<span[^>]*?)class="btn (s )?p"([^>]*)>' + re.escape(lab) + '<', lambda m: f'{m.group(1)}class="btn {m.group(2) or ""}"{m.group(3)} {SEC}>{lab}<', html)
    # боковая панель — выезжающая, с «×»
    if not is_card:
        html = re.sub(r'<div class="side-r"([^>]*)>', r'<div class="side-r drawer"\1><span class="drawer-x">×</span>', html)
    # шапка: заголовок, если его нет
    if title and "<h1" not in html:
        html = html.replace('<div class="ava">АИ</div></div>', f'<div class="ava">АИ</div></div><div class="ttl"><h1>{title}' + (f' <small>{count}</small>' if count else '') + '</h1></div>', 1)
    return html.replace("</head>", CSS + "</head>", 1)

(OUT / "1280").mkdir(parents=True, exist_ok=True)
for f in list(OUT.glob("*.png")) + list((OUT / "1280").glob("*.png")):
    f.unlink()
names = []
for src, dst, title, count in FILES:
    h = (D / src).read_text()
    (D / f"F-{dst}.html").write_text(fix(h, title, count, dst.split("-",1)[1].startswith(("karta", "monitoring")), dst == "13-ploshchadki"))
    names.append(dst)
print("\n".join(names))
