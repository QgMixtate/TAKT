"""Макеты 20–21 (ISSUES №159): «Вход в ТАКТ» в карточке сотрудника «Оргструктуры». Решения пользователя 03.12:
сотрудник из AD входит паролем AD, роль ему даёт администратор в ТАКТ; можно создать и локальную учётку с ролью;
пароль локальной — разовый, при первом входе — смена. Стиль — C53 (base.css), данные — демо."""
import pathlib, importlib.util, builtins
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g55", D / "gen55.py"); g = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(g); builtins.print = _p
top, page55 = g.top, g.page55

extra = '''<style>
.org{display:flex;flex:1;min-height:0}
.tree{width:230px;background:#fff;border-right:1px solid var(--line);padding:12px 10px;font-size:13px}
.tree div{display:flex;justify-content:space-between;padding:6px 8px;border-radius:6px}.tree div b{font-weight:400;color:var(--muted)}
.tree .on{background:#EEF5FB;font-weight:600}.tree .in{padding-left:24px}
.list{flex:1;padding:14px 16px;display:flex;flex-direction:column;gap:10px;min-width:0}
.sw{display:inline-block;width:30px;height:17px;border-radius:9px;background:var(--ok);position:relative;vertical-align:-4px;margin-right:6px}.sw:after{content:'';position:absolute;right:2px;top:2px;width:13px;height:13px;border-radius:50%;background:#fff}
.sw.off{background:#C3CAD4}.sw.off:after{right:auto;left:2px}
.blk{border:1px solid #CFE2EF;border-radius:8px;background:#F7FBFE}
.blk h4{font-size:13.5px;font-weight:600;padding:10px 12px;border-bottom:1px solid #E1EDF6;display:flex;align-items:center;gap:8px}
.blk .p{padding:10px 12px;display:flex;flex-direction:column;gap:9px;font-size:12.5px}
.row{display:flex;align-items:center;gap:8px}.row>span.t{flex:1;line-height:1.4}.row small{color:var(--muted);width:118px;flex:none}
.pw{font:600 17px/1.2 ui-monospace,monospace;letter-spacing:1px;background:#fff;border:1px dashed var(--magenta);border-radius:6px;padding:9px 12px;color:var(--text)}
.dlg{position:absolute;left:520px;top:170px;width:560px;background:#fff;border-radius:10px;box-shadow:0 12px 40px rgba(15,26,43,.25);z-index:10}
.dlg h3{font-family:Manrope;font-size:17px;padding:16px 18px 6px}.dlg .p{padding:6px 18px 16px;display:flex;flex-direction:column;gap:10px;font-size:13px}
.shade{position:absolute;inset:0;background:rgba(15,26,43,.35);z-index:9}
.login{position:absolute;left:250px;top:600px;width:430px;background:#fff;border:1px solid var(--line);border-radius:10px;box-shadow:0 6px 20px rgba(0,0,0,.08);z-index:11}
.login h3{font-family:Manrope;font-size:16px;padding:14px 16px 4px}.login .p{padding:6px 16px 14px;display:flex;flex-direction:column;gap:8px;font-size:12.5px}
.in{border:1px solid var(--line);border-radius:6px;padding:7px 10px;background:#fff;color:var(--muted)}
</style>'''

people = [("Аксенова Мария", "AD", "оператор", "ok", "сегодня 09:12", True), ("Белов Игорь", "AD", "—", "", "", False),
          ("Гусев Павел", "AD", "администратор", "ok", "вчера 18:40", False), ("Дежурная смена", "команда", "", "", "", False),
          ("Ершова Анна", "локальная", "просмотр", "wa", "ещё не входила", False), ("Котов Сергей", "AD", "заявитель (портал)", "ok", "28.11", False),
          ("Лебедев Олег", "AD", "оператор · вход запрещён", "gr", "15.11", False)]
rows = "".join(f'<tr class="{"sel" if s else ""}"><td><b style="font-weight:500">{n}</b></td><td class="t2">{o}</td><td>{("<span class=\'dot " + d + "\'></span>" if d else "") + (r or "<span class=muted>нет входа</span>")}</td><td class="t2">{l}</td></tr>' for n, o, r, d, l, s in people)

tree = '''<div class="tree"><div class="on">Все сотрудники<b>214</b></div><div>С входом в ТАКТ<b>23</b></div><div>Без команды<b>41</b></div>
<div style="margin-top:8px;color:var(--muted);font-size:11px;letter-spacing:.6px">КОМАНДЫ</div><div>Дежурная смена<b>6</b></div><div class="in">Группа приложений<b>9</b></div><div>Сеть и связь<b>5</b></div><div>Сервис-деск<b>12</b></div></div>'''

listing = '''<div class="list"><div class="toolbar"><span class="sel-in" style="width:320px;color:var(--muted);font-weight:400">Имя, логин, команда</span><span class="chip">Вход в ТАКТ: любой ▾</span><span class="chip d">+ Фильтр</span><span style="margin-left:auto" class="btn">+ Сотрудник или команда</span></div>
<div class="card" style="overflow:hidden"><table><thead><tr><th>Сотрудник / команда</th><th>Источник</th><th>Вход в ТАКТ (роль)</th><th>Последний вход</th></tr></thead><tbody>''' + rows + '''</tbody></table></div>
<div class="note">Колонка «Вход в ТАКТ» и фильтр «С входом в ТАКТ» — кто может работать в ТАКТ и с какой ролью. Учётки больше не заводятся консолью на сервере (кроме первого администратора).</div></div>'''

side20 = '''<div class="side-r"><div><h2 style="font-family:Manrope;font-size:19px">Аксенова Мария</h2><div class="muted" style="font-size:12.5px;margin-top:2px">Сотрудник · AD: m.aksenova · Группа приложений</div></div>
<dl class="kv"><dt>Контакт</dt><dd>m.aksenova@corp.local</dd><dt>Отвечает за</dt><dd>312 активов · 4 системы</dd><dt>Состояние</dt><dd><span class="tag g">действует</span></dd></dl>
<div class="blk"><h4>Вход в ТАКТ <span class="tag b">учётка AD</span></h4><div class="p">
 <div class="row"><small>Как входит</small><span class="t">логин <b>m.aksenova</b> и пароль AD — проверяет каталог, в ТАКТ пароль не хранится</span></div>
 <div class="row"><small>Роль</small><span class="sel-in">Оператор ▾</span><span class="muted t">админ · оператор · просмотр · заявитель</span></div>
 <div class="row"><small>Вход</small><span class="sw"></span>разрешён</div>
 <div class="row"><small>Последний вход</small><span class="t">сегодня 09:12 · 2 сессии · <a>Завершить сессии</a></span></div>
 <div class="row"><small>Роль назначил</small><span class="t">администратор · 02.12 14:05 (журнал аудита)</span></div>
</div></div>
<div class="note">Роль даёт только администратор ТАКТ — группы AD на права не влияют. Если учётка в AD отключена или удалена, вход в ТАКТ прекращается при следующей синхронизации, роль сохраняется в истории.</div>
<div class="card"><h3>Сотрудник без входа (например, Белов Игорь)</h3><div style="padding:10px 12px;display:flex;flex-direction:column;gap:8px;font-size:12.5px">
 <div><span class="btn p">Разрешить вход в ТАКТ…</span></div>
 <div class="muted">Для сотрудника из AD — вход учёткой AD с выбранной ролью. Для сотрудника без AD — локальная учётка: логин, роль, разовый пароль.</div></div></div>
</div>'''

inner20 = extra + top('Администрирование / <b>Оргструктура</b>') + '<div class="kpis"><div class="kpi on"><b>214</b>сотрудников</div><div class="kpi"><b>23</b>входят в ТАКТ</div><div class="kpi"><b>3</b>администратора</div><div class="kpi w"><b>1</b>ещё не сменил разовый пароль</div></div><div class="org">' + tree + listing + side20 + '</div>'
page55("20-vhod-v-takt-ad.html", "Оргструктура", inner20)

side21 = '''<div class="side-r"><div><h2 style="font-family:Manrope;font-size:19px">Ершова Анна</h2><div class="muted" style="font-size:12.5px;margin-top:2px">Сотрудник · заведена в ТАКТ (не из AD) · Сервис-деск</div></div>
<div class="blk"><h4>Вход в ТАКТ <span class="tag">локальная учётка</span></h4><div class="p">
 <div class="row"><small>Логин</small><b>a.ershova</b></div>
 <div class="row"><small>Роль</small><span class="sel-in">Просмотр ▾</span></div>
 <div class="row"><small>Вход</small><span class="sw"></span>разрешён</div>
 <div class="row"><small>Пароль</small><span class="tag y">разовый · ждёт смены при первом входе</span></div>
 <div class="row"><small></small><span class="t"><a>Сбросить пароль…</a> <span class="muted">— новый разовый; старый пароль и все сессии отменяются</span></span></div>
</div></div></div>'''

dialog = '''<div class="shade"></div><div class="dlg"><h3>Разрешить вход в ТАКТ — Ершова Анна</h3><div class="p">
 <div class="row"><small style="width:110px;color:var(--muted)">Учётка</small><span class="tag">локальная (сотрудника нет в AD)</span></div>
 <div class="row"><small style="width:110px;color:var(--muted)">Логин</small><span class="sel-in" style="width:220px">a.ershova</span></div>
 <div class="row"><small style="width:110px;color:var(--muted)">Роль</small><span class="sel-in">Просмотр ▾</span></div>
 <div style="border-top:1px solid var(--line-2);padding-top:10px"><b>Разовый пароль</b> — показан один раз, передайте сотруднику:</div>
 <div class="row"><span class="pw">Xq7m-Ld2p-9vKc-Hw4t</span><span class="btn s">Копировать</span></div>
 <div class="muted" style="line-height:1.45">Действует 24 ч и только для первого входа: сразу после входа ТАКТ попросит задать свой пароль (не короче 16 символов). В журнал аудита пишется факт выдачи, сам пароль — нигде не хранится и не логируется.</div>
 <div class="row" style="justify-content:flex-end"><span class="btn">Закрыть</span></div></div></div>'''

login = '''<div class="login"><div style="padding:8px 16px 0;font-size:11px;color:var(--muted);letter-spacing:.5px">ЭКРАН СОТРУДНИКА ПРИ ПЕРВОМ ВХОДЕ</div><h3>Смена разового пароля</h3><div class="p"><div class="muted">Вы вошли разовым паролем. Задайте свой, чтобы продолжить.</div>
 <div class="in">Новый пароль (не короче 16 символов)</div><div class="in">Повторите пароль</div><div><span class="btn p">Сохранить и войти</span></div></div></div>'''

inner21 = extra + top('Администрирование / <b>Оргструктура</b>') + '<div class="kpis"><div class="kpi on"><b>214</b>сотрудников</div><div class="kpi"><b>23</b>входят в ТАКТ</div><div class="kpi"><b>3</b>администратора</div><div class="kpi w"><b>1</b>ещё не сменил разовый пароль</div></div><div class="org" style="position:relative">' + tree + listing + side21 + dialog + login + '</div>'
page55("21-vhod-v-takt-lokalnaya.html", "Оргструктура", inner21)
print("ok")
