# Макет 81 (чат 3a, 25.12, замечания стенда №305, 307, 310): Обнаружение → выбрано одно устройство → «Ещё ▾» → «Настроить сбор…».
# Запуск — после gen25.py: берёт его помощники и исходник экрана 14.
import pathlib, importlib.util, builtins, re
D = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("g25", D / "gen25.py"); g = importlib.util.module_from_spec(spec)
_p = builtins.print; builtins.print = lambda *a, **k: None
spec.loader.exec_module(g); builtins.print = _p
f, seg, card, lst, drawer, dot = g.f, g.seg, g.card, g.lst, g.drawer, g.dot
now = lambda rows: card("Действующий сбор", lst(rows))
frm = lambda body: '<div class="frm">' + body + '</div>'
row = lambda label, body: f'<div><div class="lbl">{label}</div>{body}</div>'
def one(ip):  # выбрано одно устройство
    def row(m):
        return m[0] if ip in m[0] else m[0].replace('<tr class="sel">', '<tr class="">').replace('cb on', 'cb')
    pop = r'<div class="(?:pop|bind)[^"]*".*?Привязать</span>\s*</div>\s*</div>'  # окно привязки закрыто
    return lambda h: re.sub(pop, "", re.sub(r'<tr class="sel">.*?</tr>', row, h, flags=re.S), flags=re.S).replace("Выбрано 4", "Выбрано 1")
g.z.inject("22-obnaruzhenie.html", "t-81-sbor-ssh.html", drawer("Настроить сбор", "", "10.10.6.40 · pg-bill-03 · порты 22, 5432",
  card("Подключение", frm(row("Способ", seg(["SSH", "WinRM", "WMI", "SNMP", "Другой ▾"], "SSH")) + f("Порт", "2222") + f("Учётка", "ssh-collect ▾")
    + f("Отпечаток ключа хоста", "запомнить при первом подключении") + f("Период", "раз в час ▾")))
  + now([("Нет", "")]), ["Сохранить и собрать", "Отмена"]), g.EX, fix=one("10.10.6.40<"))
g.z.inject("22-obnaruzhenie.html", "t-82-sbor-wmi.html", drawer("Настроить сбор", "", "10.10.4.57 · msk1-app-0431 · порты 135, 445, 3389, 5985",
  card("Подключение", frm(row("Способ", seg(["SSH", "WinRM", "WMI", "SNMP", "Другой ▾"], "WMI")) + f("Порт", "135") + f("Учётка", "CORP\\svc-collect ▾") + f("Период", "раз в час ▾")))
  + now([("WinRM · 5986", dot("ok", "4 мин назад")), ("После сохранения", "заменится на WMI")]), ["Сохранить и собрать", "Отмена"]), g.EX, fix=one("10.10.4.57<"))
