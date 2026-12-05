#!/usr/bin/env python3
"""Генератор демо-компании (только для показа и оценки иерархии, НЕ проверка). Решения пользователя 04.12 (R-027, чат 3d).

Компания «Демо»: 4 площадки (ЦОД-1, ЦОД-2, офис Москва, филиал СПб) — у каждой свой collector и 2–4 сегмента
(подсети), 4 направления, 20 систем с владельцами, критичностью, средами и компонентами, ~250 хостов. Всё — через
настоящие пути центра:
  * площадки — API /api/v1/sites (C58.01; SQL не нужен);
  * collector площадки — grant из API + /api/v1/machine/enroll, затем настоящий бинарник surveyscan-collector;
  * хост — отдельный источник (agent; часть — acquisition ssh/winrm): grant → регистрация через collector своей
    площадки → подписанное наблюдение C03 (identity/os/network) → квитанция центра; heartbeat — подписанный, через
    collector; метрики C55 — подписанные пакеты агента через collector (VictoriaMetrics центра);
  * системы, среды, компоненты, привязки, метки, ответственные, связи — API Web.
Вставок в БД нет. Часть хостов намеренно «плохие»: устаревшие (сбор 2–6 дней назад), потерянные (больше недели),
без связи (нет heartbeat), клоны ВМ (тот же machine-id → конфликт), не по эталону ОС, тревоги по метрикам.
Детерминирован по --seed (одинаковые имена и раскладка при повторе).

  python3 scripts/demo_company.py plan                     # только раскладка: сколько чего будет
  python3 scripts/demo_company.py run --api https://центр:порт --origin https://web --ca ca.pem \
      --username demo-admin --password-file pw --workdir DIR [--metrics-hosts 60]
  python3 scripts/demo_company.py stop --workdir DIR       # остановить collector'ы демо
Секреты (пароль, ключи, сертификаты) пишутся только в DIR с правами 0600 и никуда не печатаются.
"""
import argparse, base64, concurrent.futures, datetime, hashlib, http.client, ipaddress, json, math, os, random, signal
import socket, ssl, subprocess, sys, threading, time, urllib.parse, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = 20261204

# ── раскладка компании ─────────────────────────────────────────────────────────────────────────────────────────────
# площадка: ключ, имя, резервная команда, префикс /16, сегменты (ключ, третий октет, назначение)
SITES = [
    ('dc1', 'ЦОД-1', 'Дежурная смена ЦОД', '10.11', [('srv', 10, 'серверы приложений'), ('db', 20, 'СУБД и хранилища'), ('virt', 30, 'виртуализация'), ('mgmt', 99, 'управление')]),
    ('dc2', 'ЦОД-2', 'Дежурная смена ЦОД', '10.12', [('srv', 10, 'серверы приложений'), ('dmz', 50, 'DMZ'), ('virt', 30, 'виртуализация')]),
    ('msk', 'Офис Москва', 'ИТ офиса Москва', '10.21', [('srv', 10, 'серверная офиса'), ('vdi', 40, 'VDI'), ('net', 1, 'сетевое оборудование')]),
    ('spb', 'Филиал СПб', 'ИТ филиала СПб', '10.31', [('srv', 10, 'серверная филиала'), ('net', 1, 'сетевое оборудование')]),
]
DIRECTIONS = ['Финансы и учёт', 'Продажи и клиенты', 'ИТ-инфраструктура', 'Рабочие места и связь']
TEAMS = ['ИТ-инфраструктура', 'Команда 1С', 'Группа CRM и e-commerce', 'Группа баз данных', 'Сетевая группа',
         'Служба рабочих мест', 'Информационная безопасность', 'Дежурная смена ЦОД', 'ИТ офиса Москва', 'ИТ филиала СПб']
OS = {
    'w19': ('Windows Server', '2019 Standard', 'amd64'), 'w22': ('Windows Server', '2022 Datacenter', 'amd64'),
    'w16': ('Windows Server', '2016 Standard', 'amd64'), 'astra': ('Astra Linux', '1.7.5 SE', 'amd64'),
    'redos': ('РЕД ОС', '7.3', 'amd64'), 'u22': ('Ubuntu', '22.04', 'amd64'), 'u20': ('Ubuntu', '20.04', 'amd64'),
    'deb': ('Debian', '12', 'amd64'), 'c7': ('CentOS', '7.9', 'amd64'), 'esxi': ('VMware ESXi', '8.0.2', 'amd64'),
    'ios': ('Cisco IOS XE', '17.9', 'arm64'), 'ug': ('UserGate', '7.1', 'amd64'), 'vrp': ('Huawei VRP', '8.211', 'arm64'),
}
BASE = {'w19': 'Windows Server', 'w22': 'Windows Server', 'astra': 'Astra Linux', 'redos': 'РЕД ОС', 'u22': 'Ubuntu',
        'deb': 'Debian', 'esxi': 'VMware ESXi'}


def C(name, code, places, os_key, critical=False, baseline=True, role=None):
    """Компонент: places — [(площадка, сегмент, число хостов)]; эталон ОС — по os_key (если baseline)."""
    return dict(name=name, code=code, places=places, os=os_key, critical=critical, baseline=baseline, role=role)


def S(name, code, direction, crit, owner, team, envs, labels=(), backup=None):
    return dict(name=name, code=code, direction=direction, crit=crit, owner=owner, team=team, envs=envs, labels=list(labels), backup=backup)


SYSTEMS = [
    S('1С:ERP', 'erp', 'Финансы и учёт', 'critical', 'Финансовый директор', 'Команда 1С', [
        ('prod', 'Продуктив', [C('Сервер приложений 1С', 'app', [('dc1', 'srv', 4)], 'w19', True), C('Кластер СУБД', 'db', [('dc1', 'db', 2)], 'astra', True),
                               C('Сервер лицензий', 'lic', [('dc1', 'srv', 1)], 'w19'), C('Веб-публикация', 'web', [('dc2', 'dmz', 2)], 'astra'),
                               C('Терминальные серверы', 'rds', [('msk', 'srv', 3), ('spb', 'srv', 2)], 'w19')]),
        ('dr', 'Резервная площадка', [C('Сервер приложений 1С', 'drapp', [('dc2', 'srv', 2)], 'w19', True), C('СУБД (реплика)', 'drdb', [('dc2', 'srv', 1)], 'astra', True)]),
        ('test', 'Тест', [C('Приложение и СУБД', 'tst', [('dc1', 'srv', 3)], 'w19')]),
        ('dev', 'Разработка', [C('Стенд разработчика', 'dev', [('dc1', 'srv', 2)], 'w22', baseline=False)])], ['КИИ']),
    S('1С:ЗУП', 'zup', 'Финансы и учёт', 'high', 'Директор по персоналу', 'Команда 1С', [
        ('prod', 'Продуктив', [C('Сервер приложений 1С', 'app', [('dc1', 'srv', 2)], 'w19', True), C('СУБД', 'db', [('dc1', 'db', 1)], 'astra', True)]),
        ('test', 'Тест', [C('Приложение и СУБД', 'tst', [('dc1', 'srv', 2)], 'w19')])], ['ПДн']),
    S('Электронный документооборот', 'sed', 'Финансы и учёт', 'medium', 'Руководитель канцелярии', 'Команда 1С', [
        ('prod', 'Продуктив', [C('Веб-сервер', 'web', [('dc1', 'srv', 2)], 'redos'), C('Сервер приложений', 'app', [('dc1', 'srv', 2)], 'redos', True),
                               C('СУБД', 'db', [('dc1', 'db', 1)], 'redos', True), C('Хранилище файлов', 'fs', [('dc1', 'db', 1)], 'redos')]),
        ('test', 'Тест', [C('Всё в одном', 'tst', [('dc1', 'srv', 2)], 'redos')])]),
    S('Казначейство и банк-клиент', 'trs', 'Финансы и учёт', 'high', 'Казначей', 'Команда 1С', [
        ('prod', 'Продуктив', [C('Сервер приложений', 'app', [('dc1', 'srv', 2)], 'w19', True), C('Шлюз банк-клиента', 'gw', [('dc2', 'dmz', 1)], 'w19', True)])], ['КИИ']),
    S('CRM', 'crm', 'Продажи и клиенты', 'critical', 'Коммерческий директор', 'Группа CRM и e-commerce', [
        ('prod', 'Продуктив', [C('Веб-интерфейс', 'web', [('dc1', 'srv', 4)], 'u22', True), C('Сервер приложений', 'app', [('dc1', 'srv', 3)], 'u22', True),
                               C('СУБД PostgreSQL', 'db', [('dc1', 'db', 2)], 'u22', True), C('Кэш Redis', 'redis', [('dc1', 'srv', 2)], 'u22')]),
        ('stage', 'Предпрод', [C('Приложение', 'stg', [('dc2', 'srv', 3)], 'u22')]),
        ('test', 'Тест', [C('Приложение', 'tst', [('dc2', 'srv', 3)], 'u22')])], ['ПДн']),
    S('Интернет-магазин', 'shop', 'Продажи и клиенты', 'critical', 'Директор по e-commerce', 'Группа CRM и e-commerce', [
        ('prod', 'Продуктив', [C('Фронтенд', 'front', [('dc2', 'dmz', 6)], 'deb', True), C('API', 'api', [('dc2', 'srv', 3)], 'deb', True),
                               C('СУБД', 'db', [('dc2', 'srv', 2)], 'deb', True), C('Очереди сообщений', 'mq', [('dc2', 'srv', 2)], 'deb')]),
        ('dr', 'Резервная площадка', [C('Фронтенд и API', 'dr', [('dc1', 'srv', 3)], 'deb')]),
        ('test', 'Тест', [C('Стенд', 'tst', [('dc1', 'srv', 3)], 'deb')])], ['ПДн', 'Внешний доступ']),
    S('Контакт-центр', 'cc', 'Продажи и клиенты', 'high', 'Руководитель контакт-центра', 'Группа CRM и e-commerce', [
        ('prod', 'Продуктив', [C('IP-АТС', 'pbx', [('msk', 'srv', 2)], 'deb', True), C('Запись разговоров', 'rec', [('msk', 'srv', 1)], 'deb'),
                               C('CTI-сервер', 'cti', [('dc1', 'srv', 1)], 'w19')])]),
    S('Склад и логистика (WMS)', 'wms', 'Продажи и клиенты', 'high', 'Директор по логистике', 'Группа CRM и e-commerce', [
        ('prod', 'Продуктив', [C('Сервер приложений WMS', 'app', [('spb', 'srv', 3)], 'astra', True), C('СУБД', 'db', [('spb', 'srv', 1)], 'astra', True),
                               C('Шлюз терминалов сбора данных', 'tsd', [('spb', 'srv', 2)], 'w19')]),
        ('test', 'Тест', [C('Стенд', 'tst', [('dc1', 'srv', 1)], 'astra')])]),
    S('Аналитика и отчётность', 'bi', 'Продажи и клиенты', 'medium', 'Директор по аналитике', 'Группа баз данных', [
        ('prod', 'Продуктив', [C('Хранилище данных', 'dwh', [('dc1', 'db', 2)], 'astra', True), C('ETL', 'etl', [('dc1', 'srv', 2)], 'astra'),
                               C('BI-портал', 'portal', [('dc1', 'srv', 1)], 'w22')]),
        ('dev', 'Разработка', [C('Песочница аналитиков', 'dev', [('dc1', 'srv', 2)], 'u22', baseline=False)])]),
    S('Каталог Active Directory', 'ad', 'ИТ-инфраструктура', 'critical', 'ИТ-директор', 'ИТ-инфраструктура', [
        ('prod', 'Продуктив', [C('Контроллеры домена', 'dc', [('dc1', 'srv', 2), ('dc2', 'srv', 2), ('msk', 'srv', 2), ('spb', 'srv', 2)], 'w22', True),
                               C('DNS и DHCP', 'dns', [('dc1', 'srv', 1), ('dc2', 'srv', 1)], 'w22')])], ['КИИ']),
    S('Корпоративная почта', 'mail', 'ИТ-инфраструктура', 'high', 'ИТ-директор', 'ИТ-инфраструктура', [
        ('prod', 'Продуктив', [C('Почтовые серверы', 'mbx', [('dc1', 'srv', 4)], 'w19', True), C('Почтовый шлюз', 'gw', [('dc2', 'dmz', 2)], 'astra', True)]),
        ('dr', 'Резервная площадка', [C('Почтовые серверы', 'drmbx', [('dc2', 'srv', 2)], 'w19')])], ['Внешний доступ']),
    S('Виртуализация', 'virt', 'ИТ-инфраструктура', 'critical', 'ИТ-директор', 'ИТ-инфраструктура', [
        ('prod', 'Продуктив', [C('Хосты виртуализации ЦОД-1', 'esx', [('dc1', 'virt', 10)], 'esxi', True), C('Хосты виртуализации ЦОД-2', 'esx2', [('dc2', 'virt', 8)], 'esxi', True),
                               C('Управление (vCenter)', 'vc', [('dc1', 'mgmt', 1), ('dc2', 'virt', 1)], 'u22', True)])], ['КИИ']),
    S('Резервное копирование', 'bkp', 'ИТ-инфраструктура', 'high', 'ИТ-директор', 'ИТ-инфраструктура', [
        ('prod', 'Продуктив', [C('Сервер резервного копирования', 'srv', [('dc1', 'db', 1), ('dc2', 'srv', 1)], 'w22', True),
                               C('Прокси копирования', 'proxy', [('dc1', 'virt', 2), ('dc2', 'virt', 2)], 'w22'), C('Объектное хранилище', 's3', [('dc2', 'srv', 2)], 'u22')])]),
    S('Мониторинг и журналы', 'mon', 'ИТ-инфраструктура', 'medium', 'Руководитель группы эксплуатации', 'Информационная безопасность', [
        ('prod', 'Продуктив', [C('Сбор метрик', 'metrics', [('dc1', 'mgmt', 3)], 'u22'), C('SIEM', 'siem', [('dc1', 'mgmt', 2)], 'astra', True),
                               C('Сбор журналов', 'logs', [('dc2', 'srv', 1)], 'u22')])]),
    S('Сеть передачи данных', 'net', 'ИТ-инфраструктура', 'critical', 'ИТ-директор', 'Сетевая группа', [
        ('prod', 'Продуктив', [C('Ядро сети', 'core', [('dc1', 'mgmt', 2), ('dc2', 'virt', 2)], 'ios', True, baseline=False),
                               C('Межсетевые экраны', 'fw', [('dc1', 'mgmt', 2), ('dc2', 'dmz', 2)], 'ug', True, baseline=False),
                               C('Маршрутизаторы офисов', 'rtr', [('msk', 'net', 2), ('spb', 'net', 2)], 'vrp', baseline=False)])], ['КИИ']),
    S('Виртуальные рабочие места (VDI)', 'vdi', 'Рабочие места и связь', 'high', 'Директор по персоналу', 'Служба рабочих мест', [
        ('prod', 'Продуктив', [C('Брокеры подключений', 'broker', [('msk', 'vdi', 2)], 'w22', True), C('Хосты сессий', 'rdsh', [('msk', 'vdi', 16)], 'w22', True),
                               C('Профили пользователей', 'prof', [('msk', 'srv', 1)], 'w22')]),
        ('test', 'Тест', [C('Пилотные хосты сессий', 'tst', [('msk', 'vdi', 2)], 'w22')])]),
    S('Файловые сервисы', 'fs', 'Рабочие места и связь', 'medium', 'Начальник административного отдела', 'Служба рабочих мест', [
        ('prod', 'Продуктив', [C('Файловые серверы', 'srv', [('dc1', 'db', 2), ('msk', 'srv', 1), ('spb', 'srv', 1)], 'w19', True),
                               C('Репликация DFS', 'dfs', [('dc2', 'srv', 1)], 'w19')])]),
    S('Печать и сканирование', 'prn', 'Рабочие места и связь', 'low', 'Начальник административного отдела', 'Служба рабочих мест', [
        ('prod', 'Продуктив', [C('Серверы печати', 'srv', [('msk', 'srv', 1), ('spb', 'srv', 1)], 'w19')])]),
    S('Видеоконференцсвязь', 'vks', 'Рабочие места и связь', 'medium', 'Руководитель аппарата', 'Служба рабочих мест', [
        ('prod', 'Продуктив', [C('Сервер ВКС', 'mcu', [('dc1', 'srv', 1), ('dc2', 'dmz', 1)], 'astra', True), C('Шлюз внешних участников', 'gw', [('dc2', 'dmz', 1)], 'astra')])],
      ['Внешний доступ']),
    S('Корпоративный портал', 'portal', 'Рабочие места и связь', 'medium', 'Руководитель аппарата', 'Служба рабочих мест', [
        ('prod', 'Продуктив', [C('Веб-серверы', 'web', [('dc1', 'srv', 2)], 'redos', True), C('СУБД', 'db', [('dc1', 'db', 1)], 'redos')]),
        ('test', 'Тест', [C('Стенд', 'tst', [('dc1', 'srv', 1)], 'redos')])]),
]
# хосты вне систем (для «хостов вне систем» и разбора): площадка, сегмент, префикс имени, ОС, сколько
UNASSIGNED = [('dc1', 'srv', 'vm-legacy', 'w16', 5), ('dc1', 'virt', 'vm-tmp', 'u20', 4), ('dc2', 'srv', 'vm-old', 'c7', 4),
              ('msk', 'srv', 'srv', 'w19', 4), ('spb', 'srv', 'srv', 'w19', 3), ('msk', 'vdi', 'test-vdi', 'w22', 2), ('spb', 'srv', 'nas', 'deb', 2),
              ('msk', 'srv', 'test', 'u22', 4), ('spb', 'srv', 'vm', 'w19', 3), ('dc2', 'virt', 'vm-tmp', 'u22', 4)]
DEPENDS = [('erp', 'ad', 'вход пользователей'), ('erp', 'virt', 'ВМ продуктива'), ('erp', 'bkp', 'резервные копии базы'), ('zup', 'ad', 'вход пользователей'),
           ('sed', 'mail', 'уведомления'), ('trs', 'erp', 'платёжные документы'), ('crm', 'ad', 'вход пользователей'), ('shop', 'crm', 'заказы и клиенты'),
           ('cc', 'crm', 'карточка клиента'), ('bi', 'erp', 'выгрузка данных'), ('bi', 'crm', 'выгрузка данных'), ('mail', 'ad', 'учётные записи'),
           ('vdi', 'ad', 'вход пользователей'), ('vdi', 'virt', 'хосты сессий'), ('fs', 'ad', 'права доступа'), ('portal', 'ad', 'вход пользователей'),
           ('bkp', 'virt', 'копии ВМ'), ('mon', 'net', 'сбор с сетевых устройств'), ('wms', 'erp', 'остатки и документы'), ('wms', 'ad', 'вход пользователей')]
LABELS = [('КИИ', 'amber'), ('ПДн', 'magenta'), ('Внешний доступ', 'blue'), ('Импортозамещение', 'teal'), ('Вывод из эксплуатации', 'grey')]


def plan(seed=SEED):
    """Детерминированная раскладка: площадки, хосты (имя, площадка, сегмент, IP, ОС, актуальность, способ сбора), связи с компонентами."""
    rnd = random.Random(seed)
    sites = {k: dict(key=k, name=n, fallback=f, prefix=p, segments={s: (o, d) for s, o, d in segs}, next={s: 11 for s, _, _ in segs}) for k, n, f, p, segs in SITES}
    hosts, names = [], set()

    def add(site, seg, name, os_key, system=None, env=None, component=None, critical=False, baseline_os=None):
        s = sites[site]
        octet, _ = s['segments'][seg]
        ip = f"{s['prefix']}.{octet}.{s['next'][seg]}"
        s['next'][seg] += 1
        assert name not in names, name
        names.add(name)
        h = dict(name=name, site=site, segment=seg, ip=ip, prefix=24, os=os_key, system=system, env=env, component=component, critical=critical,
                 machine_uuid=str(uuid.UUID(int=rnd.getrandbits(128), version=4)), mac='02:%02x:%02x:%02x:%02x:%02x' % tuple(rnd.getrandbits(8) for _ in range(5)),
                 baseline_os=baseline_os)
        hosts.append(h)
        return h

    for sysd in SYSTEMS:
        for kind, _, comps in sysd['envs']:
            for c in comps:
                n = 0
                for site, seg, count in c['places']:
                    for _ in range(count):
                        n += 1
                        env_tag = '' if kind == 'prod' else kind + '-'
                        name = f"{site}-{sysd['code']}-{env_tag}{c['code']}{n:02d}"
                        add(site, seg, name, c['os'], sysd['code'], kind, c['name'], c['critical'], BASE.get(c['os']) if c['baseline'] else None)
    for site, seg, prefix, os_key, count in UNASSIGNED:
        for i in range(1, count + 1):
            add(site, seg, f'{site}-{prefix}{i:02d}', os_key)
    # отклонения от эталона: устаревшая ОС на части продуктивных Windows/Linux (обновить не успели)
    for h in rnd.sample([h for h in hosts if h['baseline_os'] == 'Windows Server' and h['env'] == 'prod'], 4):
        h['os'] = 'w16'
    for h in rnd.sample([h for h in hosts if h['baseline_os'] in ('Astra Linux', 'Ubuntu') and h['env'] == 'prod'], 3):
        h['os'] = 'c7'
    # способ сбора: сетевые устройства и ESXi — без агента (SSH), часть Windows — WinRM, часть Linux — SSH
    for h in hosts:
        fam = OS[h['os']][0]
        if h['os'] in ('ios', 'ug', 'vrp', 'esxi'):
            h['acq'] = 'ssh'
        elif fam == 'Windows Server':
            h['acq'] = 'winrm' if rnd.random() < 0.25 else 'agent'
        else:
            h['acq'] = 'ssh' if rnd.random() < 0.25 else 'agent'
    # актуальность: устаревшие и потерянные чаще в тестах, разработке и вне систем; «без связи» — сбор был, контакта нет
    for h in hosts:
        weight = 2.5 if h['env'] in ('test', 'dev', None) else 1.0
        r = rnd.random()
        if r < 0.035 * weight:
            h['fresh'], h['age_min'] = 'lost', rnd.randint(8 * 1440, 40 * 1440)
        elif r < 0.12 * weight:
            h['fresh'], h['age_min'] = 'stale', rnd.randint(30 * 60, 6 * 1440)
        elif r < 0.15 * weight:
            h['fresh'], h['age_min'] = 'silent', rnd.randint(70, 600)
        else:
            h['fresh'], h['age_min'] = 'fresh', rnd.randint(3, 55)
    # клоны ВМ из одного образа: та же machine-id у нового имени → конфликт идентичности в «Разборе»
    clones = []
    for h in rnd.sample([h for h in hosts if h['acq'] == 'agent' and h['fresh'] == 'fresh' and h['env'] in ('test', 'dev', None)], 5):
        c = add(h['site'], h['segment'], h['name'] + '-copy', h['os'])
        c.update(machine_uuid=h['machine_uuid'], acq='agent', fresh='fresh', age_min=rnd.randint(3, 40), clone_of=h['name'])
        clones.append(c)
    # метрики: агенты продуктива со свежим сбором; профили тревог — на части
    pool = [h for h in hosts if h['acq'] == 'agent' and h['fresh'] == 'fresh' and h['env'] == 'prod']
    rnd.shuffle(pool)
    profiles = ['disk_crit', 'disk_warn', 'disk_warn', 'cpu_crit', 'cpu_warn', 'mem_warn', 'service_down', 'cpu_spike_closed', 'disk_warn', 'mem_crit']
    for i, h in enumerate(pool):
        h['metrics'] = profiles[i] if i < len(profiles) else 'normal'
    return dict(sites=sites, hosts=hosts, clones=clones)


def summary(p):
    hosts = p['hosts']
    by = lambda key: {k: sum(1 for h in hosts if h.get(key) == k) for k in sorted({str(h.get(key)) for h in hosts if h.get(key) is not None})}
    return {'sites': len(p['sites']), 'segments': sum(len(s['segments']) for s in p['sites'].values()), 'directions': len(DIRECTIONS), 'systems': len(SYSTEMS),
            'components': sum(len(c) for s in SYSTEMS for _, _, c in s['envs']), 'hosts': len(hosts), 'in_systems': sum(1 for h in hosts if h['system']),
            'by_site': by('site'), 'freshness': by('fresh'), 'acquisition': by('acq'), 'clones': len(p['clones']),
            'metrics_hosts': sum(1 for h in hosts if h.get('metrics')), 'alarm_profiles': sum(1 for h in hosts if h.get('metrics') not in (None, 'normal'))}


# ── транспорт ───────────────────────────────────────────────────────────────────────────────────────────────────────
def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def stamp(t):
    return t.astimezone(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def freeport():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Center:
    """Человеческий API центра (сессия администратора тенанта) и машинные вызовы по mTLS."""

    def __init__(self, api, origin, ca_file, log):
        u = urllib.parse.urlsplit(api)
        self.host, self.port, self.origin, self.ca, self.log = u.hostname, u.port or 443, origin, ca_file, log
        self.ctx = ssl.create_default_context(cafile=ca_file)
        self.cookie = self.csrf = None

    def raw(self, host, port, ctx, method, path, data=None, headers=None, sni=None, timeout=30):
        c = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
        if sni:
            c.sock = ctx.wrap_socket(socket.create_connection((host, port), timeout=timeout), server_hostname=sni)
        h = dict(headers or {})
        body = None
        if data is not None:
            h['Content-Type'] = 'application/json'
            body = json.dumps(data, ensure_ascii=False).encode()
        try:
            c.request(method, path, body=body, headers=h)
            r = c.getresponse()
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None), r.getheader('Set-Cookie')
        finally:
            c.close()

    def login(self, username, password):
        st, s, cookie = self.raw(self.host, self.port, self.ctx, 'POST', '/api/v1/auth/sessions', {'username': username, 'password': password}, {'Origin': self.origin})
        if st != 201:
            raise RuntimeError(f'вход администратора демо: HTTP {st}')
        self.cookie, self.csrf, self.tenant = cookie.split(';', 1)[0], s['csrf_token'], s['tenant_id']

    def api(self, method, path, data=None, ok=(200, 201, 204)):
        h = {'Origin': self.origin, 'Cookie': self.cookie}
        if method != 'GET':
            h['X-CSRF-Token'] = self.csrf
        for attempt in range(15):
            st, body, _ = self.raw(self.host, self.port, self.ctx, method, path, data, h)
            if st == 429 and attempt < 14:
                wait_window()  # лимиты центра — по минутным окнам (grant: 30 в минуту на пользователя)
                continue
            if st == 503 and attempt < 3:
                time.sleep(1 + attempt)
                continue
            break
        if st not in ok:
            raise RuntimeError(f'{method} {path}: HTTP {st} {json.dumps(body, ensure_ascii=False)[:300]}')
        return body

    def pages(self, path, key='items'):
        out, cur = [], ''
        while True:
            sep = '&' if '?' in path else '?'
            page = self.api('GET', path + (sep + 'cursor=' + cur if cur else ''))
            out += page[key]
            cur = page.get('next_cursor') or ''
            if not cur:
                return out


def wait_window():
    time.sleep(61 - time.time() % 60)


def keypair():
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.x509.oid import NameOID
    tls, sign = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'untrusted-subject')])).sign(tls, None)
    return tls, sign, csr


def pem_private(key):
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def raw_public(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def private_write(path, data):
    path = Path(path)
    if path.exists():
        path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return str(path)


def signed(payload, key, key_id, prefix, digest_field='digest'):
    import rfc8785
    canonical = rfc8785.dumps(payload)
    return {'payload': payload, digest_field: hashlib.sha256(canonical).hexdigest(), 'key_id': key_id, 'signature': b64(key.sign(prefix + canonical))}


# ── наполнение ──────────────────────────────────────────────────────────────────────────────────────────────────────
class Demo:
    def __init__(self, center, workdir, collector_bin, log, seed=SEED, workers=8):
        self.c, self.dir, self.bin, self.log, self.seed, self.workers = center, Path(workdir), collector_bin, log, seed, workers
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.collectors, self.agents, self.lock = {}, {}, threading.Lock()
        self.warned = set()

    def grant(self, source, kind, site, collector, sign, csr, acquisition=None):
        from cryptography.hazmat.primitives import serialization
        body = {'tenant_id': self.c.tenant, 'source_id': source, 'source_kind': kind, 'site_id': site, 'collector_id': collector, 'ttl_seconds': 900,
                'csr_sha256': hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest(), 'signing_public_key': b64(raw_public(sign))}
        if acquisition and acquisition != 'agent':
            body['acquisition'] = acquisition
        try:
            return self.c.api('POST', '/api/v1/enrollments', body)
        except RuntimeError as e:
            if 'acquisition' not in body or 'HTTP 429' in str(e):
                raise
            with self.lock:
                if 'acq' not in self.warned:
                    self.warned.add('acq')
                    self.log(f'  способ сбора {acquisition} в grant из API не принят ({str(e)[:80]}) — такие хосты регистрируются как агенты')
            body.pop('acquisition')
            return self.c.api('POST', '/api/v1/enrollments', body)

    # площадки и collector'ы
    def sites(self, p):
        subjects = {s['name']: s['subject_id'] for s in self.c.api('GET', '/api/v1/subjects').get('items', [])}
        for t in TEAMS:
            if t not in subjects:
                subjects[t] = self.c.api('POST', '/api/v1/subjects', {'kind': 'team', 'name': t, 'contact': 'demo-' + str(TEAMS.index(t)) + '@example.invalid'})['subject']['subject_id']
        self.subjects = subjects
        existing = {s['name']: s for s in self.c.api('GET', '/api/v1/sites')['items']}
        for k, s in p['sites'].items():
            if s['name'] not in existing:
                existing[s['name']] = self.c.api('POST', '/api/v1/sites', {'name': s['name'], 'fallback_subject_id': subjects[s['fallback']]})
            s['site_id'] = existing[s['name']]['site_id']
        scopes = {i['site_id']: i['scope_id'] for i in self.c.api('GET', '/api/v1/sources/portable-scopes')['items']}
        for s in p['sites'].values():
            s['scope_id'] = scopes[s['site_id']]
        self.log(f"площадки: {', '.join(s['name'] for s in p['sites'].values())}")

    def collector(self, site):
        from cryptography import x509
        d = self.dir / ('collector-' + site['key'])
        state = d / 'state.json'
        if state.exists():
            info = json.loads(state.read_text())
        else:
            d.mkdir(mode=0o700, exist_ok=True)
            source = str(uuid.uuid4())
            tls, sign, csr = keypair()
            g = self.grant(source, 'collector', site['site_id'], None, sign, csr)
            from cryptography.hazmat.primitives import serialization
            body = {'grant_id': g['grant_id'], 'source_id': source, 'csr_pem': csr.public_bytes(serialization.Encoding.PEM).decode(), 'signing_public_key': b64(raw_public(sign))}
            st, res, _ = self.c.raw(self.c.host, self.c.port, self.c.ctx, 'POST', '/api/v1/machine/enroll', body, {'Authorization': 'Bearer ' + g['enrollment_token']})
            if st != 201:
                raise RuntimeError(f'регистрация collector {site["name"]}: HTTP {st}')
            cert = x509.load_pem_x509_certificate(res['certificate_chain_pem'].encode())
            uris = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
            cid = next(u.rsplit('/', 1)[1] for u in uris if '/kind/collector/' in u)
            port = freeport()
            cfg = {'source_id': source, 'credential_directory': str(d / 'credentials'), 'signing_private_key_file': private_write(d / 'signing.key', pem_private(sign)),
                   'listen': f'127.0.0.1:{port}', 'center_url': f'https://{self.c.host}:{self.c.port}', 'certificate_file': private_write(d / 'tls.pem', res['certificate_chain_pem']),
                   'private_key_file': private_write(d / 'tls.key', pem_private(tls)), 'ca_certificate_file': str(Path(self.c.ca).resolve()), 'spool_directory': str(d / 'spool'),
                   'spool_limit_bytes': 8 << 20}
            private_write(d / 'collector.json', json.dumps(cfg))
            info = {'source': source, 'collector_id': cid, 'port': port}
            private_write(state, json.dumps(info))
        info['name'] = info['source'] + '.collector.invalid'
        pidf = d / 'collector.pid'
        alive = pidf.exists() and Path('/proc/' + pidf.read_text().strip()).exists()
        if not alive:
            log = open(d / 'collector.log', 'ab')
            proc = subprocess.Popen([self.bin, 'run', '--config', str(d / 'collector.json')], stdout=log, stderr=log, start_new_session=True)
            pidf.write_text(str(proc.pid))
        for _ in range(150):
            try:
                if self.c.raw('127.0.0.1', info['port'], self.c.ctx, 'GET', '/health/live', sni=info['name'], timeout=3)[0] == 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.2)
        else:
            raise RuntimeError(f'collector {site["name"]} не запустился (см. {d}/collector.log)')
        site['collector'] = info
        return info

    def register(self, site, h, source, sign, csr):
        from cryptography.hazmat.primitives import serialization
        with self.lock:
            if 'code' not in site:
                site['code'] = self.c.api('POST', '/api/v1/registration-codes', {'source_kind': 'agent', 'site_id': site['site_id'], 'collector_source_id': site['collector']['source'],
                                                                              'max_uses': 1000, 'ttl_hours': 24, 'comment': 'демо-компания: установка агентов ' + site['name']})['code']
        win = 'Windows' in OS[h['os']][0]
        body = {'registration_code': site['code'], 'source_id': source, 'csr_sha256': hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest(),
                'signing_public_key': b64(raw_public(sign)), 'hostname': h['name'], 'inventory_platform': 'windows/amd64' if win else 'linux/amd64'}
        for _ in range(10):
            st, res, _ = self.c.raw(self.c.host, self.c.port, self.c.ctx, 'POST', '/api/v1/registration', body)
            if st != 429:
                break
            wait_window()
        if st not in (200, 201):
            raise RuntimeError(f'регистрация по коду {h["name"]}: HTTP {st} {json.dumps(res, ensure_ascii=False)[:200]}')
        return res['grant']

    # хост = источник, регистрация через collector площадки
    def enroll_host(self, site, h):
        from cryptography.hazmat.primitives import serialization
        col = site['collector']
        d = self.dir / 'agents'
        d.mkdir(mode=0o700, exist_ok=True)
        f = d / (h['name'] + '.json')
        if f.exists():
            a = json.loads(f.read_text())
        else:
            source = str(uuid.uuid4())
            tls, sign, csr = keypair()
            if h['acq'] == 'agent':  # агент — установка по коду регистрации площадки (как массовая установка из Web)
                g = self.register(site, h, source, sign, csr)
            else:  # безагентный сбор collector'ом (SSH/WinRM) — grant администратора с указанием способа
                g = self.grant(source, 'agent', site['site_id'], col['collector_id'], sign, csr, h['acq'])
            body = {'grant_id': g['grant_id'], 'source_id': source, 'csr_pem': csr.public_bytes(serialization.Encoding.PEM).decode(), 'signing_public_key': b64(raw_public(sign))}
            for _ in range(10):
                st, res, _ = self.c.raw('127.0.0.1', col['port'], self.c.ctx, 'POST', '/api/v1/machine/enroll', body, {'Authorization': 'Bearer ' + g['enrollment_token']}, sni=col['name'])
                if st != 429:
                    break
                wait_window()
            if st != 201:
                raise RuntimeError(f'регистрация {h["name"]}: HTTP {st}')
            a = {'source': source, 'generation': res['generation_id'], 'key_id': res['signing_key_id'], 'cert': res['certificate_chain_pem'],
                 'tls': pem_private(tls).decode(), 'sign': pem_private(sign).decode(), 'sequence': 0}
            private_write(f, json.dumps(a))
        a['file'] = f
        return a

    def agent_ctx(self, a):
        from cryptography.hazmat.primitives import serialization
        ctx = ssl.create_default_context(cafile=self.c.ca)
        cert = self.dir / 'agents' / (a['file'].stem + '.pem')
        key = self.dir / 'agents' / (a['file'].stem + '.key')
        if not cert.exists():
            private_write(cert, a['cert'])
            private_write(key, a['tls'])
        ctx.load_cert_chain(str(cert), str(key))
        return ctx, serialization.load_pem_private_key(a['sign'].encode(), None)

    def observe(self, site, h, a, now):
        col = site['collector']
        ctx, sign = self.agent_ctx(a)
        with self.lock:
            a['sequence'] += 1
            private_write(a['file'], json.dumps({k: v for k, v in a.items() if k != 'file'}))
        at = stamp(now - datetime.timedelta(minutes=h['age_min']))
        name, ver, arch = OS[h['os']]
        nets = [{'name': 'eth0' if 'Windows' not in name else 'Ethernet0', 'mac': h['mac'], 'addresses': [{'ip': h['ip'], 'prefix': h['prefix']}]}]
        for i, (ip, pfx) in enumerate(h.get('extra_if', []), 1):
            nets.append({'name': f'ge-0/0/{i}', 'mac': h['mac'][:-2] + '%02x' % ((int(h['mac'][-2:], 16) + i) % 256), 'addresses': [{'ip': ip, 'prefix': pfx}]})
        sec = lambda n, recs: {'name': n, 'collected_at': at, 'status': 'ok', 'collection_complete': True, 'reason_code': 'COLLECTED', 'record_count': len(recs), 'records': recs}
        payload = {'schema_version': {'major': 1, 'minor': 0}, 'observation_id': str(uuid.uuid4()), 'tenant_id': self.c.tenant,
                   'origin': {'source_id': a['source'], 'source_kind': 'agent', 'generation_id': a['generation']}, 'source_record': {'namespace': 'host', 'source_local_id': 'host'},
                   'scope': {'site_id': site['site_id'], 'network_scope_id': site['scope_id']}, 'source_sequence': str(a['sequence']), 'collected_at': at, 'clock_quality': 'trusted',
                   'identity_candidates': [{'kind': 'machine_uuid', 'namespace': 'machine-id', 'value': h['machine_uuid']}, {'kind': 'hostname', 'namespace': 'dns', 'value': h['name']},
                                           {'kind': 'mac', 'namespace': 'mac', 'value': h['mac']}],
                   'sections': [sec('identity', [{'hostname': h['name'], 'machine_uuid': h['machine_uuid']}]), sec('os', [{'name': name, 'version': ver, 'architecture': arch}]), sec('network', nets)]}
        batch = {'schema_version': {'major': 1, 'minor': 0}, 'tenant_id': self.c.tenant, 'delivery_id': str(uuid.uuid4()),
                 'records': [signed(payload, sign, a['key_id'], b'SURVEYSCAN-OBSERVATION-V1\n')]}
        st, _, _ = self.c.raw('127.0.0.1', col['port'], ctx, 'POST', '/api/v1/machine/observations', batch, sni=col['name'])
        if st not in (200, 202):
            raise RuntimeError(f'наблюдение {h["name"]}: HTTP {st}')
        for _ in range(200):
            st, res, _ = self.c.raw('127.0.0.1', col['port'], ctx, 'GET', '/api/v1/machine/deliveries/' + batch['delivery_id'], sni=col['name'])
            if st == 200 and res and 'payload' in res:
                r = res['payload']['results'][0]
                h['disposition'] = r.get('disposition')
                return r
            time.sleep(.15)
        raise RuntimeError(f'нет квитанции центра для {h["name"]}')

    def heartbeat(self, site, a):
        col = site['collector']
        ctx, sign = self.agent_ctx(a)
        for _ in range(10):  # выдача challenge ограничена по collector'у (60 в минуту)
            st, ch, _ = self.c.raw('127.0.0.1', col['port'], ctx, 'POST', '/api/v1/machine/heartbeat-challenges', {'source_ids': [a['source']], 'purpose': 'heartbeat'}, sni=col['name'])
            if st not in (429, 503):
                break
            wait_window()
        if st != 200:
            raise RuntimeError(f'heartbeat challenge: HTTP {st}')
        ch = ch['challenges'][0]
        with self.lock:
            a['hb'] = a.get('hb', 0) + 1
            private_write(a['file'], json.dumps({k: v for k, v in a.items() if k != 'file'}))
        payload = {'schema_version': {'major': 1, 'minor': 0}, 'heartbeat_id': str(uuid.uuid4()), 'tenant_id': self.c.tenant,
                   'origin': {'source_id': a['source'], 'source_kind': 'agent', 'generation_id': a['generation']}, 'challenge_id': ch['challenge_id'], 'nonce': ch['nonce'],
                   'heartbeat_sequence': str(a['hb']), 'sent_at': stamp(datetime.datetime.now(datetime.timezone.utc))}
        st, _, _ = self.c.raw('127.0.0.1', col['port'], ctx, 'POST', '/api/v1/machine/heartbeats', signed(payload, sign, a['key_id'], b'SURVEYSCAN-HEARTBEAT-V1\n'), sni=col['name'])
        if st != 200:
            raise RuntimeError(f'heartbeat: HTTP {st}')

    def metrics(self, site, h, a, now):
        """24 часа окон по 5 минут (12 пакетов по 24 точки), профиль задаёт тревоги в конце или «прошедший» всплеск."""
        col = site['collector']
        ctx, sign = self.agent_ctx(a)
        rnd = random.Random(h['name'])
        prof = h['metrics']
        end = now.replace(second=0, microsecond=0) - datetime.timedelta(minutes=now.minute % 5)
        windows = [end - datetime.timedelta(minutes=5 * i) for i in range(287, -1, -1)]
        win = 'Windows' in OS[h['os']][0]
        mem_total = rnd.choice([8192, 16384, 32768, 65536])
        disk_total = rnd.choice([100, 200, 500, 1000])
        disk0 = rnd.uniform(35, 70)
        services = ['W32Time', 'WinRM'] if win else ['sshd', 'chronyd']
        if h['component'] and '1С' in h['component']:
            services.append('1C:Enterprise 8.3 Server Agent')
        points = []
        for i, w in enumerate(windows):
            tail = len(windows) - i  # окон до конца
            daily = math.sin((w.hour + w.minute / 60 - 9) / 24 * 2 * math.pi)
            cpu = max(1, min(99, 22 + 15 * daily + rnd.gauss(0, 4)))
            mem = max(5, min(99, 55 + 6 * daily + rnd.gauss(0, 2)))
            disk = min(99, disk0 + i * 0.004)
            down = False
            if prof == 'disk_crit':
                disk = min(99.5, 93 + i * 0.012)
            elif prof == 'disk_warn':
                disk = 86 + i * 0.006
            elif prof == 'cpu_crit' and tail <= 8:
                cpu = rnd.uniform(93, 99)
            elif prof == 'cpu_warn' and tail <= 6:
                cpu = rnd.uniform(82, 88)
            elif prof == 'mem_warn' and tail <= 12:
                mem = rnd.uniform(91, 94)
            elif prof == 'mem_crit' and tail <= 6:
                mem = rnd.uniform(96, 98.5)
            elif prof == 'service_down' and tail <= 3:
                down = True
            elif prof == 'cpu_spike_closed' and 40 <= tail <= 50:
                cpu = rnd.uniform(94, 99)
            spread = lambda v: {'min': round(max(0, v - rnd.uniform(1, 6)), 1), 'avg': round(v, 1), 'max': round(min(100, v + rnd.uniform(1, 8)), 1)}
            points.append({'window_end': stamp(w), 'window_seconds': 300, 'cpu_pct': spread(cpu), 'memory_pct': spread(mem), 'memory_total_mb': mem_total,
                           'disks': [{'mount': 'C:' if win else '/', 'used_pct': round(disk, 1), 'total_gb': disk_total}],
                           'net_in_bps': round(rnd.uniform(2e5, 4e6)), 'net_out_bps': round(rnd.uniform(1e5, 2e6)), 'uptime_seconds': 86400 * 12 + i * 300,
                           'services': [{'name': s, 'running': not (down and s == services[-1])} for s in services]})
        stored = 0
        for k in range(0, len(points), 24):
            batch = {'major': 1, 'batch_id': str(uuid.uuid4()), 'tenant_id': self.c.tenant, 'origin': {'source_id': a['source'], 'source_kind': 'agent', 'generation_id': a['generation']},
                     'sent_at': stamp(datetime.datetime.now(datetime.timezone.utc)), 'points': points[k:k + 24]}
            st, res, _ = self.c.raw('127.0.0.1', col['port'], ctx, 'POST', '/api/v1/machine/metrics', signed(batch, sign, a['key_id'], b'SURVEYSCAN-METRICS-V1\n', 'payload_sha256'), sni=col['name'])
            if st != 200:
                raise RuntimeError(f'метрики {h["name"]}: HTTP {st}')
            if res and res.get('stored'):
                stored += 1
            elif res and res.get('reason') and 'metrics' not in self.warned:
                self.warned.add('metrics')
                self.log(f"  метрики не сохранены центром: {res['reason']} (VictoriaMetrics не настроена?)")
                return 0
        return stored

    def hosts(self, p):
        now = datetime.datetime.now(datetime.timezone.utc)
        sites = p['sites']
        # сетевые устройства ядра и маршрутизаторы — интерфейсы во всех сегментах своей площадки (схема сети)
        for h in p['hosts']:
            if h['os'] in ('ios', 'ug', 'vrp'):
                s = sites[h['site']]
                h['extra_if'] = [(f"{s['prefix']}.{o}.{1 + (int(h['name'][-2:]) - 1)}", 24) for seg, (o, _) in s['segments'].items() if seg != h['segment']]
        originals = [h for h in p['hosts'] if not h.get('clone_of')]
        clones = [h for h in p['hosts'] if h.get('clone_of')]

        def one(h):
            s = sites[h['site']]
            a = self.enroll_host(s, h)
            self.agents[h['name']] = a
            r = self.observe(s, h, a, now)
            if h['fresh'] == 'fresh' and h['acq'] == 'agent':
                self.heartbeat(s, a)
            return r

        done = 0
        for group in (originals, clones):  # клоны — после оригиналов (иначе конфликт не с кем)
            with concurrent.futures.ThreadPoolExecutor(self.workers) as ex:
                for f in concurrent.futures.as_completed([ex.submit(one, h) for h in group]):
                    f.result()
                    done += 1
                    if done % 50 == 0:
                        self.log(f'  хостов принято центром: {done}/{len(p["hosts"])}')
        disp = {}
        for h in p['hosts']:
            disp[h.get('disposition')] = disp.get(h.get('disposition'), 0) + 1
        self.log(f'хосты: {len(p["hosts"])} наблюдений, квитанции центра: {disp}')

    def push_metrics(self, p, limit):
        now = datetime.datetime.now(datetime.timezone.utc)
        chosen = [h for h in p['hosts'] if h.get('metrics')][:limit]
        stored = 0
        with concurrent.futures.ThreadPoolExecutor(self.workers) as ex:
            for f in concurrent.futures.as_completed([ex.submit(self.metrics, p['sites'][h['site']], h, self.agents[h['name']], now) for h in chosen]):
                stored += f.result()
        self.log(f'метрики: {len(chosen)} хостов, пакетов сохранено: {stored}')

    def model(self, p):
        """Направления, системы, среды, компоненты, привязки, метки, ответственные, связи — через API Web."""
        c = self.c
        assets = {a['observed_hostname']: a['asset_uid'] for a in c.pages('/api/v1/assets?limit=200') if a.get('observed_hostname')}
        self.assets = assets
        dirs = {d['name']: d['direction_uid'] for d in c.api('GET', '/api/v1/rsm/directions').get('items', [])}
        for name in DIRECTIONS:
            if name not in dirs:
                dirs[name] = c.api('POST', '/api/v1/rsm/directions', {'name': name})['direction_uid']
        labels = {l['name']: l['label_id'] for l in c.api('GET', '/api/v1/labels').get('items', [])}
        for name, color in LABELS:
            if name not in labels:
                labels[name] = c.api('POST', '/api/v1/labels', {'name': name, 'color': color})['label_id']
        existing = {s['name']: s['service_uid'] for s in c.api('GET', '/api/v1/services').get('items', [])}
        by_comp = {}
        for h in p['hosts']:
            if h['system']:
                by_comp.setdefault((h['system'], h['env'], h['component']), []).append(h['name'])
        uids, bound = {}, 0
        for sysd in SYSTEMS:
            if sysd['name'] in existing:
                uids[sysd['code']] = existing[sysd['name']]
                continue
            sv = c.api('POST', '/api/v1/services', {'name': sysd['name'], 'criticality': sysd['crit']})
            uid = uids[sysd['code']] = sv['service_uid']
            cur = c.api('GET', '/api/v1/rsm/systems/' + uid)
            team = self.subjects[sysd['team']]
            c.api('PATCH', '/api/v1/rsm/systems/' + uid, {'revision': cur['system']['revision'], 'direction_uid': dirs[sysd['direction']], 'business_owner': sysd['owner'],
                                                           'it_subject_id': team, 'backup_subject_id': self.subjects['Дежурная смена ЦОД'],
                                                           'maintenance_window': 'вс 02:00–06:00' if sysd['crit'] in ('critical', 'high') else 'сб 22:00–02:00',
                                                           'on_call': 'дежурная смена ИТ' if sysd['crit'] in ('critical', 'high') else 'рабочее время'})
            for kind, ename, comps in sysd['envs']:
                env = c.api('POST', f'/api/v1/rsm/systems/{uid}/environments', {'kind': kind, 'name': ename})
                for comp in comps:
                    body = {'name': comp['name'], 'critical': comp['critical']}
                    if comp['baseline'] and BASE.get(comp['os']):
                        body['baseline'] = {'os': BASE[comp['os']]}
                    cc = c.api('POST', f"/api/v1/rsm/environments/{env['environment_id']}/components", body)
                    names = by_comp.get((sysd['code'], kind, comp['name']), [])
                    ids = [assets[n] for n in names if n in assets]
                    if ids:
                        c.api('POST', f"/api/v1/rsm/components/{cc['component_id']}/bindings", {'asset_uids': ids})
                        bound += len(ids)
                    if kind == 'prod' and comp['os'] in ('astra', 'redos'):
                        c.api('PUT', f"/api/v1/labels/objects/component/{cc['component_id']}", {'label_ids': [labels['Импортозамещение']]})
                    if 'dmz' in [seg for _, seg, _ in comp['places']]:
                        c.api('PUT', f"/api/v1/labels/objects/component/{cc['component_id']}", {'label_ids': [labels['Внешний доступ']]})
            if sysd['labels']:
                c.api('PUT', f'/api/v1/labels/objects/system/{uid}', {'label_ids': [labels[l] for l in sysd['labels']]})
        for h in p['hosts']:
            if h['name'].startswith(('dc1-vm-legacy', 'dc2-vm-old')) and h['name'] in assets:
                c.api('PUT', f"/api/v1/labels/objects/host/{assets[h['name']]}", {'label_ids': [labels['Вывод из эксплуатации']]})
        rel = {(r['from']['id'], r['to']['id']) for r in c.api('GET', '/api/v1/relations').get('items', [])} if self._has('/api/v1/relations') else set()
        for a, b, note in DEPENDS:
            if (uids[a], uids[b]) not in rel:
                c.api('POST', '/api/v1/relations', {'relation_type': 'depends_on', 'from': {'kind': 'service', 'id': uids[a]}, 'to': {'kind': 'service', 'id': uids[b]}, 'note': note})
        self.log(f'модель: {len(DIRECTIONS)} направления, {len(uids)} систем, привязано хостов: {bound}, связей: {len(DEPENDS)}')
        # ответственные: хосты системы → её ИТ-команда (остальные — резервная команда площадки)
        teams = {}
        for h in p['hosts']:
            if h['system'] and h['name'] in assets:
                code = next(s['team'] for s in SYSTEMS if s['code'] == h['system'])
                teams.setdefault(code, []).append(assets[h['name']])
        assigned = 0
        for team, ids in teams.items():
            items = []
            for uid in ids:
                items.append({'asset_uid': uid, 'expected_version': c.api('GET', f'/api/v1/assets/{uid}/assignments')['version']})
            for k in range(0, len(items), 200):
                r = c.api('POST', '/api/v1/assignments/bulk', {'role': 'accountable', 'subject_id': self.subjects[team], 'items': items[k:k + 200]}, ok=(200, 412))
                assigned += r.get('applied', 0)
        self.log(f'ответственные: назначено {assigned} хостам')
        c.api('POST', '/api/v1/rsm/recompute', {})

    def _has(self, path):
        try:
            self.c.api('GET', path)
            return True
        except RuntimeError:
            return False

    def run(self, p, metrics_limit):
        self.sites(p)
        for s in p['sites'].values():
            self.collector(s)
        self.log('collector’ы площадок запущены: ' + ', '.join(f"{s['name']}" for s in p['sites'].values()))
        self.hosts(p)
        self.push_metrics(p, metrics_limit)
        self.model(p)
        open_alarms = len(self.c.api('GET', '/api/v1/monitoring/alarms').get('items', [])) if self._has('/api/v1/monitoring/alarms') else 0
        conflicts = len(self.c.api('GET', '/api/v1/reconciliation/conflicts').get('items', []))
        out = {**summary(p), 'open_alarms': open_alarms, 'open_conflicts': conflicts}
        private_write(self.dir / 'demo-summary.json', json.dumps(out, ensure_ascii=False, indent=1))
        return out


def stop(workdir):
    n = 0
    for pidf in Path(workdir).glob('collector-*/collector.pid'):
        pid = int(pidf.read_text().strip())
        try:
            os.kill(pid, signal.SIGTERM)
            n += 1
        except ProcessLookupError:
            pass
        pidf.unlink()
    return n


def main():
    ap = argparse.ArgumentParser(description='Генератор демо-компании (только показ)')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sp = sub.add_parser('plan')
    sp.add_argument('--seed', type=int, default=SEED)
    sr = sub.add_parser('run')
    sr.add_argument('--api', required=True, help='HTTPS центра, напр. https://127.0.0.1:8443')
    sr.add_argument('--origin', required=True, help='публичный origin Web (заголовок Origin для сессии)')
    sr.add_argument('--ca', required=True, help='CA центра (PEM)')
    sr.add_argument('--username', required=True)
    sr.add_argument('--password-file', required=True)
    sr.add_argument('--workdir', required=True, help='каталог ключей демо-источников (0700)')
    sr.add_argument('--collector-bin', default=str(ROOT / '.dist/surveyscan-collector'))
    sr.add_argument('--metrics-hosts', type=int, default=60)
    sr.add_argument('--seed', type=int, default=SEED)
    st = sub.add_parser('stop')
    st.add_argument('--workdir', required=True)
    a = ap.parse_args()
    if a.cmd == 'plan':
        print(json.dumps(summary(plan(a.seed)), ensure_ascii=False, indent=1))
    elif a.cmd == 'stop':
        print(f'остановлено collector’ов: {stop(a.workdir)}')
    else:
        c = Center(a.api, a.origin, a.ca, print)
        c.login(a.username, Path(a.password_file).read_text().strip())
        out = Demo(c, a.workdir, a.collector_bin, print, a.seed).run(plan(a.seed), a.metrics_hosts)
        print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
