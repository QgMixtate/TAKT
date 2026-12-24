# Протоколы сбора: что есть, чего нет, порядок (проект, 24.12)

Основание: пользователь 24.12 — «не все протоколы сбора завезли, надо все по максимуму учесть, пример SMB». Это отменяет строку
«не входит» в [C57](C57-platform-connectors.md) для WMI/DCOM и NETCONF. **Порядок ниже ждёт «да» пользователя.**

## Есть
Агент Linux/Windows; SSH (Linux, KVM); WinRM (NTLM, Kerberos, HTTPS; Hyper-V); SNMPv3 authPriv; vSphere, oVirt/zVirt, Proxmox, Redfish,
Kubernetes; Yandex, VK, SberCloud; AD/LDAPS; обратный DNS; ICMP, TCP, ARP; сертификаты TLS; автономный аудит; CSV.

## Проверка SNMP
Сборщик проверен на настоящем агенте net-snmp 5.9 (на нём же построен SNMP в VyOS): SHA, SHA-256, SHA-512 с AES и AES-256 работают, неверный
ключ даёт отказ входа, система, интерфейсы, адреса и ARP читаются. Тест `TestLiveNetSNMP` запускается там, где установлен `snmpd`.
Сам VyOS не запускался. **Не проверено на железе:** LLDP, таблица MAC, VLAN и LACP — на net-snmp без моста они пустые.

Проверка на стенде: одна ВМ VyOS (1 ядро, 1 ГБ, 10 ГБ) в 10.170.108.0/24, на ней SNMPv3 и LLDP — команды:
```
set service snmp v3 engineid 000000000000000000000002
set service snmp v3 view all oid 1
set service snmp v3 group ro mode ro
set service snmp v3 group ro seclevel priv
set service snmp v3 group ro view all
set service snmp v3 user takt group ro
set service snmp v3 user takt auth type sha
set service snmp v3 user takt auth plaintext-password <вводит пользователь>
set service snmp v3 user takt privacy type aes
set service snmp v3 user takt privacy plaintext-password <вводит пользователь>
set service lldp interface all
```
Команды написаны по памяти о VyOS 1.4, на VyOS не выполнялись; ВМ создаёт пользователь.

## Чего нет — предлагаемый порядок
| № | Протокол | Даёт | Объём | Замечание |
|---|---|---|---|---|
| 1 | SSH на Windows | Windows без WinRM, тот же набор данных | малый | сценарий сбора WinRM уже есть, меняется только доставка |
| 2 | SNMPv2c; AES-256 в варианте Cisco | старые коммутаторы, принтеры, ИБП; Cisco с AES-256 | малый | community идёт по сети открыто: по умолчанию выключено, включает администратор |
| 3 | Профили SNMP: принтеры, ИБП, СХД | модель, серийный номер, заряд, тонер, ёмкость | средний | нужны образцы ответов устройств |
| 4 | SMB + управление службами Windows (№212) | установка агента там, где закрыт WinRM | средний | нужен локальный администратор; 445/tcp |
| 5 | Командная строка сетевых ОС по SSH | модель, версия, серийный номер, соседи: VyOS, MikroTik, Cisco, Huawei, Eltex | средний | только команды просмотра, список закрыт в коде |
| 6 | WMI/DCOM | Windows без WinRM, SSH и агента | большой | 135/tcp и динамические порты; сначала опыт с библиотекой |
| 7 | IPMI | «железо» старых серверов без Redfish | средний | 623/udp, только чтение |
| 8 | NETCONF/RESTCONF, OpenStack, Docker API | по запросу заказчика | — | без заказчика проверять не на чем |

Каждому пункту нужны новый вид учётных данных (миграция, контракт C58), поле в Web и проверка на стенде. Контракт C03 не меняется.
