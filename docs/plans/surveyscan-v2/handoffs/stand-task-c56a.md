# Задание стенду (awm.local): C56а — разведка Astra 1.7.5 и Ubuntu 24.04 для поставки (только чтение)

**Зачем:** C56.01 (пакеты центра под Astra). Вживую поставку проверяем на двух ОС стенда (решение пользователя 24.12): Astra 1.7.5 и ВМ центра Ubuntu 24.04. Нужны факты с живой Astra: версии PostgreSQL и systemd, режим защищённости,
ЗПС. **Ничего не ставить и не менять**, кроме п. 4 (только с «да» пользователя). Выдать — решение пользователя 24.12: после C58л (очередь стенда — по одному заданию).

**Правила:** как в [C58к](stand-task-c58k.md): секреты и ФИО не писать; непроверяемое — «не проверено» с причиной.

## 1. Система (ВМ с Astra 1.7.5, где в №27 ставился deb)
1. `cat /etc/astra_version`; `astra-modeswitch get` (или `astra-modeswitch getname`); `uname -r`.
2. `systemctl --version | head -1`; `ldd --version | head -1`.
3. `astra-digsig-control status`; `grep -v '^#' /etc/digsig/digsig_initramfs.conf`; `ls /etc/digsig/keys /etc/digsig/xattr_keys 2>&1`.
4. `astra-mic-control status` и `astra-mac-control status` (если есть).

## 2. PostgreSQL в репозиториях ОС
1. `grep -rh '^deb ' /etc/apt/sources.list /etc/apt/sources.list.d/` (адреса без логинов/паролей).
2. `apt-cache policy postgresql 'postgresql-1[0-9]' 2>/dev/null | grep -E '^[a-z]|Candidate'`.
3. `apt-cache search --names-only '^postgresql-[0-9]+$'`.

## 3. Подпись (только чтение)
1. `which bsign; bsign --version 2>&1 | head -1`; `dpkg -l | grep -E 'bsign|digsig|astra-safepolicy' | awk '{print $2, $3}'`.
2. `bsign -w` (или `--verify`) для `/usr/bin/surveyscan-collector` и `/usr/bin/ls` — есть ли подпись у нашего и у системного.

## 4. Только с «да» пользователя (можно пропустить)
Если есть отдельная ВМ Astra уровня «Воронеж»/«Смоленск» с включённой ЗПС: запустить `/usr/bin/surveyscan-collector version`
из deb №27 — что ответила система (ожидаемо — отказ без подписи), строки `journalctl -k | grep -i digsig | tail -5`. ЗПС не отключать.
Уровень защищённости стенда **не менять**.

## 5. ВМ центра (Ubuntu 24.04, только чтение)
1. `cat /etc/os-release | head -3`; `systemctl --version | head -1`.
2. PostgreSQL центра: где работает (контейнер или пакет ОС), версия (`SHOW server_version`), `apt-cache policy postgresql | grep Candidate`.
3. Что и куда установлено сейчас: `ls /opt/surveyscan`, `systemctl list-units 'surveyscan*' --no-legend`, `dpkg -l | grep -E 'surveyscan|takt'`
   — чтобы пакет `takt-server` не конфликтовал с нынешней установкой.

## Отчёт
Выводы команд по разделам 1–5 (без адресов репозиториев с учётными данными) — в чат C56.
