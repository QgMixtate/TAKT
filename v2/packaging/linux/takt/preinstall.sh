#!/bin/sh
# C56.01: перед установкой ${NAME}. Центр — systemd ≥ 247 (LoadCredential); 241–246 (Astra 1.7) — вариант служб без
# LoadCredential (решение пользователя 24.12); старее 241 (Rocky 8) — не ставится.
set -e
v=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | tr -dc 0-9)
if [ -n "$v" ] && [ "$v" -lt 241 ]; then
  echo "${NAME}: нужен systemd 241 или новее (сейчас $v). На этой ОС ставятся только takt-collector и takt-agent." >&2
  exit 1
fi
exit 0
