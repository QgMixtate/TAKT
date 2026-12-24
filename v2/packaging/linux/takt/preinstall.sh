#!/bin/sh
# C56.01: перед установкой ${NAME}. Центр работает только с systemd ≥ 247 (LoadCredential) — решение пользователя 24.12.
set -e
v=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | tr -dc 0-9)
if [ -n "$v" ] && [ "$v" -lt 247 ]; then
  echo "${NAME}: нужен systemd 247 или новее (сейчас $v). На этой ОС ставятся только takt-collector и takt-agent." >&2
  exit 1
fi
exit 0
