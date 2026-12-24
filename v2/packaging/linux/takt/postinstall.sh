#!/bin/sh
# C56.01: после установки/обновления ${NAME} (deb: configure; rpm: 1 — установка, 2 — обновление).
# Служба запускается (и при обновлении перезапускается, с миграциями до неё), только если есть ${READY}
# — его готовит takt-install (C56.02); иначе пакет только раскладывает файлы.
set -e
NAME=${NAME}
case "${1:-}" in configure|1|2|"") ;; *) exit 0 ;; esac
if [ -n "${USER}" ]; then
  if ! grep -q "^${USER}:" /etc/group; then groupadd --system ${USER}; fi
  if ! id ${USER} >/dev/null 2>&1; then
    shell=/usr/sbin/nologin; [ -x $shell ] || shell=/sbin/nologin
    useradd --system --gid ${USER} --home-dir /var/lib/${USER} --no-create-home --shell $shell --comment "TAKT" ${USER}
  fi
  install -d -m 0700 /etc/${USER}
  install -d -m 0700 -o ${USER} -g ${USER} /var/lib/${USER}
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  [ -z "${UNITS}" ] || systemctl enable ${UNITS} >/dev/null 2>&1 || true
  if [ -n "${UNITS}" ] && { [ -z "${READY}" ] || [ -e "${READY}" ]; }; then
    for u in ${UNITS}; do systemctl restart $u || echo "$NAME: $u не запустилась — journalctl -u $u" >&2; done
  elif [ -n "${UNITS}" ]; then
    echo "$NAME установлен. Настройка: takt-install (или вручную ${READY})."
  fi
fi
exit 0
