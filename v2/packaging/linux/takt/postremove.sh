#!/bin/sh
# C56.01: после удаления ${NAME}. deb purge удаляет настройки и данные службы (/etc/${USER}, /var/lib/${USER}) и
# пользователя; deb remove и rpm -e данные оставляют — повторная установка их подхватит. Базу PostgreSQL пакет не трогает.
set -e
case "${1:-}" in remove|purge|0)
  for u in ${LEGACY}; do
    [ "$(readlink /etc/systemd/system/$u 2>/dev/null)" != /usr/share/takt/systemd-legacy/$u ] || rm -f /etc/systemd/system/$u
  done ;;
esac
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
if [ "${1:-}" = purge ] && [ -n "${USER}" ]; then
  rm -rf /etc/${USER} /var/lib/${USER}
  if id ${USER} >/dev/null 2>&1; then userdel ${USER} >/dev/null 2>&1 || true; fi
  if grep -q "^${USER}:" /etc/group; then groupdel ${USER} >/dev/null 2>&1 || true; fi
fi
exit 0
