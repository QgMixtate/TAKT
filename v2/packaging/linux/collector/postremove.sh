#!/bin/sh
# C52.04: после удаления takt-collector. deb purge — удаляются регистрация, ключи, очередь и пользователь службы;
# deb remove и rpm -e — данные остаются (/etc/takt-collector, /var/lib/takt-collector), повторная установка их подхватит.
set -e
NAME=takt-collector
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
if [ "${1:-}" = purge ]; then
  rm -rf /etc/$NAME /var/lib/$NAME
  if id $NAME >/dev/null 2>&1; then userdel $NAME >/dev/null 2>&1 || true; fi
  if grep -q "^$NAME:" /etc/group; then groupdel $NAME >/dev/null 2>&1 || true; fi
fi
exit 0
