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
  install -d -m 0750 -g ${USER} /etc/${USER}  # служба читает открытые файлы (сертификаты, bao.hcl); секреты 0600 root — через LoadCredential
  install -d -m 0700 -o ${USER} -g ${USER} /var/lib/${USER}
fi
# systemd 241–246 (Astra 1.7): службы без LoadCredential из /usr/share/takt/systemd-legacy — заменяют пакетные через /etc
v=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | tr -dc 0-9)
for u in ${LEGACY}; do
  if [ -n "$v" ] && [ "$v" -lt 247 ]; then install -d /etc/systemd/system; ln -sfn /usr/share/takt/systemd-legacy/$u /etc/systemd/system/$u
  elif [ "$(readlink /etc/systemd/system/$u 2>/dev/null)" = /usr/share/takt/systemd-legacy/$u ]; then rm -f /etc/systemd/system/$u; fi
done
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
