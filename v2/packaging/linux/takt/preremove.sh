#!/bin/sh
# C56.01: перед удалением ${NAME} (deb: remove/purge; rpm: 0). При обновлении ничего не делает.
set -e
case "${1:-}" in remove|purge|0) ;; *) exit 0 ;; esac
if [ -d /run/systemd/system ] && [ -n "${UNITS}" ]; then systemctl disable --now ${UNITS} >/dev/null 2>&1 || true; fi
exit 0
