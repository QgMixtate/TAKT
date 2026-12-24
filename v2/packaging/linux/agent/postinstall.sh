#!/bin/sh
# C52.04: после установки/обновления пакета takt-agent (deb: configure; rpm: 1 — установка, 2 — обновление).
# Регистрация не выполняется здесь: служба стартует только при наличии config.json (обновление сохраняет регистрацию)
# или регистрируется по register.env.
set -e
NAME=takt-agent
case "${1:-}" in configure|1|2|"") ;; *) exit 0 ;; esac
if ! grep -q "^$NAME:" /etc/group; then groupadd --system $NAME; fi
if ! id $NAME >/dev/null 2>&1; then
  shell=/usr/sbin/nologin; [ -x $shell ] || shell=/sbin/nologin
  useradd --system --gid $NAME --home-dir /var/lib/$NAME --no-create-home --shell $shell --comment "SurveyScan" $NAME
fi
install -d -m 0700 /etc/$NAME /var/lib/$NAME
# C56.01: замена прежнего пакета surveyscan-agent — регистрация, ключи и очередь переносятся один раз, без повторной
# регистрации; пути в настройке (*.json в /etc) — на новые. rpm удаляет прежний пакет после этого скрипта — его служба
# останавливается здесь, чтобы не занимать порт и файлы.
OLD=surveyscan-agent
if [ -d /run/systemd/system ]; then systemctl disable --now $OLD.service $OLD-register.service >/dev/null 2>&1 || true; fi
if [ -f /etc/$OLD/config.json ] && [ ! -f /etc/$NAME/config.json ]; then
  cp -a /etc/$OLD/. /etc/$NAME/
  [ ! -d /var/lib/$OLD ] || cp -a /var/lib/$OLD/. /var/lib/$NAME/
  sed -i -e "s#/etc/$OLD\([/\"]\)#/etc/$NAME\1#g" -e "s#/var/lib/$OLD\([/\"]\)#/var/lib/$NAME\1#g" /etc/$NAME/*.json
  chown -R $NAME:$NAME /etc/$NAME /var/lib/$NAME
  rm -rf /etc/$OLD /var/lib/$OLD
  echo "$NAME: регистрация перенесена из /etc/$OLD"
fi
if id $OLD >/dev/null 2>&1 && [ ! -d /etc/$OLD ]; then userdel $OLD >/dev/null 2>&1 || true; fi
if grep -q "^$OLD:" /etc/group && ! id $OLD >/dev/null 2>&1; then groupdel $OLD >/dev/null 2>&1 || true; fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable $NAME.service $NAME-register.service >/dev/null 2>&1 || true
  if [ -f /etc/$NAME/config.json ]; then
    systemctl restart $NAME.service || echo "$NAME: служба не запустилась — journalctl -u $NAME" >&2
  elif [ -f /etc/$NAME/register.env ]; then
    systemctl start --no-block $NAME-register.service || true
  else
    echo "$NAME установлен. Регистрация: sudo $NAME-setup --collector https://COLLECTOR:8443 --fingerprint ОТПЕЧАТОК"
  fi
fi
exit 0
