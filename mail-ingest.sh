#!/bin/bash
# 收邮件服务器数字的开关。用 root 跑
#   mail-ingest.sh add NAME IP mailbox|relay|gateway    加一台（或换新钥匙），钥匙只显示一次
#   mail-ingest.sh remove NAME | status | off | on      on = 用原来的钥匙再打开
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"; O=/opt/blmon-ingest; E=/etc/blmon-ingest; SITE=/etc/nginx/sites-available/blmon
INC=/etc/nginx/blmon-ingest.inc; ZONE=/etc/nginx/conf.d/blmon-ingest.conf; LINE='    include /etc/nginx/blmon-ingest*.inc;'
die() { echo "$1"; exit 1; }
[ "$(id -u)" = 0 ] || die "ROOT-NEEDED"
nodes() { python3 $O/blingest.py list; }
web() {        # 这些地址只能开 /ingest/mail，别的页面一律挡
  cp -p "$SITE" "$SITE.pre-ingest"; [ -f $INC ] && cp -p $INC $INC.old || rm -f $INC.old
  echo 'limit_req_zone $binary_remote_addr zone=blingest:1m rate=2r/s;' > $ZONE
  { nodes | awk '{print "deny " $2 ";"}'
    echo 'location = /ingest/mail {'; nodes | awk '{print "    allow " $2 ";"}'
    printf '%s\n' '    deny all;' '    limit_except POST { deny all; }' '    limit_req zone=blingest burst=30 nodelay;' '    client_max_body_size 1m;' '    proxy_pass http://127.0.0.1:8767;' '    proxy_set_header X-Real-IP $remote_addr;' '    proxy_read_timeout 30s;' '}'; } > $INC
  grep -qF 'blmon-ingest*.inc' "$SITE" || sed -i "0,/^    allow /s##$LINE\n    allow #" "$SITE"
  if grep -qF 'blmon-ingest*.inc' "$SITE" && nginx -t >/dev/null 2>&1; then systemctl reload nginx
  else cp -p "$SITE.pre-ingest" "$SITE"; if [ -f $INC.old ]; then mv -f $INC.old $INC; else rm -f $INC $ZONE; fi; die "NGINX-FAIL the web page is as before"; fi
}
DB=/var/lib/blmon-ingest/mail.db
tell() { systemctl kill -s HUP blmon-daemon 2>/dev/null || true; }      # 主程序重新看一次有没有这份资料
start() {      # $1 = 主程序的群组
  sed "s/@RUN_GROUP@/$1/" "$SRC/blmon-ingest.service" > /etc/systemd/system/blmon-ingest.service
  if [ -f $DB.off ] && [ ! -f $DB ]; then mv $DB.off $DB; fi
  systemctl daemon-reload; systemctl enable -q blmon-ingest; systemctl restart blmon-ingest; web; sleep 1
  systemctl is-active -q blmon-ingest || die "RECEIVER-FAIL journalctl -u blmon-ingest"
  tell
}
case "${1:-status}" in
add)
  [ -f "$SITE" ] || die "HTTPS is not set up yet"
  G="$(id -gn "$(sed -n 's/^User=//p' /etc/systemd/system/blmon-daemon.service)")"
  id blmon-ingest >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin blmon-ingest
  install -d -o root -g root -m 755 $O; install -o root -g root -m 644 "$SRC/blingest.py" $O/blingest.py; install -d -o root -g root -m 700 $E
  K="$(python3 $O/blingest.py add "${2:-}" "${3:-}" "${4:-mailbox}")" || die "$K"
  start "$G"; echo "$K"; echo "ADD-OK $2";;
on) [ -f "$SITE" ] || die "HTTPS is not set up yet"
  [ -f $O/blingest.py ] && [ -n "$(nodes)" ] || die "NO-SERVER add one first"
  install -o root -g root -m 644 "$SRC/blingest.py" $O/blingest.py; start "$(id -gn "$(sed -n 's/^User=//p' /etc/systemd/system/blmon-daemon.service)")"; echo "ON-OK";;
remove) python3 $O/blingest.py remove "${2:-}"
  if ! systemctl is-enabled -q blmon-ingest 2>/dev/null; then exit 0; fi       # 关着的时候只拿掉名字，不会打开
  if [ -n "$(nodes)" ]; then systemctl restart blmon-ingest; web; else bash "$0" off; fi;;
status) systemctl is-active blmon-ingest || true; [ -f $O/blingest.py ] && nodes || echo "NOT-INSTALLED";;
off)       # 停掉、关掉入口。资料和钥匙留着
  systemctl disable -q --now blmon-ingest 2>/dev/null || true; rm -f $INC $INC.old $ZONE
  if [ -f "$SITE" ]; then sed -i '/blmon-ingest\*\.inc/d' "$SITE"; fi
  if nginx -t >/dev/null 2>&1; then systemctl reload nginx; fi
  if [ -f $DB ]; then mv -f $DB $DB.off; fi; tell; echo "OFF-OK";;
*) sed -n 3,4p "$0";;
esac
