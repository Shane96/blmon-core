#!/bin/bash
# blmon v4.3.0 安装脚本（Ubuntu 专用 VM，从 v4.2.7 升级）
#   bash install.sh check       只看不改
#   bash install.sh all         全部装好（有一步失败就停，并退回能用的状态）
#   bash install.sh status      装好之后看一眼
#   bash install.sh rollback    整体回到 v4.2.7
# 单步： core | daemon | timer | webui | backup | uptime <步骤> | mail none|starttls|ssl [端口] | https | https-cert | https-off | resolver
# 每步可重复执行。第一次改动前自动备份到 $BK。只输出关键字，不输出 IP / 域名 / 密码。
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
BK=/root/blmon-backup-pre-v430
OPT=/opt/blmon; ETC=/etc/blmon; VAR=/var/lib/blmon; UNITS=/etc/systemd/system; INI=$ETC/blmon.ini
VER=4.9.13
FILES="blmon.py blmond.py blbrain.py bldeep.py blrules.py blknow.py blmgr.py blcause.py bllab.py blext.py blreport.py blhealth.py blpages.py blroot.py blservice.py blsla.py blsec.py blcve.py blguard.py blinside.py blfix.py blpath.py blverify.py blnoc.py blflow.py bllogin.py blask.py blcase.py blchg.py blchg_ui.py bldaily.py blneed.py bltotp.py bltrial.py blwatch.py bltheme.py blsettings.py blmon_tools.py webui.py"
CORE_UNITS="blmon.service blmon.timer blmon-watchdog.service blmon-watchdog.timer blmon-daemon.service blmon-fallback.service blmon-backup.service blmon-backup.timer"
UPT_UNITS="blmon-uptime.service blmon-uptime.timer blmon-uptime-test.service blmon-uptime-test.path"
BASE_BLMON="0c4a489b d060831a 1c4ff62b 0fb41228 04f5975d 27cad94e 2edcbc63 643fd552 a270c4de 58ac7ce8 e2c8322a 8e0b9c98 ac773826 3b8ad9a3 eb5101e5 572b3370 efac77ab cb35a229 ab336f8f b83f7aaf d0666eed 00ffc959"  # v4.2.7 / v4.3.0 / v4.3.1 / v4.4.0
BASE_WEBUI="c34fe658 55459d7a b2e65be3 31067d6d bdc64712 b094defe 36eb80fc f1739d36 f1739d36 083333f6 d5d404c0 214bf0cd 5fc02401 08570746 01ec1774 fb679ac5 fb679ac5 9a6ca911 2dcb8787 efeee886 8f20dcef 9841d655 9841d655 f335a097"       # v4.2.7 / v4.2.7b / 第一版 Uptime 页 / v4.3.0 首发 / v430c

die() { echo "$1"; exit 1; }
sha() { sha256sum "$1" 2>/dev/null | cut -c1-8 || true; }
active() { systemctl is-active --quiet "$1" 2>/dev/null; }
run_user() {         # 看服务现在用哪个用户；还没装过就看是谁在写 state
  u="$(sed -n 's/^User=//p' "$UNITS/blmon-daemon.service" 2>/dev/null | head -1)"
  if [ -n "$u" ] && id "$u" >/dev/null 2>&1; then echo "$u"; else stat -c %U "$VAR/state.json" 2>/dev/null || echo root; fi
}
own() {              # 用 root 跑过的步骤可能留下 root 的文件；服务不是 root 时要还给它
  u="$(run_user)"; if [ "$u" = root ]; then return 0; fi
  g="$(id -gn "$u")"; chown -R "$u:$g" "$VAR"; chgrp "$g" "$OPT" "$OPT"/*.py
  for f in "$INI" $ETC/targets.conf $ETC/uptime.ini; do if [ -f "$f" ]; then chown "$u:$g" "$f"; fi; done
}
run_group() { id -gn "$(run_user)"; }
tools() { python3 "$OPT/blmon_tools.py" "$@"; }
need_core() { [ "$(sha $OPT/blmon.py)" = "$(sha "$SRC/blmon.py")" ] || die "Run step core first"; }

backup() {     # 只做一次，重复执行不会用新文件盖掉旧备份
  if [ -e "$BK/.done" ]; then return 0; fi
  mkdir -p "$BK/units"; chmod 700 "$BK"
  tar -czpf "$BK/files.tgz" -C / $(cd / && ls -d opt/blmon etc/blmon var/lib/blmon usr/local/bin/blmon usr/local/bin/blmon-webui 2>/dev/null || true) 2>/dev/null || [ -s "$BK/files.tgz" ]
  tar -tzf "$BK/files.tgz" >/dev/null || die "BACKUP-FAIL nothing changed"
  for u in $CORE_UNITS $UPT_UNITS blmon-webui.service; do
    if [ -f "$UNITS/$u" ]; then cp -p "$UNITS/$u" "$BK/units/"; fi
    if systemctl is-enabled --quiet "$u" 2>/dev/null; then echo "$u" >> "$BK/enabled"; fi
  done
  touch "$BK/enabled" "$BK/.done"; echo "BACKUP-OK"
}

put_unit() { sed "s/@RUN_USER@/$(run_user)/" "$SRC/$1" > "$UNITS/$1.tmp"; chmod 644 "$UNITS/$1.tmp"; mv -f "$UNITS/$1.tmp" "$UNITS/$1"; }

wrap() { printf '#!/bin/sh\nexec /usr/bin/python3 %s "$@"\n' "$2" > "/usr/local/bin/$1.tmp"; chmod 755 "/usr/local/bin/$1.tmp"; mv -f "/usr/local/bin/$1.tmp" "/usr/local/bin/$1"; }

old_files() { mkdir -p "$BK/old"; tar -xzpf "$BK/files.tgz" -C "$BK/old" opt/blmon; }      # 升级前的程序解到备份目录旁边

old_program() {      # 程序换回升级前的；ini / targets / state 不动
  old_files
  for f in $FILES uptime_probe.py uptime_sla.py; do
    if [ -f "$BK/old/opt/blmon/$f" ]; then cp -p "$BK/old/opt/blmon/$f" "$OPT/$f.new"; mv -f "$OPT/$f.new" "$OPT/$f"
    elif [ -f "$OPT/$f" ]; then mkdir -p "$BK/v430"; mv -f "$OPT/$f" "$BK/v430/"; fi
  done
}

roles_off() { BLMON_INI="$INI" python3 "$SRC/blmon_tools.py" roles-off "$BK/webui-accounts.json" || true; }       # v4.2.7 的网页不认识 NOC / 只读账号，会当成管理员：退回去之前先拿掉

healthy() {          # daemon 活着，并且真的在查（daemon.json 60 秒内更新过，至少一项检查成功过）
  python3 - "$VAR/daemon.json" <<'PY'
import json, sys, time
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(1)
j = d.get("jobs") or []
ok = [x for x in (j.values() if isinstance(j, dict) else j) if (x.get("last") or 0) > time.time() - 600]
sys.exit(0 if time.time() - d.get("t", 0) < 60 and ok else 1)
PY
}

save_prev() {        # 小更新用：装之前把现在的程序留一份，undo 就能退回这一版（不是退到 v4.2.7）
  if [ ! -f "$OPT/blmond.py" ] || [ "$(sha $OPT/blmon.py)" = "$(sha "$SRC/blmon.py")" ]; then return 0; fi
  mkdir -p "$BK"; tar -czpf "$BK/prev.tgz.new" -C "$OPT" $(cd "$OPT" && ls bl*.py webui.py uptime_*.py 2>/dev/null)
  tar -tzf "$BK/prev.tgz.new" >/dev/null || die "BACKUP-FAIL nothing changed"
  mv -f "$BK/prev.tgz.new" "$BK/prev.tgz"; echo "PREV-SAVED"
}
load_prev() { tar -xzpf "$BK/prev.tgz" -C "$OPT"; own; }
inside_off() {       # 退回不认得邮件服务器数字的旧版：先关掉，再把邮箱名字从状态和历史里拿掉（存在 $BK/inside-history.json）
  if [ ! -d /opt/blmon-ingest ]; then return 0; fi
  bash "$SRC/mail-ingest.sh" off || echo "INGEST-OFF-FAIL run: bash $SRC/mail-ingest.sh off"
  systemctl stop blmon-daemon || true
  python3 "$SRC/blinside.py" forget "$VAR" "$BK/inside-history.json" || echo "INSIDE-LEFT mailbox names may show on the NOC page"
}
step_core() {
  s=$(sha $OPT/blmon.py); w=$(sha $OPT/webui.py)
  if [ "${FORCE:-0}" != 1 ]; then
    [ "$s" = "$(sha "$SRC/blmon.py")" ] || [[ " $BASE_BLMON " == *" $s "* ]] || die "BASE-DIFF nothing changed. blmon.py on this server is not a known version"
    [ -z "$w" ] || [ "$w" = "$(sha "$SRC/webui.py")" ] || [[ " $BASE_WEBUI " == *" $w "* ]] || die "BASE-DIFF nothing changed. webui.py on this server is not a known version"
  fi
  python3 -c 'import ast,sys;[ast.parse(open(f,encoding="utf-8").read()) for f in sys.argv[1:]]' $(for f in $FILES; do echo "$SRC/$f"; done) || die "SYNTAX-ERROR nothing changed"
  python3 -c 'import dns.resolver, sqlite3' 2>/dev/null || die "PYTHON-DNS-MISSING nothing changed (apt-get install -y python3-dnspython)"
  # 用新程序读一遍现有的配置，读不了就什么都不动
  python3 -c 'import sys;sys.path.insert(0,sys.argv[1]);import blmond;blmond.load_config(sys.argv[2])' "$SRC" "$INI" 2>/dev/null || die "CONFIG-ERROR nothing changed (details: blmon --check-config)"
  backup; had=0; if [ -f "$OPT/blmond.py" ]; then had=1; fi; save_prev
  g=$(run_group)
  # 先全部拷好，再停：磁盘满了的话，监控一秒都没停过
  for f in $FILES; do
    if ! install -o root -g "$g" -m 750 "$SRC/$f" "$OPT/$f.new"; then
      for x in $FILES; do rm -f "$OPT/$x.new"; done
      die "COPY-FAIL nothing changed, monitoring keeps running. Disk full? Check: df -h /"
    fi
  done
  if active blmon-daemon; then again=1; trap 'if ! active blmon-daemon; then systemctl start blmon-daemon || true; fi' EXIT; systemctl stop blmon-daemon; else again=0; fi
  for f in $FILES; do mv -f "$OPT/$f.new" "$OPT/$f"; done
  chown "$(run_user)" "$INI"; chmod u+rw "$INI"        # 设置页要能写回；权限位其余不变
  chown "$(run_user)" $ETC/targets.conf 2>/dev/null || true
  wrap blmon-setpass "$OPT/blmon_tools.py setpass"; wrap blmon-backup "$OPT/blmon_tools.py backup"; wrap blmon-user "$OPT/blmon_tools.py webuser"
  if [ -d /etc/logrotate.d ]; then install -o root -g root -m 644 "$SRC/logrotate-blmon" /etc/logrotate.d/blmon; fi
  if ! blmon --check-config 2>/dev/null | grep -q '^CONFIG-OK'; then
    if [ "$had" = 1 ] && [ -f "$BK/prev.tgz" ]; then load_prev; if [ "$again" = 1 ]; then systemctl start blmon-daemon || true; fi; else roles_off; old_program; fi
    if active blmon-webui; then systemctl restart blmon-webui; fi
    die "CORE-FAIL old version restored"
  fi
  if [ "$again" = 1 ]; then systemctl start blmon-daemon || true; fi
  if active blmon-webui; then systemctl restart blmon-webui || true; fi
  if [ -f /opt/blmon-ingest/blingest.py ] && ! cmp -s "$SRC/blingest.py" /opt/blmon-ingest/blingest.py; then      # 已经在用的才更新，没在用就什么都不做
    install -o root -g root -m 644 "$SRC/blingest.py" /opt/blmon-ingest/blingest.py && systemctl try-restart blmon-ingest || true
  fi
  echo "CORE-OK v$VER"
}

step_daemon() {
  need_core; backup
  for u in blmon.service blmon.timer blmon-watchdog.service blmon-watchdog.timer blmon-daemon.service blmon-fallback.service; do put_unit "$u"; done
  systemctl daemon-reload
  systemctl disable --now blmon.timer >/dev/null 2>&1 || true
  systemctl stop blmon.service blmon-daemon.service >/dev/null 2>&1 || true
  systemctl reset-failed blmon-daemon.service >/dev/null 2>&1 || true
  rm -f /var/lib/blmon/daemon.json
  systemctl enable --now blmon-watchdog.timer >/dev/null 2>&1 || true
  systemctl enable blmon-daemon.service >/dev/null 2>&1 || true
  if systemctl restart blmon-daemon.service >/dev/null 2>&1; then
    for _ in $(seq 1 "${WAIT:-90}"); do
      if active blmon-daemon && healthy; then echo "DAEMON-OK continuous monitoring is running"; return 0; fi
      sleep 1
    done
  fi
  (step_timer >/dev/null) || die "DAEMON-FAIL and the hourly timer did not start either: run bash install.sh rollback"
  die "DAEMON-FAIL the hourly timer is running instead, monitoring continues (journalctl -u blmon-daemon -n 40)"
}

step_timer() {       # 退回每小时一轮
  need_core; backup
  systemctl disable --now blmon-daemon.service >/dev/null 2>&1 || true
  rm -f /var/lib/blmon/daemon.json
  for u in blmon.service blmon.timer blmon-watchdog.service blmon-watchdog.timer; do put_unit "$u"; done
  systemctl daemon-reload
  systemctl enable --now blmon.timer blmon-watchdog.timer >/dev/null 2>&1 || die "TIMER-FAIL"
  active blmon.timer || die "TIMER-FAIL"
  echo "TIMER-OK hourly mode"
}

run_as() {           # run_as <用户>：文件、服务、命令都换成这个用户
  U="$1"; G="$(id -gn "$U")"
  systemctl stop blmon-daemon.service blmon-webui.service >/dev/null 2>&1 || true
  chown -R "$U:$G" "$VAR"; chown "root:$G" "$ETC"; chmod 2770 "$ETC"; chmod o-rwx "$VAR"
  find "$ETC" -maxdepth 1 -type f -exec chown "$U:$G" {} + -exec chmod o-rwx {} +
  chgrp "$G" "$OPT" "$OPT"/*.py; if [ -f /var/log/blmon.log ]; then chown "$U:$G" /var/log/blmon.log; fi
  for u in $CORE_UNITS blmon-webui.service; do if [ -f "$UNITS/$u" ]; then sed "s/@RUN_USER@/$U/" "$SRC/$u" > "$UNITS/$u.tmp"; chmod 644 "$UNITS/$u.tmp"; mv -f "$UNITS/$u.tmp" "$UNITS/$u"; fi; done
  for u in $UPT_UNITS; do if [ -f "$UNITS/$u" ]; then sed "s/@RUN_USER@/$U/" "$SRC/uptime/$u" > "$UNITS/$u.tmp"; chmod 644 "$UNITS/$u.tmp"; mv -f "$UNITS/$u.tmp" "$UNITS/$u"; fi; done
  sed '/exec runuser/d' /usr/local/bin/blmon > /usr/local/bin/blmon.tmp       # root 打 blmon 时也换成这个用户跑，不会留下 root 的文件
  if [ "$U" != root ]; then sed -i "1a [ \"\$(id -u)\" = 0 ] \&\& exec runuser -u $U -- /usr/local/bin/blmon \"\$@\"" /usr/local/bin/blmon.tmp; fi
  chmod 755 /usr/local/bin/blmon.tmp; mv -f /usr/local/bin/blmon.tmp /usr/local/bin/blmon
  systemctl daemon-reload; rm -f /var/lib/blmon/daemon.json
  systemctl reset-failed blmon-daemon.service >/dev/null 2>&1 || true
  systemctl start blmon-daemon.service >/dev/null 2>&1 || true; systemctl start blmon-webui.service >/dev/null 2>&1 || true
  for _ in $(seq 1 "${WAIT:-90}"); do if active blmon-daemon && healthy && active blmon-webui; then return 0; fi; sleep 1; done
  return 1
}
step_user() {        # 服务改用没有权限的专用用户 blmon，不再用 root；user off 换回 root
  need_core; backup
  active blmon-daemon || die "NOTHING-CHANGED continuous monitoring is not running (bash install.sh daemon)"
  if [ "${1:-}" = off ]; then run_as root && echo "USER-OK root" && return 0; die "USER-FAIL (journalctl -u blmon-daemon -n 20)"; fi
  id blmon >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir "$VAR" --shell /usr/sbin/nologin blmon
  if run_as blmon && blmon --check-config 2>/dev/null | grep -q '^CONFIG-OK'; then echo "USER-OK the services no longer run as root"; return 0; fi
  run_as root || true; die "USER-FAIL back to root, monitoring continues (journalctl -u blmon-daemon -n 40)"
}

step_backup() {
  need_core
  for u in blmon-backup.service blmon-backup.timer; do put_unit "$u"; done
  systemctl daemon-reload
  systemctl enable --now blmon-backup.timer >/dev/null 2>&1 || die "BACKUP-TIMER-FAIL"
  tools backup || die "BACKUP-FAIL"
  chown "$(run_user)" "$VAR/last_backup"
}

step_webui() {
  need_core
  if [ ! -x /usr/local/bin/blmon-webui ]; then wrap blmon-webui "$OPT/webui.py -c $INI"; fi
  if [ -f "$BK/webui-accounts.json" ]; then BLMON_INI="$INI" tools roles-on "$BK/webui-accounts.json" || true; fi
  own
  blmon-webui --check >/dev/null 2>&1 || die "WEBUI-CONFIG-ERROR (blmon-webui --check)"
  if [ ! -f $UNITS/blmon-webui.service ]; then put_unit blmon-webui.service; systemctl daemon-reload; fi
  systemctl enable blmon-webui >/dev/null 2>&1 || true; systemctl restart blmon-webui || true; sleep 2
  if active blmon-webui; then echo "WEBUI-OK sign in again"; return 0; fi
  if [ -f "$BK/prev.tgz" ]; then       # 网页起不来：整套换回上一版（网页和其他文件要同一版，账号的权限也才对）
    load_prev; systemctl restart blmon-webui || true; sleep 2
    if active blmon-webui; then
      systemctl restart blmon-daemon || true
      die "WEBUI-FAIL the previous version is back, web page and monitoring are running (journalctl -u blmon-webui -n 20)"
    fi
    g=$(run_group); for f in $FILES; do install -o root -g "$g" -m 750 "$SRC/$f" "$OPT/$f.new" && mv -f "$OPT/$f.new" "$OPT/$f"; done
    die "WEBUI-FAIL the previous web page does not start either, so it is not the new version. Monitoring is running (journalctl -u blmon-webui -n 20)"
  fi
  if [ -f "$BK/files.tgz" ]; then
    roles_off; old_files; cp -p "$BK/old/opt/blmon/webui.py" $OPT/webui.py; systemctl restart blmon-webui || true
  fi
  die "WEBUI-FAIL old Web UI restored, monitoring is not affected (journalctl -u blmon-webui -n 20)"
}

# ---- 证书：检查过才放进 /etc/nginx/tls；不合格就停，什么都不改
ask_cert() {
  printf 'Certificate file on this VM, .crt/.pem or .pfx (blank = self-signed for now): '; read -r C || true; K=""; H=""
  case "$C" in ""|*.pfx|*.p12) return ;; esac
  printf 'Private key file: '; read -r K; printf 'Chain / intermediate file (blank = already in the certificate file): '; read -r H || true
}
old_cert() { for x in crt key; do if [ -f /etc/nginx/tls/blmon.$x.old ]; then cp -p /etc/nginx/tls/blmon.$x.old /etc/nginx/tls/blmon.$x; fi; done; if [ -f /etc/nginx/tls/blmon.crt ]; then install -o root -g "$(run_group)" -m 644 /etc/nginx/tls/blmon.crt $ETC/webui-cert.pem; fi; }
put_cert() {   # 证书 私钥 中间证书 名称
  T="$(mktemp -d)"; chmod 700 "$T"; trap 'rm -rf "$T"' EXIT
  [ -r "$1" ] || die "CERT-FAIL cannot read the certificate file, nothing changed"
  case "$1" in
    *.pfx|*.p12)
      read -rsp 'Password of the .pfx (blank = none): ' PW; echo
      (umask 077; PW="$PW" openssl pkcs12 -in "$1" -passin env:PW -nodes -nocerts -out "$T/k" 2>/dev/null || PW="$PW" openssl pkcs12 -legacy -in "$1" -passin env:PW -nodes -nocerts -out "$T/k" 2>/dev/null) || die "CERT-FAIL wrong password or damaged .pfx, nothing changed"
      { PW="$PW" openssl pkcs12 -in "$1" -passin env:PW -nokeys -clcerts || PW="$PW" openssl pkcs12 -legacy -in "$1" -passin env:PW -nokeys -clcerts; } > "$T/c" 2>/dev/null
      { PW="$PW" openssl pkcs12 -in "$1" -passin env:PW -nokeys -cacerts || PW="$PW" openssl pkcs12 -legacy -in "$1" -passin env:PW -nokeys -cacerts; } > "$T/h" 2>/dev/null || true; unset PW ;;
    *) [ -r "$2" ] || die "CERT-FAIL cannot read the key file, nothing changed"
      openssl x509 -in "$1" -out "$T/c" 2>/dev/null || openssl x509 -inform DER -in "$1" -out "$T/c" 2>/dev/null || die "CERT-FAIL not a certificate, nothing changed"
      if [ -n "$3" ]; then [ -r "$3" ] || die "CERT-FAIL cannot read the chain file, nothing changed"; cp "$3" "$T/h"; else cp "$1" "$T/h"; fi
      (umask 077; cp "$2" "$T/k") ;;
  esac
  if grep -q ENCRYPTED "$T/k"; then die "CERT-FAIL the key has a password, nginx needs one without, nothing changed"; fi
  python3 - "$T" <<'PY' || die "CERT-FAIL nothing changed"
import re, subprocess, sys
T = sys.argv[1]
pem = lambda f: re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", open(f"{T}/{f}", encoding="latin-1").read().replace("\r", ""), re.S)
norm = lambda c: re.sub(r"\s", "", c)
me = pem("c")[0]
out, seen = [me], {norm(me)}
for c in pem("h"):          # 去掉重复的叶子证书和自签的根
    i = subprocess.run(["openssl", "x509", "-noout", "-issuer", "-subject"], input=c, capture_output=True, text=True).stdout.splitlines()
    if norm(c) not in seen and len(i) == 2 and i[0].split("=", 1)[1].strip() != i[1].split("=", 1)[1].strip():
        seen.add(norm(c)); out.append(c)
open(f"{T}/full", "w").write("\n".join(out) + "\n")
PY
  [ "$(openssl x509 -in "$T/c" -noout -pubkey)" = "$(openssl pkey -in "$T/k" -pubout 2>/dev/null)" ] || die "CERT-FAIL the key does not belong to this certificate, nothing changed"
  openssl x509 -in "$T/c" -noout -checkend 86400 >/dev/null || die "CERT-FAIL the certificate has expired or expires today, nothing changed"
  if printf '%s' "$4" | grep -Eq '^[0-9.]+$'; then W="-checkip"; else W="-checkhost"; fi
  openssl x509 -in "$T/c" -noout "$W" "$4" | grep -q "does match" || die "CERT-FAIL the certificate is not for this name, nothing changed"
  if ! openssl verify -untrusted "$T/full" "$T/c" >/dev/null 2>&1; then echo "CERT-CHAIN-WARN the intermediate certificate seems to be missing, or it comes from a private CA"; fi
  mkdir -p /etc/nginx/tls; chmod 700 /etc/nginx/tls
  for x in crt key; do if [ -f /etc/nginx/tls/blmon.$x ]; then cp -p /etc/nginx/tls/blmon.$x /etc/nginx/tls/blmon.$x.old; fi; done
  install -o root -g root -m 600 "$T/k" /etc/nginx/tls/blmon.key; install -o root -g root -m 644 "$T/full" /etc/nginx/tls/blmon.crt
  install -o root -g "$(run_group)" -m 644 "$T/full" $ETC/webui-cert.pem
  echo "CERT-OK valid until $(openssl x509 -in "$T/c" -noout -enddate | cut -d= -f2)"
}

case "${1:-}" in
check)
  . /etc/os-release; echo "OS=$ID-$VERSION_ID PY=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])') USER=$(run_user)"
  if python3 -c 'import dns.resolver, sqlite3' 2>/dev/null; then echo "PYTHON-OK"; else echo "PYTHON-DNS-MISSING"; fi
  s=$(sha $OPT/blmon.py); w=$(sha $OPT/webui.py)
  if [ "$s" = "$(sha "$SRC/blmon.py")" ]; then echo "ALREADY v$VER"
  elif [[ " $BASE_BLMON " == *" $s "* ]] && [[ " $BASE_WEBUI " == *" $w "* ]]; then echo "BASE-OK v$(sed -n 's/^APP_VERSION = "\([0-9.]*\)".*/\1/p' $OPT/blmon.py)"; else echo "BASE-DIFF (step core will refuse)"; fi
  if python3 -c 'import sys;sys.path.insert(0,sys.argv[1]);import blmond;blmond.load_config(sys.argv[2])' "$SRC" "$INI" 2>/dev/null; then echo "CONFIG-OK"; else echo "CONFIG-ERROR"; fi
  python3 - "$SRC" "$INI" <<'PY' 2>/dev/null || echo "SELFTEST-FAIL"
import socket, sys
sys.path.insert(0, sys.argv[1])
import blmon, blhealth
cfg = blmon.Config(sys.argv[2]); res = blmon.make_resolver(cfg)
root = ["198.41.0.4", "192.33.4.12", "199.7.91.13"]
def word(name, ok): print(f"{name}-{'OK' if ok else ('SKIP' if ok is None else 'FAIL')}")
def tcp(ip):
    try:
        socket.create_connection((ip, 53), 4).close(); return True
    except OSError: return False
word("RESOLVER", blhealth.run_test(cfg, res, "resolver")["ok"])
word("OUT53-UDP", blhealth.run_test(cfg, res, "out53", root)["ok"])
word("OUT53-TCP", any(tcp(i) for i in root))
word("MAIL-LOGIN", blhealth.run_test(cfg, res, "mail")["ok"])
PY
  miss=""; for t in dig nc whois openssl curl; do command -v $t >/dev/null || miss="$miss $t"; done      # “怎么处理”页的命令用得到
  if [ -z "$miss" ]; then echo "TOOLS-OK"; else echo "TOOLS-MISSING$miss (install works anyway; add them: apt install -y bind9-dnsutils netcat-openbsd whois openssl curl)"; fi
  if [ -f $ETC/uptime.ini ] && ! grep -qiE "^via[[:space:]]*[=:][[:space:]]*[a-z]" $ETC/uptime.ini; then echo "UPTIME-INI-OLD-FORMAT (install will switch its alerts off and send through blmon)"; fi
  p=$(df --output=pcent / | tail -1 | tr -dc 0-9); f=$(df --output=avail -m / | tail -1 | tr -dc 0-9)
  if [ "$p" -lt 85 ] && [ "$f" -gt 500 ]; then echo "DISK-OK used=$p%"; else echo "DISK-LOW used=$p% free=${f}MB"; fi
  if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" = yes ]; then echo "CLOCK-OK"; else echo "CLOCK-NOT-SYNCED"; fi
  for u in blmon-daemon.service blmon.timer blmon-watchdog.timer blmon-backup.timer blmon-uptime.timer blmon-uptime-test.path blmon-webui.service unbound.service; do echo "$u=$(systemctl is-active "$u" 2>/dev/null || true)"; done
  ;;
all)
  bash "$0" core; bash "$0" backup
  if [ -f "$SRC/cases.json" ]; then install -o root -g "$(run_group)" -m 640 "$SRC/cases.json" "$ETC/cases.json" || echo "CASES-SKIPPED"; fi
  if [ -f "$SRC/site.conf" ]; then tools seed "$SRC/site.conf" || echo "SEED-SKIPPED"; fi
  if [ -f "$SRC/uptime/uptime-services.ini" ]; then bash "$0" uptime install || echo "UPTIME-SKIPPED (the rest continues; later: bash install.sh uptime install)"; bash "$0" uptime tidy once || true; fi
  D=0; bash "$0" daemon || D=1
  bash "$0" webui || D=1
  if [ "$D" = 1 ]; then die "ALL-PARTLY see the FAIL line above. Monitoring is running. Full rollback: bash install.sh rollback"; fi
  echo "ALL-OK v$VER"
  ;;
core) step_core ;;
daemon) step_daemon ;;
timer) step_timer ;;
backup) step_backup ;;
webui) step_webui ;;
user) step_user "${2:-}" ;;
uptime)
  shift; if [ "${1:-}" = webui ] || [ "${1:-}" = rollback ]; then die "Use: bash install.sh $1"; fi
  if [ "${1:-}" = install ]; then backup; fi
  trap own EXIT
  bash "$SRC/uptime/install.sh" "$@" | { grep -v "^WEBUI-" || true; }        # Web UI 由本脚本管，那边的比对在这里没有意义
  ;;
resolver)      # v4.2.7 已装过；只在换 VM 时用
  mkdir -p /etc/unbound/unbound.conf.d
  install -o root -g root -m 644 "$SRC/unbound-blmon.conf" /etc/unbound/unbound.conf.d/blmon.conf
  if ! command -v unbound >/dev/null; then apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unbound >/dev/null; fi
  systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
  systemctl enable unbound >/dev/null 2>&1 || true; systemctl restart unbound || true; sleep 2
  active unbound || die "UNBOUND-FAIL (unbound-checkconf; journalctl -u unbound -n 20)"
  echo "UNBOUND-OK"
  ;;
mail)          # 换服务器 / 账号用这个；只换密码用 blmon-setpass
  need_core
  case "${2:-}" in none) PORT=25 ;; starttls) PORT=587 ;; ssl) PORT=465 ;; *) die "usage: bash install.sh mail none|starttls|ssl [port]" ;; esac
  PORT="${3:-$PORT}"
  python3 - "$OPT" "$INI" "$2" "$PORT" 3<&0 <<'PY' || die "NOTHING-CHANGED"
import os, re, sys
opt, path, mode, port = sys.argv[1:]
sys.path.insert(0, opt); sys.stdin = os.fdopen(3)
import blmon, blmon_tools as t
host = input("SMTP server (hostname; an IP only works with mode none): ").strip()
if mode != "none" and re.fullmatch(r"[0-9.]+", host):
    sys.exit("starttls / ssl check the certificate: enter the hostname on it, not an IP")
if mode == "none" and input("No encryption: the login and mail cross the network readable. Type yes to accept: ").strip() != "yes":
    sys.exit("not accepted")
user = input("SMTP username (full e-mail address): ").strip()
if not re.fullmatch(r"[^\s@#;]+@[^\s@#;]+", user) or not re.fullmatch(r"[A-Za-z0-9.\-]+", host):
    sys.exit("server or address is not valid")
new = {"smtp_host": host, "smtp_port": port, "security": mode, "username": user, "password": t.ask_secret("SMTP application password (hidden): "), "from": user}
try:
    blmon.smtp_open(new, stages=True).close()
except blmon.MailPathError as e:
    c = e.__cause__
    sys.exit(f"MAIL-ERROR stage={e} reason={type(c).__name__}" + (f" code={c.smtp_code}" if hasattr(c, "smtp_code") else ""))
t.set_keys(path, "notify.email", new)
print("MAIL-OK saved")
PY
  ;;
https-cert)    # 换证书（续期）：install.sh https-cert 证书 私钥 [中间证书]，或一个 .pfx
  [ -L /etc/nginx/sites-enabled/blmon ] || die "HTTPS is not set up yet: bash install.sh https"
  NAME="$(sed -n 's/^ *server_name  *\([^ ;]*\).*/\1/p' /etc/nginx/sites-available/blmon | head -1)"
  C="${2:-}"; K="${3:-}"; H="${4:-}"
  [ -n "$C" ] || ask_cert
  [ -n "$C" ] || die "NOTHING-CHANGED no certificate given"
  put_cert "$C" "$K" "$H" "$NAME"
  if nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null; then
    IP="$(sed -n 's/^ *listen  *\([0-9.]*\):443.*/\1/p' /etc/nginx/sites-available/blmon | head -1)"; W="$(openssl x509 -in /etc/nginx/tls/blmon.crt -noout -fingerprint)"
    for _ in 1 2 3 4 5 6 7 8; do          # 真的换上了才算完成
      if [ "$(echo | openssl s_client -connect "$IP:443" -servername "$NAME" 2>/dev/null | openssl x509 -noout -fingerprint 2>/dev/null)" = "$W" ]; then echo "HTTPS-CERT-OK"; exit 0; fi; sleep 1
    done
  fi
  old_cert; systemctl reload nginx || true; die "NGINX-CONFIG-FAIL the old certificate is back"
  ;;
https)         # Web UI 的内网 HTTPS（nginx + 你自己的证书，没有就先用自签的）。Web UI 改回只听 127.0.0.1
  need_core; backup
  printf 'Internal IP of this VM: '; read -r IP; printf 'Name for the browser (blank = use the IP): '; read -r NAME; printf 'Allowed networks, comma separated (for example 10.0.0.0/8): '; read -r NETS
  NAME="${NAME:-$IP}"
  python3 - "$IP" "$NAME" "$NETS" <<'PY' || die "NOTHING-CHANGED"
import ipaddress, re, sys
ip, name, nets = sys.argv[1:]
try:
    a = ipaddress.ip_address(ip)
    N = [ipaddress.ip_network(x.strip()) for x in nets.split(",") if x.strip()]
except ValueError as e:
    sys.exit(f"not valid: {e}")
if not a.is_private or a.is_loopback or a.is_unspecified:
    sys.exit("the IP must be a private address of this VM")
if not N or any(not n.is_private for n in N):
    sys.exit("only private networks are allowed, at least one")
if not re.fullmatch(r"[A-Za-z0-9.\-]{1,120}", name):
    sys.exit("the name is not valid")
PY
  ip -4 addr show 2>/dev/null | grep -qF " $IP/" || die "NOTHING-CHANGED this VM does not have that IP"
  ask_cert                               # 全部问完才安装：apt 会吃掉还没读的输入，一次贴上去的答案就会不见
  if ! command -v nginx >/dev/null; then echo "Installing nginx, about a minute"; apt-get update -qq </dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx >/dev/null </dev/null || die "NGINX-INSTALL-FAIL"; fi
  mkdir -p /etc/nginx/tls; chmod 700 /etc/nginx/tls
  if [ -n "$C" ]; then put_cert "$C" "$K" "$H" "$NAME"
  elif [ ! -f /etc/nginx/tls/blmon.key ]; then
    if [ "$NAME" = "$IP" ]; then SAN="IP:$IP"; else SAN="DNS:$NAME,IP:$IP"; fi
    (umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=NOC Monitoring" -addext "subjectAltName=$SAN" -addext "extendedKeyUsage=serverAuth" \
      -keyout /etc/nginx/tls/blmon.key -out /etc/nginx/tls/blmon.crt 2>/dev/null) || die "CERT-FAIL"
  fi
  install -o root -g "$(run_group)" -m 644 /etc/nginx/tls/blmon.crt $ETC/webui-cert.pem
  python3 - "$SRC/nginx-blmon.conf.example" "$IP" "$NAME" "$NETS" "$INI" > /etc/nginx/sites-available/blmon <<'PY'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read(); ip, name, nets, ini = sys.argv[2:]
m = re.search(r"(?ms)^\[webui\].*?^port\s*=\s*(\d+)", open(ini, encoding="utf-8").read().split("[webui.users]")[0])
s = s.replace("127.0.0.1:8765", f"127.0.0.1:{m.group(1) if m else 8765}")
s = "\n".join(x for x in s.split("\n") if not x.startswith("#"))
s = re.sub(r"(?m)^    allow .*\n", "", s).replace("    deny  all;", "".join(f"    allow {n.strip()};\n" for n in (nets + "," + ip).split(",") if n.strip()) + "    deny  all;")
print(s.replace("192.0.2.50", ip).replace("noc-monitor.example.com", name if name == ip else f"{name} {ip}"))
PY
  ln -sfn /etc/nginx/sites-available/blmon /etc/nginx/sites-enabled/blmon
  if [ -L /etc/nginx/sites-enabled/default ]; then mv -f /etc/nginx/sites-enabled/default "$BK/nginx-default"; fi        # 默认页不需要
  nginx -t >/dev/null 2>&1 || { rm -f /etc/nginx/sites-enabled/blmon; die "NGINX-CONFIG-FAIL Web UI not changed"; }
  if [ ! -f "$BK/blmon.ini.pre-https" ]; then cp -p "$INI" "$BK/blmon.ini.pre-https"; fi
  cp -p "$INI" "$BK/blmon.ini.undo"
  tools setkey webui bind 127.0.0.1; tools setkey webui cookie_secure yes; tools setkey webui trust_proxy yes; tools setkey webui allowed_hosts "$NAME, $IP"
  tools setkey report web_url "https://$NAME"
  systemctl enable nginx >/dev/null 2>&1 || true; systemctl restart nginx || true; systemctl restart blmon-webui || true; sleep 2
  if [ "$(curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' --resolve "$NAME:443:$IP" "https://$NAME/login" || true)" = 200 ]; then
    echo "HTTPS-OK open https:// and the name you entered"
    if openssl x509 -in /etc/nginx/tls/blmon.crt -noout -issuer -subject | sed 's/^[a-z]*= *//' | uniq -d | grep -q .; then echo "SELF-SIGNED the browser warns until you run: bash install.sh https-cert"; fi
    if [ "$NAME" != "$IP" ] && ! getent hosts "$NAME" | grep -q "^$IP "; then echo "DNS-NOT-YET the name does not point to this VM yet"; fi
    exit 0
  fi
  cp -p "$BK/blmon.ini.undo" "$INI"; rm -f /etc/nginx/sites-enabled/blmon; systemctl reload nginx || true; systemctl restart blmon-webui || true
  die "HTTPS-FAIL everything put back, the old address still works"
  ;;
https-off)
  [ -f "$BK/blmon.ini.pre-https" ] || die "HTTPS was not set up by this script"
  python3 - "$OPT" "$BK/blmon.ini.pre-https" "$INI" <<'PY'
import configparser, sys
sys.path.insert(0, sys.argv[1]); import blmon_tools as t
cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#")); cp.optionxform = str; cp.read(sys.argv[2], encoding="utf-8")
w = cp["webui"] if cp.has_section("webui") else {}
t.set_keys(sys.argv[3], "webui", {"bind": w.get("bind") or "127.0.0.1", "cookie_secure": w.get("cookie_secure") or "no", "trust_proxy": w.get("trust_proxy") or "no", "allowed_hosts": w.get("allowed_hosts") or ""})
t.set_keys(sys.argv[3], "report", {"web_url": (cp["report"].get("web_url") if cp.has_section("report") else "") or ""}, backup=False)
PY
  rm -f /etc/nginx/sites-enabled/blmon /etc/blmon/webui-cert.pem; systemctl reload nginx || true; systemctl restart blmon-webui; echo "HTTPS-OFF"
  ;;
status)
  [ -f "$OPT/blmond.py" ] || die "v4.3 is not installed"
  if active blmon-daemon; then if healthy; then echo "MODE=continuous HEALTHY"; else echo "MODE=continuous NOT-HEALTHY (see the Health page)"; fi
  elif active blmon.timer; then echo "MODE=hourly"; else echo "MODE=STOPPED"; fi
  for u in blmon-webui.service blmon-watchdog.timer blmon-backup.timer blmon-uptime.timer blmon-uptime-test.path unbound.service; do echo "$u=$(systemctl is-active "$u" 2>/dev/null || true)"; done
  # 谁会收到邮件：只说开没开、几个收件人，不列地址
  python3 - "$OPT" "$INI" <<'PY' 2>/dev/null || true
import sys
sys.path.insert(0, sys.argv[1])
import blmon
c = blmon.Config(sys.argv[2]); e = dict(c.notifiers).get("email") or {}
n = lambda s: len([x for x in (s or "").split(",") if x.strip()])
print(f"SENDING alerts={'on' if c.notifiers else 'off'} to={n(e.get('to'))} report_to={len(c.report_to) or n(e.get('to'))} channels={','.join(k for k, _ in c.notifiers) or 'none'} backup={'on' if c.mail_backup else 'off'}")
PY
  blmon --status 2>/dev/null || true
  ;;
undo)          # 退回上一次小更新之前的程序；设置和数据不动
  [ -f "$BK/prev.tgz" ] || die "NO-PREVIOUS nothing changed"
  tar -tzf "$BK/prev.tgz" >/dev/null || die "PREVIOUS-DAMAGED nothing changed"
  if ! tar -tzf "$BK/prev.tgz" | grep -q 'blinside.py$'; then inside_off; fi
  load_prev; systemctl restart blmon-daemon || true; systemctl restart blmon-webui || true
  for _ in $(seq 1 "${WAIT:-90}"); do if active blmon-daemon && healthy; then break; fi; sleep 1; done
  grep -o 'APP_VERSION = "[0-9.]*"' $OPT/blmon.py
  if active blmon-daemon && active blmon-webui; then echo "UNDO-OK"; else die "UNDO-PARTLY a service is not running: bash install.sh status"; fi
  ;;
rollback)      # 程序、systemd 单元回到 v4.2.7；设置、目标、历史保留（v4.2.7 会忽略它不认识的设置）
  [ -e "$BK/.done" ] || die "NO-BACKUP nothing changed"
  inside_off
  if [ -f "$BK/blmon.ini.pre-https" ] && [ -L /etc/nginx/sites-enabled/blmon ]; then bash "$0" https-off || true; fi
  systemctl disable --now blmon-daemon.service blmon-backup.timer blmon-uptime.timer blmon-uptime-test.path blmon.timer blmon-watchdog.timer >/dev/null 2>&1 || true
  systemctl stop blmon-daemon-retry.timer >/dev/null 2>&1 || true
  mkdir -p "$BK/v430"
  for u in $CORE_UNITS $UPT_UNITS; do
    if [ -f "$UNITS/$u" ]; then mv -f "$UNITS/$u" "$BK/v430/"; fi
    if [ -f "$BK/units/$u" ]; then cp -p "$BK/units/$u" "$UNITS/$u"; fi
  done
  roles_off; old_program
  rm -f /var/lib/blmon/daemon.json /usr/local/bin/blmon-setpass /usr/local/bin/blmon-backup /usr/local/bin/blmon-user /etc/logrotate.d/blmon
  systemctl daemon-reload
  while read -r u; do if [ -n "$u" ]; then systemctl enable --now "$u" >/dev/null 2>&1 || echo "START-FAIL $u"; fi; done < "$BK/enabled"
  if [ -f $UNITS/blmon-webui.service ]; then systemctl restart blmon-webui || true; fi
  grep -o 'APP_VERSION = "[0-9.]*"' $OPT/blmon.py; echo "ROLLBACK-OK"
  ;;
*) echo "usage: bash install.sh check|all|status|undo|rollback   (single steps: core user daemon timer webui backup uptime mail https https-cert https-off resolver)"; exit 2 ;;
esac
