#!/usr/bin/env python3
"""
blhealth.py - v4.3 监控系统自己的健康：诊断（哪里坏了、多半什么原因、下一步做什么）、主动自测、系统信息、失败归类。
blmond.py 负责收集（collect / run_test），webui.py 负责显示（diagnose / group_failures / list_quality）。
"""

import contextlib
import hashlib
import json
import os
import re
import shutil
import smtplib
import socket
import ssl
import statistics
import subprocess
import time

import blmon
import blwatch

UNITS = ("blmon-daemon.service", "blmon.timer", "blmon-watchdog.timer", "blmon-webui.service", "blmon-backup.timer", "blmon-uptime.timer",
         "unbound.service", "nginx.service")
UNIT_NAME = {"blmon-daemon.service": "Continuous monitoring", "blmon.timer": "Hourly monitoring (fallback)", "blmon-watchdog.timer": "Watchdog",
             "blmon-webui.service": "Web UI", "blmon-backup.timer": "Daily backup", "blmon-uptime.timer": "Login page checks",
             "unbound.service": "DNS resolver", "nginx.service": "HTTPS front end"}


# =========================================================================== 换机标记
def host_mark(cfg, recs=None, create=False):
    """这台机器从什么时候开始算。state 目录是从旧服务器拷过来的，旧历史不能算进这台机器的覆盖率。
    [history] since = 2026-12-23 04:00 优先；否则第一次运行时自动判断：最近一段连续失败（>= 3 次，7 天内结束）之后的第一次成功；
    没有这种失败就从最早的记录算起。换了机器（machine-id 变了）从现在重新开始"""
    cp = blmon.configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
    cp.read(cfg._ini_path, encoding="utf-8")
    v = (cp.get("history", "since", fallback="") or "").strip()
    if v:
        for f in ("%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                return time.mktime(time.strptime(v, f))
            except ValueError:
                pass
        blmon.log.error("[history] since is not a date (YYYY-MM-DD HH:MM), ignored")
    p = blmon._side_path(cfg, "host.json")
    try:
        with open("/etc/machine-id", encoding="ascii") as f:
            me = hashlib.sha256(f.read().strip().encode()).hexdigest()[:16]
    except OSError:
        me = socket.gethostname()
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    if d.get("id") == me:
        return d["since"]
    if not create:
        return 0
    now = time.time()
    if d:
        since = now
    else:
        since, streak, recs = 0, 0, recs if recs is not None else blmon.hist_load(cfg, now - 31 * 86400)
        for r in recs:
            if not r.get("ok"):
                streak += 1
                continue
            if streak >= 3 and r["t"] > now - 7 * 86400:
                since = r["t"]
            streak = 0
        if streak >= 3:              # 现在还在失败：成功的第一次还没来
            since = now
        since = since or (recs[0]["t"] if recs else now)
    blmon._write_atomic(p, json.dumps({"id": me, "since": round(since)}))
    return since


# =========================================================================== 失败归类
CAUSES = (
    (r"resolver.*not answering|No blacklist is usable|DNS resolver", "The DNS resolver was not answering",
     "Check that unbound is running and that [resolver] in blmon.ini points at 127.0.0.1 port 5335."),
    (r"cannot reach the internet|no network", "This server had no internet access", "Check the VM's network, gateway and firewall."),
    (r"More than half of blacklist queries", "Most blacklist lookups got no answer", "Check outbound DNS (port 53) from this server and unbound."),
    (r"no successful check", "One of the checks kept failing", "See the check marked in red on the Live page."),
)


def cause_of(why):
    for rx, title, act in CAUSES:
        if re.search(rx, why or "", re.I):
            return title, act
    return (why or "Unknown reason")[:120], "See journalctl -u blmon-daemon -u blmon."


def group_failures(recs):
    """连续失败合成一次事件 → [{start, end(None = 还没恢复), n, cause, action}]，新的在前"""
    out, cur = [], None
    for r in recs:
        if r.get("ok"):
            if cur:
                cur["end"] = r["t"]
                cur = None
            continue
        c, a = cause_of(r.get("why"))
        if cur and cur["cause"] == c:
            cur["n"] += 1
        else:
            if cur:
                cur["end"] = r["t"]
            cur = {"start": r["t"], "end": None, "n": 1, "cause": c, "action": a}
            out.append(cur)
    return out[::-1]


def anomalies(vals, floor):
    """和前面的正常水平比，明显偏高的下标。至少 12 个数才判断；用中位数和 MAD，不会被坏值带偏"""
    out = set()
    for i, v in enumerate(vals):
        base = [x for x in vals[max(0, i - 48):i] if x is not None]
        if v is None or len(base) < 12:
            continue
        m = statistics.median(base)
        mad = statistics.median(abs(x - m) for x in base) or m * .05
        if v > floor and v > m + 6 * mad and v > 1.5 * m:
            out.add(i)
    return out


def list_quality(rows, now=None):
    """rows = [(小时, 列表, 查询数, 没应答数)] → [{zone, now(近 6 h 失败率), base(之前 7 天), state}]，差的在前。
    state: dead / worse / ok / new（之前数据不够，不判断）"""
    now, z = now or time.time(), {}
    for h, zone, n, e in rows:
        a = z.setdefault(zone, [0, 0, 0, 0])
        k = 0 if h >= now - 6 * 3600 else 2
        a[k] += n
        a[k + 1] += e
    out = []
    for zone, (n, e, bn, be) in z.items():
        r, b = e / n if n else None, be / bn if bn else None
        st = "ok"
        if r is None:
            st = "dead"
        elif r >= .95 and n >= 20:
            st = "dead"
        elif bn < 200:
            st = "new"
        elif n >= 50 and r > .1 and r > 3 * max(b, .01):
            st = "worse"
        out.append({"zone": zone, "now": r, "base": b, "n": n, "state": st})
    return sorted(out, key=lambda x: ({"dead": 0, "worse": 1}.get(x["state"], 2), -(x["now"] or 0)))


# =========================================================================== 系统信息（daemon 每 5 分钟收集）
def _cmd(*a):
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def collect(cfg):
    d = {"t": round(time.time()), "units": {}}
    for block in _cmd("systemctl", "show", *UNITS, "-p", "Id,LoadState,ActiveState,SubState,NRestarts,ActiveEnterTimestamp,UnitFileState").split("\n\n"):
        k = dict(x.split("=", 1) for x in block.splitlines() if "=" in x)
        if k.get("LoadState") == "loaded":
            d["units"][k["Id"]] = {"state": k.get("ActiveState", ""), "enabled": k.get("UnitFileState", ""), "restarts": int(k.get("NRestarts") or 0),
                                   "since": k.get("ActiveEnterTimestamp", "")}
    d["ntp"] = _cmd("timedatectl", "show", "-p", "NTPSynchronized", "--value").strip()        # yes / no / ""（没有 systemd）
    du = shutil.disk_usage(os.path.dirname(os.path.abspath(cfg.state_file)))
    d["disk"] = round(du.used / (du.used + du.free) * 100)
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            m = {x.split(":")[0]: int(x.split()[1]) for x in f}
        d["mem"] = round(100 - m["MemAvailable"] / m["MemTotal"] * 100)
        d["load"] = round(os.getloadavg()[0] / (os.cpu_count() or 1), 2)
    except (OSError, KeyError, ValueError, IndexError):
        pass
    try:
        with open("/etc/blmon/webui-cert.pem", encoding="ascii") as f:             # install.sh https 放的副本（只有证书，没有私钥）
            d["web_cert"] = blmon.parse_cert_der(ssl.PEM_cert_to_DER_cert(f.read()))["not_after"]
    except (OSError, ValueError, KeyError):
        pass
    try:
        with open(blmon._side_path(cfg, "last_backup"), encoding="ascii") as f:
            d["backup"] = float(f.read(32))
        with open(blmon._side_path(cfg, "last_backup_check"), encoding="ascii") as f:
            d["backup_check"] = f.read(200).strip()
    except (OSError, ValueError):
        pass
    with contextlib.suppress(OSError):
        d["db"] = os.path.getsize(blmon._side_path(cfg, "blmon.db"))
    here = os.path.dirname(os.path.abspath(cfg.state_file))                # 自己以前中断留下的临时目录：过一天就清
    with contextlib.suppress(OSError):
        for n in os.listdir(here):
            p = os.path.join(here, n)
            if n.startswith("check-") and os.path.isdir(p) and not os.path.islink(p) and time.time() - os.path.getmtime(p) > 86400:
                shutil.rmtree(p, ignore_errors=True)
                d["cleaned"] = d.get("cleaned", 0) + 1
    return d


# =========================================================================== 主动自测
TESTS = {"resolver": "DNS resolver", "mail": "Mail login", "testmail": "Test mail", "out53": "Outbound DNS (port 53)", "out25": "Outbound mail (port 25)"}


def run_test(cfg, res, name, control=()):
    """→ {"ok": True/False/None, "text": 结果, "next": 下一步}。mail 只登录，不发信"""
    if name == "resolver":
        t0 = time.time()
        root = blmon.resolver_health(cfg, res)["ok"]
        ms = int((time.time() - t0) * 1000)
        st, codes, _ = blmon.dnsbl_lookup(res, "127.0.0.2", cfg.query_zone("zen.spamhaus.org"))
        if root and st == "listed":
            return {"ok": True, "text": f"Answers in {ms} ms, and Spamhaus answers its test address correctly.", "next": ""}
        if root:
            return {"ok": False, "text": "The resolver works, but Spamhaus " + ("refuses this server's queries." if codes else "does not answer its test address."),
                    "next": "Queries are probably going through a public DNS server. Use the local unbound, or a Spamhaus DQS key."}
        alt = other_resolver(cfg)
        return {"ok": False, "text": "The configured resolver does not answer." + (f" One is answering on 127.0.0.1 port {alt}." if alt else ""),
                "next": f"Set port = {alt} under [resolver] in blmon.ini." if alt else "Run: systemctl restart unbound. If it still fails, check outbound port 53."}
    if name == "mail":
        sec = dict(cfg.notifiers).get("email")
        if sec is None:
            return {"ok": None, "text": "E-mail is not switched on in blmon.ini.", "next": ""}
        try:
            s = blmon.smtp_open(sec, stages=True)
            s.close()
            return {"ok": True, "text": "Connected and signed in. No message was sent.", "next": ""}
        except blmon.MailPathError as e:
            return dict(zip(("text", "next"), mail_reason(str(e), e.__cause__)), ok=False)
    if name == "testmail":
        sec = dict(cfg.notifiers).get("email")
        if sec is None or not cfg.test_recipient:
            return {"ok": None, "text": "No test recipient is set.", "next": "Enter one under Settings, Alerts."}
        try:
            blmon.notify_email(dict(sec, to=", ".join(cfg.test_recipient)), "[TEST] Test mail from the monitoring server",
                               blmon.finish(["This is a test. No action needed."]))
            return {"ok": True, "text": "Sent to the test recipient only.", "next": "Check that it arrived, also in the junk folder."}
        except Exception as e:  # noqa
            return {"ok": False, "text": f"The mail was not accepted ({type(e).__name__}).", "next": "Run the Mail login test; it shows the reason."}
    if name == "out53":
        L, good = [], 0
        for c in list(control)[:3]:
            ip, _, port = c.partition("@")
            r = blmon.soa_query(ip, ".", 3, 1, int(port or 53))
            good += r["status"] in ("ok", "lame")
            L.append(f"{ip} {'answers in %d ms' % r['ms'] if r['status'] in ('ok', 'lame') else 'no answer'}")
        return {"ok": good > 0, "text": "Root name servers: " + "; ".join(L) + ".", "next": "" if good else "Ask the Network team to allow this server to any address, UDP and TCP 53."}
    if name == "out25":
        L, good = [], 0
        for d in ("gmail.com", "outlook.com"):
            try:
                ip = blmon._addrs(res, blmon._mx(res, d)[0][1])[0]
                with socket.create_connection((ip, 25), 8) as s:
                    s.settimeout(8)
                    ok = s.recv(200).startswith(b"220")
            except Exception:  # noqa
                ok = False
            good += ok
            L.append(f"{d} {'accepts connections' if ok else 'not reachable'}")
        return {"ok": good > 0, "text": "; ".join(L) + ". Nothing was sent.",
                "next": "" if good else "Outbound port 25 looks blocked. Only needed for the Gmail / Outlook probe and for testing mail servers directly."}
    return {"ok": None, "text": "Unknown test", "next": ""}


def other_resolver(cfg):
    """配置的解析器不通时，看本机另一个常用端口上有没有"""
    for p in (5335, 53):
        if p != cfg.port and blmon.soa_query("127.0.0.1", ".", 1, 1, p)["status"] in ("ok", "lame"):
            return p
    return 0


def mail_reason(stage, e):
    code = getattr(e, "smtp_code", None)
    if stage == "auth" or code in (534, 535):
        return f"The mail server rejected the sign-in ({code or type(e).__name__}).", \
            "Use the mailbox's application password, not its login password. Run blmon-setpass to set it. An admin Temporary Password stops working after 24 hours."
    if stage == "starttls":
        return "Encryption (STARTTLS) could not be started.", "Check that the server offers STARTTLS and that smtp_host matches the name on its certificate."
    if isinstance(e, smtplib.SMTPResponseException):
        return f"The mail server answered {code}.", "Look up this answer in the mail server's SMTP log."
    return f"Cannot connect to the mail server ({type(e).__name__}).", "Check smtp_host and smtp_port, and that the firewall allows this server to reach it."


def mail_error_text(msg):
    """日志里的发信错误 → (原因, 下一步)"""
    m = re.search(r"\((\d{3}),", msg or "")
    if m and m.group(1) in ("534", "535"):
        return mail_reason("auth", smtplib.SMTPAuthenticationError(int(m.group(1)), b""))
    if m:
        return f"The mail server answered {m.group(1)}.", "Look up this answer in the mail server's SMTP log."
    return "The mail server could not be reached or closed the connection.", "Use Test mail login below to see where it stops."


# =========================================================================== 诊断
def diagnose(cfg, state, dm, last, recs, quality, first_seen, ping=True):
    """监控系统自己的问题，按影响排序：[{level, title, cause, action}]。dm = daemon.json（没在跑 = None）；
    first_seen = 这台机器从什么时候开始算。刚装好还没跑完第一轮时不报警，只说明在等什么"""
    now, out = time.time(), []

    def add(rank, level, title, cause, action):
        out.append({"rank": rank, "level": level, "title": title, "cause": cause, "action": action})
    fresh = max(last if last >= first_seen else 0, 0)
    limit = min(cfg.stale_minutes, 20) if dm else cfg.stale_minutes
    if dm is None:
        if os.path.exists(blmon._side_path(cfg, "daemon.json")):
            add(0, "bad", "Continuous monitoring is not running", "The blmon-daemon service stopped or cannot start.",
                "On the server run: systemctl restart blmon-daemon, then journalctl -u blmon-daemon -n 50.")
    elif dm.get("baseline"):
        add(5, "na", "First pass is running", "Every address is being checked once before alerts start.", "Nothing to do. This takes about 10 minutes.")
    fails = group_failures([r for r in recs if r["t"] >= first_seen - 1])
    if not (dm and (dm.get("baseline") or dm.get("problems"))) and now - max(fresh, first_seen, (dm or {}).get("boot", 0)) > limit * 60:
        c = fails[0] if fails and not fails[0]["end"] else None
        add(0, "bad", "Results are out of date", c["cause"] + f" ({c['n']} runs in a row)." if c else "No check has finished in time.",
            c["action"] if c else "See the services list below and journalctl -u blmon-daemon -u blmon -n 50.")
    for p in (dm or {}).get("problems", []):
        t, a = cause_of(p["text"])
        if "resolver" in p["text"]:
            alt = other_resolver(cfg) if ping else 0
            if alt:
                t, a = f"blmon.ini points at port {cfg.port}, but the resolver is listening on port {alt}", f"Set port = {alt} under [resolver] in blmon.ini."
        if p["text"].startswith("Alert mail cannot be sent"):
            q = f" {dm['outbox']} alert mail(s) are waiting and will go out by themselves." if dm.get("outbox") else ""
            m = re.search(r"\((53[45])\)", p["text"])
            add(0, "bad", "Alert mail is not working", re.sub(r"^Alert mail cannot be sent\. ", "", p["text"]) + f". Since {blmon.now_str(p['since'])}.{q}",
                "On the server run: blmon-setpass, and enter the mailbox's application password. A Temporary Password made by an administrator stops after 24 hours." if m else
                "Use Test mail login below to see where it stops, then check the mail server and the firewall.")
            continue
        if "previous settings" in p["text"]:
            t, a = p["text"], "Correct the file. It is picked up within seconds; no restart needed."
        elif p["text"].startswith("Disk"):
            t, a = p["text"], "Free up space, for example with: journalctl --vacuum-size=500M."
        add(1, "bad", t, f"Since {blmon.now_str(p['since'])}. {p['text'] if t != p['text'] else ''}".strip(), a)
    if dm and dm.get("outbox") and not any(p["text"].startswith("Alert mail cannot") for p in dm.get("problems", [])):
        t, a = mail_error_text(dm.get("mail_error"))
        if dm.get("mail_error"):
            add(1, "bad", f"{dm['outbox']} alert mail(s) waiting to be sent", t + " They are kept and retried.", a)
    sy = (dm or {}).get("sys") or {}
    for u, v in (sy.get("units") or {}).items():
        if v["enabled"] == "enabled" and v["state"] not in ("active", "activating", "reloading") and u != "blmon-daemon.service":
            add(2, "bad" if u in ("unbound.service", "blmon-watchdog.timer") else "warn", f"{UNIT_NAME.get(u, u)} is not running",
                f"{u} is {v['state']}.", f"On the server run: systemctl restart {u}")
        elif v["restarts"] >= 3:
            add(3, "warn", f"{UNIT_NAME.get(u, u)} has restarted {v['restarts']} times", "It keeps stopping unexpectedly.", f"journalctl -u {u} -n 80 shows why.")
    if sy.get("ntp") == "no":
        add(2, "warn", "The clock is not synchronised", "Times in alerts and the mail clock check cannot be trusted.", "On the server run: timedatectl set-ntp true. NTP needs UDP 123 outbound.")
    if (sy.get("mem") or 0) >= 92:
        add(2, "warn", f"Memory is {sy['mem']}% used", "The server may start stopping programs.", "Run: ps aux --sort=-rss | head")
    wc = sy.get("web_cert")
    if wc and wc < now + 21 * 86400:
        add(3, "warn", "The Web UI certificate expires soon" if wc > now else "The Web UI certificate has expired", f"Valid to {blmon.now_str(wc)}.", "Run the https step of install.sh again.")
    if sy.get("backup_check") not in (None, "", "ok"):
        add(1, "bad", "The last backup cannot be restored", f"It was unpacked and tested: {sy['backup_check']}. Older backups are still there.", "On the server run: blmon-backup")
    if "blmon-backup.timer" in (sy.get("units") or {}) and now - (sy.get("backup") or first_seen) > 50 * 3600:
        add(3, "warn", "The daily backup has not run", f"Last backup: {blmon.now_str(sy['backup']) if sy.get('backup') else 'none yet'}.", "On the server run: blmon-backup")
    dead = [q for q in quality if q["state"] == "dead"]
    worse = [q for q in quality if q["state"] == "worse"]
    nm = lambda qs: ", ".join(cfg.dnsbls.get(q["zone"], q["zone"]) for q in qs)      # noqa: E731
    if dead:
        add(4, "warn", f"{len(dead)} blacklist{'s are' if len(dead) > 1 else ' is'} not answering", nm(dead) + ".",
            "Other lists are not affected. If it stays like this for a week, register this server's address with the list or remove it from [dnsbl].")
    if worse:
        add(4, "warn", f"{len(worse)} blacklist{'s are' if len(worse) > 1 else ' is'} getting less reliable", nm(worse) + ": more unanswered lookups than in the past week.",
            "Usually rate limiting. Watch it for a day before changing anything.")
    w = blwatch.read(cfg)
    for i in w.get("items") or ():                          # 另一个程序看到的
        if not i.get("ok") and i.get("since") and i["since"] < w["t"] - 60 and i.get("k") in ("jobs", "data", "mind", "reports"):
            add(1, "warn", f"{i['what']}: not ok", f"{i['saw']}. Seen by the separate watcher.", i.get("do") or "See the services list below.")
    if dm and now - dm.get("boot", now) > blwatch.MAX_AGE and now - w.get("t", 0) > blwatch.MAX_AGE:
        add(2, "warn", "The separate watcher has stopped", f"It should look every 30 minutes. Last time: {blmon.now_str(w['t']) if w else 'never'}.", "On the server run: systemctl restart blmon-watchdog.timer")
    if not cfg.hb_ping_url:
        add(6, "na", "Nobody is told if this whole server goes down", "The external heartbeat is off.", "Set ping_url under [heartbeat] once an outside service is approved.")
    return sorted(out, key=lambda x: x["rank"])
