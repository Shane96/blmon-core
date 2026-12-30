"""盯着管家的另一个程序（v4.9.6）。由 blmon-watchdog.timer 每 30 分钟启动一次，跟 blmond 是两个程序：
blmond 卡住、偷懒、说自己做了其实没做，都不会影响它。

它不看管家自己写的“全部正常”，只看留下来的实物：资料库里有没有新的检查结果、报告有没有真的寄出去、
学习有没有往前走、备份在不在、网页打不打得开、登录页有没有照时间查。结果写在 watcher.json，Health 页看得到；
有问题只写信给管理员，同一件事讲一次。反过来 blmond 也会看这个文件有没有更新，两边互相看着。
"""
import configparser
import json
import os
import re
import sqlite3
import socket
import time

import blmon
import blrules

DAY, HOUR = 86400, 3600
FILE = "watcher.json"
MAX_AGE = 2 * HOUR                  # 超过这么久没更新 = 盯的人自己停了


def read(cfg):
    try:
        with open(blmon._side_path(cfg, FILE), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("t"), (int, float)) else {}
    except (OSError, ValueError):
        return {}


def _json(p):
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _ini(cfg):
    cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
    cp.read(cfg._ini_path, encoding="utf-8")
    return lambda s, k, d="": (cp.get(s, k, fallback=d) or d).strip()


def when(t):
    return time.strftime("%d %b %H:%M", time.localtime(t)).lstrip("0") if t else "never"


def up1(s):
    return s[:1].upper() + s[1:]


def at(day0, h, m=0):
    d = time.localtime(day0)
    return time.mktime((d.tm_year, d.tm_mon, d.tm_mday, h, m, 0, 0, 0, -1))


def every(s):
    return f"{s / 60:.0f} minutes" if s < 5400 else f"{s / 3600:.0f} hours"


def look(cfg, now, web=None):
    """→ [(代号, 有没有问题, 在看什么, 看到什么, 怎么办)]。看不到的写看不到，不当成正常"""
    out, side = [], lambda n: blmon._side_path(cfg, n)          # noqa: E731
    ini = _ini(cfg)

    def add(k, ok, what, saw, do=""):
        out.append({"k": k, "ok": ok, "what": what, "saw": saw, "do": do})
    dm = _json(side("daemon.json"))
    boot, up = dm.get("boot") or 0, now - (dm.get("t") or 0) < 300
    if not dm:
        return out                                      # 不是常驻模式：由旧的 watchdog 管
    add("alive", up, "Monitoring service", f"Last sign of life {when(dm.get('t'))}", "" if up else "Run: systemctl restart blmon-daemon")
    if not up or dm.get("baseline") or now - boot < HOUR:
        return out                                      # 刚启动的第一个小时不评
    jobs = {j.get("name"): j for j in dm.get("jobs") or () if isinstance(j, dict)}
    db = None
    try:
        db = sqlite3.connect(f"file:{side('blmon.db')}?mode=ro", uri=True, timeout=10)
        q = lambda s, a=(): db.execute(s, a).fetchall()             # noqa: E731
        # 1. 每个检查有没有真的照时间跑
        late = [j for j in jobs.values() if j.get("every") and not str(j.get("err") or "") and now - max(j.get("last") or 0, boot) > max(4 * j["every"], 2 * HOUR)]
        add("jobs", not late, "Checks run on time", ", ".join(f"{j['label']}: last {when(j.get('last'))}, should be every {every(j['every'])}" for j in late[:4]) or f"{len(jobs)} checks, none is late", "Run: systemctl restart blmon-daemon" if late else "")
        # 2. 说跑了，资料库里有没有结果。只讲真的看过的那几样
        empty, been = [], []
        for name, key, word, short in (("authdns", "ns:%", "DNS name server", "DNS"), ("active", "smtp:%", "mail server port", "mail ports")):
            j = jobs.get(name)
            if j and j.get("last") and now - j["last"] < 2 * j["every"] + 300 and (name != "active" or any("smtp" in t.checks for t in cfg.targets)):
                been.append(short)
                t = q("SELECT MAX(t) FROM rounds WHERE key LIKE ?", (key,))[0][0] or 0
                if now - t > max(HOUR, 4 * j["every"]):
                    empty.append(f"{word} checks say ok, but " + (f"the last stored result is from {when(t)}" if t else "no result is stored"))
        j = jobs.get("dnsbl")
        if j and j.get("last") and now - j["last"] < 2 * HOUR and cfg.dnsbls and any("dnsbl" in t.checks for t in cfg.targets):
            been.append("blacklists")
            num = ini("daemon", "dnsbl_minutes", "60")
            span = max(2 * HOUR, 3 * 60 * int(num) if num.isdigit() else 0)                                # 设成很久才查一次的，等久一点
            n, e = q("SELECT COALESCE(SUM(n),0), COALESCE(SUM(err),0) FROM zstat WHERE hour>=?", (int((now - span) // HOUR) * HOUR,))[0]
            if not n:
                empty.append(f"blacklist checks say ok, but no lookup is stored for {every(span)}")
            elif e >= .95 * n:
                empty.append(f"{100 * e / n:.0f}% of the blacklist lookups had no answer in the last {every(span)}")
        if been:
            add("data", not empty, "Check results are stored", up1("; ".join(empty)) if empty else "Results are stored for " + " and ".join([", ".join(been[:-1])] * (len(been) > 1) + been[-1:]), "Look at Health, then run: journalctl -u blmon-daemon -n 50 --no-pager" if empty else "")
        # 3. 学习和管家有没有往前走
        st = _json(cfg.state_file)
        slow = [w for w, k, lim in (("Learning", "brain", 3 * HOUR), ("The background manager", "manager", 2 * HOUR)) if now - boot > 2 * HOUR and now - ((st.get(k) or {}).get("t") or 0) > lim]
        add("mind", not slow, "Learning and manager", " and ".join(slow) + " did nothing for hours" if slow else f"Learning {when((st.get('brain') or {}).get('t'))}, manager {when((st.get('manager') or {}).get('t'))}", "Run: systemctl restart blmon-daemon" if slow else "")
        # 4. 报告有没有真的寄出去
        miss, seen, known = [], 0, {}
        if any(n == "email" for n, _ in cfg.notifiers):
            daily = ini("daemon", "admin_report", "17:00").lower()
            slots = [(at(d, h), 1, f"{h:02d}:00 report") for d in (now, now - DAY) for h in cfg.report_hours or ()]
            if re.fullmatch(r"\d{1,2}:\d\d", daily):
                slots += [(at(d, *map(int, daily.split(":"))), 2, "daily report") for d in (now, now - DAY)]
            # 时间是刚刚才改的：改之前的那一份不算漏掉。每个时间第一次看到是几时，自己记着
            was = read(cfg).get("slots")
            for t, kind, word in slots:
                k = f"{word} {daily}" if kind == 2 else word
                known[k] = was.get(k, round(now)) if isinstance(was, dict) else 0
                if not max(boot, now - DAY, at(known[k] + DAY, 0) if kind == 2 and known[k] else known[k]) < t < now - HOUR:
                    continue                                # 那时服务还没起来的不算
                seen += 1
                r = q("SELECT MAX(sent), COUNT(*) FROM outbox WHERE report=? AND created BETWEEN ? AND ?", (kind, t - 300, t + 3 * HOUR))[0]
                if not r[0]:
                    miss.append(f"{word} of {when(t)} " + ("is still waiting to be sent" if r[1] else "was not made"))
        add("reports", not miss, "Reports are sent", up1("; ".join(miss)) if miss else f"{seen} in the last 24 hours, all sent" if seen else "None was due yet", "Look at Health, Alert mail" if miss else "")
        out[-1]["slots"] = known
        old = q("SELECT COUNT(*), MIN(created) FROM outbox WHERE sent IS NULL AND report=0 AND created<?", (now - HOUR,))[0]
        add("mail", not old[0], "Alert mails leave", f"{old[0]} waiting since {when(old[1])}" if old[0] else "Nothing older than 1 hour is waiting", "Run: blmon-setpass, if the password was changed" if old[0] else "")
    except sqlite3.Error as x:
        add("db", False, "History database", f"It cannot be read ({type(x).__name__})", "Run: journalctl -u blmon-daemon -n 50 --no-pager")
    finally:
        if db:
            db.close()
    # 5. 备份、网页
    try:
        with open(side("last_backup"), encoding="ascii") as f:
            t = float(f.read(32))
        add("backup", now - t < 50 * HOUR, "Nightly backup", f"Last one {when(t)}", "" if now - t < 50 * HOUR else "Run: blmon-backup")
    except (OSError, ValueError):
        pass                                            # 还没有备份过：Health 会讲
    if ini("webui", "port") or ini("webui", "bind"):
        host, port = ini("webui", "bind", "127.0.0.1"), int(ini("webui", "port", "8765"))
        ok = (web or answers)("127.0.0.1" if host in ("0.0.0.0", "::", "") else host, port)
        add("web", ok, "Web page answers", "Yes" if ok else f"No answer on port {port}", "" if ok else "Run: systemctl restart blmon-webui")
    # 6. 登录页由另一个程序查，它停了没有别人会讲
    try:
        import uptime_probe
        p = os.environ.get("BLMON_UPTIME_INI") or "/etc/blmon/uptime.ini"
        uc = uptime_probe.Cfg(p) if os.path.exists(p) else None
        if uc and uc.enabled and uc.services:
            t = uptime_probe.load_state(uc).get("run") or 0
            ok = now - t < max(HOUR, 4 * 60 * uc.interval)
            add("pages", ok, "Login pages are checked", f"Last check {when(t)}", "" if ok else "Run: systemctl restart blmon-uptime.timer. Then: journalctl -u blmon-uptime -n 20 --no-pager")
    except ImportError:
        pass                                            # 没有装登录页检查
    except (Exception, SystemExit) as x:  # noqa  设置坏了，那个程序也跑不了
        add("pages", False, "Login pages are checked", f"uptime.ini cannot be used ({type(x).__name__})", "Look at Login pages, Settings")
    return out


def answers(host, port):
    """真的回一页，不只是 port 开着"""
    for _ in range(2):
        try:
            with socket.create_connection((host, port), timeout=8) as s:
                s.settimeout(8)
                s.sendall(f"GET /login HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                if s.recv(32).startswith(b"HTTP/1."):
                    return True
        except OSError:
            time.sleep(1)
    return False


def me(cfg):
    ini = _ini(cfg)
    split = lambda s: [a for a in re.split(r"[,;\s]+", s) if "@" in a]            # noqa: E731
    noc = split(ini("notify.email", "to")) + split(ini("notify.email", "critical_to")) + list(cfg.report_to or ())
    return blrules.private(split(ini("daemon", "admin_mail")), list(cfg.test_recipient or ()), noc)[0]


def run(cfg, write=True, now=None, web=None, send=None):
    """看一次。连续两次都看到才写信（30 分钟一次），避免刚好在重启"""
    now = now or time.time()
    was = {i["k"]: i for i in read(cfg).get("items") or () if isinstance(i, dict) and "k" in i}
    L = look(cfg, now, web)
    new = []
    for i in L:
        o = was.get(i["k"]) or {}
        if i["ok"]:
            i.update(since=0, told=0)
            continue
        i.update(since=o.get("since") or round(now), told=o.get("told") or 0)
        if not i["told"] and i["since"] < now - 60:
            new.append(i)
    # 整个服务停了由旧的 watchdog 写给所有人，这里不重复
    new = [i for i in new if i["k"] != "alive"]
    if new and write:
        to = me(cfg)
        lines = [f"{i['what']}: NOT OK. {i['saw']}." + (f"\n{i['do']}" if i["do"] else "") for i in new]
        text = "Second check of the monitoring itself found:\n\n" + "\n\n".join(lines) + "\n\nThis comes from a separate program, not from the monitoring service. Sent to you only, once."
        if to and (send or blmon.send_all)(cfg, blmon.tag_subject(cfg, f"[NOC Monitoring self-check] {new[0]['what']}: not ok" + (f", and {len(new) - 1} more" if len(new) > 1 else "")), blmon.finish([text]), to=to):
            for i in new:
                i["told"] = round(now)
    if write:
        slots = next((i.pop("slots") for i in L if "slots" in i), read(cfg).get("slots"))
        blmon.write_note(blmon._side_path(cfg, FILE), json.dumps({"t": round(now), "items": L, "slots": slots}, ensure_ascii=False))
    return L
