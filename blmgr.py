#!/usr/bin/env python3
"""
blmgr.py - 管家（v4.9.1）：看着每一个检查，有没有在跑、可不可靠、吵不吵。没有自己的页面；安全的小事自己处理，
解决不了、有意见、或要人决定的才写信，而且只写给管理员一个人（[daemon] admin_mail，没填就用 test_recipient；两个都没有就不寄，绝不改寄给 NOC）。

自己会做的只有这几样，全部只会让检查“多跑”，不会少跑：
  * 检查没做完：不等下一次的正常时间，1 分钟、3 分钟、10 分钟后各再试一次
  * 检查卡住：丢掉那一次，重新开始；一小时内又卡住，就由原来的规则重启整个服务
  * 黑名单网站不应答、来回变的问题、邮件服务器的判断次数：原来就有的规则，这里只负责记下来
每件事都有记录（mgr_acts，留 180 天），管理员在 Analysis > Learning 看得到；改过的设定在同一页还原。
不会做：关掉任何检查、放松 DNS 警报、改自己的程序。任何一步出错只写日志，不影响检查和警报。
"""
import datetime
import json
import logging
import os
import re
import sqlite3
import sys
import time
import traceback

import blmon
import blpath

log = logging.getLogger("blmon")
DAY = 86400
RETRY = (60, 180, 600)
NO_RETRY = ("mailpath", "flow")    # 会用密码登录的不提早重试，免得账号被锁
STUCK, FIRST = 600, 1000         # 至少卡这么久才算卡住；平常就慢的检查按它平常最慢的 4 倍；还没跑完过一次的给多一点时间
SCHEMA = """
CREATE TABLE IF NOT EXISTS mgr_runs(day TEXT, job TEXT, n INTEGER, bad INTEGER, nonet INTEGER, dur REAL, top REAL, err TEXT, err_t REAL, PRIMARY KEY(day, job));
CREATE TABLE IF NOT EXISTS mgr_acts(id INTEGER PRIMARY KEY, t REAL, key TEXT, what TEXT, why TEXT, ended REAL);
CREATE INDEX IF NOT EXISTS mgr_acts_t ON mgr_acts(t);
"""
# 警报的种类 → 哪个检查发的
KIND = {"authoritative DNS": "authdns", "public DNS": "extdns", "dns": "dns", "smtp": "active", "active": "active", "dnsbl": "dnsbl", "ptr": "dnsbl", "Blacklist": "dnsbl", "PTR": "dnsbl",
        "mail": "domains", "domain": "domains", "page": "pages"}
DNS_JOBS = ("authdns", "extdns", "dns", "dnsdeep", "dnssec", "watch", "region", "wire")


def setup(run):
    for q in SCHEMA.split(";"):
        if q.strip():
            run(q)


def day_of(t):
    return time.strftime("%Y-%m-%d", time.localtime(t))


def hour_of(t):
    """mgr_runs 每小时一行（旧版每天一行，写法是这个的前半段，照文字比较两种都对）"""
    return time.strftime("%Y-%m-%d %H", time.localtime(t))


def every_text(s):
    return f"{s:.0f} s" if s < 120 else f"{s / 60:.0f} min" if s < 7200 else f"{s / 3600:.0f} h"


# =========================================================================== 常驻程序里的部分
# =========================================================================== 自己程式里的错
BUGS = (AttributeError, TypeError, LookupError, ValueError, NameError, ArithmeticError, AssertionError, RuntimeError, sqlite3.Error, ImportError, SyntaxError, MemoryError)
HIDE = ((r"[\w.+\-]+@[\w\-]+(\.[\w\-]+)+", "MAIL"), (r"https?://\S+", "URL"), (r"\b\d{1,3}(\.\d{1,3}){3}\b", "IP"), (r"(?i)\b[0-9a-f]{0,4}(:[0-9a-f]{0,4}){3,}", "IP"),
        (r"(?i)\b(?:[a-z0-9_\-]+\.)+(?!py\b|json\b|ini\b|db\b|conf\b)[a-z]{2,}\b", "NAME"), (r"[A-Za-z0-9+/_\-]{25,}", "LONG"), (r"(?i)(pass\w*|secret|token|key)\s*[=:]\s*\S+", r"\1=HIDDEN"))


def clean(s, n=140):
    """要贴出去的文字：不留信箱、网址、IP、域名、密码"""
    s = " ".join(str(s).split())
    for a, b in HIDE:
        s = re.sub(a, b, s)
    return s[:n]


class Errors(logging.Handler):
    """收集自己程式的错（不是网络问题）：哪一行、几次、什么时候。写进一个小文件，管家定时看；换了版本就重新算"""
    def __init__(self, path, version):
        super().__init__(logging.WARNING)
        self.path, self.v, self.saved = path, version, 0
        d = _load(path)
        self.d = d if d.get("v") == version and isinstance(d.get("L"), dict) else {"v": version, "L": {}}

    def emit(self, rec):
        try:
            e = rec.exc_info[1] if rec.exc_info else None
            if not isinstance(e, BUGS) or isinstance(e, (OSError, UnicodeError)) or type(e).__module__.split(".")[0] in ("dns", "ssl", "http", "smtplib", "imaplib"):
                return
            mine = [f for f in traceback.extract_tb(e.__traceback__) if re.fullmatch(r"(bl|web|uptime|srv)\w*\.py", os.path.basename(f.filename))]
            if not mine:
                return
            steps = [f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in mine[-5:]]
            k, now, L = f"{type(e).__name__}|{steps[-1]}", round(time.time()), self.d["L"]
            r = L.get(k)
            if not r:
                if len(L) >= 40:
                    del L[min(L, key=lambda x: L[x]["last"])]
                r = L[k] = {"type": type(e).__name__, "text": clean(e), "during": clean(rec.getMessage()), "steps": steps, "n": 0, "first": now}
            r["n"], r["last"] = r["n"] + 1, now
            if r["n"] == 1 or now - self.saved > 60:
                self.saved = now
                blmon._write_atomic(self.path, json.dumps(self.d))
        except Exception:  # noqa  记错误的地方自己绝不能再出错
            pass


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def bugs(cfg, version, now):
    """两个程式（监控、网页）最近 7 天自己的错 → 建议。碰巧一次的不说"""
    out = []
    for who, nm in (("daemon", "monitoring"), ("web", "the web page")):
        d = _load(blmon._side_path(cfg, f"own-errors-{who}.json"))
        for k, r in (d.get("L") or {}).items() if d.get("v") == version else ():
            try:
                if r["n"] < 3 or now - r["last"] > 7 * DAY:
                    continue
                paste = "\n".join([f"blmon {version}, Python {sys.version.split()[0]}, {nm}", f"Error: {r['type']}: {r['text']}", f"During: {r['during']}", "Path: " + " > ".join(r["steps"]),
                                   f"Count: {r['n']}, first {time.strftime('%d %b %H:%M', time.localtime(r['first']))}, last {time.strftime('%d %b %H:%M', time.localtime(r['last']))}",
                                   "Tried: restarted every time, same error came back"])
                out.append({"id": f"code:{who}:{k}", "level": "warn", "title": f"Need code fix: error in {nm} keeps coming back", "why": f"{r['n']} times, last {_when(r['last'])}. Restarted, still the same",
                            "todo": "Paste the text below to whoever maintains this tool. No IP or password inside", "link": "", "gain": "This part works every time", "cost": "Need to install a new version",
                            "sure": "high, the error is in our own code", "n": r["n"], "paste": paste})
            except (KeyError, TypeError, ValueError):
                continue
    return sorted(out, key=lambda d: -d["n"])[:3]


def _when(t):
    from blreport import when
    return when(t)


def upkeep(sy, now):
    """监控自己的身体：备份、证书、时钟、磁盘、资料库"""
    out = []

    def add(id_, level, title, why, todo, link="/health", n=1, **k):
        out.append(dict({"id": id_, "level": level, "title": title, "why": why, "todo": todo, "link": link, "gain": "", "cost": "", "sure": "", "n": n}, **k))
    c, wc = sy.get("backup_check"), sy.get("web_cert")
    if c and c != "ok":
        add("own:backup", "bad", "Last night's backup failed the restore test", f"It was unpacked and tested: {c}. Older backups are still there", "Run blmon-backup on the server. If it fails again, the last line shows the reason", sure="high, tested")
    elif sy.get("backup") and now - sy["backup"] > 50 * 3600:
        add("own:backupold", "warn", "No new backup", f"The last one is {(now - sy['backup']) / DAY:.0f} days old", "Run blmon-backup on the server and read what it prints")
    if wc and wc - now < 21 * DAY:
        left = int((wc - now) / DAY)
        # n 越大越急：说过不要的，剩 7 天时会再提一次
        add("own:cert", "bad" if left < 7 else "warn", "The certificate of this web page " + ("has expired" if wc <= now else f"ends in {left} days" if left > 1 else "ends within a day or two"), f"Valid until {_when(wc)}",
            "Get the new certificate, then run install.sh https-cert", n=1 if left >= 7 else 9, gain="The page opens without a warning", sure="sure")
    if sy.get("ntp") == "no":
        add("own:clock", "bad", "The clock of the monitoring server is not synchronised", "Certificate and DNSSEC dates depend on this clock", "Run timedatectl set-ntp true on the server", sure="sure")
    if (sy.get("disk") or 0) >= 80:
        add("own:disk", "bad" if sy["disk"] >= 92 else "warn", f"The disk of the monitoring server is {sy['disk']}% full", "Old history is already cleared daily", "Look for other large files, or make the disk larger", n=sy["disk"] // 5)
    if (sy.get("db") or 0) > 2 * 1024 ** 3:
        add("own:db", "warn", f"The history database is {sy['db'] / 1024 ** 3:.1f} GB", "Old rows are cleared daily, but it is still growing", "Check fewer addresses, or less often", "/settings/checks", n=int(sy["db"] / 1024 ** 3))
    u = (sy.get("units") or {}).get("blmon-daemon.service") or {}
    if (u.get("restarts") or 0) >= 5:
        add("own:restarts", "warn", f"Monitoring was restarted {u['restarts']} times by the system", "It crashed or hung", "Run journalctl -u blmon-daemon -p warning -n 40 --no-pager to see why", n=u["restarts"])
    return out


def renewals(state, now):
    """30 天内到期、照现在的 DNS 新证书签不出来的"""
    return [{"id": "renew:" + h, "level": "warn", "title": f"{h}: a new certificate cannot be issued now", "why": f"The certificate ends {_when(r['na'])}, and {r['why']}", "todo": "Fix this DNS record before the renewal is ordered",
             "link": "/service/cert", "gain": "Renewal goes through the first time", "cost": "One DNS change", "sure": "read from public DNS", "n": 1, "short": f"{h} renewal blocked"}
            for h, r in sorted((state.get("renew") or {}).items()) if r.get("ok") is False and now - r.get("t", 0) < 2 * DAY]


class Manager:
    def __init__(self, run, dry=False):
        self.run, self.dry = run, dry
        self.streak, self.top, self.swapped, self.buf = {}, {}, {}, {}
        self.open = {}
        if not dry:
            self.open = {k: i for i, k in run("SELECT id, key FROM mgr_acts WHERE ended IS NULL AND key LIKE 'rest:%'")}
            self.top = {j: t or 0 for j, t in run("SELECT job, MAX(top) FROM mgr_runs WHERE day>=? GROUP BY job", (day_of(time.time() - 14 * DAY),))}

    def act(self, now, key, what, why, still=False):
        if self.dry:
            return
        self.run("INSERT INTO mgr_acts(t,key,what,why,ended) VALUES(?,?,?,?,?)", (now, key, what[:200], why[:200], None if still else now))
        if still:
            self.open[key] = self.run("SELECT MAX(id) FROM mgr_acts WHERE key=?", (key,))[0][0]

    def ran(self, j, now, err, nonet=False):
        """一次检查结束。没做完就把下一次提前；断网时不提前，也不算这个检查的错"""
        b = self.buf.setdefault((hour_of(now), j.name), [0, 0, 0, 0.0, 0.0, "", 0.0])
        b[0] += 1
        b[1] += bool(err) and not nonet
        b[2] += nonet
        b[3] += j.dur
        b[4] = max(b[4], j.dur)
        self.top[j.name] = max(self.top.get(j.name, 0), j.dur)
        if nonet:
            return
        n = self.streak.get(j.name, 0)
        if not err:
            if n and j.every > 300 and j.name not in NO_RETRY:
                self.act(now, "retry:" + j.name, f"{j.label}: retried early, ok now", f"Failed {'once' if n == 1 else f'{n} times'}. Normally runs every {every_text(j.every)}")
            self.streak.pop(j.name, None)
            return
        b[5], b[6] = str(err)[:120], now
        self.streak[j.name] = n + 1
        if j.every > 300 and n < len(RETRY) and j.name not in NO_RETRY:
            j.next = min(j.next, now + RETRY[n])

    def stuck(self, j, now):
        """卡住了要不要丢掉重来。一小时内只丢一次"""
        if now - j.started < (max(STUCK, 4 * self.top[j.name]) if self.top.get(j.name) else FIRST) or now - self.swapped.get(j.name, 0) < 3600:
            return False
        self.swapped[j.name] = now
        self.act(now, "stuck:" + j.name, f"{j.label}: check hung, restarted it", f"No answer for {(now - j.started) / 60:.0f} minutes")
        return True

    def restarting(self, j, now):
        self.act(now, "restart", "Restarted the monitoring service", f"{j.label} hung for {(now - j.started) / 60:.0f} minutes")

    def rest(self, zone, name, minutes, now):
        if "rest:" + zone not in self.open:
            self.act(now, "rest:" + zone, f"{name}: slowed down to once every {minutes} minutes", "No reply from this blacklist. Other lists are ok", still=True)

    def awake(self, zone, now):
        i = self.open.pop("rest:" + zone, None)
        if i:
            self.run("UPDATE mgr_acts SET ended=? WHERE id=?", (now, i))

    def flush(self, now):
        buf, self.buf = self.buf, {}
        if not self.dry:
            for (d, j), b in buf.items():
                self.run("INSERT INTO mgr_runs VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(day,job) DO UPDATE SET n=n+excluded.n, bad=bad+excluded.bad, nonet=nonet+excluded.nonet, dur=dur+excluded.dur, "
                         "top=MAX(top,excluded.top), err=CASE WHEN excluded.err<>'' THEN excluded.err ELSE err END, err_t=MAX(err_t,excluded.err_t)", (d, j, *b))

    def prune(self, now):
        self.run("DELETE FROM mgr_runs WHERE day<?", (day_of(now - 90 * DAY),))
        self.run("DELETE FROM mgr_acts WHERE ended<?", (now - 180 * DAY,))


# =========================================================================== 判断
def noise(q, a, b):
    """这段时间每个检查发了几个警报、事后判断对错 → {检查: {sent, right, wrong}}"""
    out = {}
    z = lambda c: out.setdefault(KIND.get(c, c), {"sent": 0, "right": 0, "wrong": 0})      # noqa: E731
    for c, n in q("SELECT cat, COUNT(*) FROM trail WHERE t BETWEEN ? AND ? AND sent='mail' GROUP BY cat", (a, b)):
        z(c)["sent"] += n
    for c, v, n in q("SELECT cat, verdict, COUNT(*) FROM judged WHERE t BETWEEN ? AND ? GROUP BY cat, verdict", (a, b)):
        if v in ("right", "wrong"):
            z(c)[v] += n
    return out


def checks(q, jobs, boot, now, days=7):
    """每个检查一行，有事的排前面"""
    no = noise(q, now - days * DAY, now)
    ran = {r[0]: r[1:] for r in q("SELECT job, SUM(n), SUM(bad), SUM(nonet), SUM(dur), MAX(top) FROM mgr_runs WHERE day>? GROUP BY job", (hour_of(now - days * DAY),))}
    out = []
    for j in jobs:
        n, bad, nonet, dur, top = ran.get(j["name"], (0, 0, 0, 0, 0))
        real, k = n - nonet, no.get(j["name"], {"sent": 0, "right": 0, "wrong": 0})
        r = dict(j, runs=n, ok=100 * (real - bad) / real if real >= 5 else None, avg=dur / n if n else None, top=top, **k)
        late = now - max(j["last"], boot) > max(3 * j["every"], 1800) + 600
        if j["err"]:
            r["state"], r["why"], rank = ("failing", j["err"], 0) if late else ("retrying", j["err"], 1)
        elif late:
            r["state"], r["why"], rank = "late", "No result in time", 0
        elif not j["last"]:
            r["state"], r["why"], rank = "waiting", "First run is coming", 3
        elif r["ok"] is not None and r["ok"] < 90:
            r["state"], r["why"], rank = "unstable", f"{bad} of {real} runs did not finish", 2
        elif r["wrong"] >= 3 and r["wrong"] >= r["right"]:
            r["state"], r["why"], rank = "noisy", f"{r['wrong']} of {r['wrong'] + r['right']} judged alerts were false", 2
        else:
            r["state"], r["why"], rank = "good", "", 5
        r["rank"] = rank
        out.append(r)
    return sorted(out, key=lambda r: (r["rank"], r["label"]))


FOREVER = {"path": "Ask Network for a permanent rule for the monitoring server", "sender": "Set an hourly sending limit for every account, and find out how these passwords leaked", "sig": "Make all name servers fetch the zone after each weekly signing",
           "lapsed": "Turn on auto-renew at the registrar", "range": "Ask the owner of the range to clean it, or send from another range", "busy": "Move some mailboxes, or give the server more CPU and faster disks",
           "service": "Check the event log for why the service stops, and set it to restart by itself", "flood": "Ask Network to put these name servers behind the scrubber"}


def words(err):
    """程序的错误名 → 人看得懂的话"""
    e = str(err)
    for pat, t in (("Timeout|timed out", "timeout"), ("SSL|Certificate", "TLS connection failed"), ("Connection|URLError|gaierror|OSError|HTTPError", "cannot reach the other side"),
                   ("no network", "no internet access from this server"), ("NoNameservers|resolver", "DNS lookup failed")):
        if re.search(pat, e):
            return t
    return e if " " in e else f"an error in the check itself ({e})"


REAL = "level='bad' AND start>? AND NOT EXISTS (SELECT 1 FROM judged j WHERE j.inc=incidents.id AND j.who=incidents.who AND j.verdict='wrong')"          # 事后查到是误报的不算故障


def what_kinds(q, who, now):
    """这台坏的都是什么：3 times mail ports, 2 times blacklist listing"""
    from blreport import KIND_NAME
    n = {}
    for (data,) in q(f"SELECT data FROM incidents WHERE who=? AND {REAL}", (who, now - 7 * DAY)):
        try:
            k = next((s[2] for s in json.loads(data)["steps"] if s[1] != "ok"), "")
        except (ValueError, KeyError, IndexError, TypeError):
            continue
        n[KIND_NAME.get(k, k)] = n.get(KIND_NAME.get(k, k), 0) + 1
    L = sorted(((c, k) for k, c in n.items() if k), reverse=True)[:3]
    return ", ".join(f"{c} times {k}" if c > 1 else f"once {k}" for c, k in L) or "Kind of problem not recorded"


def false_alerts(add, q, r, now, name, shut):
    """一个检查这个星期误报多：讲哪一台、为什么。原因是我们这边不通、而且已经在请 Network 开的，不重复讲"""
    cats = [c for c, j in KIND.items() if j == r["name"]] + [r["name"]]
    W = [w for w in q(f"SELECT who, why, COUNT(*), cat FROM judged WHERE verdict='wrong' AND t>? AND cat IN ({','.join('?' * len(cats))}) GROUP BY who, why ORDER BY 3 DESC", (now - 7 * DAY, *cats)) if w[0] not in shut]
    if not W:
        return
    n, whos, path = sum(w[2] for w in W), list(dict.fromkeys(w[0] for w in W)), all("path" in w[1] for w in W)
    dns = r["name"] in DNS_JOBS
    who = name(whos[0]) if len(whos) == 1 else r["label"]
    add("noisy:" + r["name"], "warn", f"{who}: {n} false alert{'s' if n > 1 else ''} in 7 days",
        "Server was ok, only our path to it was blocked" if path else f"{n} of {r['wrong'] + r['right']} checked alerts were false" + (f". Latest reason: {W[0][1]}" if W[0][1] else ""),
        ("Ask Network for a permanent rule for this server" if path else "DNS alerts stay as they are. See what these have in common" if dns else "See what they have in common before changing a setting"),
        "/analysis/alerts", "Fewer false alerts", "", f"judged from {r['wrong'] + r['right']} alerts", r["wrong"], f"{who} false alerts")


def decisions(cfg, q, rows, now, notes=0):
    """要管理员决定的事 → [{id, level, title, why, todo, link}]。没有就是空的，不凑数"""
    import blcause
    from blreport import when
    low = lambda w: w if w[:2].isupper() else w[:1].lower() + w[1:]                       # noqa: E731
    out = []

    def add(id_, level, title, why, todo, link="", gain="", cost="", sure="", n=1, short=""):
        out.append({"id": id_, "level": level, "title": title, "why": why, "todo": todo, "link": link, "gain": gain, "cost": cost, "sure": sure, "n": n, "short": short})
    name = lambda w: re.sub(r" \([0-9a-f.:]+\)$", "", cfg.label(w)) if w in cfg.by_ip else w.lstrip("@")                    # noqa: E731
    # 从这里一直看不到、外面看得到的：误报都是它引起的，只讲它一件
    shut = q("SELECT who, name, start, fam FROM causes WHERE ended IS NULL AND found='path' AND start<? AND t>? ORDER BY start LIMIT 8", (now - DAY, now - 1800))
    for r in rows:
        if r["state"] in ("failing", "late"):
            since = f"No result since {when(r['last'])}" if r["last"] else "No result yet"
            fail = f", {words(r['err'])}. Retried, still the same" if r["err"] else ""
            add("fail:" + r["name"], "bad", f"{r['label']}: not working", f"{since}{fail}",
                "We may miss problems here until this is fixed", "/health")
        elif r["state"] == "unstable":
            add("unst:" + r["name"], "warn", f"{r['label']}: often does not finish", f"{r['why']} in 7 days", "Check the firewall and the network of this server", "/health", short=f"{r['label']} not finishing")
        elif r["state"] == "noisy":
            false_alerts(add, q, r, now, name, {w for w, *_ in shut})
        if r["avg"] and r["name"] != "dnsbl" and r["runs"] >= 20 and r["every"] >= 60 and r["avg"] > .8 * r["every"]:
            add("slow:" + r["name"], "warn", f"{r['label']}: takes almost as long as its interval", f"{r['avg']:.0f} s on average, runs every {every_text(r['every'])}", "Check less often, or remove addresses that are no longer in use", "/settings/checks", short=f"{r['label']} is slow")
    # ---- 一直坏同一个地方
    same, again, shut_ = set(), {}, {w for w, *_ in shut}
    for fam, who, nm, c, n in q("SELECT fam, who, MAX(name), found, COUNT(*) FROM causes WHERE found<>'' AND start>? GROUP BY fam, who, found HAVING COUNT(*)>=3 ORDER BY 5 DESC LIMIT 5", (now - 60 * DAY,)):
        if c == "path" and who in shut_:                      # 下面 blind 那条讲的就是这件事
            again[who] = n
        elif c in blcause.CAUSES.get(fam, {}):
            same.add(who)
            add(f"same:{fam}:{who}:{c}", "warn", f"{nm}: the same fault came back {n} times", f"Same cause every time: {low(blcause.CAUSES[fam][c][0])}. Seen in the last 60 days", FOREVER.get(c, "Fix the cause, not only the outage"),
                "/analysis/causes", "No more outage from this cause", "Needs planned work", "high, proven every time", n, f"{nm}: same fault {n} times")
    for who, n in q(f"SELECT who, COUNT(*) FROM incidents WHERE {REAL} AND who<>'monitor' GROUP BY who HAVING COUNT(*)>=5 ORDER BY 2 DESC LIMIT 5", (now - 7 * DAY,)):
        if who.lstrip("@") not in same:
            add("often:" + who, "warn", f"{name(who)} had {n} critical problems in 7 days", f"{what_kinds(q, who, now)}. Not proven that the cause is the same every time", "Check if they share one cause", "/analysis/causes",
                "Fewer outages", "Takes some time to find", "high that it repeats, cause not known yet", n, f"{name(who)}: {n} critical problems")
    # ---- 这里看不到的地方
    for who, nm, t, fam in shut:
        port = "53" if fam == "ns" else "25"
        wrong = q("SELECT COUNT(*) FROM judged WHERE verdict='wrong' AND who=? AND t>?", (who, now - 7 * DAY))[0][0]
        add("blind:" + who, "warn", f"{nm}: port {port} from this server is blocked", f"Server is ok, from outside it answers. From here no reply since {when(t)}" + (f", and it caused {wrong} false alert{'s' if wrong > 1 else ''} in 7 days" if wrong else "") + (f". Blocked {again[who]} times in 60 days, ask for a permanent rule" if who in again else ""),
            f"Ask Network to open {'UDP and TCP' if port == '53' else 'TCP'} {port}. The message is ready, just copy and send", "/analysis/learning",
            "Can see a real fault directly, no need to depend on the outside check", "One firewall rule", "high, tested from both sides", short=f"{nm} port {port} (Network)")
        out[-1].update(team="Network", since=t, paste=blpath.letter(who, nm, port, t, now))
    # ---- 漏掉的、太迟的
    for k, a, b, n in q("SELECT key, t0, t1, n FROM missed WHERE t1>? ORDER BY t1 DESC LIMIT 5", (now - 7 * DAY,)):
        add(f"missed:{k}:{int(a)}", "warn", f"A fault got no alert: {name(k.partition(':')[2])}", f"{n} failed checks from {when(a)}, for {(b - a) / 60:.0f} minutes. No mail was sent", "Check that server's log at that time", "/analysis/alerts", short=f"no alert for {name(k.partition(':')[2])}")
    slow = {}
    for c, t in q("SELECT cat, late FROM judged WHERE verdict='right' AND late IS NOT NULL AND t>?", (now - 30 * DAY,)):
        slow.setdefault(KIND.get(c, c), []).append(t)
    for c, L in sorted(slow.items()):
        mid = sorted(L)[len(L) // 2]
        if len(L) >= 3 and mid >= 900:
            lab = next((r["label"] for r in rows if r["name"] == c), c)
            add("late:" + c, "warn", f"{lab}: alerts come late", f"Half of the last {len(L)} real faults took {mid / 60:.0f} minutes or more from the first failure to the mail", "Check this area more often", "/settings/checks",
                "The mail comes sooner", "More connections to the servers, and short blips will show more often", "sure" if len(L) >= 8 else f"fairly sure, only {len(L)} cases", len(L), f"{lab} alerts late")
    # ---- 没有人顶的服务器
    roles = getattr(cfg, "roles", None) or {}
    if roles:
        out_ = {}
        for who, a, b, data in q(f"SELECT who, start, end, data FROM incidents WHERE end IS NOT NULL AND {REAL}", (now - 30 * DAY,)):
            try:                                             # 只算真的连不上；上黑名单不是停机
                if any(x[1] == "bad" and x[2] in ("smtp", "active") for x in json.loads(data)["steps"]):
                    out_.setdefault(who, []).append(b - a)
            except (ValueError, KeyError, IndexError, TypeError):
                continue
        for who, L in sorted(out_.items()):
            n, t = len(L), sum(L)
            if n < 2:
                continue
            t_ = cfg.by_ip.get(who)
            if t_ and "smtp" in t_.checks and who not in roles:
                add("alone:" + who, "warn", f"{name(who)} has no server that takes over", f"It was down {n} times in 30 days, {max(1, t / 60):.0f} minutes in total, and nothing took over", "Plan a second server for this job", "/target?t=" + who,
                    "Mail still flows when it is down", "One more server to maintain and patch", "high for the outages. If there is already a second server, add it under [mail.roles]", n, f"no backup for {name(who)}")
    # ---- 警报信自己迟到
    L = [b - a for a, b in q("SELECT created, sent FROM outbox WHERE sent IS NOT NULL AND report=0 AND created>? AND sent-created>900", (now - 30 * DAY,))]
    if L and not getattr(cfg, "mail_backup", None) and [n for n, _ in cfg.notifiers] == ["email"]:
        add("mailpath", "warn", f"{'An alert mail' if len(L) == 1 else f'{len(L)} alert mails'} went out late", f"The longest waited {max(L) / 60:.0f} minutes because the mail server did not take it", "Add a second way to send alerts, [notify.backup] on the server", "/health",
            "Alerts can still come in when our own mail is down", "One more account to maintain", "sure, from the send log", len(L), "second way to send alerts")
    for key, t in q("SELECT key, MIN(t) FROM mgr_acts WHERE ended IS NULL AND key LIKE 'rest:%' AND t<? GROUP BY key", (now - 7 * DAY,)):
        z = key[5:]
        if z in cfg.dnsbls:
            add(key, "warn", f"{cfg.dnsbls[z]} has not answered for {(now - t) / DAY:.0f} days", "Listings there cannot be seen", "Register this server's address with the list, or take the list out", "/settings/blacklists",
                "Either the list works again, or no more time wasted on it", "", "high, no reply at all", int((now - t) / DAY), f"blacklist {cfg.dnsbls[z]} not answering")
    if notes:
        add("notes", "na", f"{notes} solved problem{'s' if notes > 1 else ''} without a confirmed cause", "Draft is ready, just confirm in one line", "Confirm or correct it", "/analysis/causes", short=f"{notes} cause{'s' if notes > 1 else ''} to confirm")
    return sorted(out, key=lambda d: ("bad", "warn", "na").index(d["level"]))


# =========================================================================== 你说不要的
def no_file(cfg):
    return blmon._side_path(cfg, "manager-no.json")


def declined(cfg):
    try:
        with open(no_file(cfg), encoding="utf-8") as f:
            return {str(k): v for k, v in json.load(f).items() if isinstance(v.get("n"), (int, float))}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def decline(cfg, d, by, now, back=False):
    """不要这个意见（back = 收回）。d = 当时的那一条"""
    L = {k: v for k, v in declined(cfg).items() if now - v.get("t", 0) < 400 * DAY}
    if back:
        L.pop(d["id"], None)
    else:
        L[d["id"]] = {"n": d.get("n", 1), "t": round(now), "by": by, "title": d["title"][:160]}
    blmon._write_atomic(no_file(cfg), json.dumps(L, ensure_ascii=False))


def told_file(cfg):
    return blmon._side_path(cfg, "manager-told.json")


def told_others(cfg):
    """已经转给别组的：{id: {t, by}}"""
    try:
        with open(told_file(cfg), encoding="utf-8") as f:
            return {str(k): v for k, v in json.load(f).items() if isinstance(v.get("t"), (int, float))}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def tell(cfg, d, by, now, back=False):
    L = {k: v for k, v in told_others(cfg).items() if now - v["t"] < 400 * DAY}
    if back:
        L.pop(d["id"], None)
    else:
        L[d["id"]] = {"t": round(now), "by": by}
    blmon._write_atomic(told_file(cfg), json.dumps(L, ensure_ascii=False))


def waiting(cfg, L):
    """→ (还要你动手的, 已经转给别组在等的 [(哪一条, 几时转的)])。好了又再坏的算新的，不算在等"""
    out = told_others(cfg)
    W = [(d, out[d["id"]]["t"]) for d in L if d.get("team") and d["id"] in out and out[d["id"]]["t"] >= d.get("since", 0)]
    ids = {d["id"] for d, _ in W}
    return [d for d in L if d["id"] not in ids], W


def wanted(cfg, L):
    """拿掉说过不要的；证据多了一半以上（至少多 3 次）才再提。检查坏掉不是意见，拿不掉"""
    no = declined(cfg)
    return [d for d in L if d["level"] == "bad" or d["id"] not in no or d["n"] >= max(no[d["id"]]["n"] * 1.5, no[d["id"]]["n"] + 3)]


# =========================================================================== 自我评语
def reason(why):
    """事后判断的原因 → 人话"""
    if "path is blocked" in (why or ""):
        return "Server was ok, only our path to it was blocked"
    return why or "Checked again afterwards, nothing was wrong"


def dot(s):
    """句子最后只有一个句点"""
    s = (s or "").rstrip()
    return s if not s or s[-1] in ".!?" else s + "."


def grouped(L):
    """同一件事做了几次 → 一行：[(最近一次, 做了什么, 为什么, 几次)]，新的在前"""
    G = {}
    for t, w, y, _ in L:
        G.setdefault(w, []).append((t, y))
    return sorted(((max(x)[0], w, max(x)[1], len(x)) for w, x in G.items()), key=lambda r: -r[0])


def review(q, a, b, notes, name, span):
    """这段时间自己哪里做错、做慢、看不到 → [(什么, 说明)]。只讲查得到的事"""
    import blcause
    from blreport import when
    out = []

    def once(w, L):
        """同一台的几次合成一行"""
        by = {}
        for who, x in L:
            by.setdefault(name(who), []).append(x)
        out.extend((f"{w}: {n}" + (f", {len(x)} times" if len(x) > 1 else ""), ("Latest " if len(x) > 1 else "") + x[0]) for n, x in list(by.items())[:5])
    once("False alert", [(w, f"{when(t)}. {reason(y)}") for w, t, y in q("SELECT who, t, why FROM judged WHERE verdict='wrong' AND t BETWEEN ? AND ? ORDER BY t DESC LIMIT 50", (a, b))])
    once("Missed", [(k.partition(":")[2], f"{when(t0)}, {n} failed checks in {span(t1 - t0)} and no alert") for k, t0, t1, n in q("SELECT key, t0, t1, n FROM missed WHERE t1 BETWEEN ? AND ? ORDER BY t1 DESC LIMIT 50", (a, b))])
    once("Late", [(w, f"{when(t)}, {span(x)} from the first failure to the alert") for w, t, x in q("SELECT who, t, late FROM judged WHERE verdict='right' AND late>900 AND t BETWEEN ? AND ? ORDER BY t DESC LIMIT 50", (a, b))])
    good = 0
    for n in notes:
        if not a <= n.get("t", 0) <= b:
            continue
        for d in blcause.read(q, "key=? AND ABS(start-?)<1", (n["key"], n["start"]), 1):
            if d["end"] == "open":
                out.append((f"Cause not found: {d['name']}", f"Confirmed by you:  {blcause.cause_name(n['fam'], n['cause'])}"))
            elif d["top"] != n["cause"]:
                out.append((f"Wrong cause: {d['name']}", f"Report said {blcause.cause_name(d['fam'], d['top'])}. Corrected by you to {blcause.cause_name(n['fam'], n['cause'])}"))
            else:
                good += 1
    for who, nm, t, fam in q("SELECT who, name, start, fam FROM causes WHERE ended IS NULL AND found='path' AND t>? ORDER BY start LIMIT 5", (b - 1800,)):
        out.append((f"Cannot see: {nm}", f"No answer from here since {when(t)}. Only the outside check can see it"))
    if good:
        out.append(("Right cause", f"{good} of the causes you confirmed this week"))
    return out


def done(q, a, b, name, limit=60):
    """它自己做过的事 → [(时间, 做了什么, 为什么, 还在继续吗)]，新的在前"""
    out = [(t, w, y, e is None) for t, w, y, e in q("SELECT t, what, why, ended FROM mgr_acts WHERE t BETWEEN ? AND ? ORDER BY t DESC LIMIT ?", (a, b, limit))]
    out += [(t, f"{name(k)}: failed checks before an alert, {o} to {n}", w, e is None) for t, k, o, n, w, e in q("SELECT t, key, old, new, why, ended FROM tuned WHERE t BETWEEN ? AND ?", (a, b))]
    out += [(t, f"{name(w)}: up and down many times, combined into one mail", x.partition(" is flapping")[0], False) for t, w, x in
            q("SELECT t, who, text FROM events WHERE kind='flapping' AND level='warn' AND t BETWEEN ? AND ? ORDER BY t DESC LIMIT ?", (a, b, limit))]
    return sorted(out, key=lambda r: -r[0])[:limit]


def counts(q, a, b):
    """从 a 那个整点开始算。那天只有旧版的一天一行时，用那一行，不能说成没有查过"""
    n = bad = nonet = 0
    for start in (hour_of(a), day_of(a)):
        r = q("SELECT SUM(n), SUM(bad), SUM(nonet) FROM mgr_runs WHERE day BETWEEN ? AND ?", (start, hour_of(b)))
        n, bad, nonet = r[0] if r else (0, 0, 0)
        if n:
            break
    return n or 0, bad or 0, nonet or 0


def pending_notes(cfg, q, now, notes):
    """最近 14 天解决了、还没人确认原因的问题"""
    have = {(n["key"], round(n["start"])) for n in notes}
    return sum((k, round(s)) not in have for k, s in q("SELECT key, start FROM causes WHERE ended IS NOT NULL AND ended>? AND ended-start>=600", (now - 14 * DAY,)))


# =========================================================================== 写给管理员的信
def R_plural(n, one, many):
    return f"{n} {one if n == 1 else many}"


def week_of(t):
    return "%d-W%02d" % tuple(datetime.date.fromtimestamp(t).isocalendar()[:2])


def due(L, told, now, hour=9, daily=False):
    """daily = 有每天的报告：普通的意见放那里讲，这里只有不能等的才单独写。现在要不要写信 → (要写的, 是不是每周一那封)。平日早上 9 点后才写，一天最多一封；同一件事只讲一次，消失 7 天后再出现才再讲"""
    t = time.localtime(now)
    seen = told.setdefault("seen", {})
    for d in L:
        if d["id"] in seen:
            seen[d["id"]] = now
    for k in [k for k, v in seen.items() if now - v > 7 * DAY]:
        del seen[k]
    if daily and not (t.tm_wday == 0 and t.tm_hour >= hour and told.get("week") != week_of(now)):
        return ([d for d in L if d["id"] not in seen and d["level"] == "bad"], False) if told.get("day") != day_of(now) else ([], False)
    if t.tm_hour < hour or t.tm_wday > 4 or told.get("day") == day_of(now) and not daily:
        return [], False
    if t.tm_wday == 0 and told.get("week") != week_of(now):          # 提议和要的东西讲过一次就够了，之后只留在网页上
        return [d for d in L if d["id"] not in seen or not d["id"].startswith(("ask:", "need:"))], True
    return [d for d in L if d["id"] not in seen and d["level"] != "na"], False


def sent(L, told, now, week):
    told["day"] = day_of(now)
    if week:
        told["week"] = week_of(now)
    told["seen"].update({d["id"]: now for d in L})


def news(k, products, cve, now, done=None):
    """从官方网站学到、需要你决定的事"""
    import blcve
    import blknow
    out, b = [], blknow.behind(k, products)

    def add(id_, level, title, why, todo, link="/security", n=1, **x):
        out.append(dict({"id": id_, "level": level, "title": title, "why": why, "todo": todo, "link": link, "gain": "", "cost": "", "sure": "", "n": n}, **x))
    if b:
        top, newer, sec = b
        seen = time.strftime("%d %b", time.localtime(k["src"]["SmarterMail"].get("ok") or now)).lstrip("0")
        if sec:
            mine = min(int(x) for x in re.findall(r"\b\d{4,5}\b", products.get("SmarterMail") or ""))
            add("know:smartermail", "warn", f"SmarterMail is {len(newer)} build{'s' if len(newer) > 1 else ''} behind, {R_plural(len(sec), 'security fix', 'security fixes')} missing", f"We have {mine}, newest is {top['v']} ({top['date']})",
                "Plan the upgrade, one server first", gain="Known holes are closed", cost="A change window, and each server restarts", sure=f"from the SmarterTools release notes, read on {seen}. Example, build {sec[0][0]}: {sec[0][1].rstrip('.')}", n=len(sec), short="SmarterMail upgrade")
    for name, s in (((k or {}).get("src")) or {}).items():
        if s.get("err") and now - (s.get("ok") or s["t"]) > 3 * DAY or s.get("err") and not s.get("ok"):
            add("know:src:" + name, "na", f"Cannot read the {blknow.SOURCES[name][0]}", s["err"][:1].upper() + s["err"][1:] + (f". The copy from {_when(s['ok'])} is used" if s.get("ok") else ""),
                "Check with Network if this site is blocked for the monitoring server. No other way will be tried")
    bare = [c["name"] for c in blcve.catalog(products) if not c["ver"]]
    if bare and len(bare) < len(blcve.PRODUCTS):
        hot = {w[0]["name"] for i in blcve.current(cve, products, done or {}) if i["kind"] == "exploited" for w in i["who"] if w[1] != "no"} if cve else set()
        first = [b for b in bare if b in hot] or bare
        add("cve:versions", "warn", f"{len(bare)} product{'s have' if len(bare) > 1 else ' has'} no version filled in", f"Cannot tell if a CVE affects us. {'First, because used in attacks now' if hot & set(bare) else 'Missing'}: {', '.join(first[:4])}" + (f" and {len(first) - 4} more" if len(first) > 4 else ""),
            "Fill in on the Security page, it shows where to read each one", gain="Clear yes or no for each new CVE", n=len(bare), short=f"{len(bare)} product version{'s' if len(bare) > 1 else ''}")
    for name, v, d, about, past in blcve.support(products, now):
        add(f"cve:support:{name}", "warn", f"{name} {v}: support {'has ended' if past else 'ends soon'}", f"The vendor gives {'about ' if about else ''}{time.strftime('%b %Y', time.strptime(d, '%Y-%m-%d'))} as the last month with security fixes", "Plan the move to a supported version",
            gain="New holes get fixed", cost="A bigger upgrade, plan and test it", sure="vendor page, read in Dec 2026", short=f"{name} end of support")
    dead = [(n, s) for n, s in (((k or {}).get("feeds") or {}).get("src") or {}).items() if s.get("err") and now - (s.get("ok") or 0) > 7 * DAY]
    if dead:
        add("know:feeds", "na", f"{len(dead)} news source{'s' if len(dead) > 1 else ''} cannot be read", f"{', '.join(n for n, _ in dead)}: {dead[0][1]['err']}", "Ask Network to allow it, or switch the source off", "/settings/security")
    for n, s in ((cve or {}).get("src") or {}).items():
        if s.get("err") and s.get("ok") and now - s["ok"] > blcve.STALE.get(n, 3) * DAY:
            add("know:src:" + n, "warn", f"Vulnerability news is getting old: {blcve.SOURCES[n]}", f"Last good copy from {_when(s['ok'])}, {s['err']}", "Ask Network whether this site is blocked for the monitoring server")
    return out


def alert(L, now, base=""):
    """只给管理员的警报（漏洞、相似域名、没人用的记录）：L = [(标题, 级别, [(小标题, 内容)], 链接)] → (标题, 纯文字, HTML)。跟其他警报信同一个样子"""
    import blnoc
    e, f, ink, mut, line = blmon.html.escape, blmon._f, "#1F2937", "#6B7280", "#E5E7EB"
    B, T = [], []
    LAB = {"bad": ("Urgent", "#B42318"), "warn": ("Today", "#8A5300"), "ok": ("Resolved", "#166534")}
    for t, lv, rows, links in L[:10]:
        lab, col = LAB.get(lv, ("Low", mut))
        B.append(f'<tr><td class="px" style="padding:26px 28px 24px;border-bottom:1px solid {line};overflow-wrap:anywhere">{blnoc.label(lab, col)}<div style="{f(22, 600, color=ink, lh=30)}padding-top:6px">{e(t)}</div>'
                 + blnoc.facts(rows)
                 + "".join(f'<div style="{f(14, color=mut, lh=21)}padding-top:8px;word-break:break-all"><a href="{e(u, quote=True)}" style="color:#1D4ED8">{e(u[:70])}</a></div>' for u in links) + "</td></tr>")
        T += [f"{lab}: {t}"] + [f"{k}: {x}" for k, x in rows] + list(links) + [""]
    kind = "bad" if any(lv == "bad" for _, lv, _, _ in L) else "warn" if any(lv == "warn" for _, lv, _, _ in L) else "ok"
    say = L[0][0] + (f", and {len(L) - 1} more" if len(L) > 1 else "")
    more = "Sent to you only." + (f' <a href="{e(base, quote=True)}/security" style="color:#1D4ED8">Open the Security page</a>' if base else "")
    B.append(f'<tr><td class="px" style="padding:16px 28px;{f(14, color=mut, lh=21)}">{more}</td></tr>')
    word = {"bad": "ALERT:CRITICAL", "warn": "ALERT:WARNING", "ok": "RECOVERED"}[kind]
    doc, when = blnoc.frame(say, say, "".join(B), kind == "bad")
    return f"[NOC Monitoring {word}] {say}", "\n".join(T + ["Sent to you only.", when]), doc


def mail(L, did, stats, score, week, now, base="", own=(), read=(), extra_=(), wait=()):
    """→ (标题, 纯文字, HTML)。只写给管理员"""
    import blreport as R
    E, B, T = R.E, [], []
    lk = lambda u, w: f'<a href="{E(base + u)}" style="color:{R.LINK};text-decoration:underline">{w}</a>' if base and u else ""     # noqa: E731
    n = len(L)
    parts = lambda d: [(k, d[f]) for k, f in (("Gain", "gain"), ("Cost", "cost"), ("How sure", "sure")) if d.get(f)]            # noqa: E731
    extra = lambda d: "".join(f'<div style="{R.fs(13, 400, R.MUT, 20)}">{k}: {E(x)}</div>' for k, x in parts(d))                 # noqa: E731
    if L:
        rows = "".join(f'<div style="padding:12px 0;border-bottom:1px solid {R.LINE}"><div style="{R.fs(14, 600)}">{E(d["title"])}</div><div style="{R.fs(14, 400, "#374151", 21)}padding-top:3px">{E(dot(d["why"]))}</div>'
                       f'<div style="{R.fs(14, 400, "#374151", 21)}">{E(dot(d["todo"]))} {lk(d["link"], "Open")}</div>{extra(d)}</div>' for d in L[:5]) + (f'<div style="{R.fs(13, 400, R.MUT)}padding-top:8px">{n - 5} more on the Learning page.</div>' if n > 5 else "")
        rows += "".join(f'<div style="padding:12px 0"><div style="{R.fs(13, 600)}">Text to paste</div><pre style="margin:6px 0 0;padding:10px;background:#f3f4f6;border-radius:6px;white-space:pre-wrap;word-break:break-word;font:12px/18px Consolas,monospace;color:#111827">{E(d["paste"])}</pre></div>' for d in L[:5] if d.get("paste"))
        B.append(R.section("Suggestions", rows))
        T += ["SUGGESTIONS"] + [f"- {dot(d['title'])} {dot(d['why'])} {dot(d['todo'])}" + "".join(f"\n    {k}: {x}" for k, x in parts(d)) + ("\n\n" + d["paste"] + "\n" if d.get("paste") else "") for d in L[:5]] + ([f"{n - 5} more on the Learning page."] if n > 5 else [])
    if week and wait:
        rows = [(d["title"], f"Reported to {d['team']} {R.when(t)}", f"open since {R.when(d['since'])}") for d, t in wait]
        B.append(R.section("Pending other teams", R.kv_rows([tuple(E(x) for x in r) for r in rows])))
        T += ["", "PENDING OTHER TEAMS"] + [f"- {a}. {b}, {c}" for a, b, c in rows]
    if week:
        runs, bad, nonet = stats
        real = runs - nonet
        k = [("Checks run", "", f"{runs:,}")] + ([("Finished", "", f"{int(1000 * (real - bad) / real) / 10:.1f}%")] if real else [])
        if nonet:
            k.append(("Skipped", "no internet from this server", f"{nonet:,}"))
        k += [("Alerts correct", "judged afterwards", str(score["right"])), ("Alerts false", "", str(score["wrong"])), ("Not sure", "seen from one side only", str(score["unsure"])), ("Missed", "15 min or more, no alert sent", str(score["missed"]))]
        B.append(R.section("Last 7 days", R.kv_rows([(E(a), E(b), E(c)) for a, b, c in k])))
        T += ["", "LAST 7 DAYS"] + [f"- {a}: {c}" + (f" ({b})" if b else "") for a, b, c in k]
        if own:
            B.append(R.section("Accuracy", "".join(f'<div style="padding:9px 0;border-bottom:1px solid {R.LINE};{R.fs(14, 400, "#374151", 21)}"><b style="color:{R.INK}">{E(w)}</b><br>{E(x)}.</div>' for w, x in own)))
            T += ["", "ACCURACY"] + [f"- {w}. {x}." for w, x in own]
        if did:
            G = grouped(did)
            top, more = G[:12], len(G) - 12
            B.append(R.section("Done automatically", R.kv_rows([(E(w) + (f" ({n_} times)" if n_ > 1 else ""), E(y), E(("Latest " if n_ > 1 else "") + R.when(t))) for t, w, y, n_ in top]) + (f'<div style="{R.fs(13, 400, R.MUT)}padding-top:8px">{more} more on the Learning page.</div>' if more > 0 else ""), str(len(did))))
            T += ["", "DONE AUTOMATICALLY"] + [f"- {w}" + (f", {n_} times, latest" if n_ > 1 else ",") + f" {R.when(t)}. {dot(y)}" for t, w, y, n_ in top] + ([f"{more} more on the Learning page."] if more > 0 else [])
    for t_, right, rs in extra_ if week else ():
        if t_ != "Alert accuracy":                     # 上面已经有
            B.append(R.section(t_, R.kv_rows([(E(a), E(b), E(c)) for a, b, c in rs]), right))
            T += ["", t_.upper()] + [f"- {a}: {c}" + (f" ({b})" if b else "") for a, b, c in rs]
    if week and read:
        B.append(R.section("For reading", "".join(f'<div style="padding:7px 0;border-bottom:1px solid {R.LINE};{R.fs(14, 400, "#374151", 20)}"><a href="{E(x["v"])}" style="color:{R.LINK}">{E(x["text"])}</a><br><span style="{R.fs(12, 400, R.MUT)}">{E(x["from"])}'
                                                    + (f', {time.strftime("%d %b", time.localtime(x["date"])).lstrip("0")}' if x["date"] else "") + "</span></div>" for x in read)))
        T += ["", "FOR READING"] + [f"- {x['text']} ({x['from']})\n    {x['v']}" for x in read]
    say = f"{R.plural(n, 'item')} for your decision" if n else "Nothing for your decision"
    subj = "[NOC Monitoring] " + (f"Weekly note: {say[0].lower() + say[1:]}" if week else (L[0]["title"] + (f", and {n - 1} more" if n > 1 else "")))
    foot = "Sent to you only." + (" " + lk("/analysis/learning", "See details or undo") if base else "")
    kind = "bad" if any(d["level"] == "bad" for d in L) else "warn" if any(d["level"] == "warn" for d in L) else "ok"
    html = R.shell("Monitoring, note to the administrator", R.when(now), kind, say, "", "".join(B), foot, L[0]["title"] if L else say)
    return subj, "\n".join([say + ".", ""] + T + ["", "Sent to you only."]), html
