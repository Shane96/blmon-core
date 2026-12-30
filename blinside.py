#!/usr/bin/env python3
"""
blinside.py - 邮件服务器里面看到的（小程序送来的数字）：分析和管理员页面。

只读 blingest.py 的 mail.db；没有这个文件就当没装，什么都不做。这里出错不影响别的检查。
  * 平时多少 = 过去 14 天每天最忙那个小时的中间值。一两天的狂发不会变成“正常”
  * 没有资料就写 Not available；送着送着停了是问题，不是绿色
  * 证据只有那台服务器自己的记录，没有第二个来源，页面和信里都写明
  * 只给管理员：网页挡住 NOC 和只看的账号，信走 blrules.ADMIN_ONLY 那条路
"""
import configparser
import json
import os
import sqlite3
import sys
import time

import blmon

DB = os.environ.get("BLMON_MAILDB", "/var/lib/blmon-ingest/mail.db")
PATH = "/mail-inside"
AREA = "inside"
ui = None                       # webui 载入后放进来
SILENT = 900                    # 15 分钟没有新资料 = 没有资料
LEARN = 3                       # 头几天只用固定的上限
OPTS = {"mail": 0, "bulk_hour": 300, "bulk_times": 5, "wrong_before": 10, "bounce_hour": 50, "refuse_hour": 20, "queue": 200}
PROV = {"google": "Gmail", "microsoft": "Microsoft", "yahoo": "Yahoo", "other": "Other providers"}
WHY = {  # (供应商, 扩展代码或标记) → 意思。查不到就照实写代码
    ("microsoft", "S3140"): "Our IP is on Microsoft's block list", ("microsoft", "S3150"): "Our IP is on Microsoft's block list",
    ("google", "5.7.26"): "SPF or DKIM of the sending domain fails", ("google", "5.7.27"): "SPF of the sending domain fails", ("google", "5.7.30"): "DKIM of the sending domain fails",
    ("google", "5.7.25"): "PTR of our IP is missing or does not match", ("google", "5.7.28"): "Too much unwanted mail from our IP", ("google", "4.7.28"): "Too much unwanted mail from our IP, slowed down",
    ("google", "5.7.1"): "Gmail thinks the mail is spam", ("google", "4.7.0"): "Gmail slows us down",
    ("microsoft", "5.7.515"): "SPF, DKIM or DMARC of the sending domain fails", ("microsoft", "4.7.650"): "Our IP is slowed down by Microsoft", ("microsoft", "5.7.606"): "Our IP is on Microsoft's block list"}
PLAIN = {"5.1.1": "The mailbox does not exist", "5.2.2": "The mailbox is full", "4.2.2": "The mailbox is full", "5.7.1": "Refused by policy", "5.4.1": "The domain does not take mail there"}


def options(ini):
    """→ 设定。写错的用默认值，不会停"""
    o = dict(OPTS)
    cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"), strict=False)
    try:
        cp.read(ini, encoding="utf-8")
        s = cp["mailinside"] if cp.has_section("mailinside") else {}
    except (configparser.Error, OSError, UnicodeDecodeError):
        return o
    for k in o:
        v = s.get(k)
        if v is None:
            continue
        if k == "mail":
            o[k] = int(blmon.truthy(v))
        elif str(v).strip().isdigit() and 1 <= int(v) <= 10 ** 6:
            o[k] = int(v)
    return o


def connect():
    if not os.path.exists(DB):
        return None
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def many(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def meaning(p, code, enh, tag):
    w = WHY.get((p, tag)) or WHY.get((p, enh)) or PLAIN.get(enh)
    return w or ("Asked us to try again later" if code < 500 else "Refused")


def policy(p, code, enh, tag):
    """是我们的名声或设定的问题，不是收件人写错"""
    return bool(tag) or enh[2:4] == "7." or (p, enh) in WHY


def usual(c, a, now):
    """→ (平时最忙一小时发多少, 有几天的资料)。最近两小时不算"""
    r = c.execute("SELECT m FROM (SELECT t/86400 d, MAX(s) m FROM (SELECT t, SUM(MAX(msgs, rcpts, rem)) s FROM hour WHERE a=? AND t>? AND t<=? GROUP BY t) GROUP BY d) ORDER BY m", (a, now - 14 * 86400, now - 7200)).fetchall()
    L = [i[0] or 0 for i in r]
    return (L[len(L) // 2] if L else 0), len(L)


def hm(t):
    return time.strftime("%H:%M", time.localtime(t))


def signs(c, now, o):
    """现在看到的问题 → {key: (对象, 级别, 文字)}，和不能判断的 key 前缀"""
    out, keep = {}, []
    nodes = {r["node"]: dict(r, info=json.loads(r["info"] or "{}")) for r in c.execute("SELECT * FROM node")}
    fresh = {n for n, r in nodes.items() if r["last"] and now - r["last"] <= SILENT}
    started = min([r["first"] for r in nodes.values() if r["last"]] or [now])
    for n, r in nodes.items():
        if r["last"] and n not in fresh:
            keep.append(f"{AREA}|{n}|")
            out[f"{AREA}|{n}|silent"] = (n, "warn", f"No data from the mail agent since {hm(r['last'])}. Mail itself may be fine")
            continue
        if n not in fresh:
            continue                                     # 从来没送过：页面写 Not available，不算坏
        i = r["info"]
        if not i.get("log_ok", True):
            out[f"{AREA}|{n}|log"] = (n, "warn", "The agent cannot read the mail logs: " + ", ".join(f"{k} {v}" for k, v in i.get("logs", {}).items() if v != "ok") if any(v != "ok" for v in i.get("logs", {}).values())
                                      else "The agent does not understand the mail logs any more. The log format may have changed after an upgrade")
        q = c.execute("SELECT * FROM queue WHERE node=? AND t>? ORDER BY t DESC LIMIT 3", (n, now - 1200)).fetchall()
        k = [x["n"] for x in q]
        if len(k) >= 3 and None not in k and min(k) >= o["queue"]:
            out[f"{AREA}|{n}|queue"] = (n, "bad" if min(k) >= 5 * o["queue"] else "warn", f"{k[0]} mails are waiting in the queue, over {o['queue']} for 10 minutes or more")
        if len(q) >= 2 and q[0]["svc"] == 0 == q[1]["svc"]:
            out[f"{AREA}|{n}|svc"] = (n, "bad", "The SmarterMail service is not running")
    # ---- 登录：错很多次后成功，而且这个地址以前没成功过
    day, stolen = now - 86400, set()
    for r in c.execute("SELECT a, ip, MIN(CASE WHEN first_ok>0 THEN first_ok END) f, SUM(before) b, SUM(fail) x FROM login WHERE day>=? AND ok>0 GROUP BY a, ip HAVING f>?", (int(day // 86400) - 1, day)).fetchall():
        if c.execute("SELECT 1 FROM login WHERE a=? AND ip=? AND first_ok>0 AND first_ok<? LIMIT 1", (r["a"], r["ip"], r["f"])).fetchone():
            continue
        w = c.execute("SELECT SUM(fail) x, COUNT(DISTINCT ip) n FROM login WHERE a=? AND day>=? AND last_fail>? AND last_fail<=?+300", (r["a"], int(day // 86400) - 1, day, r["f"])).fetchone()
        known = now - started > LEARN * 86400
        if (r["b"] or 0) >= o["wrong_before"] or known and (w["x"] or 0) >= 3 * o["wrong_before"] and w["n"] >= 5:
            stolen.add(r["a"])
            n = f"{r['b']} wrong passwords, then a good sign-in" if (r["b"] or 0) >= o["wrong_before"] else f"{w['x']} wrong passwords from {w['n']} addresses, then a good sign-in"
            out[f"{AREA}|a|{r['a']}|login"] = (r["a"], "warn", f"{n} at {hm(r['f'])} from {r['ip']}" + (", an address this account did not use before" if known else "") + ". May be stolen, or the owner forgot the password")
    # ---- 发信量、退信
    for r in c.execute("SELECT a, SUM(msgs) m, SUM(rcpts) rc, SUM(rem) re, SUM(bounces) b, MAX(ok) k FROM fine WHERE t>? GROUP BY a HAVING MAX(SUM(msgs), SUM(rcpts), SUM(rem))>=? OR b>=?", (now - 3600, o["bulk_hour"], o["bounce_hour"])).fetchall():
        a, n = r["a"], max(r["m"], r["rc"], r["re"])
        if not c.execute("SELECT 1 FROM login WHERE a=? AND ok>0 LIMIT 1", (a,)).fetchone() and not r["m"]:
            continue                                     # 从没登录过：是别人的信转寄出去，不是我们的账号在发
        u, d = usual(c, a, now)
        if n >= o["bulk_hour"] and (d < LEARN or n >= o["bulk_times"] * max(u, 1)):
            out[f"{AREA}|a|{a}|bulk"] = (a, "bad" if a in stolen else "warn", f"Sent to {n} recipients in the last hour" + (f", usual busiest hour is {u}" if d >= LEARN else ", still learning what is usual")
                                         + (". Many wrong passwords before that, so most likely stolen" if a in stolen else ""))
        if r["b"] >= o["bounce_hour"] and r["b"] >= .3 * max(n, 1):
            out[f"{AREA}|a|{a}|bounce"] = (a, "warn", f"{r['b']} mails came back in the last hour, of about {n} sent")
    # ---- 被大公司拒收
    for r in c.execute("SELECT node, p, SUM(n) n FROM refuse WHERE t>? AND (tag<>'' OR substr(enh,3,2)='7.') AND p<>'other' GROUP BY node, p", (now - 3900,)).fetchall():
        took = c.execute("SELECT SUM(n) FROM took WHERE node=? AND p=? AND t>?", (r["node"], r["p"], now - 3900)).fetchone()[0] or 0
        top = c.execute("SELECT code, enh, tag FROM refuse WHERE node=? AND p=? AND t>? AND (tag<>'' OR substr(enh,3,2)='7.') GROUP BY code, enh, tag ORDER BY SUM(n) DESC LIMIT 1", (r["node"], r["p"], now - 3900)).fetchone()
        if r["n"] >= o["refuse_hour"] and r["n"] >= .2 * (r["n"] + took):
            out[f"{AREA}|{r['node']}|refuse|{r['p']}"] = (r["node"], "bad" if r["n"] >= .8 * (r["n"] + took) else "warn",
                                                         f"{PROV[r['p']]} refused {r['n']} of {r['n'] + took} mails in the last hour. {meaning(r['p'], *top)} ({' '.join(str(x) for x in top if x)})")
    if len(fresh) < len([1 for r in nodes.values() if r["last"]]):
        keep.append(f"{AREA}|a|")                        # 有一台没资料：账号的问题不当成好了
    return out, keep, nodes, fresh


def run(ini, now=None):
    """blmond 每分钟叫一次。没装 → None"""
    now = now or time.time()
    c = connect()
    if c is None:
        return None
    try:
        o = options(ini)
        try:
            out, keep, nodes, fresh = signs(c, now, o)
        except (sqlite3.Error, ValueError) as e:         # 只讲这一件事，别的检查和“监控正常”的判断不受影响
            return {"found": {f"{AREA}|reader": ("Mail numbers", "warn", f"The numbers from the mail servers cannot be read on this server ({type(e).__name__})")}, "keep": [f"{AREA}|"], "vol": {}, "mail": o["mail"], "t": now}
        vol = {}
        for n in fresh:                                  # 大屏幕的光点：最近送来那五分钟，每分钟几封
            r = c.execute("SELECT SUM(n_in+n_out), COUNT(*) FROM minute WHERE node=? AND t>=? AND t<?", (n, nodes[n]["last"] // 60 * 60 - 300, nodes[n]["last"] // 60 * 60)).fetchone()
            if r[1]:
                vol[nodes[n]["ip"]] = r[0] / r[1]
        return {"found": out, "keep": keep, "vol": vol, "mail": o["mail"], "t": now}
    finally:
        c.close()


def forget(var, keep):
    """退回旧版之前（主程序已经停了）：旧版不认得这一类，会把邮箱名字放上 NOC 的页面。
    从 state.json 和历史里拿掉，先存一份到 keep（只有 root 能看）→ 拿掉几条"""
    st, db, out = os.path.join(var, "state.json"), os.path.join(var, "blmon.db"), {"state": {}, "events": [], "incidents": []}
    mine = lambda k: str(k).startswith((AREA + "|", f"find|{AREA}|"))                      # noqa: E731

    def hit(i):
        return i == AREA or mine(i) if isinstance(i, str) else any(hit(j) for j in i) if isinstance(i, list) else isinstance(i, dict) and AREA in (i.get("area"), i.get("kind"))

    def rid(x, at):
        if isinstance(x, dict):
            for k in [k for k, v in x.items() if mine(k) or isinstance(v, dict) and v.get("area") == AREA]:
                out["state"][f"{at}/{k}"] = x.pop(k)
            for k, v in x.items():
                rid(v, f"{at}/{k}")
        elif isinstance(x, list):
            gone = [i for i in x if hit(i)]
            if gone:
                out["state"][at] = gone
                x[:] = [i for i in x if not hit(i)]
            for i in x:
                rid(i, at)
    d, metas = None, []
    if os.path.exists(st):
        with open(st, encoding="utf-8") as f:
            d = json.load(f)
        rid(d, "")
    c = sqlite3.connect(db, timeout=30) if os.path.exists(db) else None
    if c:
        out["events"] = c.execute("SELECT id,t,who,kind,level,text FROM events WHERE kind=?", (AREA,)).fetchall()
        for i, who, s, e, lv, x in c.execute("SELECT id,who,start,end,level,data FROM incidents WHERE data LIKE ?", (f'%"{AREA}"%',)).fetchall():
            v = json.loads(x)
            if any(p[2] == AREA for p in v["steps"]):
                out["incidents"].append((i, who, s, e, lv, x))
        for k, x in c.execute("SELECT k,v FROM meta").fetchall():      # 还没寄的变化也在这里（pending）：旧版会把它寄给 NOC
            if AREA in str(x):
                try:
                    v = json.loads(x)
                except ValueError:
                    continue
                was = len(out["state"])
                rid(v, "db/" + k)
                if len(out["state"]) > was:
                    metas.append((json.dumps(v), k))
    n = len(out["state"]) + len(out["events"]) + len(out["incidents"])
    if n:
        fd = os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False)
    if c:
        for i, _, _, _, _, x in out["incidents"]:
            v = json.loads(x)
            v["steps"] = [p for p in v["steps"] if p[2] != AREA]
            v["open"] = {k: t for k, t in v["open"].items() if not mine(k)}
            if v["steps"]:
                c.execute("UPDATE incidents SET data=? WHERE id=?", (json.dumps(v), i))
            else:
                c.execute("DELETE FROM incidents WHERE id=?", (i,))
        c.executemany("UPDATE meta SET v=? WHERE k=?", metas)
        c.execute("DELETE FROM events WHERE kind=?", (AREA,))
        c.commit()
        c.close()
    if d is not None and out["state"]:
        old = os.stat(st)
        with open(st + ".new", "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.chmod(st + ".new", old.st_mode & 0o777)
        os.chown(st + ".new", old.st_uid, old.st_gid)
        os.replace(st + ".new", st)
    return n


# =========================================================================== 页面
def nw(x):
    return f'<span class="nw">{x}</span>'


def _servers(c, now, nodes, fresh):
    e, L = ui.esc, []
    import blpages
    import bltheme
    for n, r in sorted(nodes.items()):
        if not r["last"]:
            L.append((f'<b class="nw">{e(n)}</b>', ui.pill("Not available", "na"), nw("No data yet"), "", "", ""))
            continue
        on = n in fresh
        m = c.execute("SELECT SUM(n_in), SUM(n_out) FROM minute WHERE node=? AND t>?", (n, now - 3600)).fetchone()
        q = c.execute("SELECT * FROM queue WHERE node=? ORDER BY t DESC LIMIT 1", (n,)).fetchone()
        h = {x[0]: x[1] for x in c.execute("SELECT t/3600, SUM(n_in+n_out) FROM minute WHERE node=? AND t>? GROUP BY t/3600", (n, now - 86400))}
        k = int(now // 3600)
        na = lambda w: f'<span class="muted nw">{w} not available</span>'                 # noqa: E731
        L.append((f'<b class="nw">{e(n)}</b>', ui.pill("Running", "ok") if on and q and q["svc"] else ui.pill("Stopped", "bad") if on and q and q["svc"] == 0 else ui.pill("Not available", "na"),
                  nw(("Just now" if now - r["last"] < 90 else f"{ui.ago(now - r['last'])} ago") + ("" if on else ", too old")), nw(f"{q['n']} waiting") if on and q and q["n"] is not None else na("Queue"),
                  nw(f"{m[0] or 0} in, {m[1] or 0} out") if on and m[0] is not None else na("Mail count"), bltheme.spark([h.get(i) for i in range(k - 23, k)], f"{n}: mails per hour, last 24 hours")))
    return blpages.card("Mail servers", blpages.table(("Server", "SmarterMail", "Last data", "Queue now", "Last hour", "24 hours"), L, "No server is set up yet"), "do not add the servers together, one mail passes several", pad=False)


def live(v, sess):
    import blpages
    e, now = ui.esc, v.now
    try:
        c = connect()
    except sqlite3.Error:
        c = None
    if c is None:
        return blpages.card("Inside the mail servers", '<span class="muted">Not in use yet. It needs the small agent on the mail servers and TCP 443 from them to this server.</span>')
    try:
        o = options(v.core._ini_path)
        found, _, nodes, fresh = signs(c, now, o)
        bad = [f for k, f in sorted(found.items(), key=lambda i: (i[1][1] != "bad", "|a|" not in i[0], i[0]))]
        have = any(r["last"] for r in nodes.values())
        out = (f'<div class="verdict {"bad" if bad[0][1] == "bad" else "warn"}">{len(bad)} to look at. First: {e(bad[0][0])}</div>' if bad else
               '<div class="verdict warn">Not available: no server has sent data yet</div>' if not have else f'<div class="verdict">Nothing unusual on the {len(fresh)} servers that send data</div>')
        out += blpages.card("To look at", blpages.table(("Who", "Level", "What we see"), [(f'<span class="mono">{e(w)}</span>', ui.pill("Critical" if lv == "bad" else "Check", lv), e(t)) for w, lv, t in bad], "Nothing now"),
                            "from the server's own log only, no second source", pad=False)
        out += _servers(c, now, nodes, fresh)
        R = c.execute("SELECT p, code, enh, tag, SUM(n) n FROM refuse WHERE t>? GROUP BY p, code, enh, tag ORDER BY n DESC LIMIT 25", (now - 86400,)).fetchall()
        out += blpages.card("Mail that other companies refused", blpages.table(("Provider", "Reason", "Code", "Mails"),
                            [(PROV[r["p"]], e(meaning(r["p"], r["code"], r["enh"], r["tag"])), f'<span class="mono">{e(" ".join(str(x) for x in (r["code"], r["enh"], r["tag"]) if x))}</span>', nw(many(r["n"], "mail"))) for r in R],
                            "None in the last 24 hours" if fresh else "Not available"), "last 24 hours", pad=False)
        A = c.execute("SELECT a, SUM(msgs) m, SUM(rcpts) rc, SUM(rem) re, SUM(bounces) b, SUM(ok) k, SUM(fail) x FROM hour WHERE t>? GROUP BY a", (now - 86400,)).fetchall()
        S = sorted(A, key=lambda r: -max(r["m"], r["rc"], r["re"]))[:15]
        rows = [(f'<span class="mono">{e(r["a"])}</span>', nw(many(max(r["m"], r["rc"], r["re"]), "recipient")), nw(f'{r["b"]} came back'), nw("usually {} an hour".format(usual(c, r["a"], now)[0])) if usual(c, r["a"], now)[1] else '<span class="muted">Learning</span>') for r in S if max(r["m"], r["rc"], r["re"])]
        out += blpages.card("Accounts that send the most", blpages.table(("Account", "Sent to", "Bounced", "Busiest hour"), rows, "None" if fresh else "Not available"), "last 24 hours", pad=False)
        F = sorted((r for r in A if r["x"]), key=lambda r: -r["x"])[:15]
        rows = []
        for r in F:
            ip = c.execute("SELECT ip, SUM(fail) f FROM login WHERE a=? AND day>=? GROUP BY ip ORDER BY f DESC LIMIT 2", (r["a"], int(now // 86400) - 1)).fetchall()
            rows.append((f'<span class="mono">{e(r["a"])}</span>', nw(f'{r["x"]} wrong'), nw(f'{r["k"]} good'), '<span class="mono">' + "<br>".join(e(i["ip"]) for i in ip if i["f"]) + "</span>"))
        out += blpages.card("Wrong passwords", blpages.table(("Account", "Wrong", "Good", "Most from"), rows, "None" if fresh else "Not available"), "last 24 hours", pad=False)
        B = c.execute("SELECT ip, why, SUM(n) n, MAX(t) t, GROUP_CONCAT(DISTINCT node) s FROM block WHERE t>? GROUP BY ip, why ORDER BY t DESC LIMIT 25", (now - 86400,)).fetchall()
        what = {"password": "Too many wrong passwords", "connections": "Too many connections", "sessions": "Many sessions without mail"}
        out += blpages.card("Addresses blocked by SmarterMail", blpages.table(("Address", "Why", "Server", "Last"), [(f'<span class="mono">{e(r["ip"])}</span>', e(what.get(r["why"], "Other rule")), e(r["s"]), ui.when(r["t"])) for r in B],
                            "None in the last 24 hours" if fresh else "Not available"), "a customer who cannot connect may be here", pad=False)
        return out + '<p class="muted">Counts, accounts and addresses only. No mail is opened or sent here. Kept for 30 days.</p>'
    finally:
        c.close()


def page(v, sess, flash, nonce):
    body = '<div class="crumb"><a href="/email">&lsaquo; Email</a></div>' + ui._msgs(flash) + '<div class="tools"><span class="meta" id="refresh"></span></div>' + f'<div id="live">{live(v, sess)}</div>'
    return ui.page("Inside the mail servers · NOC Monitoring", body, sess["user"], sess["csrf"], "/email", nonce)


if __name__ == "__main__":              # install.sh undo / rollback 用
    if len(sys.argv) != 4 or sys.argv[1] != "forget":
        sys.exit("usage: blinside.py forget VAR-DIR KEEP-FILE")
    print("INSIDE-CLEARED", forget(sys.argv[2], sys.argv[3]))
