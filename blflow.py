#!/usr/bin/env python3
"""
blflow.py - 大屏幕 /screen（v4.9.9 起是“光河”）：照邮件真正走的路画一条完整的链，会流动。NOC 登录和管理员都打得开。

  外面的人先问 DNS → DNS 告诉他寄去哪台 → 收信 → 信箱 → 寄信 → 对方回头查我们的 DNS

  * 结构全部来自设定：[mailnodes]（角色）、[mail.roles]（谁顶谁）、每个区域的 name server。没有写死任何服务器
  * 会动 = 那一段刚刚查过、是通的。它不是真实的信件数量
  * 光线的位置由服务器算好（scene），页面里的 RIVER 只负责画；文字全部是真的 HTML，手机和读屏软件也看得到
  * 坏了那一段就停；有备用的，光线自动绕去备用那台；后面收不到东西的那几段也跟着停
  * 没查过的画虚线，不动，写 Not available 和原因；监控停了或画面断线，全部停住变灰，不会留着旧的绿色
  * 这里不放：IP、客户域名、CVE、只给管理员的事
"""
import hashlib
import html
import json
import ipaddress
import re
import socket
import time

import blmon
import blnoc
import blpath

HYPHEN = re.compile(r"[^\s<>&;]+-[^\s<>&;,]+")        # MX-1 这种名字不要在中间断行
NUM = re.compile(r'(data-n="[^"]*"[^>]*>)[^<]*')       # 每 15 秒会变的数字：不算“画面变了”，单独换
X = (0, 560, 1060, 1480, 1920)                          # 画布 1920x1080：外面、收信、信箱、寄信、外面
MID = 622


def pulse(cfg, node):
    """一台邮件服务器连一次：有 25 就看 25（读完 220 就 QUIT，不留半截连接），没有就看第一个端口。不通再试一次才算"""
    ports = [p for p, _ in node["ports"]]
    port = 25 if 25 in ports else ports[0]
    plain = dict(node["ports"])[port] == "smtp"
    for i in range(2):
        t0 = time.monotonic()
        try:
            with socket.create_connection((node["ip"], port), timeout=6) as s:
                ms = round((time.monotonic() - t0) * 1000)
                if plain:
                    s.settimeout(10)
                    ok = s.recv(512).startswith(b"220")
                    s.sendall(b"QUIT\r\n")
                    s.recv(256)
                else:
                    ok = True
            return {"ok": ok, "ms": ms, "port": port}
        except OSError:
            if i == 0:
                time.sleep(3)
    return {"ok": False, "ms": None, "port": port}


def busy(old, new, now):
    """记住每个对象最近最忙是多少（约五天减一半），现在的除以它 = 有多忙。不存历史，几乎不占地方"""
    out = {}
    for k, n in new.items():
        o = old.get(k) or {}
        avg = n if "v" not in o else .5 * o["v"] + .5 * n                 # 抹平一点，光点不会忽密忽疏
        out[k] = {"t": now, "v": avg, "top": max(avg, o.get("top", 0) * .9999)}
    return out


def dots(v, name):
    """→ (光点数 0–4, 文字)。没有用量资料 → (None, "")"""
    r = (v.state.get("volume") or {}).get(name.lower())
    if not r or v.now - r.get("t", 0) > 600:
        return None, ""
    n, q = r["v"], r["v"] / r["top"] if r.get("top") else 0
    word = f"{n / 1000:.1f}k" if n >= 1000 else f"{n:.0f}"
    return (0 if n < .5 else 1 if q < .15 else 2 if q < .4 else 3 if q < .75 else 4), word + "/min"


def named(v, i, p):
    """问题的标题。大屏幕上不出现 IP：有名字用名字"""
    own = {n["ip"]: n["name"] for n in getattr(__import__("blpages").ext(v.cfg), "nodes", ())}
    t = p["title"]
    who = [own[x] for x in i.get("whos") or [q.get("who") for q in i.get("parts") or ()] if x in own]
    if who and re.match(r"\d+ addresses", t):
        t = blnoc._words(sorted(set(who))) + t[t.index("addresses") + 9:]
    ip = r"\d{1,3}(?:\.\d{1,3}){3}"
    t = re.sub(rf"\b{ip} ?- ?{ip}\b", lambda m: blnoc._words([n for x, n in own.items() if within(x, m[0])]) or "Our addresses", t)       # Microsoft 会给一整段
    return re.sub(r"\b(\d{1,3}\.){3}\d{1,3}\b", lambda m: own.get(m[0], "One server"), t)


def chain(v):
    """→ {ns, rx, box, tx, inner, find, inflow}。每个 = {id, name, kind, word, live, ...}
    kind: ok / warn（在跑，有事要看）/ bad（停了）/ na（没查过）；live = 信真的会走这里"""
    import bllab
    import blpages
    col, ns = bllab.parts(v)
    x = blpages.ext(v.cfg)
    unset = bool(x and x.auto_nodes)                  # 没有写每台做什么：不猜，整段不画
    if unset:
        col = {k: [] for k in col}
    st = bllab.live_status(v, blnoc.upkeep)          # 证书快到期、本来就没开 TLS，不是这台有问题
    was = {p.rpartition(":")[0] for p in v.state.get("seen_ports") or ()}
    odd = [i for z in (v.state.get("authdns") or {}).values() for i in z.get("issues") or ()]
    cut_off, blind = {}, __import__("blpath").BLIND
    for i in odd:                                     # 我们到它的路不通：{name server: 从外面看得到吗}
        if i[0].startswith("path:"):
            n = i[0].partition(":")[2].rpartition("@")[0]
            cut_off[n] = cut_off.get(n, True) and blind not in i[2]
    up = blnoc.alive(v.state)
    roles = getattr(v.core, "roles", None) or {}
    nodes, svc = v.state.get("nodes") or {}, v.state.get("svc") or {}
    rate = rated(v)
    beat = {ip: r for ip, r in (v.state.get("pulse") or {}).items() if v.now - r.get("t", 0) < 240}

    def one(n):
        ip = n["ip"]
        lv = st.get(ip, ("",))[0]
        ports = (nodes.get(ip) or {}).get("ports") or {}
        # 从来没有连上过 = Not available；以前连得上、现在不行，才是要查的问题
        tried = ip in up or ip in was or any(p.get("status") != "closed" for p in ports.values()) or ((svc.get(ip) or {}).get("smtp") or {}).get("status") == "up"
        if ip in up:
            k = "warn" if lv else "ok"
        elif not tried:
            k = "na"
        elif lv == "bad":
            k = "bad"
        elif any(p.get("status") not in ("closed", "error", None) for p in ports.values()):
            k = "warn" if lv else "ok"
        else:
            k = "wait"                                # 这一轮没回应，还没确认是真的坏
        b = beat.get(ip)
        out = any(p.get("outside") for p in ports.values())
        if b and b["ok"] and k in ("bad", "na"):
            k = "wait" if k == "bad" else "ok"        # 刚刚又通了，完整的检查还没确认
        elif b and not b["ok"] and k in ("ok", "warn") and not out and ports:
            k = "wait"
        return {"id": ip, "name": n["name"], "kind": k, "why": "port not open yet" if ports else "not checked yet", "vol": dots(v, ip)[0], "ms": dots(v, ip)[1] or (f"{b['ms']} ms" if b and b["ok"] and b["ms"] is not None else ""), "backs": [x.strip() for x in roles.get(ip, "").partition("|")[0].split(",") if x.strip()]}
    gate, mx = [one(n) for n in col["gateway"]], [one(n) for n in col["mx"]]
    box = [one(n) for n in col["mailbox"]]
    tx = [one(n) for n in col["smtp"]]
    inner = [n for n in tx if roles.get(n["id"], "").lower() == "internal"]
    tx = [n for n in tx if n not in inner]
    runs = lambda n: n["kind"] in ("ok", "warn", "wait")                            # noqa: E731
    WORD = {"ok": "Working", "warn": "Working, to check", "wait": "Checking again", "bad": "Not answering", "na": "Not available"}
    for n in gate + mx + box + tx + inner:
        n["word"], n["live"], n["tag"] = WORD[n["kind"]], runs(n), ""
        if n["kind"] == "na":
            n["word"] = n["why"].capitalize()
        s = rate.get(n["id"])
        n["ip"] = f"IP {s[1]}" if s and s[1] is not None else ""
        shut = blpath.not_open(v.state, n["id"]) if n["kind"] == "ok" else []
        if shut:                                      # 有一个 port 通、另一个还没开：写出来
            n["word"] = f"Working, {' and '.join(shut)} not open yet"
        if s and s[3] in ("bad", "warn") and n["kind"] == "warn":
            n["word"] = s[2]                          # 直接写原因，不只写 to check
        elif n["kind"] == "warn":
            n["word"] = because(st.get(n["id"], ("", ""))[1])
    by = {n["id"]: n for n in gate + mx}
    for k, n in enumerate(mx):                        # 前面有一台正在收、而且是互相顶的 → 这台待命
        if runs(n) and any(runs(p) and n["id"] in p["backs"] for p in mx[:k]):
            n.update(live=False, tag="standby", word="Standby, ready" if n["word"] == "Working" else n["word"].replace("Working", "Standby"))
    for n in gate + mx:
        if n["kind"] != "bad":
            continue
        s = next((by[b] for b in n["backs"] if b in by and runs(by[b])), None)
        if s:
            s.update(live=True, tag="over", word=f"Taking over from {n['name']}")
            n["over"] = s["name"]
    inflow = [n for n in gate + mx if n["live"]]
    names = []
    seen = bool(v.state.get("authdns"))
    for n in sorted(ns, key=lambda n: (n.partition(".")[2], n)):
        lv = st.get(n, ("",))[0]
        k = "na" if not seen else {"bad": "bad", "": "ok"}.get(lv, "warn")
        if k == "warn" and cut_off.get(n) and not any(n in i[0] + i[2] and not i[0].startswith("path:") for i in odd):
            k = "ok"                                  # 从外面查过是好的，只是我们到不了：不是它有问题
        names.append({"id": n, "name": n.split(".")[0], "sub": n.partition(".")[2], "kind": k, "live": k in ("ok", "warn"), "vol": dots(v, n)[0], "ms": dots(v, n)[1],
                      "word": {"ok": "Answering", "warn": "Answering, to check", "bad": "Not answering", "na": "Not available"}[k] if n not in cut_off or k == "bad" else FAR if cut_off[n] else "Cannot check now", "far": n in cut_off and k != "bad"})
    find = not names or any(n["live"] for n in names) or all(n["kind"] == "na" for n in names)
    boss, got = None, v.state.get("master") or {}
    if getattr(x, "master", None):                   # master 不接外面的查询：它怎样都不影响邮件和查询那条链
        r = got if got.get("ip") == x.master["ip"] and v.now - got.get("t", 0) < 600 else {}
        k = "ok" if r.get("ok") else "na" if not r.get("seen") else "bad" if r.get("fails", 0) >= 3 else "wait"
        boss = {"id": "master", "name": x.master["name"], "kind": k, "live": k == "ok", "ms": "", "why": "port not open yet" if r else "not checked yet",
                "word": {"ok": "Answering", "bad": "Not answering", "wait": "Checking again", "na": (("port not open yet" if r else "not checked yet")).capitalize()}[k]}
    return {"master": boss, "ns": names, "rx": gate + mx, "gate": len(gate), "box": box, "tx": tx, "inner": inner, "unset": unset, "find": find, "in": inflow,
            "boxup": not box or any(n["live"] for n in box), "boxna": bool(box) and all(n["kind"] == "na" for n in box)}


def because(text):
    """黄色的那台写得出原因就写原因"""
    t = (text or "").lower()
    for w, a in (("clock", "Working, clock is off"), ("starttls", "Working, TLS problem"), ("tls", "Working, TLS problem"), ("certificate", "Working, certificate problem"), ("slow", "Working, slow"), (" ms", "Working, slow"),
                 ("reverse dns", "Reverse DNS wrong"), ("ptr", "Reverse DNS wrong"), ("listed", "Listed on a blacklist"), ("port ", "Working, one port closed")):
        if w in t:
            return a
    return "Working, to check"


def snds_ok(v):
    """Microsoft 的评级还能不能用：key 没过期，而且三天内拿到过"""
    sn = v.state.get("snds") or {}
    return bool(v.core.snds_key) and sn.get("key_state") != "expired" and v.now - (sn.get("got") or 0) < 3 * 86400


def rated(v):
    """每台 mail server 的 IP 信誉 {ip: (名字, 分数或 None, 说明, 等级)}。
    100 分起，只按查到的扣：主要黑名单 40、其他黑名单 15、反解不对 20、Microsoft 拒收 50 / 红 30 / 黄 10。没查过就没有分数"""
    c, st = v.core, v.state
    sn = st.get("snds") or {}
    fresh = snds_ok(v)
    old = v.now - (st.get("last_full") or 0) > max(6 * 3600, 3 * 60 * c.full_minutes)
    out = {}
    for n in getattr(__import__("blpages").ext(v.cfg), "nodes", ()):
        ip = n["ip"]
        t = c.by_ip.get(ip)
        if old or not t or "dnsbl" not in t.checks:
            out[ip] = (n["name"], None, "Not available", "na", 0, [])
            continue
        L = [z for z in (st.get("dnsbl") or {}).get(ip, {}) if z not in c.info_only]
        big = [z for z in L if z in c.major]
        pt = (st.get("ptr") or {}).get(ip) if "ptr" in t.checks else None
        f = ((sn.get("ips") or {}).get(ip) or {}).get("f", "") if fresh else ""
        stop = fresh and any(within(ip, r) for r in sn.get("blocked") or {})
        cut, why = 0, []
        if L:
            cut += 40 if big else 15
            why.append("Listed on " + (c.dnsbls.get((big or L)[0], (big or L)[0])))
        if stop:
            cut += 50
            why.append("Blocked by Microsoft")
        elif f in ("RED", "YELLOW"):
            cut += 30 if f == "RED" else 10
            why.append(f"Microsoft {f.lower()}")
        if pt and pt["status"] != "ok":
            cut += 20
            why.append("Reverse DNS wrong")
        # 100 分只给每个名单都真的有回答的；有名单没回答，又没查到问题 → 不给分数，写清楚查了几个
        use = [z for z in c.dnsbls if z not in c.info_only]
        off = sorted((set(st.get("zones_off") or ()) | set((st.get("unseen") or {}).get(ip) or ())) & set(use))
        done = len(use) - len(off)
        if "zones_off" not in st or not done:
            out[ip] = (n["name"], None, "Not available", "na", 0, [])
            continue
        out[ip] = (n["name"], None if off and not cut else max(0, 100 - cut), why[0] if why else "Clean", "bad" if big or stop or f == "RED" else "warn" if cut else "ok", done, [c.dnsbls.get(z, z) for z in off])
    return out


def within(ip, r):
    """SNDS 的范围写法：a - b、a/n 或单个 IP"""
    try:
        x = ipaddress.ip_address(ip)
        a, _, b = r.replace(" ", "").partition("-")
        return x in ipaddress.ip_network(a, strict=False) if not b else ipaddress.ip_address(a) <= x <= ipaddress.ip_address(b)
    except (ValueError, TypeError):
        return False


FAR = "Up from outside"             # 我们到它的路不通，从外面看是好的


def unseen(c):
    """→ (没开 port 的 mail server, 只有外面看得到的 name server)"""
    return [n for n in c["rx"] + c["box"] + c["tx"] + [c["master"]] * bool(c["master"]) if n["kind"] == "na"], [n["name"] for n in c["ns"] if n["far"] and n["kind"] != "ok"]


def silent(c):
    """没有回答的 name server。短名字重复的（两个域都有 ns1）就写全名"""
    L, short = [n for n in c["ns"] if n["kind"] == "bad"], [n["name"] for n in c["ns"]]
    if len(L) > 1 and len(L) == len(short):
        return f"all {len(L)} name servers"
    return blnoc._words([n["name"] if short.count(n["name"]) == 1 else n["id"] for n in L])


def story(v, c, stopped=False):
    """顶上那一句：(级别, 标题, 说明)。先讲邮件和 DNS 这条链，再讲其他"""
    import blpages
    h = blpages.health_of(v)
    if stopped and not h.stale:
        return "na", "No live data", "No new results for more than 5 minutes. Pls inform Platform (L2)."
    if h.stale or not v.state:
        return "na", "The monitoring is not running", "This picture is not live. Pls inform Platform (L2)."
    bad, later = blnoc._things(v)
    bad = blnoc.related(bad)
    now_ = [x for x in bad if blnoc.urgent(x[0], x[1])]
    rest = [x for x in bad if not blnoc.urgent(x[0], x[1])]
    known = [n for n in c["rx"] if n["kind"] != "na"]
    guess = {i["who"] for i, _ in bad if i["level"] == "bad" and blpath.unsure(i["text"])}      # 外面也没查到的：一样是红的，但不能讲死
    for cond, L, a, b in (
            (not c["find"], c["ns"], "DNS is down", "Outside servers cannot find our mail servers. New mail cannot come in."),
            (known and not c["in"] and len(known) == len(c["rx"]), c["rx"], "No mail is coming in", "All receiving servers are not answering."),
            (not c["boxup"] and not c["boxna"], c["box"], "Mailboxes are down", "Customers cannot read or receive mail.")):
        if cond and L is not c["ns"] and any(n["kind"] == "bad" and (n["id"] in guess or n["name"] in guess) for n in L):
            return "bad", f"{blnoc._words([n['name'] for n in L if n['kind'] == 'bad'])} not answering", f"Not confirmed from outside. If really down: {b[:1].lower()}{b[1:]}"
        if cond:
            return "bad", a, b
    over = [n for n in c["rx"] if n.get("over")]
    out = [n for n in c["rx"] + c["tx"] if n["kind"] == "bad" and not n.get("over")]
    dead = [n for n in c["ns"] if n["kind"] == "bad"]
    down = lambda L: f"{blnoc._words([n['name'] for n in L])} " + ("not answering, not confirmed from outside" if any(n["id"] in guess or n["name"] in guess for n in L) else "is down" if len(L) == 1 else "are down")             # noqa: E731
    if out:
        return "bad", down(out + over), "Mail through this server is affected." if len(out) == 1 else "Mail through these servers is affected."
    if over:
        return "bad", down(over), f"{over[0]['over']} has taken over. Mail still coming in."
    other = [x for x in now_ if blpages.service_of(x[0]["cat"]) != "dns" or x[0]["cat"] in ("DNSSEC", "Public DNS", "Delegation")]       # 客户已经受影响的
    if other or now_ and not dead:
        i, p = (other or now_)[0]
        return "bad", named(v, i, p), p["impact"]
    if dead:
        return "bad", f"{silent(c)} not answering", "Other name servers still answer."
    if c["master"] and c["master"]["kind"] == "bad":
        return "warn", f"{c['master']['name']} not answering", "DNS lookups still work. DNS changes have to wait."
    if rest:                                          # 没有停，但今天要处理：直接写是什么事
        i, p = rest[0]
        n = len({named(v, a, b) for a, b in rest}) - 1
        return "warn", named(v, i, p), p["impact"] + (f" {n} more for today." if n else "")
    wait = [n["name"] for n in c["rx"] + c["box"] + c["tx"] + [c["master"]] * bool(c["master"]) if n["kind"] == "wait"]
    if wait:
        return "warn", f"Checking {blnoc._words(wait)} again", "Did not answer just now, not confirmed yet."
    na, far = unseen(c)
    dns, mail = any(n["live"] for n in c["ns"]), bool(c["in"]) and any(n["live"] for n in c["box"])
    if not dns and not mail:                          # 什么都没量到，就不能说正常
        return "na" if not c["unset"] else "warn", "No result to show yet", "Our mail servers are not set up on this screen yet." if c["unset"] else "Waiting for the first checks."
    if na or far:                                     # 有几台这里看不到：不能说全部都在跑
        n = len(na) + len(far)
        why = "Waiting for firewall ports to open." if far or any(q["why"].startswith("port") for q in na) else "The first check is not done yet."
        return "part", f"{n} server{'s' if n > 1 else ''} not checked yet", why + " The rest are running."
    if c["unset"]:
        return "warn", "DNS is running", "Our mail servers are not set up on this screen yet."
    if not dns or not mail:
        return "part", "DNS is running" if dns else "Mail is running", "The other part has no result yet."
    return "ok", "Everything is running", "Mail, DNS and IP reputation"


def lists(v):
    """黑名单那一格：(字, 小字, 等级)。看全部有查黑名单的 IP，不只画面上那几台"""
    st, c = v.state, v.core
    ips = [t.ip for t in c.targets if "dnsbl" in t.checks]
    use = [z for z in c.dnsbls if z not in c.info_only]
    import blreport
    got = [blreport.answered(c, st, ip)[0] for ip in ips]
    blank, done = sum(not n for n in got), min((n for n in got if n), default=0)
    if not ips:
        return "Blacklists not set up", "", "na"
    if v.now - (st.get("last_full") or 0) > max(6 * 3600, 3 * 60 * c.full_minutes) or "zones_off" not in st or not done:
        return "Blacklists: no data", "No list gave an answer" if "zones_off" in st and not done else "No recent result", "na"
    hit = [ip for ip in ips if any(z not in c.info_only for z in (st.get("dnsbl") or {}).get(ip, {}))]
    if hit:
        return f"{len(hit)} IP{'s' if len(hit) > 1 else ''} on a blacklist", f"{len(ips) - len(hit) - blank} of {len(ips)} clean" + (f", {blank} no data" if blank else ""), "bad"
    # Microsoft 拒收、反解不对也会退信：名单干净也要讲
    odd = [r for r in rated(v).values() if r[3] in ("bad", "warn")]
    a = f"{len(ips)} IP{'s' if len(ips) > 1 else ''}, "
    if odd:
        return "No IP on a blacklist", f"{odd[0][0]}: {odd[0][2]}" + (f", {len(odd) - 1} more" if len(odd) > 1 else ""), "warn"
    if blank:
        return "No IP on a blacklist", f"{len(ips) - blank} of {len(ips)} IPs checked, {blank} no data", "warn"
    return "No IP on a blacklist", a + (f"{len(use)} lists checked" if done == len(use) else f"{done} of {len(use)} lists answered"), "ok"


def tally(L, what, good, soft=()):
    """几台好、几台不好：(字, 小字, 等级)。soft = 停了也不影响客户的（DNS master），不用红"""
    many = lambda n: f"{n} {what} server{'' if n == 1 else 's'}"                             # noqa: E731
    hurt = [n for n in L if n["kind"] == "bad" and n["id"] not in soft]
    calm = [n for n in L if n["kind"] == "bad" and n["id"] in soft]
    up, na, wait = (sum(n["kind"] in k for n in L) for k in (("ok", "warn"), ("na",), ("wait",)))
    if not L:
        return f"No {what} servers set up", "", "na"
    if na == len(L):
        return f"{what[0].upper()}{what[1:]} servers not checked yet", "", "na"
    parts = [f"{n['name']} not answering" for n in calm] + [f"{n} {w}" for n, w in ((wait, "being checked again"), (na, "not checked yet")) if n]
    if hurt:
        return many(len(hurt)) + " down", ", ".join([f"{up} {good}"] + parts), "bad"
    return f"{many(up)} {good}", ", ".join(parts) or "All answering", "warn" if wait or calm else "ok"


def rows(n, gap, top):
    """几条线排在中线上下：[y]，和每条线可以多粗（1 = 原稿的样子）"""
    g = min(gap, top / max(n - 1, 1))
    return [round(MID + (i - (n - 1) / 2) * g) for i in range(n)], min(1, g / 148)


def scene(v, c, stopped):
    """画面要的位置和状态。→ (给 RIVER 的资料, 要写的字 [(key, x, y, class, 名字, 说明)])"""
    rate, T = rated(v), []
    tone = lambda n: rate.get(n["id"], ("",) * 4)[3] if n["kind"] in ("ok", "warn") else ""             # noqa: E731
    col = lambda n: "na" if stopped else "bad" if n["kind"] == "bad" or tone(n) == "bad" else "over" if n.get("tag") == "over" else "warn" if n["kind"] in ("warn", "wait") else n["kind"]      # noqa: E731
    word = lambda n: "No live data" if stopped else n["word"]                                              # noqa: E731
    at = {n["id"]: k for k, n in enumerate(c["rx"])}

    def lane(n, y):
        return {"y": y, "k": "na" if stopped else n["kind"], "l": tone(n) if tone(n) in ("bad", "warn") else ""}
    ys, f = rows(len(c["rx"]), 148, 330)
    rx = []
    for k, (n, y) in enumerate(zip(c["rx"], ys)):
        thin = any(n["id"] in p["backs"] for p in c["rx"][c["gate"]:k])                 # 平时待命的那台细一点
        to = next((at[b] for b in n["backs"] if b in at and c["rx"][at[b]].get("tag") == "over"), -1) if n["kind"] == "bad" else -1
        rx.append(dict(lane(n, y), n=18 if thin else 34 if k < c["gate"] else 46, thin=thin, to=to))
        T.append((f"rx{k}", X[1], y - 52 * max(f, .7) - ((22 if thin else 14) if n.get("tag") == "over" else 0), col(n), n["name"].replace("Taking over from ", ""), "Taking over" if n.get("tag") == "over" and not stopped else word(n)))
    yo, _ = rows(len(c["tx"]), 172, 330)
    tx = [lane(n, y) for n, y in zip(c["tx"], yo)]
    T += [(f"tx{k}", X[3], y - 52, col(n), n["name"], word(n)) for k, (n, y) in enumerate(zip(c["tx"], yo))]
    box = c["box"]
    worst = next((n for w in ("bad", "wait", "warn", "ok", "na") for n in box if n["kind"] == w), None)
    if box:
        T.append(("box", X[2], MID - 98, col(worst) + " hub", box[0]["name"] if len(box) == 1 else f"{len(box)} mailbox servers", word(worst) if len(box) == 1 or stopped or worst["kind"] == "na" or worst["kind"] == "ok" and not (off := [n for n in box if n["kind"] == "na"]) else f"{len(box) - len(off)} working, {len(off)} not checked yet" if worst["kind"] == "ok" else f"{worst['name']}: {word(worst)}"))
    ns, short = c["ns"][:7], [n["name"] for n in c["ns"]]
    dx = [round(250 + 1120 * (i / (len(ns) - 1) if len(ns) > 1 else .5)) for i in range(len(ns))]
    for i, n in enumerate(ns):
        more = "" if n["kind"] == "ok" and not n["far"] and not stopped else word(n)
        T.append((f"ns{i}", dx[i], 0, ("na" if stopped else "bad" if n["kind"] == "bad" else "warn" if n["kind"] == "warn" else "") + " pt", n["name"], (n["sub"].removesuffix(".com") if short.count(n["name"]) > 1 or n["sub"] else "") + ("\n" + more if more else "")))
    m = c["master"]
    if m:
        T.append(("nsm", 1740, -20, col(m) + " pt", m["name"], {"ok": "Up"}.get(m["kind"], m["word"]) if not stopped else "No live data"))
    if c["rx"]:
        T += [("c1", X[1], 0, "cap", "Mail in", ""), ("c2", X[2], 0, "cap", "Mailboxes", ""), ("c3", X[3], 0, "cap", "Mail out", "")]
    return {"rx": rx, "tx": tx, "box": lane(worst, MID)["k"] if box else "", "boxl": lane(worst, MID)["l"] if box else "", "find": bool(c["find"]), "stop": bool(stopped),
            "ns": [[x, "na" if stopped else n["kind"]] for x, n in zip(dx, ns)], "m": ("na" if stopped else m["kind"]) if m else ""}, T


def steps(c, stopped=False):
    """手机看的：同一条链，由上往下"""
    e = html.escape
    out = []
    for t, L in (("DNS", c["ns"]), ("DNS changes", [c["master"]] * bool(c["master"])), ("Mail in", c["rx"]), ("Mailboxes", c["box"]), ("Mail out", c["tx"]), ("Internal mail", c["inner"])):
        if L:
            run = not stopped and any(n["live"] for n in L)
            out.append(f'<li class="{"run" if run else ""}"><h3>{t}</h3>' + "".join(
                f'<p class="{"na" if stopped else n["kind"]}"><b>{e(n["name"])}{" <small>" + e(n["sub"]) + "</small>" if n.get("sub") else ""}</b><span>{e("No live data" if stopped else n["word"])}</span></p>' for n in L) + "</li>")
    return f'<ol class="fs">{"".join(out)}</ol>'


def since(t, now):
    d = time.localtime(t)
    return time.strftime("%H:%M" if time.strftime("%j%Y", d) == time.strftime("%j%Y", time.localtime(now)) else "%d %b %H:%M", d)


def live(v, sess=None):
    """一块一块分开（data-part），哪块变了才换哪块；光河自己不重画，只是慢慢流去新的状态"""
    import blpages
    e = blpages.ui.esc
    c = chain(v)
    t = max([r.get("t", 0) for r in (v.state.get("pulse") or {}).values()] or [v.last or 0])
    # 每 30 秒会有新的结果；5 分钟都没有，就当作停了，不能让旧的画面继续动
    kind, head, sub = story(v, c, bool(v.state.get("pulse")) and v.now - t > 300)
    stopped = kind == "na"
    seen = f"Last check {time.strftime('%H:%M:%S', time.localtime(t))}" if t else "Not checked yet"
    h = blpages.health_of(v)
    bad, _ = blnoc._things(v)
    bad = blnoc.related(bad)
    n = sum(blnoc.urgent(i, p) for i, p in bad) + bool(h.bad)
    data, T = scene(v, c, stopped)
    big = "bad" if kind == "bad" or lists(v)[2] == "bad" and "blacklist" in head else kind
    title = HYPHEN.sub(r"<s>\g<0></s>", e(head))
    parts = [("top", f'<div class="ft {big}" data-bad="{n}"><h1>{title}</h1><p>{e(sub)}</p></div>'),
             ("clk", f'<div class="clk"><b id="clk" data-n="clk">{time.strftime("%H:%M", time.localtime(v.now))}</b><span>{time.strftime("%a %d %b", time.localtime(v.now))}</span></div>')]
    if any(i["title"] == blpages.MAIL_DOWN for i in h.bad):
        parts.append(("note", '<p class="nt" role="alert">Alert mail cannot send out. Pls watch this screen and inform Platform (L2).</p>'))
    for k, x, y, cls, name, word in T:
        w = "".join(f"<span>{e(q)}</span>" for q in word.split("\n") if q)
        parts.append((k, f'<div class="lb {cls}" aria-hidden="true" style="--x:{x};--y:{y:.0f}"><b>{e(name)}</b>{w}</div>'))
    parts.append(("steps", steps(c, stopped)))
    L = [lists(v), tally(c["ns"] + [c["master"]] * bool(c["master"]), "DNS", "up", [c["master"]["id"]] if c["master"] else ()), tally(c["rx"] + c["box"] + c["tx"], "mail", "working")]
    parts.append(("foot", '<div class="fo">' + "".join(f'<div class="{"na" if stopped else k}"><b>{e("No live data" if stopped else a)}</b><span>{e("" if stopped else b)}</span></div>' for a, b, k in L) + "</div>"))
    parts.append(("seen", f'<p class="se" data-n="seen">{e(seen)}</p>'))
    parts.append(("data", f'<i hidden data-j="{e(json.dumps(data, separators=(",", ":")))}"></i>'))
    mark = lambda x: hashlib.sha1(NUM.sub(r"\1", x).encode()).hexdigest()[:12]           # noqa: E731
    return "".join(f'<div data-part="{k}" data-h="{mark(x)}">{x}</div>' for k, x in parts)


def show(v, sess, flash, nonce):
    import bllogin
    ui = __import__("blpages").ui
    face = "".join(f"@font-face{{font-family:HG;font-weight:{w};src:url({bllogin.DATA[k]}) format('woff2')}}" for w, k in ((300, "F300"), (400, "F400")))
    return ui.page("Mail flow · NOC Monitoring", f'<style>{face}</style>{CSS}{ui._msgs([f for f in flash if f[0] == "err"])}<div class="rv" id="rv"><canvas id="cv" aria-hidden="true"></canvas><div id="live" class="fl" data-v="{blmon.APP_VERSION}">{live(v, sess)}</div></div>'
                   f'<div id="lost" hidden role="alert"><b>No connection to the monitoring</b><span></span></div><script nonce="{nonce}">{RIVER}</script>', sess["user"], sess["csrf"], "/screen", nonce)


# 1920x1080 的画布，--u = 画布上的 1 点。文字用同一个单位，放大到 4K 还是清楚的
CSS = """<style>
body.wall{background:linear-gradient(180deg,#050b17,#0f2140 52%,#081222 80%,#040810) fixed!important;color:#f1ece2} body.wall:before{content:"";position:fixed;inset:0;z-index:0;background:linear-gradient(180deg,#12060b,#1a080d 50%,#0d0508)!important;opacity:0;transition:opacity 2.5s} body.wall.red:before{opacity:.62}
body.wall main{position:relative;z-index:1;padding:0!important;display:block;height:calc(100vh - 54px);min-height:0!important;overflow:hidden;container-type:size} body.wall.tv main{height:100vh}
.rv{--u:calc(min(100cqw,177.78cqh)/1920);position:absolute;left:50%;top:50%;width:calc(var(--u)*1920);height:calc(var(--u)*1080);transform:translate(-50%,-50%);font-family:HG,"Segoe UI",sans-serif;font-weight:300} .rv canvas{position:absolute;inset:0;width:100%;height:100%;transition:filter 2s,opacity 2s}
.wall .rv #live{display:block;position:absolute;inset:0;transition:filter 3s,transform 4s} body.night:not(.alarm):not(:has(.ft.bad)) .rv{filter:brightness(.8)}
.rv p,.rv h1{margin:0} .rv .ft,.rv .clk,.rv .lb,.rv .fo,.rv .nt,.rv .se{position:absolute;animation:in 1.1s ease-out} @keyframes in{from{opacity:0}}
.ft{left:calc(var(--u)*64);top:calc(var(--u)*46);max-width:calc(var(--u)*1480)} .ft h1{font-size:calc(var(--u)*72);line-height:1.15;font-weight:300;letter-spacing:-.01em;color:#f1ece2;white-space:nowrap;overflow:hidden;text-overflow:clip} .ft h1.w{white-space:normal;font-size:calc(var(--u)*50)} .ft h1 s{text-decoration:none} .ft p{margin-top:calc(var(--u)*8);font-size:calc(var(--u)*30);line-height:1.3;color:#a3adbd} .ft.bad h1{color:#ff7a6c} .ft.warn h1{color:#ffbe60} .ft.na h1{color:#94a0b3}
.clk{right:calc(var(--u)*64);top:calc(var(--u)*46);text-align:right} .clk b{display:block;font-weight:300;font-size:calc(var(--u)*72);line-height:1.15;font-variant-numeric:tabular-nums;color:#f1ece2} .clk span{display:block;margin-top:calc(var(--u)*8);font-size:calc(var(--u)*30);line-height:1.3;color:#a3adbd}
.nt{left:calc(var(--u)*64);bottom:calc(var(--u)*8);font-size:calc(var(--u)*24);color:#ff7a6c} .se{right:calc(var(--u)*64);bottom:calc(var(--u)*10);font-size:calc(var(--u)*20);color:#7f8ba0;font-variant-numeric:tabular-nums}
.lb{left:calc(var(--u)*var(--x));top:calc(var(--u)*var(--y));transform:translate(-50%,-78%);white-space:nowrap;text-align:center;font-size:calc(var(--u)*30);line-height:1.2;text-shadow:0 0 calc(var(--u)*14) #060e1d,0 0 calc(var(--u)*6) #060e1d} .lb b{font-weight:400;color:#f1ece2} .lb span{font-size:calc(var(--u)*26);color:#b8c2d1;margin-left:calc(var(--u)*14)}
.lb.bad b,.lb.bad span{color:#ff7a6c} .lb.warn span{color:#ffbe60} .lb.over span{color:#f0d6a4} .lb.na b{color:#c9c9c6} .lb.hub b{display:block;font-size:calc(var(--u)*34)} .lb.hub span{margin:0} .lb.cap{top:calc(var(--u)*872)} .lb.cap b{font-weight:300;font-size:calc(var(--u)*26);color:#94a0b3}
.lb.pt{top:calc(var(--u)*(270 + var(--y)));transform:translateX(-50%)} .lb.pt b,.lb.pt span{display:block;margin:0} .lb.pt span{font-size:calc(var(--u)*22);line-height:1.35;color:#a3adbd} .lb.pt.bad span:last-child{color:#ff7a6c} .lb.pt.warn span:last-child{color:#ffbe60}
.fo{left:0;right:0;top:calc(var(--u)*934)} .fo div{position:absolute;white-space:nowrap} .fo div:nth-child(1){left:calc(var(--u)*64)} .fo div:nth-child(2){left:calc(var(--u)*750)} .fo div:nth-child(3){left:calc(var(--u)*1330)} .fo b{display:block;font-weight:300;font-size:calc(var(--u)*50);line-height:1.25;color:#f1ece2} .fo span{font-size:calc(var(--u)*26);color:#a3adbd} .fo .bad b{color:#ff7a6c} .fo .warn span{color:#ffbe60} .fo .na b{color:#94a0b3}
body:has(.rv) #theme{display:none!important}
#lost{position:fixed;left:50%;bottom:5vh;transform:translateX(-50%);z-index:30;background:#2a0d12;border:1px solid #ff7a6c;color:#ffd9d4;border-radius:10px;padding:14px 26px;font-size:clamp(16px,1.6vw,62px);text-align:center;max-width:92vw} #lost b{display:block;font-weight:600} body.lost .rv #live{filter:grayscale(1);opacity:.5} body.lost .rv canvas,body.still .rv canvas{filter:grayscale(1);opacity:.4}
.fs{display:none} @media(max-width:820px){#full,#snd{display:none!important}}
@media(min-width:821px){.fs{display:block;position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}} @media(min-width:2300px){body.wall:not(.tv) .bar-top{zoom:1.35} body.wall:not(.tv) main{height:calc(100vh - 74px)}} @media(min-width:3200px){body.wall:not(.tv) .bar-top{zoom:1.8} body.wall:not(.tv) main{height:calc(100vh - 99px)}}
@media(prefers-reduced-motion:reduce){.rv *{animation:none!important;transition:none!important}}
@media(max-width:820px){body.wall main{height:auto;overflow:visible;container-type:normal;padding:20px 16px 28px!important} .rv{--u:.42px;position:static;width:auto;height:auto;transform:none} .rv canvas,.lb,.rv .clk{display:none} .wall .rv #live{position:static;display:block} .rv .ft,.rv .nt,.fs,.fo{margin-bottom:22px!important} .rv .ft,.rv .fo,.rv .nt,.rv .se{position:static} .ft h1,.ft h1.w{white-space:normal;font-size:29px} .ft p{font-size:16px} .nt{font-size:15px} .se{font-size:13px}
.fo{display:grid;gap:14px} .fo div{position:static;white-space:normal} .fo b{font-size:23px} .fo span{font-size:15px}
.fs{display:block;list-style:none;margin:0;padding:0} .fs li{position:relative;padding:0 0 18px 24px} .fs li:before{content:"";position:absolute;left:5px;top:8px;bottom:-8px;width:2px;background:#24344f} .fs li.run:before{background:repeating-linear-gradient(#f0d6a4 0 6px,#24344f 6px 16px);background-size:2px 16px;animation:down 1.2s linear infinite} .fs li:last-child:before{bottom:8px}
.fs h3{margin:0 0 4px;font-size:14px;color:#94a0b3;font-weight:400} .fs p{display:flex;flex-wrap:wrap;justify-content:space-between;gap:2px 12px;padding:9px 0;border-bottom:1px solid #1b2a43;font-size:16px} .fs b{font-weight:400} .fs span,.fs small{color:#a3adbd} .fs p.bad span{color:#ff7a6c} .fs p.warn span,.fs p.wait span{color:#ffbe60}}
@keyframes down{to{background-position:0 16px}}
</style>"""

RIVER = r"""(function(){
'use strict';
var cv=document.getElementById('cv'),live=document.getElementById('live');if(!cv||!cv.getContext)return;
// ---- 有显卡就交给显卡画（300 条细线，每一格都画）；没有显卡、WebGL2 不能用、中途断掉，就自动换回下面的 canvas 画法
function Silk(cv, onlost, keepBuffer) {
  'use strict';
  var gl = cv.getContext('webgl2', {alpha: true, premultipliedAlpha: true, antialias: false, preserveDrawingBuffer: !!keepBuffer});
  if (!gl) return null;
  var SEG = 128, N = 0, TOTAL = 300, U = {}, A, D, vt, va, vd, bt, bd, dead = false;
  var VS = `#version 300 es
  precision highp float;
  layout(location=0) in vec2 p; layout(location=1) in vec4 a; layout(location=2) in vec4 b;   // a: lane in, lane out, angle, seed   b: seed2, speed, warmth, weight
  uniform float t, px, still, glow, gain, box; uniform vec2 dns;
  uniform vec4 I[6], J[6], L[6], O[6], K[6];   // in: y,w,moved,live | to y,to w,tint,bad | na,run    out: y,w,live,run | tint,bad,na
  out float v, vx, al; out vec3 col;
  const float X1=560., X2=1060., X3=1480., CY=622.;
  float q(float x){ x=clamp(x,0.,1.); return x*x*x*(x*(x*6.-15.)+10.); }
  float sg(float x,float a,float b){ return q((x-a)/(b-a)); }
  float Y(float x){
    if(a.x<-1.5){ float l=x<250.?1.-pow(1.-max(x,0.)/250.,2.2):1., r=x>1390.?pow((x-1390.)/530.,2.3):0.; return CY-374.*pow(l,.55)+374.*r; }
    float c=CY, w=27., T=still>.5?0.:t;
    if(x<X2){ if(a.x>-.5){ int i=int(a.x); float m=q(I[i].z*1.7-a.w*.7), y=mix(I[i].x,J[i].x,m), n=mix(I[i].y,J[i].y,m), k;
        if(x<X1){ k=sg(x,-40.,470.); c=mix(CY,y,k); w=mix(158.,n,k); } else { k=sg(x,650.,X2-6.); c=mix(y,CY,k); w=mix(n,27.,k); } } }
    else if(a.y>-.5){ int j=int(a.y); float k;
        if(x<X3){ k=sg(x,X2+6.,1370.); c=mix(CY,O[j].x,k); w=mix(27.,O[j].y,k); } else { k=sg(x,1610.,2010.); c=mix(O[j].x,CY,k); w=mix(O[j].y,150.,k); } }
    float d=(x-X2)/280., f=1.-exp(-d*d);
    return c+w*(.86+.14*sin(a.w*40.+T*.11))*sin(a.z+x*.0046-T*.26+.35*sin(x*.0021+T*.13+b.x*6.))+f*(6.*sin(x*.0036-T*.37+a.w*2.)+2.5*sin(x*.0081+T*.23+b.x*6.));
  }
  void main(){
    float x=p.x*1960.-20., y=Y(x), s=clamp((Y(x+2.)-y)*.5,-6.,6.), T=still>.5?0.:t;
    bool arch=a.x<-1.5; int i=int(max(a.x,0.)), j=int(max(a.y,0.));
    float depth=.5+.5*cos(a.z+x*.0046-T*.26);                                              // the front of the cloth is brighter than the back
    float up=a.x<-.5?0.:1.-smoothstep(X2-250.,X2-20.,x), dn=a.y<-.5?0.:smoothstep(X2+20.,X2+250.,x), mid=1.-up-dn;
    float stopat=mix(1.-smoothstep(700.,960.,x),1.,box);                                    // mailbox down: the threads end softly in front of it
    float live=up*I[i].w*stopat+mid*box+dn*O[j].z*mix(.12,1.,box), run=up*L[i].y*stopat+mid*box+dn*O[j].w*box, na=up*L[i].x+dn*K[j].z;
    if(arch){ live=dns.x; run=dns.y; na=0.; }
    if(still>.5){ live=na; run=0.; }
    float h=fract(t*b.y+a.w)*2900.-160., k=h-x, soft=glow>.5?34.:15.;                       // a light travels along the thread: soft front, long tail
    float P=(arch?1.:step(b.x,.26))*(k>0.?exp(-k/190.)*(1.-.35*exp(-k/12.)):.65*exp(-k*k/(soft*soft)))*run;
    float ends=smoothstep(-10.,330.,x)*(1.-smoothstep(1600.,1925.,x)), wa=(x-X2)/210., waist=1.-.62*exp(-wa*wa);
    float base=arch?.26:mix(.035,.20,depth*depth)*b.w*waist, w=arch?1.:mix(.7,1.05,depth)+P*.55, lit=P*(arch?.62:mix(.22,.62,depth));
    if(glow>.5){ w=arch?9.:10.; base*=arch?.05:.10; lit*=arch?.09:.13; }
    float r=arch?0.:clamp(J[i].z*exp(-pow((x-X1)/300.,2.))+K[j].x*smoothstep(X2+60.,X3-140.,x),0.,1.), rb=x<X2?J[i].w:K[j].y;
    float hw=max(w,px*.75)*1.9; al=(base*live*(1.+r*.7)+lit)*(w/max(w,px*.75))*ends*gain;
    if(still>.5) al=live*ends*.34*mix(.5,1.,depth);
    col=mix(vec3(.40,.61,.95),vec3(1.,.85,.62),b.z); col=mix(col,vec3(1.,.97,.91),clamp(P*1.3,0.,1.)); if(arch) col=mix(vec3(.45,.62,.88),vec3(1.,.97,.91),clamp(P*1.4,0.,1.));
    col=mix(col,mix(vec3(1.,.70,.30),vec3(1.,.33,.27),rb),r*.86); if(still>.5) col=vec3(.62,.69,.80);
    v=p.y; vx=x+b.x*140.; float g=1./sqrt(1.+s*s); vec2 o=vec2(x-p.y*hw*s*g,y+p.y*hw*g);
    gl_Position=al<.0012?vec4(2.,2.,2.,1.):vec4(o.x/960.-1.,1.-o.y/540.,0.,1.);
  }`;
  var FS = `#version 300 es
  precision highp float; in float v, vx, al; in vec3 col; uniform float still, glow; out vec4 f;
  void main(){ float k=glow>.5?(1.-v*v)*(1.-v*v):exp(-v*v*3.6), A=al*k; if(still>.5) A*=smoothstep(.24,.08,abs(fract(vx/14.)-.5)); vec3 c=col*A; f=vec4(c,max(c.r,max(c.g,c.b))); }`;
  var VD = `#version 300 es
  precision highp float; layout(location=0) in vec2 p; layout(location=1) in vec4 a; layout(location=2) in vec4 b; out vec2 u; out vec4 c; flat out float kd, rr;
  void main(){ kd=a.x; rr=a.w; u=p*a.w; c=b; vec2 q=a.yz+u; gl_Position=vec4(q.x/960.-1.,1.-q.y/540.,0.,1.); }`;
  var FD = `#version 300 es
  precision highp float; in vec2 u; in vec4 c; flat in float kd, rr; uniform float px; out vec4 f;
  float bar(float d,float w){ return 1.-smoothstep(w-px*.6,w+px*.6,d); }
  void main(){ float l=length(u), d=l/rr, k;
    if(kd<.5){ k=max(0.,1.-d); k=k*k*(.10+.42*k*k*k)+bar(l,4.6); }
    else if(kd<1.5){ k=max(0.,1.-d*d); k=k*k*k; }
    else if(kd<2.5) k=bar(abs(l-7.),1.1);
    else { vec2 e=vec2(u.x+u.y,u.x-u.y)*.7071; k=max(bar(abs(l-17.),1.1),(1.-smoothstep(7.5,8.5,l))*max(bar(abs(e.x),1.1),bar(abs(e.y),1.1))); }
    vec3 q=c.rgb*k*c.w; if(kd>.5&&kd<1.5) q+=(fract(52.98*fract(dot(gl_FragCoord.xy,vec2(.0671,.00584))))-.5)*.008*step(.004,k*c.w); q=max(q,0.); f=vec4(q,max(q.r,max(q.g,q.b))); }`;
  function prog(v, f) { var p = gl.createProgram(); [[gl.VERTEX_SHADER, v], [gl.FRAGMENT_SHADER, f]].forEach(function (z) { var h = gl.createShader(z[0]); gl.shaderSource(h, z[1]); gl.compileShader(h); gl.attachShader(p, h); }); gl.linkProgram(p); if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw Error('river: ' + gl.getProgramInfoLog(p)); return p; }
  function buf(d) { var b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, d, gl.DYNAMIC_DRAW); return b; }
  function vao(strip, d) { var v = gl.createVertexArray(), b; gl.bindVertexArray(v); buf(strip); gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0); b = buf(d); [1, 2].forEach(function (l) { gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l, 4, gl.FLOAT, false, 32, (l - 1) * 16); gl.vertexAttribDivisor(l, 1); }); return [v, b]; }
  A = prog(VS, FS); D = prog(VD, FD); ['t', 'px', 'still', 'glow', 'gain', 'box', 'dns', 'I', 'J', 'L', 'O', 'K'].forEach(function (n) { U[n] = gl.getUniformLocation(A, n); }); var dpx = gl.getUniformLocation(D, 'px');
  var line = new Float32Array((SEG + 1) * 4), ar = []; for (var i = 0; i <= SEG; i++) line.set([i / SEG, -1, i / SEG, 1], i * 4); for (i = 0; i < 4; i++) ar.push(-2, -1, 0, i / 4, 0, 1 / 21, 0, 1);
  var r = vao(line, new Float32Array(TOTAL * 8)); vt = r[0]; bt = r[1]; va = vao(line, new Float32Array(ar))[0]; r = vao(new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), new Float32Array(64 * 8)); vd = r[0]; bd = r[1];
  gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE);
  cv.addEventListener('webglcontextlost', function () { dead = true; if (onlost) onlost(); });
  function pack(L, f) { var o = new Float32Array(24); L.slice(0, 6).forEach(function (l, i) { o.set(f(l), i * 4); }); return o; }
  var info = gl.getExtension('WEBGL_debug_renderer_info'), chip = String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER));
  return {
    chip: chip, soft: /swiftshader|llvmpipe|softpipe|basic render|software/i.test(chip),
    build: function (share, outs) {                    // the same picture every time; mixed order, so a part of the threads is still even
      var sd = 11, R = function () { return (sd = sd * 16807 % 2147483647) / 2147483647; }, sum = share.reduce(function (x, y) { return x + y; }, 0), T = [];
      N = share.length || outs ? TOTAL : 0;
      for (var i = 0; i < N; i++) { var z = (i * .61803 + .11) % 1 * sum, c = 0; while (c < share.length - 1 && z >= share[c]) z -= share[c++]; var hero = i % 9 == 0;
        T.push(share.length ? c : -1, outs ? Math.floor((i * .75488 + .3) % 1 * outs) : -1, R() * 6.2832, R(), R(), 1 / (15 + R() * 8), hero ? 1 : R() * R() * .8, hero ? 2.1 : .5 + R() * .8); }
      gl.bindBuffer(gl.ARRAY_BUFFER, bt); gl.bufferSubData(gl.ARRAY_BUFFER, 0, new Float32Array(T)); },
    draw: function (t, S, keep) {
      if (dead) return; var n = Math.round(N * (keep || 1)), px = 1920 / cv.width;
      gl.viewport(0, 0, cv.width, cv.height); gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
      if (S.dots.length) { var f = new Float32Array(Math.min(64, S.dots.length) * 8); S.dots.slice(0, 64).forEach(function (d, i) { f.set(d, i * 8); }); gl.useProgram(D); gl.uniform1f(dpx, px); gl.bindVertexArray(vd); gl.bindBuffer(gl.ARRAY_BUFFER, bd); gl.bufferSubData(gl.ARRAY_BUFFER, 0, f); gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, f.length / 8); }
      gl.useProgram(A); gl.uniform1f(U.t, t % 100000); gl.uniform1f(U.px, px); gl.uniform1f(U.box, S.box); gl.uniform2f(U.dns, S.dns, S.dnsrun);
      gl.uniform4fv(U.I, pack(S.inn, function (l) { return [l.y, l.w, l.mv, l.live]; })); gl.uniform4fv(U.J, pack(S.inn, function (l) { return [l.ty, l.tw, l.tint, l.bad]; })); gl.uniform4fv(U.L, pack(S.inn, function (l) { return [l.na, l.run, 0, 0]; }));
      gl.uniform4fv(U.O, pack(S.out, function (l) { return [l.y, l.w, l.live, l.run]; })); gl.uniform4fv(U.K, pack(S.out, function (l) { return [l.tint, l.bad, l.na, 0]; }));
      function pass(v, n, still, glow, gain) { gl.bindVertexArray(v); gl.uniform1f(U.still, still); gl.uniform1f(U.glow, glow); gl.uniform1f(U.gain, gain); gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, (SEG + 1) * 2, n); }
      if (n) { pass(vt, Math.round(n * .2), 0, 1, 1); pass(vt, n, 0, 0, Math.pow(N / n, .7)); if (S.inn.concat(S.out).some(function (l) { return l.na > .004; })) pass(vt, Math.min(n, 40), 1, 0, 1); }
      if (S.dns > .004) { pass(va, 4, 0, 1, 1); pass(va, 4, 0, 0, .6); }
    }
  };
}
var gpu=null,g=null;
function plain(){gpu=null;var c=document.createElement('canvas');c.id='cv';c.setAttribute('aria-hidden','true');cv.replaceWith(c);cv=c;g=cv.getContext('2d');FC={};LV=CV;lv=0;ema=0;cnt=0;cv.dataset.by='cpu';size();dark=1}
function chip(){try{var c=document.createElement('canvas').getContext('webgl2');if(!c)return false;var x=c.getExtension('WEBGL_debug_renderer_info'),n=String(c.getParameter(x?x.UNMASKED_RENDERER_WEBGL:c.RENDERER)),l=c.getExtension('WEBGL_lose_context');if(l)l.loseContext();return !/swiftshader|llvmpipe|softpipe|basic render|software/i.test(n)}catch(e){return false}}
try{if(window.blSoft||chip())gpu=Silk(cv,plain)}catch(e){gpu=null;var c0=document.createElement('canvas');c0.id='cv';c0.setAttribute('aria-hidden','true');cv.replaceWith(c0);cv=c0}
if(!gpu)g=cv.getContext('2d');cv.dataset.by=gpu?'gpu':'cpu';
var W=1920,H=1080,TAU=Math.PI*2,X=[0,560,1060,1480,1920],CY=622,sd=7;
function R(){return(sd=(sd*16807)%2147483647)/2147483647}
function cl(x,a,b){a=a||0;b=b===undefined?1:b;return x<a?a:x>b?b:x}
function ez(x){x=cl(x);return x*x*(3-2*x)} function mix(a,b,k){return a+(b-a)*k}
var IV='241,236,226',WM='240,214,164',BL='128,170,222',RD='255,84,70',AM='255,176,72',GY='148,160,179';
function glow(rgb){var c=document.createElement('canvas');c.width=c.height=128;var x=c.getContext('2d'),r=x.createRadialGradient(64,64,0,64,64,64);r.addColorStop(0,'rgba('+rgb+',1)');r.addColorStop(.12,'rgba('+rgb+',.55)');r.addColorStop(.4,'rgba('+rgb+',.13)');r.addColorStop(1,'rgba('+rgb+',0)');x.fillStyle=r;x.fillRect(0,0,128,128);return c}
var GL={iv:glow(WM),bl:glow(BL),rd:glow(RD),am:glow(AM)};
function spot(k,x,y,r,a){if(a<=.004)return;g.globalAlpha=Math.min(1,a);g.drawImage(GL[k],x-r,y-r,2*r,2*r);g.globalAlpha=1}
var D=null,raw='',P=[],Q=[],B={on:0,na:0,l:0,bad:0},F={find:1,dns:0},N=[],M={k:0,bad:0},str=[],shape='',calm=matchMedia('(prefers-reduced-motion:reduce)');
// ---- 资料：每次更新只改目标，画面自己慢慢过去
function read(){var n=live.querySelector('[data-j]');if(!n||n.dataset.j===raw)return false;raw=n.dataset.j;try{D=JSON.parse(raw)}catch(e){return false}
 var k=D.rx.map(function(q){return q.n+':'+q.y+':'+q.thin}).join()+'|'+D.tx.map(function(q){return q.y}).join()+'|'+D.ns.map(function(q){return q[0]}).join();
 if(k!==shape){shape=k;build();step(1e9)}return true}
function build(){sd=7;str=[];P=D.rx.map(function(){return{on:0,mv:0,na:0,l:0,wait:0,got:0,bad:0,run:0}});Q=D.tx.map(function(){return{on:0,na:0,l:0,wait:0,bad:0,run:0}});N=D.ns.map(function(){return{k:0,bad:0,w:0}});
 var rx=D.rx.length?D.rx:[{n:80}];rx.forEach(function(q,c){for(var i=0;i<q.n;i++)str.push({c:D.rx.length?c:-1,th:i/q.n*TAU,r:R(),d:R(),v:.75+R()*.5,w:R()})});
 str.forEach(function(s){s.o=D.tx.length?Math.min(D.tx.length-1,Math.floor(R()*D.tx.length)):-1;s.warm=R()<.34;s.key=R()});if(gpu&&(D.rx.length>6||D.tx.length>6||D.ns.length>50))plain();if(gpu)gpu.build(D.rx.map(function(q){return q.n}),D.tx.length)}
function step(dt){var w=2.1,ex=Math.exp(-w*Math.min(dt,9));function to(o,k,v){var u=k+'_',x=o[k]-v,q=o[u]||0;if(dt>5){o[k]=v;o[u]=0;return}var c=q+w*x;o[k]=v+(x+c*dt)*ex;o[u]=(q-w*c*dt)*ex;if(Math.abs(o[k]-v)<.0008&&Math.abs(o[u])<.0008){o[k]=v;o[u]=0}}
 D.rx.forEach(function(q,i){var p=P[i],up=q.k==='ok'||q.k==='warn'||q.k==='wait';to(p,'on',up||q.to>=0?1:0);to(p,'mv',q.to>=0?1:0);to(p,'na',q.k==='na'?1:0);to(p,'l',q.l?1:0);to(p,'wait',q.k==='wait'?1:0);to(p,'bad',q.k==='bad'?1:0);to(p,'got',D.rx.some(function(z){return z.to===i})?1:0);to(p,'run',D.find&&!D.stop&&(q.k==='ok'||q.k==='warn'||q.to>=0)?1:0);if(q.l)p.lc=q.l;if(q.to>=0)p.to=q.to});
 D.tx.forEach(function(q,i){var p=Q[i];to(p,'on',q.k==='ok'||q.k==='warn'||q.k==='wait'?1:0);to(p,'na',q.k==='na'?1:0);to(p,'l',q.l?1:0);to(p,'wait',q.k==='wait'?1:0);to(p,'bad',q.k==='bad'?1:0);to(p,'run',!D.stop&&(q.k==='ok'||q.k==='warn')?1:0);if(q.l)p.lc=q.l});
 to(B,'on',D.box==='bad'||D.box===''?0:1);to(B,'bad',D.box==='bad'?1:0);to(B,'na',D.box==='na'?1:0);to(B,'l',D.boxl?1:0);if(D.boxl)B.lc=D.boxl;to(F,'find',D.find?1:0);to(F,'dns',D.find&&!D.stop&&D.ns.some(function(q){return q[1]!=='na'})?1:0);
 D.ns.forEach(function(q,i){to(N[i],'k',q[1]==='ok'||q[1]==='warn'?1:0);to(N[i],'bad',q[1]==='bad'?1:0);to(N[i],'w',q[1]==='warn'?1:0)});to(M,'k',D.m==='ok'?1:0);to(M,'bad',D.m==='bad'?1:0);
 var red=!D.stop&&(D.box==='bad'||!D.find||D.rx.concat(D.tx).some(function(q){return q.k==='bad'}));document.body.classList.toggle('red',red);document.body.classList.toggle('still',!!D.stop)}
// ---- 一条光线在 x 的高度
function seg(x,a,b,p){return ez((x-X[a]-p)/(X[b]-X[a]-2*p))}
var gap=1;
function yOf(s,x,t){
 var wv=8*Math.sin(x*.0042-t*.5+s.r*2.2)*(1-Math.exp(-Math.abs(x-X[2])/300)),c=CY,w=26,k;
 if(x<=X[2]){if(s.c>=0){var q=D.rx[s.c],p=P[s.c],mv=p.mv>0?ez(p.mv*1.5-s.d*.5):0,z=p.to!==undefined&&D.rx[p.to]?D.rx[p.to]:q,yn=mix(q.y,z.y,mv),wn=mix(q.thin?20:32,42,Math.max(p.got,mv))*gap;
   if(x<X[1]){k=seg(x,0,1,70);c=mix(CY,yn,k);w=mix(150,wn,k)}else{k=seg(x,1,2,95);c=mix(yn,CY,k);w=mix(wn,26,k)}}}
 else if(s.o>=0){var yo=D.tx[s.o].y;if(x<X[3]){k=seg(x,2,3,95);c=mix(CY,yo,k);w=mix(26,30,k)}else{k=seg(x,3,4,105);c=mix(yo,CY,k);w=mix(30,150,k)}}
 return c+w*Math.sin(s.th+x*.0052-t*.32)+wv}
var FC={};
function grad(rgb,a,L){var k=rgb+a+L;if(FC[k])return FC[k];var l=g.createLinearGradient(0,0,W,0);L.forEach(function(q){l.addColorStop(q[0],'rgba('+rgb+','+Math.min(1,a*q[1])+')')});return FC[k]=l}
var FULL=[[0,0],[.13,.7],[.31,1],[.55,1.25],[.76,1],[.88,.7],[1,0]],M0=(X[2]-70)/W,M1=(X[2]+70)/W,INN=[[0,0],[.13,.7],[.31,1],[M0,1.22],[M1,0],[1,0]],OUT=[[0,0],[M0,0],[M1,1.22],[.76,1],[.88,.7],[1,0]],HALT=[[0,0],[.13,.7],[.31,1],[.42,.5],[.5,0],[1,0]],STUB=[[0,0],[860/W,0],[M0,1.2],[M1,0],[1,0]],TAIL=[[0,0],[(X[2]+60)/W,0],[.7,1],[.85,1],[1,0]],HEAD=[[0,0],[.12,.8],[.31,1],[.45,.8],[.54,0],[1,0]];
function line(s,a,b,t){g.beginPath();g.moveTo(a,yOf(s,a,t));for(var x=a+20;x<=b;x+=20)g.lineTo(x,yOf(s,x,t));g.stroke()}
function arch(x){return x<230?mix(622,248,Math.sqrt(1-Math.pow(1-x/230,2))):x<1400?248:248+374*Math.pow((x-1400)/520,2.4)}
function cross(x,y,a){if(a<=.02)return;g.strokeStyle='rgba(255,122,108,'+a*.9+')';g.lineWidth=2.5;g.beginPath();g.arc(x,y,17,0,TAU);g.moveTo(x-6,y-6);g.lineTo(x+6,y+6);g.moveTo(x+6,y-6);g.lineTo(x-6,y+6);g.stroke()}
function scene(t){
 var br=.86+.14*Math.sin(t*1.25),dots=[],o1=[1,.33,.27],o2=[1,.68,.28],box=B.on*(1-B.na);
 function wide(x,y,r,c,a){if(a>.004)dots.push([1,x,y,r,c[0],c[1],c[2],a])}
 gap=D.rx.length>1?Math.min(1,(D.rx[1].y-D.rx[0].y)/148):1;
 var n1=Math.pow(Math.max(1,P.reduce(function(a,p){return a+p.bad},0)),.85),n2=Math.pow(Math.max(1,Q.reduce(function(a,p){return a+p.bad},0)),.85);
 wide(X[2],CY,300,[.42,.56,.85],(.15+.02*Math.sin(t*.7))*box);
 D.rx.forEach(function(q,i){wide(X[1],q.y,520,o1,.24*P[i].bad*br/n1);wide(X[1],q.y,320,P[i].lc==='bad'?o1:o2,.15*P[i].l*br)});
 D.tx.forEach(function(q,i){wide(X[3],q.y,480,o1,.24*Q[i].bad*br/n2);wide(X[3],q.y,340,Q[i].lc==='bad'?o1:o2,.15*Q[i].l*br)});
 wide(X[2],CY,520,o1,.27*B.bad*br);wide(X[2],CY,340,B.lc==='bad'?o1:o2,.17*B.l*br);
 function cr(x,y,a){a=ez(a*1.8-.8);if(a>.004)dots.push([3,x,y,20,1,.48,.42,a])}
 var pts=D.ns.map(function(q,i){return[q[0],248,N[i]]});if(D.m)pts.push([1740,228,M]);
 pts.forEach(function(q,i){var z=q[2],n=cl(1-z.k-z.bad),c=z.w||0;dots.push([0,q[0],q[1],60,1,.94-.22*c,.82-.44*c,(.86+.1*Math.sin(t*.8+i*1.7))*z.k]);if(n>.004)dots.push([2,q[0],q[1],10,.58,.63,.7,n]);wide(q[0],q[1],120,o1,.4*z.bad*br);cr(q[0],q[1],z.bad)});
 D.rx.forEach(function(q,i){cr(X[1],q.y+8,P[i].bad)});D.tx.forEach(function(q,i){cr(X[3],q.y+8,Q[i].bad)});cr(X[2],CY,B.bad);
 return{box:box,dns:D.ns.length?.25+.75*F.find:0,dnsrun:F.dns,dots:dots,
  inn:D.rx.map(function(q,i){var p=P[i],z=p.to!==undefined&&D.rx[p.to]?D.rx[p.to]:q;return{y:q.y,w:(q.thin?mix(22,42,ez(p.got)):32)*gap,mv:p.mv,ty:z.y,tw:42*gap,live:p.on*(.25+.75*F.find),run:p.run,na:p.na,tint:p.l,bad:p.lc==='warn'?0:1}}),
  out:D.tx.map(function(q,i){var p=Q[i];return{y:q.y,w:31*Math.min(1,D.tx.length>1?(D.tx[1].y-D.tx[0].y)/150:1),live:p.on,run:p.run,na:p.na,tint:p.l,bad:p.lc==='warn'?0:1}})}}
function draw(t,keep){
 if(gpu){if(D)gpu.draw(t,scene(t),keep);return}
 g.setTransform(cv.width/W,0,0,cv.height/H,0,0);g.clearRect(0,0,W,H);if(!D)return;
 var br=.85+.15*Math.sin(t*1.7),box=B.on*(1-.5*B.na),go=!D.stop;gap=D.rx.length>1?Math.min(1,(D.rx[1].y-D.rx[0].y)/148):1;
 spot('bl',960,CY,900,.16);
 D.rx.forEach(function(q,i){spot('rd',X[1],q.y,430,.34*P[i].bad*br);spot(P[i].lc==='bad'?'rd':'am',X[1],q.y,240,.32*P[i].l*br)});
 D.tx.forEach(function(q,i){spot('rd',X[3],q.y,380,.34*Q[i].bad*br);spot(Q[i].lc==='bad'?'rd':'am',X[3],q.y,260,(Q[i].lc==='bad'?.45:.25)*Q[i].l*br)});
 spot('rd',X[2],CY,430,.4*B.bad*br);spot(B.lc==='bad'?'rd':'am',X[2],CY,260,.35*B.l*br);
 g.globalCompositeOperation='lighter';
 // DNS：两头都要先问它
 if(D.ns.length){g.globalAlpha=.25+.75*F.find;g.lineWidth=1.6;g.strokeStyle=grad(BL,.5,FULL);g.beginPath();for(var x=0;x<=W;x+=12)x?g.lineTo(x,arch(x)):g.moveTo(x,arch(x));g.stroke();g.globalAlpha=1;
  if(go&&F.find>.5&&D.ns.some(function(q){return q[1]!=='na'}))for(var j=0;j<4;j++){var h=((t/14+j/4)%1)*(W+300);for(var q=0;q<14;q++){var a=h-q*13,b=a-13;if(b<0||a>W)continue;g.strokeStyle='rgba('+IV+','+.8*(1-q/14)*cl(b/200)*cl((W-a)/200)+')';g.beginPath();g.moveTo(a,arch(a));g.lineTo(b,arch(b));g.stroke()}}}
 var bright=Math.pow(1/keep,.55);
 if(D.rx.length||D.tx.length)str.forEach(function(s){if(s.key>keep)return;
  var p=s.c>=0?P[s.c]:{on:0,na:0,l:0},q=s.o>=0?Q[s.o]:{on:0,na:0,l:0},rgb=s.warm?WM:BL,al=s.warm?.5:.36,inn=p.on*(.25+.75*F.find);g.lineWidth=(s.warm?1.5:1.25)*(keep<1?1.25:1);
  function ln(L,a,b,o,c,aa){o*=c?1:bright;if(o<=.01)return;g.globalAlpha=Math.min(1,o);g.strokeStyle=grad(c||rgb,aa||al,L);line(s,a,b,t)}
  if(s.c>=0){ln(INN,0,X[2]+80,inn*box);ln(HALT,0,X[2],inn*(1-box)*B.bad);
   ln(STUB,860,X[2]+80,(1-p.on)*box*(1-B.na));
   if(p.l>.01)ln(HEAD,0,1040,p.l*(.6+.3*br),p.lc==='bad'?RD:AM,p.lc==='bad'?.5:.32);
   if(p.na>.01&&s.w<.3){g.setLineDash([3,11]);g.globalAlpha=p.na*.6;g.strokeStyle=grad(GY,.55,FULL);line(s,0,X[2]-80,0);g.setLineDash([])}}
  if(s.o>=0){ln(OUT,X[2]-80,W,q.on*box);ln(OUT,X[2]-80,W,.14*(1-box)*q.on);
   if(q.l>.01)ln(TAIL,X[2]+60,W,q.l*(.75+.25*br)*box,q.lc==='bad'?RD:AM,q.lc==='bad'?.55:.35);
   if(q.na>.01&&s.w<.3){g.setLineDash([3,11]);g.globalAlpha=q.na*.6;g.strokeStyle=grad(GY,.55,FULL);line(s,X[2]+80,W,0);g.setLineDash([])}}
  g.globalAlpha=1});
 // 会走的光：只有那一段刚刚查过、是通的才有
 if(go)str.forEach(function(s,i){if(i%2||s.key>keep)return;var p=s.c>=0?D.rx[s.c]:null,q=s.o>=0?D.tx[s.o]:null,h=((t*s.v/9+s.r)%1)*(W+500)-60,L=230,n=12;
  var a1=p&&D.find&&(p.k==='ok'||p.k==='warn'||p.to>=0&&P[s.c].mv>.9),a2=q&&D.box!=='bad'&&(q.k==='ok'||q.k==='warn'),lo=a1?0:X[2]-40,hi=a2?W:X[2],end=D.box==='bad'?760:hi;if(hi<=lo)return;
  function ed(x){return cl((x-lo)/260)*cl((end-x)/(end<W?120:260))}
  for(var k=0;k<n;k++){var a=h-k*L/n,b=a-L/n;if(b<lo||a>end)continue;g.lineWidth=2.6*(1-k/n)+.6;g.strokeStyle='rgba('+(s.warm?WM:IV)+','+.85*Math.pow(1-k/n,1.6)*ed(b)+')';g.beginPath();g.moveTo(a,yOf(s,a,t));g.lineTo(b,yOf(s,b,t));g.stroke()}
  if(h>lo&&h<end)spot('iv',h,yOf(s,h,t),15,.75*ed(h))});
 spot('iv',X[2],CY,170,(.3+.04*Math.sin(t*.8))*box*(D.rx.length?1:0));
 var pts=D.ns.map(function(q,i){return[q[0],248,N[i]]});if(D.m)pts.push([1740,228,M]);
 pts.forEach(function(q,i){spot(q[2].w>.5?'am':'iv',q[0],q[1],38,(.85+.12*Math.sin(t*.9+i*1.7))*q[2].k);spot('rd',q[0],q[1],70,.8*q[2].bad*br)});
 g.globalCompositeOperation='source-over';
 pts.forEach(function(q){var k=q[2].k,n=1-k-q[2].bad;g.fillStyle='rgba('+(q[2].w>.5?AM:IV)+','+k+')';g.beginPath();g.arc(q[0],q[1],5.5,0,TAU);g.fill();
  if(q[2].bad>.02||n>.02){g.fillStyle='#0a1526';g.beginPath();g.arc(q[0],q[1],q[2].bad>.02?17:7,0,TAU);g.fill()}
  if(n>.02){g.strokeStyle='rgba('+GY+','+cl(n)+')';g.lineWidth=2;g.beginPath();g.arc(q[0],q[1],7,0,TAU);g.stroke()}cross(q[0],q[1],q[2].bad)});
 D.rx.forEach(function(q,i){cross(X[1],q.y+8,ez(P[i].bad*2-1))});D.tx.forEach(function(q,i){cross(X[3],q.y+8,ez(Q[i].bad*2-1))});cross(X[2],CY,ez(B.bad*2-1))}
// ---- 太长的标题先缩小，再折成两行，不切字
function fit(){var h=live.querySelector('.ft h1');if(!h||h.dataset.f===h.textContent+innerWidth)return;h.classList.remove('w');h.style.fontSize='';if(innerWidth>820&&h.scrollWidth>h.clientWidth+1)h.classList.add('w');h.dataset.f=h.textContent+innerWidth}
// ---- 自己量速度：慢就先降画质，再减光线，最后减次数。不会自己升回去，画面才不会一直变
var GV=[[1,1,0],[.8,.75,0],[.66,.5,0]],CV=[[1,1,32],[.75,1,32],[.75,.66,32],[.5,.5,32],[.5,.34,80]],LV=gpu?GV:CV,lv=0,ema=0,cnt=0,T0=performance.now(),last=0,clock=0,dark=0;
function size(){var r=cv.getBoundingClientRect();if(!r.width)return;var w=Math.round(Math.min(r.width*(devicePixelRatio||1),2560)*LV[lv][0]);if(Math.abs(cv.width-w)>1||!cv.dataset.on){cv.width=w;cv.height=Math.round(w*9/16);FC={};cv.dataset.on='1';dark=1}}
function frame(n){requestAnimationFrame(frame);var d=n-last;if(d<LV[lv][2]-3)return;last=n;
 if(document.body.classList.contains('lost')||innerWidth<=820)return;
 if(!D){if(!read())return}
 if(d>1000){ema=0;cnt=0;d=33}else{ema=ema?ema*.95+d*.05:d;cnt++;if(cnt>90&&ema>(gpu?40:LV[lv][2]+22)&&lv<LV.length-1){lv++;ema=0;cnt=0;size();cv.dataset.lv=lv}else if(gpu&&cnt>90&&ema>62&&lv===LV.length-1){plain();return}}
 if(calm.matches){if(read()||dark){step(1e9);dark=0;draw(20,LV[lv][1])}return}
 if(D.stop){step(d/1000);draw(clock,LV[lv][1]);return}
 clock+=d/1000;step(Math.min(d,200)/1000);draw(clock,LV[lv][1])}
addEventListener('resize',function(){lv=0;cnt=0;ema=0;size();fit()});setInterval(function(){read();fit();size()},400);
read();size();fit();if(document.fonts&&document.fonts.ready)document.fonts.ready.then(fit);
window.blRiver=function(t){read();step(1e9);clock=t;draw(t,LV[lv][1])};setTimeout(function(){location.reload()},21600000);requestAnimationFrame(frame)})();"""
