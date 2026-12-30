#!/usr/bin/env python3
"""
blcause.py - 找原因（v4.9），照老手查故障的做法：

  1. 出事时先把说得通的原因全部列出来
  2. 从最像的开始；两个差不多时，先查花时间少的
  3. 每个原因都问“如果是它，应该会看到什么”。看到的刚好相反，就划掉，并写下为什么
  4. 不死守第一个答案：每一轮都从头再算一次；最像的那个 15 分钟都没有直接证据，就让下一个排前面
  5. 有直接证据才写“找到”，不然老实列出还剩哪几个
  6. 这里以前最后查明的原因会让它下次排前一点，但有上下限
  7. 解决后自动写一行草稿，管理员确认或改正；下次同样的问题就拿出来（knowhow.json）。人确认的和系统猜的分开写
  8. 以前的做法只供参考，由今天的证据决定：写出这次哪里一样、哪里不一样；今天的证据不合就明说，不再提那个做法

警报不等这里的结果：警报照原来的时间发，原因之后每分钟更新在网页上。不改任何设定，不影响要不要告警。
"""
import copy
import json
import re
import time

import blmon
import blpath

LIMIT = 900             # 秒：最像的那个多久没有直接证据就先看下一个
CLOSE = 2.0             # 可能性相差不到这个倍数算“差不多”
LEARN, LOW, HIGH = 12, 1 / 3, 3.0       # 以前的结果：相当于 12 次的旧经验，最多把起点改成 3 倍或三分之一
KEEP = 400 * 86400
MAX_CASES = 24
SCHEMA = "CREATE TABLE IF NOT EXISTS causes(key TEXT, start REAL, t REAL, ended REAL, fam TEXT, who TEXT, name TEXT, found TEXT, data TEXT, PRIMARY KEY(key, start))"

# 原因：代号 → (名称, 起点, 自己动手查大约几秒, 去哪里看)
CAUSES = {
    "ns": {
        "stopped": ("Server or DNS service is down", .40, 60, "Open the server console and check the DNS service."),
        "path": ("Firewall or route from the monitoring server", .28, 20, "Ask Network to check UDP and TCP 53 from the monitoring server."),
        "network": ("The network of the name servers is down", .10, 20, "Ping the gateway of that network from outside."),
        "flood": ("Attack or overload", .08, 120, "Check the query rate on the server and ask Network about the scrubber."),
        "proto": ("Only UDP 53 is blocked", .08, 10, "Run dig with +tcp and without, and compare."),
        "line": ("Internet line of the monitoring server", .06, 5, "Check if other outside addresses answer from the monitoring server.")},
    "name": {
        "silent": ("The name servers of the domain do not answer", .26, 20, "Ask each name server directly with dig."),
        "sig": ("DNSSEC signature expired", .20, 10, "Compare the signature dates on each name server."),
        "key": ("DNSSEC key does not match the registrar", .10, 30, "Compare the DS record at the registry with the key on our server."),
        "lapsed": ("Domain registration expired", .14, 10, "Look the domain up in whois."),
        "missing": ("Record or zone was removed", .12, 20, "Look for the record in PowerDNS."),
        "resolver": ("Problem at the public resolver", .12, 10, "Ask a second public resolver."),
        "listed": ("Blacklisted", .06, 10, "Look the address up on the blacklist.")},
    "mail": {
        "service": ("Mail service stopped", .32, 30, "Check the SmarterMail service on the server."),
        "server": ("Server is down", .20, 30, "Open the server console."),
        "path": ("Firewall or route from the monitoring server", .20, 20, "Ask Network to check the port from the monitoring server."),
        "banned": ("The mail server blocks the monitoring address", .10, 20, "Look for the monitoring address in SmarterMail, IDS blocks."),
        "network": ("The network of the mail servers is down", .06, 20, "Ping the gateway of that network from outside."),
        "busy": ("Server is overloaded", .08, 60, "Check CPU, disk and the spool on the server."),
        "line": ("Internet line of the monitoring server", .04, 5, "Check if other outside addresses answer from the monitoring server.")},
    "listed": {
        "sender": ("An account or script sends spam", .60, 300, "Check the top senders in the SMTP log."),
        "range": ("The whole range is listed, not only this server", .20, 30, "Open the listing and read which range it covers."),
        "list": ("The blacklist itself is wrong", .10, 10, "Check an address that must never be listed.")},
}

# 看到的事 → {原因: 如果是它，这件事有多常见}。没写的用 "*"
SEEN = {
    "ns": {
        "outside_up": {"path": .97, "line": .97, "proto": .6, "flood": .25, "*": .02},
        "tcp_works": {"proto": .96, "flood": .45, "path": .06, "*": .02},
        "udp_works": {"flood": .4, "stopped": .06, "path": .04, "*": .03},
        "peers_ok": {"stopped": .92, "path": .75, "proto": .6, "flood": .25, "*": .03},
        "strained": {"flood": .92, "line": .3, "*": .05},
        "wrong": {"stopped": .55, "path": .05, "*": .02},
        "control": {"line": .02, "*": .98},
        "changed": {"path": .4, "proto": .4, "stopped": .3, "network": .25, "*": .08}},
    "name": {
        "expired": {"sig": .98, "key": .04, "*": .02},
        "unsigned_ok": {"sig": .95, "key": .95, "resolver": .2, "*": .03},
        "ns_answer": {"silent": .03, "lapsed": .8, "*": .95},
        "lapsed": {"lapsed": .96, "*": .02},
        "others_ok": {"resolver": .95, "silent": .1, "*": .05},
        "gone": {"missing": .9, "lapsed": .5, "*": .04},
        "resolves": {"listed": .99, "resolver": .3, "*": .05},
        "changed": {"missing": .5, "key": .4, "sig": .1, "*": .08}},
    "mail": {
        "outside_up": {"path": .95, "banned": .95, "line": .95, "busy": .3, "*": .03},
        "refused": {"service": .8, "banned": .3, "path": .12, "*": .04},
        "other_ports": {"service": .85, "path": .45, "busy": .5, "banned": .12, "*": .02},
        "rejects": {"banned": .8, "busy": .4, "*": .02},
        "peers_ok": {"network": .03, "line": .02, "*": .9},
        "slower": {"busy": .8, "*": .08},
        "control": {"line": .02, "*": .98},
        "changed": {"path": .4, "service": .35, "server": .25, "banned": .2, "*": .08}},
    "listed": {
        "neighbours": {"range": .9, "list": .4, "*": .06},
        "many": {"sender": .6, "range": .2, "*": .03},
        "list_sure": {"list": .03, "*": .95}},
}

# 要看到这些才可以写“找到”。没有列出来的原因最多写“很可能”：只是推论，不能当成事实说
PROOF = {
    "ns": {"stopped": {"outside_up": False}, "path": {"outside_up": True}, "proto": {"tcp_works": True, "udp_works": False}, "line": {"control": False}},
    "name": {"silent": {"ns_answer": False}, "sig": {"expired": True}, "lapsed": {"lapsed": True}, "missing": {"gone": True}, "resolver": {"others_ok": True}},
    "mail": {"service": {"refused": True, "outside_up": False}, "server": {"other_ports": False, "outside_up": False}, "path": {"outside_up": True}, "banned": {"rejects": True}, "line": {"control": False}},
    "listed": {},
}

# 看到的事 → (是, 不是)
WORDS = {
    "outside_up": ("It answers from other countries", "It does not answer from other countries either"),
    "tcp_works": ("It answers over TCP but not over UDP", "It does not answer over TCP either"),
    "udp_works": ("It answers some queries now", "It answered no query just now"),
    "peers_ok": ("Other servers in the same network answer from here", "Other servers in the same network do not answer either"),
    "strained": ("Two or more name servers are slow or losing queries", "The other name servers are not slow and lose no queries"),
    "wrong": ("The server answers, but refuses or has no such zone", ""),
    "control": ("Other addresses on the internet answer from here", "Other addresses on the internet do not answer from here"),
    "changed": ("A change was recorded shortly before", ""),
    "expired": ("The signature date on our name servers has passed", "The signature dates on our name servers are valid"),
    "unsigned_ok": ("Without the DNSSEC check the name resolves", "It fails without the DNSSEC check too"),
    "ns_answer": ("The name servers of the domain answer", "The name servers of the domain do not answer"),
    "lapsed": ("The registration date has passed", "The registration is still valid"),
    "others_ok": ("Resolvers elsewhere find the name", "Resolvers elsewhere fail too"),
    "gone": ("The answer is: this name does not exist", "The answer is an error, not: this name does not exist"),
    "resolves": ("", "The name does not resolve. A blacklisting only bounces mail"),
    "refused": ("The server refuses the connection, so the machine is on", "No reply at all, not a refusal"),
    "other_ports": ("Other ports on the same server answer", "No other port on the same server answers"),
    "rejects": ("The server answers and turns us away", ""),
    "slower": ("It was slower than usual before it failed", "It was not slower than usual before"),
    "neighbours": ("Other addresses next to it are on the same list", "No other address next to it is on the same list"),
    "many": ("It is on more than one blacklist", ""),
    "list_sure": ("The blacklist's own server confirms it, and its test address is clean", "A second source does not show the listing"),
}


# =========================================================================== 推理（只算，不碰网络）
def start_odds(fam, found=None):
    """起点。found = {原因: 以前查明的次数}"""
    base = {c: v[1] for c, v in CAUSES[fam].items()}
    n = sum((found or {}).get(c, 0) for c in base)
    if not n:
        return base
    s = sum(base.values())
    return {c: min(HIGH * p, max(LOW * p, (LEARN * p / s + (found or {}).get(c, 0)) / (LEARN + n))) for c, p in base.items()}


def solve(fam, facts, found=None, stale=""):
    """facts = {看到的事: True / False / None}，None 或没有 = 还不知道。stale = 等太久没有证据的原因。
    → {"rows": [{id, name, p, st: open / out, for, why, look}], "end": found / likely / open, "ask": 下一步}"""
    odds, table = start_odds(fam, found), SEEN[fam]
    use = [(f, bool(v), table[f]) for f, v in facts.items() if v is not None and f in table]
    like = lambda t, c, v: (t.get(c, t["*"]) if v else 1 - t.get(c, t["*"]))         # noqa: E731
    p = dict(odds)
    for f, v, t in use:
        for c in p:
            p[c] *= like(t, c, v)
    s = sum(p.values()) or 1
    p = {c: x / s for c, x in p.items()}
    best, rows = max(p, key=p.get), []
    for c, x in p.items():
        against, good = [], []
        for f, v, t in use:
            a, top = like(t, c, v), max(like(t, k, v) for k in p)
            rest = [like(t, k, v) for k in p if k != c]
            text = WORDS[f][0 if v else 1]
            if text and a <= .15 * top:
                against.append((a - sum(rest) / len(rest), text))          # 最能说明“不是它”的那一件排前面
            if text and a >= .5 and sum(rest) / len(rest) <= .5 * a:
                good.append((sum(rest) / len(rest) / a, text))
        out = c != best and x < .04 and bool(against)
        rows.append({"id": c, "name": CAUSES[fam][c][0], "p": round(x, 4), "st": "out" if out else "open", "look": CAUSES[fam][c][3], "s": CAUSES[fam][c][2],
                     "for": [t for _, t in sorted(good)][:3], "why": min(against)[1] if against else ""})
    left = [r for r in rows if r["st"] == "open"]
    rank = lambda r: r["p"] * (.5 if r["id"] == stale else 1)                          # noqa: E731
    left.sort(key=rank, reverse=True)
    if len(left) > 1 and rank(left[0]) < CLOSE * rank(left[1]) and left[1]["s"] < left[0]["s"]:
        left[0], left[1] = left[1], left[0]                                            # 差不多：先查快的
    rows = left + sorted((r for r in rows if r["st"] == "out"), key=lambda r: -r["p"])
    top = max(left, key=lambda r: r["p"])
    need = PROOF[fam].get(top["id"])
    sure = bool(need) and all(facts.get(f) is not None and bool(facts[f]) == v for f, v in need.items())
    end = "found" if top["p"] >= .9 and sure else "likely" if top["p"] >= .65 and top["for"] else "open"
    return {"rows": rows, "end": end, "top": top["id"], "known": len(use)}


def headline(d):
    """一句话的结论"""
    left = [r for r in d["rows"] if r["st"] == "open"]
    nm = {r["id"]: r["name"] for r in left}
    if d["end"] == "found":
        return "Found: " + nm[d["top"]]
    if d["end"] == "likely":
        return "Most likely: " + nm[d["top"]]
    return "Not settled: " + (left[0]["name"] if len(left) == 1 else f"{len(left)} causes left. Check first: " + left[0]["name"])


# =========================================================================== 收集看到的事
def _net(ip):
    return ip.rpartition(".")[0]


def cases(cfg, state, names=None):
    """现在有哪些问题要找原因 → [{key, fam, who, name, start, ...}]。只读 state"""
    out, names = {}, names or {}
    for z, v in (state.get("authdns") or {}).items():
        for i in v.get("issues") or ():
            m = re.match(r"(down|path|lame):(.*)@([0-9a-fA-F.:]+)$", i[0])
            if m:
                k = "ns|" + m.group(3)
                c = out.setdefault(k, {"key": k, "fam": "ns", "who": m.group(3), "name": m.group(2) or m.group(3), "start": v.get("since") or 0, "zones": [], "text": i[2], "kind": m.group(1)})
                c["zones"].append(z)
                c["start"] = min(c["start"], v.get("since") or 0) or c["start"]
    for d, x in (state.get("extdns") or {}).items():
        if x.get("status") == "bad":
            out["name|" + d] = {"key": "name|" + d, "fam": "name", "who": d, "name": d, "start": x.get("since") or 0, "text": x.get("detail") or "", "why": x.get("why") or {}}
    for ip, c in (state.get("svc") or {}).items():
        s = c.get("smtp") or {}
        if s.get("status") in ("down", "blocked"):
            out["mail|" + ip] = {"key": "mail|" + ip, "fam": "mail", "who": ip, "name": names.get(ip) or cfg.label(ip), "start": s.get("since") or 0, "text": s.get("detail") or "", "port": 25}
    for k, f in (state.get("find") or {}).items():
        m = re.match(r"node\|([^|]+)\|(\d+)\|down$", k)
        if m and "mail|" + m.group(1) not in out:
            ip, port = m.group(1), int(m.group(2))
            p = (((state.get("nodes") or {}).get(ip) or {}).get("ports") or {}).get(m.group(2)) or {}
            out["mail|" + ip] = {"key": "mail|" + ip, "fam": "mail", "who": ip, "name": names.get(ip) or cfg.label(ip), "start": f.get("since") or 0, "text": f"{f.get('text', '')} {p.get('detail', '')}", "port": port}
    for ip, L in (state.get("dnsbl") or {}).items():
        L = {z: x for z, x in L.items() if z not in cfg.info_only}
        if L:
            out["listed|" + ip] = {"key": "listed|" + ip, "fam": "listed", "who": ip, "name": names.get(ip) or cfg.label(ip), "start": min(x.get("since") or 0 for x in L.values()), "text": "", "lists": sorted(L)}
    order = {"name": 0, "ns": 1, "mail": 2, "listed": 3}
    return sorted(out.values(), key=lambda c: (order[c["fam"]], -c["start"]))[:MAX_CASES]


def _outside(state, start, now):
    got = [v.get("st") for k, v in (state.get("outside") or {}).items() if k.startswith(start) and now - v.get("t", 0) < blpath.VALID and v.get("st")]
    return None if not got else all(g == "up" for g in got)


def _port_up(p):
    return bool(p) and p.get("status") not in ("down", "error", "blocked", None)


def facts(cfg, state, c, now, watch=None, changed=False, ask=None):
    """c = 一个 case → {看到的事: True / False / None}。ask = 当场很快再问一次的函数（测试时可以换掉）"""
    F, ip = {}, c["who"]
    low = c["text"].lower()
    if changed:
        F["changed"] = True
    if c["fam"] == "ns":
        rows = {r["ip"]: r for r in (watch or {}).get("rows") or ()}
        F["outside_up"] = True if c["kind"] == "path" else _outside(state, f"dns|{ip}|", now)
        if watch:
            F["control"] = watch.get("kind") != "blind"
            others = [r for i, r in rows.items() if i != ip]
            if others:
                F["strained"] = sum(r["st"] == "strained" for r in rows.values()) >= 2
            near = [r["st"] in ("ok", "strained") for i, r in rows.items() if i != ip and _net(i) == _net(ip)]
            if near:
                F["peers_ok"] = any(near)
        if c["kind"] == "lame" or "refused" in low:
            F["wrong"] = True
        if ask and c["kind"] != "lame":
            udp, tcp = ask(ip, c["zones"][0])
            F["udp_works"] = udp
            F["tcp_works"] = tcp and not udp if tcp is not None and udp is not None else None
    elif c["fam"] == "name":
        w = c["why"]
        k, ns = w.get("kind"), w.get("ns") or []
        F["resolves"] = False
        if k:
            F["expired"] = k == "expired"
            F["unsigned_ok"] = k in ("expired", "dnssec")
        if ns:
            F["ns_answer"] = any(n.get("ok") for n in ns)
        elif k == "silent":
            F["ns_answer"] = False
        o = _outside(state, f"res|0|{ip}", now)
        F["others_ok"] = o
        if "nxdomain" in low or "servfail" in low:
            F["gone"] = "nxdomain" in low
        ex = next(((v.get("expiry") or {}).get("detail") for s, v in (state.get("mail") or {}).items() if s.startswith("@") and ("." + ip).endswith("." + s[1:]) and v.get("expiry")), None)
        m = re.search(r"\d{4}-\d\d-\d\d", ex or "")
        if m:
            F["lapsed"] = m.group(0) < time.strftime("%Y-%m-%d", time.localtime(now))
    elif c["fam"] == "mail":
        F["outside_up"] = True if blpath.MARK in c["text"] and blpath.BLIND not in c["text"] else _outside(state, f"tcp|{ip}|", now)
        F["rejects"] = bool(re.search(r"\b(421|45\d|5[05]\d)\b", low)) or "refuses the connection" in low
        F["refused"] = "refused" in low and not F["rejects"]
        nodes = state.get("nodes") or {}
        mine = {p: v for p, v in ((nodes.get(ip) or {}).get("ports") or {}).items() if int(p) != c["port"]}
        if mine and (nodes.get(ip) or {}).get("t", 0) > c["start"]:                    # 出事之后才查到的才算
            F["other_ports"] = any(_port_up(v) for v in mine.values())
        near = [i for i in set(nodes) | set(state.get("svc") or {}) if i != ip and _net(i) == _net(ip)]
        got = [any(_port_up(v) for v in ((nodes.get(i) or {}).get("ports") or {}).values()) or ((state.get("svc") or {}).get(i, {}).get("smtp") or {}).get("status") == "up" for i in near]
        if got:
            F["peers_ok"] = any(got)
        if watch:
            F["control"] = watch.get("kind") != "blind"
        odd = [r for r in (state.get("brain") or {}).get("learned") or () if isinstance(r, dict) and r.get("key") == "smtp:" + ip]
        if odd:
            F["slower"] = odd[0].get("state") in ("slower", "early")
    else:
        L, near = set(c["lists"]), [i for i in (state.get("dnsbl") or {}) if i != ip and _net(i) == _net(ip)]
        F["neighbours"] = sum(bool(L & set(state["dnsbl"][i])) for i in near) >= 2
        F["many"] = len(L) >= 2 or None
        pf = [v["text"].lower() for k, v in (state.get("proof") or {}).items() if k.startswith(ip + "|") and "ptr" not in k]
        if pf:
            F["list_sure"] = any(t.startswith("confirmed") for t in pf) or (False if any("says there is no problem" in t for t in pf) else None)
    return F


# =========================================================================== 每分钟一轮
def setup(run):
    run(SCHEMA)


def learned(run, fam, known=()):
    """{原因: 次数}。管理员确认过的以管理员写的为准"""
    out, said = {}, {(n["key"], round(n["start"])): n["cause"] for n in known}
    for key, start, f in run("SELECT key, start, found FROM causes WHERE fam=? AND ended IS NOT NULL", (fam,)):
        f = said.get((key, round(start)), f)
        if f in CAUSES[fam]:
            out[f] = out.get(f, 0) + 1
    return out


# =========================================================================== 经验：上次是怎样解决的
def notes_file(cfg):
    return blmon._side_path(cfg, "knowhow.json")


def notes(cfg):
    """→ [{key, start, fam, who, name, cause, fix, by, t, noc}]，新的在前。文件坏了当作没有"""
    try:
        with open(notes_file(cfg), encoding="utf-8") as f:
            L = json.load(f)
        good = [n for n in L if isinstance(n, dict) and n.get("fam") in CAUSES and n.get("cause") in dict(CAUSES[n["fam"]], other=1) and isinstance(n.get("start"), (int, float)) and
                isinstance(n.get("t"), (int, float)) and all(isinstance(n.get(k), str) for k in ("key", "who", "name", "fix", "by"))]
        return sorted(good, key=lambda n: -n["start"])
    except (OSError, ValueError, TypeError, KeyError):
        return []


def cause_name(fam, c):
    return CAUSES[fam][c][0] if c in CAUSES[fam] else "Another cause"


def recall(L, fam, who, cause=""):
    """同一个对象的优先；没有就用同类问题、同一个原因的 → 一条或 None"""
    same = [n for n in L if n["fam"] == fam and n["who"] == who]
    return next(iter([n for n in same if n["cause"] == cause] or same or [n for n in L if cause and n["fam"] == fam and n["cause"] == cause]), None)


FAMS = {"Public DNS": ("name",), "DNSSEC": ("name",), "NS/SOA": ("ns",), "DNS": ("ns",), "Name server down": ("ns",), "Network path": ("ns", "mail"), "SMTP": ("mail",), "Mail server": ("mail",), "Blacklist": ("listed",)}


def compare(n, d):
    """以前那次和现在比 → {fit: yes / no / open, same: [], diff: [], why}。no = 今天的证据已经排除那个原因"""
    was, now = n.get("facts") if isinstance(n.get("facts"), dict) else {}, (d or {}).get("facts") or {}
    both = [f for f in WORDS if f in was and f in now and f in SEEN[n["fam"]]]
    say = lambda f, v: WORDS[f][0 if v else 1]                                         # noqa: E731
    r = {"same": [t for f in both if bool(was[f]) == bool(now[f]) and f != "control" and (t := say(f, now[f]))],
         "diff": [say(f, now[f]) or f"Not this time: {say(f, was[f]).lower()}" for f in both if bool(was[f]) != bool(now[f])], "why": "", "fit": "open"}
    if d:
        row = next((x for x in d["rows"] if x["id"] == n["cause"]), None)
        if row and row["st"] == "out":
            r.update(fit="no", why=row["why"])
        elif row and d["top"] == n["cause"] and d["end"] != "open":
            r["fit"] = "yes"
    return r


def look_back(cfg, query, it, now, noc=False):
    """网页上的一个问题 → (以前那次, 比较) 或 None。noc：只给管理员勾过、而且今天的证据支持的"""
    n = recall_item([n for n in notes(cfg) if n.get("noc") or not noc], it)
    if not n:
        return None
    r = compare(n, next(iter(read(query, "key=? AND ended IS NULL AND t>?", (n["key"], now - 1800), 1)), None))
    return None if noc and r["fit"] != "yes" else (n, r)


def recall_item(L, it):
    """网页上的一个问题 → 以前的那一条"""
    who = [it["who"].lstrip("@")] + re.findall(r"\(([0-9]{1,3}(?:\.[0-9]{1,3}){3})\)", it.get("text") or "")
    return next((n for n in L if n["fam"] in FAMS.get(it["cat"], ()) and n["who"] in who), None)


def draft(d, changes=()):
    """系统写的草稿。只写看得到的：之前有没有记下改动、开了多久"""
    c = [x for x in changes if d["start"] <= x[0] <= (d["ended"] or 0) + 300 and x[2] != "this server"]
    return ("Cleared after: " + c[-1][1])[:200] if c else "Cleared, no change was recorded"


def cycle(cfg, run, state, now, watch=None, names=None, ask=None, change=None):
    """→ 这一轮算过几个。每一轮都从头算，之前的结论不会带进来，只记下什么时候变了"""
    live, n, said = cases(cfg, state, names), 0, notes(cfg)
    keys = {c["key"] for c in live}
    for key, start in run("SELECT key, start FROM causes WHERE ended IS NULL"):
        if key not in keys:
            run("UPDATE causes SET ended=? WHERE key=? AND start=?", (now, key, start))
    known = {}
    for c in live:
        try:
            old = run("SELECT start, data FROM causes WHERE key=? AND ended IS NULL ORDER BY start DESC LIMIT 1", (c["key"],))
            start = old[0][0] if old else (c["start"] or now)
            was = json.loads(old[0][1]) if old else {"log": [], "lead": ["", now]}
            fam = c["fam"]
            if fam not in known:
                known[fam] = learned(run, fam, said)
            F = facts(cfg, state, c, now, watch, bool(change and change(start)), ask)
            d = solve(fam, F, known[fam])
            lead = was["lead"] if was["lead"][0] == d["top"] else [d["top"], now]
            late = lead[0] if now - lead[1] >= LIMIT and d["end"] == "open" else ""
            if late:
                d = solve(fam, F, known[fam], stale=late)
            log = was["log"]
            before = dict(was.get("out") or {})
            gone = {r["id"]: r["why"] for r in d["rows"] if r["st"] == "out"}
            for r in d["rows"]:
                if r["st"] == "out" and r["id"] not in before:
                    log.append([round(now), "out", f"{r['name']}: ruled out. {r['why']}"])
                elif r["st"] == "open" and r["id"] in before:
                    log.append([round(now), "back", f"{r['name']}: possible again"])
            h = headline(d)
            if h != was.get("head"):
                log.append([round(now), d["end"], h])
            d.update(log=log[-40:], lead=lead, late=late, out=gone, head=h, facts={k: v for k, v in F.items() if v is not None}, zones=c.get("zones", [])[:20])
            run("INSERT OR REPLACE INTO causes VALUES(?,?,?,NULL,?,?,?,?,?)", (c["key"], start, now, fam, c["who"], c["name"], d["top"] if d["end"] == "found" else "", json.dumps(d)))
            n += 1
        except Exception:  # noqa  一个算不出来不影响其他的
            blmon.log.exception("Finding the cause of %s failed", c["key"])
    run("DELETE FROM causes WHERE ended IS NOT NULL AND ended<?", (now - KEEP,))
    return n


def ask_ns(ip, zone):
    """当场再问一次：(UDP 有没有回答, TCP 有没有回答)"""
    import blext
    udp = blmon.soa_query(ip, zone, 3, 1).get("status") == "ok"
    try:
        tcp = bool(blext.tcp_soa(ip, zone, 3))
    except Exception:  # noqa
        tcp = False
    return udp, tcp


def snapshot(state):
    """工作线程用的副本，只拿需要的几块"""
    return {k: copy.deepcopy(state.get(k)) for k in ("authdns", "extdns", "svc", "nodes", "dnsbl", "outside", "proof", "brain") if state.get(k)} | {
        "find": {k: dict(v) for k, v in (state.get("find") or {}).items() if k.startswith("node|")},
        "mail": {s: {"expiry": dict(v["expiry"])} for s, v in (state.get("mail") or {}).items() if isinstance(v, dict) and isinstance(v.get("expiry"), dict)}}


def read(run, where="1=1", a=(), n=40):
    out = []
    for key, start, t, ended, fam, who, name, found, data in run(f"SELECT key,start,t,ended,fam,who,name,found,data FROM causes WHERE {where} ORDER BY ended IS NOT NULL, start DESC LIMIT {int(n)}", a):
        try:
            out.append(dict(json.loads(data), key=key, start=start, t=t, ended=ended, fam=fam, who=who, name=name, found=found))
        except (ValueError, TypeError):
            continue
    return out
