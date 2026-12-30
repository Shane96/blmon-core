#!/usr/bin/env python3
"""
blroot.py - v4.4 的判断逻辑：全部是本机的固定规则和统计，不用外部服务，不改状态、不发信、不连网。

  fold()      把同一个原因引起的几个问题归成一项：原因、证据、影响、下一步
  habit()     这个对象最近 30 天出过几次同类问题、通常多久恢复
  normal()    每项检查平常的响应时间（最近 7 天），和现在明显不同的

归类宁缺毋滥：证据不够就各列各的。归了类的写明 “Likely one cause”，原来的每一项都留在证据里。
"""

import re
import statistics
import time

import blmon

TOGETHER = 600                  # 秒：先后差这么多以内算“同时”
DOWN = re.compile(r"no longer reachable|unreachable|not answering|no response|timed out|connection refused|connect", re.I)


def plain(text):
    """程序里的错误名换成看得懂的词"""
    t = re.sub(r"\b(?:TimeoutError|socket\.timeout|LifetimeTimeout|NoNameservers|Timeout)\b(?:: (?:timed out|\[Errno \d+\] [A-Za-z ]+))?", "no answer", text or "")
    t = re.sub(r"\bConnectionRefusedError\b(?:: \[Errno \d+\] Connection refused)?", "refused", t)
    t = re.sub(r"\bConnectionResetError\b(?:: \[Errno \d+\] Connection reset by peer)?", "connection cut", t)
    return re.sub(r"\b(?:OSError|gaierror)\b(?:: \[Errno -?\d+\] ([A-Za-z ]+))?", lambda m: (m.group(1) or "no connection").lower(), t)


def _proof(text):
    """→ (说明, 从外面看到什么)"""
    a, _, b = re.sub(r"\. (Confirmed from outside|From outside also|No view from outside)", r"\n\1", text, count=1).partition("\n")
    return a, b


def _seen_down(state, i):
    """这一件，从外面看也是坏的"""
    import blpath
    return i["text"].lower().find("; confirmed from outside") >= 0 or _proof(i["text"])[1].startswith("Confirmed") or any(
        v.get("st") == "down" and time.time() - v.get("t", 0) < blpath.VALID for k, v in (state.get("outside") or {}).items() if k.split("|")[1] == i["who"])


def _name(cfg, who):
    return cfg.label(who) if who in cfg.by_ip else who.lstrip("@")


def _join(L, n=4):
    L = list(dict.fromkeys(L))
    return ", ".join(L[:n]) + (f" and {len(L) - n} more" if len(L) > n else "")


def _net(ip):
    return ip.rsplit(".", 1)[0] if ip.count(".") == 3 else ip


def _cause(parts, key, who, name, cat, text, why, hint, sure="likely"):
    tags = [p.get("tag", "") for p in parts]
    return {"key": key, "who": who, "name": name, "cat": cat, "text": text, "why": why, "hint": hint, "sure": sure, "zone": None,
            "level": "bad" if any(p["level"] == "bad" for p in parts) else "warn", "rank": min(p["rank"] for p in parts), "since": min(p["since"] for p in parts),
            "tag": "new" if all(t == "new" for t in tags) else ("worse" if any(t in ("worse", "new") for t in tags) else ""),
            "parts": [{"who": p["who"], "name": p["name"], "cat": p["cat"], "text": plain(p["text"]), "key": p["key"]} for p in parts]}


def _burst(items, gap=TOGETHER):
    """按开始时间切成“同时发生”的几批"""
    out = []
    for i in sorted(items, key=lambda i: i["since"]):
        if out and i["since"] - out[-1][-1]["since"] <= gap:
            out[-1].append(i)
        else:
            out.append([i])
    return out


def _attack(cfg, items):
    """看起来像被攻击时，name server 的其他告警多半是同一件事"""
    a = next((i for i in items if i["cat"] == "Possible DNS attack"), None)
    if a:
        L = [i for i in items if i["cat"] in ("NS/SOA", "DNS", "Public DNS", "DNS from abroad") and i["since"] > a["since"] - 1800]
        if L:
            yield _cause([a] + L, a["key"] + "|root", a["who"], a["name"], a["cat"], a["text"], "If the name servers go down, web and mail for all domains on them stop.", a["hint"])


def _ns_dead(cfg, items, state=None):
    """一台 name server 不应答：区域检查、端口检查、几个区域一起报"""
    by = {}
    for i in items:
        m = re.match(r"(\S+) \(([0-9a-fA-F.:]+)\) (?:no response|timeout|refused|unreachable)", i["text"]) if i["cat"] == "NS/SOA" else None
        if m:
            by.setdefault(m.group(2), []).append((m.group(1), i))
        elif i["cat"] == "DNS" and i["who"] in cfg.by_ip and DOWN.search(i["text"]):
            by.setdefault(i["who"], []).append(("", i))
    for ip, L in by.items():
        zones = [i["who"] for _, i in L if i["cat"] == "NS/SOA"]
        parts = [i for _, i in L]
        if len(parts) < 2 or not zones:
            continue
        ns = next(n for n, _ in L if n)
        # 同一区域里还有别的 name server 在答吗
        bad = {z: sum(1 for j in items if j["who"] == z and j["cat"] == "NS/SOA" and "no response" in j["text"] and not j["text"].endswith("Ok now")) for z in zones}
        seen = (state or {}).get("authdns") or {}
        none = lambda v: "serials" in v and not v["serials"] and not any(i[0].startswith("path:") for i in v.get("issues") or ())      # noqa: E731  这一轮没有一台答得出来，不能说“别台还在答”
        alone = [z for z in zones if cfg.authdns_zones.get(z) and (len(cfg.authdns_zones[z]) <= bad[z] or none(seen.get(z) or {}))]
        left = min((len(cfg.authdns_zones[z]) - bad[z] for z in zones if cfg.authdns_zones.get(z)), default=1)
        port = next((plain(i["text"]) for _, i in L if i["cat"] == "DNS"), "")
        import blpath
        seen_out = any(_seen_down(state or {}, i) or not blpath.unsure(i["text"]) for i in parts)
        yield _cause(parts, f"root|ns|{ip}", ip, ns, "Name server down", f"{ns} is not answering" + (f" ({port})" if port else "") + f". It serves {_join(zones)}." + (" Confirmed from outside." if seen_out else " Not confirmed from outside."),
                     (f"{_join(alone)} may not resolve at all: no other name server is confirmed working." if alone else
                      f"{left} other name servers still answer, so the domains keep working. Some lookups are slower." if left > 1 else
                      "Only one other name server still answers. The domains keep working, but there is no spare."),
                     "Check that the server is up, then its DNS service, then the firewall for UDP and TCP 53. If it was retired, remove it from the zone's NS records.",
                     "confirmed" if port else "likely")


def together(C):
    """信里：几台 name server 都没有回答，写成一件，名字全部写出来"""
    L = [c for c in C if c["cat"] == "Name server down"]
    if len(L) < 2:
        return C
    names, zones = ", ".join(c["name"] for c in L), [p["who"] for c in L for p in c["parts"] if p["cat"] == "NS/SOA"]
    worst = next((c["why"] for c in L if "may not resolve at all" in c["why"]), L[0]["why"])
    if max(c["since"] for c in L) - min(c["since"] for c in L) >= 120:           # 先后坏的：每台的时间都写
        at = lambda t: time.strftime("%H:%M" if time.time() - t < 72000 else "%d %b %H:%M", time.localtime(t))          # noqa: E731
        said = ", ".join(f"{c['name']} (since {at(c['since'])})" for c in L)
    else:
        said = names
    one = dict(L[0], name=names, text=f"{said} are not answering. They serve {_join(zones)}." + (" Confirmed from outside." if all(" Confirmed from outside" in c["text"] for c in L) else " Not confirmed from outside for all of them." if any(" Confirmed from outside" in c["text"] for c in L) else " Not confirmed from outside."), why=worst, parts=[p for c in L for p in c["parts"]], since=min(c["since"] for c in L))
    return [one if c is L[0] else c for c in C if c is L[0] or c not in L]


def _blocked(cfg, items):
    """同一台服务器从外面都正常，只是监控机到不了：几个检查说的是同一条路"""
    import blpath
    by = {}
    for i in items:
        if blpath.MARK in i["text"]:
            m = re.search(r"\(([0-9.]{7,15})\)", i["text"])
            by.setdefault(i["who"] if i["who"] in cfg.by_ip or not m else m.group(1), []).append(i)
    for ip, L in by.items():
        if len(L) >= 2:
            m = re.match(r"(\S+) \([0-9.]+\)", next((i["text"] for i in L if i["text"].split(" ")[0].count(".")), ""))
            nm = m.group(1) if m else _name(cfg, ip)
            ports = sorted({int(p) for i in L for p in re.findall(r"\bport (\d+) (?:is up|cannot be checked)", i["text"])})       # 请 Network 开哪几个 port，要写得出来
            what = f"{nm} ({ip}){' port ' + ', '.join(map(str, ports)) if ports else ''}"
            old = next((i["text"] for i in L if blpath.BLIND in i["text"]), "")            # 有一项连外面也问不到：不能整台说“是好的”
            yield _cause(L, "root|blocked|" + ip, ip, nm, "Network path", f"{what} {old[old.index(blpath.BLIND):]}" if old else f"{what} is up: it answers from other countries, {blpath.MARK}. The path between them is blocked",
                         "Until the path is open or the outside check is back, we cannot see it if this server fails." if old else "No user impact seen. Until the path is open, we can only check this server from outside.", L[0]["hint"], "confirmed")


def _sig(cfg, state, items):
    """同一个 zone 的 DNSSEC 签名过期，和它下面的名字在公共 DNS 查不到，是同一件事"""
    out = []
    for s in [i for i in items if i["cat"] == "DNSSEC"]:
        ext = state.get("extdns") or {}
        L = [i for i in items if i["cat"] == "Public DNS" and ((ext.get(i["who"]) or {}).get("why") or {}).get("zone") == s["who"]
             and (ext[i["who"]]["why"].get("kind") in ("expired", "dnssec"))]
        if L:
            out.append(_cause([s] + L, "sig|" + s["who"], s["who"], s.get("name", ""), "DNSSEC", f"DNSSEC signatures of {s['who']} are not valid; public DNS refuses " + _join([i["who"] for i in L]),
                              s["text"][:1].upper() + s["text"][1:] + ".", s["hint"], "confirmed"))
    return out


def _path(cfg, state, items):
    """好几台不同的服务器同时连不上：多半是中间的网络，不是服务器都坏了"""
    conn = [i for i in items if i["who"] in cfg.by_ip and i["cat"] in ("SMTP", "Mail server", "DNS") and DOWN.search(i["text"])]
    watched = {ip for ip, n in (state.get("nodes") or {}).items() if n.get("ports")} | {ip for ip, c in (state.get("svc") or {}).items() if c}
    for b in _burst(conn):
        ips = {i["who"] for i in b}
        if len(ips) < 3 or len(ips) < .6 * len(watched):
            continue
        dead = {i["who"] for i in b if _seen_down(state, i)}
        mins = max(1, round((b[-1]["since"] - b[0]["since"]) / 60))
        say = lambda x: _join([_name(cfg, i) for i in sorted(x, key=blmon.ipkey)])            # noqa: E731
        yield _cause(b, "root|path|" + min(ips), "network path", f"{len(ips)} servers", "Network path",
                     f"{len(ips)} of {len(watched)} servers became unreachable from this server within {mins} minute{'s' * (mins > 1)}: {say(ips)}." + (f" Confirmed from outside: {'all' if dead == ips else say(dead)} down." if dead else ""),
                     "Servers seldom go down together, so look first for what they share: host, power, firewall or line." if dead else
                     "Servers seldom go down together. Internet from here is ok, so check firewall or route first. No view from outside now, so not known if customers are affected.",
                     "Treat as a real outage. Look at the same servers in Zabbix, then at what they share." if dead else
                     "Look at the same servers in Zabbix. If up there, ask Network team what changed at that time. If down there also, treat as a real outage.", "confirmed" if dead else "likely")


def _host(cfg, items):
    """同一台服务器几项检查同时失败"""
    by = {}
    for i in items:
        if i["who"] in cfg.by_ip and i["cat"] in ("SMTP", "Mail server", "DNS") and DOWN.search(i["text"]):
            by.setdefault(i["who"], []).append(i)
    for ip, L in by.items():
        for b in _burst(L):
            if len(b) >= 2:
                T = [_proof(plain(i["text"])) for i in b]
                seen = next((y for _, y in sorted(T, key=lambda x: not x[1].startswith("Confirmed")) if y), "")
                yield _cause(b, f"root|host|{ip}", ip, b[0]["name"], "Server not answering", f"{len(b)} checks failed together: {_join([x for x, _ in T], 3)}." + (f" {seen}." if seen else ""),
                             "Mail through this server is delayed or refused.", "Check in Zabbix that the server is up. If it is, look at the mail service and its firewall.")


def _list_range(cfg, state, items):
    """同一个黑名单一次列出一批地址：整段被列，或名单那边出问题"""
    by = {}
    for i in items:
        if i["cat"] == "Blacklist":
            for z, v in (state.get("dnsbl", {}).get(i["who"]) or {}).items():
                if z not in cfg.info_only:
                    by.setdefault(z, []).append(dict(i, since=v.get("since") or i["since"], _it=i))
    for z, L in sorted(by.items(), key=lambda x: -len(x[1])):
        for b in _burst(L, 6 * 3600):
            if len(b) < 3:
                continue
            nets, nm = {_net(i["who"]) for i in b}, cfg.dnsbls.get(z, z)
            only = [i["_it"] for i in b if len([x for x in state["dnsbl"][i["who"]] if x not in cfg.info_only]) == 1]
            if len(only) < 3:                 # 还在别的名单上的单独列，不藏进来
                continue
            rng = len(nets) == 1 and "." in next(iter(nets))
            yield _cause(only, f"root|list|{z}", nm, f"{len(only)} addresses", "Blacklist", f"{nm} listed {len(only)} addresses within a few hours: {_join([_name(cfg, i['who']) for i in only])}."
                         + (f" All are in {next(iter(nets))}.0/24, so the whole range was probably listed." if rng else ""),
                         "Receivers that use this list can reject mail from all of them.",
                         "Find out which address sent the spam and stop it first, then ask for the whole range to be removed in one request." if rng else
                         "Check the list's own site first: a fault on their side can list many addresses at once.")


def _ptr(cfg, items):
    L = [i for i in items if i["cat"] == "PTR"]
    for b in _burst(L, 2 * 3600):
        if len(b) >= 3:
            yield _cause(b, "root|ptr|" + b[0]["who"], "reverse DNS", f"{len(b)} addresses", "PTR", f"{len(b)} addresses lost their correct reverse name at about the same time: {_join([_name(cfg, i['who']) for i in b])}.",
                         "Many mail servers reject mail if PTR is missing or does not match.",
                         "Look for one change in the reverse zone (serial number, delegation, a failed transfer) before correcting single records.")


def fold(cfg, state, items):
    """→ 归类后的列表。一个问题只归一次；先判断网络，再判断单台"""
    items = [dict(i) for i in items]
    for rule in (lambda L: _blocked(cfg, L), lambda L: _path(cfg, state, L), lambda L: _attack(cfg, L), lambda L: _sig(cfg, state, L), lambda L: _ns_dead(cfg, L, state), lambda L: _host(cfg, L), lambda L: _list_range(cfg, state, L), lambda L: _ptr(cfg, L)):
        try:
            for c in list(rule(items)):
                keys = {p["key"] for p in c["parts"]}
                have = {i["key"] for i in items}
                if keys <= have:
                    items = [i for i in items if i["key"] not in keys] + [c]
        except Exception:  # noqa  判断出错不能影响报告和告警：照原样列出
            blmon.log.exception("Grouping by cause failed, listing the problems one by one")
    return items


# =========================================================================== 以前出过几次
def habit(cfg, it, now=None):
    """→ '3rd time in 30 days; earlier ones lasted about 12 min'，第一次就返回空"""
    import blreport
    now = now or time.time()
    who = it["who"]
    if who not in cfg.by_ip and who not in cfg.domains and who not in cfg.authdns_zones:
        return ""
    want = {"Blacklist": ("dnsbl",), "PTR": ("ptr",), "DNS": ("dns",), "SMTP": ("smtp",), "NS/SOA": ("authoritative DNS",), "Name server down": ("dns", "authoritative DNS"),
            "Public DNS": ("public DNS",), "Mail server": ("nodes",), "Server not answering": ("nodes", "smtp", "dns")}.get(it["cat"])
    if not want:
        return ""
    L = [i for i in blreport.incidents_between(cfg, now - 30 * 86400, now) if i.who.lstrip("@") == who and i.end and set(i.kinds) & set(want)]
    if not L:
        return ""
    n = len(L) + 1
    th = "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{th} time in 30 days; earlier ones lasted about {blreport.span(statistics.median(i.end - i.start for i in L))}"


# =========================================================================== 平常的样子
LABEL = {"nsq": "Name server", "ns": "Name servers of", "dns": "DNS on", "smtp": "SMTP on", "flow": "Test mail,"}


def label(cfg, key):
    k, _, who = key.partition(":")
    if k.startswith("mail"):
        return f"Port {k[4:]} on {_name(cfg, who)}"
    return f"{LABEL.get(k, k)} {_name(cfg, who)}"


def normal(cfg, now=None, st=None):
    """响应时间：最近 7 天的中位数和常见范围，对比最近一小时。→ [{key, name, now, usual, high, odd}]，不寻常的在前。
    样本不够（刚装好）不判断。只有持续一小时都明显偏慢才算，偶尔一次不算。
    st = 上次的结果。变慢期间标准冻结在变慢以前（blrules 规则 1）；变慢过的时间以后也不算进“平时”"""
    import blreport
    now, out, st = now or time.time(), [], st or {}
    was = {r["key"]: r for r in st.get("rows") or () if r["odd"] and r.get("high") is not None}
    skip, base0 = st.get("skip") or {}, st.get("from") or {}
    for (key,) in blreport.query(cfg, "SELECT DISTINCT key FROM samples WHERE t>?", (now - 6 * 3600,)):
        who = key.partition(":")[2]
        if re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+:[0-9a-fA-F:]*", who) and who not in cfg.by_ip:       # 已经不监控的
            continue
        o = was.get(key)
        base = [] if o else [m for t, m in blreport.query(cfg, "SELECT t, ms FROM samples WHERE key=? AND t>? AND t<? AND ms IS NOT NULL ORDER BY t DESC LIMIT 12000", (key, max(now - 14 * 86400, base0.get(key, 0)), now - 3600))
                             if not any(a <= t <= b for a, b in skip.get(key) or ())]
        rec = [r[0] for r in blreport.query(cfg, "SELECT ms FROM samples WHERE key=? AND t>=? AND ms IS NOT NULL", (key, now - 3600))]
        if len(rec) < 3:
            if o:                                  # 完全没有回答也不等于恢复
                out.append(o)
            continue
        cur = statistics.median(rec)
        x = {"key": key, "name": label(cfg, key), "now": cur, "usual": None, "high": None, "odd": False}
        if o:
            x.update(usual=o["usual"], high=o["high"], since=o.get("since") or now - 3600, odd=cur > o["high"])
        elif len(base) >= 100:
            m = statistics.median(base)
            mad = statistics.median(abs(b - m) for b in base)
            x.update(usual=m, high=m + max(6 * mad, m, 50))         # 至少慢一倍、至少多 50 毫秒
            x["odd"] = cur > x["high"]
            if x["odd"]:
                x["since"] = now - 3600
        out.append(x)
    have = {x["key"] for x in out}
    out += [o for k, o in was.items() if k not in have and now - (o.get("since") or now) < 60 * 86400 and (not re.fullmatch(r"[0-9.]+", k.partition(":")[2]) or k.partition(":")[2] in cfg.by_ip)]
    return sorted(out, key=lambda x: (not x["odd"], x["key"]))


def ms(v):
    return "–" if v is None else (f"{v / 1000:.1f} s" if v >= 1000 else f"{v:.0f} ms")


def odd_text(x):
    return f"{x['name']}: {ms(x['now'])} for the last hour, usually {ms(x['usual'])}"
