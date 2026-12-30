#!/usr/bin/env python3
"""
blnoc.py - NOC 用的简单版（v4.8）：现在坏了什么、影响谁、现在做什么、交给谁。

  * 判断全部由系统做：同一个原因的归成一件事，按轻重排好，只用普通的字
  * 严重的问题一件都不藏，只是写得简单；技术细节留给管理员页
  * 警报信开头的那一段也用这一份，信和网页说的一样
  * “I'm handling this” 只记录谁在跟，绝不关掉警报；默认关着，[webui] handling = yes 才出现
"""
import copy
import fcntl
import json
import os
import re
import time

import blcause
import blext
import blmon
import blpath
import blreport
import blroot
import blrules

# 类别 → (标题, 客户会怎样)。{n} = 名称
PLAIN = {
    "Blacklist": ("{n} is on a spam blacklist", "Receivers that use this list can reject our mail."),
    "PTR": ("{n}: reverse DNS is wrong", "Receivers that check reverse DNS can reject our mail."),
    "SMTP": ("{n} is not accepting mail", "This server takes no new mail now."),
    "Mail server": ("{n}: mail service problem", "See the detail for what is affected."),
    "Server not answering": ("{n} is not responding", "This server takes no new mail now."),
    "Mail flow": ("Test mail late or missing: {n}", "Our test mail is affected. Customer mail not checked."),
    "Mail acceptance": ("{n} refuses mail for one of our domains", "Mail to that domain is returned to the sender."),
    "Delegation": ("{n}: name server setting is wrong at the registry", "No outage seen."),
    "MX": ("{n}: MX record problem", "Part of the mail to this domain has nowhere to go."),
    "NS/SOA": ("{n}: one DNS server has a problem", "No outage seen, other DNS servers still answer."),
    "Name server down": ("DNS server {n} is down", "No outage seen, other DNS servers still answer."),
    "DNS": ("DNS server {n}: problem", "This server does not answer correctly."),
    "Public DNS": ("{n} does not resolve on public DNS", "Website and mail for this domain are down for outside users."),
    "DNSSEC": ("{n}: DNSSEC signature needs attention", "No impact yet. Website and mail stop when it expires."),
    "Possible DNS attack": ("Our DNS servers may be under attack", "Part of the DNS queries are lost or slow now."),
    "DNS from abroad": ("Our DNS cannot be reached from {n}", "Lookups from there get no answer."),
    "Network path": ("Cannot reach {n}", "Could be network or server, still checking."),
    "Website certificate": ("{n}: certificate needs renewal", "No impact yet. Visitors get a security warning once it expires."),
    "Login page": ("{n}: login page is down", "Customers cannot sign in."),
    "Login page changed": ("{n}: login page has changed", "Not sure yet if planned update or hacked. Do not sign in until checked."),
    "registration expiry": ("{n}: domain needs renewal", "No impact yet. Website and mail stop once it expires."),
    "Domain blacklist": ("{n}: domain is on a spam blacklist", "Receivers that use this list can reject mail with this domain."),
    "DNS records": ("{n}: DNS records changed", "Ok if planned. Serious if not."),
    "Lookalike domain": ("Lookalike domain registered: {n}", "Could be used for phishing."),
    "Unused DNS record": ("Unused DNS record: {n}", "Someone else could take it over."),
    "Vulnerability": ("Security update needed", "A product we use has a known vulnerability."),
    "SNDS key": ("Microsoft SNDS key needs renewal", "No mail impact. The rating at Microsoft cannot be read until then."),
    "Microsoft": ("{n}: bad sender rating at Microsoft", "Outlook and Hotmail can put our mail in junk."),
}
# 注册局那边的几种情况：要讲得出哪里不一样 (说明里的字, 标题, 影响)
DELEG = (("not the same", "{n}: name server list not the same", "None seen in our DNS checks."),
         ("no longer in the registry", "{n}: domain not in the registry any more", "Nobody outside can reach this domain."),
         ("ours are not used", "{n}: registry points to other name servers", "Our DNS records for this domain are not used."),
         ("now lists other", "{n}: name servers changed at the registry", "Outside users now follow the new name servers."),
         ("old address", "{n}: registry has an old name server address", "Lookups sent to the old address do not reach us."),
         ("listed at the registry but", "{n}: one name server does not serve this domain", "None seen, the other name servers answer."),
         ("record, although", "{n}: name servers give different answers", "Users can get different records."))
MAILREC = ("{n}: mail DNS records need fixing", "Receivers can put mail from this domain in junk.")
BLOCKED = ("{n} is up, but the monitoring server cannot reach it", "No customer impact seen.")
UNSEEN = ("{n} cannot be checked now", "It was ok from outside at the last check.")          # 连外面也问不到：不能说它是好的
# 先处理哪一件：客户现在就受影响的排最前，声誉和到期类排后面
RANK = {c: n for n, L in enumerate((("Possible DNS attack", "Public DNS"), ("Network path", "Mail server", "SMTP", "Server not answering", "Login page"), ("DNSSEC", "Delegation", "Mail acceptance", "Name server down", "NS/SOA", "DNS", "MX", "Mail flow"), ("Login page changed", "DNS records", "Website certificate"), ("Blacklist", "Microsoft"))) for c in L}
OTHER = ("{n} needs a check", "Impact not known yet.")


SERVERS = ("Mail server", "SMTP", "Server not answering")


SICK = re.compile(r"\|(banner|ehlo|handshake|starttls|starttls_fail|clock|down)$")
TLS = re.compile(r"\bport (\d+): (?:starttls (?:handshake failed|rejected)|tls handshake failed|(tls \(starttls\) is no longer offered))", re.I)
PORTS = {"25": "This server takes no new mail now.", **dict.fromkeys(("465", "587"), "Users cannot send mail from their mail programs."), **dict.fromkeys(("143", "993", "110", "995"), "Users cannot read mail in their mail programs.")}
TAKES = re.compile(r"starttls|\btls\b|certificate|clock is|took \d+ ms|sign-in", re.I)          # 还收得到连线，只是有别的问题：寄信的人不会自己换去下一台


def alive(state):
    """port 25 确定是通、而且真的收信的服务器（外面连得到也算）。没有资料的不算；自己有严重问题的不能说它顶着"""
    up = {ip for ip, d in (state.get("svc") or {}).items() if (d.get("smtp") or {}).get("status") in ("up", "blocked")}
    for ip, r in (state.get("nodes") or {}).items():
        p = (r.get("ports") or {}).get("25") or {}
        (up.add if (p.get("status") not in ("closed", "error", None) or p.get("outside")) and not any(i[1] == "fail" and i[0] in blext.NO_TALK for i in p.get("issues") or ()) else up.discard)(ip)
    for k, f in (state.get("find") or {}).items():
        if f.get("level") == "bad" and (f.get("area") == "accept" or k.startswith(f"node|{f.get('who')}|25|") and SICK.search(k)):
            up.discard(f.get("who"))
    return up


def ns_view(state):
    """每个域名的 name server：几台有正确回答、一共几台 → {域名: (好的, 全部)}"""
    out = {}
    for z, v in (state.get("authdns") or {}).items():
        dead = [i for i in v.get("issues") or () if i[0].startswith(("down:", "lame:"))]
        bad = {i[0].partition(":")[2] for i in [i for i in dead if not i[2].endswith("Ok now")] or dead}          # 还在等它稳定、现在是好的那台：有别台真的坏着时不算
        ips = tuple(f"({x.rpartition('@')[2]})" for x in bad) + tuple(x.rpartition("@")[2] for x in bad)       # 时好时坏的那台，这次有回应也不算好
        good = sum(not s.endswith(ips) if ips else True for s in v.get("serials") or ()) + len({i[0] for i in v.get("issues") or () if i[0].startswith("path:")})
        if v.get("of"):                         # 照确认过的来数：这一轮刚好漏答一次、还没确认的，不能算坏
            good = max(good, v["of"] - len(bad))
        out[z] = (good, good + len(bad))
    return out


def look(cfg, state):
    """写说明之前先看这一刻的实际状态：谁还通、几台 name server 还有回答"""
    cfg.alive, cfg.ns_view = alive(state), ns_view(state)
    cfg.ns_ips = {z: {s.rpartition("(")[2].rstrip(")") for s in v.get("serials") or ()} | {i[0].rpartition("@")[2] for i in v.get("issues") or ()} for z, v in (state.get("authdns") or {}).items()}


def cover(cfg, who, text, impact):
    """[mail.roles]：这台坏了谁顶着 → (影响, 有没有人顶)。要确定顶的那台是好的才敢说"""
    role = (getattr(cfg, "roles", None) or {}).get(who)
    if not role:
        return impact, False
    if role.lower() == "internal":
        return "Internal system mail only. No customer impact.", True
    if TAKES.search(text or "") or not re.search(r"port 25\b|SMTP", text or "") and "not answer" not in (text or ""):
        return impact, False
    backs, _, how = (x.strip() for x in role.partition("|"))
    up = [ip for ip in blmon._csv(backs) if ip in (getattr(cfg, "alive", None) or ())]
    if up:
        t = cfg.by_ip.get(up[0])
        return f"{t.name if t and t.name else up[0]} has taken over. Mail still coming in{' ' + how if how else ''}.", True
    return "No confirmed backup server also. Customers may not receive mail.", False


def plain(cfg, who, cat, text, level, name="", hint=""):
    """一个问题 → {title, impact, urgent, spare}。认不得的类别也一定有内容"""
    n = name or who
    t = cfg.by_ip.get(who)
    if n == who:
        n = t.name if t and t.name else (getattr(cfg, "ext_names", None) or {}).get(who) or who
    if blpath.MARK in (text or ""):
        m = re.match(r"(\S+) \([0-9.]+\)", text)
        p, n = UNSEEN if blpath.BLIND in text else BLOCKED, m.group(1) if m else n
    elif cat.startswith("Cert "):
        p = PLAIN["Website certificate"]
    elif cat in ("SPF", "DMARC", "MTA-STS", "TLS-RPT", "DANE") or cat.startswith("DKIM"):
        p = MAILREC
    else:
        p = PLAIN.get(cat) or next((v for k, v in PLAIN.items() if k.lower() == cat.lower()), OTHER)
    title, impact = p
    low = (text or "").lower()
    spare = False
    tls = TLS.search(low) if cat in SERVERS else None
    if tls:
        q = tls.group(1)
        title = f"{{n}}: port {q} no longer offers TLS" if tls.group(2) else f"{{n}}: TLS fails on port {q}"
        impact = ("Mail programs cannot connect on this port." if q not in ("25", "587") else "Mail still comes in, but not encrypted. Senders that need TLS cannot deliver." if tls.group(2)
                  else "Senders that use TLS cannot deliver to this server. Mail can be late or returned.")
    elif cat in SERVERS and "starttls not offered" in low:
        q = re.search(r"\bport (\d+)", low)
        title, impact = "{n}: no TLS on port " + (q.group(1) if q else "25"), "Mail to this server is not encrypted on the way."
    elif cat in SERVERS and "certificate" in low:
        title, impact = "{n}: mail certificate needs renewal", "No impact yet. Mail programs show a warning once it expires."
        cat = "Website certificate"
        low = low.replace("expires", "")
        if "expired" in low or "not valid" in low or "invalid" in low:
            title, impact = "{n}: mail certificate is not valid", "Mail programs show a warning or refuse to connect."
    elif cat in SERVERS and level == "bad":
        q = re.search(r"\bport (\d+)", low)
        if cat == "Mail server" and q and not TAKES.search(low):
            impact = PORTS.get(q.group(1), impact)
        impact, spare = cover(cfg, who, text, impact)
    if cat == "Website certificate" or cat.startswith("Cert "):
        if "certificate needs" in title and ("expired" in low or "not valid" in low or "invalid" in low):
            title, impact = "{n}: certificate is not valid", "Visitors get a security warning now."
    if cat == "Public DNS" and "on and off" in low:
        title, impact = "{n}: public DNS lookups fail on and off", "Website and mail for this domain fail at times for outside users."
    if cat == "registration expiry" and "expired" in low:
        title, impact = "{n}: domain has expired", "The registry can switch it off any time."
    if cat == "DNSSEC" and "expired" in low:
        title, impact = "{n}: DNSSEC signature expired", "Users on public DNS that checks DNSSEC (Google, Cloudflare) cannot open the website or send mail there."
    elif cat == "DNSSEC":
        title = "{n}: DNSSEC signature missing" if "no dnssec signature" in low else "{n}: DNSSEC signature expires soon" if "expires" in low else "{n}: DNSSEC check fails" if level == "bad" else title
        if level == "bad" and "expires" not in low:
            impact = "Public DNS that checks DNSSEC refuses this domain."
    if cat == "DNS" and re.match(r"udp .+ / tcp ", low):                  # 完全没有回应，跟“回答不对”是两回事
        left = [good for z, (good, _) in (getattr(cfg, "ns_view", None) or {}).items() if who in (getattr(cfg, "ns_ips", None) or {}).get(z, ())]       # 只看它自己服务的域名
        title, impact = "DNS server {n} does not answer", "No outage seen, other DNS servers still answer." if left and min(left) else "Lookups sent to this server fail."
    if cat == "Network path" and "confirmed from outside" in low:
        title, impact = "{n} are down", "Customers also cannot reach them."
    if cat == "Name server down" and " are not answering" in low:
        title = "DNS servers {n} are down"
    if cat == "Name server down" and "may not resolve at all" in low:
        impact = "No other DNS server is confirmed working. Website and mail for these domains can go down."
    if cat == "Delegation":
        for k, a, b in DELEG:
            if k in low:
                title, impact = a, b
                break
    if cat == "Mail acceptance" and "try again later" in low:
        title, impact = "{n} is putting off all new mail", "Mail to this server is delayed. Senders will retry."
    if cat in SERVERS and "on and off" in low and level == "bad":
        title = "{n}: mail service fails on and off"
        impact = impact if spare else "Part of the connections fail. Mail can be slow or delayed."
    # 我们连不到，外面也没有证实：照样是警报，但不能写成“它停了”
    if level == "bad" and cat in SERVERS + ("DNS", "Name server down") and blpath.MARK not in (text or "") and blroot.DOWN.search(blroot.plain(text or "") + " " + (text or "")) and not TLS.search(low) and blpath.unsure(text):
        port = re.search(r"\bport (\d+)", low)
        title = f"DNS servers {{n}}: no answer" if cat == "Name server down" and " are not answering" in low else "DNS server {n}: no answer" if cat in ("DNS", "Name server down") else "{n}: no answer" + (f" on port {port.group(1)}" if port and cat != "Server not answering" else "")
        if not spare:
            impact = "Not confirmed from outside. If it is really down: " + impact[:1].lower() + impact[1:]
        elif "Internal" not in impact:
            impact = "Not confirmed from outside. " + impact
    if cat == "MX" and level == "bad" and re.search(r"port 25 (?:no answer|refused)", low) and blpath.unsure(text):
        impact = "Other places can still reach it. No mail problem seen from outside." if "only the path from here" in low else "Not confirmed from outside. If it is really down: " + impact[:1].lower() + impact[1:]
    good, total = (getattr(cfg, "ns_view", None) or {}).get(who, (0, 0))
    if cat == "NS/SOA" and total > good and ("no response" in low or "not authoritatively" in low):       # 照实际数到的写
        if not good and "on and off" in low:
            title, impact = "{n}: all DNS servers fail on and off", "Part of the lookups for this domain fail."
        elif not good:
            title, impact = "{n}: no DNS server gives an answer", "The domain stops working: website and mail go down as saved answers run out."
        else:
            title = f"{{n}}: {total - good} of {total} DNS servers {'has' if total - good == 1 else 'have'} a problem"
            impact = f"No outage seen, the other {'one still answers' if good == 1 else f'{good} still answer'}."
    elif cat == "NS/SOA" and "serial" in low:
        title, impact = "{n}: DNS servers are out of sync", "Some users get old records until the servers are in sync."
    return {"title": plural(title.format(n=n)), "impact": impact, "urgent": level == "bad", "name": n, "spare": spare}


def plural(t):
    """4 domains does not → do not"""
    return re.sub(r"^(\d+ [a-z]+) (does|is|has)\b", lambda m: f"{m.group(1)} {dict(does='do', has='have').get(m.group(2), 'are')}", t)


def many(whos, n=0):
    """几个一起说：IP 叫 addresses，域名叫 domains"""
    n = n or len(whos)
    return f"{n} {'domains' if whos and not any(re.fullmatch(r'[0-9.:a-f]+', w) for w in whos) else 'addresses'}"


def weight(cat, text):
    """先看哪一件：签名已经过期 = 客户现在就受影响，和解析不到一样急"""
    return 0 if cat == "DNSSEC" and "expired" in (text or "") else RANK.get(cat, 5)


def plain_item(cfg, i):
    """归成一件事的：类别认得就用它，认不得就用里面最要紧的那一项来说"""
    q = i
    if i.get("parts") and i["cat"] not in PLAIN:
        q = min(i["parts"], key=lambda x: RANK.get(x["cat"], 5))
    return plain(cfg, q["who"], q["cat"], f"{i['text']} {i.get('why') or ''}".strip() if q is i and q["cat"] == "Name server down" else q["text"], i["level"], many(i.get("whos") or (), i["n"]).replace("addresses", "servers" if q["cat"] in SERVERS else "addresses") if i.get("n", 1) > 1 else i.get("name") if q is i else "")


def ticket(cfg, i, p, now=None):
    """可以直接复制的文字"""
    now = now or time.time()
    since = blreport.when(i["since"]) if i.get("since") else "just now"
    out = [f"[{('Urgent' if urgent(i, p) else 'Today') if p['urgent'] else 'Low'}] {p['title']}", "", f"Since: {since} (MYT)" if "MYT" not in since else f"Since: {since}", f"Affected: {i.get('name') or i['who']}" + (f" ({i['who']})" if i.get("name") and i["name"] != i["who"] else ""),
           f"What it means: {p['impact']}", f"Technical detail: {i['text']}"]
    if blpath.MARK in i["text"]:
        out.append("Request: " + blpath.request(i["text"], i["who"]))
    elif i.get("hint"):
        out.append(f"Suggested next step: {i['hint']}")
    out.append("Source: NOC Monitoring")
    return "\n".join(out)


# =========================================================================== 谁在跟
def _path(cfg):
    return blmon._side_path(cfg, "handling.json")


def handling_on(cfg):
    return bool(getattr(cfg, "handling", False))


def handling(cfg):
    """{key: {"name", "t", "by"}}。坏了、没有、没打开 = 没人在跟"""
    if not handling_on(cfg):
        return {}
    try:
        with open(_path(cfg), encoding="utf-8") as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if isinstance(v, dict) and v.get("name") and isinstance(v.get("t"), (int, float))}
    except (OSError, ValueError, AttributeError):
        return {}


def set_handling(cfg, key, name, by):
    """name 空 = 放手。加锁读-改-写"""
    path = _path(cfg)
    fd = os.open(path + ".lock", os.O_RDONLY | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        now = time.time()
        d = {k: v for k, v in handling(cfg).items() if now - v["t"] < 14 * 86400}
        if name:
            d[key] = {"name": name, "t": round(now), "by": by}
        else:
            d.pop(key, None)
        blmon._write_atomic(path, json.dumps(dict(sorted(d.items(), key=lambda x: -x[1]["t"])[:300]), ensure_ascii=False, indent=1))
    finally:
        os.close(fd)


def key_of(i):
    """归成一件事后 key 可能变，所以只看对象和类别"""
    return f"{i['who']}|{i['cat']}"[:200].lower()


def who_on(h, i):
    """只算这次故障：开始之前按的不算"""
    v = h.get(key_of(i))
    return v if v and v["t"] >= (i.get("since") or 0) - 60 else None


def clean_name(s):
    return re.sub(r"[^\w .'\-]", "", s or "").strip()[:40]


# =========================================================================== 警报信
# 一屏看完：什么坏了、影响谁、做什么、交给谁、一个按钮。没有表格、没有一大片红色；技术细节在按钮后面那一页，
# 信里只留一行，网页打不开（不在公司网络）时也能转给对的人
AGAIN = {"Blacklist": "{n} is off the spam blacklist", "PTR": "{n}: reverse DNS is correct again", "SMTP": "{n} is accepting mail again", "Mail server": "{n}: mail service is back",
         "Mail flow": "Test mail is back to normal: {n}", "NS/SOA": "{n}: DNS servers are back to normal", "DNS": "DNS server {n} is back to normal", "Public DNS": "{n} resolves on public DNS again",
         "Website certificate": "{n}: certificate is valid again", "Login page": "{n}: login page is back", "DNSSEC": "{n}: DNSSEC is valid again", "Delegation": "{n}: name servers match the registry again", "Mail acceptance": "{n} accepts mail for all our domains again", "Possible DNS attack": "Our DNS servers are back to normal"}
KEEP = ("Blacklist", "PTR", "Domain blacklist", "NS/SOA", "Public DNS", "DNS", "Name server down", "Possible DNS attack", "DNS records", "Microsoft", "Login page changed", "Lookalike domain")       # 就算不急也一定寄信


NOT_ATTACK = "No attack found after checking again. "
FALSE = "False alert: "


def quiet(rows):
    """只有不急的事（证书快到期这类）→ 不另外寄信，写进早晚的报告。只是监控这边连不到、外面确定是好的，也算不急"""
    return bool(rows) and all(r["kind"] == "warn" and r["check"] not in KEEP or r["kind"] == "warn" and blpath.MARK in r["detail"] for r in rows)


def _done(cfg, r):
    n, cat = r["name"] or r["who"], r["check"]
    if r.get("back"):
        return f"DNS server {r['back'][0]} is back to normal" if len(r["back"]) == 1 else f"DNS servers {', '.join(r['back'])} are back to normal"
    if r.get("half"):
        p = re.search(r"\bport (\d+)", r["detail"])
        q = list(dict.fromkeys(x for t in r["half"] if "no longer reachable" in t for x in re.findall(r"\bport (\d+)", t)))
        if p and q and p.group(1) not in q and "no longer reachable" in r["detail"]:
            return f"{n}: port {p.group(1)} is back, port {', '.join(q[:4])} still down"
        if p and not q and "no longer reachable" in r["detail"] and all("certificate" in t.lower() for t in r["half"]):
            return f"{n}: port {p.group(1)} is back, mail certificate still not ok"
        return f"{n}: one problem is solved, not all"
    if NOT_ATTACK in r["detail"]:
        return "False alarm, closed: our DNS servers were not under attack"
    if FALSE in r["detail"] and cat == "MX":
        return f"{n.lstrip('@')}: false alert closed, the mail server port was never open from here"
    if FALSE in r["detail"]:
        return f"{n}: false alert closed, the mail certificate was not the problem"
    if r.get("far"):
        L = [x.partition(".")[0] for x in r["far"]]
        return f"{n}: {_words(L)} {'is' if len(L) == 1 else 'are'} up, seen from outside only"
    if r.get("eased") and cat not in SERVERS:
        return f"{n}: DNS works again"
    if cat in SERVERS and TLS.search(r["detail"]):
        return f"{n}: TLS on port {TLS.search(r['detail']).group(1)} works again"
    if cat in SERVERS and "certificate" in r["detail"].lower():
        return f"{n}: mail certificate is ok again"
    if cat in SERVERS and "clock is" in r["detail"]:
        return f"{n}: server clock is correct again"
    t = AGAIN.get(cat) or ("{n}: certificate is valid again" if cat.startswith("Cert ") else "{n}: " + cat + " is normal again")
    return t.format(n=n.lstrip("@"))


def _short(s, n=170):
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[:n].rsplit(" ", 1)[0].rstrip(",;:") + " ..."


def still_open(cfg, state, rows, bad_zones=()):
    """恢复信里要讲清楚：同一个服务还有什么没好 → [标题]"""
    import blpages
    ks = {blpages.service_of(r["check"]) for r in rows}
    L = [i for i in blreport.open_items(cfg, state, bad_zones) if blpages.service_of(i["cat"]) in ks and i["cat"] not in admin_cats() and blpath.MARK not in i["text"]]          # 只是我们这边连不到的，客户没事，不写
    for r in rows:                           # 同一台还有严重的没好：不能写“恢复了”
        r["half"] = [i["text"] for i in L if i["level"] == "bad" and i["who"] == r["who"] and (i["cat"] in SERVERS) == (r["check"] in SERVERS) and (i["cat"] == r["check"] or i["cat"] in SERVERS)]
    L = blreport.group(blroot.together(blroot.fold(cfg, state, [dict(i, tag="") for i in L])))
    L.sort(key=lambda i: (i["level"] != "bad", weight(i["cat"], i["text"])))
    return list(dict.fromkeys(plain_item(cfg, i)["title"] for i in L))


def problems(rows):
    """同一个原因、同一句话的只写一次；严重的在前"""
    parts = [(k, r["kind"]) for r in rows for k in r.get("parts") or ()]

    def told(r):
        """上面那一个原因已经讲了这一件。要真的是同一件：同一台服务器别的 port 也坏，或原因只是“我们这边不通”，都不能把它藏起来"""
        return any((who, cat) == (r["who"], r["check"]) and (kind == "bad" or r["kind"] != "bad") and (cat not in SERVERS or cat != "Mail server" or tx.rstrip(".") in r["detail"]) for (who, cat, tx), kind in parts)
    out = {}
    for r in rows:
        if r["kind"] in ("bad", "warn") and r.get("plain") and (r.get("parts") or not told(r)):
            t = r["plain"]["title"]
            old = out.get(t)
            if old and old["who"] != r["who"] and r["check"] in SERVERS + ("PTR", "Blacklist") and not (r.get("parts") or old.get("parts")):
                t = f"{t} ({r['who']})"                   # 两台同名的服务器：各写各的，加上地址分清楚
                r, old = dict(r, plain=dict(r["plain"], title=t)), out.get(t)
            if not old:
                out[t] = r
            elif old["who"] == r["who"] and not (r.get("parts") or old.get("parts")) and r["detail"].rstrip(".") not in old["detail"]:       # 同一台有几个问题：说明合在一起，一个都不漏
                hi, lo = (r, old) if r["kind"] == "bad" != old["kind"] else (old, r)
                out[t] = dict(hi, detail=hi["detail"].rstrip(".") + "; " + lo["detail"].rstrip("."))
    same, L = {}, []
    for r in out.values():                  # 同一种检查、同一句说明（例如同一时间过期）= 一件事，写一次，附上名单
        what = r["detail"].split(" Open for ")[0]
        same.setdefault((r["check"], r["kind"], what) if r["check"] in ("DNSSEC", "Public DNS", "Delegation", "Blacklist", "NS/SOA") and not r.get("parts") else id(r), []).append(r)
    for g in same.values():
        r = g[0]
        if len(g) > 1:
            n, w = r["plain"].get("name") or r["who"], [x["who"].lstrip("@") for x in g]
            r = dict(r, whos=w, plain=dict(r["plain"], title=plural(r["plain"]["title"].replace(n, many(w), 1)),
                                               impact=r["plain"]["impact"].replace("this domain", "these domains").replace("The domain stops", "The domains stop")))
        L.append(r)
    return sorted(L, key=lambda r: (r["kind"] != "bad", weight(r["check"], r["detail"])))


def mail(cfg, subject, rows, remind="", top=3, still=()):
    """→ (标题, HTML, 纯文字)。标题前面的 [ALERT] [CRITICAL] / [RESOLVED] 保留，Outlook 规则照旧"""
    e, f = blmon.html.escape, blmon._f
    ink, mut, line = "#1F2937", "#6B7280", "#E5E7EB"
    m = re.match(r"((?:\W*\[[^\]]+\]\s*)+)", subject)
    tags, tail = m.group(1).strip() if m else "", blmon.SUBJ_SUFFIX if subject.endswith(blmon.SUBJ_SUFFIX) else ""
    L = problems(rows)
    text, out, high = [], [], False
    para = lambda t, size=16, col=ink, pad=6: f'<div style="{f(size, color=col, lh=round(size * 1.5))}padding-top:{pad}px">{e(t)}</div>'       # noqa: E731
    if L:
        first = L[0]["plain"]["title"]
        for r in L[:top]:
            p, now = r["plain"], r["kind"] == "bad"
            hot = now and urgent({"cat": r["check"], "text": r["detail"]}, p)
            lab = ("Still open" if remind else "Urgent") if hot else "Today" if now else "Low"
            col = "#B42318" if lab == "Urgent" else "#8A5300" if now else mut
            names = ", ".join(r["whos"][:12]) + (f" and {len(r['whos']) - 12} more" if len(r["whos"]) > 12 else "") if r.get("whos") else ""
            det = " ".join(r["detail"].split(" Open for ")[0].split())
            det = det if len(det) <= 900 else det[:900].rsplit(". ", 1)[0].rsplit("; ", 1)[0] + ". Full list on the alert page."       # 不会切在句子中间
            sure = "Not confirmed yet. " if "not confirmed" in (r.get("proof") or "").lower() else ""
            det = det if re.match(r"[a-z0-9-]+(\.[a-z0-9-]+)+", det) else det[:1].upper() + det[1:]           # 主机名开头的照原样，不写成 Ns1.
            det = blroot.plain(det)
            tech = sure + det + ("" if det.endswith(".") else ".")
            t0 = r.get("start")
            begin = f"Since: {blreport.when(t0)}" + (f", {blreport.span(time.time() - t0)}" if time.time() - t0 >= 60 else "") if t0 else ""
            age = re.search(r"Open for ([^,.]+)", r["detail"])
            btn = (f'<table cellpadding="0" cellspacing="0" border="0" role="presentation" style="margin-top:18px"><tr><td bgcolor="#0F294A" style="background:#0F294A;border-radius:8px;padding:11px 20px">'
                   f'<a href="{e(r["fix"], quote=True)}" style="{f(15, 600, color="#FFFFFF", lh=20)}text-decoration:none">Open this alert</a></td></tr></table>') if r.get("fix") else ""
            out.append(f'<tr><td class="px" style="padding:26px 28px 24px;border-bottom:1px solid {line}">{label(lab + (", for " + age.group(1) if remind and age else ""), col)}'
                       f'<div style="{f(22, 600, color=ink, lh=30)}padding-top:6px">{e(p["title"])}</div>{para(names) if names else ""}{para(tech, 15, ink)}{facts([("Impact", p["impact"])] + ([("Since", begin[7:])] if begin else []))}{para(r["chg"], 15, ink) if r.get("chg") else ""}'
                       + (para(f"Likely one cause for {len(r['parts'])} alerts.", 14, mut) if r.get("parts") else "")
                       + f'{btn}</td></tr>')
            text += [lab + ": " + p["title"]] + ([names] if names else []) + [tech, "Impact: " + p["impact"]] + ([begin] if begin else []) + ([r["chg"]] if r.get("chg") else []) + ([f"Open this alert: {r['fix']}"] if r.get("fix") else []) + [""]
        high = any(r["kind"] == "bad" and urgent({"cat": r["check"], "text": r["detail"]}, r["plain"]) for r in L)
        more = len(L) - top
        if more > 0:
            t = f"{more} more: " + _short("; ".join(r["plain"]["title"] for r in L[top:]), 220)
            out.append(f'<tr><td class="px" style="padding:16px 28px;border-bottom:1px solid {line}">{para(t, 15, ink, 0)}</td></tr>')
            text += [t, ""]
        head = ("Still open: " if remind else "") + first + (f", and {len(L) - 1} more" if len(L) > 1 else "")
    else:
        T = list(dict.fromkeys(_done(cfg, r) for r in rows))
        head = T[0] + (f", and {len(T) - 1} more" if len(T) > 1 else "")
        was, why = {}, {}
        for r in rows:
            for mark in (NOT_ATTACK, FALSE):
                if mark in r["detail"]:
                    why.setdefault(r["detail"].split(mark)[1], []).append(r["name"] or r["who"] if mark == FALSE else "")
        why = " ".join((", ".join(who) + ": " if any(who) else "") + t for t, who in why.items())
        now, till = time.time(), {}
        for r in rows:
            if r.get("start"):
                was[_done(cfg, r)] = min(r["start"], was.get(_done(cfg, r), r["start"]))
                till[_done(cfg, r)] = max(r.get("end") or now, till.get(_done(cfg, r), 0))
        span = {t: f"{blreport.when(a)} to {blreport.when(till[t])}, {blreport.span(max(60, till[t] - a))}" + (f", on and off. Stable for {blreport.span(now - till[t])} now" if now - till[t] > 600 else "") for t, a in was.items()}
        fake = all(NOT_ATTACK in r["detail"] or FALSE in r["detail"] for r in rows)
        half = any(r.get("half") for r in rows)
        if half:                                     # 严重的还在：标题不能写 RESOLVED，单子也不能关
            tags = tags.replace("[RESOLVED]", "[UPDATE]").replace("[RECOVERED]", "[UPDATE]")
        big = "".join(f'<div style="{f(22 if len(T) == 1 else 17, 600, color=ink, lh=30 if len(T) == 1 else 26)}padding-top:4px">{e(t)}</div>' + (para(span[t], 14, mut, 2) if t in span else "") for t in T[:12])
        big += (para("Checked again: " + _short(why, 260)) if why else "")
        rest = "Still open: " + "; ".join(still[:4]) + (f"; and {len(still) - 4} more" if len(still) > 4 else "") + "." if still else ""
        rest = rest or ("Part of it is still open." if half else "")
        if rest:
            big += f'<div style="{f(16, 600, color="#8A5300", lh=24)}padding-top:14px">{e(rest)}</div>'
        out.append(f'<tr><td class="px" style="padding:26px 28px 24px;border-bottom:1px solid {line}">{label("Update" if half else "Closed" if fake else "Resolved", "#8A5300" if half else "#166534")}{big}</td></tr>')
        text += [("" if t.startswith("False alarm") else "Update: " if half else "Closed: " if "false alert closed" in t else "Resolved: ") + t + (f" ({span[t]})" if t in span else "") for t in T] + (["Checked again: " + _short(why, 260)] if why else []) + ([rest] if rest else []) + [""]
    doc, when = frame(head, L[0]["plain"]["impact"] if L else head, "".join(out), high)
    return blmon.cut(f"{tags} {head}", 160) + tail, doc, "\n".join(text + [when])


def frame(head, pre, body, high=False):
    """全部警报信同一个外框 → (HTML, 时间)"""
    e, f, line = blmon.html.escape, blmon._f, "#E5E7EB"
    when = time.strftime("%d %b %Y, %H:%M", time.localtime()) + f" {blmon.TZ_LABEL}"
    return (f'<!doctype html><html lang="en" data-prio="{"high" if high else "normal"}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="x-apple-disable-message-reformatting"><title>{e(head)}</title>'
            '<style>@media only screen and (max-width:600px){.wrap{width:100%!important}.px{padding-left:18px!important;padding-right:18px!important}.out{padding:0!important}}</style></head>'
            f'<body style="margin:0;padding:0;background:#F3F4F6"><div style="display:none;max-height:0;overflow:hidden">{e(pre)}</div>'
            f'<table width="100%" cellpadding="0" cellspacing="0" border="0" role="presentation" bgcolor="#F3F4F6"><tr><td align="center" class="out" style="padding:24px 12px">'
            f'<table class="wrap" width="560" cellpadding="0" cellspacing="0" border="0" role="presentation" bgcolor="#FFFFFF" style="width:560px;background:#FFFFFF;border:1px solid {line};border-radius:12px">'
            f'<tr><td class="px" style="padding:16px 28px;border-bottom:1px solid {line}"><table width="100%" cellpadding="0" cellspacing="0" border="0" role="presentation"><tr><td style="{f(14, 600, color="#0F294A", lh=20)}">NOC Monitoring</td>'
            f'<td align="right" style="{f(13, color="#6B7280", lh=20)}">{when}</td></tr></table></td></tr>{body}</table></td></tr></table></body></html>'), when


SIGNS = re.compile("[\U0001F000-\U0001FAFF\u2190-\u21FF\u2300-\u23FF\u2600-\u27BF\u2B00-\u2BFF\uFE0F]+ ?")       # 图案、箭头


def fact(k, v):
    """一行资料：左边淡的标签，右边内容"""
    e, f = blmon.html.escape, blmon._f
    return (f'<tr><td valign="top" width="64" style="{f(14, color="#6B7280", lh=22)}padding:3px 12px 3px 0;white-space:nowrap">{e(k)}</td>'
            f'<td valign="top" style="{f(15, color="#1F2937", lh=22)}padding:3px 0">{e(v)}</td></tr>')


def facts(rows):
    return f'<table cellpadding="0" cellspacing="0" border="0" role="presentation" style="margin-top:12px">{"".join(fact(k, v) for k, v in rows)}</table>' if rows else ""


def label(t, col):
    """状态：小圆点加字（圆点是文字，Outlook 也画得出）"""
    e, f = blmon.html.escape, blmon._f
    return f'<div style="{f(14, 600, color=col, lh=20)}"><span style="font-size:10px;line-height:20px;vertical-align:1px">&#9679;</span>&nbsp; {e(t)}</div>'


def clean(t):
    return SIGNS.sub("", (t or "").replace(" \u2192 ", ", ").replace("\u2013", "-").replace("\u2014", ",")).strip()


def note(subject, text, link=""):
    """没有明细表的通知（SNDS、连不到、系统自检）：跟警报信同一个样子 → (标题, HTML, 纯文字)"""
    e, f, ink, mut = blmon.html.escape, blmon._f, "#1F2937", "#6B7280"
    tail = blmon.SUBJ_SUFFIX if subject.endswith(blmon.SUBJ_SUFFIX) else ""
    m = re.match(r"((?:\W*\[[^\]]+\]\s*)*)(.*)", subject[:len(subject) - len(tail)], re.S)
    tags, title = m.group(1).strip(), clean(m.group(2))
    low = tags.lower()
    lab, col = ("Resolved", "#166534") if "recovered" in low or "resolved" in low or "again" in title and "alert" not in low else ("Urgent", "#B42318") if "critical" in low else ("Notice", "#8A5300") if "alert" in low else ("Notice", mut)
    lines = (text or "").rstrip().split("\n")
    while lines and (not lines[-1].strip() or re.match(r"(Time: |\d{4}-\d\d-\d\d \d\d:\d\d, \S+$)", lines[-1].strip())):
        lines.pop()
    L = [t for t in dict.fromkeys(re.sub(r"^[•*-]\s+", "", clean(t)) for t in lines) if t and t.rstrip(".").lower() != title.rstrip(".").lower()]
    dots = {clean(t)[1:].strip() for t in lines if clean(t).startswith("•")}          # 纯文字版保留点号：积压的信合并时靠它认出每一条
    body = "".join(f'<div style="{f(15, color=ink, lh=23)}padding-top:8px;overflow-wrap:anywhere">{e(t)}</div>' for t in L)
    btn = (f'<table cellpadding="0" cellspacing="0" border="0" role="presentation" style="margin-top:18px"><tr><td bgcolor="#0F294A" style="background:#0F294A;border-radius:8px;padding:11px 20px">'
           f'<a href="{e(link, quote=True)}" style="{f(15, 600, color="#FFFFFF", lh=20)}text-decoration:none">Open this alert</a></td></tr></table>') if link else ""
    doc, when = frame(title, L[0] if L else title, f'<tr><td class="px" style="padding:26px 28px 24px">{label(lab, col)}<div style="{f(22, 600, color=ink, lh=30)}padding-top:6px">{e(title)}</div>{body}{btn}</td></tr>', lab == "Urgent")
    return blmon.cut(f"{tags} {title}".strip(), 160) + tail, doc, "\n".join([f"{lab}: {title}"] + [("• " if t in dots else "") + t for t in L] + ([f"Open this alert: {link}"] if link else []) + ["", when])


# =========================================================================== 网页
ICONS = {
    "mail": '<path d="M3 6h18v12H3z"/><path d="m3 7 9 6 9-6"/>', "dns": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
    "ip": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>', "login": '<rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    "cert": '<circle cx="12" cy="9" r="6"/><path d="m8.5 14-1.5 7 5-3 5 3-1.5-7"/>', "domain": '<path d="M4 4h10l6 6v10H4z"/><path d="M14 4v6h6"/>', "sec": '<circle cx="12" cy="12" r="3"/><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/>',
}
NAMES = {"mail": "Email", "dns": "DNS", "ip": "Blacklist", "login": "Login pages", "cert": "Certificates", "domain": "Domains", "sec": "Security"}
CSS = """<style>
.nq{max-width:1080px;margin:0 auto} .nh{display:flex;align-items:center;gap:34px;padding:30px 6px 28px} .nh>div:last-child{min-width:0} .nh h1{margin:0;font-size:clamp(27px,3.1vw,40px);line-height:1.16;font-weight:650;letter-spacing:-.6px;text-wrap:balance}
.nh p{margin:9px 0 0;color:var(--mut);font-size:17px;line-height:1.5;max-width:62ch} .orb{flex:none;width:124px;height:124px;--c:var(--ok);color:var(--c)} .orb.bad{--c:var(--bad)} .orb.warn{--c:var(--warn)} .orb.na{--c:var(--mut)}
.orb .r1{fill:none;stroke:color-mix(in srgb,var(--c) 22%,transparent);stroke-width:1.5} .orb .r2{fill:none;stroke:var(--c);stroke-width:3;stroke-linecap:round} .orb .sw{transform-origin:62px 62px;animation:spin 7s linear infinite} .orb .co{fill:color-mix(in srgb,var(--c) 12%,transparent)} .orb text{font:650 38px 'Segoe UI',Arial,sans-serif;fill:var(--c);text-anchor:middle}
@keyframes spin{to{transform:rotate(360deg)}}
.ns{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:1px;background:var(--line);border:1px solid var(--line);border-radius:16px;overflow:hidden;margin-bottom:30px} .ns div{background:var(--panel);padding:15px 16px;min-width:0} .ns svg{color:var(--mut);display:block;margin-bottom:9px}
.ns b{display:block;font-weight:600;font-size:15px} .ns span{font-size:14px;color:var(--ok)} .ns .bad span{color:var(--bad);font-weight:650} .ns .warn span{color:var(--warn)} .ns .na span{color:var(--mut)} .ns .bad svg{color:var(--bad)}
.nq h2{font-size:19px;font-weight:650;margin:0 0 12px;letter-spacing:-.2px} .nq h2 span{color:var(--mut);font-weight:400;font-size:15px;margin-left:8px}
.ca{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px 24px;margin-bottom:14px;box-shadow:var(--glow)} .ca.bad{border-color:color-mix(in srgb,var(--bad) 45%,transparent)}
.ca .st{display:flex;gap:8px 14px;align-items:center;flex-wrap:wrap;font-size:14px;color:var(--mut)} .ca .st b{color:var(--warn)} .ca.bad .st b{color:var(--bad)} .ca h3{margin:7px 0 5px;padding:0;border:0;font-size:21px;line-height:1.3;font-weight:650;letter-spacing:-.2px;display:block;overflow-wrap:anywhere} .ca>p,.ca summary p{margin:0;font-size:16px;color:var(--ink);max-width:70ch}
.ca.warn{border-color:color-mix(in srgb,var(--warn) 30%,var(--line))} .ca[open].bad:first-of-type{background:linear-gradient(180deg,color-mix(in srgb,var(--bad) 9%,transparent),transparent 190px),var(--panel)} .also{color:var(--mut)!important;font-size:15px!important;margin-top:6px!important} .nq h2:not(:first-child){margin-top:26px}
.day{margin:-12px 0 30px;padding:0 4px} .day div{display:flex;justify-content:space-between;gap:12px;font-size:14px;color:var(--mut);margin-bottom:7px} .day i{display:grid;grid-template-columns:repeat(48,1fr);gap:2px} .day b{height:22px;border-radius:3px;background:color-mix(in srgb,var(--ok) 42%,transparent)} .day b.bad{background:var(--bad)} .day b.na{background:none;border:1px solid var(--line)} .day small{display:block;margin-top:8px;color:var(--mut);font-size:14px}
.ca summary{list-style:none;cursor:pointer;position:relative;padding-right:34px} .ca summary::-webkit-details-marker{display:none} .ca summary:after{content:"";position:absolute;right:4px;top:50%;width:9px;height:9px;border:solid var(--mut);border-width:0 2px 2px 0;transform:translateY(-70%) rotate(45deg);transition:transform .15s} .ca[open] summary:after{transform:translateY(-20%) rotate(225deg)} .ca h3{color:var(--ink)} .ca summary:hover h3{color:var(--acc)} .st .on{color:var(--ok);font-weight:600} details.ca:not([open]){padding-top:16px;padding-bottom:16px} details.ca:not([open]) h3{font-size:18px}
.ac{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:9px;padding-top:17px;border-top:1px solid var(--line)} .ac form{display:flex;gap:8px;flex-wrap:wrap;margin:0;align-items:center} .ac input[type=text]{width:170px;font:15px/1.3 inherit;font-family:inherit} .ac button,.ac .btn2,.ac input{min-height:40px} .ac .on{font-size:15px;color:var(--ok);font-weight:600}
.nl{border:1px solid var(--line);border-radius:16px;background:var(--panel);margin-bottom:14px;overflow:hidden} .nl summary{padding:15px 22px;cursor:pointer;font-size:16px;font-weight:600} .nl summary span{color:var(--mut);font-weight:400;margin-left:6px} .nl>div{padding:0 22px 6px} .li{padding:12px 0;border-top:1px solid var(--line)} .li b{font-weight:600;overflow-wrap:anywhere} .li a{color:inherit} .li p{margin:2px 0 0;color:var(--mut);font-size:15px}
.nq textarea{width:100%;font:14px/1.5 inherit;font-family:inherit}
@media(min-width:1500px){.nq{max-width:min(1480px,82vw)} .nh p{max-width:88ch} .ca>p,.ca summary p{max-width:none} .nh{padding:36px 6px 32px}}
.also span{white-space:nowrap}
@media(max-width:640px){.nh{gap:18px;padding:16px 2px 20px} .orb{width:78px;height:78px} .nh p{font-size:16px} .ns{grid-template-columns:1fr 1fr} .ns div:last-child:nth-child(odd){grid-column:1/-1} .ca{padding:18px 16px} .ca h3{font-size:19px} .ac form,.ac input[type=text],.ac button,.ac .btn2{width:100%} .ac .btn2{text-align:center}}
</style>"""


FOR_NOC = ("ip", "dns", "mail", "login")             # NOC 画面上固定有的几格，照这个次序


def _orb(kind, n):
    mid = f'<text x="62" y="75">{n}</text>' if n else '<path d="m46 63 11 11 22-23" class="r2" style="stroke-width:5;stroke-linejoin:round"/>' if kind == "ok" else '<text x="62" y="75">!</text>'
    return (f'<svg class="orb {kind}" viewBox="0 0 124 124" role="img" aria-label="{"All normal" if kind == "ok" else "Not checked" if kind == "na" else "Attention needed"}"><circle class="r1" cx="62" cy="62" r="58"/><circle class="co" cx="62" cy="62" r="42"/>'
            f'<g class="sw"><path class="r2" d="M62 11a51 51 0 0 1 48 34"/></g><circle class="r1" cx="62" cy="62" r="51"/>{mid}</svg>')


def master_off(v):
    """DNS master 以前有回应、现在没有：跟大屏幕讲一样的话"""
    try:
        m = __import__("blflow").chain(v)["master"]
        return bool(m) and m["kind"] == "bad"
    except Exception:  # noqa
        return False


def hidden(v):
    """有几台 mail server、name server 从这里还看不到（port 没开）。跟大屏幕同一个算法"""
    try:
        c = __import__("blflow").chain(v)
        return sum(map(len, __import__("blflow").unseen(c)))
    except Exception:  # noqa  算不到就照旧，页面不能因为这个打不开
        return 0


def _words(L):
    return "".join(L) if len(L) < 2 else ", ".join(L[:-1]) + " and " + L[-1]


def admin_cats():
    """只给管理员看的几类（blrules.ADMIN_ONLY），NOC 的页面不放"""
    return {blreport.AREAS[a] for a in blrules.ADMIN_ONLY} | {"SNDS key"}


def slim(core, state):
    """→ (core, state) 拿掉 [noc] 里写 hide 的服务器。只给 NOC 看的画面和信用；检查和管理员的页面用原本的"""
    out = getattr(core, "noc_out", None)
    if not out:
        return core, dict(state)
    c = copy.copy(core)
    c.targets = [t for t in core.targets if t.ip not in out]
    c.by_ip, c.left_out = {t.ip: t for t in c.targets}, out

    def off(k, v=None):
        return bool(out & set(re.split(r"[|@]|:(?=\d+$)", str(k)))) or isinstance(v, dict) and v.get("who") in out
    s = {}
    for k, v in state.items():
        s[k] = {a: b for a, b in v.items() if not off(a, b)} if isinstance(v, dict) else [a for a in v if not (isinstance(a, str) and off(a))] if isinstance(v, list) else v
    if isinstance(s.get("snds"), dict) and isinstance(s["snds"].get("ips"), dict):
        s["snds"] = dict(s["snds"], ips={a: b for a, b in s["snds"]["ips"].items() if a not in out})
    return c, s


def slim_x(x, out):
    if not x or not out:
        return x
    x = copy.copy(x)
    x.nodes = [n for n in x.nodes if n["ip"] not in out]
    return x


def slim_view(v):
    """NOC 页面和大屏幕用的 View"""
    if not getattr(v.core, "noc_out", None):
        return v
    w = copy.copy(v)
    for k in [k for k in vars(w) if k.startswith("_")]:          # 之前算好的不能带过来
        delattr(w, k)
    w.core, w.state = slim(v.core, v.state)
    w.cfg = copy.copy(v.cfg)
    w.cfg.core, w.cfg.left_out = w.core, v.core.noc_out
    w.cfg.core.load_targets = lambda: None                        # 已经拿掉的，不要再读回来
    return w


def renewal(i):
    """域名、证书这类要管理员去办的事。真的过期、已经坏了的不算：那是故障"""
    import blpages
    return blpages.service_of(i["cat"], i["text"] or "") in ("cert", "domain") and i["cat"] != "Domain blacklist" and not urgent(i)


UPKEEP = re.compile(r"starttls not offered|still accepts obsolete protocols|accepts weak ciphers", re.I)


def upkeep(i):
    """NOC 不用看的：要续期的，还有服务器本来就这样设定的 TLS（从来没开、旧版本还开着）。信照样在走。以前有、现在没有的是 bad，不算在这里"""
    return renewal(i) or i["level"] != "bad" and i["cat"] in SERVERS and bool(UPKEEP.search(i["text"] or "")) and not re.search(r"handshake|certificate|clock|closed|no longer|not answer", i["text"], re.I)


def for_noc(i):
    """NOC 的页面和大屏幕只看：IP 有没有上黑名单、DNS、mail server、登录页。其他只有已经影响到人的才放"""
    import blpages
    return not upkeep(i) and (i["level"] == "bad" and urgent(i) or blpages.service_of(i["cat"], i["text"] or "") in ("mail", "dns", "ip", "login") or i["cat"] in ("Domain blacklist", "DNS from abroad"))


def _things(v, every=False):
    """→ (要马上做的, 不急的)，每件附上简单的说明。every = 连不放在 NOC 画面上的也要（从警报信点进来的那一页）"""
    import blpages
    look(v.core, v.state)
    items, ren = blpages.open_now(v)
    items = [i for i in items if i["cat"] not in admin_cats()]
    out = []
    for i in [i for i in items + [dict(i, n=1) for i in ren] if every or for_noc(i)]:
        out.append((i, plain_item(v.core, i)))
    out.sort(key=lambda x: (x[0]["level"] != "bad", weight(x[0]["cat"], x[0].get("text")), x[0].get("since") or 0))
    return [x for x in out if x[0]["level"] == "bad"], [x for x in out if x[0]["level"] != "bad"]


def _handle(v, sess, i, back="/"):
    if not handling_on(v.core):
        return ""
    e = blpages_ui().esc
    on = who_on(handling(v.core), i)
    base = f'<form method="post" action="/handling"><input type="hidden" name="csrf" value="{e(sess["csrf"])}"><input type="hidden" name="k" value="{e(key_of(i))}"><input type="hidden" name="back" value="{e(back)}">'
    if on:
        return f'<span class="on">{e(on["name"])} is handling this, since {blreport.when(on["t"])}</span>{base}<input type="hidden" name="off" value="1"><button class="sec">Hand over</button></form>'
    return f'{base}<input type="text" name="name" required maxlength="40" placeholder="Your name" aria-label="Your name" autocomplete="name" data-me><button>I\'m handling this</button></form>'


def blpages_ui():
    import blpages
    return blpages.ui


def urgent(i, p=None):
    """现在就要做（客户现在受影响）还是今天做（名单、证书、到期这类）"""
    low = (i["text"] or "").lower()
    if p and p.get("spare"):
        return False
    if i["cat"] in SERVERS and TLS.search(low):          # TLS 坏了，信就进不来；只是不再提供的话，看外面的信是不是从这里进来
        return "no longer offered" not in low or "from outside" in low
    if i["cat"] in SERVERS and "certificate" in low or i["cat"] == "Website certificate" or i["cat"].startswith("Cert ") or i["cat"] == "registration expiry":
        return "expired" in low or "not valid" in low or "invalid" in low
    return RANK.get(i["cat"], 5) <= 2 or i["cat"] in ("Login page changed", "DNS records") or i["cat"] not in PLAIN


def related(L):
    """测试信没到，又刚好有邮件服务器同时坏 → 放进那一件里，写明是“很可能”。L = [(i, p)]"""
    heads, out = [x for x in L if x[0]["cat"] in SERVERS], []
    for i, p in L:
        m = next((h for h in heads if i["cat"] == "Mail flow" and abs((h[0].get("since") or 0) - (i.get("since") or 0)) <= 2700), None)
        if m:
            m[1].setdefault("also", []).append(p["title"])
        else:
            out.append((i, p))
    return out


def _card(v, sess, i, p, first, now=True):
    e = blpages_ui().esc
    on = who_on(handling(v.core), i)
    by = '<span class="on">' + e(on["name"]) + " is handling this</span>" if on else ""
    age = f"open for {blreport.span(v.now - i['since'])}" if i.get("since") and v.now - i["since"] >= 60 else "just started"
    also = f'<p class="also">Likely the same problem: {e("; ".join(p["also"]))}.</p>' if p.get("also") else ""
    if i.get("n", 1) > 1 and i.get("whos"):
        also = f'<p class="also">{", ".join("<span>" + e(getattr(v.core.by_ip.get(w), "name", "") or w) + "</span>" for w in i["whos"][:20])}{" and more" if len(i["whos"]) > 20 else ""}</p>' + also
    return (f'<details class="ca {"bad" if now else "warn"}" data-k="c-{e(key_of(i))}"{" open" if first else ""}><summary><div class="st"><b>{"Urgent" if now else "Today"}</b><span>{e(age)}</span>{by}</div><h3>{e(p["title"])}</h3><p>{e(p["impact"])}</p></summary>{also}'
            f'<div class="ac">{_handle(v, sess, i)}<a class="btn2" href="{e(blreport.fix_of(i))}">Details</a></div></details>')


def home_live(v, sess):
    import blpages
    ui, e = blpages.ui, blpages.ui.esc
    bad, later = _things(v)
    bad = related(bad)
    now_, today = [x for x in bad if urgent(x[0], x[1])], [x for x in bad if not urgent(x[0], x[1])]
    h, every = blpages.health_of(v), blpages.services(v, True)
    names = lambda ks: _words([NAMES[k] for k in ks])                                # noqa: E731
    sv = sorted((s for s in every if s["key"] in FOR_NOC or any(blpages.service_of(i["cat"], i["text"]) == s["key"] for i, _ in now_)), key=lambda s: (FOR_NOC + (s["key"],)).index(s["key"]))
    hit = [s["key"] for s in sv if any(blpages.service_of(i["cat"], i["text"]) == s["key"] for i, _ in now_)]
    soon = {blpages.service_of(i["cat"], i["text"]) for i, _ in today} - set(hit)
    fine = [s["key"] for s in sv if s["key"] not in hit and s["key"] not in soon and s["kind"] != "na"]
    if h.stale or not v.state:
        kind, n, head = "na", 0, "The monitoring is not running"
        sub = "New problems will not show here. Pls inform Platform (L2)."
    elif now_:
        kind, n, head = "bad", len(now_), "1 urgent problem" if len(now_) == 1 else f"{len(now_)} urgent problems"
        more = f" {len(today)} more for today." if today else ""
        sub = f"Affected: {names(hit)}." + (f" {names(fine)} {'works' if len(fine) == 1 and fine[0] in ('mail', 'dns', 'ip', 'sec') else 'work'} normally." if fine else "") + more
    elif today:
        kind, n, head = "warn", len(today), f"Nothing is down, {len(today)} {'item' if len(today) == 1 else 'items'} for today"
        sub = f"Look at: {names([s['key'] for s in sv if s['key'] in soon])}. No outage."
    else:
        blank = [s["key"] for s in sv if s["kind"] == "na" and s["total"]]
        main = [k for k in blank if k in ("mail", "dns")]
        far = hidden(v)                                 # 有几台这里看不到：跟大屏幕讲一样的话，不能写“全部正常”
        kind, n, head = "ok", 0, "All systems normal" if not blank and not far else "No open problems"
        far_ = f"{far} server{'s' if far > 1 else ''} not checked yet, waiting for firewall ports."
        sub = (("No open problems." if not far else f"{far} server{'s' if far > 1 else ''} not checked yet, waiting for firewall ports.") if not blank else f"{names(blank)}: not available." + (" " + far_ if far else "")) + (f" {len(later)} low-priority {'item' if len(later) == 1 else 'items'}." if later else "")
        if master_off(v):
            kind, n, head = "warn", 1, "DNS master not answering"
            sub = "DNS lookups still work. DNS changes have to wait. " + sub
        if main:                                        # 最重要的两样都没量到，就不能给绿色的勾
            kind, head = "na", f"{names(main)} not checked"
            sub = f"No result from {'this check' if len(main) == 1 else 'these checks'} now. No other open problems." + (f" {names([k for k in blank if k not in main])}: not available." if len(blank) > len(main) else "")
    seen = ("Checked just now" if v.now - v.last < 90 else f"Last check {ui.ago(v.now - v.last)} ago") if v.last else "Not checked yet"
    note = ""
    if any(i["title"] == blpages.MAIL_DOWN for i in h.bad):
        note = '<div class="verdict bad" role="alert">Alert mail cannot send out. Pls watch this page and inform Platform (L2).</div>'
    if getattr(v, "since", None):
        note += f'<p class="sl">{e(blpages.since_words(v))}</p>'
    tiles = ""
    for s in sv:
        w = {"ok": "Working", "warn": "Working", "bad": "Problem", "na": "Not available"}[s["kind"]]
        k = "bad" if s["key"] in hit else "warn" if s["key"] in soon else "na" if s["kind"] == "na" else "ok"
        if s["key"] in soon:
            w = "Today"
        elif s["key"] in hit:
            w = "Problem"
        elif s["kind"] == "bad":
            w = "Working"
        if w == "Working" and s["key"] == "mail" and not s.get("part"):          # 有“路不通”的提示时，没开的一样要讲
            L = [bool(blpath.not_open(v.state, n["ip"])) and len(blpath.not_open(v.state, n["ip"])) == len(n["ports"]) for n in getattr(blpages.ext(v.cfg), "nodes", ()) if n["ports"]]
            if any(L):
                w = "Not open yet" if all(L) else f"{L.count(False)} working, {L.count(True)} not open"
                k = "na" if all(L) and k == "ok" else k
        if w == "Working" and s.get("part") or w == "Not available" and s["head"] == "No data":      # 有几个看不到：不能只写 Working
            w = s["part"] if w == "Working" else "No data"
        tiles += f'<div class="{k}"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[s["key"]]}</svg><b>{NAMES[s["key"]]}</b><span>{w}</span></div>'
    out = [note, f'<div class="nh" data-bad="{len(now_) + bool(h.bad)}">{_orb(kind, n)}<div><h1>{e(head)}</h1><p>{e(sub)} <span>{e(seen)}.</span></p></div></div><div class="ns">{tiles}</div>', day_line(v, sum(s["total"] for s in every)) if v.state and not h.stale else ""]
    if now_:
        out.append("<h2>Urgent</h2>" + "".join(_card(v, sess, i, p, k == 0) for k, (i, p) in enumerate(now_)))
    if today:
        out.append("<h2>Today</h2>" + "".join(_card(v, sess, i, p, False, False) for i, p in today))
    on = handling(v.core)
    li = lambda i, p: f'<div class="li"><a href="{e(blreport.fix_of(i))}"><b>{e(p["title"])}</b></a><p>{e(p["impact"])}' + (f' {e(who_on(on, i)["name"])} is handling this.' if who_on(on, i) else "") + "</p></div>"      # noqa: E731
    if later:
        out.append(f'<details class="nl" data-k="later"{" open" if not now_ and len(later) < 6 else ""}><summary>Low priority<span>{len(later)}</span></summary><div>{"".join(li(i, p) for i, p in later)}</div></details>')
    done = solved(v)
    if done:
        out.append(f'<details class="nl" data-k="done"><summary>Resolved in the last 24 hours<span>{len(done)}</span></summary><div>'
                   + "".join(f'<div class="li"><b>{e(t)}</b><p>Resolved {e(blreport.when(end))}, lasted {e(blreport.span(max(60, end - start)))}.</p></div>' for t, start, end in done[:20]) + "</div></details>")
    return "".join(out)


def day_line(v, total):
    """安静的证明：监控一直在看。整体 24 小时一条线"""
    import blpages
    L = [r[3] for r in blpages.lanes(v, every_one=True)]
    e, hot = blpages.ui.esc, {"mail", "dns", "login"}
    keys = [r[0] for r in blpages.lanes(v, every_one=True)]
    # 有查过的小时才画成正常；没有记录的（还没装、停过）留空，不当成没事
    ran = {h for h, in blreport.query(v.core, "SELECT DISTINCT hour FROM zstat WHERE hour>?", (v.now - 90000,))}
    been = [bool({int(t // 3600) * 3600, int((t + 1799) // 3600) * 3600} & ran) or x == 47 for x, t in ((x, v.now - 86400 + x * 1800) for x in range(48))]
    cells = "".join('<b class="bad"></b>' if any(L[k][x] == "bad" and keys[k] in hot for k in range(len(L))) else "<b></b>" if been[x] else '<b class="na"></b>' for x in range(48))
    gap = cells.count('class="na"')
    n = cells.count('class="bad"')
    word = "no outage" if not n else f"about {blreport.span(n * 1800)} with a problem"
    if gap:
        word += f", {blreport.span(gap * 1800)} not recorded"
    return f'<div class="day"><div><span>Last 24 hours</span><span>{e(word)}</span></div><i>{cells}</i><small>{total} checks running</small></div>'


KINDS = {"dnsbl": "Blacklist", "ptr": "PTR", "smtp": "SMTP", "dns": "DNS", "authoritative DNS": "NS/SOA", "public DNS": "Public DNS", "login": "Login page"}


def solved(v):
    import blpages
    out = []
    for i in blreport.incidents_between(v.core, v.now - 86400, v.now) + blpages.login_past(v, v.now - 86400, v.now):
        if i.end and i.end > v.now - 86400 and i.level == "bad":
            k = next(iter(i.kinds), "")
            cat = KINDS.get(k) or blreport.AREAS.get(k)
            if cat and k not in blrules.ADMIN_ONLY and not all(upkeep({"cat": cat, "text": s[3], "level": s[1]}) for s in i.steps if s[1] != "ok"):
                out.append((plain(v.core, i.who.lstrip("@"), cat, "", "bad")["title"], i.start, i.end))
    return sorted(out, key=lambda x: -x[2])


def home_page(v, sess, flash, nonce, preview=False):
    ui = blpages_ui()
    top = '<div class="msg info">Preview of the NOC login. <a href="/">Back to your overview</a></div>' if preview else ""
    return ui.page("NOC Monitoring", f'{CSS}<div class="nq">{top}{ui._msgs(flash)}<div id="live">{home_live(v, sess)}</div></div>', sess["user"], sess["csrf"], "/noc" if preview else "/", nonce)


def fix_page(v, sess, nonce, who, cat_slug, flash=()):
    """警报信的按钮给 NOC 打开的一页"""
    import blfix
    ui, e = blpages_ui(), blpages_ui().esc
    a, b = _things(v, True)
    back = '<div class="crumb"><a href="/">&lsaquo; Back</a></div>'
    hits = [(i, p) for i, p in a + b if blfix.slug(i["cat"]) == cat_slug and i["who"] == who]
    if not hits:                    # 归进另一件事里了：找包含它的那一件
        hits = [(i, p) for i, p in a + b if any(blfix.slug(q["cat"]) == cat_slug and q["who"] == who for q in i.get("parts") or ()) or who in (i.get("whos") or ()) and blfix.slug(i["cat"]) == cat_slug]
    if cat_slug in {blfix.slug(c) for c in admin_cats()}:
        return ui.page("Not for the NOC · NOC Monitoring", f'{CSS}<div class="nq">{back}<div class="nh">{_orb("ok", 0)}<div><h1>No action needed</h1><p>This one is for the administrator.</p></div></div></div>', sess["user"], sess["csrf"], "/", nonce)
    if not hits:
        return ui.page("Closed · NOC Monitoring", f'{CSS}<div class="nq">{back}<div class="nh">{_orb("ok", 0)}<div><h1>Resolved</h1><p>Alert closed.</p></div></div></div>', sess["user"], sess["csrf"], "/", nonce)
    i, p = hits[0]
    age = f"open for {blreport.span(v.now - i['since'])}" if i.get("since") and v.now - i["since"] >= 60 else "just started"
    try:                            # 只有管理员勾了“给 NOC 看”、而且今天的证据支持同一个原因的
        old = blcause.look_back(v.core, lambda s, a=(): blreport.query(v.core, s, a), i, v.now, noc=True)
    except Exception:  # noqa
        old = None
    last = f'<p class="muted">Last time, {time.strftime("%d %b", time.localtime(old[0]["start"]))}: {e(old[0]["fix"])}</p>' if old else ""
    body = (f'{CSS}<div class="nq">{back}{ui._msgs(flash)}<div class="ca {i["level"] if i["level"] != "bad" or urgent(i, p) else "warn"}"><div class="st"><b>{("Urgent" if urgent(i, p) else "Today") if i["level"] == "bad" else "Low"}</b><span>{e(age)}</span></div><h3>{e(p["title"])}</h3><p>{e(p["impact"])}</p>{last}'
            f'<textarea id="tk" readonly rows="9" aria-label="Details">{e(ticket(v.core, i, p, v.now))}</textarea>'
            f'<div class="ac"><button type="button" data-copy="tk">Copy</button>{_handle(v, sess, i, blreport.fix_of(i))}</div></div>'
            + ('<p class="muted">Pressing “I\'m handling this” only shows your colleagues that you are on it. The alert stays on until the problem is really solved.</p>' if handling_on(v.core) else "") + "</div>")
    return ui.page(p["title"] + " · NOC Monitoring", body, sess["user"], sess["csrf"], "/", nonce)
