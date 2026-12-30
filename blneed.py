"""管家先提议、缺什么开口要（v4.9.6）。这里只列出来，什么都不改：

  ask:…   可以替你做的事，附证据。你按 Yes 才做（跟 Ask 页同一条路：有备份，可以 Undo），按 No 就不再提
  need:…  要你给的东西（权限、邮箱、清单）：现在做不到什么、给了有什么好处、要花什么、谁能给。系统自己不会去拿

都只给管理员看，没有新证据不重复讲（见 blmgr.wanted / due）。
"""
import ipaddress
import os
import re
import time

import blchg
import blmon

DAY = 86400
MAX = 12


def _lines(cfg):
    """清单里自己有一行的地址和排除的地址"""
    have, out = set(), set()
    try:
        with open(cfg.targets_file, encoding="utf-8") as f:
            for x in f:
                p = x.partition("#")[0].split()
                if p:
                    (out if p[0].startswith("!") else have).add(p[0].lstrip("!"))
    except OSError:
        pass
    return have, out


def _in(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(n, strict=False) for n in nets)
    except ValueError:
        return True                                     # 看不懂的不提


def seen_ips(cfg, state, x):
    """我们自己用着的地址 → {ip: [在哪里看到]}"""
    out = {}

    def put(ip, why):
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", str(ip or "")):
            out.setdefault(ip, []).append(why)
    for n in x.nodes:
        put(n["ip"], "it is in the mail server list")
    for dom, L in (state.get("mx") or {}).items():
        for m in L or ():
            for ip in m.get("ips") or ():
                put(ip, f"it is an MX of {dom.lstrip('@')}")
    for z, L in cfg.authdns_zones.items():
        for a in L:
            put(re.sub(r"^.*@", "", a if isinstance(a, str) else str(a[-1])), f"it is a name server of {z}")
    return out


def away(cfg, x, mx, old, now):
    """另外加的收信域名，MX 还指不指来我们这里。mx = 这次查到的 {域名: [IP]}；查不到就留着上次的，不当成走了"""
    near, out = {ip.rpartition(".")[0] for ip in cfg.by_ip if re.fullmatch(r"[\d.]+", ip)}, {}
    for d in [d for d in x.accept if d not in x.mx_domains]:
        was, ips = old.get(d) or {}, [str(i) for i in mx.get(d) or ()]
        if ips:
            ours = any(ip in cfg.by_ip or ip.rpartition(".")[0] in near for ip in ips)
            out[d] = {"t": round(now), "mx": ", ".join(sorted(ips)[:3]), "since": None if ours else was.get("since") or round(now)}
        elif was:
            out[d] = was
    return out


def make(cfg, state, x, q, now=None, backup=None):
    """→ 跟 blmgr.decisions 一样格式的清单；act = 按 Yes 会做的那一件"""
    now, out = now or time.time(), []

    def add(id_, title, why, todo, act=None, level="na", link="", gain="", cost="", n=1, **k):
        out.append(dict({"id": id_, "level": level, "title": title, "why": why, "todo": todo, "link": link, "gain": gain, "cost": cost, "sure": "", "n": n, "short": title}, **({"act": act} if act else {}), **k))
    have, no = _lines(cfg)
    near = {ip.rpartition(".")[0] for ip in cfg.by_ip if re.fullmatch(r"[\d.]+", ip)}                       # 跟我们别的服务器同一个 /24 才算我们的
    for ip, why in sorted(seen_ips(cfg, state, x).items()):
        if ip in cfg.by_ip or ip in cfg.retired or _in(ip, no) or _in(ip, have) or ip.rpartition(".")[0] not in near or not ipaddress.ip_address(ip).is_global:
            continue
        add("ask:watch:" + ip, f"{ip} is in use but not monitored", f"{'; '.join(dict.fromkeys(why)).capitalize()}. Nobody checks its blacklist and PTR", "Start checking blacklist and PTR for it", {"do": "add", "target": ip},
            gain="A listing is seen before customers complain", cost="A few more DNS lookups, nothing connects to the server")
    for ip in sorted(cfg.retired & have):
        add("ask:old:" + ip, f"{ip} is an old address but still in the list", "The server has moved to another address", "Take the old address out of the list", {"do": "remove", "target": ip}, gain="No more alerts for an address we do not use")
    # 黑名单：开开关关，或者很久没有回应
    for key, n, last in q("SELECT key, COUNT(*), MAX(CASE WHEN ended IS NULL THEN 1 ELSE 0 END) FROM mgr_acts WHERE key LIKE 'rest:%' AND t>? GROUP BY key HAVING COUNT(*)>=3", (now - 14 * DAY,)):
        z = key[5:]
        if z in cfg.dnsbls and z not in getattr(cfg, "major", ()):
            add("ask:list:" + z, f"{cfg.dnsbls[z]} fails on and off", f"It stopped answering {n} times in 14 days. A listing there can be missed in that time", "Stop using this blacklist. The others are still checked",
                {"do": "save", "path": "/settings/blacklists", "name": "lists|" + z, "value": "off"}, gain="No more time wasted on it", cost="A listing on this one is not seen any more", n=n)
    # 另外加的收信域名：MX 已经不指来我们这里，而且看了超过两天都是这样
    doms = [d for d in x.accept if d not in x.mx_domains]
    for d in doms:
        r = (state.get("away") or {}).get(d) or {}
        if r.get("since") and now - r["since"] > 2 * DAY and now - r.get("t", 0) < DAY:
            add("ask:gone:" + d, f"{d}: mail does not come to us any more", f"Its MX points to {r['mx']} since {time.strftime('%d %b', time.localtime(r['since']))} or earlier, that is not ours", "Stop asking our servers about this domain",
                {"do": "save", "path": "/settings/checks", "name": "email|accept_domains", "value": ", ".join(x_ for x_ in doms if x_ != d)}, gain="No false alert when it is removed from the mail server")
    # 证书快到期，Changes 页还没有准备 CHG
    if not any(isinstance(j, dict) and j.get("type") == "cert" for d in blchg.drafts(cfg) if d["end"] > now - 7 * DAY for j in d["st"].get("jobs") or ()):
        ends = {}
        for ip, r in (state.get("nodes") or {}).items():
            for p in (r.get("ports") or {}).values():
                t = (p.get("cert") or {}).get("not_after")
                if ip in cfg.by_ip and t and now < t < now + 30 * DAY:
                    ends.setdefault(round(t), set()).add(re.sub(r" \([0-9a-f.:]+\)$", "", cfg.label(ip)))
        for t, who in sorted(ends.items())[:1]:
            names = sorted(who)
            add(f"ask:certchg:{t}", f"Mail certificate ends {time.strftime('%d %b', time.localtime(t))}, no CHG prepared here", f"Used on {', '.join(names[:4])}" + (f" and {len(names) - 4} more" if len(names) > 4 else ""), "Prepare the CHG, the servers are filled in already",
                link=blchg.PATH + "?q=" + blmon.urllib.parse.quote("renew certificate on " + ", ".join(names)), gain="Only the time is left to fill in")
    # ---- 缺的东西
    if not os.path.exists(x.sec.names_file) and x.sec.domains:
        add("need:names", "List of our DNS names (zone export)", "Only common names such as www or vpn are checked for unused records now. Others cannot be seen", f"Export the zones from PowerDNS and save the names as {x.sec.names_file}",
            link="/security", gain="Finds every DNS record that points to a server we do not have any more", cost="One export, about once a month. Read only", team="")
    if not x.flow_on:
        add("need:mailbox", "A test mailbox", "Cannot prove that mail really arrives. Only the ports and answers of the mail servers are checked", "Give one mailbox on our server only for tests, and its password with blmon-setpass imap", link="/settings/checks",
            gain="Slow or lost mail is seen in minutes, also when all ports look ok", cost="One mailbox, one small test mail every 15 minutes", team="")
    if backup:
        add("need:offsite", "A second place for the backup", "The nightly backup is only on this server. If the disk fails, history and settings are gone together", "Copy the newest file in /var/backups/blmon to another server once a day",
            link="/health", gain="Can be set up again in minutes", cost="Some MB a day. The file holds settings and password hashes, so the other place must be private", team="")
    return out[:MAX]
