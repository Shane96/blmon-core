#!/usr/bin/env python3
"""
blsec.py - v4.6 的 DNS 和域名安全检查，由 blmond.py 调用。只做查询和判断，不改状态、不发信。

  watch_round() / watch_judge()   DNS 像不像被攻击：几台 name server 同时变慢、丢包、UDP 不通但 TCP 通
  look_scan()                     有没有人注册很像我们的域名，能不能收发信
  left_scan()                     没人要的 DNS 记录：还指着已经不存在的地方
  region_scan()                   从不同国家的探针查我们的 DNS（Globalping 公开服务）
  page_scan()                     登录页有没有被改、证书是不是突然换了

从外面只能说“看起来像攻击”：来源 IP 和查询量要看 PowerDNS 的统计或 Network 的清洗设备。
送到外面的只有本来就公开的域名和 name server 地址。
"""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor as Pool

import dns.exception
import dns.resolver

import blcve
import blext
import blmon

API = "https://api.globalping.io/v1/measurements"
COUNTRY = {"MY": "Malaysia", "SG": "Singapore", "HK": "Hong Kong", "JP": "Japan", "KR": "South Korea", "TW": "Taiwan", "CN": "China", "TH": "Thailand", "ID": "Indonesia",
           "PH": "Philippines", "VN": "Vietnam", "IN": "India", "AU": "Australia", "NZ": "New Zealand", "GB": "United Kingdom", "DE": "Germany", "FR": "France",
           "NL": "Netherlands", "US": "United States", "CA": "Canada", "BR": "Brazil", "ZA": "South Africa", "AE": "United Arab Emirates"}
SECOND = {"com", "net", "org", "co", "edu", "gov", "ac", "or", "ne", "go", "per", "mil"}
HOST = re.compile(r"[a-z0-9_](?:[a-z0-9_\-]{0,62}\.)+[a-z0-9\-]{2,63}")


def registrable(name):
    """公司自己能注册的那一段：a.b.example.com.sg → example.com.sg（只处理常见的两层后缀）"""
    p = name.lower().rstrip(".").split(".")
    n = 3 if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in SECOND else 2
    return ".".join(p[-n:])


class SecConfig:
    def __init__(self, cp, core):
        s = cp["security"] if cp.has_section("security") else {}
        get = lambda k, d="": (s.get(k, "") or "").strip() or d            # noqa: E731
        num = lambda k, d, lo, hi: min(hi, max(lo, int(float(get(k, str(d))))))          # noqa: E731
        self.watch, self.look, self.left, self.region = (blmon.truthy(get(k, "yes")) for k in ("dns_attack", "lookalikes", "old_records", "countries_check"))
        self.words = [w.lower() for w in blmon._csv(get("lookalike_words", "mail, webmail, login, support, billing, secure, account, my"))][:30]
        self.names_file = get("names_file", "/etc/blmon/dns-names.txt")
        self.countries = [c.upper() for c in blmon._csv(get("countries", "MY, SG, HK, JP, AU, IN, GB, DE, US"))][:15]
        bad = [c for c in self.countries if c not in COUNTRY]
        if bad:
            raise ValueError(f"[security] countries: unknown code {', '.join(bad)[:60]}")
        self.region_every = num("countries_minutes", 30, 15, 1440) * 60
        self.outside = blmon.truthy(get("outside_check", "yes"))         # 连不到时从外面再确认
        sub = lambda n: {k.strip(): (v or "").strip() for k, v in (cp["security." + n].items() if cp.has_section("security." + n) else ())}        # noqa: E731
        self.cve, self.pages = (blmon.truthy(get(k, "yes")) for k in ("vulnerabilities", "page_changes"))
        self.feeds = sub("sources")
        self.exposed = sub("exposed")
        self.online = blmon.truthy(get("online", "yes"))              # 自己上网更新知识；关了就连漏洞名单也不下载
        self.cve = self.cve and self.online
        self.severe = min(10.0, max(4.0, float(get("severe_score", "9"))))
        self.done = {k.upper(): v for k, v in sub("done").items()}
        self.page_ok = {k.lower(): v for k, v in sub("pages").items()}
        low = {k.lower(): k for k in blcve.PRODUCTS}
        self.products = dict({k: "" for k in blcve.PRODUCTS}, **{low.get(k.lower(), k): v for k, v in sub("products").items()})
        self.known = {k.lower().rstrip("."): (v or "").strip() for k, v in (cp["security.known"].items() if cp.has_section("security.known") else ())}
        self.zones = [z.lower().rstrip(".") for z in core.authdns_zones or {}]
        own = [registrable(d) for d in blmon._csv(get("domains").lower())]
        if not own:         # 没指定：有邮件检查的域名和发件人的域名；太短的名字到处都有相似的，不自动选
            own = [registrable(d) for d, dc in core.domains.items() if {"spf", "dmarc", "mx", "dkim"} & set(dc.get("checks") or ())]
            frm = str((dict(core.notifiers).get("email") or {}).get("from") or "").rpartition("@")[2]
            own += [registrable(frm)] if "." in frm else []
            own = [d for d in dict.fromkeys(own) if len(d.split(".")[0]) >= 8][:3]
        self.domains = list(dict.fromkeys(own))[:6]
        self.own = set(self.domains) | {registrable(d) for d in list(core.domains) + self.zones}


# =========================================================================== 1. 像不像被攻击
def servers(cfg, cache):
    """[(名称, IP, 用来问的区域)]，每台 name server 一行"""
    out = {}
    for zone, specs in (cfg.authdns_zones or {}).items():
        for sp in specs:
            name, ips = blmon.parse_ns_spec(sp)
            for ip in ips or blmon._ns_addrs(cfg, name, cache)[0]:
                if ":" not in ip:
                    out.setdefault(ip, (name, ip, zone))
    return list(out.values())


def _burst(ip, zone, port=53, n=3, timeout=2):
    ok = []
    for i in range(n):
        if i:
            time.sleep(.3)
        r = blmon.soa_query(ip, zone, timeout, 1, port)
        # SERVFAIL 多半是后端忙不过来，算没答好；其余有回应就算通
        if r["status"] == "ok" or r["status"] == "lame" and r["detail"] != "SERVFAIL":
            ok.append(r["ms"])
    return ok


def watch_round(cfg, cache, control, n=3):
    """每台 name server 连问 3 次 UDP；一次都没答的再试 TCP。同时问几台外面的服务器作对照"""
    L = servers(cfg, cache)
    ctl = [(c.partition("@")[0], int(c.partition("@")[2] or 53)) for c in control[:3]]
    with Pool(max(1, len(L) + len(ctl))) as ex:
        a = [ex.submit(_burst, ip, zone, 53, n) for _, ip, zone in L]
        b = [ex.submit(_burst, ip, ".", port, n) for ip, port in ctl]
        got, ref = [f.result() for f in a], [f.result() for f in b]
        dead = [i for i, g in enumerate(got) if not g]

        def tcp(i):
            try:
                return bool(blext.tcp_soa(L[i][1], L[i][2], 3))
            except Exception:  # noqa  连不上就是不通
                return False
        t = dict(zip(dead, ex.map(tcp, dead)))
        part = [i for i, g in enumerate(got) if g and len(g) < n]          # 只丢了一部分：3 次太少说不准，再多问 7 次才算
        for i, g in zip(part, ex.map(lambda i: _burst(L[i][1], L[i][2], 53, 7), part)):
            got[i] = got[i] + g
    return {"ns": {ip: {"name": name, "n": n + 7 * (i in part), "ok": len(g), "ms": statistics.median(g) if g else None, "tcp": t.get(i)}
                   for i, ((name, ip, _), g) in enumerate(zip(L, got))},
            "control": [len(g) / n for g in ref]}


def watch_judge(rounds, usual, blocked=(), fine=()):
    """rounds = 最近几轮（旧的在前），usual = {ip: (平常, 上限)} → {"kind": ok / attack / down / blind, "rows", "text"}。
    attack = 至少两台同时出现（一台慢、另一台断线是两件事，不算）“还活着但很吃力”的样子；全部干脆不应答比较像断线或关机，不叫攻击
    fine = 刚从外面问过、每次都有回答的 IP：只是丢了一部分的话，丢在这台监控的路上，不算 name server 的问题
    每一轮都用新的证据重新判断，不沿用上一轮的结论。sure = 有直接的迹象（TCP 通但 UDP 不通、变慢、丢一半以上）"""
    last = rounds[-3:]
    ctl = [x for r in last for x in r["control"]]
    blind = bool(ctl) and sum(ctl) / len(ctl) < .8
    rows = []
    for ip, cur in last[-1]["ns"].items():
        h = [r["ns"][ip] for r in last if ip in r["ns"]]
        n, ok = sum(x["n"] for x in h), sum(x["ok"] for x in h)
        ms = [x["ms"] for x in h if x["ms"] is not None]
        ms = statistics.median(ms) if ms else None
        norm, high = usual.get(ip) or (None, None)
        loss = 1 - ok / n if n else 0
        if not ok and not cur["tcp"] and ip in blocked:
            st, t = "blocked", "path from here blocked, not counted"
        elif not ok:
            st, t = ("strained", "no answer over UDP, but TCP works") if cur["tcp"] else ("down", "no answer over UDP or TCP")
        elif loss >= .2 and n - ok >= 3:
            st, t = ("path", f"{loss:.0%} of queries lost from here, answers normally from outside") if ip in fine else ("strained", f"{loss:.0%} of queries lost")
        elif high and ms > high:
            st, t = "strained", f"{ms:.0f} ms, usually {norm:.0f} ms"
        else:
            st, t = "ok", f"{ms:.0f} ms" + (f", usually {norm:.0f} ms" if norm is not None else "")
        rows.append({"name": cur["name"], "ip": ip, "st": st, "text": t, "sure": st == "strained" and (not ok or loss >= .5 or loss < .2), "loss": round(loss, 2), "ms": ms, "usual": norm})
    hard, gone = [r for r in rows if r["st"] == "strained"], [r for r in rows if r["st"] == "down"]
    sick = hard + gone
    if blind:
        return {"kind": "blind", "rows": rows, "text": "This server's own internet connection is losing DNS traffic, so nothing can be said about our name servers."}
    if len(last) >= 2 and len(hard) >= 2 and len(sick) >= .4 * sum(r["st"] != "blocked" for r in rows):
        return {"kind": "attack", "rows": rows, "sure": any(r["sure"] for r in hard), "text": f"Possible attack or overload: {len(hard)} of {len(rows)} name servers are struggling at the same time ("
                + "; ".join(f"{r['name']}: {r['text']}" for r in hard[:5]) + "). DNS servers elsewhere answer normally."}
    if sick:
        return {"kind": "down", "rows": rows, "text": f"{len(sick)} of {len(rows)} name servers in trouble ({'; '.join(r['name'] + ': ' + r['text'] for r in sick[:5])}). No sign of an attack."}
    lossy = [r for r in rows if r["st"] == "path"]
    if lossy:
        return {"kind": "ok", "rows": rows, "text": f"{', '.join(r['name'] for r in lossy)}: some queries lost on the way from this server. Same servers answer normally from outside."}
    n = sum(r["st"] == "blocked" for r in rows)
    return {"kind": "ok", "rows": rows, "text": f"All {len(rows) - n} name servers that this server can reach answer normally." if n else f"All {len(rows)} name servers answer normally."}


# =========================================================================== 2. 相似的域名
KEYS = {"q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "awdx", "d": "sefc", "f": "drgv",
        "g": "fthb", "h": "gyjn", "j": "hukm", "k": "jil", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk"}
LOOKS = {"o": ("0",), "0": ("o",), "l": ("1", "i"), "i": ("1", "l"), "1": ("l", "i"), "e": ("3",), "a": ("4",), "s": ("5",), "m": ("rn",), "w": ("vv",), "d": ("cl",), "g": ("q",), "b": ("8",)}
CYR = {"a": "а", "c": "с", "e": "е", "i": "і", "o": "о", "p": "р", "x": "х", "y": "у", "s": "ѕ", "j": "ј"}
ENDS = ("com", "net", "org", "co", "com.sg", "sg", "net.sg", "com.my", "my", "net.my", "asia", "info", "biz", "io", "cc", "me", "xyz", "online", "site", "top", "shop", "store", "cloud", "app",
        "email", "support", "live", "club", "tech", "website", "space", "link", "click", "help", "services", "co.id", "id", "com.hk", "hk", "com.au", "in", "cn", "com.cn", "us", "co.uk", "eu")


def variants(domain, words=()):
    """{相似的域名: 哪里不一样}。最像的先放"""
    label, _, end = domain.partition(".")
    ends = [end] + (["com"] if end != "com" else [])
    v = {}

    def add(x, how, where=ends):
        if 2 < len(x) <= 63 and x != label and not x.startswith("-") and not x.endswith("-"):
            for e in where:
                v.setdefault(f"{x}.{e}", how)
    for i, c in enumerate(label):
        for g in LOOKS.get(c, ()):
            add(label[:i] + g + label[i + 1:], f"{c} written as {g}")
    for c, g in CYR.items():
        if c in label:
            try:
                add(label.replace(c, g).encode("idna").decode(), f"foreign letter that looks like {c}")
            except UnicodeError:
                pass
    for i in range(len(label)):
        add(label[:i] + label[i + 1:], "one letter missing")
        add(label[:i] + label[i] + label[i:], "one letter doubled")
        if i + 1 < len(label):
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:], "two letters swapped")
            add(label[:i + 1] + "-" + label[i + 1:], "hyphen added")
    for e in ENDS:
        if e != end:
            v.setdefault(f"{label}.{e}", f"same name ending in .{e}")
    for w in words:
        for x in (f"{label}-{w}", f"{w}-{label}", label + w, w + label):
            add(x, f"our name with “{w}” added")
    for i, c in enumerate(label):
        for k in KEYS.get(c, ""):
            add(label[:i] + k + label[i + 1:], "neighbouring key typed", ends[:1])
    v.pop(domain, None)
    return v


GONE = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoMetaqueries)


def _q(res, name, kind):
    """[文字]；没有 = []；查不到结果（超时、SERVFAIL）抛异常"""
    try:
        return [r.to_text() for r in res.resolve(name, kind)]
    except GONE:
        return []


def _reg(cfg, d):
    """注册日期（RDAP）。只问域名本身，查不到就不写"""
    try:
        blmon.rdap_expiry(cfg, d)                       # 顺便载入各后缀的 RDAP 地址
        base = blmon._RDAP_BOOT.get(d.rsplit(".", 1)[-1])
        for e in (blmon._http_json(base.rstrip("/") + "/domain/" + d, cfg.probe_timeout) if base else {}).get("events", []):
            if str(e.get("eventAction", "")).lower() == "registration":
                return blmon.parse_any_date(e.get("eventDate", ""))
    except Exception:  # noqa
        pass
    return None


def look_scan(cfg, res, sec, old, limit=240):
    """→ {"t", "n", "err", "cands", "items": {域名: {...}}}。太多查不到结果时抛 ValueError，旧结果保留"""
    now, end = time.time(), time.time() + limit
    want = {}
    for d in sec.domains:
        for x, how in variants(d, sec.words).items():
            if x not in sec.own:
                want.setdefault(x, (d, how))
    ours = {b for d in sec.own for b in [d]}

    def one(x):
        if time.time() > end:
            return x, None
        for _ in range(2):
            try:
                ns = sorted(n.lower().rstrip(".") for n in _q(res, x, "NS"))
                if not ns:
                    return x, {}
                mx = [m.split()[-1].lower().rstrip(".") for m in _q(res, x, "MX")]
                spf = next((t for t in _q(res, x, "TXT") if "v=spf1" in t.lower()), "")
                return x, {"ns": ns[:4], "mx": [m for m in mx if m][:3], "spf": bool(spf) and not re.search(r"v=spf1\s+-all", spf.lower()), "web": bool(_q(res, x, "A"))}
            except (dns.exception.DNSException, OSError):
                continue
        return x, None
    with Pool(12) as ex:
        got = dict(ex.map(one, want))
    miss = [x for x, r in got.items() if r is None]
    if len(miss) > .3 * max(1, len(got)):
        raise ValueError(f"{len(miss)} of {len(got)} lookups had no answer")
    before, seen, items = (old or {}).get("items") or {}, set((old or {}).get("cands") or ()), {}
    for x, r in got.items():
        o = before.get(x)
        if not r:                                   # 查不到结果：保持原样；没注册：连续三次才忘掉，免得时有时无重复告警
            if o and (r is None or o.get("off", 0) < 2):
                items[x] = dict(o, off=o.get("off", 0) + (r is not None))
            continue
        i = dict(r, like=want[x][0], how=want[x][1], mail=bool(r["mx"] or r["spf"]), first=(o or {}).get("first") or round(now), reg=(o or {}).get("reg"),
                 own=all(registrable(n) in ours for n in r["ns"]))
        # 第一次扫到的（刚开始监控、刚加了域名或词）当作早就存在；之后才出现、或后来才能收发信的，才算新的
        i["old"] = x not in seen if o is None else (o.get("old", True) and (o.get("mail") or not i["mail"]))
        items[x] = i
    ask = [x for x, i in sorted(items.items(), key=lambda y: (y[1]["old"], not y[1]["mail"])) if i["mail"] and not i["own"] and not i["reg"]][:12]
    with Pool(4) as ex:
        for x, t in zip(ask, ex.map(lambda x: _reg(cfg, x) if time.time() < end + 20 else None, ask)):
            items[x]["reg"] = t
    return {"t": round(now), "n": len(got), "miss": len(miss), "err": "", "cands": sorted(set(want) - (set(miss) - seen)), "items": items}


def shown(d):
    """xn-- 开头的写回看得到的样子"""
    if not d.startswith("xn--") and ".xn--" not in d:
        return d
    try:
        return f"{d.encode().decode('idna')} ({d})"
    except UnicodeError:
        return d


def look_words(i):
    m = "can receive mail" if i["mx"] else "is set up to send mail"
    return f"looks like {i['like']} ({i['how']}) and {m}" + (f"; registered {time.strftime('%d %b %Y', time.localtime(i['reg']))}" if i.get("reg") else "")


def look_found(st, known):
    return {f"look|{x}": (x, "warn", look_words(i)) for x, i in (st.get("items") or {}).items() if i["mail"] and not i["old"] and not i["own"] and x not in known}


# =========================================================================== 3. 没人要的记录
NAMES = """www mail webmail smtp pop pop3 imap mx mx1 mx2 autodiscover autoconfig ftp sftp ns ns1 ns2 ns3 dns dns1 dns2 vpn remote portal my login sso auth id accounts
admin panel cpanel whm webdisk plesk support help helpdesk ticket status monitor zabbix grafana nagios noc kb wiki docs intranet extranet hr crm erp billing pay payment invoice shop store cart
blog news forum community events careers jobs go app apps m mobile api api2 dev test staging stage uat qa demo beta sandbox old new legacy backup archive web web1 web2 www1 www2 www3 home
cdn static assets img images media files download downloads upload share cloud drive git gitlab jenkins ci registry docker db sql mysql mssql oracle proxy gateway fw firewall router
secure ssl owa exchange lync sip voip pbx meet teams chat video stream live tv radio survey forms form marketing promo campaign email newsletter mailer track click links link partner partners
reseller customer customers client clients member members hosting host server server1 server2 vps sg hk id th ph vn jp us uk global asia corp office branch lab labs training learn lms""".split()
# 名字没了、谁都能再申请到的服务
CLOUD = ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "azureedge.net", "azurefd.net", "blob.core.windows.net", "azure-api.net", "elasticbeanstalk.com",
         "s3.amazonaws.com", "herokuapp.com", "herokudns.com", "github.io", "netlify.app", "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "wordpress.com", "myshopify.com",
         "zendesk.com", "freshdesk.com", "statuspage.io", "surge.sh", "readthedocs.io", "ghost.io", "wpengine.com", "fly.dev", "onrender.com")
# 域名还解析得到，但网页说“这里没有网站”
PRINTS = (("github.io", "There isn't a GitHub Pages site here"), ("amazonaws.com", "NoSuchBucket"), ("herokuapp.com", "No such app"), ("herokudns.com", "No such app"),
          ("myshopify.com", "Sorry, this shop is currently unavailable"), ("surge.sh", "project not found"), ("netlify.app", "Not Found - Request ID"), ("ghost.io", "Site unavailable"),
          ("readthedocs.io", "unknown to Read the Docs"), ("wordpress.com", "Do you want to register"))


def read_names(path, zones):
    """名单文件：一行一个名字，或直接是 pdnsutil list-zone 的输出（只看第一栏）"""
    out = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                n = (ln.split() or [""])[0].strip().lower().rstrip(".")
                if HOST.fullmatch(n) and any(n.endswith("." + z) for z in zones):
                    out.add(n)
                if len(out) >= 5000:
                    break
    except OSError:
        pass
    return out


def public_ip(host, port):
    """主机名 → 一个公网地址；只要有一个是内网 / 本机地址就拒绝。别人控制的域名可以指去内网，不能让这台 VM 替他去开"""
    ips = {a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    if not ips or any(not ipaddress.ip_address(i.split("%")[0]).is_global for i in ips):
        raise ValueError("not a public address")
    return sorted(ips, key=lambda i: ":" in i)[0]


def _page(host, hops=3):
    """外面的网页：每一跳都只连公网地址、只连 80 / 443，内容只拿来比对文字"""
    url = f"http://{host}/"
    try:
        for _ in range(hops + 1):
            u = urllib.parse.urlsplit(url)
            tls = u.scheme == "https"
            port = u.port or (443 if tls else 80)
            if u.scheme not in ("http", "https") or not u.hostname or port not in (80, 443):
                return ""
            s = socket.create_connection((public_ip(u.hostname, port), port), 6)       # 连刚才查过的那个地址，不再查第二次
            c = http.client.HTTPConnection(u.hostname, port, timeout=6)
            try:
                c.sock = ssl._create_unverified_context().wrap_socket(s, server_hostname=u.hostname) if tls else s
                c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"User-Agent": "blmon", "Connection": "close"})
                r = c.getresponse()
                to = r.getheader("Location")
                if r.status in (301, 302, 303, 307, 308) and to:
                    url = urllib.parse.urljoin(url, to)
                    continue
                return r.read(60000).decode("utf-8", "replace")
            finally:
                c.close()
                s.close()
    except Exception:  # noqa
        pass
    return ""


def left_scan(cfg, res, sec, limit=280):
    """→ {"t", "n", "names", "file", "miss", "rows": [{name, to, why, level}]}"""
    end, zones = time.time() + limit, list(dict.fromkeys(sec.domains + sec.zones))
    listed = read_names(sec.names_file, zones)
    names = list(dict.fromkeys(sorted(listed) + [f"{w}.{z}" for z in zones for w in NAMES]))

    def gone(host):
        """True = 查得到结论：不存在。要两次都这么说"""
        for _ in range(2):
            try:
                res.resolve(host, "A", raise_on_no_answer=False)
                return False
            except dns.resolver.NXDOMAIN:
                time.sleep(.2)
        return True

    def claim(host):
        """→ (级别, 说明)：别人能不能把它拿走"""
        if any(host == c or host.endswith("." + c) for c in CLOUD):
            return "bad", "a cloud service name that no longer exists; anyone may be able to claim it and run a site under our name"
        base = registrable(host)
        if base not in sec.own and base != host and gone(base) or base == host:
            return "bad", f"{base} is not registered any more; whoever registers it takes this name over"
        return "warn", "a host that no longer exists"

    def one(n):
        """→ (查到没有, 问题)"""
        if time.time() > end:
            return None, []
        out = []
        try:
            cn = _q(res, n, "CNAME")
            if cn:
                to = cn[0].lower().rstrip(".")
                if gone(to):
                    lv, why = claim(to)
                    out.append({"name": n, "to": to, "why": why, "level": lv})
                else:
                    mark = next((m for c, m in PRINTS if to.endswith(c)), None)
                    if mark and mark in _page(n):
                        out.append({"name": n, "to": to, "why": "a cloud service that says there is no site here; anyone may be able to claim it", "level": "bad"})
                return True, out
            for ns in _q(res, n, "NS") if n in listed else ():
                h = ns.lower().rstrip(".")
                if gone(h):
                    lv, why = claim(h)
                    out.append({"name": n, "to": h, "why": "delegated to " + why, "level": lv})
            return True, out
        except (dns.exception.DNSException, OSError):
            return None, []

    def base(z):
        out = []
        try:
            for h in _q(res, z, "NS"):
                h = h.lower().rstrip(".")
                if gone(h):
                    lv, why = claim(h)
                    out.append({"name": z, "to": h, "why": "a name server entry: " + why, "level": lv})
            for t in _q(res, z, "TXT"):
                t = t.replace('" "', "")           # 长记录会拆成几段，要接回去才看，不然名字会断在中间
                if "v=spf1" in t.lower():
                    for h in re.findall(r"(?:include:|redirect=)([a-z0-9._\-]+)", t.lower()):
                        if "." in h and gone(h.rsplit(".", 1)[1]):      # 连结尾都不存在：写错了，没有人能注册
                            out.append({"name": z, "to": h, "why": f"SPF entry {h} is not a valid name. Receivers may treat the whole SPF record as broken. Correct or remove the entry", "level": "warn"})
                        elif registrable(h) not in sec.own and gone(registrable(h)):
                            out.append({"name": z, "to": h, "why": f"an SPF entry for {registrable(h)}, which is not registered any more; whoever registers it can send mail as us", "level": "bad"})
        except (dns.exception.DNSException, OSError):
            return None, out
        return True, out
    with Pool(12) as ex:
        got = list(ex.map(one, names)) + list(ex.map(base, zones))
    miss = sum(g[0] is None for g in got)
    if miss > .3 * max(1, len(got)):
        raise ValueError(f"{miss} of {len(got)} lookups had no answer")
    rows = {(r["name"], r["to"]): r for _, L in got for r in L}
    return {"t": round(time.time()), "n": len(names), "file": len(listed), "zones": zones, "miss": miss, "err": "",
            "rows": sorted(rows.values(), key=lambda r: (r["level"] != "bad", r["name"]))}


def left_found(st, known):
    return {f"left|{r['name']}|{r['to']}": (r["name"], r["level"], f"points to {r['to']}: {r['why']}") for r in st.get("rows") or () if r["name"] not in known}


# =========================================================================== 4. 从不同国家看
def _api(url, body=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"User-Agent": "blmon", "Content-Type": "application/json", "Accept": "application/json"})
    with blmon.open_https(req, 15) as r:
        return json.loads(r.read(4 * 1024 * 1024).decode("utf-8", "replace"))


def measure(target, countries, server=None, wait=45):
    """→ {国家: ("ok" / "fail" / "none", 毫秒, 说明)}。none = 那边没有探针，或对方服务自己出错"""
    opt = {"query": {"type": "SOA"}}
    if server:
        opt["resolver"] = server
    m = _api(API, {"type": "dns", "target": target, "locations": [{"country": c, "limit": 1} for c in countries], "measurementOptions": opt})
    end = time.time() + wait
    while True:
        time.sleep(1)
        r = _api(f"{API}/{m['id']}")
        if r.get("status") != "in-progress":
            break
        if time.time() > end:
            break
    out = {c: ("none", None, "no probe there right now") for c in countries}
    for x in r.get("results") or ():
        c, q = (x.get("probe") or {}).get("country"), x.get("result") or {}
        if c not in out:
            continue
        ms = (q.get("timings") or {}).get("total") if isinstance(q.get("timings"), dict) else None
        if q.get("status") == "finished":
            code = q.get("statusCodeName") or ""
            soa = next((a["value"].split() for a in q.get("answers") or () if a.get("type") == "SOA"), None)
            good = code == "NOERROR" and soa
            out[c] = ("ok", ms, soa[2] if len(soa) > 2 else "") if good else ("fail", ms, code if code != "NOERROR" else "empty answer")
        elif q.get("status") == "failed" and q.get("failureSource") != "internal":
            out[c] = ("fail", None, "no answer")
    return out


def region_cost(sec, n):
    """一轮用掉几次免费额度（没登录每小时 250 次，留 100 次给 blpath），和实际间隔"""
    tests = len(sec.countries) * (n + len(sec.zones[:3]))
    return tests, max(sec.region_every, tests / 140 * 3600)


def region_scan(cfg, sec, cache):
    """每台 name server 从每个国家直接问一次；每个域名再经当地的解析器问一次"""
    L = servers(cfg, cache)[:10]
    jobs = [("ns", name, zone, ip) for name, ip, zone in L] + [("zone", z, z, None) for z in sec.zones[:3]]
    out = {"t": round(time.time()), "err": "", "countries": sec.countries, "ns": {}, "zone": {}}
    with Pool(3) as ex:
        for (kind, name, _, _), r in zip(jobs, ex.map(lambda j: measure(j[2], sec.countries, j[3]), jobs)):
            out[kind][name] = r
    return out


def region_found(st, mine_ok):
    """mine_ok = 从这台机器看现在正常的 name server。{key: (对象, 级别, 说明)}"""
    f, ns, zone = {}, st.get("ns") or {}, st.get("zone") or {}
    everywhere = set()
    for name, r in ns.items():
        seen = [v[0] for v in r.values() if v[0] != "none"]
        if len(seen) >= 3 and seen.count("fail") >= .8 * len(seen):
            everywhere.add(name)
            if name in mine_ok:             # 我们也连不到的，权威 DNS 检查已经在告警
                f[f"region|{name}"] = (name, "bad", f"answers this server but fails from {seen.count('fail')} of {len(seen)} countries; users outside may not reach it")
    for c in st.get("countries") or ():
        a = [(n, r[c]) for n, r in ns.items() if n not in everywhere and r.get(c, ("none",))[0] != "none"]
        bad = [n for n, v in a if v[0] == "fail"]
        z = [(n, r[c]) for n, r in zone.items() if r.get(c, ("none",))[0] != "none"]
        zbad = [n for n, v in z if v[0] == "fail"]
        if a and len(bad) >= 2 and len(bad) >= .5 * len(a):
            f[f"region|{c}"] = (COUNTRY[c], "warn", f"{len(bad)} of {len(a)} name servers do not answer from {COUNTRY[c]}: {', '.join(bad[:5])}")
        elif zbad and bad:
            f[f"region|{c}"] = (COUNTRY[c], "warn", f"{', '.join(zbad[:3])} does not resolve in {COUNTRY[c]}")
    return f


def region_line(st):
    """一句话"""
    if not st or not st.get("ns"):
        return "No result yet" if not (st or {}).get("err") else "The outside service did not answer"
    C = st["countries"]
    cells = {c: [r.get(c, ["none"])[0] for r in list(st["ns"].values()) + list(st["zone"].values())] for c in C}
    seen = [c for c in C if any(x != "none" for x in cells[c])]
    bad = [c for c in seen if "fail" in cells[c]]
    return f"{len(seen) - len(bad)} of {len(seen)} countries normal" + (f"; some failures from {', '.join(COUNTRY[c] for c in bad[:4])}" if bad else "")


# =========================================================================== 5. 登录页和证书
def page_list(x):
    """[(key, 名称, 网址)]：启用的登录页，加上证书清单里的网站（只看证书）。登录页没装或配置有错就只看网站"""
    out = []
    try:
        import uptime_probe as up
        for s in up.Cfg(os.environ.get("BLMON_UPTIME_INI") or "/etc/blmon/uptime.ini").services:
            if getattr(s, "enabled", True):
                out.append(("page:" + s.key, s.name, s.url, True))
    except Exception as e:  # noqa
        blmon.log.debug("login pages not readable: %s", type(e).__name__)
    have = {urllib.parse.urlsplit(u).netloc.lower() for _, _, u, _ in out}
    return out + [("site:" + h, h, f"https://{h}{'' if p == 443 else ':' + str(p)}/", False) for h, p, _ in x.sites if (h if p == 443 else f"{h}:{p}") not in have]


def fetch(url, timeout=10, hops=5):
    """跟着转址走到最后一页。→ (最后的网址, 状态码, 内容, 第一站的证书 DER)。证书对不对由别的检查负责，这里只取来比较"""
    ctx, der, home = ssl._create_unverified_context(), None, urllib.parse.urlsplit(url).hostname
    inside = None
    for _ in range(hops + 1):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("bad address")
        if u.hostname != home:                              # 被转去别的主机：公网的页面不能把我们带进内网
            if inside is None:
                try:
                    public_ip(home, 443)
                    inside = False
                except (ValueError, OSError):
                    inside = True
            if not inside:
                public_ip(u.hostname, u.port or 443)
        c = (http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout, context=ctx) if u.scheme == "https" else http.client.HTTPConnection(u.hostname, u.port, timeout=timeout))
        try:
            c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"User-Agent": "blmon", "Accept": "text/html,*/*", "Connection": "close"})
            if der is None and u.scheme == "https":
                der = c.sock.getpeercert(True) if c.sock else b""
            r = c.getresponse()
            to = r.getheader("Location")
            if r.status in (301, 302, 303, 307, 308) and to:
                url = urllib.parse.urljoin(url, to)
                continue
            return url, r.status, r.read(1024 * 1024).decode("utf-8", "replace"), der
        finally:
            c.close()
    raise ValueError("too many redirects")


def look_at(url, body):
    """页面的样子：最后停在哪台主机、标题、外来的脚本和表单送去哪里、看得到的字"""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    home = host if re.fullmatch(r"[0-9.]+", host) else registrable(host)

    def away(rx):
        out = set()
        for m in re.findall(rx, body, re.I):
            h = (urllib.parse.urlsplit(urllib.parse.urljoin(url, m.strip())).hostname or "").lower()
            if h and h != host and registrable(h) != home:
                out.add(h)
        return sorted(out)[:40]
    t = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
    text = re.sub(r"(?s)<[^>]+>", " ", re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", body))
    words_ = sorted({w for w in re.findall(r"[^\W\d_]{3,20}", text.lower())})[:300]
    return {"host": host, "title": " ".join((t.group(1) if t else "").split())[:120], "js": away(r"<(?:script|iframe)[^>]+src\s*=\s*[\"']?([^\"'\s>]+)"),
            "form": away(r"<form[^>]+action\s*=\s*[\"']?([^\"'\s>]+)") + away(r"http-equiv\s*=\s*[\"']?refresh[^>]+url=([^\"'\s>]+)"), "words": words_}


def page_diff(a, b):
    """→ [(级别, 哪里不一样)]"""
    out = []
    if a["host"] != b["host"]:
        out.append(("bad", f"the page now ends up on {b['host']} instead of {a['host']}"))
    new = [h for h in b["form"] if h not in a["form"]]
    if new:
        out.append(("bad", f"the page now sends visitors or what they type to {', '.join(new[:3])}"))
    new = [h for h in b["js"] if h not in a["js"]]
    if new:
        out.append(("bad", f"the page now loads code from {', '.join(new[:3])}, not seen before"))
    if a["title"] != b["title"]:
        out.append(("warn", f"the title changed from “{a['title'][:50]}” to “{b['title'][:50]}”"))
    x, y = set(a["words"]), set(b["words"])
    if len(x) >= 20 and len(x & y) < .4 * len(x):
        out.append(("warn", "most of the text on the page is different"))
    return out


def page_scan(pages, old, okd, now=None):
    """→ {key: {...}}。连不上 = 保持原样；第一次看到 = 记下来当平常的样子"""
    now = now or time.time()

    def one(p):
        key, name, url, full = p
        o = json.loads(json.dumps((old or {}).get(key) or {}))
        if o.get("url") != url:
            o = {"url": url}
        o["name"] = name
        try:
            end, code, body, der = fetch(url)
        except Exception as e:  # noqa
            o["err"] = type(e).__name__
            return key, o
        o.update(err="", t=round(now))
        if der:
            try:
                c, fp = blmon.parse_cert_der(der), hashlib.sha256(der).hexdigest()[:16]
                certs, last = o.setdefault("certs", {}), o.get("last")
                if fp not in certs:
                    rec = {"na": c["not_after"], "by": (c.get("issuer_org") or c.get("issuer") or "")[:60], "t": round(now)}
                    was = certs.get(last or "")
                    left = (was["na"] - now) / 86400 if was else 0
                    # 快到期、同一家签的 = 正常续期；头一天看到的几张都算本来就有的（负载均衡后面可能不止一张）
                    if not was or now - o.get("first", now) < 86400 or (left < max(35, .5 * was.get("life", 90)) and was["by"] == rec["by"]) or okd.get(key) == fp:
                        certs[fp], o["last"] = rec, fp
                        o.pop("cert", None)
                    else:
                        o["cert"] = dict(rec, id=fp, text=f"a new certificate from {rec['by'] or 'an unknown issuer'} appeared while the old one still had {left:.0f} days left"
                                         + (f" (it was from {was['by']})" if was["by"] != rec["by"] else ""))
                else:
                    o["last"] = fp
                    o.pop("cert", None)
                if o.get("last") == fp:
                    certs[fp].setdefault("life", round((c["not_after"] - now) / 86400))
                    o["certs"] = dict(sorted(certs.items(), key=lambda i: -i[1]["t"])[:12])
            except (ValueError, KeyError, TypeError):
                pass
        o.setdefault("first", round(now))
        if full and code == 200 and body.strip():             # 维护页、错误页由开得了开不了那边管
            s = look_at(end, body)
            s["id"] = hashlib.sha256(json.dumps([s["host"], s["js"], s["form"], s["title"]]).encode()).hexdigest()[:16]
            if not o.get("base") or okd.get(key) == s["id"]:
                o["base"] = s
            d = page_diff(o["base"], s)
            o["diff"], o["id"] = d, s["id"]
            if not d:                                          # 小改动慢慢跟上，不会越差越远
                o["base"] = s
        return key, o
    with Pool(6) as ex:
        return dict(ex.map(one, pages))


def page_found(st):
    f = {}
    for k, o in st.items():
        if o.get("err"):
            continue
        if o.get("diff"):
            lv = "bad" if any(d[0] == "bad" for d in o["diff"]) else "warn"
            f[f"page|{k}"] = (o["name"], lv, "possible tampering, please check: " + "; ".join(d[1] for d in o["diff"]))
        if o.get("cert"):
            f[f"pcert|{k}"] = (o["name"], "warn", "certificate changed unexpectedly, please check: " + o["cert"]["text"])
    return f


# =========================================================================== 资料文件（daemon 写，网页和报告读）
def load(cfg, name):
    try:
        with open(blmon._side_path(cfg, name + ".json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save(cfg, name, d):
    p = blmon._side_path(cfg, name + ".json")
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    try:
        s = os.stat(cfg.state_file)
        os.chmod(p + ".tmp", s.st_mode & 0o777)
        if os.geteuid() == 0:
            os.chown(p + ".tmp", s.st_uid, s.st_gid)
    except OSError:
        pass
    os.replace(p + ".tmp", p)


def lines(cfg, state, x, now=None, sec=None, cve=None):
    """报告和网页共用的几行：[(哪一项, 一句话, 级别)] 和要列出来的漏洞"""
    now, s = now or time.time(), x.sec
    d = load(cfg, "security") if sec is None else sec
    out = []
    old = lambda r, days: bool(r.get("t")) and now - r["t"] > days * 86400                                      # noqa: E731
    late = lambda r, days: f" (last checked {blmon.now_str(r['t'])}, out of date)" if old(r, days) else ""       # noqa: E731
    if s.watch and s.zones:
        w = d.get("watch") or {}
        out.append(("DNS attack signs", (w.get("text") or "No result yet") + late(w, 1 / 96), "na" if old(w, 1 / 96) else {"attack": "bad", "down": "warn", "blind": "na", "ok": "ok"}.get(w.get("kind"), "na")))
    if s.look and s.domains:
        L = d.get("look") or {}
        i = [v for k, v in (L.get("items") or {}).items() if not v["own"] and k not in s.known]
        new = [v for v in i if v["mail"] and not v["old"]]
        out.append(("Lookalike domains", (f"{len(new)} new that can handle mail, " if new else "No new ones that can handle mail, ") + f"{len(i)} registered in total{late(L, 2)}" if L.get("t") else
                    "No result yet", "warn" if new else "na" if old(L, 2) or not L.get("t") else "ok"))
    if s.left and (s.zones or s.domains):
        L = d.get("left") or {}
        r = [i for i in L.get("rows") or () if i["name"] not in s.known]
        out.append(("DNS records nobody uses", (f"{len(r)} point to something that no longer exists" if r else f"None found in {L['n']} names") + late(L, 9) if L.get("t") else "No result yet",
                    ("bad" if any(i["level"] == "bad" for i in r) else "warn") if r else "na" if old(L, 9) or not L.get("t") else "ok"))
    if s.region and s.zones:
        L = d.get("region") or {}
        out.append(("DNS seen from other countries", region_line(L) + late(L, .25), "na" if not L.get("ns") or old(L, .25) else "warn" if any(f["area"] == "region" for f in (state.get("find") or {}).values()) else "ok"))
    if s.pages:
        L = d.get("pages") or {}
        seen, odd = [o for o in L.values() if o.get("t")], [o for o in L.values() if o.get("diff") or o.get("cert")]
        out.append(("Login pages and certificates", (f"{len(odd)} changed unexpectedly" if odd else f"No unexpected change on {len(seen)} pages") if seen else "Waiting for network access to the pages",
                    "warn" if odd else "ok" if seen else "na"))
    todo = []
    if s.cve:
        c = load(cfg, "cve") if cve is None else cve
        L = sorted(blcve.current(c, s.products, s.done, s.severe), key=lambda i: -blcve.risk(i, s.exposed))
        good, text = blcve.fresh_text(c, now)
        ex, sv = [i for i in L if i["kind"] == "exploited"], [i for i in L if i["kind"] == "severe"]
        yes = [i for i in ex + sv if i["yes"]]
        cut = time.strftime("%Y-%m-%d", time.gmtime(now - 30 * 86400))
        un = [i for i in L if i["kind"] == "unscored" and i["yes"]]                                              # 确定中招、只是还没有人打分
        todo = [i for i in ex + sv if i["yes"] or i["new"] >= cut] + un
        t = (f"{len(yes)} affect our versions, " if yes else "") + f"{len(ex)} used in attacks and {len(sv)} severe to check" if ex or sv else "Nothing serious open for our products"
        t += f", {len(un)} without a score yet" if un else ""
        out.append(("Vulnerabilities", t + ". " + (text if not good or "not answering" in text else "Data is up to date.") if good else text,
                    ("bad" if any(i["yes"] for i in ex) else "warn" if todo else "ok") if good else "warn"))
    return out, todo
