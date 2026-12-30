#!/usr/bin/env python3
"""
blverify.py - 警报发出去之前的独立验证（v4.8）。

原则：
  * 换一个来源再问（别的 DNS、黑名单自己的服务器、第二个注册资料来源、外面的国家），不是同一个地方多问几次
  * 三种结果：same = 另一边也这么说；other = 另一边说没事；"" = 问不到
  * same 马上发。other 和 "" 先不发，过几分钟再查；到了 [verify] hold_minutes 还是这样就照样发，写明 “not confirmed”。
    所以真的故障最多晚这么久，绝不会一直藏着
"""
import email.utils
import re
import time
import urllib.request

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

import blmon

SAME, OTHER, UNSURE = "same", "other", ""
CLOCKS = ("https://api.globalping.io/v1/probes", "https://www.google.com/", "https://www.cloudflare.com/")

# 每一种警报：怎样确认、最多因此晚多久、还是分不出什么。“怎么处理”页和交付说明都用这一份
HOW = {
    "ns/soa": ("Three failed rounds from here, a control test with root name servers, then the same server is asked from up to four countries.", "about 30 seconds after the third round",
               "If the outside service gives no clear answer, the alert is sent as critical and says so."),
    "dns": ("Failed rounds over UDP and TCP, a control test, and the view from other countries for our own name servers.", "about 30 seconds", "For a DNS server that serves none of our zones there is only the view from here."),
    "public dns": ("The failing resolver is asked again after 10 seconds, then two other public resolvers and resolvers in up to four countries.", "about 1 minute", "How many users are affected."),
    "blacklist": ("Asked twice, then the blacklist's own server is asked directly, and the list is tested with an address that must never be listed.", "the hold time below", "Why the address was listed; only the list owner knows."),
    "ptr": ("Asked twice, then again through independent public resolvers.", "the hold time below", "Whether the change was planned."),
    "smtp": ("Failed rounds from here, a control test, then a connection to the same port from other countries.", "about 30 seconds", "Many networks block port 25, so an unclear outside result is possible. The alert then says so."),
    "mail server": ("Failed rounds from here, a control test, then for closed ports a connection from other countries.", "about 30 seconds", "What the server sees; that is in Zabbix and in its own logs."),
    "cert": ("The certificate is read twice, 30 seconds apart, and this server's clock is compared with public servers.", "30 seconds", "Whether a new certificate is already waiting to be installed."),
    "website certificate": ("Read twice through different DNS resolvers, and this server's clock is compared with public servers.", "15 seconds", "Whether a renewal is already ordered."),
    "registration expiry": ("RDAP and whois are compared when both answer, and this server's clock is checked.", "the hold time below", "Whether the renewal is already paid but not yet shown by the registry."),
    "domain blacklist": ("The blacklist's own server is asked directly.", "the hold time below", "Why the domain was listed."),
    "dns records": ("Read again through independent public resolvers.", "the hold time below", "Whether the change was planned."),
    "mx": ("Read through our own and through independent public resolvers; only what both show counts.", "5 to 10 minutes", "Whether mail is really lost."),
    "delegation": ("Asked at the registry's own servers and at every name server, twice, 5 minutes apart.", "5 minutes", "Whether the change was planned."),
    "mail acceptance": ("Only for domains the server accepted before, and refused twice in a row.", "5 minutes", "Whether someone removed the domain on purpose."),
    "dnssec": ("Every name server is asked directly, twice, and this server's clock is compared with public servers.", "one more round", "Whether the registrar is changing the key right now."),
    "possible dns attack": ("Three rounds over UDP, TCP as a second protocol, control servers elsewhere, and the view from other countries.", "about 30 seconds", "Who sends the traffic. The Network team can see that."),
    "dns from abroad": ("Seen in two rounds in a row, compared across countries.", "10 minutes", "Whether only that one test point has a problem."),
    "login page changed": ("Seen in two rounds in a row.", "5 minutes", "Whether the change was planned; ask the owner of the page."),
    "unused dns record": ("Looked up twice, then again through independent public resolvers.", "a few minutes", "Whether someone still needs the name."),
    "lookalike domain": ("Taken from the registry and DNS.", "none", "What the owner of that domain intends."),
    "microsoft": ("Taken from Microsoft's own data; there is no second source.", "none", "How Microsoft reached its rating."),
    "vulnerability": ("Taken from public lists and compared with the version entered in Settings.", "none", "The version really installed, if the entry in Settings is old."),
    "mail flow": ("A real test mail that did not arrive in time, measured from start to end.", "none", "Which server held it; check message tracking."),
    "login page": ("Opened again after 5 seconds and in the next round, with public sites as a control.", "one round", "Whether other networks can open the page."),
}
DNSISH = ("Read again through independent public resolvers.", "the hold time below", "Whether the change was planned.")


def how(cat):
    c = (cat or "").lower()
    if c.startswith("cert"):
        c = "cert"
    if c in ("spf", "dmarc", "mta-sts", "tls-rpt", "dane") or c.startswith("dkim"):
        return DNSISH
    return HOW.get(c)


def second(servers):
    """第二组解析器（和平常用的本机 unbound 无关）。写法 IP 或 IP@端口"""
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [s.partition("@")[0] for s in servers]
    r.nameserver_ports = {s.partition("@")[0]: int(s.partition("@")[2] or 53) for s in servers}
    r.timeout, r.lifetime, r.cache = 3, 8, None
    return r


# =========================================================================== 先不发 / 照样发
def settle(state, key, verdict, hold, now=None):
    """→ (可以发了吗, 确认到什么程度)。只在主线程调用"""
    now = now or time.time()
    d = state.setdefault("doubt", {})
    for k in [k for k, v in d.items() if now - v["last"] > 86400]:
        del d[k]
    if verdict == SAME:
        d.pop(key, None)
        return True, ""
    v = d.setdefault(key, {"t": now, "last": now})
    v["last"] = now
    if now - v["t"] >= hold:
        d.pop(key, None)
        return True, ("Not confirmed: a second source says there is no problem, but it was seen again and again from here for " if verdict == OTHER else "Not confirmed: no second source answered for ") + f"{max(1, round((now - v['t']) / 60))} min."
    return False, ""


def forget(state, keys):
    d = state.get("doubt") or {}
    for k in keys:
        d.pop(k, None)


# =========================================================================== 黑名单：直接问名单自己的服务器
class Lists:
    """一轮检查用一个：同一份名单的服务器地址只找一次，连不上几次就不再试"""

    def __init__(self, res, timeout=3):
        self.res, self.to, self.ns, self.miss, self.sane = res, timeout, {}, {}, {}

    def servers(self, zone):
        if zone not in self.ns:
            out, z = [], zone
            while z.count(".") >= 1 and not out:
                try:
                    for r in list(self.res.resolve(z, "NS"))[:3]:
                        try:
                            out.append(self.res.resolve(r.target, "A")[0].address)
                        except dns.exception.DNSException:
                            pass
                except dns.exception.DNSException:
                    pass
                z = z.partition(".")[2]
            self.ns[zone] = out[:3]
        return self.ns[zone]

    def ask(self, name, zone, rd="A"):
        """→ listed / clean / ""。zone 里可能有私人钥匙，所以绝不写进日志"""
        if self.miss.get(zone, 0) >= 3:
            return ""
        for ip in self.servers(zone):
            try:
                m = dns.query.udp(dns.message.make_query(f"{name}.{zone}", rd), ip, timeout=self.to)
            except (OSError, dns.exception.DNSException):
                continue
            if m.rcode() == dns.rcode.NXDOMAIN:
                return "clean"
            codes = [i.address for r in m.answer if r.rdtype == dns.rdatatype.A for i in r]
            if m.rcode() == dns.rcode.NOERROR and codes:
                bad = any(not c.startswith("127.") or any(blmon.ipaddress.ip_address(c) in n for n in blmon.ERROR_NETS) for c in codes)
                return "" if bad else "listed"
            if m.rcode() == dns.rcode.NOERROR and m.flags & dns.flags.AA:
                return "clean"
        self.miss[zone] = self.miss.get(zone, 0) + 1
        return ""

    def check(self, name, zone, want, control="1.0.0.127"):
        """want = listed / clean。→ 结果 + 一句说明"""
        if want == "listed" and control:
            if zone not in self.sane:
                self.sane[zone] = self.ask(control, zone)
            if self.sane[zone] == "listed":
                return OTHER, ""                 # 连绝不该列的地址都说“列了”：名单本身坏了
        got = self.ask(name, zone)
        if not got:
            return UNSURE, ""
        return (SAME, "Confirmed by asking the list's own server directly.") if got == want else (OTHER, "")


def ptr(res2, ip, expect, st):
    r = blmon.ptr_lookup(res2, ip, expect)["status"]
    return (UNSURE, "") if r == "error" else (SAME, "Confirmed by independent public DNS.") if r == st else (OTHER, "")


# =========================================================================== 域名记录
def domain_news(cfg, state, results):
    """这次刚变坏的（和上次不一样的）→ [(scope, key)]"""
    out, sm = [], state.get("mail") or {}
    for (scope, key), r in results.items():
        old = (sm.get(scope) or {}).get(key)
        if "snap" in r:
            if old and "snap" in old and blmon.records_diff(old["snap"], r["snap"]):
                out.append((scope, key))
        elif r["status"] in blmon.MAIL_BAD and (not old or blmon._sig(r["status"], r["issues"]) != blmon._sig(old.get("status", "ok"), old.get("issues"))):
            out.append((scope, key))
    return out


def domain(cfg, res, res2, state, scope, key, r):
    """→ (结果, 说明)"""
    d, base = scope[1:], key.partition(":")[0]
    dc = cfg.domains.get(d)
    if not dc or base not in blmon.DOMAIN_FUNCS:
        return SAME, ""
    if base == "dbl":
        L, got = Lists(res), []
        for i in r["issues"]:
            z = i[0].partition(":")[2]
            got.append(L.check(d, cfg.query_zone(z), "listed", "invalid" if "spamhaus" in z else "")[0])
        return (SAME, "Confirmed by asking the list's own server directly.") if SAME in got else (OTHER if OTHER in got else UNSURE, "")
    if base == "expiry":
        return expiry(cfg, d, r)
    try:
        q = blmon.DOMAIN_FUNCS[base](cfg, res2, d, dc)
    except Exception:  # noqa
        return UNSURE, ""
    q = q if "status" in q else q.get(key) or {"status": "error"}
    if q["status"] == "error":
        return UNSURE, ""
    if "snap" in r:
        return (SAME, "Confirmed by independent public DNS.") if "snap" in q and not blmon.records_diff(r["snap"], q["snap"]) else (OTHER, "")
    return (SAME, "Confirmed by independent public DNS.") if q["status"] == r["status"] else (OTHER, "")


def expiry(cfg, d, r):
    m = re.search(r"\((\d{4}-\d\d-\d\d), source (\w+)\)", " ".join(i[2] for i in r["issues"]))
    if not m or m.group(2) == "config":
        return SAME, ""
    fn = blmon.whois_expiry if m.group(2) == "RDAP" else blmon.rdap_expiry
    try:
        ts = fn(cfg, d)[0]
    except Exception:  # noqa
        ts = None
    if not ts:              # 日期是注册局自己给的，只有一个来源也算事实，只是写明
        return SAME, f"Read from {m.group(2)}; no second registry source answered."
    a, b = m.group(1), time.strftime("%Y-%m-%d", time.gmtime(ts))
    return (SAME, "RDAP and whois agree.") if abs(blmon._date_ts(a) - blmon._date_ts(b)) <= 2 * 86400 else (OTHER, "")


# =========================================================================== 公共 DNS
def public_dns(cfg, st, ev, old, outside, countries, others=("9.9.9.9", "208.67.222.222"), wait=10):
    """公共 DNS 查不到：再问一次同一台、另外两家、外面几个国家。直接改 st，返回剩下的变化"""
    ed = st.get("extdns") or {}
    bad = {d: x for d, x in ed.items() if x["status"] == "bad"}
    if not bad:
        return ev
    new = [d for d in bad if (old.get(d) or {}).get("status") != "bad"]
    drop = set()
    if new:
        time.sleep(wait)
    outside.ask([f"res|0|{d}" for d in bad], countries)
    for d, x in bad.items():
        fails = [f for f in x["detail"].split("; ") if not f.endswith(" works")]
        if d in new:
            again = [blmon.pubdns_probe(f.split(" ")[0], d, 4, bool(x.get("had"))) for f in fails]
            fails = [a["detail"] for a in again if not a["ok"]]
            if not fails:
                x.update(status="ok", detail="Resolved on the second attempt", some=False)
                drop.add(d)
                continue
            good = [s for s in re.findall(r"[0-9a-f.:]{7,}(?= works|, )", x["detail"].split("; ")[-1])] if x["detail"].endswith(" works") else []
            x["detail"] = "; ".join(fails) + (f"; {', '.join(good)} works" if good else "")
        s, v = outside.get(f"res|0|{d}")
        silent = all("timeout/error" in f for f in fails)
        if s == "up" and silent:             # 公共解析器只是不回我们，别处都查得到
            x.update(status="ok", some=False, detail=f"Resolves in {v['ok']} of {v['n']} places outside; the public resolvers do not answer this monitoring server")
            drop.add(d)
            continue
        note = {"up": f"Resolvers in {v.get('ok')} of {v.get('n')} places outside still find it", **dict.fromkeys(("down", "part"), f"Also fails in {v.get('n', 0) - v.get('ok', 0)} of {v.get('n')} places outside")}.get(s, "") if not any("no address" in f for f in fails) else ""
        if d in new:
            o = [r for r in others if blmon.pubdns_probe(r, d, 3, bool(x.get("had")))["ok"]]
            x["proof"] = "Asked twice. " + (f"Two other public resolvers were asked: {len(o)} of {len(others)} find it. ") + (note + "." if note else "The view from other countries is not available.")
        else:
            x["proof"] = (old.get(d) or {}).get("proof", "")
    return [e for e in ev if e[0] not in drop] + [(d, (old.get(d) or {}).get("status"), "ok", ed[d]["detail"]) for d in drop if (old.get(d) or {}).get("status") == "bad"]


# =========================================================================== 时钟
_CLOCK = {"t": 0.0, "v": None}


def clock_skew():
    """这台机器的时钟比公开网站快几秒（负数 = 慢）；问不到 = None。证书、签名、域名到期都靠时钟"""
    if time.time() - _CLOCK["t"] < 3600 and _CLOCK["v"] is not None:
        return _CLOCK["v"]
    got = []
    for u in CLOCKS:
        try:
            with blmon.open_https(urllib.request.Request(u, headers={"User-Agent": "blmon"}, method="HEAD"), 6) as r:
                got.append(time.time() - email.utils.parsedate_to_datetime(r.headers["Date"]).timestamp())
        except Exception:  # noqa
            continue
    # 要两个网站说法一致才算数
    v = next((a for a in got for b in got if a is not b and abs(a - b) < 60), None)
    _CLOCK.update(t=time.time(), v=v)
    return v
