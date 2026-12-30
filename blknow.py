#!/usr/bin/env python3
"""
blknow.py - 自己上网更新知识（v4.9.1）。只去下面固定的官方网页，一天一次，只读，不跟着链接去别的网站：

  SmarterMail  官方更新说明：最新 build、比我们新的版本里有哪些安全修正
  PowerDNS     官方安全公告列表：有没有新的公告
  FEEDS        几个 IT 网站的公开新闻列表（RSS）。只记标题、来源、日期、链接，不写摘要、不下结论。
               和我们的产品、邮件、DNS 有关的写进每天的报告；其他的每星期一挑几条当阅读清单

规矩：
  * 请求里没有公司名称、IP、域名、我们用的版本；下载公开的整页，在本机比对
  * 只当资料看：不执行、不安装、不会因此改任何设定；存下来的文字去掉标签、截短
  * 被防火墙或 proxy 挡住：不找别的路，保留上一份并写明是哪天的，隔天才再试
  * [security] online = no 就全部不去
"""
import html
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

import blmon

AGENT = "blmon"
SOURCES = {
    "SmarterMail": ("SmarterMail release notes", "https://www.smartertools.com/smartermail/release-notes/current"),
    "PowerDNS Authoritative": ("PowerDNS security advisories", "https://doc.powerdns.com/authoritative/security-advisories/"),
}
FEEDS = {
    "PowerDNS blog": "https://blog.powerdns.com/rss.xml",
    "SANS Internet Storm Center": "https://isc.sans.edu/rssfeed.xml",
    "New internet standards (RFC)": "https://www.rfc-editor.org/rfcrss.xml",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Cloudflare blog": "https://blog.cloudflare.com/rss/",
}
# 1 = 和邮件、DNS 直接有关；2 = 平常工作用得到。标题里完整的词才算
OURS = re.compile(r"\b(dns|dnssec|dnskey|nameservers?|name servers?|bind 9|unbound|e?-?mail servers?|smtp|imap|dmarc|dkim|spf|mta-sts|starttls|greylist\w*|exchange server|exim|postfix|spamhaus|blacklists?|blocklists?|email authentication|bulk senders?|spam filter\w*)\b", re.I)
WORK = re.compile(r"\b(windows server|linux|ubuntu|debian|kernel|openssl|openssh|tls|ssl|certificates?|nginx|apache|iis|php|hyper-v|firewall|fortinet|fortigate|palo alto|cisco|sophos|backup|active directory|ddos|bgp|ransomware|phishing|zero-day|patch tuesday|outage|ipv6|wireshark|python|powershell|ceph|kubernetes|docker)\b", re.I)
SEC = re.compile(r"\b(security|vulnerab\w*|cve-\d{4}-\d+|xss|injection|bypass|remote code|privilege|harden\w*|authoriz\w*|unauthorized|authentication|two-(?:step|factor)|path traversal|exploit\w*|denial of service)\b", re.I)


class _Stay(urllib.request.HTTPRedirectHandler):
    """只能留在同一个网站，而且要加密"""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        a, b = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if b.scheme != "https" or (a.hostname or "").split(".")[-2:] != (b.hostname or "").split(".")[-2:]:
            raise urllib.error.URLError("sent to another site")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get(url, limit=4 * 1024 * 1024, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "text/html"})
    with urllib.request.build_opener(_Stay).open(req, timeout=timeout) as r:
        b = r.read(limit + 1)
    if len(b) > limit:
        raise ValueError("the page is larger than expected")
    return b.decode("utf-8", "replace")


def text(page):
    s = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", " ", page)
    s = re.sub(r"(?i)<(br|/li|/p|/h\d|/div|/tr)\b[^>]*>", "\n", s)
    s = html.unescape(re.sub(r"<[^>]*>", " ", s))
    return [x for x in (re.sub(r"[\s\x00-\x1f\x7f<>]+", " ", ln).strip() for ln in s.split("\n")) if x]


def smartermail(page):
    """→ [{"v": 9847, "date": "Dec 17, 2026", "sec": [...]}]，新的在前"""
    out = []
    for ln in text(page):
        m = re.search(r"\bBuild (\d{4,5}) ?\(([A-Z][a-z]{2,8} \d{1,2}, \d{4})\)", ln)
        if m:
            if int(m.group(1)) not in [o["v"] for o in out]:
                out.append({"v": int(m.group(1)), "date": m.group(2), "sec": []})
        elif out and SEC.search(ln) and len(out[-1]["sec"]) < 6 and 15 < len(ln) < 400:
            out[-1]["sec"].append(ln[:220])
    return sorted(out, key=lambda o: -o["v"])[:60]


def powerdns(page):
    out = {}
    for ln in text(page):
        m = re.search(r"PowerDNS Security Advisory (20\d\d-\d{2,3})\b[: ]*(.*)", ln)
        if m and m.group(1) not in out:
            out[m.group(1)] = m.group(2)[:200]
    return [{"v": k, "text": out[k]} for k in sorted(out, reverse=True)][:60]


READ = {"SmarterMail": smartermail, "PowerDNS Authoritative": powerdns}


def update(old, products, now=None, fetch=get):
    """products = {名称: 版本}（off = 不看）→ {"src": {名称: {"ok", "t", "err", "L", "new"}}, "t"}"""
    now, old = now or time.time(), (old or {}).get("src") or {}
    out = {}
    for name, (_, url) in SOURCES.items():
        if (products.get(name) or "").strip().lower() in ("off", "no"):
            continue
        s = dict(old.get(name) or {})
        s["t"] = round(now)
        try:
            L = READ[name](fetch(url))
            if not L or len(L) < len(s.get("L") or ()) / 3:
                raise ValueError("the page looks different now and cannot be read")
            had = {x["v"] for x in s.get("L") or ()}
            if had:                                  # 第一次看到的全部当作旧的
                for x in L:
                    if x["v"] not in had:
                        s.setdefault("new", {})[str(x["v"])] = round(now)
            now_ = {x["v"] for x in L}                 # 页面上拿掉的旧条目照样留着，修过的漏洞也不会因为改字而消失
            for x in L:
                o = next((o for o in s.get("L") or () if o["v"] == x["v"]), {})
                if o.get("sec"):
                    x["sec"] = list(dict.fromkeys(o["sec"] + x["sec"]))[:8]
            L = sorted(L + [x for x in s.get("L") or () if x["v"] not in now_], key=lambda x: x["v"], reverse=True)[:80]
            s["new"] = {k: t for k, t in (s.get("new") or {}).items() if now - t < 60 * 86400}
            s.update(L=L, ok=round(now), err="")
        except urllib.error.HTTPError as e:
            s["err"] = f"the site answered HTTP {e.code}" + (", probably blocked" if e.code in (401, 403, 407, 451) else "")
        except ValueError as e:
            s["err"] = str(e)[:120]
        except OSError as e:
            s["err"] = "no connection, " + type(getattr(e, "reason", e)).__name__
        out[name] = s
    return {"t": round(now), "src": out}


def feed(page):
    """RSS / Atom → [{"v": 链接, "text": 标题, "date": 时间}]。有自定义实体的一律不解析"""
    if re.search(r"<!(DOCTYPE|ENTITY)", page[:200000], re.I):
        raise ValueError("the feed has a format that is not accepted")
    try:
        root = ET.fromstring(page.encode("utf-8"))
    except ET.ParseError as e:
        raise ValueError("the feed cannot be read") from e
    out = []
    for it in [x for x in root.iter() if x.tag.rpartition("}")[2] in ("item", "entry")][:60]:
        d = {}
        for c in it:
            n = c.tag.rpartition("}")[2]
            d.setdefault(n, (c.text or c.get("href") or "").strip())
        t, u = " ".join(re.sub(r"[\x00-\x1f\x7f<>]+", " ", re.sub(r"<[^>]*>", " ", html.unescape(d.get("title", "")))).split()), d.get("link", "")
        if not t or not re.fullmatch(r"https://[A-Za-z0-9.\-]+(:\d+)?/[^\s\"'<>\\]{0,300}", u):
            continue
        when = 0
        try:
            s = d.get("pubDate") or ""
            when = parsedate_to_datetime(s).timestamp() if s else time.mktime(time.strptime((d.get("updated") or d.get("published") or "")[:10], "%Y-%m-%d"))
        except (ValueError, TypeError, IndexError, OverflowError):
            pass
        out.append({"v": u, "text": re.sub(r",? \((Mon|Tue|Wed|Thu|Fri|Sat|Sun), .{3,12}\)$", "", t)[:160], "date": round(when)})
    return out


def kind(title, prods):
    """1 = 我们的产品、邮件、DNS；2 = 工作用得到；3 = 其他 IT 新闻"""
    import blcve
    n = blcve.norm(title)
    if any(f" {w} " in f" {n} " for p in prods for w in p["words"] if w) or OURS.search(title) or re.search(r"\bpowerdns\b", n):
        return 1
    return 2 if WORK.search(title) else 3


def sources(mine):
    """默认的加上自己加的；写 off 就不看 → {名称: 网址}"""
    out = dict(FEEDS)
    low = {k.lower(): k for k in FEEDS}
    for n, u in (mine or {}).items():
        n = low.get(n.lower(), n)
        if u.strip().lower() in ("off", "no"):
            out.pop(n, None)
        elif re.fullmatch(r"https://[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(/[^\s\"'<>]*)?", u.strip()):
            out[n[:60]] = u.strip()
    return dict(list(out.items())[:12])


def read_feeds(old, mine, products, now=None, fetch=get):
    """→ {"src": {名称: {t, ok, err}}, "L": [{v, text, date, from, k, seen}]}。旧的 60 天就丢，最多 400 条"""
    import blcve
    now, old = now or time.time(), old or {}
    prods, src = blcve.catalog(products), {}
    L = {x["v"]: x for x in old.get("L") or () if now - x["seen"] < 60 * 86400}
    for name, url in sources(mine).items():
        s = src[name] = dict((old.get("src") or {}).get(name) or {})
        s["t"], first = round(now), not s.get("ok")
        try:
            got = feed(fetch(url))
            if not got:
                raise ValueError("the feed is empty")
            for x in got:
                # 第一次只收最近三天的，不把旧闻当新的
                if x["v"] not in L and not (first and now - (x["date"] or 0) > 3 * 86400) and not re.search(r"\bstormcast\b|\bsponsored\b|\bwebinar\b", x["text"], re.I):
                    L[x["v"]] = dict(x, seen=round(now), k=kind(x["text"], prods))
                    L[x["v"]]["from"] = name
            s.update(ok=round(now), err="")
        except urllib.error.HTTPError as e:
            s["err"] = f"the site answered HTTP {e.code}" + (", probably blocked" if e.code in (401, 403, 407, 451) else "")
        except ValueError as e:
            s["err"] = str(e)[:120]
        except OSError as e:
            s["err"] = "no connection, " + type(getattr(e, "reason", e)).__name__
    return {"src": src, "L": sorted(L.values(), key=lambda x: -x["seen"])[:400]}


def reading(k, a, b):
    """每周的阅读清单：工作用得到的最多 5 条，其他 IT 新闻最多 3 条；同一个来源最多 2 条"""
    out = []
    for kd, n in ((2, 5), (3, 3)):
        took, c = {}, 0
        for x in sorted((x for x in (k.get("feeds") or {}).get("L") or () if x.get("k") == kd and a < x["seen"] <= b), key=lambda x: -(x["date"] or x["seen"])):
            if c < n and took.get(x["from"], 0) < 2:
                took[x["from"]] = took.get(x["from"], 0) + 1
                c += 1
                out.append(x)
    return out


def due(k, now, hour=5):
    """一天一次，凌晨五点后；从来没有过就现在。失败也等到隔天，不会一直敲门"""
    t = (k or {}).get("t") or 0
    return not t or time.strftime("%Y%m%d", time.localtime(t)) != time.strftime("%Y%m%d", time.localtime(now)) and time.localtime(now).tm_hour >= hour or now - t > 30 * 3600


def behind(k, products):
    """SmarterMail：我们的 build → (最新的一条, 比我们新的几条, 其中的安全修正 [(build, 文字)])；不知道版本或没有资料 → None"""
    L = (((k or {}).get("src") or {}).get("SmarterMail") or {}).get("L") or []
    mine = [int(x) for x in re.findall(r"\b\d{4,5}\b", products.get("SmarterMail") or "")]
    if not L or not mine:
        return None
    newer = [x for x in L if x["v"] > min(mine)]
    return (L[0], newer, [(x["v"], s) for x in newer for s in x["sec"]]) if newer else None


def learned(k, a, b):
    """这段时间学到的新东西 → [(文字, 来源, 几时看到[, 链接])]"""
    out = []
    for name, s in ((k or {}).get("src") or {}).items():
        for x in s.get("L") or ():
            t = (s.get("new") or {}).get(str(x["v"]))
            if t and a < t <= b:
                w = f"SmarterMail build {x['v']} came out on {x['date']}" + (f", with {len(x['sec'])} security fix{'es' if len(x['sec']) > 1 else ''}" if x["sec"] else ", no security fix named") if name == "SmarterMail" else \
                    f"PowerDNS advisory {x['v']}: {x['text'] or 'see the page'}"
                out.append((w, SOURCES[name][0], t))
    out += [(x["text"], x["from"], x["seen"], x["v"]) for x in ((k or {}).get("feeds") or {}).get("L") or () if x.get("k") == 1 and a < x["seen"] <= b]
    return out[:8]


def load(cfg):
    try:
        with open(blmon._side_path(cfg, "knowledge.json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("src"), dict) else {}
    except (OSError, ValueError):
        return {}


def save(cfg, d):
    blmon._write_atomic(blmon._side_path(cfg, "knowledge.json"), json.dumps(d, ensure_ascii=False))
