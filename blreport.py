#!/usr/bin/env python3
"""
blreport.py - v4.3 的报告和故障时间线。只读数据、只生成文字 / HTML，不发信、不连网。

  brief()        08:00 / 20:00 状态报告：一句话结论 → 要处理的事（新的、变严重的、拖得久的在前）→ 到期倒计时 → 服务水平
  period()       周报 / 月报（管理层）：和上一周期比较、事件、趋势、可用率
  expiries()     域名、证书、SNDS key、DNSSEC 的到期日（报告和 Web UI 的 To-do 共用）
  Incidents      从 blmon.db 的事件里自动整理故障时间线
  note_internal / note_external   ServiceNow Work Notes（完整）/ 对外回复（只由固定句子和时间拼成，不会带出 IP、主机名）

[report] style = classic 可以换回旧版报告。
"""

import datetime
import html
import json
import os
import re
import sqlite3
import threading
import time
import urllib.parse

import blmon
import blrules
import blroot

E = html.escape
INK, MUT, LINE, HEAD, LINK = "#111827", "#5B6472", "#E2E8F0", "#0F294A", "#0B5CAD"
COL = {"bad": ("#991B1B", "#FDECEC"), "warn": ("#92400E", "#FEF3E2"), "ok": ("#166534", "#E7F6EC"), "na": ("#475569", "#EEF1F5")}
RANK = ("Critical", "Critical", "Warning")            # 跟警报信同一个字：信写 CRITICAL 的，报告不写别的
SANS, MONO = "'Segoe UI',Arial,Helvetica,sans-serif", "Consolas,Monaco,monospace"

# 为什么要紧：按类别一句话
WHY = {
    "Blacklist": "Other mail servers may reject or junk mail from this IP.",
    "PTR": "Many mail servers reject mail if PTR is missing or does not match.",
    "NS/SOA": "Domains on this server may stop resolving. Web and mail will go down.",
    "Public DNS": "Outside users may not reach this domain.",
    "DNS": "Lookups sent to this server fail or are slow.",
    "SMTP": "Mail to or from this server is delayed or bounced.",
    "Microsoft": "Outlook.com and Hotmail filter mail using this reputation.",
    "registration expiry": "Once expired, web and mail stop, and others can register the domain.",
    "DNS records": "If not planned, could be a mistake or a hijack.",
    "Mail flow": "Test mail is late or missing, so customer mail may be affected also.",
    "Mail server": "Clients or other mail servers may be refused or see warnings.",
    "MX": "Inbound mail for the domain can be delayed or lost.",
    "Website certificate": "Users will see a security warning.",
    "SPF": "Receivers cannot verify our mail and may reject it.",
    "DMARC": "Without an enforced policy, others can fake mail from this domain.",
    "DKIM": "Mail with no DKIM or bad DKIM may go to junk.",
    "Possible DNS attack": "If the name servers go down, web and mail for all domains on them stop.",
    "Lookalike domain": "Can be used to fake our mail and cheat customers.",
    "Unused DNS record": "Others may take over that service and run a site under our name.",
    "DNS from abroad": "Customers in that country may not reach our websites or send us mail.",
    "Login page changed": "A hacked login page can steal passwords.",
    "Delegation": "If the name servers at the registry are wrong, web and mail go to the wrong place or fail.",
    "Mail acceptance": "Server is up but rejects mail for one of our domains. Senders get a bounce.",
    "DNSSEC": "Once the signature expires, 8.8.8.8, 1.1.1.1 and many ISPs cannot resolve the domain. Web and mail stop for their users.",
    "Vulnerability": "Already used in real attacks on other companies.",
}
AREAS = {"nodes": "Mail server", "flow": "Mail flow", "mx": "MX", "dnsdeep": "DNS", "sites": "Website certificate", "attack": "Possible DNS attack", "look": "Lookalike domain", "dnssec": "DNSSEC",
         "left": "Unused DNS record", "region": "DNS from abroad", "page": "Login page changed", "cve": "Vulnerability",
         "wire": "Delegation", "accept": "Mail acceptance", "inside": "Inside the mail server"}
HINTS = {
    "inside": "Open Email, Inside the mail servers. For an account that may be stolen: ask the owner first, then reset the password and check its forwarding.",
    "wire": "Compare the name servers at the registrar with the ones in the zone. If not planned, treat as a security incident.",
    "accept": "On that mail server, check that the domain is still there and switched on as an incoming gateway or local domain.",
    "nodes": "Check the mail service, certificate and firewall for this port.",
    "flow": "Check queues and message tracking for the test mailbox, then the slowest step.",
    "mx": "Correct the MX host's A and PTR records; MX must name a host directly.",
    "dnsdeep": "Ask the Network team to allow EDNS0 and TCP 53 to this name server.",
    "sites": "Renew the certificate and check it is bound to the right site.",
    "attack": "Pls ask Network team to check the traffic to our name servers and turn on scrubbing. On PowerDNS, check query rate, top names and top sources.",
    "look": "Open Security in the Web UI. If it is ours or harmless, mark it as reviewed; if it copies us, report it to its registrar and warn customer-facing teams.",
    "left": "Remove the record, or point it to something we own. If the service was given up, remove the DNS record first next time.",
    "region": "Ask the Network team whether that country is blocked or routed differently. Compare again in the Web UI after 30 minutes.",
    "page": "Ask the owner of the page whether this was planned. If yes, press It was us on the Security page; if not, treat it as a security incident and tell SOC.",
    "dnssec": "On the primary PowerDNS server, raise the serial and notify the other name servers so that they fetch the newest signatures. Do not switch DNSSEC off.",
    "cve": "Check the installed version, then follow the steps on the Security page.",
}


def hint_of(area, text, who=""):
    """下一步。外面看得到、只有监控机到不了的，改成请 Network 开路"""
    import blpath
    return blpath.hint(text, who) if blpath.MARK in (text or "") else HINTS.get(area, "")


def db(cfg):
    """只读打开 blmon.db；没有（timer 模式从没跑过 daemon）返回 None"""
    p = blmon._side_path(cfg, "blmon.db")
    if not os.path.exists(p):
        return None
    c = sqlite3.connect(p, timeout=5)
    c.execute("PRAGMA query_only=1")
    return c


LOCAL = threading.local()           # hide = 现在开页面的不是管理员
INSIDE = "inside"                   # 邮件服务器里面的事：有客户的邮箱名字


def mask(sql):
    """不是管理员在看：历史里跳过这一类，不管是哪一页在问"""
    if not getattr(LOCAL, "hide", False):
        return sql
    sql = re.sub(r"\bFROM events\b", f"FROM (SELECT * FROM events WHERE kind<>'{INSIDE}') events", sql)
    return re.sub(r"\bFROM incidents\b", f"""FROM (SELECT * FROM incidents WHERE data NOT LIKE '%, "{INSIDE}", %') incidents""", sql)


def query(cfg, sql, args=()):
    c, sql = None, mask(sql)
    try:
        c = db(cfg)
        return c.execute(sql, args).fetchall() if c else []
    except sqlite3.Error as e:
        blmon.log.warning("blmon.db: %s", type(e).__name__)
        return []
    finally:
        if c:
            c.close()


def when(t):
    return time.strftime("%d %b %Y %H:%M", time.localtime(t)) + f" {blmon.TZ_LABEL}"


def span(sec):
    m = max(0, int(sec / 60))
    if m < 60:
        return f"{m} min"
    h, m = divmod(m, 60)
    if h < 48:
        return f"{h} h {m} min" if m and h < 10 else f"{h} h"
    return f"{h // 24} days"


def opened(sec):
    return "just started" if sec < 60 else "open " + span(sec)


def plural(n, word, many=None):
    return f"{n} {word if n == 1 else many or word + 's'}"


# =========================================================================== 当前问题
def _key_text(text):
    """到期说明每天会变（in 2 days / today / expired 1 day ago），比对时当成同一件事，不然报告会说“解决一个、新增一个”"""
    text = re.sub(r"registration (?:expired \d+ days? ago|expires today|expires in \d+ days?|EXPIRED)", "registration expires in # days", text)
    return re.sub(r"\d+", "#", text)[:60]


def open_items(cfg, state, bad_zones=(), now=None):
    """所有需要处理的问题 → [{key, who, name, cat, text, level, rank, since, zone, hint}]。Zabbix 的不算（它自己会告警）"""
    now = now or time.time()
    out = []
    since = {(s.lstrip("@"), "; ".join(i[2] for i in v.get("issues") or [])[:240]): v.get("since")
             for s, d in (state.get("mail") or {}).items() for v in d.values() if isinstance(v, dict)}
    for who, cat, text, lv in blmon.report_problems(cfg, state, bad_zones):
        if cat == "Blacklist" and lv != "bad":            # 只在参考级列表上
            continue
        it = {"who": who, "cat": cat, "text": text, "level": lv, "zone": None, "since": None}
        if cat == "Blacklist":
            zs = {z: v for z, v in state["dnsbl"][who].items() if z not in cfg.info_only}
            it["zone"] = sorted(zs, key=lambda z: (z not in cfg.major, z))[0]
            it["since"] = min(v.get("since") or now for v in zs.values())
            it["text"] = "Listed on " + ", ".join(cfg.dnsbls.get(z, z) for z in sorted(zs, key=lambda z: (z not in cfg.major, z)))
            it["rank"] = 0 if any(z in cfg.major for z in zs) else 1
        elif cat in ("SMTP", "DNS"):
            it["since"], it["rank"] = state["svc"][who][cat.lower()].get("since"), 0 if lv == "bad" else 2          # 只是我们到不了的，不是严重
        elif cat == "NS/SOA":
            it["since"], it["rank"] = state["authdns"][who].get("since"), 0 if lv == "bad" else 2
            if lv == "bad" and blmon.ns_of(text):      # 几台先后坏的：每台写它自己的时间，不是这个域名第一次出事的时间
                n, _, a = blmon.ns_of(text).partition(" (")
                it["since"] = (((state.get("authdns_part") or {}).get(who) or {}).get(f"down:{n}@{a.rstrip(')')}") or {}).get("open") or it["since"]
        elif cat == "Public DNS":
            it["rank"] = 0
            it["since"] = ((state.get("open") or {}).get("pub|" + who) or {}).get("since")
        else:
            it["rank"] = 1 if lv == "bad" else 2
            it["since"] = since.get((who, text))
        it["hint"] = blmon.issue_hint(cfg, who, cat, text, it["zone"])[0]
        # 同一对象同一类可能有几条（两个 NS 都不通）：用去掉数字的说明区分
        it["key"] = f"{who}|{cat}" + ("" if cat in ("Blacklist", "PTR") else "|" + _key_text(text))
        ns = blmon.ns_of(text) if cat == "NS/SOA" else ""
        if ns:                                 # ns1 和 ns2 只差一个数字：要分得清是哪一台，不然第二台坏了会被当成同一件事
            it["was"], it["key"] = it["key"], f"{who}|{cat}|{ns} " + _key_text(re.sub(r"fails on and off.*|no response.*", "no answer", text[len(ns) + 1:]))
        out.append(it)
    for key, f in (state.get("find") or {}).items():
        out.append({"key": key, "who": f["who"], "cat": AREAS.get(f["area"], f["area"]), "text": f["text"], "level": f["level"],
                    "rank": (0 if f["area"] in ("flow", "nodes") else 1) if f["level"] == "bad" else 2, "zone": None, "since": f["since"],
                    "hint": hint_of(f["area"], f["text"], f["who"])})
    seen = state.setdefault("seen", {})
    for it in out:
        t = cfg.by_ip.get(it["who"])
        it["name"] = t.name if t and t.name != it["who"] else ""
        it["since"] = it["since"] or seen.setdefault(it["key"], round(now))
    for k in set(seen) - {i["key"] for i in out}:
        del seen[k]
    return out


def is_renewal(it):
    """域名续费：不是故障，单独放一张小表，也单独计数"""
    return it["cat"] == "registration expiry"


def renewal_words(items, now=None):
    """域名续费的一句话：3 domains have expired, 9 expire within 30 days"""
    gone = sum("registration expired" in i["text"] for i in items)
    rest = len(items) - gone
    return ", ".join(x for x in (f"{plural(gone, 'domain has', 'domains have')} expired" if gone else "",
                                 f"{rest}{'' if gone else ' domain' + ('' if rest == 1 else 's')} {'expires' if rest == 1 else 'expire'} soon" if rest else "") if x)


def compare(items, prev):
    """和上一份报告比：给每一项标 new / worse / open，返回 (好了的, 统计)"""
    old = {k: v for k, v in ((prev or {}).get("keys") or {}).items() if not k.startswith("SNDS key|")}
    # 同一个域名的同一台 name server，只是说法变了（没有回应 → 只有外面看得到）：还是同一件，不能写成“好了一个、又多一个”
    ns = lambda k: k.partition(" ")[0] if "|NS/SOA|" in k else k                       # noqa: E731
    near = {}
    for k, v in old.items():
        near[ns(k)] = min(v, near.get(ns(k), v))
    for it in items:
        o = old.get(it["key"], old.get(it.get("was"))) or near.get(ns(it["key"]))          # was = v4.9.5 以前的写法
        it["tag"] = "" if not prev else ("new" if o is None else ("worse" if it["rank"] < o[0] else ""))
    now = {i["key"] for i in items} | {i.get("was") for i in items} | {ns(i["key"]) for i in items}
    return [v[1] for k, v in old.items() if k not in now and ns(k) not in now]


def insight(items, fixed, prev, now):
    """一两句话的结论，全部由数据算出来"""
    S = []
    if prev:
        new, worse = sum(i["tag"] == "new" for i in items), sum(i["tag"] == "worse" for i in items)
        head = f"Since the last report ({span(now - prev['t'])} ago): "
        S.append(head + (", ".join(x for x in (f"{new} new" if new else "", f"{worse} worse" if worse else "",
                                                f"{len(fixed)} resolved" if fixed else "") if x) or "no change") + ".")
    if items:
        old = min(items, key=lambda i: i["since"])
        if now - old["since"] > 86400:
            S.append(f"Longest open: {old['name'] or old['who']}, {span(now - old['since'])} ({old['cat']}).")
        if len(items) >= 4:             # 大部分是同一个原因时点出来。只有同一个黑名单才算同一个原因；类别一样不代表原因一样
            cnt = {}
            for i in items:
                if i["cat"] == "Blacklist":
                    cnt[i["text"]] = cnt.get(i["text"], 0) + 1
            text, n = max(cnt.items(), key=lambda x: x[1], default=("", 0))
            if n >= 3 and n / len(items) >= .5:
                S.append(f"{n} of the {len(items)} share one cause: {text[0].lower() + text[1:]}.")
    return " ".join(S)


def page_certs(cfg):
    """登录页的证书 → {主机名: 到期日}"""
    try:
        import blext
        import blsec
        return blext.page_certs(blsec.load(cfg, "security"))
    except Exception as e:  # noqa  读不到不能影响报告
        blmon.log.info("login page certificates not usable (%s)", type(e).__name__)
        return {}


def answered(cfg, state, ip):
    """这个地址的黑名单：几个名单有回答、一共几个（只算要紧的）→ (有回答, 全部)。没有查过 = (0, 全部)"""
    use = {z for z in cfg.dnsbls if z not in cfg.info_only}
    if "zones_off" not in state:
        return 0, len(use)
    return len(use - set(state["zones_off"] or ()) - set((state.get("unseen") or {}).get(ip) or ())), len(use)


def expiries(cfg, state, x=None, now=None):
    """→ [(到期时间, 类型, 名称, 备注)]，早的在前"""
    now, out = now or time.time(), []
    for scope, d in state.get("mail", {}).items():
        v = d.get("expiry") or {}
        m = re.search(r"\b(\d{4}-\d\d-\d\d)\b", v.get("detail") or "") or re.search(r"\b(\d{4}-\d\d-\d\d)\b", " ".join(i[2] for i in v.get("issues") or []))
        if m:
            out.append((time.mktime(time.strptime(m.group(1), "%Y-%m-%d")), "Domain", scope[1:], "registrar"))
        m = re.search(r"valid for (-?\d+) more", (d.get("dnssec") or {}).get("detail") or "")
        if m and int(m.group(1)) < 10:
            out.append(((d["dnssec"].get("checked") or now) + int(m.group(1)) * 86400, "DNSSEC signature", scope[1:], "re-sign the zone"))
    certs = {}
    for ip, ports in state.get("cert", {}).items():
        for v in ports.values():
            if v.get("not_after"):
                certs[(ip, int(v["not_after"]))] = cfg.label(ip)
    for ip, n in (state.get("nodes") or {}).items():
        for p in n.get("ports", {}).values():
            na = (p.get("cert") or {}).get("not_after")
            if na:
                certs[(ip, int(na))] = cfg.label(ip)
    out += [(na, "Mail certificate", lab, "") for (_, na), lab in certs.items()]
    own = {h: o for h, _, o in x.sites} if x else {}
    out += [(r["not_after"], "Website certificate", h, own.get(h, "")) for h, r in (state.get("sites") or {}).items() if r.get("not_after")]
    # 登录页自己的证书：警报会讲，到期表也要有。同一张已经列在 mail server 那边的不重复
    out += [(na, "Login page certificate", h, "") for h, na in page_certs(cfg).items() if h not in (state.get("sites") or {}) and int(na) not in {c for _, c in certs}]
    left = blmon.snds_key_left(state) if cfg.snds_key else None
    if left is not None:
        exp = (state.get("snds") or {}).get("key_state") == "expired"
        out.append((now - 1 if exp else now + left * 86400, "Microsoft SNDS key", "SNDS access key", "renew in the SNDS portal"))
    return sorted(out)


# =========================================================================== 邮件外框（600px，Outlook 用表格）
def fs(size, weight=400, color=INK, lh=None, family=SANS):
    return (f"font-family:{family};font-size:{size}px;line-height:{lh or round(size * 1.45)}px;font-weight:{weight};color:{color};"
            "mso-line-height-rule:exactly;")


def chip(text, kind):
    fg, bg = COL[kind]
    return (f'<span style="{fs(11, 700, fg, 16)}background:{bg};padding:2px 7px;white-space:nowrap">{E(text)}</span>')


def section(title, body, right=""):
    return (f'<tr><td class="px" style="padding:22px 28px 0"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>'
            f'<td style="{fs(15, 700)}padding-bottom:8px;border-bottom:2px solid {HEAD}">{E(title)}</td>'
            f'<td align="right" style="{fs(12, 400, MUT)}padding-bottom:8px;border-bottom:2px solid {HEAD}">{E(right)}</td></tr></table>{body}</td></tr>')


def shell(title, sub, kind, verdict, lead, body, foot, preheader):
    bar = COL[kind][0]
    b1, b2 = blmon.BRANDS
    brand = " | ".join(x for x in (b1, b2) if x) or blmon.APP_NAME
    banner = (f'<tr><td style="padding:0;line-height:0;font-size:0" bgcolor="{HEAD}"><img src="cid:{blmon.BANNER_CID}" width="600" alt="{E(brand)}" '
              'style="display:block;width:100%;max-width:600px;height:auto;border:0"></td></tr>') if blmon.BANNER and blmon.EMAIL_BANNER else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="x-apple-disable-message-reformatting"><title>{E(title)}</title>
<!--[if mso]><style>table{{border-collapse:collapse}}td,span,a,div{{font-family:'Segoe UI',Arial,sans-serif !important}}</style><![endif]-->
<style>a{{color:{LINK}}}@media only screen and (max-width:620px){{.w{{width:100%!important}}.px{{padding-left:16px!important;padding-right:16px!important}}
.st{{display:block!important;width:100%!important;box-sizing:border-box;text-align:left!important}}.sp{{padding-top:0!important;border-top:0!important}}.hm{{display:none!important}}}}</style></head>
<body style="margin:0;padding:0;-webkit-text-size-adjust:100%">
<div style="display:none;max-height:0;max-width:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px">{E(preheader)}</div>
<!--[if mso]><table role="presentation" align="center" width="600" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
<table class="w" role="presentation" align="center" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#FFFFFF" style="width:100%;max-width:600px;margin:0 auto;background:#FFFFFF;border:1px solid {LINE}">
{banner}<tr><td class="px" bgcolor="{HEAD}" style="background:{HEAD};padding:18px 28px"><div style="{fs(12, 400, '#9FB3CF')}">{E(brand)}</div>
<div style="{fs(20, 600, '#FFFFFF')}padding-top:2px">{E(title)}</div><div style="{fs(13, 400, '#C7D3E3')}padding-top:2px">{E(sub)}</div></td></tr>
<tr><td class="px" style="padding:20px 28px 0"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
<td width="4" bgcolor="{bar}" style="background:{bar};font-size:0">&nbsp;</td><td style="padding:2px 0 2px 14px"><div style="{fs(18, 700, INK, 25)}">{E(verdict)}</div>
{f'<div style="{fs(14, 400, "#374151", 21)}padding-top:4px">{E(lead)}</div>' if lead else ""}</td></tr></table></td></tr>
{body}
<tr><td class="px" style="padding:22px 28px 20px"><div style="border-top:1px solid {LINE};padding-top:12px;{fs(12, 400, MUT, 18)}">{foot}</div></td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]--></body></html>"""


def kv_rows(rows):
    """[(左, 中, 右)]"""
    return ('<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">' + "".join(
        f'<tr><td style="{fs(14)}padding:8px 8px 8px 0;border-bottom:1px solid {LINE};overflow-wrap:anywhere">{a}</td>'
        f'<td class="hm" style="{fs(13, 400, MUT)}padding:8px;border-bottom:1px solid {LINE}">{b}</td>'
        f'<td align="right" style="{fs(14, 600)}padding:8px 0 8px 8px;border-bottom:1px solid {LINE};white-space:nowrap">{c}</td></tr>'
        for a, b, c in rows) + "</table>")


def small_rows(rows):
    """小表：[(左, 中, 右)]，一行一项，手机上中间那列也显示"""
    return ('<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:4px">' + "".join(
        f'<tr><td style="{fs(13, 600, INK, 18)}padding:4px 8px 4px 0;border-bottom:1px solid {LINE};overflow-wrap:break-word">{a}</td>'
        f'<td style="{fs(13, 400, MUT, 18)}padding:4px 8px;border-bottom:1px solid {LINE};overflow-wrap:anywhere">{b}</td>'
        f'<td align="right" style="{fs(13, 600, INK, 18)}padding:4px 0 4px 8px;border-bottom:1px solid {LINE};white-space:nowrap">{c}</td></tr>'
        for a, b, c in rows) + "</table>")


def server_rows(cfg, state, x, items):
    """重点服务器（targets.conf 里单独写了一行、有名字的）现在的样子：[(名称, 说明, 状态, 严重度)]，有问题的在前"""
    ref, by = state.get("dnsbl") or {}, {}
    for i in items:
        by.setdefault(i["who"], []).append(i)
    import blnoc
    import blpath
    nodes = {n["ip"]: n for n in (x.nodes if x else [])}
    out = []
    for t in cfg.targets:
        if t.ip not in blmon.TARGET_LINE or not t.name:
            continue
        L = by.get(t.ip, [])
        n = nodes.get(t.ip)
        g = blext_score(cfg, state, n)["grade"].replace("n/a", "") if n and ((state.get("nodes") or {}).get(t.ip)) else ""
        info = [cfg.dnsbls.get(z, z) for z in (ref.get(t.ip) or {}) if z in cfg.info_only]
        shut = blpath.not_open(state, t.ip)                          # 从来没有连上过的 port：不能写 OK
        dark = bool(shut) and len(shut) == len(n["ports"] if n else ())
        if L:
            say, word, lv = blnoc._short("; ".join(blroot.plain(i["text"]) for i in L), 150), "Problem" if any(i["level"] == "bad" for i in L) else "Warning", "bad" if any(i["level"] == "bad" for i in L) else "warn"
            if all(blpath.MARK in i["text"] and blpath.BLIND not in i["text"] for i in L):
                word = "Up from outside"
            if shut:
                say += "; " + blpath.port_words(shut)
        else:
            p = (state.get("ptr") or {}).get(t.ip) or {}
            got, every = answered(cfg, state, t.ip)
            bits = []
            if "dnsbl" in t.checks:
                bits = ["blacklist: no data" if not got else ("only on reference lists: " + ", ".join(info)) if info else "not on any blacklist"]
                bits += [f"{every - got} of {every} lists gave no answer"] if got and got < every else []
            bits += ["reverse DNS correct"] if p.get("status") == "ok" else []
            wait = bool(n and n["ports"]) and not ((state.get("nodes") or {}).get(t.ip) or {}).get("ports")
            bits += ["mail ports: no data yet"] if wait else []
            dns_ = (((state.get("svc") or {}).get(t.ip) or {}).get("dns") or {}).get("status")
            bits += ["answering DNS"] if dns_ == "up" else ["DNS: no data"] if "dns" in t.checks and not dns_ else []
            if not bits:
                continue
            say = ", ".join(bits + ([blpath.port_words(shut)] if shut and not dark else []))
            say = say[0].upper() + say[1:]
            word, lv = "OK", "ok"
            if dark:
                word, lv = blpath.port_words(shut).capitalize(), "na"
            elif "dnsbl" in t.checks and not got or "dns" in t.checks and not dns_ or wait:
                word, lv = "No data" if len(t.checks) == 1 or not g else "Partly checked", "na"
        out.append((t.name, say, word + (f", grade {g}" if g else ""), lv))
    return sorted(out, key=lambda r: {"bad": 0, "warn": 1, "na": 2, "ok": 3}[r[3]])


def _logins():
    """登录页的记录 → (在看而且打开过的页面, 资料)；没装、没启用、一页都没打开过 = None"""
    import uptime_probe as up
    import uptime_sla as sla
    path = os.environ.get("BLMON_UPTIME_INI") or "/etc/blmon/uptime.ini"
    if not os.path.exists(path):
        return None
    uc = up.Cfg(path)
    if not uc.enabled:
        return None
    with open(os.path.join(uc.history_dir, "state.json"), encoding="utf-8") as f:
        un = json.load(f).get("unreached") or {}
    S = [s for s in uc.services if s.key not in un]
    return (S, sla.Data(uc)) if S else None


def login_down(a, b, got=None):
    """这段时间打不开过的登录页 → [Incident]，还没好的 end = None。登录页的故障记在自己的文件里，不在 incidents 表。
    规则跟 Login pages 那一页一样：连续几次才算，维护时段、从没打开过的不算。坏着的时候检查停了 = 没有看到它好，还是开着的"""
    try:
        import uptime_sla as sla
        S, d = got or _logins() or ((), None)
        out = []
        for s in S:
            tl = d.tl[s.key]
            for i in d.stat(s, {"a": d.t_from, "b": b})["incs"]:
                back = next((x for x, _, down in tl["segs"] if not down and x >= i["end"] - 1), i["end"]) if i["over"] else None
                if back and max(back, i["end"]) <= a:
                    continue
                t, last = f"The login page does not open ({i['err']})", tl["last"] if not i["over"] and time.time() - tl["last"] > sla.MAX_GAP else None
                k = Incident(0, s.name, i["start"], i["end"] if i["over"] else None, "bad", json.dumps({"open": {} if i["over"] else {"login": t + unchecked(last)}, "steps": [[i["start"], "bad", "login", t]]}))
                k.link, k.back, k.last = "/uptime?s=" + urllib.parse.quote(s.key), back, last
                out.append(k)
        return sorted(out, key=lambda k: k.start)
    except (Exception, SystemExit) as e:  # noqa  登录页数据有问题不能影响报告
        blmon.log.info("login page history not usable (%s)", type(e).__name__)
        return []


def unchecked(t, f=None):
    """坏着的时候检查停了 → ", no check since …"；没停 = 空"""
    return f", no check since {(f or (lambda x: time.strftime('%d %b %H:%M', time.localtime(x))))(t)}" if t else ""


def login_items(now, told=False):
    """现在打不开的登录页，跟 open_items 同一个样子。told = 只有登录页的警报开着才列（寄给 NOC 的报告用）"""
    try:
        x = _logins()
    except (Exception, SystemExit):  # noqa
        x = None
    if not x or told and not x[1].cfg.mail_to:
        return []
    return [{"key": f"{k.who}|Login page", "who": k.who, "name": "", "cat": "Login page", "text": k.open["login"].replace("The login page does", "does"), "level": "bad", "rank": 0, "zone": None, "since": k.start, "hint": "Check the web service and its certificate."}
            for k in login_down(now - 60, now + 60, x) if not k.end]


def holes(L, a, b, least):
    """L = 有结果的 [(从, 到)] → a 到 b 之间空着的"""
    out, x = [], a
    for s, e in sorted(L) + [(b, b)]:
        if min(s, b) - x >= least:
            out.append((x, min(s, b)))
        x = max(x, e)
    return out


def unseen(q, a, b, keys=()):
    """这段时间里没有检查结果的空档 → [(从, 到)]。只看真的存下来的结果，不看自己说有没有在跑。
    keys = 只看这几种（LIKE 的写法）。近 7 天看每一轮：平常每分钟都有，半小时没有才算；更早的只剩每小时一行，看整个小时"""
    like, L, fine = " OR ".join(["key LIKE ?"] * len(keys)) or "1", [], max(a, time.time() - 6.9 * 86400)
    for tb in ("rounds", "samples"):
        L += [(k * 300, k * 300 + 300) for k, in q(f"SELECT DISTINCT CAST(t/300 AS INTEGER) FROM {tb} WHERE t BETWEEN ? AND ? AND ({like})", (fine - 300, b, *keys))]
    if fine > a or not L:
        L += [(h * 3600, h * 3600 + 3600) for h, in q(f"SELECT DISTINCT hour FROM hourly WHERE hour BETWEEN ? AND ? AND ({like})", (int(a // 3600), int(b // 3600), *keys))]
        L += [] if keys else [(h, h + 3600) for h, in q("SELECT DISTINCT hour FROM zstat WHERE hour BETWEEN ? AND ?", (a - 3600, b))]
    if not L and not q("SELECT 1 FROM rounds UNION ALL SELECT 1 FROM samples UNION ALL SELECT 1 FROM zstat LIMIT 1"):
        return []                                       # 一次都没有记录过：没有东西可以比
    L = sorted(set(L))
    step = sorted(y[0] - x[0] for x, y in zip(L, L[1:]))
    return holes(L, a, b, max(1800 if b - a < 2 * 86400 else 7200, 3 * step[len(step) // 2] if step else 0))


def unseen_words(L, clock):
    """空档 → nothing was checked from 21:00 to 07:00"""
    if not L:
        return ""
    x, y = max(L, key=lambda k: k[1] - k[0])
    return f"nothing was checked from {clock(x)} to {clock(y)}" if len(L) == 1 else f"nothing was checked {len(L)} times, {span(sum(e - s for s, e in L))} in total, longest from {clock(x)} to {clock(y)}"


def login_row(cfg):
    """登录页（Uptime）：[(名称, 说明, 数值)]；没启用或从没打开过的不列"""
    try:
        import uptime_sla as sla
        x = _logins()
        if not x:
            return []
        S, d = x
        st = [d.stat(s, {"key": "24h", "label": "24 h", "a": d.now - 86400, "b": d.now}) for s in S]
        up_n, dn = sum(q["up"] for q in st), sum(q["down"] for q in st)
        off = len(d.cfg.services) - len(S)                              # 从来没有打开过的：不在这个百分比里面，要讲
        out = [("Login pages opening", (f"{len(S)} of {len(S) + off} pages checked, {off} not open yet" if off else plural(len(S), "page") + " checked") + ", 24 h", sla.pct(up_n / (up_n + dn) * 100))] if up_n + dn else []
        late = [(s, f) for s, f in ((s, sla.forecast(d.tl[s.key], d.W[s.key], s.sla, d.now)) for s in S) if f["kind"] in ("warn", "bad")]
        if late:
            out.append(("Service level this month", "; ".join(f"{s.name}: {f['text'][0].lower() + f['text'][1:]}" for s, f in late[:3]) + (f" and {len(late) - 3} more" if len(late) > 3 else ""),
                        "Missed" if any(f["kind"] == "bad" for _, f in late) else "At risk"))
        return out
    except (Exception, SystemExit) as e:  # noqa  登录页数据有问题不能影响报告
        blmon.log.info("report: login pages not shown (%s)", type(e).__name__)
        return []


def bars(days, unit):
    """[(日期, 数值或 None)] → 表格柱状图，Outlook 也能显示。None = 没数据"""
    top = max([v for _, v in days if v] or [1])
    cells = []
    for d, v in days:
        h = 3 if not v else max(6, round(v / top * 52))
        c = "#CBD5E1" if v is None else ("#7FB69A" if v == 0 else "#B45309")
        cells.append(f'<td valign="bottom" align="center" title="{d:%d %b}: {"no data" if v is None else v}" style="padding:0 1px">'
                     f'<div style="{fs(11, 600, INK if v else MUT, 14)}">{"" if v is None else v}</div>'
                     f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td height="{h}" bgcolor="{c}" '
                     f'style="height:{h}px;background:{c};font-size:0;line-height:0">&nbsp;</td></tr></table>'
                     f'<div style="{fs(10, 400, MUT, 14)}">{d:%d}</div></td>')
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="table-layout:fixed;margin-top:10px"><tr>{"".join(cells)}</tr></table>'
            f'<div style="{fs(12, 400, MUT)}padding-top:4px">{E(unit)}</div>')


def fix_of(it):
    """“怎么处理”页的路径；归成一个原因的，用第一个问题的"""
    p = (it.get("parts") or [it])[0]
    return "/security" if p["cat"] == "Vulnerability" else blmon.fix_path(p["who"], p["cat"])


def link(x, it):
    if not x or not (x.web_url or x.web_seen):
        return ""
    return f'<a href="{E((x.web_url or x.web_seen) + fix_of(it))}" style="color:{LINK};text-decoration:underline">Details</a>'


def line_of(i):
    """报告里的一行：类别 + 内容，内容已经带类别名的不再重复"""
    c, t = i["cat"][0].upper() + i["cat"][1:], blroot.plain(i["text"])
    return t[0].upper() + t[1:] if t.lower().startswith(c.lower()) or c.lower() in ("mail server", "mail flow", "blacklist") else f"{c}: {t}"


def group(items):
    """同一类、同样说明的 3 个以上合成一行"""
    g, out, seen = {}, [], set()
    for i in items:
        if i["cat"] == "Mail server" and re.match(r"port \d+ certificate", i["text"]):           # 同一张证书用在几个 port，只算一件
            i = dict(i, text=re.sub(r"^port \d+ ", "", i["text"]))
            if (i["who"], i["text"]) in seen:
                continue
            seen.add((i["who"], i["text"]))
        g.setdefault((i["cat"], i["text"], i["rank"]), []).append(i)
    for (_, _, _), L in g.items():
        if len(L) < 3:
            out += [dict(i, n=1) for i in L]
        else:
            t = "new" if all(i["tag"] == "new" for i in L) else ("worse" if any(i["tag"] == "worse" for i in L) else "")
            out.append(dict(L[0], n=len(L), whos=[i["who"] for i in L], since=min(i["since"] for i in L), tag=t))
    out.sort(key=lambda i: (i["rank"], {"new": 0, "worse": 1}.get(i["tag"], 2), i["since"]))
    return out


def daily(cfg, key, days, now):
    d0 = (datetime.date.fromtimestamp(now) - datetime.timedelta(days=days - 1)).isoformat()
    r = query(cfg, "SELECT SUM(ok), SUM(n) FROM daily WHERE key=? AND day>=?", (key, d0))
    return (r[0][0] / r[0][1] * 100) if r and r[0][1] else None


def blpath_words(state, ip):
    import blpath
    return blpath.port_words(blpath.not_open(state, ip))


def service_rows(cfg, state, x, now):
    """外部看到的服务水平：[(名称, 说明, 数值)]。没有数据的不列"""
    rows, nodes = [], [n for n in (x.nodes if x else [])]
    k = [daily(cfg, "mail:" + n["ip"], 1, now) for n in nodes if n["ports"]]
    every = len(k)
    k = [v for v in k if v is not None]
    if k:
        rows.append(("Mail servers accepting mail", "today" + (f", {len(k)} of {every} servers. The other {every - len(k)}: no data, port not open yet" if len(k) < every else f", {plural(every, 'server')}"), f"{int(sum(k) / len(k) * 100) / 100:.2f}%"))
    elif every:
        rows.append(("Mail servers accepting mail", "port not open yet" if state.get("nodes") else "not checked yet", "No data"))
    fl = [r for r in (state.get("flow") or {}).values() if r["st"] == "arrived"]
    if fl:
        ts = sorted(r["total"] for r in fl)
        rows.append(("Test mail delivery time", plural(len(state["flow"]), "route"), f"{ts[len(ts) // 2]:.0f} s"))
    z = state.get("authdns") or {}
    if z:
        import blpath
        up, far = sum(v.get("level") == "ok" or blpath.only_path(v) for v in z.values()), blpath.far_words(state)
        rows.append(("Zones answering" if far else "Zones answering on every name server", far, f"{up} of {len(z)}"))
    if x and nodes:
        g = [(blext_score(cfg, state, n), n) for n in nodes]
        off = sum(s["grade"] == "n/a" for s, _ in g)
        g = [q for q in g if q[0]["grade"] != "n/a"]
        cnt = {}
        for s, _ in g:
            cnt[s["grade"]] = cnt.get(s["grade"], 0) + 1
        low = min(g, key=lambda i: i[0]["score"]) if g else None
        rows.append(("Mail server reputation and setup", "port not open yet" if state.get("nodes") else "not checked yet", "Not available") if not g else ("Mail server reputation and setup", f"lowest: {low[1]['name']}, {__import__('blnoc')._short(low[0]['cuts'][0][1], 60)}" if low[0]["cuts"] else "no deductions",
                     ", ".join(f"{n}×{k}" if n > 1 else k for k, n in sorted(cnt.items())) + (f", {off} not available" if off else "")))
    return rows


def blext_score(cfg, state, n):
    import blext
    return blext.node_score(cfg, state, n, set(state.get("seen_ports") or ()))


def brief(cfg, state, bad_zones, x=None, title="Status report", alive="", trend=None, now=None):
    """→ (标题里的状态短句, 纯文字行, HTML)。会更新 state["brief"]（下一份报告拿来比较）——试发时 state 不落盘，不影响正式的"""
    now = now or time.time()
    items = [i for i in open_items(cfg, state, bad_zones, now) if i["cat"] not in {AREAS[a] for a in blrules.ADMIN_ONLY} | {"SNDS key"}] + login_items(now, True)        # 这几样只告诉管理员
    prev = state.get("brief")
    fixed = compare(items, prev)
    every, ren = items, [i for i in items if is_renewal(i)]          # 比较用全部；故障和域名续费分开数
    items = blroot.fold(cfg, state, [i for i in items if not is_renewal(i)])
    rows = group(items)
    n = [sum(i["rank"] < 2 for i in items), 0, sum(i["rank"] == 2 for i in items)]
    if not items:
        gone = any("registration expired" in i["text"] for i in ren)
        kind, verdict = ("bad" if gone else "warn") if ren else "ok", "No open problems."
        dark = sum(r[3] == "na" for r in server_rows(cfg, state, x, []))
        if dark:                            # 有几台看不到：不能只写没有问题
            kind, verdict = "na" if kind == "ok" else kind, f"No open problems seen. {plural(dark, 'server')} not fully checked: port not open yet, or no data."
    else:
        kind = "bad" if n[0] or n[1] else "warn"
        verdict = f"{plural(len(items), 'open problem')}: " + ", ".join(f"{c} {w.lower()}" for c, w in zip(n, RANK) if c) + "."
    lead = insight(items, fixed, prev, now)
    exp = expiries(cfg, state, x, now)
    exp = [e for e in exp if e[1] != "Microsoft SNDS key"]              # 只告诉管理员
    soon = [e for e in exp if e[0] < now + 45 * 86400]
    gone = sum(blmon.day_diff(e[0], now) < 0 for e in soon)
    if soon:                                # 跟下面那张表同一个数目
        lead = (lead + " " if lead else "") + "Renewals: " + ", ".join(t for t in (f"{gone} expired" if gone else "", f"{len(soon) - gone} within 45 days" if len(soon) > gone else "") if t) + "."
    B, T = [], [title, verdict] + ([lead] if lead else [])

    if rows:
        out, T = [], T + ["", "OPEN PROBLEMS"]
        for i in rows[:15]:
            i["_ips"], i["_dom"] = cfg.by_ip, i["who"] in cfg.domains
            who = __import__("blnoc").many(i["whos"], i["n"]) if i["n"] > 1 else i["who"]
            sub = ", ".join(i["whos"][:4]) + (f" and {i['n'] - 4} more" if i["n"] > 4 else "") if i["n"] > 1 else i["name"]
            own, book = x.owner(i["who"]) if x else ("", "")
            tag = chip("New", "na") if i["tag"] == "new" else (chip("Worse", "bad") if i["tag"] == "worse" else "")
            meta = " &nbsp;·&nbsp; ".join(m for m in (f'<a href="{E(book)}" style="color:{LINK}">Runbook</a>' if book else "",
                                                       link(x, i)) if m)
            state_ = f'<span style="color:{COL["bad" if i["rank"] < 2 else "warn"][0]};font-weight:600">{RANK[i["rank"]]}</span>, ' + (i["tag"] + ", " if i["tag"] else "") + f"open {span(now - i['since'])}"
            hb = blroot.habit(cfg, i, now) if i["n"] == 1 else ""
            out.append(f'<tr><td class="st" width="165" valign="top" style="width:165px;padding:11px 12px 11px 0;border-top:1px solid {LINE}">'
                       f'<div style="{fs(14, 600, INK, 20)}overflow-wrap:anywhere">{E(sub if i["n"] == 1 and sub else who)}</div>'
                       + (f'<div style="{fs(12, 400, MUT, 17)}overflow-wrap:anywhere">{E(who if i["n"] == 1 else sub)}</div>' if sub and sub != who else "")
                       + f'</td><td class="st sp" valign="top" style="padding:11px 0;border-top:1px solid {LINE}"><div style="{fs(14, 400, INK, 20)}overflow-wrap:anywhere">{E(line_of(i))}</div>'
                       f'<div style="{fs(13, 400, MUT, 19)}padding-top:2px">{state_}{" &nbsp;·&nbsp; " + meta if meta else ""}</div>'
                       + (f'<div style="{fs(13, 400, MUT, 19)}">Same cause: ' + E("; ".join(f"{p['name'] or p['who']}, {p['cat']}" for p in i["parts"][:6]) + (f" and {len(i['parts']) - 6} more" if len(i["parts"]) > 6 else ""))
                          + ("" if i["sure"] == "confirmed" else " (likely)") + "</div>" if i.get("parts") else "")
                       + (f'<div style="{fs(13, 400, MUT, 19)}">{E(hb)}.</div>' if hb else "")
                       + "</td></tr>")
            T += [f"- [{RANK[i['rank']]}{' / ' + i['tag'] if i['tag'] else ''}] {who} {i['name'] if i['n'] == 1 else ''}: {line_of(i)} ({opened(now - i['since'])})",
                  *([f"  {hb}."] if hb else [])]
        if len(rows) > 15:
            out.append(f'<tr><td colspan="2" style="{fs(13, 400, MUT)}padding:10px 0;border-top:1px solid {LINE}">and {len(rows) - 15} more in the Web UI</td></tr>')
        B.append(section("Open problems", '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">' + "".join(out).replace(
            f"border-top:1px solid {LINE}", "border-top:0", 2) + "</table>", plural(len(items), "item")))
    if fixed:
        B.append(section("Resolved since the last report", f'<div style="{fs(14, 400, INK, 22)}padding-top:8px">' + "<br>".join(E(f) for f in fixed[:8])
                         + (f"<br>and {len(fixed) - 8} more" if len(fixed) > 8 else "") + "</div>", plural(len(fixed), "item")))
        T += ["", "RESOLVED"] + ["- " + f for f in fixed[:8]]
    sr = server_rows(cfg, state, x, [i for i in every if not is_renewal(i)])
    if sr:
        B.append(section("Key servers", small_rows([(E(a), E(b), f'<span style="color:{COL[lv][0]}">{E(c)}</span>') for a, b, c, lv in sr[:16]]),
                         f"{sum(r[3] == 'ok' for r in sr)} of {len(sr)} OK"))
        T += ["", "KEY SERVERS"] + [f"- {a}: {c} ({b})" for a, b, c, _ in sr[:16]]
    sv = login_row(cfg) + service_rows(cfg, state, x, now)
    if sv:
        B.append(section("Services", kv_rows([(E(a), E(b), E(c)) for a, b, c in sv])))
        T += ["", "SERVICES"] + [f"- {a}: {c}" + (f" ({b})" if b else "") for a, b, c in sv]
    if exp:
        show = soon[:25] or exp[:3]
        fresh = {i["who"] for i in ren if i["tag"] == "new"}

        def left(t):
            d = blmon.day_diff(t, now)
            c = COL["bad" if d < 7 else ("warn" if d < 30 else "na")][0]
            return f'<span style="color:{c}">{blmon.left_words(d)}</span>'
        B.append(section("Renewals", small_rows([(E(nm) + (" " + chip("New", "na") if nm in fresh else ""),
                                                  E(k) + ", " + time.strftime("%d %b %Y", time.localtime(t)), left(t)) for t, k, nm, o in show])
                         + (f'<div style="{fs(12, 400, MUT)}padding-top:6px">and {len(soon) - 25} more in the Web UI</div>' if len(soon) > 25 else ""),
                         (f"{gone} expired, " if gone else "") + f"{len(soon) - gone} within 45 days" if soon else "nothing within 45 days"))
        T += ["", "RENEWALS"] + [f"- {nm} ({k}, {time.strftime('%d %b %Y', time.localtime(t))}): " + blmon.left_words(blmon.day_diff(t, now)) for t, k, nm, _ in show]
    if trend and any(v is not None for _, v in trend):
        B.append(section("Blacklisted addresses, last 14 days", bars(trend, "Highest count per day, from the lists that answered. Grey: no data.")))
    unk = (state.get("unknown") or {}).get("n")
    foot = [E(alive)] if alive else []
    foot.append(f"{len(cfg.targets)} addresses, {len(cfg.dnsbls) - len(bad_zones)} blacklists" + (", " + plural(len(cfg.domains), "domain") if cfg.domains else "")
                + (", " + plural(len(cfg.authdns_zones), "DNS zone") if cfg.authdns_zones else "") + (f". {unk} lookups without an answer, not counted as clean" if unk else "") + ".")
    foot.append(f"{E(blmon.APP_NAME)} v{blmon.APP_VERSION}")
    T += ["", *[html.unescape(f) for f in foot]]
    pre = lead or verdict
    if rows:
        pre = f"{RANK[rows[0]['rank']]}: {rows[0]['who']} {rows[0]['text']}. {lead}"
    state["brief"] = {"t": round(now), "keys": {i["key"]: [i["rank"], f"{i['name'] or i['who']}: {i['cat']}"
                                                              + (f" ({i['text'][:70]})" if i["cat"] == "Blacklist" else "")] for i in every}}
    new = sum(i["tag"] == "new" for i in items)
    short = ("All clear" if not soon and kind == "ok" else "No open problems seen" if kind == "na" else "No service problems") if not items else (f"{new} new, " if new else "") + plural(len(items), "open problem")
    if soon:
        short += f", {plural(len(soon), 'renewal')} within 45 days"
    return short, [t for t in T if t is not None], shell(title, when(now), kind, verdict, lead, "".join(B), "<br>".join(foot), pre)


# =========================================================================== 周报 / 月报
def incidents_between(cfg, a, b):
    out = getattr(cfg, "left_out", ())
    return [Incident(*r) for r in query(cfg, "SELECT id,who,start,end,level,data FROM incidents WHERE start<? AND (end IS NULL OR end>=?) ORDER BY start", (b, a)) if r[1] not in out]


def period(cfg, s, state, x=None, now=None):
    """s = blmon.weekly_stats / monthly_stats 的结果。和上一周期（同样长度）比较 → (纯文字行, HTML)"""
    now = now or time.time()
    a, b = s["t_from"], min(s["t_to"], now)
    word = "week" if s.get("kind") == "Weekly" else "month"
    p = blmon.weekly_stats(cfg, day=(datetime.date.fromtimestamp(a) - datetime.timedelta(days=7)).isoformat(), state=state) if word == "week" else \
        blmon.monthly_stats(cfg, (datetime.date.fromtimestamp(a) - datetime.timedelta(days=1)).strftime("%Y-%m"), state=state)

    def nums(q):
        real = [i for i in q["inc"] if i["sev"] != "Info-only"]
        new = [i for i in real if i["since"] >= q["t_from"]]
        clr = [i["dur"] for i in real if i["status"] == "Cleared"]
        return {"new": len(new), "open": sum(i["status"] == "Open" for i in real), "avg": sum(clr) / len(clr) if clr else None,
                "cov": 100 * q["up_ok"] / q["up_exp"] if q["up_exp"] else None, "has": bool(q["runs"]), "real": real}
    c, o = nums(s), nums(p)
    inc = [i for i in incidents_between(cfg, a, b) if INSIDE not in i.kinds]             # 这份会寄给别人
    done = [i.end - i.start for i in inc if i.end]
    if not c["has"]:
        kind, verdict = "na", f"No monitoring data for this {word}."
    elif c["open"]:
        kind, verdict = "warn", f"{plural(c['new'], 'new blacklist listing')} this {word}; {c['open']} still open."
    else:
        kind, verdict = "ok", f"{plural(c['new'], 'new blacklist listing')} this {word}; none left open." if c["new"] else f"A clean {word}: no new blacklist listings."
    lead = []
    if c["has"] and c["cov"] is not None and c["cov"] < 90:      # 有空档时不能说“干净”
        if kind == "ok" and not c["new"]:
            kind, verdict = "warn", "No new blacklist listings in the hours that were monitored."
        lead.append(f"Monitoring was running for {c['cov']:.0f}% of the {word}, so may have missed something in between.")
    if o["has"] and c["has"]:
        d = c["new"] - o["new"]
        lead.append(f"Compared with the previous {word}: " + (f"{plural(abs(d), 'listing')} {'more' if d > 0 else 'fewer'}." if d else "the same number of listings."))
    if inc:
        lead.append(f"{plural(len(inc), 'incident')} recorded" + (f", typically over in {span(sorted(done)[len(done) // 2])}." if done else "."))
    lead = " ".join(lead)

    def delta(k, fmt):
        return f"previous {word}: {fmt(o[k])}" if o["has"] and o[k] is not None else ""
    rows = [("New blacklist listings", delta("new", str), str(c["new"])), ("Still open at the end", delta("open", str), str(c["open"])),
            ("Average time to delist", delta("avg", span), span(c["avg"]) if c["avg"] is not None else "none delisted")]
    if c["cov"] is not None:
        rows.append(("Hours with monitoring running", delta("cov", "{:.1f}%".format), f"{c['cov']:.1f}%"))
    days = 7 if word == "week" else (datetime.date.fromtimestamp(b - 1) - datetime.date.fromtimestamp(a)).days + 1
    d0, d1 = datetime.date.fromtimestamp(a).isoformat(), datetime.date.fromtimestamp(b - 1).isoformat()
    for n in (x.nodes if x else []):
        r = query(cfg, "SELECT SUM(ok), SUM(n) FROM daily WHERE key=? AND day BETWEEN ? AND ?", ("mail:" + n["ip"], d0, d1))
        if r and r[0][1]:
            d_ = query(cfg, "SELECT COUNT(*) FROM daily WHERE key=? AND day BETWEEN ? AND ?", ("mail:" + n["ip"], d0, d1))[0][0]
            rows.append((f"{n['name']} accepting mail", "" if d_ >= days else f"{d_} of {days} days measured", f"{int(r[0][0] / r[0][1] * 10000) / 100:.2f}%"))
        elif n["ports"]:
            rows.append((f"{n['name']} accepting mail", blpath_words(state, n["ip"]), "No data"))
    B = [section("Key figures", kv_rows([(E(q), E(w), E(e)) for q, w, e in rows]))]
    T = [f"{s.get('kind', 'Monthly')} report {s['label']}", verdict] + ([lead] if lead else []) + ["", "KEY FIGURES"] + [
        f"- {q}: {e}" + (f" ({w})" if w else "") for q, w, e in rows]
    if c["has"]:
        tr = {r["date"]: r for r in blmon.hist_trend(cfg, s["recs"], days, s["t_to"])}
        ds = [datetime.date.fromtimestamp(a) + datetime.timedelta(days=i) for i in range(days)]
        key = {(k.date() if isinstance(k, datetime.datetime) else k): v for k, v in tr.items()}
        B.append(section("Blacklisted addresses per day", bars([(d, key[d]["bl"] if d in key and key[d]["runs"] else None) for d in ds],
                                                                "Highest number listed each day. Grey = no data.")))
    top = {}
    for i in c["real"]:
        top.setdefault(i["ip"], []).append(i)
    if top:
        L = sorted(top.items(), key=lambda t: (-len(t[1]), t[0]))[:8]
        r = [(E(cfg.label(ip)),
              E(", ".join(sorted({cfg.dnsbls.get(i["zone"], i["zone"]) for i in v}))), plural(len(v), "listing")) for ip, v in L]
        B.append(section("Addresses listed most often", kv_rows(r), f"{len(top)} in total" if len(top) > 8 else ""))
        T += ["", "ADDRESSES LISTED MOST OFTEN"] + [f"- {cfg.label(ip)}: {plural(len(v), 'listing')}" for ip, v in L]
    big = sorted((i for i in inc if i.level == "bad"), key=lambda i: -((i.end or b) - i.start))[:8]
    if big:
        r = [(E(i.title(cfg)), E(when(i.start)), "ongoing" if not i.end else span(i.end - i.start)) for i in big]
        B.append(section("Longest incidents", kv_rows(r), plural(len(inc), "incident")))
        T += ["", "LONGEST INCIDENTS"] + [f"- {i.title(cfg)}: {when(i.start)}, " + ("ongoing" if not i.end else span(i.end - i.start)) for i in big]
    exp = [e for e in expiries(cfg, state, x, now) if e[0] < now + 60 * 86400][:8]
    if exp:
        B.append(section("To renew in the next 60 days", kv_rows([(E(nm), E(k), blmon.left_words(blmon.day_diff(t, now)) if blmon.day_diff(t, now) < 0 else time.strftime("%d %b", time.localtime(t))) for t, k, nm, _ in exp])))
        T += ["", "TO RENEW IN THE NEXT 60 DAYS"] + [f"- {nm} ({k}): {time.strftime('%d %b %Y', time.localtime(t))}" for t, k, nm, _ in exp]
    foot = (f"{plural(s['ips'], 'address', 'addresses')}, {s['zones']} blacklists, {s['q']:,} lookups ({s['err'] / s['q'] * 100 if s['q'] else 0:.1f}% without an answer, never counted as clean).<br>"
            f"{E(blmon.APP_NAME)} v{blmon.APP_VERSION} · Internal")
    return T, shell(f"{s.get('kind', 'Monthly')} report", s["label"], kind, verdict, lead, "".join(B), foot, f"{verdict} {lead}")


# =========================================================================== 故障时间线
KIND_NAME = {"dnsbl": "blacklist listing", "ptr": "reverse DNS", "dns": "DNS service", "smtp": "SMTP service", "cert": "certificate", "mail": "mail check",
             "authoritative DNS": "authoritative DNS", "public DNS": "public DNS", "active": "mail ports", "snds": "Microsoft reputation",
             "nodes": "mail server", "flow": "mail flow", "mx": "MX records", "dnsdeep": "DNS over TCP and EDNS0", "sites": "website certificate",
             "wire": "name servers at the registry", "accept": "mail acceptance", "dnssec": "DNSSEC signature", "cve": "vulnerability", "inside": "inside the mail server", "left": "unused DNS record", "look": "lookalike domain", "watch": "name server load",
             "attack": "possible DNS attack", "region": "DNS from other countries", "page": "login page changed", "pages": "login page changed", "login": "login page down"}
# 对外说法：(受影响的服务, 可能的影响)。只有固定句子
OUTSIDE = {
    "dnsbl": ("outbound email delivery", "Some outgoing emails may have been delayed, rejected or placed in the recipient's junk folder."),
    "ptr": ("outbound email delivery", "Some receiving mail systems may have rejected or delayed outgoing emails."),
    "snds": ("outbound email delivery", "Some emails to Microsoft mailboxes may have been delayed or placed in the junk folder."),
    "smtp": ("the email service", "Sending and receiving email may have been delayed."),
    "active": ("the email service", "Sending and receiving email may have been delayed."),
    "nodes": ("the email service", "Some email connections may have failed or shown a security warning."),
    "flow": ("the email service", "Emails may have been delayed."),
    "mx": ("inbound email delivery", "Some incoming emails may have been delayed."),
    "mail": ("email and domain configuration", "Some emails may have been treated with less trust by receiving systems."),
    "dns": ("the DNS service", "Some websites and email domains may have been slow or intermittently unreachable."),
    "authoritative DNS": ("the DNS service", "Some websites and email domains may have been slow or intermittently unreachable."),
    "public DNS": ("the DNS service", "Some websites and email domains may have been slow or intermittently unreachable."),
    "dnsdeep": ("the DNS service", "Some websites and email domains may have been slow or intermittently unreachable."),
    "wire": ("the DNS service", "Some websites and email domains may have been slow or intermittently unreachable."),
    "accept": ("inbound email delivery", "Some incoming emails may have been rejected."),
    "cert": ("a security certificate", "Some users may have seen a security warning."),
    "sites": ("a website security certificate", "Visitors may have seen a security warning."),
    "login": ("one of our login pages", "Some users may not have been able to sign in."),
}


class Incident:
    link = ""                                           # 不是 incidents 表里的，要开哪一页
    back = last = None                                  # 登录页的：几时看到它好了；坏着的时候检查停了，最后一次检查是几时

    def __init__(self, id_, who, start, end, level, data):
        self.id, self.who, self.start, self.end, self.level = id_, who, start, end, level
        d = json.loads(data)
        self.open, self.steps = d["open"], d["steps"]          # steps = [[时间, 级别, 类别, 说明]]

    @property
    def kinds(self):
        return list(dict.fromkeys(s[2] for s in self.steps if s[1] != "ok"))

    def label(self, cfg):
        return cfg.label(self.who) if self.who in cfg.by_ip else self.who.lstrip("@")

    def title(self, cfg):
        return f"{self.label(cfg)}: " + ", ".join(KIND_NAME.get(k, k) for k in self.kinds)


def track(run, who, kind, level, text, key, now):
    """记一件事（由 blmond 调用；run = Store.run）。同一对象同时出的几个问题算一次故障；全部恢复 = 结束。
    恢复后 10 分钟内又出问题，接着原来那次算，不另开。
    严重的和警告的分开算：证书快到期这种能挂几个星期的警告，不能把一次 5 分钟的中断拖成几个星期"""
    rows = [(r[0], r[1], r[2], json.loads(r[3])) for r in
            run("SELECT id,end,level,data FROM incidents WHERE who=? AND (end IS NULL OR end>?) ORDER BY id DESC LIMIT 10", (who, now - 600))]

    def save(r, lv, add):
        id_, _, _, d = r
        if len(d["steps"]) < 200:
            d["steps"].append([now, add, kind, text])
        run("UPDATE incidents SET end=?, level=?, data=? WHERE id=?", (None if d["open"] else now, lv, json.dumps(d), id_))
    if level == "ok":
        for r in rows:
            if r[3]["open"].pop(key, None) is not None:
                save(r, r[2], "ok")
        return
    for r in rows:                       # 警告升级成严重：从警告那次里拿掉，算进严重的那次
        if r[2] != level and r[3]["open"].pop(key, None) is not None:
            save(r, r[2], level)
    cur = next((r for r in rows if r[2] == level), None)
    if cur:
        cur[3]["open"][key] = text
        save(cur, level, level)
    else:
        run("INSERT INTO incidents(who,start,level,data) VALUES(?,?,?,?)", (who, now, level, json.dumps({"open": {key: text}, "steps": [[now, level, kind, text]]})))


def open_rows(run):
    return [Incident(*r) for r in run("SELECT id,who,start,end,level,data FROM incidents WHERE end IS NULL ORDER BY id")]


def related(cfg, inc):
    """时间上重叠（前后 10 分钟）的其他故障，帮忙看是不是同一个原因"""
    return [i for i in incidents_between(cfg, inc.start - 600, (inc.end or time.time()) + 600) if i.id != inc.id][:8]


def note_internal(cfg, inc, x=None, zbx=()):
    own, book = x.owner(inc.who) if x else ("", "")
    now = time.time()
    L = [f"[Work note] Monitoring incident #{inc.id}", "", f"Affected: {inc.label(cfg)}", f"Problem: {', '.join(KIND_NAME.get(k, k) for k in inc.kinds)}",
         f"Severity: {'High' if inc.level == 'bad' else 'Low'}", f"Detected: {when(inc.start)} by external monitoring (blmon)",
         f"Recovered: {when(inc.end)}" if inc.end else f"Recovered: not yet (as of {when(now)})", f"Duration: {span((inc.end or now) - inc.start)}"]
    if own:
        L.append(f"Owner: {own}")
    if book:
        L.append(f"Runbook: {book}")
    L += ["", "Timeline (" + blmon.TZ_LABEL + "):"]
    L += [f"- {time.strftime('%d %b %H:%M:%S', time.localtime(t))}  {'RECOVERED' if lv == 'ok' else 'PROBLEM'}  {text}" for t, lv, k, text in ((a, b, c, d[11:] if d.startswith("Recovered: ") else d) for a, b, c, d in sorted(inc.steps, key=lambda s: s[0]))]
    if inc.open:
        L += ["", "Still open:"] + [f"- {t}" for t in inc.open.values()]
    rel = related(cfg, inc)
    if rel:
        L += ["", "Other incidents at the same time:"] + [f"- #{i.id} {i.title(cfg)} ({time.strftime('%d %b %H:%M', time.localtime(i.start))})" for i in rel]
    if zbx:
        L += ["", "Zabbix problems open now for the same host:"] + [f"- {i[0]}: {i[1]}" for i in zbx]
    return "\n".join(L + ["", "Root cause: [to be completed]", "Action taken: [to be completed]", "Follow-up: [to be completed]"])


def note_external(inc):
    """对外版。只用固定句子和时间；不使用 who / text，所以不会带出 IP、主机名、黑名单名称"""
    k = inc.kinds[0] if inc.kinds else ""
    svc, impact = OUTSIDE.get(k, ("one of our services", "Some users may have been affected."))
    impacts = list(dict.fromkeys([impact] + [OUTSIDE[i][1] for i in inc.kinds if i in OUTSIDE]))[:2]
    L = ["Dear Customer,", "", f"Our monitoring detected an issue affecting {svc} on {when(inc.start)}.", ""]
    if inc.end:
        L += [f"The service returned to normal on {when(inc.end)}. The issue lasted about {span(inc.end - inc.start)}."]
    else:
        L += ["Our engineers are working on it and we will send you an update when the service is back to normal."]
    L += ["", "Impact: " + " ".join(impacts), "Cause: [to be completed after review]", "Preventive action: [to be completed after review]", "",
          "We apologise for the inconvenience. Please reply to this message if you still experience any problem.", "", "Regards,", "Network Operations Centre"]
    return "\n".join(L)
