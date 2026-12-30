#!/usr/bin/env python3
"""
bllab.py - 管理员的分析页（v4.9）：/analysis 和它下面的几页。只读 blbrain 算好的结果和真实记录，不自己猜。

  /analysis          系统地图：每条线是现在真的查得到的路
  /analysis/alerts   每个警报是怎样判断的，还有自己打的分数
  /analysis/room     严重事故：只看这一件
  /analysis/week     未来 7 天
  /analysis/learning 学到的平时样子、自己做过的调整、改动记录

NOC 登录打不开这些页面（webui 的 NOC_PAGES 挡住）。
"""
import json
import re
import threading
import time

import blask
import blbrain
import blcause
import blmgr
import blmon
import blpath
import blnoc
import blpages
import blreport

ui = None               # webui，由 webui.py 设定（避免互相 import）
TABS = (("/analysis", "Map"), ("/analysis/causes", "Causes"), ("/analysis/alerts", "Alerts explained"), ("/analysis/room", "Major incident"), ("/analysis/week", "Next 7 days"),
        ("/analysis/learning", "Learning"))
PATHS = tuple(p for p, _ in TABS)
LIVE = ("/analysis", "/analysis/causes", "/analysis/room")          # 会自己刷新的
AREA = {"dns": "dns", "authoritative DNS": "dns", "public DNS": "dns", "dnsdeep": "dns", "watch": "dns", "region": "dns", "wire": "dns", "accept": "mail", "dnssec": "dns", "dnsbl": "ip", "ptr": "ip", "snds": "ip",
        "cert": "cert", "sites": "cert", "smtp": "mail", "active": "mail", "nodes": "mail", "flow": "mail", "mx": "mail", "mail": "domain", "login": "login"}
SERVICE = {"mail": "Mail servers", "dns": "DNS", "ip": "Blacklist and PTR", "cert": "Certificates", "domain": "Domains", "login": "Login pages"}
SERIOUS = ("smtp", "active", "nodes", "dns", "authoritative DNS", "public DNS", "flow")

CSS = """<style>
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)} a.btn{display:inline-block;padding:9px 16px;border-radius:8px;background:var(--acc);color:var(--accink);font-weight:650;text-decoration:none} td.t0,.scroll td:first-child{white-space:nowrap}
.smap{display:block;width:100%;min-width:860px;height:auto} .smapw{overflow-x:auto;padding:6px 0}
.smap rect{fill:var(--panel2);stroke:var(--line);stroke-width:1.2} .smap a:hover rect{stroke:var(--acc)} .smap .ok rect{stroke:color-mix(in srgb,var(--ok) 60%,transparent)} .smap .warn rect{stroke:var(--warn)} .smap .bad rect{stroke:var(--bad);stroke-width:2;fill:var(--badbg)}
.smap .na rect{stroke-dasharray:4 4} .smap .hit rect{stroke-width:3}
.smap text{fill:var(--ink);font:600 14px 'Segoe UI',Arial,sans-serif} .smap text.s{fill:var(--mut);font-weight:400;font-size:12px} .smap text.c{fill:var(--mut);font-weight:600;font-size:12px}
.smap circle.d{fill:var(--ok)} .smap .warn circle.d{fill:var(--warn)} .smap .bad circle.d{fill:var(--bad)} .smap .na circle.d{fill:var(--none)}
.smap path{fill:none;stroke:var(--none);stroke-width:2} .smap path.ok{stroke:color-mix(in srgb,var(--ok) 55%,transparent)} .smap path.bad{stroke:var(--bad);stroke-dasharray:3 7} .smap path.warn{stroke:var(--warn);stroke-dasharray:6 5} .smap path.na{stroke-dasharray:2 6}
.smap .mv{fill:var(--ok)} .leg{display:flex;gap:18px;flex-wrap:wrap;color:var(--mut);font-size:13px;margin-top:8px} .leg i{display:inline-block;width:22px;border-top:2px solid var(--ok);margin-right:7px;vertical-align:4px} .leg i.w{border-top:2px dashed var(--warn)} .leg i.b{border-top:2px dashed var(--bad)} .leg i.n{border-top:2px dotted var(--mut)}
.stp{display:flex;gap:6px;flex-wrap:wrap;align-items:center} .stp a,.stp button{padding:7px 12px;border:1px solid var(--line);border-radius:8px;background:var(--panel2);color:var(--ink);text-decoration:none;font-size:14px;font-weight:400}
.sug td b{white-space:normal;overflow-wrap:anywhere} .sug form{display:inline-block!important;margin:0 6px 6px 0!important} @media(min-width:900px){.sug form+form{margin-top:0} .sug .row{gap:6px} .sug td:nth-child(4){padding-left:8px;padding-right:8px} .sug td:nth-child(4) button{white-space:normal} .sug table{table-layout:fixed;width:100%} .sug td{vertical-align:top} .sug th:nth-child(1){width:23%} .sug th:nth-child(2){width:34%} .sug th:nth-child(4){width:19%}}
.st4{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px} .st4>div{border-left:3px solid var(--none);padding:2px 0 2px 12px} .st4 .ok{border-color:var(--ok)} .st4 .warn{border-color:var(--warn)} .st4 .bad{border-color:var(--bad)} .st4 b{display:block;font-size:17px;font-weight:600} .st4 span{color:var(--mut);font-size:13px}
.why{border-top:1px solid var(--line);padding:14px 18px} .why:first-child{border:0} .why h4{margin:0 0 3px;font-size:15px;font-weight:600} .why ol{list-style:none;margin:9px 0 0;padding:0;display:grid;gap:5px} .why li{display:grid;grid-template-columns:18px 210px 1fr;gap:8px;font-size:14px;align-items:baseline} .why li b{font-weight:400;color:var(--mut)}
.why li i{font-style:normal;font-weight:700;text-align:center} .why .for i{color:var(--bad)} .why .against i{color:var(--ok)} .why .ok i,.why .info i,.why .unclear i{color:var(--mut)}
.wk{display:grid;grid-template-columns:repeat(7,1fr);gap:8px} .wk>div{border:1px solid var(--line);border-radius:10px;background:var(--panel2);padding:10px;min-height:112px;font-size:13px;min-width:0;overflow-wrap:anywhere} .wk h4{margin:0 0 6px;font-size:13px;font-weight:600;color:var(--mut)} .wk p{margin:0 0 6px} .wk .hot{border-color:var(--bad)}
.ans{display:grid;grid-template-columns:150px 1fr;gap:10px 16px;margin:0} .ans dt{color:var(--mut)} .ans dd{margin:0}
.sml{display:none} .sml h4{margin:12px 0 4px;font-size:13px;color:var(--mut);font-weight:600} .sml h4:first-child{margin-top:0} .sml ul{list-style:none;margin:0;padding:0} .sml li{display:grid;grid-template-columns:14px 1fr;gap:0 8px;padding:7px 0;border-top:1px solid var(--line)} .sml li:before{content:"";width:9px;height:9px;border-radius:50%;background:var(--none);margin-top:7px} .sml li.ok:before{background:var(--ok)} .sml li.warn:before{background:var(--warn)} .sml li.bad:before{background:var(--bad)} .sml span{grid-column:2;color:var(--mut);font-size:13px}
.cz .hd{margin:10px 0 0;font-weight:600} .cz li b{color:var(--ink)} .cz li em{display:block;font-style:normal;color:var(--mut);font-size:12px} .cz li small{color:var(--mut);font-size:13px} .cz li i{color:var(--mut)!important} .cz .gone b,.cz .gone span{color:var(--mut)} .cz ol{gap:9px;margin-top:12px}
.lst{margin:12px 0 0;padding:10px 12px;border-left:3px solid var(--acc);background:var(--panel2);border-radius:0 8px 8px 0;font-size:14px} .lst p{margin:4px 0} .lst.no{border-color:var(--none)} .lst small{color:var(--mut);display:block;margin-top:2px}
.nt{display:grid;grid-template-columns:minmax(180px,260px) 1fr auto;gap:8px;margin:12px 0 2px;align-items:center} .nt small{grid-column:1/-1;color:var(--mut);font-size:13px} .nt label{grid-column:1/3;font-size:13px;color:var(--mut);display:flex;gap:7px;align-items:center;margin:0} .nt input[type=checkbox]{width:auto;margin:0} .nt button{grid-row:2;grid-column:3;margin:0} .nt select,.nt input{margin:0;min-width:0}
.cz details{margin-top:12px} .cz summary{cursor:pointer;color:var(--acc);font-size:14px;padding:4px 0} .lg{list-style:none;margin:6px 0 0;padding:0;font-size:13px;color:var(--mut)} .lg li{display:block;padding:3px 0} .lg span{display:inline-block;min-width:96px}
@media(max-width:760px){.nt{grid-template-columns:1fr} .nt button{grid-row:auto;grid-column:1} .nt label{grid-column:1} .sml{display:block} .smapw,.leg{display:none} .wk{grid-template-columns:1fr} .wk>div{min-height:0} .why li{grid-template-columns:18px 1fr} .why li span{grid-column:2} .ans{grid-template-columns:1fr;gap:2px} .ans dd{margin-bottom:10px} .smap{min-width:760px}}
@media(prefers-reduced-motion:reduce){.smap .mv{display:none}}
</style>"""


def e(s):
    return ui.esc(str(s))


def q(v):
    return lambda sql, a=(): blreport.query(v.core, sql, a)


def clock(t, now=None):
    """人讲的时间：今天只写几点，其他加日期"""
    now = now or time.time()
    a, b = time.localtime(t), time.localtime(now)
    hm = time.strftime("%H:%M", a)
    return hm if a[:3] == b[:3] else time.strftime("%d %b ", a).lstrip("0") + hm


def brain(v):
    return v.state.get("brain") or {}


# =========================================================================== 地图
def parts(v):
    """真实的结构：[mailnodes] 的角色 + 每个区域的 name server"""
    x = blpages.ext(v.cfg)
    col = {"gateway": [], "mx": [], "mailbox": [], "smtp": []}
    for n in (x.nodes if x else []):
        r = n["role"]
        col["gateway" if "gate" in r else "mx" if "mx" in r or "inbound" in r else "mailbox" if "box" in r or "store" in r else "smtp"].append(n)
    ns = {}
    for z, specs in (v.core.authdns_zones or {}).items():
        for s in specs:
            ns.setdefault(blmon.parse_ns_spec(s)[0], []).append(z)
    return col, ns


def live_status(v, skip=None):
    """现在：{对象: (级别, 说明)}。skip = 不要算进去的问题"""
    out = {}
    for i in blreport.open_items(v.core, v.state):
        if skip and skip(i):
            continue
        if AREA.get(i["cat"]) in ("ip",) or i["cat"] in ("Blacklist", "PTR"):
            lv = "warn"                                 # 上了黑名单，服务器本身还在走
        else:
            lv = i["level"]
        w = i["who"].lstrip("@")
        if out.get(w, ("",))[0] != "bad":
            out[w] = (lv, i["text"])
    for z, r in (v.state.get("authdns") or {}).items():
        for code, lv, text in r.get("issues") or ():
            for s in (v.core.authdns_zones or {}).get(z, ()):
                n = blmon.parse_ns_spec(s)[0]
                if n in code or n in text:
                    out[n] = (lv, text)
    return out


def checked(v):
    """哪些邮件服务器是真的有连过去看的"""
    nd = v.state.get("nodes") or {}
    return {ip for ip, r in nd.items() if any(p.get("status") != "closed" for p in (r.get("ports") or {}).values())} | \
           {ip for ip, r in (v.state.get("svc") or {}).items() if (r.get("smtp") or {}).get("status") == "up"}


def graph(v, st, seen, label="", down=(), fine="answering"):
    """st = {对象: (级别, 说明)}；seen = 有实际连过的；down = 假如停掉的"""
    col, ns = parts(v)
    roles = getattr(v.core, "roles", None) or {}
    col = {"mx": [dict(n, filter=1) for n in col["gateway"]] + col["mx"], "mailbox": col["mailbox"], "smtp": col["smtp"]}
    x_ = blpages.ext(v.cfg)
    if x_ and x_.auto_nodes:                  # 没写每台做什么：不猜位置
        col = {k: [] for k in col}
    cols = [(k, t) for k, t in (("mx", "Receiving"), ("mailbox", "Mailboxes"), ("smtp", "Sending")) if col[k]]
    unset = "" if cols else '<p class="muted">Mail servers: not available. Not set up yet, add them under Settings, Mail servers.</p>'
    if not cols and not ns:
        return '<p class="muted">Nothing to draw yet. Add the mail servers under Settings, Mail servers.</p>'
    bw, bh, gap = 226, 52, 18
    rows = max([len(col[k]) for k, _ in cols] + [1])
    H = 40 + rows * (bh + gap)
    W = 1160
    names = [None] + [k for k, _ in cols] + [None]
    step = (W - 120) / max(1, len(names) - 1)
    pos, S, L = {}, [], []

    def kind(n):
        return "bad" if n["ip"] in down else st.get(n["ip"], ("ok" if n["ip"] in seen else "na", ""))[0]
    for c, (k, t) in enumerate(cols, 1):
        x = 60 + c * step - bw / 2
        S.append(f'<text class="c" x="{x:.0f}" y="16">{t}</text>')
        n = len(col[k])
        for i, nd in enumerate(col[k]):
            y = 30 + (H - 30 - n * (bh + gap)) / 2 + i * (bh + gap)
            pos[nd["ip"]] = (x, y + bh / 2)
            kd, tx = kind(nd), st.get(nd["ip"], ("", ""))[1]
            word = "stopped (what if)" if nd["ip"] in down else {"ok": fine, "na": "not available"}.get(kd) or blmon.cut(tx, 34)
            word = "spam filter, " + word if nd.get("filter") and kd in ("ok", "na") else word
            S.append(f'<a href="{ui.turl(nd["ip"])}"><g class="{kd}{" hit" if nd["ip"] in down else ""}"><title>{e(nd["name"])} {e(nd["ip"])}: {e(tx or word)}</title><rect x="{x:.0f}" y="{y:.0f}" width="{bw}" height="{bh}" rx="10"/><circle class="d" cx="{x + 15:.0f}" cy="{y + 19:.0f}" r="4.5"/>'
                     f'<text x="{x + 27:.0f}" y="{y + 24:.0f}">{e(blmon.cut(nd["name"], 24))}</text><text class="s" x="{x + 27:.0f}" y="{y + 41:.0f}">{e(word)}</text></g></a>')
    mid = 30 + (H - 30) / 2 - gap / 2
    if cols:
        S.append(f'<g><text x="4" y="{mid + 5:.0f}">Internet</text></g>')
    else:
        H = 0
    outs = [n for n in col["smtp"] if not roles.get(n["ip"], "").startswith("internal")]
    if outs:
        S.append(f'<g><text x="{W - 4}" y="{mid + 5:.0f}" text-anchor="end">Internet</text></g>')

    def edge(a, b, nodes):
        ks = [kind(n) for n in nodes]
        k = "bad" if "bad" in ks else "na" if "na" in ks else "ok"
        mx = (a[0] + b[0]) / 2
        d = f"M{a[0]:.0f} {a[1]:.0f}C{mx:.0f} {a[1]:.0f} {mx:.0f} {b[1]:.0f} {b[0]:.0f} {b[1]:.0f}"
        L.append(f'<path class="{k}" d="{d}"/>' + (f'<circle class="mv" r="3"><animateMotion dur="3.2s" repeatCount="indefinite" begin="-{len(L) * .7 % 3.2:.1f}s" path="{d}"/></circle>' if k == "ok" else ""))
    l_, r_ = (lambda n: pos[n["ip"]]), (lambda n: (pos[n["ip"]][0] + bw, pos[n["ip"]][1]))
    first = col["mx"] or col["mailbox"]
    for n in first:
        edge((62, mid), l_(n), [n])
    for n in col["mx"]:
        for m in col["mailbox"]:
            edge(r_(n), l_(m), [n, m])
    for m in col["mailbox"]:
        for n in outs:
            edge(r_(m), l_(n), [m, n])
    for n in outs:
        edge(r_(n), (W - 66, mid), [n])
    y = H + 26
    if ns:
        S.append(f'<text class="c" x="4" y="{y}">Name servers</text>')
        per, y = 5, y + 12
        w = (W - 8 - 14 * (per - 1)) / per
        for i, (n, zs) in enumerate(sorted(ns.items())):
            x, yy = 4 + (i % per) * (w + 14), y + (i // per) * (bh + 12)
            kd, tx = ("bad", "stopped (what if)") if n in down else st.get(n, ("ok" if seen or st else "na", ""))
            word = tx if n in down else fine if kd == "ok" else "not available" if kd == "na" else blpath.BLIND if blpath.BLIND in tx else "up, not open to this server" if blpath.MARK in tx or "answers from" in tx else blmon.cut(re.sub(r"\s*\([^)]*\)?", "", tx.replace(n, "")).strip(" :"), 30)
            S.append(f'<g class="{kd}{" hit" if n in down else ""}"><title>{e(n)}: {e(tx or word)}. {e(", ".join(zs[:6]))}</title><rect x="{x:.0f}" y="{yy:.0f}" width="{w:.0f}" height="{bh}" rx="10"/><circle class="d" cx="{x + 15:.0f}" cy="{yy + 19:.0f}" r="4.5"/>'
                     f'<text x="{x + 27:.0f}" y="{yy + 24:.0f}">{e(blmon.cut(n, 25))}</text><text class="s" x="{x + 27:.0f}" y="{yy + 41:.0f}">{e(word)}</text></g>')
        y += ((len(ns) - 1) // per + 1) * (bh + 12)
    LB = {"ok": fine, "na": "not available, port not open yet"}
    row = lambda n, kd, w: f'<li class="{kd}"><b>{e(n)}</b><span>{e(w)}</span></li>'                       # noqa: E731
    small = "".join(f"<h4>{t}</h4><ul>" + "".join(row(n["name"], kind(n), "stopped (what if)" if n["ip"] in down else LB.get(kind(n)) or st.get(n["ip"], ("", ""))[1]) for n in col[k]) + "</ul>" for k, t in cols)
    if ns:
        L2 = [(n, ("bad", "stopped (what if)") if n in down else st.get(n, ("ok" if seen or st else "na", ""))) for n in sorted(ns)]
        small += "<h4>Name servers</h4><ul>" + "".join(row(n, kd, LB.get(kd) or tx) for n, (kd, tx) in L2) + "</ul>"
    return (f'{unset}<div class="sml">{small}</div><div class="smapw"><svg class="smap" viewBox="0 0 {W} {y:.0f}" role="img" aria-label="Mail and DNS map{e(label)}">{"".join(L)}{"".join(S)}</svg></div>'
            '<div class="leg"><span><i></i>Checked and answering</span><span><i class="b"></i>Problem</span><span><i class="n"></i>Not available, port not open yet</span></div>')


def map_live(v, sess=None):
    st, h = live_status(v), blpages.health_of(v)
    old = '<div class="msg err">Checks are not running. The map shows the last known state.</div>' if h.stale or not v.state else ""
    L = brain(v).get("learned") or []
    n = {k: sum(r["state"] == k for r in L) for k in ("normal", "early", "slower", "learning")}
    slow = [r for r in L if r["state"] in ("early", "slower") or r.get("trend")]
    fc = expect(v)
    known = n["normal"] + n["early"] + n["slower"]
    certs = any(c in ("Mail certificate", "Website certificate") for _, c, _, _ in blreport.expiries(v.core, v.state, blpages.ext(v.cfg), v.now))
    n_slow = len(blbrain.servers(v.core, slow))
    tiles = [("warn" if slow else "ok" if known else "na", f"{n_slow} slower than usual" if slow else "Speed is normal" if known else "Speed: not available", f"{n['normal'] + n['early'] + n['slower']} learned, {n['learning']} still learning" if L else "No data yet"),
             (("bad" if any(f["day"] is not None for f in fc) else "warn") if fc else "ok", blreport.plural(len(fc), "item") + " to watch" if fc else "Nothing due", "next 7 days" + ("" if certs else ", certificates not available yet"))]
    s = blbrain.score(q(v), v.now - 30 * 86400, v.now)
    tiles.append(("ok" if s["pct"] is None or s["pct"] >= 90 else "warn", f"{s['pct']:.0f}% correct" if s["pct"] is not None else "Not enough alerts yet", "alerts, last 30 days"))
    tiles.append(("ok", blreport.plural(len(brain(v).get("rounds") or {}), "server") + " tuned", "checks before an alert"))
    return old + room_banner(v) + '<div class="st4">' + "".join(f'<div class="{k}"><b>{e(a)}</b><span>{e(b)}</span></div>' for k, a, b in tiles) + "</div>" + blpages.card("Now", graph(v, st, checked(v)), clock(v.now))


# =========================================================================== 时光机
def incidents_at(v, t):
    return [i for i in blpages.faults(v, t - 1, t + 1) if i.start <= t and (not i.end or (i.back or i.end) > t)]


def status_at(v, L, t):
    out = {}
    for i in L:
        ks = [s for s in i.steps if s[0] <= t and s[1] != "ok"]
        if not ks:
            continue
        lv = "warn" if all(AREA.get(s[2]) == "ip" for s in ks) else i.level
        w = i.who.lstrip("@")
        if out.get(w, ("",))[0] != "bad":
            out[w] = (lv, ks[-1][3])
        for n in {blmon.parse_ns_spec(s)[0] for s in (v.core.authdns_zones or {}).get(w, ())}:
            if any(n in s[3] for s in ks):
                out[n] = (lv, ks[-1][3])
    return out


def known_at(v, t):
    """那个时间监控有没有在跑"""
    if q(v)("SELECT 1 FROM hourly WHERE hour BETWEEN ? AND ? LIMIT 1", (int(t // 3600) - 1, int(t // 3600) + 1)) or q(v)("SELECT 1 FROM rounds WHERE t BETWEEN ? AND ? LIMIT 1", (t - 1800, t + 1800)):
        return True
    return any(abs(r["t"] - t) < 5400 and r.get("ok") for r in v.recs)


def parse_t(s, now):
    try:
        t = float(s) if re.fullmatch(r"\d{9,11}(\.\d+)?", s) else time.mktime(time.strptime(s[:16], "%Y-%m-%dT%H:%M"))
    except (ValueError, OverflowError):
        return None
    return t if now - 400 * 86400 < t <= now + 60 else None


def around(v, i):
    """一件事故的前后：别的对象发生什么、哪里比平时慢、当时整个系统的样子。→ (左边那几格, 地图)"""
    a, b = i.start - 3600, min(i.start + 3600, v.now)
    mine = {i.who, i.who.lstrip("@")}
    ev = [x for x in q(v)("SELECT t,who,level,text FROM events WHERE t BETWEEN ? AND ? ORDER BY t", (a, b)) if x[1] not in mine]
    ev = sorted(ev + [(x[0], x[1], x[3], x[4]) for x in blpages.login_events(v, a, b)], key=lambda x: x[0])
    near = sorted(ev, key=lambda x: abs(x[0] - i.start))[:30]
    rows = [(e(clock(x[0], v.now)), ui.pill({"ok": "Recovered", "bad": "Problem", "warn": "Warning"}.get(x[2], "Info"), x[2] if x[2] in ("ok", "bad", "warn") else "na"), blpages.who_link(v, x[1]), e(x[3])) for x in sorted(near, key=lambda x: x[0])]
    out = blpages.card("One hour before and after", blpages.table(("Time", "", "Target", "What happened"), rows, "Nothing else changed." if known_at(v, i.start) else "Not available. The monitoring was not running then."),
                       f"other targets, nearest {len(near)} of {len(ev)}" if len(ev) > len(near) else "other targets", pad=False)
    sp = speeds_at(v, i.start)
    if sp:
        out += blpages.card("Slower than usual that hour", blpages.table(("What", "Then", "Usually"), sp, ""), pad=False)
    col, ns = parts(v)
    on_map = {n["ip"] for c in col.values() for n in c} | set(ns) | {z for zs in ns.values() for z in zs}
    if i.who.lstrip("@") not in on_map:
        return out, ""
    t = max(i.start, min(i.start + 600, (i.end or v.now) - 1))
    return out, blpages.card("The system at that time", graph(v, status_at(v, incidents_at(v, t), t), checked(v), " at that time", fine="no problem"), clock(t, v.now))


def effect(v, i):
    """这台现在坏着：谁接手、客户会不会感觉到"""
    who = i.who.lstrip("@")
    col, ns = parts(v)
    if i.end or i.level != "bad" or not set(i.kinds) & set(SERIOUS) or live_status(v).get(who, ("",))[0] != "bad" or who not in {n["ip"] for c in col.values() for n in c} | set(ns):
        return ""
    R = whatif(v, {who})
    word = lambda a, k: "Down now" if a.startswith("Down") else {"bad": "Outage", "warn": "Reduced", "ok": "Fine"}[k]      # noqa: E731
    return blpages.card("Effect while it is down", '<dl class="ans">' + "".join(f"<dt>{e(a)}</dt><dd>{ui.pill(word(a, k), k)} {e(t)}</dd>" for a, k, t in R) + "</dl>", "worked out from what each server does") if R else ""


def speeds_at(v, t):
    """那个小时比平时慢的"""
    h, Q = int(t // 3600), q(v)
    now = {k: m for k, m in Q("SELECT key, med FROM hourly WHERE hour=? AND med IS NOT NULL", (h,))}
    out = []
    for k, m in now.items():
        u = blbrain.usual(Q("SELECT hour, med FROM hourly WHERE key=? AND hour BETWEEN ? AND ? AND med IS NOT NULL", (k, h - 28 * 24, h - 1)), t)
        if u and m - u["usual"] > max(20, .5 * u["usual"]):
            out.append((m / u["usual"] if u["usual"] else 0, (e(names(v, k)), f"{m:.0f} ms", f"{u['usual']:.0f} ms")))
    return [r for _, r in sorted(out, key=lambda r: -r[0])[:8]]


def names(v, k):
    L = {r["key"]: r["name"] for r in brain(v).get("learned") or ()}
    what, _, who = k.partition(":")
    x = blpages.ext(v.cfg)
    nm = {n["ip"]: n["name"] for n in x.nodes} if x else {}
    return L.get(k) or (v.core.label(who) if who in v.core.by_ip else nm.get(who, who)) + {"smtp": " SMTP", "dns": " DNS", "ns": " name servers", "pub": " public DNS"}.get(what, "")


# =========================================================================== 判断过程
MARK = {"for": "+", "against": "−", "ok": "·", "info": "·", "unclear": "?"}


def reason_card(v, r, verdict=None):
    id_, t, who, cat, lv, text, steps, score, sent = r
    try:
        S = json.loads(steps)
    except ValueError:
        S = []
    li = "".join(f'<li class="{e(k)}"><i>{MARK.get(k, "·")}</i><b>{e(a)}</b><span>{e(b)}</span></li>' for a, k, b in S)
    j = f' {ui.pill({"right": "Correct", "wrong": "False alert"}.get(verdict[0], "Not sure"), {"right": "ok", "wrong": "bad"}.get(verdict[0], "na"))}' if verdict else ""
    return (f'<div class="why" data-s="{e((who + " " + cat + " " + text).lower())}" data-f="{e(lv)}{" " + e(verdict[0]) if verdict else ""}"><h4>{blpages.who_link(v, who)} {e(text)}{j}</h4>'
            f'<div class="muted">{e(clock(t, v.now))}, {"mailed" if sent == "mail" else "report only"}, evidence {blbrain.strength(score or 0)}</div><ol>{li}</ol></div>')


def cause_card(v, d, form=""):
    """一个问题：还剩哪些原因、划掉哪些、为什么"""
    left, out = [r for r in d["rows"] if r["st"] == "open"], [r for r in d["rows"] if r["st"] == "out"]
    kind = {"found": "ok", "likely": "warn"}.get(d["end"], "na")
    # 同样的可能性才写数字没有意义：只写次序和高低
    size = lambda p: "very likely" if p >= .9 else "likely" if p >= .5 else "possible" if p >= .1 else "unlikely"      # noqa: E731
    li = ""
    for n, r in enumerate(left):
        more = ". ".join(r["for"]) or "No direct evidence yet"
        if r["id"] == d.get("late"):
            more = "No proof after 15 min, so the next one is checked first"
        li += f'<li class="{"for" if r["for"] else ""}"><i>{n + 1}</i><b>{e(r["name"])}<em>{size(r["p"])}</em></b><span>{e(more)}' + (f'<br><small>{e(r["look"])}</small>' if n < 2 and not d.get("ended") else "") + "</span></li>"
    li += "".join(f'<li class="gone"><i>&times;</i><b><s>{e(r["name"])}</s></b><span>{e(r["why"])}</span></li>' for r in out)
    what = {"ns": "does not answer the monitoring server", "name": "does not resolve on public DNS", "mail": "mail port does not answer the monitoring server", "listed": "on a blacklist"}[d["fam"]]
    z = d.get("zones") or []
    sub = f'{e(clock(d["start"], v.now))}, ' + (f'lasted {e(blreport.span(d["ended"] - d["start"]))}' if d.get("ended") else f'open {e(blreport.span(v.now - d["start"]))}, looked again {e(clock(d["t"], v.now))}') + (f'. Domains: {e(", ".join(z[:4]))}' + (f" and {len(z) - 4} more" if len(z) > 4 else "") if z else "")
    n = blcause.recall([k for k in know(v) if k["start"] < d["start"] - 1], d["fam"], d["who"], d["top"] if d["end"] != "open" else "")
    last = "" if not n or d.get("ended") else last_time(v, n, blcause.compare(n, d), "" if n["who"] == d["who"] else n["name"])
    log = "".join(f'<li><span>{e(clock(t, v.now))}</span>{e(x)}</li>' for t, _, x in d["log"])
    hid = "" if not log else f'<details><summary>How it got there</summary><ul class="lg">{log}</ul></details>'
    return (f'<div class="why cz"><h4>{blpages.who_link(v, d["who"]) if d["fam"] in ("mail", "listed") else e(d["name"])}: {what}</h4><div class="muted">{sub}</div>'
            f'<p class="hd">{ui.pill({"found": "Found", "likely": "Likely"}.get(d["end"], "Open"), kind)} {e(d["head"].partition(": ")[2] or d["head"])}</p>' + last + form + f"<ol>{li}</ol>{hid}</div>")


def last_time(v, n, r, other=""):
    """以前的做法只供参考；今天的证据不合就不再提它"""
    head = f'<b>Last time{" on " + e(other) if other else ""}: {e(blcause.cause_name(n["fam"], n["cause"]))}</b>'
    foot = f'<small>{e(clock(n["start"], v.now))}, confirmed by {e(n["by"])}</small>'
    if r["fit"] == "no":
        return f'<div class="lst no">{head}<p>Does not fit this time. {e(r["why"])}.</p>{foot}</div>'
    L = "".join(f"<small>{t}: {e('; '.join(x[:3]))}</small>" for t, x in (("Same now", r["same"]), ("Different now", r["diff"])) if x)
    return f'<div class="lst">{head}<p>What helped then: {e(n["fix"])}</p>{L}<small>{"For reference. " if r["fit"] == "yes" else "For reference, not proven this time. "}</small>{foot}</div>'


def know(v):
    if not hasattr(v, "_know"):
        v._know = blcause.notes(v.core)
    return v._know


def note_form(v, sess, d):
    """解决了的：系统先写草稿，人确认或改正"""
    n = next((k for k in know(v) if k["key"] == d["key"] and abs(k["start"] - d["start"]) < 1), None)
    if sess["user"] in getattr(v.cfg, "viewers", ()):
        return "" if not n else f'<p class="lst"><b>Confirmed</b> {e(blcause.cause_name(n["fam"], n["cause"]))}. {e(n["fix"])}</p>'
    pick = n["cause"] if n else d["top"] if d["end"] != "open" else ""
    fix = n["fix"] if n else blcause.draft(d, blbrain.changes(v.core, q(v), d["start"], d["ended"]))
    i = f'{d["key"]}|{d["start"]!r}'
    op = ("" if pick else '<option value="">Choose the cause</option>') + "".join(f'<option value="{c}"{" selected" if c == pick else ""}>{e(x[0])}</option>' for c, x in list(blcause.CAUSES[d["fam"]].items()) + [("other", ("Another cause",))])
    say = f'Confirmed by {e(n["by"])}, {e(clock(n["t"], v.now))}' if n else "System's guess. Edit if wrong, then confirm"
    return (f'<form method="post" action="/analysis/note" class="nt"><input type="hidden" name="csrf" value="{e(sess["csrf"])}"><input type="hidden" name="id" value="{e(i)}"><small>{say}</small>'
            f'<select name="cause" aria-label="Cause" required>{op}</select><input type="text" name="fix" maxlength="200" value="{e(fix)}" aria-label="What solved it" required>'
            f'<label><input type="checkbox" name="noc" value="1"{" checked" if n and n.get("noc") else ""}> Show to the NOC login next time</label><button>{"Save" if n else "Confirm"}</button></form>')


def causes_page(v, sess):
    """已经解决的不放在会自己刷新的部分，免得正在写的字不见"""
    old = blcause.read(q(v), "ended IS NOT NULL AND ended-start>=300", n=12)
    if not old:
        return ""
    todo = sum(not any(k["key"] == d["key"] and abs(k["start"] - d["start"]) < 1 for k in know(v)) for d in old)
    return blpages.card("Solved", "".join(cause_card(v, d, note_form(v, sess, d)) for d in old), f"{todo} to confirm" if todo else "all confirmed", pad=False)


def causes_live(v, sess=None):
    now = blcause.read(q(v), "ended IS NULL AND t>?", (v.now - 1800,))
    return blpages.card("Looking for the cause", "".join(cause_card(v, d) for d in now) or '<p class="muted" style="padding:14px 18px;margin:0">Nothing to look into.</p>',
                       "updated every minute; alerts do not wait for this" if now else "", pad=False)


def trail(v, where="1=1", a=(), n=60):
    return q(v)(f"SELECT id,t,who,cat,level,text,steps,score,sent FROM trail WHERE {where} ORDER BY t DESC LIMIT {int(n)}", a)


def alerts_page(v, sess, P):
    Q = q(v)
    s, m = blbrain.score(Q, v.now - 30 * 86400, v.now), Q("SELECT key,t0,t1,n FROM missed WHERE t1>? ORDER BY t1 DESC", (v.now - 90 * 86400,))
    n = s["right"] + s["wrong"] + s["unsure"]
    top = [("ok", s["right"], "correct"), ("bad" if s["wrong"] else "ok", s["wrong"], "false"), ("na", s["unsure"], "not sure"), ("bad" if s["missed"] else "ok", s["missed"], "missed")]
    say = (f"{s['pct']:.0f}% of the alerts that can be judged were correct (at least {s['low']:.0f}%, given how few there are)." if s["pct"] is not None else
           f"{blreport.plural(n, 'closed alert')} in 30 days, {s['right'] + s['wrong']} could be judged. From 10 on, a percentage is shown." if n else "No closed critical alert in 30 days.")
    if s["late"] is not None:
        say += f" Typical time from the first failure to the alert: {blreport.span(max(60, s['late']))}."
    V = {}
    for who, end, vd, why in Q("SELECT who,t,verdict,why FROM judged WHERE t>?", (v.now - 120 * 86400,)):
        V.setdefault(who, []).append((end, vd, why))
    L = trail(v)
    seen = lambda r: next(((vd, w) for end, vd, w in sorted(V.get(r[2], [])) if end >= r[1]), None) if r[4] == "bad" else None      # noqa: E731
    out = blpages.card("How good the alerts are", '<div class="st4">' + "".join(f'<div class="{k}"><b>{c}</b><span>{w}</span></div>' for k, c, w in top) + f"</div>{e(say)}"
                       '<p class="muted" style="margin:8px 0 0">Correct = a second source or another country saw it too. False = they saw no problem. Not sure = only this server could look. Missed and late alerts count as wrong in the percentage.</p>', "last 30 days")
    out += ui._tools("Search alerts", (("", "All"), ("bad", "Critical"), ("wrong", "False"), ("right", "Correct"))) + blpages.card(
        "Why each alert was sent", "".join(reason_card(v, r, seen(r)) for r in L) or '<p class="muted" style="padding:14px 18px;margin:0">Nothing recorded yet. New alerts appear here with their evidence.</p>', blreport.plural(len(L), "alert") if L else "", pad=False)
    if m:
        out += blpages.card("Missed", blpages.table(("What", "From", "Lasted"), [(e(names(v, k)), e(clock(a, v.now)), e(blreport.span(b - a))) for k, a, b, _ in m], ""), "failed 15 min or more, no alert sent", pad=False)
    return out


# =========================================================================== 假如
def whatif(v, down, st=None):
    """→ [(项目, 级别, 说明)]。只用设定里的结构和现在的状态"""
    st = live_status(v) if st is None else st
    col, ns = parts(v)
    roles, R = getattr(v.core, "roles", None) or {}, []
    see = checked(v)
    nm = {n["ip"]: n["name"] + ("" if n["ip"] in see or n["ip"] in down else " (not checked from here)") for c in col.values() for n in c}
    okay = lambda ip: ip not in down and st.get(ip, ("",))[0] != "bad"                    # noqa: E731
    sick = [nm[i] for i in nm if i not in down and st.get(i, ("",))[0] == "bad"]
    ins, box = col["gateway"] + col["mx"], col["mailbox"]
    hit = [n for n in ins if n["ip"] in down]
    if hit:
        left = [nm[n["ip"]] for n in ins if okay(n["ip"])]
        lost_filter = [n for n in hit if n in col["gateway"]] and not any(okay(n["ip"]) for n in col["gateway"])
        R.append(("Receiving mail", "bad" if not left else "warn", f"{' and '.join(left)} {'takes' if len(left) == 1 else 'take'} over. Senders switch by themselves." if left else "No server left to receive mail. Senders keep it and try again, usually for up to 5 days."))
        if left and lost_filter:
            R.append(("Spam filter", "warn", "Mail arrives without the filter. Expect more spam for the domains that use it."))
        if left and len(left) == 1:
            R.append(("Spare left", "warn", f"None. If {left[0]} fails too, no mail comes in."))
    if box and any(n["ip"] in down for n in box):
        left = [nm[n["ip"]] for n in box if okay(n["ip"])]
        R.append(("Mailboxes", "bad", "Users cannot sign in, read or send mail." + (f" {', '.join(left)} is not affected." if left else " There is no other mailbox server.")))
        if ins:
            R.append(("Incoming mail", "warn", "Waits on the receiving servers and is delivered when the mailbox server is back."))
    for n in col["smtp"]:
        if n["ip"] in down:
            r = roles.get(n["ip"], "")
            cov = [i.strip() for i in r.split("|")[0].split(",") if i.strip() in nm]
            good = [nm[i] for i in cov if okay(i)]
            R.append((n["name"], "warn" if r.startswith("internal") or good else "bad",
                      "Internal mail only. Customers do not notice." if r.startswith("internal") else f"{' and '.join(good)} takes over." if good else "Mail sent through this server waits or fails. No other server is set to take over."))
    gone = [n for n in ns if n in down]
    if gone:
        zs = sorted({z for n in gone for z in ns[n]})
        none = [z for z in zs if not any(m not in down and z in ns[m] and st.get(m, ("",))[0] != "bad" for m in ns)]
        one = [z for z in zs if z not in none and sum(m not in down and z in ns[m] and st.get(m, ("",))[0] != "bad" for m in ns) == 1]
        if none:
            R.append(("DNS", "bad", f"No name server left for {', '.join(none[:4])}. Websites and mail of every domain on these servers stop within the cache time."))
        if one:
            R.append(("DNS", "warn", f"Only one name server left for {', '.join(one[:4])}."))
        if not none and not one:
            R.append(("DNS", "ok", "The other name servers answer. Some lookups take a second or two longer."))
    if sick:
        R.append(("Down already", "bad", f"{', '.join(sick)}. Counted in the lines above."))
    return R


# =========================================================================== 严重事故
def major(v):
    """正在进行、客户会感觉到的事故 → 那几项，最要紧的在前；没有就空"""
    col, ns = parts(v)
    st = live_status(v)
    blnoc.look(v.core, v.state)
    todo = [i for i in blpages.open_now(v)[0] if i["level"] == "bad"]
    dead = {ip for ip, s in st.items() if s[0] == "bad"}
    big = set()
    for g in (col["mailbox"], col["gateway"] + col["mx"]):
        if g and all(n["ip"] in dead for n in g):
            big |= {n["ip"] for n in g}
    big |= {z for z, sp in (v.core.authdns_zones or {}).items() if sp and all(st.get(blmon.parse_ns_spec(s)[0], ("",))[0] == "bad" for s in sp)} | {z for z, r in (v.state.get("extdns") or {}).items() if r.get("status") == "bad"}
    who = lambda i: {i["who"].lstrip("@")} | {p.get("who", "").lstrip("@") for p in i.get("parts") or () if isinstance(p, dict)}      # noqa: E731
    return sorted((i for i in todo if who(i) & big), key=lambda i: (blnoc.RANK.get(i["cat"], 5), i.get("since") or 0))


def room_banner(v):
    try:
        m = major(v)
    except Exception:  # noqa  这一行出错不能让总览打不开
        ui.log.exception("webui: major incident line failed")
        return ""
    return f'<div class="verdict bad"><a href="/analysis/room">Major incident: {e(blnoc.plain_item(v.core, m[0])["title"])}. Open the incident view</a></div>' if m else ""


def room_live(v, sess=None):
    M = major(v)
    if not M:
        last = q(v)("SELECT id,who,start,end,level,data FROM incidents WHERE level='bad' AND end IS NOT NULL ORDER BY end DESC LIMIT 60")
        L = [i for i in (blreport.Incident(*r) for r in last) if set(i.kinds) & set(SERIOUS)][:5]
        return '<div class="verdict">No major incident</div>' + blpages.card("Latest outages", blpages.table(("No.", "What", "When", "Lasted"), [
            (f'<a href="/incidents?id={i.id}">#{i.id}</a>', e(i.title(v.core)), e(clock(i.start, v.now)), e(blreport.span(i.end - i.start))) for i in L], "None recorded."), pad=False)
    i = M[0]
    p, who, t0 = blnoc.plain_item(v.core, i), i["who"], i.get("since") or v.now
    Q = q(v)
    inc = next((x for x in blreport.open_rows(Q) if x.who.lstrip("@") == who.lstrip("@") and x.level == "bad"), None)
    st = sorted(((s[0], s[1], s[3], k.label(v.core)) for k in blreport.open_rows(Q) if k.level == "bad" and k.start > t0 - 7200 for s in k.steps if s[0] > t0 - 7200), reverse=True)[:20]
    ch = blbrain.near_change(v.core, Q, t0)
    past = [blreport.Incident(*r) for r in Q("SELECT id,who,start,end,level,data FROM incidents WHERE end IS NOT NULL ORDER BY id DESC LIMIT 400")]
    sim = blbrain.similar(past, inc.who, inc.kinds, inc.start) if inc else []
    ev = trail(v, "who=? AND t>?", (inc.who if inc else who, t0 - 600), 3)
    left = "".join((blpages.card("Evidence", "".join(reason_card(v, r) for r in ev), pad=False) if ev else "",
                    blpages.card("Timeline", blpages.table(("Time", "", "Where", "What happened"), [(e(clock(t, v.now)), ui.pill("Recovered" if lv == "ok" else "Problem", lv if lv in ("ok", "bad", "warn") else "na"), e(w), e(tx)) for t, lv, tx, w in st], "Just started."), pad=False)))
    right = blpages.card("What to do", (f'<p style="margin:0 0 12px">{e(hint)}</p>' if (hint := blreport.hint_of(i["cat"], i["text"], who)) else "") + f'<a class="btn" href="{e(blreport.fix_of(i))}">Commands for this problem</a>')
    cz = [d for d in blcause.read(Q, "ended IS NULL AND t>?", (v.now - 1800,)) if who.lstrip("@") in [d["who"]] + (d.get("zones") or [])]
    if cz:
        left = blpages.card("Cause", "".join(cause_card(v, d) for d in cz[:3]), "", pad=False) + left
    if ch:
        right += blpages.card("Changed just before", blpages.table(("Time", "Change", "From"), [(e(clock(c[0], v.now)), e(c[1]), e(c[2])) for c in ch], ""), "close in time, not proven", pad=False)
    if sim:
        right += blpages.card("Seen before", blpages.table(("No.", "What", "When", "Lasted"), [(f'<a href="/incidents?id={k.id}">#{k.id}</a>', e(k.title(v.core)), e(clock(k.start, v.now)), e(blreport.span(k.end - k.start))) for _, k in sim], ""), blbrain.habit_words(sim, blreport.span), pad=False)
    if inc:
        tx = blreport.note_external(inc)
        right += blpages.card("Customer reply", f'<textarea id="r2" readonly rows="{min(16, tx.count(chr(10)) + 2)}" aria-label="Customer reply">{e(tx)}</textarea><div class="row"><button type="button" class="sec" data-copy="r2">Copy</button></div>', "fill in the brackets")
    more = f'<p class="muted">{blreport.plural(len(M) - 1, "other major problem")}: ' + ", ".join(e(blnoc.plain_item(v.core, k)["title"]) for k in M[1:5]) + "</p>" if len(M) > 1 else ""
    return (f'<div class="verdict bad" style="font-size:22px">{e(p["title"])}</div><p style="margin:-4px 0 16px">{e(p["impact"])} Since {e(clock(t0, v.now))}, {e(blreport.span(v.now - t0))}.</p>{more}'
            + blpages.card("Map", graph(v, live_status(v), checked(v))) + f'<div class="grid eq"><div>{left}</div><div>{right}</div></div>')


# =========================================================================== 未来 7 天
def expect(v):
    if not hasattr(v, "_fc"):
        Q = q(v)
        inc = [blreport.Incident(*r) for r in Q("SELECT id,who,start,end,level,data FROM incidents WHERE start>? AND level='bad'", (v.now - 90 * 86400,))]
        v._fc = blbrain.forecast(v.core, Q, v.now, blreport.expiries(v.core, v.state, blpages.ext(v.cfg), v.now), brain(v).get("learned") or (), [i for i in inc if set(i.kinds) & set(SERIOUS)])
    return v._fc


def week_page(v, sess, P):
    F = expect(v)
    cells = ""
    for d in range(7):
        t = v.now + d * 86400
        L = [f for f in F if f["day"] == d]
        cells += f'<div class="{"hot" if L else ""}"><h4>{"Today" if d == 0 else time.strftime("%a", time.localtime(t))} {time.strftime("%d %b", time.localtime(t)).lstrip("0")}</h4>' + "".join(f'<p><b>{e(f["name"])}</b><br>{e(f["text"])}</p>' for f in L) + "</div>"
    soft = [f for f in F if f["day"] is None]
    first = q(v)("SELECT MIN(start) FROM incidents")
    days = (v.now - first[0][0]) / 86400 if first and first[0][0] else 0
    note = "" if days >= 14 else f'<p class="muted">Only {days:.0f} of the 14 days needed to say which servers fail often.</p>'
    return (f'<div class="verdict {"warn" if F else ""}">{e(blreport.plural(len(F), "item") + " to watch" if F else "Nothing due and nothing getting worse")}</div>' + blpages.card("Fixed dates", f'<div class="wk">{cells}</div>', "certificates, domains, keys")
            + blpages.card("Signs", blpages.table(("What", "Sign", "Based on"), [(e(f["name"]), e(f["text"]), e(f["basis"])) for f in soft], "No server is getting slower or failing more often."), pad=False) + note)


# =========================================================================== 学到的
def learning_page(v, sess, P):
    B, Q, edit = brain(v), q(v), sess["user"] not in getattr(v.cfg, "viewers", ())
    word = {"normal": ("Normal", "ok"), "early": ("Early sign", "warn"), "slower": ("Slower", "warn"), "learning": ("Learning", "na")}
    L = sorted(B.get("learned") or [], key=lambda r: ({"slower": 0, "early": 1, "normal": 2, "learning": 3}[r["state"]], not r.get("trend"), r["name"]))
    rows = []
    for g in blbrain.servers(v.core, L)[:120]:              # 一台一行；L 已经是有事的在前
        r = g[0]
        tr = next((x["trend"] for x in g if x.get("trend")), None)
        rows.append((e(server(v, g, True)), ui.pill(*(("Getting slower", "warn") if tr and r["state"] == "normal" else word[r["state"]])),
                     "<br>".join(f"{e(what(x['key']))}: <b>{x['now']:.0f} ms</b>" + (f", usually {x['usual']:.0f} ms" if x["usual"] is not None else "") + (f", {x['trend']['start']:.0f} to {x['trend']['end']:.0f} ms in {x['trend']['days']} days" if x.get("trend") else "")
                                 + f' <span class="muted">({e(x["basis"])})</span>' for x in own_first(g))))
    T = Q("SELECT id,t,key,old,new,why,ended,by FROM tuned ORDER BY id DESC LIMIT 60")
    tr = [(e(clock(t, v.now)), e(names(v, k)), f"{o} to {n}", e(w), (e("ended: " + (by or "")) if end else blpages.post(sess, "/analysis/undo", "Undo", "sec", id=str(i)) if edit else "active")) for i, t, k, o, n, w, end, by in T]
    L, no = (v.state.get("manager") or {}).get("L") or [], blmgr.declined(v.core)
    live_ = {d["id"] for d in blmgr.wanted(v.core, L)}
    btn = lambda d, w, **k: blpages.post(sess, "/analysis/opinion", w, "sec", id=d["id"], **k) if edit else ""         # noqa: E731
    sentto = {d["id"]: t for d, t in blmgr.waiting(v.core, blmgr.wanted(v.core, L))[1]}
    say = lambda d: (f'<span class="muted">Waiting for {e(d["team"])}, reported {e(clock(sentto[d["id"]], v.now))}.</span><br>' if d["id"] in sentto else "") + e(d["why"]) + "." + "".join(f'<br><span class="muted">{k}: {e(d[f])}</span>' for k, f in (("Gain", "gain"), ("Cost", "cost"), ("How sure", "sure")) if d.get(f))       # noqa: E731
    op = [(f'<b>{e(d["title"])}</b>', say(d), f'{e(d["todo"])}.' + (f' <a href="{e(d["link"])}">Open</a>' if d["link"] else "") + (f'<textarea id="pb{i}" readonly rows="8" aria-label="Text to paste">{e(d["paste"])}</textarea><div class="row"><button type="button" class="sec" data-copy="pb{i}">Copy</button></div>' if d.get("paste") else ""), (blask.yes_no(sess, d, "learning") if edit and d.get("act") else btn(d, "Not needed") if d["level"] != "bad" else "") + ("" if not d.get("team") else btn(d, "Not reported yet", tell="0") if d["id"] in sentto else btn(d, f"Reported to {d['team']}", tell="1"))) for i, d in enumerate(L) if d["id"] in live_]
    op += [(f'<span class="muted">{e(str(x.get("title", "")))}</span>', f'<span class="muted">Rejected by {e(str(x.get("by", "")))}. Will only come back if there is a lot more evidence</span>', "", btn({"id": i}, "Bring back", back="1"))
           for i, x in no.items() if i not in live_]
    acts = {}                                                # 同一件事一行：最近一次、几次、从几时开始
    for t, w, y, x in Q("SELECT t, what, why, ended FROM mgr_acts ORDER BY t DESC LIMIT 5000"):
        a = acts.setdefault(w, {"t": t, "why": y, "open": False, "n": 0})
        a["n"], a["first"], a["open"] = a["n"] + 1, t, a["open"] or not x
    ar = [(e(clock(a["t"], v.now)), e(w), f'{a["n"]} times <span class="muted">since {e(clock(a["first"], v.now))}</span>' if a["n"] > 1 else "once", e(a["why"]) + (" (still so)" if a["open"] else "")) for w, a in list(acts.items())[:60]]
    ch = blbrain.manual_changes(v.core)[::-1][:50]
    form = (f'<form method="post" action="/analysis/change" class="stp" style="margin-bottom:12px"><input type="hidden" name="csrf" value="{e(sess["csrf"])}"><label class="sr" for="ct">Time</label><input type="datetime-local" id="ct" name="t" value="{time.strftime("%Y-%m-%dT%H:%M", time.localtime(v.now))}">'
            '<label class="sr" for="cx">Change</label><input type="text" id="cx" name="text" maxlength="160" required placeholder="CHG0012345 firewall rule for DNS" style="flex:1;min-width:200px"><button>Add</button></form>') if edit else ""
    when = f"updated {clock(B['t'], v.now)}" if B.get("t") else "first result in a few minutes"
    dr = [(e(n), "<br>".join(e(t) for t in T_), blpages.post(sess, "/analysis/accept", "This is correct now", "sec", id=",".join(ids)) if edit else "") for ids, n, T_ in changed(v)[:60]]
    dr += [(f'<span class="muted">{e(tx)}</span>', f'<span class="muted">Confirmed by {e(by)}, {e(clock(t, v.now))}</span>', blpages.post(sess, "/analysis/accept", "Undo", "sec", undo=",".join(ids)) if edit else "") for ids, tx, by, t in confirmed(v)[:10]]
    held = Q("SELECT created,subject,body FROM outbox WHERE sent IS NULL AND report=2 AND error='held' ORDER BY id DESC LIMIT 20")
    wait = blpages.card("Mail on hold, no address set", '<div class="in"><div class="msg err" style="margin:0">No address set for mail meant for you. It will not go to the NOC. <a href="/settings/alerts">Set the address</a></div></div>'
                        + "".join(f'<details class="more"><summary>{e(sj)} <span class="muted">{e(clock(t, v.now))}</span></summary><pre style="white-space:pre-wrap;margin:0;padding:0 18px 14px;overflow-wrap:anywhere">{e(b[:6000])}</pre></details>' for t, sj, b in held), blreport.plural(len(held), "mail"), pad=False) if held else ""
    return wait + (blpages.card("Changed, pls confirm", blpages.table(("What", "Now", ""), dr, "Nothing."), "will not be treated as normal until you confirm", pad=False) if dr else "") + ('<div class="sug">' + blpages.card("Suggestions", blpages.table(("What", "Evidence", "What to do", ""), op, "None."), "", pad=False) + "</div>"
            + blpages.card("Usual response times", blpages.table(("Server", "", "Checks"), rows, "No data yet."), when, pad=False)
            + blpages.card("Settings changed by the system", (f'<div class="in muted">Only the number of failed checks before a mail server alert, between {blbrain.MIN_ROUNDS} and {blbrain.MAX_ROUNDS}. DNS is never changed. After Undo that server keeps the normal setting.</div>'
                                                              + blpages.table(("When", "Server", "Checks", "Why", ""), tr, "No change so far. It needs 14 days of history.")), "switch off in Settings, Monitoring", pad=False)
            + blpages.card("Handled by the system", blpages.table(("Latest", "What", "How often", "Why"), ar, "Nothing so far."), "kept for 180 days", pad=False)
            + blpages.card("Change log", form + blpages.table(("Time", "Change", "By", ""), [(e(clock(c["t"], v.now)), e(c["text"]), e(c.get("by", "")), blpages.post(sess, "/analysis/change", "Remove", "sec", rm=str(c.get("id", ""))) if edit else "") for c in ch], "Nothing noted."),
                           "a problem that starts within 2 hours shows the change next to it"))


SAVE = threading.Lock()


def post(cfg, sess, path, f):
    with SAVE:                      # 两个人同时按，不能互相盖掉
        return _post(cfg, sess, path, f)


def _state(cfg):
    try:
        with open(cfg.core.state_file, encoding="utf-8") as f:
            s = json.load(f)
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


def different(st):
    """跟以前不一样、等管理员说对不对的 → [(编号, 名字, 说明)]"""
    odd = {r["key"]: ("speed|" + r["key"], r["name"], f"{r['now']:.0f} ms, {r['usual']:.0f} ms before") for r in (st.get("normal") or {}).get("rows") or () if r["odd"]}
    odd.update({r["key"]: ("speed|" + r["key"], r["name"], f"{r['now']:.0f} ms, {r['usual']:.0f} ms before") for r in (st.get("brain") or {}).get("learned") or () if r["state"] == "slower" and r["key"] not in odd})
    return list(odd.values()) + [("wire|" + z, z, f"{', '.join(k['new']['ns'][:4])}. Before: {', '.join(k['ns'][:4])}") for z, k in sorted((st.get("wire") or {}).items()) if k.get("new")]


def what(k):
    """检查的编号 → 这台服务器上的哪一项"""
    w, _, who = k.partition(":")
    return f"Port {w[4:]}" if w.startswith("mail") and w[4:].isdigit() else f"Slowest name server of {who}" if w == "ns" else {"dns": "DNS service", "nsq": "Name server query", "smtp": "SMTP", "pub": "Public DNS", "flow": "Test mail"}.get(w, w)


def own_first(g):
    """服务器自己的检查在前，域名那一项在后"""
    return sorted(g, key=lambda r: r["key"].startswith("ns:"))


def server(v, g, plain=False):
    """一组检查的服务器名字。plain = 旁边已经写了是哪一项，名字不再带"""
    who = next((r["key"].partition(":")[2] for r in g if not r["key"].startswith("ns:")), "")
    if who and (plain or len(g) > 1):
        return re.sub(r" (SMTP|DNS)$", "", names(v, "smtp:" + who))
    return names(v, g[0]["key"])


def changed(v):
    """different() 照服务器收成一行 → [([编号], 名字, [说明])]"""
    D = {i: (n, t) for i, n, t in different(v.state)}
    R = {}
    for r in ((v.state.get("brain") or {}).get("learned") or []) + ((v.state.get("normal") or {}).get("rows") or []):         # 后面的盖掉前面的：跟 different 用同一个数字
        if "speed|" + r["key"] in D and blbrain.slow(r):
            R[r["key"]] = r
    out = [(["speed|" + r["key"] for r in g], server(v, g), [f"{what(r['key'])}: {D['speed|' + r['key']][1]}" for r in own_first(g)]) for g in blbrain.servers(v.core, list(R.values()))]
    return out + [([i], n, [t]) for i, (n, t) in D.items() if i.startswith("wire|")]


def confirmed(v):
    """确认过、还能还原的：同一个人一次确认的同一台收成一行 → [([编号], 说明, 谁, 几时)]"""
    out, B = [], []
    for a in v.state.get("accepted") or ():
        if a.get("ended"):
            continue
        k, o = a["what"].partition("|")[2], a.get("old") or {}
        r = next(iter((o.get("rows") or []) + (o.get("learned") or [])), None) if a["what"].startswith("speed|") else None
        if not r:
            B.append((a["by"], a["t"], None, [a]))
            continue
        b = next((b for b in B if b[2] is not None and b[0] == a["by"] and abs(b[1] - a["t"]) <= 10), None)
        if not b:
            b = (a["by"], a["t"], [], [])
            B.append(b)
        b[2].append(dict(r, key=k, odd=True, a=a))
    for by, t, L, one in B:
        out += [([a["id"]], a["text"], by, t) for a in one]
        for g in blbrain.servers(v.core, L or []):
            out.append(([r["a"]["id"] for r in g], g[0]["a"]["text"] if len(g) == 1 else f"{server(v, g)}: {min(r['now'] for r in g):.0f} to {max(r['now'] for r in g):.0f} ms is now the usual response time", by, t))
    return out


def _post(cfg, sess, path, f):
    """→ (种类, 提示)。查看者不能用（webui 先挡）"""
    if path == "/analysis/undo":
        i = f.get("id", "")
        if not re.fullmatch(r"\d{1,9}", i) or not blreport.query(cfg.core, "SELECT 1 FROM tuned WHERE id=? AND ended IS NULL", (int(i),)):
            return "err", "That change is already undone"
        blmon.request_run(cfg.core, "untune", i, sess["user"])
        return "ok", "Undo sent. The normal setting is back in a few seconds"
    if path == "/analysis/accept":
        ids, un = f.get("id", "").split(",")[:20], f.get("undo", "").split(",")[:20]         # 同一台服务器的几项一起
        if all(re.fullmatch(r"\d{1,12}\.\d{3}", x) for x in un):
            L, kind = un, "unaccept"
        else:
            have, un = {d[0] for d in different(_state(cfg))}, ""
            L, kind = [i for i in dict.fromkeys(ids) if re.fullmatch(r"(speed|wire)\|[A-Za-z0-9:._\-]{1,253}", i) and i in have], "accept"
        if not L:
            return "err", "That entry is not in the list any more"
        for x in L:
            blmon.request_run(cfg.core, kind, x, sess["user"])
        return "ok", "Undo sent" if un else "Noted. Will be off the list in a few seconds"
    if path == "/analysis/opinion":
        i, now, back = f.get("id", ""), time.time(), f.get("back") == "1"
        L = (_state(cfg).get("manager") or {}).get("L") or []
        d = {"id": i, "title": ""} if back and i in blmgr.declined(cfg.core) else next((d for d in L if d["id"] == i and d["level"] != "bad"), None)
        if not d:
            return "err", "That suggestion is not in the list any more"
        if f.get("tell") in ("0", "1"):
            if not d.get("team"):
                return "err", "That suggestion is not in the list any more"
            blmgr.tell(cfg.core, d, sess["user"], now, f["tell"] == "0")
            return "ok", "Back to your list" if f["tell"] == "0" else f"Noted. Will only show in the Monday report until {d['team']} has fixed it"
        blmgr.decline(cfg.core, d, sess["user"], now, back)
        return "ok", "It is back in the list" if back else "Rejected. Will only come back if there is a lot more evidence"
    if path == "/analysis/note":
        key, _, st = f.get("id", "").rpartition("|")
        r = blreport.query(cfg.core, "SELECT start,fam,who,name,data FROM causes WHERE key=? AND ended IS NOT NULL AND ABS(start-?)<1", (key, float(st))) if re.fullmatch(r"\d{1,12}(\.\d{1,9})?", st) else []
        fix = re.sub(r"[\x00-\x1f\x7f]+", " ", f.get("fix", "")).strip()[:200]
        if not r:
            return "err", "That problem is not in the list any more"
        start, fam, who, name, data = r[0]
        try:
            seen = json.loads(data).get("facts") or {}
        except (ValueError, AttributeError):
            seen = {}
        if f.get("cause") not in dict(blcause.CAUSES[fam], other=1) or not fix:
            return "err", "Choose the cause and write what solved it"
        L = [n for n in blcause.notes(cfg.core) if not (n["key"] == key and abs(n["start"] - start) < 1)]
        L.append({"key": key, "start": start, "fam": fam, "who": who, "name": name, "cause": f["cause"], "fix": fix, "by": sess["user"], "t": round(time.time()), "noc": f.get("noc") == "1", "facts": seen})
        blmon._write_atomic(blcause.notes_file(cfg.core), json.dumps(sorted(L, key=lambda n: n["start"])[-1000:], ensure_ascii=False))
        return "ok", f"Saved. Will show as reference next time {name} has this problem"
    now, L = time.time(), blbrain.manual_changes(cfg.core)
    if f.get("rm"):
        M = [c for c in L if str(c.get("id")) != f["rm"]]
        if len(M) == len(L):
            return "err", "Not found"
        msg = "Change removed"
    else:
        t, text = parse_t(f.get("t", ""), now), re.sub(r"[\x00-\x1f\x7f]+", " ", f.get("text", "")).strip()[:160]
        if not t or not text:
            return "err", "Enter a time that is not in the future, and what was changed"
        M, msg = sorted(L + [{"id": f"{int(now * 1000)}", "t": t, "text": text, "by": sess["user"]}], key=lambda c: c["t"])[-500:], "Change added"
    blmon._write_atomic(blbrain.changes_file(cfg.core), json.dumps(M, ensure_ascii=False))
    return "ok", msg


PAGES = {"/analysis/alerts": alerts_page, "/analysis/week": week_page, "/analysis/learning": learning_page}


def live(v, sess, path):
    return {"/analysis/room": room_live, "/analysis/causes": causes_live}.get(path, map_live)(v, sess)


def show(v, sess, flash, nonce, path, P):
    body = f'<div id="live">{live(v, sess, path)}</div>' if path in LIVE else PAGES[path](v, sess, P)
    if path == "/analysis/causes":
        body += causes_page(v, sess)
    return ui.page(f"{dict(TABS)[path]} · NOC Monitoring & Reporting", CSS + ui._msgs(flash) + body, sess["user"], sess["csrf"], path, nonce)



