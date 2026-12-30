#!/usr/bin/env python3
"""
blservice.py - 总览上每个服务点进去的页面（v4.5）：/service/mail、dns、ip、domain、login、cert。

  现在怎样 → 要处理的事（原因、下一步）→ 全部对象 → 直接增加 / 移除 → 建议（从自己的 DNS 和配置里找到、但还没监控的）→ 最近改动，可还原

增加 / 移除写 blmon.ini，走 Settings 同一套：先检查整份配置，再备份、写入、记录是谁改的。Zabbix 已有的检查不在这里重做。
"""

import re
import time

import blext
import blmon
import blpages
import blpath
import blreport

ui = None                # webui 模块，由 webui.py 设置
HOST = r"(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9\-]{1,62}"
NAME = r"[\w .()&/+\-]{1,60}"
SAFE = ("spf", "dkim", "dmarc", "mx", "dbl", "records", "expiry", "dnssec")          # 新域名默认全开的检查
# 键: (名称, 这里看什么, Zabbix 看什么, 更多资料的页面)
INFO = {
    "mail": ("Mail servers", "Greeting, encryption, certificate and name match as other mail servers see them, reputation, and a real test mail if it is switched on.",
             "Mail queues, ports inside the network, Windows services.", ("/email", "Grades and mail tests")),
    "dns": ("DNS", "Every name server asked directly, matching serial numbers, DNSSEC, and the answer public resolvers give.", "The servers themselves: up or down, CPU, disk.", ("/domains", "Zone details")),
    "ip": ("Blacklist and PTR", "Public blacklists, reverse names and Microsoft reputation for every address.", "Not covered.", ("/targets", "All addresses, add or remove")),
    "domain": ("Domains", "SPF, DKIM, DMARC, domain blacklists, record changes and registration expiry.", "Not covered.", ("/domains", "Every check per domain")),
    "login": ("Login pages", "Whether the page opens from this server, with SLA figures.", "Also has web checks. If Zabbix already watches a page, pause it here.", ("/settings/pages", "Add, change or pause pages")),
    "cert": ("Certificates", "Expiry and name match of website and mail certificates.", "Not covered, unless a web check there opens the same website.", ("/settings/servers", "Owners and ports")),
}
SECTION = {"mail": "mailnodes", "dns": "authdns.zones", "cert": "hosting.certs"}


def store(cfg):
    return ui.SETTINGS_PAGES["/settings/servers"](cfg)


def raw_of(cfg):
    st = store(cfg)
    return st.raw(st.read()[0])


def removable(raw, key, who):
    """这个对象是不是写在 blmon.ini 里、可以在这里移除 → 原来的写法"""
    if key == "domain":
        return next((s for s in raw if s.split(None, 1)[0] == "maildomain" and s.split(None, 1)[-1].rstrip(".") == who), None)
    return next((k for k in raw.get(SECTION.get(key, ""), {}) if k.lower().rstrip(".") == who.lower()), None)


# =========================================================================== 建议
def suggest(v, key, raw):
    """[(值, 名称, 为什么)]：自己的记录里出现、但还没监控的。只提示，不自动加"""
    st, c, x, out = v.state, v.core, blpages.ext(v.cfg), {}
    mx = [(h["host"].rstrip("."), ip, d) for d, L in (st.get("mx") or {}).items() if isinstance(L, list) for h in L for ip in h.get("ips") or []]
    if key == "mail" and x:
        have = {n["ip"] for n in x.nodes}
        for h, ip, d in mx:
            if ip not in have:
                out.setdefault(ip, (h.split(".")[0].upper()[:40], f"{h} receives mail for {d}"))
    elif key == "ip":
        for h, ip, d in mx:
            if ip not in c.by_ip:
                out.setdefault(ip, (h, f"{h} receives mail for {d}"))
        for n in (x.nodes if x else []):
            if n["ip"] not in c.by_ip:
                out.setdefault(n["ip"], (n["name"], "rated as a mail server, but not checked on blacklists"))
    elif key == "dns":
        for d, dc in c.domains.items():
            if d not in c.authdns_zones and "mx" in dc["checks"]:
                out[d] = ("", "sends or receives mail, but its name servers are not checked")
    elif key == "cert" and x:
        have = {h for h, _, _ in x.sites}
        for s, _ in blpages.login_rows(v):
            m = re.match(r"https://([A-Za-z0-9.\-]+)(?::(\d+))?", getattr(s, "url", "") or "")
            if m and m.group(1).lower() not in have and re.fullmatch(HOST, m.group(1)):
                out.setdefault(m.group(1).lower(), (s.name, "one of your login pages"))
    elif key == "domain":
        for z in c.authdns_zones:
            if z not in c.domains:
                out[z] = ("", "its name servers are checked, but not its mail records or expiry")
    return [(k, n, w) for k, (n, w) in list(out.items())[:8]]


# =========================================================================== 页面
def detail(v, key, who, raw):
    """没有问题的对象写一句有用的：评分、到期日、答复情况"""
    st, x = v.state, blpages.ext(v.cfg)
    try:
        if key == "mail" and x:
            n = next((n for n in x.nodes if n["ip"] == who), None)
            if n:
                s = blext.node_score(v.core, st, n, set(st.get("seen_ports") or ()))
                p, days, _ = blpages.avail_days(v, ["mail:" + who])
                shut = blpath.port_words(blpath.not_open(st, who))
                return (shut or "not available, no result yet") if s["grade"] == "n/a" and n["ports"] else f"grade {s['grade']}" + (f", accepting mail {blpages.pct(p)}, {blpages.of_days(days) or 'last 30 days'}" if n["ports"] and p is not None else ", reputation only, no connection made" if not n["ports"] else "") + (f", {shut}" if shut else "")
            r = (st.get("flow") or {}).get(who)
            if r and r.get("total"):
                return f"last test mail arrived in {r['total']:.0f} s"
            return "accepting mail" if (((st.get("svc") or {}).get(who) or {}).get("smtp") or {}).get("status") == "up" else "no result yet"
        if key == "dns":
            z = (st.get("authdns") or {}).get(who) or (st.get("extdns") or {}).get(who)
            return (z or {}).get("detail") or ("answering" if (((st.get("svc") or {}).get(who) or {}).get("dns") or {}).get("status") == "up" else "no result yet")
        if key == "cert":
            na = blpages.cert_end(v, who)
            return f"valid until {time.strftime('%d %b %Y', time.localtime(na))}, {blmon.left_words(blmon.day_diff(na, v.now))}" if na else "no result yet"
        if key == "domain":
            q = ((st.get("mail") or {}).get("@" + who) or {})
            late = [blmon.MAIL_NAME.get(k, k) for k in (v.core.domains.get(who) or {}).get("checks") or () if not any(a.partition(":")[0] == k for a in q)]
            return (f"registered until {q['expiry']['detail']}" if (q.get("expiry") or {}).get("detail") else "no problem found" if q else "no result yet") + (f"; no result yet: {', '.join(late)}" if q and late else "")
    except (KeyError, TypeError, ValueError):
        pass
    return "no result yet"


def signatures(v):
    """启用了 DNSSEC 的域名：每台 name server 的签名到什么时候"""
    e, rows = ui.esc, []
    for z, r in sorted((v.state.get("dnssec") or {}).items()):
        ns = [n for n in r.get("ns") or [] if n.get("exp")]
        if not ns:
            continue
        end, f = min(n["exp"] for n in ns), (v.state.get("find") or {}).get("dnssec|" + z)
        lv = f["level"] if f else "ok"
        rows.append((end, f'<tr><td class="wrap">{e(z)}</td><td>{ui.pill({"bad": "Critical", "warn": "Warning"}.get(lv, "OK"), lv)}</td><td>{ui.when(end)}</td><td>{len({n["ns"] for n in ns})}</td>'
                          f'<td><a href="{e(blmon.fix_path(z, "DNSSEC"))}">Commands</a></td></tr>'))
    if not rows:
        return ""
    return blpages.card("DNSSEC signatures", '<div class="scroll"><table class="cards"><tr><th>Domain</th><th>State</th><th>Valid until (oldest server)</th><th>Name servers</th><th></th></tr>' + "".join(h for _, h in sorted(rows)) + "</table></div>",
                        "renewed every week by PowerDNS", pad=False)


def service_live(v, sess, key):
    e, s = ui.esc, next(s for s in blpages.services(v, True) if s["key"] == key)
    items, ren = blpages.open_now(v)
    mine = sorted([i for i in items if blpages.service_of(i["cat"]) == key] + ([dict(i, n=1) for i in ren] if key == "domain" else []), key=lambda i: i["level"] != "bad")
    raw = raw_of(v.cfg)
    out = (f'<div class="blk {s["kind"]}" style="margin-bottom:12px"><b>{e(s["head"])}</b><small>{s["total"]} watched, {s["ok"] if s["seen"] else 0} OK'
           + (f', {blpages.pct(s["d30"])} available, {s["d30s"] or "last 30 days"}' if s["d30"] is not None else "") + "</small></div>")
    if mine:
        out += blpages.card("Needs action", "".join(blpages.line(v, i, True).replace('<details class="prob ln"', '<details class="prob ln" open' if len(mine) <= 3 else '<details class="prob ln"', 1) for i in mine[:100]), blpages.tally(mine), pad=False)
    rows = []
    if key == "login":
        for p, q in blpages.login_rows(v):
            k = "na" if q.get("unreached") else q["kind"]
            rows.append((k, f'<a href="/uptime?s={ui.urllib.parse.quote(p.key)}"><b>{e(p.name)}</b></a><br><span class="muted">{e(p.group or "Other")}</span>', ui.pill("Not reachable yet" if q.get("unreached") else q["word"], k), blpages.pct(q["a30"]) + (" in 30 days" if (q.get("m30") or 0) >= 29 * 86400 else f", {blreport.span(q.get('m30') or 0)} measured") if q.get("a30") is not None and not q.get("unreached") else "", ""))
    else:
        for w in s["objects"]:
            lv = s["worst"].get(w)
            if key == "ip" and not lv:
                continue                                        # 几百个地址只列有问题的，全部在 Targets 页
            text = "; ".join(e(t) for t in s["texts"].get(w, [])[:3]) if lv else e(detail(v, key, w, raw))
            k = removable(raw, key, w)
            rm = f'<form method="get" action="/service/{key}" style="margin:0"><input type="hidden" name="rm" value="{e(w)}"><button class="danger" aria-label="Remove {e(w)}">Remove</button></form>' if k else ""
            name = blpages.who_link(v, w)
            blank = "" if lv else s["blank"].get(w, "")
            rows.append(("na" if blank else {"bad": "bad", "warn": "warn"}.get(lv, "ok"), name, ui.pill(blank, "na") if blank else ui.pill({"bad": "Critical", "warn": "Warning"}.get(lv, "OK"), lv or "ok") if s["seen"] else ui.pill("No data", "na"), text, rm))
    rows.sort(key=lambda r: {"bad": 0, "warn": 1, "na": 2}.get(r[0], 3))
    if key == "dns":
        out += signatures(v)
    none = "No address has a problem." if key == "ip" and s["total"] else "Nothing here yet."
    out += blpages.card("Addresses with a problem" if key == "ip" else "Watched", f'<div class="scroll"><table class="cards"><tr><th>Name</th><th>State</th><th>Now</th><th></th></tr>'
                        + ("".join(f'<tr><td class="wrap">{a}</td><td>{b}</td><td class="wrap">{c}</td><td>{d}</td></tr>' for _, a, b, c, d in rows) or f'<tr><td colspan="4" class="muted">{none}</td></tr>') + "</table></div>",
                        f"{len(rows)} of {s['total']}" if key == "ip" else str(len(rows)), pad=False)
    return out


def add_form(key, csrf, val, name):
    e = ui.esc
    box = lambda i, lab, nm, v="", ph="", req="": (f'<div class="row"><label class="t" for="{i}">{lab}</label><input type="text" id="{i}" name="{nm}" value="{e(v)}" placeholder="{ph}" maxlength="200"{req}></div>')      # noqa: E731
    if key == "mail":
        f = ('<div class="two2">' + box("a1", "IP address", "who", val, "192.0.2.10", " required") + box("a2", "Name", "name", name, "MAIL-1", " required")
             + '<div class="row"><label class="t" for="a3">Role</label><select id="a3" name="role"><option value="smtp">Sends mail</option><option value="mx">Receives mail (MX)</option><option value="gateway">Gateway</option><option value="mailbox">Mailboxes</option></select></div>'
               '<div class="row"><label class="t" for="a4">Connect to</label><select id="a4" name="ports"><option value="">Nothing, rate its reputation only</option><option value="25">Port 25</option><option value="25,587">Ports 25 and 587</option></select></div></div>'
               '<p class="hint">Before choosing ports, ask for this server to be allowed in SmarterMail, or its intrusion detection may block it.</p>')
    elif key == "dns":
        f = box("a1", "Domain", "who", val, "example.com", " required") + box("a2", "Name servers (blank = look them up now)", "name", "", "ns1.example.net, ns2.example.net")
    elif key == "domain":
        f = (box("a1", "Domain", "who", val, "example.com", " required") + '<div class="row chk">'
             + "".join(f'<label><input type="checkbox" name="chk_{k}"{" checked" if k != "dkim" else ""}> {e({"expiry": "Registration expiry", "dbl": "Domain blacklists", "records": "Record changes"}.get(k, blmon.MAIL_NAME.get(k, k)))}</label>' for k in SAFE)
             + '</div>' + box("a2", "DKIM selectors, only needed for DKIM", "name", "", "selector1, selector2"))
    else:
        f = '<div class="two2">' + box("a1", "Website", "who", val, "www.example.com", " required") + box("a2", "Customer or owner", "name", name, "Customer A", " required") + box("a3", "Port", "ports", "", "443") + "</div>"
    return (f'<div class="card" id="add"><h3>Add</h3><div class="in"><form method="post" action="/service/{key}" data-busy="Adding…">{csrf}{f}'
            '<div class="row"><input type="hidden" name="do" value="add"><button>Add</button> <span class="hint">First result in a few minutes.</span></div></form></div></div>')


def service_page(v, sess, flash, nonce, key, q):
    e, (name, here, _, more) = ui.esc, INFO[key]
    csrf = f'<input type="hidden" name="csrf" value="{e(sess["csrf"])}">'
    st = store(v.cfg)
    raw, off, hide = st.raw(st.read()[0]), st.write_problem(), key in blpages.hidden(v)
    toggle = ("" if off else f'<form method="post" action="/service/{key}" style="margin:0">{csrf}<button class="sec" name="do" value="{"show" if hide else "hide"}">{"Show on overview" if hide else "Take off overview"}</button></form>')
    body = (f'{ui._msgs(flash)}<div class="crumb"><a href="/">&lsaquo; Back to overview</a></div><div class="sh"><h2>{e(name)}</h2><a class="btn2" href="{more[0]}">{e(more[1])}</a>{toggle}</div>'
            f'<p class="muted" style="margin:0 0 12px"><b>Checked here:</b> {e(here)}</p>')
    rm = (q.get("rm") or "")[:255]
    if rm and removable(raw, key, rm):
        body += (f'<div class="card" style="max-width:640px"><h3>Remove {e(rm)}?</h3><div class="in"><p>It will not be checked any more. Undo is below.</p>'
                 f'<form method="post" action="/service/{key}">{csrf}<input type="hidden" name="who" value="{e(rm)}"><button class="danger" name="do" value="remove" style="padding:8px 18px">Remove</button> &nbsp; <a href="/service/{key}">Cancel</a></form></div></div>')
    body += f'<div id="live">{service_live(v, sess, key)}</div>'
    if off:
        body += f'<div class="msg err">{e(off)}</div>'
    else:
        tips = suggest(v, key, raw)
        if tips:
            to = "/targets" if key == "ip" else f"/service/{key}"
            body += blpages.card("Found, but not watched yet", blpages.table(("Name", "Why", ""), [
                (f'<span class="mono">{e(k)}</span>', e(w), f'<a href="{to}?{ui.urllib.parse.urlencode({"add": k, "name": n})}#add">Add</a>') for k, n, w in tips], ""), "from your own DNS records and settings", pad=False)
        if key in ("mail", "dns", "domain", "cert"):
            body += add_form(key, csrf, (q.get("add") or "")[:200], (q.get("name") or "")[:60])
            sec = SECTION.get(key)
            mine = lambda r: any(c["sec"].lower() == sec or (key == "domain" and c["sec"].lower().startswith("maildomain ")) for c in r["ch"])      # noqa: E731
            if any(mine(r) for r in st.history(1000)):
                body += ui.history_card(st, f"/service/{key}", csrf, off, mine)
    return ui.page(f"{name} · NOC Monitoring", body, sess["user"], sess["csrf"], "/", nonce)


# =========================================================================== 保存
def change(cfg, res, key, do, f):
    """→ 生成改动的函数（在锁里对最新内容执行）"""
    E = ui.SettingsError
    who = (f.get("who") or "").strip().lower().rstrip(".")
    name = re.sub(r"\s+", " ", (f.get("name") or "").strip())
    if do in ("hide", "show"):
        def make(text):
            old = ui.IniSettings._get(store(cfg).raw(text), "webui", "overview_hide")
            L = {x for x in blmon._csv(old or "") if x in INFO}
            new = ",".join(sorted(L | {key} if do == "hide" else L - {key}))
            return [] if new == (old or "") else [{"sec": "webui", "key": "overview_hide", "label": f"Overview: {INFO[key][0]} {'taken off' if do == 'hide' else 'shown'}", "old": old, "new": new or None}]
        return make
    if key not in ("mail", "dns", "domain", "cert"):
        raise E("This is changed on its own page")

    def make(text):
        raw = store(cfg).raw(text)
        have = removable(raw, key, who)
        label = f"{INFO[key][0]}: {who}"
        flat = lambda s: {k: re.sub(r"\s*\n\s*", " ", x or "") for k, x in raw.get(s, {}).items()}       # noqa: E731
        sec = f"maildomain {who}" if key == "domain" else SECTION[key]
        if do == "remove":
            if not have:
                raise E(f"{who[:80]} is not in the list any more")
            return [{"sec": have, "key": "", "label": label, "old": flat(have), "new": None, "section": 1}] if key == "domain" else \
                [{"sec": sec, "key": have, "label": label, "old": flat(sec)[have], "new": None, "map": 1}]
        if have:
            raise E(f"{who[:80]} is already watched")
        if key == "mail":
            try:
                blmon.ipaddress.IPv4Address(who)
            except ValueError:
                raise E("Enter an IPv4 address, for example 192.0.2.10")
            role, ports = f.get("role", "smtp"), f.get("ports", "")
            if not re.fullmatch(NAME, name) or role not in ("smtp", "mx", "gateway", "mailbox") or ports not in ("", "25", "25,587"):
                raise E("Give the server a name of up to 60 letters, numbers, spaces and . ( ) & / + -")
            new = [(who, f"{name} | {role}" + (f" | {ports}" if ports else ""))]
            x = blpages.ext(cfg)
            if not raw.get(sec) and x:                      # 到现在为止是自动列出的：第一次手动加时一起写下来，不然它们会不见
                new = [(n["ip"], f"{re.sub(r'[^ .()&/+0-9A-Za-z_-]', ' ', n['name'])[:40]} | mail") for n in x.nodes if n["ip"] != who] + new
        elif not re.fullmatch(HOST, who):
            raise E("Enter a name such as example.com, without https://")
        elif key == "domain":
            ck, sel = [k for k in SAFE if f.get("chk_" + k)], [x for x in re.split(r"[,\s]+", name) if x]
            if any(not re.fullmatch(r"[A-Za-z0-9._\-]{1,63}", x) for x in sel):
                raise E("A DKIM selector has characters that are not allowed")
            if "dkim" in ck and not sel:
                raise E("Enter the DKIM selectors, or clear the DKIM box")
            if not ck:
                raise E("Choose at least one check")
            return [{"sec": sec, "key": "", "label": label, "old": None, "new": dict({"checks": ", ".join(ck)}, **({"dkim_selectors": ", ".join(sel)} if sel else {})), "section": 1}]
        elif key == "dns":
            ns = [x.lower().rstrip(".") for x in re.split(r"[,\s]+", name) if x]
            if not ns:
                try:
                    ns = sorted(str(r.target).lower().rstrip(".") for r in res.resolve(who, "NS"))[:8]
                except Exception:  # noqa
                    raise E(f"No name servers found for {who[:80]}. Check the spelling, or enter them yourself")
            if any(not re.fullmatch(HOST, x) for x in ns):
                raise E("Name servers must be host names, separated by commas")
            new = [(who, ", ".join(ns))]
        else:
            port = (f.get("ports") or "").strip()
            if not re.fullmatch(NAME, name) or (port and not (re.fullmatch(r"\d{1,5}", port) and 0 < int(port) < 65536)):
                raise E("Give a customer or owner name, and a port number if it is not 443")
            new = [(who, name + (f" | {port}" if port and port != "443" else ""))]
        return [{"sec": sec, "key": k, "label": f"{INFO[key][0]}: {k}", "old": None, "new": val, "map": 1} for k, val in new]
    return make


def service_post(cfg, res, sess, key, f, ip):
    """→ (提示级别, 文字)"""
    do = f.get("do", "")
    try:
        st = store(cfg)
        if do == "revert":
            ch = st.revert(sess["user"], f.get("id", ""))
        elif do in ("add", "remove", "hide", "show"):
            ch = st._commit(sess["user"], change(cfg, res, key, do, f))
        else:
            return "err", "Nothing was changed"
    except ui.SettingsError as e:
        return "err", str(e)
    ui.log.info("webui: user=%s ip=%s service %s %s: %s", sess["user"], ip, key, do, "; ".join(f"[{c['sec']}] {c['key']}" for c in ch))
    who = (f.get("who") or "").strip().lower()[:100]
    return "ok", {"add": f"Added {who}. First result in a few minutes", "remove": f"Removed {who}. Use Revert below to bring it back", "revert": "Change undone",
                  "hide": f"{INFO[key][0]} is off the overview. It is still checked", "show": f"{INFO[key][0]} is back on the overview"}[do]
