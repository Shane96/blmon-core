#!/usr/bin/env python3
"""
blpages.py - v4.3 新增的 Web UI 页面，由 webui.py 载入（登录、会话、CSRF、CSP 都在 webui.py）。

  /health      监控系统自己：诊断（原因 + 下一步）、自测按钮、待办、24 小时变化、检查节奏、服务状态、列表质量、旧服务器历史、和 Zabbix 的分工
  /email       邮件：每台服务器评分、往返测试、MX、发信域名验证、到 Gmail / Outlook 的连通
  /incidents   自动整理的故障时间线，带可复制的 ServiceNow Work Notes（完整）和对外回复（脱敏）
  /metrics     只有计数的 JSON，给 Zabbix 拉取

只读 state.json / blmon.db / daemon.json / 历史；要做事（自测、马上查、维护时段）就写请求文件，由 blmon-daemon 执行。
"""

import math
import datetime
import json
import re
import time

import blbrain
import blext
import blguard
import blhealth
import blwatch
import blmon
import blnoc
import blpath
import blreport
import blroot

ui = None                # webui 模块，由 webui.py 设置
_X = {"key": None}


def ext(cfg):
    """ExtConfig，按 ini 修改时间缓存；配置有错返回 None"""
    import configparser
    import os
    try:
        key = (cfg.path, os.stat(cfg.path).st_mtime_ns)
    except OSError:
        return None
    if _X["key"] != key:
        cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
        cp.optionxform = str
        try:
            cp.read(cfg.path, encoding="utf-8")
            cfg.core.load_targets()
            x = blext.ExtConfig(cp, cfg.core)
        except Exception as e:  # noqa
            ui.log.warning("webui: v4.3 settings not usable: %s", type(e).__name__)
            x = None
        if x:
            x.hide = {k for k in blmon._csv(cp.get("webui", "overview_hide", fallback="") or "")}
        _X.update(key=key, x=x)
    return blnoc.slim_x(_X["x"], getattr(cfg, "left_out", ()))


def store(cfg, key):
    r = blreport.query(cfg.core, "SELECT v FROM meta WHERE k=?", (key,))
    return json.loads(r[0][0]) if r else None


def rev(cfg):
    """页面用来判断要不要刷新：daemon 每有变化就加一"""
    d = blmon.daemon_status(cfg.core)
    return f"{d['boot']:.0f}.{d['rev']}.{len(d['problems'])}" if d else "off"


def card(title, body, right="", pad=True):
    e = ui.esc
    return f'<div class="card"><h3>{e(title)}<span>{e(right)}</span></h3>{f"<div class=in>{body}</div>" if pad else body}</div>'


def table(head, rows, empty):
    return ('<div class="scroll"><table class="cards"><tr>' + "".join(f"<th>{h}</th>" for h in head) + "</tr>"
            + ("".join("<tr>" + "".join(f'<td class="wrap">{c}</td>' for c in r) + "</tr>" for r in rows)
               or f'<tr><td class="muted" colspan="{len(head)}">{empty}</td></tr>') + "</table></div>")


def kpi(n, label, kind=""):
    return f'<div class="kpi"><div class="n mono {kind}">{n}</div><div class="l">{label}</div></div>'


def who_link(v, who):
    e = ui.esc
    w = who.lstrip("@")
    if w in v.core.by_ip:
        return f'<a class="mono" href="{ui.turl(w)}">{e(v.core.label(w))}</a>'
    if w in v.core.domains:
        return f'<a class="mono" href="{ui.turl("@" + w)}">{e(w)}</a>'
    return f'<span class="mono">{e(w)}</span>'


def post(sess, action, label, cls="", **kv):
    e = ui.esc
    return (f'<form method="post" action="{action}" style="margin:0;display:inline"><input type="hidden" name="csrf" value="{e(sess["csrf"])}">'
            + "".join(f'<input type="hidden" name="{k}" value="{e(x)}">' for k, x in kv.items()) + f'<button class="{cls}">{e(label)}</button></form>')


# =========================================================================== 诊断需要的数据
class Health:
    def __init__(self, v):
        c, now = v.core, v.now
        self.dm = blmon.daemon_status(c)
        self.since = blhealth.host_mark(c, v.recs) or (v.recs[0]["t"] if v.recs else now)
        self.old = [r for r in v.recs if r["t"] < self.since - 1]
        self.recs = [r for r in v.recs if r["t"] >= self.since - 1]
        self.zrows = blreport.query(c, "SELECT hour, zone, n, err FROM zstat WHERE hour>?", (now - 7 * 86400,))
        self.quality = [q for q in blhealth.list_quality(self.zrows, now) if q["zone"] in c.dnsbls]
        self.last = v.last if v.last >= self.since - 1 else 0
        self.issues = blhealth.diagnose(c, v.state, self.dm, self.last, self.recs, self.quality, self.since)
        self.bad = [i for i in self.issues if i["level"] == "bad"]
        self.stale = now - (self.last or self.since) > (20 if self.dm else c.stale_minutes) * 60


def health_of(v):
    if not hasattr(v, "_health"):
        v._health = Health(v)
    return v._health


MAIL_DOWN = "Alert mail is not working"


def mail_banner(cfg):
    """告警邮件发不出去：每一页（包括设置和登录页监控）最上面都写"""
    d = blmon.daemon_status(cfg.core)
    p = next((p for p in (d or {}).get("problems", []) if p["text"].startswith("Alert mail cannot")), None)
    return (f'<div class="verdict bad" role="alert">{MAIL_DOWN} since {ui.when(p["since"])}. No mail goes out for problems'
            + (f', {d["outbox"]} waiting' if d.get("outbox") else "") + '. <a href="/health">See cause and next step</a></div>') if p else ""


# =========================================================================== 还没用上的功能
def setup_steps(v):
    """[(名称, 有什么用, 现在怎样, 还要做什么, 链接, 好了没)]"""
    x, c, out = ext(v.cfg), v.core, []
    try:
        u = ui.uptime_data(v.cfg)
        rows = u.get("rows") or []
        un, on = sum(1 for _, q in rows if q.get("unreached")), sum(1 for s, _ in rows if s.enabled)
        ok = on > un and not u.get("err")
        out.append(("Login pages", "Opens each login page from outside and works out the SLA", f"{on - un} of {on} pages reachable" if on else "No page added",
                    "" if ok else ("Ask the Network team to allow this server to reach them" if on else "Add the pages to watch"), "/settings/pages", ok))
    except Exception:  # noqa  登录页模块没装
        pass
    if x is None:
        return out
    out.append(("Website certificates", "Warns before a customer website's certificate expires", blreport.plural(len(x.sites), "website") if x.sites else "None added",
                "" if x.sites else "Add host names", "/settings/servers", bool(x.sites)))
    out.append(("Test mail round trip", "Sends a real mail through your servers and checks that it arrives", "On" if x.flow_on else "Off",
                "" if x.flow_on else "Needs a dedicated test mailbox, set on the server under [mailflow]", "/email", x.flow_on))
    second = [n for n, _ in c.notifiers if n != "email"] + (["backup mail server"] if c.mail_backup else [])
    out.append(("Second way to be told", "Still reaches you when the mail server itself is the problem", "On: " + ", ".join(second) if second else "Only e-mail",
                "" if second else "Set [notify.teams] or [notify.backup] on the server. Until then turn on Sound on the Wallboard", "/dashboard", bool(second)))
    out.append(("External heartbeat", "Someone outside notices when this whole server is down", "On" if c.hb_ping_url else "Off",
                "" if c.hb_ping_url else "Needs an approved outside address, [heartbeat] ping_url", "/health", bool(c.hb_ping_url)))
    return out


def setup_card(v):
    e, L = ui.esc, setup_steps(v)
    left = sum(not i[5] for i in L)
    if not left:
        return ""
    return card("Not in use yet", table(("Feature", "What it gives you", "Now", "To do"), [
        (f'<a href="{u}">{e(n)}</a>', e(w), ui.pill(s, "ok" if ok else "na"), e(t)) for n, w, s, t, u, ok in sorted(L, key=lambda i: i[5])], ""), f"{len(L) - left} of {len(L)} in use", pad=False)


def setup_line(v):
    L = [i for i in setup_steps(v) if not i[5]]
    return (f'<p class="muted" style="margin:0 0 12px">Not in use yet: ' + ", ".join(f'<a href="{u}">{ui.esc(n)}</a>' for n, _, _, _, u, _ in L)
            + '. <a href="/health#setup">What they do</a></p>') if L else ""


# =========================================================================== 平常的样子
def normal_card(v):
    e, d = ui.esc, v.state.get("normal") or {}
    L = d.get("rows") or []
    if not L or d.get("t", 0) < v.now - 7200:
        return ""
    odd = sum(o["odd"] for o in L)
    rows = [(e(o["name"]), f'<span class="mono">{blroot.ms(o["now"])}</span>', f'<span class="mono">{blroot.ms(o["usual"])}</span>' if o["usual"] is not None else '<span class="muted">still learning</span>',
             ui.pill("Slower than usual", "warn") if o["odd"] else (ui.pill("Usual", "ok") if o["usual"] is not None else ui.pill("Learning", "na"))) for o in L[:40]]
    return card("Response times", table(("Check", "Last hour", "Usually", ""), rows, ""), f"{odd} slower than usual" if odd else "learned from the past 7 days", pad=False)


def strip(v):
    """所有页面顶部的一行：监控自己有严重问题才出现"""
    h = health_of(v)
    bad = [i for i in h.bad if i["title"] != MAIL_DOWN]          # 发信坏了的红条由 mail_banner 放在每一页
    if not bad:
        return ""
    i = bad[0]
    return (f'<div class="verdict bad" role="alert">{ui.esc(i["title"])}.{" Results below may be out of date." if h.stale else ""} '
            f'<a href="/health">See cause and next step</a></div>')


# =========================================================================== 24 小时变化
def changes(v, hours=24, limit=12):
    """→ (一句话, 事件表)。事件来自 daemon 的数据库；没有 daemon 时用每小时历史"""
    t0 = v.now - hours * 3600
    ev = blreport.query(v.core, "SELECT t,who,kind,level,text FROM events WHERE t>? AND kind!='system' ORDER BY t DESC LIMIT 500", (t0,))
    if not ev:
        for r in v.recs:
            if r["t"] < t0:
                continue
            for x in (r.get("ev") or {}).get("listed", []):
                ev.append((r["t"], x[0], "dnsbl", "warn" if x[1] in v.core.info_only else "bad", f"listed on {v.core.dnsbls.get(x[1], x[1])}"))
            for x in (r.get("ev") or {}).get("delisted", []):
                ev.append((r["t"], x[0], "dnsbl", "ok", f"delisted from {v.core.dnsbls.get(x[1], x[1])}"))
        ev.sort(reverse=True)
    ev = sorted(ev + login_events(v, t0, v.now), key=lambda e: -e[0])
    n = {k: sum(1 for e in ev if e[3] == k) for k in ("bad", "warn", "ok")}
    P = blreport.plural
    text = (f"{P(n['bad'], 'new problem')}, {P(n['warn'], 'warning')} and {P(n['ok'], 'recovery', 'recoveries')} in the last {hours} hours."
            if ev else f"Nothing changed in the last {hours} hours.")
    word = {"ok": "Recovered", "bad": "Problem", "warn": "Warning", "na": "Info"}
    rows = [(f'<span class="mono">{ui.when(t)}</span>', ui.pill(word.get(lv, lv), lv if lv in word else "na"), who_link(v, who), ui.esc(tx)) for t, who, _, lv, tx in ev[:limit]]
    return text, (table(("Time", "", "Target", "What happened"), rows, "") if rows else ""), len(ev)


def since_words(v):
    """上次看过之后有什么变化"""
    import bllab
    L = faults(v, v.since, v.now)
    new, done = [i for i in L if i.start > v.since and i.level == "bad"], [i for i in L if i.end and i.end > v.since and i.level == "bad"]
    gone = [i for i in new if i.end]
    a = f"{blreport.plural(len(new), 'new problem')}" + (f" ({len(gone)} already over)" if gone else "") if new else "no new problem"
    return f"Since you last looked ({bllab.clock(v.since, v.now)}): {a}" + (f", {len(done) - len(gone)} older resolved." if len(done) > len(gone) else ".")


def changes_card(v):
    text, tb, n = changes(v)
    if getattr(v, "since", None):
        text = since_words(v)
    return card("What changed", f'<p style="margin:0">{ui.esc(text)}</p>', "last 24 hours") if not tb else \
        card("What changed", f'<div class="in">{ui.esc(text)}</div>{tb}', f"latest {min(12, n)} of {n}", pad=False)


# =========================================================================== 待办
def SET_LINKS():
    """Settings 里的各页，给 Ctrl+K 用"""
    return [(u, f"Settings: {n}") for u, n in getattr(ui, "SETTINGS_TABS", ())]


def safe(what, fn, *a):
    """一块内容出错只影响自己：写日志，原位置留一句话，页面其他部分照常"""
    try:
        return fn(*a)
    except Exception:  # noqa
        ui.log.exception("webui: %s cannot be shown", what)
        return f'<div class="card"><div class="in muted">{ui.esc(what)} cannot be shown right now. See the webui log.</div></div>'


def todo(v, x):
    """要人去做、而且有期限的事 → [(到期时间, 什么, 怎么做, 级别)]"""
    out, now = [], v.now
    how = {"Domain": "Renew at the registrar", "Mail certificate": "Renew and bind the new certificate", "Website certificate": "Renew and bind the new certificate",
           "Microsoft SNDS key": "Create a new key in the SNDS portal", "DNSSEC signature": "Re-sign the zone on the primary name server"}
    for t, k, nm, note in blreport.expiries(v.core, v.state, x, now):
        if t < now + 30 * 86400:
            out.append((t, f"{k}: {nm}" + (f" ({note})" if k == "Website certificate" and note else ""), how.get(k, ""), "bad" if t < now + 7 * 86400 else "warn"))
    for z, a in (v.state.get("authdns") or {}).items():
        if a.get("level") in ("bad", "warn"):
            out.append((now, f"Authoritative DNS: {z}", "; ".join(i[2] for i in a.get("issues") or [])[:160] or a.get("detail", ""), a["level"]))
    if x and x.sec.cve:
        import blcve
        import blsec
        for i in blcve.current(blsec.load(v.core, "cve"), x.sec.products, x.sec.done, x.sec.severe):
            if i["yes"] and i["kind"] in ("exploited", "severe"):
                out.append((now + (0 if i["kind"] == "exploited" else 14 * 86400), f"Upgrade {i['who'][0][0]['name']}: {i['id']}", "Steps are on the Security page", "bad" if i["kind"] == "exploited" else "warn"))
    dead = [q["zone"] for q in health_of(v).quality if q["state"] == "dead"]
    if dead:
        out.append((now + 7 * 86400, "Not answering: " + ", ".join(v.core.dnsbls.get(z, z) for z in dead), "Register this server with the list, or switch the list off", "warn"))
    return sorted(out)


def todo_card(v, x):
    now = v.now

    def due(t, lv):
        d = blmon.day_diff(t, now)
        return ui.pill("Now" if abs(t - now) < 60 else (blmon.left_words(d).replace("expired ", "") if d else "Today"), lv)
    rows = [(due(t, lv), ui.esc(w), ui.esc(h)) for t, w, h, lv in todo(v, x)]
    return card("To do", table(("Due", "Item", "What to do"), rows[:20], "Nothing expires or needs a decision in the next 30 days."), f"{len(rows)} item{'s' if len(rows) != 1 else ''}", pad=False)


# =========================================================================== Health
COVER = (
    ("Blacklists, sender reputation, reverse DNS", "Yes", "No"), ("Authoritative and public DNS seen from outside, EDNS0, TCP, DNSSEC", "Yes", "No"),
    ("SMTP greeting, encryption, certificate and name match", "Yes", "Port open only"), ("A real test mail from sending to the mailbox", "Yes", "No"),
    ("Domain, certificate and SNDS key expiry", "Yes", "No"), ("Login pages opening, with SLA figures", "Yes", "Some pages, pause those here"),
    ("Mail queues and internal ports", "No", "Yes"), ("Windows, Active Directory, CPU, disk, storage, host up or down", "No", "Yes"),
)


def covered(v, area):
    """这一项现在是不是真的有在查 → (字, 级别)"""
    x = ext(v.cfg)
    if area.startswith("SMTP"):
        L = [n for n in (x.nodes if x else [])]
        up = blnoc.alive(v.state) & {n["ip"] for n in L}
        return ("Not set up", "na") if not L or x.auto_nodes else ("Not available, port not open yet", "na") if not up else ("Checked here", "ok") if len(up) == len(L) else (f"{len(up)} of {len(L)} servers", "ok")
    if area.startswith("A real test mail"):
        return ("Checked here", "ok") if x and x.flow_on else ("Off, needs a test mailbox", "na")
    if area.startswith("Login pages"):
        L = login_rows(v)
        up = sum(not q.get("unreached") for _, q in L)
        return ("Not set up", "na") if not L else ("Checked here", "ok") if up == len(L) else (f"{up} of {len(L)} pages", "ok" if up else "na")
    return "Checked here", "ok"


def health_live(v, sess):
    e, now, h, c = ui.esc, v.now, health_of(v), v.core
    dm, x = h.dm, ext(v.cfg)
    real = [i for i in h.issues if i["level"] != "na"]
    if h.bad:
        verdict = f'<div class="verdict bad" role="alert">{blreport.plural(len(h.bad), "problem")} with the monitoring itself</div>'
    elif dm and dm.get("baseline"):
        verdict = '<div class="verdict" style="color:var(--ink)">Starting. Alerts begin after the first full pass.</div>'
    elif real:
        verdict = f'<div class="verdict" style="border-color:var(--warn);background:var(--warnbg);color:var(--warn)">Monitoring is running, {blreport.plural(len(real), "thing")} to look at</div>'
    else:
        verdict = '<div class="verdict">Monitoring is running normally</div>'
    word = {"bad": "Fix now", "warn": "Look at", "na": "Note"}
    diag = "".join(f'<div class="prob"><div class="who" style="flex-basis:90px">{ui.pill(word[i["level"]], i["level"])}</div><div class="d"><b>{e(i["title"])}</b><br>'
                   f'{e(i["cause"])}<br><span class="muted">Next step:</span> {e(i["action"])}</div></div>' for i in h.issues)
    # ---- 数字
    up, exp = blmon.hist_uptime([r for r in h.recs if r["t"] >= now - 7 * 86400], max(h.since, now - 7 * 86400), now)
    q6 = [r for r in h.zrows if r[0] >= now - 6 * 3600]
    q, er = sum(r[2] for r in q6), sum(r[3] for r in q6)
    if not q:
        lr = next((r for r in reversed(h.recs) if r.get("ok")), {})
        q, er = lr.get("q", 0), lr.get("err", 0)
    fresh = f"{ui.ago(now - h.last)}" if h.last else "none yet"
    ks = [kpi(fresh, "Since last good check", "ok" if h.last and not h.bad else ""), kpi(f"{up / exp * 100:.1f}%" if exp >= 2 else "too early", "Hours covered on this server"),
          kpi(f"{er / q * 100:.1f}%" if q else "no data", "Lookups without an answer"),
          kpi(str(dm["outbox"]) if dm else "0", "Alert mails waiting", "bad" if dm and dm["outbox"] else "")]
    # ---- 自测
    tests = []
    for k, name in blhealth.TESTS.items():
        r = store(v.cfg, "test:" + k)
        if not r:
            st, tx = '<span class="muted">not run yet</span>', ""
        elif r.get("running") and now - r["t"] < 120:
            st, tx = ui.pill("Running", "na"), "This takes up to 30 seconds."
        else:
            ok = r.get("ok")
            st = ui.pill("Passed" if ok else ("Skipped" if ok is None else "Failed"), "ok" if ok else ("na" if ok is None else "bad"))
            tx = f'{e(r.get("text", "Did not finish."))}' + (f'<br><span class="muted">Next step:</span> {e(r["next"])}' if r.get("next") else "") + f'<br><span class="muted">{ui.when(r["t"])} by {e(r.get("by", ""))}</span>'
        tests.append((e(name), st, tx, post(sess, "/test", "Test", "sec", name=k) if dm else ""))
    act = (post(sess, "/runnow", "Check everything now") + " " + post(sess, "/test", "Run all tests", "sec", name="all")) if dm else \
        '<span class="muted">Tests need the blmon-daemon service.</span>'
    tcard = card("Self-tests", f'<div class="in">{act}<div class="hint" style="margin-top:8px">Test mail goes to the test recipient only, never to the NOC.</div></div>'
                 + table(("Test", "Result", "Meaning", ""), tests, ""), pad=False)
    # ---- 检查节奏
    jobs = ""
    if dm:
        def j_state(j):
            return ui.pill("Error", "bad") + " " + e(j["err"]) if j["err"] else (ui.pill("Running", "na") if j["running"] and not j["last"] else (ui.pill("OK", "ok") if j["last"] else ui.pill("Waiting", "na")))

        def ev(s):
            return f"{s:.0f} s" if s < 120 else (f"{s / 60:.0f} min" if s < 7200 else f"{s / 3600:.0f} h")
        cov = dm["cover"]
        jobs = card("Checks", table(("Check", "Every", "Last finished", "State"), [
            (e(j["label"]), ev(j["every"]), f"{ui.ago(now - j['last'])} ago" if j["last"] and now - j["last"] >= 60 else ("just now" if j["last"] else "not yet"), j_state(j)) for j in dm["jobs"]], ""),
            f"every address checked within {ui.ago(cov['oldest'])}", pad=False)
    # ---- 服务
    sy = (dm or {}).get("sys") or {}
    rows = [(e(blhealth.UNIT_NAME.get(u, u)), ui.pill({"active": "Running"}.get(s["state"], s["state"].capitalize() or "Unknown"), "ok" if s["state"] == "active" else ("na" if s["enabled"] != "enabled" else "bad")),
             e(f"since {re.sub(r'^[A-Z][a-z][a-z] ', '', s['since']).rsplit(' ', 1)[0] if s['since'].count(' ') > 2 else s['since']}" if s["state"] == "active" and s["since"] else ("switched off" if s["enabled"] != "enabled" else ""))
             + (f", restarted {s['restarts']} times" if s["restarts"] else "")) for u, s in (sy.get("units") or {}).items()]
    if sy:
        lv = lambda n, a, b: "bad" if n >= b else ("warn" if n >= a else "ok")         # noqa: E731
        rows.append(("Disk", ui.pill(f"{sy['disk']}%", lv(sy["disk"], 80, 90)), "used"))
        if "mem" in sy:
            rows.append(("Memory", ui.pill(f"{sy['mem']}%", lv(sy["mem"], 85, 95)), f"used, load {sy.get('load', 0)} per CPU"))
        if sy.get("ntp"):
            rows.append(("Clock", ui.pill("Synchronised" if sy["ntp"] == "yes" else "Not synchronised", "ok" if sy["ntp"] == "yes" else "bad"), "NTP"))
        if sy.get("web_cert"):
            rows.append(("Web UI certificate", ui.pill("Valid" if sy["web_cert"] > now else "Expired", "ok" if sy["web_cert"] > now + 21 * 86400 else "bad"), f"to {time.strftime('%d %b %Y', time.localtime(sy['web_cert']))}"))
        if "backup" in sy:
            rows.append(("Last backup", ui.pill("OK" if now - sy["backup"] < 50 * 3600 else "Late", "ok" if now - sy["backup"] < 50 * 3600 else "bad"), ui.when(sy["backup"])))
    svc = card("This server", table(("Part", "State", ""), rows, "Collected by blmon-daemon every 5 minutes; nothing yet."), pad=False)
    return (verdict + (card("Diagnosis", diag, "most important first", pad=False) if diag else "") + f'<div class="kpis">{"".join(ks)}</div>'
            + safe("The to-do list", todo_card, v, x) + f'<div id="setup">{safe("The setup list", setup_card, v)}</div>' + safe("What is normal", normal_card, v) + f'<div class="grid eq"><div>{tcard}</div><div>{svc}</div></div>' + jobs + trend_card(v, h) + history_card(v, h)
            + card("What this covers", table(("Area", ""), [(e(a), ui.pill(*covered(v, a))) for a, b, _ in COVER if b == "Yes"], ""), pad=False))


def bars(vals, fmt, odd=()):
    """[(时间, 值 / None)] → 柱状图；异常的变色并带记号，没数据画细线"""
    top = max([x for _, x in vals if x is not None] or [1]) or 1
    return '<div class="bars" role="img" aria-label="Trend; hover a bar for its value">' + "".join(
        f'<i{" class=odd" if i in odd else ""} title="{ui.when(t)}: {fmt(x) if x is not None else "no data"}{", unusually high" if i in odd else ""}" '
        f'style="height:{max(3, x / top * 100) if x is not None else 2:.0f}%{"" if x is not None else ";background:#33425c"}"></i>' for i, (t, x) in enumerate(vals)) + "</div>"


def trend_card(v, h):
    e, now = ui.esc, v.now
    hr = {}
    for t, _, n, er in h.zrows:
        a = hr.setdefault(t, [0, 0])
        a[0] += n
        a[1] += er
    h0 = int(now // 3600 * 3600)
    if hr:
        ser = [(t, hr[t][1] / hr[t][0] if t in hr and hr[t][0] else None) for t in range(h0 - 71 * 3600, h0 + 1, 3600)]
    else:
        ser = [(r["t"], r["err"] / r["q"] if r.get("q") else None) for r in h.recs[-72:] if r.get("ok")]
    vals = [x for _, x in ser if x is not None]
    if not vals:
        return ""
    odd = blhealth.anomalies([x for _, x in ser], .05)
    pct = "{:.1%}".format
    out = (f'<div class="in">{bars(ser, pct, odd)}<div class="legend"><span>Share of blacklist lookups without an answer, per hour, last 72 hours. Highest {pct(max(vals))}.</span>'
           + (f'<span style="color:var(--warn)">Orange = unusually high for this server ({len(odd)})</span>' if odd else "") + "</div></div>")
    st = {"dead": ("Not answering", "bad"), "worse": ("Getting worse", "warn"), "ok": ("OK", "ok"), "new": ("Collecting data", "na")}
    rows = [(e(v.core.dnsbls.get(q["zone"], q["zone"])), pct(q["now"]) if q["now"] is not None else "paused", pct(q["base"]) if q["base"] is not None else "no data yet", ui.pill(*st[q["state"]]))
            for q in h.quality if q["state"] in ("dead", "worse") or (q["now"] or 0) > .02][:12]
    tb = table(("List", "No answer, last 6 h", "Week before", "State"), rows, "") if rows else ""
    # 时间模式才有“每轮用时”
    run = [(r["t"], r.get("dur")) for r in h.recs[-72:] if r.get("ok") and r.get("mode") != "daemon"]
    rt = ""
    if len(run) > 3 and not h.dm:
        od = blhealth.anomalies([x for _, x in run], 60)
        rt = f'<div class="in">{bars(run, "{:.0f} s".format, od)}<div class="legend"><span>Seconds per hourly run, last {len(run)} runs.</span></div></div>'
    return card("Answer quality", out + tb + rt, "", pad=False)


def history_card(v, h):
    """失败归成一次次事件；换机前的历史折叠起来，不参与上面的任何数字"""
    e = ui.esc
    ev = blreport.query(v.core, "SELECT t,level,text FROM events WHERE kind='system' ORDER BY t DESC LIMIT 40")
    L = [(t, ui.pill({"ok": "Recovered", "bad": "Problem", "warn": "Warning"}.get(lv, "Info"), lv if lv in ("ok", "bad", "warn") else "na"), e(tx)) for t, lv, tx in ev]

    def inc(gs):
        return [(g["start"], ui.pill("Problem", "bad"), f'<b>{e(g["cause"])}</b><br>{blreport.plural(g["n"], "failed run")}, '
                 + (f'over after {ui.ago(g["end"] - g["start"])}' if g["end"] else "not over yet") + f'<br><span class="muted">{e(g["action"])}</span>') for g in gs]
    L = sorted(L + inc(blhealth.group_failures(h.recs)), key=lambda r: -r[0])[:30]
    fmt = lambda rs: [(f'<span class="mono">{ui.when(t)}</span>', p, x) for t, p, x in rs]               # noqa: E731
    old = ""
    if h.old:
        g = inc(blhealth.group_failures(h.old))[:10]
        old = (f'<details class="in"><summary>Before {ui.when(h.since)}: history from before this server took over ({len(h.old)} runs, {sum(not r.get("ok") for r in h.old)} failed). '
               f'Not counted above.</summary>{table(("From", "", "What happened"), fmt(g), "No failed runs.")}</details>')
    return card("Timeline", table(("Time", "", "What happened"), fmt(L), "Nothing recorded yet.") + old, f"this server, since {ui.when(h.since)}", pad=False)


def watcher_card(v):
    """另一个程序看到的：管家有没有真的在做事"""
    e, w = ui.esc, blwatch.read(v.core)
    if not w:
        return ""
    late = v.now - w["t"] > blwatch.MAX_AGE
    rows = [(e(i.get("what", "")), ui.pill(*(("Old", "na") if late else ("OK", "ok") if i.get("ok") else ("Not ok", "warn"))), e(i.get("saw", "")) + (f'<br><span class="muted">{e(i["do"])}</span>' if i.get("do") and not i.get("ok") else "")) for i in w.get("items") or ()]
    return card("Is the monitoring really working", table(("What", "", "Seen"), rows, "First look is coming."), f"checked by a separate program, last {ui.when(w['t'])}", pad=False)


def health_page(v, sess, flash, nonce):
    e = ui.esc
    mw = [s for s in v.silences if s["target"] == "*"]
    cur = "".join(f'<div class="prob" style="padding-left:0;padding-right:0"><div class="d"><b>On until {ui.when(s["until"])}</b><br><span class="muted">{e(s.get("by", ""))}: {e(s.get("why", ""))}</span></div>'
                  f'{post(sess, "/maintenance", "End now", "danger", end="1")}</div>' for s in mw)
    form = f"""<div class="card" id="maintenance"><h3>Maintenance window</h3><div class="in">{cur}
<form method="post" action="/maintenance"><input type="hidden" name="csrf" value="{e(sess["csrf"])}">
<div class="two"><div class="row"><label class="t" for="m1">How long</label><select id="m1" name="hours"><option value="1">1 hour</option><option value="2">2 hours</option><option value="4">4 hours</option><option value="8">8 hours</option><option value="24">24 hours</option></select></div>
<div class="row"><label class="t" for="m2">Reason</label><input type="text" id="m2" name="why" maxlength="120" required placeholder="Change number or planned work"></div></div>
<div class="row"><button>Start now</button></div></form>
<div class="hint">No alert mails during this time. Checks keep running. Anything still wrong at the end is sent. Authoritative DNS, public DNS and SNDS alerts are never held back.</div></div></div>"""
    body = ui._msgs(flash) + '<div class="tools"><span class="meta" id="refresh"></span></div>' + f'<div id="live">{health_live(v, sess)}</div>' + watcher_card(v) + form
    return ui.page("Health · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/health", nonce)


# =========================================================================== Email
AUTH = ("spf", "dkim", "dmarc", "mtasts", "tlsrpt", "mx", "dbl", "dnssec")


def avail(v, key, days):
    return blreport.daily(v.core, key, days, v.now)


def mail_avail(v, ip):
    p, n, _ = avail_days(v, ["mail:" + ip])
    return "accepting mail: no data" if p is None else f"{pct(p)} accepting mail, " + (of_days(n) or "30 days")


def daystrip(v, key, days=30):
    """每天接受邮件的比例 → 状态条"""
    d0 = datetime.date.fromtimestamp(v.now)
    got = {d: (ok, n) for d, ok, n in blreport.query(v.core, "SELECT day, ok, n FROM daily WHERE key=? AND day>=?", (key, (d0 - datetime.timedelta(days=days - 1)).isoformat()))}
    out = []
    for i in range(days - 1, -1, -1):
        d = d0 - datetime.timedelta(days=i)
        r = got.get(d.isoformat())
        p = r[0] / r[1] * 100 if r and r[1] else None
        out.append(f'<i class="{"none" if p is None else ("ok" if p >= 99.5 else "bad")}" title="{d:%d %b}: {"no data" if p is None else f"{int(p * 100) / 100:.2f}%"}"></i>')
    return f'<span class="strip" role="img" aria-label="Last {days} days">{"".join(out)}</span>'


def avail_days(v, keys, days=30):
    """这几个对象的可用率 → (平均, 量了几天, 几个有数据)。没有数据的不算进去，所以几天、几个都要讲"""
    L = [p for p in (avail(v, k, days) for k in keys) if p is not None]
    if not L:
        return None, 0, 0
    d0 = (datetime.date.fromtimestamp(v.now) - datetime.timedelta(days=days - 1)).isoformat()
    n = blreport.query(v.core, f"SELECT COUNT(DISTINCT day) FROM daily WHERE day>=? AND key IN ({','.join('?' * len(keys))})", (d0, *keys))[0][0]
    return sum(L) / len(L), n, len(L)


def of_days(n, days=30):
    """只量了几天：写出来，不能让人以为是整个月"""
    return "" if n >= days else f"{blreport.plural(n, 'day')} of data"


def pct30(s):
    """服务的 30 天可用率，数据不够 30 天就把量了多久写在后面"""
    return pct(s["d30"]) + (f' ({s["d30t"]})' if s.get("d30t") else "")


def no_data(v, key, who):
    """这个对象现在有没有结果 → "" = 有；不然是一个词，写在本来放 OK 的地方"""
    st, x = v.state, ext(v.cfg)
    if key == "mail":
        n = next((n for n in (x.nodes if x else []) if n["ip"] == who), None)
        if n and not n["ports"]:
            return "Not set up" if x.auto_nodes else "Reputation only"
        if n:
            P = ((st.get("nodes") or {}).get(who) or {}).get("ports") or {}
            return "No data" if not P else "Not open yet" if len(blpath.not_open(st, who)) == len(P) else ""
        if x and who in {r["name"] for r in x.routes}:
            return "" if ((st.get("flow") or {}).get(who) or {}).get("total") else "No data"
        return "" if ((st.get("svc") or {}).get(who) or {}).get("smtp") else "No data"
    if key == "dns":
        return "" if who in (st.get("authdns") or {}) or who in (st.get("extdns") or {}) or ((st.get("svc") or {}).get(who) or {}).get("dns") else "No data"
    if key == "cert":
        return "" if cert_end(v, who) else "No data"
    if key == "domain":
        return "" if (st.get("mail") or {}).get("@" + who) else "No data"
    if key == "ip":
        t = v.core.by_ip.get(who)
        return "No data" if t and "dnsbl" in t.checks and not blreport.answered(v.core, st, who)[0] else ""
    return ""


def cert_end(v, who):
    """证书到期日：网站、mail server、登录页，三个地方都看"""
    st = v.state
    L = [((st.get("sites") or {}).get(who) or {}).get("not_after")] + [q.get("not_after") for q in ((st.get("cert") or {}).get(who) or {}).values()]
    L += [(p.get("cert") or {}).get("not_after") for p in (((st.get("nodes") or {}).get(who) or {}).get("ports") or {}).values()]
    L.append(blext.page_certs(blguard.data(v)[0]).get(who))
    return min((t for t in L if t), default=None)


def pct(p):
    return "no data" if p is None else f"{int(p * 100) / 100:.2f}%"       # 截断，不进位成 100%


def email_live(v, sess):
    e, st, x, now = ui.esc, v.state, ext(v.cfg), v.now
    if x is None:
        return strip(v) + '<div class="msg err">The e-mail settings in blmon.ini have an error. Run: blmon --check-config</div>'
    seen = set(st.get("seen_ports") or ())
    sc = [(n, blext.node_score(v.core, st, n, seen)) for n in x.nodes]
    sc.sort(key=lambda s: s[1]["score"])
    find = [f for f in (st.get("find") or {}).values() if f["area"] in ("nodes", "flow", "mx")]
    bad = [f for f in find if f["level"] == "bad"]
    low = [s for s in sc if s[1]["score"] < 70]
    blind = sum(s[1]["grade"] == "n/a" for s in sc)
    verdict = f'<div class="verdict bad">{blreport.plural(len(bad), "mail problem")} now: {e(bad[0]["text"])}</div>' if bad else (
        f'<div class="verdict" style="border-color:var(--warn);background:var(--warnbg);color:var(--warn)">{blreport.plural(len(low), "mail server")} below grade C</div>' if low else
        '<div class="verdict warn">Not available: no mail server can be checked yet</div>' if sc and blind == len(sc) else
        f'<div class="verdict">No mail problem on the {len(sc) - blind} servers checked. {blind} not available, port not open yet.</div>' if blind else '<div class="verdict">No mail problem seen</div>')
    fl = st.get("flow") or {}
    # ---- 服务器
    kind = lambda g: "na" if g == "n/a" else "ok" if g in "AB" else ("warn" if g in "CD" else "bad")       # noqa: E731
    nodes = ""
    for n, s in sc:
        r = (st.get("nodes") or {}).get(n["ip"]) or {}
        ports = []
        for p, q in sorted((r.get("ports") or {}).items(), key=lambda i: int(i[0])):
            never = q["status"] == "closed" and f"{n['ip']}:{p}" not in seen
            ports.append(ui.pill(f"{p} {'not open yet' if never else ('down' if q['status'] == 'closed' else 'check' if q['issues'] else 'OK')}",
                                 "na" if never else ("bad" if q["status"] == "closed" else ("warn" if q["issues"] else "ok"))))
        p25 = (r.get("ports") or {}).get("25") or {}
        tls = p25.get("tls") or {}
        facts = [f"answers in {p25['ms']:.0f} ms" if p25.get("ms") else "", f"accepts mail up to {p25['size'] // 1048576} MB" if p25.get("size") else "", tls.get("detail", "")]
        cert = [q["cert"]["not_after"] for q in (r.get("ports") or {}).values() if (q.get("cert") or {}).get("not_after")]
        if cert:
            facts.append(f"certificate to {time.strftime('%d %b %Y', time.localtime(min(cert)))}")
        why = "".join(f"<li>{e(t)} <span class='muted'>(-{k})</span></li>" for k, t in s["cuts"][:6])
        av = f'{daystrip(v, "mail:" + n["ip"])} <span class="meta">{mail_avail(v, n["ip"])}</span>' if n["ports"] else ""
        nodes += (f'<div class="prob"><div class="grade {kind(s["grade"])}" aria-label="Grade {s["grade"]}">{s["grade"]}<small>{s["score"] if s["grade"] != "n/a" else "not checked yet"}</small></div>'
                  f'<div class="who">{who_link(v, n["ip"])}<br><span class="muted">{e(n["name"])}, {e(n["role"])}</span></div>'
                  f'<div class="d">{" ".join(ports)}{"<br>" if ports else ""}{f"<ul>{why}</ul>" if why else "<span class=muted>" + ("No deductions." if s["grade"] != "n/a" else "Not available, port not open yet." if n["ports"] else "Not available, no port set.") + "</span>"}'
                  + (f'<div class="muted">{e(". ".join(f[0].upper() + f[1:] for f in facts if f))}</div>' if any(facts) else "") + av
                  + (f'<div class="hint">Not available: {e(", ".join(s["blind"]))}</div>' if s["blind"] else "") + "</div></div>")
    out = verdict + card("Mail servers", nodes or '<div class="in muted">No mail servers configured. Add them under [mailnodes].</div>', "lowest grade first", pad=False)
    # ---- 往返
    if x.flow_on:
        rows = []
        name = {"arrived": ("Arrived", "ok"), "lost": ("Did not arrive", "bad"), "refused": ("Refused", "bad"), "unreachable": ("No connection", "bad")}
        for r in x.routes:
            f = fl.get(r["name"])
            if not f:
                rows.append((e(r["name"]), ui.pill("Waiting", "na"), "first test has not finished", ""))
                continue
            w, k = name[f["st"]]
            det = "".join(f"<br>{e(h)}: {s:.0f} s" for h, s in f.get("stages") or []) + "".join(f'<br>{ui.pill("Clock", "warn")} {e(h)} is {abs(s)} s {"ahead" if s > 0 else "behind"}' for h, s in f.get("skew") or [])
            if f.get("grey"):
                det += f'<br>greylisted for {blreport.span(f["grey"])} first'
            rows.append((e(r["name"]), ui.pill(w, "warn" if f.get("junk") or (f["st"] == "arrived" and f["total"] > x.flow_slow) else k),
                         (f"<b>{f['total']:.0f} s</b> end to end" if f["st"] == "arrived" else e(f.get("text") or "")) + det, f'{ui.when(f["t"])}<br><span class="muted">{pct(avail(v, "flow:" + r["name"], 30))} arrived, 30 days</span>'))
        out += card("Test mail, sent and read back", table(("Route", "Last test", "Time per step", "When"), rows, ""), f"every {x.flow_minutes:.0f} min", pad=False)
    else:
        out += card("Test mail, sent and read back", '<span class="muted">Off. It needs a test mailbox: see [mailflow] in blmon.ini.</span>')
    # ---- MX / 域名验证 / 外部
    mx = st.get("mx") or {}
    shut = {d + r["host"]: next((w for w in (blpath.port_words([p for p in blpath.not_open(st, a) if p == "25"]) for a in r.get("ips") or ()) if w), "") for d, rs in mx.items() for r in rs}
    rows = [(who_link(v, d), e(str(r["pref"])), f'<span class="mono">{e(r["host"])}</span>', (ui.pill("Record OK", "na") + " " + e(shut[d + r["host"]]) if r["note"].startswith("OK") and shut[d + r["host"]] else ui.pill(r["note"].split(" · ")[0], "ok" if r["note"].startswith("OK") else "warn")) + e(" " + " · ".join(r["note"].split(" · ")[1:])))
            for d, rs in sorted(mx.items()) for r in rs]
    if rows:
        out += card("Inbound servers (MX)", table(("Domain", "Priority", "Server", "State"), rows, ""), pad=False)
    doms = [d for d, dc in v.core.domains.items() if set(dc["checks"]) & set(AUTH)]
    if doms:
        def cell(d, k):
            r = (st.get("mail", {}).get("@" + d) or {})
            m = [r[i] for i in r if i.split(":")[0] == k]
            if not m:
                return '<span class="muted">not checked</span>'
            m = sorted(m, key=lambda i: {"fail": 0, "warn": 1}.get(i.get("status"), 2))[0]
            return ui.pill(blmon.MAIL_TXT.get(m["status"], m["status"]), {"ok": "ok", "warn": "warn", "fail": "bad"}.get(m["status"], "na"))
        ks = [k for k in AUTH if any(k in v.core.domains[d]["checks"] for d in doms)]
        out += card("Sending domains", table(["Domain"] + [e(blmon.MAIL_NAME.get(k, k)) for k in ks], [[who_link(v, "@" + d)] + [cell(d, k) for k in ks] for d in sorted(doms)], ""), "select a domain for details", pad=False)
    dl = st.get("deliver") or {}
    rows = [(e(d), ui.pill({"ok": "Accepts connections", "refused": "Refused"}.get(r["st"], "Not reachable"), "ok" if r["st"] == "ok" else "warn"), f'{r["ms"]:.0f} ms' if r.get("ms") else "") for d, r in dl.items() if isinstance(r, dict)]
    if rows:
        out += card("Large mail providers", table(("Provider", "State", "Response"), rows, ""), "connection only, from this server's address", pad=False)
    return out


def email_page(v, sess, flash, nonce):
    body = ui._msgs(flash) + '<div class="tools"><span class="meta" id="refresh"></span>' + ('' if sess["user"] in v.cfg.viewers else '<a href="/mail-inside">Inside the mail servers &rsaquo;</a>') + '</div>' + f'<div id="live">{email_live(v, sess)}</div>'
    return ui.page("Email · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/email", nonce)


# =========================================================================== Incidents
def zbx_items(v):
    return ((v.state.get("ext") or {}).get("zbx") or {}).get("items") or []


def incidents_live(v, sess, days=90):
    e, now, top = ui.esc, v.now, 200 if days == 90 else 2000
    L = faults(v, now - days * 86400, now + 60)[::-1]
    op = [i for i in L if not i.end]
    rows = []
    for i in L[:top]:
        f = ("problem " if not i.end else "") + ("critical" if i.level == "bad" else "warning")
        words = f"{i.id or ''} {i.title(v.core)} {f} {time.strftime('%d %b %Y', time.localtime(i.start))}".lower()
        rows.append(f'<tr data-s="{e(words)}" data-f="{f}"><td class="mono">{inc_link(i)}</td><td class="wrap">{e(i.title(v.core))}</td>'
                    f'<td>{ui.pill("Critical" if i.level == "bad" else "Warning", i.level)}</td><td class="mono">{ui.when(i.start)}</td>'
                    f'<td>{blreport.span((i.end or i.last or now) - i.start)}</td><td>{ui.pill("Open", "bad") + e(blreport.unchecked(i.last)) if not i.end else ui.pill("Closed", "ok")}</td></tr>')
    out = strip(v) + (f'<div class="verdict bad">{blreport.plural(len(op), "incident")} open</div>' if op else '<div class="verdict">No open incident</div>')
    out += (f'<div class="card"><h3>Incidents<span>last {days} days{f", newest {top} of {len(L)}" if len(L) > top else ""}</span></h3><div class="scroll"><table class="cards"><tr><th>No.</th><th>What</th><th>Severity</th><th>Started</th><th>Lasted</th><th>State</th></tr>'
            + ("".join(rows) or '<tr><td colspan="6" class="muted">None recorded.</td></tr>') + "</table></div></div>")
    x = ext(v.cfg)
    if x and x.zbx_on:
        z = (v.state.get("ext") or {}).get("zbx") or {}
        old = now - z.get("t", 0) > 600
        out += card("Zabbix, open problems", table(("Host", "Problem", "Since"), [(e(i[0]), ui.pill("High" if i[2] == "bad" else "Average", i[2]) + " " + e(i[1]), ui.when(i[4])) for i in zbx_items(v)[:50]],
                                                   "No open problems in Zabbix."), "read only" + (f", last read {ui.ago(now - z['t'])} ago" if z and old else ""), pad=False)
    return out


def incidents_page(v, sess, flash, nonce):
    old = v.q.get("days") == "400"                  # 旧的不会变，不用自己刷新
    more = '<p class="muted"><a href="/incidents">Back to the last 90 days</a></p>' if old else '<p class="muted"><a href="/incidents?days=400">Show the last 400 days</a></p>'
    body = ui._msgs(flash) + ui._tools("Search incidents or a date, such as 24 Dec", (("", "All"), ("problem", "Open"), ("critical", "Critical"))) + (f'<div>{incidents_live(v, sess, 400)}</div>' if old else f'<div id="live">{incidents_live(v, sess)}</div>') + more
    return ui.page("Incidents · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/incidents", nonce)


def course(v, i):
    """一件事故从第一个迹象到恢复，照时间排：看到什么、怎样查证、为什么发警报、找到什么原因、哪里改过、事后判断"""
    q, a, b = (lambda s, p=(): blreport.query(v.core, s, p)), i.start, i.end or v.now
    e, who, L = ui.esc, i.who.lstrip("@"), []
    for t, lv, _, tx in ((x[0], x[1], x[2], x[3][11:] if x[3].startswith("Recovered: ") else x[3]) for x in i.steps):
        L.append((t, 1, ("Recovered", "ok") if lv == "ok" else ("Problem", lv if lv in ("warn", "bad") else "na"), e(tx)))
    for t, lv, tx, S, sent in q("SELECT t,level,text,steps,sent FROM trail WHERE who IN (?,?) AND t BETWEEN ? AND ? ORDER BY t LIMIT 20", (i.who, who, a - 900, b + 900)):
        try:
            S = [x for x in json.loads(S or "[]") if len(x) == 3]
        except ValueError:
            S = []
        li = "".join(f"<br>{e(str(x[0]))}: {e(str(x[2]))}" for x in S)
        L.append((t, 2, ("Checked", "na"), ("A mail was sent." if sent == "mail" else "Kept for the report, no mail.") + li))
    for t, end, found, name, data in q("SELECT start,ended,found,name,data FROM causes WHERE who=? AND start BETWEEN ? AND ? ORDER BY start LIMIT 10", (who, a - 900, b)):
        import blcause
        try:
            d = json.loads(data)
        except ValueError:
            d = {}
        fam = next(iter(q("SELECT fam FROM causes WHERE who=? AND start=?", (who, t))), ("",))[0]
        if found:
            L.append((d.get("found_t") or t, 3, ("Cause", "ok"), f"Found: {e(blcause.cause_name(fam, found))}"))
        elif end:
            L.append((end, 3, ("Cause", "na"), "Not proven. " + ('<a href="/analysis/causes">What was ruled out</a>')))
    for c in blbrain.near_change(v.core, lambda s, p=(): q(s, p), a) or ():
        L.append((c[0], 0, ("Change", "warn"), f"{e(str(c[1]))}, {e(str(c[2]))}. Close in time, not proven to be the cause"))
    for t, vd, why in q("SELECT t,verdict,why FROM judged WHERE inc=?", (i.id,)):
        L.append((max(t, b), 4, ("Judged", {"right": "ok", "wrong": "bad"}.get(vd, "na")), {"right": "The alert was correct", "wrong": "False alert"}.get(vd, "Not sure if the alert was correct") + (f": {e(why)}" if why else "")))
    L.sort(key=lambda x: (x[0], x[1]))
    return [(f'<span class="mono">{time.strftime("%d %b %H:%M:%S", time.localtime(t))}</span>', ui.pill(*p), tx) for t, _, p, tx in L[:80]]


def incident_page(v, sess, id_, nonce):
    r = blreport.query(v.core, "SELECT id,who,start,end,level,data FROM incidents WHERE id=?", (int(id_),)) if re.fullmatch(r"\d{1,9}", id_) else []
    if not r:
        return None
    e, i, x = ui.esc, blreport.Incident(*r[0]), ext(v.cfg)
    z = [k for k in zbx_items(v) if i.who in k[0] or (i.who in v.core.by_ip and v.core.by_ip[i.who].name and v.core.by_ip[i.who].name.lower() in k[0].lower())]
    steps = [(f'<span class="mono">{time.strftime("%d %b %H:%M:%S", time.localtime(t))}</span>', ui.pill("Recovered" if lv == "ok" else "Problem", lv if lv in ("ok", "warn", "bad") else "na"), e(tx)) for t, lv, _, tx in i.steps]
    rel = blreport.related(v.core, i)
    try:
        steps = course(v, i) or steps
    except Exception:  # noqa  证据那边出错，时间线照样显示基本的
        ui.log.exception("webui: the full course of an incident failed")
    import bllab
    near = pic = hurt = ""
    try:
        hurt = bllab.effect(v, i)
        near, pic = bllab.around(v, i)
    except Exception:  # noqa  旁边的资料出错，事故本身照样看得到
        ui.log.exception("webui: what happened around an incident failed")

    def note(id2, title, hint, text):
        return card(title, f'<div class="hint">{hint}</div><textarea id="{id2}" readonly rows="{min(26, text.count(chr(10)) + 2)}" aria-label="{e(title)}">{e(text)}</textarea>'
                    f'<div class="row"><button type="button" class="sec" data-copy="{id2}">Copy</button></div>')
    body = (bllab.CSS + f'<div class="crumb"><a href="/incidents">&lsaquo; Back to incidents</a></div><h2>Incident #{i.id}</h2><p class="muted">{e(i.title(v.core))}. {"Lasted" if i.end else "Open for"} {blreport.span((i.end or v.now) - i.start)}.</p>'
            f'<div class="grid eq"><div>{hurt}{card("Timeline", table(("Time", "", "What happened"), steps, ""), pad=False)}'
            + (card("Other incidents at the same time", table(("No.", "What"), [(f'<a href="/incidents?id={k.id}">#{k.id}</a>', e(k.title(v.core))) for k in rel], ""), "possibly the same cause", pad=False) if rel else "")
            + near + "</div><div>" + note("n1", "Internal work note", "Internal. For ServiceNow Work Notes.", blreport.note_internal(v.core, i, x, z))
            + note("n2", "Customer reply", "Fill in the brackets before sending.", blreport.note_external(i)) + "</div></div>" + pic)
    return ui.page(f"Incident #{i.id} · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/incidents", nonce)


# =========================================================================== /metrics
def metrics(cfg):
    """只有数字，不含 IP、域名、名称"""
    v = ui.View(cfg)
    h, st = health_of(v), v.state
    n = {"bad": 0, "warn": 0}
    for i in blreport.open_items(v.core, st):
        n[i["level"]] = n.get(i["level"], 0) + 1
    down = sum(bool(q["down"] or q.get("stuck")) for _, q in login_rows(v))
    n["bad"] += down
    dm, exp = h.dm or {}, blreport.expiries(v.core, st, ext(cfg), v.now)
    inc = blreport.query(v.core, "SELECT COUNT(*) FROM incidents WHERE end IS NULL")
    return {"version": blmon.APP_VERSION, "time": round(v.now), "monitoring_ok": int(not h.bad), "daemon_running": int(bool(h.dm)),
            "seconds_since_good_check": round(v.now - h.last) if h.last else -1, "targets": len(v.core.targets),
            "blacklisted": sum(1 for z in st.get("dnsbl", {}).values() if ui._real(cfg, z)), "ptr_problems": sum(p.get("status") != "ok" for p in st.get("ptr", {}).values()),
            "critical": n["bad"], "warnings": n["warn"], "dns_zones_bad": sum(z.get("level") == "bad" for z in (st.get("authdns") or {}).values()),
            "incidents_open": (inc[0][0] if inc else 0) + down, "mails_waiting": dm.get("outbox", 0), "lists_not_answering": sum(q["state"] == "dead" for q in h.quality),
            "next_expiry_days": max(0, blmon.day_diff(exp[0][0], v.now)) if exp else -1}


# =========================================================================== 总览（主页和大屏共用）
def live_badge(cfg):
    """顶栏的状态灯"""
    d = blmon.daemon_status(cfg.core)
    if d and d.get("baseline"):
        return "warn", "Starting up"
    if d and d["problems"]:
        return "bad", "Monitoring problem"
    if d:
        return "", "Live"
    if blmon.last_success(cfg.core) > time.time() - cfg.core.stale_minutes * 60:
        return "warn", "Hourly checks"
    return "bad", "Not running"


def hero(v):
    """总览的几个仪表。没有数据的不显示"""
    c, st, now, x = v.core, v.state, v.now, ext(v.cfg)
    out = []

    def g(pct, name, sub, warn=99.5, bad=95):
        out.append(f'<div class="kpi">{ui.bltheme.gauge(pct, "ok" if pct is None or pct >= warn else ("warn" if pct >= bad else "bad"))}'
                   f'<div><b>{ui.esc(name)}</b><div class="l">{ui.esc(sub)}</div></div></div>')
    n = len(c.targets)
    bl = sum(1 for z in st.get("dnsbl", {}).values() if ui._real(v.cfg, z))
    if n and st:                                         # 没有结果的不能算 clean
        got = [blreport.answered(c, st, t.ip) for t in c.targets if "dnsbl" in t.checks]
        blank, most = sum(not a for a, _ in got), min((a for a, _ in got if a), default=0)
        use = len([z for z in c.dnsbls if z not in c.info_only])
        g((n - bl - blank) / n * 100 if got and blank < len(got) else None, "Addresses clean", "No data, no list answered" if got and blank == len(got) else f"{n - bl - blank} of {n}" + (f", {most} of {use} lists answered" if most < use else "") + (f", {blank} no data" if blank else ""), 100, 98)
    k = [avail(v, "mail:" + m["ip"], 1) for m in (x.nodes if x else []) if m["ports"]]
    every = len(k)
    k = [i for i in k if i is not None]
    if k:
        g(sum(k) / len(k), "Mail accepted", (f"{len(k)} of {every} servers, today" if len(k) < every else f"{blreport.plural(len(k), 'server')}, today"))
    z = st.get("authdns") or {}
    if z:
        up = sum(i.get("level") == "ok" or blpath.only_path(i) for i in z.values())
        far = sorted({n.split(".")[0] for i in z.values() if blpath.only_path(i) for n in re.findall(r"\b((?:[a-z0-9\-]+\.)+[a-z]{2,})\b", " ".join(q[2] for q in i.get("issues") or []))})
        g(up / len(z) * 100, "DNS zones answering", f"{up} of {len(z)}, " + (f"{', '.join(far[:3])} seen from outside only" if far else "every name server"), 100, 100)
    tr = blmon.hist_trend(c, v.recs, 14, now, with_today=True)
    vals = [r["bl"] if r["runs"] else None for r in tr]
    if any(i is not None for i in vals):
        last = next(i for i in reversed(vals) if i is not None)
        out.append(f'<div class="kpi" style="display:block"><b>Blacklisted, 14 days</b><div class="l">{last} today, highest {max(i for i in vals if i is not None)}</div>'
                   f'{ui.bltheme.spark(vals, "Blacklisted addresses per day, last 14 days")}</div>')
    return f'<div class="hero">{"".join(out)}</div>' if out else ""


def level_of(v):
    """{ip: bad / warn}"""
    lv = {}
    info = {ip for ip, z in v.state.get("dnsbl", {}).items() if not ui._real(v.cfg, z)}      # 只命中参考级黑名单，不算问题
    for who, cat, _, k in v.problems:
        if cat == "Blacklist" and who in info:
            continue
        if who in v.core.by_ip and lv.get(who) != "bad":
            lv[who] = k if k in ("bad", "warn") else lv.get(who)
    for f in (v.state.get("find") or {}).values():
        if f["who"] in v.core.by_ip and lv.get(f["who"]) != "bad":
            lv[f["who"]] = f["level"]
    return lv


def address_map(v):
    e, lv = ui.esc, level_of(v)
    none = not v.state
    word = {"bad": "problem", "warn": "warning", None: "OK"}
    def tell(t):                                        # 黑名单没有结果、port 还没开：鼠标移上去要讲，不能只写 OK
        shut, none_ = blpath.port_words(blpath.not_open(v.state, t.ip)), not lv.get(t.ip) and no_data(v, "ip", t.ip)
        P = (((v.state.get("nodes") or {}).get(t.ip) or {}).get("ports") or {})
        return ("na" if none_ or not lv.get(t.ip) and P and len(blpath.not_open(v.state, t.ip)) == len(P) else lv.get(t.ip) or ""), ", ".join(["no blacklist data" if none_ else "blacklist OK" if shut and not lv.get(t.ip) else word[lv.get(t.ip)]] + [shut] * bool(shut))
    key = [t for t in v.core.targets if t.ip in blmon.TARGET_LINE]
    hosts = "".join(f'<a class="{"na" if none else tell(t)[0]}" href="{ui.turl(t.ip)}" title="{t.ip}: {"no data" if none else tell(t)[1]}">{e(t.name or t.ip)}'
                    f'<small class="mono">{t.ip}</small></a>' for t in key)
    rest = "".join(f'<a class="{"na" if none else tell(t)[0]}" href="{ui.turl(t.ip)}" title="{t.ip}: {"no data" if none else tell(t)[1]}" aria-label="{t.ip} {"no data" if none else tell(t)[1]}"></a>'
                   for t in v.core.targets if t.ip not in blmon.TARGET_LINE)
    return (f'<div class="hosts">{hosts}</div>' if hosts else "") + (f'<div class="map">{rest}</div>' if rest else "")


def overview(v):
    return card("Address map", address_map(v), "red = problem, amber = warning, grey = port not open yet or no data; select one for details")


def search_index(v):
    out = [[n, "page", u] for _, P in ui.GROUPS for u, n in P] + [["Big screen", "page", "/screen"]] + [["Service levels (SLA)", "page", "/uptime/sla"], ["Management report", "page", "/uptime/sla#report"], ["SLA year calendar", "page", "/uptime/sla#year"],
                                                 ["Allowance before maintenance", "page", "/uptime/sla#calc"], ["Record maintenance of a login page", "page", "/uptime/maintenance"]]
    out += [[t, "settings", u] for u, t in SET_LINKS() if u]
    out += [[t.ip, t.name or "address", ui.turl(t.ip)] for t in v.core.targets]
    out += [[d, "domain", ui.turl("@" + d)] for d in sorted(v.core.domains)]
    out += [[f"Incident #{i.id}", i.title(v.core), f"/incidents?id={i.id}"] for i in blreport.incidents_between(v.core, v.now - 30 * 86400, v.now + 60)[::-1][:50]]
    return out


# =========================================================================== 大屏
def due(i):
    """快到期、还没有坏：跟真的坏了分开放。已经过期、不能用的不算；DNSSEC 签名照旧当故障看"""
    t = (i["text"] or "").lower()
    if i["cat"] == "SNDS key":
        return True
    return service_of(i["cat"], t) in ("cert", "domain") and bool(re.search(r"\bexpires (today|in )", t)) and not re.search(r"expired|not valid|invalid|mismatch|does not", t)


def grade(i):
    """画面上的三种：bad = 坏了，warn = 要看，due = 快到期"""
    return "due" if due(i) else i["level"]


def open_now(v):
    """→ (现在要处理的，已按原因归类；域名续费)。总览和大屏用同一份，数字才对得上"""
    if not hasattr(v, "_open"):
        every = [dict(i, tag="") for i in blreport.open_items(v.core, v.state)]
        down = [{"key": "login|" + s.key, "who": s.name, "name": s.name, "cat": "Login page", "text": "The login page does not open" + (f" ({q['last'].get('why') or q['last'].get('err')})" if (q.get("last") or {}).get("err") else "") + blreport.unchecked(q.get("stuck") and q["last"]["t"]),
                 "level": "bad", "rank": 0, "since": q.get("stuck") or q.get("since"), "n": 1, "tag": "", "zone": None, "why": "Users cannot sign in through this page.",
                 "hint": "Check the web service and its certificate."} for s, q in login_rows(v) if q["down"] or q.get("stuck")]
        v._open = (blreport.group(blroot.fold(v.core, v.state, [i for i in every if not blreport.is_renewal(i)])) + down, [i for i in every if blreport.is_renewal(i)])
    return v._open


def tally(items):
    G = [grade(i) for i in items]
    return few_kinds(G.count("bad"), G.count("warn"), G.count("due"))


def few_kinds(bad, warn, soon):
    return ", ".join(x for x in (f"{bad} critical" if bad else "", blreport.plural(warn, "warning") if warn else "", f"{soon} to renew" if soon else "") if x)


# 问题类别 → 属于哪个服务；其余（SPF、DMARC、域名黑名单、续费……）都是域名的
SERVICE = {"Blacklist": "ip", "PTR": "ip", "Microsoft": "ip", "SNDS key": "ip", "NS/SOA": "dns", "DNS": "dns", "Public DNS": "dns", "Name server down": "dns", "DNSSEC": "dns", "Delegation": "dns", "Mail acceptance": "mail",
           "Mail server": "mail", "Mail flow": "mail", "MX": "mail", "SMTP": "mail", "Website certificate": "cert", "Login page": "login",
           "Possible DNS attack": "sec", "DNS from abroad": "sec", "Unused DNS record": "sec", "Lookalike domain": "sec", "Login page changed": "sec", "Vulnerability": "sec"}


def service_of(cat, text=""):
    if cat in blnoc.SERVERS and "certificate" in text:       # 真的过期、不能用了，信会出问题：算 mail server 的事
        return "mail" if blnoc.urgent({"cat": cat, "text": text}) else "cert"
    return SERVICE.get(cat) or ("cert" if cat.startswith("Cert ") else "domain")


def login_rows(v):
    """登录页监控的 [(页面, 状态)]，只算启用的。没装 / 没配置 = []"""
    if not hasattr(v, "_login"):
        try:
            v._login = [(s, q) for s, q in ui.uptime_data(v.cfg).get("rows") or [] if s.enabled]
        except Exception:  # noqa  登录页模块出错不能影响总览
            ui.log.warning("webui: login page data not usable")
            v._login = []
    return v._login


def login_past(v, a, b):
    """这段时间打不开过的登录页 → [Incident]。它们记在自己的文件里，不在 incidents 表"""
    try:
        u = ui.uptime_data(v.cfg)
        return blreport.login_down(a, b, ([s for s, q in login_rows(v) if not q.get("unreached")], u["data"])) if u.get("data") and u["cfg"].enabled else []
    except Exception:  # noqa  登录页模块出错不能影响总览
        ui.log.warning("webui: login page history not usable")
        return []


def login_events(v, a, b):
    """登录页打不开、又好了，写成跟 events 表一样的行 → [(时间, 哪一页, "login", 级别, 说明)]"""
    L = login_past(v, a, b)
    return [(i.start, i.who, "login", "bad", i.steps[0][3]) for i in L if i.start > a] + [(i.back, i.who, "login", "ok", "The login page opens again") for i in L if i.back and a < i.back <= b]


def faults(v, a, b):
    """这段时间的故障，登录页的也在里面 → [Incident]，先发生的在前"""
    return sorted(blreport.incidents_between(v.core, a, b) + login_past(v, a, b), key=lambda i: i.start)


def inc_link(i):
    return f'<a href="{ui.esc(i.link or f"/incidents?id={i.id}")}">{"#" + str(i.id) if i.id else "Login page"}</a>'


def login_unseen(v, a, b, keys=()):
    """登录页这段时间没有检查过的空档 → [(从, 到)]"""
    try:
        d = ui.uptime_data(v.cfg).get("data")
        if not d:
            return [(a, b)]
        tl = d.tl
        return blreport.holes([(s, e) for p, q in login_rows(v) if not q.get("unreached") and (not keys or p.key in keys) for s, e, _ in tl[p.key]["segs"] if e > a and s < b], a, b, 1800)
    except Exception:  # noqa
        ui.log.warning("webui: login page history not usable")
        return [(a, b)]


def hidden(v):
    """从总览拿掉的服务。只是不显示格子，照样检查和告警"""
    return getattr(ext(v.cfg), "hide", set())


SEES = {"mail": ("active", "nodes", "pulse"), "dns": ("authdns", "extdns", "dns"), "ip": ("dnsbl", "zones"), "domain": ("domains",), "cert": ("cert", "sites")}


def services(v, every_one=False):
    """总览和大屏的每个服务 → [{name, url, total, ok, warn, bad, d30, kind, head, sub}]。
    total / ok / warn / bad 数的是对象（地址、域名、服务器），一个对象有几个问题只算一次；问题的条数看 Needs action"""
    if hasattr(v, "_services"):
        return [s for s in v._services if every_one or s["key"] not in hidden(v)]
    c, st, x = v.core, v.state, ext(v.cfg)
    items, ren = open_now(v)
    host = {h["host"].lower().rstrip("."): h["ips"][0] for L in (st.get("mx") or {}).values() if isinstance(L, list) for h in L if h.get("ips")}
    nodes = x.nodes if x else []
    has = lambda k: {t.ip for t in c.targets if k in t.checks}                      # noqa: E731
    every = {"mail": {n["ip"] for n in nodes} | {r["name"] for r in (x.routes if x and x.flow_on else [])} | has("smtp"),
             "dns": set(c.authdns_zones or ()) | set(st.get("extdns") or ()) | has("dns"),
             "ip": {t.ip for t in c.targets}, "domain": set(c.domains),
             "cert": {h for h, _, _ in (x.sites if x else [])} | set(st.get("cert") or ()) | {ip for ip, r in (st.get("nodes") or {}).items() if any((p.get("cert") or {}).get("not_after") for p in (r.get("ports") or {}).values())}
                     | set(__import__("blext").page_certs(blguard.data(v)[0]))}
    worst = {k: {} for k in list(every) + ["login", "sec"]}
    texts, soon = {k: {} for k in worst}, {k: set() for k in worst}
    for i in blreport.open_items(c, st):
        w = worst[service_of(i["cat"], i["text"])]
        who = host.get(i["who"].lower().rstrip("."), i["who"])
        texts[service_of(i["cat"], i["text"])].setdefault(who, []).append(blroot.plain(i["text"]))
        g = grade(i)
        if g == "due" and who not in w:                 # 只有快到期的事
            soon[service_of(i["cat"], i["text"])].add(who)
        elif g != "due":
            soon[service_of(i["cat"], i["text"])].discard(who)
        if w.get(who) != "bad":
            w[who] = "bad" if g == "bad" else "warn"
    mean = lambda L: sum(L) / len(L) if L else None                                 # noqa: E731
    d30, d30t, d30s = {}, {}, {}
    for k, keys, word in (("mail", ["mail:" + n["ip"] for n in nodes if n["ports"]], "servers"), ("dns", ["dns:" + d for d in sorted(set(st.get("extdns") or ()))], "domains")):
        p, days, m = avail_days(v, keys) if keys else (None, 0, 0)
        d30[k], d30t[k] = p, of_days(days) and blreport.plural(days, "day")
        d30s[k] = ", ".join(t for t in (of_days(days), f"{m} of {len(keys)} {word} measured" if m < len(keys) else "") if t) if p is not None else ""
    first, out = blreport.query(c, "SELECT MIN(day) FROM daily WHERE key LIKE 'dns:%'"), []
    blind = health_of(v).stale
    for k, name in (("mail", "Mail servers"), ("dns", "DNS"), ("ip", "Blacklist and PTR"), ("domain", "Domains"), ("login", "Login pages"), ("cert", "Certificates"), ("sec", "Security")):
        mine = [i for i in items if service_of(i["cat"], i["text"]) == k] + (ren if k == "domain" else [])
        r = {"key": k, "name": name, "url": f"/service/{k}", "worst": worst[k], "texts": texts[k], "objects": sorted(every.get(k, set()) | set(worst[k])), "d30": d30.get(k), "d30t": d30t.get(k, ""), "d30s": d30s.get(k, ""), "blank": {}, "note": f"recorded since {first[0][0]}" if k == "dns" and first and first[0][0] else ""}
        if k == "sec":
            L = [i[2] for i in blguard.rows(v)]
            r.update(url="/security", total=len(L), bad=L.count("bad"), warn=L.count("warn"), ok=L.count("ok"), seen=len(L) - L.count("na"))
            if not L:
                continue
            if not r["seen"]:
                r.update(kind="na", head="No result yet", sub="The first checks take a few minutes")
        elif k == "login":
            L = login_rows(v)
            away = sum(bool(q.get("unreached")) for _, q in L)
            nodata = sum(q["kind"] == "na" or q["word"] == "No recent data" for _, q in L)
            n, bad, warn = len(L), sum(q["down"] for _, q in L), sum(q["word"] in ("Slow", "Failed once") for _, q in L)
            up_ = [q for _, q in L if q.get("a30") is not None and not q.get("unreached")]
            r["d30"] = mean([q["a30"] for q in up_])
            sec = max((q.get("m30") or 0 for q in up_), default=0)
            r["d30t"] = blreport.span(sec) if up_ and sec < 29 * 86400 else ""
            r["d30s"] = ", ".join(t for t in (f"{r['d30t']} measured" if r["d30t"] else "", f"{len(up_)} of {n} pages" if len(up_) < n else "") if t) if up_ else ""
            r.update(total=n, warn=warn, bad=bad, ok=n - away - nodata - bad - warn, seen=n - away - nodata)
            if n and not r["seen"]:
                r.update(kind="na", head="Not available" if away else "No recent data", sub="Port not open yet" if away else "The page checks are not running")
            elif away or nodata:
                r["part"] = f"{r['ok']} up" + (f", {away} not open" if away else "") + (f", {nodata} no data" if nodata else "")
                r["sub"] = ", ".join(t for t in (f"{away} not available, port not open yet" if away else "", f"{nodata} no data" if nodata else "") if t)
        else:
            n, w = len(every[k] | set(worst[k])), list(worst[k].values())
            r.update(total=n, bad=w.count("bad"), warn=len(w) - w.count("bad"), seen=n)
            r["ok"] = n - len(w)
            if st:                                  # 有结果的才算有查；没有结果、从来没连上过的不当成正常
                r["blank"] = {w: q for w, q in ((w, no_data(v, k, w)) for w in every[k] - set(worst[k])) if q}
                away, none = sum(q in ("Not open yet", "Not set up") for q in r["blank"].values()), sum(q not in ("Not open yet", "Not set up") for q in r["blank"].values())
                r.update(seen=n - away - none, ok=max(0, r["ok"] - away - none))
                if r["blank"] and not r["seen"]:
                    r.update(kind="na", head="Not available" if away else "No data", sub="Mail servers are not set up yet" if k == "mail" and x and x.auto_nodes else "Port not open yet" if away else "No list gave an answer" if k == "ip" else "No result yet")
                elif r["blank"] and not mine:
                    r["part"] = f"{r['ok']} normal" + (f", {away} not open" if away else "") + (f", {none} no data" if none else "")
                    r["sub"] = f"{r['seen']} checked" + (f", {away} not available, port not open yet" if away else "") + (f", {none} no data" if none else "")
            shut_ = {m["name"]: blpath.not_open(st, m["ip"]) for m in nodes} if k == "mail" else {}
            shut_ = [f"{a} {blpath.port_words(L)}" for a, L in shut_.items() if L and a not in {m["name"] for m in nodes if r["blank"].get(m["ip"])}]
            if shut_ and "kind" not in r:
                r["sub"] = "; ".join([r["sub"], *shut_] if "sub" in r else shut_)
            lost = [z for z in c.dnsbls if z not in c.info_only and z in (st.get("zones_off") or ())]
            if k == "ip" and lost and "kind" not in r and "sub" not in r:
                r["sub"] = f"{r['seen']} checked, {len(lost)} of {len([z for z in c.dnsbls if z not in c.info_only])} lists gave no answer"
        if not r["total"]:
            r.update(kind="na", head="Not set up", sub="Open to add the first one")
        elif k not in ("login",) and (blind or not st):
            r.update(kind="na", head="No recent data", sub="Checks are not running", seen=0)
        off = sorted(x["label"] for x in (health_of(v).dm or {}).get("jobs") or () if x.get("name") in SEES.get(k, ()) and x.get("err") and v.now - (x.get("last") or 0) > max(1800, 3 * (x.get("every") or 0)))
        if off and "kind" not in r and not r["bad"]:              # 查不到就说查不到，不当成正常
            r.update(kind="na", head="No data", sub=f"{off[0]}: no result, trying again", seen=0)
        if "kind" not in r:
            r["kind"] = "bad" if r["bad"] else "warn" if r["warn"] else "ok"
            if k == "ip" and r["bad"]:
                bl, pt = (sum(w == "bad" and i in S for i, w in worst["ip"].items()) for S in (set(st.get("dnsbl") or ()), {i for i, q in (st.get("ptr") or {}).items() if q["status"] != "ok"}))
                r["head"] = ", ".join(t for t in (f"{bl} listed" if bl else "", f"{pt} PTR wrong" if pt else "") if t) or f"{r['bad']} critical"
            else:
                r["head"] = f"{r['warn']} to check" if k == "sec" and r["warn"] and not r["bad"] else ", ".join(t for t in ((blnoc.many([w for w, q in worst[k].items() if q == "bad"]) if k == "dns" and r["bad"] > 1 else f"{r['bad']} critical") if r["bad"] else "", few_kinds(0, r["warn"] - len(soon[k]), len(soon[k]))) if t) or r.get("part") or "All normal"
            if mine:
                i = min(mine, key=lambda i: ("bad", "warn", "due").index(grade(i)))
                r["sub"] = f"{i['name'] or i['who']}: {blroot.plain(i['text'])}"
            r.setdefault("sub", f"{r['total']} checked")
        out.append(r)
    v._services = out
    return services(v, every_one)


def few_words(rows):
    """量到了，但是太少、还不能说达标：讲量到多少。完全没有量到 = 空"""
    L = [x for x in rows if x["kind"] == "na" and x["up"] + x["down"] > 0]
    x = max(L, key=lambda x: x["up"] + x["down"]) if L else None
    return f"{blreport.span(x['up'] + x['down'])} of {blreport.span(x['elapsed'])} measured" if x else ""


def used_words(p):
    return "all of" if p >= 100 else f"{int(p)}% of"


def sla_info(v):
    """本月 SLA：{kind, avail, sub, used, rows, u}。没有测到的不算进百分比，也不当成故障"""
    if hasattr(v, "_sla"):
        return v._sla
    r = {"kind": "na", "avail": None, "sub": "Open Login pages to set it up", "head": "Not set up", "used": None, "u": None}
    try:
        u = ui.uptime_data(v.cfg)
        if not u.get("err"):
            sla, rows = u["sla"], [x for s, x in u["month"]["rows"] if s.enabled]
            live, away = [x for x in rows if x["kind"] != "na"], sum(bool(q.get("unreached")) for _, q in login_rows(v))
            if not rows:
                r["sub"] = "No login page is watched yet"
            elif not live:
                few = few_words(rows)
                r.update(head="Not enough data yet" if few else "Not available" if away else "Waiting for data",
                         sub=f"{few} this month, too little to judge the target" if few else f"{away} of {len(rows)} pages: port not open yet. Not counted as downtime" if away else "No measurement this month yet")
            else:
                few = sum(x["kind"] == "na" and x["up"] + x["down"] > 0 for x in rows)
                off = len(rows) - len(live) - few
                low = [s.name for s, x in u["month"]["rows"] if s.enabled and x["kind"] == "bad"]
                miss, risk, tg = sum(x["kind"] == "bad" for x in live), sum(x["kind"] == "warn" for x in live), {x["target"] for x in live}
                r.update(kind="bad" if miss else "warn" if risk else "ok", avail=u["month"]["total"]["avail"], used=max(x["used"] for x in live), head=sla.pct(u["month"]["total"]["avail"]),
                         sub=(f"Target {sla.tgt(tg.pop())}. " if len(tg) == 1 else "") + f"{len(live) - miss} of {len(live)} pages within target" + (f", below: {blnoc._words(low)}" if len(low) in (1, 2) else "") + f". The worst page has used {used_words(max(x['used'] for x in live))} its allowed downtime" + (f", {blreport.plural(few, 'page')} without enough data yet" if few else "") + (f", {off} not available" if off else ""))
                late = sum(f["kind"] == "warn" for f in u["month"]["fc"].values())
                if late and not miss:       # 还没破，但照这个速度会破
                    r.update(kind="warn", sub=f"{blreport.plural(late, 'page')} will miss the target at the current rate. " + r["sub"])
            r["u"] = u
    except Exception:  # noqa  登录页模块出错不能影响总览
        ui.log.warning("webui: SLA data not usable")
    v._sla = r
    return r


def sla_tile(v):
    e, r = ui.esc, sla_info(v)
    bar = f'<div class="meter" role="img" aria-label="{min(100, int(r["used"]))}% of the allowed downtime used on the worst page"><i style="width:{min(100, r["used"]):.0f}%"></i></div>' if r["used"] is not None else ""
    return (f'<a class="tile sla {r["kind"]}" href="/uptime/sla"><span>SLA this month, login pages</span><b>{e(r["head"])}</b>{bar}<small>{e(r["sub"])}</small></a>')


def sla_card(v):
    """总览上给经理看的：每组的可用率、目标、停机、还剩多少"""
    e, r = ui.esc, sla_info(v)
    if not r["u"] or r["avail"] is None:
        return ""
    sla, mon = r["u"]["sla"], r["u"]["month"]
    rows = ""
    for g, m, xs in mon["groups"]:
        live = [x for x in xs if x["kind"] != "na"]
        tg = {x["target"] for x in xs}
        if not live:
            rows += f'<tr><td>{e(g)}</td><td class="n z" colspan="5">{e(few_words(xs).capitalize() or "Not available, port not open yet")}, {blreport.plural(len(xs), "page")}</td></tr>'
            continue
        miss, w = sum(x["kind"] == "bad" for x in live), max(live, key=lambda x: x["used"])
        rows += (f'<tr><td>{e(g)}</td><td class="n{" fb" if miss else ""}">{sla.pct(m["avail"])}</td><td class="n">{sla.tgt(tg.pop()) if len(tg) == 1 else "per page"}</td><td class="n">{sla.dur(m["down"])}</td>'
                 f'<td class="n">{"all" if w["used"] >= 100 else str(int(w["used"])) + "%"}</td><td class="n">{len(live) - miss} of {len(live)}</td></tr>')
    tr = "".join(f'<div class="mo {"bad" if n_bad else "ok"}"><b>{sla.pct(t["avail"])}</b><small>{time.strftime("%b %Y", time.localtime(q["a"]))}</small></div>' for q, t, n_bad, _ in mon["trend"][::-1])
    return (f'<div class="card"><h3>Service level<span>{e(mon["p"]["label"])}, <a href="/uptime/sla">full report</a></span></h3><div class="scroll"><table class="svc"><tr><th>Service group</th><th>Availability</th><th>Target</th><th>Downtime</th>'
            f'<th title="Share of the downtime the target permits this month, on the worst page">Allowance used</th><th>Within target</th></tr>{rows}</table></div>' + (f'<div class="mos">{tr}</div>' if len(mon["trend"]) > 1 else "") + "</div>")


def line(v, i, full):
    """要处理的一行；点开看影响、依据、下一步"""
    e = ui.esc
    who = blnoc.many(i.get("whos") or (), i["n"]) if i.get("n", 1) > 1 else i["name"] or i["who"]
    L = [e(i.get("why") or blreport.WHY.get(i["cat"], ""))]
    if i["hint"]:
        L.append(f"<b>Next step:</b> {e(i['hint'])}")
    if i["cat"] != "Vulnerability":
        L.append(f'<a class="btn2" href="{e(blreport.fix_of(i))}">How to fix it, with commands</a>')
    if i.get("n", 1) > 1:
        L.append(e(", ".join(i["whos"][:20])) + (" and more" if i["n"] > 20 else ""))
    if i.get("parts"):
        L.append(f'<b>{"One cause" if i["sure"] == "confirmed" else "Likely one cause"} for {len(i["parts"])} findings:</b><br>'
                 + "<br>".join(f"{who_link(v, p['who'])} {e(p['cat'])}: {e(p['text'])}" for p in i["parts"][:20]))
    hb = blroot.habit(v.core, i, v.now) if full and i.get("n", 1) == 1 and i["cat"] != "Login page" else ""
    if hb:
        L.append(e(hb[0].upper() + hb[1:]) + ".")
    if service_of(i["cat"]) == "sec":
        L.append('<a href="/security">Open Security</a>')
    elif i["cat"] == "Login page":
        L.append('<a href="/uptime">Open Login pages</a>')
    elif i.get("n", 1) == 1:
        link = who_link(v, i["who"])
        if "<a " in link:
            L.append(f"Details: {link}")
    age = blreport.span(v.now - i["since"]) if i.get("since") and v.now - i["since"] >= 60 else "now"
    return (f'<details class="prob ln" data-k="{e(i["key"])}"><summary><i class="{"bad" if grade(i) == "bad" else "warn"}">{dict(bad="Critical", due="Renew").get(grade(i), "Warning")}</i><b>{e(who)}</b>'
            f'<span>{e(blroot.plain(i["text"]))}</span><em title="open for">{e(age)}</em></summary><div class="x">{"".join(f"<p>{t}</p>" for t in L if t)}</div></details>')


def false_one(v, i):
    """事后判断是误报的：不能再画成故障"""
    if not hasattr(v, "_false"):
        v._false = dict(blreport.query(v.core, "SELECT inc,verdict FROM judged WHERE t>?", (v.now - 90000,)))
    return v._false.get(i.id) == "wrong" or i.kinds == ["attack"] and v._false.get(i.id) != "right"


def lanes(v, every_one=False):
    """过去 24 小时每个服务哪段时间有问题：[(key, name, url, [每半小时 ""|warn|bad])]，最后一格是现在"""
    n, step, t0 = 48, 1800, v.now - 86400
    sv = services(v, every_one)
    out = {s["key"]: [""] * n for s in sv}
    # 照每一步写的内容分：mail server 的证书快到期算证书，不算 mail 有问题
    L = [({service_of(blnoc.KINDS.get(s[2]) or blreport.AREAS.get(s[2]) or s[2], s[3]) for s in i.steps if s[1] != "ok"}, i.start, i.end or v.now, "warn" if all(due({"cat": blnoc.KINDS.get(s[2]) or blreport.AREAS.get(s[2]) or s[2], "text": s[3]}) for s in i.steps if s[1] != "ok") else i.level) for i in blreport.incidents_between(v.core, t0, v.now) if i.end is None or not false_one(v, i)]
    L += [({"login"}, i.start, i.end or i.last or v.now, i.level) for i in login_past(v, t0, v.now)]
    L += [({service_of(i["cat"], i["text"])}, i.get("since") or v.now, v.now, "bad" if grade(i) == "bad" else "warn") for i in open_now(v)[0]]        # 现在开着的一定要看得到
    for ks, start, end, level in L:
        a, b = max(0, int((start - t0) // step)), min(n - 1, int((end - t0) // step))
        for k in ks & set(out):
            for x in range(a, b + 1):
                if out[k][x] != "bad":
                    out[k][x] = "bad" if level == "bad" else "warn"
    for s in sv:
        out[s["key"]][-1] = out[s["key"]][-1] or (s["kind"] if s["kind"] in ("bad", "warn") else "")      # 最后一格和现在的状态一致
    return [(s["key"], s["name"], s["url"], out[s["key"]] if s["seen"] or any(out[s["key"]]) else ["na"] * n) for s in sv]


def core_svg(v, crit, warn, h):
    """中间的圆：外圈每段是一个服务（颜色 = 现在的状态），中间是最要紧的那个数字"""
    sv, e = services(v), ui.esc
    cx, r, gap = 150, 122, 5
    short = {"mail": "Mail", "dns": "DNS", "ip": "Blacklist", "domain": "Domains", "login": "Login", "cert": "Certs", "sec": "Security"}
    pt = lambda a, q: f"{cx + q * math.sin(math.radians(a)):.1f} {cx - q * math.cos(math.radians(a)):.1f}"      # noqa: E731
    w = 360 / max(1, len(sv))
    arcs = "".join(f'<a href="{s["url"]}"><path class="seg {s["kind"]}" d="M{pt(k * w + gap / 2, r)}A{r} {r} 0 {int(w - gap > 180)} 1 {pt((k + 1) * w - gap / 2, r)}"><title>{e(s["name"])}: {e(s["head"])}</title></path></a>' for k, s in enumerate(sv))
    tick = "".join(f'<path d="M{pt(a, 141)}L{pt(a, 146 if a % 30 else 149)}"/>' for a in range(0, 360, 6))
    names = "".join(f'<text class="nm {s["kind"]}" x="{cx + 163 * math.sin(math.radians((k + .5) * w)):.0f}" y="{cx + 5 - 160 * math.cos(math.radians((k + .5) * w)):.0f}" '
                    f'text-anchor="{"middle" if abs(math.sin(math.radians((k + .5) * w))) < .3 else "start" if math.sin(math.radians((k + .5) * w)) > 0 else "end"}">{short[s["key"]]}</text>' for k, s in enumerate(sv))
    kind = "na" if h.stale or not v.state else "bad" if crit else "warn" if warn else "ok"
    big, small = ("?", "no recent data") if kind == "na" else (str(crit), "critical") if crit else (str(warn), "to plan" if warn else "problems")
    return (f'<svg class="core {kind}" viewBox="-62 -24 424 344" role="img" aria-label="{e(big)} {e(small)}"><g class="tk">{tick}</g>{arcs}{names}<circle class="in1" cx="150" cy="150" r="104"/><circle class="in2" cx="150" cy="150" r="88"/>'
            f'<g class="swp"><path d="M150 150L150 62A88 88 0 0 1 {pt(48, 88)}Z"/></g><circle class="hub" cx="150" cy="150" r="62"/><text class="n" x="150" y="163">{e(big)}</text><text class="l" x="150" y="186">{e(small)}</text></svg>')


def days_left(i):
    m = re.search(r"expires in (?:about )?(\d+) (day|h|min)", i["text"] or "")
    return int(m.group(1)) * {"day": 24, "h": 1, "min": 0}[m.group(2)] if m else 0


def first_due(items):
    """最快到期的那一件，一句话"""
    L = sorted((i for i in items if grade(i) == "due"), key=days_left)
    return (L[0]["text"] if L[0]["cat"] == "SNDS key" else f"{L[0]['name'] or L[0]['who']} {blroot.plain(L[0]['text'])}").split(": renew")[0].split(" (")[0] if L else ""


def due_when(items):
    """小方块里只写最快的那件还有多久；是哪一件，下面的清单有写"""
    h = min((days_left(i) for i in items if grade(i) == "due"), default=0)
    return "first is due now" if not h else f"first in {h // 24} day{'s' * (h // 24 != 1)}" if h >= 24 else f"first in {h} h"


def verdict_line(v, todo_, h):
    """一句结论：最要紧的是什么、多久了、还影响什么。严重的一件都没有就说没有"""
    e = ui.esc
    if h.stale or not v.state:
        return '<div class="vl na">Checks are not running. Figures below may be old.</div>'
    blnoc.look(v.core, v.state)
    crit = sorted((i for i in todo_ if grade(i) == "bad"), key=lambda i: (blnoc.RANK.get(i["cat"], 5), i.get("since") or 0))
    if not crit:
        near = first_due(todo_)
        return f'<div class="vl ok"><b>No critical problem now.</b> {e(tally(todo_))}.{e(" First: " + near + ".") if near else ""}</div>' if todo_ else '<div class="vl ok"><b>No open problems.</b></div>'
    i = crit[0]
    p = blnoc.plain_item(v.core, i)
    age = f", for {blreport.span(v.now - i['since'])}" if i.get("since") and v.now - i["since"] >= 60 else ""
    why = f' {"One cause" if i["sure"] == "confirmed" else "Likely one cause"} explains {len(i["parts"])} findings.' if i.get("parts") else ""
    rest = f" {blreport.plural(len(crit) - 1, 'other critical item')} below." if len(crit) > 1 else ""
    return f'<div class="vl bad"><b>Most urgent: <a href="{e(blreport.fix_of(i))}">{e(p["title"])}</a>{e(age)}.</b> {e(p["impact"])}{e(why)}{e(rest)}</div>'


def deck(v, tiles, crit, warn, h):
    e = ui.esc
    sv = {s["key"]: s for s in services(v)}
    rows = "".join(f'<a class="ln24" href="{u}"><span>{e(n)}</span><i>{"".join(f"<b class={c}></b>" if c else "<b></b>" for c in L)}</i><em class="{sv[k]["kind"]}">{e(sv[k]["head"])}</em>'
                   f'<u>{sv[k]["total"]}</u><u title="{e(sv[k]["d30s"] or sv[k]["note"])}">{pct30(sv[k]) if sv[k]["d30"] is not None else "n/a"}</u></a>' for k, n, u, L in lanes(v))
    hrs = "".join(f"<span>{time.strftime('%H:%M', time.localtime(v.now - k * 3600))}</span>" for k in (24, 18, 12, 6)) + "<span>now</span>"
    return (f'<div class="deck">{core_svg(v, crit, warn, h)}<div class="dk">{tiles}<div class="card l24"><h3>Services<span>coloured = a problem was open</span></h3><div class="in"><div class="ln24 hd"><span>Service</span><span>Last 24 hours</span><span>Now</span><u>Watched</u><u>30 days</u></div>{rows}<div class="ln24 hd"><span></span><div class="hrs">{hrs}</div></div></div></div></div></div>')


def board(v, wall=False):
    """总览和大屏共用：大数字 → 每个服务一格 → 服务统计表 + 要处理的事"""
    e, h, now = ui.esc, health_of(v), v.now
    items, ren = open_now(v)
    todo_ = sorted(items + [dict(i, n=1) for i in ren], key=lambda i: (("bad", "warn", "due").index(grade(i)), days_left(i) if due(i) else 0))
    crit, sv = [i for i in todo_ if grade(i) == "bad"], services(v)
    warn = len(todo_) - len(crit)
    soon = sum(due(i) for i in todo_)
    look_ = warn - soon
    old = max((now - i["since"] for i in crit if i.get("since")), default=0)
    mail = next((i for i in h.bad if i["title"] == MAIL_DOWN), None)
    tile = lambda t, b, s_, k="", at="": f'<div class="tile {k}"><span>{e(t)}</span><b{at or ("" if b.isdigit() else " class=w")}>{e(b)}</b><small>{e(s_)}</small></div>'       # noqa: E731
    seen = ("checked just now" if now - v.last < 90 else f"last check {ui.ago(now - v.last)} ago") if v.last else "never checked"
    off = time.localtime(now).tm_gmtoff
    tiles = (sla_tile(v) + tile("Critical", str(len(crit)), f"oldest open {blreport.span(old)}" if old >= 60 else ("just opened" if crit else "none open"), "bad" if crit else "")
             + tile("Warnings", str(look_), "to check" if look_ else "none open", "warn" if look_ else "")
             + tile("To renew", str(soon), due_when(todo_) if soon else "nothing in the next days", "warn" if soon else "")
             + '<a class="mon" href="/health">' + tile("Monitoring", "Not running" if h.stale else "Mail failing" if mail else "Problem" if h.bad else "Working",
                    seen if h.stale or not h.bad else "alerts do not reach the mailbox" if mail else h.bad[0]["title"], "bad" if h.bad or h.stale else "") + "</a>"
             + tile(blmon.TZ_LABEL, time.strftime("%H:%M:%S" if wall else "%H:%M", time.localtime(now)), time.strftime("%a %d %b", time.localtime(now)) + ("" if h.stale else f", {seen}"),
                    at=f' id="clock" data-off="{off}"' if wall else ""))
    blocks = "".join(f'<a href="{s["url"]}" class="blk {s["kind"]}"><span>{e(s["name"])}</span><b>{e(s["head"])}</b><small>{e(s["sub"])}</small></a>' for s in sv)
    num = lambda n, k: f'<td class="n {k if n else "z"}">{n}</td>'                  # noqa: E731
    rows = "".join(
        f'<tr><td><a href="{s["url"]}">{e(s["name"])}</a></td><td class="n">{s["total"]}</td>'
        + (f'<td class="n">{s["ok"]}</td>{num(s["warn"], "fw")}{num(s["bad"], "fb")}' if s["seen"] else f'<td class="nr" colspan="3">{e(s["head"])}</td>')
        + f'<td class="n{"" if s["d30"] is not None else " z"}" title="{e((s["d30s"] or s["note"]) if s["d30"] is not None else "no availability figure for this service")}">{pct30(s) if s["d30"] is not None else "n/a"}</td></tr>' for s in sv)
    L = [line(v, i, not wall) for i in todo_]
    top = 200 if wall else 12
    lines = "".join(L[:top]) or f'<div class="in{" none" if v.state and not h.stale else ""}">{"No data yet." if not v.state else "Checks are not running. New problems will not show here." if h.stale else "No open problems."}</div>'
    if len(L) > top:
        lines += (f'<details class="more" data-k="more"><summary>and {len(L) - top} more</summary>{"".join(L[top:])}</details>' if not wall else
                  f'<div class="prob ln muted">and {len(L) - top} more on the Overview page</div>')
    tiles = f'<div class="tiles" data-bad="{len(crit) + bool(h.bad)}">{tiles}</div>'
    if not wall:
        return (verdict_line(v, todo_, h) + safe("The service list", deck, v, tiles, len(crit), warn, h)
                + f'<div class="wg two act">{card("Needs action", lines, tally(todo_), pad=False)}<div class="col">{sla_card(v)}{safe("The address map", overview, v)}</div></div>')
    return (tiles + f'<div class="blks">{blocks}</div>'
            f'<div class="wg two"><div class="col"><div class="card"><h3>Services<span>{sum(s["total"] for s in sv)} watched</span></h3><table class="svc"><tr><th>Service</th><th>Total</th><th>OK</th><th>Warning</th><th>Critical</th><th>30 days</th></tr>{rows}</table></div></div>'
            + card("Needs action", lines, tally(todo_), pad=False) + "</div>")


def home_live(v, sess=None):
    off = [s for s in services(v, True) if s["key"] in hidden(v)]
    links = ", ".join(f'<a href="{s["url"]}">{ui.esc(s["name"])}</a>' for s in off)
    more = f'<p class="muted" style="margin:0 0 12px">Off the overview, still checked: {links}</p>' if off else ""
    import bllab
    return bllab.room_banner(v) + safe("The overview", board, v) + more + safe("Recent changes", changes_card, v)


def home_page(v, sess, flash, nonce):
    return ui.page("Overview · NOC Monitoring", f'{ui._msgs(flash)}<div id="live">{home_live(v)}</div>{setup_line(v)}<p class="muted"><a href="/noc">See what the NOC login sees</a></p>', sess["user"], sess["csrf"], "/", nonce)


def wall_live(v, sess=None):
    mail = any(i["title"] == MAIL_DOWN for i in health_of(v).bad)
    return (f'<div class="verdict bad" role="alert" style="margin:0">{MAIL_DOWN}. Alert mails are not going out.</div>' if mail else "") + safe("The wallboard", board, v, True)


def wall_page(v, sess, flash, nonce):
    return ui.page("Wallboard · NOC Monitoring", f'<div id="live">{wall_live(v)}</div>', sess["user"], sess["csrf"], "/dashboard", nonce)
