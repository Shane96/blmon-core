#!/usr/bin/env python3
"""
blsla.py - 服务水平（SLA）页（v4.6）。数字全部来自 uptime_sla.py，这里只负责显示和三个小动作：
  说明每次故障是谁的原因（只做说明，不改可用率）、维护前试算、把某个月的报告寄出去（交给 blmon-daemon 寄，网页自己不能连外面）。
资料不够时直接写“not enough data”，不给猜的数字。
"""
import datetime
import json
import os
import re
import time
import urllib.parse

import blmon
import blpages

ui = None                # webui 模块，由 webui.py 设置
COLS = (("month", "This month"), ("30d", "30 days"), ("90d", "90 days"))
CSS = """<style>.hero{display:grid;grid-template-columns:minmax(0,1.35fr) repeat(3,minmax(0,1fr));gap:14px;margin-bottom:14px}
.hero>div{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 20px;box-shadow:var(--glow);min-width:0} .hero span{display:block;color:var(--mut);font-size:13px} .hero b{display:block;font-size:28px;line-height:1.25;font-weight:650;margin:2px 0}
.hero .big b{font-size:44px;line-height:1.1} .hero small{color:var(--mut);font-size:13px} .hero .ok b{color:var(--ok)} .hero .bad b{color:var(--bad)} .hero .warn b{color:var(--warn)} .hero .budget{height:8px;border-radius:4px;overflow:hidden} .hero .budget i{height:8px}
.cal{padding:14px 18px 6px;overflow-x:auto;color:var(--mut)} .cal svg{min-width:680px} .key{display:flex;gap:16px;flex-wrap:wrap;padding:0 18px 14px;color:var(--mut);font-size:13px} .key i{display:inline-block;width:11px;height:11px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.inl{display:flex;gap:10px;flex-wrap:wrap;align-items:end} .inl label{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--mut)} .inl select,.inl input{min-width:0;max-width:100%} .inl input{padding:8px 10px;background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:8px;font-size:14px} button.plain{background:none;color:var(--acc);border:1px solid var(--line)}
details.why>summary{padding:0;color:var(--acc);font-size:14px} details.why form{margin-top:10px} .fc-warn{color:var(--warn)} .fc-na{color:var(--mut)} .fc-bad{color:var(--bad)}
@media(max-width:900px){.hero{grid-template-columns:1fr 1fr} .hero .big{grid-column:1/-1}} @media(max-width:640px){.mh,tr.grp td.r{display:none!important} .hero>div:last-child{grid-column:1/-1} .hero{gap:8px} .hero>div{padding:12px 14px} .hero b{font-size:21px} .hero .big b{font-size:38px} .inl label{width:100%} .inl select,.inl input{width:100%}}</style>"""
SHORT = {"ok": "no downtime", "warn": "under 30 min", "bad": "30 min or more", "none": "not measured"}
FILL = {"ok": "var(--ok)", "warn": "var(--warn)", "bad": "var(--bad)", "none": "var(--none)"}


def _rows(u):
    return [(s, x) for s, x in u["rows"] if s.enabled or x["sla"]["90d"]["kind"] != "na"]


def live(u):
    e = ui.esc
    if "err" in u:
        return f'<div class="msg err">{e(u["err"])}</div>'
    sla, mon, rows = u["sla"], u["month"], _rows(u)
    pct, dur, t, fc = sla.pct, sla.dur, mon["total"], mon["fc"]
    m = [(s, x["sla"]["month"]) for s, x in rows if x["sla"]["month"]["kind"] != "na"]
    miss, risk = [s for s, x in m if x["kind"] == "bad"], [s for s, x in m if x["kind"] == "warn"]
    late = [s for s, x in m if fc.get(s.key, {}).get("kind") == "warn"]
    wait = sum(1 for s, x in rows if s.enabled and x["sla"]["month"]["kind"] == "na")
    tail = f" {wait} more {'is' if wait == 1 else 'are'} waiting for data." if wait else ""
    label = mon["p"]["label"].replace(" (to date)", "")
    bad_file = "".join(f'<div class="msg err">{e(n)} cannot be read, figures below are without it. Restore it from the daily backup.</div>' for n in mon.get("broken") or [])
    if bad_file:
        return bad_file + live(dict(u, month=dict(mon, broken=[])))
    if not m:
        import blpages
        few = blpages.few_words([x["sla"]["month"] for s, x in rows if s.enabled])
        why = f"{few} this month, too little to judge the target." if few else "This server cannot open the login pages yet." if any(x.get("unreached") for _, x in rows) else "The first results appear within minutes of the first check."
        return (f'<div class="verdict warn">{"Not enough data yet" if few else "Waiting for data"}. {why}</div>'
                + _table(u, rows, fc))
    if miss:
        kind, verdict = "bad", f"{len(miss)} of {len(m)} services missed the {label} target."
    elif late or risk:
        L = list(dict.fromkeys(late + risk))
        kind, verdict = "warn", f"All targets still met, but {len(L)} of {len(m)} services may miss {label}."
    else:
        kind, verdict = "", f"All {len(m)} services are within their {label} target."
    s, x = max(m, key=lambda z: z[1]["used"])
    who = mon["who"].get("", 0)
    f = fc.get(s.key) or {"kind": "na", "text": "Monitoring paused"}
    hero = (f'<div class="hero"><div class="big {"bad" if miss else "ok"}"><span>Availability, {e(label)}</span><b>{pct(t["avail"])}</b><small>{len(m) - len(miss)} of {len(m)} services within target</small></div>'
            f'<div class="{x["kind"]}"><span>Allowance used, worst service</span><b>{"All used" if x["used"] >= 100 else str(int(x["used"])) + "%"}</b><span class="budget"><i class="{x["kind"]}" style="width:{min(100, x["used"]):.0f}%"></i></span><small>{e(s.name)}, {_left(u, x)}</small></div>'
            f'<div class="{ {"warn": "warn", "bad": "bad"}.get(f["kind"], "")}"><span>Month-end forecast, same service</span><b>{"&ndash;" if f["left"] is None else (dur(f["left"]) + " left" if f["left"] >= 0 else "Target missed")}</b><small>{e(f["text"])}</small></div>'
            f'<div><span>Downtime this month</span><b>{dur(t["down"])}</b><small>{len(t["incs"])} incident{"" if len(t["incs"]) == 1 else "s"}{f", {dur(who)} not explained yet" if who >= 1 else ""}</small></div></div>')
    return (f'<div class="verdict {kind}">{e(verdict)}{tail}</div>{hero}'
            f'<div class="card"><h3>In short<span>{e(mon["p"]["label"])}</span></h3><div class="in"><ul style="margin:0;padding-left:18px">{"".join(f"<li>{e(n)}</li>" for n in mon["notes"][1:] or mon["notes"])}</ul></div></div>'
            + _table(u, rows, fc))


def _left(u, m):
    d = u["sla"].dur
    return f'{d(m["left"])} of {d(m["budget"])} left' if m["left"] >= 0 else f'{d(-m["left"])} over'


def _table(u, rows, fc):
    e, sla = ui.esc, u["sla"]
    out = ""

    def cells(xs, group=False):
        c = ""
        for (k, n), x in zip(COLS, xs):
            bad = not group and x["avail"] is not None and (x["kind"] == "bad" if k == "month" else x["avail"] < x["target"])      # 本月没过完，还没用完额度就不算没达标
            part = x["coverage"] is not None and x["coverage"] < 95 and x["avail"] is not None
            c += (f'<td class="r mono{" miss" if bad else ""}{"" if k == "month" else " mh"}" data-l="{n}" title="{sla.dur(x["down"])} down, {len(x["incs"])} incident(s), {sla.cov(x["coverage"])} measured">{sla.pct(x["avail"])}{"*" if part else ""}</td>')
        return c
    for g in dict.fromkeys(s.group for s, _ in rows):
        xs = [(s, x) for s, x in rows if s.group == g]
        if sum(1 for _, x in xs if x["sla"]["month"]["kind"] != "na"):
            out += f'<tr class="grp"><td>{e(g or "Services")}</td><td></td>{cells([sla.merge([x["sla"][k] for _, x in xs]) for k, _ in COLS], True)}<td></td><td></td><td></td></tr>'
        else:
            out += f'<tr class="grp"><td>{e(g or "Services")}</td><td colspan="7"></td></tr>'
        for s, x in xs:
            m, f = x["sla"]["month"], fc.get(s.key) or {"kind": "na", "text": "Paused"}
            bar = f'<span class="budget"><i class="{m["kind"]}" style="width:{min(100, m["used"]):.0f}%"></i></span>' if m["kind"] != "na" else ""
            st = ui.pill("Waiting for access", "na") if x.get("unreached") else ui.pill(m["status"], m["kind"])
            out += (f'<tr><td><a href="/uptime?s={urllib.parse.quote(s.key)}">{e(s.name)}</a>{"" if s.in_report else "<br><span class=muted>not in report</span>"}</td><td class="r mono mh" data-l="Target">{s.sla:g}%</td>{cells([x["sla"][k] for k, _ in COLS])}'
                    f'<td>{st}</td><td>{_left(u, m) if m["kind"] != "na" else "&ndash;"}{bar}</td><td class="wrap fc-{f["kind"]}">{e(f["text"])}</td></tr>')
    return (f'<div class="card"><h3>Service by service<span>red = below target in that period</span></h3><div class="scroll"><table class="cards"><tr><th>Service</th><th class="r">Target</th>{"".join(f"<th class=r>{n}</th>" for _, n in COLS)}'
            f'<th>This month</th><th>Allowed downtime</th><th>Forecast</th></tr>{out}</table></div><div class="in hint">Allowed downtime is for the whole month. The forecast uses the last 30 days, minimum {sla.NEED_DAYS} measured days. * = less than 95% of the period was measured; the rest counts as neither up nor down.</div></div>')


# =========================================================================== 不随自动刷新的部分
def explain_card(u, sess):
    e, sla = ui.esc, u["sla"]
    a = u["now"] - 90 * 86400
    incs = sorted(((i, s) for s, _ in u["rows"] for i in sla.stats(u["data"].tl[s.key], u["data"].W[s.key], {"a": a, "b": u["now"]}, u["now"], s.sla)["incs"]), key=lambda z: -z[0]["start"])
    if not incs:
        return '<div class="card"><h3>Why it was down<span>last 90 days</span></h3><div class="in muted">No outage recorded.</div></div>'
    guess, rows = sla.why_guess(incs), ""
    todo = sum(1 for i, s in incs if sla.why_key(s.key, i) not in u["data"].why)
    G = []              # 十分钟内一起断、说明也一样的，合成一行，说明一次就好
    for i, s in incs:
        w = u["data"].why.get(sla.why_key(s.key, i))
        same = (w or {}).get("who"), (w or {}).get("note")
        if G and G[-1][1] == same and G[-1][0][0][0]["start"] - i["start"] < 600 and s.key not in {z.key for _, z in G[-1][0]}:
            G[-1][0].append((i, s))
        else:
            G.append(([(i, s)], same))
    for grp, _ in G[:40]:
        i, s = max(grp, key=lambda z: z[0]["down"])
        k = " ".join(sla.why_key(z.key, a) for a, z in grp)
        w, g = u["data"].why.get(sla.why_key(s.key, i)), guess.get(sla.why_key(s.key, i))
        name = s.name if len(grp) == 1 else f"{len(grp)} services: " + ", ".join(sorted(z.name for _, z in grp))
        opt = "".join(f'<option value="{c}"{" selected" if c == ((w or {}).get("who") or (g[0] if g else "")) else ""}>{e(n)}</option>' for c, n in [("", "Choose…")] + list(sla.WHO.items()))
        form = (f'<form method="post" action="/uptime/sla" class="inl"><input type="hidden" name="csrf" value="{e(sess["csrf"])}"><input type="hidden" name="do" value="why"><input type="hidden" name="k" value="{e(k)}">'
                f'<label>Cause<select name="who">{opt}</select></label><label style="flex:1 1 220px">Note<input type="text" name="note" maxlength="160" value="{e((w or {}).get("note", ""))}" placeholder="What happened, ticket number"></label><button>Save</button></form>')
        said = (f'<b>{e(sla.WHO.get(w["who"], w["who"]))}</b>{"<br>" + e(w["note"]) if w.get("note") else ""}<br><span class="muted">{e(w.get("by", ""))}, {ui.when(w["t"])}</span>' if w
                else f'{ui.pill("Not explained yet", "warn")}{f"<br><span class=muted>Probably {e(sla.WHO[g[0]].lower())}: {e(g[1])}</span>" if g else ""}')
        rows += (f'<tr><td class="wrap">{e(name)}</td><td class="mono">{ui.when(min(a["start"] for a, _ in grp))}</td><td>{ui.pill("Ongoing", "bad") if any(a["ongoing"] for a, _ in grp) else e(("up to " if len(grp) > 1 else "") + sla.dur(i["down"]))}</td><td class="wrap">{e(sla.cause_text(i["err"]))}</td>'
                 f'<td class="wrap">{said}<details class="why"><summary>{"Change" if w else "Explain"}</summary>{form}</details></td></tr>')
    return (f'<div class="card" id="why"><h3>Why it was down<span>last 90 days, {todo} of {len(incs)} not explained yet</span></h3><div class="scroll"><table class="cards"><tr><th>Service</th><th>Started</th><th>Lasted</th><th>What was seen</th><th>Cause</th></tr>{rows}</table></div>'
            '<div class="in hint">Cause and note go into the management report. The percentage does not change. Planned work is left out only if recorded under <a href="/uptime/maintenance">Maintenance</a>.</div></div>')


def calc_card(u, q):
    """维护前试算。GET，不保存任何东西"""
    e, sla, now = ui.esc, u["sla"], u["now"]
    on = [s for s, _ in u["rows"] if s.enabled]
    key, raw = q.get("svc", "*"), q.get("min", "")
    try:
        mins = int(raw) if raw else 30
    except ValueError:
        mins = 0
    nxt = datetime.date.fromtimestamp(now).replace(day=28) + datetime.timedelta(days=4)
    months = [("month", "This month"), (f"{nxt:%Y-%m}", f"{nxt:%B}")]
    when = q.get("in", "month")
    res = ""
    if raw:
        pick = [s for s in on if key in ("*", s.key)]
        if not 1 <= mins <= 10080:
            res = '<div class="msg err">Minutes must be a whole number from 1 to 10080.</div>'
        elif not pick or when not in dict(months):
            res = '<div class="msg err">Unknown service or month.</div>'
        else:
            p, L = sla.period(when, now), []
            for s in pick:
                x = sla.stats(u["data"].tl[s.key], u["data"].W[s.key], p, now, s.sla)
                L.append((s, x, sla.whatif(x, mins)))
            no = [z for z in L if not z[2]["fits"]]
            head = (f"{'It' if len(L) == 1 else f'All {len(L)} services'} would stay within target." if not no else
                    f"{no[0][0].name if len(L) == 1 else f'{len(no)} of {len(L)} services'} would miss the target. Record the work under Maintenance before it starts, so that it does not count.")
            tr = "".join(f'<tr><td>{e(s.name)}</td><td class="r" data-l="Left now">{sla.dur(w["now"]) if w["now"] >= 0 else "used up"}</td><td class="r" data-l="Left after">{sla.dur(w["after"]) if w["fits"] else sla.dur(-w["after"]) + " over"}</td>'
                         f'<td class="r mono" data-l="Month at best">{sla.pct(w["avail"])}</td><td>{ui.pill("Enough", "ok") if w["fits"] else ui.pill("Not enough", "bad")}</td></tr>' for s, x, w in sorted(L, key=lambda z: z[2]["after"]))
            res = (f'<div class="in"><b>{sla.dur(mins * 60)} of downtime, if it counted:</b> {e(head)}</div><div class="scroll"><table class="cards"><tr><th>Service</th><th class="r">Left now</th><th class="r">Left after</th><th class="r">Month at best</th><th></th></tr>{tr}</table></div>')
    opt = "".join(f'<option value="{e(k)}"{" selected" if k == key else ""}>{e(n)}</option>' for k, n in [("*", "All services")] + [(s.key, s.name) for s in on])
    mo = "".join(f'<option value="{k}"{" selected" if k == when else ""}>{n}</option>' for k, n in months)
    return (f'<div class="card" id="calc"><h3>Before maintenance: is there enough allowance?<span>nothing is saved</span></h3><div class="in"><form method="get" action="/uptime/sla#calc" class="inl"><label>Service<select name="svc">{opt}</select></label>'
            f'<label>Downtime in minutes<input type="number" name="min" min="1" max="10080" value="{mins or 30}" required></label><label>In<select name="in">{mo}</select></label><button>Work it out</button></form></div>{res}</div>')


def year_card(u, q):
    e, sla, now = ui.esc, u["sla"], u["now"]
    y = datetime.date.fromtimestamp(now).year
    want = int(q["y"]) if re.fullmatch(r"20\d\d", q.get("y", "")) and int(q["y"]) in (y, y - 1) else y
    key = q.get("ys", "") if q.get("ys") in {s.key for s, _ in u["rows"]} else ""
    days_back = (datetime.date.fromtimestamp(now) - datetime.date(want, 1, 1)).days
    data = u["data"] if days_back < 90 else sla.Data(u["cfg"], now, days_back // 31 + 2)
    D = sla.year(data, want, key or None)
    seen, bad = sum(1 for *_, m in D if m), sum(1 for _, dn, *_ in D if dn >= 1)
    opt = "".join(f'<option value="{e(k)}"{" selected" if k == key else ""}>{e(n)}</option>' for k, n in [("", "All services in the report")] + [(s.key, s.name) for s, _ in u["rows"]])
    yrs = "".join(f'<option{" selected" if n == want else ""}>{n}</option>' for n in (y, y - 1))
    head = f"{seen} days measured, {bad} with downtime" if seen else "nothing measured in this year yet"
    if 0 < seen < 30:
        head += ". It fills up day by day"
    if not seen and not key and want == y:
        return '<div class="card" id="year"><h3>The year<span>one square per day</span></h3><div class="in muted">Nothing measured yet. The calendar appears with the first day of data.</div></div>'
    return (f'<div class="card" id="year"><h3>The year {want}<span>{head}</span></h3><div class="in" style="padding-bottom:0"><form method="get" action="/uptime/sla#year" class="inl"><label>Show<select name="ys">{opt}</select></label>'
            f'<label>Year<select name="y">{yrs}</select></label><button>Show</button></form></div>'
            f'<div class="cal">{sla.heat(D, FILL.get)}</div><div class="key">{"".join(f"<span><i style=background:{FILL[k]}></i>{SHORT[k]}</span>" for k in ("ok", "warn", "bad", "none"))}</div></div>')


def drag_card(u):
    e, sla = ui.esc, u["sla"]
    now = u["now"]
    g = sla.drag(u["data"] if len(u["month"]["drag"]["months"]) < 3 else sla.Data(u["cfg"], now, 7), every=True)
    n = len(g["months"])
    if not n:
        return ""
    if not g["rows"]:
        return f'<div class="card"><h3>What costs us the most<span>last 6 months</span></h3><div class="in muted">No downtime in the {n} month{"" if n == 1 else "s"} measured so far.</div></div>'
    top = g["rows"][0]
    often = sum(1 for v in top[1] if v and v >= 1)
    line = (f"Only {n} month measured so far, too early to call it a pattern." if n < 2 else
            f"{top[0]} caused {top[3]:.0f}% of all downtime and was down in {often} of {n} months." + (" That is a pattern worth fixing." if often >= 3 and top[3] >= 40 else ""))

    def cells(L):
        return "".join(f'<td class="r" data-l="{m}">{"&ndash;" if v is None else sla.dur(v)}</td>' for v, m in zip(L, g["months"]))
    tr = "".join(f'<tr><td>{e(a)}</td>{cells(L)}<td class="r" data-l="Total"><b>{sla.dur(dn)}</b></td>'
                 f'<td>{sh:.0f}%<span class="budget"><i style="width:{sh:.0f}%"></i></span></td><td class="r" data-l="Months missed">{miss}</td></tr>' for a, L, dn, sh, miss in g["rows"][:8])
    return (f'<div class="card"><h3>What costs us the most<span>last {n} month{"" if n == 1 else "s"} with data</span></h3><div class="in">{e(line)}</div><div class="scroll"><table class="cards"><tr><th>Service</th>{"".join(f"<th class=r>{m}</th>" for m in g["months"])}'
            f'<th class="r">Total</th><th>Share of downtime</th><th class="r">Months missed</th></tr>{tr}</table></div></div>')


def report_card(u, sess):
    e, sla, now, uc = ui.esc, u["sla"], u["now"], u["cfg"]
    first = min((n[:7] for n in os.listdir(uc.history_dir) if re.fullmatch(r"\d{4}-\d{2}\.jsonl", n)), default="9999-12")
    opts, d = [("month", "This month to date")], datetime.date.fromtimestamp(now).replace(day=1)
    for _ in range(12):
        d = (d - datetime.timedelta(days=1)).replace(day=1)
        if f"{d:%Y-%m}" >= first:
            opts.append((f"{d:%Y-%m}", f"{d:%B %Y}"))
    opts += [("week", "This week to date"), (sla.last_period("week", now)[0], "Last week"), ("90d", "Last 90 days")]
    pick = "".join(f'<option value="{k}">{e(n)}</option>' for k, n in opts)
    auto = f'{"Weekly" if uc.report_period == "week" else "Monthly"} e-mail is {"on" if uc.report_to else "off"} · <a href="/settings/uptime">Change</a>'
    last = ""
    try:
        with open(os.path.join(uc.history_dir, "mail-last.json"), encoding="utf-8") as f:
            r = json.load(f)
        last = f'<div class="in">Last request, {ui.when(r["t"])}: {ui.pill("Sent", "ok") if r["ok"] else ui.pill("Not sent", "bad")} {e(r["text"])}</div>'
    except (OSError, ValueError, KeyError, TypeError):
        pass
    to = '<option value="test">Test address only</option>' + (f'<option value="report">Report recipients ({len(uc.report_to)})</option>' if uc.report_to else "")
    return (f'<div class="card" id="report"><h3>Report for management<span>{auto}</span></h3><div class="in inl"><form method="get" action="/uptime/report" target="_blank" class="inl"><label>Period<select name="p">{pick}</select></label><button>Open, print or save as PDF</button>'
            '<button name="f" value="services" class="plain">Services CSV</button><button name="f" value="incidents" class="plain">Incidents CSV</button></form></div>'
            f'<div class="in"><form method="post" action="/uptime/sla" class="inl"><input type="hidden" name="csrf" value="{e(sess["csrf"])}"><input type="hidden" name="do" value="mail"><label>Period<select name="p">{pick}</select></label><label>Send to<select name="to">{to}</select></label><button>Send by e-mail</button></form></div>{last}'
            '<div class="in hint">Addresses and host names in notes are left out of the report.</div></div>')


def sla_page(u, sess, flash, nonce, q):
    extra = ""
    if "err" not in u:
        S = blpages.safe
        extra = (S("Why it was down", explain_card, u, sess) + S("The year", year_card, u, q) + S("What costs us the most", drag_card, u) + S("The allowance calculator", calc_card, u, q) + S("The report", report_card, u, sess)
                 + '<div class="card"><details><summary>How availability is calculated</summary><dl class="def">' + "".join(f"<dt>{ui.esc(a)}</dt><dd>{ui.esc(b)}</dd>" for a, b in u["sla"].method(u["cfg"])) + "</dl></details></div>")
    body = f'{ui.UPT_CSS}{CSS}{ui._upt_tabs("/uptime/sla")}{ui._msgs(flash)}<div class="tools"><span class="meta" id="refresh"></span></div><div id="live">{live(u)}</div>{extra}'
    return ui.page("Service levels · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/uptime", nonce)


def sla_post(cfg, sess, f):
    u = ui.uptime_data(cfg)
    if "err" in u:
        return "err", u["err"]
    sla, d, now = u["sla"], u["cfg"].history_dir, time.time()
    if f.get("do") == "why":
        K, who = set(f.get("k", "").split()), f.get("who", "")
        if not K or K - {sla.why_key(s.key, i) for s, _ in u["rows"] for i in u["data"].tl[s.key]["incs"]}:
            return "err", "Not saved: that incident no longer exists"
        if who and who not in sla.WHO:
            return "err", "Not saved: unknown cause"
        note = re.sub(r"[^\w .,:;()/#@+\-]", " ", f.get("note") or "").strip()[:160]
        if not who and note:
            return "err", "Not saved: choose a cause"

        def put(x):
            x = dict(x)
            for k in K:
                x.pop(k, None)
                if who:
                    x[k] = {"who": who, "note": note, "by": sess["user"], "t": round(now)}
            return x
        sla.why_update(d, put)
        return "ok", "Saved. The percentage does not change" if who else "Cause removed"
    if f.get("do") == "mail":
        try:
            p = sla.period(f.get("p", ""), now)
        except ValueError:
            return "err", "Not sent: unknown period"
        to = f.get("to")
        if to not in ("test", "report") or (to == "report" and not u["cfg"].report_to):
            return "err", "Not sent: no report recipients are set"
        blmon.request_run(cfg.core, "slamail", f'{to}:{f["p"] if f["p"] != "month" else p["key"]}', sess["user"])
        return "ok", "On its way. The result is shown under Report for management in about a minute"
    return "err", "Unknown action"
