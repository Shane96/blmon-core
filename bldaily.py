# -*- coding: utf-8 -*-
"""每天五点的报告，只寄给管理员。一屏看完：要你做的在最前，每件都讲原因，同一个原因只写一行，讲过的只提名字。
没有事就两三行，但一定寄：没收到就是有问题"""
import re
import time

import blcause
import blcve
import blmgr
import blnoc
import blpath
import blreport as R
import blroot

DAY = 86400
E = R.E
# “安全”那几行 → 问题清单里的类别：清单已经有的不再讲一次
GUARD = {"DNS attack signs": "attack", "Lookalike domains": "look", "DNS records nobody uses": "left", "DNS seen from other countries": "region", "Login pages and certificates": "page"}


def clock(t, now):
    """今天的只写几点，别天的加日期"""
    a, b = time.localtime(t), time.localtime(now)
    hm = time.strftime("%H:%M", a)
    return hm if a[:3] == b[:3] else time.strftime("%d %b ", a).lstrip("0") + hm


def day(d):
    """2026-12-17 → 17 Dec 2026"""
    try:
        return time.strftime("%d %b %Y", time.strptime(str(d)[:10], "%Y-%m-%d")).lstrip("0")
    except ValueError:
        return str(d)


def names(L, top=3):
    """几个一起说：A, B and C；太多就 A, B, C and 4 more"""
    L = list(dict.fromkeys(L))
    if len(L) > top + 1:
        return ", ".join(L[:top]) + f" and {len(L) - top} more"
    return ", ".join(L[:-1]) + " and " + L[-1] if len(L) > 1 else "".join(L)


def cap(s):
    s = " ".join(str(s or "").split())
    return s[:1].upper() + s[1:]


def stop(s, n=0):
    """变成一句完整的话；太长就在字与字之间断开"""
    s = cap(s)
    if n and len(s) > n:
        s = s[:n].rsplit(" ", 1)[0].rstrip(",;:. ") + " ..."
    return s if not s or s[-1] in ".!?" else s + "."


def together(title, name, whos):
    """一句标题讲几台：DNS server A is down → DNS servers A and B are down"""
    if len(whos) < 2 or name not in title:
        return title
    w = names(whos)
    t = title.replace(name, w, 1)
    for a, b in ((" is ", " are "), (" has ", " have "), (" refuses ", " refuse "), (" does not ", " do not ")):
        t = t.replace(w + a, w + b, 1)
    return t.replace("DNS server " + w, "DNS servers " + w, 1)


# =========================================================================== 现在开着的
def still(cfg, state, now, bad_zones=(), skip=()):
    """一个原因一行 → [{title, why, since, bad, who, cat}]。同一台的几个问题合在一起，同一句说明的几台合在一起"""
    blnoc.look(cfg, state)
    L = [dict(i, tag="", n=1) for i in R.open_items(cfg, state, bad_zones, now) + R.login_items(now)]
    ren, rows = [i for i in L if R.is_renewal(i)], {}
    for i in blroot.fold(cfg, state, [i for i in L if not R.is_renewal(i)]):
        if i["who"] in skip and blpath.MARK in i["text"]:                          # 只是我们这边连不到的：已经写在“要你做的”
            continue
        p = blnoc.plain_item(cfg, i)
        text = re.sub(r"^port \d+ certificate", "certificate", i["text"].rstrip(". ")) if i["cat"] in blnoc.SERVERS else i["text"].rstrip(". ")
        r = rows.setdefault((i["who"], p["title"]), {"title": p["title"], "name": p["name"], "who": i["who"], "cat": i["cat"], "why": [], "since": now, "bad": False, "one": bool(i.get("parts")), "impact": p["impact"], "w": 9})
        r["why"] += [text] if text not in r["why"] else []
        r.update(since=min(r["since"], i["since"] or now), bad=r["bad"] or i["level"] == "bad", w=min(r["w"], blnoc.weight(i["cat"], i["text"])))
    g = {}
    for r in rows.values():
        g.setdefault(id(r) if r["one"] else (r["cat"], r["bad"], r["title"].replace(r["name"], "*", 1), tuple(r["why"])), []).append(r)
    out = []
    for L in g.values():
        r = min(L, key=lambda r: r["since"])
        out.append(dict(r, title=together(r["title"], r["name"], [x["name"] for x in L]), why="; ".join(r["why"]), n=len(L), w=min(x["w"] for x in L)))
    out.sort(key=lambda r: (not r["bad"], r["w"], r["since"]))
    if ren:
        gone = [i["who"] for i in ren if "registration expired" in i["text"]]
        out.append({"title": f"Domain{'s' if len(ren) > 1 else ''} to renew: {names([i['who'] for i in ren])}", "why": R.renewal_words(ren), "since": None, "bad": bool(gone), "who": "", "cat": "registration expiry", "n": len(ren), "w": 8})
    return out


# =========================================================================== 好了的
def solved(cfg, q, a, now):
    """这段时间好了的 → ([(标题, 说明)], [误报 (标题, 说明)], 小问题几个)。同一件事几次只写一行"""
    judged = {i: (v, w, t) for i, v, w, t in q("SELECT inc, verdict, why, t FROM judged WHERE t>?", (a - 3 * DAY,))}
    found = {}
    for who, s, fam, c in q("SELECT who, start, fam, found FROM causes WHERE ended IS NOT NULL AND ended>? AND found<>''", (a - 3600,)):
        found.setdefault(who, []).append((s, blcause.cause_name(fam, c)))
    keep = getattr(cfg, "ns_view", None), getattr(cfg, "alive", None)
    cfg.ns_view, cfg.alive = {}, ()                                                # 现在的状态不能拿来讲之前的事
    G, small = {}, 0
    try:
        for i in [R.Incident(*r) for r in q("SELECT id,who,start,end,level,data FROM incidents WHERE end>? AND end<=? AND who<>'monitor' ORDER BY end", (a - DAY, now))] + [i for i in R.login_down(a, now) if i.end]:
            v = judged.get(i.id) or ("", "", 0)
            late = (i.back or i.end) <= a                                          # 上一份报告写成“好了”，之后才查到是误报
            if late and not (v[0] == "wrong" and v[2] > a):
                continue
            if i.level != "bad":
                small += 1
                continue
            s = next((s for s in i.steps if s[1] == "bad"), None) or next((s for s in i.steps if s[1] != "ok"), [0, "", "", ""])
            cat = blnoc.KINDS.get(s[2]) or R.AREAS.get(s[2]) or cap(R.KIND_NAME.get(s[2], s[2]))
            title = blnoc.plain(cfg, i.who.lstrip("@"), cat, s[3], "bad")["title"]
            cause = next((c for t, c in found.get(i.who.lstrip("@"), ()) if abs(t - i.start) < 900), "")
            G.setdefault((title, v[0] == "wrong"), []).append((i.start, i.end, blmgr.reason(v[1]) if v[0] == "wrong" else cause))
    finally:
        cfg.ns_view, cfg.alive = keep
    good, wrong = [], []
    for (title, false), L in sorted(G.items(), key=lambda x: -max(e for _, e, _ in x[1])):
        d, last = sorted(max(60, e - s) for s, e, _ in L), max(L)[0]
        why = next((c for *_, c in reversed(L) if c), "")
        if false:
            wrong.append((f"False alert: {title}" + (f", {len(L)} times" if len(L) > 1 else ""), stop(why) + f" {'Latest' if len(L) > 1 else 'It was'} at {clock(last, now)}."))
            continue
        n = f"{len(L)} times, {R.span(d[0])}" + (f" to {R.span(d[-1])}" if R.span(d[0]) != R.span(d[-1]) else "") + f" each, latest at {clock(last, now)}" if len(L) > 1 else f"{clock(last, now)}, for {R.span(d[0])}"
        good.append((title, stop(n) + (" " + stop("Cause: " + why) if why else "")))
    return good, wrong, small


# =========================================================================== 漏洞
def hole(i, short=False):
    """一个漏洞 → (标题, 说明)。讲得出：是不是有人在用、会怎样、我们中不中、先做什么"""
    c, ver, t = blcve.words(i)
    s, kv = blcve.solution(i["o"], c, ver), i["o"].get("kev") or {}
    head = f"{c['name']} {i['id']}: " + (f"used in attacks since {day(kv['added'])}" if kv.get("added") else "used in attacks now" if kv else f"severity {i['o']['score']:g} of 10" if i["o"].get("score") else "no score yet")
    st = next(w[1] for w in i["who"] if w[0]["name"] == c["name"])
    todo = s["fix"] if st == "yes" else s["steps"][0]
    return head, " ".join(x for x in ("" if short else stop(blcve.brief(i["o"].get("vec"))), stop(t), stop(todo)) if x)


def risk(i, own=None):
    return -blcve.risk(i, own)


# =========================================================================== 整份
def make(cfg, state, q, a, now, name, *, blind=(), L=(), told=None, know=(), notes=(), base="", own=(), guard=(), vul=(), exposed=None, bad_zones=()):
    """→ (标题, 纯文字, HTML, 这次讲过什么)"""
    told = told or {}
    old, seen = set(told.get("ids") or ()), told.get("cve") or {}
    B, T = [], []

    def part(title, rows, more=0, where="/", right="", tight=False):
        """rows = [(标题, 说明[, 链接])]。tight = 不用细看的，标题和说明写成一行"""
        if not rows:
            return
        end, h = f"{more} more on the page" if more > 0 else "", ""
        for r in rows:
            t = f'<a href="{E(r[2])}" style="color:{R.LINK}">{E(r[0])}</a>' if len(r) > 2 and r[2] else E(r[0])
            h += (f'<div style="padding:7px 0;border-bottom:1px solid {R.LINE};{R.fs(14, 400, "#374151", 20)}overflow-wrap:anywhere"><b style="color:{R.INK};font-weight:600">{t}</b>{". " + E(r[1]) if r[1] else ""}</div>' if tight else
                  f'<div style="padding:9px 0;border-bottom:1px solid {R.LINE}"><div style="{R.fs(14, 600, R.INK, 20)}overflow-wrap:anywhere">{t}</div>'
                  + (f'<div style="{R.fs(14, 400, "#374151", 21)}overflow-wrap:anywhere">{E(r[1])}</div>' if r[1] else "") + "</div>")
        if end:
            h += f'<div style="{R.fs(13, 400, R.MUT)}padding-top:8px">' + (f'<a href="{E(base + where)}" style="color:{R.LINK}">{end}</a>' if base else end) + "</div>"
        B.append(R.section(title, h, right))
        T.extend(["", title.upper()] + [x for r in rows for x in [f"- {r[0]}"] + ([f"  {r[1]}"] if r[1] else []) + ([f"  {r[2]}"] if len(r) > 2 and r[2] else [])] + ([end] if end else []))

    # ---- 要你做的：新的写清楚，讲过的只提名字
    todo = [d for d in L if d["level"] != "na"]
    new = [d for d in todo if d["id"] not in old or d["level"] == "bad"]
    fresh = [i for i in vul if seen.get(i["id"]) != mark(i)]
    hot = sorted((i for i in fresh if i["kind"] == "exploited" or i["yes"]), key=lambda i: risk(i, exposed))
    ask = [(0, d["title"], f"{stop(d['why'])} {stop(d['todo'])}", d) for d in new if d["level"] == "bad"]
    ask += [(1, *hole(i), None) for i in hot]
    ask += [(2 if d["id"].startswith("blind:") else 3, d["title"], f"{stop(d['why'])} {stop(d['todo'])}", d) for d in new if d["level"] != "bad"]
    ask.sort(key=lambda x: x[0])
    part("For you", [(t, x) for _, t, x, _ in ask[:5]], len(ask) - 5, "/analysis/learning")
    wait = [d.get("short") or d["title"] for d in L if d not in new and (d["level"] != "na" or d["id"] == "notes")]
    if wait:
        s = f"Told you before, still waiting: {names(wait, 5)}."
        go = f' <a href="{E(base)}/analysis/learning" style="color:{R.LINK}">Open</a>' if base else ""
        B.append(f'<tr><td class="px" style="padding:12px 28px 0"><div style="{R.fs(13, 400, R.MUT, 20)}">{E(s)}{go}</div></td></tr>')
        T += ["", s]

    # ---- 开着的、好了的
    rows = still(cfg, state, now, bad_zones, {d["id"][6:] for d in L if d["id"].startswith("blind:")})
    before, here = set(told.get("open") or ()), {r["cat"] for r in rows}
    rows += [{"title": w, "why": x, "since": None, "bad": lv == "bad"} for w, x, lv in guard if lv in ("bad", "warn") and w in GUARD and R.AREAS.get(GUARD[w]) not in here]
    first, again = [r for r in rows if r["title"] not in before], [r for r in rows if r["title"] in before]
    since = lambda r: f"Since {clock(r['since'], now)}." if r["since"] else ""                                       # noqa: E731
    part("New and still open" if again else "Still open", [(r["title"], " ".join(x for x in (stop(r["why"], 170), since(r)) if x)) for r in first[:7]], len(first) - 7)
    part("Still open from before", [(r["title"], since(r)) for r in again[:8]], len(again) - 8, tight=True)
    good, wrong, small = solved(cfg, q, a, now)
    part("Solved" if good else "False alerts" if wrong else "", good[:5] + wrong[:4], len(good[5:]) + len(wrong[4:]), "/incidents", f"and {R.plural(small, 'small warning')}" if small else "")

    # ---- 漏洞：没有人在用、或还不确定的
    rest = sorted((i for i in fresh if i not in hot), key=lambda i: risk(i, exposed))
    part("New CVE, not used in attacks so far", [hole(i, True) for i in rest[:3]], len(rest) - 3, "/security")

    # ---- 系统自己做的
    did = {}
    for _, w, y, _ in blmgr.done(q, a, now, name, 200):
        did.setdefault(w, []).append(y)
    part("Done by the system", [(w + (f" ({len(y)} times)" if len(y) > 1 else ""), stop(y[0])) for w, y in list(did.items())[:4]], len(did) - 4, "/analysis/learning", tight=True)

    # ---- 看不到、太迟、漏掉、判断错
    off = R.unseen(q, a, now)
    bad = [("Monitoring gap", stop(R.unseen_words(off, lambda t: clock(t, now))))] if off else []
    bad += [("The monitor itself", stop(x)) for x in own]
    bad += [(f"No result: {lab}", stop((f"Since {clock(t, now)}" if t else "Not once so far") + f", {blmgr.words(err)}")) for lab, t, err in blind]
    shut = {d["title"].partition(":")[0] for d in L if d["id"].startswith("blind:")}
    for w, x in blmgr.review(q, a, now, notes, name, R.span):
        k, _, n = w.partition(": ")
        if k not in ("False alert", "Right cause") and not (k == "Cannot see" and n in shut):
            bad.append((w, stop(x)))
    part("Late, missed or not seen", bad[:5], len(bad) - 5, "/health")

    # ---- 网上看到的
    part("Read online", [(x[0], stop(x[1]), x[3] if len(x) > 3 else "") for x in know[:3]], len(know) - 3, "/analysis/learning", tight=True)

    # ---- 可以直接寄给别组的
    for d in [d for *_, d in ask[:5] if d and d.get("paste")][:2]:
        B.append(R.section(f"Ready to send to {d.get('team') or 'the team'}", f'<pre style="margin:8px 0 0;padding:12px;background:#f3f4f6;border-radius:6px;white-space:pre-wrap;word-break:break-word;font:13px/19px Consolas,Menlo,monospace;color:#111827">{E(d["paste"])}</pre>'))
        T += ["", f"READY TO SEND TO {(d.get('team') or 'the team').upper()}", d["paste"]]

    runs, fail, nonet = blmgr.counts(q, a, now)
    gap = sum(y - x for x, y in off)
    say = ", ".join(x for x in (f"{len(ask)} for you" if ask else "", f"{R.plural(len(rows), 'problem')} open" if rows else "", f"{len(good)} solved" if good else "", R.plural(len(wrong), "false alert") if wrong and not good else "",
                                f"not checked for {R.span(gap)}" if gap else "") if x)
    say = say or (f"{len(bad)} late, missed or not seen" if bad else "")
    dead = not runs and now - a > 3600
    if dead:
        say = "No check has run" + (", " + say if say else "")
    first = next((r[0][0] for r in (q("SELECT MIN(day) FROM mgr_runs WHERE day BETWEEN ? AND ?", (x, blmgr.hour_of(now))) for x in (blmgr.hour_of(a), blmgr.day_of(a))) if r and r[0][0]), None)          # 从第一个有数的整点讲起
    since = time.mktime(time.strptime(first, "%Y-%m-%d %H" if " " in first else "%Y-%m-%d")) if first else a
    lead = (f"{runs:,} checks since {'yesterday ' + time.strftime('%H:%M', time.localtime(since)) if 0 < now - since < 1.5 * DAY and clock(since, now) != time.strftime('%H:%M', time.localtime(since)) else clock(since, now)}"
            + (f", {fail:,} did not finish" if fail else ", all finished" if not nonet else "") + (f", {nonet:,} skipped because this server had no internet" if nonet else "") + ".") if runs else "Nothing was checked in this period. Run install.sh status on the server."
    kind = "bad" if dead or own or any(r["bad"] for r in rows) or any(x[0] < 2 for x in ask) else "warn" if rows or ask or bad else "ok"
    say = cap(say) or "All ok"
    foot = "Sent to you only. The time is under Settings, Alerts."
    html = R.shell("Monitoring, daily report", R.when(now), kind, say, lead, "".join(B), foot, say)
    sj = f"[NOC Monitoring] {time.strftime('%d %b', time.localtime(now)).lstrip('0')}: {say if say[0].isdigit() else say[0].lower() + say[1:]}"
    return sj, "\n".join([say + ".", lead] + T + ["", foot]), html, {"ids": [d["id"] for d in L], "open": [r["title"] for r in rows], "cve": dict({k: v for k, v in seen.items() if k in {i["id"] for i in vul}}, **{i["id"]: mark(i) for i in vul})}


def mark(i):
    """判断变了（被拿来攻击、确定中招）就再讲一次"""
    return f"{i['kind']}{'!' if i['yes'] else ''}"
