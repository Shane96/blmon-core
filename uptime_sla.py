#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
uptime_sla.py — 用 uptime_probe.py 的历史计算 SLA，生成管理层报告（可打印 HTML、CSV、每月邮件）。

所有可用率数字（网页、告警快照、报告）都由这里算，只有一种口径：
  - 按时间算，不按次数算。一次检查的结果代表到下一次检查为止的这段时间
  - downtime = 已确认的故障：连续 fail_runs（默认 2）次检查失败，从第一次失败算到第一次恢复
    只失败一次就恢复的，不算 downtime，但报告里会写有几次
  - 没有数据的时段（监控机关机、断网）：两次检查相隔超过 15 分钟，中间算 “no data”，
    既不算 up 也不算 down；报告用 Coverage 写出实际测到多少
  - 计划维护时间（网页上登记）从总时间和 downtime 里都扣掉；事后补登记的会标出来
  - Availability = up / (up + down)；error budget = (100% − 目标) × 这段时间
报告只显示 report_name（没有就用 name），不含 IP / 主机名 / URL。

用法：
  uptime_sla.py --period 2026-12 -o DIR    生成 HTML + 两个 CSV（period: today week month 30d 90d YYYY-MM YYYY-Www）
  uptime_sla.py --auto                     由 systemd 定时调用；到了发送时间就生成上个月（或上周）的报告，report_mail = yes 就发邮件
  uptime_sla.py --test-mail                把本月到现在的报告发给 test_recipient（主题带 [TEST]）
"""
import argparse
import csv
import datetime
import fcntl
import io
import json
import math
import os
import re
import sys
import time
from collections import Counter
from html import escape

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import uptime_probe as up  # noqa: E402

ENOUGH = 50                 # 量到的时间不到这个百分比，不说达标不达标
STEP, MAX_GAP = 300, 900        # 正常间隔；两次检查相隔超过 MAX_GAP 秒 = 中间没有数据
CAUSE = {"dns": "Service address could not be looked up", "connect-timeout": "Server did not respond",
         "no-route": "Server could not be reached", "connect-refused": "Server refused connections",
         "tls": "Secure connection failed", "cert-invalid": "Security certificate not accepted",
         "no-response": "Page did not load", "bad-response": "Page did not load", "network": "Page did not load",
         "content": "Login page not shown"}
ROLL = {"30d": 30, "90d": 90}


def cause_text(err):
    if err and err.startswith("http-"):
        return ("Server error" if err[5:].startswith("5") else "Login page not available") + f" (HTTP {err[5:]})"
    return CAUSE.get(err or "", "Unavailable")


def esc(s):
    return escape(str(s), quote=True)


def pct(v, nd=3):
    """只舍不入：99.8999% 不能显示成 99.9%"""
    if v is None:
        return "–"
    f = math.floor(v * 10 ** nd + 1e-6) / 10 ** nd
    return "100%" if f >= 100 else f"{f:.{nd}f}%"


def cov(v):
    """Coverage：99.95% 以上写 100%，其余取整但不进到 100"""
    return "–" if v is None else ("100%" if v >= 99.95 else f"{min(99, round(v))}%")


def tgt(v):
    return f"{v:g}%"


def dur(sec):
    m = int(round(sec / 60))
    if m < 1:
        return "0 min" if sec < 1 else "< 1 min"
    h, m = divmod(m, 60)
    if h >= 48:
        return f"{h // 24} d {h % 24} h"
    return f"{h} h {m} min" if h and m else (f"{h} h" if h else f"{m} min")


def down_words(x):
    """停了多久；一次都没有量到就不能写 0 min"""
    return dur(x["down"]) if x["up"] + x["down"] else "–"


def dt(t, f="%d %b %Y, %H:%M"):
    return time.strftime(f, time.localtime(t))


# --------------------------------------------------------------------------- 历史 → 时间线
_FILES = {}         # 路径 -> [读到哪里, {svc: runs}]：历史只会往后追加，每次只读新增的部分


def _file_runs(path, pos=0, out=None, t0=0):
    """→ [读到哪里, runs]。把一个月的历史压成 runs：[第一次, 最后一次, 次数, 是否 down, 原因计数]，状态变化或中间断档就开新的一段"""
    out = {} if out is None else out
    with open(path, "rb") as f:
        f.seek(pos)
        data = f.read()
        data = data[:data.rfind(b"\n") + 1]        # 最后一行可能还没写完，下次再读
        for ln in data.splitlines():
            try:
                r = json.loads(ln)
                k, t, down = r["svc"], r["t"], r["st"] == "down"
            except (ValueError, KeyError, TypeError):
                continue
            if "kind" in r or t < t0:
                continue
            L = out.setdefault(k, [])
            x = L[-1] if L else None
            if x and t < x[1]:
                continue
            if x and x[3] == down and t - x[1] <= MAX_GAP:
                x[1], x[2] = t, x[2] + 1
            else:
                x = [t, t, 1, down, Counter()]
                L.append(x)
            if down:
                x[4][r.get("err") or ""] += 1
    return [pos + len(data), out]


def load(d, t_from, now, t0=0):
    """{svc: {"segs": [(a, b, down)], "incs": […], "singles": [t]}}"""
    names = sorted(n for n in (os.listdir(d) if os.path.isdir(d) else []) if re.fullmatch(r"\d{4}-\d{2}\.jsonl", n))
    first = dt(t_from, "%Y-%m")
    runs = {}
    for n in names:
        if n[:7] < first:
            continue
        p = os.path.join(d, n)
        size = os.stat(p).st_size
        c = _FILES.get((p, t0))
        if not c or size < c[0]:
            c = _FILES[(p, t0)] = _file_runs(p, t0=t0)
        elif size > c[0]:
            c = _FILES[(p, t0)] = _file_runs(p, *c, t0=t0)
        for k, L in c[1].items():
            runs.setdefault(k, []).extend(x for x in L if x[0] <= now)
    return runs


NO_WAY = ("dns", "timeout", "connect", "refused", "unreach", "tls", "network")       # 连都连不上的原因；页面自己回错误的不算


def before_first(runs, t_from, t0, whole, was=()):
    """每个页面最前面、从来没打开过之前的失败：多半是网络还没放行，等于没有量到，不算停机。
    只看得到完整历史才能这样判断；以前打开过（was）、后来坏的，照样算停机 → {svc: 第一次打开的时间}"""
    out = {}
    if not whole:
        return out
    for k, L in runs.items():
        n = next((i for i, x in enumerate(L) if not x[3]), len(L))              # 从来没打开过的：全部都不算
        if n and k not in was and all(e.startswith(NO_WAY) for x in L[:n] for e in x[4]):
            if n < len(L):
                out[k] = L[n][0]
            runs[k] = L[n:]
    return out


def on_off(L, fail_runs):
    """单次失败平时不算停机。但是 10 次检查里坏了 4 次以上，就算每次只坏一下也是真的坏 → 要算进去的那几段（编号）"""
    out = set()
    for i, x in enumerate(L):
        if not x[3] or x[2] >= fail_runs:
            continue
        seen, bad, mine, k = 0, 0, [], i
        while k < len(L) and seen < 10 and (k == i or L[k][0] - L[k - 1][1] <= MAX_GAP):
            n = min(L[k][2], 10 - seen)
            seen += n
            if L[k][3]:
                bad += n
                mine.append(k)
            k += 1
        if bad >= 4:
            out.update(k for k in mine if L[k][2] < fail_runs)
    return out


def timeline(L, fail_runs, now):
    segs, incs, singles, i = [], [], [], 0
    ends, part, last = [], on_off(L, fail_runs), None        # last = 还没结束的“时好时坏”那一次：[故障, 最后坏的那段编号]
    for a, b in zip(L, L[1:] + [None]):         # 每段的结果管到下一次检查；后面断档就只管一个间隔
        ends.append(b[0] if b and b[0] - a[1] <= MAX_GAP else min(now, a[1] + STEP))
    while i < len(L):
        if not L[i][3]:
            segs.append((L[i][0], ends[i], False))
            i += 1
            continue
        j = i
        while j < len(L) and L[j][3]:           # 断档前后都是 down = 同一次故障，断档本身不计时
            j += 1
        grp, down = L[i:j], sum(x[2] for x in L[i:j]) >= fail_runs or i in part
        parts = [(L[k][0], ends[k]) for k in range(i, j)]
        segs += [(a, b, down) for a, b in parts]
        near = last and sum(L[k][2] for k in range(last[1] + 1, i)) < 10 and all(L[k][0] - L[k - 1][1] <= MAX_GAP for k in range(last[1] + 1, i + 1))
        if down and (near or i in part):            # 同一段不稳定的时间算一次故障，只有打不开的那几段算停机时间
            if near:
                inc = last[0]
                inc["parts"] += parts
                inc["end"], inc["seen"] = ends[j - 1], True
                inc["errs"].update(sum((x[4] for x in grp), Counter()))
                inc["err"] = inc["errs"].most_common(1)[0][0]
            else:
                errs = sum((x[4] for x in grp), Counter())
                inc = {"start": grp[0][0], "end": ends[j - 1], "err": errs.most_common(1)[0][0], "parts": parts, "seen": True, "ongoing": False, "over": True, "errs": errs, "part": True}
                incs.append(inc)
            last = [inc, j - 1]
        elif down:
            nxt = L[j] if j < len(L) else None
            seen = nxt is not None and nxt[0] - grp[-1][1] <= MAX_GAP
            err = sum((x[4] for x in grp), Counter()).most_common(1)[0][0]
            incs.append({"start": grp[0][0], "end": ends[j - 1], "err": err, "parts": parts, "seen": seen,
                         "over": nxt is not None, "ongoing": nxt is None and now - grp[-1][1] <= MAX_GAP})
        else:
            singles.append(L[i][0])
        i = j
    if last:                                        # 最近 10 次里还坏超过一次：还没好
        seen = bad = 0
        for x in reversed(L):
            n = min(x[2], 10 - seen)
            seen, bad = seen + n, bad + (n if x[3] else 0)
            if seen >= 10:
                break
        last[0]["over"] = not (incs[-1] is last[0] and bad >= 2)
        last[0]["ongoing"] = not last[0]["over"] and now - L[-1][1] <= MAX_GAP
    return {"segs": segs, "incs": incs, "singles": singles, "last": L[-1][1] if L else 0}      # over = 之后看到它好了；检查停了的时候，没好也不会是 ongoing


# --------------------------------------------------------------------------- 计划维护
def _load_json(p, empty):
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        return d if type(d) is type(empty) else empty
    except (OSError, ValueError):           # 读不出来当作没有，页面照常；broken() 会说出来
        return empty


def broken(d):
    """有哪些人手记录的文件读不出来（页面和报告要明说，不能当作没有记录）"""
    out = []
    for p, t, n in ((maint_path(d), list, "Maintenance records"), (why_path(d), dict, "Notes on the cause")):
        try:
            with open(p, encoding="utf-8") as f:
                if not isinstance(json.load(f), t):
                    out.append(n)
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            out.append(n)
    return out


def _keep_bad(p, empty):
    """文件坏了又要写新的：先把坏的改名留着，不直接盖掉"""
    try:
        with open(p, encoding="utf-8") as f:
            if type(json.load(f)) is type(empty):
                return
    except FileNotFoundError:
        return
    except ValueError:
        pass
    os.replace(p, f"{p}.bad-{int(time.time())}")


def _update_json(p, fn, empty):
    os.makedirs(os.path.dirname(p), mode=0o750, exist_ok=True)
    with open(p + ".lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        _keep_bad(p, empty)
        items = fn(_load_json(p, empty))
        with open(p + ".tmp", "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=1)
        os.replace(p + ".tmp", p)


def maint_path(d):
    return os.path.join(d, "maintenance.json")


def maint_load(d):
    """全部记录（含已取消的）。文件坏了要报错，不能悄悄当成没有维护"""
    return _load_json(maint_path(d), [])


def maint_update(d, fn):
    _update_json(maint_path(d), fn, [])


# --------------------------------------------------------------------------- 每次故障是谁的原因（网页上填，只做说明，不改可用率）
WHO = {"ours": "Our side", "network": "Network", "vendor": "Vendor", "planned": "Planned work"}


def why_path(d):
    return os.path.join(d, "reasons.json")


def why_key(svc, inc):
    return f'{svc}|{round(inc["start"])}'


def why_load(d):
    return _load_json(why_path(d), {})


def why_update(d, fn):
    _update_json(why_path(d), fn, {})


def clean(t):
    """报告给管理层看：人手写的说明里如果有 IP 地址或主机名，换掉"""
    t = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?\b", "[address]", str(t or ""))
    return re.sub(r"(?i)\b[a-z0-9\-]+(\.[a-z0-9\-]+)+\.?[a-z]*\b", lambda m: "[host]" if re.search(r"(?i)\.[a-z]{2,}$", m.group()) else m.group(), t)


def why_guess(incs):
    """[(故障, 服务)] → {键: (谁, 依据)}。只有一条规则：三个以上服务在 10 分钟里一起断，多半是共同的一段（网络）"""
    out, S = {}, sorted((i["start"], s.key) for i, s in incs)
    for i, s in incs:
        n = len({k for t, k in S if abs(t - i["start"]) < 600})
        if n >= 3:
            out[why_key(s.key, i)] = ("network", f"{n} services went down within 10 minutes of each other")
    return out


def windows(items, key):
    """某个服务的维护时段，重叠的合并"""
    out = []
    for a, b in sorted((m["start"], m["end"]) for m in items if not m.get("removed") and m["svc"] in ("*", key)):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def in_maint(items, key, t):
    return any(a <= t < b for a, b in windows(items, key))


def overlap(a, b, W):
    return sum(max(0, min(b, y) - max(a, x)) for x, y in W)


def clip(a, b, lo, hi, W):
    """[a,b) 落在 [lo,hi) 里、扣掉维护时段后的秒数"""
    a, b = max(a, lo), min(b, hi)
    return 0 if b <= a else b - a - overlap(a, b, W)


# --------------------------------------------------------------------------- 时段 / 统计
def midnight(d):
    return time.mktime(d.timetuple())


def month_range(y, m):
    a = datetime.date(y, m, 1)
    return midnight(a), midnight((a + datetime.timedelta(days=32)).replace(day=1))


def period(key, now):
    """→ {"key", "label", "a", "b"}；b 可以在将来（本周 / 本月还没过完）。不认识的 key 抛 ValueError"""
    today = datetime.date.fromtimestamp(now)
    if key == "today":
        return {"key": key, "label": f"Today, {today:%d %b %Y}", "a": midnight(today), "b": midnight(today + datetime.timedelta(days=1))}
    if key == "week":
        mon = today - datetime.timedelta(days=today.weekday())
        return {"key": key, "label": f"This week, from {mon:%d %b %Y}", "a": midnight(mon), "b": midnight(mon + datetime.timedelta(days=7))}
    if key in ROLL:
        return {"key": key, "label": f"Last {ROLL[key]} days", "a": now - ROLL[key] * 86400, "b": now}
    if key == "month":
        key = f"{today:%Y-%m}"
    m = re.fullmatch(r"(20\d\d)-W([0-5]\d)", key)
    if m:
        mon = datetime.datetime.strptime(f"{m.group(1)}-W{m.group(2)}-1", "%G-W%V-%u").date()
        end = mon + datetime.timedelta(days=7)
        return {"key": key, "label": f"Week {int(m.group(2))}, {mon:%d %b} to {end - datetime.timedelta(days=1):%d %b %Y}", "a": midnight(mon), "b": midnight(end)}
    m = re.fullmatch(r"(20\d\d)-(0[1-9]|1[0-2])", key)
    if not m:
        raise ValueError("period must be today, week, month, 30d, 90d, YYYY-MM or YYYY-Www")
    a, b = month_range(int(m.group(1)), int(m.group(2)))
    return {"key": key, "label": dt(a, "%B %Y") + (" (to date)" if b > now else ""), "a": a, "b": b}


def finish(x, target, closed):
    """up / down / 维护 / 没数据 秒数 → 可用率、预算、状态"""
    n = x["up"] + x["down"]
    x["avail"] = 100.0 * x["up"] / n if n else None
    x["coverage"] = min(100.0, 100.0 * n / x["elapsed"]) if x["elapsed"] > 0 else None
    done = [i["down"] for i in x["incs"] if not i["ongoing"]]
    x["mttr"] = sum(done) / len(done) if done else None
    x["longest"] = max((i["down"] for i in x["incs"]), default=None)
    if target is None:
        return x
    x["target"] = target
    x["budget"] = (100 - target) / 100 * (n + x["future"])
    x["left"] = x["budget"] - x["down"]
    x["used"] = 100.0 * x["down"] / x["budget"] if x["budget"] else (100.0 if x["down"] else 0.0)
    if not n:
        x["status"], x["kind"] = "No data", "na"
    elif x["down"] > x["budget"] + 0.5:
        x["status"], x["kind"] = "Breached", "bad"
    elif (x["coverage"] or 0) < ENOUGH:                 # 量到的太少：没有停机也不能说达标
        x["status"], x["kind"] = "Not enough data", "na"
    elif closed:
        x["status"], x["kind"] = "Met", "ok"
    elif x["used"] >= 75:
        x["status"], x["kind"] = "At risk", "warn"
    else:
        x["status"], x["kind"] = "On track", "ok"
    return x


def stats(tl, W, p, now, target):
    a, b = p["a"], p["b"]
    e = min(b, now)
    x = {"up": 0, "down": 0, "incs": [], "maint": overlap(a, e, W), "future": 0,
         "singles": sum(1 for t in tl["singles"] if a <= t < e and not overlap(t, t + 1, W))}
    x["elapsed"] = max(0, e - a - x["maint"])
    if b > e:
        x["future"] = b - e - overlap(e, b, W)
    for s, f, down in tl["segs"]:
        if f > a and s < e:
            x["down" if down else "up"] += clip(s, f, a, e, W)
    for i in tl["incs"]:
        if i["end"] > a and i["start"] < e:
            d = sum(clip(s, f, a, e, W) for s, f in i["parts"])
            if d > 0:           # 完全在维护时段里的不算故障
                x["incs"].append(dict(i, down=d))
    return finish(x, target, b <= now)


def merge(xs):
    """几个服务合计（按时间加权）"""
    t = {k: sum(x[k] for x in xs) for k in ("up", "down", "maint", "future", "elapsed", "singles")}
    t["incs"] = [i for x in xs for i in x["incs"]]
    return finish(t, None, True)


def daily(tl, W, p, now):
    """每天 [(日期, down 秒, 测到的秒)]"""
    out, d = [], datetime.date.fromtimestamp(p["a"])
    e = min(p["b"], now)
    while midnight(d) < p["b"] - 1:
        a, b = max(midnight(d), p["a"]), min(midnight(d + datetime.timedelta(days=1)), e)
        dn = n = 0
        for s, f, down in tl["segs"]:
            if f > a and s < b:
                c = clip(s, f, a, b, W)
                n += c
                dn += c if down else 0
        out.append((d, dn, n))
        d += datetime.timedelta(days=1)
    return out


# --------------------------------------------------------------------------- 预测 / 试算 / 全年 / 最常拖累的
NEED_DAYS = 7           # 少于 7 天的测量不做预测


def forecast(tl, W, target, now, t0=0):
    """照最近 30 天的速度，这个月底还剩多少。→ {"kind", "text", "left"（秒或 None）}
    资料不到 7 天、或只断过一次，都不给数字：一次故障推不出速度"""
    m = stats(tl, W, period("month", now), now, target)
    if m["kind"] == "na":
        return {"kind": "na", "text": "Not enough data yet" if m["up"] + m["down"] else "No data yet", "left": None}
    if m["kind"] == "bad":
        return {"kind": "bad", "text": "Already missed", "left": m["left"]}
    x = stats(tl, W, {"a": now - 30 * 86400, "b": now}, now, target)
    seen = x["up"] + x["down"]
    if seen < NEED_DAYS * 86400:
        return {"kind": "na", "text": f"Not enough data yet ({int(seen // 86400)} of {NEED_DAYS} days)", "left": None}
    if len(x["incs"]) == 1:
        return {"kind": "na", "text": "Only one incident in 30 days, too few to project", "left": None}
    left = m["left"] - x["down"] / seen * m["future"]
    if left < 0:
        rate = x["down"] / seen
        days = m["left"] / rate / 86400
        return {"kind": "warn", "left": left, "text": f"At this rate the target is missed around {dt(now + days * 86400, '%d %b')}"}
    return {"kind": "ok", "left": left, "text": f"At this rate {dur(left)} left at month end"}


def whatif(x, minutes):
    """x = 某个服务某个月的统计；再停 minutes 分钟会怎样"""
    after = x["budget"] - x["down"] - minutes * 60
    return {"now": x["left"], "after": after, "fits": after >= 0,
            "avail": 100.0 * (1 - (x["down"] + minutes * 60) / max(1, x["up"] + x["down"] + x["future"]))}


def year(data, y, key=None):
    """一年每天一格 → [(日期, 最久的一个服务停了几秒, 停过的服务名, 测到没有)]。key = 只看一个服务"""
    p = {"a": midnight(datetime.date(y, 1, 1)), "b": midnight(datetime.date(y + 1, 1, 1))}
    S = [s for s in data.cfg.all_services if (s.key == key if key else s.in_report)]
    D = [(rname(s), daily(data.tl[s.key], data.W[s.key], p, data.now)) for s in S]
    out, d, i = [], datetime.date(y, 1, 1), 0
    while d.year == y:
        day = [(n, L[i][1], L[i][2]) for n, L in D if i < len(L)]
        out.append((d, max((dn for _, dn, _ in day), default=0), [n for n, dn, _ in day if dn >= 1], any(m for *_, m in day)))
        d, i = d + datetime.timedelta(days=1), i + 1
    return out


def drag(data, n=6, every=False):
    """最近 n 个月谁停得最久 → {"months": [标签], "rows": [(服务名, [每月停机秒或 None], 合计, 占比 %, 几个月没达标)]}，只列停过的"""
    today, ps = datetime.date.fromtimestamp(data.now), []
    y, m = today.year, today.month
    for _ in range(n):
        ps.append(period(f"{y}-{m:02d}", data.now))
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    ps = [p for p in reversed(ps) if p["b"] > data.t_from]
    T = {s.key: [data.stat(s, p) for p in ps] for s in data.cfg.all_services if every or s.in_report}
    use = [i for i in range(len(ps)) if any(L[i]["kind"] != "na" for L in T.values())]
    total = sum(L[i]["down"] for L in T.values() for i in use)
    rows = []
    for s in data.cfg.all_services:
        L = [T[s.key][i] for i in use] if s.key in T else []
        dn = sum(x["down"] for x in L)
        if dn >= 1:
            rows.append((rname(s), [x["down"] if x["kind"] != "na" else None for x in L], dn, 100 * dn / total, sum(x["kind"] == "bad" for x in L)))
    rows.sort(key=lambda z: -z[2])
    return {"months": [dt(ps[i]["a"], "%b %Y") for i in use], "rows": rows}


class Data:
    """读一次历史，多个时段共用"""

    def __init__(self, cfg, now=None, months=0):
        self.cfg, self.now = cfg, now or time.time()
        self.maint, self.broken = maint_load(cfg.history_dir), broken(cfg.history_dir)
        try:
            self.why = why_load(cfg.history_dir)
        except (OSError, ValueError):       # 说明文件坏了不影响数字
            self.why = {}
        self.t_from = self.now - max(91, months * 31) * 86400
        runs = load(cfg.history_dir, self.t_from, self.now, cfg.count_from)     # count_from 之前的记录不算
        try:                    # 读到的是不是从最早的那个月开始
            whole = min(n[:7] for n in os.listdir(cfg.history_dir) if re.fullmatch(r"\d{4}-\d{2}\.jsonl", n)) >= dt(self.t_from, "%Y-%m")
        except (OSError, ValueError):
            whole = False
        t0, was = cfg.count_from, ()
        if whole and t0:            # 开始计算的前一天还打得开的，后来的失败就是真的停机
            was = {k for k, L in load(cfg.history_dir, self.t_from, t0).items() if any(not x[3] and x[1] > t0 - 86400 for x in L)}
        self.opened = before_first(runs, self.t_from, t0, whole, was)
        self.unreached = {}
        try:
            with open(os.path.join(cfg.history_dir, "state.json"), encoding="utf-8") as f:
                self.unreached = json.load(f).get("unreached") or {}
        except (OSError, ValueError, AttributeError):
            pass
        self.tl = {s.key: timeline(runs.get(s.key, []), cfg.fail_runs, self.now) for s in cfg.all_services}
        self.W = {s.key: windows(self.maint, s.key) for s in cfg.all_services}

    def stat(self, s, p):
        return stats(self.tl[s.key], self.W[s.key], p, self.now, s.sla)

    def services(self, p, every=True):
        """every=False 只要 in_report 的。报告里的服务：在监控的，加上暂停了但这段时间里有数据的（不能靠暂停把不好看的藏起来）"""
        out = [(s, self.stat(s, p)) for s in self.cfg.all_services]
        return [(s, x) for s, x in out if (s.enabled or x["up"] + x["down"]) and (every or s.in_report)]


def months_for(key, now):
    """算这个时段（加上前 5 个月的对比）要读多少个月的历史"""
    a = period(key, now)["a"]
    return int((now - a) // (30 * 86400)) + 7


def recent(d, since):
    """最近一天左右的原始记录（每次响应时间等）。只读文件尾部"""
    out = []
    for n in sorted(n for n in (os.listdir(d) if os.path.isdir(d) else []) if re.fullmatch(r"\d{4}-\d{2}\.jsonl", n))[-2:]:
        with open(os.path.join(d, n), "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 4 * 1024 * 1024))
            for ln in f.read().split(b"\n"):
                try:
                    x = json.loads(ln)
                    if x["t"] >= since and "kind" not in x:
                        out.append(x)
                except (ValueError, KeyError, TypeError):
                    continue
    return out


def rname(s):
    return s.report_name or s.name


def build(data, key, every=False):
    """every=True：包括不进管理层报告的服务（网页用）"""
    now, p = data.now, period(key, data.now)
    rows = data.services(p, every)
    r = {"p": p, "now": now, "rows": rows, "cfg": data.cfg, "total": merge([x for _, x in rows]), "groups": []}
    for g in dict.fromkeys(s.group for s, _ in rows):
        xs = [x for s, x in rows if s.group == g]
        r["groups"].append((g or "Services", merge(xs), xs))
    r["days"] = {s.key: daily(data.tl[s.key], data.W[s.key], p, now) for s, _ in rows}
    r["incs"] = sorted(((i, s) for s, x in rows for i in x["incs"]), key=lambda z: -z[0]["start"])
    r["why"], r["guess"], r["drag"] = data.why, why_guess(r["incs"]), drag(data, every=every)
    r["who"] = Counter()                        # 停机时间按原因分
    for i, s in r["incs"]:
        r["who"][(data.why.get(why_key(s.key, i)) or {}).get("who", "")] += i["down"]
    r["fc"] = {s.key: forecast(data.tl[s.key], data.W[s.key], s.sla, now) for s, _ in rows if s.enabled} if p["a"] <= now < p["b"] and p["key"] == dt(now, "%Y-%m") else {}
    r["year"] = (int(p["key"][:4]), year(data, int(p["key"][:4]))) if re.fullmatch(r"\d{4}-\d{2}", p["key"]) and data.t_from <= midnight(datetime.date(int(p["key"][:4]), 1, 1)) else None
    names = {s.key: rname(s) for s in data.cfg.all_services}
    r["maint"] = [dict(m, name="All services" if m["svc"] == "*" else names.get(m["svc"], m["svc"])) for m in sorted(data.maint, key=lambda m: m["start"])
                  if not m.get("removed") and m["end"] > p["a"] and m["start"] < p["b"]]
    r["trend"] = []
    if re.fullmatch(r"\d{4}-\d{2}", p["key"]):
        y, m = map(int, p["key"].split("-"))
        for _ in range(6):
            q = period(f"{y}-{m:02d}", now)
            if q["a"] < data.t_from:
                break
            xs = data.services(q, every)
            t = merge([x for _, x in xs])
            if t["up"] + t["down"]:
                r["trend"].append((q, t, sum(1 for _, x in xs if x["kind"] == "bad"), sum(1 for _, x in xs if x["kind"] != "na")))
            y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    r["notes"] = notes(r) + [f"{n} could not be read when this report was made, so they are not taken into account." for n in data.broken]
    r["broken"] = data.broken
    left = [rname(s) for s in data.cfg.services if s.key in data.unreached and (every or s.in_report)]
    if left:
        r["notes"].append(f"{len(left)} {'service is' if len(left) == 1 else 'services are'} not available, because the port is not open for the monitoring server yet: {_join(left)}.")
    late = [f"{rname(s)} from {dt(data.opened[s.key])}" for s in data.cfg.services if p["a"] < data.opened.get(s.key, 0) < p["b"] and (every or s.in_report)]
    if late:
        r["notes"].append(f"Measured only since the monitoring server could open the page: {_join(late)}. The time before is not counted as up or down.")
    if data.cfg.count_from > p["a"]:
        r["notes"].append(f"Measured from {dt(data.cfg.count_from)}. Earlier records are not counted.")
    return r


def _join(L):
    return L[0] if len(L) == 1 else ", ".join(L[:-1]) + " and " + L[-1]


def notes(r):
    """自动结论：只说数据能直接支持的事"""
    rows, t, out = r["rows"], r["total"], []
    live = [(s, x) for s, x in rows if x["kind"] != "na"]
    if not live:
        x = max((x for _, x in rows), key=lambda x: x["up"] + x["down"], default=None)
        return [f"Measured for {dur(x['up'] + x['down'])} of {dur(x['elapsed'])} in this period, too little to judge the targets." if x and x["up"] + x["down"] else "No measurements in this period yet."]
    closed = r["p"]["b"] <= r["now"]
    bad = [(s, x) for s, x in live if x["kind"] == "bad"]
    risk = [(s, x) for s, x in live if x["kind"] == "warn"]
    if bad:
        bad.sort(key=lambda z: -z[1]["down"])
        L = [f"{rname(s)} ({pct(x['avail'])} against {tgt(x['target'])})" for s, x in bad[:3]]
        out.append(f"{len(bad)} of {len(live)} services {'missed' if closed else 'have missed'} the target: {_join(L)}" + (f", and {len(bad) - 3} more." if len(bad) > 3 else "."))
    else:
        out.append(f"All {len(live)} services {'met' if closed else 'are within'} their target.")
    if risk:
        out.append(f"Close to the limit: {_join([rname(s) + ' (' + dur(x['left']) + ' of allowance left)' for s, x in risk[:3]])}.")
    late = [s for s, _ in live if r["fc"].get(s.key, {}).get("kind") == "warn"]
    if late:
        out.append(f"Will miss the target at the current rate: {_join([rname(s) for s in late[:3]])}" + (f", and {len(late) - 3} more." if len(late) > 3 else "."))
    if t["down"] and r["who"].get("", 0) < t["down"]:
        known = [(k, v) for k, v in r["who"].most_common() if k]
        out.append("Downtime by cause: " + ", ".join(f"{WHO.get(k, k)} {dur(v)}" for k, v in known) + (f", not explained yet {dur(r['who'][''])}" if r["who"].get("") else "") + ".")
    if t["down"]:
        s, x = max(live, key=lambda z: z[1]["down"])
        share = 100 * x["down"] / t["down"]
        if len([1 for _, y in live if y["down"]]) > 1:
            out.append(f"{rname(s)} accounts for {share:.0f}% of all downtime ({dur(x['down'])} of {dur(t['down'])}).")
        why = Counter()
        for i in t["incs"]:
            why[cause_text(i["err"])] += i["down"]
        c, sec = why.most_common(1)[0]
        if len(t["incs"]) > 1:
            out.append(f"Main reason by time: {c[0].lower() + c[1:]} ({100 * sec / t['down']:.0f}% of downtime).")
        # 同一时间多个服务一起断 = 很可能是同一个原因
        inc = sorted((i["start"], s.key) for i, s in r["incs"])
        best = max((len({k for u, k in inc if a <= u < a + 600}) for a, _ in inc), default=0)
        if best >= 3:
            out.append(f"Up to {best} services went down within the same 10 minutes, which points to one shared cause such as the network path.")
    if len(r["trend"]) > 1:
        (q, a, *_), (q2, b, *_) = r["trend"][0], r["trend"][1]
        diff = a["avail"] - b["avail"]
        word = "about the same as" if abs(diff) < 0.005 else ("higher than" if diff > 0 else "lower than")
        out.append(f"Overall availability is {word} {dt(q2['a'], '%B')} ({pct(a['avail'])} now, {pct(b['avail'])} then).")
    if t["coverage"] is not None and t["coverage"] < 95:
        out.append(f"Only {cov(t['coverage'])} of the period was measured. The rest is not counted as up or down.")
    return out


def method(cfg):
    n = cfg.fail_runs
    out = sum(1 for s in cfg.all_services if s.enabled and not s.in_report)
    return [
        ("What is checked", f"Every {up.every(cfg)} the login page of each service is opened from the company network. Nobody is signed in. "
                            "This shows whether the page opens; it does not measure mail delivery or functions behind the login."
                            + (f" {out} monitored service{'s are' if out > 1 else ' is'} not part of this report." if out else "")),
        ("When a service counts as down", f"A failed check is repeated after a few seconds. {n} failed checks in a row count as an incident, from the first failure "
                                          f"until the page answers again. Fewer than {n} are listed as brief failures and not counted."),
        ("Availability", "Time up divided by time up plus time down. Percentages are cut to three decimals, never rounded up."),
        ("No data", "If more than 15 minutes pass between checks (for example the monitoring server was off), that time counts as neither up nor down. "
                    "Coverage shows how much of the period was measured."),
        ("Planned maintenance", "Recorded maintenance windows are left out of both the total time and the downtime. Windows entered after they began are marked."),
        ("Cause", "Entered by the NOC afterwards. It explains an incident but does not change any figure."),
        ("Allowance", "The downtime the target permits in the period (also called error budget). At 99.9% this is about 43 minutes in a 30-day month. "
                      "At risk = 75% or more used."),
        ("Group and overall figures", "Weighted by measured time across the services. Targets apply to each service, not to groups."),
    ]


# --------------------------------------------------------------------------- 可打印 HTML
CSS = """*{box-sizing:border-box}body{margin:0;background:#EEF1F5;color:#1E293B;font:14px/1.5 'Segoe UI',Arial,Helvetica,sans-serif}
.pg{max-width:1040px;margin:24px auto;background:#fff;border:1px solid #DCE2EA}
.bn{display:block;width:100%;max-height:90px;object-fit:contain;background:#011739}
.hd{background:#0F294A;color:#fff;padding:26px 36px;display:flex;justify-content:space-between;gap:20px;align-items:flex-end;flex-wrap:wrap}
.hd h1{margin:0;font-size:24px;font-weight:600}.hd p{margin:4px 0 0;color:#C4D0DF}.hd .m{text-align:right;font-size:12.5px;color:#C4D0DF}
.in{padding:26px 36px}.smp{background:#FFF7E6;color:#7A4B00;border-bottom:1px solid #F3D49B;padding:9px 36px;font-size:13px}
h2{font-size:15px;color:#0F294A;margin:30px 0 10px;padding-bottom:6px;border-bottom:2px solid #0F294A}h2:first-child{margin-top:0}
.k{display:grid;grid-template-columns:repeat(6,1fr);border:1px solid #DCE2EA;margin-bottom:18px}.k div{padding:13px 14px;border-left:1px solid #DCE2EA}.k div:first-child{border-left:0}
.k b{display:block;font-size:21px;font-weight:600;color:#0F294A;white-space:nowrap}.k span{font-size:12px;color:#5B6B80}
ul{margin:0;padding-left:18px}li{margin:3px 0}
table{width:100%;border-collapse:collapse;font-size:13px}th{font-size:11.5px;color:#5B6B80;font-weight:600;text-align:left;border-bottom:1px solid #94A3B8;padding:7px 8px;vertical-align:bottom}
td{padding:7px 8px;border-bottom:1px solid #E8ECF1;vertical-align:top}.r{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.nw{white-space:nowrap}
tr.g td{background:#F3F6FA;font-weight:600;color:#0F294A}tr.g .r{font-weight:600}
.s{display:inline-block;padding:1px 8px;border-radius:3px;font-size:12px;font-weight:600;white-space:nowrap}
.ok{background:#E4F4EA;color:#14652F}.warn{background:#FDF1D8;color:#7A4B00}.bad{background:#FBE3E3;color:#971B1B}.na{background:#E9EDF2;color:#475569}
.mu{color:#5B6B80;font-size:12.5px}.bg{display:block;height:6px;background:#E3E8EF;margin-top:5px;min-width:80px}.bg i{display:block;height:6px;background:#2F6DB5}.bg i.b{background:#C62F2F}.bg i.w{background:#D08A10}
.st{display:flex;gap:2px;align-items:flex-end;height:18px;min-width:180px}.st i{flex:1;height:7px;background:#6DAF89}.st i.w{height:12px;background:#D08A10}.st i.b{height:18px;background:#C62F2F}.st i.n{height:2px;background:#C3CCD8}
.lg{display:flex;gap:18px;flex-wrap:wrap;font-size:12px;color:#5B6B80;margin-top:8px}.lg .st{display:inline-flex;min-width:0;width:8px;margin-right:5px;vertical-align:-2px;height:14px}.lg .st i.b{height:14px}
dl{display:grid;grid-template-columns:190px 1fr;gap:7px 16px;margin:0;font-size:13px}dt{font-weight:600;color:#0F294A}dd{margin:0}
.ft{padding:14px 36px;border-top:1px solid #DCE2EA;font-size:12px;color:#5B6B80}.tw{overflow-x:auto}
@media(max-width:700px){.pg{margin:0;border:0}.hd,.in,.ft,.smp{padding-left:16px;padding-right:16px}.hd .m{text-align:left}.k{grid-template-columns:1fr 1fr}.k div{border-left:0;border-top:1px solid #DCE2EA}dl{grid-template-columns:1fr;gap:2px}dd{margin-bottom:8px}}
.np{max-width:1040px;margin:18px auto -8px;display:flex;justify-content:space-between;align-items:center}.np a{color:#0F294A}.np button{font:600 14px Arial,sans-serif;padding:9px 16px;border:0;border-radius:6px;background:#0F294A;color:#fff;cursor:pointer}
@page{size:A4 landscape;margin:11mm}
@media print{.np{display:none}body{background:#fff;font-size:12px;-webkit-print-color-adjust:exact;print-color-adjust:exact}.pg{max-width:none;margin:0;border:0}.tw{overflow:visible}tr,.k,dl>*{break-inside:avoid}h2{break-after:avoid}thead{display:table-header-group}}"""


def strip(days):
    b = []
    for d, dn, n in days:
        c, w = ("n", "no data") if not n else (("", "no downtime") if dn < 1 else (("w" if dn < 1800 else "b"), dur(dn) + " down"))
        b.append(f'<i class="{c}" title="{d:%d %b}: {w}"></i>')
    return f'<div class="st" role="img" aria-label="{sum(1 for _, x, _ in days if x >= 1)} days with downtime">{"".join(b)}</div>'


def inc_end(i):
    if i["ongoing"]:
        return "Ongoing"
    return dt(i["end"], "%d %b %H:%M") + ("" if i["seen"] else " (last seen)")


def pill(x):
    return f'<span class="s {x["kind"]}">{x["status"]}</span>'


def heat(days, color, w=11):
    """全年日历（SVG）：一列一周，周一在最上面。color(kind) → 颜色"""
    first, out, mon = days[0][0], [], []
    for d, dn, names, seen in days:
        n = (d - first).days + first.weekday()
        kind = "none" if not seen else ("ok" if dn < 1 else ("warn" if dn < 1800 else "bad"))
        tip = f"{d:%d %b %Y}: " + ("no data" if not seen else "no downtime" if dn < 1 else f"up to {dur(dn)} down ({_join(names[:4])}{', …' if len(names) > 4 else ''})")
        out.append(f'<rect x="{30 + n // 7 * (w + 3)}" y="{16 + n % 7 * (w + 3)}" width="{w}" height="{w}" rx="2" fill="{color(kind)}"><title>{esc(tip)}</title></rect>')
        if d.day == 1:
            mon.append(f'<text x="{30 + n // 7 * (w + 3)}" y="10">{d:%b}</text>')
    lab = "".join(f'<text x="0" y="{25 + k * (w + 3)}">{t}</text>' for k, t in ((0, "Mon"), (2, "Wed"), (4, "Fri")))
    bad = sum(1 for _, dn, _, _ in days if dn >= 1)
    return (f'<svg viewBox="0 0 {32 + 54 * (w + 3)} {18 + 7 * (w + 3)}" width="100%" role="img" aria-label="{first.year}: {bad} days with downtime" '
            f'style="display:block;font:10px Arial,sans-serif" fill="currentColor">{"".join(mon)}{lab}{"".join(out)}</svg>')


HEAT = {"none": "#E3E8EF", "ok": "#6DAF89", "warn": "#D08A10", "bad": "#C62F2F"}


def render(r, sample=False, banner="", nonce=""):
    cfg, p, t, now = r["cfg"], r["p"], r["total"], r["now"]
    live = [x for _, x in r["rows"] if x["kind"] != "na"]
    good = sum(1 for x in live if x["kind"] != "bad")
    rolling = p["b"] <= now
    k = [(pct(t["avail"]), "Overall availability"), (f"{good} of {len(live)}", "Services within target"), (down_words(t), "Total downtime"),
         (str(len(t["incs"])), "Incidents"), (dur(t["mttr"]) if t["mttr"] is not None else "–", "Average time to recover"),
         (dur(t["longest"]) if t["longest"] else "–", "Longest incident")]
    B = []
    for g, gt, xs in r["groups"]:
        gl = [x for x in xs if x["kind"] != "na"]
        B.append(f'<tr class="g"><td>{esc(g)}</td><td class="r">{pct(gt["avail"])}</td><td></td><td>{sum(1 for x in gl if x["kind"] != "bad")} of {len(gl)}</td>'
                 f'<td class="r">{down_words(gt)}</td><td></td><td class="r">{len(gt["incs"])}</td><td class="r">{dur(gt["mttr"]) if gt["mttr"] is not None else "–"}</td>'
                 f'<td class="r">{dur(gt["longest"]) if gt["longest"] else "–"}</td><td class="r">{cov(gt["coverage"])}</td></tr>')
        for s, x in r["rows"]:
            if (s.group or "Services") != g:
                continue
            used = min(100, x["used"])
            left = (f'{dur(x["left"])} left' if x["left"] >= 0 else f'{dur(-x["left"])} over') + f' of {dur(x["budget"])}'
            B.append(f'<tr><td>{esc(rname(s))}{"" if s.enabled else " <span class=mu>(monitoring paused)</span>"}</td><td class="r"><b>{pct(x["avail"])}</b></td><td class="r">{tgt(x["target"])}</td><td>{pill(x)}</td>'
                     f'<td class="r">{down_words(x)}</td><td class="nw">{left if x["kind"] != "na" else "–"}<span class="bg"><i class="{ {"bad": "b", "warn": "w"}.get(x["kind"], "")}" style="width:{used:.0f}%"></i></span></td>'
                     f'<td class="r">{len(x["incs"])}</td><td class="r">{dur(x["mttr"]) if x["mttr"] is not None else "–"}</td><td class="r">{dur(x["longest"]) if x["longest"] else "–"}</td><td class="r">{cov(x["coverage"])}</td></tr>')
    days = "".join(f'<tr><td style="width:230px">{esc(rname(s))}</td><td>{strip(r["days"][s.key])}</td></tr>' for s, _ in r["rows"])
    def why(i, s):
        w = r["why"].get(why_key(s.key, i))
        return f'<b>{esc(WHO.get(w["who"], w["who"]))}</b>{"<br>" + esc(clean(w["note"])) if w.get("note") else ""}' if w else '<span class="mu">Not explained yet</span>'
    inc = "".join(f'<tr><td>{esc(rname(s))}</td><td class="nw">{dt(i["start"], "%d %b %H:%M")}</td><td class="nw">{inc_end(i)}</td><td class="r">{dur(i["down"])}</td><td>{esc(cause_text(i["err"]))}</td><td>{why(i, s)}</td></tr>' for i, s in r["incs"])
    mt = "".join(f'<tr><td>{esc(m["name"])}</td><td class="nw">{dt(m["start"], "%d %b %H:%M")}</td><td class="nw">{dt(m["end"], "%d %b %H:%M")}</td><td class="r">{dur(m["end"] - m["start"])}</td><td>{esc(clean(m["why"]))}</td>'
                 f'<td>{"Before the start" if m["created"] <= m["start"] else "After the start"}</td></tr>' for m in r["maint"])
    tr = "".join(f'<tr><td>{esc(q["label"])}</td><td class="r">{pct(x["avail"])}</td><td class="r">{n - bad} of {n}</td><td class="r">{down_words(x)}</td><td class="r">{len(x["incs"])}</td><td class="r">{cov(x["coverage"])}</td></tr>'
                 for q, x, bad, n in r["trend"])
    singles = f'<p class="mu">Brief failures that recovered by the next check, not counted: {t["singles"]}.</p>' if t["singles"] else ""
    who = ""
    if r["incs"] and t["down"]:
        who = '<h2>Downtime by cause</h2><div class="tw"><table><tbody>' + "".join(
            f'<tr><td style="width:230px">{esc(WHO.get(k, k) if k else "Not explained yet")}</td><td class="r" style="width:110px">{dur(v)}</td><td><span class="bg"><i style="width:{100 * v / t["down"]:.0f}%"></i></span></td></tr>'
            for k, v in r["who"].most_common()) + "</tbody></table></div>"
    dg, worst = r["drag"], ""
    if len(dg["months"]) > 1 and dg["rows"]:
        worst = (f'<h2>Services with the most downtime, last {len(dg["months"])} months</h2><div class="tw"><table><thead><tr><th>Service</th>' + "".join(f'<th class="r">{m}</th>' for m in dg["months"])
                 + '<th class="r">Total</th><th class="r">Share</th><th class="r">Months missed</th></tr></thead><tbody>' + "".join(
                     f'<tr><td>{esc(n)}</td>' + "".join(f'<td class="r">{"–" if v is None else dur(v)}</td>' for v in L) + f'<td class="r"><b>{dur(dn)}</b></td><td class="r">{sh:.0f}%</td><td class="r">{miss}</td></tr>'
                     for n, L, dn, sh, miss in dg["rows"][:5]) + "</tbody></table></div>")
    cal = ""
    if r["year"]:
        cal = f'<h2>The year {r["year"][0]}</h2><div class="tw mu">{heat(r["year"][1], HEAT.get)}</div><p class="mu">One square per day, coloured by the service that was down longest: green none, amber under 30 minutes, red 30 minutes or more, grey not measured.</p>'
    bar = (f'<div class="np"><a href="/uptime/sla">Back</a><button id="pr">Print or save as PDF</button></div><script nonce="{nonce}">document.getElementById("pr").onclick=function(){{print()}}</script>' if nonce else "")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{esc(cfg.report_title)} – {esc(p["label"])}</title><style>{CSS}</style></head><body>{bar}<div class="pg">{f'<img class="bn" src="{banner}" alt="">' if banner else ""}
<div class="hd"><div><h1>{esc(cfg.report_title)}</h1><p>{esc(p["label"])}</p></div><div class="m">{dt(p["a"], "%d %b %Y %H:%M")} to {dt(min(p["b"], now), "%d %b %Y %H:%M")} {esc(cfg.tz)}<br>Generated {dt(now)} {esc(cfg.tz)}</div></div>
{'<div class="smp"><b>Sample data.</b> The figures on this page are made up to show the layout.</div>' if sample else ""}
<div class="in"><h2>Summary</h2><div class="k">{"".join(f"<div><b>{a}</b><span>{b}</span></div>" for a, b in k)}</div><ul>{"".join(f"<li>{esc(n)}</li>" for n in r["notes"])}</ul>
<h2>Service levels</h2><div class="tw"><table><thead><tr><th>Service</th><th class="r">Availability</th><th class="r">Target</th><th>Status</th><th class="r">Downtime</th><th>Downtime allowance</th><th class="r">Incidents</th><th class="r">Avg. recovery</th><th class="r">Longest</th><th class="r">Coverage</th></tr></thead><tbody>{"".join(B)}</tbody></table></div>
{"" if rolling else '<p class="mu">The period is still running. The allowance is for the whole period.</p>'}
<h2>Day by day</h2><div class="tw"><table><tbody>{days}</tbody></table></div><div class="lg"><span>{dt(p["a"], "%d %b")} to {dt(p["b"] - 1, "%d %b")}, one bar per day</span><span><span class="st"><i></i></span>No downtime</span><span><span class="st"><i class="w"></i></span>Under 30 min</span><span><span class="st"><i class="b"></i></span>30 min or more</span><span><span class="st"><i class="n"></i></span>No data</span></div>
{cal}
<h2>Incidents</h2>{f'<div class="tw"><table><thead><tr><th>Service</th><th>Start</th><th>End</th><th class="r">Duration</th><th>What was seen</th><th>Cause</th></tr></thead><tbody>{inc}</tbody></table></div>' if inc else '<p>No incidents in this period.</p>'}{singles}{who}{worst}
<h2>Planned maintenance</h2>{f'<div class="tw"><table><thead><tr><th>Service</th><th>Start</th><th>End</th><th class="r">Length</th><th>Reason</th><th>Recorded</th></tr></thead><tbody>{mt}</tbody></table></div>' if mt else '<p>None recorded in this period.</p>'}
{f'<h2>Month by month</h2><div class="tw"><table><thead><tr><th>Month</th><th class="r">Availability</th><th class="r">Within target</th><th class="r">Downtime</th><th class="r">Incidents</th><th class="r">Coverage</th></tr></thead><tbody>{tr}</tbody></table></div>' if len(r["trend"]) > 1 else ""}
<h2>How this is measured</h2><dl>{"".join(f"<dt>{a}</dt><dd>{esc(b)}</dd>" for a, b in method(cfg))}</dl></div>
<div class="ft">Internal. All times {esc(cfg.tz)}.</div></div></body></html>"""


# --------------------------------------------------------------------------- CSV
def _csv(rows):
    f = io.StringIO()
    w = csv.writer(f)
    # 以 = + - @ 开头的文字在 Excel 里会被当公式执行，前面加 '
    w.writerows([["'" + c if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c for c in r] for r in rows])
    return "\ufeff" + f.getvalue()


def _min(v):
    return "" if v is None else round(v / 60, 1)


def csv_services(r):
    fl = lambda v: "" if v is None else math.floor(v * 1000 + 1e-6) / 1000
    return _csv([["Period", "Group", "Service", "Availability %", "Target %", "Status", "Downtime min", "Allowance min", "Allowance left min", "Incidents",
                  "Average recovery min", "Longest incident min", "Maintenance min", "No data min", "Coverage %"]] + [
        [r["p"]["label"], s.group, rname(s), fl(x["avail"]), x["target"], x["status"], _min(x["down"]) if x["up"] + x["down"] else "", _min(x["budget"]), round(x["left"] / 60, 1), len(x["incs"]),
         _min(x["mttr"]), _min(x["longest"]), _min(x["maint"]), _min(max(0, x["elapsed"] - x["up"] - x["down"])), fl(x["coverage"])] for s, x in r["rows"]])


def csv_incidents(r):
    f = "%Y-%m-%d %H:%M"
    return _csv([["Service", "Group", "Start", "End", "Duration min", "Reason", "Cause", "Note"]] + [
        [rname(s), s.group, dt(i["start"], f), "Ongoing" if i["ongoing"] else dt(i["end"], f), _min(i["down"]), cause_text(i["err"]),
         WHO.get(w.get("who"), ""), clean(w.get("note"))] for i, s in r["incs"] for w in (r["why"].get(why_key(s.key, i)) or {},)])


# --------------------------------------------------------------------------- 邮件
def build_mail(r, test=False):
    from email.message import EmailMessage
    import email.utils
    cfg, t = r["cfg"], r["total"]
    live = [x for _, x in r["rows"] if x["kind"] != "na"]
    good = sum(1 for x in live if x["kind"] != "bad")
    m = EmailMessage()
    m["Subject"] = ("[TEST] " if test else "") + f"[REPORT] {cfg.report_title} | {r['p']['label']} | {good} of {len(live)} within target"
    m["From"], m["Date"] = cfg.mail_from, email.utils.formatdate(localtime=True)
    m["Message-ID"] = email.utils.make_msgid(domain=email.utils.parseaddr(cfg.mail_from)[1].rpartition("@")[2] or "blmon")
    cid, raw, mt = up.load_banner(cfg)
    col = {"ok": "#14652F", "warn": "#7A4B00", "bad": "#971B1B", "na": "#475569"}
    td = 'style="padding:8px 6px;border-bottom:1px solid #E8ECF1;font-size:14px;color:#1E293B"'
    rows = "".join(f'<tr><td {td}>{esc(rname(s))}</td><td {td} align="right"><b>{pct(x["avail"])}</b></td><td {td} align="right">{tgt(x["target"])}</td><td {td} align="right">{down_words(x)}</td>'
                   f'<td {td}><b style="color:{col[x["kind"]]}">{x["status"]}</b></td></tr>' for s, x in r["rows"])
    th = 'style="padding:8px 6px;border-bottom:1px solid #94A3B8;font-size:12px;color:#5B6B80"'
    kp = "".join(f'<td width="25%" style="padding:12px 8px;border:1px solid #DCE2EA"><div style="font-size:19px;font-weight:bold;color:#0F294A">{a}</div><div style="font-size:12px;color:#5B6B80">{b}</div></td>'
                 for a, b in ((pct(t["avail"]), "Availability"), (f"{good} of {len(live)}", "Within target"), (down_words(t), "Downtime"), (len(t["incs"]), "Incidents")))
    html = f"""<!DOCTYPE html><html><body style="margin:0;padding:0;background:#EEF1F5"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#EEF1F5"><tr><td align="center" style="padding:20px 10px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;background:#FFFFFF;border:1px solid #DCE2EA;font-family:Arial,Helvetica,sans-serif">
{f'<tr><td><img src="cid:{cid}" width="600" alt="" style="display:block;width:100%;max-width:600px;height:auto;border:0"></td></tr>' if cid else ''}
<tr><td style="background:#0F294A;padding:20px 24px;color:#FFFFFF"><div style="font-size:20px;font-weight:bold">{esc(cfg.report_title)}</div><div style="font-size:14px;color:#C4D0DF;padding-top:4px">{esc(r['p']['label'])}</div></td></tr>
<tr><td style="padding:20px 24px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse"><tr>{kp}</tr></table>
<ul style="margin:16px 0;padding-left:20px;font-size:15px;line-height:1.5;color:#1E293B">{"".join(f"<li>{esc(n)}</li>" for n in r["notes"])}</ul>
<table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse"><tr><th {th} align="left">Service</th><th {th} align="right">Availability</th><th {th} align="right">Target</th><th {th} align="right">Downtime</th><th {th} align="left">Status</th></tr>{rows}</table>
<p style="font-size:13px;color:#5B6B80;margin:16px 0 0">The full report is attached (open in a browser; print to PDF if needed), with service and incident lists as CSV. It measures whether each login page opens, checked every {up.every(cfg)}.</p></td></tr></table></td></tr></table></body></html>"""
    m.set_content("\n".join([cfg.report_title, r["p"]["label"], ""] + ["- " + n for n in r["notes"]] + [""] +
                            [f"{rname(s)}: {pct(x['avail'])} (target {tgt(x['target'])}), {down_words(x)} down, {x['status']}" for s, x in r["rows"]]))
    m.add_alternative(html, subtype="html")
    if cid:
        m.get_payload()[1].add_related(raw, maintype=mt[0], subtype=mt[1], cid=f"<{cid}>")
    for name, data in files(r).items():
        m.add_attachment(data.encode("utf-8"), maintype="text", subtype="html" if name.endswith("html") else "csv", filename=name)
    m.policy = m.policy.clone(max_line_length=300)
    return m


def files(r):
    k = r["p"]["key"]
    return {f"availability-{k}.html": render(r, banner=up.banner_uri(r["cfg"])), f"availability-{k}-services.csv": csv_services(r), f"availability-{k}-incidents.csv": csv_incidents(r)}


def write(r, d):
    os.makedirs(d, mode=0o750, exist_ok=True)
    for n, s in files(r).items():
        with open(os.path.join(d, n + ".tmp"), "w", encoding="utf-8", newline="") as f:
            f.write(s)
        os.replace(os.path.join(d, n + ".tmp"), os.path.join(d, n))


def last_period(kind, now):
    """→ (上一个完整时段的 key, 这个时段的报告什么时候该发)"""
    today = datetime.date.fromtimestamp(now)
    if kind == "week":
        mon = today - datetime.timedelta(days=today.weekday())
        return f"{mon - datetime.timedelta(days=7):%G-W%V}", mon
    first = today.replace(day=1)
    return f"{first - datetime.timedelta(days=1):%Y-%m}", first


def auto(cfg, now):
    """到了发送时间就生成上一个时段的报告，每个时段只做一次。发信失败不记完成，下次再试。
    第一次用某种时段（刚装好、或刚从每月改成每周）只生成文件不发，避免一改设置就突然寄出旧报告"""
    if not cfg.enabled:
        return "REPORT-OFF probing is disabled"
    kind = cfg.report_period
    prev, start = last_period(kind, now)
    due = midnight(start + datetime.timedelta(days=(cfg.send_weekday if kind == "week" else cfg.send_day) - 1)) + cfg.send_time[0] * 3600 + cfg.send_time[1] * 60
    path = os.path.join(cfg.history_dir, "report-state.json")
    try:
        with open(path, encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    if now < due or (st.get("kind") == kind and st.get("last") == prev):
        return "REPORT-NOT-DUE"
    r = build(Data(cfg, now, months_for(prev, now)), prev)
    word = "REPORT-NO-DATA"
    if r["total"]["up"] + r["total"]["down"]:
        write(r, os.path.join(cfg.history_dir, "reports"))
        word = "REPORT-WRITTEN"
        if cfg.report_to and (st.get("kind") == kind or now < due + 86400):
            opener = up.mail_setup(cfg)
            up.send(cfg, build_mail(r), cfg.report_to, opener)
            word = "REPORT-SENT"
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"kind": kind, "last": prev}, f)
    os.replace(path + ".tmp", path)
    return f"{word} {prev}"


def main():
    ap = argparse.ArgumentParser(description="Service level report from uptime_probe history")
    ap.add_argument("-c", "--config", default=up.DEFAULT_INI)
    ap.add_argument("--period", default="month", help="today, week, month, 30d, 90d or YYYY-MM")
    ap.add_argument("-o", "--output", help="directory for the HTML and CSV files")
    ap.add_argument("--auto", action="store_true", help="monthly run: write (and mail) last month's report once")
    ap.add_argument("--test-mail", action="store_true", help="mail the report for --period to test_recipient only")
    ap.add_argument("--mail-now", action="store_true", help="mail the report for --period to report_to now")
    a = ap.parse_args()
    try:
        cfg = up.Cfg(a.config)
        if a.auto:
            w = auto(cfg, time.time())
            if w != "REPORT-NOT-DUE":       # 每分钟都会来一次，没事就不写日志
                print(w)
            return 0
        now = time.time()
        r = build(Data(cfg, now, months_for(a.period, now)), a.period)
        if a.test_mail:
            opener = up.mail_setup(cfg)
            if not cfg.test_to:
                print("REPORT-ERROR test_recipient is empty")
                return 1
            up.send(cfg, build_mail(r, test=True), cfg.test_to, opener)
            print("REPORT-TEST-SENT")
            return 0
        if a.mail_now:
            if not cfg.report_to:
                print("REPORT-ERROR report_to is empty")
                return 1
            opener = up.mail_setup(cfg)
            up.send(cfg, build_mail(r), cfg.report_to, opener)
            print("REPORT-SENT")
            return 0
        write(r, a.output or os.path.join(cfg.history_dir, "reports"))
        t = r["total"]
        print(f"REPORT-OK period={r['p']['key']} services={len(r['rows'])} availability={pct(t['avail'])} breached={sum(1 for _, x in r['rows'] if x['kind'] == 'bad')}")
        return 0
    except up.MAIL_ERRORS as e:
        print(f"REPORT-ERROR {type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
