#!/usr/bin/env python3
"""
blbrain.py - 后台的分析（v4.9）。由 blmond.py 每 15 分钟跑一次，网页和报告只读结果。

原则：
  * 全部在本机计算，不连任何外部服务，不用外部 AI。
  * 只看真实数据。天数不够就说 learning / not enough data，不猜。
  * 这里的任何错误都不影响检查和警报：blmond 用 guard 包着，算不出来就用原来的设定。
  * 自己调整只有一样东西：一个 SMTP 目标要连续失败几次才发警报（2 到 4 次，而且最多晚 15 分钟）。
    先拿过去的记录重跑，证明更好才改；每次改都有记录、可以一键还原。
    DNS 永远不调，检查永远不关，自己的程序永远不改。

内容：hourly（每小时汇总）→ usual（平时的样子）→ slow_trend（慢慢变差）→ evidence（证据）→ judge（给自己打分）
      → tune（自己调整）→ similar（以前的事故）→ changes（改动对时间）→ forecast（未来 7 天）→ weekly（每周总结）
"""
import json
import math
import os
import re
import statistics
import time

import blmon

DAY, HOUR = 86400, 3600
SCHEMA = """
CREATE TABLE IF NOT EXISTS hourly(hour INTEGER, key TEXT, n INTEGER, fail INTEGER, med REAL, p90 REAL, PRIMARY KEY(hour, key));
CREATE INDEX IF NOT EXISTS hourly_k ON hourly(key, hour);
CREATE TABLE IF NOT EXISTS rounds(t REAL, key TEXT, st TEXT);
CREATE INDEX IF NOT EXISTS rounds_kt ON rounds(key, t);
CREATE TABLE IF NOT EXISTS trail(id INTEGER PRIMARY KEY, t REAL, who TEXT, cat TEXT, level TEXT, text TEXT, steps TEXT, score REAL, sent TEXT);
CREATE INDEX IF NOT EXISTS trail_t ON trail(t);
CREATE TABLE IF NOT EXISTS judged(inc INTEGER PRIMARY KEY, t REAL, who TEXT, cat TEXT, verdict TEXT, why TEXT, late REAL);
CREATE TABLE IF NOT EXISTS missed(key TEXT, t0 REAL, t1 REAL, n INTEGER, PRIMARY KEY(key, t0));
CREATE TABLE IF NOT EXISTS tuned(id INTEGER PRIMARY KEY, t REAL, key TEXT, old INTEGER, new INTEGER, why TEXT, proof TEXT, ended REAL, by TEXT);
"""
MIN_ROUNDS, MAX_ROUNDS, MAX_DELAY = 2, 4, 900        # 自己调整的范围，写死在这里，设置改不到
RIGHT, WRONG, UNSURE = "right", "wrong", "not sure"


def setup(run):
    for q in SCHEMA.split(";"):
        if q.strip():
            run(q)


def prune(run, now):
    run("DELETE FROM hourly WHERE hour<?", (int((now - 400 * DAY) // HOUR),))
    run("DELETE FROM rounds WHERE t<? OR (t<? AND key NOT LIKE 'smtp:%')", (now - 60 * DAY, now - 7 * DAY))
    run("DELETE FROM trail WHERE t<?", (now - 180 * DAY,))
    run("DELETE FROM judged WHERE t<?", (now - 400 * DAY,))
    run("DELETE FROM missed WHERE t1<?", (now - 400 * DAY,))


# =========================================================================== 每小时汇总
def rollup(run, now, limit=400):
    """把过完的每个小时压成一行。第一次会把手上的 14 天补齐。→ 做了几个小时"""
    first = run("SELECT MIN(t) FROM samples")[0][0]
    if first is None:
        return 0
    last = run("SELECT MAX(hour) FROM hourly")[0][0]
    h, end, done = max(int(first // HOUR), (last if last is not None else -1) + 1), int(now // HOUR), 0
    while h < end and done < limit:
        g, f = {}, {}
        for k, v in run("SELECT key, ms FROM samples WHERE t>=? AND t<? AND ms IS NOT NULL", (h * HOUR, (h + 1) * HOUR)):
            g.setdefault(k, []).append(v)
        for k, st, n in run("SELECT key, st, COUNT(*) FROM rounds WHERE t>=? AND t<? GROUP BY key, st", (h * HOUR, (h + 1) * HOUR)):
            c = f.setdefault(k, [0, 0])
            c[0] += n
            c[1] += n if st == "fail" else 0
        rows = []
        for k in set(g) | set(f):
            v = sorted(g.get(k, []))
            n, bad = f.get(k, (len(v), 0))
            rows.append((h, k, n, bad, statistics.median(v) if v else None, v[min(len(v) - 1, int(.9 * len(v)))] if v else None))
        for r in rows:
            run("INSERT OR REPLACE INTO hourly VALUES(?,?,?,?,?,?)", r)
        h, done = h + 1, done + 1
    return done


# =========================================================================== 平时的样子
def _mad(v, m):
    return statistics.median(abs(x - m) for x in v)


def usual(hist, t):
    """hist = [(hour, 中位数)]，t = 要比较的时间 → {usual, scale, basis} 或 None（还在学）。
    先用同一个钟点（前后一小时）的历史，至少 5 天；不够就用全部，至少 48 个小时"""
    hod = time.localtime(t).tm_hour
    lo = t / HOUR - 28 * 24
    past = [(h, v) for h, v in hist if lo <= h < int(t // HOUR) and v is not None]
    same = [(h, v) for h, v in past if min((time.localtime(h * HOUR).tm_hour - hod) % 24, (hod - time.localtime(h * HOUR).tm_hour) % 24) <= 1]
    days = len({h // 24 for h, _ in same})
    if days >= 5 and len(same) >= 10:
        v, basis = [x for _, x in same], f"same time of day, {days} days"
    elif len(past) >= 48:
        v, basis = [x for _, x in past], f"{len(past)} hours"
    else:
        return None
    m = statistics.median(v)
    return {"usual": m, "scale": max(1.4826 * _mad(v, m), .1 * m, 5), "basis": basis}


def drift(z):
    """CUSUM：小的偏慢会累积，偶尔一次不会。→ 累积值，大于 8 = 早期迹象"""
    s = 0
    for x in z:
        s = max(0, s + min(x, 6) - 1)
    return s


def trend(days):
    """days = [(第几天, 中位数)] → 慢慢变差才给结果：{per_day, start, end, days, z}。Theil-Sen 斜率 + Mann-Kendall 检验"""
    d = [(x, y) for x, y in days if y is not None]
    n = len(d)
    if n < 7:
        return None
    sl = [(d[j][1] - d[i][1]) / (d[j][0] - d[i][0]) for i in range(n) for j in range(i + 1, n)]
    m = statistics.median(sl)
    s = sum((y > x) - (y < x) for i, (_, x) in enumerate(d) for _, y in d[i + 1:])
    ties = {}
    for _, y in d:
        ties[y] = ties.get(y, 0) + 1
    var = (n * (n - 1) * (2 * n + 5) - sum(t * (t - 1) * (2 * t + 5) for t in ties.values())) / 18
    z = (s - (s > 0) + (s < 0)) / math.sqrt(var) if var > 0 else 0
    b = statistics.median(y - m * x for x, y in d)
    a, e = b + m * d[0][0], b + m * d[-1][0]
    if z < 2.58 or e - a < max(.4 * max(a, 1), 20):         # 99% 把握，而且真的慢了四成以上、至少 20 毫秒
        return None
    return {"per_day": m, "start": max(0, a), "end": e, "days": d[-1][0] - d[0][0] + 1, "z": z}


def learn(cfg, q, now, name=lambda k: k, prev=(), base0=None):
    """每个量测对象 → {key, name, now, usual, basis, state, drift, trend}。state = learning / normal / slower / early
    变慢之后，用变慢以前的标准比（ref），变慢过的小时（skip）以后也不算进“平时”；管理员确认过的从 base0 那时重新学"""
    out, was, base0 = [], {r["key"]: r for r in prev or ()}, base0 or {}
    hist = {}
    for k, h, med in q("SELECT key, hour, med FROM hourly WHERE hour>=? AND med IS NOT NULL ORDER BY hour", (int(now // HOUR) - 28 * 24,)):
        hist.setdefault(k, []).append((h, med))
    for k, L in sorted(hist.items()):
        o = was.get(k) or {}
        L = [x for x in L if x[0] * HOUR >= base0.get(k, 0) - HOUR]
        if not L or L[-1][0] < now // HOUR - 6:
            if o.get("state") == "slower":              # 没有新的数字不等于恢复
                out.append(o)
            continue
        ref, skip = o.get("ref"), [x for x in o.get("skip") or () if x[1] > now // HOUR - 28 * 24]
        good = [(h, v) for h, v in L if not any(a <= h <= b for a, b in skip)]
        zs = []
        for h, v in L[-12:]:
            u = ref or usual(good, h * HOUR + 1800)
            if u:
                zs.append((v - u["usual"]) / u["scale"])
        u = ref or usual(good, L[-1][0] * HOUR + 1800)
        dd = {}
        for h, v in L:
            dd.setdefault(int((h * HOUR - time.timezone) // DAY), []).append(v)
        ds = [(d, statistics.median(v)) for d, v in sorted(dd.items()) if len(v) >= 6][-21:]
        tr = trend(ds)
        r = {"key": k, "name": name(k), "now": L[-1][1], "usual": u and u["usual"], "basis": u["basis"] if u else f"{len(L)} of 48 hours", "trend": tr, "drift": round(drift(zs), 1), "state": "learning", "t": round(now), "skip": skip}
        if u:
            last = zs[-1] if zs else 0
            big = L[-1][1] - u["usual"] > max(20, .5 * u["usual"])
            r["state"] = "slower" if last > 6 and big or ref and last > 3 and big else "early" if r["drift"] > 8 and last > 1.5 and big else "normal"
            if r["state"] == "slower":
                r.update(ref=u, since=o.get("since") if ref else L[-1][0])
            elif ref:
                r["skip"] = (skip + [[o.get("since") or L[-1][0], L[-1][0] - 1]])[-20:]
        out.append(r)
    return out


def slow(r):
    """这一行是不是比平时慢（两种来源的格式都认）"""
    return bool(r.get("odd")) or r.get("state") in ("slower", "early")


def servers(cfg, rows):
    """同一台服务器的几项检查收成一组 → [[行, …]]，次序照第一次出现。
    ns:域名 记的是那个域名最慢的一台 name server：那台自己也慢、数字也对得上，才是同一件事；对不上就自己一组"""
    ip = lambda r: r["key"].partition(":")[2]                                         # noqa: E731
    one, G = [r for r in rows if re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+:[0-9a-fA-F:]*", ip(r))], {}
    for r in rows:
        k = ip(r) if r in one else r["key"]
        if r["key"].startswith("ns:") and slow(r):
            spec = [blmon.parse_ns_spec(s) for s in (cfg.authdns_zones or {}).get(ip(r)) or ()]
            ips, names = {i for _, L in spec for i in L or ()}, {n for n, _ in spec}
            near = [x for x in one if slow(x) and x["key"].partition(":")[0] in ("dns", "nsq") and r["now"] <= 2 * x["now"] + 20
                    and (ip(x) in ips or ip(x) in cfg.by_ip and (cfg.by_ip[ip(x)].name or "").lower().rstrip(".") in names)]
            k = ip(max(near, key=lambda x: x["now"])) if near else k
        G.setdefault(k, []).append(r)
    return list(G.values())


def server_name(cfg, L):
    """一组的名字：只有一项就用它自己的名字，几项就用服务器的名字"""
    who = next((r["key"].partition(":")[2] for r in L if not r["key"].startswith("ns:")), "")
    return cfg.label(who) if len(L) > 1 and who in cfg.by_ip else L[0]["name"]


def worst(L):
    """一组里比平时慢最多的那一行"""
    return max(L, key=lambda r: (slow(r), r["now"] / max(r.get("usual") or r["now"] or 1, 1)))


# =========================================================================== 证据
W = {"rounds": 1.0, "control": 1.0, "outside_bad": 3.0, "outside_up": -4.0, "second_same": 3.0, "second_other": -2.5, "unclear": 0.0, "source": 2.0, "neighbours": .5}


def evidence(cat, text, proof="", fails=0, outside="", seen=(), usual_=""):
    """→ (步骤 [[做了什么, 结果, 为什么]], 分数)。分数是各样证据相加：3 以上 = strong，1 以上 = fair，其他 = weak"""
    S, x, low = [], 0.0, (proof or "").lower()
    if fails:
        S.append([f"{fails} failed checks in a row", "for", ""])
        x += min(3, fails) * W["rounds"] / 2
    if cat in ("smtp", "dns", "active", "authoritative DNS", "public DNS"):
        S.append(["Our own internet line", "ok", "Control servers answered at the same time"])
        x += W["control"] / 2
    if outside == "up":
        S.append(["Asked from other countries", "against", "It answers there, so only our path is blocked"])
        x += W["outside_up"]
    elif outside == "down":
        S.append(["Asked from other countries", "for", "It does not answer there either"])
        x += W["outside_bad"]
    elif outside:
        S.append(["Asked from other countries", "unclear", "No clear answer"])
    if low.startswith("not confirmed"):
        S.append(["Second source", "against" if "says there is no problem" in low else "unclear", proof])
        x += W["second_other"] if "says there is no problem" in low else 0
    elif low:
        S.append(["Second source", "for", proof])
        x += W["second_same"]
    if len(seen) > 1:
        S.append([f"{len(seen)} open at the same time", "for", ", ".join(seen[:4])])
        x += W["neighbours"]
    if usual_:
        S.append(["Earlier incidents", "info", usual_])
    return S, round(x, 2)


def strength(x):
    return "strong" if x >= 3 else "fair" if x >= 1 else "weak"


def record(run, now, who, cat, level, text, steps, score, sent):
    run("INSERT INTO trail(t,who,cat,level,text,steps,score,sent) VALUES(?,?,?,?,?,?,?,?)", (now, who, cat, level, text[:300], json.dumps(steps, ensure_ascii=False), score, sent))


# =========================================================================== 给自己打分
def runs_of(rows, bad="fail"):
    """[(t, st)] → 连续失败的每一段 [(开始, 结束, 次数, 之后有没有恢复)]"""
    out, cur = [], None
    for t, st in rows:
        if st == bad:
            cur = [cur[0], t, cur[2] + 1] if cur else [t, t, 1]
        elif cur:
            out.append((*cur, True))
            cur = None
    if cur:
        out.append((*cur, False))
    return out


ROUND_KEYS = {"smtp": "smtp:", "active": "smtp:", "dns": "dns:", "authoritative DNS": "ns:", "public DNS": "pub:"}


def judge(q, run, now):
    """已经结束、还没评过的严重故障，逐个评。判断不到就写 not sure，不当成准。→ 评了几个"""
    n = 0
    done = {r[0] for r in q("SELECT inc FROM judged")}
    for id_, who, a, b, data in q("SELECT id,who,start,end,data FROM incidents WHERE level='bad' AND end IS NOT NULL AND end<? AND start>? ORDER BY id", (now - 900, now - 90 * DAY)):
        if id_ in done:
            continue
        try:
            kinds = list(dict.fromkeys(s[2] for s in json.loads(data)["steps"] if s[1] != "ok"))
        except (ValueError, KeyError, IndexError, TypeError):
            continue
        tr = q("SELECT steps, score, cat FROM trail WHERE who=? AND t BETWEEN ? AND ? ORDER BY t", (who, a - 120, b + 60))
        ag, fo = "", ""
        for s, _, _ in tr:
            for what, res, why in json.loads(s):
                if what in ("Asked from other countries", "Second source"):
                    ag, fo = (why, fo) if res == "against" else (ag, why) if res == "for" else (ag, fo)
        if fo:
            v, why = RIGHT, fo
        elif ag:
            v, why = WRONG, ag
        elif not tr:
            v, why = UNSURE, "No record yet at that time"
        else:
            v, why = UNSURE, "Only seen from this server"
        late = None
        for k in kinds:
            if k in ROUND_KEYS:
                L = runs_of(q("SELECT t, st FROM rounds WHERE key=? AND t BETWEEN ? AND ? ORDER BY t", (ROUND_KEYS[k] + who, a - 6 * HOUR, a + 60)))
                if L and not L[-1][3]:
                    late = max(0, a - L[-1][0])
        run("INSERT OR REPLACE INTO judged VALUES(?,?,?,?,?,?,?)", (id_, b, who, kinds[0] if kinds else "", v, why[:200], late))
        n += 1
    return n


def find_missed(q, run, now):
    """检查连续失败 15 分钟以上、却没有任何故障记录 = 漏掉。从最近 3 天的每一次检查里找"""
    for (key,) in q("SELECT DISTINCT key FROM rounds WHERE t>?", (now - 3 * DAY,)):
        who = key.partition(":")[2]
        for a, b, n, back in runs_of(q("SELECT t, st FROM rounds WHERE key=? AND t>? ORDER BY t", (key, now - 3 * DAY))):
            if n < 5 or b - a < 900 or not back:
                continue
            if not q("SELECT 1 FROM incidents WHERE who IN (?,?) AND start<=? AND (end IS NULL OR end>=?) LIMIT 1", (who, "@" + who, b + 900, a)) \
                    and not q("SELECT 1 FROM events WHERE who IN (?,?,'monitor') AND t BETWEEN ? AND ? LIMIT 1", (who, "@" + who, a - 60, b + 900)):
                run("INSERT OR IGNORE INTO missed VALUES(?,?,?,?)", (key, a, b, n))


def wilson(k, n):
    """95% 范围。次数少的时候范围很宽，不会用 3 次就说 100%"""
    if not n:
        return None
    z, p = 1.96, k / n
    d = 1 + z * z / n
    m, w = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, m - w), min(1, m + w)


def score(q, a, b):
    """这段时间的成绩 → {right, wrong, unsure, missed, pct, low, late}。判断得到的不到 10 个，不给百分比"""
    c = dict(q("SELECT verdict, COUNT(*) FROM judged WHERE t BETWEEN ? AND ? GROUP BY verdict", (a, b)))
    r, w = c.get(RIGHT, 0), c.get(WRONG, 0)
    late = [x[0] for x in q("SELECT late FROM judged WHERE t BETWEEN ? AND ? AND late IS NOT NULL", (a, b))]
    ms = q("SELECT COUNT(*) FROM missed WHERE t1 BETWEEN ? AND ?", (a, b))
    out = {"right": r, "wrong": w, "unsure": c.get(UNSURE, 0), "missed": ms[0][0] if ms else 0, "pct": None, "low": None, "late": statistics.median(late) if late else None}
    # 漏掉的、发得太晚的都算错（blrules 规则 2）：不出声换不到好分数
    out["slow"] = min(r, sum(x > MAX_DELAY + 300 for x in late))
    good, n = r - out["slow"], r + w + out["missed"]
    if n >= 10:
        out["pct"], out["low"] = 100 * good / n, 100 * wilson(good, n)[0]
    return out


# =========================================================================== 自己调整
def replay(rows, n):
    """要是连续 n 次才发，过去会怎样 → {alerts, short, wait, lost}。short = 发出去不到 10 分钟就自己好；lost = 坏了 15 分钟以上却没发"""
    r = {"alerts": 0, "short": 0, "lost": 0, "wait": 0.0}
    waits = []
    for a, b, k, back in runs_of(rows):
        end = next((t for t, _ in rows if t > b), b)
        if k >= n:
            i = [t for t, _ in rows if t >= a][n - 1]
            r["alerts"] += 1
            r["short"] += back and end - i < 600
            waits.append(i - a)
        elif end - a >= 900 and back:
            r["lost"] += 1
    r["wait"] = max(waits) if waits else 0.0
    return r


def decide(rows, cur):
    """→ (新的次数, 说明, 证明) 或 None。前三分之二的记录拿来选，后三分之一拿来验证，两边都要更好"""
    if len(rows) < 500 or rows[-1][0] - rows[0][0] < 14 * DAY:
        return None
    gaps = sorted(b[0] - a[0] for a, b in zip(rows, rows[1:]))
    step = gaps[len(gaps) // 2]
    cutp = rows[0][0] + (rows[-1][0] - rows[0][0]) * 2 / 3
    old, new = [x for x in rows if x[0] < cutp], [x for x in rows if x[0] >= cutp]
    a, b = replay(old, cur), replay(new, cur)
    if cur < MAX_ROUNDS and cur * step <= MAX_DELAY:
        c, d = replay(old, cur + 1), replay(new, cur + 1)
        if a["short"] - c["short"] >= 2 and d["short"] < b["short"] and c["lost"] + d["lost"] <= a["lost"] + b["lost"]:
            s0, s1 = a["short"] + b["short"], c["short"] + d["short"]
            return cur + 1, f"{s0} alerts were over within 10 min. With one more check: {s1}", {"before": [a, b], "after": [c, d], "step": step}
    if cur > MIN_ROUNDS:
        c, d = replay(old, cur - 1), replay(new, cur - 1)
        if a["alerts"] + b["alerts"] and c["short"] <= a["short"] and d["short"] <= b["short"]:
            return cur - 1, f"Alerts {step / 60:.0f} min earlier, no extra alerts", {"before": [a, b], "after": [c, d], "step": step}
    return None


def current(q):
    """现在有效的调整 {key: 次数}"""
    return {k: max(MIN_ROUNDS, min(MAX_ROUNDS, n)) for k, n in q("SELECT key, new FROM tuned WHERE ended IS NULL ORDER BY id") if k.startswith("smtp:")}


def undo(run, id_, by, now):
    """还原：从那时起，这个目标不再自动调整"""
    return run("UPDATE tuned SET ended=?, by=? WHERE id=? AND ended IS NULL", (now, by[:32], id_))


def tune(q, run, now, base):
    """一个目标一星期最多改一次，全部加起来一天最多两次；人还原过的不再碰。→ 这次改了什么"""
    out = []
    # 改了以后反而漏掉或太晚 → 自己退回
    for id_, t, key in q("SELECT id, t, key FROM tuned WHERE ended IS NULL"):
        who = key.partition(":")[2]
        bad = q("SELECT COUNT(*) FROM missed WHERE key=? AND t0>?", (key, t))[0][0] or \
            q("SELECT COUNT(*) FROM judged WHERE who=? AND t>? AND late>?", (who, t, MAX_DELAY + 300))[0][0]
        if bad:
            run("UPDATE tuned SET ended=?, by=? WHERE id=?", (now, "system: an alert came late", id_))
            out.append((key, None))
    if q("SELECT COUNT(*) FROM tuned WHERE t>?", (now - DAY,))[0][0] >= 2:
        return out
    cur = current(q)
    for (key,) in q("SELECT DISTINCT key FROM rounds WHERE key LIKE 'smtp:%' AND t>?", (now - DAY,)):
        if q("SELECT 1 FROM tuned WHERE key=? AND (t>? OR ended IS NOT NULL) LIMIT 1", (key, now - 7 * DAY)):
            continue
        d = decide(q("SELECT t, st FROM rounds WHERE key=? ORDER BY t", (key,)), cur.get(key, base))
        if d and d[0] > cur.get(key, base) and q("SELECT 1 FROM missed WHERE key=? AND t0>? LIMIT 1", (key, now - 90 * DAY)):
            continue                       # 最近漏过一次的，不再等久一点
        if d:
            run("UPDATE tuned SET ended=?, by='replaced' WHERE key=? AND ended IS NULL", (now, key))
            run("INSERT INTO tuned(t,key,old,new,why,proof) VALUES(?,?,?,?,?,?)", (now, key, cur.get(key, base), d[0], d[1], json.dumps(d[2])))
            out.append((key, d[0]))
            break
    return out


# =========================================================================== 以前的事故
def _group(who):
    return who.rpartition(".")[0] if re.fullmatch(r"[0-9.]+", who) else ".".join(who.lstrip("@").split(".")[-2:])


def similar(incs, who, kinds, start, skip=None, top=4):
    """incs = blreport.Incident 列表 → [(相似度, 那次)]，同一对象、同类问题最像"""
    out, k = [], set(kinds)
    for i in incs:
        if i.id == skip or i.start >= start or not i.end:
            continue
        j = set(i.kinds)
        s = .6 * (i.who == who) + .15 * (i.who != who and _group(i.who) == _group(who)) + .4 * (len(k & j) / len(k | j) if k | j else 0)
        if s >= .7 or (s >= .5 and i.who != who):
            out.append((round(s, 2), i))
    return sorted(out, key=lambda x: (-x[0], -x[1].start))[:top]


def habit_words(sim, span):
    """→ “4 times before, usually over in 24 min”。只算同一个对象的"""
    d = sorted(i.end - i.start for s, i in sim if s >= .7)
    if not d:
        return ""
    n = len(d)
    return f"{n} {'time' if n == 1 else 'times'} before, " + (f"lasted {span(d[0])}" if n == 1 else f"usually over in {span(statistics.median(d))}")


# =========================================================================== 改动对时间
def changes_file(cfg):
    return blmon._side_path(cfg, "changes.json")


def manual_changes(cfg):
    try:
        with open(changes_file(cfg), encoding="utf-8") as f:
            L = json.load(f)
        return [c for c in L if isinstance(c, dict) and isinstance(c.get("t"), (int, float)) and c.get("text")][-500:]
    except (OSError, ValueError, TypeError):
        return []


def changes(cfg, q, a, b):
    """这段时间的改动：人写的 + DNS 记录变了 + 监控自己重启 → [(时间, 说明, 来源)]"""
    import blchg
    out = [(c["t"], str(c["text"])[:160], str(c.get("by") or "")[:32]) for c in manual_changes(cfg) if a <= c["t"] <= b]
    out += [(max(a, d["start"]), f"{d['num']}: {d['title']}"[:160], "Changes page") for d in blchg.during(cfg, a, b)]
    for t, who, text in q("SELECT t, who, text FROM events WHERE t BETWEEN ? AND ? AND kind='mail' AND level='warn' AND (text LIKE '%: added %' OR text LIKE '%: removed %')", (a, b)):
        out.append((t, f"{who.lstrip('@')}: {text}"[:160], "seen in DNS"))
    for t, text in q("SELECT t, text FROM events WHERE t BETWEEN ? AND ? AND kind='system'", (a, b)):
        out.append((t, text[:160], "this server"))
    return sorted(out)


def near_change(cfg, q, start):
    """故障前 2 小时到后 5 分钟内的改动。只说时间接近，不说就是它造成的"""
    return [(t, x, s) for t, x, s in changes(cfg, q, start - 2 * HOUR, start + 300) if s != "this server"]


# =========================================================================== 未来 7 天
def chance(n, days, ahead=7):
    """过去 days 天出现 n 次 → 未来 ahead 天至少一次的机会（Gamma-Poisson，先验 0.5 次 / 30 天）"""
    return 1 - (1 + ahead / (days + 30)) ** -(n + .5)


def forecast(cfg, q, now, expiries=(), learned=(), incs=()):
    """→ [{day, name, text, level, basis}]，day = 0..6 或 None（没有确定日期）"""
    out = []
    for t, kind, name, _ in expiries:
        d = blmon.day_diff(t, now)
        if d < 7:
            out.append({"day": max(0, d), "name": name, "text": f"{kind} {'has expired' if d < 0 else 'expires today' if d == 0 else 'expires'}", "level": "bad", "basis": time.strftime("%d %b %Y", time.localtime(t)), "p": 1})
    for r in learned:
        if r.get("trend"):
            tr = r["trend"]
            out.append({"day": None, "name": r["name"], "text": f"Getting slower: {tr['start']:.0f} ms to {tr['end']:.0f} ms in {tr['days']} days", "level": "warn", "basis": f"{tr['per_day']:.0f} ms a day", "p": .5})
    for g in servers(cfg, [r for r in learned if not r.get("trend") and r["state"] in ("slower", "early")]):         # 同一台只讲一次
        r = worst(g)
        out.append({"day": None, "name": server_name(cfg, g), "text": f"Slower than usual: {r['now']:.0f} ms, usually {r['usual']:.0f} ms", "level": "warn", "basis": r["basis"], "p": .4})
    first = q("SELECT MIN(start) FROM incidents")
    days = min(90, (now - first[0][0]) / DAY) if first and first[0][0] else 0
    if days >= 14:
        cnt, false = {}, set(q("SELECT inc, who FROM judged WHERE verdict='wrong'"))          # 误报不算它常坏
        for i in incs:
            if i.level == "bad" and i.start > now - 90 * DAY and (i.id, i.who) not in false:
                cnt.setdefault(i.who, []).append(i)
        for who, L in cnt.items():
            p = chance(len(L), days)
            if len(L) >= 3 and p >= .3:
                out.append({"day": None, "name": L[0].label(cfg), "text": f"Fails often: {len(L)} times in {days:.0f} days", "level": "warn", "basis": f"about {5 * round(20 * p)}% chance this week", "p": p})
    return sorted(out, key=lambda x: (x["day"] is None, x["day"] or 0, -x["p"]))


# =========================================================================== 一轮（在工作线程里跑）
def cycle(cfg, st_run, now, base, name, tune_on=True, prev=(), base0=None):
    """→ 写进 state["brain"] 的摘要"""
    q = lambda sql, a=(): st_run(sql, a)                                              # noqa: E731
    out = {"t": round(now), "hours": rollup(st_run, now)}
    out["judged"] = judge(q, st_run, now)
    find_missed(q, st_run, now)
    out["changed"] = [list(x) for x in tune(q, st_run, now, base)] if tune_on else []
    out["learned"] = learn(cfg, q, now, name, prev, base0)
    if not tune_on:
        st_run("UPDATE tuned SET ended=?, by='switched off' WHERE ended IS NULL", (now,))
    out["rounds"] = current(q)
    prune(st_run, now)
    return out


# =========================================================================== 每周总结里的几段
def weekly(cfg, q, state, a, b, span, name):
    """→ [(标题, 右边小字, [(左, 中, 右)])]，给周报用"""
    S = []
    s, p = score(q, a, b), score(q, a - (b - a), a)
    n = s["right"] + s["wrong"] + s["unsure"]
    if n or s["missed"]:
        r = [("Correct", f"last week {p['right']}", str(s["right"])), ("False", f"last week {p['wrong']}", str(s["wrong"])), ("Not sure", "seen from one side only", str(s["unsure"])),
             ("Missed", "15 min or more, no alert sent", str(s["missed"])), ("Too late", f"more than {(MAX_DELAY + 300) // 60} min", str(s["slow"]))]
        if s["late"] is not None:
            r.append(("First failure to alert", "typical", span(max(60, s["late"]))))
        S.append(("Alert accuracy", f"{s['pct']:.0f}%, at least {s['low']:.0f}%" if s["pct"] is not None else f"{plur(n, 'alert')}, too few for a percentage", r))
    L = [x for x in (state.get("brain") or {}).get("learned") or () if x.get("trend") or x["state"] in ("slower", "early")]
    L = [(x["name"], x) for x in L if x.get("trend")] + [(server_name(cfg, g), worst(g)) for g in servers(cfg, [x for x in L if not x.get("trend")])]
    if L:
        S.append(("Getting slower", "", [(nm, (f"{x['trend']['days']} days" if x.get("trend") else f"usually {x['usual']:.0f} ms"), f"{x['trend']['start']:.0f} to {x['trend']['end']:.0f} ms" if x.get("trend") else f"{x['now']:.0f} ms") for nm, x in L[:8]]))
    return S


def plur(n, w):
    return f"{n} {w}" + ("" if n == 1 else "s")


def side_exists(cfg):
    return os.path.exists(changes_file(cfg))
