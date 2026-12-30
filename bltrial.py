"""改设定之前先试跑（v4.9.6）：拿过去真的检查记录，照新的设定重算一次，跟现在的设定比。

只读记录，什么都不改。记录有多少天就讲多少天；试不到的（例如查得比以前密）照实说试不到。
会晚知道、会漏掉真的故障，一定写在最前面。
"""

DAY = 86400
SHORT = 600                 # 发出去 10 分钟内自己好了 = 短暂的
AREAS = (("smtp:", "smtp", "Mail server ports"), ("ns:", "authdns", "DNS name servers"))


def replay(rows, n):
    """连续 n 次失败才发，这段记录会怎样 → [(开始, 发出去的时间 或 None, 结束 或 None)]。rows = [(t, st)]，照时间排"""
    out, a, k, sent = [], None, 0, None
    for t, st in rows:
        if st == "fail":
            if a is None:
                a, k, sent = t, 0, None
            k += 1
            if k == n:
                sent = t
        elif a is not None and st == "ok":
            out.append((a, sent, t))
            a = None
    if a is not None:
        out.append((a, sent, None))
    return out


def thin(rows, step):
    """当作每 step 秒才查一次"""
    out, nxt = [], 0
    for r in rows:
        if r[0] >= nxt:
            out.append(r)
            nxt = r[0] + step * .9
    return out


def area(q, key, now, old, new, days=30):
    """old / new = (几次, 多少秒查一次) → 统计，没有记录就 None"""
    r = {"days": 0, "a": 0, "b": 0, "sa": 0, "sb": 0, "gone": [], "late": [], "servers": 0}
    first = now
    for (k,) in q("SELECT DISTINCT key FROM rounds WHERE key LIKE ? AND t>?", (key + "%", now - days * DAY)):
        rows = q("SELECT t, st FROM rounds WHERE key=? AND t>? AND st IN ('ok','fail') ORDER BY t", (k, now - days * DAY))
        if len(rows) < 20:
            continue
        r["servers"] += 1
        first = min(first, rows[0][0])
        x = replay(rows, old[0])
        y = replay(thin(rows, new[1]) if new[1] > old[1] else rows, new[0])
        for w, L in (("a", x), ("b", y)):
            r[w] += sum(s is not None for _, s, _ in L)
            r["s" + w] += sum(s is not None and e is not None and e - s < SHORT for _, s, e in L)
        for a, s, e in x:                               # 同一次故障，新的设定几时才发
            if s is None:
                continue
            z = next((t for b, t, c in y if t is not None and b >= a - 1 and (e is None or b <= e)), None)
            if z is None:
                r["gone"].append((e or now) - a)
            elif z > s + 1:
                r["late"].append(z - s)
    r["days"] = (now - first) / DAY
    return r if r["servers"] else None


def counts(q, now, a, b):
    """连续几次、多久查一次 改了 → 几句话。a, b = 现在 / 新的设置（blmond.Opt）"""
    from blreport import plural
    from blsettings import mins
    L = []
    for key, attr, name in AREAS:
        old, new = (a.fail_count, getattr(a, attr)), (b.fail_count, getattr(b, attr))
        if old == new:
            continue
        r = area(q, key, now, old, new)
        if not r or r["days"] < 1:
            L.append(f"{name}: not enough records to try this. It needs at least one day.")
            continue
        head = f"{name}, tried on the last {plural(round(r['days']), 'day')} of real checks: "
        real = [g for g in r["gone"] if g >= 900]
        if real:
            L.append(f"{head}{plural(len(real), 'fault')} of 15 minutes or more would get NO alert, the longest was {mins(max(real))}.")
            head = f"{name}: "
        if r["late"]:
            L.append(f"{head}{'a fault is' if len(r['late']) == 1 else 'faults are'} known up to {mins(max(r['late']))} later.")
            head = f"{name}: "
        d = r["b"] - r["a"]
        L.append(f"{head}{plural(r['b'], 'alert')} with these values, {r['a']} with the current ones." + (f" {r['sb']} of them ended within 10 minutes (now {r['sa']})." if r["sa"] or r["sb"] else ""))
        if d < 0 and not real and r["gone"]:
            L.append(f"{name}: the {plural(len(r['gone']), 'alert')} you would not get lasted {mins(max(r['gone']))} at most.")
        if new[1] < old[1]:
            L.append(f"{name}: checking more often than before cannot be tried on old records, so there can be more short alerts than shown.")
        if key == "ns:" and r["days"] < 25:
            L.append("Single DNS checks are kept for 7 days only.")
    if any(" alert" in x for x in L):
        L.append("Counted before the second source is asked, so the real number of mails can be lower.")
    return L


def mails(q, now, a, b, days=30):
    """不急的警告要不要寄信、几秒合成一封 → 几句话"""
    from blreport import plural
    L = []
    first = q("SELECT MIN(t) FROM trail WHERE t>?", (now - days * DAY,))
    first = first[0][0] if first and first[0][0] else None
    if not first:
        return ["No alert on record yet, so this cannot be tried."] if a.warn_mail != b.warn_mail or a.group != b.group else []
    span = plural(max(1, round((now - first) / DAY)), "day")
    if a.warn_mail != b.warn_mail:
        n = q("SELECT COUNT(*) FROM trail WHERE t>? AND level='warn' AND sent=?", (now - days * DAY, "report" if b.warn_mail else "mail"))[0][0]
        L.append(f"Last {span}: up to {plural(n, 'warning')} " + ("would have come as a mail. They were only in the reports." if b.warn_mail else "would have come in the reports instead of a mail."))
    if a.group != b.group:
        T = [t for (t,) in q("SELECT t FROM trail WHERE t>? AND sent='mail' ORDER BY t", (now - days * DAY,))]

        def n(g):
            out, end = 0, 0
            for t in T:
                if t > end:
                    out, end = out + 1, t + g
            return out
        L.append(f"Last {span}: {plural(n(b.group), 'alert mail')} with this value, {n(a.group)} now.")
    return L


