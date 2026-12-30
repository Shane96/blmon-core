"""Changes 页（v4.9.6）：写 CHG、改之前和改之后各量一次。只给管理员。

谁写哪个文件：chg.json 只有网页写，chg-measured.json 只有 blmond 写，互相只读。
量到的一定是真的检查结果，带时间；量不到就写 Not available。只看，不改任何服务器；不连到 ServiceNow。
改动期间的警报照常寄，只多一行 CHG 号码。
"""
import ipaddress
import json
import re
import secrets
import threading
import time

import blchg_ui
import blext
import blflow
import blmon
import blsec

ui = None                       # webui 载入时设定
PATH = "/changes"
FILE, MEASURED = "chg.json", "chg-measured.json"
KEEP, MAX_ST, MAX_KEYS = 60, 40000, 30
BODY = 400 * 1024               # 一份稿 40,000 字，中文编码之后是 9 倍
MYT = 8 * 3600                  # 画面用马来西亚时间的“墙上时间”，这里一律换成真正的时间
AHEAD, FRESH, AGAIN = 14 * 86400, 900, 300
LIMIT = 240                     # 一轮最多量多久；没量完的下一轮继续
MAIL = {"smtp", "smtpworld", "cert", "clock"}
KINDS = {"smtp": 2, "smtpworld": 2, "cert": 2, "clock": 2, "soa": 3, "pub": 7, "world": 2, "sig": 3, "port": 5}
SECRET = re.compile(r"\b(password|passwd|pwd|passcode|secret|api[ _-]?key|token)\b\s*(?:is|=|:)\s*\S+", re.I)
NAME = re.compile(r"(?=.{1,253}$)(?!-)[a-z0-9_*]([a-z0-9_\-]{0,62}\.)*[a-z0-9_\-]{0,62}", re.I)
TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR", "SRV", "CAA"}
AS = {"SPF": "TXT", "DKIM": "TXT", "DMARC": "TXT"}
TLS_PORTS = ((25, "starttls"), (587, "starttls"), (465, "tls"), (993, "tls"), (995, "tls"), (443, "tls"))
LOCK = threading.Lock()
norm = lambda s: re.sub(r"[^a-z0-9]", "", str(s).lower())       # noqa: E731


# =========================================================================== 存放
def _read(cfg, name, empty):
    try:
        with open(blmon._side_path(cfg, name), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, type(empty)) else empty
    except (OSError, ValueError):
        return empty


def drafts(cfg):
    """所有存下的 CHG，新的在前。坏掉的一条跳过，不影响其他"""
    return [d for d in _read(cfg, FILE, []) if isinstance(d, dict) and isinstance(d.get("id"), str) and isinstance(d.get("st"), dict)
            and all(isinstance(d.get(k), (int, float)) for k in ("start", "end"))][:KEEP]


def measured(cfg):
    return _read(cfg, MEASURED, {})


def key_ok(k):
    return isinstance(k, list) and bool(k) and all(isinstance(x, str) and len(x) <= 400 for x in k) and KINDS.get(k[0]) == len(k)


def kid(k):
    return json.dumps(k, ensure_ascii=False, separators=(",", ":"))


def save(cfg, user, id_, raw):
    if len(raw) > MAX_ST:
        raise ValueError("Too long to save. Make the text shorter")
    try:
        d = json.loads(raw)
        st, start, end = d["st"], float(d["start"]) / 1000 - MYT, float(d["end"]) / 1000 - MYT
        keys = [k for k in d.get("keys") or [] if key_ok(k)][:MAX_KEYS]
        if not (isinstance(st, dict) and st.get("jobs") and 1.5e9 < start < 4e9 and 1.5e9 < end < 4e9):
            raise ValueError
        hand = {str(a)[:120]: str(b)[:400] for a, b in list((d.get("hand") or {}).items())[:20]}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError("Not saved: this does not look like a change") from None
    if end <= start:
        raise ValueError("Not saved: the end is before the start")
    hit = next((m for x in _texts([st, d.get("title"), hand]) for m in [SECRET.search(x)] if m), None)
    if hit:
        raise ValueError(f'Not saved: it looks like there is a password after "{hit.group(1)}". Take it out first')
    num = str(d.get("num") or "").strip().upper()
    if num and not re.fullmatch(r"CHG\d{4,10}", num):
        raise ValueError("Not saved: the number should look like CHG0012345")
    with LOCK:
        L = drafts(cfg)
        old = next((x for x in L if x["id"] == id_), None)
        if id_ and not old:
            raise ValueError("Not saved: this change was deleted in another window")
        if not old and len(L) >= KEEP:
            raise ValueError(f"{KEEP} changes are saved already. Delete an old one first")
        new = {"id": old["id"] if old else secrets.token_hex(6), "title": str(d.get("title") or "Change")[:200], "start": round(start), "end": round(end), "num": num, "hand": hand,
               "servers": [str(s)[:80] for s in (d.get("servers") or [])[:20]], "keys": keys, "st": st, "by": user, "t": round(time.time()), "made": (old or {}).get("made") or round(time.time())}
        blmon._write_atomic(blmon._side_path(cfg, FILE), json.dumps([new] + [x for x in L if x["id"] != new["id"]], ensure_ascii=False))
    return new["id"]


def _texts(x):
    if isinstance(x, dict):
        for v in x.values():
            yield from _texts(v)
    elif isinstance(x, list):
        for v in x:
            yield from _texts(v)
    elif isinstance(x, str):
        yield x


def post(cfg, sess, f):
    """→ 回给画面的 JSON。只有存、删、马上量这三样"""
    core, do, id_ = cfg.core, f.get("do", ""), re.sub(r"[^0-9a-f]", "", f.get("id") or "")[:12]
    if do == "save":
        i = save(core, sess["user"], id_, f.get("data") or "")
        return {"ok": True, "id": i, "drafts": view(core)}
    d = next((d for d in drafts(core) if d["id"] == id_), None)
    if not d:
        raise ValueError("This change is not saved any more")
    if do == "delete":
        with LOCK:
            blmon._write_atomic(blmon._side_path(core, FILE), json.dumps([x for x in drafts(core) if x["id"] != id_], ensure_ascii=False))
        return {"ok": True}
    if do == "check":
        t = (measured(core).get(id_) or {}).get("t", 0)
        if not any(key_ok(k) for k in d.get("keys") or ()):
            raise ValueError("Nothing here can be measured from this server")
        if time.time() - t < 60:                                   # 连按不会变成一直去敲邮件服务器
            raise ValueError("Checked less than a minute ago. Try again in a minute")
        blmon.request_run(core, "chg", id_, sess["user"])
        return {"ok": True, "t": t}
    raise ValueError("Not known")


def view(cfg):
    """给画面用：时间换回墙上时间"""
    return [{**{k: d.get(k) for k in ("id", "title", "servers", "num", "hand", "st")}, "start": (d["start"] + MYT) * 1000, "end": (d["end"] + MYT) * 1000,
             "closed": time.time() > d["end"] + 7 * 86400} for d in drafts(cfg)]


def when(t):
    return time.strftime("%d %b %H:%M", time.gmtime(t + MYT)).lstrip("0")


def _date(t):
    return time.strftime("%d %b %Y", time.gmtime(t + MYT)).lstrip("0")


def judged(d, r):
    """一项的前后结果 → {b, a, fail, old}。
    b 一定要是开始之前量的、a 一定要是开始之后量的；改期之后留下的旧结果不算"""
    b, a = (dict(r[x]) if r.get(x) else None for x in ("b", "a"))
    b = b if b and b["t"] <= d["start"] + 60 else None
    a = a if a and a["t"] >= d["start"] else None
    must = bool(a and a.get("must"))
    renew = a and (a.get("grow") and "Not renewed" or "grow" not in a and any(isinstance(j, dict) and j.get("type") == "cert" for j in d["st"].get("jobs") or ()) and "Still the old certificate")
    if renew and b and a.get("exp") and b.get("exp") and a["exp"] <= b["exp"] + 3600:       # 换证书、更新签名的 CHG：到期日没有变，就是还没换到
        a.update(v=f"{a['v']}. {renew}", ok=False)
        must = True
    was = None if not b or b.get("na") else b.get("ok")
    gone = bool(a and a.get("na") and was)                          # 之前量得到、之后量不到：不能当成没事
    bad = bool(a and (a.get("ok") is False or gone))
    return {"b": b and dict(b, at=when(b["t"])), "a": a and dict(a, at=when(a["t"])), "fail": bad and (was is not False or must), "old": bad and was is False and not must}


def results(cfg, id_):
    """一个 CHG 的前后结果 → {"t", "m": {key: {b, a, fail, old}}}"""
    d = next((d for d in drafts(cfg) if d["id"] == id_), None)
    m = measured(cfg).get(id_) or {}
    if not d:
        return {"t": 0, "m": {}}
    return {"t": m.get("t", 0), "m": {k: judged(d, r) for k, r in (m.get("m") or {}).items() if isinstance(r, dict)}}


# =========================================================================== 量（只在 blmond 的工作线程里跑）
def ns_known(cfg, state):
    """我们自己的 name server：名字 → 地址"""
    out = {}
    for n, ip, _ in blsec.servers(cfg, json.loads(json.dumps(state.get("authdns_ipcache") or {}))):
        out.setdefault(n.lower(), ip)
    return out


def find_ip(cfg, nodes, name, ns=None):
    """画面上的名字（MX-003）→ (地址, 邮件服务器资料)。只认得我们自己监控的，其他一律不连。
    (None, None) = 不认识；("", None) = 有两台都叫这个名字，不猜"""
    raw = (name or "").strip().lower().rstrip(".")
    n, m = norm(raw), re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", raw)
    byip, ns = {x["ip"]: x for x in nodes}, ns or {}
    if m:
        ip = m.group(0)
        return (ip, byip.get(ip)) if ip in byip or ip in cfg.by_ip or ip in ns.values() else (None, None)
    if len(n) < 3:
        return None, None
    if raw in ns:
        return ns[raw], None
    L = {x["ip"]: x for x in nodes if n in norm(x["name"])}
    if len(L) == 1:
        return next(iter(L.items()))
    S = {ip for k, ip in ns.items() if k.split(".")[0] == raw}     # dns1 两个网域都有
    T = {t.ip for t in cfg.targets if t.name and n in norm(t.name)}
    for x in (L, S, T):
        if x:
            return (next(iter(x)), byip.get(next(iter(x)))) if len(x) == 1 else ("", None)
    return None, None


def na(why):
    return {"v": f"Not available, {why}", "ok": None, "na": 1}


def _ports(L):
    L = [str(p) for p in L]
    return ("port " if len(L) == 1 else "ports ") + (", ".join(L[:-1]) + " and " + L[-1] if len(L) > 1 else L[0])


def _shut(state, ip, port):
    """这个 port 从来没有从这里通过（防火墙还没开）→ 不能说成坏了"""
    return f"{ip}:{port}" not in (state.get("seen_ports") or ())


def _cert(cfg, state, node):
    """每个有 TLS 的 port 都看：换证书最常见的错，就是有一个 port 还在用旧的"""
    ip, mine = node["ip"], [p for p, _ in node["ports"]]
    L = [(p, m) for p, m in TLS_PORTS if p in mine] or [(443, "tls")]
    t = cfg.by_ip.get(ip)
    sni = (cfg.sni_for(t) if t else "") or ((state.get("ptr") or {}).get(ip) or {}).get("ptr", "")
    dates, wrong, none, shut, busy = {}, [], [], [], []
    for i, (p, mode) in enumerate(L):
        if i:
            time.sleep(cfg.tls_pace)
        r = blmon.cert_check(cfg, ip, p, mode, sni)
        if r["status"] == "busy":
            time.sleep(max(5, cfg.tls_pace))
            r = blmon.cert_check(cfg, ip, p, mode, sni)
        s = r["status"]
        if r.get("not_after"):
            dates.setdefault(round(r["not_after"]), []).append(p)
            if s in ("expired", "invalid"):
                wrong.append(f"{blmon.CERT_TXT[s]} on port {p}")
        else:
            {"none": none, "closed": shut, "busy": busy}.get(s, wrong).append(p if s in ("none", "closed", "busy") else f"TLS handshake failed on port {p}")
    shut = [p for p in shut if not _shut(state, ip, p)]                     # 从来没通过的：防火墙，不算
    if dates:
        first = min(dates)
        v = "; ".join(f"ends {_date(t_)} on {_ports(P)}" for t_, P in sorted(dates.items()))
        bad = wrong + ([f"no answer on {_ports(shut)}"] if shut else [])
        v = f"OK, {v}" if len(dates) == 1 and not bad else v[:1].upper() + v[1:]
        return {"v": ". ".join([v] + [x[:1].upper() + x[1:] for x in bad]), "ok": len(dates) == 1 and not bad, "exp": first}
    if wrong:
        return {"v": "; ".join(x[:1].upper() + x[1:] for x in wrong), "ok": False}
    if none:
        return {"v": f"TLS is not offered on {_ports(none)}", "ok": False}
    return na("the server did not take our connection") if busy else {"v": f"No answer on {_ports(shut)}", "ok": False} if shut else na("no TLS port is open to this server yet")


def _clock(cfg, node, talk):
    ip = node["ip"]
    try:
        k = talk.get(ip) or talk.setdefault(ip, blext.smtp_talk(cfg, ip, 25))
    except (OSError, ValueError, blmon.TLSSetupError):
        return na("no answer on port 25")
    s = k.get("skew")
    if s is None:
        return na("the server does not show its time")
    s = abs(round(s))
    return {"v": f"{s} s off" if s < 120 else f"{round(s / 60)} min off", "ok": s < 120}


def _world(ask, key):
    try:
        got = ask(key)
    except Exception:  # noqa
        got = None
    if got is None:
        return na("the outside check is off or did not answer")
    ok = sum(g[1] == "ok" for g in got)
    if len(got) < 2:
        return na("too few places answered")
    return {"v": f"{ok} of {len(got)} places can connect", "ok": ok > len(got) / 2}


def _rev(d):
    """PTR 的 CHG 写的是地址，查的是反向的名字"""
    try:
        return ipaddress.ip_address(d).reverse_pointer
    except ValueError:
        return d


def _some(L, n=4):
    L = sorted(L)
    return ", ".join(L[:n]) + (f" and {len(L) - n} more" if len(L) > n else "")


def _zone(dom, act, ns, blocked):
    """新加或拿掉整个 zone：直接问我们自己的每一台 name server"""
    have, mute, asked = {}, [], 0
    for n, ip in sorted(ns.items()):
        if not ip or ip in blocked:
            continue
        asked += 1
        m = blext._ask2(ip, dom, "SOA", rd=False)
        s = blext._vals(m, "SOA")
        if m is None:
            mute.append(n)
        elif s:
            have[n] = s[0].serial
    if len(mute) == asked:
        return na("our name servers do not answer this server")
    tail = f". No answer: {_some(mute)}" if mute else ""
    if act == "remove":
        return {"v": (f"On {_some(have)}" if have else "Not on our name servers") + tail, "ok": not have, "must": 1}
    if not have:
        return {"v": "Not on our name servers" + tail, "ok": False, "must": 1}
    first = blext._ask2(ns[sorted(have)[0]], dom, "NS", rd=False)
    listed = {str(x.target).rstrip(".").lower() for x in blext._vals(first, "NS")} & {n for n, ip in ns.items() if ip not in blocked}
    miss, old = listed - set(have), {n for n, s in have.items() if s != max(have.values())}
    v = f"On {_some(have)}" + (f", serial {max(have.values())}" if not old else f". Old serial on {_some(old)}") + (f". Missing on {_some(miss)}" if miss else "") + tail
    return {"v": v, "ok": not miss and not old, "must": 1}


def _soa(cfg, state, dom, blocked):
    if not dom:                                       # 没有写哪个域名：看我们自己监控的那几个
        L = {z: v for z, v in (state.get("authdns") or {}).items() if time.time() - v.get("checked", 0) < 1800}
        if not L:
            return na("no zone was checked in the last 30 minutes")
        bad = [z for z, v in L.items() if v["level"] == "bad" or any(i[0] == "serial" for i in v.get("issues") or ())]
        return {"v": f"{len(L) - len(bad)} of {len(L)} zones OK" + (f". Problem: {', '.join(bad[:3])}" if bad else ""), "ok": not bad}
    zone = blext.zone_of("8.8.8.8", dom) or blext.zone_of("1.1.1.1", dom)
    if not zone:
        return na("the zone was not found on public DNS")
    R = blext.ns_signatures(cfg, zone, "8.8.8.8")
    if not R:
        return na("no name server was found")
    seen, hid = [r for r in R if r["ip"] not in blocked], [r["ns"] for r in R if r["ip"] in blocked]
    if not seen:
        return na("the name servers cannot be reached from this server")
    good = [r for r in seen if r["ok"]]
    top = {r["serial"] for r in good}
    v = f"{len(good)} of {len(seen)} answer" + (f", serial {next(iter(top))}" if len(top) == 1 else "")
    if len(good) < len(seen):
        v += ". No answer: " + _some({r["ns"] for r in seen if not r["ok"]})
    if len(top) > 1:
        v += ". Old serial on " + _some({r["ns"] for r in good if r["serial"] != max(top)})
    if hid:
        v += f". Not checked, port 53 not open to this server: {_some(set(hid), 3)}"
    return {"v": v, "ok": len(good) == len(seen) and len(top) == 1}


def _flat(s):
    return re.sub(r"\s+", " ", str(s).replace('" "', "").replace('"', "")).strip().rstrip(".").lower()


def _records(server, dom, rt, label, cd=False, rd=True):
    """→ (内容, 错误码, 还要多少秒过期)；没有回答 → None"""
    m = blext._ask2(server, dom, rt, cd=cd, rd=rd)
    if not m:
        return None
    L = sorted(_flat(x.to_text()) for x in blext._vals(m, rt))
    if label in ("SPF", "DMARC"):
        L = [x for x in L if x.startswith({"SPF": "v=spf1", "DMARC": "v=dmarc1"}[label])]
    mine = [rs.ttl for rs in m.answer if rs.rdtype == blmon.dns.rdatatype.from_text(rt)]
    return L, m.rcode(), max(mine or [rs.ttl for rs in m.answer] or [0])


def _has(L, w, rt):
    return any(w == x or w in x.split() or rt == "TXT" and w in x for x in L)


def _ttl(cfg, dom, rt, label, ttl, blocked):
    """改 TTL：要看我们自己的 name server。公共 DNS 的数字一直在倒数，不能用"""
    if not ttl.isdigit():
        return na("write the TTL in seconds")
    zone = blext.zone_of("8.8.8.8", dom) or blext.zone_of("1.1.1.1", dom)
    if not zone:
        return na("the zone was not found on public DNS")
    T, val = {}, set()
    for r in blext.ns_signatures(cfg, zone, "8.8.8.8"):
        g = _records(r["ip"], dom, rt, label, rd=False) if r["ip"] and r["ip"] not in blocked else None
        if g and g[0]:
            T.setdefault(g[2], set()).add(r["ns"])
            val.add(", ".join(g[0]))
    if not T:
        return na("no name server gives this record to this server")
    v = f"TTL {next(iter(T))} on {_some(next(iter(T.values())))}" if len(T) == 1 else "; ".join(f"TTL {t} on {_some(n)}" for t, n in sorted(T.items()))
    x = "; ".join(sorted(val))
    return {"v": v + (f". Value: {x if len(x) <= 120 else x[:117] + '...'}" if x else ""), "ok": set(T) == {int(ttl)}, "must": 1}


def _given(cfg, dom, act, ns):
    """整个 zone 加进来或拿掉之后，外面的人被带到哪里（registry 上面写的 name server）"""
    got = [g for g in (_records(r, dom, "NS", "NS") for r in ("8.8.8.8", "1.1.1.1")) if g]
    if not got:
        return na("8.8.8.8 and 1.1.1.1 do not answer this server")
    L = sorted({x for g in got for x in g[0]})
    ours = [x for x in L if x in ns]
    if not L:
        if any(g[1] == 2 for g in got):
            return {"v": "SERVFAIL. The registry points to name servers that do not have this zone", "ok": None}
        return {"v": "Not in public DNS" + (" yet. The domain owner has to point it to our name servers" if act != "remove" else ""), "ok": None if act != "remove" else True}
    if act == "remove":
        return {"v": f"Public DNS still uses {_some(ours)}" if ours else f"Moved to {_some(L)}", "ok": not ours, "must": 1}
    return {"v": f"Public DNS uses {_some(L)}" + ("" if ours else ", not our name servers yet"), "ok": True if ours else None}


def _pub(cfg, dom, rt, want, act, blocked, ttl="", old="", ns=()):
    label = rt.upper()
    if label == "ZONE":
        return _given(cfg, dom, act, ns)
    if label == "DKIM" and "._domainkey." not in dom.lower():
        return na("the DKIM selector is not in the name")
    if label == "DMARC" and not dom.lower().startswith("_dmarc."):
        dom = "_dmarc." + dom
    rt = AS.get(label, label) or "A"
    if rt not in TYPES:
        rt = "A"
    if ttl:
        t = _ttl(cfg, dom, rt, label, ttl, blocked)
        if not want:
            return t
        v = _pub(cfg, dom, label, want, act, blocked, "", old)
        return v if v.get("na") else {"v": f"{v['v']}. {t['v'].partition('. Value: ')[0]}", "ok": bool(v["ok"] and t["ok"]), "must": 1}
    got = {r: _records(r, dom, rt, label) for r in ("8.8.8.8", "1.1.1.1")}
    vals = {r: g[0] for r, g in got.items() if g}
    if not vals:
        return na("8.8.8.8 and 1.1.1.1 do not answer this server")
    text = {}
    for r, g in got.items():
        t = "no answer" if g is None else ", ".join(g[0]) if g[0] else "no record" if g[1] in (0, 3) else blmon.DNS_RCODE.get(g[1], f"error {g[1]}")
        text[r] = t if len(t) <= 160 else t[:157] + "..."
    v = text["8.8.8.8"] if len(set(text.values())) == 1 else "; ".join(f"{r}: {x}" for r, x in text.items())
    W, off = [w for w in ([_flat(want)] if rt == "TXT" else [_flat(w) for w in want.split(",")]) if w], act == "remove"
    past = _flat(old) if act == "change" and rt != "TXT" and _flat(old) not in W else ""

    def fits(L):
        """这一份回答对不对。拿掉：一个都不能剩；改：新的都要在，旧的要不见"""
        if off:
            return not any(_has(L, w, rt) for w in W) if W else not L
        return (all(_has(L, w, rt) for w in W) if W else bool(L)) and not (past and _has(L, past, rt))
    good = len(vals) == 2 and all(fits(L) for L in vals.values())
    if good or not (W or off):
        return {"v": v, "ok": good, **({"must": 1} if W or off else {})}
    both = past and all(_has(L, w, rt) for L in vals.values() for w in W)
    # 公共 DNS 还没看到：直接问每一台 name server，分得出是“还在 cache”还是“我们这边没改到”
    zone, late, mine = blext.zone_of("8.8.8.8", dom) or "", max([g[2] for g in got.values() if g] or [0]), {}
    for r in (blext.ns_signatures(cfg, zone, "8.8.8.8") if zone else ()):
        g = _records(r["ip"], dom, rt, label, rd=False) if r["ip"] and r["ip"] not in blocked else None
        if g:
            mine.setdefault(r["ns"], []).append(fits(g[0]))
    if mine:
        no = sorted(n for n, L in mine.items() if not all(L))
        v += (f". The old one is still there too, on {_some(no)}" if no and both else f". Not changed yet on {_some(no)}" if no else ". Our name servers already have it, public DNS keeps the old answer" + (f" for up to {max(1, round(late / 60))} min" if late else " for a while"))
    return {"v": v, "ok": False, "must": 1}


def _sig(cfg, dom, act, blocked):
    zone = dom and blext.zone_of("8.8.8.8", dom)
    if not zone:
        return na("no domain is given" if not dom else "the zone was not found on public DNS")
    R = [r for r in blext.ns_signatures(cfg, zone, "8.8.8.8") if r["ip"] not in blocked and r["ok"]]
    if not R:
        return na("no name server answers this server")
    L, must = [r for r in R if r.get("exp")], {"must": 1} if act else {}
    m = blext._ask2("8.8.8.8", zone, "DS") or blext._ask2("1.1.1.1", zone, "DS") if act in ("add", "remove") else None
    ds = None if m is None or m.rcode() not in (0, 3) else bool(blext._vals(m, "DS"))
    if act == "remove":                                    # 先拿掉 registry 的 DS，再拿掉签名；反过来做，外面就打不开
        v = f"Signed on {_some({r['ns'] for r in L})}" if L else "Not signed"
        v += ". DS not checked" if ds is None else ", no DS at the registry" if not ds else ". DS is still at the registry" + ("" if L else ", so the domain fails for users. Remove the DS now")
        return {"v": v, "ok": not L and not ds, "must": 1}
    if not L:
        return {"v": "Not signed", "ok": False if act else None, **must}
    if len(L) < len(R):
        return {"v": "No signature on " + _some({r["ns"] for r in R if not r.get("exp")}), "ok": False, **must}
    end = min(r["exp"] for r in L)
    left = (end - time.time()) / 86400
    return {"v": (f"Valid on {len({r['ns'] for r in L})} name servers, {int(left)} days left" if left > 0 else f"Expired {_date(end)}") + ("" if ds is None else ". DS is at the registry" if ds else ". No DS at the registry yet"),
            "ok": left > 0, "exp": end, "grow": int(act == "renew"), **must}


def _region(cfg, dom):
    """各国的结果：只用平常那一项检查存下来的，绝不把客户的域名送出去"""
    d = blsec.load(cfg, "security").get("region") or {}
    z = d.get("zone") or {}
    if dom and dom.lower() not in {x.lower() for x in z}:
        return na("only our own zones are checked from other countries")
    if time.time() - d.get("t", 0) > 3600 or not z:
        return na("no result in the last hour")
    L = [r for k, v in z.items() if not dom or k.lower() == dom.lower() for r in (v.values() if isinstance(v, dict) else ())]
    st = [r[0] for r in L if isinstance(r, (list, tuple)) and r and r[0] in ("ok", "fail")]
    if not st:
        return na("no result in the last hour")
    return {"v": f"{st.count('ok')} of {len(st)} places OK, checked {when(d['t'])}", "ok": st.count("ok") > len(st) / 2}


def _port(cfg, nodes, ns, dst, ports, proto, act):
    P = [int(p) for p in re.findall(r"\d{1,5}", ports) if 0 < int(p) < 65536][:6]
    proto = "TCP + UDP" if proto.lower() == "any" and 53 in P else proto
    if not P or re.search(r"\d\s*(?:-|to)\s*\d", ports):
        return na("write the ports one by one")
    D, bad, say, known = [x for x in re.split(r"\s*(?:,|;|&|\+|/|\band\b)\s*", dst) if x.strip()][:6], [], [], []
    for x in D:
        ip, _ = find_ip(cfg, nodes, x, ns)
        if not ip:
            bad.append(f"{x[:40]}: " + ("two servers have this name, write the full one" if ip == "" else "not in our list, so it is not touched"))
            continue
        out = {}
        for p in P:
            if "UDP" in proto.upper():
                out[f"UDP {p}"] = blmon.soa_query(ip, ".", 3, 2)["status"] in ("ok", "lame") if p == 53 else None
            if "UDP" not in proto.upper() or "TCP" in proto.upper():
                out[f"TCP {p}"] = blmon.tcp_answers(ip, p, 5)
            time.sleep(0.5)
        known += [v for v in out.values() if v is not None]
        say.append((f"{x}: " if len(D) > 1 else "") + ", ".join(f"{k} {'open' if v else 'no answer' if v is not None else 'cannot be tested'}" for k, v in out.items()))
    if not known:
        return na((bad or ["UDP can only be tested on port 53"])[0].partition(": ")[2] or bad[0] if bad else "UDP can only be tested on port 53")
    good = not any(known) if act in ("remove", "block") else all(known)
    return {"v": "; ".join(say + bad), "ok": good and not bad, "must": 1}


def run(cfg, state, nodes, ask, keys, paused=(), limit=LIMIT):
    """每一项各量一次 → {key: 结果}。一项出错只影响那一项；同一台一个接一个，不同台同时；时间到了没量的下一轮再量。
    ask(key) = 从外面看的那一个函数"""
    end = time.monotonic() + limit
    blocked = {i[0].rpartition("@")[2] for z in (state.get("authdns") or {}).values() for i in z.get("issues") or () if i[0].startswith("path:")}
    ns = ns_known(cfg, state) if any(k[0] == "port" or k[0] == "soa" and k[2] or k[0] == "pub" and k[2].lower() == "zone" for k in keys) else {}
    G = {}
    for k in keys[:MAX_KEYS]:
        G.setdefault(norm(k[1]) if k[0] in MAIL else "port" if k[0] == "port" else "dns", []).append(k)

    def one(k, talk):
        kind = k[0]
        if kind in MAIL:
            _, node = find_ip(cfg, nodes, k[1])
            if not node:
                return na("this server is not in the mail server list")
            if node["ip"] in paused:
                return na("checks on this server are paused, it does not take our connections")
            if kind == "cert":
                return _cert(cfg, state, node)
            if 25 not in [p for p, _ in node["ports"]]:
                return na("port 25 is not monitored on this server")
            if kind == "smtpworld":
                return _world(ask, f"tcp|{node['ip']}|25")
            if kind == "clock":
                return _clock(cfg, node, talk)
            r = blflow.pulse(cfg, node)
            return {"v": f"{r['ms']} ms", "ok": True} if r.get("ok") else na("port 25 is not open to this server yet") if _shut(state, node["ip"], 25) else {"v": "No answer", "ok": False}
        if kind == "port":
            return _port(cfg, nodes, ns, *k[1:])
        d = _rev(k[1].strip().rstrip(".").lower())
        if d and not NAME.fullmatch(d):
            return na("this is not a domain name")
        if kind == "soa":
            return _zone(d, k[2], ns, blocked) if k[2] and d else _soa(cfg, state, d, blocked)
        return _pub(cfg, d, *k[2:5], blocked, *k[5:], ns) if kind == "pub" else _sig(cfg, d, k[2], blocked) if kind == "sig" else _region(cfg, d)

    def group(L):
        out, talk = {}, {}
        for n, k in enumerate(L):
            if time.monotonic() > end:
                break
            if n and k[0] in MAIL - {"smtpworld"}:
                time.sleep(cfg.pace)
            try:
                r = one(k, talk)
            except Exception as e:  # noqa
                blmon.log.warning("Change check %s failed: %s", k[0], type(e).__name__)
                r = na("the check itself failed")
            out[kid(k)] = dict(r, t=round(time.time()))
        return out
    out = {}
    if G:
        with blext.Pool(min(4, len(G))) as ex:
            for r in ex.map(group, G.values()):
                out.update(r)
    return out


def wants(d, m, now, asked=0):
    """这一刻要量什么 → ("b" 或 "a", [key…])"""
    keys, L = [k for k in d.get("keys") or [] if key_ok(k)], m.get("m") or {}
    last = lambda k, ph: ((L.get(kid(k)) or {}).get(ph) or {}).get("t", 0)              # noqa: E731
    if now < d["start"]:                                   # 存了就先量一次；开始前 15 分钟再量一次，那个才是最后的“之前”
        since = max(asked, d["start"] - FRESH if d["start"] - now <= FRESH else 1 if d["start"] - now < AHEAD else 0)
        return "b", [k for k in keys if last(k, "b") < since]
    since = asked if asked >= d["start"] else 0
    if d["end"] <= now < d["end"] + 86400:                 # 结束时、半小时后各一次
        since = max(since, d["end"] + (1800 if now >= d["end"] + 1800 else 0))
    sick = lambda k: now < d["end"] + 4 * 3600 and last(k, "a") and now - last(k, "a") >= AGAIN and judged(d, L.get(kid(k)) or {})["fail"]        # noqa: E731
    ill = {k[0] for k in keys if now >= d["end"] and sick(k)}
    dns = {"soa", "pub", "sig"}                            # DNS 那几项互相有关：有一项不对就一起再看，前后才对得上
    return "a", [k for k in keys if last(k, "a") < since or now >= d["end"] and (sick(k) or k[0] in dns and ill & dns and now - last(k, "a") >= AGAIN)]


def due(cfg, now, asked=None, top=3):
    """→ [(id, "b" 或 "a", [key…])]"""
    M, out = measured(cfg), []
    for d in drafts(cfg):
        ph, keys = wants(d, M.get(d["id"]) or {}, now, (asked or {}).get(d["id"], 0))
        if keys:
            out.append((d["id"], ph, keys))
    return sorted(out, key=lambda x: x[0] not in (asked or {}))[:top]


def store(cfg, got, now):
    """blmond 写结果。已经删掉的 CHG 一起清掉。got = [(id, "b"/"a", 要量的 key, 结果)] → 全部量完的 id"""
    ids, M, full = {d["id"]: d for d in drafts(cfg)}, measured(cfg), []
    M = {k: v for k, v in M.items() if k in ids and isinstance(v, dict) and isinstance(v.get("m"), dict)}
    for id_, ph, keys, R in got:
        if id_ not in ids:
            continue
        m = M.setdefault(id_, {"m": {}})
        keep = {kid(k) for k in ids[id_].get("keys") or [] if key_ok(k)}
        m["m"] = {k: v for k, v in m["m"].items() if k in keep and isinstance(v, dict)}
        for k, r in R.items():
            if k in keep:
                m["m"].setdefault(k, {})[ph] = r
        if all(kid(k) in R for k in keys):
            m["t"] = round(now)
            full.append(id_)
    blmon._write_atomic(blmon._side_path(cfg, MEASURED), json.dumps(M, ensure_ascii=False))
    return full


# =========================================================================== 别的地方要用的
def about(d):
    """这个改动碰到哪些东西 → [(显示的名字, 用来对的字)]"""
    out = [(s, norm(s)) for s in d.get("servers") or ()]
    for k in d.get("keys") or ():
        if key_ok(k) and k[0] == "port":
            out += [(x.strip(), norm(x)) for x in re.split(r",|;|&|\+|/|\band\b", k[1])]
        elif key_ok(k) and k[0] in ("soa", "pub", "sig") and k[1]:
            out.append((k[1], "@" + k[1].strip().rstrip(".").lower()))
    return [(s, n) for s, n in dict.fromkeys(out) if len(n) >= 4]


def during(cfg, a, b=None):
    """这段时间里正在做的改动（有 CHG 号码的才算）"""
    return [d for d in drafts(cfg) if d.get("num") and d["start"] <= (b or a) and d["end"] >= a]


def line(cfg, who, name="", now=None):
    """警报里多的那一行：正在这台上面做的 CHG。只加一行，不改级别、不晚寄"""
    now, w = now or time.time(), str(who).lstrip("@").lower()
    for d in during(cfg, now):
        for s, n in about(d):
            if n[0] == "@" and (w == n[1:] or n.endswith("." + w)) or n[0] != "@" and (n in norm(name) or n in norm(w)):
                return f"{d['num']} is in progress on {s} until {time.strftime('%H:%M', time.gmtime(d['end'] + MYT))}."
    return ""


# =========================================================================== 画面
def certs(v, nodes):
    """现在的证书几时到期：用平常检查的结果 → {画面上的名字: {t, d}}"""
    out = {}
    for n in ("MX-003", "MX-004", "SMTP-001", "SMTP-002", "SMTP-89", "Barracuda ESG", "CloudMail"):
        ip, _ = find_ip(v.core, nodes, n)
        P = (((v.state.get("nodes") or {}).get(ip) or {}).get("ports") or {}).values() if ip else ()
        t = min([(p.get("cert") or {}).get("not_after") or 9e12 for p in P if isinstance(p, dict)] or [9e12])
        if t < 9e12:
            out[n] = {"t": t, "d": _date(t)}
    return out


def page(v, sess, flash, nonce, P, can):
    import blpages
    x = blpages.ext(v.cfg)
    boot = {"drafts": view(v.core), "csrf": sess["csrf"], "can": bool(can), "q": P.get("q", "")[:400], "id": P.get("id", "")[:12], "certs": certs(v, x.nodes if x else [])}
    data = json.dumps(boot, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", " ").replace("\u2029", " ")
    body = (f"<style>{blchg_ui.CSS}</style>{ui._msgs(flash)}<div id='chg'>{blchg_ui.HTML}</div>"
            f'<script type="application/json" id="chgboot" nonce="{nonce}">{data}</script><script nonce="{nonce}">{blchg_ui.ENGINE}</script><script nonce="{nonce}">{blchg_ui.JS}</script>')
    return ui.page("Changes · NOC Monitoring", body, sess["user"], sess["csrf"], PATH, nonce)
