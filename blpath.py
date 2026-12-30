#!/usr/bin/env python3
"""
blpath.py - 分清“服务器真的坏了”和“只是这台监控机到它的路不通”（v4.7.1）。

监控机连不到一台服务器时，用公开的 Globalping 从几个国家再问同一台、同一个端口：
  up    外面至少两处有正确回答        → 服务器是好的，只是我们这边的路不通（警告，不重复提醒）
  down  外面至少两处都没有回答        → 真的坏了（严重）
  part  换了别的国家再问，还是一半以上没有回答 → 真的有问题（严重）
  ""    查不到、资料太旧              → 当作没有证据，照原来的严重告警，绝不当成没事
只有一种例外（blind）：这条路从我们这边一直不通，不通的时候外面也证实过它是好的，现在只是外面那个服务问不到。
这时“我们连不到”本来就不代表什么，所以写“现在看不到”，不写“坏了”，并且马上告诉管理员。同一个区域还有别台真的坏，就不算这种例外。
送出去的只有本来就公开的服务器地址、端口和域名。
"""
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor as Pool

import blmon

API = "https://api.globalping.io/v1/measurements"
PLACES = 4              # 每次问几个国家
AGAIN = 300             # 秒：路还不通时，多久从外面再确认一次
VALID = 1800            # 秒：外面的“正常”最多用这么久，之后没有新证据就不算
RETRY = 120             # 没有得到答案时多久再问
MAIL_HOUR = 60           # 其中邮件服务器每小时可以用掉几次
PER_HOUR = 100          # 每小时最多用掉几次免费额度（没登录共 250 次，其余留给“从不同国家看”）
MAX_KEYS = 12
MARK = "but not to this monitoring server"      # 说明文字里固定有这一句，网页和报告靠它认出这一种
BLIND = "cannot be checked now"                 # 连外面也问不到的时候，多这一句


def _api(url, body=None, timeout=6):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"User-Agent": "blmon", "Content-Type": "application/json", "Accept": "application/json"})
    with blmon.open_https(req, timeout) as r:
        return json.loads(r.read(1024 * 1024).decode("utf-8", "replace"))


def probe(key, countries, wait=20):
    """key = dns|IP|域名、dnst|IP|域名（走 TCP）、res|0|域名（经当地的解析器）或 tcp|IP|端口 → [(国家, ok / fail, serial 或 None)]；没有探针、对方服务自己出错的不列"""
    kind, ip, what = key.split("|")
    if kind == "res":
        body = {"type": "dns", "target": what, "measurementOptions": {"query": {"type": "A"}}}
    elif kind in ("dns", "dnst"):
        body = {"type": "dns", "target": what, "measurementOptions": {"query": {"type": "SOA"}, "resolver": ip, "protocol": "TCP" if kind == "dnst" else "UDP"}}
    else:
        body = {"type": "ping", "target": ip, "measurementOptions": {"packets": 2, "protocol": "TCP", "port": int(what)}}
    m = _api(API, dict(body, locations=[{"country": c, "limit": 1} for c in countries]))
    if not re.fullmatch(r"[A-Za-z0-9_\-]{4,64}", str(m.get("id"))):
        raise ValueError("odd answer from the outside service")
    end = time.time() + wait
    while True:
        time.sleep(1)
        r = _api(f"{API}/{m['id']}")
        if r.get("status") != "in-progress" or time.time() > end:
            break
    out = []
    for x in r.get("results") or ():
        c, q = str((x.get("probe") or {}).get("country"))[:2], x.get("result") or {}
        if q.get("status") == "failed" and q.get("failureSource") != "internal":
            out.append((c, "fail", None))
        elif q.get("status") == "finished" and kind == "tcp":
            out.append((c, "ok" if ((q.get("stats") or {}).get("rcv") or 0) > 0 else "fail", None))
        elif q.get("status") == "finished" and kind == "res":
            out.append((c, "ok" if q.get("statusCodeName") == "NOERROR" else "fail", None))
        elif q.get("status") == "finished":
            soa = next((str(a.get("value")).split() for a in q.get("answers") or () if a.get("type") == "SOA"), [])
            good = q.get("statusCodeName") == "NOERROR" and len(soa) > 2 and soa[2].isdigit()
            out.append((c, "ok" if good else "fail", int(soa[2]) if good else None))
    return out


def judge(got, last=False):
    """up = 不到三分之一没有回答。last = 已经换别的国家再问过一次了：还是说不清的，就是一部分地方真的没有回答"""
    ok, bad = sum(g[1] == "ok" for g in got), sum(g[1] == "fail" for g in got)
    return "up" if ok >= 2 and bad * 3 < ok + bad else "down" if bad >= 2 and not ok else "part" if last and ok and bad >= 2 else ""


class Outside:
    """外面看到的结果。几个检查在各自的线程里用同一份，同一台不会重复问"""

    def __init__(self, data=None):
        self.d = {k: v for k, v in (data or {}).items() if isinstance(v, dict) and k.count("|") == 2}
        for v in self.d.values():
            if v.get("st") == "up" and "from" not in v:          # 旧版本留下的：是连不到的时候才去问的
                v["from"] = v.get("t")
        self.lock, self.rest, self.used = threading.Lock(), 0.0, []

    def ask(self, keys, countries, now=None):
        """需要时才去问。任何错误都只是“没有证据”，绝不影响原来的检查"""
        keys = list(dict.fromkeys(keys))[:MAX_KEYS]
        if not keys or not countries:
            return
        with self.lock:
            now = now or time.time()
            for k in [k for k, v in self.d.items() if now - v.get("asked", 0) > 2 * VALID]:
                del self.d[k]
            live = set(keys) | {k for k, v in self.d.items() if now - v.get("want", 0) < 900}
            box = {}
            for k in sorted(k for k in live if k.startswith("tcp|")):
                box.setdefault(k.split("|")[1], []).append(k)
            mail, main = sum(map(len, box.values())), {next((k for k in L if k.endswith("|25")), L[0]) for L in box.values()}
            # 邮件服务器先：各用各的额度，DNS 那边多几台不会拖慢它。间隔一定比 VALID 短，不然“外面是好的”会自己过期。同一台几个 port：25 问得勤，其余三次才一次，它一坏就马上全部问
            often = min(1200, max(AGAIN, (len(main) + (mail - len(main)) / 3) * PLACES * 3600 / MAIL_HOUR))
            G = {True: often, False: min(VALID - 300, max(AGAIN, (len(live) - mail) * PLACES * 3600 / (PER_HOUR - (MAIL_HOUR if mail else 0) / 2)))}
            due, room = [], PER_HOUR - sum(n for t, n in self.used if now - t < 3600)
            for k in keys:
                gap = G[k.startswith("tcp|")] if k in main or not k.startswith("tcp|") else min(1200, 3 * often)
                v = self.d.setdefault(k, {"asked": 0})
                v["want"] = now
                v["from"] = v.get("from") or now          # 从我们这边连不到，是从什么时候开始的
                if now - v["from"] < 900 and mail <= 4 and room >= PLACES and now - v["asked"] >= AGAIN:         # 刚开始不通的头 15 分钟问得勤：常常是先断了路，几分钟后服务器才真的倒
                    gap, room = AGAIN, room - PLACES
                if now >= self.rest and now - v["asked"] >= (gap if v.get("st") and v.get("mixed", 0) != 1 else max(RETRY, gap / 2)):
                    due.append(k)
            if not due:
                return

            self.used = [(t, n) for t, n in self.used if now - t < 3600] + [(now, len(due) * PLACES)]
            more = countries[PLACES:PLACES + 5] if len(countries) >= PLACES + 2 else countries[:PLACES]

            def one(k):
                try:
                    got = probe(k, countries[:PLACES])
                    v = judge(got)               # 说不清，或跟上次相反（刚才还是好的）：马上换别的国家再问一次
                    if v and not (v == "down" and self.d[k].get("st") == "up") or sum(n for _, n in self.used) + len(more) > PER_HOUR + 20:
                        return got
                    self.used.append((now, len(more)))
                    return got + [(c, *x) for c, *x in probe(k, more)] + [("", "", None)]          # 最后一格 = 已经问过第二次
                except urllib.error.HTTPError as e:
                    if e.code == 429:
                        self.rest = now + 900
                    return None
                except Exception as e:  # noqa
                    blmon.log.info("Outside check not available: %s", type(e).__name__)
                    return None
            with Pool(4) as ex:
                res = list(ex.map(one, due))
            t = time.time()
            for k, got in zip(due, res):
                twice = bool(got) and got[-1][1] == ""
                got = got[:-1] if twice else got
                v, st = self.d[k], judge(got or (), twice)
                v["asked"] = now
                ok, bad = (sum(g[1] == w for g in got or ()) for w in ("ok", "fail"))
                if ok and bad >= 2 and st in ("", "part"):       # 一部分地方没有回答：连续两次都这样才算数
                    v["mixed"] = v.get("mixed", 0) + 1
                    st = "part" if v["mixed"] >= 2 else ""
                if st in ("up", "down"):
                    v.pop("mixed", None)
                elif got and not st:
                    got = None                   # 回来的结果太少或说不清：不算证据，旧的照它自己的时间过期
                if got:
                    v.pop("zone", None)
                if st == "up":
                    v.update(st=st, t=t, ok=sum(g[1] == "ok" for g in got), n=len(got), serial=max((g[2] or 0 for g in got if g[1] == "ok"), default=0), new=True)
                elif st:                         # 有结果但不是“正常”：旧的“正常”马上作废
                    v.update(st=st, t=t, ok=sum(g[1] == "ok" for g in got), n=len(got), serial=0)
                    for x in box.get(k.split("|")[1], ()) if k in main else ():
                        if self.d.get(x, {}).get("st") == "up":
                            self.d[x]["asked"] = 0

    def get(self, key, now=None):
        """→ (up / down / part / "", 记录)"""
        v = self.d.get(key) or {}
        return (v.get("st", "") if (now or time.time()) - v.get("t", 0) < VALID else ""), v

    def blind(self, key, now=None):
        """从我们这边一直不通、不通的时候外面证实过是好的，现在外面问不到 → 那一次的记录；其他情况 None"""
        v, now = self.d.get(key) or {}, now or time.time()
        return v if v.get("st") == "up" and now - v.get("t", 0) >= VALID and v.get("from") and v["t"] >= v["from"] - 1 else None

    def here(self, keys):
        """这些从我们这边直接有回答（dns|IP 或 tcp|IP|端口）：路是通的，下次连不到就是新的事"""
        with self.lock:
            for k, v in self.d.items():
                if k in keys or k.rpartition("|")[0] in keys:
                    v["from"] = None

    def mark(self, keys):
        with self.lock:
            for k in keys:
                if self.d.get(k, {}).get("st") not in (None, "", "up"):
                    self.d[k]["zone"] = 1

    def forget(self, keys):
        with self.lock:
            for k in keys:
                if self.d.get(k, {}).get("zone"):
                    self.d[k] = {"asked": 0}

    def server(self, ip, first, now=None):
        """这台 name server 从外面看到的结果：先看这次问的那个域名，没有就用同一台最近的一次"""
        st, v = self.get(first, now)
        if st:
            return st, v
        L = [x for k, x in list(self.d.items()) if k.startswith(f"dns|{ip}|") and x.get("st") and not x.get("zone")]
        return self.get(first, now) if not L else (lambda x: (x["st"] if (now or time.time()) - x.get("t", 0) < VALID else "", x))(max(L, key=lambda x: x.get("t", 0)))

    def data(self):
        with self.lock:
            return {k: dict(v) for k, v in self.d.items()}


def not_open(state, ip):
    """这台哪几个 port 从这台监控机从来没有连上过 → ["25", "587"]。以前连得上、现在不行的不算：那是故障"""
    seen, P = set(state.get("seen_ports") or ()), ((state.get("nodes") or {}).get(ip) or {}).get("ports") or {}
    return sorted((p for p, q in P.items() if q.get("status") == "closed" and f"{ip}:{p}" not in seen), key=int)


def port_words(L):
    """["25", "443"] → port 25 and 443 not open yet"""
    return f"port {' and '.join([', '.join(L[:-1])] * (len(L) > 1) + L[-1:])} not open yet" if L else ""


def far_ns(state):
    """我们到不了、靠外面看的 name server → {ip: (名字, 现在连外面也问不到)}"""
    out = {}
    for z in (state.get("authdns") or {}).values():
        for i in z.get("issues") or ():
            if i[0].startswith("path:"):
                n, _, ip = i[0][5:].rpartition("@")
                out[ip] = (n, BLIND in i[2])
    return out


def far_words(state):
    """→ dns2 port 53 not open from here, seen from outside only"""
    far = far_ns(state)
    a, b = (sorted({n.partition(".")[0] for n, blind in far.values() if blind == w}) for w in (False, True))
    return "; ".join(([f"{', '.join(a)} port 53 not reachable from here, seen from outside only"] if a else []) + ([f"{', '.join(b)} cannot be checked now"] if b else []))


SURE = re.compile(r"(?<!not )confirmed from outside|from outside also not normal|answers from only", re.I)


def unsure(text):
    """我们连不到，而外面没有证实它是坏的"""
    return not SURE.search(text or "")


def places(v):
    return f"{v.get('ok', 0)} of {v.get('n', 0)} places outside"


def up_text(name, v, what=""):
    return f"{name}{what} is up: it answers from {places(v)}, {MARK}. The path between them is blocked"


def confirm(res, out, countries):
    """权威 DNS 的结果：没有应答的再从外面问一次，外面正常的改成警告。直接改 res"""
    down = [(z, r, i) for z, r in res.items() for i in r["issues"] if i[0].startswith("down:") and ":" not in i[0].rpartition("@")[2]]
    of, own = {}, set()
    out.here({"dns|" + w.rpartition("(")[2].rstrip(")") for r in res.values() for w in r["serials"]})
    for z, r, i in down:
        ip = i[0].rpartition("@")[2]
        of.setdefault(ip, []).append(z)
        if not r["serials"] and any(x[0].startswith("lame:") for x in r["issues"]):
            own.add((ip, z))                    # 其他几台都答不出这个区域：要拿它自己去问，别的域名答得好不能替它作证
    # 一台只问一次（问得少，才能问得勤）。拿来问的域名每天换一个，旧版本的检查才轮得到每个域名。先挑别台答得好的，区域自己坏了才不会算到服务器头上
    pick = {}
    for ip, L in of.items():
        L = sorted(z for z in L if res[z]["serials"]) or sorted(L)
        pick[ip] = L[int(time.time() // 86400) % len(L)]
    # 整个区域到处都坏的时候问到的“没有回答”，讲的是区域，不是这台：区域好了就不能再用，要重新问
    out.forget([f"dns|{ip}|{z}" for ip, z in pick.items() if (ip, z) not in own])
    out.ask([f"dns|{ip}|{z}" for ip, z in pick.items()] + [f"dns|{ip}|{z}" for ip, z in sorted(own)], countries)
    out.mark([f"dns|{ip}|{z}" for ip, z in own])
    unseen = []
    for z, r, i in down:
        name, _, ip = i[0][5:].rpartition("@")
        st, v = out.get(f"dns|{ip}|{z}") if (ip, z) in own else out.server(ip, f"dns|{ip}|{pick[ip]}")
        if st == "up":
            i[:] = ["path:" + i[0][5:], "warn", up_text(f"{name} ({ip})", v)]
            if z != pick[ip]:
                continue
            top = max(r["serials"].values(), default=0)
            if v.pop("new", None):                              # 连续三次从外面都看到旧版本才说
                v["behind"] = v.get("behind", 0) + 1 if top and v["serial"] < top else 0
            if v.get("behind", 0) >= 3 and v["serial"] < top:
                r["issues"].append([f"old:{name}@{ip}", "warn", f"{name} ({ip}) has an old copy of the zone: SOA serial {v['serial']}, newest {top}"])
        elif st == "down":
            i[2] += f"; confirmed from outside: it answers from {places(v)}"
        elif st == "part":
            i[2] += f"; from outside also not normal: it answers from only {places(v)}"
        elif (b := out.blind(f"dns|{ip}|{pick[ip]}")) and (ip, z) not in own:
            unseen.append((z, r, i, name, ip, b))
        elif v.get("asked"):
            i[2] += "; the view from outside is not clear or not available, so this counts as a real failure"
    sick = {z for z, r in res.items() if not r["serials"] or any(i[1] == "bad" and not any(i is u[2] for u in unseen) for i in r["issues"])}
    for z, r, i, name, ip, b in unseen:          # 有别台直接回答我们、也没有别台坏，才可以只写“看不到”
        if z in sick:
            i[2] += "; the view from outside is not available, and another server of this zone has a problem too, so this counts as a real failure"
        else:
            i[:] = ["path:" + i[0][5:], "warn", blind_text(f"{name} ({ip})", b)]
    for z, r in res.items():
        lame = [i for i in r["issues"] if i[0].startswith("lame:") and i[1] == "bad"]
        if lame and any(i[0].startswith("path:") for i in r["issues"]):        # 还有一台从外面看是好的
            for i in lame:
                i[1] = "warn"
        r["level"] = "bad" if any(i[1] == "bad" for i in r["issues"]) else ("warn" if r["issues"] else "ok")




def blind_text(name, v, what=""):
    return f"{name}{what} {BLIND}: at {time.strftime('%H:%M', time.localtime(v['t']))} MYT it answered from {places(v)}, {MARK}. No newer view from outside"


def only_path(v):
    """这个区域的 name server 全部正常，只是我们这边看不到其中几台"""
    L = v.get("issues") or []
    return bool(L) and all(i[0].startswith("path:") for i in L)


def my_address(to="198.41.0.4"):
    """这台监控机用哪个地址出去（只查路由，不发包）"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((to, 53))
            return s.getsockname()[0]
    except OSError:
        return ""


def seen_at(text):
    m = re.search(re.escape(BLIND) + r": at (\d\d:\d\d) MYT", text or "")
    return f" at {m.group(1)}" if m else ""


def request(text, who="", port=""):
    """可以直接转给 Network 的一句话"""
    m = re.match(r"(\S+) \(([0-9.]+)\)", text or "")
    name, ip = m.groups() if m else ("", who)
    p = re.search(r"\bport (\d+(?:, \d+)*)", text or "")
    port = port or (p.group(1) if p else "53")
    src = my_address()
    return (f"Pls allow {'UDP and TCP' if port == '53' else 'TCP'} port {port} from {src + ' (monitoring server)' if src else 'the monitoring server'} to {ip}{f' ({name})' if name else ''}. "
            + (f"From outside it was ok at the last check{seen_at(text)}." if BLIND in (text or "") else "From outside can reach, so only this path is blocked."))


def letter(ip, name, port, since, now=None, text=""):
    """可以直接寄给 Network 的一封信：只写事实，像同事写的。时间写全，别组不用猜是哪一天"""
    day = lambda t: time.strftime("%d %b %Y %H:%M", time.localtime(t)).lstrip("0")        # noqa: E731
    src, proto = my_address(), "UDP and TCP" if port == "53" else "TCP"
    me = src + " (monitoring server)" if src else "the monitoring server"
    it = f"{name} ({ip})" if re.fullmatch(r"[\w.\-]+", name or "") and name != ip else ip
    return "\n".join(["Hi team,", "", f"{it} port {port} still blocked from {me}.", f"First seen {day(since)}. Last tested {day(now or time.time())}, still the same.",
                      f"From outside it was ok at the last check{seen_at(text)}." if BLIND in (text or "") else "From outside can reach, so the server is ok.", "", f"Pls help to check the firewall and allow {proto} {port} from {src or 'the monitoring server'} to {ip}.",
                      "Let me know once done, I will test again.", "", "Thanks"])


def hint(text, who="", port=""):
    return ("It was ok at the last check from outside. " if BLIND in (text or "") else "Server itself is ok, no action there. ") + "Send this to Network team: " + request(text, who, port)
