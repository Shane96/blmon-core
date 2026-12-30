#!/usr/bin/env python3
"""
bldeep.py - 邮件和 DNS 的深一层检查（v4.9.1）。补上以前真的发生过、但单看“通不通”看不到的事：

  * wiring：注册局那边写的 name server 还是不是我们的（被改走、过期停用、搬走没通知、旧的没删、glue 写错），
            几台 name server 的内容一不一样（serial 一样，内容也可能不同）
  * accept：我们的邮件服务器还收不收这个域名的信（port 通、有招呼语，但回 relay denied，外面的人寄不进来）
  * auth：   寄信用的 port 还让不让人登录（升级或改设定后 AUTH 不见了，用户全部寄不出）
全部只读：DNS 只查询；SMTP 只到 RCPT 就取消，绝不送出内容。查不到 = 没有结论，不当成坏。
"""
import contextlib
import ipaddress
import random
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor as Pool

import blext
import blmon

HOST = re.compile(r"([a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{1,62}")


# =========================================================================== 注册局和 name server
def _names_of(rrsets, zone, kind):
    T = blmon.dns.rdatatype.from_text(kind)
    return sorted({x.target.to_text(True).lower().rstrip(".") for rs in rrsets if rs.rdtype == T and rs.name.to_text(True).lower().rstrip(".") == zone for x in rs})


def parent_servers(res, zone):
    """上一层（.sg / .com.sg / .com …）的 name server IP"""
    labels = zone.split(".")
    for i in range(1, len(labels)):
        up = ".".join(labels[i:])
        try:
            ns = sorted(r.target.to_text(True) for r in res.resolve(up, "NS"))
        except (blmon.dns.resolver.NoAnswer, blmon.dns.resolver.NXDOMAIN):
            continue
        out = []
        for n in ns[:6]:
            with contextlib.suppress(Exception):
                out += [a for a in blmon._addrs(res, n) if ":" not in a][:1]
            if len(out) >= 3:
                break
        return out
    return []


def at_registry(servers, zone, ask=blext.dns_ask):
    """直接问上一层：→ {"st": ok / none / ?, "ns": [...], "glue": {名称: [IP]}}。没有这个域名要两台都说没有才算"""
    none = 0
    for s in random.sample(servers, len(servers)):          # 每次换一台先问，两次确认就不是同一台说的
        try:
            m = ask(s, zone, "NS", rd=False)
        except Exception:  # noqa
            continue
        if m.rcode() == 3:
            none += 1
            if none >= 2:
                return {"st": "none", "ns": [], "glue": {}}
            continue
        ns = _names_of(list(m.answer) + list(m.authority), zone, "NS")
        if m.rcode() != 0 or not ns:
            continue
        glue = {}
        for rs in m.additional:
            if rs.rdtype == blmon.dns.rdatatype.A:
                glue.setdefault(rs.name.to_text(True).lower().rstrip("."), []).extend(x.address for x in rs)
        return {"st": "ok", "ns": ns, "glue": glue}
    return {"st": "?", "ns": [], "glue": {}}


def content(server, zone, ask=blext.dns_ask, full=True):
    """一台 name server 对这个域名的回答 → {"aa", "serial", "NS", "MX", "A"}；没回应 = None"""
    out = {}
    for rt in ("SOA", "NS", "MX", "A", "TXT"):
        try:
            m = ask(server, zone, rt, rd=False)
        except Exception:  # noqa
            return None
        if rt == "SOA":
            v = blext._vals(m, "SOA")
            out["aa"], out["serial"], out["rc"] = bool(v) and bool(m.flags & 0x0400) and m.rcode() == 0, v[0].serial if v else None, m.rcode()
            if not out["aa"] or not full:
                return out
        elif rt == "NS":
            out[rt] = _names_of(m.answer, zone, "NS")
        else:
            out[rt] = sorted(x.to_text().lower() for x in blext._vals(m, rt))
    return out


def wiring(cfg, res, zones, cache, ask=blext.dns_ask, at=None):
    """zones = 要看的域名 → ({域名: 看到的}, 失败的域名)。这里只收集，判断在 wiring_found"""
    at = at or at_registry
    up = {}

    def one(z):
        try:
            key = z.split(".", 1)[1]
            if key not in up:
                up[key] = parent_servers(res, z)
            p = at(up[key], z, ask) if up[key] else {"st": "?", "ns": [], "glue": {}}
            want, ip = [], {}
            for sp in cfg.authdns_zones.get(z, ()):
                n, ips = blmon.parse_ns_spec(sp)
                want.append(n)
                ip[n] = ips or blmon._ns_addrs(cfg, n, cache)[0]
            real = {}
            for n in p["ns"]:
                try:
                    real[n] = [a for a in blmon._addrs(res, n) if ":" not in a]
                except Exception:  # noqa
                    real[n] = None                      # 查不到：不下结论
                ip.setdefault(n, real[n] or p["glue"].get(n) or [])
            mine = {a for n in want for a in ip[n] or ()}
            theirs = [set(real[n] or p["glue"].get(n) or ()) for n in p["ns"]]
            # 名称或 IP 有一个对得上就是我们的；地址查不全时不下结论
            ours = None if not want or not p["ns"] else True if set(want) & set(p["ns"]) or any(t & mine for t in theirs) else False if mine and all(theirs) else None
            says = {n: content(a[0], z, ask, bool(want)) for n, a in list(ip.items())[:8] if a and ":" not in a[0]}
            return z, {"p": p, "ours": ours, "real": real, "says": says}
        except Exception as e:  # noqa
            blmon.log.info("%s: registry check not possible (%s)", z, type(e).__name__)
            return z, None
    with Pool(6) as ex:
        got = dict(ex.map(one, zones))
    return {z: g for z, g in got.items() if g}, [z for z, g in got.items() if not g]


def _list(L, n=4):
    return ", ".join(L[:n]) + (f" and {len(L) - n} more" if len(L) > n else "")


def wiring_found(got, known, now=None, okay=()):
    """→ ({key: (域名, 级别, 说明)}, 新的 known, 已经当作正常的 key)。known = {域名: {"ns", "t", "ours"}}：第一次看到的当作正常；
    换了就一直列着，直到管理员确认（okay 里有这个域名）或改回来，不会自己变成正常（blrules 规则 1）。我们管的域名（[authdns.zones]）全部指到别人那里，就一直报到改回来或从设定拿掉；
    以前确实指向我们、现在变了才算严重，一装上就这样的只是提醒"""
    now, f, keep, fine = now or time.time(), {}, {}, []
    for z, g in got.items():
        p, want, k = g["p"], g["ours"], known.get(z) or {}
        if p["st"] == "?":
            keep[z] = k
        elif p["st"] == "none":
            keep[z] = k
            f[f"wire|{z}|gone"] = (z, "bad" if k.get("ns") else "warn", "is no longer in the registry. Expired, suspended or deleted: nobody outside can reach it")
            continue
        else:
            ns = set(p["ns"])
            if k.get("ns") and ns != set(k["ns"]):
                old = k["ns"]
                since = k["new"]["t"] if (k.get("new") or {}).get("ns") == p["ns"] else now
                keep[z] = {"ns": p["ns"], "t": since} if z in okay else dict(k, new={"ns": p["ns"], "t": since})
                if "new" not in keep[z]:
                    fine.append(f"wire|{z}|moved")
                elif want is not False:
                    f[f"wire|{z}|moved"] = (z, "warn", f"the registry now lists other name servers: {_list(p['ns'])}. Before: {_list(old)}")
            else:
                keep[z] = {"ns": p["ns"], "t": k.get("t", now)}
            if want or k.get("ours"):
                keep[z]["ours"] = 1
            if want is False:
                f[f"wire|{z}|away"] = (z, "bad" if k.get("ours") else "warn", f"the registry sends the domain to other name servers: {_list(p['ns'])}. Ours are not used" + (" any more" if k.get("ours") else ". If it was moved on purpose, take it out of the DNS settings"))
            for n in p["ns"]:
                a, gl = g["real"].get(n), p["glue"].get(n)
                if a and gl and not set(a) & set(gl):
                    f[f"wire|{z}|glue|{n}"] = (z, "warn", f"the registry has an old address for {n}: {_list(gl)}, it should be {_list(a)}")
                s = g["says"].get(n)
                if s and not s.get("aa"):
                    f[f"wire|{z}|lame|{n}"] = (z, "warn", f"{n} is listed at the registry but {'returns an error for' if s.get('rc') == 2 else 'does not serve'} this domain. Part of the lookups are slow or fail")
            own = next((s["NS"] for n, s in g["says"].items() if s and s.get("aa") and s.get("NS") and n in p["ns"]), None)
            if own and set(own) != ns and want is not False:
                left, miss = sorted(set(own) - ns), sorted(ns - set(own))
                f[f"wire|{z}|differ"] = (z, "warn", "the name server lists are not the same." + (f" Our zone has {_list(left)}, the registry does not." if left else "") + (f" The registry has {_list(miss)}, our zone does not." if miss else ""))
        # 同一个 serial，内容却不同：serial 不同的由主从同步那个检查负责
        by = {}
        for n, s in g["says"].items():
            if s and s.get("aa") and "NS" in s and want is not False:
                by.setdefault(s["serial"], {})[n] = s
        for L in by.values():
            for rt in ("MX", "A", "NS", "TXT"):
                v = {}
                for n, s in L.items():
                    v.setdefault(tuple(s.get(rt) or ()), []).append(n)
                if len(v) > 1:
                    few = v.get(()) or min(v.values(), key=len)
                    if () not in v and len(few) * 2 >= sum(map(len, v.values())):
                        f[f"wire|{z}|content|{rt}"] = (z, "bad" if rt == "MX" else "warn", f"{_list(sorted(n for L_ in v.values() for n in L_))} do not give the same {rt} record, although the serial is the same")
                        continue
                    f[f"wire|{z}|content|{rt}"] = (z, "bad" if rt == "MX" else "warn", f"{_list(few)} gives {'no' if few is v.get(()) else 'a different'} {rt} record, although the serial is the same")
    return f, keep, fine


# =========================================================================== 邮件
GREY = re.compile(r"grey|gray|try again|later|temporar", re.I)
RELAY = re.compile(r"relay|not (?:a )?local|not (?:permitted|allowed) to|unrout|does not (?:accept|handle)|no such domain|not hosted|authentication (?:is )?required", re.I)


def accept_one(cfg, ip, domain, port=25):
    """MAIL FROM:<> → RCPT TO:<postmaster@域名> → RSET → QUIT，不送内容。
    → yes（收）/ relay（说不收这个域名）/ user（域名认得，只是没有这个信箱）/ later（先挡一下）/ ?（不能下结论）"""
    try:
        with contextlib.closing(socket.create_connection((ip, port), timeout=cfg.hs_timeout)) as s:
            s.settimeout(cfg.hs_timeout)
            if not blmon._smtp_reply(s)[0].startswith("220"):
                return "?"
            for cmd in (f"EHLO {cfg.hs_helo}", "MAIL FROM:<>"):
                s.sendall(cmd.encode() + b"\r\n")
                if not blmon._smtp_reply(s)[0].startswith("250"):
                    return "?"
            s.sendall(f"RCPT TO:<postmaster@{domain}>\r\n".encode())
            r = " ".join(blmon._smtp_reply(s))
            for cmd in (b"RSET\r\n", b"QUIT\r\n"):
                s.sendall(cmd)
                with contextlib.suppress(OSError, blmon.TLSSetupError):
                    blmon._smtp_reply(s)
    except (OSError, blmon.TLSSetupError, UnicodeError):
        return "?"
    if r[:1] == "2":
        return "yes"
    if r[:1] == "4":
        return "later"
    if r[:1] == "5":
        return "relay" if RELAY.search(r) else "user" if re.search(r"user|mailbox|recipient|address|5\.1\.1", r, re.I) else "?"
    return "?"


def accept_plan(nodes, mx, domains, seen, now, every=1500):
    """这一轮问什么 → [(IP, 域名)]。只问 MX 真的指到这台的域名，每台最多两个：
    刚说不收 / 稍后再试的先再问一次；其他的轮流问，整天都有人问，坏了半小时内就知道"""
    out = []
    for ip in sorted({n["ip"] for n in nodes if any(p == 25 for p, _ in n["ports"])}):
        L = sorted(((s.get("t", 0), d, s) for d in dict.fromkeys(domains) if ip in mx.get(d, ()) for s in [seen.get(f"{ip}|{d}") or {}]), key=lambda x: x[:2])
        again = [(t, d) for t, d, s in L if s.get("no") and now - t >= (240 if s["no"] == 1 else 1700) or len(s.get("late") or ()) == 1 and now - t >= 1200]
        rest = [(t, d) for t, d, s in L if not again or d != again[0][1]]
        out += [(ip, d) for _, d in again[:1]]
        if rest and now - max(t for t, _ in rest) >= every:
            out.append((ip, rest[0][1]))
    return out


def accept_note(seen, got, now):
    """记下结果。只有以前收过、现在连续说不收的，才当成问题：从来没收过的可能是我们的地址本来就被当成外人"""
    for (ip, d), r in got.items():
        s = seen.setdefault(f"{ip}|{d}", {})
        s["t"] = now
        if r == "?":                                    # 不能下结论：保持原样
            continue
        s["last"] = r
        if r in ("yes", "user"):
            s["good"], s["no"] = now, 0
            s.pop("late", None)
        elif r == "relay" and s.get("good"):
            s["no"] = s.get("no", 0) + 1
            s.pop("late", None)
        elif r == "later" and s.get("good"):
            s["late"] = ((s.get("late") or []) + [now])[-40:]


def took_mail(seen, ip):
    """这台最后一次说好（收，或信箱不存在）比最后一次“稍后再试”还新"""
    L = [s for k, s in seen.items() if k.startswith(ip + "|")]
    return max([s.get("good", 0) for s in L] or [0]) > max([(s.get("late") or [0])[-1] for s in L] or [0])


def accept_found(seen, pairs, now=None):
    """pairs = 现在还要看的 (IP, 域名)"""
    f, now, late = {}, now or time.time(), {}
    for ip, d in pairs:
        s = seen.get(f"{ip}|{d}") or {}
        late.setdefault(ip, []).append(s)
        if s.get("no", 0) >= 2:
            f[f"accept|{ip}|{d}"] = (ip, "bad", f"refuses mail for {d}. It accepted this domain before, now it answers that it does not handle it")
    for ip, L in late.items():                          # 每个域名都叫人稍后再试：greylist 只会挡几分钟，不会挡一个小时
        good = max([s.get("good", 0) for s in L] or [0])
        T = sorted(t for s in L for t in s.get("late") or () if t > good)
        if len(T) >= 3 and now - T[0] >= 3000:
            f[f"accept|{ip}|*"] = (ip, "bad", f"answers 'try again later' for every domain asked since {time.strftime('%H:%M', time.localtime(T[0]))}, {len(T)} tries. It accepted mail before")
    return f


def mx_ips(res, domains):
    """{域名: [MX 的 IP]}；查不到的不在里面"""
    out = {}

    def one(d):
        try:
            return d, [a for _, h in blmon._mx(res, d)[:6] if h for a in blmon._addrs(res, h) if ":" not in a]
        except Exception:  # noqa
            return d, None
    with Pool(8) as ex:
        for d, v in ex.map(one, domains):
            if v is not None:
                out[d] = v
    return out


def auth_found(ip, ports, had):
    """寄信的 port 以前有 AUTH、现在没有。had = {"ip:port"}（会加上新看到的）"""
    f = {}
    for port, p in ports.items():
        if p.get("login") is None:
            continue
        k = f"{ip}:{port}"
        if p["login"]:
            had.add(k)
        elif k in had:
            f[f"node|{ip}|{port}|noauth"] = (ip, "bad", f"port {port} no longer offers sign-in. Users cannot send mail through it")
    return f


def login_offered(cfg, ip, port, sni=""):
    """465 / 587（STARTTLS 之后）有没有 AUTH → True / False / None（不知道）。不登录"""
    try:
        if port == 465:
            k = blext.smtp_talk(cfg, ip, port, True, sni)
            return bool(k.get("auth")) if k.get("ext") else None
        with contextlib.closing(socket.create_connection((ip, port), timeout=cfg.hs_timeout)) as raw:
            raw.settimeout(cfg.hs_timeout)

            def say(s, cmd):
                s.sendall(cmd.encode() + b"\r\n")
                return blmon._smtp_reply(s)
            if not blmon._smtp_reply(raw)[0].startswith("220"):
                return None
            e = say(raw, f"EHLO {cfg.hs_helo}")
            has = lambda L: any(x[4:].strip().upper().startswith("AUTH") for x in L)      # noqa: E731
            if has(e):
                return True
            if not any(x[4:].strip().upper() == "STARTTLS" for x in e):
                return False
            if not say(raw, "STARTTLS")[0].startswith("220"):
                return None
            with blmon._lax_ctx().wrap_socket(raw, server_hostname=sni or None) as s:
                return has(say(s, f"EHLO {cfg.hs_helo}"))
    except (OSError, blmon.TLSSetupError, ValueError, IndexError):
        return None


def clean_list(text):
    """设定里的域名清单 → 合格的、不重复的"""
    out = []
    for d in blmon._csv((text or "").lower()):
        d = d.rstrip(".")
        try:
            ipaddress.ip_address(d)
        except ValueError:
            if HOST.fullmatch(d) and d not in out:
                out.append(d)
    return out[:300]
