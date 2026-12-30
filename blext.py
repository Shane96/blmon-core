#!/usr/bin/env python3
"""
blext.py - v4.3 的“外部视角”检查，由 blmond.py 调用（只做网络和计算，不改状态、不发信；往返测试的探测信除外）。

原则：Zabbix 看得到的不做（内部端口、队列、Windows、主机存活）。这里只看外面的人看到的样子：
  邮件节点  SMTP / IMAP / POP3 对话、TLS、证书、横幅和 PTR 一致、评分
  往返测试  真的发一封到测试邮箱再用 IMAP 收回来：每一跳用时、延迟、丢信、灰名单、服务器时钟偏差
  MX        能不能解析、有没有指向 CNAME、FCrDNS
  权威 DNS  TCP 53、EDNS0、DNSSEC 签名到期和 DS 匹配
  托管网站  证书到期和主机名
  Gmail / Outlook  从这台 VM 连它们的 MX，看 25 端口是否接受连接（不发信）
  Zabbix    只读拿当前告警，放在旁边对照

所有会主动连接别人的检查默认都关着，在 blmon.ini 里填了对象才跑。
“从来没连上过的端口”算“not reachable from here”（网络策略），不算故障，也不扣分。
"""

import concurrent.futures
import contextlib
import email
import email.utils
import hashlib
import imaplib
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import struct
import time
import urllib.request

import blmon

Pool = concurrent.futures.ThreadPoolExecutor
GRADES = ((90, "A"), (80, "B"), (70, "C"), (55, "D"), (40, "E"), (0, "F"))


def read_secret(sec, key):
    """key_file 优先（单独的 600 文件），否则直接写在 ini 里的 key"""
    path = (sec.get(key + "_file", "") or "").strip()
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read(4096).strip()
        except OSError:
            return ""
    return (sec.get(key, "") or "").strip()


class ExtConfig:
    """blmon.ini 里 v4.3 新增的几段"""

    def __init__(self, cp, cfg):
        def sec(n):
            return cp[n] if cp.has_section(n) else {}

        def lines(n):
            return [(k.strip(), [x.strip() for x in (v or "").split("|")]) for k, v in cp[n].items()] if cp.has_section(n) else []
        # ---- 邮件节点：IP = 名称 | 角色 (mx / smtp / gateway / mailbox) | 端口。端口留空 = 只用黑名单 / PTR / SNDS 评分，不连接
        self.nodes = []
        for ip, v in lines("mailnodes"):
            if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
                raise ValueError(f"[mailnodes] {ip} is not an IPv4 address")
            v += [""] * (3 - len(v))
            self.nodes.append({"ip": ip, "name": v[0] or ip, "role": (v[1] or "mail").lower(),
                               "ports": blmon.parse_mail_ports(v[2]) if v[2] else []})
        # DNS 的 master：IP = 名称 | 问哪个域名。只看它有没有回应，画在大屏幕上；不寄信
        self.master = next(({"ip": ip, "name": v[0] or "DNS master", "zone": (v + [""])[1].lower().rstrip(".") or next(iter(cfg.authdns_zones), "")}
                            for ip, v in lines("dnsmaster") if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip)), None)
        self.auto_nodes = not self.nodes
        if self.auto_nodes:        # 没配置时：targets.conf 里单独写的、带期望 PTR 的 IP（就是发信 / 收信服务器），只做被动评分
            self.nodes = [{"ip": t.ip, "name": t.name or t.ip, "role": "mail", "ports": []} for t in cfg.targets
                          if t.ip in blmon.TARGET_LINE and t.expect_ptr and t.expect_ptr.lower() != "auto" and "dns" not in t.checks]
        e = sec("email")
        self.node_seconds = min(86400, max(300, float(e.get("node_seconds", "") or 600)))
        self.pulse_seconds = min(600, max(20, float(e.get("pulse_seconds", "") or 30)))
        self.backscatter = {k.lower(): v[0] for k, v in lines("mailnodes.backscatter")}      # IP = 自己的域名
        self.deliver = blmon._csv(e.get("deliver_probe", ""))
        self.mx_domains = [d for d, dc in cfg.domains.items() if "mx" in dc["checks"]]
        # 问我们自己的邮件服务器还收不收这些域名的信（默认 = 有查 mx 的域名；no = 关）
        a = (e.get("accept_domains", "") or "").strip().lower()
        import bldeep
        self.accept = [] if a in ("no", "off", "0") else list(dict.fromkeys(self.mx_domains + bldeep.clean_list(a)))
        # ---- 往返测试
        m = sec("mailflow")
        self.flow_on = blmon.truthy(m.get("enabled", "no"))
        self.flow_minutes = min(1440, max(5, float(m.get("every_minutes", "") or 15)))
        self.flow_slow = float(m.get("slow_seconds", "") or 120)
        self.flow_lost = max(self.flow_slow, float(m.get("lost_minutes", "") or 20) * 60)
        self.flow_skew = max(5.0, float(m.get("clock_skew_seconds", "") or 60))
        self.flow_from = (m.get("mail_from", "") or "").strip()
        self.flow_to = (m.get("rcpt_to", "") or "").strip()
        self.imap = {"host": (m.get("imap_host", "") or "").strip(), "port": int(m.get("imap_port", "") or 993),
                     "user": (m.get("imap_user", "") or "").strip(), "password": read_secret(m, "imap_password"),
                     "folders": blmon._csv(m.get("imap_folders", "")) or ["INBOX"], "tls": (m.get("imap_security", "") or "ssl").strip().lower(),
                     "ip": (m.get("imap_ip", "") or "").strip()}
        # 路线：名称 = 主机:端口 | none / starttls / ssl | auth（可选：用下面的账号登录）
        self.flow_user, self.flow_pass = (m.get("smtp_user", "") or "").strip(), read_secret(m, "smtp_password")
        self.routes = []
        for name, v in lines("mailflow.routes"):
            v += [""] * (3 - len(v))
            h, _, p = v[0].partition(":")
            if not h or v[1] not in ("", "none", "starttls", "ssl"):
                raise ValueError(f"[mailflow.routes] {name}: use  host:port | none/starttls/ssl | auth")
            self.routes.append({"name": name, "host": h, "port": int(p or 25), "sec": v[1] or "none", "auth": v[2].lower() == "auth"})
        if self.flow_on:
            miss = [k for k, x in (("mail_from", self.flow_from), ("rcpt_to", self.flow_to), ("imap_host", self.imap["host"]),
                                   ("imap_user", self.imap["user"]), ("imap_password_file", self.imap["password"]),
                                   ("[mailflow.routes]", self.routes)) if not x]
            if miss:
                raise ValueError("[mailflow] enabled = yes but missing or unreadable: " + ", ".join(miss))
        # ---- 托管网站证书：主机名 = 负责人 / 客户 | 端口（默认 443）
        self.sites = []
        for h, v in lines("hosting.certs"):
            self.sites.append((h.lower(), int(v[1] or 443) if len(v) > 1 else 443, v[0]))
        # ---- 负责人 / 处理手册：IP 或域名 = 负责人 | https://手册
        self.owners = {}
        for k, v in lines("owners"):
            url = v[1] if len(v) > 1 and v[1].lower().startswith(("https://", "http://")) else ""
            self.owners[k.lower()] = (v[0] if v else "", url)
        # ---- Zabbix 只读
        z = sec("zabbix")
        self.zbx_on = blmon.truthy(z.get("api_enabled", "no"))
        self.zbx_url = (z.get("url", "") or "").strip().rstrip("/")
        self.zbx_token = read_secret(z, "api_token")
        self.zbx_min = int(z.get("min_severity", "") or 3)
        self.zbx_ca = (z.get("ca_file", "") or "").strip()
        plain = blmon.truthy(z.get("allow_http", "no"))           # 公司内网的 Zabbix 只有 http 时：明确同意 token 不加密地过内网
        if self.zbx_on and (not self.zbx_token or not self.zbx_url.lower().startswith(("https://", "http://") if plain else "https://")):
            raise ValueError("[zabbix] api_enabled = yes needs a readable api_token_file and url = https://… (or http://… together with allow_http = yes)")
        r = sec("report")
        self.web_url = (r.get("web_url", "") or "").strip().rstrip("/")
        self.web_seen = blmon.web_base(cfg)
        s = cp["dnssec"] if cp.has_section("dnssec") else {}
        self.sig_on = blmon.truthy(s.get("enabled", "yes") or "yes")
        self.sig_zones = [z for z in blmon._csv((s.get("zones", "") or "").lower()) if re.fullmatch(r"[a-z0-9.\-]{3,253}", z)]
        self.sig_days = min(6.5, max(1.0, float((s.get("warn_days", "") or "").strip() or 5)))       # PowerDNS 每星期四换签名，正常时剩 7 天以上
        import blsec                       # 它也用到本文件，所以放在这里才 import
        self.sec = blsec.SecConfig(cp, cfg)

    def owner(self, who):
        """精确匹配，域名再往上找父域名"""
        w = who.lower().lstrip("@")
        while w:
            if w in self.owners:
                return self.owners[w]
            if re.fullmatch(r"[\d.]+", w) or "." not in w:
                break
            w = w.split(".", 1)[1]
        return "", ""


# =========================================================================== 邮件节点
_BANNER_DATE = re.compile(r"(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), )?\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d\d:\d\d:\d\d [+-]\d{4}")


def smtp_talk(cfg, ip, port, tls=False, sni=""):
    """一次只读的 SMTP 对话：220 → EHLO → QUIT。返回横幅、扩展、AUTH、SIZE、服务器时钟偏差（横幅里带时间才有）"""
    t0 = time.monotonic()
    with contextlib.closing(socket.create_connection((ip, port), timeout=cfg.hs_timeout)) as raw:
        raw.settimeout(cfg.hs_timeout)
        s = blmon._lax_ctx().wrap_socket(raw, server_hostname=sni or None) if tls else raw
        try:
            b = blmon._smtp_reply(s)
            out = {"ms": blmon._ms(t0), "banner": b[0][:120], "ok": b[0].startswith("220")}
            m = _BANNER_DATE.search(b[0])
            if m:
                out["skew"] = round(email.utils.parsedate_to_datetime(m.group(0)).timestamp() - time.time())
            if out["ok"]:
                s.sendall(f"EHLO {cfg.hs_helo}\r\n".encode())
                e = blmon._smtp_reply(s)
                ext = [x[4:].strip() for x in e[1:] if x[4:].strip()]
                out["ext"] = sorted({x.split()[0].upper() for x in ext})
                out["size"] = next((int(x.split()[1]) for x in ext if x.upper().startswith("SIZE ") and x.split()[1].isdigit()), 0)
                out["auth"] = next((x[5:].upper() for x in ext if x.upper().startswith("AUTH")), "")
                with contextlib.suppress(OSError):
                    s.sendall(b"QUIT\r\n")
            return out
        finally:
            if s is not raw:
                s.close()


NO_TALK = ("banner", "ehlo", "handshake", "starttls_fail")          # 连得上，但是谈不下去


def tls_offer(node, ports, old, had):
    """STARTTLS：从来没有提供过 = 这台本来就这样，不急；以前有、现在没有 = 出事了（证书装不上时邮件服务器会整个不提供）。had = {"ip:port"}（会加上新看到的）"""
    for port, p in ports.items():
        k = f"{node['ip']}:{port}"
        if any((x or {}).get("not_after") for x in (p.get("cert"), (old.get(port) or {}).get("cert"))):
            had.add(k)
        for i in p["issues"]:
            if i[0] == "starttls" and k in had:
                i[1], i[2] = "fail", "TLS (STARTTLS) is no longer offered, it was before" + (". Mail from outside comes in on this port" if port == "25" and node.get("role") in ("mx", "gateway") else "")
            elif i[0] == "starttls":
                i[1] = "warn"


def node_check(cfg, node, ptr, slow=False, backscatter="", certs=None):
    """一台服务器，端口一个一个来（中间停 pace 秒，不像扫描）。
    certs=True：证书 + 能不能登录（一小时一次；有问题时每一轮）；slow=True：再加 TLS 版本（一天一次）；backscatter = 自己的域名：不存在的收件人有没有在 RCPT 就被拒（只到 RCPT，绝不 DATA）"""
    ip, out = node["ip"], {"ports": {}, "t": time.time()}
    certs = slow if certs is None else certs or slow
    t = cfg.by_ip.get(ip)
    sni = (cfg.sni_for(t) if t else "") or ptr
    for i, (port, proto) in enumerate(node["ports"]):
        if i:
            time.sleep(cfg.pace)
        r = blmon.handshake_check(cfg, ip, port, proto, ptr, sni)
        p = {"proto": proto, "status": r["status"], "issues": [i for i in r["issues"] if i[0] != "auth_plain" or port in (587, 465)],
             "detail": r["detail"][:200], "ms": (r.get("ms") or {}).get("total_ms")}
        if port == 25 and r["status"] not in ("closed", "error"):
            time.sleep(cfg.pace)
            try:
                k = smtp_talk(cfg, ip, 25)
                p.update({x: k[x] for x in ("ext", "size", "auth", "skew") if x in k})
            except (OSError, blmon.TLSSetupError, ValueError):
                pass
        if certs and proto in ("smtp", "smtps") and port in (465, 587) and r["status"] not in ("closed", "error"):
            import bldeep
            time.sleep(cfg.pace)
            p["login"] = bldeep.login_offered(cfg, ip, port, sni)
            if p["login"] is False:                     # 再问一次才算
                time.sleep(max(1, cfg.pace))
                p["login"] = bldeep.login_offered(cfg, ip, port, sni)
        sick = {i[0] for i in r["issues"]}
        if "starttls" in sick:                          # 没有提供 TLS：没有证书可以看，也不用再连
            p["cert"] = {}
        elif certs and r["status"] != "closed" and not sick & set(NO_TALK):       # 握手已经不行的，上面那一项会讲，不用再连几次去证明
            mode = "starttls" if proto == "smtp" and port in (25, 587) else ("tls" if proto in ("smtps", "imaps", "pop3s") else "")
            if mode:
                time.sleep(cfg.pace)
                c = blmon.cert_check(cfg, ip, port, mode, sni)
                if c["status"] in ("tls_error", "busy"):               # 刚刚那次握手是好的：多半是嫌我们连得太密，停一下再问一次
                    time.sleep(max(5, cfg.pace))
                    c = blmon.cert_check(cfg, ip, port, mode, sni)
                if c.get("not_after"):                  # 还是读不到就沿用上次读到的（apply_nodes），不当成证书坏
                    p["cert"] = {x: c.get(x) for x in ("status", "not_after", "issuer", "err", "subject")}
                q = {"status": "error"}
                if slow:
                    time.sleep(cfg.pace)
                    q = blmon.tls_quality(cfg, ip, port, mode, sni)
                if q["status"] != "error":
                    p["tls"] = {"issues": q["issues"], "detail": q["detail"][:200]}
        out["ports"][str(port)] = p
    if backscatter and slow and any(x["status"] != "closed" for n, x in out["ports"].items() if n == "25"):
        time.sleep(cfg.pace)
        out["backscatter"] = rcpt_probe(cfg, ip, f"blmon-nobody-{secrets.token_hex(6)}@{backscatter}")
    return out


def rcpt_probe(cfg, ip, rcpt):
    """MAIL FROM:<> → RCPT → RSET → QUIT。返回 rejected / accepted / unclear"""
    blmon.log.info("Backscatter self-test: one RCPT for a non-existent user, no message is sent")
    try:
        with contextlib.closing(socket.create_connection((ip, 25), timeout=cfg.hs_timeout)) as s:
            s.settimeout(cfg.hs_timeout)
            if not blmon._smtp_reply(s)[0].startswith("220"):
                return "unclear"
            for cmd in (f"EHLO {cfg.hs_helo}", "MAIL FROM:<>"):
                s.sendall(cmd.encode() + b"\r\n")
                if not blmon._smtp_reply(s)[0].startswith("250"):
                    return "unclear"
            s.sendall(f"RCPT TO:<{rcpt}>\r\n".encode())
            code = blmon._smtp_reply(s)[0][:1]
            for cmd in (b"RSET\r\n", b"QUIT\r\n"):
                s.sendall(cmd)
                with contextlib.suppress(OSError, blmon.TLSSetupError):
                    blmon._smtp_reply(s)
            return {"2": "accepted", "5": "rejected"}.get(code, "unclear")
    except (OSError, blmon.TLSSetupError):
        return "unclear"


def blreport_span(s):
    import blreport
    return blreport.span(s)


def same_skew(nodes):
    """每一台都“差”一样多：是这台监控机自己的钟不准，不是它们（自己的钟另外有检查）"""
    L = [p["skew"] for r in nodes.values() for p in (r.get("ports") or {}).values() if p.get("skew") is not None]
    return len(L) >= 2 and min(abs(x) for x in L) > 120 and max(L) - min(L) < 60


def node_findings(cfg, node, r, seen):
    """→ {key: (对象, 级别, 说明)}。seen = 曾经连上过的 "ip:port"；从没连上过的不算问题"""
    ip, f = node["ip"], {}
    for port, p in r["ports"].items():
        k = f"node|{ip}|{port}"
        if p["status"] == "closed":
            if f"{ip}:{port}" in seen:
                f[k + "|down"] = (ip, "warn", f"{p['proto'].upper()} port {port} is up: it answers from {p['outside']}, but not to this monitoring server. The path between them is blocked") if p.get("outside") else (ip, "warn", p["blind"]) if p.get("blind") else (ip, "bad", f"{p['proto'].upper()} port {port} no longer reachable ({p['detail'][:60]}). {p.get('proof') or 'No view from outside now'}")
            continue
        for i in p["issues"]:
            f[f"{k}|{i[0]}"] = (ip, "bad" if i[1] == "fail" else "warn", f"port {port}: {i[2]}")
        for i in (p.get("tls") or {}).get("issues", []):
            f[f"{k}|{i[0]}"] = (ip, "bad" if i[1] == "fail" else "warn", f"port {port}: {i[2]}")
        c = p.get("cert") or {}
        if c.get("status") in blmon.CERT_BAD:
            d = ", " + blmon.left_words(blmon.day_diff(c["not_after"])) if c.get("not_after") and c["not_after"] > time.time() else ""
            f[k + "|cert"] = (ip, "warn" if c["status"] == "expiring" and blmon.cert_days(c) >= cfg.cert_crit_days else "bad", f"port {port} certificate: {blmon.CERT_TXT[c['status']]}{d}"
                              + (f" ({c['err'][:80]})" if c.get("err") else ""))
        if abs(p.get("skew") or 0) > 120:
            n, far = abs(p["skew"]), abs(p["skew"]) >= 600            # 差很多时 greylist 和证书都会判断错，会退掉正常的信
            f[k + "|clock"] = (ip, "bad" if far else "warn", f"server clock is {f'{n} s' if n < 600 else blreport_span(n)} {'ahead' if p['skew'] > 0 else 'behind'} (from its SMTP greeting)")
    if r.get("backscatter") == "accepted":
        f[f"node|{ip}|backscatter"] = (ip, "warn", "accepts mail for a non-existent mailbox at RCPT; it will bounce later (backscatter) or is a catch-all")
    return f


def node_score(cfg, state, node, seen=()):
    """0–100 + 等级。只按看得到的扣分，每一项扣分都给出理由；看不到的列在 blind 里"""
    ip, cut, blind = node["ip"], [], []
    r = (state.get("nodes") or {}).get(ip) or {}
    lists = {z: v for z, v in state.get("dnsbl", {}).get(ip, {}).items() if z not in cfg.info_only}
    major = [z for z in lists if z in cfg.major]
    if major:
        cut.append((40, "Listed on " + ", ".join(cfg.dnsbls.get(z, z) for z in major)))
    elif lists:
        cut.append((15, "Listed on " + ", ".join(cfg.dnsbls.get(z, z) for z in lists)))
    pt = state.get("ptr", {}).get(ip)
    if pt and pt["status"] != "ok":
        cut.append((20, blmon.PTR_TXT.get(pt["status"], pt["status"])))
    elif not pt:
        blind.append("PTR")
    sn = ((state.get("snds") or {}).get("ips") or {}).get(ip)
    if sn and (sn["f"] != "GREEN" or time.time() - ((state.get("snds") or {}).get("got") or 0) < 3 * 86400):       # 旧的绿色不算
        if sn["f"] == "RED":
            cut.append((30, "Microsoft SNDS is red"))
        elif sn["f"] == "YELLOW":
            cut.append((10, "Microsoft SNDS is yellow"))
    else:
        blind.append("Microsoft SNDS")
    ports, seen_any = r.get("ports") or {}, False
    for port, p in sorted(ports.items(), key=lambda x: int(x[0])):
        if p["status"] == "closed":
            if p.get("outside"):
                blind.append(f"port {port} (blocked for this monitoring server only)")
            elif f"{ip}:{port}" in seen:
                cut.append((60 if port == "25" else 25, f"Port {port} stopped answering"))
            else:
                blind.append(f"port {port} (not open yet)")
            continue
        seen_any = True
        for k, _, text in p["issues"] + (p.get("tls") or {}).get("issues", []):
            n = {"starttls": 20, "starttls_fail": 25, "banner": 60, "ehlo": 40, "handshake": 25, "proto_old": 8, "weak_cipher": 5,
                 "proto_none_modern": 25, "banner_ptr": 5, "ehlo_ptr": 5, "slow": 8, "auth_plain": 5}.get(k, 5)
            cut.append((n, f"Port {port}: {text}"))
        c = (p.get("cert") or {}).get("status")
        if c in blmon.CERT_BAD:
            cut.append((10 if c == "expiring" else 25, f"Port {port} certificate: {blmon.CERT_TXT[c]}"))
        if abs(p.get("skew") or 0) > 120:
            cut.append((10, f"Clock is {abs(p['skew'])} s off"))
    if not ports:
        blind.append("SMTP and TLS (no ports configured)")
    if r.get("backscatter") == "accepted":
        cut.append((10, "Accepts unknown recipients"))
    rl = state.get("mail", {}).get(ip, {}).get("relay") or {}
    if any(i[0] == "open_relay" for i in rl.get("issues") or []):
        cut.append((100, "Possible open relay"))
    score = max(0, 100 - sum(n for n, _ in cut))
    return {"score": score, "grade": next(g for lim, g in GRADES if score >= lim) if seen_any or any(t.startswith("Port ") for _, t in cut) else "n/a", "cuts": sorted(cut, reverse=True), "blind": blind,
            "active": seen_any}


# =========================================================================== MX / Gmail / Outlook
def mx_sanity(cfg, res, domain):
    """只查 DNS。→ ({key: 发现}, 表格行)；查询失败抛异常（上层保留旧结果）"""
    f, rows = {}, []
    mx = blmon._mx(res, domain)
    if not mx or mx == [(0, "")]:
        return f, rows                     # 没有 MX 由 [maildomain] 的 mx 检查负责告警
    for pref, h in mx:
        row = {"pref": pref, "host": h, "ips": [], "note": "OK"}
        try:
            c = res.resolve(h, "CNAME")
            f[f"mx|{domain}|cname|{h}"] = (domain, "warn", f"MX {h} is an alias (CNAME to {str(c[0].target).rstrip('.')}); RFC 5321 does not allow it")
            row["note"] = "CNAME"
        except (blmon.dns.resolver.NoAnswer, blmon.dns.resolver.NXDOMAIN):
            pass
        for a in blmon._addrs(res, h):
            p = blmon.ptr_lookup(res, a, "auto")
            row["ips"].append(a)
            if p["status"] in ("missing", "mismatch"):
                f[f"mx|{domain}|fcrdns|{h}|{a}"] = (domain, "warn", f"MX {h}: {blmon.PTR_TXT[p['status']]}")
                row["note"] = "FCrDNS"
        rows.append(row)
    if len(mx) == 1 and len(rows[0]["ips"]) == 1:
        rows[0]["note"] += " · single MX, no failover"
    return f, rows


def deliver_probe(cfg, res, domain):
    """连公共邮箱服务商的 MX：TCP + 220 + EHLO + QUIT，不发信。只代表这台 VM 的 IP，不代表邮件服务器的 IP"""
    host = blmon._mx(res, domain)[0][1]
    ip = blmon._addrs(res, host)[0]
    try:
        k = smtp_talk(cfg, ip, 25)
        return {"st": "ok" if k["ok"] else "refused", "ms": k["ms"], "text": k["banner"][:80]}
    except (OSError, blmon.TLSSetupError) as e:
        return {"st": "closed", "ms": None, "text": type(e).__name__}


# =========================================================================== 权威 DNS：TCP / EDNS0
def tcp_soa(ip, zone, timeout):
    qid, pkt = blmon.dns_wire_query(zone)
    with contextlib.closing(socket.create_connection((ip, 53), timeout=timeout)) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack("!H", len(pkt)) + pkt)
        f = s.makefile("rb")
        n = struct.unpack("!H", f.read(2))[0]
        return blmon.dns_parse_soa(f.read(n), qid)["serial"] is not None


def udp_soa(ip, zone, timeout, edns):
    qid, pkt = blmon.dns_wire_query(zone, edns=edns)
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as s:
        s.settimeout(timeout)
        s.sendto(pkt, (ip, 53))
        return blmon.dns_parse_soa(s.recvfrom(4096)[0], qid)["rcode"] == 0


def dns_deep(cfg, ipcache):
    """每个权威 NS：TCP 53 通不通；带 EDNS0 的查询有没有被防火墙 / 清洗设备丢掉。UDP 都不通的留给 authdns 告警，这里不重复"""
    jobs = {}
    for zone, specs in cfg.authdns_zones.items():
        for sp in specs:
            name, ips = blmon.parse_ns_spec(sp)
            for ip in ips or blmon._ns_addrs(cfg, name, ipcache)[0]:
                if ":" not in ip:
                    jobs.setdefault((name, ip), zone)

    def ok(fn, *a):
        for _ in range(2):
            try:
                return bool(fn(*a))
            except Exception:  # noqa
                pass
        return False

    def one(j):
        (name, ip), zone = j
        to = cfg.authdns_timeout
        plain, edns = ok(udp_soa, ip, zone, to, False), ok(udp_soa, ip, zone, to, True)
        return name, ip, plain, edns, ok(tcp_soa, ip, zone, to)
    f, rows = {}, []
    if jobs:
        with Pool(16) as ex:
            for name, ip, plain, edns, tcp in ex.map(one, jobs.items()):
                rows.append({"ns": name, "ip": ip, "udp": plain, "edns": edns, "tcp": tcp})
                if plain and not edns:
                    f[f"dns|{name}|{ip}|edns"] = (name, "bad", "answers plain DNS but drops EDNS0 queries (firewall or scrubber); most resolvers will see timeouts")
                if (plain or edns) and not tcp:
                    f[f"dns|{name}|{ip}|tcp"] = (name, "warn", "TCP port 53 does not answer; large answers (DNSSEC, long TXT) will fail")
    return f, rows


# =========================================================================== 托管网站证书
def site_check(cfg, res, host, port):
    try:
        ips = blmon._addrs(res, host)
    except blmon._DNSFail as e:
        return {"status": "error", "err": str(e)[:100]}
    if not ips:
        return {"status": "nodns", "err": "hostname does not resolve"}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ips[0], port), timeout=cfg.cert_timeout) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            c = s.getpeercert()
        na = ssl.cert_time_to_seconds(c["notAfter"])
        iss = dict(x[0] for x in c.get("issuer", ()))
        return {"status": "ok", "not_after": na, "issuer": (iss.get("organizationName") or iss.get("commonName") or "")[:40]}
    except ssl.SSLCertVerificationError as e:
        r = blmon.cert_check(cfg, ips[0], port, "tls", host)         # 校验不过也把到期日拿回来
        return {"status": "invalid", "err": (e.verify_message or str(e))[:100], "not_after": r.get("not_after"), "issuer": (r.get("issuer") or "")[:40]}
    except OSError as e:
        return {"status": "error", "err": type(e).__name__}


def page_certs(sec):
    """登录页的证书到期日 → {主机名: 时间}。只算有名字的主机；IP 打开的多半是设备自签的"""
    out = {}
    for o in ((sec or {}).get("pages") or {}).values():
        h, c = urllib.parse.urlsplit(o.get("url") or "").hostname or "", (o.get("certs") or {}).get(o.get("last") or "") or {}
        if c.get("na") and not re.fullmatch(r"[0-9.:a-f]+", h):
            out[h] = c["na"]
    return out


def site_findings(sites, warn=21, crit=7):
    f = {}
    for h, r in sites.items():
        if r["status"] == "invalid":
            f[f"site|{h}|invalid"] = (h, "bad", f"website certificate is not valid: {r['err']}")
        elif r["status"] == "nodns":
            f[f"site|{h}|dns"] = (h, "warn", "website hostname does not resolve")
        elif r.get("not_after"):
            d = blmon.day_diff(r["not_after"])
            if d < warn:
                f[f"site|{h}|exp"] = (h, "bad" if d < crit else "warn", f"website certificate {blmon.expiry_words(d)}")
    return f


# =========================================================================== 往返测试
def flow_send(cfg, x, route, token):
    """发一封探测信。→ {"st": accepted / deferred / refused / unreachable, "ms", "text"}"""
    m = email.message.EmailMessage()
    m["Subject"], m["From"], m["To"] = f"blmon mail flow probe {token}", x.flow_from, x.flow_to
    m["Date"], m["Message-ID"] = email.utils.formatdate(), f"<{token}@{x.flow_from.rpartition('@')[2]}>"
    m["X-Blmon-Probe"], m["Auto-Submitted"], m["X-Auto-Response-Suppress"] = token, "auto-generated", "All"
    m.set_content("Automatic mail flow test from NOC monitoring. It is removed after it has been read. No action needed.\n")
    t0, ctx, s = time.monotonic(), ssl.create_default_context(), None

    def ms():
        return int((time.monotonic() - t0) * 1000)
    try:
        s = smtplib.SMTP_SSL(route["host"], route["port"], timeout=30, context=ctx) if route["sec"] == "ssl" else \
            smtplib.SMTP(route["host"], route["port"], timeout=30, local_hostname=cfg.hs_helo)
        if route["sec"] == "starttls":
            s.starttls(context=ctx)
        if route["auth"]:
            s.login(x.flow_user, x.flow_pass)
        s.send_message(m, x.flow_from, [x.flow_to])
        return {"st": "accepted", "ms": ms(), "text": ""}
    except smtplib.SMTPRecipientsRefused as e:
        code, txt = next(iter(e.recipients.values()))
    except smtplib.SMTPResponseException as e:
        code, txt = e.smtp_code, e.smtp_error
    except (OSError, smtplib.SMTPException) as e:
        return {"st": "unreachable", "ms": ms(), "text": type(e).__name__}
    finally:
        if s is not None:
            with contextlib.suppress(OSError, smtplib.SMTPException):
                s.quit()
    txt = txt.decode("utf-8", "replace") if isinstance(txt, bytes) else str(txt)
    return {"st": "deferred" if 400 <= code < 500 else "refused", "ms": ms(), "text": f"{code} {txt}"[:120]}


def hops(msg):
    """Received 头 → [(服务器, 时间)]，按经过的顺序"""
    out = []
    for h in reversed(msg.get_all("Received") or []):
        by = re.search(r"\bby\s+([^\s;()]+)", h)
        d = email.utils.parsedate_tz(h.rpartition(";")[2].strip())
        if d and d[9] is not None:
            out.append((by.group(1).lower()[:60] if by else "?", float(email.utils.mktime_tz(d))))
    return out


def flow_read(x, tokens):
    """IMAP 收信，只碰主题里带自己 token 的信，读完删掉。→ {token: {"seen": 时间, "hops": …, "spam": 是否进了非第一个文件夹}}"""
    i, found, ctx = x.imap, {}, ssl.create_default_context()

    class Pinned(imaplib.IMAP4_SSL):           # imap_ip：连这个 IP，证书仍按 imap_host 校验（内外解析不同的时候用）
        def _create_socket(self, timeout=None):
            return ctx.wrap_socket(socket.create_connection((i["ip"] or i["host"], i["port"]), 20), server_hostname=i["host"])
    if i["tls"] == "ssl":
        c = Pinned(i["host"], i["port"], ssl_context=ctx)
    else:
        c = imaplib.IMAP4(i["ip"] or i["host"], i["port"], timeout=20)
        if i["tls"] == "starttls":
            c.starttls(ctx)
    try:
        c.login(i["user"], i["password"])
        for n, folder in enumerate(i["folders"]):
            if c.select(f'"{folder}"')[0] != "OK":
                continue
            _, d = c.search(None, "SUBJECT", '"blmon mail flow probe"')
            for num in (d[0] or b"").split()[-200:]:
                _, r = c.fetch(num, "(INTERNALDATE BODY.PEEK[HEADER])")
                raw = next((p for p in r if isinstance(p, tuple)), None)
                if not raw:
                    continue
                msg = email.message_from_bytes(raw[1])
                tok = (msg.get("X-Blmon-Probe") or "").strip()
                it = imaplib.Internaldate2tuple(raw[0])
                if tok in tokens:
                    found[tok] = {"seen": time.time(), "stored": time.mktime(it) if it else None, "hops": hops(msg), "folder": folder, "junk": n > 0}
                if tok:                        # 自己发的探测信（包括以前迟到的）读完就删
                    c.store(num, "+FLAGS", "\\Deleted")
            c.expunge()
    finally:
        with contextlib.suppress(Exception):
            c.logout()
    return found


def flow_timing(sent, got, tol):
    """→ (总秒数, [(服务器, 这一跳用了几秒)], [(服务器, 时钟偏差秒)])。
    偏差：这一跳的时间戳早于发出时间，或晚于我们收到的时间（以这台 VM 的 NTP 时间为准）"""
    end = got["stored"] if got.get("stored") and sent - tol <= got["stored"] <= got["seen"] + tol else got["seen"]
    total, prev, stages, skew = max(0.0, end - sent), sent, [], []
    for host, t in got["hops"]:
        off = t - sent if t < sent - tol else (t - got["seen"] if t > got["seen"] + tol else 0)
        if off:
            skew.append((host, round(off)))
            continue
        stages.append((host, round(max(0, t - prev), 1)))
        prev = max(prev, t)
    return round(total, 1), stages, skew


def flow_findings(x, rows):
    """rows = 每条路线最近一次有结论的结果 {route: 行}"""
    f = {}
    for name, r in rows.items():
        k, st = f"flow|{name}|", r["st"]
        if st == "lost":
            f[k + "lost"] = (name, "bad", f"test mail was accepted but did not arrive within {x.flow_lost / 60:.0f} minutes")
        elif st in ("refused", "unreachable"):
            f[k + st] = (name, "bad", "test mail was refused: " + r["text"] if st == "refused" else f"mail server not reachable ({r['text']})")
        elif st == "arrived":
            if r["total"] > x.flow_slow:
                slow = max(r["stages"], key=lambda s: s[1]) if r["stages"] else None
                f[k + "slow"] = (name, "warn", f"test mail took {r['total']:.0f} s" + (f"; slowest step {slow[0]} ({slow[1]:.0f} s)" if slow else ""))
            if r.get("junk"):
                f[k + "junk"] = (name, "warn", "test mail landed in the junk folder")
            for h, s in r.get("skew") or []:
                f[f"{k}clock|{h}"] = (h, "warn", f"server clock is about {abs(s)} s {'ahead' if s > 0 else 'behind'} (from its mail headers)")
    return f


# =========================================================================== DNSSEC 签名：每台 name server 分开看
def sig_limits(life, days=5.0):
    """签名剩多少天算快到期 → (警告, 严重)。有效期短的服务商（例如两三天）按比例算，不会一直误报"""
    return min(days, life * 0.25), min(2.0, life * 0.1)


def dns_ask(server, name, rt, to=3.0, port=53, cd=True, rd=True):
    import dns.flags
    D = blmon.dns
    q = D.message.make_query(name, rt, want_dnssec=True, use_edns=0, payload=1232)
    if cd:
        q.flags |= dns.flags.CD              # 签名坏了也要能看到内容
    if not rd:
        q.flags &= ~dns.flags.RD
    return D.query.udp_with_fallback(q, server, timeout=to, port=port)[0]


def _ask2(*a, **k):
    try:
        return dns_ask(*a, **k)
    except Exception:  # noqa
        try:
            return dns_ask(*a, **k)
        except Exception:  # noqa
            return None


def _vals(m, rt):
    """回答里某一类记录的内容"""
    T = blmon.dns.rdatatype.from_text(rt)
    return [x for rs in (m.answer if m else ()) if rs.rdtype == T for x in rs]


def zone_of(server, name, port=53):
    """名字属于哪个 zone（看 SOA 是谁的）；查不到 → None"""
    m = _ask2(server, name, "SOA", port=port)
    if not m:
        return None
    return next((rs.name.to_text(True).lower() for rs in list(m.answer) + list(m.authority) if rs.rdtype == blmon.dns.rdatatype.SOA), None)


def ns_signatures(cfg, zone, server, port=53, ns_port=53):
    """每台 name server 自己的 serial 和 SOA 签名到期时间 → [{ns, ip, ok, serial, inc, exp}]"""
    names = [str(x.target).rstrip(".").lower() for x in _vals(_ask2(server, zone, "NS", port=port), "NS")]
    spec = {n: ips for n, ips in (blmon.parse_ns_spec(s) for s in cfg.authdns_zones.get(zone) or ())}
    jobs = []
    for n in sorted(set(names) | set(spec))[:12]:
        ips = spec.get(n) or [x.address for x in _vals(_ask2(server, n, "A", port=port), "A")]
        jobs += [(n, ip) for ip in ips[:4] if ":" not in ip] or [(n, None)]

    def one(j):
        m = _ask2(j[1], zone, "SOA", port=ns_port, rd=False) if j[1] else None
        soa = _vals(m, "SOA")
        sig = [s for s in _vals(m, "RRSIG") if s.type_covered == blmon.dns.rdatatype.SOA]
        e = max(sig, key=lambda s: s.expiration) if sig else None          # 换 key 时可能有两份，看较新的
        return {"ns": j[0], "ip": j[1], "ok": bool(soa), "serial": soa[0].serial if soa else None, "inc": e.inception if e else None, "exp": e.expiration if e else None}
    if not jobs:
        return []
    with Pool(min(12, len(jobs))) as ex:
        return list(ex.map(one, jobs))


def _names(L, n=4):
    L = list(dict.fromkeys(x["ns"] for x in L))
    return ", ".join(L[:n]) + (f" and {len(L) - n} more" if len(L) > n else "")


def _day(t):
    return time.strftime("%d %b %H:%M", time.localtime(t)) + f" {blmon.TZ_LABEL}"


def dns_why(cfg, domain, server, port=53, ns_port=53, blocked=()):
    """公共 DNS 回 SERVFAIL 时，分清是签名过期还是 name server 没回应 → {zone, ns, kind, text}；看不出来 → text 空"""
    now = time.time()
    m = _ask2(server, domain, "A", port=port)
    fine = bool(m) and m.rcode() in (0, 3)            # 不检查签名就有答案
    zone = zone_of(server, domain, port) or next((z for z in sorted(cfg.authdns_zones, key=len, reverse=True) if ("." + domain).endswith("." + z)), None)
    ns = ns_signatures(cfg, zone, server, port, ns_port) if zone else []
    out = {"zone": zone, "ns": ns, "kind": "", "text": "", "t": round(now)}
    ede = said(server, domain, port)                        # 只当多一个证据：没有或看不懂，不会让任何警报变小
    if ede:
        out["said"] = ede
    old, dead, tot = [n for n in ns if n["exp"] and n["exp"] < now], [n for n in ns if not n["ok"] and n.get("ip") not in blocked], len({n["ns"] for n in ns})       # blocked = 外面看是好的，只是我们到不了
    if old:
        out.update(kind="expired", text=f"the DNSSEC signature of {zone} expired {_day(min(n['exp'] for n in old))} on {len({n['ns'] for n in old})} of {tot} name servers ({_names(old)})")
    elif ns and len(dead) == len(ns):
        out.update(kind="silent", text=f"none of the {tot} name servers of {zone} answer")
    elif fine and m.rcode() == 0:
        out.update(kind="dnssec", text=f"the DNSSEC check of {zone or domain} fails; without that check the answer is there")
    elif dead:
        out.update(kind="part", text=f"{len({n['ns'] for n in dead})} of {tot} name servers of {zone} do not answer ({_names(dead)})")
    if ede:
        out["text"] += ("; " if out["text"] else "") + f"{server} says: {ede}"
    return out


EDE = {6: "DNSSEC check failed", 7: "DNSSEC signature expired", 8: "DNSSEC signature not valid yet", 9: "no DNSSEC key matches the DS", 10: "DNSSEC signatures missing", 22: "no name server reachable", 23: "network error to the name servers"}


def said(server, domain, port=53):
    """resolver 自己附上的失败原因（RFC 8914）→ 文字，没有就是空的"""
    m = _ask2(server, domain, "A", port=port, cd=False)
    if m is None or m.rcode() != 2:
        return ""
    for o in m.options:
        c = getattr(o, "code", None) if getattr(o, "otype", 0) == 15 else None
        if c is not None and int(c) in EDE:
            return EDE[int(c)]
    return ""


# =========================================================================== 新证书签不签得出来
CA = (("digicert|geotrust|rapidssl|thawte|symantec", "DigiCert", ("digicert.com", "digicert.ne.jp", "geotrust.com", "rapidssl.com", "thawte.com", "symantec.com")),
      ("sectigo|comodo|usertrust|zerossl|cpanel", "Sectigo", ("sectigo.com", "comodoca.com", "comodo.com", "usertrust.com", "trust-provider.com")),
      ("let's encrypt|lets encrypt", "Let's Encrypt", ("letsencrypt.org",)), ("globalsign|alphassl", "GlobalSign", ("globalsign.com",)),
      ("godaddy|starfield", "GoDaddy", ("godaddy.com", "starfieldtech.com")), ("google trust", "Google Trust Services", ("pki.goog",)), ("entrust", "Entrust", ("entrust.net", "affirmtrust.com")))


def renew_check(host, issuer, servers=("8.8.8.8", "1.1.1.1"), port=53):
    """证书公司签之前要看 CAA，DNSSEC 坏了也不准签（2026 年 3 月起）→ {ok, why}。ok None = 这次看不到"""
    import dns.rcode
    wild, name = host.startswith("*."), host[2 * host.startswith("*."):]
    L = name.strip(".").split(".")
    broke = []
    for s in servers:
        a, b = _ask2(s, name, "CAA", port=port, cd=False), _ask2(s, name, "CAA", port=port)
        if a is None or b is None:
            return {"ok": None, "why": "public DNS did not answer"}
        broke.append(a.rcode() == dns.rcode.SERVFAIL and b.rcode() in (0, 3))
    if all(broke):
        return {"ok": False, "why": "DNSSEC of this domain is broken, so a certificate company must refuse"}
    for i in range(len(L)):
        m = _ask2(servers[0], ".".join(L[i:]), "CAA", port=port)
        if m is None or m.rcode() not in (0, 3):
            return {"ok": None, "why": "the CAA record could not be read"}
        R = [r for rs in m.answer for r in rs if rs.rdtype == 257]
        if not R:
            continue
        val = lambda t: [r.value.decode("ascii", "replace").split(";")[0].strip().lower() for r in R if r.tag.lower() == t]      # noqa: E731
        may = (val(b"issuewild") if wild else []) or val(b"issue")
        if not may:
            return {"ok": True, "why": ""}
        ca = next((x for x in CA if re.search(x[0], issuer or "", re.I)), None)
        if ca is None:
            return {"ok": None, "why": f"CAA allows only {', '.join(x or 'nobody' for x in may)}"}
        ok = bool(set(may) & set(ca[2]))
        return {"ok": ok, "why": "" if ok else f"the CAA record of {'.'.join(L[i:])} does not allow {ca[1]}, only {', '.join(x or 'nobody' for x in may)}"}
    return {"ok": True, "why": ""}


def renew_names(state, sec, now, days=30):
    """30 天内到期的证书 → {名字: (到期, 签发公司)}"""
    out = {}

    def put(h, na, by):
        if h and "." in h and now - 14 * 86400 < na < now + days * 86400:
            out[h.lower()] = (na, by or "")
    for h, na in page_certs(sec).items():
        put(h, na, next((c.get("by") for p in (sec.get("pages") or {}).values() for c in (p.get("certs") or {}).values() if int(c.get("na") or 0) == int(na)), ""))
    for h, r in (state.get("sites") or {}).items():
        if r.get("not_after"):
            put(h, r["not_after"], r.get("issuer"))
    for n in (state.get("nodes") or {}).values():
        for p in (n.get("ports") or {}).values():
            c = p.get("cert") or {}
            if c.get("not_after"):
                put(str(c.get("subject") or ""), c["not_after"], c.get("issuer"))
    return out


def dnssec_watch(cfg, res, x, extdns=()):
    """所有启用了 DNSSEC 的 zone（有 DS）→ {zone: {"ns": [...]}}；没签名的 = {"unsigned": 1}；问不到的不列"""
    srv, port = res.nameservers[0], res.port

    def one(name):
        z = zone_of(srv, name, port)
        if not z:
            return None, None
        m = _ask2(srv, z, "DS", port=port)
        if m is None or m.rcode() not in (0, 3):
            return None, None
        return z, _vals(m, "DS")
    names = sorted(set(cfg.authdns_zones) | set(extdns) | set(cfg.domains) | set(x.sig_zones))
    out = {}
    with Pool(8) as ex:
        found = dict(r for r in ex.map(one, names) if r[0])
    for z, ds in found.items():
        out[z] = {"ns": ns_signatures(cfg, z, srv, port)} if ds else {"unsigned": 1}
    return out


def dnssec_findings(zones, days=5.0, now=None):
    """快到期 / 已过期 / 没签名 / 比别台旧 → 每个 zone 最多一条"""
    now, f = now or time.time(), {}
    for z, r in zones.items():
        up = [n for n in r.get("ns") or [] if n["ok"]]
        sig = [n for n in up if n["exp"]]
        bare = [n for n in up if not n["exp"]]
        if not up:
            continue                      # 全部没回应由 name server 检查去报（已经开着的不会因此关掉，见 dnssec_unseen）
        if bare:
            f[f"dnssec|{z}"] = (z, "bad", f"{_names(bare)} {'sends' if len({n['ns'] for n in bare}) == 1 else 'send'} no DNSSEC signatures although the registrar has a DS record")
            continue
        best = max(n["exp"] for n in sig)
        low = [n for n in sig if n["exp"] - now < sig_limits((n["exp"] - n["inc"]) / 86400, days)[0] * 86400]
        crit = [n for n in low if n["exp"] - now < sig_limits((n["exp"] - n["inc"]) / 86400, days)[1] * 86400]
        b = next(n for n in sig if n["exp"] == best)
        lag = [n for n in sig if best - n["exp"] > 3 * 86400 and abs((n["exp"] - n["inc"]) - (b["exp"] - b["inc"])) < 86400]        # 同一套签名方式，才能比新旧
        L = low or lag
        if not L:
            continue
        end = min(n["exp"] for n in L)
        when = f"expired {_day(end)}" if end < now else f"expires {_day(end)}"
        tail = "; the other name servers already have a newer one" if best - end > 3 * 86400 else ""
        f[f"dnssec|{z}"] = (z, "bad" if crit else "warn", f"DNSSEC signature on {_names(L)} {when}{tail}")
    return f


def dnssec_unseen(zones, found, open_):
    """已经开着的签名问题，这次有 name server 没回应、又看不到坏的：不能当成好了 → 要保留的 key"""
    return [k for k in open_ if k.startswith("dnssec|") and k not in found and (zones.get(k[7:]) or {}).get("ns") is not None and any(not n["ok"] for n in zones[k[7:]]["ns"])]


def dnssec_start(zones, now=None):
    """已经过期的：从签名过期那一刻算起，不是从我们发现的时候 → {key: 时间}"""
    now = now or time.time()
    old = {f"dnssec|{z}": min((n["exp"] for n in r.get("ns") or [] if n["ok"] and n["exp"]), default=now) for z, r in zones.items()}
    return {k: t for k, t in old.items() if t < now}


# =========================================================================== DNSSEC（作为 [maildomain] 的一项检查）
DIGEST = {1: "sha1", 2: "sha256", 4: "sha384"}
OLD_ALG = {5: "RSA/SHA-1", 7: "RSA/SHA-1"}


def ds_match(name, key, ds):
    """这把 key 是不是这个 DS 讲的那一把。摘要自己算：dnspython 不肯算 SHA-1，会让整个检查报错"""
    if ds.digest_type not in DIGEST or ds.algorithm != key.algorithm:
        return False
    h = hashlib.new(DIGEST[ds.digest_type], usedforsecurity=False)
    h.update(name.canonicalize().to_wire() + key.to_wire())
    return h.digest() == ds.digest


def dnssec_check(cfg, res, domain):
    """没签名 = none。签了：DS 和 DNSKEY 要对得上；RRSIG 剩余天数 < 5 警告、< 2 严重"""
    D = blmon.dns
    import dns.flags
    import dns.name

    def ask(name, rt):
        q = D.message.make_query(name, rt, want_dnssec=True)
        q.flags |= dns.flags.CD             # 签名坏了也要能看到内容
        r, _ = D.query.udp_with_fallback(q, res.nameservers[0], timeout=cfg.probe_timeout, port=res.port)
        if r.rcode() not in (0, 3):
            raise blmon._DNSFail(f"{rt} lookup returned {D.rcode.to_text(r.rcode())}")
        return r.answer
    try:
        n = dns.name.from_text(domain)
        T = D.rdatatype
        ds = [x for rs in ask(n, "DS") if rs.rdtype == T.DS for x in rs]
        ka = ask(n, "DNSKEY")
        keys = [x for rs in ka if rs.rdtype == T.DNSKEY for x in rs]
        sigs = [x for rs in ka + ask(n, "SOA") if rs.rdtype == T.RRSIG for x in rs]
    except blmon._DNSFail as e:
        return blmon.mres(status="error", detail=str(e))
    except Exception as e:  # noqa
        return blmon.mres(status="error", detail=type(e).__name__)
    if not ds and not keys:
        return blmon.mres(status="none", detail="not signed")
    if not ds:
        return blmon.mres(status="none", detail="signed, but no DS at the registrar (DNSSEC is not active)")
    if not keys:
        return blmon.mres([["dnssec_nokey", "fail", "DS is published but the zone has no DNSKEY; validating resolvers cannot resolve this domain"]])
    if not any(d.digest_type in DIGEST for d in ds):
        return blmon.mres(status="error", detail="the DS at the registrar uses a digest type that cannot be checked here")
    if not any(ds_match(n, k, d) for d in ds for k in keys):
        return blmon.mres([["dnssec_ds", "fail", "DS at the registrar matches no DNSKEY; validating resolvers cannot resolve this domain"]])
    if not sigs:
        return blmon.mres([["dnssec_nosig", "fail", "zone is not returning signatures; validating resolvers cannot resolve this domain"]])
    end = min(sigs, key=lambda s: s.expiration)
    left, life = (end.expiration - time.time()) / 86400, (end.expiration - end.inception) / 86400
    det = f"signed, signature valid for {left:.0f} more days, {len(ds)} DS"
    if left < sig_limits(life)[0] and not getattr(cfg, "sig_watch", False):          # daemon 会逐台查（sig_watch），这里不再报第二次
        return blmon.mres([["dnssec_expired" if left < 0 else "dnssec_exp", "fail" if left < sig_limits(life)[1] else "warn", f"DNSSEC signature {'has expired' if left < 0 else f'expires in {left:.1f} days'}"]], det)
    # RFC 9905：SHA-1 的签名和 DS 不可以再用，新的 resolver 当成没有签名
    if all(k.algorithm in OLD_ALG for k in keys):
        return blmon.mres([["dnssec_old", "warn", f"signed with {OLD_ALG[keys[0].algorithm]}, which is no longer allowed. Newer resolvers treat this domain as not signed"]], det)
    if all(d.digest_type == 1 for d in ds):
        return blmon.mres([["dnssec_old", "warn", "the DS at the registrar is SHA-1 only, which is no longer allowed. Newer resolvers treat this domain as not signed"]], det)
    return blmon.mres(detail=det)


# =========================================================================== Zabbix（只读）
def zabbix_problems(x):
    """problem.get + trigger.get，只读。返回放进 state["ext"]["zbx"] 的内容（报告和大屏已有的位置）"""
    ctx = ssl.create_default_context(cafile=x.zbx_ca or None)

    def call(method, params):
        for bearer in (True, False):         # 6.4+ 用 Authorization 头；更老的版本用 auth 字段
            body = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
            h = {"Content-Type": "application/json-rpc"}
            if bearer:
                h["Authorization"] = "Bearer " + x.zbx_token
            else:
                body["auth"] = x.zbx_token
            req = urllib.request.Request(x.zbx_url + "/api_jsonrpc.php", data=json.dumps(body).encode(), headers=h)
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                d = json.loads(r.read(8 << 20))
            if "result" in d:
                return d["result"]
        raise RuntimeError("Zabbix API: " + str(d.get("error", {}).get("message", "error"))[:80])
    ps = call("problem.get", {"output": ["eventid", "objectid", "name", "severity", "clock"], "source": 0, "object": 0,
                              "severities": list(range(x.zbx_min, 6)), "suppressed": False, "sortfield": ["eventid"], "sortorder": "DESC", "limit": 200})
    hosts = {}
    if ps:
        for t in call("trigger.get", {"triggerids": sorted({p["objectid"] for p in ps}), "output": ["triggerid"], "monitored": True,
                                      "skipDependent": True, "selectHosts": ["name"]}):
            hosts[t["triggerid"]] = ", ".join(h["name"] for h in t.get("hosts", []))
    sev = ("Not classified", "Information", "Warning", "Average", "High", "Disaster")
    items = [[hosts[p["objectid"]], f"[{sev[int(p['severity'])]}] {p['name']}"[:200], "bad" if int(p["severity"]) >= 4 else "warn",
              int(p["severity"]), int(p["clock"])] for p in ps if p["objectid"] in hosts]
    items.sort(key=lambda i: (-i[3], -i[4]))
    return {"level": "bad" if any(i[2] == "bad" for i in items) else ("warn" if items else "ok"),
            "text": f"{len(items)} open problem(s)" if items else "No open problems", "items": items, "t": round(time.time())}
