#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
uptime_probe.py — 登录页可用性探测（只看 URL，不检查主机/服务器），写历史；只在 down 时发告警。

和 blmon.py 完全分开（blmon 已封板，不改它）。Python 3.8+，只用标准库。

每次运行：对 uptime.ini 里每个 [service xxx] 做一次完整访问
  DNS 解析 → TCP 连接 → TLS 握手（校验证书）→ HTTP GET → 检查状态码 / 关键字
失败时同一次运行里隔 retry_delay 秒再试一次，两次都失败才记 down（防止网络抖一下就算故障）。
结果追加到 <history_dir>/YYYY-MM.jsonl，一行一个服务一次检查。

告警（[notify] to 非空才发）：
  - 连续 fail_runs（默认 2）次运行都失败 → 发一封 [NEW ALERT]，Down since = 第一次失败的时间
  - 之后第一次成功 → 发一封 [RESOLVED]，写总时长（第一次失败 → 恢复）
  - 只失败一次就恢复：不发任何邮件（只记历史）
  - 同一轮多个服务同时出事 → 合成一封
快照：[general] snapshot_hours（默认 8, 20，服务器本地时间 MYT）每个时段写一条 kind=snapshot 到历史文件，不发邮件。

用法：
  uptime_probe.py                    探测并写历史（cron 用），输出一行 UPTIME-OK / UPTIME-DOWN
  uptime_probe.py --now              不等间隔，马上探测一轮
  uptime_probe.py --dry-run          探测但不写历史/状态、不发邮件，打印明细和“会发什么告警”
  uptime_probe.py --test-mail        不探测，发一封样例 DOWN + 一封样例 RESOLVED 给 [notify] test_recipient（主题带 [TEST]）
  uptime_probe.py --net-test         每个登录页试连一次（含已暂停的），只打印名字和原因，不写任何东西、不受总开关影响
  uptime_probe.py --serve-tests      替网页的 “Test” 按钮试开页面（由 blmon-uptime-test.path 启动）
  uptime_probe.py --check-config     只检查配置，输出 CONFIG-OK / CONFIG-ERROR
  uptime_probe.py -c /path/uptime.ini

跑在专用 VM 上。systemd timer 每分钟启动一次，到了 [general] interval_minutes 才真的探测（安装见 README.md）。
"""
import argparse
import base64
import email.utils
import html
import ipaddress
import mimetypes
import smtplib
from email.message import EmailMessage
from html import escape as esc
import configparser
import copy
import datetime
import json
import os
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

VERSION = "1.3"
# 默认配置：/etc/blmon/uptime.ini；没有的话用脚本旁边的 uptime.ini（方便放在别的机器上跑）
DEFAULT_INI = "/etc/blmon/uptime.ini" if os.path.exists("/etc/blmon/uptime.ini") else \
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "uptime.ini")
UA = "blmon-uptime/" + VERSION


def truthy(v):
    return v.strip().lower() in ("yes", "true", "1", "on")


def sla_pct(v, what):
    v = float(v.strip().rstrip("%") or 0)
    if v and not 50 <= v <= 100:
        raise ValueError(f"{what} must be between 50 and 100")
    return v


INTERVALS = (1, 2, 3, 5, 10)        # 分钟。超过 10 会和 “15 分钟没检查 = no data” 的规则冲突


class Svc:
    def __init__(self, key, sec):
        self.key = key
        self.name = sec.get("name", key).strip()
        self.group = sec.get("group", "").strip()
        # 单个服务暂停：enabled = no（例如网络还没放行），不探测、不告警
        self.enabled = truthy(sec.get("enabled", "yes"))
        self.url = sec.get("url", "").strip()
        u = urlsplit(self.url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"[service {key}] url must be http(s)://host/...")
        self.scheme, self.host = u.scheme, u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.path = (u.path or "/") + ("?" + u.query if u.query else "")
        # 管理层报告：显示名（不写主机名 / IP）和 SLA 目标；都可以留空
        self.report_name = sec.get("report_name", "").strip()
        self.sla = sla_pct(sec.get("sla", ""), f"[service {key}] sla")      # 0 = 用组的目标，组没有就用 [report] target
        self.in_report = truthy(sec.get("in_report", "yes"))                # no = 照样监控，但不进管理层报告
        self.expect = sec.get("expect", "").strip()
        # 告警里的 “Impact” 一句话（可选；留空 = Users cannot open the <name> login page.）
        self.impact = sec.get("impact", "").strip()
        self.verify = truthy(sec.get("verify_tls", "yes"))
        codes = sec.get("ok_codes", "200-399").strip()
        self.ok = set()
        for part in codes.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                self.ok.update(range(int(a), int(b) + 1))
            elif part:
                self.ok.add(int(part))


class Cfg:
    def __init__(self, path, text=None):
        """text = 直接给 ini 内容（网页保存前先用它检查，不碰文件）"""
        cp = configparser.ConfigParser(interpolation=None)
        if text is not None:
            cp.read_string(text)
        elif not cp.read(path, encoding="utf-8"):
            raise ValueError(f"cannot read {path}")
        g = cp["general"] if cp.has_section("general") else {}
        self.history_dir = g.get("history_dir", "/var/lib/blmon/uptime").strip()
        self.timeout = float(g.get("timeout", "10"))
        self.slow_ms = int(g.get("slow_ms", "3000"))
        self.retry_delay = float(g.get("retry_delay", "5"))
        self.retention_days = int(g.get("retention_days", "400"))
        self.workers = max(1, int(g.get("workers", "8")))
        # 全部登录页同时失败时，用这几个公网网站判断是不是监控机自己断网（平时不访问）
        self.controls = [x.strip() for x in g.get("control_hosts", "www.microsoft.com, www.google.com").split(",") if x.strip()]
        # yes = 用旧式（小）的 TLS 握手。新 OpenSSL 的第一个包超过 1500 字节，有些防火墙会丢掉
        self.tls_compat = truthy(g.get("tls_compat", "no"))
        # 这个时间之前的记录不算进可用率（记录本身不删）；空 = 全部都算
        self.count_from = parse_when(g.get("count_from", ""))
        # 总开关：默认关闭。没改成 yes 之前，即使 cron 误跑也不会发出任何探测
        self.enabled = truthy(g.get("enabled", "no"))
        self.interval = int(g.get("interval_minutes", "5"))
        if self.interval not in INTERVALS:
            raise ValueError(f"[general] interval_minutes must be one of {', '.join(map(str, INTERVALS))}")
        hrs = g.get("snapshot_hours", "8, 20")
        self.snap_hours = sorted({int(x) for x in hrs.replace(" ", "").split(",") if x != ""})
        n = cp["notify"] if cp.has_section("notify") else {}
        # 告警开关：alerts = no 时 to 留着但不发
        self.alerts = truthy(n.get("alerts", "yes"))
        self.mail_to = [x.strip() for x in n.get("to", "blmon" if n.get("via", "").strip().lower() == "blmon" else "").split(",") if x.strip()] if self.alerts else []
        self.test_to = [x.strip() for x in n.get("test_recipient", "").split(",") if x.strip()]
        self.mail_from = n.get("mail_from", "").strip() or f"blmon@{socket.getfqdn()}"
        # via = blmon：发信服务器 / 账号 / 发件人全部用 blmon.ini 的 [notify.email]，这里不存密码
        # to / test_recipient 也可以写 blmon = 用那边的 to / test_recipient
        self.via = n.get("via", "local").strip().lower()
        if self.via not in ("local", "blmon"):
            raise ValueError("[notify] via must be local or blmon")
        self.blmon_ini = n.get("blmon_ini", "/etc/blmon/blmon.ini").strip()
        self.smtp_host = n.get("smtp_host", "127.0.0.1").strip()
        self.smtp_port = int(n.get("smtp_port", "25"))
        self.fail_runs = max(1, int(n.get("fail_runs", "2")))
        self.banner = n.get("banner", "/etc/blmon/banner.png").strip()
        self.tz = n.get("tz_label", "MYT").strip()
        hb = cp["heartbeat"] if cp.has_section("heartbeat") else {}
        self.ping_url = hb.get("ping_url", "").strip()
        if self.ping_url and not re.match(r"https?://[^\s/?#]+[^\s]*$", self.ping_url):
            raise ValueError("[heartbeat] ping_url must be http(s)://...")
        self.all_services = [Svc(s.split(None, 1)[1].strip(), cp[s]) for s in cp.sections()
                             if s.lower().startswith("service ")]
        self.services = [s for s in self.all_services if s.enabled]
        rp = cp["report"] if cp.has_section("report") else {}
        self.target = sla_pct(rp.get("target", ""), "[report] target") or 99.9
        self.group_sla = {x.split(None, 1)[1].strip(): sla_pct(cp[x].get("sla", ""), f"[{x}] sla") for x in cp.sections() if x.lower().startswith("group ")}
        for s in self.all_services:
            s.sla = s.sla or self.group_sla.get(s.group) or self.target
        order = list(dict.fromkeys(s.group for s in self.all_services))         # 同一组的排在一起
        self.all_services.sort(key=lambda s: order.index(s.group))
        self.services.sort(key=lambda s: order.index(s.group))
        self.report_title = rp.get("title", "").strip() or "Service Availability Report"
        self.report_mail = truthy(rp.get("report_mail", "no"))
        self.report_to = [x.strip() for x in rp.get("report_to", "").split(",") if x.strip()] if self.report_mail else []
        self.report_period = rp.get("report_period", "month").strip().lower()
        if self.report_period not in ("month", "week"):
            raise ValueError("[report] report_period must be month or week")
        self.send_day = int(rp.get("send_day", "1"))
        self.send_weekday = int(rp.get("send_weekday", "1"))        # 1 = 星期一 … 7 = 星期日
        m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", rp.get("send_time", "08:00").strip())
        if not 1 <= self.send_day <= 28 or not 1 <= self.send_weekday <= 7 or not m:
            raise ValueError("[report] send_day must be 1-28, send_weekday 1-7, send_time HH:MM")
        self.send_time = (int(m.group(1)), int(m.group(2)))
        if not self.all_services:
            raise ValueError("no [service xxx] section")


def parse_when(v):
    v = (v or "").strip()
    if not v:
        return 0
    try:
        return time.mktime(time.strptime(v, "%Y-%m-%d %H:%M"))
    except (ValueError, OverflowError):
        raise ValueError("[general] count_from must be YYYY-MM-DD HH:MM") from None


def tls_context(cfg, verify=True):
    ctx = ssl.create_default_context()
    if cfg.tls_compat:
        ctx.set_ecdh_curve("prime256v1")
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx


def tls_why(e):
    """TLS 失败的真正原因，短关键字（不含主机名）：timeout / reset / closed / OpenSSL 的原因"""
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, ConnectionResetError):
        return "reset"
    if isinstance(e, (ssl.SSLEOFError, ssl.SSLZeroReturnError, BrokenPipeError, ConnectionAbortedError)):
        return "closed"
    return re.sub(r"[^a-z0-9]+", "-", (getattr(e, "reason", None) or type(e).__name__).lower())[:60]


def control_ok(cfg):
    """公网对照网站有一个能完成 TLS 就算监控机的网络是好的。没有设定对照 = None（不判断）"""
    for h in cfg.controls:
        try:
            with socket.create_connection((h, 443), timeout=cfg.timeout) as raw:
                raw.settimeout(cfg.timeout)
                with tls_context(cfg).wrap_socket(raw, server_hostname=h):
                    return True
        except OSError:
            continue
    return False if cfg.controls else None


def _ms(t0):
    return int((time.monotonic() - t0) * 1000)


def probe_once(cfg, s, page=None):
    """page = 传一个 dict 进来就读完整页，并填上 title / location（网页上的 Test 用）。
    一次完整访问。返回 dict：st=up/slow/down，以及各阶段耗时和错误原因（err 是固定关键字，方便统计）"""
    r = {"svc": s.key}
    t0 = time.monotonic()
    try:
        infos = socket.getaddrinfo(s.host, s.port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return dict(r, st="down", err="dns", ms=_ms(t0))
    r["dns_ms"] = _ms(t0)
    sock = None
    try:
        fam, _, _, _, addr = next((i for i in infos if i[0] == socket.AF_INET), infos[0])     # 有 IPv4 就用 IPv4（VM 不一定有 IPv6）
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.settimeout(cfg.timeout)
        try:
            sock.connect(addr)
        except socket.timeout:
            return dict(r, st="down", err="connect-timeout", ms=_ms(t0))
        except ConnectionRefusedError:
            return dict(r, st="down", err="connect-refused", ms=_ms(t0))
        except OSError:         # No route to host / 被防火墙明确拒绝
            return dict(r, st="down", err="no-route", ms=_ms(t0))
        r["tcp_ms"] = _ms(t0)
        if s.scheme == "https":
            ctx = tls_context(cfg, s.verify)
            try:
                sock = ctx.wrap_socket(sock, server_hostname=s.host)
            except ssl.SSLCertVerificationError:
                return dict(r, st="down", err="cert-invalid", ms=_ms(t0))
            except (ssl.SSLError, OSError) as e:
                return dict(r, st="down", err="tls", why=tls_why(e), ms=_ms(t0))
            r["tls_ms"] = _ms(t0)
            try:
                na = sock.getpeercert().get("notAfter")
                if na:
                    r["cert_days"] = int((ssl.cert_time_to_seconds(na) - time.time()) // 86400)
            except (ValueError, AttributeError):
                pass
        req = (f"GET {s.path} HTTP/1.1\r\nHost: {s.host}\r\nUser-Agent: {UA}\r\n"
               f"Accept: text/html\r\nConnection: close\r\n\r\n").encode()
        sock.sendall(req)
        buf, first = b"", None
        while len(buf) < 512 * 1024:
            if _ms(t0) > cfg.timeout * 3000:        # 对方一点一点吐数据时不能拖过整轮时限
                return dict(r, st="down", err="no-response", ms=_ms(t0))
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if not buf:
                    return dict(r, st="down", err="no-response", ms=_ms(t0))
                break
            if not chunk:
                break
            if first is None:
                first = _ms(t0)
            buf += chunk
            if not s.expect and page is None and b"\r\n\r\n" in buf:
                break        # 不查关键字时，拿到响应头就够了
        r["ttfb_ms"] = first
        m = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", buf)
        if not m:
            return dict(r, st="down", err="bad-response", ms=_ms(t0))
        code = int(m.group(1))
        r["code"] = code
        r["ms"] = _ms(t0)
        if page is not None:
            head, _, body = buf.partition(b"\r\n\r\n")
            for k, rx, src in (("location", rb"(?im)^location:[ \t]*([^\r\n]+)", head), ("title", rb"(?is)<title[^>]*>(.*?)</title>", body)):
                m = re.search(rx, src)
                if m:
                    page[k] = " ".join(html.unescape(m.group(1).decode("utf-8", "replace")).split())[:200]
        if code not in s.ok:
            return dict(r, st="down", err=f"http-{code}")
        if s.expect and s.expect.lower().encode() not in buf.lower():
            return dict(r, st="down", err="content")
        r["st"] = "slow" if r["ms"] > cfg.slow_ms else "up"
        return r
    except OSError:
        return dict(r, st="down", err="network", ms=_ms(t0))
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe(cfg, s):
    r = probe_once(cfg, s)
    if r["st"] == "down" and cfg.retry_delay >= 0:
        time.sleep(cfg.retry_delay)
        r2 = probe_once(cfg, s)
        r2["retried"] = 1
        if r2["st"] != "down":
            r2["first_err"] = r.get("err")   # 第一次失败、重试成功：算 up，但留个痕迹
        r = r2
    r["t"] = int(time.time())
    return r


def append(cfg, recs):
    os.makedirs(cfg.history_dir, mode=0o750, exist_ok=True)
    path = os.path.join(cfg.history_dir, time.strftime("%Y-%m") + ".jsonl")
    with open(path, "a", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    cutoff = datetime.date.today() - datetime.timedelta(days=cfg.retention_days)
    for fn in os.listdir(cfg.history_dir):
        m = re.fullmatch(r"(\d{4})-(\d{2})\.jsonl", fn)
        if m and datetime.date(int(m.group(1)), int(m.group(2)), 28) < cutoff:
            os.remove(os.path.join(cfg.history_dir, fn))


# --------------------------------------------------------------------------- 状态 / 告警 / 快照
CAUSE = {"dns": "Address lookup failed (DNS)", "connect-timeout": "No response (connection timed out)",
         "no-route": "No network route to the server (rejected on the path)",
         "connect-refused": "Connection refused", "tls": "Secure connection (TLS) failed",
         "cert-invalid": "Certificate not accepted (expired or wrong name)", "no-response": "Page did not load (no response)",
         "bad-response": "Page did not load (bad response)", "network": "Network error during the request",
         "content": "Page answered but was not the expected login page"}

# 每种原因一句“先做什么”
ACTION = {"dns": "Check the DNS record for this name from outside (dig @8.8.8.8); then the authoritative DNS servers.",
          "connect-timeout": "Check the network path / ACL from the monitor host first; then whether the server and web service are up.",
          "no-route": "A firewall / router on the path rejected the connection: check the ACL from the monitor host first.",
          "connect-refused": "Server answers but nothing listens on the port: check the web service (IIS / app service) on the server.",
          "tls": "Check the SSL binding and certificate on the web server.",
          "cert-invalid": "Check the certificate on the server (expiry, name); on Windows also check the clock (Secure Time Seeding off).",
          "no-response": "Connection opened but page did not load: check server load and the web service / app pool.",
          "bad-response": "Connection opened but page did not load: check server load and the web service / app pool.",
          "network": "Check the network path from the monitor host; then the server.",
          "content": "Page answered with something else: check for a maintenance page, redirect or wrong site binding.",
          "5xx": "Web application error: check the app pool / application service and its event log, restart if needed.",
          "4xx": "Page moved or access denied: check the URL and any IP restriction on the site."}


def cause(err):
    if err and err.startswith("http-"):
        return f"Server returned HTTP {err[5:]}"
    return CAUSE.get(err or "", "Unavailable")


def action(err):
    if err and err.startswith("http-"):
        return ACTION["5xx" if err[5:].startswith("5") else "4xx"]
    return ACTION.get(err or "", "Open the page in a browser from the office network and check the server.")


def load_state(cfg):
    try:
        with open(os.path.join(cfg.history_dir, "state.json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(cfg, st):
    os.makedirs(cfg.history_dir, mode=0o750, exist_ok=True)
    path = os.path.join(cfg.history_dir, "state.json")
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(st, f, separators=(",", ":"))
    os.replace(path + ".tmp", path)


def update_state(cfg, st, recs, muted=()):
    """muted = 正在计划维护的服务：照常记录和计数，但不发 down 告警；维护结束还没恢复，下一轮就发。
    返回 (新 down 的列表, 恢复的列表)。只改 st，不发邮件；发信成功后由 do_alerts 落定"""
    svcs = st.setdefault("svc", {})
    down, up = [], []
    for r in recs:
        x = svcs.setdefault(r["svc"], {"fails": 0})
        last = x["last"] = (x.get("last", "") + ("1" if r["st"] == "down" else "0"))[-10:]       # 最近 10 次。一次好一次坏的，坏了 4 次也要报
        if r["st"] == "down":
            if "1" not in last[:-1]:
                x["first"] = r["t"]
            if x.get("fails", 0) == 0:
                x["since"] = r["t"]
            x["fails"] = x.get("fails", 0) + 1
            x["err"] = r.get("err")
            x.pop("up_at", None)
            if last.count("1") >= 4 and x["fails"] < cfg.fail_runs and not x.get("alerted"):
                x["part"], x["since"] = True, x.get("first", x["since"])
            if (x["fails"] >= cfg.fail_runs or x.get("part")) and not x.get("alerted") and r["svc"] not in muted:
                down.append(r["svc"])
        else:
            if x.get("alerted"):
                x["fails"] = 0
                if x.get("part") and last.count("1") > 1:       # 还没稳定，不说“恢复”
                    x["last_ok"] = r["t"]
                    continue
                x.setdefault("up_at", r["t"])
                up.append(r["svc"])
            else:
                svcs[r["svc"]] = {"fails": 0, "last": last, **({"part": True} if x.get("part") and last.count("1") > 1 else {}), **({"first": x["first"]} if "1" in last and "first" in x else {})}
            svcs[r["svc"]]["last_ok"] = r["t"]
    return down, up


def _fmt(ts, f="%d %b %Y, %H:%M"):
    return time.strftime(f, time.localtime(ts)) if ts else "–"


def _dur(sec):
    m = max(1, round(sec / 60))
    return f"{m} min" if m < 60 else (f"{m // 60} h {m % 60} min" if m % 60 else f"{m // 60} h")


def alert_rows(cfg, st, keys):
    by = {s.key: s for s in cfg.services}
    out = []
    for k in keys:
        x = st["svc"][k]
        s = by.get(k)
        name = s.name if s else k
        out.append({"name": name, "url": s.url if s else "", "since": x.get("since", 0), "err": x.get("err"),
                    "up_at": x.get("up_at", 0), "last_ok": x.get("last_ok", 0),
                    "impact": (s.impact if s and s.impact else f"Users cannot open the {name} login page.")})
    return out


def every(cfg):
    return "minute" if cfg.interval == 1 else f"{cfg.interval} minutes"


def load_banner(cfg):
    """(cid, 图片字节, [类型, 子类型])；没有 / 太大 / 读不了 = (None, b"", None)"""
    try:
        mt = mimetypes.guess_type(cfg.banner)[0] if cfg.banner else None
        if mt in ("image/png", "image/jpeg") and os.path.getsize(cfg.banner) < 300 * 1024:
            with open(cfg.banner, "rb") as f:
                return email.utils.make_msgid(domain="blmon")[1:-1], f.read(), mt.split("/")
    except OSError:
        pass
    return None, b"", None


def banner_uri(cfg):
    cid, raw, mt = load_banner(cfg)
    return f"data:{'/'.join(mt)};base64,{base64.b64encode(raw).decode()}" if cid else ""


def build_mail(cfg, kind, rows, test=False):
    """kind = down / resolved；rows = alert_rows() 的结果"""
    n = len(rows)
    sev = "CRITICAL" if n >= 2 else "WARNING"
    if kind == "down":
        subj = (f"[NEW ALERT] [{sev}] {rows[0]['name']} login page down" if n == 1 else
                f"[NEW ALERT] [{sev}] {n} login pages down at the same time") + " | NOC uptime"
        head = f"{rows[0]['name']} is down" if n == 1 else f"{n} login pages are down"
        colour, label = ("#B91C1C", "CRITICAL ALERT") if sev == "CRITICAL" else ("#B45309", "WARNING")
    else:
        subj = (f"[RESOLVED] {rows[0]['name']} login page back up after {_dur(rows[0]['up_at'] - rows[0]['since'])}" if n == 1 else
                f"[RESOLVED] {n} login pages back up") + " | NOC uptime"
        head, colour, label = (f"{rows[0]['name']} is back up" if n == 1 else f"{n} login pages are back up"), "#15803D", "RESOLVED"
    if test:
        subj = "[TEST] " + subj
    note = ""
    if kind == "down" and n >= 2:
        note = ("Several pages failed at the same time. This is more likely the network / ACL path or the monitor host "
                "than every service at once. Check the path from the monitor host first.")
    td = 'style="padding:4px 0;font-size:15px;color:#0F172A;vertical-align:top"'
    tl = 'style="padding:4px 12px 4px 0;font-size:13px;color:#64748B;vertical-align:top;white-space:nowrap;width:110px"'
    txt, cards = [head, ""], []
    for r in rows:
        if kind == "down":
            lines = [("Down since", f"{_fmt(r['since'])} {cfg.tz}"), ("Reason", cause(r["err"])),
                     ("Last OK", f"{_fmt(r['last_ok'])} {cfg.tz}" if r["last_ok"] else "no successful check recorded yet"),
                     ("Impact", r["impact"]), ("First action", action(r["err"])), ("URL", r["url"])]
        else:
            lines = [("Down since", f"{_fmt(r['since'])} {cfg.tz}"), ("Back up", f"{_fmt(r['up_at'])} {cfg.tz}"),
                     ("Total down", _dur(r["up_at"] - r["since"])), ("Reason was", cause(r["err"])), ("URL", r["url"])]
        txt.append(r["name"])
        txt += [f"  {a}: {b}" for a, b in lines]
        txt.append("")
        body = "".join(f"<tr><td {tl}>{esc(a)}</td><td {td}>{'<b>' + esc(b) + '</b>' if a in ('Total down', 'Down since') else esc(b)}</td></tr>"
                       for a, b in lines)
        cards.append(f'<tr><td style="padding:14px 20px 4px"><div style="font-size:17px;font-weight:bold;color:#0F294A;padding-bottom:6px;'
                     f'border-bottom:2px solid #0F294A">{esc(r["name"])}</div>'
                     f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:6px">{body}</table></td></tr>')
    if note:
        txt += [note, ""]
    rule = (f"Checked every {every(cfg)}; each check retries once after a few seconds. Alert after {cfg.fail_runs} failed checks in a row. "
            f"One service = WARNING, several at once = CRITICAL. Times in {cfg.tz}.")
    txt.append(rule)
    banner_cid, banner_raw, banner_mt = load_banner(cfg)
    sub = ("Down since = time of the first failed check." if kind == "down"
           else "Total down = from the first failed check until the page answered again.")
    html = f"""<!DOCTYPE html><html><body style="margin:0;padding:0;background:#F1F5F9">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F1F5F9"><tr><td align="center" style="padding:20px 10px">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;background:#FFFFFF;border:1px solid #E2E8F0;font-family:Arial,Helvetica,sans-serif">
{f'<tr><td><img src="cid:{banner_cid}" width="600" alt="" style="display:block;width:100%;max-width:600px;height:auto;border:0"></td></tr>' if banner_cid else ''}
<tr><td style="background:#0F294A;padding:14px 20px;color:#FFFFFF;font-size:13px;letter-spacing:.06em">NOC UPTIME <span style="float:right;color:{'#FCA5A5' if label == 'CRITICAL ALERT' else ('#FCD34D' if label == 'WARNING' else '#86EFAC')};font-weight:bold">{label}</span></td></tr>
<tr><td style="padding:22px 20px 6px;border-left:4px solid {colour}"><div style="font-size:21px;font-weight:bold;color:#0F294A">{esc(head)}</div>
<div style="font-size:14px;color:#475569;padding-top:6px">{esc(sub)}</div></td></tr>
{f'<tr><td style="padding:12px 20px 0"><div style="background:#FFF7E6;border:1px solid #F3D49B;color:#7A4B00;padding:10px 12px;font-size:14px">{esc(note)}</div></td></tr>' if note else ''}
{''.join(cards)}
<tr><td style="padding:16px 20px 20px;font-size:13px;color:#64748B">{esc(rule)}</td></tr>
</table></td></tr></table></body></html>"""
    m = EmailMessage()
    m["Subject"], m["From"], m["Date"] = subj, cfg.mail_from, email.utils.formatdate(localtime=True)
    m["Message-ID"] = email.utils.make_msgid(domain=email.utils.parseaddr(cfg.mail_from)[1].rpartition("@")[2] or "blmon")
    if kind == "down" and sev == "CRITICAL" and not test:
        m["X-Priority"], m["Importance"] = "1", "High"
    m.set_content("\n".join(txt))
    m.add_alternative(html, subtype="html")
    if banner_cid:
        m.get_payload()[1].add_related(banner_raw, maintype=banner_mt[0], subtype=banner_mt[1], cid=f"<{banner_cid}>")
    m.policy = m.policy.clone(max_line_length=300)      # 标题不折行（Python 默认 78 字折行，第一行会是空的）
    return m


def mail_setup(cfg):
    """via = blmon 时从 blmon.ini 取发信参数，并把 to / test_recipient 里的 “blmon” 换成真实地址。只在真的要发信时调用"""
    if cfg.via != "blmon":
        return None
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import blmon
    try:
        core = blmon.Config(cfg.blmon_ini)
    except SystemExit as e:         # blmon 配置有错时会直接退出；这里不能让它带走探测
        raise ValueError(f"blmon.ini: {e}")
    sec = dict(core.notifiers).get("email")
    if sec is None:
        raise ValueError("[notify.email] in blmon.ini is not enabled")
    cfg.mail_from = sec["from"]
    to = [x.strip() for x in sec["to"].split(",") if x.strip()]
    cfg.mail_to = list({y.lower(): y for x in cfg.mail_to for y in (to if x == "blmon" else [x])}.values())
    cfg.test_to = [y for x in cfg.test_to for y in (core.test_recipient if x == "blmon" else [x])]
    return lambda: blmon.smtp_open(sec)


MAIL_ERRORS = (OSError, smtplib.SMTPException, ValueError, KeyError, ImportError, configparser.Error)


def send(cfg, msg, to, opener=None):
    msg["To"] = ", ".join(to)
    if opener:
        s = opener()
        try:
            s.send_message(msg)
        finally:
            try:
                s.quit()
            except (OSError, smtplib.SMTPException):
                pass        # 信已交出去，QUIT 出错不算失败（否则会重发）
        return
    with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=20) as s:
        s.send_message(msg)


def do_alerts(cfg, st, down, up, dry):
    """发信成功才落定状态；失败则下一轮重试。返回 False = 有邮件没发出去（心跳就不 ping）"""
    if not cfg.mail_to and not dry:     # 告警关着：不标记 “已告警”。以后打开时还在 down 的，下一轮就会发
        for k in up:
            st["svc"][k] = {"fails": 0, "last_ok": st["svc"][k].get("up_at")}
        return True
    ok_all = True
    for kind, keys in (("down", down), ("resolved", up)):
        if not keys:
            continue
        if dry:
            print(f"WOULD-SEND {kind.upper()} {'CRITICAL' if len(keys) >= 2 else 'WARNING' if kind == 'down' else ''} {','.join(keys)}".replace("  ", " "))
            continue
        ok = True
        try:
            opener = mail_setup(cfg)        # 先取发件人，build_mail 要用
            send(cfg, build_mail(cfg, kind, alert_rows(cfg, st, keys)), cfg.mail_to, opener)
        except MAIL_ERRORS as e:
            print(f"MAIL-ERROR {type(e).__name__}", file=sys.stderr)
            ok = ok_all = False
        if ok:
            for k in keys:
                if kind == "down":
                    st["svc"][k]["alerted"] = True
                else:
                    st["svc"][k] = {"fails": 0, "last_ok": st["svc"][k].get("up_at")}
    return ok_all


def heartbeat(cfg):
    """外部 dead-man's switch：每轮正常跑完（且邮件都发出去）才 GET 一次 ping_url。
    没 ping 到时由外部服务（例如 healthchecks.io）报警。URL 里不放任何内部信息；空 = 不用。"""
    if not cfg.ping_url:
        return
    import urllib.request
    try:
        req = urllib.request.Request(cfg.ping_url, method="GET", headers={"User-Agent": "blmon-uptime"})
        urllib.request.urlopen(req, timeout=5).close()
    except Exception as e:  # noqa  心跳失败不影响监控本身
        print(f"HEARTBEAT-ERROR {type(e).__name__}", file=sys.stderr)


def muted_now(cfg):
    """现在正在计划维护的服务。维护记录读不了就当没有维护（宁可多发告警）"""
    try:
        import uptime_sla as sla
        items = sla.maint_load(cfg.history_dir)
        return {s.key for s in cfg.services if sla.in_maint(items, s.key, time.time())}
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"MAINTENANCE-ERROR {type(e).__name__}", file=sys.stderr)
        return set()


def maybe_snapshot(cfg, st, now):
    lt = time.localtime(now)
    if lt.tm_hour not in cfg.snap_hours:
        return None
    slot = time.strftime("%Y-%m-%d %H", lt)
    if st.get("snap_last") == slot:
        return None
    import uptime_sla as sla
    data = sla.Data(cfg, now)
    snap = {"t": int(now), "kind": "snapshot", "slot": slot, "svc": {}}
    r3 = lambda v: None if v is None else round(v, 3)
    for s in cfg.services:
        d1, d7, d30 = (data.stat(s, {"a": now - n * 86400, "b": now}) for n in (1, 7, 30))
        incs = data.tl[s.key]["incs"]
        snap["svc"][s.key] = {"status": "down" if incs and incs[-1]["ongoing"] else ("up" if d1["up"] else "no data"),
                              "a24h": r3(d1["avail"]), "a7d": r3(d7["avail"]), "a30d": r3(d30["avail"]), "outages30d": len(d30["incs"])}
    st["snap_last"] = slot
    return snap


def net_test(cfg):
    """每个登录页试一次。只打印名字 / 端口 / 原因，不打印主机名和 IP（方便贴回来）"""
    svcs = cfg.services or cfg.all_services          # 暂停的不试
    with ThreadPoolExecutor(max_workers=len(svcs)) as ex:
        res = list(ex.map(lambda s: probe_once(cfg, s), svcs))
        old = copy.copy(cfg)
        old.tls_compat = True           # TLS 失败的再用旧式握手试一次，分清是网站还是路上的防火墙
        small = dict(ex.map(lambda s: (s.key, probe_once(old, s).get("err") not in ("tls", "connect-timeout")),
                            [s for s, r in zip(svcs, res) if r.get("err") == "tls" and not cfg.tls_compat]))
    n = {"OK": 0, "PAGE-ERROR": 0, "BLOCKED": 0}
    for s, r in zip(svcs, res):
        # tcp_ms 有值 = 端口通了，后面出错是网站 / 证书的问题，不是网络
        w = "OK" if r["st"] != "down" else ("PAGE-ERROR" if "tcp_ms" in r else "BLOCKED")
        n[w] += 1
        print(f"{w:<11}{s.key:<12}{s.port:<6}" + (f"HTTP {r['code']}  {r['ms']} ms" if w == "OK" else r["err"] + (f" {r['why']}" if r.get("why") else "")
                                                       + (f"  small-handshake={'OK' if small[s.key] else 'FAIL'}" if s.key in small else "")))
    c = control_ok(cfg)
    print(f"PUBLIC-SITES {'OK' if c else ('SKIP' if c is None else 'FAIL')}")
    print(f"NETTEST ok={n['OK']} page_error={n['PAGE-ERROR']} blocked={n['BLOCKED']} total={len(res)}")
    return 0


def local_only(s):
    """地址是不是指向监控机自己 / 本地链路（不替网页去开这些地址）"""
    try:
        ips = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in socket.getaddrinfo(s.host, s.port, type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return False            # 解析不了：交给 probe_once 报 dns
    ips |= {i.ipv4_mapped for i in ips if getattr(i, "ipv4_mapped", None)}
    return any(i.is_loopback or i.is_link_local or i.is_multicast or i.is_unspecified for i in ips)


def serve_tests(cfg):
    """网页服务只准连本机（systemd IPAddressDeny），所以由这里替它试开一次。
    <history_dir>/test/<id>.json 放请求 → <history_dir>/test-results/<id>.json 放结果。不写历史、不告警"""
    src, dst = (os.path.join(cfg.history_dir, d) for d in ("test", "test-results"))
    for d in (src, dst):
        os.makedirs(d, mode=0o750, exist_ok=True)
    for fn in os.listdir(dst):              # 没人取走的旧结果
        p = os.path.join(dst, fn)
        if time.time() - os.path.getmtime(p) > 600:
            os.remove(p)
    cfg.timeout = min(cfg.timeout, 10)

    def one(fn):
        p = os.path.join(src, fn)
        try:
            with open(p, encoding="utf-8") as f:
                q = json.load(f)
        except (OSError, ValueError):
            q = None
        os.remove(p)                        # 先删掉请求：出什么错都不会反复触发
        if q is None or not re.fullmatch(r"[0-9a-f]{12}\.json", fn):
            return
        page = {}
        try:
            s = Svc("test", {k: str(q[k]) for k in ("url", "expect", "ok_codes", "verify_tls")})
            r = {"st": "down", "err": "local-address"} if local_only(s) else probe_once(cfg, s, page)
        except (ValueError, KeyError, TypeError):
            r = {"st": "down", "err": "bad-request"}
        with open(os.path.join(dst, fn + ".tmp"), "w", encoding="utf-8") as f:
            json.dump(dict(r, **page), f)
        os.replace(os.path.join(dst, fn + ".tmp"), os.path.join(dst, fn))
    names = os.listdir(src)
    with ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(one, names))
    print(f"TESTS-DONE {len(names)}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Login page uptime probe (history + down/resolved alerts)")
    ap.add_argument("-c", "--config", default=DEFAULT_INI)
    ap.add_argument("--dry-run", action="store_true", help="probe but do not write history; print details")
    ap.add_argument("--now", action="store_true", help="run a check now even if the interval has not passed")
    ap.add_argument("--net-test", action="store_true", help="open every login page once and print reachable / blocked; writes nothing")
    ap.add_argument("--serve-tests", action="store_true", help="run the page tests requested in the Web UI")
    ap.add_argument("--check-config", action="store_true", help="validate config only")
    ap.add_argument("--test-mail", action="store_true", help="send sample DOWN + RESOLVED mails to [notify] test_recipient only")
    a = ap.parse_args()
    try:
        cfg = Cfg(a.config)
    except (ValueError, KeyError, configparser.Error) as e:
        print(f"CONFIG-ERROR {e}")
        return 1
    if a.check_config:
        print(f"CONFIG-OK services={len(cfg.services)} paused={len(cfg.all_services) - len(cfg.services)} enabled={'yes' if cfg.enabled else 'no'} "
              f"alerts={'on' if cfg.mail_to else 'off'} mail={cfg.via} interval={cfg.interval}m heartbeat={'on' if cfg.ping_url else 'off'} "
              f"snapshot={','.join(str(h) for h in cfg.snap_hours)}")
        return 0
    if a.serve_tests:
        return serve_tests(cfg)
    if a.net_test:
        return net_test(cfg)
    if a.test_mail:       # 不受总开关影响：不探测、不写状态，只发给测试收件人
        if not cfg.test_to:
            print("TEST-MAIL-ERROR [notify] test_recipient is empty")
            return 1
        s0, now = cfg.all_services[0], time.time()
        try:
            opener = mail_setup(cfg)
            if not cfg.test_to:
                print("TEST-MAIL-ERROR [notify.email] test_recipient in blmon.ini is empty")
                return 1
            row = {"name": s0.name, "url": s0.url, "since": now - 600, "err": "connect-timeout", "up_at": now,
                   "last_ok": now - 900, "impact": s0.impact or f"Users cannot open the {s0.name} login page."}
            send(cfg, build_mail(cfg, "down", [row], test=True), cfg.test_to, opener)
            send(cfg, build_mail(cfg, "resolved", [dict(row, since=now - 1500)], test=True), cfg.test_to, opener)
        except MAIL_ERRORS as e:
            print(f"TEST-MAIL-ERROR {type(e).__name__}")
            return 1
        print("TEST-MAIL-OK sent=2")
        return 0
    if not cfg.enabled:
        print("UPTIME-DISABLED set [general] enabled = yes after approval")
        return 0
    if not cfg.services:
        print("UPTIME-OK services=0 (all paused)")
        return 0
    st = load_state(cfg)
    now = time.time()
    # timer 每分钟来一次；留 20 秒余量，避免因为启动快慢差几秒而整整晚一分钟
    if not a.now and not a.dry_run and 0 <= now - st.get("run", 0) < cfg.interval * 60 - 20:
        return 0
    st["run"] = now
    # 多个服务并行探测（每个服务内部仍是：访问 → 失败隔几秒重试一次）
    with ThreadPoolExecutor(max_workers=min(cfg.workers, len(cfg.services))) as ex:
        recs = list(ex.map(lambda s: probe(cfg, s), cfg.services))
    keys = {s.key for s in cfg.services}
    st["svc"] = {k: x for k, x in st.get("svc", {}).items() if k in keys}       # 暂停 / 删掉的服务不留旧状态
    urls = {s.key: s.url for s in cfg.all_services}         # 包括暂停的：恢复后不能忘记它以前打开过
    if "reached" not in st:             # 从旧版升级：以前成功过的就算打开过
        st["reached"] = {k: urls[k] for k, x in st.get("svc", {}).items() if x.get("last_ok") and k in urls}
    reached = st["reached"] = {k: u for k, u in st["reached"].items() if urls.get(k) == u}      # 换了网址要重新打开过一次才算
    reached.update({r["svc"]: urls[r["svc"]] for r in recs if r["st"] != "down"})
    # 全部失败、公网网站也打不开 = 监控机自己断网：这一轮不记录、不改告警状态（断档会显示成没有数据）
    if all(r["st"] == "down" for r in recs) and control_ok(cfg) is False:
        st["monitor_net"] = st.get("monitor_net") or int(now)
        if not a.dry_run:
            save_state(cfg, st)
        print(f"MONITOR-NETWORK public sites do not open either; {len(recs)} pages not counted")
        return 0
    st.pop("monitor_net", None)
    # 从这台机器还没打开过的登录页：多半是网络还没放行，不算故障、不告警，另外列出来
    before, fresh = st.get("unreached", {}), [r for r in recs if r["svc"] not in reached]
    st["unreached"] = {r["svc"]: {"since": before.get(r["svc"], {}).get("since", r["t"]), "t": r["t"], "err": r.get("err"), "why": r.get("why", "")} for r in fresh}
    recs = [r for r in recs if r["svc"] in reached]
    down_new, up_new = update_state(cfg, st, recs, muted_now(cfg))
    if a.dry_run:
        for r in recs:
            print(json.dumps(r, separators=(",", ":")))
        do_alerts(cfg, st, down_new, up_new, dry=True)
    else:
        append(cfg, recs)
        mail_ok = do_alerts(cfg, st, down_new, up_new, dry=False)
        try:
            snap = maybe_snapshot(cfg, st, time.time())
        except (OSError, ValueError, KeyError, TypeError) as e:     # 快照失败不能影响告警状态的保存
            print(f"SNAPSHOT-ERROR {type(e).__name__}", file=sys.stderr)
            snap = None
        if snap:
            append(cfg, [snap])
        save_state(cfg, st)
        if mail_ok:
            heartbeat(cfg)
    down = [r["svc"] for r in recs if r["st"] == "down"]
    print((("UPTIME-DOWN " + ",".join(down)) if down else f"UPTIME-OK services={len(recs)}")
          + (f" not_reachable_yet={len(fresh)}" if fresh else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
