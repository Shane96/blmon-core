#!/usr/bin/env python3
"""
webui.py - blmon 的内网 Web 管理界面（第二期功能）

v4.3：/health /email /incidents /metrics 在 blpages.py；/uptime 在本文件
v4.2.7 页面：/ 监控对象（搜索 / 筛选 / 14 天趋势 / flapping / 自动刷新）、/target 单个 IP 或域名的详情
（30 天时间线、当前列入、立即重查、静音 / 确认）、/domains 域名、/health 自监控和运行记录、/dashboard 大屏。

让不熟命令行的同事在网页上查看 / 增加 / 删除监控对象。背后读写的就是
targets.conf，和 `blmon --add / --remove` 用同一套函数、同一把文件锁，格式完全兼容。

安全设计（只在内网/本机使用）
  * 只监听 127.0.0.1（默认）；bind 只允许回环或内网 (RFC1918) 地址，
    写 0.0.0.0 / :: / 公网 IP 会直接拒绝启动，没有“强制开启”的开关
  * 登录：用户名 + 密码，密码只存 PBKDF2-SHA256 哈希（webui.py --hash-password 生成）
  * 连续输错 5 次锁定 15 分钟；会话 30 分钟无操作过期；Cookie HttpOnly + SameSite=Strict
  * 所有修改都是 POST + CSRF token；校验 Host 头（防 DNS rebinding）；只有带一次性 nonce 的内联 JS 能运行，
    不引用任何外部资源；关掉 JS 时页面照样能看、能操作（只是没有搜索和自动刷新）
  * 每次修改前把旧 targets.conf 存一份到 history_dir；审计日志写入 blmon 日志
  * 只用 Python 标准库（另外复用 blmon.py，需和 blmon 同一个 Python + dnspython）

用法
  webui.py --hash-password                 生成密码哈希，贴到 blmon.ini 的 [webui.users]
  webui.py -c /etc/blmon/blmon.ini --check 只检查配置，不启动
  webui.py -c /etc/blmon/blmon.ini         启动（一般由 systemd 启动，见 README）
"""

import argparse
import base64
import configparser
import datetime
import fcntl
import getpass
import contextlib
import hashlib
import hmac
import html
import http.cookies
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import shlex
import socket
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blmon  # noqa: E402  同目录的 blmon.py
import blnoc  # noqa: E402
import bltheme  # noqa: E402  统一外观
import blpages  # noqa: E402  v4.3 的 Health / Email / Incidents 页
import blask
import blcase
import blchg
import bltotp
import blfix
import blflow
import blguard
import blinside
import blreport
import blroot
import bllab
import blservice
import blsla

try:
    import bllogin
except Exception:       # 新登录页读不到，就用简单的那一页，登录不能受影响
    bllogin = None
import blsettings  # noqa: E402  v4.3 的设置页

blpages.ui = sys.modules[__name__]
blinside.ui = blask.ui = blcase.ui = blchg.ui = bltotp.ui = bllab.ui = blguard.ui = blsla.ui = blservice.ui = sys.modules[__name__]

log = logging.getLogger("blmon.webui")

PBKDF2_ITER = 260000
MAX_BODY = 64 * 1024        # 设置页的整张表单会比较大
FAIL_LIMIT, FAIL_WINDOW, LOCK_SECONDS = 5, 15 * 60, 15 * 60
USER_FAIL_LIMIT = 10             # 同一个账号（不管从哪里来）15 分钟内错这么多次也锁
NAME_RE = re.compile(r"[\w .()\-]{1,64}")
HOST_RE = re.compile(r"(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")
CHECK_TXT = {"dnsbl": "Blacklist", "ptr": "PTR", "smtp": "SMTP 25", "dns": "DNS 53", "cert": "TLS cert",
             "handshake": "Mail handshake", "tls": "TLS quality", "relay": "Open relay"}


# =========================================================================== 密码
def hash_password(pw, iterations=PBKDF2_ITER):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(pw, stored):
    try:
        algo, it, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(dk.hex(), digest)
    except Exception:  # noqa
        return False


_DUMMY_HASH = hash_password(secrets.token_hex(8))  # 用户名不存在时也算一次，避免按耗时猜用户名


# =========================================================================== 配置
def check_bind(addr):
    """只允许回环或内网地址；返回错误说明，None = 可以"""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return f"bind = {addr!r} is not an IP address (hostnames are not allowed)"
    if ip.is_unspecified:
        return f"bind = {addr} would listen on every interface including public ones; not allowed. Use 127.0.0.1 + SSH tunnel"
    if ip.is_loopback:
        return None
    if ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in
                               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        return None
    return f"bind = {addr} is not a loopback/private (RFC1918) address; public listening is not allowed"


class WebConfig:
    def __init__(self, path):
        self.path = path
        self.core = blmon.Config(path)  # 复用 blmon 的配置（targets_file / state_file / 解析器 …）
        cp = configparser.ConfigParser(interpolation=None, allow_no_value=True,
                                       inline_comment_prefixes=(";", "#"))
        cp.optionxform = str
        cp.read(path, encoding="utf-8")
        w = cp["webui"] if cp.has_section("webui") else {}
        self.bind = (w.get("bind", "127.0.0.1") or "127.0.0.1").strip()
        self.port = int(w.get("port", "8765") or 8765)
        self.session_minutes = int(w.get("session_minutes", "30") or 30)
        self.viewers = {u for u in re.split(r"[,\s]+", w.get("read_only", "") or "") if u}       # 只能看、不能改的账号
        self.nocs = {u for u in re.split(r"[,\s]+", w.get("noc_users", "") or "") if u}            # 只看简单版监控页的账号（NOC）
        self.viewers -= self.nocs
        self.login_simple = w.get("login_page", "").strip().lower() == "simple"
        self.cookie_secure = blmon.truthy(w.get("cookie_secure", "no"))
        self.trust_proxy = blmon.truthy(w.get("trust_proxy", "no"))
        hosts = (w.get("allowed_hosts", "") or "").replace(",", " ").split()
        self.allowed_hosts = {h.lower() for h in hosts} | {"127.0.0.1", "localhost", self.bind.lower()}
        self.min_prefix = int(w.get("min_prefix", "24") or 24)
        self.history_dir = (w.get("history_dir", "") or "/var/lib/blmon/targets-history").strip()
        self.history_keep = int(w.get("history_keep", "50") or 50)
        # 网页上能勾的检查项；默认只给当前运行模式（黑名单 + PTR + DNS），避免同事误开会触发 IDS 的检查
        self.checks = [c for c in blmon.ALL_CHECKS
                       if c in [x.strip().lower() for x in (w.get("checks", "") or "dnsbl,ptr,dns").split(",")]] or ["dnsbl"]
        # v4.2.7 flapping：同一项检查在 flap_hours 小时内状态翻转 >= flap_changes 次（只在网页上标出，不改变告警）
        self.flap_hours = min(168.0, max(1.0, float(w.get("flap_hours", "") or 24)))
        self.flap_changes = max(2, int(w.get("flap_changes", "") or 4))
        self.metrics_allow = [ipaddress.ip_network(x, strict=False) for x in (w.get("metrics_allow", "") or "").replace(",", " ").split()]
        self.screen_max = min(90.0, max(0.5, float(w.get("screen_days", "") or 30))) * 86400      # 大屏幕（NOC 账号，只能看）
        self.session_max = max(1.0, float(w.get("session_max_hours", "") or 12)) * 3600
        self.recheck_cooldown = max(10, int(w.get("recheck_cooldown", "") or 30))
        self.users = {}
        if cp.has_section("webui.users"):
            for u, h in cp["webui.users"].items():
                if u.strip() and (h or "").strip():
                    self.users[u.strip()] = h.strip()

    def find_user(self, name):
        """登录名不分大小写（手机会自动把第一个字母变大写）；两个账号只差大小写时要照原样输入"""
        name = (name or "").strip()
        same = [u for u in self.users if u.lower() == name.lower()]
        return name if name in self.users else same[0] if len(same) == 1 else name.lower()

    def problems(self):
        p = []
        err = check_bind(self.bind)
        if err:
            p.append(err)
        if self.users and not set(self.users) - self.viewers - self.nocs:
            p.append("no account can change settings: [webui] read_only and noc_users list every user")
        if not self.users:
            p.append("[webui.users] has no users. Run webui.py --hash-password and paste the hash")
        for u, h in self.users.items():
            if not h.startswith("pbkdf2_sha256$"):
                p.append(f"[webui.users] {u} is not a pbkdf2_sha256 hash (plain-text passwords are not allowed)")
        if not 16 <= self.min_prefix <= 32:
            p.append("min_prefix must be between 16 and 32")
        if not os.path.exists(self.core.targets_file):
            p.append(f"targets file not found: {self.core.targets_file}")
        return p


# =========================================================================== 会话 / 限速
def csrf_of(sid):
    """从登录记号算出来（只有本人和这里知道）：服务重启后大屏幕接回去，页面上原来的按钮还能用"""
    return hashlib.sha256(b"csrf:" + sid.encode()).hexdigest()


SCREEN_GAP = 3 * 86400       # 大屏幕断线、VM 关机这么久以内，回来还是登录着


class Screens:
    """开着大屏幕的登录，写在 <state>/screens.json（0600）：VM 或服务重启后自己接回去，不用有人去按登录。
    只给 NOC 账号（只能看）。存的是记号的 hash，拿到这个文件也登录不了；密码换了、按了 Sign out、过期了都作废"""
    LOCK = threading.Lock()

    @staticmethod
    def path(cfg):
        return blmon._side_path(cfg.core, "screens.json")

    @staticmethod
    def key(sid):
        return hashlib.sha256(b"sid:" + sid.encode()).hexdigest()

    @classmethod
    def read(cls, cfg):
        try:
            with open(cls.path(cfg), encoding="utf-8") as f:
                d = json.load(f)
            return {k: v for k, v in d.items() if isinstance(v, dict) and isinstance(v.get("user"), str) and all(isinstance(v.get(x), (int, float)) for x in ("born", "exp", "max")) and isinstance(v.get("pw"), str)}
        except (OSError, ValueError, AttributeError):
            return {}

    @classmethod
    def write(cls, cfg, d):
        p = cls.path(cfg)
        try:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(p + ".tmp")
            with open(os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
                json.dump(d, f)
            os.replace(p + ".tmp", p)
        except OSError as e:                     # 存不到：现在照样看得到，只是重启后要再登录
            log.warning("webui: screens.json cannot be saved: %s", type(e).__name__)

    @classmethod
    def keep(cls, cfg, sid, sess):
        """大屏幕每次更新都会来。一小时写一次就够"""
        now = time.time()
        sess["exp"] = min(now + SCREEN_GAP, sess["born"] + sess["max"])
        if now - sess.get("kept", 0) < 3600:
            return
        sess["kept"] = now
        with cls.LOCK:
            d = {k: v for k, v in cls.read(cfg).items() if v["exp"] > now}
            d[cls.key(sid)] = {"user": sess["user"], "pw": hashlib.sha256(sess["pw"].encode()).hexdigest(), "born": sess["born"], "exp": sess["exp"], "max": sess["max"]}
            cls.write(cfg, dict(sorted(d.items(), key=lambda x: -x[1]["exp"])[:50]))

    @classmethod
    def back(cls, cfg, sid):
        """服务重启过，记忆里没有了 → 接回来的登录，或 None"""
        if not sid or len(sid) > 100 or not os.path.exists(cls.path(cfg)):
            return None
        v, now = cls.read(cfg).get(cls.key(sid)), time.time()
        if not v or v["exp"] < now or v["born"] > now + 60 or not is_noc(cfg, v["user"]) or v["user"] not in cfg.users:
            return None
        if not hmac.compare_digest(v["pw"], hashlib.sha256(cfg.users[v["user"]].encode()).hexdigest()):
            return None
        return {"user": v["user"], "csrf": csrf_of(sid), "exp": v["exp"], "born": v["born"], "max": v["max"], "pw": cfg.users[v["user"]], "flash": []}

    @classmethod
    def drop(cls, cfg, sid):
        if sid and os.path.exists(cls.path(cfg)):
            with cls.LOCK:
                d = cls.read(cfg)
                if d.pop(cls.key(sid), None):
                    cls.write(cfg, d)


class Sessions:
    def __init__(self, minutes, max_seconds=12 * 3600):
        self.ttl, self.max = minutes * 60, max_seconds
        self.last = {}   # user -> (上次登录时间, 来源, 之后失败次数)
        self.lock = threading.Lock()
        self.s = {}      # sid -> dict(user, csrf, exp, flash)
        self.fails = {}  # client ip -> [时间戳...]

    def new(self, user):
        sid = secrets.token_urlsafe(32)
        with self.lock:
            self.s[sid] = {"user": user, "csrf": csrf_of(sid),
                           "exp": time.time() + self.ttl, "born": time.time(), "flash": []}
        return sid

    def get(self, sid, touch=True):
        """touch=False：页面自动刷新用，不延长会话，没人操作时照样按时退出"""
        now = time.time()
        with self.lock:
            for k in [k for k, v in self.s.items() if v["exp"] < now]:
                del self.s[k]
            v = self.s.get(sid or "")
            if v and touch:
                v["exp"] = min(now + self.ttl, v["born"] + v.get("max", self.max))       # 一直有人操作也要按时重新登录
            return v

    def drop(self, sid):
        with self.lock:
            self.s.pop(sid or "", None)

    def attempt(self, ip, user, known=False):
        """先记一次，再去核对密码：同时发很多个也不会超过上限。成功了由 ok() 清掉。→ 让不让试
        known = 这个地址以前成功登录过这个账号：不受“账号”那道锁影响，别人乱试密码锁不住本人；“地址”那道锁照样有"""
        now, keep = time.time(), max(FAIL_WINDOW, LOCK_SECONDS)
        with self.lock:
            if len(self.fails) > 5000:                    # 乱填很多名字也不会一直占内存
                self.fails = {k: f for k, f in self.fails.items() if f and now - f[-1] < keep}
            for k, top in ((ip, FAIL_LIMIT), (user, USER_FAIL_LIMIT)):
                f = self.fails[k] = [t for t in self.fails.get(k, []) if now - t < keep]
                if len(f) >= top and now - f[-1] < LOCK_SECONDS and not (known and k == user):
                    return False
            self.fails[ip].append(now)
            self.fails[user].append(now)
            return True

    def ok(self, ip):
        with self.lock:
            self.fails.pop(ip, None)


# =========================================================================== 清单读取 / 校验
def read_entries(path):
    """targets.conf 里的每一条（不展开网段），用于页面展示"""
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            body = line.split("#", 1)[0].strip()
            if not body:
                continue
            try:
                parts = shlex.split(body)
            except ValueError:
                parts = body.split()

            def get(i):
                return parts[i] if len(parts) > i and parts[i] != "-" else ""
            exclude = parts[0].startswith("!")
            out.append({"spec": parts[0], "target": parts[0].lstrip("!"), "exclude": exclude,
                        "name": get(1), "ptr": get(2), "checks": get(3)})
    return out


def load_status(cfg):
    st = blmon.load_state(cfg.core.state_file) or {}
    return st.get("dnsbl", {}), st.get("ptr", {}), st.get("svc", {}), st.get("cert", {})


def validate_add(cfg, res, form):
    """返回 ([(spec, line)], 错误列表)。target 可以是 IP、CIDR 或域名（解析成 A 记录）"""
    errs = []
    target = (form.get("target") or "").strip()
    name = (form.get("name") or "").strip()
    ptr = (form.get("ptr") or "").strip().rstrip(".").lower()
    checks = [c for c in cfg.checks if form.get("chk_" + c)]
    if not target:
        return [], ["Enter an IP, range or hostname"]
    if name and not NAME_RE.fullmatch(name):
        errs.append("Name: up to 64 characters, letters, digits, spaces and . _ - ( ) only")
    if ptr and ptr != "auto" and not HOST_RE.fullmatch(ptr):
        errs.append("Expected PTR must be a hostname (e.g. mail.example.com), auto, or blank")

    ips, single = [], True
    if re.fullmatch(r"[0-9./]+", target):
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return [], errs + [f"{target} is not a valid IPv4 address or range"]
        if net.prefixlen < cfg.min_prefix:
            errs.append(f"Range too large: the maximum is /{cfg.min_prefix} ({2 ** (32 - cfg.min_prefix)} addresses)")
        if not net.network_address.is_global or not net.broadcast_address.is_global:
            errs.append(f"{target} is a private/reserved address; blacklists never list it")
        single = net.num_addresses == 1
        ips = [str(net.network_address) if single else str(net)]
    elif ":" in target:
        errs.append("IPv6 is not supported yet")
    elif HOST_RE.fullmatch(target.rstrip(".")):
        try:
            ans = res.resolve(target.rstrip("."), "A")
            ips = sorted({r.address for r in ans}, key=blmon.ipkey)[:8]
        except Exception as e:  # noqa
            errs.append(f"Cannot resolve {target}: {type(e).__name__}")
        ips = [i for i in ips if ipaddress.ip_address(i).is_global]
        if not ips and not errs:
            errs.append(f"{target} has no public IPv4 address to monitor")
        name = name or target.rstrip(".").lower()
    else:
        errs.append(f"{target} is not an IP, range or valid hostname")
    if errs:
        return [], errs

    out = []
    for spec in ips:
        n, p = name, ptr
        if single:
            cur = blmon.ptr_lookup(res, spec)
            n = n or cur["ptr"]
            p = p or (cur["ptr"] if cur["status"] == "ok" else "auto")
            cl = ",".join(checks) or "dnsbl,ptr"
        else:
            cl = "dnsbl"
        out.append((spec, blmon.format_target_line(spec, n, p, cl, single)))
    return out, []


def save_history(cfg, user, action):
    """修改前备份当前 targets.conf；只保留最近 history_keep 份"""
    try:
        os.makedirs(cfg.history_dir, mode=0o700, exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        safe = re.sub(r"[^\w.-]", "_", f"{user}-{action}")[:60]
        dst = os.path.join(cfg.history_dir, f"targets.conf.{ts}.{safe}")
        with open(cfg.core.targets_file, "rb") as s, open(dst, "wb") as d:
            d.write(s.read())
        files = sorted(f for f in os.listdir(cfg.history_dir) if f.startswith("targets.conf."))
        for f in files[:-cfg.history_keep]:
            os.unlink(os.path.join(cfg.history_dir, f))
    except OSError as e:
        log.warning("webui: backing up targets.conf failed: %s", e)


# =========================================================================== 页面（英文界面，深色科技风；不含任何 JS / 外部资源）
CSS = """
:root{--bg:#0b1220;--panel:#111a2b;--panel2:#0f1726;--line:#1f2a3d;--ink:#e6edf6;--mut:#8fa3bf;--acc:#22d3ee;
--ok:#34d399;--okbg:rgba(52,211,153,.12);--bad:#f87171;--badbg:rgba(248,113,113,.14);--warn:#fbbf24;--warnbg:rgba(251,191,36,.12)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 'Segoe UI',Arial,'Helvetica Neue',sans-serif}
.mono,code{font-family:Consolas,'SFMono-Regular',Menlo,monospace}
.banner{background:#011739;text-align:center;line-height:0;border-bottom:1px solid var(--line)}
.banner img{height:76px;max-width:100%;object-fit:contain}
header{display:flex;justify-content:space-between;align-items:center;padding:14px 28px;border-bottom:1px solid var(--line);
background:linear-gradient(90deg,#0b1220,#0e1a2e)}
.brand{font:700 13px/1 Consolas,monospace;letter-spacing:3px;color:var(--acc)} .brand b{color:var(--ink);letter-spacing:1px;margin-left:10px;font-family:'Segoe UI',Arial,sans-serif;font-size:15px}
header form{margin:0;color:var(--mut);font-size:13px}
main{max-width:1180px;margin:22px auto;padding:0 20px}
.verdict{border-left:4px solid var(--ok);background:var(--okbg);color:var(--ok);padding:12px 18px;font-weight:700;margin-bottom:16px}
.verdict.bad{border-color:var(--bad);background:var(--badbg);color:var(--bad)}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:18px}
.kpi{background:var(--panel);border:1px solid var(--line);padding:14px 18px}
.kpi .n{font:600 30px/1.2 Consolas,monospace} .kpi .l{color:var(--mut);font-size:12px;letter-spacing:1px;text-transform:uppercase}
.n.ok{color:var(--ok)} .n.bad{color:var(--bad)}
.grid{display:grid;grid-template-columns:1fr 380px;gap:16px;align-items:start}
.card{background:var(--panel);border:1px solid var(--line);margin-bottom:16px}
.card h3{margin:0;padding:12px 18px;border-bottom:1px solid var(--line);font-size:12px;letter-spacing:2px;text-transform:uppercase;
display:flex;justify-content:space-between} .card h3 span{color:var(--mut);letter-spacing:0;text-transform:none;font-weight:400}
.card h3{border-left:3px solid var(--acc)}
.card .in{padding:14px 18px}
table{border-collapse:collapse;width:100%} th,td{padding:7px 12px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{color:var(--mut);font-size:11px;letter-spacing:1px;text-transform:uppercase;background:var(--panel2);font-weight:700}
tr:hover td{background:rgba(34,211,238,.04)} td.wrap{white-space:normal}
.pill{display:inline-block;padding:1px 9px;border-radius:3px;font-size:12px;font-weight:700}
.p-ok{background:var(--okbg);color:var(--ok)} .p-bad{background:var(--badbg);color:var(--bad)} .p-na{background:#18243a;color:var(--mut);font-weight:600}
.p-warn{background:var(--warnbg);color:var(--warn)}
.muted{color:var(--mut)} .msg{padding:9px 14px;margin-bottom:12px;border-left:3px solid} .msg.ok{border-color:var(--ok);background:var(--okbg)}
.msg.err{border-color:var(--bad);background:var(--badbg)} .msg.info{border-color:var(--acc);background:var(--panel2)}
input[type=text],input[type=password]{width:100%;padding:8px 10px;background:var(--bg);color:var(--ink);border:1px solid var(--line);
font:14px Consolas,monospace} input:focus{outline:1px solid var(--acc)}
.row{margin:10px 0} .row label.t{display:block;color:var(--mut);font-size:12px;letter-spacing:1px;text-transform:uppercase;margin-bottom:4px}
.chk label{margin-right:14px;white-space:nowrap}
button{padding:8px 18px;border:1px solid var(--acc);background:var(--acc);color:#05202a;font-weight:700;cursor:pointer}
button.danger{background:transparent;color:var(--bad);border-color:#5b2730;padding:3px 10px;font-weight:600}
button.link{background:none;border:none;color:var(--mut);padding:0;text-decoration:underline;font-weight:400}
a{color:var(--acc)} .hint{color:var(--mut);font-size:13px}
nav{display:flex;gap:4px;padding:0 28px;border-bottom:1px solid var(--line);background:var(--panel2);overflow-x:auto}
nav a{padding:10px 14px;color:var(--mut);text-decoration:none;font-size:14px;border-bottom:2px solid transparent;white-space:nowrap}
nav a:hover{color:var(--ink)} nav a.on{color:var(--ink);border-color:var(--acc)}
a:focus-visible,button:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--acc);outline-offset:1px}
td a{text-decoration:none} td a:hover{text-decoration:underline}
.tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.tools input{flex:1 1 220px;width:auto}
.chip{background:var(--panel);border:1px solid var(--line);color:var(--mut);padding:7px 12px;font-weight:600;font-size:13px}
.chip[aria-pressed=true]{border-color:var(--acc);color:var(--ink)}
.meta{color:var(--mut);font-size:13px} .meta.lost{color:var(--bad);font-weight:700}
.strip{display:inline-flex;align-items:flex-end;gap:2px;height:18px;vertical-align:middle}
.strip i{display:block;width:6px;height:8px;border-radius:1px;background:#2f7d63}
.strip i.bad{height:18px;background:var(--bad)} .strip i.none{height:2px;background:#33425c}
.strip.wide{display:flex;height:26px} .strip.wide i{flex:1;width:auto;height:12px;min-width:3px}
.strip.wide i.bad{height:26px} .strip.wide i.none{height:2px}
.lane{display:grid;grid-template-columns:90px 1fr 120px;gap:12px;align-items:center;padding:6px 0}
.legend{display:flex;gap:16px;flex-wrap:wrap;color:var(--mut);font-size:12px;margin-top:8px} .legend .strip{margin-right:5px}
.prob{display:flex;gap:12px;align-items:baseline;padding:10px 18px;border-bottom:1px solid var(--line)}
.prob:last-child{border-bottom:none} .prob .who{flex:0 0 210px;min-width:0;overflow-wrap:anywhere} .prob .d{flex:1;min-width:0;overflow-wrap:anywhere}
.kpis.k5{grid-template-columns:repeat(5,1fr)} .scroll{overflow-x:auto}
.heat{display:grid;grid-template-columns:repeat(16,1fr);gap:2px} .heat a,.heat span{display:block;text-align:center;font:11px/24px Consolas,monospace;
background:#15302f;color:#a9d6c6;text-decoration:none} .heat a.bad{background:var(--bad);color:#250606;font-weight:700} .heat span{background:#141c2b;color:#55657f}
.bars{display:flex;align-items:flex-end;gap:2px;height:90px;border-bottom:1px solid var(--line)} .bars i{flex:1;min-width:2px;background:#3b82c4;border-radius:3px 3px 0 0}
.bars i.bad{background:var(--bad);height:100%}
select{padding:8px 10px;background:var(--bg);color:var(--ink);border:1px solid var(--line);font-size:14px;max-width:100%}
.two{display:grid;grid-template-columns:1fr 1fr;gap:10px}
button.sec{background:transparent;color:var(--acc)} h2{font-size:20px;margin:0 0 4px} .crumb{margin-bottom:12px} .crumb a{display:inline-block;padding:7px 14px;border:1px solid var(--line);background:var(--panel);text-decoration:none;font-weight:600;font-size:14px}
.crumb a:hover{border-color:var(--acc)}
.bars i.odd{background:var(--warn)} .grid.eq{grid-template-columns:minmax(0,1fr) minmax(0,1fr)} .prob ul{margin:4px 0;padding-left:18px}
.grade{flex:0 0 52px;text-align:center;font:700 26px/1.1 Consolas,monospace;padding:6px 0;background:var(--panel2);border:1px solid var(--line)}
.grade small{display:block;font-size:12px;color:var(--mut);font-weight:400} .grade.na{color:var(--mut);font-size:17px} .grade.na small{font-size:10.5px;line-height:1.15} .grade.ok{color:var(--ok)} .grade.warn{color:var(--warn)} .grade.bad{color:var(--bad)}
textarea{width:100%;background:var(--bg);color:var(--ink);border:1px solid var(--line);padding:10px;font:13px/1.5 Consolas,monospace;resize:vertical;margin-top:8px}
summary{cursor:pointer;color:var(--mut)} button.sec{padding:5px 14px}
[hidden]{display:none!important}
@media(max-width:900px){.grid,.grid.eq{grid-template-columns:minmax(0,1fr)}.kpis,.kpis.k5{grid-template-columns:repeat(2,1fr)}}
@media(max-width:640px){header,nav{padding-left:14px;padding-right:14px} main{padding:0 12px}
header form{text-align:right} .brand b{display:block;margin:6px 0 0}
.prob{flex-direction:column;gap:4px} .prob .who{flex:none!important} .grade{flex:none;width:52px}
table.cards tr{display:block;border-bottom:1px solid var(--line);padding:8px 14px} table.cards tr:first-child{display:none}
table.cards td{display:block;border:none;padding:3px 0;white-space:normal} .lane{grid-template-columns:70px 1fr} .lane .meta{grid-column:2}
.heat{grid-template-columns:repeat(8,1fr)}}
"""


def esc(s):
    return html.escape(str(s), quote=True)


def pill(text, kind):
    return f'<span class="pill p-{kind}">{esc(text)}</span>'


_BANNER_URI = None


def banner_html():
    """公司横幅（blmon.BANNER，Config 从 banner.jpg 加载），以 data URI 内嵌，不访问任何外部地址"""
    global _BANNER_URI
    if not blmon.BANNER:
        return ""
    if _BANNER_URI is None:
        _BANNER_URI = f"data:{blmon.banner_mime()};base64," + base64.b64encode(blmon.BANNER).decode()
    return f'<div class="banner"><img src="{_BANNER_URI}" alt="Company banner"></div>'


# =========================================================================== 还没有数据时的说明
TIMER_LINK = "/etc/systemd/system/timers.target.wants/blmon.timer"


def next_run():
    """下一轮什么时候跑。install.sh 装的 timer 是每小时整点；没启用或被改过就如实说"""
    try:
        with open(TIMER_LINK, encoding="utf-8") as f:
            hourly = re.search(r"^OnCalendar=hourly\s*$", f.read(), re.M)
    except OSError:
        return "not scheduled (blmon.timer is not enabled)"
    if not hourly:
        return "set by blmon.timer"
    t = (int(time.time()) // 3600 + 1) * 3600
    return f"{time.strftime('%H:%M', time.localtime(t))} {blmon.TZ_LABEL} (in {ago(t - time.time())})"


def waiting_info(cfg):
    """大屏还没有数据时显示什么：为什么没有、上次成功、下次运行"""
    last = blmon.last_success(cfg.core)
    recs = load_history(cfg)
    if not cfg.core.dashboard_path:
        title, text = "Wallboard is turned off", "Set path under [dashboard] in blmon.ini, restart blmon-webui, then wait for the next run."
    elif recs and not recs[-1].get("ok"):
        title, text = "Last run failed", f"{when(recs[-1]['t'])}: {recs[-1].get('why', 'unknown reason')}"
    elif last:
        title, text = "Waiting for the next run", "The wallboard fills in when the next monitoring run finishes. This page updates by itself."
    else:
        title, text = "Waiting for the first run", "The first run has not finished yet. It can take several minutes. This page updates by itself."
    return {"waiting": True, "title": title, "text": text, "next": next_run(),
            "last": f"{when(last)} ({ago(time.time() - last)} ago)" if last else "none yet"}


UI_JS = r"""
(function(){
  var $ = function(s, r){ return (r || document).querySelector(s); }, $$ = function(s, r){ return [].slice.call((r || document).querySelectorAll(s)); };
  var q = $('#q'), live = $('#live'), flag = '', KEY = 'blmon-filter-' + location.pathname;
  try { var sv = JSON.parse(sessionStorage.getItem(KEY) || '{}'); if (q && sv.q) q.value = sv.q; flag = sv.f || ''; } catch (e) {}
  function apply(){
    var t = q ? q.value.trim().toLowerCase().split(/\s+/).filter(Boolean) : [], n = 0, rows = $$('[data-s]');
    var fz = t.length && !rows.some(function(r){ return t.every(function(w){ return r.dataset.s.indexOf(w) >= 0; }); });     // 完全一样的没有，才放宽到打错一两个字
    rows.forEach(function(r){
      var ok = t.every(function(w){ return fz ? window.blNear(w, r.dataset.s) : r.dataset.s.indexOf(w) >= 0; }) && (!flag || (' ' + r.dataset.f + ' ').indexOf(' ' + flag + ' ') >= 0);
      r.hidden = !ok; if (ok) n++;
    });
    $$('details.gp').forEach(function(g){          // 搜索或筛选时：有结果的组自动打开，没有的收起来；清空后回到原来的样子
      var on = t.length || flag, rs = $$('[data-s]', g), hit = rs.some(function(r){ return !r.hidden; });
      if (!rs.length) { g.hidden = !!on; return; }
      g.hidden = !hit;
      if (on && !g.dataset.s0) g.dataset.s0 = g.open ? '1' : '0';
      if (on) g.open = hit; else if (g.dataset.s0) { g.open = g.dataset.s0 === '1'; delete g.dataset.s0; }
    });
    $$('.chip').forEach(function(c){ c.setAttribute('aria-pressed', String(c.dataset.flag === flag)); });
    var c = $('#count'); if (c) c.textContent = n + ' of ' + rows.length + ' shown' + (fz && n ? ', closest match' : '');
    try { sessionStorage.setItem(KEY, JSON.stringify({q: q ? q.value : '', f: flag})); } catch (e) {}
  }
  if (q) {
    $('#tools').hidden = false;
    q.addEventListener('input', apply);
    $$('.chip').forEach(function(c){ c.addEventListener('click', function(){ flag = c.dataset.flag; apply(); }); });
    apply();
  }
  $$('form[data-busy]').forEach(function(f){ f.addEventListener('submit', function(){ var b = $('button', f); b.disabled = true; b.textContent = f.dataset.busy; }); });
  document.addEventListener('change', function(ev){ var x = ev.target; if (x.matches && x.matches('[data-auto]') && x.form) x.form.submit(); });
  document.addEventListener('click', function(ev){ var b = ev.target.closest && ev.target.closest('[data-copy]'); if (!b) return;
    var t = document.getElementById(b.dataset.copy); t.select();
    var done = function(){ b.textContent = 'Copied'; setTimeout(function(){ b.textContent = 'Copy'; }, 2000); };
    if (navigator.clipboard) navigator.clipboard.writeText(t.value).then(done, function(){ document.execCommand('copy'); done(); }); else { document.execCommand('copy'); done(); }
  });
  if (!live) return;
  var left = live.classList.contains('fl') ? 15 : 60, m = $('#refresh'), out = false, failed = false;
  function show(){ if (!m) return; m.className = 'meta' + (out || failed ? ' lost' : '');
    m.textContent = out ? 'Signed out. Reload the page to sign in again.' : failed ? 'Connection lost, retrying in ' + left + ' s' : 'Auto-refresh in ' + left + ' s'; }
  var lamp = null, now_ = null;                                      // lamp = 服务器说的状态；连不到就不能再写 Live
  function pulse(k, t){ var a = $('.bar-top .pulse'); if (!a || now_ === k + t) return; now_ = k + t; a.className = 'pulse ' + k; a.title = t; $('.tx', a).textContent = t; }
  function badge(gone){ if (gone) return pulse('bad', out ? 'Signed out' : 'No connection'); if (sg && $('.ft.na', live)) return pulse('bad', 'No live data'); if (lamp) pulse(lamp[0], lamp[1]); }
  var good = Date.now(), sg = live.classList.contains('fl');        // sg = 大屏幕
  function parts(h){ var t = document.createElement('div'); t.innerHTML = h;             // 大屏幕：只换有变化的那一块，光点才不会每分钟跳一次
    $$('[data-part]', live).forEach(function(o){ if (!$('[data-part="' + o.dataset.part + '"]', t)) o.remove(); });
    $$('[data-part]', t).forEach(function(n){ var o = $('[data-part="' + n.dataset.part + '"]', live); if (!o) live.appendChild(n); else if (o.dataset.h !== n.dataset.h) o.replaceWith(n); else $$('[data-n]', n).forEach(function(x, i){ var y = $$('[data-n]', o)[i]; if (y && y.textContent !== x.textContent) y.textContent = x.textContent; }); }); }
  function lost(){ var b = $('#lost'); if (!b) return; var bad = out || Date.now() - good > 150000; document.body.classList.toggle('lost', bad); b.hidden = !bad; badge(bad);
    if (bad) { var g = new Date(good), p = function(x){ return ('0' + x).slice(-2); }; $('b', b).textContent = out ? 'Signed out' : 'No connection to the monitoring'; $('span', b).textContent = (out ? 'Reload this page to sign in again. ' : '') + 'This picture is from ' + p(g.getHours()) + ':' + p(g.getMinutes()) + '.'; } }
  function clock(){ var c = $('#clk'); if (!c) return; var g = new Date(Date.now() + skew), p = function(x){ return ('0' + x).slice(-2); }; c.textContent = p(g.getHours()) + ':' + p(g.getMinutes());
    // 晚上调暗一点，有紧急的事就不调暗；每 10 分钟移几个像素，屏幕才不会烙印
    var h = g.getHours(), k = Math.floor(g.getMinutes() / 10); document.body.classList.toggle('night', h >= 21 || h < 7); document.body.classList.toggle('alarm', +(($('.ft') || {dataset: {}}).dataset.bad || 0) > 0);
    live.style.transform = 'translate(' + [0, 2, 3, 2, 0, -2][k] + 'px,' + [0, 1, 0, -1, -2, -1][k] + 'px)'; }
  var skew = 0;
  function load(){
    if (document.hidden) { left = 5; return; }
    left = sg ? 15 : 60;
    fetch(location.pathname + '?partial=1', {credentials: 'same-origin', cache: 'no-store', redirect: 'manual'})
      .then(function(r){ if (r.type === 'opaqueredirect') { out = true; return null; } if (!r.ok) throw 0; out = false; var x = r.headers.get('X-Live'); if (x) lamp = x.split('|'); if (sg && r.headers.get('X-App') && r.headers.get('X-App') !== live.dataset.v) { location.reload(); return null; } return r.text(); })
      .then(function(h){ if (h !== null && sg) { parts(h); failed = false; good = Date.now(); return; } if (h !== null) { var op = {}; $$('details[data-k]', live).forEach(function(x){ op[x.dataset.k] = [x.dataset.s0 ? x.dataset.s0 === '1' : x.open, 'd' in x.dataset]; }); live.innerHTML = h;
        $$('details[data-k]', live).forEach(function(x){ var o = op[x.dataset.k]; if (o && o[1] === ('d' in x.dataset)) x.open = o[0]; }); failed = false; apply(); } })
      .catch(function(){ failed = true; }).then(function(){ show(); if (!sg) badge(out || failed); });
  }
  var rv = null;
  setInterval(function(){
    if (out || document.hidden) return;
    fetch('/rev', {credentials: 'same-origin', cache: 'no-store', redirect: 'manual'}).then(function(r){ return r.ok ? r.text() : null; })
      .then(function(t){ if (t === null) return; if (rv !== null && t !== rv) load(); rv = t; }).catch(function(){});
  }, 5000);
  show();
  setInterval(function(){ lost(); clock(); if (out && !sg) return; left--; if (left <= 0) load(); show(); }, 1000);
})();
"""
# 菜单五组，每组下面的分页。页面自己的网址不变
GROUPS = (("Overview", (("/", "Overview"), ("/analysis", "Map"), ("/analysis/week", "Next 7 days"), ("/dashboard", "Wallboard"))),
          ("Problems", (("/incidents", "Incidents"), ("/analysis/causes", "Causes"), ("/analysis/room", "Major incident"), ("/analysis/alerts", "Alerts explained"))),
          ("Services", (("/email", "Email"), ("/domains", "Domains"), ("/targets", "Targets"), ("/uptime", "Login pages"), ("/security", "Security"))),
          ("Assistant", (("/ask", "Ask"), ("/changes", "Changes"))),
          ("System", (("/health", "Health"), ("/analysis/learning", "Learning"), ("/settings", "Settings"))))
NAV = tuple((P[0][0], n) for n, P in GROUPS)
MOVED = {"/analysis/time": "/incidents", "/analysis/whatif": "/analysis"}        # 拿掉的页：旧网址、旧信里的链接去这里


def group_of(on):
    """这一页 → (菜单里亮哪一组, 这组的分页)"""
    for _, P in GROUPS:
        if any(on == u for u, _ in P):
            return P[0][0], P
    return on, ()


def last_look(cfg, user, now, partial):
    """这个人上次看总览的时间；离开 15 分钟以上才算“上次”。没有记录或写不进去就 None，页面照常"""
    p = blmon._side_path(cfg, "seen.json")
    with LOOK_LOCK:
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            d = d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            d = {}
        r = d.get(user) if isinstance(d.get(user), dict) else {}
        last, mark = r.get("last") or 0, r.get("mark")
        if not partial and last and now - last > 900:
            mark = last
        if now - last > 60 or mark != r.get("mark"):
            d = {k: x for k, x in d.items() if isinstance(x, dict) and now - (x.get("last") or 0) < 90 * 86400}
            d[user] = {"last": round(now), "mark": mark}
            try:
                blmon._write_atomic(p, json.dumps(d))
            except OSError as e:
                log.warning("webui: seen.json cannot be saved: %s", type(e).__name__)
        return mark if mark and now - mark < 14 * 86400 else None


LOOK_LOCK = threading.Lock()


def is_noc(cfg, user):
    return bool(cfg) and user in cfg.nocs


def page(title, body, user=None, csrf="", on="", nonce=""):
    noc = is_noc(Handler.cfg, user)
    here, tabs = group_of(on) if user and not noc else (on, ())
    js = f'<script nonce="{nonce}">{bltheme.JS}{UI_JS}</script>' if nonce else ""
    head = bltheme.top(() if noc else NAV, on, user, csrf, nonce, blpages.live_badge(Handler.cfg), noc, here) if user else ""
    return blmon.plur(f'<!DOCTYPE html><html lang="en" data-theme="{"dark" if on == "/screen" or on == "/dashboard" and not nonce else bltheme.theme()}"><head><meta charset="utf-8"><title>{esc(title)}</title>'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
            f'<style>{CSS}{bltheme.CSS}</style></head><body{" class=wall" if on in WALLS else ""}>{"" if on in WALLS else banner_html()}{head}'
            f'<main>{blpages.mail_banner(Handler.cfg) if user and on not in ("/dashboard", "/noc", "/screen") and not noc else ""}{"" if on in WALLS else bltheme.sub(tabs, on)}{body}</main>{bltheme.PALETTE if nonce and user and not noc else ""}{js}</body></html>')


def known_address(cfg, user, ip):
    """这个地址 90 天内成功登录过这个账号"""
    try:
        with open(blmon._side_path(cfg.core, "webui-known.json"), encoding="utf-8") as f:
            return time.time() - json.load(f)[user][ip] < 90 * 86400
    except (OSError, ValueError, KeyError, TypeError):
        return False


def note_known(cfg, user, ip):
    path, now = blmon._side_path(cfg.core, "webui-known.json"), time.time()
    try:
        try:
            with open(path, encoding="utf-8") as f:
                d = {u: {a: t for a, t in L.items() if now - t < 90 * 86400} for u, L in json.load(f).items() if u in cfg.users}
        except (OSError, ValueError, AttributeError, TypeError):
            d = {}
        d[user] = dict(sorted({**d.get(user, {}), ip: round(now)}.items(), key=lambda x: -x[1])[:20])
        blmon._write_atomic(path, json.dumps(d))
    except OSError as e:
        log.warning("webui: address note not saved: %s", e)


def note_signin(cfg, user, ip=""):
    """记下谁成功登录过（账号改成简单版之前，要确认另一个管理员真的进得来）。写不进去不影响登录"""
    if ip:
        note_known(cfg, user, ip)
    path = blmon._side_path(cfg.core, "webui-signin.json")
    try:
        try:
            with open(path, encoding="utf-8") as f:
                d = {k: v for k, v in json.load(f).items() if k in cfg.users}
        except (OSError, ValueError, AttributeError):
            d = {}
        d[user] = round(time.time())
        blmon._write_atomic(path, json.dumps(d))
    except OSError as e:
        log.warning("webui: sign-in note not saved: %s", e)


NOC_PAGES = ("/", "/fix", "/rev", "/screen")
WALLS = ("/dashboard", "/screen")


def login_next(s):
    """登录后回到原来要看的页面；只接受本站的路径"""
    s = (s or "")[:500]
    return s if re.fullmatch(r"/[A-Za-z0-9][A-Za-z0-9_\-./?=&%@:]*", s) and not s.startswith(("/login", "/logout")) else "/"


def login_page(msg="", to=""):
    m = f'<div class="msg err" role="alert">{esc(msg)}</div>' if msg else ""
    return page("Sign in · NOC Monitoring", f"""<div class="login"><h1>NOC Monitoring</h1><div class="muted">Sign in to continue. Internal use only.</div>
<div class="card"><div class="in">{m}<form method="post" action="/login"><input type="hidden" name="next" value="{esc(login_next(to))}">
<div class="row"><label class="t" for="u">Username</label><input type="text" id="u" name="user" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required autofocus></div>
<div class="row"><label class="t" for="p">Password</label><input type="password" id="p" name="password" autocomplete="current-password" required></div>
<div class="row"><button>Sign in</button></div></form></div></div></div>""")


def _real(cfg, zones):
    """只算真正的黑名单（参考级 info_only 不算），和早报口径一致"""
    return [z for z in zones if z not in cfg.core.info_only]


def when(ts):
    return time.strftime("%d %b %H:%M", time.localtime(ts))


def ago(sec):
    m = max(0, sec) / 60
    return f"{m:.0f} min" if m < 120 else (f"{m / 60:.1f} h" if m < 2880 else f"{m / 1440:.1f} d")


def turl(t):
    return "/target?t=" + urllib.parse.quote(t, safe="")


# =========================================================================== v4.2.7 数据（state.json + history/*.jsonl，只读）
_HIST = {"key": None, "recs": []}
_HIST_LOCK = threading.Lock()
RECHECK = {}                      # ip -> {"t", "user", "rows", "ptr"}：手动重查的结果只在内存里，不写 state、不触发告警
_RECHECK_BUSY = threading.Lock()


def load_history(cfg):
    """最近 31 天的运行记录；文件没变就用缓存"""
    d = cfg.core.history_dir
    try:
        key = tuple(sorted((e.name, e.stat().st_mtime_ns, e.stat().st_size) for e in os.scandir(d) if e.name.endswith(".jsonl")))
    except OSError:
        key = ()
    with _HIST_LOCK:
        if _HIST["key"] != (d, key, datetime.date.today()):
            _HIST.update(key=(d, key, datetime.date.today()), recs=blmon.hist_load(cfg.core, time.time() - 31 * 86400))
        return _HIST["recs"]


class View:
    """一次页面请求用到的全部数据"""

    def __init__(self, cfg):
        core = cfg.core
        self.cfg, self.core, self.now = cfg, core, time.time()
        if not os.path.exists(core.targets_file):
            raise FileNotFoundError("targets file")
        core.load_targets()
        self.entries = read_entries(core.targets_file)
        self.state = blmon.load_state(core.state_file) or {}
        if getattr(blreport.LOCAL, "hide", False) and self.state.get("find"):
            self.state["find"] = {k: f for k, f in self.state["find"].items() if f.get("area") != blreport.INSIDE}
        self.recs = load_history(cfg)
        self.silences = blmon.silence_active(blmon.silence_load(core))
        self.problems = blmon.report_problems(core, self.state, {})
        self.flaps = self._flaps()
        self.days, self.day_runs = self._days()
        self.last = max(blmon.last_success(core), self.state.get("last_run") or 0)          # 只有黑名单查不到的时候，监控还是在跑

    def _flaps(self):
        """{对象: {检查: 翻转次数}}，只留达到阈值的"""
        n, t0 = {}, self.now - self.cfg.flap_hours * 3600
        for r in self.recs:
            if r["t"] < t0:
                continue
            e = r.get("ev") or {}
            for k in ("listed", "delisted"):
                for x in e.get(k, []):
                    if x[1] not in self.core.info_only:
                        n[(x[0], self.core.dnsbls.get(x[1], x[1]))] = n.get((x[0], self.core.dnsbls.get(x[1], x[1])), 0) + 1
            for x in e.get("ptr", []):
                n[(x[0], "PTR")] = n.get((x[0], "PTR"), 0) + 1
            for x in e.get("svc", []):
                n[(x[0], x[1].upper())] = n.get((x[0], x[1].upper()), 0) + 1
        out = {}
        for (ip, c), k in n.items():
            if k >= self.cfg.flap_changes:
                out.setdefault(ip, {})[c] = k
        return out

    def _days(self):
        """每天每类检查有问题的 IP：{日期: {"bl"/"ptr"/"svc": {ip,…}}} 和 {日期: 成功运行次数}"""
        bad, runs = {}, {}
        for r in self.recs:
            if not r.get("ok"):
                continue
            d = datetime.date.fromtimestamp(r["t"])
            runs[d] = runs.get(d, 0) + 1
            x = bad.setdefault(d, {"bl": set(), "ptr": set(), "svc": set()})
            x["bl"].update(ip for ip, zs in r.get("listed", {}).items() if any(z not in self.core.info_only for z in zs))
            x["ptr"].update(r.get("ptr_bad", []))
            x["svc"].update(k.split("/")[0] for k in r.get("down", []))
        return bad, runs

    def strip(self, ips, kinds, days, wide=False):
        """最近 days 天的状态条。矮格 = 正常，高格 = 有问题，细线 = 没有数据（不只靠颜色区分）"""
        today, out, n_bad = datetime.date.today(), [], 0
        names = {"bl": "blacklisted", "ptr": "PTR problem", "svc": "service down"}
        for i in range(days - 1, -1, -1):
            d = today - datetime.timedelta(days=i)
            if not self.day_runs.get(d):
                out.append(f'<i class="none" title="{d:%d %b}: no data"></i>')
                continue
            hit = [names[k] for k in kinds if self.days[d][k] & ips]
            n_bad += bool(hit)
            out.append(f'<i class="{"bad" if hit else "ok"}" title="{d:%d %b}: {", ".join(hit) or "OK"}"></i>')
        label = f"{n_bad} of the last {days} days had a problem"
        return f'<span class="strip{" wide" if wide else ""}" role="img" aria-label="{label}">{"".join(out)}</span>', n_bad

    def silence_for(self, target):
        return [x for x in self.silences if x["target"] == target]


def _real(cfg, zones):
    """只算真正的黑名单（参考级 info_only 不算），和早报口径一致"""
    return [z for z in zones if z not in cfg.core.info_only]


def _net(spec):
    try:
        return ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return None


def entry_status(v, t):
    """清单里一行的状态 → (pill HTML, 筛选标记集合, 覆盖的 IP 集合)"""
    if t["exclude"]:
        return '<span class="muted">excluded</span>', {"excluded"}, set()
    net = _net(t["target"])
    if net is None:
        return pill("Invalid", "bad"), {"problem"}, set()
    sbl, spt, ssv = v.state.get("dnsbl", {}), v.state.get("ptr", {}), v.state.get("svc", {})
    flags, parts = set(), []
    if net.num_addresses > 1:
        ips = {ip for ip in v.core.by_ip if ipaddress.ip_address(ip) in net}
        bad = [ip for ip in sbl if ip in ips and _real(v.cfg, sbl[ip])]
        parts.append(pill(f"{len(bad)} IP(s) listed", "bad") if bad else pill("Clean", "ok"))
        if bad:
            flags.add("problem")
    else:
        ip = str(net.network_address)
        ips = {ip}
        real = _real(v.cfg, sbl.get(ip, {}))
        parts.append(pill(f"Listed {len(real)}", "bad") if real else pill("Clean", "ok"))
        if spt.get(ip, {}).get("status") not in (None, "ok"):
            parts.append(pill("PTR " + blmon.PTR_SHORT.get(spt[ip]["status"], "problem"), "bad"))
        for k, x in (ssv.get(ip) or {}).items():
            if isinstance(x, dict):
                parts.append(pill(f"{k.upper()} {'Up' if x.get('status') == 'up' else 'Blocked from here' if x.get('status') == 'blocked' else 'Down'}",
                                  "ok" if x.get("status") == "up" else "warn" if x.get("status") == "blocked" else "bad"))
        if any(p[0] == ip and p[3] == "bad" for p in v.problems):
            flags.add("problem")
    if ips & set(v.flaps):
        flags.add("flapping")
        parts.append(pill("Flapping", "warn"))
    if any(x["target"] in ips for x in v.silences):
        flags.add("silenced")
        parts.append(pill("Silenced", "na"))
    return " ".join(parts), flags, ips


def health_strip(v):
    """监控自己有严重问题时才出现；判断都在 blhealth.diagnose"""
    return blpages.strip(v)


PROB_GROUP = {"Blacklist": "dnsbl", "PTR": "ptr", "SMTP": "svc", "DNS": "svc"}


def index_live(v):
    st = v.state
    sbl, spt, ssv = st.get("dnsbl", {}), st.get("ptr", {}), st.get("svc", {})
    n_bl = len([ip for ip in sbl if _real(v.cfg, sbl[ip])])
    n_ptr = sum(1 for x in spt.values() if x.get("status") != "ok")
    n_down = sum(1 for ip in ssv for x in ssv[ip].values() if isinstance(x, dict) and x.get("status") not in blmon.SVC_FINE)
    stale = health_strip(v)

    def kpi(n, label, kind=""):
        return f'<div class="kpi"><div class="n mono {kind}">{n}</div><div class="l">{label}</div></div>'
    kpis = ('<div class="kpis k5">' + kpi(len(v.core.targets), "IPs monitored")
            + kpi(n_bl, "Blacklisted", "bad" if n_bl else "ok") + kpi(n_ptr, "PTR issues", "bad" if n_ptr else "ok")
            + kpi(n_down, "Services down", "bad" if n_down else "ok") + kpi(len(v.flaps), "Flapping") + '</div>')
    rows = []
    for t in v.entries:
        cell, flags, ips = entry_status(v, t)
        checks = " ".join(pill(c, "na") for c in t["checks"].split(",") if c) or '<span class="muted">default</span>'
        strip = v.strip(ips, ("bl", "ptr", "svc"), 14)[0] if ips else ""
        spec = esc(t["spec"]) if t["exclude"] or _net(t["target"]) is None else f'<a href="{turl(t["target"])}">{esc(t["spec"])}</a>'
        # 网段行也能搜到里面有问题的 IP
        words = " ".join([t["spec"], t["name"], t["ptr"], t["checks"]] + sorted(ips & set(sbl)) + sorted(flags)).lower()
        rows.append(
            f'<tr data-s="{esc(words)}" data-f="{" ".join(sorted(flags))}"><td class="mono">{spec}</td>'
            f'<td>{esc(t["name"]) or "<span class=muted>—</span>"}</td><td>{checks}</td>'
            f'<td class="wrap">{cell if st else "<span class=muted>no data</span>"}</td><td>{strip}</td>'
            f'<td><form method="get" action="/remove" style="margin:0"><input type="hidden" name="target" value="{esc(t["target"])}">'
            f'<button class="danger" aria-label="Remove {esc(t["target"])}">Remove</button></form></td></tr>')
    unk = (st.get("unknown") or {}).get("n", 0)
    return f"""{stale}{blpages.hero(v)}{kpis}
<div class="card"><h3>Monitored targets<span>{len(v.entries)} entries · {f"last check {ago(v.now - v.last)} ago" if v.last else "never run"}</span></h3>
<div class="scroll"><table class="cards"><tr><th>IP / range</th><th>Name</th><th>Checks</th><th>Last status</th><th>Last 14 days</th><th></th></tr>
{''.join(rows) or '<tr><td colspan=6 class=muted>No targets</td></tr>'}</table></div>
<div class="in hint">Tall red = a problem that day, short green = OK, line = no data{f". {unk} lookup(s) got no answer in the last run, previous state kept" if unk else ""}.
Info-only lists (e.g. SPFBL) count as Clean, same as the reports.</div></div>"""


def _msgs(flash):
    return "".join(f'<div class="msg {k}" role="status">{esc(m)}</div>' for k, m in flash)


def _tools(placeholder, chips):
    return (f'<div class="tools" id="tools" hidden><input type="text" id="q" placeholder="{placeholder}" aria-label="Search">'
            + "".join(f'<button type="button" class="chip" data-flag="{f}" aria-pressed="false">{n}</button>' for f, n in chips)
            + '<span class="meta" id="count" aria-live="polite"></span><span class="meta" id="refresh"></span></div>')


def index_page(v, sess, flash, nonce):
    cfg, csrf = v.cfg, esc(sess["csrf"])
    boxes = "".join(
        f'<label><input type="checkbox" name="chk_{c}"{" checked" if c in ("dnsbl", "ptr") else ""}> {CHECK_TXT.get(c, c)}</label>'
        for c in cfg.checks)
    body = f"""{_msgs(flash)}
{_tools("Search IP, name, PTR, check", (("", "All"), ("problem", "Problems"), ("flapping", "Flapping"), ("silenced", "Silenced")))}
<div id="live">{index_live(v)}</div>
<div class="card" id="add"><h3>Add target</h3><div class="in">
<form method="post" action="/add" data-busy="Adding…"><input type="hidden" name="csrf" value="{csrf}">
<div class="row"><label class="t" for="a1">IP / range / hostname</label><input type="text" id="a1" name="target" value="{esc(getattr(v, "q", {}).get("add", "")[:64])}" placeholder="192.0.2.90  or  198.51.100.0/24" required></div>
<div class="two"><div class="row"><label class="t" for="a2">Name (optional)</label><input type="text" id="a2" name="name" maxlength="64" placeholder="blank = current PTR"></div>
<div class="row"><label class="t" for="a3">Expected PTR (optional)</label><input type="text" id="a3" name="ptr" placeholder="blank = current PTR · auto = FCrDNS only"></div></div>
<div class="row chk">{boxes}</div>
<div class="row hint">Mail servers: Blacklist + PTR. DNS servers: add DNS. Ranges are checked against blacklists only
(max /{cfg.min_prefix}). An existing IP is updated. Changes apply within seconds (or at the next hourly run); nothing to restart.</div>
<div class="row"><button>Add</button></div></form></div></div>"""
    return page("Targets · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/targets", nonce)


# =========================================================================== 单个对象详情
def recheck(cfg, res, ip, user):
    """立即查一个 IP 的黑名单和 PTR。返回错误说明，"" = 完成。结果不写 state，正式状态和告警仍由下一轮运行决定"""
    left = cfg.recheck_cooldown - (time.time() - RECHECK.get(ip, {}).get("t", 0))
    if left > 0:
        return f"Checked a moment ago. Try again in {left:.0f} s"
    if not _RECHECK_BUSY.acquire(blocking=False):
        return "Another re-check is running. Try again in a few seconds"
    try:
        recs = load_history(cfg)
        dead = set(recs[-1].get("skip", [])) | set(recs[-1].get("dead", [])) if recs else set()
        zones = [z for z in cfg.core.dnsbls if z not in dead]
        with ThreadPoolExecutor(max_workers=min(20, cfg.core.workers)) as ex:
            rows = list(zip(zones, ex.map(lambda z: blmon.dnsbl_lookup(res, ip, cfg.core.query_zone(z)), zones)))
        t = cfg.core.by_ip.get(ip)
        ptr = blmon.ptr_lookup(res, ip, t.expect_ptr if t else "") if t and "ptr" in t.checks else None
        if len(RECHECK) > 500:
            RECHECK.clear()
        RECHECK[ip] = {"t": time.time(), "user": user, "rows": rows, "ptr": ptr, "skipped": len(dead)}
        return ""
    finally:
        _RECHECK_BUSY.release()


def recheck_card(v, ip):
    r = RECHECK.get(ip)
    if not r:
        return ""
    hit = [(z, x) for z, x in r["rows"] if x[0] == "listed"]
    err = [z for z, x in r["rows"] if x[0] == "error"]
    L = [pill(f"Listed {len(hit)}", "bad") if hit else pill("Clean" if len(err) < len(r["rows"]) else "No answer", "ok" if len(err) < len(r["rows"]) else "warn")]
    if r["ptr"]:
        L.append(pill("PTR " + blmon.PTR_SHORT.get(r["ptr"]["status"], "no answer"),
                      "ok" if r["ptr"]["status"] == "ok" else ("warn" if r["ptr"]["status"] == "error" else "bad")))
    names = ", ".join(v.core.dnsbls.get(z, z) for z, _ in hit)
    return (f'<div class="card"><h3>Re-check result<span>{when(r["t"])} by {esc(r["user"])}</span></h3><div class="in">{" ".join(L)} {esc(names)}'
            f'<div class="hint" style="margin-top:8px">{len(r["rows"])} lists queried, {len(err)} without an answer'
            + (f", {r['skipped']} skipped because they are not answering" if r["skipped"] else "") + '. '
            'The always-on service also checks this address again now and alerts if the change is confirmed.</div></div></div>' if blmon.daemon_status(v.core) else
            'This does not change the recorded status or send alerts; the next run does.</div></div></div>')


def silence_card(v, sess, t, checks):
    csrf = esc(sess["csrf"])
    cur = "".join(
        f'<div class="prob" style="padding-left:0;padding-right:0"><div class="d"><b>{esc(SIL_TXT[x["check"]])}</b> '
        f'{"until it recovers, at most to" if x.get("ack") else "until"} {when(x["until"])}<br>'
        f'<span class="muted">{esc(x.get("by", ""))}: {esc(x.get("why", ""))}</span></div>'
        f'<form method="post" action="/unsilence" style="margin:0"><input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="t" value="{esc(t)}"><input type="hidden" name="id" value="{esc(x.get("id", ""))}">'
        '<button class="danger">End now</button></form></div>' for x in v.silence_for(t))
    present = blmon.problem_present(v.state, t, "all")
    return f"""<div class="card"><h3>Acknowledge / silence</h3><div class="in">{cur}
<form method="post" action="/silence"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="t" value="{esc(t)}">
<div class="row"><label class="t" for="s1">Check</label><select id="s1" name="check">{''.join(f'<option value="{c}">{SIL_TXT[c]}</option>' for c in checks)}</select></div>
<div class="row"><label class="t" for="s2">How long</label><select id="s2" name="mode">
{'<option value="ack">Acknowledge: until it recovers (max 7 days)</option>' if present else ''}
<option value="1">Silence 1 hour</option><option value="4">Silence 4 hours</option><option value="24">Silence 24 hours</option><option value="168">Silence 7 days</option></select></div>
<div class="row"><label class="t" for="s3">Reason</label><input type="text" id="s3" name="why" maxlength="120" required placeholder="Ticket number or planned work"></div>
<div class="row"><button>Save</button></div></form>
<div class="hint">Stops instant alert e-mails only. Checks, reports and this page keep showing the problem.
If it is still open when the silence ends, an alert is sent.</div></div></div>"""


SIL_TXT = {"all": "All checks", "dnsbl": "Blacklist", "ptr": "PTR", "svc": "SMTP / DNS service", "cert": "TLS certificate",
           "mail": "Mail and domain checks"}


def target_page(v, sess, flash, t, nonce):
    """t = IP / 网段 / @域名；不在监控范围内返回 None"""
    if t.startswith("@"):
        return domain_page(v, sess, flash, t[1:], nonce) if t[1:] in v.core.domains else None
    net = _net(t)
    if net is None or net.version != 4:
        return None
    if net.num_addresses > 1:
        return range_page(v, sess, flash, net, nonce) if any(_net(e["target"]) == net and not e["exclude"] for e in v.entries) else None
    ip = str(net.network_address)
    if ip not in v.core.by_ip:
        return None
    tg, st = v.core.by_ip[ip], v.state
    status, _, _ = entry_status(v, {"target": ip, "exclude": False})
    lists = st.get("dnsbl", {}).get(ip, {})
    rows = "".join(
        f'<tr><td class="wrap">{esc(v.core.dnsbls.get(z, z))} {pill("Major", "bad") if z in v.core.major else (pill("Info only", "na") if z in v.core.info_only else "")}</td>'
        f'<td>{when(x["since"]) if x.get("since") else "—"}<br><span class="muted">{ago(v.now - x["since"]) if x.get("since") else ""}</span></td>'
        f'<td class="wrap">{esc(blmon.explain_codes(z, x.get("codes") or []))}<br><span class="muted">{esc(x.get("txt", ""))}</span></td>'
        f'<td><a href="{esc(blmon.delist_url(z, ip))}" target="_blank" rel="noopener noreferrer">Lookup / delist</a></td></tr>'
        for z, x in sorted(lists.items(), key=lambda i: (i[0] not in v.core.major, i[0])))
    bl = (f'<div class="card"><h3>Current listings<span>{len(lists)}</span></h3><div class="scroll"><table class="cards">'
          f'<tr><th>Blacklist</th><th>Since</th><th>Reason</th><th></th></tr>{rows}</table></div></div>') if lists else ""
    other = [p for p in v.problems if p[0] == ip and p[1] != "Blacklist"]
    ob = ('<div class="card"><h3>Other open problems</h3>' + "".join(
        f'<div class="prob"><div class="d">{pill(c, k)} {esc(d)}</div></div>' for _, c, d, k in other) + "</div>") if other else ""
    lanes = []
    for kind, name, on in (("bl", "Blacklist", "dnsbl" in tg.checks), ("ptr", "PTR", "ptr" in tg.checks),
                           ("svc", "Service", bool({"smtp", "dns"} & set(tg.checks)))):
        if on:
            h, n = v.strip({ip}, (kind,), 30, True)
            lanes.append(f'<div class="lane"><span>{name}</span>{h}<span class="meta">{n} day(s) with a problem</span></div>')
    fl = "".join(f'<div class="msg" style="border-color:var(--warn);background:var(--warnbg)">Flapping: {esc(c)} changed state {n} times '
                 f'in the last {v.cfg.flap_hours:g} h.</div>' for c, n in sorted(v.flaps.get(ip, {}).items()))
    ev = events_for(v, ip)
    recheck_form = (f'<form method="post" action="/recheck" data-busy="Checking, up to 20 s…" style="margin:0"><input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'
                    f'<input type="hidden" name="t" value="{ip}"><button>Re-check now</button></form>')
    checks = ["all"] + [c for c, on in (("dnsbl", "dnsbl" in tg.checks), ("ptr", "ptr" in tg.checks), ("svc", {"smtp", "dns"} & set(tg.checks)),
                                        ("cert", "cert" in tg.checks), ("mail", {"handshake", "tls", "relay"} & set(tg.checks))) if on]
    x = blpages.ext(v.cfg)
    own, book = x.owner(ip) if x else ("", "")
    owner = (f'<div class="muted">Owner: {esc(own)}' + (f' · <a href="{esc(book)}" target="_blank" rel="noopener noreferrer">Runbook</a>' if book else "") + "</div>") if own or book else ""
    body = f"""{_msgs(flash)}<div class="crumb"><a href="/targets">&lsaquo; Back to targets</a></div>
<div class="tools" style="justify-content:space-between"><div><h2 class="mono">{ip}</h2>{owner}<div class="muted">{esc(tg.name) or "No name"} · checks: {esc(", ".join(tg.checks))}</div>
<div style="margin-top:6px">{status}</div></div>{recheck_form}</div>{health_strip(v)}{fl}
<div class="grid"><div>{recheck_card(v, ip)}{bl}{ob}
<div class="card"><h3>Last 30 days</h3><div class="in">{"".join(lanes)}<div class="legend"><span><span class="strip"><i></i></span>OK</span>
<span><span class="strip"><i class="bad"></i></span>Problem that day</span><span><span class="strip"><i class="none"></i></span>No data</span></div></div></div>
<div class="card"><h3>Events<span>last 30 days</span></h3>{ev}</div></div>
<div>{silence_card(v, sess, ip, checks)}</div></div>"""
    return page(f"{ip} · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/targets", nonce)


def events_for(v, ip, limit=60):
    out = []
    for r in v.recs:
        e = r.get("ev") or {}
        for x in e.get("listed", []):
            if x[0] == ip:
                out.append((r["t"], "warn" if x[1] in v.core.info_only else "bad", f"Listed on {v.core.dnsbls.get(x[1], x[1])}"))
        for x in e.get("delisted", []):
            if x[0] == ip:
                out.append((r["t"], "ok", f"Delisted from {v.core.dnsbls.get(x[1], x[1])}" + (f" after {blmon.fmt_dur(r['t'] - x[2])}" if x[2] else "")))
        for x in e.get("ptr", []):
            if x[0] == ip:
                out.append((r["t"], "ok" if x[1] == "ok" else "bad", f"PTR {blmon.PTR_SHORT.get(x[1], x[1])} {x[2]}".strip()))
        for x in e.get("svc", []):
            if x[0] == ip:
                out.append((r["t"], "ok" if x[2] in blmon.SVC_FINE else "bad", f"{x[1].upper()} {blmon.SVC_TXT.get(x[2], x[2])}"))
    out.sort(key=lambda x: -x[0])
    if not out:
        return '<div class="in muted">No status change recorded.</div>'
    word = {"ok": "Recovered", "bad": "Problem", "warn": "Info only"}
    return '<div class="scroll"><table>' + "".join(
        f'<tr><td class="mono">{when(t)}</td><td>{pill(word[k], k)}</td><td class="wrap">{esc(d)}</td></tr>' for t, k, d in out[:limit]) + "</table></div>"


ERRNAME = re.compile(r"\b(?:TimeoutError(?:: timed out)?|(?:ConnectionRefusedError|ConnectionResetError|OSError|gaierror)\b(?:: \[Errno -?\d+\] [A-Za-z ]+)?)")


def range_page(v, sess, flash, net, nonce):
    """网段：每个 IP 一格"""
    cells, bad = [], 0
    for h in net:
        ip, last = str(h), str(h).rsplit(".", 1)[1]
        if ip not in v.core.by_ip:
            cells.append(f'<span title="{ip}: not monitored">{last}</span>')
            continue
        n = len(_real(v.cfg, v.state.get("dnsbl", {}).get(ip, {})))
        bad += bool(n)
        if not n and blpages.no_data(v, "ip", ip):
            cells.append(f'<span title="{ip}: no data">{last}</span>')
            continue
        cells.append(f'<a href="{turl(ip)}"{" class=bad" if n else ""} title="{ip}: {f"listed on {n}" if n else "clean"}">{last}{"!" if n else ""}</a>')
    body = f"""{_msgs(flash)}<div class="crumb"><a href="/targets">&lsaquo; Back to targets</a></div><h2 class="mono">{net}</h2>
<p class="muted">{bad} of {sum(1 for h in net if str(h) in v.core.by_ip)} monitored IPs are blacklisted. Select an IP for its history.</p>{health_strip(v)}
<div class="card"><h3>Address map</h3><div class="in"><div class="heat">{''.join(cells)}</div>
<div class="legend"><span>Red with ! = listed</span><span>Green = clean</span><span>Grey = not monitored or no data</span></div></div></div>"""
    return page(f"{net} · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/targets", nonce)


# =========================================================================== 域名
def _dom_rows(v, d):
    return sorted((v.state.get("mail", {}).get("@" + d) or {}).items())


def _dom_kind(x):
    return {"ok": "ok", "warn": "warn", "fail": "bad"}.get(x.get("status"), "na")


def domains_live(v):
    rows = []
    for d in sorted(v.core.domains):
        items = _dom_rows(v, d)
        bad = [k for k, x in items if x.get("status") in blmon.MAIL_BAD]
        flags = {"problem"} if bad else set()
        if v.silence_for("@" + d):
            flags.add("silenced")
        exp = next((x.get("detail", "") for k, x in items if k == "expiry"), "")
        cells = " ".join(pill(blmon.MAIL_NAME.get(k.split(":")[0], k), _dom_kind(x)) for k, x in items) or '<span class="muted">not checked yet</span>'
        rows.append((not bad, f'<tr data-s="{esc(d)} {esc(" ".join(flags))}" data-f="{" ".join(sorted(flags))}"><td class="mono"><a href="{turl("@" + d)}">{esc(d)}</a></td>'
                              f'<td class="wrap">{cells}{" " + pill("Silenced", "na") if "silenced" in flags else ""}</td><td class="wrap">{esc(exp)}</td></tr>'))
    rows.sort(key=lambda x: x[0])
    dns = "".join(f'<div class="prob"><div class="who mono">{esc(z)}</div><div class="d">'
                  f'{pill({"ok": "OK", "warn": "Warning", "bad": "Critical"}.get(x.get("level"), "No data"), {"ok": "ok", "warn": "warn", "bad": "bad"}.get(x.get("level"), "na"))} '
                  f'{esc(x.get("detail", ""))}</div></div>' for z, x in sorted((v.state.get("authdns") or {}).items()))
    return (health_strip(v) + (f'<div class="card"><h3>Authoritative DNS<span>{len(v.state.get("authdns") or {})} zone(s)</span></h3>{dns}</div>' if dns else "")
            + f'<div class="card"><h3>Domains<span>{len(rows)}</span></h3><div class="scroll"><table class="cards"><tr><th>Domain</th><th>Checks</th><th>Registration</th></tr>'
            + ("".join(r for _, r in rows) or "<tr><td colspan=3 class=muted>No [maildomain] section in blmon.ini</td></tr>") + "</table></div></div>")


def domains_page(v, sess, flash, nonce):
    body = (_msgs(flash) + '<p class="muted" style="margin:0 0 12px">Website certificates are added under <a href="/settings/servers">Settings, Servers</a>.</p>' + _tools("Search domain", (("", "All"), ("problem", "Problems"), ("silenced", "Silenced")))
            + f'<div id="live">{domains_live(v)}</div>')
    return page("Domains · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/domains", nonce)


def domain_page(v, sess, flash, d, nonce):
    rows = "".join(
        f'<tr><td>{esc(blmon.MAIL_NAME.get(k.split(":")[0], k))}{esc(" " + k.split(":", 1)[1]) if ":" in k else ""}</td>'
        f'<td>{pill(blmon.MAIL_TXT.get(x.get("status"), x.get("status")), _dom_kind(x))}</td>'
        f'<td class="wrap">{esc(x.get("detail", ""))}{"".join("<br>" + esc(i[2]) for i in x.get("issues", []))}</td>'
        f'<td>{when(x["checked"]) if x.get("checked") else "—"}</td></tr>' for k, x in _dom_rows(v, d))
    body = f"""{_msgs(flash)}<div class="crumb"><a href="/domains">&lsaquo; Back to domains</a></div><h2 class="mono">{esc(d)}</h2>
<p class="muted">Checks: {esc(", ".join(v.core.domains[d]["checks"]))}</p>{health_strip(v)}
<div class="grid"><div class="card"><h3>Current status</h3><div class="scroll"><table class="cards"><tr><th>Check</th><th>Status</th><th>Detail</th><th>Checked</th></tr>
{rows or "<tr><td colspan=4 class=muted>Not checked yet</td></tr>"}</table></div></div>{silence_card(v, sess, "@" + d, ["mail"])}</div>"""
    return page(f"{d} · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/domains", nonce)


# =========================================================================== Uptime（登录页可用性）—— 开始
# 只读 uptime_probe.py 写的历史和 uptime.ini；所有可用率数字都由 uptime_sla.py 算，和管理层报告一致
UPTIME_INI = "/etc/blmon/uptime.ini"
UPT_CSS = """<style>.strip i.warn{height:13px;background:var(--warn)}.strip.wide i.warn{height:19px}
td.r,th.r{text-align:right} details.gp{border-top:1px solid var(--line)} details.gp.card{border-top:1px solid var(--line)} details.gp>summary{display:flex;align-items:center;gap:8px 14px;flex-wrap:wrap;padding:11px 18px;color:var(--ink)} details.gp>summary::before{content:"";width:7px;height:7px;border-right:2px solid var(--mut);border-bottom:2px solid var(--mut);transform:rotate(-45deg);flex:none} details.gp[open]>summary::before{transform:rotate(45deg)}
details.gp>summary>b{flex:0 1 auto;min-width:0;max-width:calc(100% - 24px)} details.gp>summary:hover{background:var(--panel2)} .cnt{margin-left:auto;display:flex;gap:6px;flex-wrap:wrap} .cnt i{font-style:normal;font-size:13px;color:var(--mut);padding:1px 8px;border-radius:4px;background:var(--panel2)} .cnt i.ok{color:var(--ok)} .cnt i.warn{color:var(--warn)} .cnt i.bad{color:var(--bad);font-weight:700}
@media(min-width:900px){table.fx{table-layout:fixed;width:100%} table.fx td:first-child{overflow-wrap:anywhere;white-space:normal}}
tr.grp td{background:var(--panel2);color:var(--mut);font-size:12px;font-weight:700;letter-spacing:1px;text-transform:uppercase}
.tabs{display:flex;gap:6px;margin-bottom:14px;flex-wrap:wrap}.tabs a{padding:7px 14px;border:1px solid var(--line);color:var(--mut);text-decoration:none;font-size:14px;background:var(--panel)}.tabs a.on{border-color:var(--acc);color:var(--ink)}
.budget{display:block;height:5px;background:var(--line);margin-top:5px;min-width:90px}.budget i{display:block;height:5px;background:var(--acc)}.budget i.bad{background:var(--bad)}.budget i.warn{background:var(--warn)}
td.miss{color:var(--bad);font-weight:700} summary{cursor:pointer;padding:12px 18px;color:var(--mut)} dl.def{margin:0;padding:0 18px 14px} dl.def dt{font-weight:700;margin-top:8px} dl.def dd{margin:0;color:var(--mut)}
input[type=datetime-local]{width:100%;padding:8px 10px;background:var(--bg);color:var(--ink);border:1px solid var(--line);font-size:14px;color-scheme:var(--scheme,dark)}
.verdict.warn{border-color:var(--warn);background:var(--warnbg);color:var(--warn)} .bars i.slow{background:var(--warn)} .bars i.none{background:var(--line)}
.axis{display:flex;justify-content:space-between;color:var(--mut);font-size:12px;margin-top:4px}
@media(max-width:640px){.two{grid-template-columns:minmax(0,1fr)} .bars{gap:1px} td.r{text-align:left} td.r::before{content:attr(data-l) " ";color:var(--mut)} table.cards tr.grp:first-child{display:block}}</style>"""
_UPT = {"key": None}
_UPT_LOCK = threading.Lock()
UPT_TABS = (("/uptime", "Overview"), ("/uptime/sla", "Service levels"), ("/uptime/maintenance", "Maintenance"))
SLA_COLS = (("today", "Today"), ("week", "This week"), ("month", "This month"), ("30d", "30 days"), ("90d", "90 days"))


def uptime_data(cfg):
    """{"err": 说明} 或 {"cfg", "rows": [(Svc, 状态字典)], "data": sla.Data, …}。历史没变就用缓存（每 5 分钟才多一批）"""
    try:
        import uptime_probe as up
        import uptime_sla as sla
    except ImportError:
        return {"err": "The uptime monitor is not installed on this server yet."}
    if not os.path.exists(UPTIME_INI):
        return {"err": "The uptime monitor is not configured yet (uptime.ini is missing)."}
    uc, now = up.Cfg(UPTIME_INI), time.time()
    try:
        files = tuple(sorted((e.name, e.stat().st_mtime_ns, e.stat().st_size) for e in os.scandir(uc.history_dir)
                             if e.name.endswith(".jsonl") or e.name in ("maintenance.json", "reasons.json")))
    except FileNotFoundError:
        files = ()
    live = up.load_state(uc)
    un = live.get("unreached") or {}
    key = (os.stat(UPTIME_INI).st_mtime_ns, files, datetime.date.today(), tuple(sorted(un)))
    with _UPT_LOCK:
        if _UPT["key"] != key:
            data = sla.Data(uc, now)
            per = {n: {"a": now - n * 86400, "b": now} for n in (1, 7, 30)}
            by = {}
            for r in sla.recent(uc.history_dir, max(now - 86400, uc.count_from)):
                by.setdefault(r.get("svc"), []).append(r)
            st = {}
            for s in uc.all_services:
                x = {f"a{n}": data.stat(s, p) for n, p in per.items()}
                st[s.key] = {"a1": x["a1"]["avail"], "a7": x["a7"]["avail"], "a30": x["a30"]["avail"], **{f"m{n}": x[f"a{n}"]["up"] + x[f"a{n}"]["down"] for n in per}, "incs": x["a30"]["incs"],
                             "bars": sla.daily(data.tl[s.key], data.W[s.key], per[30], now)[-30:], "day": by.get(s.key, []),
                             "sla": {k: data.stat(s, sla.period(k, now)) for k, _ in SLA_COLS}}
            _UPT.update(key=key, st=st, data=data, month=sla.build(data, "month", True))
        st, data, month = _UPT["st"], _UPT["data"], _UPT["month"]
    rows, last = [], 0
    for s in uc.all_services:
        x = dict(st[s.key], kind="na", word="No data yet", down=False, maint=sla.in_maint(data.maint, s.key, now))
        segs = data.tl[s.key]["segs"]
        e = x["last"] = x["day"][-1] if x["day"] else ({"t": segs[-1][0], "st": "up"} if segs else None)
        inc = data.tl[s.key]["incs"][-1] if data.tl[s.key]["incs"] else None
        # 现在这个状态从什么时候开始
        x["since"] = (inc["start"] if inc["ongoing"] else inc["end"]) if inc else (segs[0][0] if segs else None)
        if e:
            last = max(last, e["t"])
        if not s.enabled:
            x["word"] = "Paused"
        elif s.key in un:           # 从这台机器还没打开过：不算故障，也不能悄悄当成没事
            q = un[s.key]
            last = max(last, q["t"])
            x.update(kind="warn", word="Not reachable from this server yet", unreached=True, since=q.get("since"), last={"t": q["t"], "st": "down", "err": q.get("err"), "why": q.get("why")})
        elif e and now - e["t"] > sla.MAX_GAP:
            x.update(kind="warn", word="No recent data", stuck=inc["start"] if uc.enabled and inc and not inc["over"] else 0)      # 坏着的时候检查停了：没有看到它好，问题还开着
        elif e and e["st"] == "down":
            x["down"] = bool(inc and inc["ongoing"])        # 和告警同一口径：连续 fail_runs 轮才算 down
            x.update(kind="bad", word="Down") if x["down"] else x.update(kind="warn", word="Failed once")
        elif e:
            x.update(kind="warn", word="Slow") if e["st"] == "slow" else x.update(kind="ok", word="Up")
        rows.append((s, x))
    out = getattr(cfg, "left_out", ())
    if out:                         # NOC 画面不放的那几页（[noc] 代号 = hide）
        rows = [(s, x) for s, x in rows if s.key not in out]
        mr = [(s, x) for s, x in month["rows"] if s.key not in out]
        month = dict(month, rows=mr, total=sla.merge([x for _, x in mr]), fc={k: f for k, f in month["fc"].items() if k not in out})
    return {"cfg": uc, "rows": rows, "last": last, "now": now, "up": up, "sla": sla, "data": data, "month": month, "net": live.get("monitor_net")}


def _upt_tabs(on):
    return '<div class="tabs">' + "".join(f'<a href="{u}"{" class=on aria-current=page" if u == on else ""}>{n}</a>' for u, n in UPT_TABS) + "</div>"


def _upt_ms(v):
    return "—" if v is None else (f"{v} ms" if v < 1000 else f"{v / 1000:.1f} s")


def _seen(x, n):
    """这段时间只量了一部分：写量了多久"""
    m = x.get(f"m{n}") or 0
    return f", {blreport.span(m)} measured" if 0 < m < .95 * n * 86400 else ""


def _part(x, n):
    from uptime_sla import pct
    t = _seen(x, n)
    return pct(x[f"a{n}"]) + (f' <small class="muted" title="Only {t[2:]}">({t[2:].removesuffix(" measured")})</small>' if t else "")


def _upt_strip(x, wide=False):
    bits, bad = [], 0
    for d, dn, n in x["bars"]:
        c, w = ("none", "no data") if not n else (("ok", "no downtime") if dn < 1 else ("warn" if dn < 1800 else "bad", f"{ago(dn)} down"))
        bad += dn >= 1
        bits.append(f'<i class="{c}" title="{d:%d %b}: {w}"></i>')
    return f'<span class="strip{" wide" if wide else ""}" role="img" aria-label="{bad} of the last 30 days had downtime">{"".join(bits)}</span>'


def _upt_out(u, incs, name=True):
    """故障表：incs = [(开始, 时长秒或 None = 还没恢复, 原因, 服务名)]"""
    if not incs:
        return '<div class="in muted">No outage recorded.</div>'
    return ('<div class="scroll"><table class="cards"><tr>' + ("<th>Service</th>" if name else "") + "<th>Started</th><th>Lasted</th><th>Reason</th></tr>" + "".join(
        "<tr>" + (f"<td>{esc(n)}</td>" if name else "") + f'<td class="mono">{when(b)}</td><td>{pill("Ongoing", "bad") if e is None else esc(u["sla"].dur(e))}</td>'
        f'<td class="wrap">{esc(u["up"].cause(c))}</td></tr>' for b, e, c, n in incs) + "</table></div>")


def _upt_verdict(u):
    on = [(s, x) for s, x in u["rows"] if s.enabled]
    down = [s for s, x in on if x["down"]]
    if not u["cfg"].enabled:
        return '<div class="verdict warn">Checking is switched off. Nothing below is being updated.</div>'
    if not on:
        return '<div class="verdict warn">Every login page is paused.</div>'
    if u.get("net"):
        return (f'<div class="verdict bad">This server has no working internet connection since {when(u["net"])}: no login page and no public site opens. '
                'This time is shown as no data, not as downtime.</div>')
    if not u["last"]:
        return f'<div class="verdict warn">Waiting for the first check. It runs every {u["up"].every(u["cfg"])}.</div>'
    if u["now"] - u["last"] > 900:
        return (f'<div class="verdict bad">Checking has stopped: last check was {ago(u["now"] - u["last"])} ago ({when(u["last"])}). '
                'Everything below may be out of date.</div>')
    if down:
        return f'<div class="verdict bad">{len(down)} of {len(on)} login pages down</div>'
    wait = sum(1 for _, x in on if x.get("unreached"))
    odd = sum(1 for _, x in on if x["kind"] != "ok") - wait
    if wait and not odd:
        return (f'<div class="verdict warn">Waiting for network access: {wait} of {len(on)} login pages cannot be opened from this server yet.'
                + (f' The other {len(on) - wait} are up.' if wait < len(on) else "") + '</div>')
    if odd:
        return f'<div class="verdict warn">No confirmed outage. {odd} of {len(on)} login pages slow, unconfirmed or without data.</div>'
    return f'<div class="verdict">All {len(on)} login pages up</div>'


def uptime_live(u):
    if "err" in u:
        return f'<div class="msg err">{esc(u["err"])}</div>'
    pct, rows, on = u["sla"].pct, u["rows"], [(s, x) for s, x in u["rows"] if s.enabled]
    incs = sorted(((i["start"], None if i["ongoing"] else i["down"], i["err"], s.name) for s, x in on for i in x["incs"]), key=lambda i: -i[0])
    m = [x["sla"]["month"] for _, x in on if x["sla"]["month"]["kind"] != "na"]
    n_miss = sum(1 for x in m if x["kind"] == "bad")
    n_down = sum(1 for _, x in on if x["down"])

    def kpi(n, label, kind=""):
        return f'<div class="kpi"><div class="n mono {kind}">{n}</div><div class="l">{label}</div></div>'
    kpis = ('<div class="kpis">' + kpi(f'{sum(1 for _, x in on if x["kind"] == "ok")}/{len(on)}', "Up now") + kpi(n_down, "Down now", "bad" if n_down else "ok")
            + kpi(f"{len(m) - n_miss}/{len(m)}" if m else "—", "Within target, this month", "bad" if n_miss else "") + kpi(len(incs), "Outages, 30 days") + "</div>")
    att = "".join(
        f'<div class="prob"><div class="who"><a href="/uptime?s={urllib.parse.quote(s.key)}">{esc(s.name)}</a><br><span class="muted">since {when(x["since"])}{" (maintenance)" if x["maint"] else ""}</span></div>'
        f'<div class="d">{pill("Down", "bad")} {esc(u["up"].cause(x["last"].get("err")))}<br><span class="muted">First: {esc(u["up"].action(x["last"].get("err")))}</span></div></div>'
        for s, x in on if x["down"])
    un = [(s, x) for s, x in on if x.get("unreached")]
    if n_down > 1:
        att = '<div class="prob muted">Several pages down together usually means the network path or this server, not every service at once.</div>' + att
    if att:
        att = f'<div class="card"><h3>Needs attention<span>{n_down} down</span></h3>{att}</div>'
    if un:          # 还没打开过的合成一块，按原因归类，不一页一块
        why = {}
        for s, x in un:
            why.setdefault(u["up"].cause(x["last"].get("err")), []).append(s.name)
        att += (f'<details class="card gp" data-k="unreached"><summary><b>{len(un)} of {len(on)} pages not reachable from this server yet</b>'
                '<span class="muted">Not counted as downtime, no alert</span></summary><div class="in">'
                '<p style="margin-top:0">These pages have never opened from this server. Usually a firewall on the path must allow it first. They start counting by themselves the first time they open.</p>'
                + "".join(f'<p style="margin:6px 0"><b>{esc(w)}</b> ({len(L)})<br><span class="muted">{esc(", ".join(L))}</span></p>' for w, L in sorted(why.items(), key=lambda i: -len(i[1])))
                + "</div></details>")

    def tr(s, x):
        e = x["last"] or {}
        cd = e.get("cert_days")
        since = x["since"] and s.enabled and x["kind"] in ("ok", "bad")
        return (f'<tr data-s="{esc((s.name + " " + s.group + " " + s.host).lower())}" data-f="{"problem" if s.enabled and x["kind"] != "ok" else ("paused" if not s.enabled else "")}">'
                f'<td><a href="/uptime?s={urllib.parse.quote(s.key)}">{esc(s.name)}</a></td><td>{pill("Not reachable yet" if x.get("unreached") else x["word"], x["kind"])}'
                + (f' <span class="muted">{ago(u["now"] - x["since"])}</span>' if since else "") + (" " + pill("Maintenance", "na") if x["maint"] else "") + '</td>'
                f'<td class="r mono" data-l="Response">{_upt_ms(e.get("ms")) if e and e["st"] != "down" else "—"}</td>'
                f'<td class="r mono" data-l="24 h">{_part(x, 1)}</td><td class="r mono" data-l="7 days">{_part(x, 7)}</td><td class="r mono" data-l="30 days">{_part(x, 30)}</td>'
                f'<td class="r" data-l="Certificate">{"—" if cd is None else (pill(f"{cd} days", "bad" if cd < 7 else "warn") if cd < 14 else f"{cd} days")}</td><td>{_upt_strip(x)}</td></tr>')

    def rank(x):
        return 0 if x["down"] else (1 if x["kind"] != "ok" and not x.get("unreached") else (2 if x.get("unreached") else 3))
    groups = {}
    for s, x in on:
        groups.setdefault(s.group or "Other", []).append((s, x))
    blocks = []
    for g, L in groups.items():
        L.sort(key=lambda i: rank(i[1]))            # 有问题的排最前，其余照清单的顺序
        c = [sum(1 for _, x in L if rank(x) == i) for i in range(4)]
        words = [f'<i class="bad">{c[0]} down</i>'] * bool(c[0]) + [f'<i class="warn">{c[1]} to check</i>'] * bool(c[1]) + [f'<i>{c[2]} not reachable yet</i>'] * bool(c[2])
        words.append(f'<i class="{"ok" if c[3] else ""}">{"all " + str(len(L)) if c[3] == len(L) else str(c[3]) + " of " + str(len(L))} up</i>')
        blocks.append((0 if c[0] else (1 if c[1] else 2), g, "".join(words), L, bool(c[0] or c[1]) or len(on) <= 8))
    blocks.sort(key=lambda i: i[0])
    off = [(s, x) for s, x in rows if not s.enabled]
    if off:
        blocks.append((9, "Paused", f"<i>{len(off)} not checked</i>", off, False))
    cols = "".join(f'<col style="width:{w}%">' for w in (20, 17, 8, 8, 8, 8, 10, 21))
    t = "".join(f'<details class="gp" data-k="g-{esc(g)}"{" open data-d" if o else ""}><summary><b>{esc(g)}</b><span class="cnt">{w}</span></summary>'
                f'<div class="scroll"><table class="cards fx"><colgroup>{cols}</colgroup><tr><th>Page</th><th>Status</th><th class="r">Response</th><th class="r">24 h</th><th class="r">7 days</th><th class="r">30 days</th><th class="r">Certificate</th><th>Last 30 days</th></tr>'
                + "".join(tr(s, x) for s, x in L) + "</table></div></details>" for _, g, w, L, o in blocks)
    mail = "Alert mail is on" if u["cfg"].mail_to else "Recording only, no alert mail"
    return f"""{_upt_verdict(u)}{kpis}{att}
<div class="card"><h3>Login pages<span>{f'last check {ago(u["now"] - u["last"])} ago · ' if u["last"] else ""}{mail}</span></h3>
{t}
<div class="in hint">Each page is opened every {u["up"].every(u["cfg"])} and never signed in to. Down = {u["cfg"].fail_runs} failed checks in a row.
Bars, one per day: short green = no downtime, medium amber = under 30 minutes, tall red = 30 minutes or more, line = no data. <a href="/settings/pages">Add or edit login pages</a></div></div>
<div class="card"><h3>Outages<span>last 30 days{f", newest 20 of {len(incs)}" if len(incs) > 20 else ""}</span></h3>{_upt_out(u, incs[:20])}</div>"""


def uptime_page(u, sess, nonce):
    body = UPT_CSS + _upt_tabs("/uptime") + _tools("Search service", (("", "All"), ("problem", "Problems"), ("paused", "Paused"))) + f'<div id="live">{uptime_live(u)}</div>'
    return page("Uptime · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/uptime", nonce)


def uptime_service_page(u, sess, key, nonce):
    hit = [r for r in u.get("rows", []) if r[0].key == key]
    if not hit:
        return None
    (s, x), pct, now = hit[0], u["sla"].pct, u["now"]
    e = x["last"] or {}
    ok = sorted(r["ms"] for r in x["day"] if r["st"] != "down" and r.get("ms") is not None)
    # 24 小时响应时间：96 格，每格 15 分钟，取最慢的一次；这一格里失败过就是整格红
    cells = [[] for _ in range(96)]
    for r in x["day"]:
        cells[min(95, max(0, int((r["t"] - (now - 86400)) // 900)))].append(r)
    top = max(ok or [1]) or 1
    bars = []
    for i, c in enumerate(cells):
        t = time.strftime("%H:%M", time.localtime(now - 86400 + i * 900))
        if not c:
            bars.append(f'<i class="none" style="height:2px" title="{t}: no data"></i>')
        elif any(r["st"] == "down" for r in c):
            bars.append(f'<i class="bad" title="{t}: check failed"></i>')
        else:
            m = max(r.get("ms", 0) for r in c)
            bars.append(f'<i{" class=slow" if any(r["st"] == "slow" for r in c) else ""} style="height:{max(3, m / top * 100):.0f}%" title="{t}: {_upt_ms(m)}"></i>')

    def kpi(n, label):
        return f'<div class="kpi"><div class="n mono">{n}</div><div class="l">{label}</div></div>'
    # 各阶段在历史里是累计毫秒，这里换成每一步自己的耗时
    steps, prev = "", 0
    for k, n in (("dns_ms", "Name lookup"), ("tcp_ms", "Connect"), ("tls_ms", "Secure connection"), ("ttfb_ms", "Page answers")):
        if e.get(k) is not None:
            steps += f'<tr><td>{n}</td><td class="mono">{_upt_ms(e[k] - prev)}</td></tr>'
            prev = e[k]
    facts = (f'<tr><td>Checked</td><td>{when(e["t"])}, {ago(now - e["t"])} ago</td></tr>' if e else '<tr><td colspan="2" class="muted">Not checked yet</td></tr>')
    if e.get("err"):
        facts += f'<tr><td>Reason</td><td class="wrap">{esc(u["up"].cause(e["err"]))}{esc(" (" + e["why"] + ")") if e.get("why") else ""}</td></tr>'
    if e.get("code"):
        facts += f'<tr><td>Answer</td><td>HTTP {e["code"]}</td></tr>'
    facts += steps
    if e.get("cert_days") is not None:
        facts += f'<tr><td>Certificate</td><td>{e["cert_days"]} days left</td></tr>'
    act = (f'<div class="verdict bad">Down since {when(x["since"])}: {esc(u["up"].cause(e.get("err")))}<br>'
           f'<span style="font-weight:400">{esc(u["up"].action(e.get("err")))}</span></div>') if x["down"] else ""
    incs = [(i["start"], None if i["ongoing"] else i["down"], i["err"], s.name) for i in reversed(x["incs"])]
    m = x["sla"]["month"]
    facts_m = "".join(f"<tr><td>{a}</td><td>{b}</td></tr>" for a, b in (
        ("Status", pill(m["status"], m["kind"])), ("Availability", f'{pct(m["avail"])} (target {m["target"]:g}%)'), ("Downtime", u["sla"].down_words(m)),
        ("Allowance left", _upt_left(u, m)), ("Incidents", len(m["incs"]))))
    body = f"""{UPT_CSS}<div class="crumb"><a href="/uptime">&lsaquo; Back to uptime</a> <a href="/settings/pages?edit={urllib.parse.quote(s.key)}">Edit this page</a></div><h2>{esc(s.name)}</h2>
<p class="muted" style="margin-top:0"><span class="mono" style="overflow-wrap:anywhere">{esc(s.url)}</span><br>{pill(x["word"], x["kind"])}</p>{act}
<div class="kpis">{kpi(pct(x["a1"]), "24 hours" + _seen(x, 1))}{kpi(pct(x["a7"]), "7 days" + _seen(x, 7))}{kpi(pct(x["a30"]), "30 days" + _seen(x, 30))}{kpi(_upt_ms(ok[len(ok) // 2]) if ok else "—", "Typical response, 24 h")}</div>
<div class="grid"><div><div class="card"><h3>Response time<span>last 24 hours, slowest {_upt_ms(top) if ok else "—"}</span></h3><div class="in">
<div class="bars" role="img" aria-label="Response time per 15 minutes, last 24 hours">{"".join(bars)}</div><div class="axis"><span>{when(now - 86400)}</span><span>now</span></div>
<div class="legend"><span>Blue = slowest answer in 15 minutes</span><span>Amber = over {_upt_ms(u["cfg"].slow_ms)}</span><span>Full-height red = check failed</span></div></div></div>
<div class="card"><h3>Last 30 days<span>one bar per day</span></h3><div class="in">{_upt_strip(x, True)}</div></div>
<div class="card"><h3>Outages<span>last 30 days</span></h3>{_upt_out(u, incs[:30], False)}</div></div>
<div><div class="card"><h3>This month</h3><div class="scroll"><table>{facts_m}</table></div></div>
<div class="card"><h3>Last check</h3><div class="scroll"><table>{facts}</table></div></div></div></div>"""
    return page(f"{s.name} · NOC Monitoring & Reporting", body, sess["user"], sess["csrf"], "/uptime", nonce)


def _upt_left(u, m):
    if m["kind"] == "na":
        return "—"
    d = u["sla"].dur
    return (f'{d(m["left"])} of {d(m["budget"])}' if m["left"] >= 0 else f'used up, {d(-m["left"])} over')


def uptime_maint_page(u, sess, flash, nonce):
    if "err" in u:
        body = f'<div class="msg err">{esc(u["err"])}</div>'
    else:
        now, csrf = u["now"], esc(sess["csrf"])
        names = {"*": "All services", **{s.key: s.name for s in u["cfg"].all_services}}
        rows = ""
        for m in sorted(u["data"].maint, key=lambda m: -m["start"])[:200]:
            st = (("Removed", "na") if m.get("removed") else ("Planned", "na") if m["start"] > now else ("In progress", "warn") if m["end"] > now else ("Finished", "ok"))
            late = "" if m["created"] <= m["start"] else "<br>" + pill("Entered after the start", "warn")
            who = f'{esc(m.get("by", ""))}, {when(m["created"])}' + (f'<br>removed by {esc(m["removed"]["by"])}, {when(m["removed"]["t"])}' if m.get("removed") else "")
            btn = "" if m.get("removed") else (f'<form method="post" action="/uptime/maintenance" style="margin:0"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="remove" value="{esc(m["id"])}">'
                                               f'<button class="danger" aria-label="Remove maintenance for {esc(names.get(m["svc"], m["svc"]))}">Remove</button></form>')
            rows += (f'<tr><td>{esc(names.get(m["svc"], m["svc"]))}</td><td>{pill(*st)}{late}</td><td class="mono">{when(m["start"])}<br>{when(m["end"])}</td><td>{esc(u["sla"].dur(m["end"] - m["start"]))}</td>'
                     f'<td class="wrap">{esc(m["why"])}</td><td class="muted">{who}</td><td>{btn}</td></tr>')
        opt = "".join(f'<option value="{esc(k)}">{esc(n)}</option>' for k, n in names.items())
        t0 = (int(now) // 3600 + 1) * 3600
        f = "%Y-%m-%dT%H:%M"
        body = f"""<div class="card"><h3>Record planned maintenance</h3><div class="in"><form method="post" action="/uptime/maintenance"><input type="hidden" name="csrf" value="{csrf}">
<div class="row"><label class="t" for="m1">Service</label><select id="m1" name="svc">{opt}</select></div>
<div class="two"><div class="row"><label class="t" for="m2">Start ({esc(u["cfg"].tz)})</label><input type="datetime-local" id="m2" name="start" value="{time.strftime(f, time.localtime(t0))}" required></div>
<div class="row"><label class="t" for="m3">End ({esc(u["cfg"].tz)})</label><input type="datetime-local" id="m3" name="end" value="{time.strftime(f, time.localtime(t0 + 7200))}" required></div></div>
<div class="row"><label class="t" for="m4">Reason</label><input type="text" id="m4" name="why" maxlength="120" required placeholder="Change number and what is being done"></div>
<div class="row hint">This time is left out of availability and downtime, and no down alert is sent for it. A page still down when the window ends is alerted then. The reason is printed in management reports, so leave out host names and addresses.</div>
<div class="row"><button>Save</button></div></form></div></div>
<div class="card"><h3>Maintenance records<span>newest first</span></h3><div class="scroll"><table class="cards"><tr><th>Service</th><th>State</th><th>Start / end</th><th>Length</th><th>Reason</th><th>Entered by</th><th></th></tr>
{rows or "<tr><td colspan=7 class=muted>Nothing recorded yet</td></tr>"}</table></div></div>"""
    return page("Maintenance · NOC Monitoring & Reporting", UPT_CSS + _upt_tabs("/uptime/maintenance") + _msgs(flash) + body, sess["user"], sess["csrf"], "/uptime", nonce)


def uptime_maint_save(cfg, user, f):
    """→ (种类, 提示)。只写 maintenance.json；删除只做标记，记录留着"""
    u = uptime_data(cfg)
    if "err" in u:
        return "err", u["err"]
    sla, d, now = u["sla"], u["cfg"].history_dir, time.time()
    if f.get("remove"):
        hit = [m for m in u["data"].maint if m["id"] == f["remove"] and not m.get("removed")]
        if not hit:
            return "err", "That record no longer exists"
        sla.maint_update(d, lambda xs: [dict(m, removed={"by": user, "t": round(now)}) if m["id"] == hit[0]["id"] else m for m in xs])
        return "ok", "Removed. That time counts towards availability again"
    why = re.sub(r"[^\w .,:;()/#@+\-]", " ", f.get("why") or "").strip()[:120]
    try:
        a, b = (time.mktime(time.strptime(f.get(k) or "", "%Y-%m-%dT%H:%M")) for k in ("start", "end"))
    except (ValueError, OverflowError):
        return "err", "Not saved: start and end must be a date and a time"
    if f.get("svc") != "*" and f.get("svc") not in {s.key for s in u["cfg"].all_services}:
        return "err", "Not saved: unknown service"
    if not why:
        return "err", "Not saved: a reason is required"
    if b <= a or b - a > 14 * 86400:
        return "err", "Not saved: the end must be after the start, 14 days at most"
    item = {"id": secrets.token_hex(6), "svc": f["svc"], "start": round(a), "end": round(b), "why": why, "by": user, "created": round(now)}
    sla.maint_update(d, lambda xs: xs + [item])
    return "ok", f"Saved: {when(a)} to {when(b)}" + (". It is marked as entered after the start" if a < now else "")


def uptime_report(cfg, p, f, nonce=""):
    """→ (文件名, 内容, 类型)；时段不对抛 ValueError"""
    u = uptime_data(cfg)
    if "err" in u:
        raise ValueError(u["err"])
    sla, now = u["sla"], time.time()
    with _UPT_LOCK:
        r = sla.build(sla.Data(u["cfg"], now, sla.months_for(p, now)), p)
    if f == "services":
        return f'availability-{r["p"]["key"]}-services.csv', sla.csv_services(r), "text/csv; charset=utf-8"
    if f == "incidents":
        return f'availability-{r["p"]["key"]}-incidents.csv', sla.csv_incidents(r), "text/csv; charset=utf-8"
    return None, sla.render(r, banner=u["up"].banner_uri(u["cfg"]), nonce=nonce), "text/html; charset=utf-8"
# =========================================================================== Uptime —— 结束


# =========================================================================== Settings 框架 —— 开始（各模块共用）
class Field:
    """一个可以在网页上改的设置。kind: bool / int / float / choice / text / emails / hours / time / url
    opt: lo hi（int、float）、choices=[(值, 显示)]、regex + hint（text、choice 以外的格式）、maxlen、unit、help、required、
         datalist=[…]、card=卡片标题、table=表格标题 + row=行名（同一个 table 的字段排成一张表，label 是列名）"""

    def __init__(self, sec, key, label, kind="text", default="", **opt):
        self.sec, self.key, self.label, self.kind, self.default, self.opt = sec, key, label, kind, str(default), opt
        self.name = f"{sec}|{key}"
        self.title = f'{opt["row"]}: {label}' if opt.get("row") else label


class MapField:
    """整个段落的键就是数据（例如 [dnsbl]）：网页上可以逐行加、改、删。bare = 允许只有键没有 “=”"""

    def __init__(self, sec, label, key_label="Key", value_label="Value", key_regex=r"[^\s=#;\[][^=\r\n#;]{0,199}", value_regex=r"[^\r\n]{0,300}", bare=False, help=""):
        self.sec, self.label, self.key_label, self.value_label = sec, label, key_label, value_label
        self.key_regex, self.value_regex, self.bare, self.help = key_regex, value_regex, bare, help


class SettingsError(Exception):
    pass


class IniSettings:
    """在网页上改一个 ini 文件。保存前先检查整份新内容；有锁、备份、原子替换；每次改动记录谁、何时、旧值、新值，可以还原。
    fields / maps: 列表，或 fn(ini 内容) -> 列表        check(新内容) -> 错误文字或 None
    preview(旧内容, 新内容) -> HTML 或 ""（确认页显示；live=True 时编辑时也实时显示）      after_save(新内容)"""
    DENY = re.compile(r"(?i)(passw|secret|token|access_?key|api_?key|key_file|private|ping_url|webhook|username)")

    def __init__(self, path, log_dir, fields, check, preview=None, after_save=None, maps=(), live=False, note=""):
        self.path, self.log_dir, self.check, self.preview, self.after_save, self.live, self.note = path, log_dir, check, preview, after_save, live, note
        self._fields, self._maps = fields, maps

    def fields(self, text):
        L = self._fields(text) if callable(self._fields) else self._fields
        for f in L:
            if self.DENY.search(f.key):
                raise ValueError(f"[{f.sec}] {f.key} must not be a web setting")
        return L

    def maps(self, text):
        return self._maps(text) if callable(self._maps) else self._maps

    # ---- 读
    def read(self):
        with open(self.path, encoding="utf-8", newline="") as f:
            text = f.read()
        return text, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def _span(L, sec):
        """段落的行范围 (标题行, 结束行)；没有这一段 = None"""
        a = next((i for i, x in enumerate(L) if x.strip().lower() == f"[{sec}]".lower()), None)
        if a is None:
            return None
        return a, next((i for i in range(a + 1, len(L)) if L[i].startswith("[")), len(L))

    @staticmethod
    def _items(L, a, b):
        """[(第几行, 占几行, 键, 值)]；值 None = 只有键。续行（缩进）算在一起；行尾 “ # 注释” 去掉"""
        out, i = [], a + 1
        while i < b:
            x = L[i]
            if not x.strip() or x.lstrip()[0] in "#;":
                i += 1
                continue
            j = i + 1
            while j < b and L[j][:1] in " \t" and L[j].strip():
                j += 1
            k, eq, v = x.partition("=")
            parts = [v] + L[i + 1:j]
            v = "\n".join(re.split(r"(?:^|\s)[#;]", p.rstrip("\r"), maxsplit=1)[0].strip() for p in parts).strip()
            out.append((i, j - i, re.split(r"\s[#;]", k.rstrip("\r"), maxsplit=1)[0].strip(), v if eq else None))
            i = j
        return out

    def raw(self, text):
        L, out = text.split("\n"), {}
        for x in L:
            m = re.match(r"\[([^\]]+)\]", x)
            if m and m.group(1).lower() not in out:
                s = self._span(L, m.group(1))
                out[m.group(1).lower()] = {k: v for _, _, k, v in self._items(L, *s)} if s else {}
        return out

    @staticmethod
    def _get(raw, sec, key):
        return next((v for k, v in raw.get(sec.lower(), {}).items() if k.lower() == key.lower()), None)

    def current(self, text):
        """{字段名: 显示用的值}（没写或写空 = 默认值）"""
        raw, out = self.raw(text), {}
        for f in self.fields(text):
            v = re.sub(r"\s*\n\s*", " ", self._get(raw, f.sec, f.key) or "") or f.default
            out[f.name] = ("yes" if blmon.truthy(v) else "no") if f.kind == "bool" else v
        return out

    # ---- 检查提交的值
    @staticmethod
    def clean(f, v):
        """→ 规范化后的值；"" = 用默认值。不合格抛 SettingsError"""
        v, o = (v or "").strip(), f.opt
        if f.kind == "bool":
            return "yes" if v == "yes" else "no"
        if not v:
            if o.get("required"):
                raise SettingsError("is required")
            return ""
        if re.search(r"[\x00-\x1f\x7f]", v) or len(v) > o.get("maxlen", 500):
            raise SettingsError(f'must be one line, at most {o.get("maxlen", 500)} characters')
        if re.search(r"(^|\s)[#;]", v):
            raise SettingsError("must not contain # or ; after a space")
        if f.kind in ("int", "float"):
            if not re.fullmatch(r"-?\d{1,9}" if f.kind == "int" else r"-?\d{1,9}(\.\d{1,4})?", v):
                raise SettingsError("must be a whole number" if f.kind == "int" else "must be a number with at most 4 decimals")
            n = int(v) if f.kind == "int" else float(v)
            if not o["lo"] <= n <= o["hi"]:
                raise SettingsError(f'must be between {o["lo"]} and {o["hi"]}')
            return str(n) if f.kind == "int" else f"{n:.4f}".rstrip("0").rstrip(".")
        if f.kind == "choice" and v not in [str(c) for c, _ in o["choices"]]:
            raise SettingsError("is not one of the choices")
        if f.kind == "emails":
            L = [x for x in re.split(r"[,;\s]+", v) if x]
            bad = [x for x in L if not re.fullmatch(r"[A-Za-z0-9._%+\-]{1,64}@([A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24}", x)]
            if bad or len(L) > 20:
                raise SettingsError(f"has an address that is not valid: {bad[0][:60]}" if bad else "has more than 20 addresses")
            return ", ".join(dict.fromkeys(L))
        if f.kind == "hours":
            L = [x for x in re.split(r"[,\s]+", v) if x]
            if any(not re.fullmatch(r"\d{1,2}", x) or int(x) > 23 for x in L):
                raise SettingsError("must be hours from 0 to 23, for example 8, 20")
            return ", ".join(str(x) for x in sorted({int(x) for x in L}))
        if f.kind == "time":
            if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v):
                raise SettingsError("must be a time such as 08:00")
        if f.kind == "url":
            u = urllib.parse.urlsplit(v)
            if u.scheme != "https" or not u.hostname or u.username or re.search(r"[\s\"'<>]", v):
                raise SettingsError("must be an https:// address without a user name")
        if o.get("regex") and not re.fullmatch(o["regex"], v):
            raise SettingsError(o.get("hint") or "has characters that are not allowed")
        return v

    def submitted(self, text, form):
        """→ (显示用的值, 错误 {字段名: 文字}, 改动 [{sec, key, label, old, new}])；old / new = None 表示没有这一行"""
        raw, cur, vals, errs, ch = self.raw(text), self.current(text), {}, {}, []
        for f in self.fields(text):
            v = form.get(f.name, "")
            vals[f.name] = v
            try:
                new = self.clean(f, v)
            except SettingsError as e:
                errs[f.name] = f"{f.title} {e}"
                continue
            vals[f.name] = new or f.default
            try:                    # 文件里的写法可能不同（08,20 / 99.90 / 多行收件人），意思一样就不算改动
                was = self.clean(f, cur[f.name]) or f.default
            except SettingsError:
                was = cur[f.name]
            if (new or f.default) != was:
                ch.append({"sec": f.sec, "key": f.key, "label": f.title, "old": self._get(raw, f.sec, f.key), "new": new or None})
        for m in self.maps(text):
            # 含密码类名字的键不显示，也绝不能因此被当成“已删除”
            now = {k: re.sub(r"\s*\n\s*", " ", v or "") for k, v in raw.get(m.sec.lower(), {}).items() if not self.DENY.search(k)}
            want, i = {}, 0
            while f"map|{m.sec}|k|{i}" in form:
                k, v = form[f"map|{m.sec}|k|{i}"].strip(), form.get(f"map|{m.sec}|v|{i}", "").strip()
                gone, i = form.get(f"map|{m.sec}|d|{i}") == "yes", i + 1
                if gone or not k:
                    continue
                if not re.fullmatch(m.key_regex, k) or self.DENY.search(k):
                    errs[f"{m.sec}|{k}"] = f"{m.label}: “{k[:60]}” is not a valid entry"
                elif not re.fullmatch(m.value_regex, v) or re.search(r"(^|\s)[#;]", v) or (not v and not m.bare):
                    errs[f"{m.sec}|{k}"] = f"{m.label}: the value for “{k[:60]}” is not valid"
                elif k.lower() in {x.lower() for x in want}:
                    errs[f"{m.sec}|{k}"] = f"{m.label}: “{k[:60]}” is listed twice"
                want[k] = v
            if i == 0:
                continue            # 这次提交里没有这张表，不能当成全部删掉
            for k in list(now) + [k for k in want if k not in now]:
                old, new = now.get(k), want.get(k)
                if k in now and k in want and old == new:
                    continue
                ch.append({"sec": m.sec, "key": k, "label": f"{m.label}: {k}", "old": old, "new": new, "map": 1, "bare": int(m.bare)})
        return vals, errs, ch

    # ---- 写
    def apply(self, text, ch):
        nl = "\r" if "\r\n" in text else ""
        L = text.split("\n")
        for c in ch:
            span = self._span(L, c["sec"])
            if c.get("section"):            # 整段加 / 删（例如一个登录页）
                if span:
                    items = self._items(L, *span)
                    end = items[-1][0] + items[-1][1] if items else span[0] + 1
                    while end < len(L) and not L[end].strip():
                        end += 1
                    del L[span[0]:end]
                if c["new"] is not None:
                    while L and not L[-1].strip():
                        L.pop()
                    L += [nl, f"[{c['sec']}]{nl}"] + [f"{k} = {v}{nl}" for k, v in c["new"].items()] + [""]
                continue
            if span is None:
                if c["new"] is None:
                    continue
                while L and not L[-1].strip():
                    L.pop()
                L += [nl, f"[{c['sec']}]{nl}", nl]
                span = self._span(L, c["sec"])
            same = (lambda k: k == c["key"]) if c.get("map") else (lambda k: k.lower() == c["key"].lower())
            hit = next(((i, n) for i, n, k, _ in self._items(L, *span) if same(k)), None)
            line = [] if c["new"] is None else [(c["key"] if c.get("bare") and not c["new"] else f"{c['key']} = {c['new']}") + nl]
            if hit:
                L[hit[0]:hit[0] + hit[1]] = line
            else:
                b = span[1]
                while b > span[0] + 1 and not L[b - 1].strip():
                    b -= 1
                L[b:b] = line
        return "\n".join(L)

    def write_problem(self):
        """Web 服务的用户写不了这个文件时返回说明"""
        if not os.path.exists(self.path):
            return "The settings file does not exist yet."
        if not os.access(self.path, os.W_OK) or not os.access(self.log_dir, os.W_OK):
            return "The Web UI user has no permission to write the settings file, so these settings are read-only here."
        return ""

    def _write(self, text):
        st = os.stat(self.path)
        bdir = os.path.join(self.log_dir, "settings-backup")
        os.makedirs(bdir, mode=0o700, exist_ok=True)
        base = os.path.basename(self.path)
        with open(self.path, "rb") as f:
            old = f.read()
        fd = os.open(os.path.join(bdir, f"{base}.{time.strftime('%Y%m%d-%H%M%S')}.{secrets.token_hex(2)}"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(old)
        for x in sorted(n for n in os.listdir(bdir) if n.startswith(base + "."))[:-50]:
            os.remove(os.path.join(bdir, x))
        tmp, ok = self.path + ".tmp-web", False
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.chown(tmp, st.st_uid, st.st_gid)
            os.chmod(tmp, st.st_mode & 0o7777)
            os.replace(tmp, self.path)
            ok = True
        except PermissionError:         # 换不了属主或目录不可写：保住属主和权限，直接写原文件（上面已有备份）
            pass
        finally:
            if not ok and os.path.exists(tmp):
                os.remove(tmp)
        if not ok:
            with open(self.path, "r+", encoding="utf-8", newline="") as f:
                f.write(text)
                f.truncate()

    def _commit(self, user, make, rev=None, undo=None):
        """锁住 → make(当前内容) 得到改动 → 检查 → 写 → 记录。返回改动列表"""
        if self.write_problem():
            raise SettingsError(self.write_problem())
        with open(os.path.join(self.log_dir, "settings.lock"), "w") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            text, now = self.read()
            if rev is not None and rev != now:
                raise SettingsError("Not saved: someone else changed the settings after you opened this page. Check the current values and try again")
            ch = make(text)
            if not ch:
                raise SettingsError("Nothing to save: no value was changed")
            new = self.apply(text, ch)
            err = self.check(new)
            if err:
                raise SettingsError(f"Not saved: {err}")
            self._write(new)
            rec = {"id": secrets.token_hex(6), "t": round(time.time()), "by": user, "file": os.path.basename(self.path), "ch": ch}
            if undo:
                rec["undo"] = undo
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if self.after_save:
            self.after_save(new)
        return ch

    def save(self, user, form):
        def make(text):
            _, errs, ch = self.submitted(text, form)
            if errs:
                raise SettingsError("Not saved: " + "; ".join(errs.values()))
            return ch
        return self._commit(user, make, form.get("rev", ""))

    @property
    def log_path(self):
        return os.path.join(self.log_dir, "settings-log.jsonl")

    def history(self, limit=100):
        out = []
        try:
            with open(self.log_path, encoding="utf-8") as f:
                for ln in f:
                    try:
                        r = json.loads(ln)
                    except ValueError:
                        continue
                    if r.get("file") == os.path.basename(self.path):
                        out.append(r)
        except FileNotFoundError:
            pass
        return out[::-1][:limit]

    def revert(self, user, rid):
        rec = next((r for r in self.history(100000) if r["id"] == rid), None)
        if rec is None:
            raise SettingsError("That change no longer exists")

        def make(text):
            raw, out = self.raw(text), []
            for c in rec["ch"]:
                sec = raw.get(c["sec"].lower(), {})
                if c.get("section"):
                    now = {k: re.sub(r"\s*\n\s*", " ", v or "") for k, v in sec.items()} if c["sec"].lower() in raw else None
                    if now != c["new"]:
                        raise SettingsError(f"Not reverted: “{c['label']}” was changed again later. Revert the newer change first")
                    out.append(dict(c, old=c["new"], new=c["old"]))
                    continue
                cur = ((re.sub(r"\s*\n\s*", " ", sec[c["key"]] or "") if c["key"] in sec else None) if c.get("map") else self._get(raw, c["sec"], c["key"]))
                if (cur != c["new"]) if c.get("map") else ((cur or "") != (c["new"] or "")):
                    raise SettingsError(f"Not reverted: “{c['label']}” was changed again later. Revert the newer change first, or set the value yourself")
                out.append(dict(c, old=c["new"], new=c["old"]))
            return out
        return self._commit(user, make, undo=rid)

    # ---- 页面
    def _input(self, f, v, errs, off, label=False):
        o, bad = f.opt, f' aria-invalid="true"' if f.name in errs else ""
        at = f'name="{esc(f.name)}" id="{esc(f.name)}"{bad}{" disabled" if off else ""}' + (f' aria-label="{esc(f.title)}"' if label else "")
        if f.kind == "bool":
            return f'<input type="checkbox" value="yes" {at}{" checked" if v == "yes" else ""}>'
        if f.kind == "choice":
            return f'<select {at}>' + "".join(f'<option value="{esc(c)}"{" selected" if str(c) == v else ""}>{esc(n)}</option>' for c, n in o["choices"]) + "</select>"
        shown = "" if v == f.default and o.get("blank_default") else v
        ph = o.get("placeholder", "")
        if f.kind == "time":
            return f'<input type="time" {at} value="{esc(shown)}">'
        mode = ' inputmode="decimal"' if f.kind in ("int", "float") else ""
        dl = f' list="dl-{esc(o["datalist"])}"' if o.get("datalist") else ""
        return f'<input type="text" {at} value="{esc(shown)}" placeholder="{esc(ph)}" maxlength="{o.get("maxlen", 500)}"{mode}{dl}{" class=num" if f.kind in ("int", "float") else ""}>'

    def form_cards(self, text, vals, errs, off=False):
        fs, out, done = self.fields(text), [], set()
        for f in fs:
            title = f.opt.get("table") or f.opt.get("card") or "Settings"
            if title in done:
                continue
            done.add(title)
            mine = [x for x in fs if (x.opt.get("table") or x.opt.get("card") or "Settings") == title]
            if f.opt.get("table"):
                cols = list(dict.fromkeys(x.label for x in mine))
                rows = "".join(f'<tr><td>{esc(r)}</td>' + "".join(
                    next((f'<td data-l="{esc(c)}">{self._input(x, vals[x.name], errs, off, True)}{self._err(x, errs)}</td>' for x in mine if x.opt["row"] == r and x.label == c), "<td></td>")
                    for c in cols) + "</tr>" for r in dict.fromkeys(x.opt["row"] for x in mine))
                hint = next((x.opt["help"] for x in mine if x.opt.get("help")), "")
                out.append(f'<div class="card"><h3>{esc(title)}</h3><div class="scroll"><table class="cards set"><tr><th></th>{"".join(f"<th>{esc(c)}</th>" for c in cols)}</tr>{rows}</table></div>'
                           + (f'<div class="in hint">{esc(hint)}</div>' if hint else "") + "</div>")
                continue
            L = []
            for x in mine:
                unit = f' <span class="muted">{esc(x.opt["unit"])}</span>' if x.opt.get("unit") else ""
                hlp = f'<div class="hint">{esc(x.opt["help"])}</div>' if x.opt.get("help") else ""
                L.append(f'<div class="srow"><label for="{esc(x.name)}">{esc(x.label)}</label><div>{self._input(x, vals[x.name], errs, off)}{unit}{hlp}{self._err(x, errs)}</div></div>')
            out.append(f'<div class="card"><h3>{esc(title)}</h3><div class="in">{"".join(L)}</div></div>')
        return "".join(out)

    @staticmethod
    def _err(f, errs):
        return f'<div class="ferr">{esc(errs[f.name])}</div>' if f.name in errs else ""

    def map_cards(self, text, form=None, off=False):
        raw, out = self.raw(text), []
        for m in self.maps(text):
            if form and f"map|{m.sec}|k|0" in form:
                rows, i = [], 0
                while f"map|{m.sec}|k|{i}" in form:
                    rows.append((form[f"map|{m.sec}|k|{i}"], form.get(f"map|{m.sec}|v|{i}", ""), form.get(f"map|{m.sec}|d|{i}") == "yes"))
                    i += 1
            else:
                rows = [(k, re.sub(r"\s*\n\s*", " ", v or ""), False) for k, v in raw.get(m.sec.lower(), {}).items() if not self.DENY.search(k)] + ([] if off else [("", "", False)] * 3)
            dis = " disabled" if off else ""
            n = f"map|{esc(m.sec)}"
            tr = "".join(f'<tr><td data-l="{esc(m.key_label)}"><input type="text" name="{n}|k|{i}" value="{esc(k)}" aria-label="{esc(m.key_label)} {i + 1}"{dis}{"" if k else " placeholder=" + chr(34) + "Add new" + chr(34)}></td>'
                         f'<td data-l="{esc(m.value_label)}"><input type="text" name="{n}|v|{i}" value="{esc(v)}" aria-label="{esc(m.value_label)} {i + 1}"{dis}></td>'
                         f'<td data-l="Remove"><input type="checkbox" name="{n}|d|{i}" value="yes" aria-label="Remove {esc(k) or "row"}"{" checked" if d else ""}{dis}></td></tr>' for i, (k, v, d) in enumerate(rows))
            out.append(f'<div class="card"><h3>{esc(m.label)}</h3><div class="scroll"><table class="cards set"><tr><th>{esc(m.key_label)}</th><th>{esc(m.value_label)}</th><th>Remove</th></tr>{tr}</table></div>'
                       + (f'<div class="in hint">{esc(m.help)}</div>' if m.help else "") + "</div>")
        return "".join(out)

    @classmethod
    def side(cls, c, k):
        """改动表里的一格：k = "old" / "new"。整段（dict）逐行列出"""
        v = c[k]
        if isinstance(v, dict):
            return "<br>".join(f'<span class="muted">{esc(c.get("names", {}).get(a, a))}:</span> {esc(b)}' for a, b in v.items() if b)
        if c.get("map") and v is None:
            return "not listed" if k == "old" else "removed"
        return cls.show(v)

    @staticmethod
    def show(v):
        return '<span class="muted">default</span>' if v is None or v == "" else esc(v)

    def change_table(self, ch):
        return ('<div class="scroll"><table class="cards"><tr><th>Setting</th><th>Now</th><th>New</th></tr>' + "".join(
            f'<tr><td class="wrap">{esc(c["label"])}</td><td class="wrap" data-l="Now">{self.side(c, "old")}</td>'
            f'<td class="wrap" data-l="New">{self.side(c, "new") if isinstance(c["new"], dict) else "<b>" + self.side(c, "new") + "</b>"}</td></tr>' for c in ch) + "</table></div>")

    def preview_html(self, text, form):
        """改动会造成什么：错误、整份检查的结果、模块自己的预览"""
        _, errs, ch = self.submitted(text, form)
        if errs:
            return "".join(f'<div class="ferr">{esc(e)}</div>' for e in errs.values()), ch, False
        if not ch:
            return '<span class="muted">Nothing changed yet.</span>', ch, False
        new = self.apply(text, ch)
        err = self.check(new)
        if err:
            return f'<div class="ferr">{esc(err)}</div>', ch, False
        return (self.preview(text, new) if self.preview else ""), ch, True


SET_CSS = """<style>.tabs{display:flex;gap:6px;margin-bottom:14px;flex-wrap:wrap}.tabs a{padding:7px 14px;border:1px solid var(--line);color:var(--mut);text-decoration:none;font-size:14px;background:var(--panel)}.tabs a.on{border-color:var(--acc);color:var(--ink)}
.srow{display:grid;grid-template-columns:260px minmax(0,1fr);gap:6px 18px;padding:9px 0;border-bottom:1px solid var(--line);align-items:start}.srow:last-child{border-bottom:none}.srow label{padding-top:6px}
.srow input[type=text]{max-width:460px} input.num{width:110px!important} input[type=time]{padding:7px 10px;background:var(--bg);color:var(--ink);border:1px solid var(--line);font-size:14px;color-scheme:var(--scheme,dark)}
input[type=checkbox]{width:18px;height:18px;accent-color:var(--acc);margin:6px 0} [aria-invalid]{border-color:var(--bad)!important} .ferr{color:var(--bad);font-size:13px;margin-top:3px;white-space:normal}
table.set input[type=text]{min-width:130px;padding:6px 8px} table.set input.num{min-width:0;width:84px!important}
.savebar{position:sticky;bottom:0;background:var(--panel2);border:1px solid var(--line);padding:12px 18px;margin-bottom:16px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
@media(max-width:640px){.srow{grid-template-columns:minmax(0,1fr)} table.set td::before{content:attr(data-l);display:block;color:var(--mut);font-size:12px} table.set td:first-child:not([data-l]){font-weight:700}
table.cards td[data-l]:not(.r)::before{content:attr(data-l);display:block;color:var(--mut);font-size:12px} table.set input[type=text]{width:100%}}</style>"""
SET_JS = r"""(function(){var f=document.getElementById('setf'),p=document.getElementById('preview'),t,n=0;if(!f||!p)return;
f.addEventListener('input',function(){clearTimeout(t);t=setTimeout(function(){var b=new URLSearchParams(new FormData(f)),k=++n;b.set('do','live');
fetch(location.pathname,{method:'POST',body:b,credentials:'same-origin',redirect:'manual'}).then(function(r){if(!r.ok)throw 0;return r.text();})
.then(function(h){if(k!==n)return;p.innerHTML=h;var b=p.querySelector('[data-brief]'),e=p.querySelector('.ferr'),o=document.getElementById('brief');o.textContent=e?e.textContent:b?b.dataset.brief:o.dataset.d;}).catch(function(){if(k===n)p.textContent='Preview is not available. Reload the page if you were signed out.';});},400);});})();"""
SETTINGS_TABS = []          # [(路径, 标题)]，按顺序显示
NO_CHANGE = ("info", "No value was changed, so there was nothing to save")
SETTINGS_PAGES = {}         # 路径 -> fn(WebConfig) -> IniSettings（每次请求新建，读到的永远是最新内容）
# 不是一张 ini 表单的设置页：路径 -> (get, post)
#   get(cfg, sess, 查询参数, flash, nonce) -> HTML        post(cfg, sess, 表单, nonce, ip) -> HTML，或 None = 做完了回到这一页
SETTINGS_CUSTOM = {}


def settings_tabs(on):
    return '<div class="tabs">' + "".join(f'<a href="{u}"{" class=on aria-current=page" if u == on else ""}>{esc(n)}</a>' for u, n in SETTINGS_TABS) + "</div>"


def history_card(st, path, csrf, off, only=None):
    """改动记录 + 还原按钮。only = 只列符合的记录"""
    hist = "".join(
        f'<tr><td class="mono">{when(r["t"])}</td><td>{esc(r["by"])}</td><td class="wrap">{"<b>Reverted:</b> " if r.get("undo") else ""}' + "<br>".join(
            f'{esc(c["label"])}: ' + (("added" if c["old"] is None else "removed") if c.get("section") else f'{st.side(c, "old")} &rarr; {st.side(c, "new")}') for c in r["ch"])
        + '</td><td>' + ("" if off else f'<form method="post" action="{path}" style="margin:0">{csrf}<input type="hidden" name="id" value="{esc(r["id"])}"><button class="danger" name="do" value="revert">Revert</button></form>') + "</td></tr>"
        for r in [x for x in st.history(100000) if not only or only(x)][:100])
    return f'<div class="card"><h3>Change history<span>last 100</span></h3><div class="scroll"><table class="cards"><tr><th>When</th><th>Who</th><th>Change</th><th></th></tr>{hist or "<tr><td colspan=4 class=muted>No change made here yet</td></tr>"}</table></div></div>'


def settings_page(cfg, path, sess, flash, nonce, form=None, confirm=False):
    csrf = f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'
    top = SET_CSS + settings_tabs(path) + _msgs(flash)

    def done(body, js=""):
        return page("Settings · NOC Monitoring & Reporting", top + body + js, sess["user"], sess["csrf"], "/settings", nonce)
    try:
        st = SETTINGS_PAGES[path](cfg)
        text, rev = st.read()
    except (SettingsError, FileNotFoundError) as e:
        return done(f'<div class="msg err">{esc(str(e) if isinstance(e, SettingsError) else "This module is not installed or configured yet.")}</div>')
    off = st.write_problem()
    if confirm:
        res, ch, ok = st.preview_html(text, form)
        if form.get("rev") != rev:
            ok, res = False, '<div class="ferr">Someone else changed the settings after you opened this page. Go back to the current values and try again.</div>'
        keep = "".join(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">' for k, v in form.items() if k not in ("csrf", "do"))
        body = (f'<h2>Confirm changes</h2><div class="card"><h3>What changes<span>{len(ch)} setting(s)</span></h3>{st.change_table(ch) if ch else ""}</div>'
                + (f'<div class="card"><h3>Effect</h3><div class="in">{res}</div></div>' if res else "")
                + f'<form method="post" action="{path}">{csrf}{keep}<div class="savebar">'
                + ('<button name="do" value="save">Save</button>' if ok else "") + '<button class="sec" name="do" value="edit">Back to editing</button></div></form>')
        return done(body)
    if form:
        vals, errs, _ = st.submitted(text, form)
        rev = form.get("rev", rev)
    else:
        vals, errs = st.current(text), {}
    dl = {}
    for f in st.fields(text):
        if f.opt.get("datalist"):
            dl.setdefault(f.opt["datalist"], []).append(vals[f.name])
    lists = "".join(f'<datalist id="dl-{esc(k)}">' + "".join(f'<option value="{esc(x)}">' for x in dict.fromkeys(v) if x) + "</datalist>" for k, v in dl.items())
    live = '<div class="card"><h3>Preview<span>updates while you edit, nothing is saved yet</span></h3><div class="in" id="preview" aria-live="polite"><span class="muted">Nothing changed yet.</span></div></div>' if st.live and not off else ""
    body = ((f'<div class="msg err">{esc(off)}</div>' if off else "") + (f'<p class="muted">{st.note}</p>' if st.note else "")
            + f'<form method="post" action="{path}" id="setf">{csrf}<input type="hidden" name="rev" value="{esc(rev)}">{lists}{st.form_cards(text, vals, errs, bool(off))}{st.map_cards(text, form, bool(off))}{live}'
            + ("" if off else '<div class="savebar"><button name="do" value="review">Review and save</button><span class="hint" id="brief" data-d="You see every change once more before it is saved. No restart needed.">You see every change once more before it is saved. No restart needed.</span></div>') + "</form>"
            + history_card(st, path, csrf, off))
    return done(body, f'<script nonce="{nonce}">{SET_JS}</script>' if live else "")
blsettings.register(sys.modules[__name__])
# =========================================================================== Settings 框架 —— 结束


# =========================================================================== Uptime 的设置页 —— 开始
def uptime_settings(cfg):
    try:
        import uptime_probe as up
        import uptime_sla as sla
    except ImportError:
        raise SettingsError("The uptime monitor is not installed on this server yet.")
    if not os.path.exists(UPTIME_INI):
        raise SettingsError("The uptime monitor is not configured yet (uptime.ini is missing).")
    name = dict(regex=r"[\w .,()&/+'\-]{1,48}", hint="may use letters, numbers, spaces and . , ( ) & / + ' -", maxlen=48)

    def fields(text):
        c = up.Cfg(None, text)
        m = lambda *a, **o: Field(*a, card="Checks", **o)
        L = [m("general", "enabled", "Check the login pages", "bool", "no", help="Off = nothing is checked or recorded. That time shows as no data."),
             m("general", "interval_minutes", "Check every", "choice", 5, choices=[(n, "1 minute" if n == 1 else f"{n} minutes") for n in up.INTERVALS]),
             m("notify", "fail_runs", "Counts as down after", "choice", 2, choices=[(n, f"{n} failed checks in a row") for n in (2, 3, 4, 5)],
               help="Used for alerts and for downtime. A change also recalculates past months on these pages; reports already sent stay as they are."),
             m("general", "timeout", "Give up on a page after", "int", 10, lo=3, hi=30, unit="seconds"),
             m("general", "slow_ms", "Mark as slow above", "int", 3000, lo=500, hi=20000, unit="ms", help="Slow still counts as up.")]
        L += [Field("notify", "alerts", "Send alert mail", "bool", "yes", card="Alerts", help="Off = only record. If a page is down when you switch this on, its alert goes out at the next check."),
              Field("notify", "to", "Send alerts to", "emails", "blmon" if c.via == "blmon" else "", card="Alerts", blank_default=True, placeholder="Blank = same as the blacklist alerts",
                    help="Separate several addresses with commas.")]
        t = "Service level targets"
        L += [Field("report", "target", "Default target", "float", 99.9, lo=90, hi=100, unit="%", card=t, help="99.9% allows about 43 minutes of downtime in a 30-day month, 99.5% about 3 h 36 min, 99% about 7 h 12 min.")]
        L += [Field(f"group {g}", "sla", f"Group {g}", "float", "", lo=90, hi=100, unit="%", card=t, placeholder="default") for g in dict.fromkeys(s.group for s in c.all_services) if g]
        t = "Services"
        for s in c.all_services:
            o = dict(table=t, row=s.name if sum(1 for x in c.all_services if x.name == s.name) == 1 else f"{s.name} ({s.key})")
            sec = f"service {s.key}"
            L += [Field(sec, "enabled", "Monitored", "bool", "yes", help="The report name is what management sees: no addresses or host names. A blank target uses the group target, then the default. "
                        "Services left out of the report are still monitored, and the report says how many there are.", **o),
                  Field(sec, "name", "Name", "text", s.key, required=True, **o, **name), Field(sec, "report_name", "Name in report", "text", s.name, blank_default=True, placeholder="same as name", **o, **name),
                  Field(sec, "group", "Group", "text", "", datalist="groups", **o, **name), Field(sec, "sla", "Target %", "float", "", lo=90, hi=100, placeholder="default", **o),
                  Field(sec, "in_report", "In report", "bool", "yes", **o)]
        t = "Management report"
        L += [Field("report", "report_mail", "Send the report by mail", "bool", "no", card=t, help="Off = the files are still made and stay available on the Service levels page."),
              Field("report", "report_to", "Send the report to", "emails", "", card=t),
              Field("report", "report_period", "Period", "choice", "month", choices=[("month", "Every month, for last month"), ("week", "Every week, for last week")], card=t),
              Field("report", "send_day", "Day of the month", "int", 1, lo=1, hi=28, card=t, help="Used for monthly reports."),
              Field("report", "send_weekday", "Day of the week", "choice", 1, choices=list(enumerate(("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"), 1)), card=t, help="Used for weekly reports."),
              Field("report", "send_time", f"Time ({c.tz})", "time", "08:00", card=t),
              Field("report", "title", "Report title", "text", "Service Availability Report", card=t, required=True, **dict(name, maxlen=60, regex=r"[\w .,()&/+'\-]{1,60}"))]
        return L

    def check(text):
        try:
            c = up.Cfg(None, text)
        except (ValueError, KeyError, configparser.Error) as e:
            return str(e)
        if c.report_mail and not c.report_to:
            return "The report mail is on but has no recipient"
        if c.alerts and not c.mail_to:
            return "Alert mail is on but has no recipient"
        if not any(s.in_report for s in c.all_services):
            return "At least one service must be in the report"
        for v in [c.report_title] + [x for s in c.all_services if s.in_report for x in (sla.rname(s), s.group)]:
            if re.search(r"\d{1,3}(\.\d{1,3}){3}|\b[\w\-]+\.(com|net|org|sg|my|local|gov|edu)\b", v, re.I):
                return f"“{v}” looks like an address or host name, and management reports must not show those. Set a different name in report"
        names = [sla.rname(s).lower() for s in c.all_services if s.in_report]
        if len(set(names)) != len(names):
            return "Two services have the same name in the report"
        return None

    def preview(old, new):
        a, b, now = up.Cfg(None, old), up.Cfg(None, new), time.time()
        with _UPT_LOCK:
            da, db = sla.Data(a, now), sla.Data(b, now)
            key = sla.last_period("month", now)[0]
            if not any(da.stat(s, sla.period(key, now))["avail"] is not None for s in a.all_services):
                key = "month"
            ra, rb = sla.build(da, key), sla.build(db, key)
        xa, xb = {s.key: (s, x) for s, x in ra["rows"]}, {s.key: (s, x) for s, x in rb["rows"]}

        def score(r):
            live = [x for _, x in r["rows"] if x["kind"] != "na"]
            return f'{sum(1 for x in live if x["kind"] != "bad")} of {len(live)} within target, {sla.pct(r["total"]["avail"])} overall'
        rows = ""
        for s in b.all_services:
            p, q = xa.get(s.key), xb.get(s.key)
            f = lambda z: ("not in report" if not z else f'{sla.pct(z[1]["avail"])} against {z[1]["target"]:g}% {pill(z[1]["status"], z[1]["kind"])}')
            res = lambda z: z and (z[1]["status"], z[1]["avail"])
            if res(p) != res(q):
                rows += f'<tr><td>{esc(s.name)}</td><td data-l="Now">{f(p)}</td><td data-l="New">{f(q)}</td></tr>'
        out = f'<p style="margin-top:0" data-brief="{esc(rb["p"]["label"])} with these changes: {score(rb)} (now {score(ra)})"><b>{esc(rb["p"]["label"])}</b><br>Now: {score(ra)}<br>With these changes: {score(rb)}</p>'
        if ra["total"]["avail"] is None:
            out = "<p style='margin-top:0'>No measurements yet, so there is no result to compare.</p>"
        elif rows:
            out += f'<div class="scroll"><table class="cards"><tr><th>Different result</th><th>Now</th><th>New</th></tr>{rows}</table></div>'
        else:
            out += '<p class="muted">No service gets a different result.</p>'
        extra = []
        if b.mail_to and not a.mail_to:
            down = [s.name for s in b.services if db.tl[s.key]["incs"] and db.tl[s.key]["incs"][-1]["ongoing"]]
            extra.append(f"Alert mail will be sent from the next check. Down right now, so alerted at once: {', '.join(down)}." if down else "Alert mail will be sent from the next check. Nothing is down right now.")
        if a.mail_to and not b.mail_to:
            extra.append("No alert mail will be sent any more, only recorded.")
        if b.report_to and (b.report_to, b.report_period, b.send_day, b.send_weekday, b.send_time) != (a.report_to, a.report_period, a.send_day, a.send_weekday, a.send_time):
            extra.append(f"The report goes to {', '.join(b.report_to)}.")
        return out + "".join(f"<p>{esc(x)}</p>" for x in extra)
    c = up.Cfg(UPTIME_INI)
    return IniSettings(UPTIME_INI, c.history_dir, fields, check, preview=preview, live=True,
                       note='Changes apply at the next check. Addresses are under <a href="/settings/pages">Login pages</a>, planned maintenance under <a href="/uptime/maintenance">Uptime, Maintenance</a>.')


SETTINGS_TABS.append(("/settings/uptime", "Uptime & SLA"))
SETTINGS_PAGES["/settings/uptime"] = uptime_settings
# =========================================================================== Uptime 的设置页 —— 结束


# =========================================================================== 登录页清单（Settings → Login pages）—— 开始
# 增加 / 修改 / 暂停 / 删除登录页。只写服务器上的 uptime.ini；和 Uptime & SLA 共用同一份检查、备份、记录和还原
LP_PATH = "/settings/pages"
LP_MAX = 50
LP_URL = r"https?://(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?)(:\d{1,5})?([/?][!-~]*)?"
LP_TESTED = ("url", "expect", "ok_codes", "verify_tls")         # 改了这些就要先试开一次才能保存
_LP_BUSY = threading.BoundedSemaphore(3)


def lp_fields(name=""):
    c1, c2, c3 = "Login page", "What counts as up", "Reports and alerts"
    txt = dict(regex=r"[\w .,()&/+'\-]{1,48}", hint="may use letters, numbers, spaces and . , ( ) & / + ' -", maxlen=48)
    return [Field("page", "name", "Name", card=c1, required=True, **txt),
            Field("page", "url", "Address", card=c1, required=True, maxlen=300, regex=LP_URL, placeholder="https://",
                  hint="must be a web address such as https://mail.example.com/login, without a user name",
                  help="The login page itself. It is opened, never signed in to. Kept only on this server."),
            Field("page", "group", "Group", card=c1, datalist="groups", help="Pages of one group are shown together and can share a target.", **txt),
            Field("page", "enabled", "Monitored", "bool", "yes", card=c1, help="Off = paused: not checked, no alerts, and the time shows as no data."),
            Field("page", "expect", "Text that must be on the page", card=c2, maxlen=120, help="Upper and lower case do not matter. Blank = only the answer code is checked."),
            Field("page", "ok_codes", "Accepted answer codes", "text", "200-399", card=c2, regex=r"[1-5]\d\d(-[1-5]\d\d)?(\s*,\s*[1-5]\d\d(-[1-5]\d\d)?)*", hint="must look like 200-399 or 200, 401", maxlen=80),
            Field("page", "verify_tls", "Certificate must be valid", "bool", "yes", card=c2, help="Leave this on, except for pages opened by IP address or with an internal certificate."),
            Field("page", "report_name", "Name in report", "text", name, card=c3, blank_default=True, placeholder="same as name", help="What management sees: no addresses or host names.", **txt),
            Field("page", "sla", "Target", "float", "", lo=90, hi=100, unit="%", card=c3, placeholder="default", help="Blank = the group target, then the default target."),
            Field("page", "in_report", "In management report", "bool", "yes", card=c3),
            Field("page", "impact", "Impact text in alerts", card=c3, maxlen=200, placeholder="Users cannot open the … login page.", help="One sentence: who is affected and how.")]


LP_NAMES = {f.key: f.label for f in lp_fields()}


def lp_open(cfg):
    """→ (uptime 的 IniSettings, ini 内容, 版本, up.Cfg)"""
    base = uptime_settings(cfg)     # 没安装 / 没配置时在这里报清楚
    import uptime_probe as up
    text, rev = base.read()
    return base, text, rev, up.Cfg(None, text)


def lp_form(base, text, key):
    """单个登录页的表单：把 [service key] 当成 [page] 段来用同一套字段检查。→ (IniSettings, 这一段的内容)"""
    sec = base.raw(text).get(f"service {key}".lower(), {}) if key else {}
    if key and not sec:
        raise SettingsError("That login page no longer exists")
    st = IniSettings(base.path, base.log_dir, lp_fields(re.sub(r"\s+", " ", sec.get("name") or key or "")), None)
    return st, "[page]\n" + "".join(f"{k} = " + re.sub(r"\s*\n\s*", " ", v or "") + "\n" for k, v in sec.items())


def lp_submitted(base, text, key, form):
    """→ (显示值, 错误, 这个登录页的改动 [{key, old, new}])。顺手整理网址：没写 https:// 就补上，# 后面的去掉"""
    st, mine = lp_form(base, text, key)
    u = (form.get("page|url") or "").strip().split("#", 1)[0]
    if u and "://" not in u:
        u = "https://" + u
    vals, errs, ch = st.submitted(mine, dict(form, **{"page|url": u}))
    if "page|url" not in errs:
        try:
            p = urllib.parse.urlsplit(u)
            if p.port == 0 or IniSettings.DENY.search(p.query):
                errs["page|url"] = "Address must have a valid port and must not contain a password or token"
        except ValueError:
            errs["page|url"] = "Address is not valid"
    if "page|ok_codes" not in errs and any(int(a) > int(b) for a, b in re.findall(r"(\d{3})-(\d{3})", vals["page|ok_codes"])):
        errs["page|ok_codes"] = "Accepted answer codes: a range must go from low to high"
    return vals, errs, ch


def lp_changes(base, text, key, form):
    """→ 写进 uptime.ini 的改动。新登录页是一整段"""
    vals, errs, ch = lp_submitted(base, text, key, form)
    if errs:
        raise SettingsError("Not saved: " + "; ".join(errs.values()))
    if key:
        old = base._get(base.raw(text), f"service {key}", "name") or key
        return [dict(c, sec=f"service {key}", label=f"{old}: {c['label']}") for c in ch]
    if sum(1 for s in base.raw(text) if s.startswith("service ")) >= LP_MAX:
        raise SettingsError(f"Not saved: at most {LP_MAX} login pages")
    new = {c["key"]: c["new"] for c in ch if c["new"] is not None}
    # 内部名字：不能和现有的、也不能和以前删掉的一样，否则会接上别人的历史
    slug = re.sub(r"[^a-z0-9]+", "-", new["name"].lower()).strip("-")[:24].strip("-") or "page"
    k, n = slug, 1
    while f"service {k}" in base.raw(text) or lp_used(base.log_dir, k):
        n += 1
        k = f"{slug}-{n}"
    return [{"sec": f"service {k}", "key": "", "label": f"Login page {new['name']}", "old": None, "new": new, "map": 1, "section": 1, "names": LP_NAMES}]


def lp_used(hdir, key):
    rx = re.compile(rb'"(svc|sec)": ?"(service )?' + re.escape(key.encode()) + b'"')
    for e in os.scandir(hdir):
        if e.name.endswith((".jsonl", ".json")) and e.is_file():
            with open(e.path, "rb") as f:
                if any(rx.search(ln) for ln in f):
                    return True
    return False


def lp_spec(vals):
    return {k: vals[f"page|{k}"] for k in LP_TESTED}


def lp_test(hdir, spec, wait=45):
    """请探测程序试开一次（Web 服务自己只准连本机）。→ 结果字典；没人处理 = {"err": "no-runner"}"""
    if not _LP_BUSY.acquire(blocking=False):
        return {"st": "down", "err": "busy"}
    tid = secrets.token_hex(6)
    req, res = os.path.join(hdir, "test", tid + ".json"), os.path.join(hdir, "test-results", tid + ".json")
    try:
        for p in (req, res):
            os.makedirs(os.path.dirname(p), mode=0o750, exist_ok=True)
        with open(res + ".req", "w", encoding="utf-8") as f:        # 写完整了才放进 test/，那边一有文件就会启动
            json.dump(spec, f)
        os.replace(res + ".req", req)
        end = time.time() + wait
        while time.time() < end:
            try:
                with open(res, encoding="utf-8") as f:
                    return json.load(f)
            except FileNotFoundError:
                time.sleep(0.2)
        return {"st": "down", "err": "no-runner"}
    finally:
        _LP_BUSY.release()
        for p in (req, res):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass


LP_ERR = {"no-runner": ("The test did not run", "Nothing answered on the server. Check: systemctl status blmon-uptime-test.path"),
          "busy": ("The test did not run", "Other tests are still running. Try again in a moment."),
          "bad-request": ("The test did not run", "The address could not be used."),
          "local-address": ("This address points to the monitor server itself", "Use the address that users open."),
          "connect-timeout": (None, "Most often the firewall is not open from the monitor server to this address yet. Save it paused, ask Network to open it, then resume it."),
          "no-route": (None, "A firewall on the path rejects the monitor server. Save it paused, ask Network to open it, then resume it."),
          "http-403": (None, "The server answers but refuses the monitor server. Check the IP restriction on the site."),
          "content": (None, "The page opens but the text is not on it. Check the spelling, or whether the page only shows it after loading scripts."),
          "cert-invalid": (None, "The certificate is expired, incomplete or issued for another name. For a page opened by IP address, switch off “Certificate must be valid”.")}
LP_NO_SAVE = ("no-runner", "busy", "bad-request", "local-address")       # 没真正试开过 / 不该监控的地址：不能保存


def lp_result(up, r, spec):
    err, good = r.get("err"), r["st"] != "down"
    title, tip = LP_ERR.get(err, (None, None))
    head = pill("Opens", "ok") if good else pill("Failed", "bad")
    rows = [("Result", head + (" " + esc("slow" if r["st"] == "slow" else "") if good else " " + esc(title or up.cause(err))))]
    if not good:
        rows.append(("What to do", esc(tip or up.action(err))))
    if r.get("code"):
        rows.append(("Answer", f'HTTP {int(r["code"])} in {_upt_ms(r.get("ms"))}'))
    if r.get("title"):
        rows.append(("Page title", esc(r["title"])))
    if r.get("cert_days") is not None:
        rows.append(("Certificate", f'{int(r["cert_days"])} days left'))
    if r.get("location") and str(r.get("code", "")).startswith("3"):
        rows.append(("Forwards to", f'<span class="mono" style="overflow-wrap:anywhere">{esc(r["location"])}</span><br><span class="muted">Only this first answer is checked. To check the login page itself, enter its final address.</span>'))
    elif good and not spec["expect"] and r.get("title"):
        rows.append(("Suggestion", 'Enter a word from the page title under “Text that must be on the page”. An error page that answers with code 200 is then also noticed.'))
    return '<div class="scroll"><table>' + "".join(f'<tr><td>{a}</td><td class="wrap">{b}</td></tr>' for a, b in rows) + "</table></div>"


def lp_shell(sess, nonce, flash, body):
    return page("Login pages · NOC Monitoring & Reporting", SET_CSS + LP_CSS + settings_tabs(LP_PATH) + _msgs(flash) + body, sess["user"], sess["csrf"], "/settings", nonce)


LP_CSS = """<style>tr.grp td{background:var(--panel2);color:var(--mut);font-size:12px;font-weight:700;letter-spacing:1px;text-transform:uppercase} .acts{display:flex;gap:6px;flex-wrap:wrap} .acts form{margin:0} .acts button,.acts a{padding:3px 10px;font-size:13px;font-weight:600;border:1px solid var(--line);background:transparent;color:var(--acc);text-decoration:none;line-height:1.5}
.acts button.danger{color:var(--bad)} td .mono{overflow-wrap:anywhere}</style>"""
LP_BACK = f'<div class="crumb"><a href="{LP_PATH}">&lsaquo; Back to login pages</a></div>'


def lp_csrf(sess):
    return f'<input type="hidden" name="csrf" value="{esc(sess["csrf"])}">'


def lp_list(cfg, sess, flash, nonce):
    base, text, _, c = lp_open(cfg)
    off, csrf = base.write_problem(), lp_csrf(sess)
    try:
        now = {s.key: (x["word"], x["kind"]) for s, x in uptime_data(cfg)["rows"]}
    except Exception:  # noqa  历史读不了也要能改清单
        log.exception("webui: uptime data for the login page list failed")
        now = {}
    rows, grp = "", None
    for s in sorted(c.all_services, key=lambda i: not i.enabled):      # 暂停的放最后一组
        g = (s.group or "Other") if s.enabled else "Paused"
        if g != grp:
            rows += f'<tr class="grp"><td colspan="5">{esc(g)}</td></tr>'
        grp = g
        w = now.get(s.key, ("Unknown", "na")) if s.enabled else ("Paused", "na")
        k = f'{csrf}<input type="hidden" name="key" value="{esc(s.key)}">'
        acts = "" if off else (f'<div class="acts"><a href="{LP_PATH}?edit={urllib.parse.quote(s.key)}" aria-label="Edit {esc(s.name)}">Edit</a>'
                               f'<form method="post" action="{LP_PATH}">{k}<button name="do" value="{"pause" if s.enabled else "resume"}" aria-label="{"Pause" if s.enabled else "Resume"} {esc(s.name)}">{"Pause" if s.enabled else "Resume"}</button></form>'
                               f'<form method="post" action="{LP_PATH}">{k}<button class="danger" name="do" value="remove" aria-label="Remove {esc(s.name)}">Remove</button></form></div>')
        rows += (f'<tr><td class="wrap"><a href="/uptime?s={urllib.parse.quote(s.key)}">{esc(s.name)}</a></td><td>{pill(*w)}</td><td class="wrap" data-l="Address"><span class="mono">{esc(s.url)}</span></td>'
                 f'<td data-l="Target">{s.sla:g}%{"" if s.in_report else "<br><span class=muted>not in report</span>"}</td><td>{acts}</td></tr>')
    n = sum(1 for s in c.all_services if s.enabled)
    body = ((f'<div class="msg err">{esc(off)}</div>' if off else f'<form method="get" action="{LP_PATH}" style="margin:0 0 12px"><button name="new" value="1">Add login page</button></form>')
            + ("" if c.enabled else '<div class="verdict warn">Checking is switched off under Uptime &amp; SLA, so no page is being checked.</div>')
            + f'<div class="card"><h3>Login pages<span>{n} monitored, {len(c.all_services) - n} paused</span></h3><div class="scroll"><table class="cards"><tr><th>Name</th><th>Now</th><th>Address</th><th>Target</th><th></th></tr>{rows}</table></div>'
            '<div class="in hint">Pause stops the checks and keeps the results. A page that is down when you pause it gets no recovery mail.</div></div>'
            + history_card(base, LP_PATH, csrf, off, lambda r: any(x["sec"].lower().startswith("service ") for x in r["ch"])))
    return lp_shell(sess, nonce, flash, body)


def lp_edit(cfg, sess, flash, nonce, key, form=None, result=""):
    base, text, rev, c = lp_open(cfg)
    st, mine = lp_form(base, text, key)
    if form:
        vals, errs, _ = lp_submitted(base, text, key, form)
        rev = form.get("rev", rev)
    else:
        vals, errs = st.current(mine), {}
    name = next((s.name for s in c.all_services if s.key == key), "")
    lists = '<datalist id="dl-groups">' + "".join(f'<option value="{esc(g)}">' for g in dict.fromkeys(s.group for s in c.all_services) if g) + "</datalist>"
    off = base.write_problem()
    body = (LP_BACK + f'<h2>{"Edit " + esc(name) if key else "Add login page"}</h2>' + (f'<div class="msg err">{esc(off)}</div>' if off else "")
            + (f'<div class="card" id="result"><h3>Test result<span>nothing is saved yet</span></h3>{result}</div>' if result else "")
            + f'<form method="post" action="{LP_PATH}">{lp_csrf(sess)}<input type="hidden" name="rev" value="{esc(rev)}"><input type="hidden" name="key" value="{esc(key)}">{lists}{st.form_cards(mine, vals, errs, bool(off))}'
            + ("" if off else '<div class="savebar"><button name="do" value="review">Review and save</button><button class="sec" name="do" value="test">Test only</button>'
               '<span class="hint">The page is opened once from the monitor server before anything is saved. This can take up to half a minute.</span></div>') + "</form>")
    return lp_shell(sess, nonce, flash, body)


def lp_run(sess, base, up, vals):
    """试开并记在登录会话里；同样的内容 15 分钟内成功过就不用再试"""
    spec = lp_spec(vals)
    old = sess.get("lptest")
    if old and old["spec"] == spec and time.time() - old["t"] < 900 and old["r"]["st"] != "down":
        return old["r"], spec
    r = lp_test(base.log_dir, spec)
    sess["lptest"] = {"spec": spec, "r": r, "t": time.time()}
    return r, spec


def lp_confirm(cfg, sess, flash, nonce, key, form):
    """改动 + 试开结果 + 影响，确认后才保存"""
    base, text, rev, c = lp_open(cfg)
    import uptime_probe as up
    vals, errs, own = lp_submitted(base, text, key, form)
    if errs or (key and not own):
        return lp_edit(cfg, sess, flash + [("err", "Please correct: " + "; ".join(errs.values())) if errs else NO_CHANGE], nonce, key, form)
    ch = lp_changes(base, text, key, form)
    new = base.apply(text, ch)
    err = "Someone else changed the settings after you opened this page. Go back to the login pages and open it again" if form.get("rev") != rev else base.check(new)
    must = not key or any(x["key"] in LP_TESTED for x in own)
    r, res = None, ""
    if must and not err:
        r, spec = lp_run(sess, base, up, vals)
        res = f'<div class="card"><h3>Test from the monitor server<span>opened once</span></h3>{lp_result(up, r, spec)}</div>'
    notes = []
    same = [s.name for s in c.all_services if s.key != key and s.url == vals["page|url"]]
    if same:
        notes.append(f"This address is already monitored as {', '.join(same)}.")
    if not key:
        notes.append(f"Checks run every {up.every(c)}. Time before the first check shows as no data and does not count against the target.")
    live = vals["page|enabled"] == "yes"
    if live and c.mail_to and r and r["st"] == "down":
        notes.append(f"Alert mail is on. If the page keeps failing, an alert goes out after {c.fail_runs} checks.")
    eff = "".join(f"<p>{esc(x)}</p>" for x in notes)
    if key and not err and any(x["key"] in ("sla", "group", "in_report") for x in own):
        eff += base.preview(text, new)
    keep = "".join(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">' for k, v in form.items() if k not in ("csrf", "do"))
    bad = r is not None and r["st"] == "down"
    btn = ('<button name="do" value="save">Save</button>' if not bad else
           "" if r["err"] in LP_NO_SAVE else
           ('<button name="do" value="save_paused">Save paused</button>' if live else "") + f'<button {"class=sec " if live else ""}name="do" value="save">{"Save and monitor anyway" if live else "Save"}</button>') if not err else ""
    body = (LP_BACK + "<h2>Confirm changes</h2>" + (f'<div class="msg err">{esc(err)}</div>' if err else "") + res
            + f'<div class="card"><h3>What changes</h3>{base.change_table(ch)}</div>' + (f'<div class="card"><h3>Effect</h3><div class="in">{eff}</div></div>' if eff else "")
            + f'<form method="post" action="{LP_PATH}">{lp_csrf(sess)}{keep}<div class="savebar">{btn}<button class="sec" name="do" value="edit">Back to editing</button></div></form>')
    return lp_shell(sess, nonce, flash, body)


def lp_remove_page(cfg, sess, flash, nonce, key):
    base, text, rev, c = lp_open(cfg)
    s = next((s for s in c.all_services if s.key == key), None)
    if s is None:
        raise SettingsError("That login page no longer exists")
    hid = f'{lp_csrf(sess)}<input type="hidden" name="key" value="{esc(key)}">'
    pause = '<button name="do" value="pause">Pause instead</button>' if s.enabled else ""
    return lp_shell(sess, nonce, flash, LP_BACK + f"""<div class="card" style="max-width:640px"><h3>Remove login page</h3><div class="in"><p>Remove <b>{esc(s.name)}</b>?</p>
<p>It is no longer checked, and it disappears from the uptime pages and from every report made from now on, <b>including reports for past months</b>. Reports already sent stay as they are.</p>
<p class="hint">To keep its results in the reports, pause it instead. A removal can be undone under Change history; the recorded results come back with it.</p></div></div>
<form method="post" action="{LP_PATH}">{hid}<div class="savebar">{pause}<button class="danger" style="padding:8px 18px" name="do" value="remove_yes">Remove</button> <a href="{LP_PATH}">Cancel</a></div></form>""")


def lp_get(cfg, sess, q, flash, nonce):
    if q.get("new"):
        return lp_edit(cfg, sess, flash, nonce, "")
    if q.get("edit"):
        return lp_edit(cfg, sess, flash, nonce, q["edit"][:64])
    return lp_list(cfg, sess, flash, nonce)


def lp_post(cfg, sess, f, nonce, ip):
    """→ 直接显示的 HTML；None = 做完了，回清单"""
    do, key = f.pop("do", "review"), f.get("key", "")[:64]
    if do == "edit":
        return lp_edit(cfg, sess, [], nonce, key, f)
    if do == "review":
        return lp_confirm(cfg, sess, [], nonce, key, f)
    if do == "remove":
        return lp_remove_page(cfg, sess, [], nonce, key)
    base, text, _, _ = lp_open(cfg)
    if do == "test":
        import uptime_probe as up
        vals, errs, _ = lp_submitted(base, text, key, f)
        hit = [errs[k] for k in errs if k.split("|")[1] in LP_TESTED]
        if hit:
            return lp_edit(cfg, sess, [("err", "Please correct: " + "; ".join(hit))], nonce, key, f)
        sess.pop("lptest", None)
        return lp_edit(cfg, sess, [], nonce, key, f, lp_result(up, *lp_run(sess, base, up, vals)))
    if do in ("pause", "resume"):
        new = "yes" if do == "resume" else "no"

        def make(t):
            sec = base.raw(t).get(f"service {key}".lower())
            if sec is None:
                raise SettingsError("That login page no longer exists")
            old = base._get({"x": sec}, "x", "enabled")
            if ("yes" if blmon.truthy(old or "yes") else "no") == new:
                return []
            return [{"sec": f"service {key}", "key": "enabled", "label": f"{sec.get('name') or key}: Monitored", "old": old, "new": new}]
        ch, word = base._commit(sess["user"], make), "Paused" if do == "pause" else "Monitored again from the next check"
    elif do == "remove_yes":
        def make(t):
            sec = base.raw(t).get(f"service {key}".lower())
            if sec is None:
                raise SettingsError("That login page no longer exists")
            if sum(1 for s in base.raw(t) if s.startswith("service ")) == 1:
                raise SettingsError("Not removed: at least one login page must stay. Pause it instead")
            return [{"sec": f"service {key}", "key": "", "label": f"Login page {sec.get('name') or key}", "map": 1, "section": 1, "names": LP_NAMES, "new": None,
                     "old": {k: re.sub(r"\s*\n\s*", " ", v or "") for k, v in sec.items()}}]
        ch, word = base._commit(sess["user"], make), "Removed"
    elif do == "revert":
        ch, word = base.revert(sess["user"], f.get("id", "")), "Reverted"
    elif do in ("save", "save_paused"):
        if do == "save_paused":
            f["page|enabled"] = "no"

        def make(t):
            vals, errs, own = lp_submitted(base, t, key, f)
            if not errs and (not key or any(x["key"] in LP_TESTED for x in own)):       # 不经过确认页直接提交也要试开过
                x = sess.get("lptest")
                if not x or x["spec"] != lp_spec(vals) or time.time() - x["t"] > 900 or x["r"].get("err") in LP_NO_SAVE:
                    raise SettingsError("Not saved: test the page again, the last test is missing or too old")
            return lp_changes(base, t, key, f)
        ch = base._commit(sess["user"], make, f.get("rev", ""))
        word = "Saved, paused" if do == "save_paused" else "Saved"
    else:
        raise SettingsError("Unknown action")
    log.info("webui: user=%s ip=%s login pages %s: %s", sess["user"], ip, do, "; ".join(f"[{c['sec']}] {c['key']}: {c['old']!r} -> {c['new']!r}" for c in ch))
    sess["flash"].append(("ok", f"{word}: {ch[0]['label'].split(': ')[0].replace('Login page ', '', 1)}"))
    return None


SETTINGS_TABS.append((LP_PATH, "Login pages"))
SETTINGS_CUSTOM[LP_PATH] = (lp_get, lp_post)
SETTINGS_TABS.append((bltotp.PATH, "Sign-in"))
SETTINGS_CUSTOM[bltotp.PATH] = (bltotp.get, bltotp.post)
# =========================================================================== 登录页清单 —— 结束


def confirm_remove_page(sess, target):
    return page("Confirm removal", f"""<div class="crumb"><a href="/targets">&lsaquo; Back to targets</a></div><div class="card" style="max-width:560px"><h3>Remove target</h3><div class="in">
<p>Remove <span class="mono">{esc(target)}</span> from monitoring?</p>
<p class="hint">It will no longer be checked or alerted on. If it is inside a monitored range, an exclusion line (!{esc(target)}) is added instead.</p>
<form method="post" action="/remove" style="display:inline"><input type="hidden" name="csrf" value="{esc(sess['csrf'])}">
<input type="hidden" name="target" value="{esc(target)}"><button class="danger" style="padding:8px 18px">Remove</button></form>
&nbsp; <a href="/targets">Cancel</a></div></div>""", sess["user"], sess["csrf"])


# =========================================================================== HTTP
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "blmon-webui"
    sys_version = ""
    cfg = None
    sessions = None
    res = None
    ini_mtime = 0
    timeout = 60                    # 连上来却不说话的，60 秒后断开

    # ---- 工具
    def client_ip(self):
        ip = self.client_address[0]
        if self.cfg.trust_proxy and ipaddress.ip_address(ip).is_loopback:
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                ip = xff.split(",")[-1].strip() or ip
        return ip

    def log_message(self, fmt, *args):
        log.debug("webui %s %s", self.client_ip(), fmt % args)

    def send(self, code, body="", headers=None, csp=None, ctype="text/html; charset=utf-8"):
        if "Error" in body and ctype.startswith("text/html"):          # 程序的错误名不给人看：TimeoutError: timed out → no answer
            body = ERRNAME.sub(lambda m: blroot.plain(m.group(0)), body)
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp or
                         "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'")
        if getattr(self, "auto", False):          # 自动刷新：右上角的状态灯跟着换，开着很多天的画面不会一直写 Live
            self.send_header("X-Live", "|".join(blpages.live_badge(self.cfg)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_login(self, code, msg="", to="", user=""):
        """动态登录页；关掉了或出错时用简单的那一页"""
        if bllogin and not self.cfg.login_simple:
            try:
                nonce = secrets.token_urlsafe(18)
                return self.send(code, bllogin.render(nonce, msg, login_next(to), user[:64]), csp=bllogin.CSP.format(nonce))
            except (ValueError, KeyError, TypeError, AttributeError):
                log.exception("webui: login page failed, simple page used")
        return self.send(code, login_page(msg, to))

    def redirect(self, to, headers=None):
        h = {"Location": to}
        h.update(headers or {})
        self.send(303, "", h)

    def cookie(self, sid, max_age=None):
        c = f"blmon_sid={sid}; Path=/; HttpOnly; SameSite=Lax"
        if self.cfg.cookie_secure or (self.cfg.trust_proxy and self.headers.get("X-Forwarded-Proto") == "https"):
            c += "; Secure"
        if max_age is not None:
            c += f"; Max-Age={max_age}"
        return {"Set-Cookie": c}

    def sid(self):
        try:
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            return c["blmon_sid"].value if "blmon_sid" in c else ""
        except http.cookies.CookieError:
            return ""

    def who(self, touch=True):
        """现在是谁。账号已经从 ini 里拿掉的，马上失效"""
        blreport.LOCAL.hide = True                      # 确定是管理员之前，不给看有邮箱名字的那一类
        sess = self.sessions.get(self.sid(), touch=touch)
        if not sess:
            sess = Screens.back(self.cfg, self.sid())
            if sess:
                with self.sessions.lock:
                    sess = self.sessions.s.setdefault(self.sid(), sess)
                log.info("webui: big screen signed in again after a restart user=%s ip=%s", sess["user"], self.client_ip())
        if sess and sess["user"] not in self.cfg.users:
            self.sessions.drop(self.sid())
            return None
        if sess and sess.setdefault("pw", self.cfg.users[sess["user"]]) != self.cfg.users[sess["user"]]:      # 密码换了：旧的登录全部失效（大屏幕可以开很多天，更要这样）
            self.sessions.drop(self.sid())
            return None
        if sess and not sess.get("code") and bltotp.on(self.cfg, sess["user"]):       # 打开了手机验证码：没输入过数字的登录失效
            self.sessions.drop(self.sid())
            return None
        if sess and "max" in sess and not is_noc(self.cfg, sess["user"]):        # 大屏幕的长时间只给“只能看”的账号；升成管理员就要重新登录
            self.sessions.drop(self.sid())
            return None
        blreport.LOCAL.hide = not sess or sess["user"] in self.cfg.viewers or is_noc(self.cfg, sess["user"])
        return sess

    def note_origin(self):
        """记下登录时用的网址，警报信里的按钮用得到（[report] web_url 有填就用那个）。Host 已经核对过是允许的"""
        host = (self.headers.get("Host") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9.\-]+(:\d{1,5})?", host) or host.split(":")[0] in ("127.0.0.1", "localhost"):
            return
        o = ("https" if self.cfg.trust_proxy and self.headers.get("X-Forwarded-Proto") == "https" else "http") + "://" + host
        p = blmon._side_path(self.cfg.core, "web-origin")
        try:
            if not os.path.exists(p) or open(p, encoding="utf-8").read().strip() != o:
                with open(p + ".tmp", "w", encoding="utf-8") as fh:
                    fh.write(o + "\n")
                os.replace(p + ".tmp", p)
        except (OSError, UnicodeDecodeError) as e:
            log.warning("webui: cannot save the web address: %s", type(e).__name__)

    def host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):
            host = host.split("]")[0] + "]"
        else:
            host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return host.strip("[]") in self.cfg.allowed_hosts

    def form(self):
        n = self.headers.get("Content-Length") or "0"
        top = blchg.BODY if urllib.parse.urlsplit(self.path).path == blchg.PATH and self.who(touch=False) else MAX_BODY       # 登录了的才可以寄大的
        n = int(n) if n.isdigit() else top + 1
        if n > top:
            return None
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def refresh(self):
        """blmon.ini 改过（设置页、blmon-setpass、手动）→ 重新读，不用重启。有错就继续用旧的；bind / port 要重启才变"""
        try:
            m = os.stat(self.cfg.path).st_mtime_ns
        except OSError:
            return
        if m == Handler.ini_mtime:
            return
        Handler.ini_mtime = m
        try:
            new = WebConfig(self.cfg.path)
            bad = new.problems()
        except (SystemExit, Exception) as e:  # noqa
            bad = [str(e)[:200]]
        if bad:
            log.error("webui: blmon.ini has an error, still using the previous settings: %s", "; ".join(map(str, bad)))
            return
        Handler.cfg, Handler.res = new, blmon.make_resolver(new.core)
        log.info("webui: settings reloaded")

    def guard(self):
        """通用检查；返回 False 表示已回应错误"""
        bltheme.REQ.theme = "light" if re.search(r"(^|;\s*)blmon_theme=light(;|$)", self.headers.get("Cookie", "")) else "dark"
        if not self.host_ok():
            self.send(421, page("Address not set up", "<div class=login><h1>This address is not set up yet</h1><div class=card><div class=in>"
                                "<p>The page works, but it does not accept this name yet.</p><p>An administrator can add it on the monitoring server:</p>"
                                "<p><code>blmon-user host NAME</code></p><p class=muted>NAME is the address in your browser, without https://. It works at once, no restart needed.</p></div></div></div>"))
            log.warning("webui: rejected Host=%r from %s (not in allowed_hosts)", self.headers.get("Host"), self.client_ip())
            return False
        return True

    # ---- 路由
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.refresh()
        if not self.guard():
            return
        u = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        partial = q.get("partial") == "1"
        self.auto = partial
        if u.path == "/metrics":
            return self.show_metrics()
        sess = self.who(touch=not partial and u.path != "/rev" and (u.path != "/changes.json" or q.get("on") == "1"))
        if u.path == "/login":
            return self.send_login(200, to=q.get("next", ""))
        if sess and partial and is_noc(self.cfg, sess["user"]):         # 值班的画面开着就是在看，不要半小时就登出（最长时间照样有限）
            if u.path == "/screen":                                         # 大屏幕没有人会去按登录：只看的账号可以开着很多天
                sess["max"] = self.cfg.screen_max
            self.who()
            if u.path == "/screen":
                Screens.keep(self.cfg, self.sid(), sess)
        if not sess:
            to = "/" if partial or u.path in ("/rev", "/search.json", "/remove", "/changes.json") else login_next(self.path)
            return self.redirect("/login" + ("" if to == "/" else "?next=" + urllib.parse.quote(to, safe="")))
        if is_noc(self.cfg, sess["user"]) and u.path not in NOC_PAGES:      # 权限在这里挡，不靠藏菜单
            if u.path == "/search.json":
                return self.send(403, "[]", ctype="application/json; charset=utf-8")
            sess["flash"].append(("err", "That page is for administrators. Everything you need is on this page"))
            return self.redirect("/")
        if u.path in ("/uptime", "/uptime/sla", "/uptime/maintenance", "/uptime/report"):
            return self.show_uptime(u.path, q, sess, partial)
        if u.path == "/settings":
            return self.redirect(SETTINGS_TABS[0][0])
        if u.path in SETTINGS_PAGES:
            return self.show_settings(u.path, sess)
        if u.path in SETTINGS_CUSTOM:
            return self.custom_settings(u.path, sess, q=q)
        if u.path in ("/", "/targets", "/domains", "/health", "/target", "/email", "/incidents", "/dashboard", "/security", "/fix", "/noc", "/screen", "/ask", "/changes"):
            return self.show(u.path, q, sess, partial)
        if u.path == "/changes.json":
            return self.send(200, json.dumps(blchg.results(self.cfg.core, q.get("id", "")[:12]), ensure_ascii=False), ctype="application/json; charset=utf-8")
        if u.path == blinside.PATH:                      # 里面有客户的邮箱名字：只给管理员
            if sess["user"] in self.cfg.viewers:
                sess["flash"].append(("err", "That page is for administrators"))
                return self.redirect("/email")
            return self.show(u.path, q, sess, partial)
        if u.path in MOVED:
            return self.redirect(MOVED[u.path])
        if u.path in bllab.PATHS:
            return self.show(u.path, q, sess, partial)
        if u.path.startswith("/service/") and u.path[9:] in blservice.INFO:
            return self.show(u.path, q, sess, partial)
        if u.path == "/search.json":
            return self.send(200, json.dumps(blpages.search_index(View(self.cfg))), ctype="application/json; charset=utf-8")
        if u.path == "/rev":
            return self.send(200, blpages.rev(self.cfg), ctype="text/plain; charset=utf-8")
        if u.path == "/remove":
            return self.send(200, confirm_remove_page(sess, q.get("target", "")[:64]))
        self.send(404, page("404", "<div class=crumb><a href='/targets'>&lsaquo; Back to targets</a></div><p>Page not found.</p>", sess["user"], sess["csrf"]))

    def show_metrics(self):
        """给 Zabbix 拉的计数 JSON，不用登录：只有数字。默认只有本机能看，别的地址写在 [webui] metrics_allow"""
        ip = self.client_ip()
        try:
            a = ipaddress.ip_address(ip)
            # 经过反向代理但没有声明 trust_proxy：来源地址不可信，当作外部访问
            ok = (a.is_loopback and not (self.headers.get("X-Forwarded-For") and not self.cfg.trust_proxy)) or any(a in n for n in self.cfg.metrics_allow)
        except ValueError:
            ok = False
        if not ok:
            return self.send(403, "Not allowed", ctype="text/plain; charset=utf-8")
        try:
            return self.send(200, json.dumps(blpages.metrics(self.cfg)), ctype="application/json; charset=utf-8")
        except Exception:  # noqa
            log.exception("webui: metrics failed")
            return self.send(500, '{"monitoring_ok": 0}', ctype="application/json; charset=utf-8")

    def show(self, path, q, sess, partial):
        """v4.2.7 数据页面。partial=1 只返回会变的那一块（自动刷新用）"""
        nonce = secrets.token_urlsafe(18)
        csp = (f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; {'font-src data:; ' if path == '/screen' else ''}script-src 'nonce-{nonce}'; "
               "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        flash = []
        if not partial:
            flash, sess["flash"] = sess["flash"], []
        try:
            v = View(self.cfg)
        except Exception as e:  # noqa
            log.exception("webui: loading data failed")
            return self.send(500, page("Error", f'<div class="crumb"><a href="/targets">&lsaquo; Back to targets</a></div><div class="msg err">Cannot load monitoring data: {esc(type(e).__name__)}. '
                                       'See the webui log.</div>', sess["user"], sess["csrf"]))
        v.q = q
        v.since = last_look(self.cfg.core, sess["user"], v.now, partial) if path == "/" else None
        try:
            return self.show_page(v, path, q, sess, flash, nonce, csp, partial)
        except Exception as e:  # noqa
            log.exception("webui: %s cannot be shown", path)
            msg = (f'<div class="msg err">This page cannot be shown right now ({esc(type(e).__name__)}). Checks and alert mails run separately and are not affected. '
                   'The other pages still work; details are in the webui log.</div>')
            return self.send(500, msg if partial else page("Error", msg, sess["user"], sess["csrf"], path), csp=csp)

    def show_page(self, v, path, q, sess, flash, nonce, csp, partial):
        noc = is_noc(self.cfg, sess["user"])
        if noc and path == "/fix":
            return self.send(200, blnoc.fix_page(v, sess, nonce, q.get("t", "")[:255], q.get("c", "")[:60], flash), csp=csp)
        if path == "/screen":
            return self.send(200, blflow.live(blnoc.slim_view(v), sess) if partial else blflow.show(blnoc.slim_view(v), sess, flash, nonce), headers={"X-App": blmon.APP_VERSION}, csp=csp)
        if noc or path == "/noc":
            return self.send(200, blnoc.home_live(blnoc.slim_view(v), sess) if partial else blnoc.home_page(blnoc.slim_view(v), sess, flash, nonce, not noc), csp=csp)
        if path == "/fix":
            html_ = blfix.fix_page(v, sess, nonce, q.get("t", ""), q.get("c", "")[:60])
            if html_ is None:
                return self.send(404, page("404", "<div class=crumb><a href='/'>&lsaquo; Back to overview</a></div><p>This alert is closed, or the item is not monitored any more. Everything that is open now is on the overview.</p>", sess["user"], sess["csrf"]))
            return self.send(200, html_, csp=csp)
        if path in bllab.PATHS:
            return self.send(200, bllab.live(v, sess, path) if partial and path in bllab.LIVE else bllab.show(v, sess, flash, nonce, path, q), csp=csp)
        if path == blinside.PATH:
            return self.send(200, blinside.live(v, sess) if partial else blinside.page(v, sess, flash, nonce), csp=csp)
        if path == "/ask":
            return self.send(200, blask.page(v, sess, flash, nonce, q, sess["user"] not in self.cfg.viewers), csp=csp)
        if path == "/changes":
            return self.send(200, blchg.page(v, sess, flash, nonce, q, sess["user"] not in self.cfg.viewers), csp=csp)
        if path == "/security":
            return self.send(200, blguard.live(v, sess) if partial else blguard.security_page(v, sess, flash, nonce), csp=csp)
        if path.startswith("/service/"):
            return self.send(200, blservice.service_live(v, sess, path[9:]) if partial else blservice.service_page(v, sess, flash, nonce, path[9:], q), csp=csp)
        if path == "/target":
            html_ = target_page(v, sess, flash, q.get("t", "")[:255], nonce)
            if html_ is None:
                return self.send(404, page("404", "<div class=crumb><a href='/targets'>&lsaquo; Back to targets</a></div><p>Not a monitored target.</p>", sess["user"], sess["csrf"]))
            return self.send(200, html_, csp=csp)
        if path == "/incidents" and q.get("id"):
            html_ = blpages.incident_page(v, sess, q["id"], nonce)
            if html_ is None:
                return self.send(404, page("404", "<div class=crumb><a href='/incidents'>&lsaquo; Back to incidents</a></div><p>No such incident.</p>", sess["user"], sess["csrf"], "/incidents"))
            return self.send(200, html_, csp=csp)
        live, full = {"/": (blpages.home_live, blpages.home_page), "/targets": (lambda v, _: index_live(v), index_page), "/domains": (lambda v, _: domains_live(v), domains_page),
                      "/health": (blpages.health_live, blpages.health_page), "/email": (blpages.email_live, blpages.email_page),
                      "/dashboard": (blpages.wall_live, blpages.wall_page), "/incidents": (blpages.incidents_live, blpages.incidents_page)}[path]
        return self.send(200, live(v, sess) if partial else full(v, sess, flash, nonce), csp=csp)

    def show_settings(self, path, sess, form=None, confirm=False):
        nonce = secrets.token_urlsafe(18)
        csp = (f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'nonce-{nonce}'; "
               "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        flash, sess["flash"] = sess["flash"], []
        try:
            return self.send(200, settings_page(self.cfg, path, sess, flash, nonce, form, confirm), csp=csp)
        except Exception as e:  # noqa
            log.exception("webui: settings page failed")
            return self.send(500, page("Error", f'<div class="crumb"><a href="/targets">&lsaquo; Back to targets</a></div><div class="msg err">Cannot load the settings: {esc(type(e).__name__)}. See the webui log.</div>', sess["user"], sess["csrf"], "/settings"))

    def custom_settings(self, path, sess, q=None, f=None, ip=""):
        nonce = secrets.token_urlsafe(18)
        csp = (f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'nonce-{nonce}'; "
               "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        get, post = SETTINGS_CUSTOM[path]
        try:
            if f is None:
                flash, sess["flash"] = sess["flash"], []
                return self.send(200, get(self.cfg, sess, q, flash, nonce), csp=csp)
            html_ = post(self.cfg, sess, f, nonce, ip)
            if html_ is not None:
                return self.send(200, html_, csp=csp)
        except Exception as e:  # noqa
            msg = str(e) if isinstance(e, SettingsError) else f"Something went wrong ({type(e).__name__}). See the webui log"
            if not isinstance(e, SettingsError):
                log.exception("webui: settings page %s failed", path)
            if f is None:           # 这一页本身打不开：不能重定向回自己
                return self.send(200, page("Settings", SET_CSS + settings_tabs(path) + f'<div class="msg err">{esc(msg)}</div>', sess["user"], sess["csrf"], "/settings"))
            sess["flash"].append(("err", msg))
        return self.redirect(path)

    def do_settings(self, path, sess, f, ip):
        """do = live（实时预览）/ review（确认页）/ edit（回去继续改）/ save / revert"""
        do = f.pop("do", "review")
        if do == "edit":
            return self.show_settings(path, sess, f)
        try:
            st = SETTINGS_PAGES[path](self.cfg)
            if do == "live":
                return self.send(200, st.preview_html(st.read()[0], f)[0])
            if do == "review":
                _, errs, ch = st.submitted(st.read()[0], f)
                if errs or not ch:
                    sess["flash"].append(("err", "Please correct: " + "; ".join(errs.values())) if errs else NO_CHANGE)
                    return self.show_settings(path, sess, f)
                return self.show_settings(path, sess, f, True)
            ch = st.revert(sess["user"], f.get("id", "")) if do == "revert" else st.save(sess["user"], f)
            log.info("webui: user=%s ip=%s settings %s %s: %s", sess["user"], ip, path, "revert" if do == "revert" else "save",
                     "; ".join(f"[{c['sec']}] {c['key']}: {c['old']!r} -> {c['new']!r}" for c in ch))
            sess["flash"].append(("ok", f"{'Reverted' if do == 'revert' else 'Saved'}: {len(ch)} setting(s)"))
        except SettingsError as e:
            sess["flash"].append(("err", str(e)))
        except Exception as e:  # noqa
            log.exception("webui: settings %s failed", do)
            if do == "live":
                return self.send(500, "Preview failed")
            sess["flash"].append(("err", f"Something went wrong ({type(e).__name__}). See the webui log and check the values below"))
        return self.redirect(path)

    def show_uptime(self, path, q, sess, partial):
        """登录页可用性。不依赖 blmon 的 state，uptime 没装或配置有错时只有这一页受影响"""
        nonce = secrets.token_urlsafe(18)
        csp = (f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'nonce-{nonce}'; "
               "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if path == "/uptime/report":
            try:
                name, text, ctype = uptime_report(self.cfg, q.get("p", "month")[:10], q.get("f", ""), nonce)
            except ValueError as e:
                return self.send(404, page("404", f"<div class=crumb><a href='/uptime/sla'>&lsaquo; Back to service levels</a></div><p>{esc(e)}</p>", sess["user"], sess["csrf"], "/uptime"))
            return self.send(200, text, headers={"Content-Disposition": f'attachment; filename="{name}"'} if name else None, ctype=ctype, csp=csp)
        try:
            u = uptime_data(self.cfg)
        except Exception as e:  # noqa
            log.exception("webui: loading uptime data failed")
            u = {"err": f"Cannot load uptime data: {type(e).__name__}. See the webui log."}
        if partial:
            return self.send(200, blsla.live(u) if path == "/uptime/sla" else uptime_live(u), csp=csp)
        if path == "/uptime/sla":
            flash, sess["flash"] = sess["flash"], []
            return self.send(200, blsla.sla_page(u, sess, flash, nonce, q), csp=csp)
        if path == "/uptime/maintenance":
            flash, sess["flash"] = sess["flash"], []
            return self.send(200, uptime_maint_page(u, sess, flash, nonce), csp=csp)
        html_ = uptime_service_page(u, sess, q["s"][:64], nonce) if q.get("s") else uptime_page(u, sess, nonce)
        if html_ is None:
            return self.send(404, page("404", "<div class=crumb><a href='/uptime'>&lsaquo; Back to uptime</a></div><p>Not a monitored login page.</p>", sess["user"], sess["csrf"], "/uptime"))
        self.send(200, html_, csp=csp)

    def signed_in(self, user, stored, ip, to, wrong, code=False):
        self.sessions.ok(ip)
        self.sessions.ok("user:" + user[:64])
        log.info("webui: login ok user=%s ip=%s", user, ip)
        sid, old = self.sessions.new(user), self.sessions.last.get(user)
        self.sessions.s[sid].update(pw=stored, code=code)
        self.sessions.last[user] = (time.time(), ip)
        note_signin(self.cfg, user, ip)
        if wrong or old:
            self.sessions.s[sid]["flash"].append(("err" if wrong >= 3 else "ok", (f"Last sign-in {when(old[0])} from {old[1]}. " if old else "")
                                                  + (f"{wrong} failed attempt(s) on this account in the last 15 minutes." if wrong else "")))
        self.note_origin()
        return self.redirect(login_next(to), self.cookie(sid))

    def login_code(self, f, ip):
        """登录第二步：手机上的数字。错的跟密码错算在同一把锁里"""
        k = f.get("step") or ""
        p = bltotp.pending(k, ip)
        if not p or self.cfg.users.get(p["user"]) != p["pw"]:
            return self.send_login(401, "Sign in again.")
        user = p["user"]
        if not self.sessions.attempt(ip, "user:" + user[:64], known_address(self.cfg, user, ip)):
            log.warning("webui: login locked ip=%s", ip)
            return self.send_login(429, "Too many failed attempts. Try again in 15 minutes.", p["next"])
        ok, why = bltotp.check(self.cfg.core, user, f.get("code"))
        if not ok:
            log.warning("webui: wrong phone code user=%r ip=%s", user[:32], ip)
            return self.send(401, bltotp.ask_page(k, why)) if p["tries"] < bltotp.TRIES else self.send_login(401, "Sign in again.", p["next"], user)
        if not bltotp.finish(k):                    # 同一张表同时送两次
            return self.send_login(401, "Sign in again.", p["next"], user)
        return self.signed_in(user, p["pw"], ip, p["next"], p["wrong"] + p["tries"] - 1, True)

    def do_POST(self):
        self.auto = False
        self.refresh()
        if not self.guard():
            return
        path = urllib.parse.urlsplit(self.path).path
        f = self.form()
        if f is None:
            return self.send(413, "Request too large")
        ip = self.client_ip()

        if path == "/login" and f.get("step"):
            return self.login_code(f, ip)
        if path == "/login":
            user, pw = self.cfg.find_user(f.get("user")), f.get("password") or ""
            uk = "user:" + user[:64]
            stored = self.cfg.users.get(user)
            if not self.sessions.attempt(ip, uk, stored is not None and known_address(self.cfg, user, ip)):
                log.warning("webui: login locked ip=%s", ip)
                return self.send_login(429, "Too many failed attempts. Try again in 15 minutes.", f.get("next"))
            good = verify_password(pw, stored or _DUMMY_HASH) and stored is not None
            if not good:
                log.warning("webui: login failed user=%r ip=%s", user[:32], ip)
                return self.send_login(401, "Wrong username or password.", f.get("next"), f.get("user") or "")
            wrong = max(0, len(self.sessions.fails.get(uk, [])) - 1)
            if bltotp.on(self.cfg, user):          # 密码对了还不算登录，错误次数也还不清掉
                return self.send(200, bltotp.ask_page(bltotp.wait(user, stored, ip, login_next(f.get("next")), wrong)))
            return self.signed_in(user, stored, ip, f.get("next"), wrong)

        sess = self.who()
        if not sess:
            return self.redirect("/login")
        if not hmac.compare_digest(f.get("csrf", ""), sess["csrf"]):
            log.warning("webui: CSRF check failed user=%s ip=%s path=%s", sess["user"], ip, path)
            return self.send(403, page("403", "<p>This page has expired. <a href='/'>Reload</a> and try again.</p>"))

        if path == "/logout":
            self.sessions.drop(self.sid())
            Screens.drop(self.cfg, self.sid())
            return self.redirect("/login", self.cookie("", 0))
        if path == "/handling" and blnoc.handling_on(self.cfg.core) and sess["user"] not in self.cfg.viewers:
            return self.do_handling(sess, f, ip)
        if is_noc(self.cfg, sess["user"]):
            log.warning("webui: NOC user=%s ip=%s tried to change %s", sess["user"], ip, path)
            return self.send(403, page("403", "<div class=crumb><a href='/'>&lsaquo; Back</a></div><p>Only an administrator can do this. Nothing was changed.</p>", sess["user"], sess["csrf"]))
        if path == "/changes":
            return self.do_changes(sess, f, ip)
        if sess["user"] in self.cfg.viewers:
            log.warning("webui: read-only user=%s ip=%s tried to change %s", sess["user"], ip, path)
            sess["flash"].append(("err", "Your account can view everything but not change anything. Nothing was changed"))
            return self.redirect(path if path in ("/ask", "/security", "/uptime/sla", "/uptime/maintenance") or path in SETTINGS_PAGES or path in SETTINGS_CUSTOM or path[9:] in blservice.INFO else "/")
        if path == "/add":
            return self.do_add(sess, f, ip)
        if path == "/remove":
            return self.do_remove(sess, f, ip)
        if path == "/recheck":
            return self.do_recheck(sess, f, ip)
        if path == "/silence":
            return self.do_silence(sess, f, ip)
        if path == "/unsilence":
            return self.do_unsilence(sess, f, ip)
        if path in SETTINGS_PAGES:
            return self.do_settings(path, sess, f, ip)
        if path in SETTINGS_CUSTOM:
            return self.custom_settings(path, sess, f=f, ip=ip)
        if path.startswith("/service/") and path[9:] in blservice.INFO:
            try:
                sess["flash"].append(blservice.service_post(self.cfg, self.res, sess, path[9:], f, ip))
            except Exception as e:  # noqa
                log.exception("webui: service change failed")
                sess["flash"].append(("err", f"Not saved: {type(e).__name__}. See the webui log"))
            return self.redirect(path)
        if path == "/ask":
            to = "/ask"
            try:
                kind, msg, to = blask.post(self.cfg, self.res, sess, f, ip)
            except (SettingsError, ValueError) as e:
                kind, msg = "err", "Not saved: " + str(e).replace("Not saved: ", "", 1)
            except Exception as e:  # noqa
                log.exception("webui: ask change failed")
                kind, msg = "err", f"Not saved: {type(e).__name__}. See the webui log"
            log.info("webui: user=%s ip=%s ask %s -> %s", sess["user"], ip, f.get("do", "")[:12], msg)
            sess["flash"].append((kind, msg))
            return self.redirect(to)
        if path in ("/analysis/undo", "/analysis/change", "/analysis/note", "/analysis/opinion", "/analysis/accept"):
            try:
                kind, msg = bllab.post(self.cfg, sess, path, f)
            except Exception as e:  # noqa
                log.exception("webui: analysis change failed")
                kind, msg = "err", f"Not saved: {type(e).__name__}. See the webui log"
            log.info("webui: user=%s ip=%s analysis %s -> %s", sess["user"], ip, path[10:], msg)
            sess["flash"].append((kind, msg))
            return self.redirect("/analysis/causes" if path == "/analysis/note" else "/analysis/learning")
        if path == "/security":
            try:
                sess["flash"].append(blguard.security_post(self.cfg, sess, f, ip))
            except Exception as e:  # noqa
                log.exception("webui: security change failed")
                sess["flash"].append(("err", f"Not saved: {type(e).__name__}. See the webui log"))
            return self.redirect(path)
        if path in ("/test", "/runnow", "/maintenance"):
            return self.do_action(path, sess, f, ip)
        if path == "/uptime/sla":
            try:
                kind, msg = blsla.sla_post(self.cfg, sess, f)
            except Exception as e:  # noqa
                log.exception("webui: service level change failed")
                kind, msg = "err", f"Not saved: {type(e).__name__}. See the webui log"
            log.info("webui: user=%s ip=%s service level %s -> %s", sess["user"], ip, (f.get("do") or "")[:8], msg)
            sess["flash"].append((kind, msg))
            return self.redirect("/uptime/sla")
        if path == "/uptime/maintenance":
            try:
                kind, msg = uptime_maint_save(self.cfg, sess["user"], f)
            except Exception as e:  # noqa
                log.exception("webui: saving maintenance failed")
                kind, msg = "err", f"Not saved: {type(e).__name__}. See the webui log"
            log.info("webui: user=%s ip=%s uptime maintenance svc=%s remove=%s -> %s", sess["user"], ip, (f.get("svc") or "")[:32], (f.get("remove") or "")[:12], msg)
            sess["flash"].append((kind, msg))
            return self.redirect("/uptime/maintenance")
        self.send(404, "Not found")

    def do_changes(self, sess, f, ip):
        """Changes 页的存、删、马上量。回 JSON，画面不用重新载入（写到一半的字不会不见）"""
        try:
            if sess["user"] in self.cfg.viewers:
                raise ValueError("Your account can view everything but not change anything")
            o = blchg.post(self.cfg, sess, f)
        except (ValueError, SettingsError) as e:
            o = {"ok": False, "msg": str(e)}
        except OSError as e:
            log.error("webui: change cannot be saved: %s", type(e).__name__)
            o = {"ok": False, "msg": "Not saved: the server cannot write to its disk. See the Health page"}
        except Exception as e:  # noqa
            log.exception("webui: change failed")
            o = {"ok": False, "msg": f"Not saved: {type(e).__name__}. See the webui log"}
        log.info("webui: user=%s ip=%s changes %s -> %s", sess["user"], ip, re.sub(r"[^a-z]", "", f.get("do", ""))[:12], "ok" if o["ok"] else o["msg"])
        return self.send(200, json.dumps(o, ensure_ascii=False), ctype="application/json; charset=utf-8")

    def do_handling(self, sess, f, ip):
        """谁在跟：只记录，不影响任何警报"""
        k, name = (f.get("k") or "")[:200], blnoc.clean_name(f.get("name"))
        back = f.get("back") or "/"
        back = back if re.fullmatch(r"/(fix\?[A-Za-z0-9%&=._+\-~]{1,400})?", back) else "/"
        now_, later = blnoc._things(View(self.cfg), True)
        if k not in {blnoc.key_of(i) for i, _ in now_ + later}:
            sess["flash"].append(("ok", "This problem is already solved"))
        elif not name and not f.get("off"):
            sess["flash"].append(("err", "Please enter your name"))
        else:
            try:
                blnoc.set_handling(self.cfg.core, k, "" if f.get("off") else name, sess["user"])
                log.info("webui: user=%s ip=%s handling %r -> %s", sess["user"], ip, k, "released" if f.get("off") else name)
                sess["flash"].append(("ok", "Handed over. Nobody is shown as handling it now" if f.get("off") else f"{name} is shown as handling this. The alert stays on until it is solved"))
            except OSError as e:
                log.error("webui: writing handling.json failed: %s", e)
                sess["flash"].append(("err", "Not saved. See the webui log"))
        return self.redirect(back)

    def do_add(self, sess, f, ip):
        items, errs = validate_add(self.cfg, self.res, f)
        if errs:
            sess["flash"] += [("err", e) for e in errs]
            return self.redirect("/targets")
        for spec, line in items:
            save_history(self.cfg, sess["user"], "add-" + spec)
            replaced = blmon.targets_add(self.cfg.core.targets_file, spec, line)
            log.info("webui: user=%s ip=%s %s %s", sess["user"], ip, "update" if replaced else "add", " ".join(line.split()))
            sess["flash"].append(("ok", ("Updated: " if replaced else "Added: ") + " ".join(line.split())))
        return self.redirect("/targets")

    def do_remove(self, sess, f, ip):
        target = (f.get("target") or "").strip()
        try:
            blmon.target_key(target)
        except ValueError:
            sess["flash"].append(("err", f"{target} is not a valid IP or range"))
            return self.redirect("/targets")
        save_history(self.cfg, sess["user"], "remove-" + target)
        r, key = blmon.targets_remove(self.cfg.core.targets_file, target)
        log.info("webui: user=%s ip=%s remove %s -> %s", sess["user"], ip, key, r)
        sess["flash"].append({"removed": ("ok", f"Removed {key}"),
                              "excluded": ("ok", f"{key} is inside a monitored range; added exclusion line !{key}"),
                              "absent": ("err", f"{key} is not in the target list")}[r])
        return self.redirect("/targets")


    # ---- v4.2.7 立即重查 / 静音
    def known(self, target):
        """只接受正在监控的 IP 或 @域名"""
        if target.startswith("@"):
            return target[1:] in self.cfg.core.domains
        self.cfg.core.load_targets()
        return target in self.cfg.core.by_ip

    def do_recheck(self, sess, f, ip):
        t = (f.get("t") or "").strip()
        if t.startswith("@") or not self.known(t):
            sess["flash"].append(("err", "Only monitored IPs can be re-checked"))
            return self.redirect("/targets")
        err = recheck(self.cfg, self.res, t, sess["user"])
        if not err and blmon.daemon_status(self.cfg.core):
            blmon.request_run(self.cfg.core, "ip", t, sess["user"])
        log.info("webui: user=%s ip=%s recheck %s -> %s", sess["user"], ip, t, err or "done")
        if err:
            sess["flash"].append(("err", err))
        return self.redirect(turl(t))

    def do_silence(self, sess, f, ip):
        t, chk = (f.get("t") or "").strip(), f.get("check") or ""
        why = re.sub(r"[^\w .,:;()/#@+\-]", " ", f.get("why") or "").strip()[:120]
        mode = f.get("mode") or ""
        hours = {"ack": blmon.SILENCE_MAX_HOURS, "1": 1, "4": 4, "24": 24, "168": 168}.get(mode)
        if not self.known(t) or chk not in blmon.SILENCE_CHECKS or not hours or not why:
            sess["flash"].append(("err", "Not saved: a reason, a check and a duration are required"))
            return self.redirect(turl(t) if self.known(t) else "/targets")
        now = time.time()
        if mode == "ack" and not blmon.problem_present(blmon.load_state(self.cfg.core.state_file) or {}, t, chk):
            sess["flash"].append(("err", "Nothing to acknowledge: this check has no open problem. Use a fixed duration instead"))
            return self.redirect(turl(t))
        item = {"id": secrets.token_hex(6), "target": t, "check": chk, "until": round(now + hours * 3600), "ack": mode == "ack",
                "by": sess["user"], "why": why, "created": round(now)}
        try:
            blmon.silence_update(self.cfg.core, lambda xs: [x for x in xs if (x["target"], x["check"]) != (t, chk)] + [item])
        except OSError as e:
            log.error("webui: writing silence.json failed: %s", e)
            sess["flash"].append(("err", "Not saved: cannot write silence.json, see the webui log"))
            return self.redirect(turl(t))
        log.info("webui: user=%s ip=%s silence %s %s %s why=%r", sess["user"], ip, t, chk, mode, why)
        sess["flash"].append(("ok", "Acknowledged: no more alerts until it recovers (7 days at most)" if mode == "ack" else
                              f"Silenced until {when(item['until'])}"))
        return self.redirect(turl(t))

    def do_action(self, path, sess, f, ip):
        """v4.3：自测 / 全部马上查 / 维护时段。自测和重查交给 blmon-daemon 做，这里只留一张条子"""
        core, name = self.cfg.core, (f.get("name") or "")[:16]
        if path == "/maintenance":
            if f.get("end"):
                blmon.silence_update(core, lambda xs: [x for x in xs if x["target"] != "*"])
                msg = ("ok", "Maintenance window ended. Problems that are still open are alerted now")
            else:
                why = re.sub(r"[^\w .,:;()/#@+\-]", " ", f.get("why") or "").strip()[:120]
                hours = {"1": 1, "2": 2, "4": 4, "8": 8, "24": 24}.get(f.get("hours") or "")
                if not why or not hours:
                    msg = ("err", "Not saved: a reason and a duration are required")
                else:
                    now = time.time()
                    blmon.silence_update(core, lambda xs: [x for x in xs if x["target"] != "*"] + [{
                        "id": secrets.token_hex(6), "target": "*", "check": "all", "until": round(now + hours * 3600), "ack": False,
                        "by": sess["user"], "why": why, "created": round(now)}])
                    msg = ("ok", f"Maintenance window on until {when(now + hours * 3600)}")
        elif not blmon.daemon_status(core):
            msg = ("err", "The blmon-daemon service is not running, so nothing was started")
        elif path == "/runnow":
            blmon.request_run(core, "all", "", sess["user"])
            msg = ("ok", "Started. Every address is being checked again; this takes a few minutes")
        elif name == "all" or name in blpages.blhealth.TESTS:
            blmon.request_run(core, "test", name, sess["user"])
            msg = ("ok", "Test started. The result appears below within about 30 seconds")
        else:
            msg = ("err", "Unknown test")
        log.info("webui: user=%s ip=%s %s %s -> %s", sess["user"], ip, path, name, msg[1])
        sess["flash"].append(msg)
        return self.redirect("/health")

    def do_unsilence(self, sess, f, ip):
        sid, t = f.get("id") or "", (f.get("t") or "").strip()
        try:
            blmon.silence_update(self.cfg.core, lambda xs: [x for x in xs if x.get("id") != sid])
        except OSError as e:
            log.error("webui: writing silence.json failed: %s", e)
            sess["flash"].append(("err", "Not saved: cannot write silence.json, see the webui log"))
            return self.redirect(turl(t) if self.known(t) else "/targets")
        log.info("webui: user=%s ip=%s unsilence %s id=%s", sess["user"], ip, t, sid[:12])
        sess["flash"].append(("ok", "Silence removed. If the problem is still open, the next run alerts"))
        return self.redirect(turl(t) if self.known(t) else "/targets")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, handler):
        self.address_family = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
        super().__init__(addr, handler)


def _safe(fn):
    def run(self):
        try:
            return fn(self)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # noqa
            log.exception("webui: %s failed", urllib.parse.urlsplit(self.path).path[:60])
            self.send(500, "This page could not be built. Details are in the log: journalctl -u blmon-webui")
    return run


Handler.do_GET, Handler.do_POST = _safe(Handler.do_GET), _safe(Handler.do_POST)


def main():
    ap = argparse.ArgumentParser(description="blmon web UI (localhost / intranet only)")
    ap.add_argument("-c", "--config", default="/etc/blmon/blmon.ini")
    ap.add_argument("--hash-password", action="store_true", help="generate a password hash for [webui.users]")
    ap.add_argument("--check", action="store_true", help="check the configuration only, do not start")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    if a.hash_password:
        pw = getpass.getpass("New password: ")
        if len(pw) < 10:
            sys.exit("Password must be at least 10 characters")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("Passwords do not match")
        print(hash_password(pw))
        return

    cfg = WebConfig(a.config)
    blmon.setup_logging(cfg.core, a.verbose)
    probs = cfg.problems()
    if probs:
        for p in probs:
            log.error("webui config error: %s", p)
        sys.exit(2)
    if a.check:
        print(f"Config OK: will listen on http://{cfg.bind}:{cfg.port}/ , {len(cfg.users)} user(s), "
              f"targets = {cfg.core.targets_file}")
        return

    import blmgr
    log.addHandler(blmgr.Errors(blmon._side_path(cfg.core, "own-errors-web.json"), blmon.APP_VERSION))
    Handler.cfg, Handler.ini_mtime = cfg, os.stat(cfg.path).st_mtime_ns
    Handler.sessions = Sessions(cfg.session_minutes, cfg.session_max)
    Handler.res = blmon.make_resolver(cfg.core)
    srv = Server((cfg.bind, cfg.port), Handler)
    log.info("webui started: http://%s:%d/ (localhost/intranet only), targets = %s", cfg.bind, cfg.port, cfg.core.targets_file)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
