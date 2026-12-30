#!/usr/bin/env python3
"""
blmond.py - blmon 的常驻监控服务（v4.3，systemd 单元 blmon-daemon）

和每小时一轮的 blmon.timer 用同一套检查函数、同一份 blmon.ini / targets.conf / state.json / 历史，两种方式可以随时互换。
同一时间只会有一个在跑：两边抢同一把锁 <state_file>.lock。

各项检查按自己的间隔跑（[daemon]，括号里是默认值）
  权威 DNS                     authdns_seconds (60)
  DNS 服务                     dns_seconds (60)
  公共 DNS 解析                extdns_seconds (120)
  SMTP / 握手 / TLS / 中继      smtp_seconds (300)，只对 targets.conf 里打开了这些检查的 IP
  黑名单 + PTR，单独写的 IP     dnsbl_key_minutes (15)
  黑名单，网段里的 IP           dnsbl_minutes (60)，切成小片轮流查，不会一次全发出去
  域名记录 / 注册到期           domain_minutes (60)
  证书                         [cert] interval_hours；SNDS：[snds] interval_hours

告警
  * 服务类连续失败 fail_count (3) 次才告警；黑名单和 PTR 当场复查一次
  * 外网控制点（control）也连不上时，算监控机自己断网：不改状态、不发一堆误报，只发一封自检告警
  * group_seconds (30) 内的变化合并成一封；这段时间里自己好了的不发
  * flap_minutes (60) 内变化 flap_changes (4) 次 = flapping：告知一次后静默，稳定 flap_stable_minutes (30) 后再通知最终状态
  * 严重问题 escalate_hours (4) 小时没恢复再提醒，之后每 remind_every_hours (24) 小时一次；0 = 关闭
  * 所有邮件先进 SQLite 发件箱，发不出去就重试，重启也不会丢

数据：state.json 仍是唯一的“当前状态”（原子写入）；blmon.db 存事件、响应时间、每个 IP 的上次检查时间、发件箱。

用法
  blmond.py -c /etc/blmon/blmon.ini                        由 systemd 启动
  blmond.py --dry-run --seconds 120                        试跑：不发信、不写任何文件，最后打印一行关键字
"""

import argparse
import contextlib
import configparser
import copy
import datetime
import fcntl
import json
import logging
import math
import os
import queue
import re
import shutil
import signal
import socket
import sqlite3
import sys
import threading
import urllib.parse
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blbrain  # noqa: E402
import blcause  # noqa: E402
import blchg  # noqa: E402
import blcve  # noqa: E402
import bldaily  # noqa: E402
import bldeep  # noqa: E402
import blext  # noqa: E402
import blflow
import blhealth  # noqa: E402
import blinside
import blknow  # noqa: E402
import blmgr  # noqa: E402
import blmon  # noqa: E402
import blneed  # noqa: E402
import blnoc  # noqa: E402
import blpath  # noqa: E402
import blreport  # noqa: E402
import blroot  # noqa: E402
import blrules
import blsec  # noqa: E402
import blverify  # noqa: E402
import blwatch  # noqa: E402

log = blmon.log
ACTIVE = ("smtp", "handshake", "tls", "relay")
EASED = "#eased"
JAM = 60                 # 数据库这么多秒都写不进去，警报就不等它，直接寄
EXPIRED = re.compile(r"\bexpired\b", re.I)
PARTLY = {"nodes": "node|", "dnsdeep": "dns|"}         # 这几类时好时坏的也要报：检查 → key 的开头
EV_KEYS = ("listed", "delisted", "remind", "ptr", "svc", "cert", "mail", "authdns")
SLICE_SECONDS = 20          # 每隔这么久发一小片黑名单查询
ZONE_FAILS, ZONE_REST = 25, 1800      # 一个列表连续 25 次没应答 → 歇 30 分钟再试
SEC_JOBS = ("watch", "look", "left", "region", "pages", "cve")      # 安全检查：出错只记在 Security 页，不算监控本身有问题
JOB_HARD_LIMIT = 1200       # 单个检查卡住这么久 → 整个进程退出，由 systemd 重启


def waiting(text, d, now):
    """时好时坏的，这次刚好是好的：照实写“现在 ok”，不能还写着连不上"""
    base = re.split(r" (?:no longer reachable|fails on and off)\b", text)[0]
    return f"{base + '. It' if base == text else base} {blmon.swing_text(d, now)}"


class NetDown(Exception):
    """监控机自己连不上外网"""


# =========================================================================== 配置
class Settings:
    def __init__(self, cp):
        d = cp["daemon"] if cp.has_section("daemon") else {}

        def num(key, default, low, high):
            return min(high, max(low, float((d.get(key, "") or "").strip() or default)))
        self.authdns = num("authdns_seconds", 60, 30, 3600)
        self.dns = num("dns_seconds", 60, 30, 3600)
        self.extdns = num("extdns_seconds", 120, 60, 3600)
        self.smtp = num("smtp_seconds", 300, 60, 86400)
        self.dnsbl_key = num("dnsbl_key_minutes", 15, 5, 1440) * 60
        self.dnsbl = num("dnsbl_minutes", 60, 15, 1440) * 60
        self.domain = num("domain_minutes", 60, 15, 1440) * 60
        self.fail_count = int(num("fail_count", 3, 1, 20))
        self.serial_minutes = num("serial_minutes", 15, 0, 1440)
        self.group = num("group_seconds", 30, 0, 600)
        self.flap_changes = int(num("flap_changes", 4, 3, 100))
        self.flap = num("flap_minutes", 60, 5, 1440) * 60
        self.flap_stable = num("flap_stable_minutes", 30, 5, 1440) * 60
        self.escalate = num("escalate_hours", 4, 0, 720) * 3600
        self.remind = num("remind_every_hours", 24, 1, 720) * 3600
        self.disk = num("disk_percent", 90, 50, 99)
        # 警报发出去之前的独立验证（blverify.py）
        self.warn_mail = blmon.truthy(d.get("warn_mail", "no") or "no")
        t = (d.get("admin_report", "17:00") or "").strip().lower()
        m = re.fullmatch(r"([01]?\d|2[0-3])[:.]([0-5]\d)", t)
        self.daily = int(m.group(1)) * 60 + int(m.group(2)) if m else None               # 每天的管家报告；no 或空白 = 不写
        self.private = [a for a in blmon._csv(d.get("admin_mail", "")) if "@" in a]      # 管家的信只寄这里；空白 = test_recipient
        self.tune = blmon.truthy(d.get("tune", "yes") or "yes")
        self.verify = blmon.truthy(d.get("verify", "yes") or "yes")
        self.second = blmon._csv(d.get("second_dns", "")) or ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
        self.hold = num("hold_minutes", 30, 0, 240) * 60
        self.control = blmon._csv(d.get("control", "")) or ["198.41.0.4", "192.33.4.12", "199.7.91.13"]   # 根 DNS：a / c / d


def keep_good(path, cfg):
    """能用的设定留一份在数据目录：blmon.ini 改坏了又刚好重开机时，照样有得用"""
    for src, name in ((path, blmon.GOOD_INI), (cfg.targets_file, blmon.GOOD_TARGETS)):
        dst = blmon._side_path(cfg, name)
        try:
            with open(src, encoding="utf-8") as f:
                text = f.read()
            if os.path.abspath(src) == dst:
                continue
            with contextlib.suppress(OSError):
                with open(dst, encoding="utf-8") as f:
                    if f.read() == text:
                        continue
            fd = os.open(dst + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)       # 里面有密码，只有服务自己能读
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(dst + ".tmp", dst)
        except (OSError, UnicodeDecodeError) as e:
            log.warning("The copy of the working settings was not saved: %s", type(e).__name__)


def load_config(path, targets=None):
    """读 ini + targets。配置有错抛 ValueError（blmon.Config 遇到错误会 sys.exit，这里拦下来，保留旧配置继续跑）"""
    try:
        cfg = blmon.Config(path)
        real = cfg.targets_file
        cfg.targets_file = targets or real
        cfg.load_targets()
        cfg.targets_file = real                    # 继续看着原来那个文件：修好了马上换回去
        cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
        cp.optionxform = str
        cp.read(path, encoding="utf-8")
        opt = Settings(cp)
        opt.x = blext.ExtConfig(cp, cfg)
        cfg.ext_names = {n["ip"]: n["name"] for n in opt.x.nodes}         # 只在 [mailnodes] 里的服务器，信里也要写名字
        noc = [a for sn in cp.sections() if sn.startswith("notify.") for k in ("to", "critical_to", "report_to") for a in blmon._csv(cp[sn].get(k) or "")]        # 没开的也算
        opt.private, opt.private_why = blrules.private(opt.private, cfg.test_recipient, noc + list(cfg.report_to or ()))
        opt.raw = {(sn, k): v for sn in cp.sections() for k, v in cp[sn].items()}
    except SystemExit as e:
        raise ValueError(str(e)) from e
    except Exception as e:  # noqa
        raise ValueError(f"{type(e).__name__}: {e}") from e
    if not cfg.targets:
        raise ValueError("no targets")
    cfg.recheck = cfg.recheck_delay       # 二次确认在工作线程里做，应用结果时不再等待
    cfg.recheck_delay = 0
    cfg.svc_fail_runs = opt.fail_count
    cfg.sig_watch = opt.x.sig_on             # DNSSEC 到期由 dnssec 检查逐台看
    cfg.authdns_fail_runs = max(cfg.authdns_fail_runs, opt.fail_count)
    # 改完区域到从服务器同步之间 serial 本来就会短暂不一致，持续 serial_minutes 才算
    cfg.authdns_mismatch_runs = max(cfg.authdns_mismatch_runs, math.ceil(opt.serial_minutes * 60 / opt.authdns))
    for w in blrules.limits(cfg, opt):                     # 死规则：放在最后，前面怎么设都超不过
        log.debug("A setting was above the fixed limit, using %s", w)
    return cfg, opt


# =========================================================================== SQLite
class Store:
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS checked(ip TEXT PRIMARY KEY, t REAL);
    CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, t REAL, who TEXT, kind TEXT, level TEXT, text TEXT);
    CREATE INDEX IF NOT EXISTS events_t ON events(t);
    CREATE TABLE IF NOT EXISTS samples(t REAL, key TEXT, ms REAL);
    CREATE INDEX IF NOT EXISTS samples_kt ON samples(key, t);
    CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, created REAL, subject TEXT, body TEXT, html TEXT, report INTEGER,
        tries INTEGER DEFAULT 0, next REAL, sent REAL, error TEXT);
    CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, who TEXT, start REAL, end REAL, level TEXT, data TEXT);
    CREATE INDEX IF NOT EXISTS incidents_who ON incidents(who, start);
    CREATE TABLE IF NOT EXISTS daily(day TEXT, key TEXT, ok INTEGER, n INTEGER, PRIMARY KEY(day, key));
    CREATE TABLE IF NOT EXISTS zstat(hour INTEGER, zone TEXT, n INTEGER, err INTEGER, PRIMARY KEY(hour, zone));
    CREATE TABLE IF NOT EXISTS probes(token TEXT PRIMARY KEY, route TEXT, sent REAL, st TEXT, data TEXT, tries INTEGER DEFAULT 0, next REAL);
    """

    def __init__(self, path):
        self.lock, self.broken, self.path, self.rest = threading.RLock(), "", path, 0.0
        self.db = sqlite3.connect(path, timeout=10, check_same_thread=False, isolation_level=None)
        self.db.executescript(self.SCHEMA)
        if "rcpt" not in [r[1] for r in self.db.execute("PRAGMA table_info(outbox)")]:
            self.db.execute("ALTER TABLE outbox ADD COLUMN rcpt TEXT DEFAULT ''")
        blbrain.setup(self.run)
        blcause.setup(self.run)
        blmgr.setup(self.run)
        if path != ":memory:":
            os.chmod(path, 0o600)

    def run(self, sql, args=(), many=False):
        with self.lock:
            try:
                cur = self.db.executemany(sql, args) if many else self.db.execute(sql, args)
                return cur.fetchall() if cur.description else cur.rowcount
            except sqlite3.DatabaseError as e:
                if re.search(r"malformed|not a database", str(e)):         # 跑到一半坏掉：主循环看到就重启，下次开的时候换新的
                    self.broken = str(e)
                raise

    def note(self, sql, args=(), many=False):
        """只是记录和统计：写不进去（锁住、磁盘满）就少那几笔，绝不能挡住后面的警报。停半分钟才再试：锁住的时候每一次都要等 10 秒"""
        if time.time() < self.rest:
            return 0
        try:
            return self.run(sql, args, many)
        except sqlite3.Error as e:
            self.rest = time.time() + 30
            log.error("A record could not be written, the check goes on: %s", e)
            return 0

    @contextlib.contextmanager
    def tx(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def get(self, k, default=None):
        r = self.run("SELECT v FROM meta WHERE k=?", (k,))
        return json.loads(r[0][0]) if r else default

    def put(self, k, v):
        self.run("INSERT INTO meta VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v, ensure_ascii=False)))

    def prune(self, now):
        self.run("DELETE FROM samples WHERE t<?", (now - 14 * 86400,))
        self.run("DELETE FROM events WHERE t<?", (now - 180 * 86400,))
        self.run("DELETE FROM incidents WHERE end<?", (now - 400 * 86400,))
        self.run("DELETE FROM daily WHERE day<?", (time.strftime("%Y-%m-%d", time.localtime(now - 400 * 86400)),))
        self.run("DELETE FROM zstat WHERE hour<?", (now - 30 * 86400,))
        self.run("DELETE FROM probes WHERE sent<?", (now - 90 * 86400,))
        self.run("DELETE FROM outbox WHERE sent IS NOT NULL AND created<?", (now - 30 * 86400,))


def open_store(path):
    """数据库坏了不能让监控起不来：把坏的改名留着，开一个新的（只丢事件记录和趋势，当前状态在 state.json）"""
    try:
        if os.path.exists(path + ".bad"):
            raise sqlite3.DatabaseError("it failed while running")
        st = Store(path)
        if st.run("PRAGMA quick_check(1)")[0][0] == "ok":
            return st
        raise sqlite3.DatabaseError("quick_check failed")
    except sqlite3.DatabaseError as e:
        if isinstance(e, sqlite3.OperationalError) and "locked" in str(e):
            raise
        log.error("blmon.db is damaged (%s); it was put aside and a new one was started", e)
        for x in ("", "-wal", "-shm"):
            if os.path.exists(path + x):
                os.replace(path + x, f"{path}{x}.damaged")
        with contextlib.suppress(OSError):
            os.remove(path + ".bad")
        st = Store(path)
        with contextlib.suppress(Exception):
            n = salvage(path + ".damaged", st)
            st.put("db_replaced", {"t": round(time.time()), "why": str(e)[:80], "kept": n})
        return st


def salvage(old, st):
    """从坏掉的数据库里救得回多少算多少。还没寄出的信最要紧。→ {表: 行数}"""
    out, src = {}, sqlite3.connect(f"file:{urllib.parse.quote(old)}?mode=ro", uri=True)
    try:
        for t in ("outbox", "meta", "incidents", "events", "daily", "tuned", "judged", "missed", "causes", "mgr_acts", "hourly", "trail"):
            n = 0
            try:
                cols = [r[1] for r in st.run(f"PRAGMA table_info({t})")]
                for r in src.execute(f"SELECT {','.join(cols)} FROM {t}"):
                    n += st.run(f"INSERT OR IGNORE INTO {t} VALUES({','.join('?' * len(cols))})", r)
            except sqlite3.Error:                 # 读到坏的地方为止
                pass
            out[t] = n
    finally:
        src.close()
    return out


def open_state(path):
    """state.json 坏了（断电、磁盘满）：用每小时留的 state.json.bak，免得当成第一次运行、丢掉已知的问题"""
    st = blmon.load_state(path)
    if st is None and os.path.exists(path):
        os.replace(path, path + ".damaged")
        st = blmon.load_state(path + ".bak")
        log.error("state.json is damaged and was put aside; %s", "the hourly copy is used" if st else "no copy exists, starting with a first run")
    return st


def sd_notify(msg):
    path = os.environ.get("NOTIFY_SOCKET")
    if not path:
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + path[1:] if path.startswith("@") else path)
            s.sendall(msg.encode())
    except OSError as e:
        log.warning("sd_notify failed: %s", type(e).__name__)


# =========================================================================== 检查任务
class LastMailError(logging.Handler):
    """记住最近一次发信失败的原因，给 Health 页诊断用"""
    text = ""

    def emit(self, rec):
        m = rec.getMessage()
        if m.startswith("Sending via ") and "failed" in m:
            LastMailError.text = m[:200]
        elif m.startswith("Sent via "):
            LastMailError.text = ""


class Job:
    """prep（主线程，拷贝需要的状态）→ run（工作线程，只做网络）→ apply（主线程，改状态）"""

    def __init__(self, name, label, every, prep, run, apply):
        self.name, self.label, self.every = name, label, every
        self.prep, self.run, self.apply = prep, run, apply
        self.next = 0.0
        self.started = self.last_ok = self.dur = 0.0
        self.err = ""


def seen_since_boot(d, key, now):
    """重启或升级后，那一项重新查过一次才可以再说“还没好”。最多等 15 分钟，不会因此不提醒"""
    boot = getattr(d, "boot", 0)
    if now - boot >= 900:
        return True
    kind, _, rest = key.partition("|")
    if kind == "dnsbl":
        return d.checked.get(rest, 0) >= boot
    name = {"dns": "authdns", "pub": "extdns", "svc": "dns" if key.endswith("|dns") else "active"}.get(kind) or ((d.state.get("find") or {}).get(rest) or {}).get("area")
    j = d.jobs.get({"attack": "watch", "page": "pages"}.get(name, name))
    return j is None or j.last_ok >= boot


def sla_mail(target):
    """网页上按“寄报告”：另开一个程序去寄（test 只寄测试地址）；结果写给网页看。任何错误都不影响监控"""
    import re
    import subprocess
    m = re.fullmatch(r"(test|report):([0-9a-zW\-]{3,10})", target)
    ini = os.environ.get("BLMON_UPTIME_INI") or "/etc/blmon/uptime.ini"
    if not m:
        return
    try:
        import uptime_probe
        d = uptime_probe.Cfg(ini).history_dir
        p = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "uptime_sla.py"), "-c", ini, "--period", m.group(2),
                            "--test-mail" if m.group(1) == "test" else "--mail-now"], capture_output=True, text=True, timeout=180)
        word = (p.stdout.strip().splitlines() or ["REPORT-ERROR no answer"])[-1]
        ok = p.returncode == 0
        text = (("to the test address" if m.group(1) == "test" else "to the report recipients") + f", period {m.group(2)}") if ok else word.replace("REPORT-ERROR ", "")[:160]
        tmp = os.path.join(d, "mail-last.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"t": round(time.time()), "ok": ok, "text": text}, f)
        os.replace(tmp, tmp[:-4])
        log.info("Service level report by e-mail: %s", "sent" if ok else "failed")
    except Exception as e:  # noqa
        log.error("Service level report by e-mail failed: %s", type(e).__name__)


PATH_OF = ("DNS", "SMTP", "Mail server", "Network path")       # “路不通”那一行，恢复时会用这几个名字来讲


class Daemon:
    def __init__(self, path, dry=False):
        self.path, self.dry = path, dry
        broken = ""
        try:
            self.cfg, self.opt = load_config(path)
        except ValueError as e:                    # 设定坏了：用上一份能用的，绝不能整个停掉没人知道
            good = blmon.last_good(path)
            if dry or not good:
                raise
            self.cfg, self.opt = load_config(*good)
            broken = str(e)[:150]
        self.back = set()             # 暂停检查的服务器里，这一轮要轻轻连一次的
        self.refused = {}             # 被邮件服务器拒绝的收件人 → [时间, 原因]
        self.res = blmon.make_resolver(self.cfg)
        self.res.spare = blverify.second(self.opt.second) if self.opt.second else None
        self.boot = time.time()
        self.settle = 0.0             # 刚升级：新检查第一次看到的是本来就有的事，这段时间不寄给 NOC
        self.stop = False
        self.done = queue.Queue()
        self.sender_wake = threading.Event()
        self.zones_good, self.zones_bad, self.zone_streak, self.zone_rest = [], {}, {}, {}
        self.unknown = {}             # ip -> 没应答的列表
        self.active_fail = {}         # ip -> 主动检查连续全失败次数
        self.problems = {}            # 自身问题 key -> {"since", "text", "alerted"}
        self.rev, self.dirty, self.saved = 0, False, 0.0
        self.last_tick = {}
        self.rush = set()
        self.chg_ask = {}             # 网页上按了“现在就量”的 CHG → 几时按的
        self.ever = set()             # 首次运行：每个 IP 都查过一遍之前不发告警
        self.hour = {"t0": time.time(), "q": 0, "err": 0, "dur": 0.0, "ev": {k: [] for k in EV_KEYS}}
        self.mtimes = self._mtimes()
        old = open_state(self.cfg.state_file)
        self.baseline = old is None
        self.state = old or {}
        self.store = Store(":memory:") if dry else open_store(blmon._side_path(self.cfg, "blmon.db"))
        self.checked = dict(self.store.run("SELECT ip, t FROM checked"))
        self.pending = self.store.get("pending") or []        # [[时间, 类别, 事件]]
        self.failing = {}                                     # 一直出错的警报环节 {名字: 从几时起}
        self.jam = 0.0                                        # 数据库从几时起写不进去（磁盘满、锁住）；0 = 正常
        self.direct, self.direct_next = {}, 0.0               # 不经过数据库直接寄的 {id(信): busy / sent}
        self.hold = {}                                        # 发件箱里改不了状态的信 {编号: 这之前不要再寄}
        h = self.store.get("hour")
        if h and time.time() - h["t0"] < 7200:
            self.hour = h
        self.seen_ports = set(self.state.get("seen_ports") or [])
        if self.state.get("app") != blmon.APP_VERSION:
            self.state["app"], self.state["app_t"] = blmon.APP_VERSION, self.boot
        self.settle = self.state.get("app_t", 0) + 10 * 3600          # 最慢的检查 4 小时一次、要两次才算
        self.sys = {}
        self.mail_bad = 0             # 发信登录连续失败几次
        self.find_n = {}              # 新检查的发现：连续出现次数
        self.sec, self.cve = blsec.load(self.cfg, "security"), blsec.load(self.cfg, "cve")
        self.rounds, self.attack_seen = [], 0.0       # 最近几轮 name server 的反应
        self.cfg.proof = self.state.setdefault("proof", {})
        self.retune()
        self.skew = None              # 时钟差（秒），见 blverify.clock_skew
        self.outside = blpath.Outside(self.state.get("outside"))       # 我们连不到的服务器，外面看是怎样
        self.mgr = blmgr.Manager(self.store.run, dry)
        self.jobs = self._make_jobs()
        if "inside" not in self.jobs:
            self.guard(self.drop_inside)
        self._spread()
        if broken:
            self.problem("config", f"blmon.ini or targets.conf has an error; running with the last settings that worked: {broken}")
        elif not dry:
            keep_good(path, self.cfg)

    # ---------------------------------------------------------------- 任务表
    def _make_jobs(self):
        o = self.opt
        jobs = [
            Job("zones", "Blacklist health", 1800, lambda: None, self.run_zones, self.apply_zones),
            Job("authdns", "Authoritative DNS", o.authdns, self.prep_authdns, self.run_authdns, self.apply_authdns),
            Job("extdns", "Public DNS", o.extdns, lambda: {"extdns": copy.deepcopy(self.state.get("extdns") or {})},
                self.run_extdns, self.apply_extdns),
            Job("dns", "DNS service", o.dns, lambda: self.pick(("dns",)), self.run_svc, self.apply_svc),
            Job("active", "SMTP and mail ports", o.smtp, self.prep_active, self.run_active, self.apply_active),
            Job("dnsbl", "Blacklists and PTR", SLICE_SECONDS, self.prep_dnsbl, self.run_dnsbl, self.apply_dnsbl),
            Job("domains", "Domains and expiry", o.domain, lambda: dict(self.stub("mail_last"), **self.stub("mail")), self.run_domains, self.apply_domains),
            Job("cert", "TLS certificates", 3600, self.prep_cert, self.run_cert, self.apply_cert),
            Job("snds", "Microsoft SNDS", 3600, lambda: self.stub("snds"), self.run_snds, self.apply_snds),
            Job("nodes", "Mail server conversations", o.x.node_seconds, self.prep_nodes, self.run_nodes, self.apply_nodes),
            Job("pulse", "Mail servers, quick look", o.x.pulse_seconds, self.prep_pulse, self.run_pulse, self.apply_pulse),
            Job("master", "DNS master", 60, lambda: self.opt.x.master, self.run_master, self.apply_master),
            Job("flow", "Mail round trip", 60, self.prep_flow, self.run_flow, self.apply_flow),
            Job("mx", "MX records", 3600, lambda: None, self.run_mx, self.apply_mx),
            Job("deliver", "Gmail and Outlook reachability", 3600, lambda: None, self.run_deliver, self.apply_deliver),
            Job("dnsdeep", "DNS over TCP and EDNS0", 900, lambda: self.stub("authdns_ipcache"),
                self.run_dnsdeep, self.apply_dnsdeep),
            Job("dnssec", "DNSSEC signatures", 4 * 3600, lambda: sorted(self.state.get("extdns") or {}), lambda c, r, st: blext.dnssec_watch(c, r, o.x, st) if self.clock_ok() else {}, self.apply_dnssec),
            Job("wire", "Domain registry and name servers", 2 * 3600, lambda: self.stub("authdns_ipcache"), self.run_wire, self.apply_wire),
            Job("accept", "Mail accepted for our domains", 1800, self.prep_accept, self.run_accept, self.apply_accept),
            Job("know", "New versions and advisories", 1800, self.prep_know, self.run_know, self.apply_know),
            Job("sites", "Website certificates", 6 * 3600, lambda: None, self.run_sites, self.apply_sites),
            Job("renew", "Certificate renewal", 6 * 3600, lambda: blext.renew_names(self.state, self.sec, time.time()) or False, self.run_renew, self.apply_renew),
            Job("zabbix", "Zabbix (read-only)", 120, lambda: None, lambda c, r, _: blext.zabbix_problems(o.x), self.apply_zabbix),
            Job("mailpath", "Alert mail sign-in", 1800, self.prep_mailpath, lambda c, r, _: blhealth.run_test(c, r, "mail"), self.apply_mailpath),
            Job("normal", "Usual response times", 900, lambda: copy.deepcopy(self.state.get("normal") or {}), lambda c, r, st: blroot.normal(c, None, st), self.apply_normal),
            Job("watch", "DNS attack signs", 60, lambda: self.stub("authdns_ipcache"), self.run_watch, self.apply_watch),
            Job("look", "Lookalike domains", 1800, lambda: self.due("look", 20 * 3600, True), self.run_look, self.apply_look),
            Job("left", "DNS records nobody uses", 1800, lambda: self.due("left", 6.5 * 86400, True), self.run_left, self.apply_left),
            Job("region", "DNS from other countries", 300, self.prep_region, self.run_region, self.apply_region),
            Job("pages", "Login page changes", 1800, lambda: copy.deepcopy(self.sec.get("pages") or {}), self.run_pages, self.apply_pages),
            Job("cve", "Vulnerability news", 1800, self.prep_cve, self.run_cve, self.apply_cve),
            Job("brain", "Analysis", 900, lambda: copy.deepcopy([(self.state.get("brain") or {}).get("learned"), (self.state.get("normal") or {}).get("from")]), self.run_brain, self.apply_brain),
            Job("cause", "Finding causes", 60, self.prep_cause, self.run_cause, lambda n: None),
            Job("chg", "Checks before and after a change", 30, self.prep_chg, self.run_chg, self.apply_chg),
            Job("inside", "Inside the mail servers", 60, lambda: None, lambda c, r, _: blinside.run(c._ini_path), self.apply_inside),
            Job("system", "This server", 300, lambda: None, lambda c, r, _: blhealth.collect(c), self.apply_system),
        ]
        return {j.name: j for j in jobs if self._wanted(j.name)}

    def _wanted(self, name):
        c = self.cfg
        used = {x for t in c.targets for x in t.checks}
        x = self.opt.x
        return {"nodes": any(n["ports"] for n in x.nodes), "pulse": any(n["ports"] for n in x.nodes), "master": bool(x.master and x.master["zone"]), "flow": x.flow_on, "mx": bool(x.mx_domains), "deliver": bool(x.deliver),
                "dnsdeep": bool(c.authdns_zones), "dnssec": x.sig_on, "know": x.sec.online, "wire": bool(self.wire_zones()), "accept": bool(x.accept) and any(p == 25 for n in x.nodes for p, _ in n["ports"]), "sites": bool(x.sites), "zabbix": x.zbx_on, "system": not self.dry, "normal": not self.dry, "brain": not self.dry, "cause": not self.dry, "chg": not self.dry, "inside": not self.dry and os.path.exists(blinside.DB),
                "watch": x.sec.watch and bool(c.authdns_zones), "look": x.sec.look and bool(x.sec.domains), "left": x.sec.left and bool(x.sec.domains or x.sec.zones),
                "region": x.sec.region and bool(c.authdns_zones), "pages": x.sec.pages, "cve": x.sec.cve,
                "mailpath": not self.dry and "email" in dict(c.notifiers),
                "authdns": bool(c.authdns_zones), "dns": "dns" in used, "active": bool(used & set(ACTIVE)),
                "domains": bool(c.domains), "cert": "cert" in used, "snds": bool(c.snds_key),
                "extdns": self._extdns_on()}.get(name, True)

    def _extdns_on(self):
        cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
        cp.read(self.cfg._ini_path, encoding="utf-8")
        return cp.has_section("extdns") and blmon.truthy(cp["extdns"].get("enabled", "no"))

    def _spread(self):
        """启动时错开，不一起冲出去。先查黑名单是否可用，再开始滚动"""
        now = time.time()
        for i, j in enumerate(self.jobs.values()):
            j.next = now + {"zones": 0, "dnsbl": 5, "nodes": 15, "pulse": 8, "master": 12, "mx": 20, "dnsdeep": 25, "flow": 30, "deliver": 35, "sites": 45, "domains": 60, "cert": 90,
                            "snds": 120, "mailpath": 40, "normal": 150, "watch": 10, "pages": 180, "region": 200, "look": 240, "left": 300, "wire": 100, "accept": 130, "know": 330, "cve": 360, "brain": 75, "cause": 45, "inside": 50}.get(j.name, 1 + i)
        # 没有“上次检查时间”的 IP 随机分到一个周期里；单独写的 IP 先查
        rest = [t.ip for t in self.cfg.targets if t.ip not in self.checked and t.ip not in blmon.TARGET_LINE]
        blmon.random.shuffle(rest)
        if not self.baseline:
            for i, ip in enumerate(rest):
                self.checked[ip] = now - self.opt.dnsbl * (1 - i / max(1, len(rest)))

    def pick(self, checks, only=None):
        out = []
        for t in self.cfg.targets:
            cs = [c for c in t.checks if c in checks]
            if cs and (only is None or t.ip in only):
                out.append(blmon.Target(t.ip, t.name, t.expect_ptr, cs))
        return out

    def stub(self, key):
        return {key: copy.deepcopy(self.state.get(key) or {})}

    # ---------------------------------------------------------------- 调度
    def start_job(self, j):
        try:
            arg = j.prep()
        except Exception as e:  # noqa
            log.exception("%s: preparing failed", j.name)
            j.err, j.next = type(e).__name__, time.time() + 60
            return
        if arg is False:              # 这次没有要做的
            j.last_ok, j.next = time.time(), time.time() + j.every
            return
        j.started = time.time()
        cfg, res = self.cfg, self.res

        def work():
            try:
                out = (j, cfg, j.run(cfg, res, arg), None)
            except NetDown as e:
                out = (j, cfg, None, e)
            except BaseException as e:  # noqa
                log.exception("%s: check failed", j.name)
                out = (j, cfg, None, e)
            self.done.put(out)
        threading.Thread(target=work, name=j.name, daemon=True).start()

    def finish_job(self, j, cfg, result, exc):
        now = time.time()
        j.dur, j.started = now - (j.started or now), 0.0
        j.next = max(now + 1, now - j.dur + j.every)
        if self.jobs.get(j.name) is not j or cfg is not self.cfg:       # 检查期间重新加载了配置：旧结果不用
            return
        if isinstance(exc, NetDown):
            j.err = "monitor has no network"
            self.guard(self.mgr.ran, j, now, j.err, True)
            self.problem("network", "This monitoring server cannot reach the internet; results are not being used")
            return
        if exc is not None:
            j.err = type(exc).__name__
            self.guard(self.mgr.ran, j, now, j.err)
            return
        if j.name in ("authdns", "extdns", "dns"):      # 这些检查走到这里说明外网是通的
            self.clear("network")
        if self.skew is not None and abs(self.skew) >= 600:
            self.problem("clock", f"This server's clock is {abs(self.skew) / 60:.0f} minutes {'ahead' if self.skew > 0 else 'behind'}. Certificate, signature and registration dates are not judged until it is right")
        else:
            self.clear("clock")
        try:
            err = j.apply(result)
        except Exception as e:  # noqa
            log.exception("%s: applying the result failed", j.name)
            err = "internal " + type(e).__name__
        j.err = err or ""
        if not err:
            j.last_ok = now
        self.guard(self.mgr.ran, j, now, j.err)
        self.dirty = True

    # ---------------------------------------------------------------- 外网控制点
    def net_alive(self, cfg):
        """先问 root，再问公共 DNS：只要有一个回应，就不能说是这台 VM 没有网络"""
        for c in list(self.opt.control) + [r for r in ("8.8.8.8", "1.1.1.1", "9.9.9.9") if self.opt.control]:
            ip, _, port = c.partition("@")
            if blmon.soa_query(ip, ".", 3, 1, int(port or 53)).get("status") in ("ok", "lame"):
                return True
        return False

    # ---------------------------------------------------------------- 权威 DNS / 公共 DNS / DNS 服务
    def prep_authdns(self):
        return self.stub("authdns_ipcache")

    def run_authdns(self, cfg, res, st):
        r = blmon.authdns_run(cfg, st)
        if any(v["level"] == "bad" for v in r.values()) and not self.near(r) and not self.net_alive(cfg):
            raise NetDown()
        self.from_outside(lambda: blpath.confirm(r, self.outside, self.places()))
        return st, r

    # ---- 我们连不到时，从外面再问一次。只在工作线程里问；出错就照原来的结果告警
    def places(self):
        s = self.opt.x.sec
        return s.countries if s.outside else []

    def from_outside(self, fn):
        self.tried(fn, None)

    @staticmethod
    def tried(fn, otherwise):
        """验证本身出错：照原来的结果告警，绝不因此漏掉"""
        try:
            return fn()
        except Exception:  # noqa
            log.exception("Checking a result a second way failed; the first result is used")
            return otherwise

    def prove(self, who, check, text):
        """这个警报是怎样确认的，写进信和“怎么处理”页"""
        p, now = self.state.setdefault("proof", {}), time.time()
        self.cfg.proof = p
        k = f"{who}|{check}".lower()
        if text:
            p[k] = {"text": text, "t": round(now)}
        else:
            p.pop(k, None)
        for x in [x for x, v in p.items() if now - v["t"] > 90 * 86400]:
            del p[x]

    def second(self):
        return blverify.second(self.opt.second)

    def clock_ok(self):
        """时钟差超过 10 分钟：靠日期判断的结果都不能用。问不到就当它是准的（系统自己的对时另外有检查）"""
        if self.opt.verify:
            self.skew = self.tried(blverify.clock_skew, None)
        return self.skew is None or abs(self.skew) < 600

    def blocked_ips(self):
        """外面确认是好的、只是我们到不了的 name server"""
        return {i[0].rpartition("@")[2] for z in (self.state.get("authdns") or {}).values() for i in z.get("issues") or () if i[0].startswith("path:")}

    def svc_outside(self, cfg, svc):
        """端口连不上的：外面连得上就标成 blocked"""
        ns, ask = {}, {}
        for n, ip, z in blsec.servers(cfg, copy.deepcopy(self.state.get("authdns_ipcache") or {})):
            ns.setdefault(ip, (n, z))
        for (ip, c), r in svc.items():
            if r["status"] == "down" and ":" not in ip and (c in ("smtp", "hs") or ip in ns):
                ask[(ip, c)] = f"dns|{ip}|{ns[ip][1]}" if c == "dns" else f"tcp|{ip}|{r.get('port') or 25}"
        self.outside.here({f"dns|{ip}" if c == "dns" else f"tcp|{ip}|{r.get('port') or 25}" for (ip, c), r in svc.items() if r["status"] == "up"})
        self.outside.ask(ask.values(), self.places())
        unseen = {}
        for (ip, c), k in ask.items():
            st, v = self.outside.get(k)
            name, what = (f"{ns[ip][0]} ({ip})", "") if c == "dns" else (cfg.label(ip), " port " + k.rpartition("|")[2])
            if st == "up":
                svc[(ip, c)] = dict(svc[(ip, c)], status="blocked", detail=blpath.up_text(name, v, what))
            elif st == "part":
                svc[(ip, c)] = dict(svc[(ip, c)], out=1, detail=f"{svc[(ip, c)].get('detail', '')}; from outside also not normal: it answers from only {blpath.places(v)}".strip("; "))
            elif st == "down":
                svc[(ip, c)] = dict(svc[(ip, c)], out=1)
            elif not st and self.outside.blind(k):
                unseen[(ip, c)] = blpath.blind_text(name, v, what)
        for (ip, c), text in unseen.items():            # 同一类的别台都没有坏，才可以只写“看不到”；有别台坏，就当它也坏了
            others = [r["status"] for (i, d), r in svc.items() if d == c and (i, d) not in unseen]
            had = [d[c]["status"] for i, d in (self.state.get("svc") or {}).items() if c in d and (i, c) not in unseen and i in cfg.by_ip]
            zone = c == "dns" and any(z.get("level") == "bad" for z in (self.state.get("authdns") or {}).values())
            if "down" not in others + had and not zone:
                svc[(ip, c)] = dict(svc[(ip, c)], status="blocked", detail=text)

    def apply_authdns(self, out):
        st, r = out
        self.state["outside"] = self.outside.data()
        self.state["authdns_ipcache"] = st["authdns_ipcache"]
        for z, v in r.items():
            m = re.search(r"slowest (\d+) ms", v["detail"])
            if m:
                self.sample("ns:" + z, int(m.group(1)))
        self.round({"ns:" + z: {"bad": "down", "warn": "blocked" if blpath.only_path(v) else "up"}.get(v["level"], "up") for z, v in r.items()})
        self.emit({"authdns": blmon.update_authdns_state(self.cfg, self.state, r)})

    @staticmethod
    def near(r):
        """坏掉的 name server 隔壁（同一个 /24）有别台回答得到：网络是通的，不用再问外面"""
        ip = lambda s: s.rpartition("(")[2].rstrip(")").rpartition(".")[0]                         # noqa: E731
        good = {ip(w) for v in r.values() for w in v["serials"]}
        bad = {i[0].rpartition("@")[2].rpartition(".")[0] for v in r.values() if v["level"] == "bad" for i in v["issues"] if i[0].startswith(("down:", "lame:"))}
        return bool(bad) and bad <= good

    def run_extdns(self, cfg, res, st):
        ev = blmon.run_extdns_checks(cfg, st)
        if any(x[2] == "bad" for x in ev) and not self.net_alive(cfg):
            raise NetDown()
        if self.opt.verify:
            old = copy.deepcopy(self.state.get("extdns") or {})
            ev = self.tried(lambda: blverify.public_dns(cfg, st, ev, old, self.outside, self.places()), ev)
        return st, self.explain_extdns(cfg, st, ev)

    def explain_extdns(self, cfg, st, ev):
        """SERVFAIL 时查一次真正的原因，写进说明。只在刚坏或过了 30 分钟时查；查不出来就照原样"""
        old = self.state.get("extdns") or {}
        for d, x in (st.get("extdns") or {}).items():
            if x["status"] != "bad" or "SERVFAIL" not in x["detail"]:
                continue
            w = (old.get(d) or {}).get("why")
            if not w or time.time() - w.get("t", 0) > 1800:
                try:
                    w = blext.dns_why(cfg, d, re.match(r"[0-9a-f.:]+", x["detail"]).group(0), blocked=self.blocked_ips())
                except Exception:  # noqa
                    log.exception("Finding the cause for %s failed", d)
                    w = None
            if w:
                x["why"] = w
                if w["text"]:
                    x["detail"] += f". Cause: {w['text']}"
        return [(d, a, b, st["extdns"][d]["detail"] if b == "bad" else det) for d, a, b, det in ev]

    def apply_extdns(self, out):
        st, ev = out
        raw = {d: x.get("status") for d, x in (st.get("extdns") or {}).items()}              # 量到的，给统计用
        if "extdns" in st:
            ev = self.steady_extdns(st["extdns"], ev)
            self.state["extdns"] = st["extdns"]
        L = []
        for d, ost, s, det in ev:
            new = {"level": "bad", "kind": "pubdns", "issues": [["pubdns", "bad", f"External resolver failure: {det}"]], "detail": det} \
                if s == "bad" else {"level": "ok", "kind": "pubdns", "issues": [], "detail": det}
            L.append((d, {"level": ost}, new))
            if s == "bad":
                self.prove(d, "Public DNS", st["extdns"][d].get("proof", ""))
        self.round({"pub:" + d: "down" if x == "bad" else "up" for d, x in raw.items()})
        for d, x in raw.items():
            self.count("dns:" + d, x == "ok")       # 每个域名从公共 DNS 查得到的比例，总览的 30 days
        self.emit({"authdns": L})

    def steady_extdns(self, E, ev):
        """公共 DNS 一坏一好、来来回回：跟 name server 一样，先稳一阵才说恢复。直接改 E，返回要讲的变化"""
        P, old, now, out = self.state.setdefault("extdns_part", {}), self.state.get("extdns") or {}, time.time(), []
        for d in [d for d in P if d not in E]:
            del P[d]
        for d, x in E.items():
            blmon.seen(P.setdefault(d, {}), x["status"] == "bad", now, (old.get(d) or {}).get("status") == "bad")
        for d, a, b, det in ev:
            p, o = P.setdefault(d, {}), old.get(d) or {}
            if b == "bad":
                blmon.fell(p, now)
            elif o.get("status") == "bad" and not blmon.calm(p, now):
                det = waiting(o["detail"], p, now)
                E[d] = dict(o, detail=det, checked=E[d].get("checked"), had=E[d].get("had"))
                continue
            out.append((d, a, b, det))
        return out

    def run_svc(self, cfg, res, targets):
        svc = blmon.run_checks(cfg, res, targets, [])[2]
        if any(r["status"] == "down" for r in svc.values()) and not self.net_alive(cfg):
            raise NetDown()
        self.from_outside(lambda: self.svc_outside(cfg, svc))
        return svc

    def apply_svc(self, svc):
        svc = {k: v for k, v in svc.items() if k[0] in self.cfg.by_ip}
        self.round({f"{c}:{ip}": r["status"] for (ip, c), r in svc.items()})
        for (ip, c), r in svc.items():
            if r.get("ms") is not None:
                self.sample(f"{c}:{ip}", r["ms"])
        self.update(svc=svc)

    # ---------------------------------------------------------------- SMTP / 握手 / TLS / 中继
    def prep_active(self):
        paused = blmon.active_paused(self.cfg, self.state)
        now = time.time()
        for ip in sorted(paused):                 # 暂停期间每 5 分钟轻轻连一次：回来了就马上恢复检查，免得漏掉下一次故障
            b = self.state["backoff"][ip]
            if ip in self.cfg.by_ip and now - b.get("look", 0) >= 300:
                b["look"] = round(now)
                self.back.add(ip)
        t = [x for x in self.pick(ACTIVE) if x.ip not in paused]
        hs = (self.cfg.hs_ports or [(25, "")])[0][0]
        look, self.back = {ip: 25 if "smtp" in self.cfg.by_ip[ip].checks else hs for ip in self.back if ip in self.cfg.by_ip}, set()
        return (t, self.stub("mail_last"), paused, look) if t or look else False

    def run_active(self, cfg, res, arg):
        targets, st, paused, look = arg
        with blmon.ThreadPoolExecutor(max_workers=6) as ex:
            back = [ip for ip, ok in zip(sorted(look), ex.map(lambda ip: blmon.tcp_answers(ip, look[ip]), sorted(look))) if ok]
        if back:
            paused = paused - set(back)
            targets = targets + [blmon.Target(t.ip, t.name, t.expect_ptr, [c for c in t.checks if c in ACTIVE]) for t in cfg.targets if t.ip in back]
        _, ptrs, svc, _, _, _ = blmon.run_checks(cfg, res, targets, [])
        mail = blmon.run_mail_checks(cfg, res, targets, ptrs, st, domains={})
        for t in cfg.targets:                       # 暂停中还是没有回应的：不再打扰它，但是照样算这一次，也照样从外面看它是不是真的倒了
            if t.ip in look and t.ip in paused:
                svc[(t.ip, "smtp" if "smtp" in t.checks else "hs")] = {"status": "down", "detail": f"no answer on port {look[t.ip]}", "port": look[t.ip]}
        if any(r["status"] == "down" for r in svc.values()) and not self.net_alive(cfg):
            raise NetDown()
        seen = dict(svc)
        for t in targets:                           # 只有 TLS 端口、没有 port 25 检查的，全部连不上也要从外面问
            hs = {int(k[1][3:]): r["status"] in ("closed", "error") for k, r in mail.items() if k[0] == t.ip and k[1].startswith("hs:")}
            if hs and all(hs.values()) and (t.ip, "smtp") not in svc:
                seen[(t.ip, "hs")] = {"status": "down", "detail": f"no answer on port {min(hs)}", "port": min(hs)}
        self.from_outside(lambda: self.svc_outside(cfg, seen))
        return svc, mail, st, paused, {k: v for k, v in seen.items() if v["status"] == "blocked"}

    def apply_active(self, out):
        svc, mail, st, paused, cut = out
        self.state.setdefault("mail_last", {}).update({k: v for k, v in st["mail_last"].items() if not k.startswith("expiry@")})
        live = self.cfg.by_ip
        still = {k[0] for k in svc if k[1] == "hs"}            # 暂停中、没有 port 25 检查、还是没有回应
        svc = {k: v for k, v in svc.items() if k[0] in live and k[1] != "hs"}
        mail = {k: v for k, v in mail.items() if k[0] in live}
        # 全部端口都连不上：连续 fail_count 次才交给 active_backoff（暂停探测并告警一次）
        wait = set()
        for ip in ({k[0] for k in svc} | {k[0] for k in mail}) - set(paused):
            up = [v["status"] != "down" for k, v in svc.items() if k[0] == ip] + \
                 [v["status"] not in ("closed", "error") for k, v in mail.items() if k[0] == ip and k[1].startswith("hs:")]
            self.active_fail[ip] = 0 if any(up) or not up else self.active_fail.get(ip, 0) + 1
            if 0 < self.active_fail[ip] < blmon.need_fails(self.cfg, ip):
                wait.add(ip)
        bo = blmon.active_backoff(self.cfg, self.state, self.cfg.targets, paused, {k: v for k, v in svc.items() if k[0] not in wait},
                                  {}, {k: v for k, v in mail.items() if k[0] not in wait}) if not self.baseline else []
        off = set(paused) | blmon.active_paused(self.cfg, self.state)
        gone, own = off | wait, {ip for ip, c in svc if c == "smtp"}
        for k, ip, detail in bo:
            self.active_fail.pop(ip, None)
            if ip in own:                           # 有 port 25 检查的：警报、恢复、从外面看，都走平常那一条路，这里只管暂停
                if k == "resumed":
                    self.guard(blreport.track, self.store.run, ip, "active", "ok", "mail ports answer again", f"active|{ip}", time.time())       # 旧版本开的那一次在这里结束
                continue
            why = (cut.get((ip, "hs")) or {}).get("detail", "")
            if k == "paused":
                self.state["backoff"][ip]["cut"] = int(bool(why))
            self.message(*blmon.backoff_message(self.cfg, k, ip, detail, why))
            self.event(ip, "active", "bad" if k == "paused" else "ok", "no mail port answers" if k == "paused" else "mail ports answer again", f"active|{ip}")
        for ip in still:                            # 本来只是我们这边不通，现在从外面看也不通了：这才是真的故障
            b = self.state["backoff"].get(ip) or {}
            if b.get("cut") and (ip, "hs") not in cut:
                b["cut"] = 0
                self.message(*blmon.backoff_message(self.cfg, "paused", ip, "now also no answer from outside"))
                self.event(ip, "active", "bad", "no mail port answers, also not from outside", f"active|{ip}")
        blmon.recent_recoveries(self.cfg, self.state, {}, [b for b in bo if b[1] not in own])
        self.round({f"smtp:{ip}": cut.get((ip, c), r)["status"] for (ip, c), r in svc.items() if c == "smtp"})
        for (ip, c), r in svc.items():
            if r.get("ms") is not None:
                self.sample(f"{c}:{ip}", r["ms"])
        self.update(svc={k: dict(cut.get(k, v), **({"skip": 1} if k[0] in wait else {"sure": 1} if k[0] in off else {})) for k, v in svc.items()},
                    mail={k: v for k, v in mail.items() if k[0] not in gone})

    # ---------------------------------------------------------------- 黑名单 + PTR（滚动小片）
    def run_zones(self, cfg, res, _):
        return blmon.sane_zones(cfg, res) if blmon.resolver_alive(cfg, res) else None        # resolver_alive 自己会重试

    def apply_zones(self, out):
        j = self.jobs["zones"]
        if out is None or not out[0]:
            j.next = time.time() + 60
            self.problem("resolver", "The DNS resolver is not answering; blacklist checks cannot run (check unbound; blmon --check-resolver)" + ("" if not self.opt.second else ". The other checks use a public resolver until it is back")
                         if out is None else "No blacklist is usable; check the resolver (blmon --selftest)")
            return "resolver not answering" if out is None else "no usable list"
        self.clear("resolver")
        for z, why in out[1].items():
            if z not in self.zones_bad:
                log.warning("Skipping blacklist %s: %s", z, why)
        self.zones_good, self.zones_bad = out
        if self.jobs["dnsbl"].err == "":                  # 查询还是大部分失败的时候，不能因为名单自己醒着就当成有结果
            self.state["zones_off"] = sorted(self.zones_bad)

    def live_zones(self, now):
        return [z for z in self.zones_good if self.zone_rest.get(z, 0) <= now]

    def due_ips(self, now):
        out = []
        for t in self.cfg.targets:
            if "dnsbl" not in t.checks and "ptr" not in t.checks:
                continue
            every = self.opt.dnsbl_key if t.ip in blmon.TARGET_LINE else self.opt.dnsbl
            late = now - self.checked.get(t.ip, 0) - every
            if t.ip in self.rush or late >= 0:
                out.append((t.ip not in self.rush, -late, t.ip))
        return [ip for _, _, ip in sorted(out)]

    def prep_dnsbl(self):
        now = time.time()
        zones, due = self.live_zones(now), self.due_ips(now)
        if not zones or not due:
            return False
        n_key = sum(1 for t in self.cfg.targets if t.ip in blmon.TARGET_LINE)
        # 平均速度的 2 倍就够追上落下的；首次运行和 Run now 用大片
        rate = n_key * SLICE_SECONDS / self.opt.dnsbl_key + (len(self.cfg.targets) - n_key) * SLICE_SECONDS / self.opt.dnsbl
        n = 25 if self.baseline or self.rush else max(1, math.ceil(rate * 2))
        ips = set(due[:n])
        sbl = self.state.get("dnsbl", {})
        return (self.pick(("dnsbl", "ptr"), ips), zones, {(ip, z) for ip in ips for z in sbl.get(ip, {})},
                {ip: (self.state.get("ptr", {}).get(ip) or {"status": "ok"}) for ip in ips})

    def run_dnsbl(self, cfg, res, arg):
        targets, zones, listed, ptr_old = arg
        jobs = [(t.ip, z) for t in targets if "dnsbl" in t.checks for z in zones]
        with blmon.ThreadPoolExecutor(max_workers=cfg.workers) as ex:
            bl = dict(zip(jobs, ex.map(lambda p: blmon.dnsbl_lookup(res, p[0], cfg.query_zone(p[1])), jobs)))
            pt = [t for t in targets if "ptr" in t.checks]
            ptrs = dict(zip([t.ip for t in pt], ex.map(lambda t: blmon.ptr_lookup(res, t.ip, t.expect_ptr), pt)))
            raw = {k: v[0] for k, v in bl.items()}
            # 二次确认：新列入、解除、PTR 变化，都隔几秒再查一次，两次一致才算
            chg = [p for p, r in bl.items() if (r[0] == "listed" and p not in listed) or (r[0] == "clean" and p in listed)]
            pchg = [t for t in pt if ptrs[t.ip]["status"] not in ("error", ptr_old[t.ip]["status"])]
            if chg or pchg:
                time.sleep(cfg.recheck)
                for p, r in zip(chg, ex.map(lambda p: blmon.dnsbl_lookup(res, p[0], cfg.query_zone(p[1])), chg)):
                    if r[0] != bl[p][0]:
                        log.info("Not confirmed on recheck (%s then %s), state kept", bl[p][0], r[0])
                        bl[p] = ("error", [], "not confirmed on recheck")
                for t, r in zip(pchg, ex.map(lambda t: blmon.ptr_lookup(res, t.ip, t.expect_ptr), pchg)):
                    if r["status"] != ptrs[t.ip]["status"]:
                        ptrs[t.ip] = {"status": "error", "ptr": ""}
            # 换一个来源再确认：黑名单直接问名单自己的服务器，PTR 问另一组解析器
            ver = {}
            if self.opt.verify and not self.baseline:
                L, r2 = blverify.Lists(res), self.second()
                todo = [p for p in chg if bl[p][0] in ("listed", "clean")]
                ver.update(zip(todo, ex.map(lambda p: self.tried(lambda: L.check(".".join(reversed(p[0].split("."))), cfg.query_zone(p[1]), bl[p][0]), ("", "")), todo)))
                pt2 = [t for t in pchg if ptrs[t.ip]["status"] != "error"]
                ver.update(zip([(t.ip, "ptr") for t in pt2], ex.map(lambda t: self.tried(lambda: blverify.ptr(r2, t.ip, t.expect_ptr, ptrs[t.ip]["status"]), ("", "")), pt2)))
        return [t.ip for t in targets], bl, ptrs, raw, ver

    def apply_dnsbl(self, out):
        ips, bl, ptrs, raw, ver = out
        now = time.time()
        err = sum(1 for v in raw.values() if v == "error")
        self.hour["q"] += len(raw)
        self.hour["err"] += err
        self.hour["dur"] += self.jobs["dnsbl"].dur
        by_zone = {}
        for (ip, z), v in raw.items():
            by_zone.setdefault(z, []).append(v)
        hr = int(now // 3600 * 3600)
        self.store.note("INSERT INTO zstat VALUES(?,?,?,?) ON CONFLICT(hour,zone) DO UPDATE SET n=n+excluded.n, err=err+excluded.err",
                        [(hr, z, len(v), v.count("error")) for z, v in by_zone.items()], many=True)
        if raw and err / len(raw) > 0.5:
            self.jobs["zones"].next = now            # 马上复查解析器
            return "most blacklist queries failed, state kept"
        self.state["zones_off"] = sorted(self.zones_bad)
        for z, vs in by_zone.items():
            self.zone_streak[z] = self.zone_streak.get(z, 0) + len(vs) if all(v == "error" for v in vs) else 0
            if any(v != "error" for v in vs):
                self.guard(self.mgr.awake, z, now)
            if self.zone_streak[z] >= ZONE_FAILS:
                self.guard(self.mgr.rest, z, self.cfg.dnsbls.get(z, z), ZONE_REST // 60, now)
                log.warning("Blacklist %s is not answering, paused for %d min", z, ZONE_REST // 60)
                self.zone_rest[z], self.zone_streak[z] = now + ZONE_REST, ZONE_FAILS - 1     # 歇完一片还不应答就继续歇
        live = self.cfg.by_ip
        soon = set()
        blverify.forget(self.state, [f"{'ptr' if p == 'ptr' else 'bl'}|{ip}|{p}|{s}" for ip, p, s in self.calm(ips, bl, ptrs)])
        for (ip, z), (vd, proof) in ver.items():
            st = ptrs[ip]["status"] if z == "ptr" else bl[(ip, z)][0]
            ok, note = blverify.settle(self.state, f"{'ptr' if z == 'ptr' else 'bl'}|{ip}|{z}|{st}", vd, self.opt.hold, now)
            if ok:
                if st not in ("ok", "clean"):
                    self.prove(ip, "PTR" if z == "ptr" else "Blacklist", note or proof)
                continue
            soon.add(ip)
            log.info("%s: %s is being checked again before it is reported", ip, "PTR" if z == "ptr" else "a blacklist change")
            if z == "ptr":
                ptrs[ip] = {"status": "error", "ptr": ""}
            else:
                bl[(ip, z)] = ("error", [], "being checked a second way")
        bl = {k: v for k, v in bl.items() if k[0] in live}
        for ip in ips:
            self.unknown.pop(ip, None)
            u = [z for (i, z), v in bl.items() if i == ip and v[0] == "error"]
            if u and ip in live:
                self.unknown[ip] = u
            miss = self.state.setdefault("unseen", {})            # 哪几个名单这次没回答：画面上的分数要照实说
            miss.pop(ip, None)
            t = live.get(ip)
            u = [z for z in self.cfg.dnsbls if z not in self.zones_bad and (ip, z) in bl and bl[(ip, z)][0] == "error" or z not in self.zones_bad and (ip, z) not in bl] if t and "dnsbl" in t.checks else []
            if u:                                                 # 没回答的，加上这次停下来没有去问的
                miss[ip] = u
        self.update(bl=bl, ptrs={k: v for k, v in ptrs.items() if k in live})
        for ip in ips:
            # 还没确认的 5 分钟后再查，不等下一轮
            self.checked[ip] = now if ip not in soon else now - (self.opt.dnsbl_key if ip in blmon.TARGET_LINE else self.opt.dnsbl) + min(300, self.opt.hold / 3)
            self.rush.discard(ip)
            self.ever.add(ip)
        self.store.note("INSERT INTO checked VALUES(?,?) ON CONFLICT(ip) DO UPDATE SET t=excluded.t", [(ip, now) for ip in ips], many=True)
        if self.rush or self.baseline:
            self.jobs["dnsbl"].next = now + 2

    def calm(self, ips, bl, ptrs):
        """上次有疑问、这次又正常了的：不再等"""
        for k in list(self.state.get("doubt") or {}):
            kind, ip, *rest = k.split("|")
            if kind not in ("bl", "ptr") or ip not in ips:
                continue
            z, was = rest[0], rest[-1]
            cur = ptrs.get(ip, {}).get("status") if kind == "ptr" else (bl.get((ip, z)) or ("error",))[0]
            if cur not in (None, "error", was):
                yield ip, z, was

    # ---------------------------------------------------------------- 慢检查
    def run_domains(self, cfg, res, st):
        mail, ver = blmon.run_mail_checks(cfg, res, [], {}, st), {}
        self.mx_ports(cfg, st, mail)
        if self.opt.verify and not self.baseline:
            if any(k[1] == "expiry" and r["status"] in blmon.MAIL_BAD for k, r in mail.items()) and not self.clock_ok():
                mail = {k: r if k[1] != "expiry" else blmon.mres(status="error", detail="this server's clock is wrong") for k, r in mail.items()}
            r2, new = self.second(), blverify.domain_news(cfg, st, mail)
            with blmon.ThreadPoolExecutor(max_workers=8) as ex:
                ver = dict(zip(new, ex.map(lambda k: self.tried(lambda: blverify.domain(cfg, res, r2, st, k[0], k[1], mail[k]), ("", "")), new)))
        return st, mail, ver

    def mx_ports(self, cfg, st, mail):
        """MX 主机的 port 25 连不上：从来没有从这里连上过 = 还没开，写出来，不是故障；以前连得上的才是，再用外面的结果分清楚"""
        up, shut = {ip for (_, k), r in mail.items() if k == "mx" for ip in r.get("up") or ()}, {}
        seen, ours = self.seen_ports | {f"{ip}:25" for ip in up}, {n["ip"] for n in self.opt.x.nodes}
        for (s, k), r in mail.items():
            for i in r.get("issues") or () if k == "mx" else ():
                if i[0].startswith("mx_down:"):
                    shut.setdefault(re.search(r"\(([^()]+)\)", i[2]).group(1), []).append((s, i))
        if not shut:
            return
        ask = {f"tcp|{ip}|25" for ip in shut if ":" not in ip and (f"{ip}:25" in seen or ip not in ours)}
        self.from_outside(lambda: (self.outside.here({f"tcp|{ip}|25" for ip in up}), self.outside.ask(ask, self.places())))
        for (s, k), r in mail.items():
            L, shy = [], []
            for i in r.get("issues") or () if k == "mx" else ():
                if not i[0].startswith("mx_down:"):
                    L.append(i)
                    continue
                ip, h = re.search(r"\(([^()]+)\)", i[2]).group(1), i[0].partition(":")[2]
                o, v = self.outside.get(f"tcp|{ip}|25") if f"tcp|{ip}|25" in ask else ("", {})
                if f"{ip}:25" not in seen and not (ip not in ours and o == "down"):          # 别人的服务器，外面证实真的坏了：照样讲
                    shy.append(h)
                elif o == "up":
                    L.append([i[0], i[1], i[2] + f"; it answered from here before and still answers from {blpath.places(v)}, so most likely only the path from here is cut"])          # 以前通的：照样寄，写清楚
                else:
                    L.append([i[0], i[1], i[2] + (f"; confirmed from outside: it answers from {blpath.places(v)}" if o == "down" else f"; from outside also not normal: it answers from only {blpath.places(v)}" if o == "part" else "; not confirmed from outside")])
            if k != "mx" or L == (r.get("issues") or []):
                continue
            old = ((st.get("mail") or {}).get(s) or {}).get("mx") or {}
            r.update(issues=L, status="fail" if any(i[1] == "fail" for i in L) else "warn" if L else "ok", debounce=any(i[0].startswith(("mx_down", "mx_banner")) for i in L))
            if shy:
                r["detail"] += f". Port 25 not open yet from here: {', '.join(shy)}"
                if old.get("status") == "fail" and all(i[0].startswith("mx_down:") for i in old.get("issues") or ()) and not L:       # 旧版本当成故障寄过：照实说是误报
                    r["detail"] = blnoc.FALSE + f"port 25 of {', '.join(shy)} was never open from here."

    def apply_domains(self, out):
        st, mail, ver = out
        fresh = {f"{ip}:25" for (_, k), r in mail.items() if k == "mx" for ip in r.get("up") or ()} - self.seen_ports
        if fresh:
            self.seen_ports |= fresh
            self.state["seen_ports"] = sorted(self.seen_ports)
        now, wait = time.time(), False
        blverify.forget(self.state, [f"dom|{s}|{k}" for s, k in mail if (s, k) not in ver])
        for (s, k), (vd, proof) in ver.items():
            ok, note = blverify.settle(self.state, f"dom|{s}|{k}", vd, self.opt.hold, now)
            if ok:
                self.prove(s[1:], blmon.mail_label(self.cfg, s, k)[len(f"domain {s[1:]}") + 1:], note or proof)
            else:
                log.info("%s %s is being checked again before it is reported", s, k)
                mail[(s, k)] = blmon.mres(status="error", detail="being checked a second way")       # 不能删掉：删掉会连旧的基线一起清掉
                wait = True
                if k == "expiry":
                    st["mail_last"].pop(f"expiry@{s[1:]}", None)
                    self.state.get("mail_last", {}).pop(f"expiry@{s[1:]}", None)
        if wait:
            self.jobs["domains"].next = min(self.jobs["domains"].next, now + min(600, self.opt.hold / 3))
        self.state.setdefault("mail_last", {}).update({k: v for k, v in st["mail_last"].items() if k.startswith("expiry@")})
        self.update(mail={k: v for k, v in mail.items() if k[0][1:] in self.cfg.domains})

    def prep_cert(self):
        if time.time() - self.state.get("cert_last", 0) < self.cfg.cert_interval * 3600 - 600:
            return False
        return self.pick(("cert",))

    def run_cert(self, cfg, res, targets):
        certs = blmon.run_checks(cfg, res, targets, [])[3]
        had = self.state.get("cert") or {}
        again = {k[0] for k, r in certs.items() if r["status"] == "tls_error" or r["status"] in blmon.CERT_BAD and (had.get(k[0], {}).get(str(k[1])) or {}).get("status") != r["status"]}
        if again:              # 握手失败隔 30 秒再试一次，两次都失败才算（一天只查一次，不能等下一轮）
            time.sleep(30)
            certs.update(blmon.run_checks(cfg, res, [t for t in targets if t.ip in again], [])[3])
            if not self.clock_ok():             # 时钟不准时，日期都不能信
                certs = {k: r for k, r in certs.items() if r["status"] not in ("expired", "expiring", "invalid")}
        return certs

    def apply_cert(self, certs):
        keep, self.cfg.svc_fail_runs = self.cfg.svc_fail_runs, 1
        try:
            self.update(certs={k: v for k, v in certs.items() if k[0] in self.cfg.by_ip})
        finally:
            self.cfg.svc_fail_runs = keep
        self.state["cert_last"] = time.time()

    def run_snds(self, cfg, res, st):
        return st, blmon.snds_update(cfg, st)

    def apply_snds(self, out):
        st, ev = out
        self.state["snds"] = st["snds"]
        for k, ip, detail in ev:
            self.message(*blmon.snds_message(self.cfg, k, ip, detail), report=2 if not ip or ip in self.cfg.noc_out else False)       # 钥匙过期、读不到资料：NOC 处理不了，只给管理员
            self.event(ip or "SNDS", "snds", "ok" if k in ("red_clear", "unblocked") else "bad", f"{k} {detail}"[:200])

    # ---------------------------------------------------------------- v4.3 新检查：结果统一成“发现”
    def findings(self, area, found, need=2, keep=(), start=None):
        """found = 这一类检查现在的全部发现 {key: (对象, 级别, 说明)}。连续 need 次才算，消失就算恢复；keep = 这次没查到结果、保持原样的 key 前缀"""
        now, st = time.time(), self.state.setdefault("find", {})
        out = []
        B = self.state.setdefault("find_part", {}) if area in PARTLY else {}      # 时好时坏的：最近 10 次坏 5 次也算
        if area in PARTLY:
            sick = {k for k, v in found.items() if v[1] == "bad"}
            for k in sick | {k for k in B if k.startswith(PARTLY[area])}:
                if k in sick or not k.startswith(tuple(keep) or ("\0",)):
                    blmon.tally(B.setdefault(k, {}), k in sick, now)
                    blmon.seen(B[k], k in sick, now, (st.get(k) or {}).get("level") == "bad")
                if "1" not in B[k]["bits"] and not blmon.falls(B[k], now):
                    del B[k]
        for k, (who, lv, text) in found.items():
            b, cur = B.get(k) or {}, st.get(k)
            was = b.get("part")
            if blmon.wobbly(b):
                text = f"{text}. It {blmon.on_off_text(b['bits'])}"
            if cur:
                if lv != "bad" == cur["level"] and not blmon.calm(b, now):          # 严重的部分刚刚才过去，而且已经来回几次：先稳一阵
                    cur["text"] = waiting(cur["text"], b, now)
                    continue
                if lv == "bad" and (cur["level"] == "warn" or was == 1 and b["part"] == 2 or EXPIRED.search(text) and not EXPIRED.search(cur["text"])):       # 变严重了；本来时好时坏、现在一直连不上；或者“快到期”变成“已经过期”
                    if blpath.MARK in cur["text"]:             # 之前从外面看都是好的：客户是现在才开始受影响，不是从我们这边不通那时算起
                        cur["since"] = round(now)
                    if cur["level"] == "warn" and k in B:
                        blmon.fell(b, now)
                    out.append([k, who, lv, text, cur["since"]])
                elif cur["level"] == "bad" and lv == "warn" and blpath.MARK in text:       # 从外面看已经好了，只剩我们这边不通：客户那边好了就要讲，单子才关得掉
                    out += [[k + EASED, who, "ok", cur["text"], cur["since"]], [k, who, lv, text, round(now)]]
                    cur["since"] = round(now)
                cur.update(level=lv, text=text, since=min(cur["since"], round((start or {}).get(k, now))))
                continue
            n = self.find_n[k] = [area, self.find_n.get(k, [area, 0])[1] + 1]
            if n[1] < need and lv == "bad" and blmon.on_off(b.get("bits", "")):
                b["part"], text = 1, f"{text}. It {blmon.on_off_text(b['bits'])}"
            if n[1] >= need or b.get("part"):
                if lv == "bad" and k in B:
                    blmon.fell(b, now)
                del self.find_n[k]
                st[k] = {"area": area, "who": who, "level": lv, "text": text, "since": round(min(now, (start or {}).get(k, now)))}
                out.append([k, who, lv, text, st[k]["since"]])
        for k in [k for k, v in self.find_n.items() if v[0] == area and k not in found]:
            del self.find_n[k]
        for k in [k for k, v in st.items() if v["area"] == area and k not in found and not k.startswith(tuple(keep) or ("\0",))]:
            if k in B and blmon.held(B[k], now):      # 这次刚好是好的，还没稳定
                st[k]["text"] = waiting(st[k]["text"], B[k], now)
                continue
            v = st.pop(k)
            if k in B:
                B[k].pop("part", None)                # 坏过几次要记着（falls），两小时后才忘
            out.append([k, v["who"], "ok", v["text"], v["since"]])
        for k, who, lv, text, since in out:
            self.event(who, area, lv, text if lv != "ok" else "Recovered: " + text, k.removesuffix(EASED), self.ended(k) if lv == "ok" else None)
        if self.baseline:
            return
        items = blmon.silence_active(blmon.silence_load(self.cfg))
        muted = self.state.setdefault("find_muted", {})
        for e in out:
            if e[2] != "ok" and self.hushed(items, e[1], area):
                muted[e[0]] = 1
            elif e[2] == "ok" and muted.pop(e[0].removesuffix(EASED), None):
                pass
            else:
                self.pending.append([now, "find", [area] + e])
        if out:
            self.keep_pending()

    def ended(self, k):
        d = (self.state.get("find_part") or {}).get(k.removesuffix(EASED)) or {}
        return d.get("bad") if blmon.falls(d, time.time()) > 1 else None

    @staticmethod
    def hushed(items, who, area=""):
        """新检查的对象可能是 IP，也可能是域名；网页上域名的静音记成 @域名。DNS 类的警报不能静音"""
        if area in blrules.NEVER_MUTED:
            return False
        return blmon.silence_match(items, who, "mail") or blmon.silence_match(items, "@" + who, "mail")

    def tick_find_muted(self, now):
        """静音到期时问题还在 → 补发"""
        items, muted = blmon.silence_active(blmon.silence_load(self.cfg)), self.state.get("find_muted") or {}
        for k in list(muted):
            f = self.state.get("find", {}).get(k)
            if not f or not self.hushed(items, f["who"], f["area"]):
                del muted[k]
                if f:
                    self.pending.append([now, "find", [f["area"], k, f["who"], f["level"], f["text"], f["since"]]])

    def tell_admin(self, ev):
        """漏洞、相似域名、没人用的记录：只寄给管理员，漏洞附上整份预防方案"""
        x, now = self.opt.x.sec, time.time()
        cur = {i["id"]: i for i in blcve.current(self.cve, x.products, x.done, x.severe)} if self.cve else {}
        for ok in (False, True):
            L = []
            for area, key, who, lv, text, _ in ev:
                if (lv == "ok") == ok:
                    i = cur.get(key.partition("|")[2]) if area == "cve" and not ok else None
                    P, links, _s = blcve.plan(i, x.exposed) if i else ([("Now" if ok else "What", text)] + ([] if ok else [("What to do", blreport.hint_of(area, text, who))]), [], 0)
                    L.append((f"{who}: {i['id']} is used in attacks" if i else f"{who}: {blreport.AREAS.get(area, area).lower()}" + (", closed" if ok else ""), lv, P, links))
            if L:
                L.sort(key=lambda r: r[1] != "bad")
                sj, tx, html = blmgr.alert(L, now, self.opt.x.web_url or self.opt.x.web_seen or "")
                self.message(sj, tx, html=html, report=2)

    def flush_findings(self, items):
        """同一批发现：问题一封、恢复一封"""
        last = {}
        for e in items:
            last[e[1]] = (last.get(e[1], [e, e])[0], e)
        ev = [b for a, b in last.values() if not (b[3] == "ok" and a is not b and a[3] != "ok")]
        mine = [e for e in ev if e[0] in blrules.ADMIN_ONLY]
        if mine:
            self.guard(self.tell_admin, mine)
            ev = [e for e in ev if e not in mine]
        ev = self.fresh_finds(ev)
        for ok in (False, True):
            L = [e for e in ev if (e[3] == "ok") == ok]
            if not L:
                continue
            L.sort(key=lambda e: (e[3] != "bad", e[2]))
            name = lambda w: self.cfg.label(w) if w in self.cfg.by_ip else w         # noqa: E731
            top = f"{name(L[0][2])}: {L[0][4]}"[:110] + (f", +{len(L) - 1} more" if len(L) > 1 else "")
            sev = "CRITICAL" if any(e[3] == "bad" for e in L) else "WARNING"
            subj = f"[NOC Monitoring RECOVERED] {top}" if ok else f"[NOC Monitoring ALERT:{sev}] {top}"
            rows = []
            for area, k, who, lv, text, since in L:
                rw = blmon._row(self.cfg, who, blreport.AREAS.get(area, area), lv, (f"Back to normal after {blmon.fmt_dur(time.time() - since)}: " if ok else "") + text,
                                hint="No action needed." if ok else blreport.hint_of(area, text, who))
                rw["start"], rw["item"] = since, k.removesuffix(EASED)
                if ok:
                    rw["pill"] = "RESOLVED"
                    rw["eased"] = k.endswith(EASED)
                    rw["end"] = self.ended(k)
                rows.append(rw)
            sick = {e[2] for e in L if e[3] == "bad"}
            cz = [] if ok else [c for c in self.causes({e[2] for e in L}) if c["level"] == "bad" or c["who"] not in sick]        # 真的坏了，就不要同时说“它是好的，只是我们连不到”
            self.message(subj, blmon.finish([f"Likely one cause: {c['text']} {c['why']} Next step: {c['hint']}" for c in cz]
                                            + [f"{'OK' if ok else 'PROBLEM'}  {name(e[2])}: {e[4]}" for e in L]), rows=[self.cause_row(c) for c in cz] + rows)

    def count(self, key, ok):
        self.store.note("INSERT INTO daily VALUES(?,?,?,1) ON CONFLICT(day,key) DO UPDATE SET ok=ok+excluded.ok, n=n+1",
                        (datetime.date.today().isoformat(), key, int(bool(ok))))

    # ---- v4.6 安全检查。网络部分出任何错都收成一句话，写在 Security 页；旧结果保留，不影响其他检查
    def save_sec(self, name="security"):
        if not self.dry:
            blsec.save(self.cfg, name, self.sec if name == "security" else self.cve)

    def sec_err(self, key, e):
        s = self.sec.setdefault(key, {})
        why = str(e) if isinstance(e, ValueError) and str(e) else type(e).__name__
        if s.get("err") != why:
            log.warning("%s: %s", self.jobs[key].label if key in self.jobs else key, why)
        s.update(err=why[:160], tried=round(time.time()))
        self.save_sec()

    @staticmethod
    def caught(fn):
        try:
            return fn(), None
        except Exception as e:  # noqa
            return None, e

    def due(self, key, every, morning=False):
        """到时间了吗。morning = 早上 6 点后第一次做，赶得上 08:00 的报告；改了相关设置马上做；失败的半小时后再试"""
        s, now, x = self.sec.get(key) or {}, time.time(), self.opt.x.sec
        sig = json.dumps([x.domains, x.zones, x.words, x.names_file] if key == "left" else [x.domains, x.words])
        try:
            names = os.stat(x.names_file).st_mtime if key == "left" else 0
        except OSError:
            names = 0
        ago = now - (s.get("t") or 0)
        if s.get("sig") == sig and s.get("names", 0) == names and (ago < every - 6 * 3600 or not (ago > every + 6 * 3600 or time.localtime(now).tm_hour >= 6 and time.strftime("%j", time.localtime(now)) != time.strftime("%j", time.localtime(s.get("t") or 0)))):
            return False
        return {"sig": sig, "names": names, "old": copy.deepcopy(s)}

    # -- 像不像被攻击
    def run_watch(self, cfg, res, st):
        r, e = self.caught(lambda: blsec.watch_round(cfg, st["authdns_ipcache"], self.opt.control))
        if r and self.opt.verify:
            def look():
                zone = {ip: z for _, ip, z in blsec.servers(cfg, st["authdns_ipcache"])}
                sick = [ip for ip, n in r["ns"].items() if n["ok"] < n["n"] and ip in zone]
                if len(sick) >= 2:                          # 一台的由 name server 检查去问
                    self.outside.ask([f"dns|{ip}|{zone[ip]}" for ip in sick], self.places())
                    r["fine"] = [ip for ip in sick for s, v in [self.outside.get(f"dns|{ip}|{zone[ip]}")] if s == "up" and v["ok"] == v["n"]]
            self.from_outside(look)
        return r, e

    def apply_watch(self, out):
        r, e = out
        if e is not None or not r["ns"]:
            return self.sec_err("watch", e or ValueError("no name server address found"))
        now = time.time()
        if self.rounds and now - self.rounds[-1]["t"] > 300:          # 中间停过：旧的不算在一起
            self.rounds = []
        self.rounds = (self.rounds + [dict(r, t=now)])[-3:]
        usual = {}
        for o in (self.state.get("normal") or {}).get("rows", []):
            if o["key"].startswith("nsq:") and o["usual"] is not None:
                usual[o["key"][4:]] = (o["usual"], max(3 * o["usual"], o["usual"] + 100))
        for ip, n in r["ns"].items():
            if n["ms"] is not None:
                self.sample("nsq:" + ip, n["ms"])
        v = blsec.watch_judge(self.rounds, usual, self.blocked_ips(), r.get("fine") or ())
        k, had = "attack|dns", "attack|dns" in (self.state.get("find") or {})
        old = (self.state.get("find") or {}).get(k)
        if v["kind"] == "attack":
            self.attack_seen = now
            sick = {q["ip"] for q in v["rows"] if q["st"] in ("strained", "down")}
            calm = sick and sick <= set(r.get("fine") or ())          # 外面每个国家都马上有回答：先当成警告
            self.findings("attack", {k: ("Our name servers", "warn" if calm or not v["sure"] else "bad", v["text"] + (" From other countries they still answer normally, so users may not notice yet." if calm else "" if v["sure"] else " Not confirmed from outside yet."))}, 2)
            if not had and "region" in self.jobs:                     # 马上从别的国家也看一次
                self.jobs["region"].next = min(self.jobs["region"].next, now)
            if k in self.state["find"]:
                f = self.state["find"][k]
                f["sure"] = bool(f.get("sure") or v["sure"] and not calm)
        else:                                                         # 连续 5 分钟没有迹象才算过去；自己断线时不下结论。只是某一台断线不是攻击；升级前留下来的，也要用现在的证据重新判断
            if old and not old.get("sure") and v["kind"] in ("ok", "down"):       # 从头到尾都没有直接的证据 = 误报，要照实说
                old["text"] = blnoc.NOT_ATTACK + v["text"]
            self.findings("attack", {}, 2, (k,) if had and (v["kind"] == "blind" or len(self.rounds) < 3 or now - self.attack_seen < 300) else ())
        self.sec["watch"] = dict(v, t=round(now), last=self.sec.get("watch", {}).get("last"), err="")
        if v["kind"] == "attack":
            self.sec["watch"]["last"] = {"t": round(now), "text": v["text"]}
        self.save_sec()

    # -- 相似的域名
    def run_look(self, cfg, res, a):
        r, e = self.caught(lambda: blsec.look_scan(cfg, res, self.opt.x.sec, a["old"]))
        return a, r, e

    def apply_look(self, out):
        a, r, e = out
        if e is None:
            self.sec["look"] = dict(r, sig=a["sig"], names=a["names"])
            self.save_sec()
        else:
            self.sec_err("look", e)
        self.known_findings()

    # -- 邮件服务器自己送来的数字。没装就没有这个任务；寄不寄信看 [mailinside] mail
    def drop_inside(self):
        """关掉了或拆掉了：安静地收起来，不寄“恢复”，也不会一直挂着"""
        st = self.state.get("find") or {}
        for k in [k for k, f in st.items() if f["area"] == blinside.AREA]:
            self.event(st[k]["who"], blinside.AREA, "ok", "Not reported any more, switched off", k)
            del st[k]
            (self.state.get("find_muted") or {}).pop(k, None)

    def apply_inside(self, r):
        if r is None or not r["mail"]:
            self.drop_inside()
        if r is None:
            return
        if r["vol"]:
            old = self.state.get("volume") or {}
            self.state["volume"] = dict(old, **blflow.busy(old, r["vol"], time.time()))
        if r["mail"]:
            self.findings(blinside.AREA, r["found"], 2, r["keep"])

    # -- 没人要的记录
    def run_left(self, cfg, res, a):
        r, e = self.caught(lambda: blsec.left_scan(cfg, res, self.opt.x.sec))
        if r and r["rows"] and self.opt.verify:             # 刚发现的，换一组解析器再确认
            r2 = self.second()

            def same(q):
                try:
                    r2.resolve(q["to"], "A", raise_on_no_answer=False)
                    return "no longer exists" not in q["why"] and "not registered" not in q["why"]       # 名字还在：只有“网页说没有网站”那种仍然成立
                except blmon.dns.resolver.NXDOMAIN:
                    return True
                except Exception:  # noqa  问不到：照第一次的结果
                    return True
            r["rows"] = [q for q in r["rows"] if same(q)]
        return a, r, e

    def apply_left(self, out):
        a, r, e = out
        if e is None:
            self.sec["left"] = dict(r, sig=a["sig"], names=a["names"])
            self.save_sec()
        else:
            self.sec_err("left", e)
        self.known_findings()

    def known_findings(self, quiet=()):
        """相似域名、没人要的记录：扫描后和改设置后都重新判断一次。在网页上标为“看过了”的安静地拿掉，不发恢复信"""
        x = self.opt.x.sec
        for area, on, fn in (("look", x.look, blsec.look_found), ("left", x.left, blsec.left_found)):
            f = self.state.get("find") or {}
            for k in [k for k, v in f.items() if v["area"] == area and (not on or v["who"] in x.known)]:
                self.event(f[k]["who"], area, "na", "Marked as reviewed" if on else "Check switched off")
                self.drop_find(k)
            if on and self.sec.get(area, {}).get("t"):
                self.findings(area, fn(self.sec[area], x.known), 1)

    def drop_find(self, k):
        self.state.get("find", {}).pop(k, None)
        (self.state.get("find_muted") or {}).pop(k, None)
        self.pending = [p for p in self.pending if not (p[1] == "find" and p[2][1] == k)]

    # -- 从不同国家看
    def prep_region(self):
        x, s, now = self.opt.x.sec, self.sec.get("region") or {}, time.time()
        n = len({ip for z in (self.sec.get("watch") or {}).get("rows") or () for ip in [z["ip"]]}) or 5
        gap = blsec.region_cost(x, n)[1]
        last = max(s.get("t") or 0, s.get("tried") or 0)
        hurry = any(v[0] == "region" for v in self.find_n.values()) or "attack|dns" in (self.state.get("find") or {})      # 要确认的 10 分钟后再查一次
        if now - last < (max(600, gap / 2) if hurry else gap):
            return False
        return self.stub("authdns_ipcache")

    # -- 改动之前、之后各量一次（Changes 页）
    def prep_chg(self):
        now = time.time()
        self.chg_ask = {k: t for k, t in self.chg_ask.items() if now - t < 900}
        L = blchg.due(self.cfg, now, self.chg_ask)
        return (L, copy.deepcopy({k: self.state.get(k) for k in ("ptr", "seen_ports", "authdns", "authdns_ipcache")}), blmon.active_paused(self.cfg, self.state), now) if L else False

    def run_chg(self, cfg, res, arg):
        L, st, paused, t0 = arg

        def ask(key):
            c = self.places()[:blpath.PLACES]
            if not c or time.time() < self.outside.rest:
                return None
            self.outside.used.append((time.time(), len(c)))
            return blpath.probe(key, c)
        end, out = time.monotonic() + blchg.LIMIT, []
        for id_, ph, keys in L:
            left = end - time.monotonic()
            if left > 5:
                out.append((id_, ph, keys, blchg.run(cfg, st, self.opt.x.nodes, ask, keys, paused, left)))
        if any(r.get("ok") is False for *_, R in out for r in R.values()) and not self.net_alive(cfg):
            raise NetDown()
        return out, t0

    def apply_chg(self, res):
        out, t0 = res
        try:
            full = blchg.store(self.cfg, out, time.time())
        except OSError as e:
            return log.error("Results of a change cannot be saved: %s", type(e).__name__)
        self.chg_ask = {k: t for k, t in self.chg_ask.items() if k not in full or t > t0}
        self.rev += 1

    def run_region(self, cfg, res, st):
        return self.caught(lambda: blsec.region_scan(cfg, self.opt.x.sec, st["authdns_ipcache"]))

    def apply_region(self, out):
        r, e = out
        if e is None and not any(v[0] != "none" for q in r["ns"].values() for v in q.values()):
            e = ValueError("the outside service had no working probe")
        if e is not None:
            return self.sec_err("region", e)
        ok = {i["name"] for i in (self.sec.get("watch") or {}).get("rows") or () if i["st"] == "ok"} if (self.sec.get("watch") or {}).get("t", 0) > time.time() - 600 else set()
        self.sec["region"] = r
        self.save_sec()
        self.findings("region", blsec.region_found(r, ok), 2)

    # -- 登录页和证书
    def run_pages(self, cfg, res, old):
        return self.caught(lambda: blsec.page_scan(blsec.page_list(self.opt.x), old, self.opt.x.sec.page_ok))

    def apply_pages(self, out):
        r, e = out
        if e is not None:
            return self.sec_err("pages", e)
        r = {k: v for k, v in r.items()}
        ok, f = self.opt.x.sec.page_ok, self.state.get("find") or {}
        for k in [k for k, v in f.items() if v["area"] == "page" and k not in blsec.page_found(r) and k.partition("|")[2] in ok]:
            self.event(f[k]["who"], "page", "na", "Change accepted")          # 按了 It was us：不发恢复信
            self.drop_find(k)
        self.sec["pages"] = r
        self.site_finds()
        self.save_sec()
        self.findings("page", blsec.page_found(r), 2, [p + k for k, v in r.items() if v.get("err") for p in ("page|", "pcert|")])
        if any(v[0] == "page" for v in self.find_n.values()):
            self.jobs["pages"].next = time.time() + 300

    # -- 漏洞
    def prep_cve(self):
        x, c, now = self.opt.x.sec, self.cve, time.time()
        names = {p["name"] for p in blcve.catalog(x.products)}
        bad = any(s.get("err") for s in (c.get("src") or {}).values())
        t, day = c.get("t") or 0, lambda q: time.strftime("%Y%m%d", time.localtime(q))
        if c.get("day") != day(now):
            c.update(day=day(now), tries=0)
        # 一天一次，凌晨五点后。失败的隔一小时再试，一天最多 3 次，不一直敲门
        again = bad or names - set(c.get("watch") or ()) or blcve.behind(c, x.products)      # 还没往回看完的，也早一点接着读
        go = not t or now - t > 30 * 3600 or time.localtime(now).tm_hour >= 5 and day(t) != day(now) or again and now - t >= 3600 and c.get("tries", 0) < 3
        if not go and not names - set(c.get("tried") or ()):
            return None                                               # 不用下载，只按现在的设置重新判断
        c["tries"] = c.get("tries", 0) + 1
        return copy.deepcopy(c)

    def run_cve(self, cfg, res, old):
        if old is None:
            return None, None
        p = dict(self.opt.x.sec.products)
        r, e = self.caught(lambda: blcve.update(old, p))
        if r:
            r["tried"] = sorted(c["name"] for c in blcve.catalog(p))
        return r, e

    # -- 官方网站有没有新版本、新公告（一天一次）
    def prep_know(self):
        k = blknow.load(self.cfg)
        return k if blknow.due(k, time.time()) else False

    def run_know(self, cfg, res, old):
        x = self.opt.x.sec
        return dict(blknow.update(old, x.products), feeds=blknow.read_feeds(old.get("feeds"), x.feeds, x.products))

    def apply_know(self, out):
        blknow.save(self.cfg, out)
        for n, s in out["src"].items():
            if s.get("err"):
                log.warning("%s: %s", blknow.SOURCES[n][0], s["err"])
        for n, s in out["feeds"]["src"].items():
            if s.get("err"):
                log.warning("%s: %s", n, s["err"])

    def apply_cve(self, out):
        r, e = out
        if e is not None:
            log.error("Vulnerability news: %s", type(e).__name__)
        elif r:
            for k, s in r["src"].items():
                if s.get("err") and s["err"] != ((self.cve.get("src") or {}).get(k) or {}).get("err"):
                    log.warning("Vulnerability news: %s: %s", blcve.SOURCES[k], s["err"])
            r.update(day=self.cve.get("day"), tries=self.cve.get("tries", 0))
            self.cve = r
            self.save_sec("cve")
        self.cve_findings()

    def cve_findings(self):
        """每个漏洞只发一次；从“请看版本”变成“确定中招”会再发一次。处理完、升级了、不看了都安静地拿掉"""
        x = self.opt.x.sec
        L = blcve.current(self.cve, x.products, x.done, x.severe) if x.cve and self.cve else []
        if L and blcve.hold(self.cve, L):
            self.save_sec("cve")
        f = blcve.found(L, self.cve) if L else {}
        have = self.state.get("find") or {}
        for k in [k for k, v in have.items() if v["area"] == "cve" and k not in f]:
            self.event(have[k]["who"], "cve", "ok", f"{k[4:]}: no longer open")
            self.drop_find(k)
        self.findings("cve", f, 1)

    # ---- 邮件节点
    def prep_nodes(self):
        old, now = self.state.get("nodes") or {}, time.time()
        return [(n, (self.state.get("ptr", {}).get(n["ip"]) or {}).get("ptr", ""), now - old.get(n["ip"], {}).get("slow", 0) > 86400 - 600,
                 now - old.get(n["ip"], {}).get("certs", 0) > 3600 - 60 or any(p.get("login") is False or (p.get("cert") or {}).get("status") in blmon.CERT_BAD and p["cert"]["status"] != "expiring"
                                                                             for p in (old.get(n["ip"], {}).get("ports") or {}).values()))
                for n in self.opt.x.nodes if n["ports"]]

    def run_nodes(self, cfg, res, arg):
        x = self.opt.x
        with blmon.ThreadPoolExecutor(max_workers=6) as ex:        # 不同服务器同时，同一台串行
            out = list(ex.map(lambda a: (a[0], a[2], a[3] or a[2], blext.node_check(cfg, a[0], a[1], a[2], x.backscatter.get(a[0]["ip"], ""), a[3])), arg))
        if any(p["status"] == "closed" for _, _, _, r in out for p in r["ports"].values()) and not self.net_alive(cfg):
            raise NetDown()
        shut = {f"tcp|{n['ip']}|{port}": p for n, _, _, r in out for port, p in r["ports"].items() if p["status"] == "closed" and ":" not in n["ip"] and f"{n['ip']}:{port}" in self.seen_ports}

        def ask():
            self.outside.here({f"tcp|{n['ip']}|{port}" for n, _, _, r in out for port, p in r["ports"].items() if p["status"] != "closed"})
            self.outside.ask(shut, self.places())
            unseen = {}
            for k, p in shut.items():
                st, v = self.outside.get(k)
                if st == "up":
                    p["outside"] = blpath.places(v)
                elif st:
                    p["proof"] = f"{'Confirmed from outside: it' if st == 'down' else 'From outside also not normal: it'} answers from {'only ' * (st == 'part')}{blpath.places(v).removesuffix(' outside')}"
                elif self.outside.blind(k):
                    unseen[k] = v
            if unseen and all(k in unseen or p.get("outside") for k, p in shut.items()):          # 跟 DNS 一样：没有别的 port 真的坏，才可以只写“看不到”
                for k, v in unseen.items():
                    _, ip, port = k.split("|")
                    shut[k]["blind"] = blpath.blind_text(f"{cfg.label(ip)}", v, f" port {port}")
        self.from_outside(ask)
        return out

    def apply_nodes(self, out):
        st, found = self.state.setdefault("nodes", {}), {}
        had, tls = set(self.state.get("had_auth") or ()), set(self.state.get("had_tls") or ())
        for n, slow, certs, r in out:
            old = st.get(n["ip"]) or {}
            for port, p in r["ports"].items():
                if p["status"] != "closed":
                    self.seen_ports.add(f"{n['ip']}:{port}")
                    if p.get("ms") is not None:
                        self.sample(f"mail{port}:{n['ip']}", p["ms"])
                o = (old.get("ports") or {}).get(port) or {}
                if not certs or p["status"] == "closed":            # 证书和登录一小时查一次、TLS 版本一天一次，平时沿用上次的
                    p.update({k: o[k] for k in ("login",) if k in o})
                c = p["cert"] = p.get("cert", o.get("cert") if (o.get("cert") or {}).get("not_after") else None) or {}
                if c.get("status") in ("ok", "expiring"):           # 日期是上次读到的；到了就是到了，不用等下一次读
                    left = blmon.cert_days(c)
                    c["status"] = "expired" if left < 0 else "expiring" if left <= self.cfg.cert_warn_days[0] else c["status"]
                if not slow and "tls" in o:
                    p["tls"] = o["tls"]
                if port == "25" and f"{n['ip']}:25" in self.seen_ports and not p.get("outside") and not p.get("blind"):      # 只是我们看不到，不算它停机
                    self.count("mail:" + n["ip"], p["status"] not in ("closed", "error") and not any(i[0] in ("banner", "ehlo", "handshake") for i in p["issues"]))
            r["slow"] = time.time() if slow else old.get("slow", 0)
            r["certs"] = time.time() if certs else old.get("certs", 0)
            if not slow and "backscatter" in old:
                r["backscatter"] = old["backscatter"]
            st[n["ip"]] = r
            blext.tls_offer(n, r["ports"], old.get("ports") or {}, tls)
            found.update(blext.node_findings(self.cfg, n, r, self.seen_ports))
            found.update(bldeep.auth_found(n["ip"], r["ports"], had))
        self.state["had_auth"], self.state["had_tls"] = sorted(had), sorted(tls)
        for ip in set(st) - {n["ip"] for n, *_ in out}:
            del st[ip]
        if blext.same_skew(st):
            found = {k: f for k, f in found.items() if not k.endswith("|clock")}
        self.state["seen_ports"] = sorted(self.seen_ports)
        self.false_certs(st, found)
        shut = [f"node|{n['ip']}|{port}|" for n, _, _, r in out for port, p in r["ports"].items() if p["status"] == "closed"]       # 端口关着：原来的问题看不到了，不等于好了
        self.findings("nodes", found, self.opt.fail_count, shut)
        if any(v[0] == "nodes" and found.get(k, ("", ""))[1] == "bad" for k, v in self.find_n.items()):       # 刚坏、还没确认完：一分钟后再看，不等下一轮
            self.jobs["nodes"].next = min(self.jobs["nodes"].next, time.time() + 60)

    def false_certs(self, st, found):
        """v4.9.5 以前把“没有提供 TLS”和“嫌我们连得太密”也当成证书坏了。升级后照实说是误报，不能说成“恢复正常”"""
        F = self.state.get("find") or {}
        for k, f in list(F.items()):
            if f["area"] != "nodes" or k in found or not k.endswith("|cert") or blmon.CERT_TXT["tls_error"] not in f["text"]:
                continue
            _, ip, port, _ = k.split("|")
            p = ((st.get(ip) or {}).get("ports") or {}).get(port)
            if not p or p["status"] == "closed":
                continue
            sick = {i[0] for i in p["issues"]}
            if sick & set(blext.NO_TALK):                     # TLS 真的坏了：那一项自己会讲，这里不另外说好了
                if any(f"node|{ip}|{port}|{x}" in F for x in blext.NO_TALK):
                    del F[k]
                else:
                    found[k] = (f["who"], f["level"], f["text"])
                continue
            f["text"] = blnoc.FALSE + (f"no TLS on port {port}, so there was no certificate to check." if "starttls" in sick
                                       else f"TLS on port {port} works, the server only refused our extra connections.")

    # ---- 快看：每 30 秒每台连一次，只为了画面实时和早点发现。不对，就叫上面完整的检查马上来看；这里自己不发警报
    def prep_pulse(self):
        return [n for n in self.opt.x.nodes if n["ports"]]

    def run_pulse(self, cfg, res, nodes):
        with blmon.ThreadPoolExecutor(max_workers=6) as ex:
            out = dict(zip([n["ip"] for n in nodes], ex.map(lambda n: blflow.pulse(cfg, n), nodes)))
        if out and not any(r["ok"] for r in out.values()) and not self.net_alive(cfg):
            raise NetDown()
        return out

    def apply_pulse(self, out):
        old, now = self.state.get("pulse") or {}, time.time()
        new, look, idle = {}, False, "nodes" in self.jobs and not self.jobs["nodes"].started
        for ip, r in out.items():
            o = old.get(ip) or {}
            same = o.get("ok") == r["ok"]
            new[ip] = n = {"t": now, "ok": r["ok"], "ms": r["ms"], "since": o.get("since", now) if same else now, "asked": o.get("asked", 0) if same else 0}
            if not same:
                self.rev += 1                                    # 画面 5 秒内会来拿
            ports = ((self.state.get("nodes") or {}).get(ip) or {}).get("ports") or {}
            full = (ports.get(str(r["port"])) or {}).get("status")
            # 和完整检查的结果不一样，或刚坏、还没确认完 → 请它现在就来。每次变化最多请几次，不会一直敲
            if full and (full in ("closed", "error")) == r["ok"] or not r["ok"] and f"{ip}:{r['port']}" in self.seen_ports:
                if idle and n["asked"] <= self.opt.fail_count:
                    n["asked"] += 1
                    look = True
        self.state["pulse"] = new
        if look:
            self.jobs["nodes"].next = min(self.jobs["nodes"].next, now)

    def run_master(self, cfg, res, m):
        r = blmon.soa_query(m["ip"], m["zone"], 4, 2)
        up = r["status"] in ("ok", "lame")                  # 有回应就是在跑；它肯不肯答我们是另一回事
        if not up and not self.net_alive(cfg):
            raise NetDown()
        return {"ip": m["ip"], "ok": up, "ms": r["ms"] if up else None}

    def apply_master(self, r):
        old, now = self.state.get("master") or {}, time.time()
        if old.get("ip") != r["ip"]:
            old = {}
        fails = 0 if r["ok"] else old.get("fails", 0) + 1
        self.state["master"] = {"t": now, "ip": r["ip"], "ok": r["ok"], "ms": r["ms"], "fails": fails, "seen": bool(r["ok"] or old.get("seen")), "since": old.get("since", now) if old.get("ok") == r["ok"] else now}
        if old.get("ok") != r["ok"]:
            self.rev += 1

    # ---- 往返测试
    def prep_flow(self):
        now, x = time.time(), self.opt.x
        wait = self.store.run("SELECT token,route,sent,st,data,tries,next FROM probes WHERE st IN ('accepted','deferred')")
        due = [r for r in x.routes if now - (self.store.run("SELECT MAX(sent) FROM probes WHERE route=?", (r["name"],))[0][0] or 0) >= x.flow_minutes * 60
               and not any(w[1] == r["name"] and w[3] == "deferred" for w in wait)]
        return (due, wait) if due or wait else False

    def run_flow(self, cfg, res, arg):
        x, (due, wait), out = self.opt.x, arg, []
        now, routes = time.time(), {r["name"]: r for r in self.opt.x.routes}
        tok = {w[0] for w in wait if w[3] == "accepted"}
        got, err = {}, ""
        if tok:
            try:
                got = blext.flow_read(x, tok)
            except Exception as e:  # noqa  收信那边的问题不能当成丢信
                err = type(e).__name__
        for w in wait:
            if w[3] == "deferred" and w[1] in routes and now >= (w[6] or 0):
                out.append(("retry", w[1], w[0], w[2], w[5] + 1, blext.flow_send(cfg, x, routes[w[1]], w[0])))
        for r in due:
            t = os.urandom(12).hex()
            t0 = time.time()
            out.append(("new", r["name"], t, t0, 0, blext.flow_send(cfg, x, r, t)))
        if any(o[5]["st"] == "unreachable" for o in out) and not self.net_alive(cfg):
            raise NetDown()
        return wait, got, err, out

    def apply_flow(self, res):
        wait, got, err, out = res
        x, now = self.opt.x, time.time()
        fl = self.state.setdefault("flow", {})
        for how, route, tok, sent, tries, r in out:
            st = r["st"]
            if st == "deferred" and tries >= 6:
                st = "refused"
            grey = {}
            if how == "retry" and st == "accepted":
                grey = {"grey": round(now - sent)}               # 第一次被 4xx 挡、之后接受：灰名单延迟
            self.store.run("INSERT INTO probes VALUES(?,?,?,?,?,?,?) ON CONFLICT(token) DO UPDATE SET st=excluded.st,data=excluded.data,tries=excluded.tries,next=excluded.next",
                           (tok, route, sent, st, json.dumps({"ms": r["ms"], "text": r["text"], **grey}), tries, now + min(900, 60 * 2 ** tries)))
            if st in ("refused", "unreachable"):
                fl[route] = {"st": st, "text": r["text"], "t": now}
                self.count("flow:" + route, False)
        for tok, route, sent, st, data, _, _ in wait:
            if st != "accepted":
                continue
            d = json.loads(data)
            if tok in got:
                g = got[tok]
                base = sent + d.get("grey", 0)
                total, stages, skew = blext.flow_timing(base, g, x.flow_skew)
                d.update(total=total, stages=stages, skew=skew, junk=g["junk"])
                fl[route] = {"st": "arrived", "t": now, "total": total, "stages": stages, "skew": skew, "junk": g["junk"], "grey": d.get("grey"), "text": ""}
                self.store.run("UPDATE probes SET st='arrived', data=? WHERE token=?", (json.dumps(d), tok))
                self.sample("flow:" + route, total * 1000)
                self.count("flow:" + route, True)
            elif now - sent - d.get("grey", 0) > x.flow_lost and not err:
                fl[route] = {"st": "lost", "t": now, "text": ""}
                self.store.run("UPDATE probes SET st='lost' WHERE token=?", (tok,))
                self.count("flow:" + route, False)
        for k in set(fl) - {r["name"] for r in x.routes}:
            del fl[k]
        self.findings("flow", blext.flow_findings(x, fl), 1)       # 丢信 / 延迟本身已经等了很久，不再多等
        if err:
            return f"cannot read the test mailbox ({err})"

    # ---- MX / 公共邮箱 / DNS 深查 / 网站证书 / Zabbix / 本机
    def run_mx(self, cfg, res, _):
        out = {}
        for d in self.opt.x.mx_domains:
            try:
                out[d] = blext.mx_sanity(cfg, res, d)
                if out[d][0] and self.opt.verify:          # 另一组解析器也看到的才算
                    two = self.tried(lambda: blext.mx_sanity(cfg, self.second(), d)[0], None)
                    if two is not None:
                        out[d] = ({k: v for k, v in out[d][0].items() if k in two}, out[d][1])
            except Exception as e:  # noqa
                out[d] = type(e).__name__
        return out

    def apply_mx(self, out):
        good = {d: v for d, v in out.items() if not isinstance(v, str)}
        st = self.state.setdefault("mx", {})
        st.update({d: v[1] for d, v in good.items()})
        for d in set(st) - set(out):
            del st[d]
        self.findings("mx", {k: f for v in good.values() for k, f in v[0].items()}, 2, [f"mx|{d}|" for d in out if d not in good])
        if out and not good:
            return "MX lookups failed"
        if any(v[0] == "mx" for v in self.find_n.values()):
            self.jobs["mx"].next = min(self.jobs["mx"].next, time.time() + 300)      # 新发现的 5 分钟后复查确认

    def run_deliver(self, cfg, res, _):
        out = {}
        for d in self.opt.x.deliver:
            try:
                out[d] = blext.deliver_probe(cfg, res, d)
            except Exception as e:  # noqa
                out[d] = {"st": "error", "ms": None, "text": type(e).__name__}
        return out

    def apply_deliver(self, out):
        self.state["deliver"] = dict(out, t=time.time())

    def run_dnsdeep(self, cfg, res, st):
        """EDNS0 / TCP 53 不通：外面几个国家用同样的方式问，正常就只是我们这边的路不通"""
        f, rows = blext.dns_deep(cfg, st["authdns_ipcache"])

        def look():
            zone = {ip: z for _, ip, z in blsec.servers(cfg, st["authdns_ipcache"])}
            ask = {k: f"{'dnst' if k.endswith('|tcp') else 'dns'}|{k.split('|')[2]}|{zone[k.split('|')[2]]}" for k in f if k.split("|")[2] in zone}
            self.outside.ask(ask.values(), self.places())
            for k, a in ask.items():
                s, v = self.outside.get(a)
                who, lv, text = f[k]
                if s == "up":
                    f[k] = (who, "warn", blpath.up_text(f"{who} ({k.split('|')[2]})", v, " over TCP port 53" if k.endswith("|tcp") else " to EDNS0 queries on port 53"))
                elif s in ("down", "part"):
                    f[k] = (who, lv, f"{text}. Confirmed from outside: it answers from {blpath.places(v)}")
        self.from_outside(look)
        return f, rows

    def apply_dnsdeep(self, out):
        self.state["dnsdeep"] = out[1]
        self.findings("dnsdeep", out[0], 2)

    # ---- 注册局那边的 name server、内容一不一致
    def wire_zones(self):
        """自己的 DNS zone + 有查邮件设定的域名（只看到期日的不算）"""
        L = list(self.cfg.authdns_zones) + [d for d, dc in self.cfg.domains.items() if set(dc["checks"]) - {"expiry"} and blsec.registrable(d) == d]
        return list(dict.fromkeys(L))[:200]

    def run_wire(self, cfg, res, st):
        return bldeep.wiring(cfg, res, self.wire_zones(), st["authdns_ipcache"])

    def apply_wire(self, out):
        got, failed = out
        old = self.state.get("wire") or {}
        found, known, _ = bldeep.wiring_found(got, old)
        known.update({z: old[z] for z in failed if z in old})
        self.state["wire"] = {z: k for z, k in known.items() if k}
        self.findings("wire", found, 2, [f"wire|{z}|" for z in failed + [z for z, g in got.items() if g["p"]["st"] == "?"]])
        if any(v[0] == "wire" for v in self.find_n.values()):
            self.jobs["wire"].next = min(self.jobs["wire"].next, time.time() + 300)         # 新发现的 5 分钟后换一台再问
        if failed and not got:
            return "registry lookups failed"

    # ---- 我们的服务器还收不收这个域名的信（只到 RCPT，不送内容）
    def prep_accept(self):
        return copy.deepcopy(self.state.get("accept") or {})

    def run_accept(self, cfg, res, seen):
        x, now = self.opt.x, time.time()
        mx = bldeep.mx_ips(res, x.accept)
        if not mx:
            return {}, mx
        plan = bldeep.accept_plan(x.nodes, mx, x.accept, seen, now)
        with blmon.ThreadPoolExecutor(max_workers=4) as ex:
            return dict(ex.map(lambda p: (p, bldeep.accept_one(cfg, *p)), plan)), mx

    def apply_accept(self, out):
        got, mx = out
        if not mx:
            return "MX lookups failed"
        self.state["away"] = blneed.away(self.cfg, self.opt.x, mx, self.state.get("away") or {}, time.time())
        st = self.state.setdefault("accept", {})
        bldeep.accept_note(st, got, time.time())
        ips, x = {n["ip"] for n in self.opt.x.nodes}, self.opt.x
        pairs = [(ip, d) for d, L in mx.items() for ip in L if ip in ips]
        for k in [k for k in st if k.split("|")[1] not in x.accept or k.split("|")[0] not in ips]:
            del st[k]
        self.findings("accept", bldeep.accept_found(st, pairs), 1, [f"accept|{ip}|{d}" for d in x.accept if d not in mx for ip in ips]
                      + [k for k in self.state.get("find") or {} if k.startswith("accept|") and k.endswith("|*") and not bldeep.took_mail(st, k.split("|")[1])])
        if any(s.get("no") == 1 for s in st.values()):
            self.jobs["accept"].next = min(self.jobs["accept"].next, time.time() + 300)
        elif any(s.get("late") for s in st.values()):            # 说“稍后再试”的 20 分钟后再问同一个：greylist 的话那时就收了
            self.jobs["accept"].next = min(self.jobs["accept"].next, time.time() + 1230)

    def apply_dnssec(self, out):
        now, old = time.time(), self.state.get("dnssec") or {}
        for z, r in out.items():
            r["t"] = round(now)
        # 这次没问到的 zone：保留上次的结果（最多 3 天；有问题还开着的一直保留），不当成好了
        find = self.state.get("find") or {}
        mine = set(self.cfg.authdns_zones) | set(self.cfg.domains) | set(self.opt.x.sig_zones) | set(self.state.get("extdns") or {})
        out.update({z: r for z, r in old.items() if z not in out and (now - r.get("t", 0) < 3 * 86400 or f"dnssec|{z}" in find and any(d == z or d.endswith("." + z) for d in mine))})
        self.state["dnssec"] = out
        f = blext.dnssec_findings(out, self.opt.x.sig_days)
        self.findings("dnssec", f, 2, blext.dnssec_unseen(out, f, self.state.get("find") or {}), blext.dnssec_start(out))
        if any(lv == "bad" for _, lv, _ in f.values()) or any(k.startswith("dnssec|") for k in self.find_n):
            self.jobs["dnssec"].next = min(self.jobs["dnssec"].next, now + 900)            # 坏着的时候 15 分钟看一次，修好了很快就知道

    def run_sites(self, cfg, res, _):
        with blmon.ThreadPoolExecutor(max_workers=8) as ex:
            out = dict(ex.map(lambda s: (s[0], blext.site_check(cfg, res, s[0], s[1])), self.opt.x.sites))
            had = {f["who"] for f in (self.state.get("find") or {}).values() if f["area"] == "sites"}
            new = {k.split("|")[1] for k in blext.site_findings(out)} - had
            if new and self.opt.verify:             # 刚变坏的：隔 10 秒、换一组解析器再读一次
                time.sleep(10)
                r2 = self.second()
                two = dict(ex.map(lambda s: (s[0], blext.site_check(cfg, r2, s[0], s[1])), [s for s in self.opt.x.sites if s[0] in new]))
                out.update({h: r for h, r in two.items() if r["status"] != "error" and not (r["status"] == "nodns" and out[h]["status"] != "nodns")})
                if not self.clock_ok():
                    out.update({h: {"status": "error", "err": "this server's clock is wrong"} for h in new if out[h]["status"] != "nodns"})
        return out

    def run_renew(self, cfg, res, names):
        return {h: dict(blext.renew_check(h, by), na=na, t=round(time.time())) for h, (na, by) in sorted(names.items())[:40]}

    def apply_renew(self, out):
        old = self.state.get("renew") or {}
        self.state["renew"] = {h: old[h] if r["ok"] is None and (old.get(h) or {}).get("ok") is not None else r for h, r in out.items()}

    def apply_sites(self, out):
        old, now = self.state.get("sites") or {}, time.time()
        for h, r in out.items():              # 连不上：保留上次看到的到期日
            if r["status"] == "error" and (old.get(h) or {}).get("not_after"):
                r.update(not_after=old[h]["not_after"], issuer=old[h].get("issuer", ""))
            r["t"] = now
        self.state["sites"] = out
        self.site_finds()

    def site_finds(self):
        """网站清单的证书，加上登录页自己的证书快到期（同一张已经在 mail server 那边报的不重复）"""
        f = blext.site_findings(self.state.get("sites") or {})
        mine = {int(p["cert"]["not_after"]) for n in (self.state.get("nodes") or {}).values() for p in (n.get("ports") or {}).values() if (p.get("cert") or {}).get("not_after")}
        for h, na in blext.page_certs(self.sec).items():
            if h not in (self.state.get("sites") or {}) and int(na) not in mine:
                f.update(blext.site_findings({h: {"status": "ok", "not_after": na}}))
        self.findings("sites", f, 1)

    def apply_zabbix(self, out):
        self.state.setdefault("ext", {})["zbx"] = out

    # ---- 告警邮件这条路本身通不通：定时只登录、不发信。坏了就写在每一页上，不等到真有告警才发现
    def prep_mailpath(self):
        return None if "email" in dict(self.cfg.notifiers) else False

    def apply_mailpath(self, r):
        now, j = time.time(), self.jobs["mailpath"]
        if r["ok"]:
            self.mail_bad = 0
            self.clear("mailpath")
            return
        self.mail_bad += 1
        rejected = "rejected the sign-in" in r["text"]
        j.next = now + (3600 if rejected else 300)           # 密码错了不要一直撞，免得被邮件服务器当成攻击封掉
        if self.mail_bad >= 2 or rejected:
            self.problem("mailpath", f"Alert mail cannot be sent. {r['text']} Nobody is told about problems by e-mail until this is fixed")

    def apply_normal(self, rows):
        new = self.touched(time.time())
        if new:
            rows = [r for r in rows if r["key"] not in new] + [r for r in (self.state.get("normal") or {}).get("rows") or () if r["key"] in new]
        old = {o["key"] for o in (self.state.get("normal") or {}).get("rows", []) if o["odd"]}
        for o in rows:
            if o["odd"] and o["key"] not in old:
                self.event(o["key"].partition(":")[2], "speed", "warn", "slower than usual: " + blroot.odd_text(o))
            elif not o["odd"] and o["key"] in old:
                self.event(o["key"].partition(":")[2], "speed", "ok", f"response time back to normal ({blroot.ms(o['now'])})")
        o, now = self.state.get("normal") or {}, time.time()
        skip = {k: [x for x in L if x[1] > now - 14 * 86400] for k, L in (o.get("skip") or {}).items()}
        for r in o.get("rows") or ():                            # 变慢过的那段时间，以后不算进“平时”
            if r["odd"] and r["key"] in {x["key"] for x in rows if not x["odd"]}:
                skip.setdefault(r["key"], []).append([r.get("since") or now - 3600, now])
        self.state["normal"] = {"t": round(now), "rows": rows, "skip": {k: L for k, L in skip.items() if L}, "from": o.get("from") or {}}

    def accept(self, what, by, now):
        """管理员确认“这个新的样子是对的”。只有人能做，记下来，可以还原"""
        area, _, k = what.partition("|")
        st = self.state.get({"speed": "normal", "wire": "wire"}.get(area, "")) or {}
        if area == "speed":
            r = next((r for r in ((self.state.get("brain") or {}).get("learned") or []) + (st.get("rows") or []) if r["key"] == k), None)
            if not r:
                return
            since = min([x["since"] for x in st.get("rows") or () if x["key"] == k and x["odd"] and x.get("since")] or [now])
            old = {"rows": [x for x in st.get("rows") or () if x["key"] == k and x["odd"]], "skip": (st.get("skip") or {}).get(k), "from": (st.get("from") or {}).get(k),
                   "learned": [x for x in (self.state.get("brain") or {}).get("learned") or () if x["key"] == k]}
            self.state.setdefault("normal", {}).setdefault("from", {})[k] = since
            st.get("skip", {}).pop(k, None)
            st["rows"] = [x for x in st.get("rows") or () if x["key"] != k]
            if self.state.get("brain"):
                self.state["brain"]["learned"] = [x for x in self.state["brain"].get("learned") or () if x["key"] != k]
            text = f"{r['name']}: {r['now']:.0f} ms is now the usual response time"
        elif area == "wire" and (st.get(k) or {}).get("new"):
            old = copy.deepcopy(st[k])
            text = f"{k}: the new name servers are correct"
            self.state["wire"][k] = dict(st[k], ns=st[k]["new"]["ns"], t=now)
            self.state["wire"][k].pop("new")
            if f"wire|{k}|moved" in (self.state.get("find") or {}):
                self.drop_find(f"wire|{k}|moved")
        else:
            return
        self.event(k.partition(":")[2] or k, "system", "na", f"{text}. Confirmed by {by[:32]}")
        while f"{now:.3f}" in {a["id"] for a in self.state.get("accepted") or ()}:          # 一个按钮确认几项：编号不能一样
            now += .001
        self.state["accepted"] = ([{"id": f"{now:.3f}", "t": round(now), "what": what, "text": text, "by": by[:32], "old": old}] + (self.state.get("accepted") or []))[:40]
        self.dirty = True

    def unaccept(self, id_, by, now):
        a = next((a for a in self.state.get("accepted") or () if a["id"] == id_ and not a.get("ended")), None)
        if not a:
            return
        area, _, k = a["what"].partition("|")
        if area == "wire":
            cur = (self.state.get("wire") or {}).get(k) or {}
            self.state.setdefault("wire", {})[k] = dict(a["old"], new={"ns": cur.get("ns") or a["old"]["new"]["ns"], "t": a["t"]})
            self.jobs["wire"].next = now
        else:
            n, o = self.state.setdefault("normal", {}), a["old"]
            n["rows"] = [x for x in n.get("rows") or () if x["key"] != k] + o["rows"]
            for f in ("skip", "from"):
                n.setdefault(f, {}).pop(k, None)
                if o[f]:
                    n[f][k] = o[f]
            if self.state.get("brain"):
                self.state["brain"]["learned"] = [x for x in self.state["brain"].get("learned") or () if x["key"] != k] + o["learned"]
        a.update(ended=round(now), undone=by[:32])
        self.event(k.partition(":")[2] or k, "system", "na", f"Taken back by {by[:32]}: {a['text']}")
        self.dirty = True

    def apply_system(self, out):
        for u, v in out["units"].items():
            o = (self.sys.get("units") or {}).get(u)
            if o and (o["restarts"] < v["restarts"] or o["state"] != v["state"]):
                self.event("monitor", "system", "ok" if v["state"] == "active" else "warn",
                           f"{blhealth.UNIT_NAME.get(u, u)}: " + (f"now {v['state']}" if o["state"] != v["state"] else "restarted by systemd after it stopped"))
        self.sys = out

    def tests(self, cfg, res, names, by):
        """Web UI 的自测按钮。在线程里跑，结果放 meta 表"""
        for n in names:
            self.store.put("test:" + n, {"t": time.time(), "running": True, "by": by})
            try:
                r = blhealth.run_test(cfg, res, n, self.opt.control)
            except Exception as e:  # noqa
                r = {"ok": False, "text": f"The test itself failed ({type(e).__name__}).", "next": "See journalctl -u blmon-daemon."}
            self.store.put("test:" + n, dict(r, t=time.time(), by=by))
            self.rev += 1

    # ---------------------------------------------------------------- 状态 → 事件
    def update(self, bl=None, ptrs=None, svc=None, certs=None, mail=None):
        ev = blmon.update_state(self.cfg, self.res, self.state, bl or {}, ptrs or {}, svc or {}, certs or {}, mail)
        zc = {}
        for zs in self.unknown.values():
            for z in zs:
                zc[z] = zc.get(z, 0) + 1
        sbl = self.state["dnsbl"]
        self.state["unknown"] = {"n": sum(zc.values()), "ips": len(self.unknown), "top": max(zc.items(), key=lambda x: x[1]) if zc else None,
                                 "listed_kept": sum(1 for ip, zs in self.unknown.items() for z in zs if z in sbl.get(ip, {}))}
        self.emit(ev)

    def describe(self, k, e):
        """→ (对象, 类别, ok/warn/bad, 一句话)，给事件表用"""
        c = self.cfg
        if k in ("listed", "delisted", "remind"):
            lv = "ok" if k == "delisted" else ("warn" if e[1] in c.info_only else "bad")
            return e[0], "dnsbl", lv, f"{'delisted from' if k == 'delisted' else 'listed on'} {c.dnsbls.get(e[1], e[1])}"
        if k == "ptr":
            s = e[2]["status"]
            return e[0], "ptr", "ok" if s == "ok" else "bad", "PTR " + blmon.PTR_TXT.get(s, s)
        if k == "svc":
            return e[0], e[1], "ok" if e[3] == "up" else "warn" if e[3] == "blocked" else "bad", f"{e[1].upper()} {blmon.SVC_TXT.get(e[3], e[3])}" + (" again" if e[3] == "up" else "")
        if k == "cert":
            s = e[3]["status"]
            return e[0], "cert", "ok" if s == "ok" else "warn", f"certificate on port {e[1]}: {blmon.CERT_TXT.get(s, s)}"
        if k == "mail":
            bad = e[3].get("changed") or e[3]["status"] in blmon.MAIL_BAD
            return e[0], "mail", ("bad" if e[3]["status"] == "fail" else "warn") if bad else "ok", \
                f"{e[1]}: " + ("; ".join(i[2] for i in e[3].get("issues") or [])[:200] or "OK again")
        lv = e[2]["level"]
        return e[0], "public DNS" if e[2].get("kind") == "pubdns" else "authoritative DNS", lv, \
            "; ".join(i[2] for i in e[2].get("issues") or [])[:200] or "answering again"

    def event(self, who, kind, level, text, key="", at=None):
        """key 给了就同时记进故障时间线（同一个 key 出问题 → 恢复）。at = 其实是几时停的（等它稳定的那段时间不算故障）"""
        now = time.time()
        self.rev += 1
        try:
            self.store.run("INSERT INTO events(t,who,kind,level,text) VALUES(?,?,?,?,?)", (now, who, kind, level, text))
            if key and not self.baseline:
                if level != "ok":
                    self.reason(who, kind, level, text)
                blreport.track(self.store.run, who, kind, level, text, key, at or now)
        except sqlite3.Error as e:                    # 记录写不进去（锁住、磁盘满）绝不能让警报发不出来
            log.error("The history could not be written, the alert goes on: %s", e)

    def keep_pending(self):
        """待发的变化先落盘。写不进去也留在内存里，下一轮照样发"""
        try:
            self.store.put("pending", self.pending)
        except sqlite3.Error as e:
            log.error("The waiting alerts could not be saved, they stay in memory: %s", e)

    # ---- v4.9 分析（blbrain.py）。这里任何一步出错都只写进日志，不影响检查和警报
    def round(self, res):
        """每一次检查的原始结果（包括还没到警报次数的失败），给分析用"""
        try:
            now = time.time()
            self.store.run("INSERT INTO rounds VALUES(?,?,?)", [(now, k, {"up": "ok", "down": "fail"}.get(s, s)) for k, s in res.items()], many=True)
        except Exception:  # noqa
            log.exception("Recording check results failed")

    def reason(self, who, kind, level, text):
        """发出去的每个警报：当时有什么证据"""
        try:
            now, run = time.time(), self.store.run
            key = blbrain.ROUND_KEYS.get("smtp" if kind == "active" else kind, "") + who
            n = 0
            for (st,) in run("SELECT st FROM rounds WHERE key=? AND t>? ORDER BY t DESC LIMIT 50", (key, now - 6 * 3600)):
                if st == "ok":
                    break
                n += 1
            end = {"smtp": f"tcp|{who}|", "active": f"tcp|{who}|", "dns": f"dns|{who}|"}.get(kind)
            got = [self.outside.get(k, now)[0] for k, v in self.outside.data().items() if v.get("t") and
                   (k.startswith(end) if end else kind == "authoritative DNS" and k.startswith("dns|") and k.endswith("|" + who))]
            out = "" if not got else "down" if "down" in got else "up" if all(g == "up" for g in got) else "?"
            pf = sorted((v["t"], v["text"]) for k, v in (self.state.get("proof") or {}).items() if k.startswith(who.lstrip("@").lower() + "|") and now - v["t"] < 7200)
            seen = [i.label(self.cfg) for i in blreport.open_rows(run) if i.who != who and i.level == "bad"]
            old = [blreport.Incident(*r) for r in run("SELECT id,who,start,end,level,data FROM incidents WHERE who=? AND end IS NOT NULL ORDER BY id DESC LIMIT 40", (who,))]
            S, x = blbrain.evidence(kind, text, pf[-1][1] if pf else "", n, out, seen, blbrain.habit_words(blbrain.similar(old, who, [kind], now, top=40), blreport.span))
            blbrain.record(run, now, who, kind, level, text, S, x, "mail" if level == "bad" or self.opt.warn_mail else "report")
        except Exception:  # noqa
            log.exception("Recording the evidence for an alert failed")

    def run_brain(self, cfg, res, st):
        x = cfg.ext_names

        def name(k):
            what, _, who = k.partition(":")
            return (cfg.label(who) if who in cfg.by_ip else x.get(who, who)) + {"smtp": " SMTP", "dns": " DNS", "ns": " name servers", "pub": " public DNS"}.get(what, "")
        return blbrain.cycle(cfg, self.store.run, time.time(), self.opt.fail_count, name, self.opt.tune, *st)

    def prep_cause(self):
        w = self.sec.get("watch") or {}
        return blcause.snapshot(self.state), copy.deepcopy(w) if time.time() - w.get("t", 0) < 300 else None

    def run_cause(self, cfg, res, st):
        state, watch = st
        few = sum(c["fam"] == "ns" for c in blcause.cases(cfg, state)) <= 6          # 很多台一起断线时不再逐台多问，现有的结果已经够
        return blcause.cycle(cfg, self.store.run, state, time.time(), watch, {n["ip"]: n["name"] for n in self.opt.x.nodes},
                             blcause.ask_ns if few else None, lambda t: blbrain.near_change(cfg, self.store.run, t))

    def touched(self, now):
        """刚刚被人确认或还原的：正在跑的那一轮还不知道，它的结果不能盖掉人的决定"""
        return {a["what"].partition("|")[2] for a in self.state.get("accepted") or () if now - max(a["t"], a.get("ended") or 0) < 300}

    def apply_brain(self, out):
        new = self.touched(time.time())
        if new:
            out["learned"] = [r for r in out["learned"] if r["key"] not in new] + [r for r in (self.state.get("brain") or {}).get("learned") or () if r["key"] in new]
        self.state["brain"] = out
        self.retune()
        for k, n in out["changed"]:
            log.info("Checks before an alert, %s: %s", k, n if n else "back to the setting")

    def retune(self):
        try:
            self.cfg.tuned = blrules.tuned(blbrain.current(self.store.run), self.opt.smtp, self.opt.fail_count) if self.opt.tune else {}
        except Exception:  # noqa
            self.cfg.tuned = {}
            log.exception("Reading the tuned values failed, using the settings")

    def incident_key(self, k, e):
        """哪些变化算故障：只在参考级列表上、域名记录变更不算"""
        if k == "remind" or (k in ("listed", "delisted") and e[1] in self.cfg.info_only) or (k == "mail" and e[3].get("changed")):
            return ""
        return self.flap_key(k, e) or f"{k}|{e[0]}|{e[1]}"

    def sample(self, key, ms):
        self.store.note("INSERT INTO samples VALUES(?,?,?)", (time.time(), key, ms))

    def emit(self, ev):
        """一次检查产生的变化：记录 → 静音 → flapping → 放进合并窗口"""
        ev = {k: list(ev.get(k) or []) for k in EV_KEYS}
        if self.baseline:
            return
        for k in EV_KEYS:
            for e in ev[k]:
                w = self.describe(k, e)
                self.event(*w, key=self.incident_key(k, e), at=self.stopped(w[0], w[1]) if w[2] == "ok" else None)
        if any(ev.values()):
            blmon.recent_recoveries(self.cfg, self.state, ev, [])
            for k in EV_KEYS:
                self.hour["ev"][k] += [list(e) for e in ev[k]]
            with contextlib.suppress(sqlite3.Error):
                self.store.put("hour", self.hour)
        for k in ("listed", "delisted", "remind"):
            ev[k] = [e for e in ev[k] if e[1] not in self.cfg.info_only]
        ev = blmon.apply_silence(self.cfg, self.state, ev)
        now, n, swings = time.time(), len(self.pending), []
        for k in EV_KEYS:
            for e in ev[k]:
                if k == "svc" and e[1] == "dns" and e[3] == "blocked":       # 权威 DNS 那封信已经说了同一件事
                    continue
                if not self.flapping(k, e, now, swings):
                    self.pending.append([now, k, list(e)])
        if swings:                                       # 几个一起来来回回（同一台 name server 的全部域名）：一封讲完
            top = swings[0][0] + (f", and {len(swings) - 1} more" if len(swings) > 1 else "")
            self.message(f"[NOC Monitoring ALERT:WARNING] {top}", blmon.finish(
                [t for _, t, _ in swings] + [f"No more mails about {'this' if len(swings) == 1 else 'these'} until stable for {self.opt.flap_stable / 60:.0f} minutes, then one mail with the result."
                                             + (" If it gets serious, you get a mail at once." if any(k == "authdns" for *_, k in swings) else "")]))
        if len(self.pending) != n:
            self.keep_pending()                          # 先落盘再写 state：崩溃时宁可重复，不能漏
            self.saved = 0                               # 这一轮循环结束就写 state，把重复的可能压到最小

    @staticmethod
    def flap_key(k, e):
        if k in ("listed", "delisted"):
            return f"dnsbl|{e[0]}|{e[1]}"
        if k == "ptr":
            return f"ptr|{e[0]}"
        if k == "svc":
            return f"svc|{e[0]}|{e[1]}"
        if k == "authdns":
            return f"dns|{e[0]}|{e[2].get('kind', '')}"
        return None

    def flapping(self, k, e, now, say):
        key = self.flap_key(k, e)
        if key is None:
            return False
        if k == "svc" or k == "authdns" and "bad" in ((e[1] or {}).get("level"), e[2]["level"]):       # 严重的马上讲。来来回回的由 blmon.calm 管：好了先稳一阵才讲，不会一直寄
            f = self.state.get("flap", {}).get(key)
            if f and k == "authdns" and f.get("on"):               # 不急的那件本来就在来来回回：照样只等最后的结果，不会因为严重的这封又从头寄起
                f["last"] = None
                hard = lambda v: {i[0] for i in (v or {}).get("issues") or () if i[1] == "bad"}          # noqa: E731
                if hard(e[1]) == hard(e[2]) != set():               # 严重的部分没有变，变的只是它
                    f["ts"] = f["ts"][1:] + [now]
                    return True
            elif f:
                del self.state["flap"][key]
            return False
        if k == "authdns" and (e[1] or {}).get("level", "ok") != "ok" != e[2]["level"]:
            f = self.state.get("flap", {}).get(key, {})                              # 严重和警告互换不算“来来回回”，问题一直都在
            if f.get("on"):
                f.update(last=[k, list(e)], lt=now)
            return bool(f.get("on"))
        f = self.state.setdefault("flap", {}).setdefault(key, {"ts": []})
        f["ts"] = [t for t in f["ts"] if now - t < self.opt.flap] + [now]
        if not f.get("on") and len(f["ts"]) < self.opt.flap_changes:
            return False
        f.update(last=[k, list(e)], lt=now)
        if not f.get("on"):
            f["on"] = now
            who, kind, _, text = self.describe(k, e)
            name = self.cfg.label(who) if who in self.cfg.by_ip else who
            self.pending = [p for p in self.pending if p[1] == "find" or self.flap_key(p[1], p[2]) != key]
            kind = {"dnsbl": "blacklist", "ptr": "PTR"}.get(kind, kind)
            say.append((f"{name.lstrip('@')}: {kind} {'goes up and down' if k == 'authdns' else 'keeps changing'}",
                        f"⚠ {name.lstrip('@')}: {kind} changed {len(f['ts'])} times in the last {self.opt.flap / 60:.0f} minutes. Latest: {text}.", k))
            self.event(who, "flapping", "warn", f"{kind} is flapping, alerts held back")
        return True

    def tick_flaps(self, now):
        fl = self.state.get("flap") or {}
        for key, f in list(fl.items()):
            k, e = f.get("last") or ("", [""])
            crit = k == "authdns" and e[2]["level"] == "bad" or k == "svc" and e[3] == "down"
            if f.get("on") and crit and not f.get("told") and now - f.get("lt", f["ts"][-1]) >= min(self.opt.flap_stable, blrules.FLAP_HOLD):
                self.pending.append([now, k, e])                 # 坏了没再回来：不等“稳定”，马上告诉人
                self.keep_pending()
                f["told"] = True
                self.dirty = True
            elif f.get("on") and now - f["ts"][-1] >= self.opt.flap_stable:
                if crit and f.get("told"):
                    pass
                elif e[0] in self.cfg.by_ip or k == "authdns":
                    self.pending.append([now, k, e])
                    self.keep_pending()
                del fl[key]
                self.dirty = True
            elif not f.get("on") and (not f["ts"] or now - f["ts"][-1] >= self.opt.flap):
                del fl[key]

    def coalesce(self, items):
        """合并窗口里同一项检查的多次变化只留首尾；回到原样 = 不用通知"""
        ev = {k: [] for k in EV_KEYS}
        last = {}
        for _, k, e in items:
            if k == "find":
                continue
            key = self.flap_key(k, e)
            if key is None:
                ev[k].append(tuple(e))
            elif key not in last:
                last[key] = [k, e, e, k]
            else:
                last[key][2:] = [e, k]
        for k0, a, b, k1 in last.values():
            if k1 in ("listed", "delisted"):
                if k0 == k1:
                    ev[k1].append(tuple(b))
            elif k1 == "ptr":
                if ((a[1] or {}).get("status", "ok"), (a[1] or {}).get("ptr", b[2]["ptr"])) != (b[2]["status"], b[2]["ptr"]):
                    ev["ptr"].append((b[0], a[1], b[2]))
            elif k1 == "svc":
                if a[2] != b[3]:
                    ev["svc"].append((b[0], b[1], a[2], b[3], b[4]))
            elif k0 == k1 and ((a[1] or {}).get("level", "ok") != b[2]["level"] or b[2]["level"] != "ok"):
                ev["authdns"].append((b[0], a[1], b[2]))
        return ev

    def flush(self, now, force=False):
        if not self.pending or (not force and now - self.pending[0][0] < self.opt.group):
            return
        live = [p for p in self.pending if p[1] in ("authdns", "find") or p[2][0] in self.cfg.by_ip or str(p[2][0]).startswith("@")]
        before = copy.deepcopy({k: self.state[k] for k in ("quiet", "told") if k in self.state})
        try:
            with self.store.tx():
                self.write_alerts(live)
                self.store.put("pending", [])
            self.jam = 0.0
        except sqlite3.Error:                       # 写不进去（锁住、磁盘满）：全部留着，下一轮再来；一分钟以上就不等了，直接寄
            self.untold(before)
            self.jam = self.jam or time.time()
            if time.time() - self.jam < JAM:
                raise
            log.error("The database cannot be written for %d s, the alerts are sent without it", time.time() - self.jam)
            self.write_loose(live, before)
        except Exception:  # noqa                    一个怪的资料不能挡住其他警报：改成一个变化一封
            log.exception("The changes could not be put into one mail, each one is sent on its own")
            self.untold(before)
            with self.store.tx():
                for p in live:
                    self.one_alert(p)
                self.store.put("pending", [])
        self.pending = []                           # 真的写进去了才清空

    def untold(self, before):
        """信没有放进队列，“讲过了”的记号也要退回，不然下一轮会当成已经讲过，就不寄了"""
        for k in ("quiet", "told"):
            self.state.pop(k, None)
        self.state.update(copy.deepcopy(before))

    def write_loose(self, live, before):
        """不经过数据库：queue_mail 写不进去就留在 state["unsent"]，由发信线程直接寄。锁着是为了整批弄好才开始寄"""
        with self.store.lock:
            n = len(self.state.get("unsent") or ())
            try:
                self.write_alerts(live)
            except Exception:  # noqa
                log.exception("The changes could not be put into one mail, each one is sent on its own")
                self.untold(before)
                del (self.state.get("unsent") or [])[n:]
                for p in live:
                    self.one_alert(p)

    def write_alerts(self, live):
        bad, ok = blmon.split_events(self.cfg, self.coalesce(live))
        zb = self.zones_bad
        L = blmon.fmt_events(self.cfg, bad, zb, self.state)
        if L:
            cz = blroot.together(self.news(bad))
            if cz:
                L = [f"Likely one cause: {c['text']} {c['why']} Next step: {c['hint']}" for c in cz] + [""] + L
            mb = [e for e in bad["mail"] if e[3]["status"] in blmon.MAIL_BAD]
            self.message(blmon.alert_subject(self.cfg, bad, mb), blmon.finish(L),
                         rows=[self.cause_row(c) for c in cz] + blmon.alert_rows(self.cfg, bad, self.state, zb))
        L = blmon.fmt_events(self.cfg, ok, zb, self.state)
        if L:
            self.message(blmon.resolved_subject(self.cfg, ok) or "[NOC Monitoring RECOVERED] Back to normal", blmon.finish(L),
                         rows=blmon.alert_rows(self.cfg, ok, self.state, zb))
        self.flush_findings([p[2] for p in live if p[1] == "find"])

    def one_alert(self, p):
        """退路：一个变化一封。平常的样子做不出来就用最简单的文字，再不行也要讲一声有东西变了"""
        try:
            return self.write_alerts([p])
        except sqlite3.Error:
            raise
        except Exception:  # noqa
            log.exception("This change cannot be written the normal way, sending it as plain text")
        try:
            (who, _, lv, text) = p[2][2:3] + [""] + p[2][3:5] if p[1] == "find" else self.describe(p[1], p[2])
            if p[1] == "find" and p[2][0] in blrules.ADMIN_ONLY or lv == "warn" and not self.opt.warn_mail:
                return
            name = self.cfg.label(who) if who in self.cfg.by_ip else who.lstrip("@")
            line = f"{name}: {text}"
            tag = {"ok": "RECOVERED", "bad": "ALERT:CRITICAL"}.get(lv, "ALERT:WARNING")
        except Exception:  # noqa
            log.exception("This change cannot be described")
            line, tag = "a check found a change, but the alert text could not be made. Open the monitoring page to see what is open", "self-check"
        self.message(f"[NOC Monitoring {tag}] {blmon.cut(line, 110)}", blmon.finish([line]), report=2 if any(ip in f"{p[2]}" for ip in self.cfg.noc_out) else False)

    def news(self, bad):
        """这封信要带上哪几件“同一个原因”：跟这次的变化有关的才带。有一台 name server 新坏了，就把现在坏着的几台一起写；只是我们到不了的那台，讲过就不再每封都带"""
        who = {e[0] for k in bad for e in bad[k]}
        ips = {i[0].rpartition("@")[2] for e in bad["authdns"] for i in e[2]["issues"]} | {e[0] for k in bad if k != "authdns" for e in bad[k]}
        hard = {e[0] for k in bad for e in bad[k] if k != "authdns" or e[2]["level"] == "bad"}
        C = self.causes()
        ns = any(c["key"].startswith("root|ns|") and c["who"] in ips for c in C)
        return [c for c in C if (ns if c["key"].startswith("root|ns|") else c["who"] in ips if c["key"].startswith("root|blocked|") else
                                 {p["who"] for p in c["parts"]} & (hard if c["level"] == "bad" else who))]

    def causes(self, who=None):
        """刚出问题的这些对象，和现在开着的问题放在一起看，是不是同一个原因"""
        try:
            items = blroot.fold(self.cfg, self.state, [dict(i, tag="") for i in blreport.open_items(self.cfg, self.state, self.zones_bad)])
        except Exception:  # noqa
            log.exception("Looking for a common cause failed")
            return []
        return [c for c in items if c.get("parts") and (who is None or who & {p["who"] for p in c["parts"]})]

    def cause_row(self, c):
        r = blmon._row(self.cfg, c["who"], "Likely one cause", c["level"], f"{c['text']} {c['why']}", hint=c["hint"])
        r["name"], r["act"], r["start"] = c["name"], None, c.get("since")
        r["plain"], r["parts"] = blnoc.plain_item(self.cfg, c), [(p["who"], p["cat"], p["text"]) for p in c["parts"]]
        r["check"] = c["cat"] if c["cat"] in blnoc.PLAIN else min(c["parts"], key=lambda p: blnoc.RANK.get(p["cat"], 5))["cat"]
        base = blmon.web_base(self.cfg)
        r["fix"] = base + blreport.fix_of(c) if base else ""
        return r

    # ---------------------------------------------------------------- 发件箱
    def fresh_finds(self, items):
        """刚升级那几个小时：不急的发现只记下来（网页和报告都有），不寄给 NOC；严重的照样马上寄"""
        if time.time() >= self.settle:
            return items
        q = self.state.setdefault("quiet", {})
        out = []
        for e in items:
            k = f"{e[2]}|{blreport.AREAS.get(e[0], e[0])}"
            if e[3] == "warn":
                q[k] = round(time.time())
                log.info("Found by the first checks after the update, listed on the page and in the reports: %s", k)
            elif e[3] == "ok" and k in q:
                q.pop(k)
            else:
                out.append(e)
        return out

    def hold_back(self, rows):
        """不急的事不另外寄信（[daemon] warn_mail = no）：照样在网页上，也写进早晚的报告。它好了也不另外寄"""
        if self.opt.warn_mail:
            return False
        q, key, old = self.state.setdefault("quiet", {}), lambda r: r.get("item") or f"{r['who']}|{r['check']}", lambda r: f"{r['who']}|{r['check']}"          # noqa: E731  一件一件记：同一台有一件严重的寄过了，另一件不急的好了还是不用寄
        if blnoc.quiet(rows):
            hot = {z for z, v in (self.state.get("authdns") or {}).items() if v.get("level") == "bad"}
            q.update({key(r): round(time.time()) for r in rows if not (r.get("parts") or r["check"] == "NS/SOA" and r["who"] in hot)})       # 同一个域名有严重的讲过了：好了一定要寄，不能当成没讲过
            log.info("Not urgent, goes into the next status report instead of a mail: %s", "; ".join(key(r) for r in rows)[:300])
            q.update({f"{r['who']}|{c}": round(time.time()) for r in rows if r["check"] == "Network path" for c in PATH_OF})       # 只是路不通，没寄过信：port 开了以后也不能寄 RESOLVED
            self.dirty = True
            return True
        if all(r["kind"] == "ok" and not r.get("eased") for r in rows) and all(key(r) in q or old(r) in q for r in rows):
            for r in rows:
                q.pop(key(r), None)
            self.dirty = True
            return True
        for r in rows:
            if not r.get("eased"):
                q.pop(key(r), None)
                q.pop(old(r), None)
            if r["kind"] != "ok":                     # 这台真的有事、寄出去了：好了一定要寄
                for ip in {r["who"], *re.findall(r"\(([0-9a-fA-F.:]+)\)", r["detail"])}:
                    for c in PATH_OF:
                        q.pop(f"{ip}|{c}", None)
        return False

    def stopped(self, who, kind):
        """来回几次的，好了要先稳一阵才讲：它其实是几时停的（最后一次失败）。平常的不用（None）"""
        st, now = self.state, time.time()
        if kind == "authoritative DNS":                  # 几台里面最后停的那一台；只剩警告的，看严重的部分几时停
            z = (st.get("authdns") or {}).get(who) or {}
            return (z.get("hit") or {}).get("bad" if z.get("level") == "warn" else "any") if any(blmon.falls(d, now) > 1 for d in (st.get("authdns_part") or {}).get(who, {}).values()) else None
        d = (st.get("extdns_part") or {}).get(who) or {} if kind == "public DNS" else ((st.get("svc") or {}).get(who) or {}).get(kind) or {}
        return d.get("bad") if blmon.falls(d, now) > 1 else None

    def began(self, r):
        """这个问题是几时开始的（看事件记录）；找不到就不写。严重的只算严重的那一段：之前别的事只是警告（例如另一台的路不通），不能算进去"""
        kind = next((k for k, c in blnoc.KINDS.items() if c == r["check"]), None)
        L = self.store.run("SELECT t, level FROM events WHERE who=? AND kind=? ORDER BY id DESC LIMIT 200", (r["who"], kind)) if kind else []
        on = ("bad",) if r["kind"] == "bad" else ("bad", "warn")
        i = next((i for i, x in enumerate(L) if x[1] in on), len(L))
        t = None
        for t_, lv in L[i:]:
            if lv not in on:
                break
            t = t_
        return t

    def message(self, subject, text, rows=None, html=None, report=False, remind="", **look):
        own = getattr(self.cfg, "noc_out", ())
        if rows and not html and not report and own:              # 不放在 NOC 画面上的服务器：只寄给管理员，其他的照样寄 NOC
            mine = [r for r in rows if r["who"] in own and not any(p[0] not in own for p in r.get("parts") or ())]
            if mine:
                rest = [r for r in rows if r not in mine]
                self.message(subject, blmon.finish([f"{r.get('name') or r['who']}: {r['detail']}" for r in mine]), rows=mine, report=2, remind=remind, **look)
                if rest:
                    self.message(subject, blmon.finish([f"{r.get('name') or r['who']}: {r['detail']}" for r in rest]), rows=rest, remind=remind, **look)
                return
        subj = blmon.tag_subject(self.cfg, subject)
        if rows and not html:
            if self.hold_back(rows):
                return
            try:
                blnoc.look(self.cfg, self.state)
                for r in rows:
                    r["start"] = r.get("start") or self.began(r)
                    if r["kind"] == "ok" and not r.get("back"):
                        r["end"] = r.get("end") or self.stopped(r["who"], next((k for k, c in blnoc.KINDS.items() if c == r["check"]), ""))
                for r in rows:                  # 顶替的那台现在好不好，要用这一刻的状态来说
                    if r.get("plain") and r["check"] in blnoc.SERVERS + ("NS/SOA",):
                        r["plain"] = blnoc.plain(self.cfg, r["who"], r["check"], r["detail"], r["kind"])
                rows = self.not_told(rows)
                if not rows:
                    return
                still = ()
                if all(r["kind"] == "ok" for r in rows):
                    still = self.guard(blnoc.still_open, *((self.cfg, self.state) if report else blnoc.slim(self.cfg, self.state)), rows, self.zones_bad) or ()
                for r in rows:                  # 正在这台上面做 CHG：只多一行，级别和时间都不变
                    if r["kind"] != "ok":
                        r["chg"] = self.guard(blchg.line, self.cfg, r["who"], r.get("name") or "") or ""
                subj, html, text = blnoc.mail(self.cfg, subj, rows, remind, still=still)
            except Exception:  # noqa  简单版出错时照旧样式寄，警报不能少
                log.exception("The simple mail could not be built, sending the plain one")
        if not html and not rows:
            try:
                subj, html, text = blnoc.note(subj, text)
            except Exception:  # noqa
                log.exception("The simple notice could not be built, sending the plain one")
        html = html or blmon.render_alert_html(subj, text, rows=rows, **look)
        self.queue_mail([time.time(), subj, text, html, int(report)])

    def not_told(self, rows):
        """同一个域名的 DNS 一直没好过、上一封讲的也是同一句：不再寄（几小时后的提醒照样有）。恢复过一次就重新算"""
        T, key = self.state.setdefault("told", {}), lambda r: f"{r['who']}|{r['check']}"          # noqa: E731
        now = {z for z, v in (self.state.get("authdns") or {}).items() if v.get("level") == "bad"}
        for k in [k for k in T if k.rpartition("|")[0] not in now]:
            del T[k]
        new = {}
        for r in rows:
            if r["check"] == "NS/SOA" and r["kind"] != "ok":
                new.setdefault(key(r), [(r.get("plain") or {}).get("title") or r["detail"], set()])[1].update(re.findall(r"\(([0-9a-fA-F.:]+)\)", r["detail"]) if r["kind"] == "bad" else ())
        same = {k for k, (t, ips) in new.items() if k in T and T[k][0] == t and ips <= set(T[k][1])}          # 一样的话、一样的那几台
        out = [r for r in rows if not (r.get("again") and key(r) in same)]
        T.update({key(r): [new[key(r)][0], sorted(new[key(r)][1])] for r in out if key(r) in new and r["kind"] == "bad"})
        for z in {r["who"] for r in rows if r.get("back")}:                   # 好了一台、别台还没好：记住现在剩下哪几台，那一台再坏才会再讲
            L = [blmon._row(self.cfg, z, "NS/SOA", lv, tx) for _, lv, tx in ((self.state.get("authdns") or {}).get(z) or {}).get("issues") or () if lv == "bad"]
            if L:
                T[f"{z}|NS/SOA"] = [L[0]["plain"]["title"], sorted(set(re.findall(r"\(([0-9a-fA-F.:]+)\)", " ".join(r["detail"] for r in L))))]
        return out

    def queue_mail(self, row):
        """放进发信队列。写不进去（磁盘满、数据库锁住）时先跟状态放在一起，下一轮再放：别的地方已经当它寄了，不能丢。
        在事务里就照样报错，外面那一层会整个退回、下一轮重来"""
        with self.store.lock:
            inside = self.store.db.in_transaction
            try:
                self.store.run(self.QUEUE, row)
            except sqlite3.Error as e:
                if inside:
                    raise
                log.error("The alert could not be queued (%s), kept and tried again", e)
                self.state.setdefault("unsent", []).append(row)
                self.dirty = True
        self.sender_wake.set()

    QUEUE = "INSERT INTO outbox(created,subject,body,html,report,next) VALUES(?,?,?,?,?,0)"

    def requeue(self):
        """留在状态里的信放回发件箱。已经直接寄出去的拿掉；发信线程正在寄的不碰"""
        L = self.state.get("unsent")
        if not L:
            return
        with self.store.lock:
            gone = {k for k, v in self.direct.items() if v == "sent"}
            if gone:
                L[:] = [r for r in L if id(r) not in gone]
                self.direct = {k: v for k, v in self.direct.items() if k not in gone}
                self.dirty = True
            try:
                for r in [r for r in L if id(r) not in self.direct]:
                    self.store.run(self.QUEUE, r)
                    L[:] = [x for x in L if x is not r]
                    self.dirty = True
                    self.jam = 0.0
            except sqlite3.Error:
                self.jam = self.jam or time.time()
        self.sender_wake.set()

    def send_direct(self):
        """数据库一分钟以上写不进去：留在状态里的信直接寄，不能等磁盘有空位"""
        while self.jam and time.time() - self.jam >= JAM and time.time() >= self.direct_next and not self.stop:
            with self.store.lock:
                row = next((r for r in self.state.get("unsent") or () if id(r) not in self.direct and (r[4] != 2 or self.opt.private)), None)
                if row is None:
                    return
                self.direct[id(row)] = "busy"
            created, subj, body, html, report = row
            subj += self.delayed(created)
            log.info("Sending without the database: %s", subj)
            good = False
            try:
                good = blmon.send_all(self.cfg, subj, body, report=bool(report), html_body=html, to=self.opt.private if report == 2 else None, priority=blmon.is_alert_subject(subj))
            except Exception as e:  # noqa
                log.error("Sending failed: %s", type(e).__name__)
            if not good and not report and self.cfg.mail_backup:
                good = self.send_backup(subj, body, html)
            with self.store.lock:
                if good:
                    self.direct[id(row)] = "sent"
                else:
                    del self.direct[id(row)]
                    self.direct_next = time.time() + 60

    def mark(self, id_, until, sql, args):
        """改发件箱里一封信的状态。先记在内存里：写不进去（磁盘满）也不会重复寄，也不会连着撞"""
        self.hold[id_] = until
        try:
            self.store.run(sql, args)
            del self.hold[id_]
        except sqlite3.Error as e:
            log.error("The mail queue could not be updated: %s", e)

    SENT = "UPDATE outbox SET sent=?, html='', error='' WHERE id=?"

    @staticmethod
    def delayed(created):
        return f" (delayed, raised {blmon.now_str(created)})" if time.time() - created > 600 else ""

    def sender(self):
        """发信线程。数据库暂时写不了（磁盘满、锁住）时不能退出，等一会再来"""
        while not self.stop:
            try:
                self.send_loop()
            except Exception:  # noqa
                log.exception("The mail queue had an error, trying again in 30 s")
                for _ in range(60):
                    if not self.stop:
                        time.sleep(0.5)

    def send_loop(self):
        """发不出去按 1、2、5、10、15 分钟重试，直到成功；密码被拒绝时每 30 分钟才试一次，免得被封"""
        while not self.stop:
            self.sender_wake.wait(5)
            self.sender_wake.clear()
            wait = (1800,) if re.search(r"\(53[45],", LastMailError.text) else (60, 120, 300, 600, 900)
            self.send_direct()
            for id_ in [i for i, t in self.hold.items() if t == math.inf]:          # 寄了、但是还没写进去的
                self.mark(id_, math.inf, self.SENT, (time.time(), id_))
            try:
                self.digest()
            except sqlite3.Error as e:              # 写不进去就不合并，照样一封一封寄
                log.error("The waiting mails could not be put together: %s", e)
            skip = [i for i, t in self.hold.items() if t > time.time()]
            for id_, created, subj, body, html, report, tries, rcpt in self.store.run(
                    "SELECT id,created,subject,body,html,report,tries,rcpt FROM outbox WHERE sent IS NULL AND next<=? AND id NOT IN (%s) ORDER BY id LIMIT 20" % ",".join("?" * len(skip)), [time.time(), *skip]):
                late, note = time.time() - created, self.delayed(created)
                log.info("Sending: %s", subj)
                mine = self.opt.private if report == 2 else None        # 2 = 只给管理员；没有地址就不寄，不能掉回 NOC 的信箱
                if report == 2 and not mine:
                    t = time.time() + 600
                    self.mark(id_, t, "UPDATE outbox SET next=?, error='held' WHERE id=?", (t, id_))          # 留着，网页上看得到；有了地址就寄
                    with contextlib.suppress(sqlite3.Error):
                        self.store.run("DELETE FROM outbox WHERE sent IS NULL AND report=2 AND id NOT IN (SELECT id FROM outbox WHERE sent IS NULL AND report=2 ORDER BY id DESC LIMIT 20)")
                    continue
                blmon.REFUSED.clear()
                only = blmon._csv(rcpt or "")               # 上次被拒绝的收件人，只补寄给他们
                try:
                    good = blmon.send_all(self.cfg, subj + note, body, report=bool(report), html_body=html, to=only or mine, priority=blmon.is_alert_subject(subj))
                except Exception as e:  # noqa
                    log.error("Sending failed: %s", type(e).__name__)
                    good = False
                if not good and tries >= 1 and not report and self.cfg.mail_backup:
                    good = self.send_backup(subj + note, body, html)
                no = dict(blmon.REFUSED)
                if only and not good:                      # 只剩被拒绝的那几位：慢慢补寄，一天后放弃，不挡住后面的信
                    end, t = late > 86400, time.time() + 1800
                    self.mark(id_, t, "UPDATE outbox SET tries=tries+1, next=?, sent=?, error='refused' WHERE id=?", (t, time.time() if end else None, id_))
                    continue
                if good:
                    self.mark(id_, math.inf, self.SENT, (time.time(), id_))
                if good and no:
                    self.store.run("INSERT INTO outbox(created,subject,body,html,report,tries,next,rcpt) VALUES(?,?,?,?,?,1,?,?)", (created, subj, body, html, report, time.time() + 600, ", ".join(no)))
                    self.refused = {a: [time.time(), why] for a, why in no.items()}
                elif good and not report and not mine:
                    self.refused = {} if not only else {a: v for a, v in self.refused.items() if a not in only}
                if not good:
                    t = time.time() + wait[min(tries, len(wait) - 1)]
                    self.mark(id_, t, "UPDATE outbox SET tries=tries+1, next=?, error='send failed' WHERE id=?", (t, id_))
                    break              # 邮件服务器有问题时不要连着撞
                if self.stop:
                    return

    def send_backup(self, subj, body, html):
        """主邮件服务器连续发不出去：告警改走 [notify.backup]。报告不走，等主的恢复"""
        try:
            blmon.notify_email(dict(self.cfg.mail_backup, _priority=True), subj, body + "\n\nSent through the backup mail server because the main one is not working.", html_body=html)
            log.info("Sent through the backup mail server")
            return True
        except Exception as e:  # noqa
            log.error("The backup mail server failed too: %s", type(e).__name__)
            return False

    def digest(self):
        """停了很久才恢复时，积压的告警合成一封，不要一口气灌进邮箱。每一条都列出来"""
        R = self.store.run("SELECT id,created,subject,body FROM outbox WHERE sent IS NULL AND report=0 AND tries>0 AND rcpt='' AND created<? ORDER BY id", (time.time() - 1800,))
        if len(R) < 5:
            return
        L, t0 = [], R[0][1]
        for i, t, s, body in R:                    # 里面已经是合成的那一封：把它列的每一条搬过来，不再包一层
            m = re.search(r"^\W*Mail was not working from .*$", body or "", re.M)
            L += [(i, t, x[1:].strip()) for x in body.splitlines() if x.startswith("•")] if m else [(i, t, f"{blmon.now_str(t)}  {s.replace('[NOC Monitoring ', '[', 1)}")]
        with self.store.tx():
            self.message(f"[NOC Monitoring ALERT:CRITICAL] {len(L)} alerts that could not be sent earlier", blmon.finish(
                [f"⚠ Mail was not working from {blmon.now_str(t0)}. These {len(L)} alerts were held back. Some may be resolved by now; the Web UI shows the current state."]
                + [f"• {s}" for _, _, s in L[-60:]] + ([f"and {len(L) - 60} older ones, see Incidents in the Web UI"] if len(L) > 60 else [])))
            self.store.run("UPDATE outbox SET sent=?, html='', error='in digest' WHERE id IN (%s)" % ",".join("?" * len(R)), [time.time()] + [i[0] for i in R])
            self.store.run("UPDATE outbox SET created=? WHERE id=(SELECT max(id) FROM outbox)", (t0,))          # 从最早那一封算起，再停下去也不会丢掉开始的时间

    # ---------------------------------------------------------------- 自身健康
    def problem(self, key, text, do=""):
        if key not in self.problems:
            log.error("Self-check: %s", text)
            self.problems[key] = {"since": time.time(), "text": text, "alerted": 0, "do": do}
            self.event("monitor", "system", "bad", text)

    def clear(self, key):
        p = self.problems.pop(key, None)
        if not p:
            return
        log.info("Self-check: recovered: %s", key)
        self.event("monitor", "system", "ok", "Recovered: " + p["text"])
        if p["alerted"]:
            self.message("[NOC Monitoring self-check] Monitoring is running normally again",
                         blmon.finish([f"✅ Recovered. Since {blmon.now_str(p['since'])}: {p['text']}"]))

    def unseen(self):
        """现在连外面也问不到的那几台：它们坏了我们不会知道，要讲出来"""
        L = [i[2] for z in (self.state.get("authdns") or {}).values() for i in z.get("issues") or ()]
        L += [x.get("detail") or "" for d in (self.state.get("svc") or {}).values() for x in d.values() if x.get("status") == "blocked"]
        L += [f.get("text") or "" for f in (self.state.get("find") or {}).values()]
        return sorted({t.split(f" {blpath.BLIND}")[0] for t in L if blpath.BLIND in t})

    def tick_health(self, now):
        L = self.unseen()
        if L:
            self.problem("outside", f"The check from outside gives no result. Cannot see now: {', '.join(L[:6])}{f' and {len(L) - 6} more' if len(L) > 6 else ''}. The path from here is blocked, so if one of them fails, no alert until the outside check is back",
                         "Last time it was ok from outside. No action on the server itself. When Network opens the port, it is checked from here directly.")
        else:
            self.clear("outside")
        if self.refused:
            self.problem("refused", "The mail server refuses some recipients of the alert mail: " + "; ".join(f"{a} ({v[1]})" for a, v in list(self.refused.items())[:5]))
        else:
            self.clear("refused")
        for j in self.jobs.values():
            lim = max(5 * j.every, 1800) if j.name != "dnsbl" else 1800
            if now - max(j.last_ok, self.boot) > lim:
                self.problem("job:" + j.name, f"{j.label}: no successful check for {lim / 60:.0f} minutes ({j.err or 'still running'})")
            else:
                self.clear("job:" + j.name)
        late = [j for j in (self.jobs.get("dnsbl"), self.jobs.get("zones")) if j and j.err and now - max(j.last_ok, self.boot) > 1800]
        if late:                                # 半小时没有一次成功：黑名单那一格写没有结果，其他检查照常
            self.state["zones_off"] = sorted(self.cfg.dnsbls)
        du = shutil.disk_usage(os.path.dirname(os.path.abspath(self.cfg.state_file)))
        pct = du.used / (du.used + du.free) * 100
        if pct >= self.opt.disk:
            self.problem("disk", f"Disk is {pct:.0f}% full on the monitoring server")
        elif pct < self.opt.disk - 2:
            self.clear("disk")
        if self.jam:
            try:                                # 顺便把“还没寄的”写对：里面可能还有直接寄掉了的
                self.store.put("pending", self.pending)
                self.jam = 0.0
            except sqlite3.Error:
                pass
        if self.jam and now - self.jam >= 2 * JAM and "disk" not in self.problems:
            self.problem("db", "The history database cannot be written", "Alert mails still go out. History, graphs and reports miss this time. Check on the server: df -h; journalctl -u blmon-daemon -n 50")
        elif not self.jam:
            self.clear("db")
        for p in self.problems.values():         # 持续 5 分钟才发，6 小时最多一封
            if now - p["since"] >= 300 and now - p["alerted"] >= 6 * 3600:
                p["alerted"] = now
                self.message("[NOC Monitoring self-check] Monitoring problem", blmon.finish(
                    [f"❌ {p['text']} (since {blmon.now_str(p['since'])}).", p.get("do") or "Problems may go undetected meanwhile. "
                     "Check on the server: journalctl -u blmon-daemon -n 50"]))

    @property
    def running(self):
        """监控还在跑吗。黑名单（和它用的 resolver）查不到，只是那一格没有结果，别的检查照样有"""
        return not any(k == "network" or k.startswith("job:") and k[4:] not in ("dnsbl", "zones") for k in self.problems)

    @property
    def healthy(self):
        return not any(k in ("resolver", "network") or k.startswith("job:") for k in self.problems)

    # ---------------------------------------------------------------- 没恢复的严重问题再提醒
    def critical_now(self):
        """现在开着的严重问题 {key: (对象, 检查, 说明, 提示, 能不能在网页静音)}。DNS 类告警不能静音，提醒信里要照实说"""
        out, st, c = {}, self.state, self.cfg
        items = blmon.silence_active(blmon.silence_load(c))
        for ip, cs in st.get("svc", {}).items():
            for k, v in cs.items():
                if v.get("status") == "down" and not blmon.silence_match(items, ip, "svc"):
                    d = (v.get("detail") or "")[:80]
                    out[f"svc|{ip}|{k}"] = (ip, k.upper(), f"Port {25 if k == 'smtp' else 53} is not answering" + (f" ({d})" if d else ""), None, True)
        if c.remind_hours <= 0:        # 打开了 [general] remind_hours 时黑名单由它提醒
            for ip, zs in st.get("dnsbl", {}).items():
                z = [x for x in zs if x in c.major and x not in c.info_only]
                if z and not blmon.silence_match(items, ip, "dnsbl"):
                    out[f"dnsbl|{ip}"] = (ip, "Blacklist", f"Listed on {', '.join(c.dnsbls.get(x, x) for x in sorted(z))}", None, True)
        for z, v in st.get("authdns", {}).items():
            if v.get("level") == "bad":
                out[f"dns|{z}"] = (z, "NS/SOA", "; ".join(i[2] for i in v.get("issues", []) if i[1] == "bad")[:300], None, False)
        for k, f in (st.get("find") or {}).items():
            if f["level"] == "bad" and f["area"] not in blrules.ADMIN_ONLY and not self.hushed(items, f["who"], f["area"]):       # 这三样只提醒一次
                w = f["who"]
                out["find|" + k] = (w, blreport.AREAS.get(f["area"], f["area"]), f["text"], blreport.HINTS.get(f["area"], ""), w in c.by_ip or w in c.domains)
        for d, v in (st.get("extdns") or {}).items():
            if v.get("status") == "bad":
                out[f"pub|{d}"] = (d, "Public DNS", ("Fails on some public DNS services: " if v.get("some") else "Not resolving on public DNS: ") + (v.get("detail") or "no detail"), None, False)
        return out

    def tick_open(self, now):
        first = "open" not in self.state
        op, cur = self.state.setdefault("open", {}), self.critical_now()
        for k in [k for k in op if k not in cur]:
            del op[k]
        due, mark = [], []
        for k, it in cur.items():
            o = op.setdefault(k, {"since": now, "sent": now if first else 0})      # 装 daemon 之前就有的问题不当成新的
            if self.opt.escalate and now - (o["sent"] or o["since"]) >= (self.opt.remind if o["sent"] else self.opt.escalate) and seen_since_boot(self, k, now):
                mark.append(o)
                due.append((now - o["since"], it))
        if due:
            due.sort(key=lambda x: -x[0])
            self.remind_open(due, now)
            for o in mark:                      # 放进发信队列之后才算提醒过
                o["sent"] = now

    def remind_open(self, due, now):
        """严重问题一直没好的提醒：写明开了多久、原因、影响、下一步，还有怎样才会停"""
        rows, text = [], []
        for age, (who, check, what, hint, _) in due:
            why = blreport.WHY.get(check, "")
            r = blmon._row(self.cfg, who, check, "bad", f"{what.rstrip('.')}. Open for {blreport.span(age)}, since {blreport.when(now - age)}." + (f" {why}" if why else ""), hint=hint)
            on = blnoc.who_on(blnoc.handling(self.cfg), {"who": who, "cat": check, "since": now - age})
            if on:
                r["detail"] += f" {on['name']} is handling this."
            r["start"] = now - age
            rows.append(r)
            text += [f"  • {self.cfg.label(who) if who in self.cfg.by_ip else who} ({check}): {r['detail']}"] + ([f"      Next step: {r['hint']}"] if r["hint"] else [])
        can = [it for _, it in due if it[4]]
        every = f"{blreport.plural(round(self.opt.remind / 3600), 'hour')}"
        note = [f"Next reminder in {every}, only if still open."]
        if can:
            note.append(("To stop it earlier" if len(can) == len(due) else "To stop it earlier for " + ", ".join(dict.fromkeys(it[0] for it in can))[:200])
                        + ", open the item in the Web UI and choose Acknowledge.")
        if len(can) < len(due):
            note.append("The other items cannot be silenced." if can else "This type of alert cannot be silenced.")
        who, check, what = due[0][1][:3]
        n = len(due)
        name = self.cfg.label(who) if who in self.cfg.by_ip else who
        what = what.partition(" (")[0] if len(what) > 70 else what          # 标题只写重点，名单在信里
        self.message(f"[NOC Monitoring ALERT:CRITICAL] Still open: {name}: {what.split(': ')[0] if check == 'Public DNS' else what}" + (f", +{n - 1} more" if n > 1 else ""),
                     blmon.finish([f"{blreport.plural(n, 'critical problem')} still open:"] + text + [""] + note), rows=rows,
                     remind="yes", verdict=f"{blreport.plural(n, 'critical problem')} still open", note="\n".join(note),
                     foot="")

    # ---------------------------------------------------------------- 报告 / 历史 / 请求 / 重新加载
    def snapshot(self, ev):
        now, h = time.time(), self.hour
        rec = blmon.hist_record(self.cfg, self.state, ev, h["q"], h["err"], self.zones_good, self.zones_bad, h["dur"])
        rec.update(skipq=0, dead=sorted(z for z, t in self.zone_rest.items() if t > now), capped=0, mode="daemon")
        return rec

    def tick_history(self, now):
        """每小时写一行历史，格式和 timer 模式一样，趋势 / 周报 / 月报照常工作"""
        if now - self.hour["t0"] < 3600 or self.baseline:
            return
        ok = self.healthy
        rec = self.snapshot(self.hour["ev"]) if ok else {"t": round(now), "ok": 0, "why": "; ".join(p["text"] for p in self.problems.values())[:200]}
        if not self.dry:
            blmon.hist_append(self.cfg, rec)
        self.hour = {"t0": now, "q": 0, "err": 0, "dur": 0.0, "ev": {k: [] for k in EV_KEYS}}
        self.store.put("hour", self.hour)
        if not self.dry and os.path.exists(self.cfg.state_file):
            shutil.copyfile(self.cfg.state_file, self.cfg.state_file + ".bak.tmp")
            os.replace(self.cfg.state_file + ".bak.tmp", self.cfg.state_file + ".bak")
        self.state["last_full"] = now
        self.state["runs_since_daily"] = self.state.get("runs_since_daily", 0) + 1
        self.store.prune(now)
        self.mgr.prune(now)
        self.dirty = True

    def tick_reports(self, now, on_demand=False):
        if self.baseline or not (on_demand or blmon.report_slot(self.cfg, self.state, now)[1]):
            return
        cov = self.coverage(now)
        beat = f"💓 All addresses checked within the last {max(1, cov['oldest'] / 60):.0f} min"
        msgs, html, reps = blmon.scheduled_reports(self.cfg, self.res, self.state, self.zones_bad, self.snapshot({}), now,
                                                   on_demand=on_demand, beat=beat)
        with self.store.tx():
            for i, (sj, tx) in enumerate(msgs):
                self.message(sj, tx, html=html.get(i), report=i in reps)
        self.dirty = True

    def tick_baseline(self, now):
        """第一次运行（没有 state.json）：全部查过一遍后发一份基线报告，之后才开始告警。某一项一直做不成，最多等半小时，不能因此永远不告警"""
        if not self.baseline or now - self.boot < 1800 and any(not j.last_ok for j in self.jobs.values() if j.name not in ("snds", "domains", "cert", "mailpath", "normal", "brain", "cause", "wire", "accept", "know", "inside") + SEC_JOBS):
            return
        if any(t.ip not in self.ever for t in self.cfg.targets if {"dnsbl", "ptr"} & set(t.checks)) and now - self.boot < 7200:
            return
        self.baseline = False
        if self.cfg.notify_first_run:
            t = "Baseline report (first run)"
            self.message("[NOC Monitoring] " + t, blmon.finish(blmon.fmt_summary(self.cfg, self.state, self.zones_bad, "📋 " + t)),
                         html=blmon.render_report_html(self.cfg, self.state, self.zones_bad, t))
        h = blmon.report_slot(self.cfg, self.state, now)[0]
        if h is not None:
            self.state["last_daily"] = f"{time.strftime('%Y-%m-%d', time.localtime(now))}@{h}"
        self.dirty = True

    def tick_requests(self, now):
        d = blmon._side_path(self.cfg, "requests")
        try:
            names = sorted(n for n in os.listdir(d) if n.endswith(".json"))
        except OSError:
            return
        for n in names[:50]:
            p = os.path.join(d, n)
            try:
                with open(p, encoding="utf-8") as f:
                    r = json.load(f)
            except (OSError, ValueError):
                r = {}
            try:
                os.remove(p)
            except OSError as e:
                log.error("Cannot remove a request file: %s", type(e).__name__)
                return
            kind, t = r.get("kind"), str(r.get("target") or "")
            log.info("Request: %s by %s", kind, str(r.get("by") or "")[:32])
            if kind == "test":
                names = [n for n in blhealth.TESTS if t == n or t == "all" and n != "testmail"]
                if names:
                    threading.Thread(target=self.tests, args=(self.cfg, self.res, names, str(r.get("by") or "")[:32]), daemon=True).start()
            elif kind == "report":
                self.tick_reports(now, on_demand=True)
            elif kind == "slamail":
                threading.Thread(target=sla_mail, args=(t,), daemon=True).start()
            elif kind == "untune" and t.isdigit():
                self.guard(blbrain.undo, self.store.run, int(t), str(r.get("by") or "web"), now)
                self.retune()
            elif kind in ("accept", "unaccept"):
                self.guard(getattr(self, kind), t, str(r.get("by") or "web"), now)
            elif kind == "chg" and "chg" in self.jobs and len(t) == 12 and t.isalnum():
                self.chg_ask[t] = self.jobs["chg"].next = now
            elif kind == "ip" and t in self.cfg.by_ip:
                self.rush.add(t)
                self.jobs["dnsbl"].next = now
            elif kind == "all":
                self.rush = {x.ip for x in self.cfg.targets if {"dnsbl", "ptr"} & set(x.checks)}
                for j in self.jobs.values():
                    if not j.started and j.name not in ("cert", "snds", "inside") + SEC_JOBS:
                        j.next = now
            self.rev += 1

    def _mtimes(self):
        out = []
        for p in (self.path, getattr(getattr(self, "cfg", None), "targets_file", self.path)):
            try:
                out.append(os.stat(p).st_mtime_ns)
            except OSError:
                out.append(0)
        return out

    def reload(self, force=False):
        m = self._mtimes()
        if m == self.mtimes and not force:
            return
        self.mtimes = m
        try:
            cfg, opt = load_config(self.path)
        except ValueError as e:
            self.problem("config", f"blmon.ini or targets.conf has an error; still running with the previous settings: {str(e)[:150]}")
            return
        self.clear("config")
        keep_good(self.path, cfg)
        old = self.jobs
        a, b = self.opt.raw, opt.raw           # 只记键名，绝不记值（可能是密码）
        ch = sorted({f"[{k[0]}] {k[1]}" for k in set(a) | set(b) if a.get(k) != b.get(k)})
        t0, t1 = {t.ip for t in self.cfg.targets}, {t.ip for t in cfg.targets}
        what = ([", ".join(ch[:6]) + (f" and {len(ch) - 6} more" if len(ch) > 6 else "")] if ch else []) + \
               ([f"{len(t1 - t0)} address(es) added"] if t1 - t0 else []) + ([f"{len(t0 - t1)} address(es) removed"] if t0 - t1 else [])
        self.event("monitor", "system", "na", "Configuration changed: " + ("; ".join(what) or "target settings"))
        self.cfg, self.opt, self.res = cfg, opt, blmon.make_resolver(cfg)
        self.res.spare = blverify.second(opt.second) if opt.second else None
        self.retune()
        self.jobs = self._make_jobs()
        if "inside" not in self.jobs:
            self.guard(self.drop_inside)
        now = time.time()
        for n, j in self.jobs.items():         # 沿用原来的节奏，不因为改了一行配置就全部重查
            if n in old:
                j.last_ok, j.next = old[n].last_ok, min(old[n].next, now + j.every)
            else:
                j.next, j.last_ok = now + 2, now
        self.jobs["zones"].next = now
        if any(k.startswith("[notify.") for k in ch):          # 改了发信设置：马上再试，不等重试时间
            self.mail_bad = 0
            if "mailpath" in self.jobs:
                self.jobs["mailpath"].next = now + 1
            self.store.note("UPDATE outbox SET next=0 WHERE sent IS NULL")
            self.sender_wake.set()
        for ip in t0 - t1:                     # 不再监控的，故障记录到此为止，不要一直显示 open
            self.store.note("UPDATE incidents SET end=? WHERE end IS NULL AND who=?", (now, ip))
        for ip in [i for i in self.checked if i not in cfg.by_ip]:
            del self.checked[ip]
            self.store.note("DELETE FROM checked WHERE ip=?", (ip,))
        self.unknown = {k: v for k, v in self.unknown.items() if k in cfg.by_ip}
        self.rush &= set(cfg.by_ip)
        for k in [k for k in self.problems if k.startswith("job:") and k[4:] not in self.jobs]:
            del self.problems[k]
        self.guard(self.known_findings)
        self.guard(self.cve_findings)
        for f_, n_ in (("[security.pages]", "pages"), ("[security.products]", "cve")):
            if any(k.startswith(f_) for k in ch) and n_ in self.jobs:
                self.jobs[n_].next = now + 1
        log.info("Configuration reloaded: %d targets", len(cfg.targets))
        self.rev += 1
        self.dirty = True

    # ---------------------------------------------------------------- 写文件
    def coverage(self, now):
        ts = [(now - self.checked.get(t.ip, self.boot - self.opt.dnsbl), t.ip in blmon.TARGET_LINE) for t in self.cfg.targets
              if {"dnsbl", "ptr"} & set(t.checks)]
        return {"ips": len(ts), "oldest": max([a for a, _ in ts] or [0]), "key_ips": sum(1 for _, k in ts if k),
                "key_oldest": max([a for a, k in ts if k] or [0])}

    def write_status(self, now):
        d = {"v": blmon.APP_VERSION, "pid": os.getpid(), "boot": self.boot, "t": now, "rev": self.rev, "healthy": self.healthy,
             "baseline": self.baseline, "rush": len(self.rush), "pending": len(self.pending), "cover": self.coverage(now),
             "outbox": self.store.run("SELECT COUNT(*) FROM outbox WHERE sent IS NULL AND (report<>2 OR ?)", (bool(self.opt.private),))[0][0],
             "dead": sorted(z for z, t in self.zone_rest.items() if t > now),
             "flapping": sorted(k for k, f in (self.state.get("flap") or {}).items() if f.get("on")),
             "sys": self.sys, "mail_error": LastMailError.text,
             "problems": [{"since": p["since"], "text": p["text"]} for p in self.problems.values()],
             "jobs": [{"name": j.name, "label": j.label, "every": self.opt.dnsbl_key if j.name == "dnsbl" else j.every, "last": j.last_ok,
                       "next": j.next, "running": bool(j.started), "dur": round(j.dur, 2), "err": j.err} for j in self.jobs.values()]}
        blmon._write_atomic(blmon._side_path(self.cfg, "daemon.json"), json.dumps(d, ensure_ascii=False))

    def save(self, now):
        if self.dry or self.baseline:        # 首次运行完成前不写：中途重启就重新来一遍
            return
        if self.running:
            self.state["prev_run"], self.state["last_run"] = self.state.get("last_run"), now
        self.state.pop("self_fail", None)
        blmon.save_state(self.cfg.state_file, self.state)
        self.dirty, self.saved = False, now

    def every(self, name, seconds, now):
        if now - self.last_tick.get(name, 0) < seconds:
            return False
        self.last_tick[name] = now
        return True

    # ---------------------------------------------------------------- 主循环
    def step(self):
        now = time.time()
        if self.store.broken:
            log.critical("blmon.db is damaged (%s), exiting so systemd restarts the service with a new one", self.store.broken)
            with contextlib.suppress(OSError):
                open(self.store.path + ".bad", "w").close()
            self.guard(self.save, now)
            logging.shutdown()
            os._exit(1)
        while True:
            try:
                self.finish_job(*self.done.get_nowait())
            except queue.Empty:
                break
        for j in list(self.jobs.values()):
            if j.started and now - j.started > JOB_HARD_LIMIT:
                log.critical("%s has been stuck for %d s, exiting so systemd restarts the service", j.name, now - j.started)
                self.guard(self.mgr.restarting, j, now)
                self.guard(self.mgr.flush, now)
                self.save(now)
                os._exit(1)
            if j.started:
                self.guard(self.unstick, j, now)
            elif now >= j.next:
                self.start_job(j)
        self.guard(self.tick_baseline, now)
        if self.every("fast", 5, now):
            self.guard(self.reload)
            if not self.dry:
                self.guard(self.tick_requests, now)
        self.must(self.requeue)
        self.must(self.flush, now)
        if self.every("minute", 60, now):
            self.must(self.emit, {})                  # 静音到期的问题在这里补发
            blmon.refresh_expiry(self.state, now)
            self.guard(blreport.open_items, self.cfg, self.state)      # 记下每个问题第一次看到的时间，网页才说得出开了多久
            for f in (self.tick_flaps, self.tick_find_muted, self.tick_open, self.tick_reports):
                self.must(f, now)
            for f in (self.tick_health, self.tick_history, self.tick_manager):
                self.guard(f, now)
            self.dirty = True
            if not self.dry and self.healthy and not self.baseline:
                self.guard(blmon.mark_success, self.cfg, now)
                self.guard(blmon.silence_gc, self.cfg, self.state)
        if self.dirty and now - self.saved >= 5:
            self.guard(self.save, now)
        if not self.dry:
            if self.every("status", 4, now):
                self.guard(self.write_status, now)
            if self.every("dash", 20, now) and not self.baseline:
                self.guard(blmon.write_dashboard, self.cfg, self.state, self.zones_bad)
            if self.cfg.hb_ping_url and self.every("ping", 300, now):
                threading.Thread(target=blmon.hb_ping, args=(self.cfg, self.healthy), daemon=True).start()
            if self.cfg.html_file and self.every("html", 300, now):
                self.guard(blmon.write_html, self.cfg, self.state, self.zones_bad, self.cfg.html_file)

    def unstick(self, j, now):
        """卡住的检查：换一个新的来跑。旧的就算后来做完，结果也不会用（finish_job 只认 self.jobs 里的那个）"""
        if self.mgr.stuck(j, now):
            log.error("%s has been stuck for %d s, dropped and started again", j.name, now - j.started)
            n = self.jobs[j.name] = Job(j.name, j.label, j.every, j.prep, j.run, j.apply)
            n.last_ok, n.dur, n.err = j.last_ok, j.dur, "timed out"

    def tick_manager(self, now):
        """管家：把每次检查的结果记下来；每 10 分钟看一次有没有要告诉管理员的"""
        self.mgr.flush(now)
        if not self.dry and not self.baseline and now - self.boot >= 120 and self.every("daily", 60, now):
            self.daily_report(now)
        if self.dry or self.baseline or now - self.boot < 1800 or not self.every("manager", 600, now) or not self.healthy_net():
            return
        run, told = self.store.run, self.store.get("manager") or {}
        jobs = [{"name": j.name, "label": j.label, "every": j.every, "last": j.last_ok, "err": j.err} for j in self.jobs.values()]
        for j in jobs:                              # 这几样自己记着错误，不经过 j.err
            s = self.sec.get(j["name"]) or {}
            if s.get("err") and not j["err"]:
                j.update(err=s["err"], last=s.get("t") or 0)
        notes = blcause.notes(self.cfg)
        L = blmgr.decisions(self.cfg, run, blmgr.checks(run, jobs, self.boot, now), now, blmgr.pending_notes(self.cfg, run, now, notes))
        L = sorted(blmgr.bugs(self.cfg, blmon.APP_VERSION, now) + blmgr.upkeep(self.sys or {}, now) + blmgr.renewals(self.state, now) + blneed.make(self.cfg, self.state, self.opt.x, run, now, bool((self.sys or {}).get('backup'))) + blmgr.news(blknow.load(self.cfg) if self.opt.x.sec.online else {}, self.opt.x.sec.products, self.cve if self.opt.x.sec.cve else {}, now, self.opt.x.sec.done) + L, key=lambda d: ("bad", "warn", "na").index(d["level"]))
        if self.res.used and now - self.res.used < 900 and now - (told.get("spare") or 0) > 86400:
            told["spare"] = now
            self.mgr.act(now, "spare", "DNS lookups went through public DNS servers", "the resolver on this server did not answer. Blacklists were not asked that way")
        r = self.store.get("db_replaced") or {}
        if now - r.get("t", 0) < 3 * 86400:
            n = r.get("kept") or {}
            L.insert(0, {"id": f"own:dbnew:{r['t']}", "level": "bad", "title": "The history database was damaged and replaced", "n": 1, "link": "/health", "gain": "", "cost": "", "sure": "",
                         "why": f"Checks and alerts go on. {n.get('incidents', 0)} incidents and {n.get('events', 0)} events could be kept, response time samples start again",
                         "todo": "Look for disk errors with: journalctl -k -p err -n 20 --no-pager. To go back to last night's backup instead: blmon-backup --restore latest"})
        w = blwatch.read(self.cfg)
        if now - self.boot > blwatch.MAX_AGE and now - w.get("t", 0) > blwatch.MAX_AGE:           # 盯着我们的那个程序自己停了
            L.append({"id": "own:watcher", "level": "warn", "title": "The separate watcher has stopped", "why": f"It should look every 30 minutes. Last time: {blmon.now_str(w['t']) if w else 'never'}", "todo": "Run systemctl restart blmon-watchdog.timer on the server",
                      "link": "/health", "gain": "", "cost": "", "sure": "", "n": 1})
        L = [d for d in L if not (self.problems.get("job:" + d["id"].partition(":")[2]) or {}).get("alerted")]        # 已经用自检信讲过的不重复
        self.state["manager"] = {"t": round(now), "L": L}
        L, others = blmgr.waiting(self.cfg, blmgr.wanted(self.cfg, L))
        new, week = blmgr.due(L, told, now, daily=self.opt.daily is not None)
        if (new or week) and "email" in dict(self.cfg.notifiers):
            a, name = now - 7 * 86400, self.short_name()
            sj, tx, html = blmgr.mail(new, blmgr.done(run, a, now, name, 500), blmgr.counts(run, a, now),
                                      blbrain.score(run, a, now), week, now, self.opt.x.web_url or self.opt.x.web_seen or "",
                                      blmgr.review(run, a, now, notes, name, blreport.span) if week else (),
                                      blknow.reading(blknow.load(self.cfg), a, now) if week else (), blbrain.weekly(self.cfg, run, self.state, a, now, blreport.span, name) if week else (), others)
            self.message(sj, tx, html=html, report=2)
            blmgr.sent(new, told, now, week)
        self.store.put("manager", told)

    def short_name(self):
        nm = {r["key"]: r["name"] for r in (self.state.get("brain") or {}).get("learned") or ()}

        def name(k):
            t = self.cfg.by_ip.get(k)
            return nm.get(k) or (t.name or k if t else k.partition(":")[2] or k.lstrip("@"))
        return name

    def daily_report(self, now):
        """每天固定时间给管理员的一封：发现什么、做了什么、哪里错或看不到、学到什么、要你做什么。没事也寄，没收到就是有问题"""
        t = time.localtime(now)
        if self.opt.daily is None or t.tm_hour * 60 + t.tm_min < self.opt.daily or "email" not in dict(self.cfg.notifiers):
            return
        told = self.store.get("daily_report") or {}
        if told.get("day") == blmgr.day_of(now):
            return
        a = max(now - 3 * 86400, min(told.get("t") or now - 86400, now - 3600))
        run = self.store.run
        blind = [(j.label, j.last_ok, j.err) for j in self.jobs.values() if j.err and now - (j.last_ok or self.boot) > max(3600, 3 * j.every)]
        L = blmgr.waiting(self.cfg, blmgr.wanted(self.cfg, (self.state.get("manager") or {}).get("L") or []))[0]
        G, V = self.guarded(now)
        sj, tx, html, keep = bldaily.make(self.cfg, self.state, run, a, now, self.short_name(), blind=blind, L=L, told=told, know=blknow.learned(blknow.load(self.cfg), a, now), notes=blcause.notes(self.cfg),
                                          base=self.opt.x.web_url or self.opt.x.web_seen or "", own=[p["text"] for p in self.problems.values()], guard=G, vul=V, exposed=self.opt.x.sec.exposed, bad_zones=self.zones_bad)
        self.message(sj, tx, html=html, report=2)
        self.store.put("daily_report", dict(keep, day=blmgr.day_of(now), t=now))

    def guarded(self, now):
        """每天报告里的安全：不正常的几项，和确定中招或新出来的漏洞"""
        try:
            return blsec.lines(self.cfg, self.state, self.opt.x, now, self.sec, self.cve)
        except Exception:  # noqa
            log.exception("Security part of the daily report failed")
            return (), ()

    def healthy_net(self):
        return not any(k in ("network", "resolver", "clock") for k in self.problems)

    @staticmethod
    def guard(fn, *a):
        """一个环节出错不影响其他环节"""
        try:
            return fn(*a)
        except Exception:  # noqa
            log.exception("%s failed", getattr(fn, "__name__", fn))

    def must(self, fn, *a):
        """警报的环节：出错不影响别的；连续错了两分钟就讲出来，不能只写在日志里没有人看"""
        name = fn.__name__
        try:
            out = fn(*a)
        except Exception as e:  # noqa
            log.exception("%s failed", name)
            t = self.failing.setdefault(name, time.time())
            if time.time() - t >= 120:
                self.problem("step:" + name, f"A part of the alerting keeps failing ({name}: {type(e).__name__}). Alerts can be late or missing")
            return None
        if self.failing.pop(name, None):
            self.clear("step:" + name)
        return out

    def resume_note(self):
        """停了很久（或服务器宕机）之后恢复：告诉值班的人中间有空窗"""
        last, now = self.state.get("last_run"), time.time()
        if last and self.cfg.hb_gap_hours > 0 and now - last > self.cfg.hb_gap_hours * 3600:
            self.message("[NOC Monitoring self-check] Monitoring resumed after an interruption", blmon.finish(
                [f"⚠ Last successful check was {blmon.now_str(last)}, {(now - last) / 3600:.1f} h ago; "
                 "problems in that window may not have been alerted."]))

    def run(self, seconds=0):
        for s in (signal.SIGTERM, signal.SIGINT):
            signal.signal(s, lambda *_: setattr(self, "stop", True))
        signal.signal(signal.SIGHUP, lambda *_: self.mtimes.clear())
        self.resume_note()
        log.addHandler(LastMailError())
        log.addHandler(blmgr.Errors(blmon._side_path(self.cfg, "own-errors-daemon.json"), blmon.APP_VERSION))
        snd = None
        if not self.dry:
            snd = threading.Thread(target=self.sender, name="sender", daemon=True)
            snd.start()
        self.guard(self.store.prune, time.time())
        log.info("blmon-daemon v%s started: %d targets, jobs: %s", blmon.APP_VERSION, len(self.cfg.targets), ", ".join(self.jobs))
        if not self.dry:
            self.guard(blhealth.host_mark, self.cfg, None, True)
        self.event("monitor", "system", "na", f"Continuous monitoring started (v{blmon.APP_VERSION})")
        sd_notify("READY=1")
        t_end = time.time() + seconds if seconds else None
        while not self.stop and (t_end is None or time.time() < t_end):
            self.step()
            sd_notify("WATCHDOG=1")
            time.sleep(0.5)
        sd_notify("STOPPING=1")
        self.stop = True
        self.sender_wake.set()
        self.event("monitor", "system", "na", "Continuous monitoring stopped normally")
        self.guard(self.save, time.time())
        if snd:
            snd.join(20)           # 正在发的那封让它发完；没发的留在发件箱，下次启动继续
            if self.direct:
                self.guard(self.requeue)          # 刚刚直接寄出去的记下来，下次启动不要再寄
                self.guard(self.save, time.time())
        log.info("blmon-daemon stopped")


def main():
    ap = argparse.ArgumentParser(description="blmon continuous monitoring service")
    ap.add_argument("-c", "--config", default="/etc/blmon/blmon.ini")
    ap.add_argument("--dry-run", action="store_true", help="trial run: sends nothing, writes nothing")
    ap.add_argument("--seconds", type=float, default=0, help="stop after this many seconds (default with --dry-run: 90)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    try:
        cfg, _ = load_config(a.config)
    except ValueError as e:
        print(f"CONFIG-ERROR {e}")
        good = None if a.dry_run else blmon.last_good(a.config)
        if not good:
            return 2
        try:
            cfg, _ = load_config(*good)
        except ValueError:
            return 2
        print("Running with the last settings that worked")
    blmon.setup_logging(cfg, a.verbose)
    if a.dry_run:
        blmon.DRY_RUN = True
        d = Daemon(a.config, dry=True)
        d.run(a.seconds or 90)
        ran = [j for j in d.jobs.values() if j.last_ok]
        bad = [j.name for j in d.jobs.values() if j.err]
        n = d.store.run("SELECT COUNT(*) FROM outbox")[0][0]
        print(f"{'DAEMON-DRYRUN-OK' if ran and not bad and not d.problems else 'DAEMON-DRYRUN-WARN'} jobs={len(ran)}/{len(d.jobs)} "
              f"queries={d.hour['q']} no_answer={d.hour['err']} would_send={n}"
              + (f" errors={','.join(bad)}" if bad else "") + (f" problems={','.join(d.problems)}" if d.problems else ""))
        if a.verbose:
            for (s,) in d.store.run("SELECT subject FROM outbox"):
                print("  would send:", s)
        return 0
    os.makedirs(os.path.dirname(os.path.abspath(cfg.state_file)), exist_ok=True)
    lockf = open(cfg.state_file + ".lock", "w")
    for i in range(60):
        try:
            fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if i == 0:
                log.info("Waiting for the current run to finish")
            time.sleep(1)
    else:
        log.error("Another blmon run holds the lock, giving up")
        return 1
    Daemon(a.config).run(a.seconds)
    return 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    logging_handlers = log.handlers
    for h in logging_handlers:
        h.flush()
    os._exit(code)          # 还在等网络超时的工作线程不拖住退出
