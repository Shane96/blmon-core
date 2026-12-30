#!/usr/bin/env python3
"""
blingest.py - 收邮件服务器送来的数字（只听 127.0.0.1:8767，前面是 nginx）。

  * 只有 POST /ingest/mail。来源 IP、签名、时间、大小、每个栏位都检查过才写进自己的 mail.db；别的一律 404
  * 跟 blmond 和网页分开：另外的用户、另外的数据库。它坏了或满了，别的监控不受影响
  * 钥匙只在 /etc/blmon-ingest/nodes.json（root 600，systemd LoadCredential 交进来），不写进 log、数据库、网页
"""
import argparse
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import time

NODES = "/etc/blmon-ingest/nodes.json"
DB = "/var/lib/blmon-ingest/mail.db"
PORT = 8767
MAX_BODY = 1024 * 1024
SKEW = 600                      # 签名的时间最多差多久
PAST = 26 * 3600                # 补送最多补多旧的
KEEP_DAYS, KEEP_FINE = 30, 2    # 详细 30 天；每 5 分钟那份只留 2 天
MAX_ACC, MAX_IPS = 5000, 20
MIN_FREE = 1024 ** 3            # 磁盘少于 1 GB 就不收，留给主程序
ROLES = ("mailbox", "relay", "gateway")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
ADDR = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9.-]{3,190}")
log = logging.getLogger("blingest")

SCHEMA = """
CREATE TABLE IF NOT EXISTS node(node TEXT PRIMARY KEY, ip TEXT, role TEXT, first REAL, last REAL, info TEXT);
CREATE TABLE IF NOT EXISTS push(node TEXT, boot TEXT, seq INTEGER, recv REAL, t0 INTEGER, t1 INTEGER, ok INTEGER, PRIMARY KEY(node, boot, seq));
CREATE TABLE IF NOT EXISTS minute(node TEXT, t INTEGER, n_in INTEGER, n_out INTEGER, PRIMARY KEY(node, t));
CREATE TABLE IF NOT EXISTS queue(node TEXT, t INTEGER, n INTEGER, oldest INTEGER, svc INTEGER, PRIMARY KEY(node, t));
CREATE TABLE IF NOT EXISTS fine(node TEXT, t INTEGER, a TEXT, msgs INTEGER, rcpts INTEGER, rem INTEGER, bounces INTEGER, ok INTEGER, fail INTEGER, PRIMARY KEY(node, t, a));
CREATE TABLE IF NOT EXISTS hour(node TEXT, t INTEGER, a TEXT, msgs INTEGER, rcpts INTEGER, rem INTEGER, bounces INTEGER, ok INTEGER, fail INTEGER, PRIMARY KEY(node, t, a));
CREATE TABLE IF NOT EXISTS login(node TEXT, day INTEGER, a TEXT, ip TEXT, ok INTEGER, fail INTEGER, before INTEGER, first_ok INTEGER, last_fail INTEGER, PRIMARY KEY(node, day, a, ip));
CREATE TABLE IF NOT EXISTS refuse(node TEXT, t INTEGER, p TEXT, code INTEGER, enh TEXT, tag TEXT, n INTEGER, PRIMARY KEY(node, t, p, code, enh, tag));
CREATE TABLE IF NOT EXISTS took(node TEXT, t INTEGER, p TEXT, n INTEGER, PRIMARY KEY(node, t, p));
CREATE TABLE IF NOT EXISTS block(node TEXT, t INTEGER, ip TEXT, why TEXT, n INTEGER, PRIMARY KEY(node, t, ip, why));
CREATE INDEX IF NOT EXISTS hour_a ON hour(a, t);
CREATE INDEX IF NOT EXISTS login_a ON login(a, day);
"""


class Bad(ValueError):
    pass


def num(d, k, top=10 ** 9):
    v = d.get(k, 0)
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= top:
        raise Bad(k)
    return v


def rows(d, k, top):
    v = d.get(k, [])
    if not isinstance(v, list) or len(v) > top or not all(isinstance(i, dict) for i in v):
        raise Bad(k)
    return v


def text(d, k, rx, empty=True):
    v = d.get(k, "")
    if not isinstance(v, str) or not (empty and v == "" or re.fullmatch(rx, v)):
        raise Bad(k)
    return v


def address(v):
    try:
        return str(ipaddress.ip_address(v)) if isinstance(v, str) else bad("ip")
    except ValueError:
        raise Bad("ip") from None


def bad(k):
    raise Bad(k)


def clean(d, node, now):
    """只留认得的栏位，其他的丢掉；有一样不对就整包不收"""
    if not isinstance(d, dict) or d.get("v") != 1 or d.get("node") != node:
        raise Bad("v or node")
    t0, t1 = num(d, "from", 2 ** 40), num(d, "to", 2 ** 40)
    if not now - PAST <= t1 <= now + SKEW or not t0 <= t1:
        raise Bad("time")
    t0 = max(t0, t1 - PAST)
    when = lambda t: t if t0 - 86400 <= t <= t1 + SKEW else bad("t")                       # noqa: E731
    L = d.get("logs") if isinstance(d.get("logs"), dict) else {}
    out = {"boot": text(d, "boot", r"[0-9a-f]{8,32}", False), "seq": num(d, "seq", 2 ** 40), "t0": t0, "t1": t1, "ok": d.get("log_ok") is True,
           "info": {"agent": text(d, "agent", r"[0-9.]{1,10}"), "truncated": d.get("truncated") is True, "behind": d.get("behind") is True, "nouser": num(d, "nouser"), "log_ok": d.get("log_ok") is True,
                    "logs": {k: text(L, k, r"[a-z]{1,10}") for k in ("smtp", "delivery", "admin")}, "lines": num(L, "lines"), "hits": num(L, "hits")},
           "queue": None, "svc": None}
    if d.get("queue") is not None:
        q = d["queue"] if isinstance(d["queue"], dict) else bad("queue")
        out["queue"] = (num(q, "n"), num(q, "oldest"))
    if d.get("svc") is not None:
        out["svc"] = num(d, "svc", 1)
    out["minutes"] = [(when(num(m, "t", 2 ** 40)) // 60 * 60, num(m, "in"), num(m, "out")) for m in rows(d, "minutes", 3000)]
    out["accounts"] = []
    for a in rows(d, "accounts", MAX_ACC):
        ips = [(address(i.get("ip")), num(i, "ok"), num(i, "fail"), num(i, "before"), num(i, "first_ok", 2 ** 40), num(i, "last_fail", 2 ** 40)) for i in rows(a, "ips", MAX_IPS)]
        out["accounts"].append((text(a, "a", ADDR.pattern, False), [num(a, k) for k in ("msgs", "rcpts", "rem", "bounces", "auth_ok", "auth_fail")], ips))
    out["providers"] = [(text(p, "p", r"google|microsoft|yahoo|other", False), num(p, "ok"),
                         [(num(r, "code", 599), text(r, "enh", r"[245]\.\d{1,3}\.\d{1,3}"), text(r, "tag", r"A?S\d{3,6}"), num(r, "n")) for r in rows(p, "ref", 50)]) for p in rows(d, "providers", 4)]
    out["blocked"] = [(address(b.get("ip")), text(b, "why", r"[a-z]{1,16}", False), num(b, "n")) for b in rows(d, "blocked", 500)]
    return out


class Store:
    def __init__(self, path):
        self.path, self.lock, self.swept = path, threading.Lock(), 0
        self.c = sqlite3.connect(path, timeout=10, check_same_thread=False, isolation_level=None)
        self.c.execute("PRAGMA journal_mode=DELETE")            # 主程序用只读方式开，不需要写任何旁边的文件
        self.c.execute("PRAGMA synchronous=NORMAL")
        self.c.executescript(SCHEMA)

    def names(self, nodes, now):
        with self.lock:
            for n, r in nodes.items():
                self.c.execute("INSERT INTO node VALUES(?,?,?,?,NULL,NULL) ON CONFLICT(node) DO UPDATE SET ip=excluded.ip, role=excluded.role", (n, r["ip"], r["role"], now))
            self.c.execute(f"DELETE FROM node WHERE node NOT IN ({','.join('?' * len(nodes))})", tuple(nodes))

    def add(self, node, p, now):
        """整包一次写完。同一包送两次只算一次 → False"""
        c, t = self.c, p["t1"]
        with self.lock:
            c.execute("BEGIN IMMEDIATE")
            try:
                if c.execute("INSERT OR IGNORE INTO push VALUES(?,?,?,?,?,?,?)", (node, p["boot"], p["seq"], now, p["t0"], t, int(p["ok"]))).rowcount == 0:
                    c.execute("ROLLBACK")
                    return False
                c.executemany("INSERT INTO minute VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET n_in=n_in+excluded.n_in, n_out=n_out+excluded.n_out", [(node,) + m for m in p["minutes"]])
                if p["queue"] or p["svc"] is not None:
                    c.execute("INSERT OR REPLACE INTO queue VALUES(?,?,?,?,?)", (node, t) + (p["queue"] or (None, None)) + (p["svc"],))
                up = " ON CONFLICT DO UPDATE SET " + ", ".join(f"{k}={k}+excluded.{k}" for k in ("msgs", "rcpts", "rem", "bounces", "ok", "fail"))
                for tab, at in (("fine", t), ("hour", t // 3600 * 3600)):
                    c.executemany(f"INSERT INTO {tab} VALUES(?,?,?,?,?,?,?,?,?)" + up, [(node, at, a, *n) for a, n, _ in p["accounts"]])
                c.executemany("INSERT INTO login VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET before=before+CASE WHEN ok=0 THEN excluded.before ELSE 0 END, ok=ok+excluded.ok, fail=fail+excluded.fail, "
                              "first_ok=CASE WHEN first_ok=0 THEN excluded.first_ok ELSE first_ok END, last_fail=MAX(last_fail, excluded.last_fail)",
                              [(node, t // 86400, a, *i) for a, _, L in p["accounts"] for i in L])
                h = t // 300 * 300
                c.executemany("INSERT INTO took VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n", [(node, h, n, ok) for n, ok, _ in p["providers"]])
                c.executemany("INSERT INTO refuse VALUES(?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n", [(node, h, n, *r) for n, _, R in p["providers"] for r in R])
                c.executemany("INSERT INTO block VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n", [(node, h, *b) for b in p["blocked"]])
                c.execute("UPDATE node SET last=MAX(COALESCE(last,0),?), info=CASE WHEN COALESCE(last,0)<=? THEN ? ELSE info END WHERE node=?", (t, t, json.dumps(p["info"]), node))
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise
            if now - self.swept > 3600:
                self.swept = now
                old, fine = now - KEEP_DAYS * 86400, now - KEEP_FINE * 86400
                for tab in ("minute", "queue", "hour", "refuse", "took", "block"):
                    c.execute(f"DELETE FROM {tab} WHERE t<?", (old,))
                c.execute("DELETE FROM fine WHERE t<?", (fine,))
                c.execute("DELETE FROM login WHERE day<?", (old // 86400,))
                c.execute("DELETE FROM push WHERE recv<?", (now - 3 * 86400,))         # 补送最多一天多，三天够认出重复的
        return True


class Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version, timeout = "blmon", "", "HTTP/1.1", 20

    def out(self, code, word):
        b = (word + "\n").encode()
        self.close_connection = True
        self.send_response(code)
        for k, x in (("Content-Type", "text/plain"), ("Content-Length", str(len(b))), ("Connection", "close"), ("Cache-Control", "no-store")):
            self.send_header(k, x)
        self.end_headers()
        self.wfile.write(b)

    def nope(self):
        self.out(404, "not found")
    do_GET = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = nope

    def do_POST(self):
        s, now = self.server, time.time()
        if self.path != "/ingest/mail":
            return self.nope()
        ip, name = self.headers.get("X-Real-IP", ""), self.headers.get("X-Blmon-Node", "")
        n = s.nodes.get(name) if NAME.fullmatch(name) else None
        if self.client_address[0] != "127.0.0.1" or not n or n["ip"] != ip:
            log.warning("refused: address %s does not belong to a known server", ip[:45] if re.fullmatch(r"[0-9a-fA-F.:]+", ip) else "?")
            return self.out(403, "refused")
        size = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"\d{1,8}", size) or self.headers.get("Transfer-Encoding"):
            return self.out(411, "length")
        if int(size) > MAX_BODY:
            return self.out(413, "too large")
        body = self.rfile.read(int(size))
        t, sign = self.headers.get("X-Blmon-Time", ""), self.headers.get("X-Blmon-Sign", "")
        good = re.fullmatch(r"\d{9,11}", t) and re.fullmatch(r"[0-9a-f]{64}", sign) and hmac.compare_digest(hmac.new(n["key"].encode(), t.encode() + b"." + body, hashlib.sha256).hexdigest(), sign)
        if not good:
            log.warning("%s: wrong key", name)
            return self.out(401, "signature")
        if abs(now - int(t)) > SKEW:
            log.warning("%s: clock is %d s off", name, int(t) - now)
            return self.out(401, "clock")
        try:
            d = json.loads(body)
            if isinstance(d, dict) and d.get("ping") is True and d.get("node") == name:
                log.info("%s: ping", name)
                return self.out(200, "ok")
            p = clean(d, name, now)
        except (ValueError, RecursionError) as e:
            log.warning("%s: refused, field: %s", name, str(e)[:20] if isinstance(e, Bad) else "json")
            return self.out(400, "format")
        try:
            if shutil.disk_usage(os.path.dirname(s.store.path)).free < MIN_FREE:
                log.error("less than 1 GB free, nothing saved")
                return self.out(503, "full")
            new = s.store.add(name, p, now)
        except (sqlite3.Error, OSError) as e:
            log.error("cannot save: %s", type(e).__name__)
            return self.out(503, "later")
        self.out(200 if new else 409, "ok" if new else "already have it")

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads, request_queue_size = True, 16

    def __init__(self, addr, nodes, store):
        self.nodes, self.store, self.slots = nodes, store, threading.BoundedSemaphore(8)
        super().__init__(addr, Handler)

    def process_request(self, req, addr):
        if not self.slots.acquire(blocking=False):
            return self.shutdown_request(req)
        super().process_request(req, addr)

    def process_request_thread(self, req, addr):
        try:
            super().process_request_thread(req, addr)
        finally:
            self.slots.release()

    def handle_error(self, req, addr):
        log.warning("connection dropped: %s", sys.exc_info()[0].__name__)


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save(path, d):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))          # mkstemp = 600
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("serve", "add", "remove", "list"))
    ap.add_argument("name", nargs="?", default="")
    ap.add_argument("ip", nargs="?", default="")
    ap.add_argument("role", nargs="?", default="mailbox", choices=ROLES)
    ap.add_argument("--nodes", default=os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "nodes") if os.environ.get("CREDENTIALS_DIRECTORY") else NODES)
    ap.add_argument("--db", default=DB)
    ap.add_argument("--port", type=int, default=PORT)
    a = ap.parse_args(argv)
    d = load(a.nodes)
    if a.cmd == "list":
        for n, r in sorted(d.items()):
            print(n, r["ip"], r["role"])
        return 0
    if a.cmd in ("add", "remove"):
        if not NAME.fullmatch(a.name):
            sys.exit("NAME-FAIL small letters, numbers and - only")
        if a.cmd == "remove":
            print("REMOVED" if d.pop(a.name, None) else "NOT-THERE")
        else:
            ip = str(ipaddress.ip_address(a.ip))
            if any(r["ip"] == ip for n, r in d.items() if n != a.name):
                sys.exit("IP-FAIL another server already has this address")
            d[a.name] = {"ip": ip, "role": a.role, "key": secrets.token_hex(32)}
            print("KEY", d[a.name]["key"])
        save(a.nodes, d)
        return 0
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    os.umask(0o027)
    store = Store(a.db)
    store.names(d, time.time())
    log.info("ready, %d servers", len(d))
    Server(("127.0.0.1", a.port), d, store).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
