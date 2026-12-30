#!/usr/bin/env python3
"""
bltotp.py - 管理员登录的第二步：手机 app 的 6 位数字（v4.9.6）。只用标准库，不连外网（RFC 6238，30 秒一个）。

  * 每个管理员自己在 Settings > Sign-in 打开。手机上的第一个数字对了才生效，没对之前照样只用密码，不会把自己锁在外面
  * 前后各容许一格（30 秒）；一个数字只能用一次；错的跟密码错一样算进原来的锁
  * 密钥放在 <state>/totp.json（0600），不在 blmon.ini、不写进 log；设好以后网页上再也看不到
  * QR code 在这里自己画，不经过任何外面的网站
  * 手机不见了：在服务器上跑 blmon-user code-reset 名字
  * NOC 账号、只能看的账号和大屏幕不受影响。退回旧版本：旧版不认识这个文件，照旧只用密码
"""
import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
import urllib.parse

import blmon

ui = None                   # webui 会放进来
PATH = "/settings/signin"
STEP, SKEW, TRIES, WAIT = 30, 1, 5, 300
LOCK = threading.Lock()
PEND = {}                   # 密码对了、等数字的：记号 → {user, pw, ip, exp, next, wrong, tries}
MISS = {}                   # 设置页里密码打错的次数


class Broken(Exception):
    """文件在，但是读不了：不能当成没有设"""


def path(cfg):
    return blmon._side_path(cfg, "totp.json")


def read(cfg):
    try:
        with open(path(cfg), encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict) or any(not isinstance(x, dict) or not isinstance(x.get("key"), str) for x in d.values()):
            raise ValueError
        return d
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise Broken("The file with the sign-in codes cannot be read") from None


def _own(p, *files):
    """在服务器上用 root 跑指令时，文件照样归服务的账号：不然网页读不到，所有管理员都进不来"""
    if os.geteuid() == 0:
        st = os.stat(os.path.dirname(p))
        for x in files:
            if os.path.lexists(x):
                os.lchown(x, st.st_uid, st.st_gid)


@contextlib.contextmanager
def change(cfg):
    p = path(cfg)
    with LOCK, open(os.open(p + ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w") as lk:
        _own(p, p + ".lock", p)
        fcntl.flock(lk, fcntl.LOCK_EX)
        d = read(cfg)
        was = json.dumps(d)
        yield d
        if json.dumps(d) == was:                # 没有改就不写
            return
        tmp = p + ".tmp"
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            json.dump(d, f)
            f.flush()
            os.fsync(f.fileno())
        _own(p, tmp)
        os.replace(tmp, p)


def admin(cfg, user):
    return user not in cfg.viewers and user not in cfg.nocs


def on(cfg, user):
    """这个账号登录要不要数字：只有管理员。文件坏了 = 要（没有人能趁机少走一步）"""
    if not admin(cfg, user):
        return False
    try:
        return bool((read(cfg.core).get(user) or {}).get("on"))
    except Broken:
        return True


# =========================================================================== 数字
def code(key, step):
    h = hmac.new(base64.b32decode(key), struct.pack(">Q", step), hashlib.sha1).digest()
    i = h[-1] & 15
    return f"{(struct.unpack('>I', h[i:i + 4])[0] & 0x7fffffff) % 1000000:06d}"


def find(key, said, now, skew=SKEW):
    """→ 是哪一格的数字，或 None"""
    said, t, hit = re.sub(r"\s", "", str(said or "")), int(now // STEP), None
    for n in range(t - skew, t + skew + 1):
        if n >= 0 and hmac.compare_digest(code(key, n).encode(), said.encode("utf-8", "replace")):
            hit = n
    return hit


def check(cfg, user, said, now=None):
    """→ (对不对, 要讲的话)。对了就记下来，同一个数字不能再用"""
    now = now or time.time()
    try:
        with change(cfg) as d:
            r = d.get(user) or {}
            if not r.get("on"):
                return False, "Sign in again."
            n = find(r["key"], said, now)
            if n is not None and n > r.get("last", 0):
                r["last"] = n
                return True, ""
            if n is not None:
                return False, "This code was used already. Wait for the next one."
            # 不讲“差几分钟”：那等于告诉猜的人，这个数字等一下就会对。准确的只在设置页讲
            return False, "Wrong code. If it is wrong every time, set the phone to automatic time and check the clock of the server: timedatectl"
    except (Broken, OSError, ValueError):
        return False, f"The code cannot be checked now. On the server run: blmon-user code-reset {user if re.fullmatch(r'[A-Za-z0-9._-]+', user) else 'NAME'}"


# =========================================================================== 登录中间那一步
def wait(user, pw, ip, to, wrong):
    now, k = time.time(), secrets.token_urlsafe(32)
    with LOCK:
        for x in [x for x, v in PEND.items() if v["exp"] < now]:
            del PEND[x]
        if len(PEND) > 200:
            PEND.pop(next(iter(PEND)))
        PEND[k] = {"user": user, "pw": pw, "ip": ip, "exp": now + WAIT, "next": to, "wrong": wrong, "tries": 0}
    return k


def pending(k, ip):
    with LOCK:
        p = PEND.get(k or "")
        if not p or p["exp"] < time.time() or p["ip"] != ip or p["tries"] >= TRIES:
            PEND.pop(k or "", None)
            return None
        p["tries"] += 1
        return dict(p)


def finish(k):
    with LOCK:
        return PEND.pop(k, None) is not None


def ask_page(k, msg=""):
    e = ui.esc
    m = f'<div class="msg err" role="alert">{e(msg)}</div>' if msg else ""
    return ui.page("Sign in · NOC Monitoring", f"""<div class="login"><h1>NOC Monitoring</h1><div class="muted">Enter the 6-digit code from your phone app.</div>
<div class="card"><div class="in">{m}<form method="post" action="/login"><input type="hidden" name="step" value="{e(k)}">
<div class="row"><label class="t" for="c">Code</label><input type="text" id="c" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{{6,7}}" maxlength="7" required autofocus style="font-size:24px;letter-spacing:.2em"></div>
<div class="row"><button>Sign in</button></div><div class="row" style="text-align:center;margin:14px 0 2px"><a href="/login">Back</a></div></form></div></div>
<div class="muted">Phone lost? On the monitoring server run: <span style="white-space:nowrap">blmon-user code-reset NAME</span></div></div>""")


# =========================================================================== QR code（版本 1 到 6，纠错 M）
_EC = {1: (10, 1, 16), 2: (16, 1, 28), 3: (26, 1, 44), 4: (18, 2, 32), 5: (24, 2, 43), 6: (16, 4, 27)}       # 每块纠错字数, 几块, 每块资料字数


def _rs(data, n):
    exp, x = [1], 1
    for _ in range(254):
        x = (x << 1) ^ (0x11d if x & 128 else 0)
        exp.append(x)
    log = {v: i for i, v in enumerate(exp)}
    mul = lambda a, b: exp[(log[a] + log[b]) % 255] if a and b else 0          # noqa: E731
    g = [1]
    for i in range(n):
        g = [a ^ b for a, b in zip([mul(c, exp[i]) for c in g] + [0], [0] + g)]          # 低次在前
    g = g[::-1]
    r = list(data) + [0] * n
    for i in range(len(data)):
        c = r[i]
        if c:
            for j, y in enumerate(g):
                r[i + j] ^= mul(y, c)
    return r[len(data):]


def qr(text):
    """→ 一格一格的 True / False"""
    raw = text.encode()
    v = next((v for v, (_, b, d) in _EC.items() if len(raw) + 2 <= b * d), None)
    if v is None:
        raise ValueError("text too long for the QR code")
    ec, blocks, size = _EC[v]
    bits = f"0100{len(raw):08b}" + "".join(f"{b:08b}" for b in raw) + "0000"
    bits = bits[:blocks * size * 8]
    bits += "0" * (-len(bits) % 8)
    words = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    words += [(236, 17)[i % 2] for i in range(blocks * size - len(words))]
    B = [words[i * size:(i + 1) * size] for i in range(blocks)]
    E = [_rs(b, ec) for b in B]
    stream = "".join(f"{w:08b}" for g in (zip(*B), zip(*E)) for t in g for w in t) + "0" * (7 if v > 1 else 0)
    n = 17 + 4 * v
    M = [[None] * n for _ in range(n)]

    def box(r, c):
        for y in range(-1, 8):
            for x in range(-1, 8):
                if 0 <= r + y < n and 0 <= c + x < n:
                    M[r + y][c + x] = 0 <= y < 7 and 0 <= x < 7 and (y in (0, 6) or x in (0, 6) or (1 < y < 5 and 1 < x < 5))
    for r, c in ((0, 0), (0, n - 7), (n - 7, 0)):
        box(r, c)
    if v > 1:
        a = n - 7
        for y in range(-2, 3):
            for x in range(-2, 3):
                M[a + y][a + x] = max(abs(y), abs(x)) != 1
    for i in range(8, n - 8):
        M[6][i] = M[i][6] = i % 2 == 0
    fmt = [(8, i) for i in (0, 1, 2, 3, 4, 5, 7, 8)] + [(i, 8) for i in (7, 5, 4, 3, 2, 1, 0)]
    fmt2 = [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]
    for y, x in fmt + fmt2:
        M[y][x] = False
    M[n - 8][8] = True
    free, col, up = [], n - 1, True
    while col > 0:
        col -= col == 6
        free += [(y, x) for y in (range(n - 1, -1, -1) if up else range(n)) for x in (col, col - 1) if M[y][x] is None]
        col, up = col - 2, not up
    masks = (lambda y, x: (y + x) % 2, lambda y, x: y % 2, lambda y, x: x % 3, lambda y, x: (y + x) % 3, lambda y, x: (y // 2 + x // 3) % 2,
             lambda y, x: y * x % 2 + y * x % 3, lambda y, x: (y * x % 2 + y * x % 3) % 2, lambda y, x: ((y + x) % 2 + y * x % 3) % 2)
    best = None
    for k, f in enumerate(masks):
        Q = [r[:] for r in M]
        for (y, x), b in zip(free, stream):
            Q[y][x] = (b == "1") != (f(y, x) == 0)
        d = c = k                                              # 纠错 M = 00
        for _ in range(10):
            c = (c << 1) ^ (0x537 if c >> 9 & 1 else 0)
        w = ((d << 10) | c) ^ 0x5412
        for i in range(15):
            for y, x in (fmt[i], fmt2[i]):
                Q[y][x] = bool(w >> (14 - i) & 1)
        L = ["".join("1" if c else "0" for c in r) for r in Q] + ["".join("1" if r[x] else "0" for r in Q) for x in range(n)]
        p = sum(len(m) - 2 for s in L for m in re.findall(r"0{5,}|1{5,}", s)) + 40 * sum(len(re.findall("(?=10111010000|00001011101)", s)) for s in L)
        p += 3 * sum(Q[y][x] == Q[y][x + 1] == Q[y + 1][x] == Q[y + 1][x + 1] for y in range(n - 1) for x in range(n - 1))
        p += 10 * int(abs(sum(map(sum, Q)) * 20 / n / n - 10))
        if best is None or p < best[0]:
            best = (p, Q)
    return best[1]


def uri(user, key):
    u = f"otpauth://totp/NOC%20Monitoring:{urllib.parse.quote(user)}?secret={key}"
    long = u + "&issuer=NOC%20Monitoring"
    return long if len(long) <= 106 else u


def svg(text):
    Q = qr(text)
    n = len(Q) + 8
    d = "".join(f"M{x + 4} {y + 4}h1v1h-1z" for y, r in enumerate(Q) for x, c in enumerate(r) if c)
    return f'<svg viewBox="0 0 {n} {n}" width="220" height="220" role="img" aria-label="QR code" shape-rendering="crispEdges"><rect width="{n}" height="{n}" fill="#fff"/><path d="{d}" fill="#000"/></svg>'


# =========================================================================== 设置页
def get(cfg, sess, q, flash, nonce, start=None):
    e, u = ui.esc, sess["user"]
    top = ui.SET_CSS + ui.settings_tabs(PATH) + ui._msgs(flash)
    csrf = f'<input type="hidden" name="csrf" value="{e(sess["csrf"])}">'
    pw = '<div class="row"><label class="t" for="pw">Your password</label><input type="password" id="pw" name="password" autocomplete="current-password" required></div>'
    num = '<div class="row"><label class="t" for="c">6-digit code</label><input type="text" id="c" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></div>'
    if not admin(cfg, u):
        body = "<p>Only administrator accounts use a phone code. This account signs in with the password.</p>"
    else:
        try:
            r = read(cfg.core).get(u) or {}
            if start:
                k = start
                body = (f'<p>Scan this with Microsoft Authenticator, Google Authenticator or a similar app.</p>{svg(uri(u, k))}<p>Cannot scan? Enter this key: <span class="mono">{" ".join(k[i:i + 4] for i in range(0, len(k), 4))}</span></p>'
                        f'<form method="post" action="{PATH}">{csrf}{num}<div class="row"><button name="do" value="confirm">Confirm</button> <a class="btn2" href="{PATH}">Cancel</a></div></form>'
                        '<p class="hint">Not on yet. It is on after the first correct code. The key is not shown again.</p>')
            elif r.get("on"):
                body = (f'{ui.pill("On", "ok")}<p>Each sign-in asks for the password and a code from your phone. On since {e(ui.when(r["on"]))}.</p>'
                        f'<form method="post" action="{PATH}">{csrf}{pw}{num}<div class="row"><button class="danger" name="do" value="off">Turn off</button></div></form>')
            else:
                body = (f'{ui.pill("Off", "na")}<p>Add a 6-digit code from your phone to each sign-in. A stolen password is then not enough.</p>'
                        f'<form method="post" action="{PATH}">{csrf}{pw}<div class="row"><button name="do" value="start">Set up</button></div></form>')
            body += f'<p class="hint">Phone lost: run <span style="white-space:nowrap">blmon-user code-reset {e(u)}</span> on the monitoring server. NOC and view-only accounts and the big screen do not use a code.</p>'
        except Broken as x:
            body = f'<div class="msg err">{e(x)}. On the server run: blmon-user code-reset {e(u)}</div>'
    return ui.page("Sign-in · NOC Monitoring", f'{top}<div class="card"><h3>Phone code at sign-in</h3><div class="in">{body}</div></div>', u, sess["csrf"], "/settings", nonce)


def _limit(u, now):
    L = MISS[u] = [t for t in MISS.get(u, []) if now - t < 900]
    if len(L) >= 5:
        raise ui.SettingsError("Too many failed attempts. Try again in 15 minutes")


def post(cfg, sess, f, nonce, ip):
    u, do, now = sess["user"], f.get("do"), time.time()
    if not admin(cfg, u):
        raise ui.SettingsError("Only an administrator can do this. Nothing was changed")
    _limit(u, now)
    if do in ("start", "off") and not ui.verify_password(f.get("password") or "", cfg.users.get(u) or ui._DUMMY_HASH):
        MISS[u].append(now)
        raise ui.SettingsError("Wrong password. Nothing was changed")
    try:
        if do == "start":
            with change(cfg.core) as d:
                if (d.get(u) or {}).get("on"):
                    raise ui.SettingsError("The phone code is on already")
                k = base64.b32encode(secrets.token_bytes(20)).decode()
                d[u] = {"key": k, "t": round(now)}
            return get(cfg, sess, {}, [], nonce, start=k)
        if do == "confirm":
            with change(cfg.core) as d:
                r = d.get(u) or {}
                if r.get("on") or not r.get("key") or now - r.get("t", 0) > 900:
                    raise ui.SettingsError("The setup has expired. Start again")
                n = find(r["key"], f.get("code"), now)
                if n is not None:
                    r.update(on=round(now), last=n)
                else:
                    far, k = find(r["key"], f.get("code"), now, 20), r["key"]
            if n is None:
                MISS[u].append(now)
                say = "The clock of the phone and this server are different. Check the time on both, then enter a new code" if far is not None else "Wrong code. Enter the one that is on the phone now"
                return get(cfg, sess, {}, [("err", say + ". Not switched on")], nonce, start=k)
            sess["code"] = True
            ui.log.info("webui: phone code switched on user=%s ip=%s", u, ip)
            sess["flash"].append(("ok", "Phone code is on. Your other sessions were signed out"))
            return None
        if do == "off":
            ok, why = check(cfg.core, u, f.get("code"), now)
            if not ok:
                MISS[u].append(now)
                raise ui.SettingsError(why.rstrip(".") + ". Nothing was changed")
            with change(cfg.core) as d:
                d.pop(u, None)
            ui.log.info("webui: phone code switched off user=%s ip=%s", u, ip)
            sess["flash"].append(("ok", "Phone code is off"))
    except Broken as x:
        raise ui.SettingsError(f"{x}. On the server run: blmon-user code-reset {u}") from None
    return None


def reset(cfg_or_dir, user):
    """服务器上的指令用：拿掉一个账号的数字。文件坏了就整个移开。→ 做了什么"""
    class C:
        state_file = cfg_or_dir if isinstance(cfg_or_dir, str) else cfg_or_dir.state_file
    try:
        with change(C) as d:
            hit = [k for k in d if k.lower() == user.lower()]
            for k in hit:
                d.pop(k)
        return "done" if hit else "none"
    except Broken:
        os.replace(path(C), path(C) + ".bad")
        return "all"
