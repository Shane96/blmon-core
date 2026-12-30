"""旧 case 和自己写下来的经验（v4.9.6）。只做参考：不决定、不降低、不关掉任何警报。

三个来源，画面上分开标：
  1. cases.json      从旧 ServiceNow case 整理出来的（安装时放在 /etc/blmon/，没有客户资料，只给管理员看）
  2. CODES           Gmail / Microsoft 拒收时的代号：公开的规定
  3. own-cases.json  管理员自己加的，会越来越多；每条都有谁写、几时写，可以拿掉

找到以后一定跟今天量到的比：一样的讲一样，不一样的讲不一样。今天的证据不支持的，不会叫人照旧方法做。
"""
import fcntl
import json
import math
import os
import re
import secrets
import threading
import time

import blmon
import blreport

ui = None
LOCK = threading.Lock()
KEEP = 500
_CACHE = {}
# 一样的意思，不同的说法。右边是 case 里会出现的英文
SAME = (("收不到", "not receive missing arrive"), ("没收到", "not receive missing arrive"), ("没有收到", "not receive missing arrive"), ("收不到信", "not receive missing arrive mail"), ("收信", "receive mail inbound"),
        ("寄不出", "cannot send outbound"), ("发不出", "cannot send outbound"), ("寄信", "send mail"), ("发信", "send mail"), ("寄去", "sent recipient"), ("登不进", "log login password"), ("登录不到", "log login password"),
        ("进不去", "log login password"), ("登录", "login log"), ("密码", "password"), ("验证码", "otp one-time code"), ("两步", "2fa two-step"), ("慢", "late delay slow"), ("迟", "late delay"), ("延迟", "late delay"),
        ("退信", "bounce rejected 550"), ("没有寄过", "never sent"), ("没寄过", "never sent"), ("被退", "bounce rejected 550"), ("拒收", "rejected 550"), ("垃圾", "spam quarantine"), ("附件", "attachment zip"), ("隔离", "quarantine"), ("证书", "certificate tls"), ("过期", "expired"),
        ("黑名单", "blacklist listed"), ("被封", "blocked"), ("封锁", "blocked"), ("挡", "blocked"), ("国外", "abroad country"), ("外国", "abroad country"), ("海外", "abroad country"), ("国家", "country"), ("钓鱼", "phishing"),
        ("被盗", "stolen compromised"), ("被黑", "hacked compromised"), ("冒充", "spoof forge"), ("假冒", "spoof forge"), ("伪造", "spoof forge"), ("转发", "forward"), ("容量", "quota full"), ("满了", "quota full"), ("硬盘", "disk"),
        ("空间", "disk quota"), ("内存", "memory"), ("备份", "backup"), ("网站", "website site"), ("网页", "website webmail"), ("域名", "domain"), ("解析", "resolve dns"), ("名称服务器", "nameserver"), ("攻击", "ddos attack"),
        ("时钟", "clock"), ("时间跳", "clock jumped"), ("灰名单", "greylist greylisted"), ("手机", "phone"), ("新开", "new"), ("新账号", "new account mailbox"), ("新邮箱", "new mailbox"), ("别名", "alias"), ("自动回复", "auto-reply autoresponder"),
        ("撤回", "recall taken back"), ("重复", "duplicates"), ("空白", "blank subject"), ("很多客户", "many customers"), ("一个客户", "one customer"), ("整个办公室", "office every user"), ("全公司", "office every user"), ("升级", "upgrade"),
        ("反向", "reverse ptr"), ("签名", "rrsig dnssec signatures"), ("发票", "invoice payment"), ("打印机", "printer script"), ("表单", "form"), ("延误", "late delay"), ("扫描", "printer script"))
STOP = set("a an and are as at be been but by can cannot could did do does for from had has have how i in is it its me my not of on or our pls please that the then there this to us was we were what when where which who why will with you your "
           "before case cases seen old fix fixed solve solved happened problem issue customer customers mail email user users server servers one says".split())
AREAS = {"mail-in": "mail", "mail-out": "mail", "mail-access": "mail", "mail-server": "mail", "dns": "dns", "certificate": "cert", "reputation": "ip"}
AREA_NAME = {"mail-in": "Incoming mail", "mail-out": "Outgoing mail", "mail-access": "Mail program", "mail-server": "Mail server", "dns": "DNS", "certificate": "Certificate", "reputation": "Blacklist", "login": "Login",
             "security": "Security", "web": "Website", "server": "Server", "backup": "Backup", "monitoring": "Monitoring", "refused": "Mail refused", "own": "Added by us"}

# 对方退信写的代号 → (谁, 意思, 在监控的哪里看得到, 要做什么)
_G = "Gmail"
CODES = {
    "4.7.23|5.7.25|4.7.25": (_G, "The sending IP has no PTR record, or the PTR and the A record do not match.", "Blacklist and PTR of the sending server", "Correct the PTR and the A record of the sending IP, both must point to each other.", "ptr"),
    "4.7.27|5.7.27": (_G, "SPF did not pass for the sender domain.", "SPF of the domain", "Add the sending server to the SPF record of the domain. Only one SPF record is allowed.", "SPF"),
    "4.7.29|5.7.29": (_G, "The message was not sent over TLS.", "", "Switch on TLS for outgoing mail on the sending server.", ""),
    "4.7.30|5.7.30": (_G, "DKIM did not pass.", "DKIM of the domain", "Check that the sending server signs, and that the public key is in DNS.", "DKIM"),
    "4.7.31|5.7.31": (_G, "The sender domain has no DMARC record or policy.", "DMARC of the domain", "Add a DMARC record, start with p=none.", "DMARC"),
    "4.7.32|5.7.32": (_G, "The From address does not match the domain in SPF or DKIM.", "DMARC of the domain", "Sign DKIM with the same domain as the From address, or send with the same domain in the envelope.", "DMARC"),
    "5.7.515": ("Microsoft (Outlook, Hotmail)", "The sender domain does not pass SPF, DKIM and DMARC. Asked from domains that send a lot of mail.", "SPF, DKIM and DMARC of the domain", "All three must pass, and DMARC must match the From address.", "DMARC"),
}


# =========================================================================== 读
def files(cfg):
    return os.path.join(os.path.dirname(os.path.abspath(cfg._ini_path)), "cases.json"), blmon._side_path(cfg, "own-cases.json")


def _load(p, key):
    """文件没有变就用上次读的；坏了当作没有，页面照常"""
    try:
        st = os.stat(p)
        mark = (st.st_mtime_ns, st.st_size)
        if _CACHE.get(p, (0,))[0] != mark:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            L = d.get(key) if isinstance(d, dict) else None
            good = [e for e in L or [] if isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ("id", "symptom", "cause"))]
            _CACHE[p] = (mark, good)
        return _CACHE[p][1]
    except (OSError, ValueError):
        return []


def own(cfg):
    return _load(files(cfg)[1], "entries")


def all_(cfg):
    """→ 每条一样的格式：from = old（旧 case）/ own（自己加的）/ rule（对方的规定）"""
    out = [dict(e, **{"from": "old"}) for e in _load(files(cfg)[0], "entries")] + [dict(e, **{"from": "own"}) for e in own(cfg)]
    for k, (who, mean, see, do, chk) in CODES.items():
        out.append({"id": "code-" + k.split("|")[0], "area": "refused", "symptom": f"{who} refuses mail with {' or '.join(k.split('|'))}.", "cause": mean, "fix": do, "verify": see, "match": k.split("|"), "check": chk, "from": "rule"})
    return out


def words(s):
    return [w for w in re.findall(r"[a-z0-9][a-z0-9.\-]*[a-z0-9]|[a-z0-9]", str(s or "").lower()) if w not in STOP and len(w) > 1]


def stem(w):
    return re.sub(r"(?:ing|ed|es|s|ly)$", "", w) if len(w) > 4 and w.isalpha() else w


def expand(q):
    q, out = str(q or "").lower(), []
    for zh, en in SAME:
        if zh in q:
            out += en.split()
    return q + " " + " ".join(dict.fromkeys(out))


def find(cfg, q, top=4):
    """一句话 → [(分数, case)]，像的在前；不像的不给"""
    text = expand(q)
    ask = {stem(w) for w in words(text)}
    L = all_(cfg)
    if not ask or not L:
        return []
    F = []
    for c in L:
        f = {}
        for k, n in (("lesson", .5), ("evidence", .5), ("fix", .5), ("cause", 1), ("symptom", 2), ("match", 3)):
            for w in words(" ".join(c[k]) if isinstance(c.get(k), list) else c.get(k)):
                f[stem(w)] = max(f.get(stem(w), 0), n)
        F.append(f)
    n = len(L)
    idf = {w: math.log((n + 1) / (1 + sum(w in f for f in F))) for w in ask}
    out = []
    for c, f in zip(L, F):
        s = sum(f.get(w, 0) * idf[w] for w in ask)
        hit = sum(w in f for w in ask)
        for m in c.get("match") or []:                       # 整个词组对上，尤其是错误代号
            if re.search(r"(?<![a-z0-9.])" + re.escape(str(m).lower()) + r"(?![a-z0-9]|\.\d)", text):
                s += 9 if re.search(r"\d\.\d|0x", m) else 4 if " " in m else 2
        if s >= 6 and (hit >= 2 or s >= 9):
            out.append((s, c))
    out.sort(key=lambda x: (-x[0], x[1]["from"] != "own"))
    return [x for x in out if x[0] >= .5 * out[0][0]][:top] if out else []


def today(c, items, area_of):
    """跟今天量到的比 → {fit: yes / no / open, say}。yes 只在今天开着的问题里真的看到同样的字才给"""
    a = AREAS.get(c.get("area", ""))
    if c["from"] == "rule":
        k = c.get("check")
        hit = [i for i in items if k and (i["cat"].upper() == k.upper())]
        return {"fit": "yes" if hit else "open", "say": (f"Open now: {hit[0]['text']}" if hit else f"Check {c['verify']} on this system." if c["verify"] else "Cannot be seen from here. Check on the sending server."), "it": hit[0] if hit else None}
    near = [i for i in items if a and area_of(i) == a] + [i for i in items if a and area_of(i) != a and a == "mail" and area_of(i) == "cert"]
    keys = [str(m).lower() for m in c.get("match") or [] if len(str(m)) > 3] or [w for w in words(c["symptom"]) if len(w) > 5]
    hit = [i for i in near if any(re.search(r"(?<![a-z0-9])" + re.escape(k), i["text"].lower()) for k in keys)]
    if hit:
        return {"fit": "yes", "say": f"Same today: {hit[0].get('name') or hit[0]['who']}: {hit[0]['text']}", "it": hit[0]}
    if near:
        return {"fit": "no", "say": f"Different today: open now is {near[0].get('name') or near[0]['who']}: {near[0]['text']}", "it": near[0]}
    if a == "dns" or a == "ip" or c.get("area") == "certificate":
        return {"fit": "no", "say": "Different today: no such problem is open on what we check.", "it": None}
    return {"fit": "open", "say": "This system cannot see this one. Check on the server first.", "it": None}


# =========================================================================== 自己加
def _write(cfg, fn):
    p = files(cfg)[1]
    with LOCK, open(os.open(p + ".lock", os.O_WRONLY | os.O_CREAT, 0o600), "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            with open(p, encoding="utf-8") as f:
                L = json.load(f)["entries"]
        except FileNotFoundError:
            L = []
        except (ValueError, KeyError, TypeError):
            os.replace(p, p + ".bad")                         # 坏了的留着，不覆盖
            L = []
        L = fn(L)
        with open(os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            json.dump({"entries": L}, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(p + ".tmp", p)


def add(cfg, by, f, secret):
    v = {k: re.sub(r"\s+", " ", str(f.get(k) or "")).strip()[:600] for k in ("symptom", "cause", "fix", "ref")}
    if len(v["symptom"]) < 8 or len(v["cause"]) < 4:
        raise ValueError("Not saved: fill in what was seen and the cause")
    bad = next((m for x in v.values() for m in [secret.search(x)] if m), None)
    if bad:
        raise ValueError(f'Not saved: it looks like there is a password after "{bad.group(1)}". Take it out first')
    e = {"id": "own-" + secrets.token_hex(5), "area": "own", "symptom": v["symptom"], "cause": v["cause"], "fix": v["fix"], "refs": [v["ref"]] if v["ref"] else [], "by": by, "t": round(time.time())}

    def put(L):
        if len(L) >= KEEP:
            raise ValueError(f"{KEEP} notes are saved already. Remove an old one first")
        if any(x.get("symptom") == e["symptom"] and x.get("cause") == e["cause"] for x in L):
            raise ValueError("This one is saved already")
        return L + [e]
    _write(cfg, put)
    return e["id"]


def remove(cfg, id_):
    _write(cfg, lambda L: [x for x in L if x.get("id") != id_])


# =========================================================================== 画面（放在 Ask 页里）
def cards(v, L, items, area_of, sess, path, can):
    e, out = ui.esc, []
    for _, c in L:
        t = today(c, items, area_of)
        src = {"old": "Old case", "own": "Our own note", "rule": "Published rule"}[c["from"]]
        weak = "no" == t["fit"]
        cause = "Cause was not recorded" if c["cause"].startswith("cause not recorded") else c["cause"]
        pill = ui.pill(*{"yes": ("Same signs today", "warn"), "no": ("Does not fit today", "na"), "open": ("Not checked today", "na")}[t["fit"]])
        link = f' <a href="{e(blreport.fix_of(t["it"]))}">Open</a>' if t["it"] and blreport.fix_of(t["it"]) else ""
        L2 = [("Cause", cause), ("How it was proven", c.get("evidence")), ("Learned", c.get("lesson"))]
        body = "".join(f"<tr><td>{k}</td><td class=\"wrap\">{e(x)}</td></tr>" for k, x in L2 if x)
        fix = c.get("fix") or "Not recorded"
        if c["from"] == "rule":
            body += f'<tr><td>What to do</td><td class="wrap">{e(fix)}</td></tr>'
        elif weak:
            body += f'<tr><td>What was done then</td><td class="wrap"><details><summary>Show. Today\'s checks do not support it</summary>{e(fix)}</details></td></tr>'
        else:
            body += f'<tr><td>What was done then</td><td class="wrap">{e(fix)}' + (f'<br><span class="muted">Checked by: {e(c["verify"])}</span>' if c.get("verify") else "") + "</td></tr>"
        refs = ", ".join(c.get("refs") or [])
        tail = [refs, f"sure: {c['sure']}" if c.get("sure") else "", "from the close note only, weaker" if "only" in str(c.get("basis")) else "", f"added by {c['by']}, {time.strftime('%d %b %Y', time.localtime(c['t']))}" if c.get("by") else ""]
        rm = (f'<form method="post" action="{path}" style="margin:8px 0 0"><input type="hidden" name="csrf" value="{e(sess["csrf"])}"><input type="hidden" name="id" value="{e(c["id"])}"><button class="sec" name="do" value="case-remove">Remove this note</button></form>'
              if c["from"] == "own" and can else "")
        out.append(f'<div class="card"><h3>{e(src)}<span>{e(AREA_NAME.get(c.get("area"), ""))}</span></h3><div class="in">{pill}<p style="margin:8px 0"><b>{e(c["symptom"])}</b></p><p>{e(t["say"])}{link}</p>'
                   f'<table class="cs">{body}</table><p class="hint" style="overflow-wrap:anywhere">{e(". ".join(x for x in tail if x))}</p>{rm}</div></div>')
    return '<style>.cs td{vertical-align:top;padding:7px 10px 7px 0}.cs td:first-child{color:var(--mut);width:118px;white-space:normal}@media(max-width:640px){.cs td{display:block;width:auto!important;border:0;padding:2px 0}.cs tr{display:block;padding:6px 0;border-bottom:1px solid var(--line)}}</style>' + "".join(out) if out else ""


def form(sess, path, q=""):
    e = ui.esc
    box = lambda k, t, n, req="", val="": f'<div class="row"><label class="t" for="k{k}">{t}</label><textarea id="k{k}" name="{k}" rows="{n}" maxlength="600" {req}>{e(val)}</textarea></div>'          # noqa: E731
    return (f'<details class="card" style="margin-top:14px"><summary style="padding:12px 18px">Add what you found, so it is here next time</summary><div class="in"><form method="post" action="{path}"><input type="hidden" name="csrf" value="{e(sess["csrf"])}"><input type="hidden" name="q" value="{e(q)}">'
            + box("symptom", "What was seen", 2, "required") + box("cause", "Real cause", 2, "required") + box("fix", "What fixed it", 2) + '<div class="row"><label class="t" for="kref">Ticket number</label><input type="text" id="kref" name="ref" maxlength="60"></div>'
            '<p class="hint">No passwords and no customer names. Used as a reference only, it never changes an alert.</p><button name="do" value="case-add">Save</button></form></div></details>')
