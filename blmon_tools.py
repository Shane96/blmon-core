#!/usr/bin/env python3
"""
blmon_tools.py - 只在服务器上用的维护命令（v4.3）。由 /usr/local/bin/blmon-setpass 和 blmon-backup 调用。

  blmon-setpass                    换 SMTP 应用密码：不回显，先登录一次，成功才写 blmon.ini
  blmon-setpass imap | zabbix      往返测试邮箱的密码 / Zabbix API token：存成单独的 600 文件
  blmon-user list | add 名字 [view] | remove 名字     网页账号；view = 只能看
  blmon-user host 域名                               让网页接受这个域名
  blmon-user code-reset 名字                         手机不见了：拿掉这个账号的手机验证码
  blmon-backup                     马上备份（平时每天自动跑）
  blmon-backup --list              看有哪些备份
  blmon-backup --restore latest    还原（或写 --list 里的文件名）；还原前先把现在的也备份一份

输出都是关键字，不含密码、IP、域名。
"""
import configparser
import contextlib
import getpass
import json
import os
import re
import shutil
import smtplib
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

INI = os.environ.get("BLMON_INI", "/etc/blmon/blmon.ini")
VAR = os.environ.get("BLMON_VAR", "/var/lib/blmon")
DEST = os.environ.get("BLMON_BACKUP_DIR", "/var/backups/blmon")
KEEP_DAYS, KEEP_MIN = 14, 3
SERVICES = ("blmon-daemon.service", "blmon.timer", "blmon-watchdog.timer", "blmon-uptime.timer", "blmon-uptime-test.path", "blmon-webui.service")


# =========================================================================== 改 ini（只动指定的键，注释和顺序不变）
def set_keys(path, sec, new, backup=True):
    """new = {键: 值}。先写临时文件再替换；保留权限和属主"""
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    nl = "\r" if "\r\n" in text else ""
    L = text.split("\n")
    a = next((i for i, x in enumerate(L) if x.strip().lower() == f"[{sec}]".lower()), None)
    if a is None:
        while L and not L[-1].strip():
            L.pop()
        L += [nl, f"[{sec}]{nl}", nl]
        a = len(L) - 2
    for k, v in new.items():
        b = next((i for i in range(a + 1, len(L)) if L[i].startswith("[")), len(L))
        hit = [i for i in range(a + 1, b) if re.match(rf"{re.escape(k)}\s*(=|:|$)", L[i], re.I)]
        if hit:
            i = hit[0]
            n = i + 1
            while n < b and L[n][:1] in (" ", "\t") and L[n].strip():        # 续行一起换掉
                n += 1
            L[i:n] = [f"{k} = {v}{nl}"]
        else:
            L.insert(a + 1, f"{k} = {v}{nl}")
    if backup:
        old = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(path, old)
        os.chmod(old, 0o600)
    st = os.stat(path)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write("\n".join(L))
        f.flush()
        os.fsync(f.fileno())
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o640)
    os.replace(tmp, path)


def read_ini():
    cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
    cp.optionxform = str
    cp.read(INI, encoding="utf-8")
    return cp


def ask_secret(prompt):
    pw = getpass.getpass(prompt)
    if not pw:
        sys.exit("NOTHING-CHANGED empty input")
    if pw != pw.strip() or re.search(r"\s[#;]|[\r\n\x00]", pw):
        sys.exit("NOTHING-CHANGED this password starts or ends with a space, or has a space before # or ; . An ini file cannot hold that, use another one")
    return pw


# =========================================================================== 换密码
def setpass(what):
    if what in ("imap", "zabbix"):
        sec, key, name = {"imap": ("mailflow", "imap_password_file", "Test mailbox password"), "zabbix": ("zabbix", "api_token_file", "Zabbix API token")}[what]
        pw = ask_secret(f"{name} (hidden): ")
        p = os.path.join(os.path.dirname(INI), f"{what}.secret")
        st = os.stat(INI)
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(pw + "\n")
        os.chown(p + ".tmp", st.st_uid, st.st_gid)
        os.replace(p + ".tmp", p)
        set_keys(INI, sec, {key: p})
        print("SAVED")
        return 0
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import blmon
    cp = read_ini()
    if not cp.has_section("notify.email"):
        sys.exit("NOTHING-CHANGED [notify.email] is missing")
    sec = dict(cp["notify.email"])
    if not sec.get("username"):
        sys.exit("NOTHING-CHANGED no username is set; run: install.sh mail")
    print("Use the application password from SmarterMail. The mailbox password gives error 535, and a Temporary Password stops working after 24 hours.")
    pw = ask_secret("SMTP application password (hidden): ")
    try:
        blmon.smtp_open(dict(sec, password=pw), stages=True).close()
    except blmon.MailPathError as e:
        c = e.__cause__
        code = f" code={c.smtp_code}" if isinstance(c, smtplib.SMTPResponseException) else ""
        sys.exit(f"MAIL-ERROR stage={e} reason={type(c).__name__}{code}. NOTHING-CHANGED")
    set_keys(INI, "notify.email", {"password": pw})
    print("SAVED login works; no restart needed")
    return 0


# =========================================================================== 网页账号
def webuser(a):
    """list / add 名字 [noc|view] / role 名字 admin|view|noc / remove 名字。马上生效，被删的人当场退出。
    noc = 只有简单版监控页；view = 看得到全部但不能改。noc 账号同时写进 read_only：退回旧版时也只是只读，不会变成管理员"""
    cp = read_ini()
    if a[:1] == ["host"]:
        return webhost(cp, a[1:])
    if a[:1] == ["code-reset"] and len(a) == 2:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import bltotp
        r = bltotp.reset(os.path.join(VAR, "state.json"), a[1])
        if r == "none":
            sys.exit("NOTHING-CHANGED no phone code is set for this name")
        print("CODE-RESET sign in with the password only, then set it up again" + (". The file was damaged, so the codes of all accounts were removed" if r == "all" else ""))
        return 0
    users = list(cp["webui.users"]) if cp.has_section("webui.users") else []
    w = cp["webui"] if cp.has_section("webui") else {}
    noc = [u for u in re.split(r"[,\s]+", w.get("noc_users") or "") if u in users]
    view = [u for u in re.split(r"[,\s]+", w.get("read_only") or "") if u in users and u not in noc]
    seen = signed_in()
    if a[:1] == ["list"] and len(a) == 1:
        for u in users:
            print(u, "NOC, simple page only" if u in noc else "view-only" if u in view else "administrator", "" if u in seen else "(has not signed in yet)")
        return 0
    if len(a) < 2 or a[0] not in ("add", "remove", "role") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._\-]{1,31}", a[1]) or a[2:] not in ([["admin"], ["view"], ["noc"]] if a[0] == "role" else [[], ["view"], ["noc"]] if a[0] == "add" else [[]]) or a[1].lower() in ("users", "webui"):
        print("usage: blmon-user list   or   blmon-user add NAME [noc|view]   or   blmon-user role NAME admin|view|noc   or   blmon-user remove NAME   or   blmon-user host NAME   or   blmon-user code-reset NAME")
        return 2
    u, same = a[1], [x for x in users if x.lower() == a[1].lower()]
    if same and same != [u]:
        sys.exit(f"NOTHING-CHANGED the name exists as {same[0]}")
    if a[0] == "remove":
        if not same:
            sys.exit("NOTHING-CHANGED no such user")
        if not [x for x in users if x != u and x not in view + noc]:
            sys.exit("NOTHING-CHANGED this is the last administrator")
        del_key(INI, "webui.users", u)
        view, noc = [x for x in view if x != u], [x for x in noc if x != u]
    elif a[0] == "role":
        if not same:
            sys.exit("NOTHING-CHANGED no such user")
        others = [x for x in users if x != u and x not in view + noc]
        if a[2] != "admin" and u not in view + noc and not [x for x in others if x in seen]:       # 别把自己锁在外面
            sys.exit("NOTHING-CHANGED first sign in once on the web page with another administrator account" + (f" ({', '.join(others)})" if others else ", create one with: blmon-user add NAME"))
        view, noc = [x for x in view if x != u] + ([u] if a[2] == "view" else []), [x for x in noc if x != u] + ([u] if a[2] == "noc" else [])
    else:
        if a[2:] and not [x for x in users if x != u and x not in view + noc]:
            sys.exit("NOTHING-CHANGED at least one account must be an administrator")
        pw = getpass.getpass("New Web UI password, at least 12 characters (hidden): ")
        if len(pw) < 12 or u.lower() in pw.lower():
            sys.exit("NOTHING-CHANGED too short, or it contains the user name")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("NOTHING-CHANGED the two do not match")
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import webui
        set_keys(INI, "webui.users", {u: webui.hash_password(pw)})
        view, noc = [x for x in view if x != u] + ([u] if a[2:] == ["view"] else []), [x for x in noc if x != u] + ([u] if a[2:] == ["noc"] else [])
    set_keys(INI, "webui", {"read_only": ", ".join(view + noc), "noc_users": ", ".join(noc)}, backup=False)
    print("SAVED works now, no restart needed")
    return 0


def roles_off(path):
    """退回 v4.2.7 的网页之前用：那一版会把 NOC 和只读账号当成管理员。先把它们拿出来放在备份目录，之后 roles_on 放回去"""
    cp = read_ini()
    users = dict(cp["webui.users"]) if cp.has_section("webui.users") else {}
    w = cp["webui"] if cp.has_section("webui") else {}
    R = {k: [u for u in re.split(r"[,\s]+", w.get(k) or "") if u in users] for k in ("read_only", "noc_users")}
    out = {u: users[u] for u in dict.fromkeys(R["read_only"] + R["noc_users"])}
    if not out:
        return 0
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"users": out, **R}, f)
    os.replace(path + ".tmp", path)
    for u in out:
        del_key(INI, "webui.users", u)
    print(f"ACCOUNTS-OFF {len(out)} NOC or view-only account(s), the old web page would give them full access")
    return 0


def roles_on(path):
    """先写权限，再放回账号：中间不会有一刻是管理员"""
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    cp = read_ini()
    have = list(cp["webui.users"]) if cp.has_section("webui.users") else []
    back = {u: h for u, h in d["users"].items() if u not in have}
    if back:
        w = cp["webui"] if cp.has_section("webui") else {}
        set_keys(INI, "webui", {k: ", ".join(dict.fromkeys([u for u in re.split(r"[,\s]+", w.get(k) or "") if u] + [u for u in d[k] if u in back])) for k in ("read_only", "noc_users")}, backup=False)
        set_keys(INI, "webui.users", back, backup=False)
    os.replace(path, path + ".done")
    print(f"ACCOUNTS-BACK {len(back)}")
    return 0


def move_text(text, old, new, ini):
    """旧 IP 换成新 IP，名字、检查项目、注释照旧。新 IP 已经有自己一行的，旧的那行改成注释 → (新内容, 换了几处, 停用几行)"""
    tok = re.compile(rf"(?<![\d.]){re.escape(old)}(?![\d/\-]|\.\d)")
    first = (lambda x: x.split("=", 1)[0].strip()) if ini else (lambda x: (x.split() or [""])[0].removesuffix("/32"))
    L, sec, seen = text.split("\n"), "", set()
    for x in L:
        sec = x.strip().lower() if ini and x.startswith("[") else sec
        seen.add((sec, first(x)))
    sec, out, n, off = "", [], 0, 0
    for x in L:
        sec = x.strip().lower() if ini and x.startswith("[") else sec
        body, hash_, note = (x, "", "") if ini else x.partition("#")
        if x.strip()[:1] in ("#", ";", "!", "") or not tok.search(body) or (ini and first(x) == "retired"):
            out.append(x)
        elif first(x) == old and (sec, new) in seen:
            out.append(f"# {x.strip()}   # moved to {new}")
            off += 1
        else:
            out.append(tok.sub(new, body) + hash_ + note)
            n += 1
    return "\n".join(out), n, off


def moved(pairs):
    """服务器换了 IP：设定里还写着旧的就改掉，先留备份。换过了就什么都不做"""
    import blmon
    conf = os.path.join(os.path.dirname(INI), read_ini().get("general", "targets_file", fallback="") or "targets.conf")       # 写相对路径时，从 blmon.ini 那里算起
    for old, new in pairs:
        did = []
        for path in dict.fromkeys((conf, INI, os.path.join(os.path.dirname(INI), "uptime.ini"))):
            if not os.path.isfile(path):
                continue
            with blmon.targets_lock(path) if path == conf else contextlib.nullcontext():
                with open(path, encoding="utf-8", newline="") as f:
                    was = f.read()
                now_, n, off = move_text(was, old, new, path != conf)
                if n + off:
                    bak = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
                    shutil.copy2(path, bak)
                    os.chmod(bak, 0o600)
                    blmon._write_atomic(path, now_)
                    did.append(f"{os.path.basename(path)} {n + off}")
        print(f"IP-MOVED .{old.rsplit('.', 1)[1]} to .{new.rsplit('.', 1)[1]}: " + (", ".join(did) + " changed, backup kept" if did else "already up to date"))


def own_names():
    """targets.conf 里已经取的名字 {ip: 名字}"""
    conf = os.path.join(os.path.dirname(INI), read_ini().get("general", "targets_file", fallback="") or "targets.conf")
    try:
        with open(conf, encoding="utf-8") as f:
            L = [x.split() for x in f if not x.lstrip().startswith("#")]
    except OSError:
        return {}
    return {x[0]: x[1] for x in L if len(x) > 1 and x[1] != "-" and "|" not in x[1] and "," not in x[1]}


CLOSED = ("ix.dnsbl.manitu.net",)          # 2025 年 1 月起停办，留着只会浪费查询


def drop_lists():
    """已经停办的黑名单从设定里拿掉（先备份）。最后一个不拿，免得清单空了程序不能启动"""
    cp, n = read_ini(), 0
    for sec in ("major", "info_only", "dnsbl_off", "dnsbl"):
        for k in [k for k in (cp[sec] if cp.has_section(sec) else ()) if k.strip().lower() in CLOSED]:
            if sec in ("dnsbl", "major") and len(cp[sec]) < 2:
                continue
            if not n:
                shutil.copy2(INI, f"{INI}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
            del_key(INI, sec, k, "# closed blacklist removed")
            n += 1
    return n


def seed(a):
    """安装时补上还没填的资料（谁顶着谁、产品版本）。已经有的一个字都不改"""
    cp, done = read_ini(), []
    new = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    new.optionxform = str
    new.read(a, encoding="utf-8")
    if new.has_section("moved"):
        try:
            moved(list(new["moved"].items()))
        except Exception as e:  # noqa  换不成要讲出来，其他资料照样补
            print(f"IP-MOVED-FAILED {type(e).__name__}. The old address is still in the settings, change it in the web page under Targets")
        gone, live = [k.strip() for k in new["moved"]], {v.strip() for v in new["moved"].values()}
        new.remove_section("moved")
        cp = read_ini()
        was = [i.strip() for i in cp.get("general", "retired", fallback="").split(",") if i.strip()]
        if set(gone) - set(was) or live & set(was):                # 现在用着的 IP 不能留在旧 IP 清单里；旧 IP 的 PTR 只剩清理，不再当成紧急
            set_keys(INI, "general", {"retired": ", ".join(i for i in dict.fromkeys(was + gone) if i not in live)})
            done.append("old address")
            cp = read_ini()
    try:
        n = drop_lists()
    except Exception as e:  # noqa  拿不掉只是多一个没有回应的黑名单，其他资料照样补
        n = 0
        print(f"CLOSED-LIST-STAYS {type(e).__name__}")
    if n:
        done.append("closed blacklist")
        cp = read_ini()
    names = own_names() if new.has_section("mailnodes") else {}
    for ip in [k for k in (new["mailnodes"] if names else ()) if names.get(k)]:        # 警报信里已经在用的名字，画面上也用同一个
        new["mailnodes"][ip] = " | ".join([names[ip]] + [x.strip() for x in new["mailnodes"][ip].split("|")[1:]])
    for sec in new.sections():
        have = {k.lower(): (v or "").strip() for k, v in cp[sec].items()} if cp.has_section(sec) else {}
        add = {k: v for k, v in new[sec].items() if (have.get(k.lower()) or "").lower() in ("", "yes")}
        if add:
            set_keys(INI, sec, dict(reversed(list(add.items()))), backup=not done)
            done.append(f"{sec} {len(add)}")
    print("SEED-OK " + (", ".join(done) or "nothing to add"))
    return 0


def signed_in():
    """在网页成功登录过的账号（webui 每次登录时记下）"""
    try:
        with open(os.environ.get("BLMON_SIGNIN", "/var/lib/blmon/webui-signin.json"), encoding="utf-8") as f:
            return set(json.load(f))
    except (OSError, ValueError, TypeError):
        return set()


def webhost(cp, a):
    """把一个域名加进 [webui] allowed_hosts；原来的保留。网页自己会重新读，不用重启"""
    name = re.sub(r"^https?://", "", (a[0] if len(a) == 1 else "").strip().lower()).split("/")[0].split(":")[0].rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+", name):
        print("usage: blmon-user host noc.example.com")
        return 2
    old = ((cp["webui"].get("allowed_hosts") if cp.has_section("webui") else "") or "").replace(",", " ").split()
    if name in [x.lower() for x in old]:
        print("ALREADY-ALLOWED nothing changed")
        return 0
    set_keys(INI, "webui", {"allowed_hosts": ", ".join(old + [name])})
    print("SAVED works now, no restart needed")
    return 0


def del_key(path, sec, key, note="# removed account"):
    with open(path, encoding="utf-8", newline="") as f:
        L = f.read().split("\n")
    a = next(i for i, x in enumerate(L) if x.strip().lower() == f"[{sec}]".lower())
    b = next((i for i in range(a + 1, len(L)) if L[i].startswith("[")), len(L))
    i = next(i for i in range(a + 1, b) if re.match(rf"{re.escape(key)}\s*(=|:|$)", L[i], re.I))
    L[i] = note + ("\r" if L[i].endswith("\r") else "")
    st = os.stat(path)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write("\n".join(L))
    os.chown(path + ".tmp", st.st_uid, st.st_gid)
    os.chmod(path + ".tmp", st.st_mode & 0o640)
    os.replace(path + ".tmp", path)


# =========================================================================== 备份
def snapshot(tag=""):
    """→ 备份文件路径。SQLite 用在线备份接口，服务不用停；打完包重新读一遍才算数"""
    os.makedirs(DEST, mode=0o700, exist_ok=True)
    os.chmod(DEST, 0o700)
    name = os.path.join(DEST, f"blmon-{time.strftime('%Y%m%d-%H%M%S')}{tag}.tgz")
    etc, tmp = os.path.dirname(INI), tempfile.mkdtemp(prefix=".work-", dir=DEST)
    try:
        dbs = []
        for d, _, files in os.walk(VAR):
            for f in files:
                if f.endswith(".db"):
                    src, dst = os.path.join(d, f), os.path.join(tmp, str(len(dbs)))
                    a, b = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=30), sqlite3.connect(dst)
                    with b:
                        a.backup(b)
                    a.close()
                    b.close()
                    st = os.stat(src)
                    os.chown(dst, st.st_uid, st.st_gid)
                    os.chmod(dst, st.st_mode & 0o777)
                    dbs.append((dst, src))

        def keep(ti):
            n = os.path.basename(ti.name)
            return None if n.endswith((".db", ".db-wal", ".db-shm", ".db-journal", ".lock", ".tmp")) or "/requests" in ti.name or n.startswith("check-") else ti
        fd = os.open(name + ".part", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as t:
            t.add(etc, "etc", filter=keep)
            t.add(VAR, "var", filter=keep)
            for dst, src in dbs:
                t.add(dst, "var/" + os.path.relpath(src, VAR))
        with tarfile.open(name + ".part") as t:                 # 能读完，且关键文件在里面
            names = set()
            for m in t:
                names.add(m.name)
                if m.isfile():
                    f = t.extractfile(m)
                    while f.read(1 << 20):
                        pass
        if "etc/" + os.path.basename(INI) not in names:
            raise OSError("blmon.ini is not in the archive")
        os.replace(name + ".part", name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if os.path.exists(name + ".part"):
            os.remove(name + ".part")
    return name


def archives():
    try:
        return sorted(n for n in os.listdir(DEST) if re.fullmatch(r"blmon-\d{8}-\d{6}(-before-restore)?\.tgz", n))
    except FileNotFoundError:
        return []


def proof(path):
    """备份真的还原得到吗：解到临时目录，设定读得进、状态档读得进、每个数据库完整 → "ok" 或哪里不行。不碰正在用的文件"""
    tmp = tempfile.mkdtemp(prefix=".proof-", dir=DEST)
    try:
        with tarfile.open(path) as t:
            for i, m in enumerate(t):
                n = m.name
                if not m.isfile() or n.startswith("/") or ".." in n.split("/"):
                    continue
                if n == "etc/" + os.path.basename(INI):
                    cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
                    cp.read_string(t.extractfile(m).read().decode("utf-8"))
                    if not cp.sections():
                        return "the settings file in it is empty"
                elif n == "var/state.json":
                    json.loads(t.extractfile(m).read().decode("utf-8"))
                elif n.endswith(".db"):
                    p = os.path.join(tmp, f"{i}.db")
                    with open(p, "wb") as f:
                        shutil.copyfileobj(t.extractfile(m), f)
                    db = sqlite3.connect(p)
                    try:
                        if db.execute("PRAGMA integrity_check(1)").fetchone()[0] != "ok":
                            return f"the database {os.path.basename(n)} in it is damaged"
                    finally:
                        db.close()
                    os.remove(p)
        return "ok"
    except (OSError, ValueError, configparser.Error, sqlite3.Error, tarfile.TarError) as e:
        return f"it cannot be read back ({type(e).__name__})"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def leave(name, text):
    """给监控程序看的小文件：监控可能用普通用户跑，要让它读得到"""
    p, st = os.path.join(VAR, name), os.stat(VAR)
    with open(p + ".tmp", "w", encoding="ascii", errors="replace") as f:
        f.write(text + "\n")
    os.chown(p + ".tmp", st.st_uid, st.st_gid)
    os.replace(p + ".tmp", p)


def backup():
    p = snapshot()
    res = proof(p)
    leave("last_backup", str(int(time.time())))
    leave("last_backup_check", res)
    if res != "ok":                                   # 旧的一份都不删，那里面才有好的
        print("BACKUP-BAD " + res)
        return 1
    L, gone = archives(), 0
    for n in L[:-KEEP_MIN]:
        if time.time() - os.path.getmtime(os.path.join(DEST, n)) > KEEP_DAYS * 86400:
            os.remove(os.path.join(DEST, n))
            gone += 1
    print(f"BACKUP-OK size={os.path.getsize(p) // 1024}KB kept={len(L) - gone} removed={gone}")
    return 0


def ctl(*a):
    return subprocess.run(["systemctl", *a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def restore(which):
    L = archives()
    if which == "latest":
        L = [n for n in L if "before-restore" not in n]
        which = L[-1] if L else ""
    if which not in L or not which:
        sys.exit("NO-SUCH-BACKUP see: blmon-backup --list")
    src = os.path.join(DEST, which)
    new = tempfile.mkdtemp(prefix=".restore-", dir=DEST)
    try:
        with tarfile.open(src) as t:
            for m in t:
                p = os.path.normpath(m.name)
                if not (m.isfile() or m.isdir()) or p.split("/")[0] not in ("etc", "var") or os.path.isabs(p):
                    sys.exit("NOTHING-CHANGED unexpected content in the archive")
            t.extractall(new)               # 名字已逐个检查；root 解包会保留属主和权限
        if not os.path.isfile(os.path.join(new, "etc", os.path.basename(INI))):
            sys.exit("NOTHING-CHANGED blmon.ini is not in the archive")
        was = [s for s in SERVICES if ctl("is-active", "--quiet", s)]
        for s in was:
            ctl("stop", s)
        try:
            snapshot("-before-restore")
            for part, dst in (("etc", os.path.dirname(INI)), ("var", VAR)):
                for d, _, files in os.walk(os.path.join(new, part)):
                    out = os.path.normpath(os.path.join(dst, os.path.relpath(d, os.path.join(new, part))))
                    st = os.stat(d)
                    os.makedirs(out, exist_ok=True)
                    os.chown(out, st.st_uid, st.st_gid)
                    os.chmod(out, st.st_mode & 0o777)
                    for f in files:
                        a, b = os.path.join(d, f), os.path.join(out, f)
                        st = os.stat(a)
                        shutil.copy2(a, b + ".new")
                        os.chown(b + ".new", st.st_uid, st.st_gid)
                        os.replace(b + ".new", b)
                        if f.endswith(".db"):
                            for x in ("-wal", "-shm", "-journal"):
                                if os.path.exists(b + x):
                                    os.remove(b + x)
        finally:
            for s in was:
                ctl("start", s)
    finally:
        shutil.rmtree(new, ignore_errors=True)
    print(f"RESTORE-OK from={which} services_started={len(was)}")
    return 0


def main(a):
    os.umask(0o077)
    if a[:1] == ["setpass"] and (a[1:] or ["smtp"])[0] in ("smtp", "imap", "zabbix"):
        return setpass((a[1:] or ["smtp"])[0])
    if a[:1] == ["webuser"]:
        return webuser(a[1:])
    if a[:1] == ["seed"] and len(a) == 2:           # install.sh 用
        return seed(a[1])
    if a == ["backup"]:
        return backup()
    if a == ["backup", "--list"]:
        for n in archives():
            print(n, f"{os.path.getsize(os.path.join(DEST, n)) // 1024}KB")
        return 0
    if a[:2] == ["backup", "--restore"] and len(a) == 3:
        return restore(a[2])
    if a[:1] in (["roles-off"], ["roles-on"]) and len(a) == 2:       # install.sh 用
        return (roles_off if a[0] == "roles-off" else roles_on)(a[1])
    if a[:1] == ["setkey"] and len(a) == 4:          # install.sh 用：setkey 段 键 值
        set_keys(INI, a[1], {a[2]: a[3]}, backup=False)
        return 0
    print("usage: blmon-setpass [smtp|imap|zabbix]   or   blmon-user list|add|remove   or   blmon-backup [--list | --restore latest|NAME]")
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nNOTHING-CHANGED cancelled")
