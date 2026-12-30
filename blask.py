"""Ask 页（v4.9.6）：在网页上问，在网页上改。只给管理员。

分成三段，互不相干：
  1. understand()        把一句话（中文或英文）变成一个固定格式的“意思”。以后要换别的理解方法，只换这一段
  2. answer()            问题：只用监控自己量到的数据回答，没有就说没有
  3. offer() / post()    改动：只能做这里列出的几种。先给人看会改什么，按了 Confirm 才改；有备份，可以 Undo

不连外部，不用 AI 模型。听不懂就说听不懂，不猜。人教过一次的说法记在 ask-memory.json，下次就认得。
"""
import datetime
import fcntl
import ipaddress
import json
import os
import re
import secrets
import threading
import time
import unicodedata
import urllib.parse

import blbrain
import blcase
import blchg
import blmgr
import blmon
import blnoc
import blpages
import blpath
import blreport

ui = None               # webui 会放进来
PATH = "/ask"
MAXQ = 300
LOCK = threading.Lock()

# =========================================================================== 1. 听懂
NUM = {"零": 0, "一": 1, "二": 2, "两": 2, "三": 3, "四": 4, "五": 5, "六": 6, "七": 7, "八": 8, "九": 9}
UNIT = {"seconds": ("秒钟", "秒", "seconds", "second", "secs", "sec"), "minutes": ("分钟", "minutes", "minute", "mins", "min", "分"),
        "hours": ("个小时", "小时", "钟头", "hours", "hour", "hrs", "hr"), "days": ("天", "days", "day"), "weeks": ("个星期", "星期", "周", "weeks", "week"), "months": ("个月", "月", "months", "month"),
        "years": ("年", "years", "year"), "%": ("%", "percent", "巴仙"), "ms": ("毫秒", "ms")}
SECS = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400, "weeks": 7 * 86400, "months": 30 * 86400, "years": 365 * 86400, "ms": .001}
WEEK = {"mon": ("monday", "mon", "星期一", "礼拜一", "周一", "拜一"), "tue": ("tuesday", "tue", "星期二", "礼拜二", "周二", "拜二"), "wed": ("wednesday", "wed", "星期三", "礼拜三", "周三", "拜三"),
        "thu": ("thursday", "thu", "星期四", "礼拜四", "周四", "拜四"), "fri": ("friday", "fri", "星期五", "礼拜五", "周五", "拜五"), "sat": ("saturday", "sat", "星期六", "礼拜六", "周六", "拜六"),
        "sun": ("sunday", "sun", "星期天", "星期日", "礼拜天", "周日", "拜天")}
IP = r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?"
MAIL = r"[a-z0-9._%+\-]+@(?:[a-z0-9\-]+\.)+[a-z]{2,24}"
HOST = r"(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}"

# 动作的说法。中文直接找字，英文要整个字对上
VERB = {
    "off": ("turn off", "switch off", "stop sending", "do not send", "dont send", "don't send", "disable", "stop", "off", "pause", "关掉", "关闭", "关了", "停掉", "停止", "暂停", "停", "不用再", "不要再", "不要寄", "不要发", "不要收", "不收", "不要", "不用", "不看", "取消", "关 "),
    "on": ("turn on", "switch on", "enable", "start", "resume", "on", "打开", "开启", "启用", "恢复", "开始寄", "开 "),
    "add": ("add", "watch", "monitor", "include", "加上", "加入", "增加", "添加", "加", "监控", "盯着"),
    "remove": ("remove", "delete", "drop", "stop monitoring", "stop watching", "拿掉", "删掉", "删除", "移除", "去掉", "不要监控", "不用监控", "不要盯", "删"),
    "rename": ("rename", "call it", "改名", "名字改", "名称改", "叫做", "叫"),
    "set": ("change", "set", "update", "make it", "move", "edit", "改成", "改为", "改到", "改", "设成", "设定", "设", "换成", "调到", "调成", "调整", "调"),
}
QUESTION = ("?", "吗", "嘛", "呢", "什么", "几时", "何时", "多久", "多少", "几个", "为什么", "为何", "怎样", "怎么", "如何", "哪个", "哪些", "哪里", "谁", "有没有", "是不是", "是否", "还有", "看看", "查",
            "what", "when", "why", "how", "which", "who", "where", "is", "are", "was", "were", "did", "does", "do", "any", "show", "list", "status", "check")
# “不要关”“MX-2 别删”：意思是不要动，跟“关掉”刚好相反。只有问“要不要关”“能不能关”的不算
_STOP = r"(?:关(?!心|系|于|注)|停|暂停|删|拿掉|移除|去掉|取消|改|动|turn(?:ing)? off|switch(?:ing)? off|stop|disable|remove|delete|drop|pause|mute|silence|change|touch)"
KEEP = re.compile(r"(?:(?<!要)不要|(?<!用)不用|(?<!可)不可以?|(?<!能)不能|不必|别(?!的|人|处|组)|请勿|切勿|无需|不需要)\s*(?:(?:再|随便|乱|去)?\s*" + _STOP + r"|(?:把|让|给)[^,。;!]{1,30}?" + _STOP + r")"
                  r"|(?<![a-z])(?:do not|don'?t|never|no need to|not to)\s+(?:[a-z]+\s+)?" + _STOP + r"(?![a-z])|留着|保留着|照旧|照样|(?<![a-z])(?:keep|leave)(?![a-z])(?! history)")
CUT = re.compile(r"[,。;!]|(?<![a-z])(?:but|then)(?![a-z])|但是|但|不过|然后")
# 问有没有、是不是、谁做的：再像命令也只是问
TELL = re.compile(r"谁|是不是|有没有(?!办法|可能)|是否(?!可以|能)|被[^,。]{0,8}(?:关|停|删|拿|移)|停了|停机|停电|会怎|^(?:is|are|was|were|did|does|has|who|what|when|why|which)(?![a-z])|(?<![a-z])(?:who|stopped)(?![a-z])")
ONE = {"smtp": ("smtp",), "ptr": ("ptr", "reverse dns"), "dnsbl": ("dnsbl", "blacklist", "blacklists", "黑名单"), "dns": ("dns",), "cert": ("cert", "certificate", "证书"), "handshake": ("handshake",), "tls": ("tls",), "relay": ("relay",)}
MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
MON = r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)(?![a-z])"
WISH = ("帮我", "请", "我要", "我想", "能不能", "可以", "可不可以", "麻烦", "pls", "please", "can you", "could you", "i want", "i need", "help me")
ASK = {                 # 问哪一种
    "expiry": ("过期", "到期", "expire", "expires", "expired", "expiry", "renew", "续费", "证书", "certificate", "cert", "ssl"),
    "listed": ("黑名单", "blacklist", "blacklisted", "listed", "dnsbl", "spamhaus", "信誉", "reputation"),
    "changed": ("改过", "改了什么", "谁改", "谁加", "谁删", "谁关", "谁停", "谁开", "谁拿", "who added", "who removed", "who deleted", "who turned", "who switched", "who stopped", "who disabled", "改动", "changed", "who changed", "change history", "settings history"),
    "watched": ("监控什么", "监控多少", "监控几个", "监控着", "有监控", "有没有监控", "监控了", "monitored", "do we monitor", "are we monitoring", "what do you monitor", "how many targets"),
    "uptime": ("可用率", "uptime", "availability", "sla"),
    "mails": ("发了什么信", "寄了什么", "什么信", "几封", "发过", "寄过", "寄了", "mails sent", "mail did you send", "alerts sent", "which alerts"),
    "score": ("准不准", "准确", "学习", "学到", "learn", "聪明", "误报", "accuracy", "accurate", "false alarm", "false alarms", "learning", "learned", "偷懒"),
    "chg": ("chg", "change request", "变更单"),
    "need": ("需要什么", "缺什么", "要什么资源", "what do you need", "what is missing", "need from me"),
    "case": ("以前", "旧 case", "旧case", "遇过", "遇到过", "经验", "怎么解决", "怎样解决", "怎么处理", "怎样处理", "seen before", "old case", "old cases", "similar", "how to fix", "how to solve", "how did we fix", "last time"),
    "write": ("写", "回复", "草稿", "怎么回", "怎样回", "回客户", "how to answer", "reply", "draft", "write", "work note", "worknote", "note"),
    "why": ("为什么", "为何", "原因", "why", "cause", "reason", "怎么会"),
    "when": ("几时", "何时", "多久", "什么时候", "从什么", "when", "since", "how long"),
    "status": ("怎样", "怎么样", "情况", "状态", "问题", "出事", "坏", "正常", "发生", "有事", "没事", "什么事", "严重", "critical", "打不开", "连不到", "不通", "断了", "收不到", "寄不出", "not working", "cannot open", "ok", "status", "problem", "problems", "wrong", "down", "issue", "issues", "happen", "happened", "open", "up", "fine", "好吗", "还好", "好不好"),
}
AREA = {"mail": ("mail", "email", "e-mail", "emails", "smtp", "邮件", "邮箱", "信件", "mail server", "收信", "寄信"), "dns": ("dns", "name server", "name servers", "nameserver", "dnssec", "解析"),
        "login": ("login page", "login pages", "website", "网站", "登录页", "登入页", "网页", "portal"), "cert": ("证书", "certificate", "cert", "ssl"), "ip": ("黑名单", "blacklist", "ptr", "reverse dns", "信誉"), "domain": ("域名", "domain", "domains", "spf", "dkim", "dmarc")}
KIND_AREA = {"smtp": "mail", "active": "mail", "nodes": "mail", "flow": "mail", "mx": "mail", "accept": "mail", "dns": "dns", "authoritative DNS": "dns", "public DNS": "dns", "dnsdeep": "dns", "wire": "dns",
             "dnssec": "dns", "watch": "dns", "attack": "dns", "region": "dns", "cert": "cert", "sites": "cert", "dnsbl": "ip", "ptr": "ip", "snds": "ip", "mail": "domain", "page": "login", "pages": "login", "login": "login"}
STORED = {"mail": ("smtp:%", "mail%:%", "flow:%"), "dns": ("ns:%", "nsq:%", "pub:%", "dns:%")}          # 这一类的检查结果存成什么名字
CAUSE_AREA = {"ns": "dns", "name": "dns", "mail": "mail", "listed": "ip"}
AREA_NAME = {"mail": "mail", "dns": "DNS", "login": "login pages", "cert": "certificates", "ip": "blacklist and PTR", "domain": "domains"}

# 设置的说法：(页, 字段) → 几种说法，用 | 分开；一种说法里的几个字都要出现（空格 = 而且）
R, A, C, S, U, B = "/settings/reports", "/settings/alerts", "/settings/checks", "/settings/security", "/settings/uptime", "/settings/blacklists"
WORDS = {
    (R, "general|report_hours"): "status report|早晚 报告|早报|晚报|早八晚八|~报告 几点|~报告 时间|~报告 点|noc 报告|noc report|morning report|evening report|report time",
    (R, "general|report_to"): "report to|send report|报告 寄|报告 发给|报告 收件|report recipient|noc report mail",
    (R, "history|weekly_report"): "weekly report|每周报告|每星期 报告|周报|星期一 报告",
    (R, "history|weekly_report_day"): "weekly report day|周报 星期|每周报告 星期|weekly report",
    (R, "history|monthly_report"): "monthly report|每月报告|每个月 报告|月报",
    (R, "history|retention_days"): "keep history|history days|保留 记录|保留 历史|记录 多久|retention",
    (A, "daemon|admin_report"): "daily report|我的报告|管家 报告|每天 报告|五点 报告|5点 报告|给我 报告|report to me|my report|~报告 点",
    (A, "daemon|admin_mail"): "private notes|私人 信|管家 信|管家 email|my mail address|我的 email|我的 邮箱",
    (A, "notify.email|to"): "alert mail to|alerts to|alert to|警报 寄|警报 发给|警报 收件|警报信 给|alert recipient",
    (A, "notify.email|critical_to"): "critical alert to|critical to|critical 寄|critical 给|critical 发|严重 寄|严重 发给|严重 警报 给|严重 收件",
    (A, "daemon|warn_mail"): "warning mail|warnings not urgent|不急 信|不急 寄|不紧急 信|警告 信",
    (A, "daemon|escalate_hours"): "first reminder|第一次 提醒|第一封 提醒|~提醒",
    (A, "daemon|remind_every_hours"): "remind every|reminder every|repeat reminder|reminders|每隔 提醒|一直 提醒|不要 提醒|重复 提醒|提醒 每|再 提醒|reminder|~提醒",
    (A, "daemon|fail_count"): "failed checks|fail count|连续 失败|失败 次|失败 几次",
    (A, "daemon|hold_minutes"): "wait at most|等 确认|确认 最多",
    (A, "daemon|disk_percent"): "disk warn|disk|硬盘|磁盘",
    (A, "daemon|tune"): "adjust automatically|自动 调整|自我 调整|自我优化",
    (A, "daemon|group_seconds"): "collect related|合并 警报|group alerts",
    (C, "daemon|authdns_seconds"): "name server every|name servers every|check dns every|dns 检查 每|dns 每 秒|dns 每 分钟|name server 每",
    (C, "daemon|extdns_seconds"): "public dns every|外面 dns 每|public dns 每",
    (C, "daemon|smtp_seconds"): "mail server port|mail port every|smtp every|mail 检查 每|port 检查 每|smtp 每|mail server 每",
    (C, "daemon|domain_minutes"): "domain record every|域名 检查 每|域名 每",
    (C, "domain_check|expiry_warn_days"): "domain expiry warn|domain expiry|域名 到期 提前|域名 过期 提前|域名 到期 提醒|域名 过期 提醒",
    (C, "domain_check|expiry_critical_days"): "domain expiry critical|域名 到期 严重|域名 过期 严重",
    (C, "cert|warn_days"): "certificate mail|certificate warn|certificate reminder|证书 提前|证书 提醒|证书 通知",
    (C, "cert|critical_days"): "certificate critical|证书 严重",
    (C, "dnssec|warn_days"): "dnssec warn|dnssec days|dnssec 提前|dnssec 提醒|dnssec 通知",
    (C, "dnssec|zones"): "dnssec watch|dnssec add|watch dnssec|dnssec 监控|dnssec 加|dnssec 盯",
    (C, "email|accept_domains"): "mail acceptance|barracuda domain|barracuda 域名|收信 域名",
    (C, "domain_check|dmarc_min_policy"): "dmarc policy|dmarc 至少|dmarc",
    (C, "domain_check|spf_lookup_warn"): "spf lookup|spf warn|spf 警告",
    (C, "mailflow|every_minutes"): "test message every|test mail every|测试信 每",
    (C, "heartbeat|stale_minutes"): "out of date|results old|数据 太旧",
    (S, "security|dns_attack"): "dns attack|attack signs|dns 攻击|被攻击",
    (S, "security|vulnerabilities"): "vulnerabilities|vulnerability|cve|漏洞",
    (S, "security|lookalikes"): "lookalike|look like ours|像我们 域名|假 域名|仿冒",
    (S, "security|old_records"): "unused records|old records|没用 记录|旧 记录",
    (S, "security|page_changes"): "page changes|changed login page|登录页 被改|网页 被改",
    (S, "security|countries_check"): "other countries|从 国家 看|外国 看",
    (S, "security|countries"): "countries list|country|哪些国家|国家",
    (S, "security|outside_check"): "ask from outside|outside check|从外面 问|从外面 看",
    (S, "security|online"): "public it sites|it news|go online|上网|知识库|it 知识|新闻",
    (S, "security|domains"): "domains to protect|protect domain|保护 域名|保护",
    (S, "security|severe_score"): "severity|cvss|漏洞 分数",
    (U, "general|enabled"): "check login pages|login page checks|登录页 检查|登录页 监控",
    (U, "general|interval_minutes"): "login page every|login pages every|login page 每|登录页 每",
    (U, "notify|alerts"): "login page alert|uptime alert|登录页 警报|登录页 通知",
    (U, "notify|to"): "login page alert to|登录页 警报 寄|登录页 警报 给",
    (U, "notify|fail_runs"): "login page down after|登录页 失败 次",
    (U, "general|slow_ms"): "login page slow|登录页 慢",
    (U, "report|target"): "sla target|default target|uptime target|sla 目标|可用率 目标|sla 改",
    (U, "report|report_mail"): "management report mail|manager report|经理 报告|老板 报告",
    (U, "report|report_to"): "management report to|经理 报告 寄|经理 报告 给",
    (U, "report|send_time"): "management report time|经理 报告 几点|经理 报告 点",
    (B, "daemon|dnsbl_minutes"): "blacklist every|黑名单 每|黑名单 检查 每",
}
SERVER_WORK = ("restart", "reboot", "重启", "重开", "block ip", "封掉", "封锁", "a record", "delist", "解封", "开 port", "open port", "firewall", "升级 server", "patch", "修好", "修复", "fix it", "create account", "开户", "mailbox", "清 queue", "clear queue")
ACCOUNT = ("a user", "new user", "another user", "password", "密码", "账号", "帐号", "account", "2fa", "login user", "用户")
PROGRAM = ("新功能", "加个功能", "加一个功能", "new feature", "加一个页面", "新页面", "加个页面", "加按钮", "颜色", "排版", "design")


def norm(s):
    """全角变半角，小写，中文数字变成数字（十五分钟 → 15分钟）"""
    s = unicodedata.normalize("NFKC", str(s or ""))[:MAXQ].lower()
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s).replace("礼拜", "星期").replace("每个星期", "每星期").replace("每个月", "每月").replace("時", "时").replace("小時", "小时")

    def zh(m):
        t = m.group(0)
        if "十" not in t:
            return "".join(str(NUM[c]) for c in t)
        a, _, b = t.partition("十")
        return str((NUM[a] if a else 1) * 10 + (NUM[b] if b else 0))
    keep = r"(?<!星期)(?<!周)(?<!拜)"
    s = re.sub(keep + r"(?:[一二两三四五六七八九]?十[一二三四五六七八九]?|[一二两三四五六七八九]{1,2})(?=\s*(?:点|分钟|分|秒|小时|个小时|钟头|天|次|个月|个星期|星期|周|月|年|巴仙|封|号|日))", zh, s)
    s = re.sub(r"早\s*([一二三四五六七八九十]+)\s*晚\s*([一二三四五六七八九十]+)", lambda m: "早报晚报 " + zh(re.match(".*", m.group(1))) + "点 晚上" + zh(re.match(".*", m.group(2))) + "点", s)
    s = s.replace("半个小时", "30分钟").replace("半小时", "30分钟").replace("half an hour", "30 minutes").replace("half hour", "30 minutes")
    return re.sub(r"\s+", " ", s).strip()


def has(s, w):
    """英文整个字对上，中文找得到就算。→ 对上的长度，0 = 没有"""
    if re.search(r"[a-z0-9]", w):
        return len(w) if re.search(r"(?<![a-z0-9])" + re.escape(w.strip()) + r"(?![a-z0-9])", s) else 0
    return 2 * len(w) if w in s else 0


def best(s, table):
    """→ [(分数, 名字)]，高的在前"""
    out = [(max(has(s, w) for w in ws), k) for k, ws in table.items()]
    return sorted([x for x in out if x[0]], key=lambda x: -x[0])


def flat(s):
    return re.sub(r"[^a-z0-9\u4e00-\u9fff]", "", str(s or "").lower())


def things(v):
    """监控里有的东西：[(名字, 种类, 标识)]，说到其中一个就认得"""
    if hasattr(v, "_things"):
        return v._things
    out = [(n, "ip", t.ip) for t in v.core.targets for n in dict.fromkeys((t.name, t.expect_ptr)) if n and n.lower() != "auto" and n != t.ip]
    out += [(ip["name"], "ip", ip["ip"]) for ip in getattr(blpages.ext(v.cfg), "nodes", ()) if ip.get("name")]
    out += [(n.lower().rstrip("."), "ns", n.lower().rstrip(".")) for z in v.core.authdns_zones.values() for n in z]
    out += [(z, "domain", z) for z in v.core.authdns_zones]
    out += [(d, "domain", d) for d in v.core.domains]
    out += [(s.name, "login", s.key) for s, _ in blpages.login_rows(v)]
    boss = getattr(blpages.ext(v.cfg), "master", None)
    out += [(boss["name"], "master", boss["ip"])] if boss else []
    v._things = list(dict.fromkeys(out))
    return v._things


def entities(v, s):
    """→ (认得的东西, 去掉它们之后剩下的字, 像名字但不认得的)。名字写一半也可以：mx003、dns2、barracuda"""
    got, rest, odd = [], s, []
    for m in re.finditer(MAIL, s):
        got.append({"kind": "mail", "id": m.group(0), "name": m.group(0)})
        rest = rest.replace(m.group(0), " ")
    for m in re.finditer(r"https?://[^\s，。]+", rest):
        got.append({"kind": "url", "id": m.group(0).rstrip(".,)"), "name": m.group(0)})
        rest = rest.replace(m.group(0), " ")
    for m in re.finditer(r"(?<![\d.])" + IP + r"(?![\d.])", rest):
        ip = m.group(0)
        try:
            net, key = blmon.target_key(ip)
        except ValueError:
            continue
        got.append({"kind": "ip", "id": key, "name": v.core.label(key) if key in v.core.by_ip else key, "known": key in v.core.by_ip or key in {x["target"] for x in v.entries}})
        rest = rest.replace(ip, " ")
    for m in re.finditer(r"(?<![a-z0-9.\-])" + HOST + r"(?![a-z0-9\-])", rest):
        h = m.group(0)
        t = next((x for x in things(v) if x[0].lower() == h), None)
        got.append({"kind": t[1] if t else "host", "id": t[2] if t else h, "name": h, "known": bool(t)})
        rest = rest.replace(h, " ")
    # 名字：先看完整的，再看写短了的。短的要至少 4 个字、有数字或是一个完整的词，免得 “mail” 变成某一台 server
    words = [w for w in re.findall(r"[a-z][a-z0-9]*(?:[\-_ ]?\d+)+|[a-z][a-z0-9\-]{3,}", rest)]
    common = {flat(w) for ws in (*ASK.values(), *AREA.values(), *VERB.values(), QUESTION, WISH) for x in ws for w in x.split()} | {
        "server", "servers", "report", "alert", "alerts", "time", "with", "from", "that", "this", "test", "port", "every", "last", "night", "today", "yesterday", "week", "hours", "minutes", "check", "page", "admin", "target",
        "daily", "weekly", "monthly", "remind", "reminder", "disk", "critical", "warning", "warn", "name", "message", "network", "customer", "team", "marketing", "backup", "address", "website", "system"}
    for w in dict.fromkeys(words):
        f = flat(w)
        if len(f) < (3 if re.search(r"\d", f) else 4) or f in common or (not re.search(r"\d", f) and len(f) < 5):
            continue
        hit = [t for t in things(v) if f in flat(t[0]) and (re.search(r"\d", f) or re.search(r"(?<![a-z])" + re.escape(w), t[0].lower()))]
        hit = [t for t in hit if not re.search(re.escape(f) + r"\d", flat(t[0]))] or hit          # dns1 不等于 dns10
        for t in hit[:6]:
            if not any(g["id"] == t[2] for g in got):
                got.append({"kind": t[1], "id": t[2], "name": t[0], "known": True, "said": w})
        if not hit and re.search(r"\d", f) and not re.fullmatch(r"(?:port|v|l|no|top|tcp|udp|tls|ipv|last|past|next|every|each|in|for|since|at|to|from|within|before|after|about|over|under|only|than|of|on|by|and|or|is|was|the|these|keep|after|" + "|".join(MONTHS) + r")\d+|\d+(?:am|pm)", f):
            odd.append(w)
        if hit:
            rest = re.sub(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", " ", rest)
    return got, re.sub(r"\s+", " ", rest).strip(), odd


def clocks(s):
    """句子里的几点 → [(时, 分)]"""
    out = []
    for m in re.finditer(r"(凌晨|早上|早晨|上午|中午|下午|傍晚|晚上|夜晚|今晚|早|晚)?\s*(\d{1,2})\s*(?::(\d\d)|点\s*(半|\d{1,2}分?)?|(?=\s*(?:am|pm)\b))\s*(am|pm)?", s):
        a, h, mi, half, ap = m.groups()
        h, mi = int(h), int(mi) if mi else 30 if half == "半" else int(re.sub(r"\D", "", half)) if half else 0
        pm = ap == "pm" or a in ("下午", "傍晚", "晚上", "夜晚", "今晚", "晚") or (a == "中午" and h < 11)
        am = ap == "am" or a in ("凌晨", "早上", "早晨", "上午", "早")
        h = h + 12 if pm and h < 12 else 0 if am and h == 12 else h
        if h < 24 and mi < 60:
            out.append((h, mi))
    return out


def numbers(s):
    """→ [(数字, 单位或空)]"""
    alt = "|".join(re.escape(u) for us in UNIT.values() for u in sorted(us, key=len, reverse=True))
    return [(float(n), next((k for k, us in UNIT.items() if u in us), "") if u else "") for n, u in re.findall(rf"(?<![a-z0-9.\-])(\d+(?:\.\d+)?)\s*({alt})?(?![a-z0-9\-]*\d)", re.sub(r"(?<=\D)1 ?次", " ", s))]


def period(s, now):
    """→ (开始, 结束, 说法, 有没有讲明)"""
    d = time.localtime(now)
    day = time.mktime((d.tm_year, d.tm_mon, d.tm_mday, 0, 0, 0, 0, 0, -1))
    back = lambda n: time.mktime((d.tm_year, d.tm_mon, d.tm_mday - n, 0, 0, 0, 0, 0, -1))      # noqa: E731
    if any(has(s, w) for w in ("昨晚", "昨天晚上", "last night", "半夜", "overnight")):
        return back(1) + 18 * 3600, min(now, day + 8 * 3600), "last night, 6 PM to 8 AM", True
    if any(has(s, w) for w in ("昨天", "yesterday")):
        return back(1), day, "yesterday", True
    if any(has(s, w) for w in ("今天", "今早", "today", "this morning", "刚才", "刚刚")):
        return day, now, "today", True
    if any(has(s, w) for w in ("上星期", "上个星期", "上周", "last week")):
        return back(d.tm_wday + 7), back(d.tm_wday), "last week", True
    if any(has(s, w) for w in ("这个星期", "这星期", "本周", "this week")):
        return back(d.tm_wday), now, "this week", True
    if any(has(s, w) for w in ("上个月", "last month")):
        a = time.mktime((d.tm_year, d.tm_mon - 1, 1, 0, 0, 0, 0, 0, -1))
        return a, time.mktime((d.tm_year, d.tm_mon, 1, 0, 0, 0, 0, 0, -1)), "last month", True
    if any(has(s, w) for w in ("这个月", "this month")):
        return time.mktime((d.tm_year, d.tm_mon, 1, 0, 0, 0, 0, 0, -1)), now, "this month", True
    m = re.search(r"(?:最近|过去|(?<!提)前|last|past)\s*(\d{1,3})\s*(分钟|小时|个小时|天|minutes?|hours?|days?)", s)
    if m:
        n, u = int(m.group(1)), m.group(2)
        k = 60 if u[0] in "分m" else 3600 if u[0] in "小个h" else 86400
        return now - n * k, now, f"last {n} {'minutes' if k == 60 else 'hours' if k == 3600 else 'days'}", True
    return now - 7 * 86400, now, "last 7 days", False


def day_said(s, now):
    """讲到某一天、某个月、几个星期 → 同 period()，没有就 None。12月24号、24 Dec、24/12（日在前）、2026-12-24、星期一、前天、最近 2 个月、今年"""
    d = time.localtime(now)
    at = lambda y, m, n: time.mktime((y, m, n, 0, 0, 0, 0, 0, -1))          # noqa: E731
    say = lambda t: time.strftime("%d %b", time.localtime(t)).lstrip("0") + ("" if time.localtime(t)[0] == d.tm_year else time.strftime(" %Y", time.localtime(t)))         # noqa: E731
    today, since = at(*d[:3]), re.search(r"以来|到现在|至今|(?<![a-z])since(?![a-z])", s)

    def one(a, b, word=""):
        return (a, now, "since " + (word or say(a)), True) if since and a < now else (a, b, word or say(a), True)
    if re.search(r"前天|(?<![a-z])day before yesterday", s):
        return one(at(d.tm_year, d.tm_mon, d.tm_mday - 2), at(d.tm_year, d.tm_mon, d.tm_mday - 1))
    y = m = n = None
    for pat, order in ((r"(?<!\d)(20\d\d)[-/.](\d{1,2})[-/.](\d{1,2})(?!\d)", "ymd"), (r"(?:(20\d\d)\s*年\s*)?(?<!\d)(\d{1,2})\s*月\s*(\d{1,2})(?!\d)", "ymd"), (rf"(?<!\d)(\d{{1,2}})(?:st|nd|rd|th)?\s*(?:of\s+)?{MON}(?:\s+(20\d\d))?(?!\d)", "dmy"),
                       (rf"(?<![a-z]){MON}\s+(\d{{1,2}})(?:st|nd|rd|th)?(?![\d:])(?:\s+(20\d\d))?", "mdy"), (r"(?<![\d./])(\d{1,2})/(\d{1,2})(?:/(20\d\d))?(?![\d./])", "dmy")):
        g = re.search(pat, s)
        if g:
            v = dict(zip(order, g.groups()))
            y, m, n = v["y"], int(v["m"]) if v["m"].isdigit() else MONTHS.index(v["m"][:3]) + 1, int(v["d"])
            if m > 12 >= n and "/" in g.group(0):
                m, n = n, m
            break
    if m:
        try:
            t = [datetime.date(int(y), m, n)] if y else [x for x in (_date(d.tm_year + k, m, n) for k in (1, 0, -1)) if x and at(*x.timetuple()[:3]) < now + 60 * 86400]
            a = at(*t[0].timetuple()[:3])
            return one(a, at(t[0].year, t[0].month, t[0].day + 1))
        except (ValueError, IndexError):
            return None
    g = re.search(r"(上)?\s*个?\s*(?:星期|周|拜)([一二三四五六日天])", s) or re.search(r"(?<![a-z])(last\s+)?(mon|tue|wed|thu|fri|sat|sun)(?:day|sday|nesday|rsday|urday)?(?![a-z])", s)
    if g:
        k = "一二三四五六日天".find(g.group(2)) if len(g.group(2)) == 1 else ("mon", "tue", "wed", "thu", "fri", "sat", "sun").index(g.group(2))
        k, back = min(k, 6), 0
        back = d.tm_wday + 7 - k if g.group(1) == "上" else (d.tm_wday - k) % 7 or (7 if g.group(1) else 0)
        a = at(d.tm_year, d.tm_mon, d.tm_mday - back)
        return one(a, at(d.tm_year, d.tm_mon, d.tm_mday - back + 1), time.strftime("%a ", time.localtime(a)) + say(a))
    g = re.search(r"(?:最近|过去|近|last|past)\s*(\d{1,2})?\s*(?:个)?\s*(星期|周|月|年|weeks?|months?|years?)", s)
    if g and (g.group(1) or not s[g.start():].startswith("last")):
        k, w = int(g.group(1) or 1), next(w for w, x in (("week", "星周w"), ("month", "月m"), ("year", "年y")) if g.group(2)[0] in x)
        return now - k * SECS[w + "s"], now, f"last {k} {w}s" if k > 1 else f"last {dict(week='7 days', month='30 days', year='12 months')[w]}", True
    if re.search(r"今年|(?<![a-z])this year", s):
        return at(d.tm_year, 1, 1), now, "this year", True
    if re.search(r"去年|(?<![a-z])last year", s):
        return at(d.tm_year - 1, 1, 1), at(d.tm_year, 1, 1), "last year", True
    g = re.search(r"(?<!\d)(\d{1,2})\s*月", s) or re.search(rf"(?<![a-z])(?:in|since|for)\s+{MON}", s)
    if g:
        m = int(g.group(1)) if g.group(1).isdigit() else MONTHS.index(g.group(1)[:3]) + 1
        if 1 <= m <= 12:
            y = d.tm_year - (m > d.tm_mon)
            return one(at(y, m, 1), min(at(y, m + 1, 1), max(now, today)), time.strftime("%B %Y", time.localtime(at(y, m, 1))))
    if re.search(r"(?:最近|近来|这几天|这阵子)(?!\s*\d)(?!\s*(?:的\s*)?(?:[一1]\s*次|那次))|(?<![a-z])(?:recently|lately|these days|(?:last|past) few days)(?![a-z])", s):
        return now - 7 * 86400, now, "last 7 days", True
    return None


def _date(y, m, n):
    try:
        return datetime.date(y, m, n)
    except ValueError:
        return None


def sig(v, s):
    """一句话的“骨架”：名字和数字换成记号，教过的说法才能用在别的 IP、别的数字上"""
    got, rest, _ = entities(v, norm(s))
    rest = re.sub(r"\d+(?::\d+)?", "#", rest)
    return "".join(f"<{k}>" for k in sorted({g["kind"] for g in got})) + flat(rest.replace("#", "9"))[:160]


def fields(cfg):
    """所有网页上改得到的设置：[(页, 页名, 字段, 现在的值)]"""
    out = []
    for path, name in ui.SETTINGS_TABS:
        if path not in ui.SETTINGS_PAGES:
            continue
        try:
            st = ui.SETTINGS_PAGES[path](cfg)
            text, _ = st.read()
            cur = st.current(text)
            out += [(path, name, f, cur[f.name]) for f in st.fields(text) if f.sec != "add"]
        except (OSError, ui.SettingsError, ValueError, KeyError):
            continue            # 没装的模块
    return out


def match(cfg, s, got):
    """句子讲的是哪一个设置 → [(分数, 页, 页名, 字段, 现在的值)]，高的在前"""
    out, ids = [], {g["id"].lower() for g in got if g["kind"] in ("ip", "login")}
    en = set(re.findall(r"[a-z]{3,}", s)) - {"the", "and", "for", "set", "change", "please", "pls", "turn", "our", "off", "can", "you", "every", "from", "make"}
    for path, name, f, cur in fields(cfg):
        row = f.opt.get("row")
        if row and f.sec != "lists":                 # 表里的一行：要先讲到那个东西
            key = f.sec.lower() if path == "/settings/targets" else f.sec.partition(" ")[2].lower()
            if key not in ids:
                continue
            w = {"name": "rename|改名|名字|名称|name|叫", "ptr": "ptr|reverse dns", "checks": "checks|检查 项目|检查什么", "enabled": "monitor|监控|暂停|pause|停|resume|恢复", "sla": "target|目标|sla",
                 "group": "group|组", "report_name": "report name|报告 名字", "in_report": "in report|放进 报告|报告 里"}.get(f.key, "")
            sc = max([sum(has(s, p) for p in x.split()) if all(has(s, p) for p in x.split()) else 0 for x in w.split("|")] or [0])
            if sc:
                out.append((sc + 6, path, name, f, cur))
            continue
        sc = 0
        for x in ([] if f.kind == "emails" and not any(g["kind"] == "mail" for g in got) and not any(has(s, w) for w in ("收件", "recipient", "address", "地址", "寄给", "发给", " to")) else WORDS.get((path, f.name), "").split("|")):
            p = x.lstrip("~").split()
            if p and all(has(s, w) for w in p):         # “~” = 太笼统的说法，只在没有更好的时候算
                sc = max(sc, 3 if x[0] == "~" else sum(has(s, w) for w in p) + 2 * len(p))
        if f.key == "weekly_report_day":                # 讲到星期几才是改这个
            sc = sc + 6 if sc and any(has(s, w) for ws in WEEK.values() for w in ws) else 0
        if sc and f.key in ("report_hours", "admin_report") and any(h % 12 == int(x) % 12 for h, _ in clocks(s)[:1] for x in (re.findall(r"\d+", cur)[:1] if f.key == "admin_report" else re.findall(r"\d+", cur))):
            sc += 5                                         # “5 点的报告”：现在就是 5 点的那一份
        title = set(re.findall(r"[a-z]{3,}", f.title.lower()))
        both = en & title
        if f.sec == "lists":                    # 某一个黑名单
            z = flat(re.sub(r"\s.*", "", f.title.lower()))
            sc = max(sc, 14 if len(z) > 3 and z in flat(s) else 0)
        elif both and len(both) >= max(2, len(title) - 1):
            sc = max(sc, sum(map(len, both)))
        if sc:
            out.append((sc, path, name, f, cur))
    return sorted(out, key=lambda x: -x[0])


def mails_said(s, got, off):
    """句子里的 email 分成 (拿掉的, 要寄的)：看它前后那一小段讲什么。off = 整句是不是在讲关掉"""
    out, come, at, was = [], [], 0, off
    for g in sorted((g for g in got if g["kind"] == "mail"), key=lambda g: s.find(g["id"])):
        i = s.find(g["id"])
        after = re.split(r"[,。;]|" + MAIL, s[i + len(g["id"]):])[0]
        if re.search(r"不要|不用|不必|不再|别(?!的|人|处)|停|取消|拿掉|删|移除|去掉|instead of|rather than|(?<![a-z])(?:not|don'?t|stop|remove|delete|drop|no longer|replace)(?![a-z])", s[at:i]) or re.search(r"拿掉|删|移除|去掉|不要|不用|^\s*(?:换成|改成|改为)", after):
            was = True
        elif re.search(r"加|寄|发|换成|改成|改为|给|(?<![a-z])(?:add|to|with|send|and add|also)(?![a-z])", s[at:i]):
            was = False
        (out if was else come).append(g["id"])
        at = i + len(g["id"])
    return out, come


def value(f, cur, s, got, verbs, whole=""):
    """从句子里拿新的值 → 值，或 None = 没讲清楚。whole = 整句（s 里的名字已经拿掉）"""
    kind, o, unit = f.kind, f.opt, (f.opt.get("unit") or "").lower()
    top = verbs[0][1] if verbs else ""
    names = [k for _, k in verbs]
    if kind == "bool":
        # 两边都对上（“on” 常常只是介词）时，关比较可靠
        return "no" if "off" in names or "remove" in names else "yes" if "on" in names or "add" in names else None
    if kind == "emails":
        out, new = mails_said(whole or s, got, "remove" in names or "off" in names)
        old = [x for x in re.split(r"[,;\s]+", cur) if "@" in x]
        if not new + out:
            return None
        if out:
            return ", ".join(dict.fromkeys([x for x in old if x.lower() not in out] + new))
        return ", ".join(dict.fromkeys(old + new)) if top == "add" or has(s, "也") or has(s, "also") else ", ".join(new)
    if kind == "hours":
        L = sorted({h for h, _ in clocks(s)})
        if not L:
            return None
        old = {int(x) for x in re.findall(r"\d+", cur)}
        if any(mi for _, mi in clocks(s)):                  # 只能整点，不要偷偷把 7 点半变成 7 点
            return None
        two = {}                                            # “早报改 8 点，晚报改 8 点”：各讲各的
        for part in re.split(r"(?=早报|晚报|(?<![a-z])(?:morning|evening|night)(?![a-z]))", s)[1:]:
            h = [h for h, _ in clocks(part)][:1]
            if h:
                two["早" in part[:2] or part.startswith("morning")] = h[0]
        if len(two) == 2:
            return ", ".join(map(str, sorted({two[True], two[False] + 12 * (two[False] < 12)})))
        am, pm = "早晚" not in s and any(has(s, w) for w in ("早报", "morning")), any(has(s, w) for w in ("晚报", "evening", "night")) and "早晚" not in s
        said = [h + 12 if pm and not am and h < 12 else h for h, _ in clocks(s)]
        if am != pm and len(set(said)) <= 2 and len(old) == 2 and top != "add" and not (len(set(said)) == 2 and {h < 12 for h in said} == {True, False}):
            return ", ".join(map(str, sorted({h for h in old if (h < 12) != am} | {said[-1]})))         # 只讲早报或晚报：换那一个
        return ", ".join(map(str, sorted(old | set(L) if top == "add" else old - set(L) if "remove" in names else L)))
    if kind == "time" or f.key == "admin_report":
        L = clocks(s)
        if f.key == "admin_report" and {"off", "remove"} & set(names) and (not L or (len(L) == 1 and L[0][0] % 12 == int((re.findall(r"\d+", cur) or [99])[0]) % 12)):
            return "off"
        if L and L[-1][0] < 12 <= int((re.findall(r"\d+", cur) or [0])[0]) and not re.search(r"凌晨|早|上午|(?<![a-z])am(?![a-z])|\dam|(?<!\d)0\d", s):
            L = [(L[-1][0] + 12, L[-1][1])]                 # 现在是下午 5 点，说“改成 6 点”就是下午 6 点
        return "%02d:%02d" % L[-1] if L else None
    if kind == "choice":
        for c, label in o["choices"]:
            if str(c) in WEEK and any(has(s, w) for w in WEEK[str(c)]):
                return str(c)
        if f.key == "send_weekday":
            return next((str(n) for n, k in enumerate(WEEK, 1) if any(has(s, w) for w in WEEK[k])), None)
        if f.sec == "lists":
            return "info" if has(s, "info") or has(s, "参考") else "off" if {"off", "remove"} & set(names) or has(s, "ignore") or has(s, "不要") else None
        opts = [str(c) for c, _ in o["choices"]]
        for n, _ in numbers(s):
            if f"{n:g}" in opts:
                return f"{n:g}"
        return next((c for c in opts if has(s, c.lower())), None)
    if kind in ("int", "float"):
        N = numbers(s)
        if not N:
            return None
        n, u = N[-1]
        want = next((k for k in SECS if unit.startswith(k)), "")
        if u in SECS and want and u != want:                 # 说小时，设置是分钟：换算
            n = n * SECS[u] / SECS[want]
        elif u and want and u not in SECS:
            return None
        return f"{n:.4f}".rstrip("0").rstrip(".")
    if f.key == "name":
        m = re.search(r"(?i)(?:改名为|改名成|改名叫做|改名叫|改名|叫做|叫|改成|改为|rename(?:d)?(?: it)? to|call it|to)\s*[:：]?\s*[\"“']?([\w .()&/+\-]{1,60}?)[\"”']?\s*$", s)
        return m.group(1).strip() if m and m.group(1).strip() else None
    if f.key == "warn_days" and f.sec == "cert":
        L = sorted({int(n) for n, u in numbers(s) if u in ("", "days")}, reverse=True)
        old = {int(x) for x in re.findall(r"\d+", cur)}
        return ", ".join(map(str, sorted(old | set(L), reverse=True) if top == "add" else L)) if L else None
    new = [g["id"] for g in got if g["kind"] in ("domain", "host", "ns")]           # 名单：加一个、拿掉一个
    if new and f.key in ("zones", "domains", "accept_domains"):
        old = [x for x in re.split(r"[,\s]+", cur) if x]
        return ", ".join(x for x in old if x.lower() not in new) if "remove" in names else ", ".join(dict.fromkeys(old + new))
    return None


def understand(v, q, memory=None):
    """一句话 → {"do": …}。do = answer / change / ask_value / choose / target / page / refuse / unknown
    只说明意思，不做任何事。换别的理解方法时，照样回这个格式就可以"""
    s = norm(q)
    known = (memory or {}).get(sig(v, q))
    tell, keep = TELL.search(s), False
    if not known and not tell and "?" not in s and not re.search(r"吗|为什么|为何|怎|(?<![a-z])(?:how|why)(?![a-z])", s):
        part = [p.strip() for p in CUT.split(s) if p and p.strip()]
        left = [p for p in part if not KEEP.search(p)]          # “早报改 9 点，晚报不要改”：只看要改的那一半
        keep = len(left) < len(part)
        if keep and any(best(p + " ", VERB) for p in left):
            s, keep = " , ".join(left), False
    got, rest, odd = entities(v, s)
    verbs = best(rest.replace("打不开", "") + " ", VERB)
    names = [k for _, k in verbs]
    if "remove" in names and "off" in names:
        names = ["remove" if k == "off" else k for k in names]
    asks, area = best(rest, ASK), best(rest, AREA)
    quest = [w for w in QUESTION if (w in s.replace("检查", "") if not re.search("[a-z]", w) else has(rest, w))]
    wish = any(w in s if not re.search("[a-z]", w) else has(s, w) for w in WISH)
    a, b, words, told = period(s, v.now)
    base = {"q": q, "got": got, "area": area[0][1] if area else "", "a": a, "b": b, "words": words, "told": told, "odd": odd}
    fs = match(v.cfg, s, got)
    x = day_said(s, v.now) if quest or tell or asks or not fs else None
    if x:
        base.update(zip(("a", "b", "words", "told"), x))
        told = True
    if known and known.get("ask"):
        return dict(base, do="answer", ask=known["ask"], area=known.get("area") or base["area"], learned=1)
    if known and known.get("name"):
        fs = [x for x in fs if (x[1], x[3].name) == (known["path"], known["name"])] or [(99, p, n, f, c) for p, n, f, c in fields(v.cfg) if (p, f.name) == (known["path"], known["name"])]
        base["learned"] = 1
    if re.search(r"(?:restart|重启|重开).{0,12}(?:blmon|monitoring|监控|这个系统)", s):
        return dict(base, do="refuse", why="self")
    code = re.search(r"(?<![\d.])[45]\.\d\.\d{1,3}(?![\d.])|0x8[0-9a-f]{7}", s)
    if code or (any(has(rest, w) for w in ASK["case"]) and not told and not {"off", "set", "remove"} & set(names[:1])):
        return dict(base, do="answer", ask="case")
    if any(has(rest, w) for w in ASK["need"]):
        return dict(base, do="answer", ask="need")
    seen_ = [g for g in got if g["kind"] in ("ns", "domain", "login") or g.get("known")]
    if keep:                                    # 讲明不要动的：告诉他现在是怎样，什么都不改
        return dict(base, do="state", opts=fs[:1], who=seen_[:1])
    if tell and {"off", "on", "set", "add", "remove"} & set(names) and "谁" not in s and not has(s, "who"):
        if not seen_ and fs and fs[0][0] >= 8 and not any(k in ("listed", "expiry", "uptime", "mails") for _, k in asks):
            return dict(base, do="state", opts=fs[:1], who=[])
        if seen_ and "remove" in names:
            return dict(base, do="answer", ask="watched", gone=1)
    write = any(has(rest, w) for w in ASK["write"]) and not fs
    if any(has(rest, w) for w in ASK["chg"]) and not told:
        return dict(base, do="chg" if write or wish or any(k in ("add", "set") for k in names) and not quest else "answer", ask="chg")
    if write:
        return dict(base, do="answer", ask="write")
    if any(has(rest, w) for w in ACCOUNT) and (verbs or wish) and not quest[:0]:
        return dict(base, do="refuse", why="account")
    # “有没有监控 1.2.3.4” 是问，“监控 1.2.3.4” 是要求
    if any(has(s, w) for w in ("mute", "silence", "静音", "ignore")):
        names = names + ["off"]
    hard = [k for k in names if k in ("off", "remove", "rename", "set")] or [k for k in names if k in ("add", "on") and not any(w in quest for w in ("有没有", "吗", "did", "do", "are", "is", "什么", "几个", "多少"))]
    really = bool(hard) and not tell and (wish or not any(w in s for w in ("?", "几时", "为什么", "谁改", "改过", "改了", "什么时候")) and not (quest and quest[0] in ("what", "when", "why", "who", "did", "was")))
    # 没讲动词，但是讲了设置又讲了新的值：“remind every 12 hours”、“记录保留 200 天”
    if not really and fs and not quest and not told and (numbers(rest) or clocks(rest) or any(g["kind"] == "mail" for g in got)):
        really = True
    if really or base.get("learned"):
        ours = {t.ip for t in v.core.targets if "dns" in t.checks}
        dns = base["area"] == "dns" or any(g["kind"] == "ns" or g["id"] in ours for g in got) or any(re.fullmatch(r"(?:dns|ns)[ \-_]?\d+", o) for o in odd)
        mute = any(has(s, w) for w in ("静音", "silence", "mute", "暂停", "pause", "ignore"))
        quiet = {"off", "remove"} & set(names) or mute
        alert = any(has(s, w) for w in ("alert", "alerts", "alerting", "mute", "silence", "静音", "警报", "通知", "检查", "check", "checks", "monitoring", "监控", "提醒"))
        if dns and quiet and alert and not (fs and (fs[0][1], fs[0][3].name) in ((S, "security|dns_attack"), (C, "dnssec|zones"))):
            return dict(base, do="refuse", why="dns")
        ips = [g for g in got if g["kind"] == "ip"]
        if len(ips) > 1:                                    # 一次只做一个：照第一个讲清楚的那一段，其余的写出来
            for p in CUT.split(s):
                here = [g for g in ips if g["id"] in p or g["name"].lower() in p or (g.get("said") or "\0") in p]
                vb = [k for _, k in best(p + " ", VERB)]
                if here and vb:
                    ips, names = here + [g for g in ips if g not in here], ["remove" if k == "off" and "remove" in vb else k for k in vb]
                    break
            base["more"] = [g["name"] for g in ips[1:]]
        ip = ips[0] if ips else None
        one = one_check(v, s, rest, ip, names, fs) if ip else None
        if one:
            return dict(base, **one)
        calm = ip and quiet and any(has(s, w) for w in ("alert", "alerts", "alerting", "notify", "notification", "警报", "通知", "吵", "维护", "维修", "maintenance", "重启", "restart", "reboot")) \
            and not any(has(s, w) for w in ("监控", "monitor", "monitoring", "watch", "盯"))
        if fs and not calm and (len(fs) == 1 or fs[0][0] >= fs[1][0] + 3 or base.get("learned")):
            _, path, page, f, cur = fs[0]
            new = value(f, cur, rest if f.key != "name" else unicodedata.normalize("NFKC", q).strip(), got, [(n, k) for (n, _), k in zip(verbs, names)], s)
            it = dict(base, path=path, page=page, name=f.name, title=f.title, cur=cur)
            return dict(it, do="change", value=new) if new is not None else dict(it, do="ask_value", field=f)
        if fs and not calm:
            return dict(base, do="choose", opts=fs[:4])
        if ip and (mute or calm):
            return dict(base, do="mute", target=ip["id"], label=ip["name"])
        if ip and {"add", "on"} & set(names) and "remove" not in names and "off" not in names:
            m = re.search(r"(?:name[d]?|called|叫做|叫|名字|名称)\s*[:：]?\s*([\w .()\-]{2,60})$", s)
            return dict(base, do="target", op="add", target=ip["id"], label=m.group(1).strip() if m else "")
        if ip and {"remove", "off"} & set(names):
            return dict(base, do="target", op="remove", target=ip["id"])
        if any(g["kind"] == "url" for g in got) or (base["area"] == "login" and "add" in names):
            return dict(base, do="page")
        if any(has(s, w) for w in SERVER_WORK):
            return dict(base, do="refuse", why="server")
        if any(has(s, w) for w in PROGRAM):
            return dict(base, do="refuse", why="program")
        host = next((g for g in got if g["kind"] in ("host", "domain")), None)
        if host and {"add", "remove"} & set(names):
            L = [x for x in fields(v.cfg) if (x[0], x[2].name) in ((C, "dnssec|zones"), (S, "security|domains"), (C, "email|accept_domains"))]
            return dict(base, do="choose", opts=[(1, *x) for x in L])
    if any(has(s, w) for w in SERVER_WORK) and not quest:
        return dict(base, do="refuse", why="server")
    if any(has(s, w) for w in PROGRAM):
        return dict(base, do="refuse", why="program")
    known_ = any(g["kind"] in ("ns", "domain", "login") or g.get("known") for g in got)
    if not known_ and not told and not {k for _, k in asks} & {"changed", "watched", "mails", "score", "uptime", "listed", "expiry", "write"} and SAYS.search(s) and blcase.find(v.core, q, 1):
        return dict(base, do="answer", ask="case")                    # 讲的是客户遇到的事，不是问监控的状态
    if asks or got or area:
        order = ("write", "changed", "watched", "mails", "score", "uptime", "listed", "expiry", "why", "when", "status")
        kinds = {k for _, k in asks}
        kind = next((k for k in order if k in kinds), "status")
        if kind == "score" and seen_:                   # “dns2 是不是误报”：问的是这一台
            kind = "status"
        if kind == "expiry" and base["area"] in ("mail", "dns") and not kinds & {"expiry"}:
            kind = "status"
        if kinds or got or quest or area:
            return dict(base, do="answer", ask=kind)
    return dict(base, do="unknown", opts=fs[:4])


def one_check(v, s, rest, ip, names, fs):
    """“MX-2 的 SMTP 检查关掉”：只改这一台的那一样检查，不是整台不看 → 改动，或 None"""
    said = [k for k, ws in ONE.items() if any(has(rest, w) for w in ws)]
    if not said or "/" in ip["id"] or not any(has(s, w) for w in ("检查", "check", "checks", "checking", "监控", "monitor", "monitoring", "查", "只看")) or any(has(s, w) for w in ("警报", "alert", "alerts", "每")):
        return None
    x = next(((p, n, f, c) for p, n, f, c in fields(v.cfg) if p == "/settings/targets" and f.sec.lower() == ip["id"].lower() and f.key == "checks"), None)
    if not x:
        return None
    path, page, f, cur = x
    old = [k for k in re.split(r"[,\s]+", cur or f.default) if k]
    m = re.search(r"只(?:看|查|要|监控)?|(?<![a-z])only(?![a-z])", s)
    if m:
        new = [k for k, ws in ONE.items() if any(has(s[m.start():], w) for w in ws)] or said
    elif {"off", "remove"} & set(names):
        new = [k for k in old if k not in said]
    elif {"on", "add"} & set(names):
        new = old + [k for k in said if k not in old]
    else:
        return None
    if "dns" in old and "dns" not in new:
        return {"do": "refuse", "why": "dns"}
    return {"do": "change", "path": path, "page": page, "name": f.name, "title": f"{v.core.label(ip['id'])}: checks", "cur": cur or f.default, "value": ",".join(new)} if new else None


SAYS = re.compile(r"客户|用户|customer|someone|退信|拒收|bounce|reject|outlook|otp|验证码|附件|attachment|密码|password|quota|spoof|冒充|greylist|phish|钓鱼")


# =========================================================================== 2. 回答
def e(s):
    return ui.esc(s)


def clock(t, now=None):
    now = now or time.time()
    d, n = time.localtime(t), time.localtime(now)
    h = time.strftime("%I:%M %p", d).lstrip("0")
    return h if d[:3] == n[:3] else time.strftime("%d %b ", d).lstrip("0") + h


def mine(g, who, text=""):
    """这个问题 / 事故讲的是不是 g"""
    if not g:
        return True
    who, text = str(who).lstrip("@").lower(), str(text).lower()
    return any(k and (k == who or re.search(r"(?<![a-z0-9.\-])" + re.escape(k) + r"(?![a-z0-9\-]|\.\d)", text)) for x in g for k in (str(x["id"]).lower(), str(x["name"]).lower()))


def area_of(i):
    a = blpages.service_of(i["cat"], i["text"]) if i["cat"] != "Login page" else "login"
    return "dns" if i["cat"] in ("DNSSEC", "Delegation") else a


def fresh(v):
    """数据是不是新的。旧的一定要讲"""
    h = blpages.health_of(v)
    return f"Checks are not up to date, last result {clock(h.last, v.now) if h.last else 'not known'}. The answer below may be old." if h.stale else ""


def row(t, kind, text, link=""):
    return (t, kind, text, link)


def item_row(v, i):
    return row(i.get("since"), "bad" if i["level"] == "bad" else "warn", f'{i.get("name") or i["who"]}: {i["text"]}', blreport.fix_of(i))


def members(v, L):
    """问的是一整段地址：换成里面的每一个，不然里面有一个出事也会说没事"""
    out = []
    for g in L:
        if g["kind"] == "ip" and "/" in g["id"]:
            net = blmon.target_key(g["id"])[0]
            out += [dict(g, id=t.ip) for t in v.core.targets if ipaddress.ip_address(t.ip) in net]
        else:
            out.append(g)
    return out


PORT = re.compile(r"(?:(?<![a-z])ports?(?![a-z])|端口)\s*[:#]?\s*(\d{1,5})?(?!\d)|(?<![\d.:a-z\-])(25|53|443|465|587|993|995)(?![\d.a-z%])")


def port_rows(v, only=()):
    """每台每个 port 从这台监控机看是怎样 → [(ip, 名字, port, 级别, 字)]。没开过的就写没开过"""
    x, st, out = blpages.ext(v.cfg), v.state, []
    was = set(st.get("seen_ports") or ())
    for n in x.nodes if x else ():
        P = ((st.get("nodes") or {}).get(n["ip"]) or {}).get("ports") or {}
        shut = blpath.not_open(st, n["ip"])
        for p in n["ports"]:
            p = str(p[0] if isinstance(p, (tuple, list)) else p)
            s = (P.get(p) or {}).get("status")
            out.append((n["ip"], n["name"], p) + (("na", "no data yet") if s is None else ("na", "not open yet from here") if p in shut else ("bad", "not answering now, it worked before") if s == "closed" and f"{n['ip']}:{p}" in was
                                                  else ("warn", "no clear answer in the last check") if s in ("closed", "error") else ("ok", "open")))
    far = blpath.far_ns(st)
    for ip, (n, blind) in far.items():
        out.append((ip, n, "53", "na", "not reachable from here, " + ("cannot be checked from outside now" if blind else "seen from outside only")))
    boss, r = getattr(x, "master", None), st.get("master") or {}
    if boss:
        r = r if r.get("ip") == boss["ip"] and v.now - r.get("t", 0) < 600 else {}
        out.append((boss["ip"], boss["name"], "53") + (("ok", "answering") if r.get("ok") else ("na", "no data yet") if not r else ("na", "not open yet from here") if not r.get("seen") else ("bad", "not answering now, it worked before")))
    return [q for q in out if not only or q[0] in only or q[1] in only]


def a_port(v, m):
    """问某一个 port、问哪些 port 没开、问 DNS master：直接照量到的回答。不是问这个就回 None"""
    if m["told"] or m["ask"] not in ("status", "why", "watched", "when"):
        return None
    s = norm(m["q"])
    hit = PORT.search(re.sub(IP, " ", s))
    boss = [g for g in m["got"] if g["kind"] == "master" or g["id"] == (getattr(blpages.ext(v.cfg), "master", None) or {}).get("ip")]
    who = [g for g in m["got"] if g["kind"] in ("ip", "ns")] + [g for g in boss if g["kind"] == "master"]
    if not boss and not (hit and (who or not m["got"])):
        return None
    if hit and not hit.group(1) and not hit.group(2) and not who and not re.search(r"open|开|通|block|which|哪", s):
        return None
    L = port_rows(v, {g["id"] for g in who})
    num = hit and (hit.group(1) or hit.group(2))
    if num:
        L = [q for q in L if q[2] == num]
        if not L and who:
            return {"head": f"{who[0]['name']} port {num}: not checked by this system, so there is no data.", "kind": "na", "rows": [], "links": []}
    if not L:
        return None
    if len(L) == 1:
        _, n, p, k, w = L[0]
        return {"head": f"{n} port {p}: {w}.", "kind": k, "rows": []}
    shut = [q for q in L if q[3] == "na"]
    down = [q for q in L if q[3] == "bad"]
    head = "; ".join([f"{blreport.plural(len(down), 'port')} not answering, worked before"] * bool(down) + [f"{len(shut)} of {len(L)} ports not open yet or no data"] * bool(shut)) or f"All {len(L)} ports answer."
    return {"head": head, "kind": "bad" if down else "na" if shut else "warn" if any(q[3] == "warn" for q in L) else "ok", "rows": [row(None, k, f"{n} port {p}: {w}", "") for _, n, p, k, w in sorted(L, key=lambda q: ("bad", "na", "warn", "ok").index(q[3]))]}


def answer(v, m):
    """→ {head, kind, rows, links, note}。rows = [(时间, 状态, 文字, 链接)]"""
    who = members(v, [g for g in m["got"] if g["kind"] in ("ns", "domain", "login") or (g["kind"] == "ip" and g.get("known"))])
    lost = [g for g in m["got"] if g["kind"] == "host" or (g["kind"] == "ip" and not g.get("known"))]
    r = a_port(v, m)
    if r:
        r.setdefault("links", [])
        r["old"] = fresh(v)
        return r
    if (lost or m["odd"]) and not who and m["ask"] not in ("changed", "mails", "case", "chg", "need"):
        g = lost[0] if lost else {"name": m["odd"][0], "kind": "odd"}
        return {"head": f"{g['name']} is not monitored, so there is no data about it.", "kind": "na", "rows": [], "links": [], "add": g}
    r = {"status": a_status, "when": a_status, "why": a_why, "expiry": a_expiry, "listed": a_listed, "changed": a_changed, "watched": a_watched, "uptime": a_uptime, "mails": a_mails, "score": a_score, "write": a_write, "case": a_case, "chg": a_chg, "need": a_need}[m["ask"]](v, m, who)
    r.setdefault("links", [])
    r["old"] = fresh(v)
    return r


def a_case(v, m, who):
    L = blcase.find(v.core, m["q"])
    if not L:
        return {"head": "Nothing like this in the old cases.", "kind": "na", "rows": [], "note": "Try the error code from the bounce, or other words.", "form": 1}
    return {"head": f"{blreport.plural(len(L), 'old case')} like this.", "kind": "na", "rows": [], "note": "Reference only. What is measured today decides.", "cases": L, "form": 1}


def a_chg(v, m, who):
    L = blchg.drafts(v.core)[:12]
    now = v.now
    word = lambda d: "now" if d["start"] <= now < d["end"] else "coming" if now < d["start"] else "finished"           # noqa: E731
    return {"head": f"{blreport.plural(len(L), 'change')} saved on the Changes page." if L else "No change saved yet.", "kind": "na", "links": [("Changes", blchg.PATH)],
            "rows": [row(d["start"], "na", f"{d['num'] + ': ' if d.get('num') else ''}{d['title']} ({word(d)})", blchg.PATH) for d in L]}


def a_need(v, m, who):
    L = [d for d in blmgr.wanted(v.core, (v.state.get("manager") or {}).get("L") or []) if d["id"].startswith("need:") or d.get("team")]
    return {"head": f"{blreport.plural(len(L), 'thing')} would help me see more." if L else "Nothing needed now.", "kind": "na", "rows": [row(None, "na", f"{d['title']}: {d['todo'].rstrip('.')}. {d['why'].rstrip('.')}.", d.get("link") or "") for d in L],
            "links": [("Suggestions", "/analysis/learning")]}


def past(v, m, who):
    """这段时间的事故，照范围筛过。误报另外标"""
    out = []
    for i in blreport.incidents_between(v.core, m["a"], m["b"]):
        if who and not mine(who, i.who, " ".join(str(s[3]) for s in i.steps)):
            continue
        if m["area"] and not who and m["area"] not in {KIND_AREA.get(k, "") for k in i.kinds}:
            continue
        out.append(i)
    if any(g["kind"] == "login" for g in who) or not who and m["area"] in ("", "login"):
        out += [i for i in blpages.login_past(v, m["a"], m["b"]) if not who or mine(who, i.who)]
    return sorted(out, key=lambda i: i.start)


def not_seen(v, m, who, old=()):
    """这段时间没有检查结果的空档 → ([(从, 到)], 记录从几时开始)。没查过就不能说没事
    old = 这段时间的事故：有些检查只存成功的，坏掉的那几个小时没有记录，不能说成没有查"""
    q = lambda s, a=(): blreport.query(v.core, s, a)            # noqa: E731
    b = min(m["b"], v.now)
    if any(g["kind"] == "login" for g in who) or not who and m["area"] == "login":
        return blpages.login_unseen(v, m["a"], b, [g["id"] for g in who if g["kind"] == "login"]), 0
    own = tuple("%:" + str(g["id"]) for g in who if g["kind"] in ("ip", "domain"))
    like = " OR ".join(["key LIKE ?"] * len(own))
    if own and len(own) == len(who) and q(f"SELECT 1 FROM rounds WHERE {like} LIMIT 1", own):       # 这一台自己有存结果：只看它自己的，不看别台有没有在查
        keys, was = own, q(f"SELECT MIN(hour)*3600 FROM hourly WHERE {like}", own) + q(f"SELECT MIN(t) FROM rounds WHERE {like}", own)
    else:
        keys, was = () if who else STORED.get(m["area"], ()), [(r["t"],) for r in v.recs[:1]] + q("SELECT MIN(hour)*3600 FROM hourly") + q("SELECT MIN(hour) FROM zstat") + q("SELECT MIN(t) FROM samples")
    first = min([t for t, in was if t] or [v.now])
    a = max(m["a"], min(first, b))
    been = [(i.start - 900, (i.end or v.now) + 900) for i in old]
    return [h for x, y in blreport.unseen(q, a, b, keys) for h in blreport.holes(been, x, y, 1800)], first if first > m["a"] + 3600 else 0


def span_words(m):
    w = m["words"]
    return ("in the " if re.match(r"last \d", w) else "on " if re.match(r"(?:[A-Z][a-z]{2} )?\d", w) else "in " if re.match(r"[A-Z][a-z]+ 20\d\d$", w) else "") + w


def gap_words(v, L, full=False):
    """full = 自己成一句"""
    t = blreport.unseen_words(L, lambda t: clock(t, v.now))
    return t[:1].upper() + t[1:] + "." if t and full else t


def a_status(v, m, who):
    items = [i for i in blpages.open_now(v)[0] if (mine(who, i["who"], i["text"] + " " + " ".join(i.get("whos") or [])) if who else not m["area"] or area_of(i) == m["area"])]
    about = ", ".join(dict.fromkeys(g["name"] for g in who[:3])) or (AREA_NAME.get(m["area"], "").capitalize() if m["area"] != "dns" else "DNS")
    rows, links = [], [(v.core.label(g["id"]) if "/" in g["name"] else g["name"], ui.turl(g["id"] if g["kind"] == "ip" else "@" + g["id"])) for g in who[:3] if g["kind"] in ("ip", "domain") and (g["id"] in v.core.by_ip or g["id"] in v.core.domains)]
    old = past(v, m, who) if m["told"] or m["ask"] == "when" else []
    old = old if m["told"] else [i for i in old if i.end or not items]          # 开着的上面已经有了
    if not m["told"]:
        rows += [item_row(v, i) for i in items]
    seen = 0
    for i in old[::-1][:12]:
        bad = blpages.false_one(ledger(v), i) if i.end else False
        t = f'{i.title(v.core)}, ' + (f"lasted {blreport.span(i.end - i.start)}" if i.end else "still open" + blreport.unchecked(i.last, lambda t: clock(t, v.now))) + (". Judged a false alarm" if bad else "")
        seen += not bad
        rows.append(row(i.start, "na" if bad else "ok" if i.end else "bad" if i.level == "bad" else "warn", t, i.link or f"/incidents?id={i.id}"))
    crit = [i for i in items if i["level"] == "bad"]
    P = blreport.plural
    if m["told"]:
        span = span_words(m)
        if m["a"] >= v.now:
            return {"head": f"{m['words'][0].upper() + m['words'][1:]} has not come yet.", "kind": "na", "rows": [], "links": links}
        hole, first = not_seen(v, m, who, old)
        whole = min(m["b"], v.now) - m["a"]
        if not old and sum(y - x for x, y in hole) >= .95 * whole:
            return {"head": f"{about or 'All'}: nothing was checked {span}, so I cannot say.", "kind": "na", "rows": [], "links": links + [("Health", "/health")]}
        if old:
            head = f"{about or 'All'}: {P(seen, 'problem')} {span}" + (f", {sum(not i.end for i in old)} still open." if any(not i.end for i in old) else ", all recovered." if seen else ". Only false alarms.")
        else:
            if first >= min(m["b"], v.now) - 60:
                return {"head": f"No data for {span}. The records start {clock(first, v.now)}.", "kind": "na", "rows": [], "links": links}
            head = f"{about or 'All'}: no problem " + (f"since {clock(first, v.now)}, no data before that" if first else span) + (f", but {gap_words(v, hole)}." if hole else ".")
        kind = ("warn" if hole else "ok") if not seen else "bad" if any(not i.end for i in old) else "warn"
        note = " ".join([gap_words(v, hole, True)] * bool(hole and old) + [f"The records start {clock(first, v.now)}."] * bool(first and old))
        return {"head": head, "kind": kind, "rows": rows, "links": links + [("All incidents", "/incidents")], "note": note}
    if m["ask"] == "when":
        if items:
            i = min(items, key=lambda x: x.get("since") or v.now)
            head = f'{about or i.get("name") or i["who"]}: open since {clock(i["since"], v.now)}, {blreport.span(v.now - i["since"])} so far.' if i.get("since") else "Open, start time not known."
        elif old:
            i = old[-1]
            head = f"Nothing open now. Last one started {clock(i.start, v.now)}" + (f", lasted {blreport.span(i.end - i.start)}." if i.end else ".")
        else:
            hole, first = not_seen(v, m, who)
            head = f"{about or 'All'}: nothing open, and no problem " + (f"since {clock(first, v.now)}, no data before that" if first else "in the last 7 days") + (f", but {gap_words(v, hole)}." if hole else ".")
            return {"head": head, "kind": "warn" if hole else "ok", "rows": rows, "links": links}
        return {"head": head, "kind": "bad" if items else "ok", "rows": rows, "links": links}
    if items:
        head = f"{about + ': ' if about else ''}{P(len(crit), 'critical problem')}, {P(len(items) - len(crit), 'warning')} open now." if crit else f"{about + ': ' if about else ''}{P(len(items), 'warning')} open now, nothing critical."
        return {"head": head, "kind": "bad" if crit else "warn", "rows": rows, "links": links + [("Overview", "/")]}
    seen, say = measured(v, m, who)
    if not seen:
        return {"head": f"{about or 'This'}: Not available, so I cannot say if it is ok.", "kind": "na", "rows": rows, "links": links + [("Health", "/health")], "note": say}
    pages = [q["last"]["t"] for s, q in blpages.login_rows(v) if q.get("last") and s.key in {g["id"] for g in who if g["kind"] == "login"}]
    last = max(pages) if pages else blpages.health_of(v).last                    # 登录页是另外查的，有自己的时间
    return {"head": f"{about or 'Everything checked'}: no problem open now." + (f" Last checked {clock(last, v.now)}." if last else ""), "kind": "ok", "rows": rows, "links": links, "note": say}


def measured(v, m, who):
    """没有问题，是真的查过，还是根本看不到？→ (看到了没有, 说明)"""
    sv = {s["key"]: s for s in blpages.services(v, True)}
    if any(g["kind"] == "login" for g in who):
        k = {g["id"] for g in who}
        L = [q for s, q in blpages.login_rows(v) if s.key in k]
        seen = [q for q in L if q["kind"] != "na" and not q.get("unreached") and q["word"] != "No recent data"]
        if not any(g["kind"] == "ip" for g in who):
            quiet = [q["last"]["t"] for q in L if q["word"] == "No recent data" and q.get("last")]          # 之前有查，后来停了
            return bool(seen), "" if len(seen) == len(L) else f"Login page: no check since {clock(max(quiet), v.now)}." if quiet else "Login page: Not available, no answer to this server yet."
    ips = [g["id"] for g in who if g["kind"] == "ip"]
    if ips:
        shut = [f"{v.core.label(i)} {blpath.port_words(L)}" for i in ips if (L := blpath.not_open(v.state, i))]
        L = [(i, blpages.no_data(v, "mail", i)) for i in ips if i in {n["ip"] for n in getattr(blpages.ext(v.cfg), "nodes", ())}]
        blank = [i for i in ips if blpages.no_data(v, "ip", i)]
        away = [i for i, w in L if w in ("Not open yet", "No data")]
        say = ". ".join(shut + [f"{v.core.label(i)} mail ports: no data yet" for i, w in L if w == "No data"] + ["Blacklist: no data, no list answered"] * bool(blank))
        return not (away and len(away) == len(ips) or len(blank) == len(ips)), say + "." * bool(say)
    if who:
        return True, ""
    if m["area"]:
        s = sv.get(m["area"])
        if not s or s["kind"] == "na":
            return False, (s["head"] + ": " + s["sub"] + ".") if s else ""
        return True, f"{s['seen']} of {s['total']} checked. The other {s['total'] - s['seen']}: Not available, port not open yet." if s["seen"] < s["total"] else f"{s['total']} checked."
    na = [s for s in sv.values() if s["kind"] == "na" and s["total"]]
    part = [s for s in sv.values() if s["kind"] != "na" and s["key"] in ("mail", "login") and s["seen"] < s["total"]]
    return any(s["kind"] != "na" for s in sv.values()), " ".join([f"{s['name']}: {s['head']}." for s in na] + [f"{s['name']}: {s['seen']} of {s['total']} can be checked." for s in part])


def ledger(v):
    """给 blpages.false_one 用"""
    if not hasattr(v, "_false"):
        try:
            v._false = dict(blreport.query(v.core, "SELECT inc, verdict FROM judged WHERE t>?", (v.now - 400 * 86400,)))
        except Exception:  # noqa  旧数据库没有这张表
            v._false = {}
    return v


def a_why(v, m, who):
    r = a_status(v, dict(m, ask="when"), who)
    ids = [str(g["id"]).lower() for g in who] or None
    L = blreport.query(v.core, "SELECT who,name,start,ended,fam,data FROM causes WHERE start<=? AND (ended IS NULL OR ended>=?) ORDER BY ended IS NULL DESC, t DESC LIMIT 60", (m["b"], m["a"]))
    for w, name, start, ended, fam, data in L:                  # 只拿问的那一类、那段时间的（没讲时间 = 最近 7 天）
        if r["kind"] == "bad" and ended:                        # 现在还有问题：不能拿已经好了的那一次来答
            continue
        if ids and str(w).lower() not in ids and str(name).lower() not in ids or not ids and m["area"] and CAUSE_AREA.get(fam) != m["area"]:
            continue
        try:
            d = json.loads(data)
        except ValueError:
            continue
        r["head"] = f"{name or w}: {str(d.get('head') or '').partition(': ')[2] or d.get('head') or 'no cause found'}"
        r["kind"] = "bad" if not ended else "ok" if d.get("end") == "found" else "warn"
        r["rows"] = [row(None, "ok", f"{x['name']}: " + ("; ".join(x.get("for") or []) or "possible, no proof yet"), "") for x in d.get("rows", []) if x.get("st") == "open"][:4] \
            + [row(None, "na", f"Not {x['name'][0].lower() + x['name'][1:]}: {x.get('why') or 'does not fit'}", "") for x in d.get("rows", []) if x.get("st") == "out"][:5]
        r["note"] = f"From {clock(start, v.now)}" + (f" to {clock(ended, v.now)}." if ended else ", still open.")
        break
    else:
        r["note"] = " ".join([r.get("note") or ""] * bool(r.get("note")) + ["No cause was worked out for this. What was measured is below."])
    r["links"] = r.get("links", []) + [("All causes", "/analysis/causes")]
    return r


def a_expiry(v, m, who):
    x = blpages.ext(v.cfg)
    L = [k for k in blreport.expiries(v.core, v.state, x, v.now) if not who or mine(who, k[2], k[2])]
    if m["area"] == "dns":
        L = [k for k in L if k[1] == "DNSSEC signature"]
    elif not who and m["area"] == "cert":
        L = [k for k in L if "certificate" in k[1]]
    elif not who and m["area"] == "domain":
        L = [k for k in L if k[1] == "Domain"]
    rows = [row(t, "bad" if t < v.now + 7 * 86400 else "warn" if t < v.now + 30 * 86400 else "ok", f"{kind}: {name}" + (f", {blreport.span(t - v.now)} left" if t > v.now else ", expired"), "") for t, kind, name, _ in L[:12]]
    if not L:
        return {"head": "No expiry date on record for this.", "kind": "na", "rows": [], "links": [("Certificates", "/service/cert")]}
    t, kind, name, _ = L[0]
    return {"head": f"{name}: {kind[0].lower() + kind[1:]} " + (f"expires {clock(t, v.now)}, {blreport.span(t - v.now)} left." if t > v.now else f"expired {clock(t, v.now)}."), "kind": rows[0][1], "rows": rows,
            "links": [("Certificates", "/service/cert"), ("Next 7 days", "/analysis/week")]}


def a_listed(v, m, who):
    ids, rows, info = {g["id"] for g in who if g["kind"] == "ip"}, [], 0
    have = {t.ip for t in v.core.targets if "dnsbl" in t.checks and (not ids or t.ip in ids)}
    been = dict(blreport.query(v.core, "SELECT ip,t FROM checked"))
    new = have - set(been) if been else set()                   # 刚加的，还没查过第一次
    every = re.sub(r"\D", "", next((str(c) for _, _, f, c in fields(v.cfg) if f.key == "dnsbl_minutes"), "")) or 60
    late = [been[ip] for ip in have if ip in been and v.now - been[ip] > max(7200, 180 * int(every))]     # 停了很久没再查的，旧结果不能当成现在没事
    if not have:
        return {"head": f"{who[0]['name']}: the blacklist check is off, so there is no result." if ids else "No address is checked for blacklists.", "kind": "na", "rows": [], "links": [("Targets", "/targets")]}
    for ip, zs in (v.state.get("dnsbl") or {}).items():
        if ip not in have:
            continue
        for z, d in zs.items():
            low = z in v.core.info_only
            info += low
            rows.append(row(d.get("since"), "na" if low else "bad" if z in v.core.major else "warn", f"{v.core.label(ip)}: {v.core.dnsbls.get(z, z)}" + (", for information only" if low else ""), ui.turl(ip)))
    n = len(rows) - info
    blank = {ip for ip in have - new if not blreport.answered(v.core, v.state, ip)[0]}           # 没有一个名单回答：不能说没有上名单
    if not n and blank and blank == have - new:
        return {"head": "Blacklist: no data. No list gave an answer in the last check.", "kind": "na", "rows": rows, "links": [("Health", "/health")]}
    if not blpages.health_of(v).last or new == have:
        return {"head": "No blacklist result yet.", "kind": "na", "rows": [], "links": [("Health", "/health")]}
    off = [v.core.dnsbls.get(z, z) for z in v.state.get("zones_off") or []]
    ask = blreport.plural(len(have - new - blank), "address", "addresses")
    return {"head": f"{blreport.plural(n, 'blacklist entry', 'blacklist entries')} for {ask}." if n else f"Not on any blacklist that counts, {ask} checked" + (f", but the last check {'' if len(late) == len(have) else f'of {len(late)} '}was {blreport.span(v.now - max(late))} ago." if late else "."), "kind": "bad" if n else "warn" if late else "ok", "rows": sorted(rows, key=lambda x: x[1] == "na"),
            "links": [("Targets", "/targets")], "note": " ".join([f"{blreport.plural(len(blank), 'address', 'addresses')}: no data."] * bool(blank) + [f"No answer now from: {', '.join(off[:6])}. Not counted as clean."] * bool(off) + [f"The last check {'' if len(late) == len(have) else f'of {len(late)} of them '}was {blreport.span(v.now - max(late))} ago." if late else ""] * bool(late and n) + [f"{blreport.plural(len(new), 'new address', 'new addresses')} not checked yet."] * bool(new))}


def a_changed(v, m, who):
    rows = []
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(v.core.state_file)), "settings-log.jsonl"), encoding="utf-8") as f:
            for ln in f:
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if m["told"] and not m["a"] <= r["t"] <= m["b"]:
                    continue
                show = lambda x: "default" if x in (None, "") else "set" if isinstance(x, dict) else str(x)[:80]      # noqa: E731
                rows += [row(r["t"], "na", f"{r['by']}: {c['label']}, {show(c['old'])} to {show(c['new'])}" + (" (undo)" if r.get("undo") else ""), "") for c in r["ch"][:6]]
    except FileNotFoundError:
        pass
    rows += [row(r["t"], "na", f"{r['by']}: {r['say']}", "") for r in log_read(v.cfg) if r.get("op") in ("add", "remove") and (not m["told"] or m["a"] <= r["t"] <= m["b"])]
    rows = sorted(rows, key=lambda x: -x[0])[:20]
    rows = sorted(rows + [row(d["start"], "na", f"{d.get('num') or 'CHG, no number yet'}: {d['title']}", blchg.PATH) for d in blchg.drafts(v.core) if d["start"] <= v.now and (not m["told"] or m["a"] <= d["start"] <= m["b"])], key=lambda x: -x[0])[:20]
    return {"head": f"{blreport.plural(len(rows), 'change')} on record" + (f" {span_words(m)}." if m["told"] else ", newest first.") if rows else "No settings change on record" + (f" {span_words(m)}." if m["told"] else "."),
            "kind": "na", "rows": rows, "links": [("Settings", "/settings")], "note": "Changes to the monitoring, and what was planned on the Changes page. Work on the servers without a CHG here is not recorded."}


def a_watched(v, m, who):
    c, lp = v.core, blpages.login_rows(v)
    if who:
        rows = [row(None, "ok", f'{c.label(g["id"])}: {", ".join(c.by_ip[g["id"]].checks)}' if g["id"] in c.by_ip else f'{g["name"]}: monitored', ui.turl(g["id"]) if g["id"] in c.by_ip else "") for g in who[:12]]
        return {"head": f"{who[0]['name']} is still monitored." if m.get("gone") else f"Yes, {who[0]['name']} is monitored.", "kind": "ok", "rows": rows}
    n = {k: sum(k in t.checks for t in c.targets) for k in blmon.ALL_CHECKS}
    P = blreport.plural
    rows = [row(None, "ok", f"{P(len(c.targets), 'address', 'addresses')}: " + ", ".join(f"{k} {x}" for k, x in n.items() if x), "/targets"), row(None, "ok", P(len(c.domains), "domain"), "/domains"),
            row(None, "ok", P(len(lp), "login page"), "/uptime"), row(None, "ok", P(len(c.dnsbls), "blacklist"), "/health")]
    return {"head": f"{P(len(c.targets), 'address', 'addresses')}, {P(len(c.domains), 'domain')} and {P(len(lp), 'login page')} are monitored.", "kind": "ok", "rows": rows}


def a_uptime(v, m, who):
    x = blpages.sla_info(v)
    rows = []
    if x.get("u"):
        import uptime_sla as sla
        ids, away = {g["id"] for g in who if g["kind"] == "login"}, 0
        for s, r in x["u"]["month"]["rows"]:
            if s.enabled and not ids and r["avail"] is None:
                away += 1
            elif s.enabled and (not ids or s.key in ids):
                rows.append(row(None, r["kind"] if r["kind"] in ("ok", "warn", "bad") else "na", f"{s.name}: " + (sla.pct(r["avail"]) + f", target {sla.tgt(r['target'])}" if r["avail"] is not None else "Not available"), "/uptime?s=" + urllib.parse.quote(s.key)))
        rows.sort(key=lambda k: ("bad", "warn", "ok", "na").index(k[1]))
        rows += [row(None, "na", f"{away} {'more ' if rows else ''}page{'s' if away != 1 else ''}: Not available", "/uptime")] if away else []
        if ids and rows:
            return {"head": rows[0][2] + " this month.", "kind": rows[0][1], "rows": rows, "links": [("Service levels", "/uptime/sla")]}
    return {"head": (f"Login pages this month: {x['head']}. " if x["avail"] is not None else f"Login pages: {x['head']}. ") + x["sub"].rstrip(".") + ".", "kind": x["kind"], "rows": rows, "links": [("Service levels", "/uptime/sla")]}


def a_mails(v, m, who):
    a, b = (m["a"], m["b"]) if m["told"] else (v.now - 86400, v.now)
    L = [k for k in blreport.query(v.core, "SELECT t,who,cat,level,text,sent FROM trail WHERE t BETWEEN ? AND ? ORDER BY t DESC LIMIT 200", (a, b)) if not who or mine(who, k[1], k[4])]
    first = (blreport.query(v.core, "SELECT MIN(t) FROM trail") or [(None,)])[0][0]
    if not first:
        return {"head": "No alert on record yet.", "kind": "na", "rows": [], "links": [("Alerts explained", "/analysis/alerts")]}
    rows = [row(t, lv if lv in ("ok", "warn", "bad") else "na", f"{w}: {tx}" + (f" ({s})" if s else ""), "/analysis/alerts") for t, w, _, lv, tx, s in L[:15]]
    hole = blreport.unseen(lambda s, p=(): blreport.query(v.core, s, p), max(a, min(first, b)), min(b, v.now))
    return {"head": f"{blreport.plural(len(L), 'alert')} decided {span_words(m) if m['told'] else 'in the last 24 hours'}." if L else f"No alert {span_words(m) if m['told'] else 'in the last 24 hours'}" + (f", but {gap_words(v, hole)}." if hole else "."), "kind": "na" if L else "warn" if hole else "ok", "rows": rows,
            "links": [("Alerts explained", "/analysis/alerts")], "note": " ".join(["In brackets: if it was mailed, and why or why not."] * bool(L) + [gap_words(v, hole, True)] * bool(L and hole) + [f"This record starts {clock(first, v.now)}."] * (first > a + 3600))}


def a_score(v, m, who):
    q = lambda s, a=(): blreport.query(v.core, s, a)            # noqa: E731
    try:
        r = blbrain.score(q, v.now - 30 * 86400, v.now)
        n = q("SELECT COUNT(DISTINCT key), COUNT(*), MAX(hour) FROM hourly")
        tuned = q("SELECT t,key,old,new,why FROM tuned ORDER BY t DESC LIMIT 5")
    except Exception:  # noqa
        ui.log.warning("webui: learning data not usable")
        r, n, tuned = None, [], []
    if not r or not n or not n[0][1]:
        return {"head": "Nothing learned yet. It needs a few days of results first.", "kind": "na", "rows": [], "links": [("Learning", "/analysis/learning")]}
    late = v.now - (n[0][2] + 1) * 3600
    rows = [row(None, "ok" if late < 3 * 3600 else "warn", f"Learning from {n[0][0]} checks, {n[0][1]} hourly results. Newest {blreport.span(max(60, late))} ago", ""),
            row(None, "na", f"Last 30 days: {r['right']} right, {r['wrong']} false, {r['missed']} missed, {r['unsure']} not sure", "/analysis/alerts")]
    rows += [row(t, "na", f"Changed by itself: {k}, {o} to {w}. {why}", "/analysis/learning") for t, k, o, w, why in tuned]
    head = f"{r['pct']:.0f}% of the alerts were right in the last 30 days." if r["pct"] is not None else f"Too early for a percentage: {r['right'] + r['wrong'] + r['missed']} judged, 10 needed."
    return {"head": head, "kind": "ok" if r["pct"] is None or r["pct"] >= 90 else "warn", "rows": rows, "links": [("Learning", "/analysis/learning")]}


# ---- 写好的文字
def a_write(v, m, who):
    items = [i for i in blpages.open_now(v)[0] if (mine(who, i["who"], i["text"]) if who else not m["area"] or area_of(i) == m["area"])]
    inc = [] if items else past(v, m, who)[::-1]
    if not items and not inc:
        return {"head": "Nothing open and no incident found to write about.", "kind": "na", "rows": [], "links": [("Incidents", "/incidents")]}
    if items:
        i = min(items, key=lambda x: (x["rank"], x.get("since") or v.now))
        T, name = texts(v, i), i.get("name") or i["who"]
        more = [row(k.get("since"), "bad" if k["level"] == "bad" else "warn", f'{k.get("name") or k["who"]}: {k["text"]}', PATH + "?" + urllib.parse.urlencode({"q": f"write a reply for {k['who']}"})) for k in items if k is not i][:6]
    else:
        T, name, more = inc_texts(v, inc[0]), inc[0].title(v.core), []
    return {"head": f"Ready to copy: {name}." + (" Other open problems are below." if more else ""), "kind": "na", "rows": more, "texts": T}


def incident_for(v, i):
    """这个问题对应的事故记录；没有就用问题本身的资料做一份"""
    whos = {str(k).lstrip("@").lower() for k in [i["who"]] + (i.get("whos") or [])}
    L = [k for k in blreport.incidents_between(v.core, v.now - 400 * 86400, v.now + 60) if not k.end and k.who.lstrip("@").lower() in whos]
    hit = [k for k in L if any(str(s[3])[:40] in i["text"] or i["text"][:40] in str(s[3]) for s in k.steps)] or L
    if hit:
        return hit[-1]
    kind = {"SMTP": "smtp", "DNS": "dns", "NS/SOA": "authoritative DNS", "Public DNS": "public DNS", "DNSSEC": "dnssec", "Blacklist": "dnsbl", "PTR": "ptr", "Mail server": "nodes", "Mail flow": "flow", "Website certificate": "sites",
            "Delegation": "wire", "Mail acceptance": "accept", "Login page": "login"}.get(i["cat"], "cert" if i["cat"].startswith("Cert ") else "mail" if i["cat"] in ("SPF", "DMARC", "DKIM", "MX") else i["cat"])
    t = i.get("since") or v.now
    return blreport.Incident(0, i["who"], t, None, i["level"], json.dumps({"open": {"x": i["text"]}, "steps": [[t, i["level"], kind, i["text"]]]}))


def customer(i, sure=True):
    """给客户的英文。只有固定句子和时间，不带 IP、主机名、内部名称"""
    k = next((x for x in i.kinds if x in blreport.OUTSIDE), "dnssec" if "dnssec" in i.kinds else "")
    svc, impact = ("the DNS service", "Some users may not be able to open the website or send email to the domain.") if k == "dnssec" else blreport.OUTSIDE.get(k, ("", ""))
    if not svc:
        return ""
    w = lambda t: time.strftime("%d %b %Y, %I:%M %p", time.localtime(t)).lstrip("0").replace(", 0", ", ")      # noqa: E731
    L = ["Dear Customer,", "", f"We detected an issue affecting {svc} on {w(i.start)} ({blmon.TZ_LABEL}).", impact, ""]
    L += [f"The service has been back to normal since {w(i.end)}. Please try again and let us know if you still see any problem."] if i.end else ["Our engineers are checking it now. We will update you once it is back to normal."]
    return "\n".join(L + ["", "Regards,", "Network Operations Centre"])


def network(v, i):
    """给 Network 的信：只有真的是线路不通才写"""
    text, who = i["text"], i["who"]
    p = re.search(r"\bport (\d+)", text)
    port = p.group(1) if p else "53" if i["cat"] in ("NS/SOA", "DNS") else ""
    m = re.match(r"(\S+) \(([0-9.]+)\)", text)
    name, ip = m.groups() if m else (i.get("name") or "", who if re.fullmatch(IP, who) else "")
    if blpath.MARK in text and ip and port:
        return blpath.letter(ip, name, port, i.get("since") or v.now, v.now, text)
    if ip and port and re.search(r"not (?:answering|reachable)|no longer reachable|timed out|no answer|refused", text, re.I):
        t = lambda x: time.strftime("%d %b %Y %H:%M", time.localtime(x)).lstrip("0")            # noqa: E731
        src = blpath.my_address()
        return "\n".join(["Hi team,", "", f"{name + ' (' + ip + ')' if name and name != ip else ip} port {port} not reachable from {src + ' (monitoring server)' if src else 'the monitoring server'}.",
                          f"First seen {t(i.get('since') or v.now)}. Last checked {t(v.now)}, still the same.", "", "Not confirmed yet if it is the server or the path.",
                          f"Pls help to check if any firewall or routing change was done, and if traffic to {ip} port {port} is dropped.", "", "Thanks"])
    return ""


def texts(v, i):
    """一个开着的问题 → [(代号, 标题, 说明, 文字)]"""
    k = incident_for(v, i)
    note = blreport.note_internal(v.core, k, blpages.ext(v.cfg), ())
    if not k.id:
        note = note.replace("Monitoring incident #0", "Monitoring alert")
    out = [("customer", "Reply to customer", "No server names or IP inside. Check the impact before you send.", customer(k) if i["level"] == "bad" else ""),
           ("network", "Message for Network", "Only facts we measured.", network(v, i)), ("note", "ServiceNow work note", "Internal only.", note)]
    return [x for x in out if x[3]]


def inc_texts(v, k):
    note = blreport.note_internal(v.core, k, blpages.ext(v.cfg), ())
    out = [("customer", "Reply to customer", "No server names or IP inside. Check the impact before you send.", customer(k)), ("note", "ServiceNow work note", "Internal only.", note if k.id else note.replace("Monitoring incident #0", "Monitoring alert"))]
    return [x for x in out if x[3]]


def text_cards(T, pre="w"):
    return '<style>.rtx textarea{field-sizing:content;max-height:70vh}</style><div class="grid eq rtx">' + "".join(
        f'<div class="card"><h3>{e(t)}</h3><div class="in"><div class="hint">{e(h)}</div><textarea id="{pre}{k}" readonly rows="{min(26, sum(1 + len(k_) // 62 for k_ in x.split(chr(10))) + 1)}" aria-label="{e(t)}" spellcheck="false">{e(x)}</textarea>'
        f'<div class="row"><button type="button" class="sec" data-copy="{pre}{k}">Copy</button></div></div></div>' for k, t, h, x in T) + "</div>"


# =========================================================================== 记忆和记录
def side(cfg, name):
    return blmon._side_path(cfg.core, name)


def memory_read(cfg):
    try:
        with open(side(cfg, "ask-memory.json"), encoding="utf-8") as f:
            d = json.load(f)
        return {"said": d.get("said") or {}, "lost": d.get("lost") or []} if isinstance(d, dict) else {"said": {}, "lost": []}
    except (OSError, ValueError):
        return {"said": {}, "lost": []}


def memory_change(cfg, fn):
    p = side(cfg, "ask-memory.json")
    with LOCK, open(p + ".lock", "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        d = memory_read(cfg)
        fn(d)
        d["said"] = dict(sorted(d["said"].items(), key=lambda x: -x[1].get("t", 0))[:500])
        d["lost"] = d["lost"][-50:]
        tmp = p + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, p)


def mask(s):
    """给别人看的版本：地址、域名、email、IP 都换掉"""
    s = re.sub(MAIL, "[email]", s, flags=re.I)
    s = re.sub(r"https?://\S+", "[address]", s, flags=re.I)
    s = re.sub(IP, "[IP]", s)
    return re.sub(HOST, "[name]", s, flags=re.I)


def log_path(cfg):
    return side(cfg, "ask-log.jsonl")


def log_read(cfg):
    out = []
    try:
        with open(log_path(cfg), encoding="utf-8") as f:
            for ln in f.readlines()[-300:]:
                try:
                    out.append(json.loads(ln))
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def log_add(cfg, rec):
    p = log_path(cfg)
    if os.path.exists(p) and os.path.getsize(p) > 1_000_000:           # 不会越来越大
        os.replace(p, p + ".1")
    with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


# =========================================================================== 3. 改动
REFUSE = {
    "dns": ("DNS alerts stay on.", "They cannot be switched off or muted here. If one is wrong, open it and check why.", [("Open problems", "/"), ("Alerts explained", "/analysis/alerts")]),
    "server": ("This page changes only the monitoring.", "It never touches servers, DNS records or the firewall. Open the problem to get the commands and the message for Network.", [("Open problems", "/")]),
    "self": ("Restarting the monitoring is done on the server.", "Run: systemctl restart blmon-daemon blmon-webui", [("Health", "/health")]),
    "account": ("Accounts and passwords are not changed on this page.", "Run it on the monitoring server. To add someone who can only look: blmon-user add NAME view. To change a password: blmon-setpass", []),
    "program": ("This needs new code.", "Copy the text below and send it with your request. Addresses and names are taken out.", []),
}


def full(st, text, rev, name, val):
    """整张表单：其他照旧，只换一个"""
    return dict(st.current(text), rev=rev, **{name: val})


def offer(v, m):
    """改动给人看 → {ok, table, effect, form}。这里什么都不改"""
    st = ui.SETTINGS_PAGES[m["path"]](v.cfg)
    text, rev = st.read()
    form = full(st, text, rev, m["name"], m["value"])
    effect, ch, ok = st.preview_html(text, form)
    return {"ok": ok and not st.write_problem(), "same": not ch and "ferr" not in effect, "table": st.change_table(ch) if ch else "", "effect": effect, "rev": rev, "stop": st.write_problem()}


def post(cfg, res, sess, f, ip):
    """→ (种类, 文字, 去哪里)。只有这里列出的几种；其他一律不做"""
    do, q = f.get("do", ""), (f.get("q") or "")[:MAXQ]
    here = PATH + ("?" + urllib.parse.urlencode({"q": q}) if q else "")
    user = sess["user"]
    if do == "save":
        path, name = f.get("path", ""), f.get("name", "")
        if path not in ui.SETTINGS_PAGES:
            return "err", "Not saved: this setting is not known", here
        st = ui.SETTINGS_PAGES[path](cfg)
        text, _ = st.read()
        if name not in {x.name for x in st.fields(text)}:
            return "err", "Not saved: this setting is not known", here
        ch = st.save(user, full(st, text, f.get("rev", ""), name, f.get("value", "")))
        rid = next((r["id"] for r in st.history(5) if r["by"] == user), "")
        log_add(cfg, {"id": secrets.token_hex(6), "t": round(time.time()), "by": user, "op": "set", "path": path, "rid": rid, "say": "; ".join(f"{c['label']}: {c['old'] or 'default'} to {c['new'] or 'default'}" for c in ch), "q": q})
        return "ok", "Saved: " + ch[0]["label"], PATH
    if do in ("add", "remove"):
        spec = (f.get("target") or "").strip()
        _, key = blmon.target_key(spec)
        lines = target_lines(cfg, key)
        if do == "add":
            if lines:
                return "err", f"{key} is monitored already", here
            items, errs = ui.validate_add(cfg, res, {"target": key, "name": f.get("label", "")})
            if errs:
                return "err", "; ".join(errs), here
            ui.save_history(cfg, user, "add-" + key)
            for s, line in items:
                blmon.targets_add(cfg.core.targets_file, s, line)
            say = f"{key} added to monitoring"
            rec = {"op": "add", "target": key, "line": ""}
        else:
            if not lines:
                return "err", f"{key} has no line of its own. If it is inside a monitored range, remove it on the Targets page", here
            ui.save_history(cfg, user, "remove-" + key)
            r, _ = blmon.targets_remove(cfg.core.targets_file, key)
            if r == "absent":
                return "err", f"{key} is not in the target list", here
            say = f"{key} removed from monitoring"
            rec = {"op": "remove", "target": key, "line": lines[0], "how": r}
        log_add(cfg, dict(rec, id=secrets.token_hex(6), t=round(time.time()), by=user, say=say, q=q))
        return "ok", say, PATH
    if do == "undo":
        r = next((x for x in log_read(cfg) if x.get("id") == f.get("id")), None)
        if not r or any(x.get("undo") == r["id"] for x in log_read(cfg)):
            return "err", "This was undone already, or it is too old", PATH
        if r["op"] == "set":
            ui.SETTINGS_PAGES[r["path"]](cfg).revert(user, r["rid"])
        elif r["op"] == "add":
            ui.save_history(cfg, user, "undo-" + r["target"])
            blmon.targets_remove(cfg.core.targets_file, r["target"])
        else:
            if target_lines(cfg, r["target"]):
                return "err", f"{r['target']} is monitored again already", PATH
            ui.save_history(cfg, user, "undo-" + r["target"])
            blmon.targets_add(cfg.core.targets_file, r["target"], r["line"])
        log_add(cfg, {"id": secrets.token_hex(6), "t": round(time.time()), "by": user, "op": "undo", "undo": r["id"], "say": "Undo: " + r["say"]})
        return "ok", "Undone: " + r["say"], PATH
    if do == "teach":
        v = ui.View(cfg)
        k = sig(v, q)
        path, name, ask = f.get("path", ""), f.get("name", ""), f.get("ask", "")
        if len(k) < 4:
            return "err", "Too short to remember", here
        if ask in ASK:
            rec = {"ask": ask, "area": f.get("area", "") if f.get("area") in AREA else ""}
        elif any((p, x.name) == (path, name) for p, _, x, _ in fields(cfg)):
            rec = {"path": path, "name": name}
        else:
            return "err", "Not remembered: this choice is not known", here

        def put(d):
            d["said"][k] = dict(rec, t=round(time.time()), by=user, q=mask(q))
            d["lost"] = [x for x in d["lost"] if x.get("q") != mask(q)]
        memory_change(cfg, put)
        return "ok", "Noted. Next time I know this one", here
    if do in ("yes", "no"):                       # 系统提议的：做什么以清单里那一条为准，不看表单
        back = "/analysis/learning" if f.get("from") == "learning" else PATH
        d = next((d for d in proposals(cfg) if d["id"] == f.get("id")), None)
        if not d or do == "yes" and not d.get("act"):
            return "err", "This suggestion is not in the list any more", back
        if do == "no":
            blmgr.decline(cfg.core, d, user, time.time())
            return "ok", "Ok, will not ask again unless there is a lot more evidence", back
        a = dict(d["act"], q=d["title"])
        if a["do"] == "save":
            st = ui.SETTINGS_PAGES[a["path"]](cfg)
            a["rev"] = st.read()[1]
        k, say, _ = post(cfg, res, sess, a, ip)
        return k, say + (". Undo is on the Ask page" if k == "ok" else ""), back
    if do == "case-add":
        try:
            blcase.add(cfg.core, user, f, blchg.SECRET)
        except ValueError as x:
            return "err", str(x), here
        return "ok", "Saved. It is found next time you ask", here
    if do == "case-remove":
        if not any(x["id"] == f.get("id") for x in blcase.own(cfg.core)):
            return "err", "This note is gone already", here
        blcase.remove(cfg.core, f["id"])
        return "ok", "Note removed", here
    if do == "forget":
        memory_change(cfg, lambda d: d["said"].pop(f.get("key", ""), None))
        return "ok", "Forgotten", PATH
    return "err", "Nothing was changed", here


def proposals(cfg):
    """现在还算数的提议（拒绝过的、已经做了的不算）"""
    L = ((blmon.load_state(cfg.core.state_file) or {}).get("manager") or {}).get("L") or []
    return [d for d in blmgr.wanted(cfg.core, L) if d["id"].startswith(("ask:", "need:")) and not (d.get("act") and stale(cfg, d["act"]))]


def stale(cfg, a):
    """已经做过了：清单 10 分钟才重算一次，按了 Yes 不会还留在画面上"""
    if a["do"] in ("add", "remove"):
        return bool(target_lines(cfg, a["target"])) == (a["do"] == "add")
    st = ui.SETTINGS_PAGES[a["path"]](cfg)
    return str(st.current(st.read()[0]).get(a["name"], "")).replace(" ", "") == a["value"].replace(" ", "")


def yes_no(sess, d, src=""):
    """Yes / No 两个按钮"""
    b = (f'<button name="do" value="yes">Yes, {e((d["todo"][0].lower() + d["todo"][1:]).partition(". ")[0])}</button> ' if d.get("act") else "") + '<button class="sec" name="do" value="no">' + ("No" if d.get("act") else "Not needed") + "</button>"
    return f'<form method="post" action="{PATH}" style="margin:0">{hidden(sess, id=d["id"], **({"from": src} if src else {}))}<div class="row">{b}</div></form>'


def offers_card(cfg, sess, can):
    L = [d for d in proposals(cfg) if d["id"].startswith("ask:")]
    li = "".join(f'<div class="in" style="border-top:1px solid var(--line)"><b>{e(d["title"])}</b><p style="margin:4px 0">{e(d["why"].rstrip("."))}.</p>' + (f'<div class="hint">{e(d["cost"])}</div>' if d.get("cost") else "")
                 + (f'<div class="row"><a class="btn2" href="{e(d["link"])}">Prepare it</a></div>' if d.get("link") and not d.get("act") else "") + (yes_no(sess, d) if can else "") + "</div>" for d in L[:4])
    more = f'<div class="in"><a href="/analysis/learning">{len(L) - 4} more</a></div>' if len(L) > 4 else ""
    return f'<div class="card" style="margin-top:14px"><h3>Suggestions</h3>{li}{more}</div>' if li else ""


def target_lines(cfg, key):
    """targets.conf 里属于这个地址自己的那一行"""
    out = []
    with open(cfg.core.targets_file, encoding="utf-8") as fh:
        for x in fh:
            p = x.partition("#")[0].split()
            if p and not p[0].startswith("!"):
                try:
                    if blmon.target_key(p[0])[1] == key:
                        out.append(x.rstrip("\r\n"))
                except ValueError:
                    continue
    return out


# =========================================================================== 页面
CSS = """<style>.askb{display:flex;gap:10px;margin:4px 0 10px}.askb input{flex:1;min-width:0;font:inherit;font-size:17px;padding:13px 15px}.askb button{padding:0 22px}
.tryit{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 18px}.tryit a{border:1px solid var(--line);border-radius:4px;padding:6px 11px;font-size:14px;color:var(--mut);text-decoration:none}.tryit a:hover{color:var(--ink);border-color:var(--mut)}
.ans h2{margin:8px 0 4px;font-size:21px;line-height:1.35;overflow-wrap:anywhere}.ans .rs{list-style:none;margin:12px 0 0;padding:0}.ans .rs li{display:grid;grid-template-columns:122px minmax(0,1fr);gap:12px;padding:9px 0;border-top:1px solid var(--line)}
.ans .rs.nt li{grid-template-columns:minmax(0,1fr)}.ans .rs time{color:var(--mut);font-size:13px;padding-top:2px}.ans .rs a,.ans .rs span{overflow-wrap:anywhere}.ans .rs a{color:inherit;text-decoration:none}.ans .rs a:hover{text-decoration:underline}
.ans .rs li.bad a,.ans .rs li.bad span{color:var(--bad)}.ans .rs li.warn a,.ans .rs li.warn span{color:var(--warn)}.ans .rs li.na span{color:var(--mut)}.ans .lk{margin-top:12px;display:flex;gap:8px;flex-wrap:wrap}
.pick{display:grid;gap:8px;margin-top:12px}.pick form{margin:0}.pick button{width:100%;text-align:left;white-space:normal;padding:10px 14px}.ask-v{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:12px}.ask-v input,.ask-v select{max-width:360px}
@media(max-width:640px){.ans .rs li{grid-template-columns:1fr;gap:2px}.askb button{padding:0 16px}}</style>"""
TRY = ("昨晚 mail 有没有问题？", "dns2 几时开始不通？", "哪张证书快到期？", "帮我写回复给客户", "早报改成 9 点和 21 点", "监控 203.0.188.90")
TRY_EN = ("Any mail problem last night?", "What is wrong now?", "Which certificate expires next?", "Who changed the settings?", "Change the status report to 9 am and 9 pm", "Write a work note")


def hidden(sess, **kv):
    return f'<input type="hidden" name="csrf" value="{e(sess["csrf"])}">' + "".join(f'<input type="hidden" name="{k}" value="{e(x)}">' for k, x in kv.items())


def meant(m):
    """听成了什么，写出来，人一眼就知道有没有听错"""
    L = [g["name"] for g in m["got"][:4]] or ([AREA_NAME[m["area"]]] if m["area"] else [])
    if m["told"]:
        L.append(m["words"])
    return ", ".join(L)


def rows_html(v, rows):
    li = "".join(f'<li class="{k}"><time>{e(clock(t, v.now)) if t else ""}</time>' + (f'<a href="{e(u)}">{e(x)}</a>' if u else f"<span>{e(x)}</span>") + "</li>" for t, k, x, u in rows)
    return f'<ul class="rs{"" if any(r[0] for r in rows) else " nt"}">{li}</ul>' if li else ""


def links_html(L):
    return '<div class="lk">' + "".join(f'<a class="btn2" href="{e(u)}">{e(t)}</a>' for t, u in dict.fromkeys(L)) + "</div>" if L else ""


def box(inner):
    return f'<div class="card ans"><div class="in">{inner}</div></div>'


def change_card(v, sess, m, q, can):
    """改动给人看，Confirm 才存"""
    o = offer(v, m)
    if o["same"]:
        return box(f'{ui.pill("No change", "na")}<h2>{e(m["title"])}: {e(m["cur"] or "not set")} already.</h2>')
    h = f'{ui.pill("Not saved yet", "warn")}<h2>{e(m["title"])}</h2><div class="hint">{e(m["page"])}</div>' + o["table"] + (f'<div style="margin-top:10px">{o["effect"]}</div>' if o["effect"] else "")
    if o["stop"]:
        h += f'<div class="msg err">{e(o["stop"])}</div>'
    if o["ok"] and can:
        h += f'<form method="post" action="{PATH}">{hidden(sess, path=m["path"], name=m["name"], value=m["value"], rev=o["rev"], q=q)}<div class="row"><button name="do" value="save">Confirm</button> <a class="btn2" href="{PATH}">Cancel</a></div></form>'
    return box(h + ("" if can else '<p class="hint">Your account can look but not change.</p>'))


def reply(v, sess, q, can):
    """一句话 → 页面上的回应"""
    mem = memory_read(v.cfg)
    m = understand(v, q, mem["said"])
    do = m["do"]
    pill = {"ok": ("OK", "ok"), "warn": ("Warning", "warn"), "bad": ("Problem", "bad"), "na": ("Info", "na")}
    if do == "answer":
        r = answer(v, m)
        h = (f'<div class="msg err">{e(r["old"])}</div>' if r.get("old") else "") + ui.pill(*pill.get(r["kind"], pill["na"])) + f'<h2>{e(r["head"])}</h2>' + (f'<div class="hint">About: {e(meant(m))}</div>' if meant(m) else "")
        if r.get("add") and can and r["add"]["kind"] == "ip":
            r["links"] = [(f"Monitor {r['add']['id']}", PATH + "?" + urllib.parse.urlencode({"q": f"monitor {r['add']['id']}"}))]
        h += rows_html(v, r["rows"]) + (f'<p class="hint">{e(r["note"])}</p>' if r.get("note") else "") + links_html(r["links"])
        more = blcase.cards(v, r["cases"], blpages.open_now(v)[0], area_of, sess, PATH, can) if r.get("cases") else ""
        return box(h) + (text_cards(r["texts"]) if r.get("texts") else "") + more + (blcase.form(sess, PATH, q) if r.get("form") and can else "")
    if do == "chg":
        return box("<h2>Write a change</h2><p>The Changes page prepares the whole CHG from this sentence.</p>" + links_html([("Prepare it", blchg.PATH + "?" + urllib.parse.urlencode({"q": q}, quote_via=urllib.parse.quote))]))
    if do == "change":
        return change_card(v, sess, m, q, can)
    if do == "ask_value":
        f = m["field"]
        unit = f' <span class="muted">{e(f.opt["unit"])}</span>' if f.opt.get("unit") else ""
        if f.kind == "choice":
            box_ = "<select name=\"value\">" + "".join(f'<option value="{e(c)}"{" selected" if str(c) == m["cur"] else ""}>{e(n)}</option>' for c, n in f.opt["choices"]) + "</select>"
        elif f.kind == "bool":
            box_ = '<select name="value"><option value="yes">On</option><option value="no">Off</option></select>'
        else:
            box_ = f'<input type="text" name="value" value="{e(m["cur"])}" aria-label="New value" maxlength="500">'
        shown = {"yes": "on", "no": "off"}.get(m["cur"], m["cur"]) if f.kind == "bool" else m["cur"]
        return box(f'<h2>{e(m["title"])}: change to what?</h2><div class="hint">Now: {e(shown or "not set")}{" " + e(f.opt["unit"]) if f.opt.get("unit") and shown else ""}. {e(f.opt.get("help") or "")}</div>'
                   f'<form method="get" action="{PATH}" class="ask-v"><input type="hidden" name="p" value="{e(m["path"])}"><input type="hidden" name="f" value="{e(m["name"])}"><input type="hidden" name="q" value="{e(q)}">{box_}{unit}<button>Next</button></form>')
    left = f'<p class="hint">Only this one. Not in this change: {e(", ".join(m["more"][:5]))}. Ask again for it.</p>' if m.get("more") else ""
    if do == "state":
        if m["opts"]:
            _, p, n, f, c = m["opts"][0]
            now_ = {"yes": "on", "no": "off"}.get(c, c) if f.kind == "bool" else c
            return box(f'{ui.pill("No change", "na")}<h2>{e(f.title)}: {e(now_ or "not set")}{" " + e(f.opt["unit"]) if f.opt.get("unit") and now_ else ""}</h2><div class="hint">{e(n)}. Nothing was changed.</div>' + links_html([(n, p)]))
        g = m["who"][0] if m["who"] else None
        return box(ui.pill("No change", "na") + (f"<h2>{e(g['name'])} stays monitored.</h2>" if g else "<h2>Nothing was changed.</h2>") + links_html([("Targets", "/targets")] if g and g["kind"] == "ip" else [("Settings", "/settings")]))
    if do == "target":
        k, own = m["target"], target_lines(v.cfg, m["target"])
        if m["op"] == "add" and own:
            return box(f'{ui.pill("No change", "na")}<h2>{e(v.core.label(k))} is monitored already.</h2>' + links_html([("Open", ui.turl(k))]))
        if m["op"] == "remove" and not own:
            return box(f'<h2>{e(k)} has no line of its own, so nothing can be removed here.</h2>' + links_html([("Targets", "/targets")]))
        if m["op"] == "add":
            net = blmon.target_key(k)[0]
            stop = f"{k} is a private or reserved address. Blacklists never list it." if not (net.network_address.is_global and net.broadcast_address.is_global) else \
                f"Range too large, the maximum is /{v.cfg.min_prefix}." if net.prefixlen < v.cfg.min_prefix else ""
            if stop:
                return box(f"<h2>Cannot add this one.</h2><p>{e(stop)}</p>")
        t = f"Start monitoring {k}" if m["op"] == "add" else f"Stop monitoring {v.core.label(k) if k in v.core.by_ip else k}"
        what = "Checked for blacklists and PTR. These only look things up in DNS, nothing connects to the server." if m["op"] == "add" else "No more checks and no more alerts for this address."
        if m["op"] == "remove" and k in v.core.by_ip and "dns" in v.core.by_ip[k].checks:
            h = REFUSE["dns"]
            return box(f"<h2>{e(h[0])}</h2><p>{e(k)} is one of our name servers. Remove it on the Targets page if the server is really gone.</p>" + links_html([("Targets", "/targets")]))
        label = f'<div class="ask-v"><input type="text" name="label" value="{e(m.get("label", ""))}" placeholder="Name, blank = use PTR" aria-label="Name" maxlength="60"></div>' if m["op"] == "add" else ""
        return box(f'{ui.pill("Not saved yet", "warn")}<h2>{e(t)}</h2><p>{e(what)}</p>{left}' + (f'<form method="post" action="{PATH}">{hidden(sess, target=k, q=q)}{label}<div class="row"><button name="do" value="{m["op"]}">Confirm</button> <a class="btn2" href="{PATH}">Cancel</a></div></form>'
                                                                                          if can else '<p class="hint">Your account can look but not change.</p>'))
    if do == "mute":
        return box(f'<h2>Mute {e(m["label"])}</h2><p>Set it on its own page, with an end time. An alert is sent if it is still open when the time is over.</p>{left}' + links_html([("Open", ui.turl(m["target"]))] if m["target"] in v.core.by_ip else [("Targets", "/targets")]))
    if do == "page":
        return box("<h2>Add a login page</h2><p>The page is opened once from this server before it is saved, so it needs its own form.</p>" + links_html([("Add login page", "/settings/pages?new=1")]))
    if do == "refuse":
        head, txt, L = REFUSE[m["why"]]
        h = f"<h2>{e(head)}</h2><p>{e(txt)}</p>" + links_html(L)
        return box(h) + (text_cards([("new", "Request for a new version", "Send this to the person who maintains the program.", f"Request for NOC Monitoring v{blmon.APP_VERSION}\n\n{mask(q)}\n\nAsked on the Ask page, {clock(v.now, v.now)}. This is not something a setting can change.")]) if m["why"] == "program" else "")
    # 听不懂 / 有几个可能：让人选，选了就记住
    if do == "unknown":
        x = mask(q)
        if not any(k.get("q") == x for k in mem["lost"]):
            memory_change(v.cfg, lambda d: d["lost"].append({"q": x, "t": round(v.now)}))
    opts = [(f"{n}: {f.title}", f"now {c or 'not set'}", {"path": p, "name": f.name}) for _, p, n, f, c in m["opts"]]
    if do == "unknown":
        opts += [("What is wrong now", "", {"ask": "status"}), ("What happened in that time", "", {"ask": "when"}), ("Which one expires next", "", {"ask": "expiry"}), ("Who changed what", "", {"ask": "changed"})]
    b = "".join(f'<form method="post" action="{PATH}">{hidden(sess, q=q, **kv)}<button class="sec" name="do" value="teach">{e(t)}' + (f' <span class="muted">{e(s)}</span>' if s else "") + "</button></form>" for t, s, kv in opts) if can else ""
    head = "Which one do you mean?" if do == "choose" else "I do not understand this one."
    sub = "Pick one. I will remember it for next time." if can else "Try other words."
    return box(f'<h2>{head}</h2><div class="hint">{"Nothing was changed. " if do == "unknown" else ""}{sub}</div><div class="pick">{b}</div>')


def page(v, sess, flash, nonce, P, can=True):
    q = (P.get("q") or "").strip()[:MAXQ]
    out = ""
    if q or P.get("f"):
        try:
            if P.get("f"):                  # 从 “改成什么” 那一步来的：设置已经选好，只差值
                hit = next(((p, n, f, c) for p, n, f, c in fields(v.cfg) if (p, f.name) == (P.get("p"), P["f"])), None)
                out = box("<h2>This setting is not known.</h2>") if not hit else ""
                if hit:
                    m = {"do": "change", "path": hit[0], "page": hit[1], "name": hit[2].name, "title": hit[2].title, "cur": hit[3], "value": (P.get("value") or "")[:500]}
                    out = change_card(v, sess, m, q, can)
            else:
                out = reply(v, sess, q, can)
        except Exception as x:  # noqa  一句奇怪的话不能让这一页打不开
            ui.log.exception("webui: ask page failed")
            out = box(f"<h2>This one could not be answered ({e(type(x).__name__)}).</h2><p>Nothing was changed.</p>")
    tr = "".join(f'<a href="{PATH}?{e(urllib.parse.urlencode({"q": t}))}">{e(t)}</a>' for t in TRY[:3] + TRY_EN[4:] + TRY_EN[1:3])
    L = log_read(v.cfg)
    done, last = {x.get("undo") for x in L}, [x for x in L if x.get("op") in ("set", "add", "remove")][::-1][:8]
    hist = "".join(f'<tr><td class="mono">{e(clock(x["t"], v.now))}</td><td>{e(x["by"])}</td><td class="wrap">{e(x["say"])}</td><td>'
                   + ('<span class="muted">Undone</span>' if x["id"] in done else f'<form method="post" action="{PATH}" style="margin:0">{hidden(sess, id=x["id"])}<button class="sec" name="do" value="undo">Undo</button></form>' if can else "") + "</td></tr>" for x in last)
    mem = memory_read(v.cfg)
    said = sorted(mem["said"].items(), key=lambda x: -x[1].get("t", 0))[:12]
    names = {(p, f.name): f.title for p, _, f, _ in fields(v.cfg)} if said else {}
    learned = "".join(f'<tr><td class="wrap">{e(x.get("q", ""))}</td><td class="wrap">{e(names.get((x.get("path"), x.get("name"))) or {"status": "What is wrong", "when": "What happened", "expiry": "Expiry dates", "changed": "Who changed what"}.get(x.get("ask"), "Question"))}</td><td>'
                      + (f'<form method="post" action="{PATH}" style="margin:0">{hidden(sess, key=k)}<button class="sec" name="do" value="forget">Forget</button></form>' if can else "") + "</td></tr>" for k, x in said)
    body = (CSS + ui.SET_CSS + ui._msgs(flash) + f'<h2 style="margin-bottom:8px">Ask</h2><form method="get" action="{PATH}" class="askb"><input type="text" name="q" value="{e(q)}" maxlength="{MAXQ}" placeholder="Ask or request, 中文 or English" aria-label="Ask or request" autocomplete="off"{"" if q else " autofocus"}><button>Go</button></form>'
            + (out or f'<div class="tryit">{tr}</div><p class="hint">Answers come from what this server measured. A change is shown first, and saved only after Confirm.</p>')
            + ("" if out else offers_card(v.cfg, sess, can))
            + (f'<div class="card" style="margin-top:14px"><h3>Changed here</h3><div class="scroll"><table class="cards"><tr><th>When</th><th>Who</th><th>Change</th><th></th></tr>{hist}</table></div></div>' if hist else "")
            + (f'<div class="card" style="margin-top:14px"><h3>Words you taught me</h3><div class="scroll"><table class="cards"><tr><th>You say</th><th>It means</th><th></th></tr>{learned}</table></div></div>' if learned else ""))
    return ui.page("Ask · NOC Monitoring", body, sess["user"], sess["csrf"], PATH, nonce)


