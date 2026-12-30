#!/usr/bin/env python3
"""
blmon.py - 自建 IP 黑名单 (DNSBL) 与邮件/DNS 服务器健康监控（免费、无数量上限）

功能
  * DNSBL：约 40 个黑名单，新列入会二次确认后才告警；Spamhaus 返回码自动解读；附解封链接
  * PTR：反向解析是否存在、正反向是否一致 (FCrDNS)、是否等于你期望的主机名
  * SMTP：25 端口是否可连、banner 主机名是否与 PTR 一致
  * DNS：DNS 服务器 53 端口是否有响应
  * AUTHDNS（v4.2）：直接向每个权威 NS 发标准 DNS UDP 包问 SOA（纯标准库）：任一 NS 无响应 = CRITICAL，SOA serial 不一致 = WARNING
  * CERT：TLS 证书到期 / 已过期 / 无效（SMTP STARTTLS 25/587、465、443 等，纯标准库 ssl）
  * 邮件（第三期，全部远程只读，不登录任何邮件服务器）：
      handshake  SMTP 25/465/587 + IMAP 143/993 + POP3 110/995 完整握手、STARTTLS、明文 AUTH、EHLO/banner vs PTR、延迟
      tls        TLS 质量：TLS1.0/1.1 仍开启、弱加密套件
      relay      开放中继探测（只到 RCPT TO，绝不发 DATA；默认关闭）
      域名       SPF / DKIM / DMARC / MX / MTA-STS / TLS-RPT / DANE(TLSA) / 域名黑名单 (Spamhaus DBL、URIBL、SURBL)
      黑名单聚合：每个 IP 命中几个、其中几个是“重点”黑名单
  * 只在状态变化时告警；可选每日汇总、持续提醒、HTML 状态页
  * 告警方式：Telegram / 邮件 (SMTP) / Slack，可同时开启
  * IP 清单单独存放 (targets.conf)，可用命令行增删，自动从 PTR 学习名称
  * 可选：内网 Web 管理界面 webui.py（只监听 127.0.0.1，登录后网页增删监控对象）

依赖：Python 3.8+ 和 dnspython（AlmaLinux: dnf install python3-dns；或 pip3 install dnspython）
      v4.2 新增的权威 DNS / SOA 检查、超时控制等全部只用标准库（socket / struct / concurrent.futures），没有新增依赖

常用命令（-c 默认 /etc/blmon/blmon.ini）
  blmon.py                         正常运行（cron 每小时调用）
  blmon.py --add 1.2.3.4           添加 IP，自动读取当前 PTR 作为名称和期望 PTR
  blmon.py --add 1.2.3.4 --name SMTP-003 --checks dnsbl,ptr,smtp
  blmon.py --add 1.2.3.0/24        添加整个网段（只查黑名单）
  blmon.py --remove 1.2.3.4        从清单删除（若在某个网段内，则加入排除）
  blmon.py --list                  列出所有监控对象及当前状态
  blmon.py --check 1.2.3.4         立即完整检查单个 IP（含它勾选的邮件检查）
  blmon.py --check-domain example.com  立即检查一个发信域名（SPF/DKIM/DMARC/MX/MTA-STS/TLS-RPT/DANE/DBL）
  blmon.py --report                立即运行并发送一份完整汇总
  blmon.py --dry-run               只打印，不发告警、不写状态
  blmon.py --test-notify           发送测试告警
  blmon.py --selftest              检查每个 DNSBL 是否可用
  blmon.py --check-resolver        只读：本地解析器 / Spamhaus 是否能查（一行关键字，不含 IP）
  blmon.py --check-mail            只读：连接 SMTP、STARTTLS、登录，不发信（一行关键字）
  blmon.py --watchdog              自监控：太久没有成功运行就告警（systemd timer 每 30 分钟调用）
  blmon.py --check-authdns [-v]    立即向所有权威 NS 问一次 SOA，只输出一行关键字（-v 显示明细）
"""

import argparse
import base64
import calendar
import configparser
import contextlib
import csv
import datetime
import fcntl
import hashlib
import html
import io
import ipaddress
import json
import logging
import os
import random
import re
import shlex
import smtplib
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid, parseaddr

try:
    import dns.exception
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.resolver
    import dns.reversename
except ImportError:
    sys.exit("dnspython is missing: run  dnf install python3-dns  or  pip3 install dnspython")

log = logging.getLogger("blmon")

# 对外显示的名称（邮件标题、页眉、网页）。命令、路径、配置文件、服务名仍然是 blmon
APP_NAME = "NOC Monitoring & Reporting"
APP_KICKER = "NOC MONITORING & REPORTING"
APP_VERSION = "4.9.13"
TZ_LABEL = "MYT"   # 报告里所有时间的时区标签；[general] tz_label 可改
BANNER = None      # 公司横幅（JPEG/PNG 字节）；Config 加载。邮件里用 CID 内嵌，网页用 data URI，都不依赖外部链接
BANNER_CID = "noc-banner"
DRY_RUN = False    # --dry-run 时连自检告警也不发
TEST_TO = None     # v4.0 --to / --test-mail：本轮所有邮件只发到这里（标题加 [TEST]，不发 Telegram/Slack，不写状态）

# 返回这些地址表示“查询出错/被拒绝”，而不是“被列入”
# Spamhaus: 127.255.255.252 拼写错误, .254 公共/匿名解析器被拒, .255 查询过多
ERROR_NETS = [ipaddress.ip_network("127.255.255.0/24")]

ALL_CHECKS = ("dnsbl", "ptr", "smtp", "dns", "cert", "handshake", "tls", "relay")

SPAMHAUS_CODES = {
    "127.0.0.2": "SBL spam source",
    "127.0.0.3": "SBL CSS low-reputation sender",
    "127.0.0.4": "XBL infected/exploited host",
    "127.0.0.5": "XBL",
    "127.0.0.6": "XBL",
    "127.0.0.7": "XBL",
    "127.0.0.9": "DROP hijacked netblock",
    "127.0.0.10": "PBL (ISP says this IP should not send mail directly)",
    "127.0.0.11": "PBL (Spamhaus says this IP should not send mail directly)",
}

DELIST_URLS = {
    "zen.spamhaus.org": "https://check.spamhaus.org/results/?query={ip}",
    "b.barracudacentral.org": "https://barracudacentral.org/rbl/removal-request",
    "bl.spamcop.net": "https://www.spamcop.net/bl.shtml?{ip}",
    "dnsbl-1.uceprotect.net": "https://www.uceprotect.net/en/rblcheck.php?ipr={ip}",
    "dnsbl-2.uceprotect.net": "https://www.uceprotect.net/en/rblcheck.php?ipr={ip}",
    "dnsbl-3.uceprotect.net": "https://www.uceprotect.net/en/rblcheck.php?ipr={ip}",
    "bl.mailspike.net": "https://mailspike.org/iplookup.html",
    "psbl.surriel.com": "https://psbl.org/listing?ip={ip}",
}
# v4.2 智能申诉字典：按区域后缀匹配（同一家的子列表 / DQS 区域都指向同一个官方申诉页）。
# 先精确匹配 DELIST_URLS，再按这里的后缀匹配，都没有 = MXToolbox 黑名单详情页（GENERIC_URL）。
# SORBS 已于 2024 年 6 月关闭，NiX Spam (ix.dnsbl.manitu.net) 已于 2025 年 1 月关闭，故意不放，命中旧区域时走 MXToolbox。
DELIST_SUFFIX = (
    (("spamhaus.org", "spamhaus.net"), "https://check.spamhaus.org/results/?query={ip}"),
    (("barracudacentral.org",), "https://barracudacentral.org/rbl/removal-request"),
    (("spamcop.net",), "https://www.spamcop.net/bl.shtml?{ip}"),
    (("spfbl.net",), "https://spfbl.net/en/delist"),
    (("uceprotect.net",), "https://www.uceprotect.net/en/rblcheck.php?ipr={ip}"),
    (("surriel.com", "psbl.org"), "https://psbl.org/listing?ip={ip}"),
    (("mailspike.net", "mailspike.org"), "https://mailspike.org/iplookup.html"),
    (("spamrats.com",), "https://www.spamrats.com/bl"),
)
GENERIC_URL = "https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a{ip}"

PTR_TXT = {"ok": "OK", "missing": "no PTR", "mismatch": "PTR does not match forward DNS (FCrDNS failed)",
           "unexpected": "PTR differs from expected"}
SVC_TXT = {"up": "OK", "down": "unreachable", "banner_mismatch": "banner hostname differs from PTR",
           "blocked": "up, but blocked from this server"}
SVC_FINE = ("up", "blocked")           # blocked = 外面确认是好的，只是监控机到它的路不通（blpath.py）
CERT_TXT = {"ok": "OK", "expiring": "expiring soon", "expired": "expired", "invalid": "invalid certificate",
            "tls_error": "TLS handshake failed", "none": "TLS not offered", "busy": "not read, the server did not take our connection"}
CERT_BAD = ("expiring", "expired", "invalid", "tls_error")


def truthy(v):
    return str(v).strip().lower() in ("1", "yes", "true", "on")


def ipkey(ip):
    return ipaddress.ip_address(ip)


def now_str(ts=None):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts if ts else time.time()))


# =========================================================================== 监控对象
FAST_OK = {"smtp", "handshake", "dns"}     # 允许放进 5 分钟快检的检查（DNSBL 有 fair-use 限制，绝不放进来）


class Target:
    __slots__ = ("ip", "name", "expect_ptr", "checks")

    def __init__(self, ip, name="", expect_ptr="", checks=("dnsbl",)):
        self.ip, self.name, self.expect_ptr, self.checks = ip, name, expect_ptr, tuple(checks)

    def label(self):
        return f"{self.name} ({self.ip})" if self.name and self.name != self.ip else self.ip          # 人先认名字


def _first_field(line):
    body = line.split("#", 1)[0].strip()
    if not body:
        return ""
    try:
        return shlex.split(body)[0]
    except ValueError:
        return body.split()[0]


TARGET_LINE = {}   # v4.2.3：ip -> targets.conf 行号（parse_targets 填写）


def parse_targets(path):
    """
    targets.conf 每行:  IP或CIDR  [名称]  [期望PTR]  [检查项]
      - 用 "-" 占位；名称含空格请用引号
      - 期望PTR: 主机名 / auto（只要求正反向一致）/ -（不检查 PTR 值）
      - 检查项: dnsbl,ptr,smtp,dns,cert,handshake,tls,relay 的组合；单个 IP 默认 dnsbl,ptr；网段默认 dnsbl
      - 以 ! 开头表示排除，例如 !192.0.2.0/28
    单个 IP 行会覆盖其所在网段的默认设置。
    """
    nets, singles, excludes = [], {}, []
    TARGET_LINE.clear()    # v4.2.3：记录单个 IP 在 targets.conf 的行号，Key Infrastructure 按这个顺序显示
    if not os.path.exists(path):
        sys.exit(f"Target list not found: {path}")
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                parts = shlex.split(line)
                if parts[0].startswith("!"):
                    excludes.append(ipaddress.ip_network(parts[0][1:], strict=False))
                    continue
                net = ipaddress.ip_network(parts[0], strict=False)
            except Exception as e:  # noqa
                log.error("%s line %d cannot be parsed, ignored: %s (%s)", path, n, line, e)
                continue
            if net.version != 4:
                log.warning("IPv6 not supported yet, skipping %s", net)
                continue

            def get(i):
                return parts[i] if len(parts) > i and parts[i] != "-" else ""

            name, exp, checks = get(1), get(2), get(3)
            single = net.num_addresses == 1
            if checks:
                cl = [c.strip().lower() for c in checks.split(",") if c.strip()]
                bad = [c for c in cl if c not in ALL_CHECKS]
                if bad:
                    log.error("%s line %d has unknown checks %s, ignored", path, n, bad)
                cl = [c for c in cl if c in ALL_CHECKS]
            else:
                cl = ["dnsbl", "ptr"] if single else ["dnsbl"]
            if exp and "ptr" not in cl:
                cl.append("ptr")
            if single:
                ip = str(net.network_address)
                singles[ip] = Target(ip, name, exp, cl)
                TARGET_LINE.setdefault(ip, n)
            else:
                nets.append((net, cl))
    out = {}
    for net, cl in nets:
        for h in net.hosts():
            out[str(h)] = Target(str(h), "", "", cl)
    out.update(singles)
    for ex in excludes:
        for ip in [i for i in out if ipaddress.ip_address(i) in ex]:
            del out[ip]
    return [out[k] for k in sorted(out, key=ipkey)]


# =========================================================================== 配置
class Config:
    def __init__(self, path):
        self._ini_path = path
        cp = configparser.ConfigParser(interpolation=None, allow_no_value=True,
                                       inline_comment_prefixes=(";", "#"))
        cp.optionxform = str
        try:
            ok = cp.read(path, encoding="utf-8")
        except configparser.Error as e:          # 例如同一 section 里重复的键：一行说清楚，不甩 traceback
            sys.exit("CONFIG-ERROR " + " ".join(str(e).split()))
        if not ok:
            sys.exit(f"Cannot read config file: {path}")
        g = cp["general"] if cp.has_section("general") else {}
        self.roles = {k.strip(): (v or "").strip() for k, v in cp["mail.roles"].items() if (v or "").strip()} if cp.has_section("mail.roles") else {}
        self.handling = truthy((cp["webui"].get("handling") or "no") if cp.has_section("webui") else "no")
        base = os.path.dirname(os.path.abspath(path))
        self.targets_file = g.get("targets_file", "targets.conf")
        if not os.path.isabs(self.targets_file):
            self.targets_file = os.path.join(base, self.targets_file)
        self.state_file = g.get("state_file", "/var/lib/blmon/state.json")
        self.log_file = g.get("log_file", "")
        self.html_file = (g.get("html_file", "") or "").strip()
        self.workers = int(g.get("workers", "30"))
        self.retired = {i.strip() for i in g.get("retired", "").split(",") if i.strip()}       # 服务器已经搬走的旧 IP
        self.notify_first_run = truthy(g.get("notify_first_run", "yes"))
        self.remind_hours = float(g.get("remind_hours", "0") or 0)
        self.daily_report_hour = int(g.get("daily_report_hour", "-1") or -1)
        # v4.0 定时巡检汇总：report_hours = 8, 20 表示每天 8 点、20 点各发一份（取代 daily_report_hour）。
        # 交班（handover）功能已移除；旧配置里的 handover_hours 仍按 report_hours 读取，服务器上的 ini 不用改
        hh = sorted({int(x) for x in (g.get("report_hours", "") or g.get("handover_hours", "") or "").replace(",", " ").split()
                     if x.strip().isdigit() and 0 <= int(x) <= 23})
        self.report_hours = hh or ([self.daily_report_hour] if self.daily_report_hour >= 0 else [])
        self.recheck_delay = float(g.get("recheck_delay", "5") or 0)
        self.svc_fail_runs = max(1, int(g.get("service_fail_runs", "2") or 1))
        # v3.1 即时告警标题：[NEW ALERT] / [RESOLVED]；alert_emoji = yes 时带 🚨 / ✅
        self.alert_emoji = truthy(g.get("alert_emoji", "no") or "no")
        # v3.1 分层频率：cron 可以每 5 分钟跑；每轮只跑轻量检查（fast_checks），
        # 全量检查（DNSBL / PTR / 证书 / 域名 / TLS 等）每 full_minutes 分钟一次。cron 仍是每小时 = 每轮都是全量（和以前一样）
        sc = cp["schedule"] if cp.has_section("schedule") else {}
        self.full_minutes = max(15, int(sc.get("full_minutes", "") or 60))
        self.fast_checks = {c.strip() for c in _csv(sc.get("fast_checks", "") or "smtp,handshake,dns")} & FAST_OK
        # v4.2.7 DNSBL 单轮时间上限（秒，0 = 不限）：到点后没查的按 unknown 处理（保持原状态），不拖到下一轮
        self.dnsbl_max_seconds = max(0.0, float(sc.get("dnsbl_max_seconds", "") or 900))
        # v4.2.7 某个黑名单本轮连续失败这么多次 → 本轮不再查它（0 = 关闭），免得一个失效列表拖慢全部查询
        self.zone_fail_limit = max(0, int(sc.get("zone_fail_limit", "") or 25))
        # v3.1 实时看板：每轮把最新状态渲染成 HTML 写到这里，由 webui 的 /dashboard 提供（只在本机 127.0.0.1）
        db = cp["dashboard"] if cp.has_section("dashboard") else {}
        self.dashboard_path = (db.get("path", "") or "").strip()
        self.dashboard_refresh = max(30, int(db.get("refresh_seconds", "") or 60))
        global TZ_LABEL
        TZ_LABEL = (g.get("tz_label", "") or TZ_LABEL).strip()[:8]
        # 主动检查（smtp/cert/handshake/tls）某台机器突然所有端口都连不上 → 暂停对它的主动检查这么多小时，避免被对方 IDS 越封越久
        self.backoff_hours = float(g.get("active_backoff_hours", "") or 6)
        # v4.2 统一探测超时上限（秒）：DNS / SMTP / SSL / 握手 / RDAP / 权威 NS 等所有探测都不会超过它，
        # 目标被 DDoS 丢包时单项最多等这么久，不拖死 cron。允许 3–5（默认 5）
        self.probe_timeout = min(5.0, max(3.0, float(g.get("probe_timeout", "") or 5)))
        self.smtp_timeout = min(float(g.get("smtp_timeout", "") or 5), self.probe_timeout)
        # 每日汇总单独发到这些邮箱（逗号分隔）；留空 = 和告警一样发到 [notify.email] 的 to
        self.report_to = [x.strip() for x in (g.get("report_to", "") or "").split(",") if x.strip()]
        # 公司横幅（v4.2.3）：按顺序取第一个存在且有效的文件 —— [report] banner > [general] banner_file > blmon.py 同目录 banner.jpg
        _rb = (cp["report"].get("banner", "") if cp.has_section("report") else "") or ""
        self.banner_file, self.banner_src, self.banner_skip = "", "none", []
        for src, path in (("report.banner", _rb.strip().strip('"\'')),
                          ("general.banner_file", (g.get("banner_file", "") or "").strip().strip('"\'')),
                          ("default", os.path.join(os.path.dirname(os.path.abspath(__file__)), "banner.jpg"))):
            why = load_banner(path) if path else "not-set"
            if why == "ok":
                self.banner_file, self.banner_src = path, src
                break
            self.banner_skip.append(f"{src}:{why}")    # v4.2.4：--check-config 显示前面的键为什么没用上

        r = cp["resolver"] if cp.has_section("resolver") else {}
        self.nameservers = [x for x in (r.get("nameservers", "") or "").replace(",", " ").split() if x]
        self.port = int(r.get("port", "53") or 53)
        self.timeout = min(float(r.get("timeout", "") or 3), self.probe_timeout)
        self.lifetime = min(float(r.get("lifetime", "") or 5), self.probe_timeout)
        self.dqs_key = (r.get("spamhaus_dqs_key", "") or "").strip()

        # ---- TLS 证书到期检查（只对 targets.conf 里写了 cert 的 IP 生效）
        c = cp["cert"] if cp.has_section("cert") else {}
        self.cert_ports = parse_cert_ports(c.get("ports", "") or "25/starttls,465,587/starttls,443")
        wd = [int(x) for x in (c.get("warn_days", "") or "14,7,3,1").replace(",", " ").split()]
        self.cert_warn_days = sorted({d for d in wd if d > 0}, reverse=True) or [14]
        # v4.0 剩余天数 < warn_days 最大值（默认 14）= WARNING，< critical_days（默认 7）= CRITICAL
        self.cert_crit_days = max(0, int(c.get("critical_days", "") or 7))
        # v4.0 证书检查每 interval_hours 小时最多一次（默认 24），不随每小时的 DNSBL 轮询触发
        self.cert_interval = max(0.0, float(c.get("interval_hours", "") or 24))
        self.cert_verify_chain = truthy(c.get("verify_chain", "yes"))
        self.cert_verify_hostname = truthy(c.get("verify_hostname", "no"))
        self.cert_timeout = min(float(c.get("timeout", "") or 5), self.probe_timeout)
        self.cert_sni = {}
        if cp.has_section("cert.sni"):
            for ip, host in cp["cert.sni"].items():
                self.cert_sni[ip.strip()] = (host or "").strip().rstrip(".").lower()

        # ---- 邮件检查（第三期）
        h = cp["handshake"] if cp.has_section("handshake") else {}
        self.hs_ports = parse_mail_ports(h.get("ports", "") or "25, 465, 587, 143, 993, 110, 995")
        self.hs_helo = (h.get("helo_name", "") or "").strip() or socket.getfqdn()
        self.hs_timeout = min(float(h.get("timeout", "") or 5), self.probe_timeout)
        # 超时已封顶 probe_timeout，延迟阈值也不能超过它（否则永远触发不了）
        self.lat_fail_ms = min(int(h.get("latency_fail_ms", "") or 10000), int(self.hs_timeout * 1000))
        self.lat_warn_ms = min(int(h.get("latency_warn_ms", "") or 3000), self.lat_fail_ms)
        self.hs_check_ptr = truthy(h.get("ehlo_match_ptr", "yes"))
        # 同一台服务器的主动检查之间至少间隔多少毫秒（handshake / cert 逐个端口串行）
        self.pace = max(0, int(h.get("pace_ms", "") or 1000)) / 1000
        t = cp["tls"] if cp.has_section("tls") else {}
        self.tls_ports = parse_cert_ports(t["ports"]) if (t.get("ports", "") or "").strip() else self.cert_ports
        self.tls_interval = float(t.get("interval_hours", "") or 24)
        # TLS 质量探测每次握手之间间隔（毫秒）：每个端口约 10 次握手，放慢以免像扫描
        self.tls_pace = max(0, int(t.get("pace_ms", "") or 2000)) / 1000
        self.tls_bad_protocols = set(_csv(t.get("warn_protocols", "") or "TLSv1, TLSv1.1"))
        self.tls_require13 = truthy(t.get("require_tls13", "no"))
        self.tls_weak_ciphers = truthy(t.get("weak_ciphers", "yes"))
        rl = cp["relay"] if cp.has_section("relay") else {}
        self.relay_enabled = truthy(rl.get("enabled", "no"))
        self.relay_interval = float(rl.get("interval_hours", "") or 24)
        self.relay_from = (rl.get("mail_from", "") or "").strip() or f"blmon-relaytest@{self.hs_helo}"
        self.relay_local_from = (rl.get("local_from", "") or "").strip()
        self.relay_rcpt = (rl.get("rcpt_to", "") or "").strip()
        dc = cp["domain_check"] if cp.has_section("domain_check") else {}
        self.dkim_min_bits = int(dc.get("dkim_min_bits", "") or 1024)
        self.dkim_warn_bits = int(dc.get("dkim_warn_bits", "") or 2048)
        self.dmarc_min_policy = (dc.get("dmarc_min_policy", "") or "quarantine").strip().lower()
        # v4.2 SPF 递归 DNS 查询次数 >= 这个值就 WARNING（RFC 7208 上限 10，超过 = permerror 退信）
        self.spf_lookup_warn = min(10, max(1, int(dc.get("spf_lookup_warn", "") or 8)))
        self.mx_probe = truthy(dc.get("mx_probe", "yes"))
        # v4.0 域名注册到期（expiry）：RDAP 优先，查不到再用系统 whois，或在 [maildomain] 里写 expiry_date 固定日期
        self.dom_exp_warn = int(dc.get("expiry_warn_days", "") or 30)
        self.dom_exp_crit = int(dc.get("expiry_critical_days", "") or 14)
        self.dom_exp_interval = max(0.0, float(dc.get("expiry_interval_hours", "") or 24))
        # v4.2.5 每轮最多查几个域名的注册到期（分摊 .sg whois 压力，防注册局限流）；0 = 不限
        self.dom_exp_max_per_run = max(0, int(dc.get("expiry_max_per_run", "") or 10))
        self.whois_cmd = (dc.get("whois_cmd", "") or "whois").strip()
        self.rdap_bootstrap = (dc.get("rdap_bootstrap", "") or "https://data.iana.org/rdap/dns.json").strip()
        self.domains = {}
        for sec in cp.sections():
            if not sec.lower().startswith("maildomain "):
                continue
            d = sec.split(None, 1)[1].strip().lower().rstrip(".")
            ds = cp[sec]
            cl = [c.lower() for c in _csv(ds.get("checks", ""))] or list(DOMAIN_CHECKS)
            bad = [c for c in cl if c not in DOMAIN_CHECKS]
            if bad:
                log.error("[%s] unknown checks %s, ignored", sec, bad)
            self.domains[d] = {"checks": [c for c in DOMAIN_CHECKS if c in cl],
                               "dkim": _csv(ds.get("dkim_selectors", "")),
                               "spf_ips": _csv(ds.get("spf_ips", "")),
                               "mx_expect": [x.lower().rstrip(".") for x in _csv(ds.get("mx_expect", ""))],
                               "watch_hosts": [x.lower().rstrip(".") for x in _csv(ds.get("watch_hosts", ""))],
                               "expiry_date": (ds.get("expiry_date", "") or "").strip()}
        # ---- v4.2 权威 DNS 存活 + SOA serial 同步（authdns）：直接向每个权威 NS 发标准 DNS UDP 包问 SOA
        ad = cp["authdns"] if cp.has_section("authdns") else {}
        self.authdns_enabled = truthy(ad.get("enabled", "yes") or "yes")
        self.authdns_timeout = min(float(ad.get("timeout", "") or 4), self.probe_timeout)
        self.authdns_tries = min(3, max(1, int(ad.get("tries", "") or 2)))
        self.authdns_fail_runs = max(1, int(ad.get("fail_runs", "") or 1))
        self.authdns_mismatch_runs = max(1, int(ad.get("mismatch_runs", "") or 1))
        self.authdns_ipv6 = truthy(ad.get("ipv6", "no") or "no")
        self.authdns_zones = {}
        gns = _csv(ad.get("nameservers", ""))
        for d in _csv(ad.get("domains", "")):
            if gns:
                self.authdns_zones[d.lower().rstrip(".")] = list(gns)
        if cp.has_section("authdns.zones"):
            for d, v in cp["authdns.zones"].items():
                ns = _csv(v or "")
                if ns:
                    self.authdns_zones[d.strip().lower().rstrip(".")] = ns
        if not self.authdns_enabled:
            self.authdns_zones = {}

        self.domain_rbls = ({z.strip().lower(): (v or z).strip() for z, v in cp["domain_rbl"].items()}
                            if cp.has_section("domain_rbl") else dict(DEFAULT_DOMAIN_RBL))

        self.dnsbls = {}
        if cp.has_section("dnsbl"):
            for zone, desc in cp["dnsbl"].items():
                self.dnsbls[zone.strip().lower()] = (desc or zone).strip()
        if not self.dnsbls:
            sys.exit("[dnsbl] section in config is empty")
        self.info_only = {z.strip().lower() for z in cp["info_only"].keys()} if cp.has_section("info_only") else set()
        # 重点黑名单：告警和汇总里单独标出（主流邮箱服务商会参考）
        self.major = ({z.strip().lower() for z in cp["major"].keys()} if cp.has_section("major")
                      else set(DEFAULT_MAJOR)) & set(self.dnsbls)

        # ---- 心跳 / 漏跑检测 / 可选外部 healthcheck（默认不向外部发任何东西）
        hb = cp["heartbeat"] if cp.has_section("heartbeat") else {}
        self.hb_gap_hours = float(hb.get("missed_run_hours", "") or 3)
        # v4.2.7 blmon --watchdog：超过这么多分钟没有成功运行就告警（每小时一轮时 150 = 漏了两轮）
        self.stale_minutes = max(15.0, float(hb.get("stale_minutes", "") or 150))
        self.hb_ping_url = (hb.get("ping_url", "") or "").strip()
        self.hb_ping_timeout = float(hb.get("ping_timeout", "") or 5)

        # ---- 运行历史（审计 / 趋势 / 月报）：每次运行一行 JSON，按月一个文件，只存在本机
        hs = cp["history"] if cp.has_section("history") else {}
        self.history_enabled = truthy(hs.get("enabled", "yes"))
        self.history_dir = (hs.get("dir", "") or "").strip() or os.path.join(
            os.path.dirname(os.path.abspath(self.state_file)), "history")
        self.history_days = max(31, int(hs.get("retention_days", "") or 400))
        self.monthly_report = truthy(hs.get("monthly_report", "yes"))
        # 周报：每周哪天（早报那一轮）发上周（周一到周日）的汇总；时间和早报一样
        self.weekly_report = truthy(hs.get("weekly_report", "yes"))
        wd = (hs.get("weekly_report_day", "") or "mon").strip().lower()[:3]
        days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        if wd not in days:
            sys.exit(f"[history] weekly_report_day = {wd} is invalid; use mon / tue / … / sun")
        self.weekly_day = days.index(wd)

        self.notifiers = []
        for sec in cp.sections():
            if sec == "notify.backup":              # 备用邮件服务器，只在主的发不出去时由 blmond 用
                continue
            if sec.startswith("notify.") and truthy(cp[sec].get("enabled", "no")):
                self.notifiers.append((sec.split(".", 1)[1], cp[sec]))

        # ---- Microsoft SNDS：key 只放在 ini（可直接粘贴整条 Automated Data Access 链接），日志/报告里绝不打印
        sn = cp["snds"] if cp.has_section("snds") else {}
        kv = sn.get("key", "") or sn.get("data_url", "") or ""
        kf = (sn.get("key_file", "") or "").strip()
        if kf and not kv:      # 推荐：链接放在单独的 600 权限文件里，ini 里只写文件路径
            try:
                with open(kf, encoding="utf-8") as f:
                    kv = f.read(4096)
            except OSError:
                kv = ""
        self.snds_key = snds_key_of(kv)
        self.snds_hours = float(sn.get("interval_hours", "") or 20)

        # ---- v3.0 报告：NEEDS ATTENTION 上限（防刷屏，保证交接表单不被挤到很下面）
        rp = cp["report"] if cp.has_section("report") else {}
        # v4.3 报告样式：brief = 新版（只列要处理的 + 到期 + 对比）；classic = v4.2 的旧版
        self.report_style = "classic" if (rp.get("style", "") or "").strip().lower() == "classic" else "brief"
        self.attn_per_source = max(1, int(rp.get("attention_per_source", "") or 10))
        self.attn_max = max(self.attn_per_source, int(rp.get("attention_max", "") or 25))
        # v4.1 邮件页眉：双品牌纯文字（留空 = 显示 APP_NAME）；email_banner = yes 时额外放 CID 内嵌横幅图片
        global BRANDS, EMAIL_BANNER
        BRANDS = ((rp.get("brand_left", "") or "").strip()[:40], (rp.get("brand_right", "") or "").strip()[:40])
        EMAIL_BANNER = truthy(rp.get("email_banner", "no") or "no")
        # Zabbix 前端地址：现在只用于报告里的 “View in Zabbix” 链接（数据接入以后再做）
        zb = cp["zabbix"] if cp.has_section("zabbix") else {}
        zu = (zb.get("url", "") or "").strip()
        self.zabbix_url = zu if zu.lower().startswith(("https://", "http://")) else ""

        # v4.0 测试收件人：blmon --test-mail 只发到这里（留空时 --test-mail 直接报错退出，绝不回退到 NOC 邮箱）
        em = dict(cp["notify.email"]) if cp.has_section("notify.email") else {}
        self.mail_backup = None
        if cp.has_section("notify.backup") and truthy(cp["notify.backup"].get("enabled", "no")):
            b = dict(cp["notify.backup"])
            if not (b.get("smtp_host") or "").strip():
                sys.exit("CONFIG-ERROR [notify.backup] enabled = yes needs smtp_host")
            b["to"], b["from"] = (b.get("to") or em.get("to") or "").strip(), (b.get("from") or em.get("from") or "").strip()
            self.mail_backup = b
        self.test_recipient = [x.strip() for x in _csv(em.get("test_recipient", "") or "") if "@" in x]

        # NOC 画面和 NOC 的信不放的服务器（照样检查，只有管理员看得到）：IP 或登录页的代号 = hide，放回去写 show
        self.noc_out = {k.strip() for k, v in cp["noc"].items() if (v or "").strip().lower() == "hide"} if cp.has_section("noc") else set()
        self.targets = []
        self.by_ip = {}

    def load_targets(self):
        self.targets = parse_targets(self.targets_file)
        self.by_ip = {t.ip: t for t in self.targets}

    def label(self, ip):
        t = self.by_ip.get(ip)
        return t.label() if t else ip

    def sni_for(self, t):
        """证书检查时发送的 SNI / 校验用主机名：[cert.sni] 覆盖 > 期望 PTR > 像主机名的名称"""
        if t.ip in self.cert_sni:
            return self.cert_sni[t.ip]
        if t.expect_ptr and t.expect_ptr.lower() != "auto":
            return t.expect_ptr.lower().rstrip(".")
        if "." in t.name and not t.name.replace(".", "").isdigit():
            return t.name.lower().rstrip(".")
        return ""

    def query_zone(self, zone):
        if self.dqs_key and zone.endswith(".spamhaus.org"):
            return f"{self.dqs_key}.{zone[:-len('.spamhaus.org')]}.dq.spamhaus.net"
        return zone


# =========================================================================== DNS 查询
class Resolver(dns.resolver.Resolver):
    """平常问本机的 unbound。它自己坏了（连根域名都答不出）才换 spare 那一组，先 UDP 再 TCP；黑名单用 own()，绝不换：公共 DNS 查黑名单会得到假答案。
    问不到某个名字但 unbound 是好的，就是那个名字的问题，不换"""
    spare, sick_until, well_until, used = None, 0, 0, 0

    def own(self, *a, **k):
        return super().resolve(*a, **k)

    def sick(self):
        now = time.time()
        if now < self.sick_until:
            return True
        if now < self.well_until:
            return False
        try:
            super().resolve(".", "NS")
            self.well_until = now + 20
            return False
        except Exception:  # noqa
            self.sick_until = now + 30
            return True

    def resolve(self, *a, **k):
        if self.spare is not None and time.time() < self.sick_until:
            return self._spare(*a, **k)
        try:
            return super().resolve(*a, **k)
        except (dns.exception.Timeout, dns.resolver.NoNameservers, OSError):
            if self.spare is None or not self.sick():
                raise
            return self._spare(*a, **k)

    def _spare(self, *a, **k):
        try:
            r = self.spare.resolve(*a, **k)
        except (dns.exception.Timeout, OSError):
            r = self.spare.resolve(*a, **dict(k, tcp=True))
        self.used = time.time()
        return r


def make_resolver(cfg):
    res = Resolver(configure=not cfg.nameservers)
    if cfg.nameservers:
        res.nameservers = cfg.nameservers
    res.port = cfg.port
    res.timeout = cfg.timeout
    res.lifetime = cfg.lifetime
    res.cache = None
    return res


def dnsbl_lookup(res, ip, zone):
    """返回 (状态, 返回码列表, 说明)；状态 = listed / clean / error"""
    q = ".".join(reversed(ip.split("."))) + "." + zone
    try:
        ans = getattr(res, "own", res.resolve)(q, "A")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "clean", [], ""
    except (dns.exception.Timeout, dns.resolver.NoNameservers) as e:
        return "error", [], type(e).__name__
    except Exception as e:  # noqa
        return "error", [], f"{type(e).__name__}: {e}"
    codes = sorted({r.address for r in ans}, key=ipkey)
    for c in codes:
        if not c.startswith("127.") or any(ipaddress.ip_address(c) in n for n in ERROR_NETS):
            return "error", codes, f"returned error code {c} (resolver refused/rate-limited, see README)"
    txt = ""
    try:
        t = getattr(res, "own", res.resolve)(q, "TXT")
        txt = " ".join(b.decode("utf-8", "replace") for r in t for b in r.strings)[:300]
    except Exception:
        pass
    return "listed", codes, txt


def ptr_lookup(res, ip, expect=""):
    try:
        ptr = str(res.resolve(dns.reversename.from_address(ip), "PTR")[0].target).rstrip(".").lower()
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"status": "missing", "ptr": ""}
    except Exception as e:  # noqa
        return {"status": "error", "ptr": "", "err": type(e).__name__}
    try:
        fwd = {r.address for r in res.resolve(ptr, "A")}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        fwd = set()
    except Exception as e:  # noqa
        return {"status": "error", "ptr": ptr, "err": type(e).__name__}
    if ip not in fwd:
        return {"status": "mismatch", "ptr": ptr}
    if expect and expect.lower() != "auto" and ptr != expect.lower().rstrip("."):
        return {"status": "unexpected", "ptr": ptr, "expect": expect.lower()}
    return {"status": "ok", "ptr": ptr}


def smtp_check(ip, timeout, ptr=""):
    t0 = time.time()
    try:
        with socket.create_connection((ip, 25), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = b""
            while not banner.endswith(b"\n") and len(banner) < 2048:
                chunk = s.recv(1024)
                if not chunk:
                    break
                banner += chunk
            try:
                s.sendall(b"QUIT\r\n")
            except OSError:
                pass
    except Exception as e:  # noqa
        return {"status": "down", "detail": f"{type(e).__name__}: {e}"[:120]}
    line = banner.decode("utf-8", "replace").strip().splitlines()[0] if banner.strip() else ""
    ms = int((time.time() - t0) * 1000)
    if not line.startswith("220"):
        return {"status": "down", "detail": f"unexpected banner: {line[:100]}"}
    host = line[4:].split()[0].lower().rstrip(".") if len(line) > 4 and line[4:].split() else ""
    if ptr and host and host != ptr:
        return {"status": "banner_mismatch", "detail": f"banner={host} PTR={ptr}", "ms": ms}
    return {"status": "up", "detail": line[:100], "ms": ms}


def dns_check(ip, timeout):
    """向 DNS 服务器发一个 SOA 查询，有任何响应（包括 REFUSED）都视为在线"""
    q = dns.message.make_query(".", dns.rdatatype.SOA)
    t0 = time.time()
    err = ""
    for _ in range(2):
        try:
            r = dns.query.udp(q, ip, timeout=timeout)
            return {"status": "up", "detail": f"rcode={dns.rcode.to_text(r.rcode())}",
                    "ms": int((time.time() - t0) * 1000)}
        except Exception as e:  # noqa
            err = type(e).__name__
    try:  # UDP 不通时再试 TCP
        dns.query.tcp(q, ip, timeout=timeout)
        return {"status": "up", "detail": "TCP only", "ms": int((time.time() - t0) * 1000)}
    except Exception as e:  # noqa
        return {"status": "down", "detail": f"UDP {err} / TCP {type(e).__name__}"}


# =========================================================================== v4.2 权威 DNS 存活 + SOA serial 同步
# 纯标准库：自己拼 RFC 1035 查询包（RD=0，问的就是权威服务器本身），UDP 发出；响应被截断 (TC) 时改走 TCP。
# 任一 NS 超时 / 无响应 = CRITICAL（DDoS / 宕机第一时间知道）；各 NS 的 SOA serial 不一致 = WARNING（主从同步失败）；
# 有响应但不是权威应答（REFUSED / SERVFAIL / 没有 AA 位 = lame delegation）= WARNING。
DNS_RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
AUTHDNS_TXT = {"ok": "OK", "warn": "warning", "bad": "critical"}


def dns_wire_query(qname, qtype=6, qid=None, rd=False, edns=True):
    """标准 DNS 查询包（默认携带 EDNS0 OPT 记录，防清洗设备破坏 EDNS 包）。qtype 6 = SOA, 1 = A"""
    qid = int.from_bytes(os.urandom(2), "big") if qid is None else qid
    flags = 0x0100 if rd else 0x0000
    ar = 1 if edns else 0
    head = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, ar)
    labels = b""
    for part in qname.rstrip(".").split("."):
        if part:
            raw = part.encode("idna")
            if len(raw) > 63:
                raise ValueError("DNS label too long")
            labels += bytes([len(raw)]) + raw
    opt = b"\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00" if edns else b""
    return qid, head + labels + b"\x00" + struct.pack("!HH", qtype, 1) + opt


def _wire_name(buf, off, depth=0):
    """读一个（可能压缩的）域名 → (名称, 名称之后的偏移)"""
    labels, jumped, end = [], False, off
    for _ in range(128):
        if off >= len(buf):
            raise ValueError("truncated name")
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(buf) or depth > 10:
                raise ValueError("bad compression pointer")
            ptr = ((n & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped, off, depth = True, ptr, depth + 1
            continue
        labels.append(buf[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    else:
        raise ValueError("name too long")
    return ".".join(labels).lower(), (end if jumped else off)


def dns_parse_soa(buf, qid):
    """解析响应 → {"rcode", "aa", "tc", "serial"(或 None), "mname"}；ID 不对 / 不是响应 → ValueError"""
    if len(buf) < 12:
        raise ValueError("short response")
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", buf[:12])
    if rid != qid or not flags & 0x8000:
        raise ValueError("response id mismatch")
    out = {"rcode": flags & 0xF, "aa": bool(flags & 0x0400), "tc": bool(flags & 0x0200), "serial": None, "mname": "", "a": 0}
    off = 12
    for _ in range(qd):
        _, off = _wire_name(buf, off)
        off += 4
    for _ in range(an):
        _, off = _wire_name(buf, off)
        rtype, _, _, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        out["a"] += rtype in (1, 28)
        if rtype == 6:
            mname, p = _wire_name(buf, off)
            _, p = _wire_name(buf, p)
            out["serial"] = struct.unpack("!I", buf[p:p + 4])[0]
            out["mname"] = mname
            break
        off += rdlen
    return out


def soa_query(server, zone, timeout=4, tries=2, port=53):
    """直接问某个权威 NS 的 SOA。返回 {"status": ok/timeout/lame/error, "serial", "ms", "detail"}；绝不抛异常"""
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    t0 = time.time()
    err = "no response"
    for _ in range(tries):
        try:
            qid, pkt = dns_wire_query(zone)
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(pkt, (server, port))
                deadline = time.time() + timeout
                while True:
                    s.settimeout(max(0.05, deadline - time.time()))
                    data, _ = s.recvfrom(4096)
                    try:
                        r = dns_parse_soa(data, qid)
                        break
                    except ValueError:
                        if time.time() >= deadline:
                            raise socket.timeout()
            if r["tc"]:            # 被截断：改用 TCP（前 2 字节是长度）
                with socket.create_connection((server, port), timeout=timeout) as s:
                    s.settimeout(timeout)
                    s.sendall(struct.pack("!H", len(pkt)) + pkt)
                    ln = b""
                    while len(ln) < 2:
                        c = s.recv(2 - len(ln))
                        if not c:
                            raise ConnectionError("TCP closed")
                        ln += c
                    need, data = struct.unpack("!H", ln)[0], b""
                    while len(data) < need:
                        c = s.recv(need - len(data))
                        if not c:
                            raise ConnectionError("TCP closed")
                        data += c
                r = dns_parse_soa(data, qid)
            ms = int((time.time() - t0) * 1000)
            if r["rcode"] != 0 or not r["aa"] or r["serial"] is None:
                why = DNS_RCODE.get(r["rcode"], f"rcode {r['rcode']}") if r["rcode"] else (
                    "not authoritative (no AA flag)" if not r["aa"] else "no SOA in answer")
                return {"status": "lame", "serial": None, "ms": ms, "detail": why}
            return {"status": "ok", "serial": r["serial"], "ms": ms, "detail": f"serial {r['serial']}"}
        except (socket.timeout, TimeoutError):
            err = f"timeout after {timeout:g}s x{tries}"
        except Exception as e:  # noqa  端口不可达 / 网络不通 / 包格式错误：都算这一台没正常响应
            err = f"{type(e).__name__}: {e}"[:100]
    st = "timeout" if err.startswith("timeout") or "refused" in err.lower() or "unreachable" in err.lower() else "error"
    return {"status": st, "serial": None, "ms": int((time.time() - t0) * 1000), "detail": err}


def parse_ns_spec(spec):
    """ns1.example.com / ns1.example.com@192.0.2.53（写死 IP，DNS 被打时不依赖解析）/ 192.0.2.53 → (名称, [IP] 或 None)"""
    name, _, ip = spec.partition("@")
    name = name.strip().lower().rstrip(".")
    ips = [x.strip() for x in ip.split("+") if x.strip()] if ip else []
    try:
        ipaddress.ip_address(name)
        ips = ips or [name]
    except ValueError:
        pass
    return name, ips or None


def _ns_addrs(cfg, host, cache):
    """NS 主机名 → IP 列表（系统解析器，标准库）。解析失败时用上一次成功的结果（state 缓存）"""
    try:
        fams = (socket.AF_INET, socket.AF_INET6) if cfg.authdns_ipv6 else (socket.AF_INET,)
        out = []
        for fam in fams:
            try:
                out += [a[4][0] for a in socket.getaddrinfo(host, 53, fam, socket.SOCK_DGRAM)]
            except socket.gaierror:
                pass
        out = sorted(set(out), key=lambda x: (":" in x, x))
        if out:
            cache[host] = out
            return out, ""
    except Exception:  # noqa
        pass
    if cache.get(host):
        return list(cache[host]), "cached"
    return [], "unresolvable"


def authdns_run(cfg, state=None):
    """对每个 (域名, NS, IP) 并发问 SOA → {域名: {"level", "issues": [[key, 级别, 说明]], "serials": {ns: serial}, "detail"}}"""
    if not cfg.authdns_zones:
        return {}
    cache = (state.setdefault("authdns_ipcache", {}) if state is not None else {})
    jobs, notes = [], {}
    for zone, nss in cfg.authdns_zones.items():
        for spec in nss:
            name, ips = parse_ns_spec(spec)
            how = "pinned"
            if not ips:
                ips, how = _ns_addrs(cfg, name, cache)
            if not ips:
                notes.setdefault(zone, []).append(["resolve:" + name, "warn",
                                                   f"{name}: cannot resolve its IP (pin it as {name}@IP in [authdns.zones])"])
                continue
            for ip in ips:
                jobs.append((zone, name, ip, how))
    res = {}
    if jobs:
        with ThreadPoolExecutor(max_workers=min(max(len(jobs), 1), 32)) as ex:
            for j, r in zip(jobs, ex.map(lambda j: soa_query(j[2], j[0], cfg.authdns_timeout, cfg.authdns_tries), jobs)):
                res[j] = r
    out = {}
    for zone in cfg.authdns_zones:
        issues = list(notes.get(zone, []))
        serials, ok_ms = {}, []
        for (z, name, ip, how), r in sorted(res.items(), key=lambda x: (x[0][1], x[0][2])):
            if z != zone:
                continue
            who = name if name == ip else f"{name} ({ip})"
            if r["status"] == "ok":
                serials[who] = r["serial"]
                ok_ms.append(r["ms"])
            elif r["status"] == "lame":
                issues.append([f"lame:{name}@{ip}", "warn", f"{who} answered but not authoritatively: {r['detail']}"])
            else:
                issues.append([f"down:{name}@{ip}", "bad", f"{who} no response ({r['detail']})"])
        if len(set(serials.values())) > 1:
            top = max(serials.values())
            behind = ", ".join(f"{w}={s}" for w, s in sorted(serials.items()) if s != top)
            issues.append(["serial", "warn", f"SOA serial mismatch: newest {top}; behind: {behind}"])
        if not serials:                       # 全部都有回应，但没有一台给出正确答案（例如 PowerDNS 的数据库停了）= 这个域名谁也查不到
            for i in issues:
                if i[0].startswith("lame:"):
                    i[1] = "bad"
        lvl = "bad" if any(i[1] == "bad" for i in issues) else ("warn" if issues else "ok")
        detail = (f"{len(serials)} NS in sync, serial {next(iter(serials.values()))}" if serials and lvl == "ok"
                  else f"{len(serials)} NS answered")
        if ok_ms:
            detail += f", slowest {max(ok_ms)} ms"
        out[zone] = {"level": lvl, "issues": issues, "serials": serials, "detail": detail}
    return out


def ns_of(text):
    """说明开头写的那一台：ns1.example.com (192.0.2.1)。不是讲某一台的 = 空"""
    m = re.match(r"\S+ \([0-9a-fA-F.:]+\)|[0-9a-fA-F.:]{7,}(?= )", text or "")
    return m.group(0) if m else ""


def dns_news(old, new):
    """这次变化里要讲的那几条。同一个域名本来就有严重问题、已经讲过：只有多坏了一台才整个再讲；少了一条、多了一条不急的，不能再寄一次同样的 CRITICAL"""
    same = lambda i: i[0].replace("path:", "down:", 1).replace("lame:", "down:", 1)          # noqa: E731
    now = [i for i in new["issues"] if not i[2].endswith("Ok now")]                 # 还在等它稳定的那台讲过了，现在是好的：不算新的问题
    if new.get("kind") == "pubdns":
        return now
    had = {same(i): i[1] for i in (old or {}).get("issues") or ()}
    main = [i for i in now if i[1] == "bad" or same(i) not in had]          # 一直都在的那件不急的（例如某一台只是我们到不了）不用每封都带上
    if (old or {}).get("level") != "bad":
        return main or now
    if [i[0] for i in old["issues"]] == [i[0] for i in new["issues"]] and old["level"] == new["level"] or any(i[1] == "bad" != had.get(same(i)) for i in now):
        return main                # 时好时坏变成完全停了；或者又多坏了一台
    return [i for i in now if same(i) not in had]


def ns_back(old, new):
    """几台坏了、现在少坏几台：→ 好了的那几台 [("ns2.example.com", 记录里的 key)]。还有新坏的，就不算好消息"""
    bad = lambda v: {i[0].partition(":")[2]: "down:" + i[0].partition(":")[2] for i in (v or {}).get("issues") or () if i[1] == "bad" and i[0].startswith(("down:", "lame:"))}       # noqa: E731
    a, b = bad(old), bad(new)
    return [(k.partition("@")[0], a[k]) for k in sorted(set(a) - set(b))] if new.get("level") == "bad" and set(b) < set(a) else []


def update_authdns_state(cfg, state, results):
    """状态机去重：级别或问题集合变化才产生事件 → [(域名, 旧, 新)]。
    超时连续 fail_runs 轮、serial 不一致连续 mismatch_runs 轮才算（默认都是 1 = 立即）"""
    sa = state.setdefault("authdns", {})
    cnt = state.setdefault("authdns_fails", {})
    part = state.setdefault("authdns_part", {})
    now = time.time()
    events = []
    for zone in [z for z in sa if z not in cfg.authdns_zones]:      # 配置里删掉的域名：清理旧状态
        del sa[zone]
        cnt.pop(zone, None)
        part.pop(zone, None)
    for zone, r in results.items():
        old = sa.get(zone)
        issues = list(r["issues"])
        c = cnt.setdefault(zone, {})
        keep = []
        same = lambda k: "down:" + k[5:] if k.startswith(("path:", "lame:")) else k       # noqa: E731  没应答、答错、只是路不通，都是同一台给不出答案：互换时不重新数，也不算恢复
        wait = lambda o, p: [o[0], o[1], f"{ns_of(o[2])} {swing_text(p, now, 'last no response at')}"] if falls(p, now) > 1 and o[0].startswith("down:") else o       # noqa: E731
        had = {same(o[0]): o for o in (old or {}).get("issues", [])}
        P, cur = part.setdefault(zone, {}), {same(i[0]) for i in issues}
        for k in {k for k in cur if k.startswith(("down:", "lame:"))} | set(P):       # 每台最近 10 次的好坏
            tally(P.setdefault(k, {}), k in cur, now)
            if "1" not in P[k]["bits"] and not falls(P[k], now):
                del P[k]
        hurt = {same(i[0]) for i in issues if i[1] == "bad"}
        for k in P:
            seen(P[k], k in hurt, now, k in had and had[k][1] == "bad")
        gone = False                  # 本来时好时坏，现在一直没有回应
        for i in issues:              # 防抖：同一问题要连续出现 N 轮才生效（已生效的不再等待）
            k = same(i[0])
            need = cfg.authdns_fail_runs if i[1] == "bad" or k != i[0] else (cfg.authdns_mismatch_runs if i[0] == "serial" else 1)
            c[k] = c.get(k, 0) + 1
            c["!" + k] = c.get("!" + k, 0) + 1 if i[1] == "bad" else 0
            often = on_off(P.get(k, {}).get("bits", ""))
            if k in had and had[k][1] == "warn" and i[1] == "bad" and c["!" + k] < cfg.authdns_fail_runs and not often and not ("it answers from" in i[2] and sum(j[1] == "bad" for j in issues) == 1):       # 外面也证实了、又只有这一台：不用等
                keep.append(had[k])            # 从警告变成严重，也要连续几轮才算；这之前照原来的讲法
                continue
            if k in had and had[k][1] == "bad" != i[1] and k in P and not calm(P[k], now):
                keep.append(wait(had[k], P[k]))           # 严重的部分刚刚才过去，而且已经来回几次：先稳一阵
                continue
            if c[k] >= need or k in had or often:
                if often and k not in had and c[k] < need:
                    P[k]["part"] = 1
                if i[1] == "bad" and k in P and (k not in had or had[k][1] != "bad"):
                    fell(P[k], now)
                    P[k]["open"] = round(now)          # 这一台自己是几时开始坏的
                was = P.get(k, {}).get("part")
                if wobbly(P.get(k, {})) and i[0].startswith("down:"):
                    i = [i[0], i[1], f"{i[2].partition(' no response')[0]} {on_off_text(P[k]['bits'])}, no response"]
                gone |= was == 1 and P[k]["part"] == 2 and i[1] == "bad"
                keep.append(i)
        for o in (old or {}).get("issues", []):       # 时好时坏的，这次刚好有回应：还不算好
            k = same(o[0])
            if k not in cur and k in P and (o[1] == "bad" or P[k].get("part")) and held(P[k], now):
                keep.append(wait(o, P[k]))
        live = {same(i[0]) for i in keep}
        if cur - live - {"serial"}:       # 这台刚好、那台刚坏还没确认完：先不说恢复，免得一分钟里又恢复又告警
            keep += [o for o in (old or {}).get("issues", []) if same(o[0]) not in live | cur]
        for k in set(P) - {same(i[0]) for i in keep}:
            P[k].pop("part", None)
        for k in [k for k in c if k.lstrip("!") not in cur]:
            del c[k]
        lvl = "bad" if any(i[1] == "bad" for i in keep) else ("warn" if keep else "ok")
        new = {"level": lvl, "issues": keep, "serials": r["serials"], "detail": r["detail"], "checked": now,
               "of": len(r["serials"]) + sum(i[0].startswith(("down:", "lame:", "path:")) for i in r["issues"])}          # 一共几台
        new["since"] = old.get("since", now) if old and old.get("level") == lvl else now
        hit = (old or {}).get("hit") or {}
        new["hit"] = {"any": round(now) if issues else hit.get("any"), "bad": round(now) if hurt else hit.get("bad")}       # 最后一次真的查到问题、查到严重问题是几时
        sig = lambda v: (v.get("level"), sorted(i[0] for i in v.get("issues", [])))   # noqa: E731
        gone = gone and not r["serials"] and not any(i[0].startswith("path:") for i in keep)       # 整个区域现在一台都不答了：之前只讲过“时好时坏”，要再讲一次
        if (old is None and lvl != "ok") or (old is not None and (sig(old) != sig(new) or gone)):
            events.append((zone, old, new))
        sa[zone] = new
    return events


def resolver_health(cfg, res):
    """v4.2 自检：本地缓存 DNS 解析器（[resolver] nameservers 或系统 resolv.conf）是否正常 → 一句话"""
    where = (",".join(cfg.nameservers) + (f":{cfg.port}" if cfg.port != 53 else "")) if cfg.nameservers else "system resolver"
    t0 = time.time()
    try:
        getattr(res, "own", res.resolve)(".", "NS")
        return {"ok": True, "text": f"Resolver {where} OK ({int((time.time() - t0) * 1000)} ms)"}
    except Exception as e:  # noqa
        return {"ok": False, "text": f"Resolver {where} DEGRADED ({type(e).__name__})"}


# =========================================================================== TLS 证书
STARTTLS_PORTS = (25, 587)


def parse_cert_ports(spec):
    """'25/starttls, 465, 587/starttls, 443' -> [(25,'starttls'), (465,'tls'), ...]；25/587 默认 starttls"""
    out = []
    for item in spec.replace(",", " ").split():
        p, _, mode = item.partition("/")
        port = int(p)
        mode = (mode or ("starttls" if port in STARTTLS_PORTS else "tls")).lower()
        if mode not in ("tls", "starttls"):
            sys.exit(f"[cert] ports: {item} is invalid; mode must be tls or starttls")
        out.append((port, mode))
    return out


def _der_tlv(b, i):
    """读一个 DER TLV，返回 (tag, 内容起点, 内容终点)"""
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return tag, i, i + ln


def _der_children(b, start, end):
    out, i = [], start
    while i < end:
        tlv = _der_tlv(b, i)
        out.append(tlv)
        i = tlv[2]
    return out


def _der_time(b, tlv):
    tag, s, e = tlv
    raw = b[s:e].decode("ascii")
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"  # UTCTime / GeneralizedTime
    return datetime.datetime.strptime(raw, fmt).replace(tzinfo=datetime.timezone.utc).timestamp()


def _der_cn(b, tlv, oid=b"\x55\x04\x03"):
    for _, rs, re_ in _der_children(b, tlv[1], tlv[2]):          # RDN (SET)
        for _, as_, ae in _der_children(b, rs, re_):             # AttributeTypeAndValue (SEQ)
            kids = _der_children(b, as_, ae)
            if len(kids) >= 2 and b[kids[0][1]:kids[0][2]] == oid:  # 默认 OID 2.5.4.3 = CN
                return b[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return ""


def parse_cert_der(der):
    """从 DER 证书里取到期时间、CN、颁发者 CN（只用标准库；证书无效时 getpeercert() 拿不到这些）"""
    _, s, e = _der_tlv(der, 0)                       # Certificate
    tbs = _der_children(der, s, e)[0]                # TBSCertificate
    f = _der_children(der, tbs[1], tbs[2])
    if f[0][0] == 0xA0:                              # [0] version（可选）
        f = f[1:]
    issuer, validity, subject = f[2], f[3], f[4]     # serial, sigAlg, issuer, validity, subject
    nb, na = _der_children(der, validity[1], validity[2])[:2]
    return {"not_before": _der_time(der, nb), "not_after": _der_time(der, na),
            "subject": _der_cn(der, subject), "issuer": _der_cn(der, issuer), "issuer_org": _der_cn(der, issuer, b"\x55\x04\x0a")}


class TLSSetupError(Exception):
    pass


class NoTLS(TLSSetupError):
    """对方没有提供 STARTTLS：没有证书可以看，不是证书坏了"""


class NotNow(TLSSetupError):
    """还没谈到 TLS 对方就不理我们了（连得太密、太忙）：证书好不好，这一次不知道"""


class NoPort(ConnectionError):
    """端口连不上"""


def tls_why(e):
    """TLS 谈不成的原因，写成看得懂的一句话"""
    if isinstance(e, (ssl.SSLEOFError, ssl.SSLZeroReturnError, ConnectionError)):
        return "the server closed the connection"
    if isinstance(e, TimeoutError):
        return "no answer in time"
    return (getattr(e, "reason", "") or type(e).__name__).replace("_", " ").lower()


def _smtp_reply(sock):
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            raise TLSSetupError("server closed the connection")
        buf += chunk
        if len(buf) > 65536:
            raise TLSSetupError("SMTP response too long")
        if buf.endswith(b"\n"):
            lines = buf.decode("utf-8", "replace").splitlines()
            if lines and (len(lines[-1]) < 4 or lines[-1][3] != "-"):
                return lines


def _smtp_starttls(sock):
    try:
        banner = _smtp_reply(sock)
        if not banner[0].startswith("220"):
            raise NotNow(f"unexpected banner: {banner[0][:80]}")
        sock.sendall(f"EHLO {socket.getfqdn()}\r\n".encode())
        ehlo = _smtp_reply(sock)
    except (OSError, TLSSetupError) as e:
        raise e if isinstance(e, NotNow) else NotNow(f"no greeting: {type(e).__name__}: {e}"[:120])
    if not ehlo[0].startswith("250"):
        raise NotNow(f"EHLO rejected: {ehlo[0][:80]}")
    if not any(ln[4:].strip().upper().startswith("STARTTLS") for ln in ehlo):
        raise NoTLS("server does not offer STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    r = _smtp_reply(sock)
    if not r[0].startswith("220"):
        raise TLSSetupError(f"STARTTLS rejected: {r[0][:80]}")


def _tls_fetch(ip, port, mode, sni, ctx, timeout):
    """连接（STARTTLS 时先走 SMTP 对话）并完成 TLS 握手，返回 (DER 证书, TLS 版本)"""
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError as e:
        raise NoPort(f"{type(e).__name__}: {e}") from e
    try:
        raw.settimeout(timeout)
        if mode == "starttls":
            _smtp_starttls(raw)
        s = ctx.wrap_socket(raw, server_hostname=sni or None)
        try:
            der, ver = s.getpeercert(binary_form=True), s.version()
            if mode == "starttls":
                try:
                    s.sendall(b"QUIT\r\n")
                except OSError:
                    pass
            return der, ver
        finally:
            s.close()
    finally:
        raw.close()


def _lax_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:  # 旧服务器只支持 TLS1.0/弱加密时也要能拿到证书看到期时间
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    return ctx


def cert_check(cfg, ip, port, mode, sni):
    """
    返回 dict: status = ok / expiring / expired / invalid / tls_error / closed / none / busy
      closed = 端口连不上（不算证书问题，不告警，端口存活由 smtp 检查负责）
      none = 这个端口没有提供 TLS；busy = 对方这次不跟我们谈（连得太密）。两种都不知道证书好不好，不算证书坏
    先用严格模式（校验证书链[和主机名]）握手；校验失败再用宽松模式只取证书看到期时间。平时一次连接，最多两次。
    """
    base = {"port": port, "mode": mode, "sni": sni}
    cant = {NoPort: "closed", NoTLS: "none", NotNow: "busy"}
    strict = ssl.create_default_context()
    # Python 3.13+ 默认开启 X509_STRICT（RFC 格式细节检查）；这里只关心信任链和到期，关掉以免不同 Python 版本结果不同
    strict.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    strict.check_hostname = bool(cfg.cert_verify_chain and cfg.cert_verify_hostname and sni)
    if not cfg.cert_verify_chain:
        strict.verify_mode = ssl.CERT_NONE
    verify_err = ""
    try:
        der, ver = _tls_fetch(ip, port, mode, sni, strict, cfg.cert_timeout)
    except tuple(cant) as e:
        return dict(base, status=cant[type(e)], detail=str(e)[:120])
    except ssl.SSLCertVerificationError as e:
        verify_err = (getattr(e, "verify_message", "") or str(e))[:150]
    except (ssl.SSLError, TLSSetupError, OSError) as e:
        verify_err = f"strict handshake failed {type(e).__name__}: {e}"[:150]
    if verify_err:
        try:
            der, ver = _tls_fetch(ip, port, mode, sni, _lax_ctx(), cfg.cert_timeout)
        except (NoPort, NoTLS, NotNow) as e:         # 第一次还谈得到 TLS，第二次就不理我们了
            return dict(base, status="busy", detail=str(e)[:120])
        except Exception as e:  # noqa
            return dict(base, status="tls_error", detail=f"{type(e).__name__}: {e}"[:150])
        if verify_err.startswith("strict handshake") and ver in ("TLSv1", "TLSv1.1", "SSLv3"):
            verify_err = f"only supports obsolete {ver}"
    try:
        info = parse_cert_der(der)
    except Exception as e:  # noqa
        return dict(base, status="tls_error", detail=f"certificate parse failed {type(e).__name__}: {e}"[:150])

    days = (info["not_after"] - time.time()) / 86400
    if days < 0:
        st = "expired"
    elif days <= cfg.cert_warn_days[0]:
        st = "expiring"
    elif verify_err:
        st = "invalid"
    else:
        st = "ok"
    return dict(base, status=st, tls=ver, err=verify_err, **info)


def cert_level(cfg, not_after):
    """已跨过几个提醒阈值（14,7,3,1 → 剩 5 天时为 2）；用于同一状态下再次提醒"""
    days = (not_after - time.time()) / 86400
    return sum(1 for d in cfg.cert_warn_days if days <= d)


def cert_days(v, now=None):
    """证书剩余天数（没有到期时间 = 很大的数）"""
    return (v["not_after"] - (now or time.time())) / 86400 if v.get("not_after") else 1e9


def day_diff(ts, now=None):
    """到期日离今天几天，按本地日历（不是按 24 小时）：昨天 = -1，今天 = 0"""
    return (datetime.date.fromtimestamp(ts) - datetime.date.fromtimestamp(now or time.time())).days


def left_words(n):
    """统一的短写法：expired 2 days ago / today / 1 day / 12 days"""
    return f"expired {-n} day{'' if n == -1 else 's'} ago" if n < 0 else ("today" if n == 0 else f"{n} day{'' if n == 1 else 's'}")


def expiry_words(n):
    return left_words(n) if n < 0 else ("expires today" if n == 0 else f"expires in {left_words(n)}")


_EXP_TXT = re.compile(r"domain registration (?:EXPIRED|expire[sd])[^;]*?(\d{4}-\d\d-\d\d)[^;]*?source ([^)\s]+)\)")
_EXP_DET = re.compile(r"expire[sd] (\d{4}-\d\d-\d\d) \([^()]*?source ([^)\s]+)\)")


def _date_ts(s):
    return time.mktime(time.strptime(s, "%Y-%m-%d"))


def refresh_expiry(state, now=None):
    """域名到期一天才查一次，存下来的“还有几天”会过时：显示前按今天的日期重写（只改文字，不改状态）"""
    for d in ((state or {}).get("mail") or {}).values():
        v = d.get("expiry") if isinstance(d, dict) else None
        if not v:
            continue
        for i in v.get("issues") or []:
            i[2] = _EXP_TXT.sub(lambda m: f"domain registration {expiry_words(day_diff(_date_ts(m[1]), now))} ({m[1]}, source {m[2]})", i[2])
        v["detail"] = _EXP_DET.sub(lambda m: _exp_detail(m[1], m[2], now), v.get("detail") or "")
    return state


def _exp_detail(date, src, now=None):
    n = day_diff(_date_ts(date), now)
    return f"{'expired' if n < 0 else 'expires'} {date} ({left_words(n).replace('expired ', '') + ('' if n <= 0 else ' left')}, source {src})"


def cert_desc(v, now=None):
    if not v.get("not_after"):
        return v.get("detail", "")
    na = v["not_after"]
    days = (na - (now or time.time())) / 86400
    date = time.strftime("%Y-%m-%d", time.localtime(na))
    n = day_diff(na, now)
    s = (f"expired {date}, " + (left_words(n).replace("expired ", "") if n < 0 else "today")) if days < 0 else (f"{left_words(n)} left (expires {date})" if n else f"expires today ({date})")
    if v.get("subject"):
        s += f" CN={v['subject']}"
    if v.get("issuer"):
        s += f" issuer={v['issuer']}"
    if v.get("err"):
        s += f"  [{v['err']}]"
    return s


def sane_zones(cfg, res):
    """用 127.0.0.1 测试：若某个列表对它也返回“列入”或错误码，说明列表失效/在拒绝我们，本次跳过"""
    zones = list(cfg.dnsbls)
    good, bad = [], {}
    with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
        rs = ex.map(lambda z: dnsbl_lookup(res, "127.0.0.1", cfg.query_zone(z)), zones)
        for z, (st, codes, msg) in zip(zones, rs):
            if st == "listed":
                bad[z] = f"returns {codes} for 127.0.0.1 (list dead or refusing service)"
            elif st == "error" and codes:
                bad[z] = msg
            else:
                good.append(z)
    return good, bad


def explain_codes(zone, codes):
    if zone.endswith("spamhaus.org"):
        return "; ".join(SPAMHAUS_CODES.get(c, c) for c in codes)
    return ",".join(codes)


def delist_url(zone, ip):
    """v4.2：精确匹配 → 后缀匹配（含 Spamhaus DQS）→ MXToolbox 详情页"""
    z = (zone or "").lower().rstrip(".")
    url = DELIST_URLS.get(z)
    if not url:
        url = next((u for sfx, u in DELIST_SUFFIX if any(z == x or z.endswith("." + x) for x in sfx)), GENERIC_URL)
    return url.format(ip=ip)


# =========================================================================== 邮件检查（第三期）
# IP 级（targets.conf 检查项里勾选）:
#   handshake  SMTP/IMAP/POP 完整握手：banner、EHLO、STARTTLS、明文 AUTH、EHLO/banner 主机名 vs PTR、各阶段延迟
#   tls        TLS 质量：接受哪些协议版本（TLS1.0/1.1 告警）、是否接受弱加密套件；和 cert 共用端口/SNI/STARTTLS
#   relay      开放中继探测：只到 RCPT TO 为止，绝不发 DATA；还需要 [relay] enabled = yes 才会运行
# 域名级（blmon.ini 里的 [maildomain 域名] 段）:
#   spf dkim dmarc mx mtasts tlsrpt dane dbl records(DNS 记录变更检测) expiry(域名注册到期，v4.0，每 24 小时最多一次)
MAIL_CHECKS = ("handshake", "tls", "relay")
DOMAIN_CHECKS = ("spf", "dkim", "dmarc", "mx", "mtasts", "tlsrpt", "dane", "dbl", "records", "expiry", "dnssec")
MAIL_TXT = {"ok": "OK", "warn": "warning", "fail": "failed", "none": "not deployed", "skip": "skipped", "closed": "port closed",
            "error": "check error"}
MAIL_ICON = {"ok": "✅", "warn": "⚠", "fail": "❌", "none": "ℹ", "skip": "⏭", "closed": "⛔", "error": "?"}
MAIL_BAD = ("warn", "fail")
MAIL_NAME = {"hs": "handshake", "tls": "TLS quality", "relay": "open relay", "spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC",
             "mx": "MX", "mtasts": "MTA-STS", "tlsrpt": "TLS-RPT", "dane": "DANE/TLSA", "dbl": "domain blacklist",
             "records": "DNS records", "expiry": "registration expiry", "dnssec": "DNSSEC"}
# 没写 [major] 段时，这些算“重点”黑名单（主流邮箱服务商会参考）
DEFAULT_MAJOR = ("zen.spamhaus.org", "b.barracudacentral.org", "bl.spamcop.net", "bl.mailspike.net",
                 "psbl.surriel.com", "truncate.gbudb.net", "dnsbl-1.uceprotect.net")
DEFAULT_DOMAIN_RBL = {"dbl.spamhaus.org": "Spamhaus DBL", "multi.uribl.com": "URIBL", "multi.surbl.org": "SURBL"}
DBL_CODES = {"127.0.1.2": "spam domain", "127.0.1.4": "phishing domain", "127.0.1.5": "malware domain",
             "127.0.1.6": "botnet C&C domain", "127.0.1.102": "abused legit domain (spam)",
             "127.0.1.103": "abused redirector domain", "127.0.1.104": "abused legit domain (phishing)",
             "127.0.1.105": "abused legit domain (malware)", "127.0.1.106": "abused legit domain (C&C)"}
URIBL_BITS = {2: "black", 4: "grey", 8: "red", 16: "multi"}
DKIM_COMMON_SELECTORS = ("default", "dkim", "mail", "selector1", "selector2", "google", "k1", "s1", "s2",
                         "smtp", "key1", "dkim1", "sm", "smartermail", "x", "mx")
# 端口 → 协议（ports 里可写 端口/协议 覆盖，例如 2525/smtp）
PORT_PROTO = {25: "smtp", 587: "smtp", 2525: "smtp", 465: "smtps",
              143: "imap", 993: "imaps", 110: "pop3", 995: "pop3s"}
SUBMISSION_PORTS = (587, 2525)
TLS_VERSIONS = (("TLSv1.3", "TLSv1_3"), ("TLSv1.2", "TLSv1_2"), ("TLSv1.1", "TLSv1_1"), ("TLSv1", "TLSv1"))
# 弱加密套件探测（OpenSSL 名称）；本机 OpenSSL 不支持的组会跳过，不算“服务器不接受”
WEAK_CIPHERS = (("RC4", "RC4"), ("3DES", "3DES"), ("NULL", "eNULL"), ("EXPORT", "EXP"),
                ("anonymous (aNULL)", "aNULL"), ("DES", "DES"))


def parse_mail_ports(spec):
    """'25, 465, 587, 993, 2525/smtp' -> [(25,'smtp'), (465,'smtps'), ...]"""
    out = []
    for item in spec.replace(",", " ").split():
        p, _, proto = item.partition("/")
        port = int(p)
        proto = (proto or PORT_PROTO.get(port, "")).lower()
        if proto not in ("smtp", "smtps", "imap", "imaps", "pop3", "pop3s"):
            sys.exit(f"[handshake] ports: {item} is invalid; use port/protocol, protocol = smtp smtps imap imaps pop3 pop3s")
        out.append((port, proto))
    return out


def _csv(v):
    return [x.strip() for x in (v or "").replace(",", " ").split() if x.strip()]


def mres(issues=None, detail="", status=None, debounce=False, **extra):
    """检查结果：issues = [[代码, warn/fail, 说明], ...]；status 默认取 issues 里最严重的"""
    issues = issues or []
    if status is None:
        status = "fail" if any(i[1] == "fail" for i in issues) else ("warn" if issues else "ok")
    return dict(status=status, issues=issues, detail=detail, debounce=debounce, **extra)


def _ms(t0):
    return int((time.monotonic() - t0) * 1000)


# ---------------------------------------------------------------- SMTP / IMAP / POP 握手 + 延迟
class _LineReader:
    """按行读取（一次 recv 可能收到多行，多出来的留到下一次）"""
    def __init__(self, sock, limit=65536):
        self.sock, self.buf, self.limit = sock, b"", limit

    def line(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise TLSSetupError("server closed the connection")
            self.buf += chunk
            if len(self.buf) > self.limit:
                raise TLSSetupError("response too long")
        ln, self.buf = self.buf.split(b"\n", 1)
        return ln.decode("utf-8", "replace").strip()


def _imap_until_tag(rd, tag):
    lines = []
    while True:
        ln = rd.line()
        lines.append(ln)
        if ln.startswith(tag + " ") or len(lines) > 50:
            return lines


def _pop_multiline(rd):
    lines = [rd.line()]
    if lines[0].startswith("+OK"):
        while lines[-1] != "." and len(lines) < 50:
            lines.append(rd.line())
    return lines


def _hs_smtp(cfg, s, port, proto, ptr, cmp_banner, sni, issues, m, t0):
    banner = _smtp_reply(s)
    m["banner_ms"] = _ms(t0)
    if not banner[0].startswith("220"):
        issues.append(["banner", "fail", f"server refuses the connection: {banner[0][:120]}"])
        return s, banner[0][:100]
    bhost = banner[0][4:].split()[0].lower().rstrip(".") if banner[0][4:].split() else ""
    s.sendall(f"EHLO {cfg.hs_helo}\r\n".encode())
    ehlo = _smtp_reply(s)
    m["ehlo_ms"] = _ms(t0)
    if not ehlo[0].startswith("250"):
        issues.append(["ehlo", "fail", f"EHLO rejected: {ehlo[0][:120]}"])
        return s, banner[0][:100]
    ehost = ehlo[0][4:].split()[0].lower().rstrip(".") if ehlo[0][4:].split() else ""
    exts = {ln[4:].strip().upper().split()[0] for ln in ehlo[1:] if len(ln) > 4 and ln[4:].strip()}
    auth = [ln[4:].strip().upper() for ln in ehlo[1:] if ln[4:].strip().upper().startswith("AUTH")]
    if port == 25 and ptr and cfg.hs_check_ptr:
        if cmp_banner and bhost and bhost != ptr:
            issues.append(["banner_ptr", "warn", f"banner hostname {bhost} differs from PTR {ptr}"])
        if ehost and ehost != ptr:
            issues.append(["ehlo_ptr", "warn", f"EHLO hostname {ehost} differs from PTR {ptr}"])
    detail = f"{bhost or banner[0][:60]}  extensions: {' '.join(sorted(exts))[:120]}"
    if proto == "smtps":
        return s, detail
    if "STARTTLS" not in exts:
        sev = "fail" if port in SUBMISSION_PORTS else "warn"
        issues.append(["starttls", sev, "STARTTLS not offered (mail can only travel in clear text)"])
        if auth and any(x in auth[0] for x in ("PLAIN", "LOGIN")):
            issues.append(["auth_plain", "warn", f"{auth[0][:40]} offered on a plain-text connection (passwords may be sent in clear)"])
        return s, detail
    if auth and any(x in auth[0] for x in ("PLAIN", "LOGIN")):
        issues.append(["auth_plain", "warn", f"{auth[0][:40]} offered before STARTTLS (clients may send passwords in clear)"])
    s.sendall(b"STARTTLS\r\n")
    r = _smtp_reply(s)
    if not r[0].startswith("220"):
        issues.append(["starttls_fail", "fail", f"STARTTLS rejected: {r[0][:100]}"])
        return s, detail
    try:
        s = _lax_ctx().wrap_socket(s, server_hostname=sni or None)
    except (ssl.SSLError, OSError) as e:
        issues.append(["starttls_fail", "fail", f"STARTTLS handshake failed, {tls_why(e)}"])
        raise _Closed(s)
    m["tls_ms"] = _ms(t0)
    return s, detail + f"  {s.version()}"


class _Closed(Exception):
    """握手中途失败、socket 已不可用（只用来把 socket 带出去关闭）"""
    def __init__(self, sock):
        super().__init__()
        self.sock = sock


def _hs_imap(s, port, issues, m, t0):
    rd = _LineReader(s)
    g = rd.line()
    m["banner_ms"] = _ms(t0)
    if not g.startswith("* OK") and not g.startswith("* PREAUTH"):
        issues.append(["greeting", "fail", f"unexpected IMAP greeting: {g[:120]}"])
        return g[:100]
    s.sendall(b"a1 CAPABILITY\r\n")
    caps = " ".join(_imap_until_tag(rd, "a1")).upper()
    m["ehlo_ms"] = _ms(t0)
    if port == 143 and "STARTTLS" not in caps:
        issues.append(["starttls", "warn", "IMAP 143 does not offer STARTTLS"])
    try:
        s.sendall(b"a2 LOGOUT\r\n")
    except OSError:
        pass
    return g[:100]


def _hs_pop(s, port, issues, m, t0):
    rd = _LineReader(s)
    g = rd.line()
    m["banner_ms"] = _ms(t0)
    if not g.startswith("+OK"):
        issues.append(["greeting", "fail", f"unexpected POP3 greeting: {g[:120]}"])
        return g[:100]
    s.sendall(b"CAPA\r\n")
    caps = " ".join(_pop_multiline(rd)).upper()
    m["ehlo_ms"] = _ms(t0)
    if port == 110 and "STLS" not in caps:
        issues.append(["starttls", "warn", "POP3 110 does not offer STLS"])
    try:
        s.sendall(b"QUIT\r\n")
    except OSError:
        pass
    return g[:100]


def handshake_check(cfg, ip, port, proto, ptr="", sni="", cmp_banner=True):
    """完整握手（只读、不登录、不发信）。返回 mres；端口连不上 = closed"""
    base = {"port": port, "proto": proto}
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((ip, port), timeout=cfg.hs_timeout)
    except OSError as e:
        return mres(status="closed", detail=f"{type(e).__name__}: {e}"[:120], debounce=True, **base)
    m = {"connect_ms": _ms(t0)}
    issues, detail, s = [], "", raw
    try:
        raw.settimeout(cfg.hs_timeout)
        if proto in ("smtps", "imaps", "pop3s"):
            s = _lax_ctx().wrap_socket(raw, server_hostname=sni or None)
            m["tls_ms"] = _ms(t0)
        if proto.startswith("smtp"):
            s, detail = _hs_smtp(cfg, s, port, proto, ptr, cmp_banner, sni, issues, m, t0)
            m["total_ms"] = _ms(t0)
            try:
                s.sendall(b"QUIT\r\n")
            except OSError:
                pass
        elif proto.startswith("imap"):
            detail = _hs_imap(s, port, issues, m, t0)
            m["total_ms"] = _ms(t0)
        else:
            detail = _hs_pop(s, port, issues, m, t0)
            m["total_ms"] = _ms(t0)
    except _Closed as e:
        s = e.sock
    except (TLSSetupError, ssl.SSLError, OSError) as e:
        issues.append(["handshake", "fail", f"TLS handshake failed, {tls_why(e)}" if s is raw and proto in ("smtps", "imaps", "pop3s") else f"handshake failed {type(e).__name__}: {e}"[:150]])
    finally:
        for x in {id(s): s, id(raw): raw}.values():
            try:
                x.close()
            except OSError:
                pass
    total = m.get("total_ms")
    if total is not None:
        if cfg.lat_fail_ms and total >= cfg.lat_fail_ms:
            issues.append(["slow", "fail", f"handshake took {total} ms (threshold {cfg.lat_fail_ms} ms)"])
        elif cfg.lat_warn_ms and total >= cfg.lat_warn_ms:
            issues.append(["slow", "warn", f"handshake took {total} ms (threshold {cfg.lat_warn_ms} ms)"])
    return mres(issues, detail, debounce=True, ms=m, **base)


def fmt_ms(m):
    if not m:
        return ""
    parts = [f"connect {m['connect_ms']}"]
    for k, n in (("tls_ms", "TLS"), ("banner_ms", "banner"), ("ehlo_ms", "EHLO"), ("total_ms", "total")):
        if m.get(k) is not None:
            parts.append(f"{n} {m[k]}")
    return " / ".join(parts) + " ms"


# ---------------------------------------------------------------- TLS 质量
def _tls_probe(ip, port, mode, sni, timeout, version=None, ciphers=None):
    """返回 ('yes', 版本, 套件) / ('no', 原因) / ('unknown', 原因)"""
    ctx = _lax_ctx()
    try:
        if version:
            v = getattr(ssl.TLSVersion, version)
            ctx.minimum_version = v
            ctx.maximum_version = v
        if ciphers:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2   # 弱套件只存在于 TLS1.2 及以下
            ctx.set_ciphers(ciphers + ":@SECLEVEL=0")
    except (ValueError, ssl.SSLError, AttributeError) as e:
        return ("unknown", f"local OpenSSL cannot run this probe: {e}"[:100])
    raw = None
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
        raw.settimeout(timeout)
        if mode == "starttls":
            _smtp_starttls(raw)
        s = ctx.wrap_socket(raw, server_hostname=sni or None)
        try:
            return ("yes", s.version(), (s.cipher() or ("", "", 0)))
        finally:
            if mode == "starttls":
                try:
                    s.sendall(b"QUIT\r\n")
                except OSError:
                    pass
            s.close()
    except ssl.SSLError as e:
        msg = f"{getattr(e, 'reason', '') or ''} {e}".upper()
        if "NO_PROTOCOLS_AVAILABLE" in msg or "NO_CIPHERS_AVAILABLE" in msg or "NO CIPHERS" in msg:
            return ("unknown", f"not supported by local OpenSSL: {e}"[:100])
        return ("no", str(e)[:100])          # 对端发 alert / 断开 = 不接受
    except (ConnectionResetError, BrokenPipeError) as e:
        return ("no", type(e).__name__)
    except (TLSSetupError, OSError) as e:
        return ("unknown", f"{type(e).__name__}: {e}"[:100])
    finally:
        if raw is not None:
            raw.close()


def tls_quality(cfg, ip, port, mode, sni=""):
    base = {"port": port, "mode": mode}
    try:
        socket.create_connection((ip, port), timeout=cfg.cert_timeout).close()
    except OSError as e:
        return mres(status="closed", detail=f"{type(e).__name__}: {e}"[:120], **base)
    sup, unknown, issues = {}, [], []
    for name, attr in TLS_VERSIONS:
        time.sleep(cfg.tls_pace)
        r = _tls_probe(ip, port, mode, sni, cfg.cert_timeout, version=attr)
        if r[0] == "unknown":
            if "OpenSSL" not in r[1] and not sup:
                # 第一个探测就因为 STARTTLS/网络失败：整个检查算出错，不告警
                return mres(status="error", detail=r[1], **base)
            unknown.append(name)
        sup[name] = r
    ok_versions = [n for n, r in sup.items() if r[0] == "yes"]
    if not ok_versions:
        return mres(status="error", detail="handshake failed for every TLS version (network/STARTTLS problem?)", **base)
    old = [n for n in ok_versions if n in cfg.tls_bad_protocols]
    if old:
        issues.append(["proto_old", "warn", f"still accepts obsolete protocols {', '.join(old)}"])
    if not any(n in ("TLSv1.2", "TLSv1.3") for n in ok_versions):
        issues.append(["proto_none_modern", "fail", "TLS 1.2/1.3 not supported"])
    if cfg.tls_require13 and "TLSv1.3" not in ok_versions:
        issues.append(["no_tls13", "warn", "TLS 1.3 not supported"])
    best = sup[ok_versions[0]]
    cipher = best[2]
    if cipher and cipher[2] and cipher[2] < 128:
        issues.append(["cipher_bits", "warn", f"negotiated cipher is only {cipher[2]} bits ({cipher[0]})"])
    weak, w_unknown = [], []
    if cfg.tls_weak_ciphers and any(n in ok_versions for n in ("TLSv1.2", "TLSv1.1", "TLSv1")):
        for label, spec in WEAK_CIPHERS:
            time.sleep(cfg.tls_pace)
            r = _tls_probe(ip, port, mode, sni, cfg.cert_timeout, ciphers=spec)
            if r[0] == "yes":
                weak.append(f"{label}({r[2][0]})")
            elif r[0] == "unknown":
                w_unknown.append(label)
    if weak:
        issues.append(["weak_cipher", "warn", "accepts weak ciphers: " + ", ".join(weak)])
    detail = "supports " + ", ".join(ok_versions) + (f"; negotiated {cipher[0]}" if cipher and cipher[0] else "")
    if unknown or w_unknown:
        detail += "; cannot probe locally: " + ", ".join(unknown + w_unknown)
    return mres(issues, detail, **base)


# ---------------------------------------------------------------- 开放中继探测（只到 RCPT，绝不 DATA）
def relay_check(cfg, ip):
    if not cfg.relay_rcpt:
        return mres(status="error", detail="[relay] rcpt_to not set, skipped")
    tests = [("external sender", cfg.relay_from)]
    if cfg.relay_local_from:
        tests.append(("local-domain sender", cfg.relay_local_from))
    lines, opened, refused = [], [], 0
    try:
        with socket.create_connection((ip, 25), timeout=cfg.hs_timeout) as s:
            s.settimeout(cfg.hs_timeout)
            b = _smtp_reply(s)
            if not b[0].startswith("220"):
                return mres(status="error", detail=f"unexpected banner: {b[0][:80]}")
            s.sendall(f"EHLO {cfg.hs_helo}\r\n".encode())
            if not _smtp_reply(s)[0].startswith("250"):
                return mres(status="error", detail="EHLO rejected")
            for label, frm in tests:
                s.sendall(f"MAIL FROM:<{frm}>\r\n".encode())
                r = _smtp_reply(s)
                if not r[0].startswith("2"):
                    lines.append(f"{label}: MAIL FROM rejected {r[0][:60]} (inconclusive)")
                    s.sendall(b"RSET\r\n")
                    _smtp_reply(s)
                    continue
                s.sendall(f"RCPT TO:<{cfg.relay_rcpt}>\r\n".encode())
                r = _smtp_reply(s)
                code = r[0][:3]
                if code in ("250", "251"):
                    opened.append(label)
                    lines.append(f"{label} {frm} -> {cfg.relay_rcpt}: RCPT accepted {r[0][:60]}")
                elif code.startswith("5"):
                    refused += 1
                    lines.append(f"{label}: rejected {r[0][:60]}")
                else:
                    lines.append(f"{label}: temporarily rejected {r[0][:60]} (inconclusive, maybe greylisting)")
                s.sendall(b"RSET\r\n")          # 放弃这封“信”，绝不发 DATA
                _smtp_reply(s)
            try:
                s.sendall(b"QUIT\r\n")
            except OSError:
                pass
    except (TLSSetupError, OSError) as e:
        return mres(status="error", detail=f"{type(e).__name__}: {e}"[:120])
    detail = "; ".join(lines)
    if opened:
        return mres([["open_relay", "fail", "🚨 Possible OPEN RELAY: relaying to an external domain was accepted without auth (" + ", ".join(opened)
                      + "). Expected if this host's IP is on the server's relay whitelist; see README"]], detail)
    if refused == 0:
        return mres(status="none", detail="inconclusive: " + detail)
    return mres([], detail)


# ---------------------------------------------------------------- DNS 小工具
class _DNSFail(Exception):
    pass


def _txt(res, name):
    """返回 TXT 字符串列表（不存在 = []）；查询失败抛 _DNSFail"""
    try:
        ans = res.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception as e:  # noqa
        raise _DNSFail(f"{name} TXT lookup failed {type(e).__name__}")
    return ["".join(b.decode("utf-8", "replace") for b in r.strings) for r in ans]


def _addrs(res, name, rtype="A"):
    try:
        return [r.address for r in res.resolve(name, rtype)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception as e:  # noqa
        raise _DNSFail(f"{name} {rtype} lookup failed {type(e).__name__}")


def _mx(res, name):
    """返回 [(优先级, 主机)]；没有 MX = []；域名不存在抛 dns.resolver.NXDOMAIN"""
    try:
        ans = res.resolve(name, "MX")
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        raise
    except Exception as e:  # noqa
        raise _DNSFail(f"{name} MX lookup failed {type(e).__name__}")
    return sorted((r.preference, str(r.exchange).rstrip(".").lower()) for r in ans)


def _tags(rec):
    out = {}
    for part in rec.split(";"):
        k, _, v = part.partition("=")
        if k.strip():
            out[k.strip().lower()] = v.strip()
    return out


# ---------------------------------------------------------------- SPF
class _SPFError(Exception):
    pass


_SPF_V = re.compile(r"(?i)^v=spf1(\s|$)")
_SPF_AMX = re.compile(r"(?i)^(a|mx)(:[^/]+)?(/\d{1,2})?(//\d{1,3})?$")


def _spf_walk(res, domain, ctx, depth=0):
    if depth > 10:
        raise _SPFError("include/redirect nested too deep (loop?)")
    recs = [t.strip() for t in _txt(res, domain) if _SPF_V.match(t.strip())]
    if not recs:
        return None
    if len(recs) > 1:
        raise _SPFError(f"{domain} has {len(recs)} SPF records (permerror; receivers treat it as no SPF)")
    tree = {"domain": domain, "raw": recs[0], "terms": [], "redirect": None, "all": None}
    redirect = None
    for tok in recs[0].split()[1:]:
        m = re.match(r"^([A-Za-z][\w.\-]*)=(.*)$", tok)
        if m:
            if m.group(1).lower() == "redirect":
                redirect = m.group(2)
            continue  # exp= 和未知修饰符按 RFC 忽略
        q = tok[0] if tok[0] in "+-~?" else "+"
        body = tok[1:] if tok[0] in "+-~?" else tok
        low = body.lower()
        if "%{" in body:
            ctx["macro"] = True
            ctx["lookups"] += low.split(":")[0] in ("include", "a", "mx", "ptr", "exists")
            tree["terms"].append((q, "unknown", body))
            continue
        if low == "all":
            tree["terms"].append((q, "all", None))
            if depth == 0 and tree["all"] is None:
                tree["all"] = q
        elif low.startswith(("ip4:", "ip6:")):
            try:
                net = ipaddress.ip_network(body[4:], strict=False)
            except ValueError:
                raise _SPFError(f"invalid {body}")
            tree["terms"].append((q, "net", [net]))
        elif low.startswith("include:"):
            ctx["lookups"] += 1
            sub = _spf_walk(res, body[8:], ctx, depth + 1)
            if sub is None:
                raise _SPFError(f"include:{body[8:]} has no SPF record (permerror)")
            tree["terms"].append((q, "include", sub))
        elif _SPF_AMX.match(body):
            mm = _SPF_AMX.match(body)
            kind, target = mm.group(1).lower(), (mm.group(2) or ":" + domain)[1:]
            plen = int(mm.group(3)[1:]) if mm.group(3) else 32
            ctx["lookups"] += 1
            try:
                hosts = [target] if kind == "a" else [h for _, h in _mx(res, target)][:10]
            except dns.resolver.NXDOMAIN:
                hosts = []
            nets = []
            for h in hosts:
                nets += [ipaddress.ip_network(f"{a}/{plen}", strict=False) for a in _addrs(res, h)]
            if not nets:
                ctx["void"] += 1
            tree["terms"].append((q, "net", nets))
        elif low == "ptr" or low.startswith("ptr:"):
            ctx["lookups"] += 1
            ctx["ptr"] = True
            tree["terms"].append((q, "unknown", body))
        elif low.startswith("exists:"):
            ctx["lookups"] += 1
            tree["terms"].append((q, "unknown", body))
        else:
            raise _SPFError(f"unrecognised SPF term \"{tok}\" (permerror)")
    if redirect:
        ctx["lookups"] += 1
        sub = _spf_walk(res, redirect, ctx, depth + 1)
        if sub is None:
            raise _SPFError(f"redirect={redirect} has no SPF record (permerror)")
        tree["redirect"] = sub
        if tree["all"] is None and depth == 0:
            tree["all"] = sub["all"]
    return tree


def _spf_eval(tree, ip):
    """返回 + - ~ ? 或 unknown（遇到 ptr/exists/宏且没有更早匹配）"""
    ip = ipaddress.ip_address(ip)
    uncertain = False
    for q, kind, data in tree["terms"]:
        if kind == "all":
            return "unknown" if uncertain else q
        if kind == "net" and any(ip in n for n in data if n.version == ip.version):
            return q
        if kind == "include":
            r = _spf_eval(data, str(ip))
            if r == "+":
                return q
            uncertain |= r == "unknown"
        if kind == "unknown":
            uncertain = True
    if tree["redirect"]:
        return _spf_eval(tree["redirect"], str(ip))
    return "unknown" if uncertain else "?"


SPF_RESULT = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral", "unknown": "undetermined (ptr/exists/macro)"}


def spf_check(cfg, res, domain, expect_ips):
    ctx = {"lookups": 0, "void": 0}
    try:
        tree = _spf_walk(res, domain, ctx)
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    except _SPFError as e:
        return mres([["spf_perm", "fail", str(e)]])
    if tree is None:
        return mres([["spf_missing", "fail", "no SPF record (receivers cannot tell who may send for this domain)"]])
    issues = []
    if ctx["lookups"] > 10:
        issues.append(["spf_lookups", "fail", f"{ctx['lookups']} DNS lookups > 10 (permerror, SPF is broken)"])
    elif ctx["lookups"] >= cfg.spf_lookup_warn:     # v4.2 默认 >= 8 提前预警
        issues.append(["spf_lookups_near", "warn", f"{ctx['lookups']} of 10 SPF DNS lookups used (warn at "
                                                   f"{cfg.spf_lookup_warn}); one more include can break SPF (permerror)"])
    if ctx["void"] > 2:
        issues.append(["spf_void", "fail", f"{ctx['void']} a/mx lookups return no address (more than 2 = permerror)"])
    a = tree["all"]
    if a == "+":
        issues.append(["spf_all", "fail", "+all: anyone can send as this domain"])
    elif a == "?":
        issues.append(["spf_all", "warn", "?all: neutral, gives no protection"])
    elif a is None:
        issues.append(["spf_all", "warn", "does not end with -all / ~all"])
    if ctx.get("ptr"):
        issues.append(["spf_ptr", "warn", "uses the deprecated ptr mechanism"])
    for ip in expect_ips:
        r = _spf_eval(tree, ip)
        if r != "+":
            sev = "warn" if r == "unknown" else "fail"
            issues.append([f"spf_ip:{ip}", sev, f"{cfg.label(ip)} is not authorised by SPF (result {SPF_RESULT[r]})"])
    return mres(issues, f"{tree['raw'][:180]} ({ctx['lookups']} lookups)")


# ---------------------------------------------------------------- DKIM
def dkim_key_bits(p):
    der = base64.b64decode(re.sub(r"\s", "", p) + "=" * (-len(re.sub(r"\s", "", p)) % 4))
    _, s, e = _der_tlv(der, 0)
    kids = _der_children(der, s, e)
    if kids[0][0] == 0x30 and len(kids) >= 2 and kids[1][0] == 0x03:  # SubjectPublicKeyInfo
        inner = der[kids[1][1] + 1:kids[1][2]]
        _, s2, e2 = _der_tlv(inner, 0)
        n = _der_children(inner, s2, e2)[0]
        mod = inner[n[1]:n[2]]
    else:                                                               # 裸 RSAPublicKey
        mod = der[kids[0][1]:kids[0][2]]
    return int.from_bytes(mod, "big").bit_length()


def dkim_one(cfg, res, domain, sel, auto=False):
    try:
        txts = _txt(res, f"{sel}._domainkey.{domain}")
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    recs = [t for t in txts if "p=" in t.replace(" ", "")]
    if not recs:
        if auto:
            return None
        # 用 warn 不用 fail：多数情况是 selector 填错（SmarterMail 每个域名的 selector 都不一样）
        return mres([["dkim_missing", "warn", f"no DKIM record for selector {sel} ({sel}._domainkey.{domain}): "
                      "the selector may belong to another domain (SmarterMail uses one per domain), check this domain's Email Signing; "
                      "if the selector is right, the record is not published and receivers will fail DKIM"]])
    tg = _tags(recs[0])
    issues = []
    if len(recs) > 1:
        issues.append(["dkim_multi", "warn", f"selector {sel} has {len(recs)} records, verification is unpredictable"])
    if tg.get("v") and tg["v"] != "DKIM1":
        issues.append(["dkim_syntax", "fail", f"v={tg['v']} is invalid (must be DKIM1)"])
    p = tg.get("p", "")
    k = tg.get("k", "rsa").lower()
    bits = None
    if not p:
        issues.append(["dkim_revoked", "fail", f"selector {sel} has an empty public key (p= revoked)"])
    elif k == "rsa":
        try:
            bits = dkim_key_bits(p)
        except Exception as e:  # noqa
            issues.append(["dkim_key", "fail", f"public key cannot be parsed ({type(e).__name__}), receivers will fail DKIM"])
        if bits and bits < cfg.dkim_min_bits:
            issues.append(["dkim_weak", "fail", f"RSA key is only {bits} bits (below {cfg.dkim_min_bits}; some receivers reject it)"])
        elif bits and cfg.dkim_warn_bits and bits < cfg.dkim_warn_bits:
            issues.append(["dkim_short", "warn", f"RSA key is {bits} bits, upgrade to {cfg.dkim_warn_bits} recommended"])
    elif k != "ed25519":
        issues.append(["dkim_syntax", "fail", f"unknown key type k={k}"])
    if "y" in [x.strip() for x in tg.get("t", "").split(":")]:
        issues.append(["dkim_testing", "warn", "t=y testing mode (receivers may ignore the signature result)"])
    return mres(issues, f"selector {sel}: k={k}" + (f" {bits} bits" if bits else ""))


def dkim_check(cfg, res, domain, selectors):
    """返回 {key: 结果}。DNS 无法列出 _domainkey 下有哪些 selector，所以：
    没配 selector = 跳过（不告警）；配了 auto = 试常见 selector，找不到也不告警"""
    if not selectors:
        return {"dkim": mres(status="skip", detail="no selector configured, skipped (set dkim_selectors in [maildomain] for this domain)")}
    out = {}
    explicit = [s for s in selectors if s.lower() != "auto"]
    for sel in explicit:
        out[f"dkim:{sel}"] = dkim_one(cfg, res, domain, sel)
    if not selectors or "auto" in [s.lower() for s in selectors]:
        found, errs = 0, 0
        for sel in DKIM_COMMON_SELECTORS:
            if sel in explicit:
                continue
            r = dkim_one(cfg, res, domain, sel, auto=True)
            if r is not None and r["status"] == "error":
                errs += 1
            elif r is not None:
                out[f"dkim:{sel}"] = r
                found += 1
        if not found and not explicit and selectors:
            out["dkim"] = (mres(status="error", detail=f"{errs} selector lookups failed") if errs else
                           mres(status="none", detail="no DKIM record under common selectors; set the real selector in dkim_selectors"))
    return out


# ---------------------------------------------------------------- DMARC
DMARC_LEVEL = {"none": 0, "quarantine": 1, "reject": 2}


def _dmarc_txt(res, name):
    return [t.strip() for t in _txt(res, f"_dmarc.{name}") if t.strip().lower().startswith("v=dmarc1")]


def dmarc_parent(res, domain):
    """自己没有记录的子域名：往上找管它的那一个（RFC 9989，总共最多查 8 次）→ (域名, 记录) 或 None"""
    L, found = domain.strip(".").split("."), []
    for n in [".".join(L[i:]) for i in range(1, len(L))][-7:]:
        recs = _dmarc_txt(res, n)
        if len(recs) != 1:
            continue
        psd = _tags(recs[0]).get("psd", "").lower()
        if psd == "n":
            return n, recs[0]
        if psd == "y":                              # 注册局自己的记录：管我们的是它下面那一层
            own = ".".join(L[-(n.count(".") + 2):])
            return next((x for x in found if x[0] == own), None)
        found.append((n, recs[0]))
    return found[-1] if found else None


def dmarc_check(cfg, res, domain):
    """照 RFC 9989（2026 年 5 月，取代 RFC 7489）"""
    try:
        recs = _dmarc_txt(res, domain)
        up = None if recs else dmarc_parent(res, domain)
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    if up:                                          # 用上级的 sp，没有就用 p
        tg = _tags(up[1])
        p = (tg.get("sp") or tg.get("p") or "none").lower()
        det = f"p={p}, from the record of {up[0]}"
        if p not in DMARC_LEVEL:
            return mres([["dmarc_syntax", "fail", f"the record of {up[0]} has an invalid policy: {p[:40]}"]], det)
        out = [["dmarc_weak", "warn", f"p={p} from {up[0]} is weaker than required {cfg.dmarc_min_policy} (spoofed mail is not blocked)"]] if DMARC_LEVEL[p] < DMARC_LEVEL.get(cfg.dmarc_min_policy, 0) else []
        if tg.get("t", "").lower() == "y" and p != "none":
            out.append(["dmarc_test", "warn", f"t=y at {up[0]}: test mode, receivers apply one level lower than p={p}"])
        return mres(out, det)
    if not recs:
        return mres([["dmarc_missing", "fail", "no DMARC record (required by Gmail/Yahoo for bulk senders)"]])
    if len(recs) > 1:
        return mres([["dmarc_multi", "fail", f"{len(recs)} DMARC records (receivers treat it as none)"]])
    tg = _tags(recs[0])
    issues = []
    p = tg.get("p", "").lower()
    if not p and any(u.strip().lower().startswith("mailto:") and "@" in u for u in tg.get("rua", "").split(",")):
        p = "none"
        issues.append(["dmarc_nop", "warn", "no p= in the record, receivers treat it as p=none"])
    if p not in DMARC_LEVEL:
        return mres([["dmarc_syntax", "fail", f"p={p or 'missing'} is invalid (must be none/quarantine/reject)"]], recs[0][:180])
    if DMARC_LEVEL[p] < DMARC_LEVEL.get(cfg.dmarc_min_policy, 0):
        issues.append(["dmarc_weak", "warn", f"p={p} is weaker than required {cfg.dmarc_min_policy} (spoofed mail is not blocked)"])
    sp = tg.get("sp", "").lower()
    if sp and sp not in DMARC_LEVEL:
        issues.append(["dmarc_syntax", "fail", f"sp={sp} is invalid"])
    elif sp and DMARC_LEVEL[sp] < DMARC_LEVEL[p]:
        issues.append(["dmarc_sp", "warn", f"subdomain policy sp={sp} is weaker than p={p}"])
    np = tg.get("np", "").lower()
    if np and np not in DMARC_LEVEL:
        issues.append(["dmarc_np", "warn", f"np={np[:40]} is invalid"])
    elif np and DMARC_LEVEL[np] < DMARC_LEVEL[p]:
        issues.append(["dmarc_np", "warn", f"np={np} is weaker than p={p}: mail from names that do not exist under this domain can be faked"])
    if tg.get("t", "").lower() == "y" and p != "none":
        issues.append(["dmarc_test", "warn", f"t=y: test mode, receivers apply one level lower than p={p}"])
    if tg.get("pct", "100") != "100":
        issues.append(["dmarc_pct", "warn", f"pct={tg['pct'][:20]} is no longer part of the DMARC standard, remove it"])
    for k in ("rua", "ruf"):
        for u in [x.strip() for x in tg.get(k, "").split(",") if x.strip()]:
            if not u.lower().startswith(("mailto:", "https:")):
                issues.append([f"dmarc_{k}", "warn", f"invalid {k} address: {u[:60]}"])
    if "rua" not in tg:
        issues.append(["dmarc_rua", "warn", "no rua (no DMARC aggregate reports, problems go unseen)"])
    return mres(issues, recs[0][:180])


# ---------------------------------------------------------------- MX / MTA-STS / TLS-RPT / 域名黑名单
def mx_check(cfg, res, domain, expect):
    try:
        mx = _mx(res, domain)
    except dns.resolver.NXDOMAIN:
        return mres([["mx_nxdomain", "fail", "domain does not exist (NXDOMAIN)"]])
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    if not mx:
        return mres([["mx_missing", "fail", "no MX record (inbound mail falls back to the A record or bounces)"]])
    if mx == [(0, "")]:
        return mres(status="none", detail="Null MX (domain declares it accepts no mail)")
    issues = []
    for _, h in mx:
        try:
            if not _addrs(res, h) and not _addrs(res, h, "AAAA"):
                issues.append([f"mx_host:{h}", "fail", f"MX host {h} does not resolve"])
        except _DNSFail as e:
            return mres(status="error", detail=str(e))
    up = []            # 这一轮连得上 port 25 的
    if cfg.mx_probe:   # 每个 MX 主机的 25 端口能否连上并给出 220 banner（只读 banner 后 QUIT）
        for _, h in mx:
            try:
                addrs = _addrs(res, h)
            except _DNSFail:
                continue
            for a in addrs[:2]:
                try:
                    with socket.create_connection((a, 25), timeout=cfg.hs_timeout) as s:
                        s.settimeout(cfg.hs_timeout)
                        up.append(a)
                        b = _smtp_reply(s)
                        try:
                            s.sendall(b"QUIT\r\n")
                        except OSError:
                            pass
                    if not b[0].startswith("220"):
                        issues.append([f"mx_banner:{h}", "fail", f"MX {h} ({a}) refuses connections: {b[0][:80]}"])
                except (TLSSetupError, OSError) as e:
                    issues.append([f"mx_down:{h}", "fail", f"MX {h} ({a}) port 25 {'refused' if isinstance(e, ConnectionRefusedError) else 'no answer'}"])
    hosts = {h for _, h in mx}
    for h in expect:
        if h not in hosts:
            issues.append([f"mx_lost:{h}", "fail", f"expected MX {h} is missing"])
    for h in sorted(hosts - set(expect)) if expect else []:
        issues.append([f"mx_extra:{h}", "warn", f"unexpected extra MX {h}"])
    net_issue = any(i[0].startswith(("mx_down", "mx_banner")) for i in issues)
    return mres(issues, ", ".join(f"{p} {h}" for p, h in mx), debounce=net_issue, up=up)


def _sts_match(pattern, host):
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.count(".") >= pattern.count(".") and host.split(".", 1)[1] == pattern[2:]
    return host == pattern


def mtasts_check(cfg, res, domain):
    try:
        recs = [t.strip() for t in _txt(res, f"_mta-sts.{domain}") if t.strip().lower().startswith("v=stsv1")]
        mx = _mx(res, domain)
    except dns.resolver.NXDOMAIN:
        return mres(status="error", detail="domain does not exist")
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    if not recs:
        return mres(status="none", detail="MTA-STS not deployed (optional)")
    if len(recs) > 1:
        return mres([["sts_multi", "fail", f"_mta-sts has {len(recs)} records"]])
    if not _tags(recs[0]).get("id"):
        return mres([["sts_id", "fail", "_mta-sts record is missing id="]])
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        with urllib.request.urlopen(url, timeout=cfg.cert_timeout, context=ssl.create_default_context()) as r:
            body = r.read(65536).decode("utf-8", "replace")
            if r.geturl() != url:
                return mres([["sts_redirect", "fail", "policy file is redirected (not allowed by RFC 8461)"]], debounce=True)
    except Exception as e:  # noqa
        return mres([["sts_fetch", "fail", f"cannot fetch policy file {url}: {type(e).__name__}: {e}"[:180]]], debounce=True)
    pol, mxp = {}, []
    for ln in body.splitlines():
        k, _, v = ln.partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            mxp.append(v)
        elif k:
            pol[k] = v
    issues = []
    mode = pol.get("mode", "")
    if pol.get("version") != "STSv1" or mode not in ("enforce", "testing", "none"):
        return mres([["sts_syntax", "fail", f"invalid policy file (version={pol.get('version')} mode={mode or 'missing'})"]])
    if mode == "none":
        issues.append(["sts_none", "warn", "policy mode=none (effectively withdrawn)"])
    try:
        if int(pol.get("max_age", "0")) < 86400:
            issues.append(["sts_maxage", "warn", f"max_age={pol.get('max_age')} is too short (>= 86400 recommended)"])
    except ValueError:
        issues.append(["sts_syntax", "fail", f"max_age={pol.get('max_age')} is invalid"])
    for _, h in mx:
        if h and not any(_sts_match(p, h) for p in mxp):
            sev = "fail" if mode == "enforce" else "warn"
            issues.append([f"sts_mx:{h}", sev, f"MX {h} is not in the MTA-STS policy mx list (senders will refuse delivery in enforce mode)"])
    return mres(issues, f"mode={mode} max_age={pol.get('max_age')} mx={','.join(mxp)}"[:180], debounce=True)


def tlsrpt_check(cfg, res, domain):
    try:
        recs = [t.strip() for t in _txt(res, f"_smtp._tls.{domain}") if t.strip().lower().startswith("v=tlsrptv1")]
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    if not recs:
        return mres(status="none", detail="TLS-RPT not deployed (optional)")
    if len(recs) > 1:
        return mres([["tlsrpt_multi", "fail", f"{len(recs)} TLS-RPT records"]])
    rua = [u.strip() for u in _tags(recs[0]).get("rua", "").split(",") if u.strip()]
    if not rua or any(not u.lower().startswith(("mailto:", "https:")) for u in rua):
        return mres([["tlsrpt_rua", "fail", "rua missing or invalid"]], recs[0][:180])
    return mres([], recs[0][:180])


def domain_rbl_check(cfg, res, domain):
    issues, errs, clean = [], [], 0
    for zone, desc in cfg.domain_rbls.items():
        q = f"{domain}.{cfg.query_zone(zone)}"
        try:
            codes = sorted({r.address for r in getattr(res, "own", res.resolve)(q, "A")}, key=ipkey)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            clean += 1
            continue
        except Exception as e:  # noqa
            errs.append(f"{desc} {type(e).__name__}")
            continue
        if any(c == "127.0.0.1" or not c.startswith("127.") or any(ipaddress.ip_address(c) in n for n in ERROR_NETS)
               for c in codes):
            errs.append(f"{desc} refused the query {','.join(codes)}")
            continue
        if zone.endswith("uribl.com"):
            bits = int(codes[0].split(".")[-1])
            why = ",".join(n for b, n in URIBL_BITS.items() if bits & b) or codes[0]
        elif "spamhaus" in zone:
            why = "; ".join(DBL_CODES.get(c, c) for c in codes)
        else:
            why = ",".join(codes)
        issues.append([f"dbl:{zone}", "fail", f"domain listed on {desc}: {why}"])
    if not issues and not clean and errs:
        return mres(status="error", detail="; ".join(errs))
    return mres(issues, ("cannot query: " + "; ".join(errs)) if errs else f"not listed on {clean} domain blacklists")


# ---------------------------------------------------------------- DANE / TLSA（仅当域名启用了 DNSSEC）
def _der_spki(der):
    """从 DER 证书取 SubjectPublicKeyInfo 的完整 DER（含头部），供 TLSA selector=1 比对"""
    _, s, e = _der_tlv(der, 0)
    _, ts, te = _der_tlv(der, s)
    i, fields = ts, []
    while i < te:
        tag, cs, ce = _der_tlv(der, i)
        fields.append((tag, i, ce))
        i = ce
    if fields[0][0] == 0xA0:
        fields = fields[1:]
    _, hs, he = fields[5]          # serial, sigAlg, issuer, validity, subject, SPKI
    return der[hs:he]


def _has_ds(res, domain):
    try:
        res.resolve(domain, "DS")
        return True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except Exception as e:  # noqa
        raise _DNSFail(f"{domain} DS lookup failed {type(e).__name__}")


def dane_check(cfg, res, domain):
    try:
        if not _has_ds(res, domain):
            return mres(status="none", detail="domain is not DNSSEC-signed, DANE not applicable")
        mx = [h for _, h in _mx(res, domain) if h]
    except dns.resolver.NXDOMAIN:
        return mres(status="error", detail="domain does not exist")
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    issues, info, any_tlsa = [], [], False
    for h in mx:
        try:
            recs = list(res.resolve(f"_25._tcp.{h}", "TLSA"))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            info.append(f"{h}: no TLSA")
            continue
        except Exception as e:  # noqa
            return mres(status="error", detail=f"_25._tcp.{h} TLSA lookup failed {type(e).__name__}")
        any_tlsa = True
        ee = [r for r in recs if r.usage in (1, 3)]
        if not ee:
            info.append(f"{h}: only DANE-TA(2)/PKIX-TA(0) records, not verified locally")
            continue
        try:
            addrs = _addrs(res, h)
            if not addrs:
                issues.append([f"dane_host:{h}", "fail", f"{h} has TLSA but does not resolve"])
                continue
            der, _ = _tls_fetch(addrs[0], 25, "starttls", h, _lax_ctx(), cfg.cert_timeout)
        except Exception as e:  # noqa
            issues.append([f"dane_conn:{h}", "fail", f"{h} STARTTLS certificate fetch failed {type(e).__name__}: {e}"[:150]])
            continue
        spki = _der_spki(der)
        ok = False
        for r in ee:
            data = der if r.selector == 0 else spki
            if r.mtype == 1:
                data = hashlib.sha256(data).digest()
            elif r.mtype == 2:
                data = hashlib.sha512(data).digest()
            if data == r.cert:
                ok = True
                break
        if ok:
            info.append(f"{h}: TLSA matches")
        else:
            issues.append([f"dane_mismatch:{h}", "fail",
                           f"{h} certificate does not match its TLSA record (DANE senders will refuse delivery; TLSA not updated after a cert change?)"])
    if not any_tlsa:
        return mres(status="none", detail="DNSSEC is on but MX hosts have no TLSA record (DANE not deployed, optional)")
    return mres(issues, "; ".join(info)[:200], debounce=True)


# ---------------------------------------------------------------- DNS 记录变更检测（防劫持 / 误改）
def records_snapshot(res, domain, hosts=(), selectors=()):
    """域名的 A/AAAA/MX/NS/SPF/DMARC 以及 MX 主机和 watch_hosts 的 A 记录，排好序便于比对"""
    snap = {}

    def get(name, rtype, fmt):
        try:
            return sorted({fmt(r) for r in res.resolve(name, rtype)})
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except Exception as e:  # noqa
            raise _DNSFail(f"{name} {rtype} lookup failed {type(e).__name__}")

    snap["A"] = get(domain, "A", lambda r: r.address)
    snap["AAAA"] = get(domain, "AAAA", lambda r: r.address)
    snap["MX"] = get(domain, "MX", lambda r: f"{r.preference} {str(r.exchange).rstrip('.').lower()}")
    snap["NS"] = get(domain, "NS", lambda r: str(r.target).rstrip(".").lower())
    snap["SPF"] = sorted(t for t in _txt(res, domain) if _SPF_V.match(t.strip()))
    snap["DMARC"] = sorted(t for t in _txt(res, f"_dmarc.{domain}") if t.strip().lower().startswith("v=dmarc1"))
    for h in sorted({m.split()[1] for m in snap["MX"] if len(m.split()) > 1 and m.split()[1]} | set(hosts)):
        snap[f"A {h}"] = get(h, "A", lambda r: r.address)
    # v4.3 邮件认证相关的记录和 DNSSEC 的 DS 也纳入变更监控
    snap["MTA-STS"] = sorted(t for t in _txt(res, f"_mta-sts.{domain}") if t.strip().lower().startswith("v=stsv1"))
    snap["TLS-RPT"] = sorted(t for t in _txt(res, f"_smtp._tls.{domain}") if t.strip().lower().startswith("v=tlsrptv1"))
    snap["DS"] = get(domain, "DS", lambda r: r.to_text())
    for sel in selectors:
        snap[f"DKIM {sel}"] = sorted(_txt(res, f"{sel}._domainkey.{domain}"))
    return snap


def records_check(cfg, res, domain, hosts=(), selectors=()):
    try:
        snap = records_snapshot(res, domain, hosts, selectors)
    except _DNSFail as e:
        return mres(status="error", detail=str(e))
    n = sum(len(v) for v in snap.values())
    return mres([], f"{n} records captured (A/AAAA/MX/NS/SPF/DMARC/MX host A)", snap=snap)


def records_diff(old, new):
    out = []
    for k in sorted(set(old) | set(new)):
        if k not in old and k.split()[0] in ("MTA-STS", "TLS-RPT", "DS", "DKIM"):
            continue          # v4.3 新增的项目：升级后第一次只记基线，不当成“新增”告警
        a, b = set(old.get(k, [])), set(new.get(k, []))
        if a == b:
            continue
        gone, added = sorted(a - b), sorted(b - a)
        out.append(f"{k}: " + "; ".join(([f"removed {', '.join(gone)}"] if gone else [])
                                       + ([f"added {', '.join(added)}"] if added else []))[:300])
    return out


# ---------------------------------------------------------------- v4.0 域名注册到期（RDAP → whois → 配置固定日期）
_RDAP_BOOT = {}          # 一次运行内缓存 IANA RDAP bootstrap（TLD → RDAP 服务地址）
_WHOIS_EXP_RE = re.compile(
    r"(?im)^\s*(?:registry expiry date|registrar registration expiration date|registry expiration date|expiry date|"
    r"expiration date|expiration time|expire date|expires on|expires|expire|paid-till|record expires on|"
    r"\[expires on\]|\[record expired\]|renewal date)\s*[:.\]]*\s*(.+?)\s*$")
_DATE_FMTS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y %H:%M:%S", "%d-%b-%Y", "%d %b %Y", "%Y.%m.%d",
              "%Y/%m/%d", "%d/%m/%Y", "%d.%m.%Y", "%b %d %Y", "%Y%m%d")


def parse_any_date(txt):
    """解析各家注册局常见的日期格式，返回 UTC 时间戳（只精确到天也够用）；解析不了返回 None"""
    t = re.sub(r"\s*\(.*\)$", "", (txt or "").strip().rstrip("."))
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", t)
    if m:
        t = f"{m.group(1)} {m.group(2)}"
    t = re.sub(r"\s*(UTC|GMT|Z)$", "", t, flags=re.I)
    for f in _DATE_FMTS:
        try:
            return calendar.timegm(datetime.datetime.strptime(t, f).timetuple())
        except ValueError:
            continue
    m = re.match(r"^(\d{4}-\d{2}-\d{2})", t)
    return calendar.timegm(datetime.datetime.strptime(m.group(1), "%Y-%m-%d").timetuple()) if m else None


def _http_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "blmon", "Accept": "application/rdap+json, application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(2 * 1024 * 1024).decode("utf-8", "replace"))


def rdap_expiry(cfg, domain):
    """RDAP（标准库 urllib）：返回 (到期时间戳 | None, 说明)。TLD 没有 RDAP 服务时返回 (None, 'no-rdap')"""
    tld = domain.rsplit(".", 1)[-1]
    if not _RDAP_BOOT:
        boot = _http_json(cfg.rdap_bootstrap, cfg.probe_timeout)
        for tlds, urls in boot.get("services", []):
            u = next((x for x in urls if x.startswith("https://")), urls[0] if urls else "")
            for x in tlds:
                _RDAP_BOOT[x.lower()] = u
    base = _RDAP_BOOT.get(tld)
    if not base:
        return None, "no-rdap"
    data = _http_json(base.rstrip("/") + "/domain/" + urllib.parse.quote(domain), cfg.probe_timeout)
    for e in data.get("events", []):
        if str(e.get("eventAction", "")).lower() in ("expiration", "registration expiration"):
            ts = parse_any_date(e.get("eventDate", ""))
            if ts:
                return ts, "RDAP"
    return None, "rdap-no-expiration"


def whois_expiry(cfg, domain):
    """降级：系统 whois 命令（.sg / .my 等没有 RDAP 的后缀）。没装 whois = (None, 'no-whois')"""
    import shutil
    import subprocess
    exe, text = shutil.which(cfg.whois_cmd), ""
    if exe:
        try:
            text = subprocess.run([exe, domain], capture_output=True, text=True, timeout=10).stdout or ""   # v4.2：whois 要跳转注册局，给 10 秒
        except (OSError, subprocess.SubprocessError, UnicodeError):
            text = ""
    for how in ("whois", "whois direct"):
        if how == "whois direct":
            try:
                text = _whois43(domain)
            except (OSError, UnicodeError) as e:
                return None, "no-whois" if not exe else "whois-" + type(e).__name__
        for m in _WHOIS_EXP_RE.finditer(text):
            ts = parse_any_date(m.group(1))
            if ts:
                return ts, how
    return None, "whois-no-date"


_WHOIS_AT = {}


def _whois43(domain, timeout=8):
    """直接问注册局的 port 43；地址由 IANA 告诉我们，每个后缀只问一次"""
    def ask(server, q):
        with contextlib.closing(socket.create_connection((server, 43), timeout=timeout)) as s:
            s.settimeout(timeout)
            s.sendall(q.encode("idna" if not q.isascii() else "ascii") + b"\r\n")
            b = b""
            while len(b) < 65536:
                c = s.recv(4096)
                if not c:
                    break
                b += c
            return b.decode("utf-8", "replace")
    tld = domain.rsplit(".", 1)[-1]
    if tld not in _WHOIS_AT:
        m = re.search(r"(?im)^whois:\s*([a-z0-9.\-]+)\s*$", ask("whois.iana.org", tld))
        _WHOIS_AT[tld] = m.group(1) if m else ""
    if not _WHOIS_AT[tld]:
        raise OSError("no whois server")
    return ask(_WHOIS_AT[tld], domain)


def domain_expiry_check(cfg, res, domain, dc):
    """域名注册剩余天数：< expiry_critical_days（14）= fail（CRITICAL），< expiry_warn_days（30）= warn（WARNING）。
    来源优先级：[maildomain] expiry_date（手工固定）> RDAP > whois。网络临时失败 = error（保持原状态，不告警）"""
    src, why = "", []
    ts = None
    if dc.get("expiry_date"):
        ts, src = parse_any_date(dc["expiry_date"]), "config"
        if ts is None:
            return mres([["exp_cfg", "warn", f"expiry_date '{dc['expiry_date'][:20]}' is not a date (use YYYY-MM-DD)"]])
    else:
        for fn in (rdap_expiry, whois_expiry):
            try:
                ts, src = fn(cfg, domain)
            except Exception as e:  # noqa  网络 / 限流 / 超时：换下一个来源
                ts, src = None, f"{fn.__name__.split('_')[0]}-{type(e).__name__}"
            if ts:
                break
            why.append(src)
        if ts is None:
            if any(w in ("no-rdap", "rdap-no-expiration") for w in why) and any(w in ("no-whois", "whois-no-date") for w in why):
                return mres(status="skip", detail="registration expiry unknown (" + ", ".join(why)
                            + "); set expiry_date = YYYY-MM-DD in [maildomain] for this domain")
            return mres(status="error", detail="registration expiry lookup failed: " + ", ".join(why))
    days = (ts - time.time()) / 86400
    date = time.strftime("%Y-%m-%d", time.gmtime(ts))
    n = day_diff(_date_ts(date))
    detail, text = _exp_detail(date, src), f"domain registration {expiry_words(n)} ({date}, source {src})"
    if days < 0:
        return mres([["exp_expired", "fail", text]], detail)
    if days < cfg.dom_exp_crit:
        return mres([["exp_crit", "fail", text]], detail)
    if days < cfg.dom_exp_warn:
        return mres([["exp_warn", "warn", text]], detail)
    return mres(detail=detail)


DOMAIN_FUNCS = {"spf": lambda cfg, res, d, dc: spf_check(cfg, res, d, dc["spf_ips"]),
                "dmarc": lambda cfg, res, d, dc: dmarc_check(cfg, res, d),
                "mx": lambda cfg, res, d, dc: mx_check(cfg, res, d, dc["mx_expect"]),
                "mtasts": lambda cfg, res, d, dc: mtasts_check(cfg, res, d),
                "tlsrpt": lambda cfg, res, d, dc: tlsrpt_check(cfg, res, d),
                "dbl": lambda cfg, res, d, dc: domain_rbl_check(cfg, res, d),
                "dane": lambda cfg, res, d, dc: dane_check(cfg, res, d),
                "records": lambda cfg, res, d, dc: records_check(cfg, res, d, dc.get("watch_hosts", ()), dc.get("dkim", ())),
                "dkim": lambda cfg, res, d, dc: dkim_check(cfg, res, d, dc["dkim"]),
                "expiry": lambda cfg, res, d, dc: domain_expiry_check(cfg, res, d, dc),
                "dnssec": lambda cfg, res, d, dc: _dnssec(cfg, res, d)}


def _dnssec(cfg, res, domain):
    import blext          # v4.3 放在同目录的 blext.py，用到才加载
    return blext.dnssec_check(cfg, res, domain)


# ---------------------------------------------------------------- 调度、状态、显示
ACTIVE_CHECKS = ("smtp", "cert", "handshake", "tls", "relay")


GOOD_INI, GOOD_TARGETS = "last-good.ini", "last-good-targets.conf"


def last_good(path):
    """设定读不了时：上一份能用的在哪里 → (ini, targets) 或 None。数据目录从坏掉的 ini 里找，找不到就用平常那个"""
    dirs = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            m = re.search(r"^\s*state_file\s*[=:]\s*(\S+)", f.read(), re.M)
        if m:
            dirs.append(os.path.dirname(os.path.join(os.path.dirname(os.path.abspath(path)), m.group(1))))
    except OSError:
        pass
    for d in dirs + ["/var/lib/blmon"]:
        p, t = os.path.join(d, GOOD_INI), os.path.join(d, GOOD_TARGETS)
        if os.path.isfile(p) and os.path.isfile(t):
            return p, t
    return None


def config_or_good(path, may):
    """看门狗、后备信和每小时那一轮：设定坏了也要能出声"""
    try:
        cfg = Config(path)
        if may:
            cfg.load_targets()
        return cfg
    except (SystemExit, Exception) as e:  # noqa
        good = last_good(path) if may else None
        if not good:
            raise
        print(f"{e}\nRunning with the last settings that worked")
        cfg = Config(good[0])
        cfg.targets_file = good[1]
        return cfg


def active_paused(cfg, state, now=None):
    """当前处于暂停期的 IP 集合"""
    now = now or time.time()
    return {ip for ip, b in ((state or {}).get("backoff") or {}).items() if b.get("until", 0) > now}


def tcp_answers(ip, port=25, timeout=6):
    """只连一次看通不通，不说话。暂停期间用：不会触发对方的防护，又知道它回来了没有"""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def targets_without_active(targets, paused):
    """暂停期的 IP：只保留黑名单/PTR/DNS 这类不连对方服务器的检查"""
    if not paused:
        return targets
    return [Target(t.ip, t.name, t.expect_ptr, [c for c in t.checks if c not in ACTIVE_CHECKS]) if t.ip in paused else t
            for t in targets]


def active_backoff(cfg, state, targets, paused, svc, certs, mail, now=None):
    """主动检查的连通性判断：
    原本能连上的服务器，这一轮所有主动检查都连不上（拒绝/超时）→ 很可能被对方 IDS 封了（或整台宕机）：
    暂停对它的主动检查 backoff_hours 小时并告警一次；暂停结束后再试，仍不通就继续暂停（不重复告警），
    通了就恢复并告知。返回 [(kind, ip, detail)]，kind = paused / resumed"""
    now = now or time.time()
    bo = state.setdefault("backoff", {})
    sm, ssv = state.get("mail", {}), state.get("svc", {})
    out = []
    for t in targets:
        if t.ip in paused or not any(c in t.checks for c in ("smtp", "cert", "handshake")):
            continue
        probes = []        # True = 连上了
        if (t.ip, "smtp") in svc:
            probes.append(svc[(t.ip, "smtp")]["status"] != "down")
        probes += [r["status"] != "closed" for (ip, _), r in (certs or {}).items() if ip == t.ip and r["status"] != "error"]
        probes += [r["status"] not in ("closed", "error") and not any(i[0] == "down" for i in r.get("issues") or [])
                   for (scope, k), r in (mail or {}).items() if scope == t.ip and k.startswith("hs:")]
        if not probes:
            continue
        if any(probes):
            if t.ip in bo:
                out.append(("resumed", t.ip, f"paused since {now_str(bo[t.ip].get('since'))}"))
                del bo[t.ip]
            continue
        was_up = ssv.get(t.ip, {}).get("smtp", {}).get("status") not in (None, "", "down") or \
            any(v.get("status") not in ("closed", "fail") for k, v in sm.get(t.ip, {}).items() if k.startswith("hs:")) or \
            t.ip in bo
        if not was_up:
            continue
        b = bo.setdefault(t.ip, {"since": round(now), "n": 0})
        b["n"] += 1
        b["until"] = round(now + cfg.backoff_hours * 3600)
        if b["n"] == 1:
            out.append(("paused", t.ip, f"all {len(probes)} active probes failed"))
    for ip in [i for i in bo if i not in cfg.by_ip]:
        del bo[ip]
    return out


def backoff_message(cfg, kind, ip, detail, outside=""):
    t = cfg.by_ip.get(ip)
    lab = t.label() if t else ip
    if kind == "paused" and outside:
        subj = f"[NOC Monitoring ALERT:WARNING] {lab} is up, but this monitoring server cannot reach its mail ports"
        L = [f"⚠ {outside}.", "  • Mail users are most likely not affected.",
             "  • Cause: a firewall rule, or the mail server's own IDS (SmarterMail: Manage → IDS Blocks) blocked the monitoring host.",
             f"  • Active checks to this server are paused for {cfg.backoff_hours:g} h so the block is not extended. Blacklist and PTR checks continue."]
    elif kind == "paused":
        subj = (f"[NOC Monitoring ALERT:CRITICAL] {lab}: no mail port answers")
        L = [f"⛔ Every SMTP / TLS connection from the monitoring server failed ({detail}).",
             "  • Either the server is down, or its IDS blocked the monitoring server (SmarterMail: Manage, IDS Blocks).",
             f"  • Active checks to this server are paused for {cfg.backoff_hours:g} h so the block is not extended. "
             "Blacklist and PTR checks continue."]
    else:
        subj = f"[NOC Monitoring RECOVERED] {lab} reachable again, active checks resumed"
        L = [f"✅ {lab}: SMTP / TLS connections work again ({detail}). Active checks resumed."]
    return subj, finish(L)


def run_mail_checks(cfg, res, targets, ptrs, state=None, force=False, domains=None):
    """返回 {(scope, key): 结果}；scope = IP 或 '@域名'。state 用于判断 tls/relay 是否到期（间隔运行）"""
    now = time.time()
    last = state.setdefault("mail_last", {}) if state is not None else {}

    def due(name, hours):
        if force or hours <= 0 or now - last.get(name, 0) >= hours * 3600 - 600:
            return True
        return False

    tls_due = due("tls", cfg.tls_interval)
    relay_due = cfg.relay_enabled and due("relay", cfg.relay_interval)
    groups = {}   # 同一台服务器的检查串行执行，避免同时开太多连接触发对方的防暴力破解 (IDS)
    for t in targets:
        ptr = ptrs.get(t.ip, {}).get("ptr", "")
        g = groups.setdefault(t.ip, [])
        if "handshake" in t.checks:
            for p, proto in cfg.hs_ports:
                g.append((f"hs:{p}", handshake_check, (cfg, t.ip, p, proto, ptr, cfg.sni_for(t), "smtp" not in t.checks)))
        if "tls" in t.checks and tls_due:
            for p, mode in cfg.tls_ports:
                g.append((f"tls:{p}", tls_quality, (cfg, t.ip, p, mode, cfg.sni_for(t))))
        if "relay" in t.checks and relay_due:
            g.append(("relay", relay_check, (cfg, t.ip)))
    exp_ran = []     # v4.0 域名注册到期：每个域名每 expiry_interval_hours（24）小时最多查一次，避免触发注册局限流
    dmap = cfg.domains if domains is None else domains
    # v4.2.5 每轮最多 expiry_max_per_run 个（最久没查的优先）；没轮到的保持“到期”，下一轮接着查
    def exp_hours(d):           # 明天就到期 / 已经过期：每 4 小时查一次，续费了很快就能看到
        m = re.search(r"\d{4}-\d\d-\d\d", ((((state or {}).get("mail") or {}).get("@" + d) or {}).get("expiry") or {}).get("detail") or "")
        return min(cfg.dom_exp_interval, 4) if m and day_diff(_date_ts(m[0])) <= 1 else cfg.dom_exp_interval
    exp_due = sorted([d for d, dc in dmap.items() if "expiry" in dc["checks"] and due(f"expiry@{d}", exp_hours(d))],
                     key=lambda d: (last.get(f"expiry@{d}", 0), d))
    cap = getattr(cfg, "dom_exp_max_per_run", 0)
    exp_ok = set(exp_due if force or not cap else exp_due[:cap])
    if len(exp_due) > len(exp_ok):
        log.info("expiry: %d domain(s) due, %d checked this run (expiry_max_per_run), rest next run", len(exp_due), len(exp_ok))
    for d, dc in dmap.items():
        cs = list(dc["checks"])
        if "expiry" in cs and d not in exp_ok:
            cs.remove("expiry")
        elif "expiry" in cs:
            exp_ran.append(d)
        groups[f"@{d}"] = [(c, DOMAIN_FUNCS[c], (cfg, res, d, dc)) for c in cs]
    groups = {k: v for k, v in groups.items() if v}

    def run_group(item):
        scope, jobs = item
        out = {}
        for i, (key, fn, args) in enumerate(jobs):
            if i and not scope.startswith("@"):
                time.sleep(cfg.pace)      # 同一台服务器：一个端口一个端口来，中间停一下
            try:
                r = fn(*args)
            except Exception as e:  # noqa  单项检查出错不影响其他检查
                log.exception("mail check %s %s raised an error", scope, key)
                r = mres(status="error", detail=f"{type(e).__name__}: {e}"[:150])
            if "status" in r:
                out[(scope, key)] = r
            else:
                out.update({(scope, k): v for k, v in r.items()})
        return out

    results = {}
    if groups:
        with ThreadPoolExecutor(max_workers=min(cfg.workers, 20)) as ex:
            for out in ex.map(run_group, groups.items()):
                results.update(out)
    if state is not None and not force:
        if tls_due:
            last["tls"] = now
        if relay_due:
            last["relay"] = now
        for d in exp_ran:
            last[f"expiry@{d}"] = now
    return results


def _sig(st, issues):
    return st, sorted(i[0] for i in issues or [])


def update_mail_state(cfg, state, results):
    sm = state.setdefault("mail", {})
    fails = state.setdefault("mail_fails", {})
    now = time.time()
    events = []
    for (scope, key), r in sorted(results.items()):
        st = r["status"]
        if st == "error":
            log.info("mail check %s %s error (state kept): %s", scope, key, r.get("detail", ""))
            continue
        old = sm.get(scope, {}).get(key)
        ost = (old or {}).get("status", "ok")
        issues = r["issues"]
        if "snap" in r:   # DNS 记录变更：和上次的基线比，变了就告警一次，然后把新记录作为基线
            new = {"status": "ok", "issues": [], "detail": r.get("detail", ""), "snap": r["snap"], "checked": now,
                   "since": (old or {}).get("since", now)}
            diff = records_diff(old["snap"], r["snap"]) if old and "snap" in old else []
            if diff:
                new["since"] = now
                events.append((scope, key, old, dict(new, status="warn", changed=True,
                                                     issues=[[f"rec{i}", "warn", d] for i, d in enumerate(diff)])))
            sm.setdefault(scope, {})[key] = new
            continue
        if st == "closed":
            if old is None or ost == "closed":
                sm.setdefault(scope, {})[key] = {"status": "closed", "issues": [], "detail": r.get("detail", ""),
                                                 "since": (old or {}).get("since", now), "checked": now}
                continue
            st, issues = "fail", [["down", "fail", f"port unreachable {r.get('detail', '')}".strip()]]
        fk = f"{scope}|{key}"
        if st in MAIL_BAD and r.get("debounce") and ost not in MAIL_BAD:
            fails[fk] = fails.get(fk, 0) + 1
            if fails[fk] < need_fails(cfg, scope):
                continue
        else:
            fails.pop(fk, None)
        new = {"status": st, "issues": issues, "detail": r.get("detail", ""), "checked": now}
        if r.get("ms"):
            new["ms"] = r["ms"]
        new["since"] = old.get("since", now) if old and ost == st else now
        if old is None:
            changed = st in MAIL_BAD
        elif ost == "closed" and st == "ok":
            changed = False
        else:
            changed = _sig(st, issues) != _sig(ost, old.get("issues"))
        if changed:
            events.append((scope, key, old, new))
        sm.setdefault(scope, {})[key] = new
    return events


def cleanup_mail_state(cfg, state, results):
    """删掉已不再检查的对象/端口/selector 的旧状态"""
    sm = state.get("mail", {})
    hs = {f"hs:{p}" for p, _ in cfg.hs_ports}
    tl = {f"tls:{p}" for p, _ in cfg.tls_ports}
    produced = {}
    for s, k in results:
        produced.setdefault(s, set()).add(k)

    def keep(scope, key):
        if scope.startswith("@"):
            d = scope[1:]
            if d not in cfg.domains:
                return False
            if key == "expiry" and "expiry" in cfg.domains[d]["checks"]:
                return True          # 不是每轮都查（24 小时一次），没查的那几轮保留上次结果
            return key in produced[scope] if scope in produced else True
        t = cfg.by_ip.get(scope)
        if not t:
            return False
        kind = key.split(":")[0]
        return ((kind == "hs" and "handshake" in t.checks and key in hs)
                or (kind == "tls" and "tls" in t.checks and key in tl)
                or (kind == "relay" and "relay" in t.checks and cfg.relay_enabled))

    for scope in list(sm):
        for key in [k for k in sm[scope] if not keep(scope, k)]:
            del sm[scope][key]
        if not sm[scope]:
            del sm[scope]
    fails = state.get("mail_fails", {})
    for fk in list(fails):
        scope, _, key = fk.partition("|")
        if not keep(scope, key):
            del fails[fk]


def mail_label(cfg, scope, key):
    kind, _, arg = key.partition(":")
    name = MAIL_NAME.get(kind, kind)
    if kind == "hs":
        p = int(arg)
        proto = dict(cfg.hs_ports).get(p, PORT_PROTO.get(p, ""))
        name = f"{proto.upper()} {p} handshake"
    elif kind == "tls":
        name = f"TLS quality {arg}"
    elif arg:
        name = f"{name} {arg}"
    who = f"domain {scope[1:]}" if scope.startswith("@") else cfg.label(scope)
    return f"{who} {name}"


def _mail_sort(x):
    s = x[0]
    return (0, ipkey(s), x[1]) if not s.startswith("@") else (1, s, x[1])


def fmt_mail_events(cfg, events):
    L = []
    if not events:
        return L
    L.append("📮 Mail checks")
    for scope, key, old, new in sorted(events, key=_mail_sort):
        st = new["status"]
        head = f"{MAIL_TXT.get(old['status'], old['status'])} → {MAIL_TXT[st]}" if old else MAIL_TXT[st]
        if new.get("changed"):
            head = "records changed (if you did not change them, check NOW whether the domain/DNS has been hijacked)"
        L.append(f"  {MAIL_ICON.get(st, '')} {mail_label(cfg, scope, key)}: {head}")
        for _, _, text in new["issues"]:
            L.append(f"      - {text}")
        extra = fmt_ms(new.get("ms")) if key.startswith("hs:") else ""
        if st == "ok" or key.startswith("hs:"):
            info = "  ".join(x for x in (new.get("detail", ""), extra) if x)
            if info:
                L.append(f"      {info[:200]}")
    return L


def fmt_mail_summary(cfg, state):
    L = []
    sm = state.get("mail", {})
    items = [(s, k, v) for s in sm for k, v in sm[s].items()]
    if not items:
        return L
    bad = sorted([x for x in items if x[2]["status"] in MAIL_BAD], key=_mail_sort)
    if bad:
        L.append(f"⚠ Mail check problems ({len(bad)}):")
        for s, k, v in bad:
            L.append(f"  • {mail_label(cfg, s, k)}: " + "; ".join(i[2] for i in v["issues"])[:300])
    else:
        n = sum(1 for x in items if x[2]["status"] == "ok")
        L.append(f"✅ All mail checks OK ({n}: handshake / TLS quality / relay / SPF / DKIM / DMARC / MX etc.)")
    none = sorted([x for x in items if x[2]["status"] == "none"], key=_mail_sort)
    if none:
        L.append("ℹ Not deployed / inconclusive (no alert): " + ", ".join(mail_label(cfg, s, k) for s, k, _ in none))
    skip = sorted([x for x in items if x[2]["status"] == "skip"], key=_mail_sort)
    if skip:
        L.append("⏭ DKIM skipped, no selector configured: " + ", ".join(s[1:] for s, _, _ in skip))
    hs = [v["ms"]["total_ms"] for s in sm for k, v in sm[s].items()
          if k.startswith("hs:") and v.get("ms", {}).get("total_ms") is not None]
    if hs:
        L.append(f"⏱ Handshake time: fastest {min(hs)} ms, slowest {max(hs)} ms ({len(hs)} ports)")
    return L


def print_mail_results(cfg, results):
    for (scope, key), r in sorted(results.items(), key=lambda x: _mail_sort((x[0][0], x[0][1]))):
        st = r["status"]
        line = f"{MAIL_ICON.get(st, '')} {mail_label(cfg, scope, key)}: {MAIL_TXT.get(st, st)}"
        info = "  ".join(x for x in (r.get("detail", ""), fmt_ms(r.get("ms"))) if x)
        print(line + (f"  {info[:220]}" if info else ""))
        for _, sev, text in r["issues"]:
            print(f"      - [{sev}] {text}")
        for k, v in (r.get("snap") or {}).items():
            print(f"      {k:<10} {', '.join(v) or '(none)'}"[:220])


# =========================================================================== 执行检查
def dnsbl_sweep(cfg, res, jobs):
    """v4.2.7 并发查所有 (IP, 黑名单)。返回 (结果, 失败数, 没查的数量)
      * targets.conf 里单独写的 IP 先查，网段里的 IP 打乱顺序，时间不够时每轮落下的不会总是同一批
      * 到 dnsbl_max_seconds 后不再发新查询；某个列表连续失败 zone_fail_limit 次后本轮不再查它
      * 没查的记为 error（= unknown，保持原状态，绝不当成“已解除”），但不计入失败率"""
    first = [j for j in jobs if j[0] in TARGET_LINE]
    rest = [j for j in jobs if j[0] not in TARGET_LINE]
    random.shuffle(rest)
    order = first + rest
    t_end = time.monotonic() + cfg.dnsbl_max_seconds if cfg.dnsbl_max_seconds else None
    lock, streak, dead = threading.Lock(), {}, set()

    def one(job):
        ip, z = job
        if t_end is not None and time.monotonic() > t_end:
            return "error", [], "skipped: run time cap reached"
        if z in dead:
            return "error", [], "skipped: list not answering this run"
        out = dnsbl_lookup(res, ip, cfg.query_zone(z))
        if cfg.zone_fail_limit:
            with lock:
                streak[z] = streak.get(z, 0) + 1 if out[0] == "error" else 0
                if streak[z] >= cfg.zone_fail_limit:
                    dead.add(z)
        return out

    bl, errors, skipped, capped = {}, 0, 0, False
    with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
        for job, out in zip(order, ex.map(one, order)):
            bl[job] = out
            if out[0] == "error" and out[2].startswith("skipped: "):
                skipped += 1
                capped = capped or "time cap" in out[2]
            elif out[0] == "error":
                errors += 1
    cfg.sweep_info = {"skipped": skipped, "capped": capped, "dead": sorted(dead)}
    if dead:
        log.warning("Not answering, dropped for the rest of this run: %s", ", ".join(sorted(dead)))
    if capped:
        log.warning("DNSBL time cap (%gs) reached, %d lookup(s) not done; previous state kept", cfg.dnsbl_max_seconds, skipped)
    return bl, errors, skipped


def resolver_alive(cfg, res):
    """v4.2.7 开跑前先确认解析器有应答，避免解析器没起来时几千个查询逐个等超时。
    根 NS 查不到时再试几个黑名单的测试地址，两样都失败才算坏"""
    for i in range(2):
        if i:
            time.sleep(2)
        if resolver_health(cfg, res)["ok"]:
            return True
        with ThreadPoolExecutor(max_workers=5) as ex:
            if any(r[0] != "error" or r[1] for r in
                   ex.map(lambda z: dnsbl_lookup(res, "127.0.0.2", cfg.query_zone(z)), list(cfg.dnsbls)[:5])):
                return True
    return False


def run_checks(cfg, res, targets, zones):
    jobs = [(t.ip, z) for t in targets if "dnsbl" in t.checks for z in zones]
    bl, errors, skipped = dnsbl_sweep(cfg, res, jobs)

    ptr_t = [t for t in targets if "ptr" in t.checks or "smtp" in t.checks or "handshake" in t.checks]
    ptrs = {}
    with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
        for t, r in zip(ptr_t, ex.map(lambda t: ptr_lookup(res, t.ip, t.expect_ptr), ptr_t)):
            ptrs[t.ip] = r

    sjobs = [(t.ip, c) for t in targets for c in ("smtp", "dns") if c in t.checks]

    def svc_one(j):
        ip, c = j
        if c == "smtp":
            return smtp_check(ip, cfg.smtp_timeout, ptrs.get(ip, {}).get("ptr", ""))
        return dns_check(ip, cfg.timeout)

    svc = {}
    with ThreadPoolExecutor(max_workers=min(cfg.workers, 20)) as ex:
        for j, r in zip(sjobs, ex.map(svc_one, sjobs)):
            svc[j] = r

    # 证书：每台服务器的端口串行 + 间隔（不同服务器之间并行），不同时对一台机器开多个连接
    cgroups = [(t.ip, cfg.sni_for(t)) for t in targets if "cert" in t.checks]

    def cert_one(g):
        ip, sni = g
        out = {}
        for i, (p, m) in enumerate(cfg.cert_ports):
            if i:
                time.sleep(cfg.pace)
            out[(ip, p)] = cert_check(cfg, ip, p, m, sni)
        return out
    certs = {}
    with ThreadPoolExecutor(max_workers=min(cfg.workers, 20)) as ex:
        for out in ex.map(cert_one, cgroups):
            certs.update(out)
    return bl, ptrs, svc, certs, errors, len(jobs) - skipped


def need_fails(cfg, ip, check="smtp"):
    """连续失败几次才算坏。blbrain 可以替个别 SMTP 目标调到 2 到 4 次；DNS 永远用设定的数字"""
    return (getattr(cfg, "tuned", None) or {}).get(f"smtp:{ip}", cfg.svc_fail_runs) if check == "smtp" else cfg.svc_fail_runs


# 时好时坏的服务：不必连续失败，最近 10 次坏了 5 次就算坏；要 10 次里最多坏 1 次才算好回来
LAST, OFTEN = 10, 5


def tally(d, bad, now, keep=43200):
    """记下最近 10 次的好坏（"0110…"），隔太久没查就重新数"""
    d["bits"] = ((d.get("bits", "") if now - d.get("bt", 0) < keep else "") + "01"[bool(bad)])[-LAST:]
    d["bt"] = round(now)
    return d["bits"]


def on_off(bits):
    return bits.count("1") >= OFTEN


def steady(bits):
    return bits.count("1") <= 1


def on_off_text(bits):
    return f"fails on and off, {bits.count('1')} of the last {len(bits)} checks failed"


def wobbly(d):
    """现在还是时好时坏吗。最近 5 次全部失败就不是了，是真的停了（part 记成 2）"""
    if d.get("part") and d.get("bits", "").endswith("1" * OFTEN):
        d["part"] = 2
    return d.get("part") == 1


def settled(d):
    """时好时坏的要怎样才算好回来：最近 10 次最多坏 1 次；中间真的停过一阵的，连续好 3 次就算"""
    return steady(d.get("bits", "")) or d.get("part") == 2 and d["bits"].endswith("000")


# 好了又坏、坏了又好：两小时内第二次坏，要先稳 15 分钟才说恢复；第三次起要稳 30 分钟。坏的时候照样马上讲
SWING, CALM = 7200, (0, 900, 1800)


def fell(d, now):
    """又坏了一次：记一笔"""
    d["falls"] = [t for t in d.get("falls") or () if now - t < SWING] + [round(now)]


def seen(d, bad, now, told):
    """每次查完记下来。已经讲过、还没说恢复的，中间好过又再坏，也算一次"""
    if bad:
        if told and not d.get("on"):
            fell(d, now)
        d["bad"] = round(now)
    d["on"] = int(bool(bad))


def falls(d, now):
    return sum(now - t < SWING for t in d.get("falls") or ())


def calm(d, now):
    """离上一次失败够久了吗"""
    n = falls(d, now)
    return n < 2 or now - d.get("bad", 0) >= CALM[min(n, len(CALM)) - 1]


def held(d, now):
    """这次有回应，但是还不能说恢复。查得慢的（10 分钟一次）不用等满 10 次：30 分钟没有再坏、连续好 3 次就算稳"""
    return bool(d.get("part") and not settled(d)) and not (now - d.get("bad", 0) >= CALM[-1] and d["bits"].endswith("000")) or not calm(d, now)


def swing_text(d, now, last="last at"):
    n = falls(d, now)
    return (f"fails on and off, {n} times in 2 hours, {last} {time.strftime('%H:%M', time.localtime(d.get('bad', now)))} {TZ_LABEL}" if n > 1 else on_off_text(d.get("bits", ""))) + ". Ok now"


def update_state(cfg, res, state, bl, ptrs, svc, certs=None, mail=None):
    now = time.time()
    ev = {"listed": [], "delisted": [], "remind": [], "ptr": [], "svc": [], "cert": [], "mail": [], "authdns": []}
    sbl = state.setdefault("dnsbl", {})
    spt = state.setdefault("ptr", {})
    ssv = state.setdefault("svc", {})
    sct = state.setdefault("cert", {})
    cfl = state.setdefault("cert_fails", {})

    # ---- DNSBL：新列入先等几秒二次确认，避免偶发误报
    new_pairs = [(ip, z) for (ip, z), r in bl.items() if r[0] == "listed" and z not in sbl.get(ip, {})]
    confirmed = set(new_pairs)
    if new_pairs and cfg.recheck_delay > 0:
        time.sleep(cfg.recheck_delay)
        with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
            rr = list(ex.map(lambda p: dnsbl_lookup(res, p[0], cfg.query_zone(p[1])), new_pairs))
        confirmed = {p for p, r in zip(new_pairs, rr) if r[0] == "listed"}
        for p in set(new_pairs) - confirmed:
            log.info("Not listed on recheck, ignored: %s @ %s", *p)

    # ---- 解除也要二次确认：本次查到 clean 的已列入项，等几秒再查一次，仍是 clean 才算解除；
    #      查询出错 / 超时 = unknown，保持原状态，绝不当成“已解除”
    gone = [(ip, z) for (ip, z), r in bl.items() if r[0] == "clean" and z in sbl.get(ip, {})]
    if gone and cfg.recheck_delay > 0:
        time.sleep(cfg.recheck_delay if not new_pairs else 0)
        with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
            rr = list(ex.map(lambda p: dnsbl_lookup(res, p[0], cfg.query_zone(p[1])), gone))
        for p, r in zip(gone, rr):
            if r[0] != "clean":
                log.info("Delisting not confirmed on recheck (%s), keeping listed: %s @ %s", r[0], *p)
                bl[p] = ("error", [], "recheck " + r[0]) if r[0] != "listed" else r

    unknown = {}
    for (ip, z), (st, codes, txt) in bl.items():
        if st == "error":
            unknown.setdefault(ip, []).append(z)
    zc = {}
    for zs in unknown.values():
        for z in zs:
            zc[z] = zc.get(z, 0) + 1
    state["unknown"] = {"n": sum(len(v) for v in unknown.values()), "ips": len(unknown),
                        "top": max(zc.items(), key=lambda x: x[1]) if zc else None,
                        "listed_kept": sum(1 for ip in unknown for z in unknown[ip] if z in sbl.get(ip, {}))}

    for (ip, z), (st, codes, txt) in bl.items():
        cur = sbl.get(ip, {}).get(z)
        if st == "error":
            continue  # 查询失败 = unknown：保持原状态（已列入的仍算列入，不会发“已解除”）
        if st == "listed":
            if cur is None:
                if (ip, z) in confirmed:
                    sbl.setdefault(ip, {})[z] = {"since": now, "codes": codes, "txt": txt, "reminded": now}
                    ev["listed"].append((ip, z, codes, txt))
            else:
                cur.update(codes=codes, txt=txt)
                if cfg.remind_hours > 0 and now - cur.get("reminded", now) >= cfg.remind_hours * 3600:
                    cur["reminded"] = now
                    ev["remind"].append((ip, z, cur["since"]))
        elif cur is not None:
            ev["delisted"].append((ip, z, cur.get("since")))
            del sbl[ip][z]
            if not sbl[ip]:
                del sbl[ip]

    # 已从清单移除的 IP，清理旧状态
    live = set(cfg.by_ip)
    for d in (sbl, spt, ssv, sct):
        for ip in [i for i in d if i not in live]:
            del d[ip]
    # 去掉 cert 检查或改了端口后，清理对应的旧证书状态
    ports = {str(p) for p, _ in cfg.cert_ports}
    for ip in list(sct):
        if "cert" not in cfg.by_ip[ip].checks:
            del sct[ip]
            continue
        for p in [p for p in sct[ip] if p not in ports]:
            del sct[ip][p]
        if not sct[ip]:
            del sct[ip]
    for k in list(cfl):
        ip, _, p = k.rpartition(":")
        if ip not in live or "cert" not in cfg.by_ip[ip].checks or p not in ports:
            del cfl[k]

    # ---- PTR（只对配置了 ptr 检查的 IP）
    for ip, r in ptrs.items():
        if r["status"] == "error" or "ptr" not in cfg.by_ip[ip].checks:
            continue
        new = {"status": r["status"], "ptr": r["ptr"]}
        old = spt.get(ip)
        if (old is None and new["status"] != "ok") or (old and (old["status"], old["ptr"]) != (new["status"], new["ptr"])):
            ev["ptr"].append((ip, old, dict(new, expect=r.get("expect", ""))))
        spt[ip] = new

    # ---- 服务：连续失败 N 次才判定 down，避免网络抖动误报；一直时好时坏的也算
    for (ip, c), r in svc.items():
        cur = ssv.setdefault(ip, {}).get(c, {"status": "up", "fails": 0, "since": now})
        st, det = r["status"], r.get("detail", "")
        b = tally(cur, st == "down", now)
        if r.get("skip") and not on_off(b):          # 还在等第几次失败：只记下好坏
            ssv[ip][c] = cur
            continue
        cur["hard"] = cur.get("hard", 0) + 1 if st == "down" else 0
        gone = False
        seen(cur, st == "down", now, cur["status"] == "down")
        if cur["status"] == "down" != st and (held(cur, now) if st == "up" else not calm(cur, now)):          # 这次刚好有回应（或外面刚说是好的），还没稳定：不说“恢复”
            cur["fails"] = 0
            cur["detail"] = swing_text(cur, now)
            ssv[ip][c] = cur
            continue
        if st == "down" and cur["status"] == "blocked" and cur["hard"] < need_fails(cfg, ip, c) and not (on_off(b) or r.get("sure") or r.get("out")):
            ssv[ip][c] = cur                          # 从“只是我们到不了”变成“真的坏了”：外面也证实（out）马上算，没有外面的证据就要连续几次
            continue
        if st in ("down", "blocked"):
            cur["fails"] = max(cur.get("fails", 0) + 1, need_fails(cfg, ip, c) if r.get("sure") else 0)          # sure = 已经连续失败够多次了
            if cur["fails"] < need_fails(cfg, ip, c) and cur["status"] not in ("down", "blocked"):
                if st != "down" or not on_off(b):
                    ssv[ip][c] = cur
                    continue
                cur["part"] = 1
            was = cur.get("part")
            if wobbly(cur) and st == "down":
                det = on_off_text(b)
            gone = st == "down" == cur["status"] and was == 1 and cur.get("part") == 2          # 本来时好时坏，现在一直连不上：要再讲一次
        else:
            cur["fails"] = 0
            cur.pop("part", None)
        if st != cur["status"] or gone:
            ev["svc"].append((ip, c, "up" if gone else cur["status"], st, det))
            if st == "down" and not gone:
                fell(cur, now)
            if not gone:
                cur["since"] = now
        cur.update(status=st, detail=det, ms=r.get("ms"))
        ssv[ip][c] = cur

    # ---- TLS 证书：状态变化、跨过更低的到期阈值、证书被更换 时告警
    for (ip, port), r in (certs or {}).items():
        st = r["status"]
        if st in ("closed", "busy"):
            continue  # 端口没开、对方这次不理我们：不算证书问题，保持原状态
        key = str(port)
        old = sct.get(ip, {}).get(key)
        fk = f"{ip}:{port}"
        if st == "none":
            if not (old or {}).get("not_after"):       # 从来没有提供 TLS：没有证书可以讲
                sct.get(ip, {}).pop(key, None)
                cfl.pop(fk, None)
                continue
            st, r = "tls_error", dict(r, status="tls_error", detail="TLS is no longer offered on this port")
        if st == "tls_error":  # 握手失败可能是偶发，和服务检查一样连续 N 次才算
            cfl[fk] = cfl.get(fk, 0) + 1
            if cfl[fk] < cfg.svc_fail_runs and (old or {}).get("status") != "tls_error":
                continue
        else:
            cfl.pop(fk, None)
        new = {k: r.get(k) for k in ("status", "mode", "sni", "not_after", "subject", "issuer", "tls", "err", "detail")
               if r.get(k) not in (None, "")}
        new["level"] = cert_level(cfg, r["not_after"]) if r.get("not_after") else 0
        if old is None:
            changed = st != "ok"
        else:
            changed = (old["status"] != st
                       or (st == "expiring" and new["level"] > old.get("level", 0))
                       or (st == "ok" and old.get("not_after") and r.get("not_after")
                           and abs(old["not_after"] - r["not_after"]) > 60))
        new["since"] = now if (old is None or old["status"] != st) else old.get("since", now)
        if changed:
            ev["cert"].append((ip, port, old, new))
        sct.setdefault(ip, {})[key] = new

    # ---- 邮件检查（握手 / TLS 质量 / 中继 / 域名记录）
    if mail is not None:
        cleanup_mail_state(cfg, state, mail)
        ev["mail"] = update_mail_state(cfg, state, mail)
    return ev


# =========================================================================== 消息
def rbl_aggregate(cfg, lists, bad_zones=()):
    """某 IP 当前命中的黑名单聚合：'命中 3/38（重点 2）：Spamhaus ZEN★, SpamCop★, PSBL'"""
    total = len(cfg.dnsbls) - len(bad_zones)
    major = [z for z in lists if z in cfg.major]
    names = [cfg.dnsbls.get(z, z) + ("★" if z in cfg.major else "") + (" (info)" if z in cfg.info_only else "")
             for z in sorted(lists, key=lambda z: (z not in cfg.major, z))]
    return f"listed on {len(lists)}/{total} (major {len(major)}): " + ", ".join(names)


def _dns_sort(e):
    """同一个域名可以同时有“DNS 服务器”和“公共 DNS”两种变化：只比名字，绝不比内容"""
    return e[0], str(e[2].get("kind") or "")


def fmt_events(cfg, ev, bad_zones, state=None):
    L = []
    if ev["listed"]:
        L.append(f"🚨 Newly blacklisted ({len(ev['listed'])})")
        for ip, z, codes, txt in sorted(ev["listed"], key=lambda x: (ipkey(x[0]), x[1])):
            tag = " (info only)" if z in cfg.info_only else (" [MAJOR]" if z in cfg.major else "")
            L.append(f"  • {cfg.label(ip)} → {cfg.dnsbls.get(z, z)}{tag}: {explain_codes(z, codes)}")
            if txt:
                L.append(f"      {txt}")
            L.append(f"      Lookup / delist: {delist_url(z, ip)}")
        if state is not None:
            for ip in sorted({e[0] for e in ev["listed"]}, key=ipkey):
                L.append(f"  ⇒ {cfg.label(ip)} now {rbl_aggregate(cfg, state.get('dnsbl', {}).get(ip, {}), bad_zones)}")
    if ev["delisted"]:
        L.append(f"✅ Removed from blacklist ({len(ev['delisted'])})")
        for ip, z, since in sorted(ev["delisted"], key=lambda x: (ipkey(x[0]), x[1])):
            dur = f", listed for about {(time.time() - since) / 3600:.1f} h" if since else ""
            L.append(f"  • {cfg.label(ip)} ← {cfg.dnsbls.get(z, z)}{dur}")
    if ev["remind"]:
        L.append(f"⏰ Still blacklisted ({len(ev['remind'])})")
        for ip, z, since in ev["remind"]:
            L.append(f"  • {cfg.label(ip)} @ {cfg.dnsbls.get(z, z)}, since {now_str(since)}")
    if ev["ptr"]:
        L.append("🔁 PTR changed")
        for ip, old, new in ev["ptr"]:
            o = f"{PTR_TXT[old['status']]} {old['ptr']}".strip() if old else "first check"
            n = f"{PTR_TXT[new['status']]} {new['ptr']}".strip()
            if new.get("expect") and new["status"] == "unexpected":
                n += f" (expected {new['expect']})"
            L.append(f"  • {cfg.label(ip)}: {o} → {n}")
    if ev["svc"]:
        L.append("🔌 Service status changed")
        for ip, c, o, n, detail in ev["svc"]:
            icon = "✅" if n == "up" else ("⚠" if n == "blocked" else "❌")
            L.append(f"  {icon} {cfg.label(ip)} {c.upper()}: {SVC_TXT.get(o, o)} → {SVC_TXT.get(n, n)}  {detail}")
    if ev.get("cert"):
        L.append("🔐 TLS certificates")
        for ip, port, old, new in sorted(ev["cert"], key=lambda x: (ipkey(x[0]), x[1])):
            st = new["status"]
            icon = "✅" if st == "ok" else ("⚠" if st == "expiring" else "❌")
            ns = CERT_TXT.get(st, st)
            if old is None:
                head = f"first check: {ns}"
            elif old["status"] == st == "ok":
                head = f"certificate replaced (old one expired {time.strftime('%Y-%m-%d', time.localtime(old['not_after']))})"
            elif old["status"] == st:
                head = f"still {ns}"
            else:
                head = f"{CERT_TXT.get(old['status'], old['status'])} → {ns}"
            L.append(f"  {icon} {cfg.label(ip)} {port}/{new.get('mode', 'tls').upper()}: {head}  {cert_desc(new)}")
    if ev.get("authdns"):
        L.append("🌐 Authoritative DNS (NS / SOA)")
        for zone, old, new in sorted(ev["authdns"], key=_dns_sort):
            icon = {"ok": "✅", "warn": "⚠", "bad": "❌"}[new["level"]]
            o = AUTHDNS_TXT.get((old or {}).get("level"), "first check")
            L.append(f"  {icon} {zone}: {o} → {AUTHDNS_TXT[new['level']]}  {new.get('detail', '')}")
            for name, _ in new.get("back") or ():
                L.append(f"      - {name} answers again, another name server is still down")
            for _, _, text in new["issues"]:
                L.append(f"      - {text}")
    L += fmt_mail_events(cfg, ev.get("mail"))
    if L and bad_zones:
        L.append("ℹ Blacklists skipped this run (dead or refusing queries): " + ", ".join(sorted(bad_zones)))
    return L


def mail_auth_hints(cfg, state):
    """v4.2 汇总里的“邮件认证”提示：每个域名 SPF 已用几次 DNS 查询（上限 10）+ DMARC 缺失 / p=none"""
    out = []
    sm = state.get("mail", {})
    for d in sorted(cfg.domains):
        v = sm.get(f"@{d}", {})
        parts = []
        spf = v.get("spf")
        if spf:
            m = re.search(r"\((\d+) lookups\)", spf.get("detail", ""))
            if m:
                n = int(m.group(1))
                parts.append(f"SPF {n}/10 lookups" + (" ⚠" if n >= cfg.spf_lookup_warn else ""))
            elif any(i[0] == "spf_missing" for i in spf.get("issues", [])):
                parts.append("SPF missing ⚠")
        dm = v.get("dmarc")
        if dm:
            iss = {i[0] for i in dm.get("issues", [])}
            if "dmarc_missing" in iss:
                parts.append("DMARC missing (no _dmarc record) ⚠")
            else:
                p = "none" if "dmarc_nop" in iss else ((re.search(r"\bp=(\w+)", dm.get("detail", "")) or [0, ""])[1]).lower()
                if p == "none":
                    parts.append("DMARC p=none (monitor only, spoofing not blocked) ⚠")
                elif p:
                    parts.append(f"DMARC p={p}")
        if parts:
            out.append(f"{d} " + ", ".join(parts))
    return out


def fmt_summary(cfg, state, bad_zones, title):
    L = [title]
    sbl, spt, ssv = state.get("dnsbl", {}), state.get("ptr", {}), state.get("svc", {})
    n_bl = len([t for t in cfg.targets if "dnsbl" in t.checks])
    L.append(f"Monitoring {len(cfg.targets)} IPs ({n_bl} checked against blacklists) x {len(cfg.dnsbls)} blacklists")
    # v4.2.4：只命中参考级黑名单（info_only，如 SPFBL）的 IP 不算 Blacklisted，放到 Info-only 一行（和 HTML 报告一致）
    real = sorted([ip for ip in sbl if any(z not in cfg.info_only for z in sbl[ip])], key=ipkey)
    if real:
        L.append(f"🚨 Blacklisted IPs: {len(real)}")
        for ip in real:
            L.append(f"  • {cfg.label(ip)}: {rbl_aggregate(cfg, sbl[ip], bad_zones)}")
    else:
        L.append("✅ No IP is blacklisted")
    zs = {}
    for ip in sbl:
        if ip not in real:
            for z in sbl[ip]:
                zs[z] = zs.get(z, 0) + 1
    if zs:
        L.append("ℹ Info-only (not counted): " + ", ".join(f"{cfg.dnsbls.get(z, z)} ×{n}" for z, n in sorted(zs.items())))
    bad_ptr = sorted([ip for ip, v in spt.items() if v["status"] != "ok"], key=ipkey)
    if bad_ptr:
        L.append("⚠ PTR problems:")
        for ip in bad_ptr:
            L.append(f"  • {cfg.label(ip)}: {PTR_TXT[spt[ip]['status']]} {spt[ip]['ptr']}".rstrip())
    elif spt:
        L.append("✅ All PTR records OK")
    bad_svc = [(ip, c, v) for ip in sorted(ssv, key=ipkey) for c, v in ssv[ip].items() if v["status"] != "up"]
    if bad_svc:
        L.append("⚠ Service problems:")
        for ip, c, v in bad_svc:
            L.append(f"  • {cfg.label(ip)} {c.upper()}: {SVC_TXT.get(v['status'], v['status'])} {v.get('detail', '')}")
    elif ssv:
        L.append("✅ All SMTP/DNS services OK")
    sct = state.get("cert", {})
    allc = [(ip, p, v) for ip in sorted(sct, key=ipkey) for p, v in sorted(sct[ip].items(), key=lambda x: int(x[0]))]
    bad_c = [x for x in allc if x[2]["status"] != "ok"]
    if bad_c:
        L.append("⚠ TLS certificate problems:")
        for ip, p, v in bad_c:
            L.append(f"  • {cfg.label(ip)} {p}/{v.get('mode', 'tls').upper()}: {CERT_TXT.get(v['status'], v['status'])}  {cert_desc(v)}")
    elif allc:
        ip, p, v = min(allc, key=lambda x: x[2].get("not_after", 9e18))
        L.append(f"✅ All TLS certificates OK ({len(allc)} ports, next expiry: {cfg.label(ip)} {p} {cert_desc(v)})")
    sa = state.get("authdns") or {}
    if sa:
        bad_a = [(z, v) for z, v in sorted(sa.items()) if v["level"] != "ok"]
        if bad_a:
            L.append("⚠ Authoritative DNS problems:")
            for z, v in bad_a:
                L.append(f"  • {z}: " + "; ".join(i[2] for i in v["issues"])[:300])
        else:
            L.append(f"✅ Authoritative DNS OK ({len(sa)} zone(s): every NS answers, SOA serials in sync)")
    L += fmt_mail_summary(cfg, state)
    ma = mail_auth_hints(cfg, state)
    if ma:
        L.append("ℹ Mail auth: " + " · ".join(ma))
    if bad_zones:
        L.append("ℹ Blacklists currently unavailable: " + ", ".join(sorted(bad_zones)))
    if snds_summary(cfg, state):
        L.append("ℹ " + snds_summary(cfg, state))
    for k, name, _ in EXT_SOURCES:          # v3.0 外部数据源（接入后才有）
        e = (state.get("ext") or {}).get(k)
        if e:
            L.append(f"{'✅' if e.get('level') == 'ok' else '⚠'} {name}: {e.get('text', '')}")
            L += [f"  • {it[0]}: {it[1]}" for it in (e.get("items") or [])]
    return L


def hb_ping(cfg, ok):
    """可选：运行成功/失败后访问一个外部 healthcheck URL（如自建或 healthchecks.io）。
    只发一个空的 GET 请求，不带任何监控数据；ping_url 留空（默认）= 不访问外部"""
    if not cfg.hb_ping_url:
        return
    if not cfg.hb_ping_url.lower().startswith(("https://", "http://")):
        log.warning("healthcheck ping_url must start with https://, ignored")
        return
    url = cfg.hb_ping_url if ok else cfg.hb_ping_url.rstrip("/") + "/fail"
    try:
        # 空 GET，不带任何参数/正文；短超时，失败只记日志，不影响本次运行和告警
        req = urllib.request.Request(url, headers={"User-Agent": "blmon"})
        with urllib.request.urlopen(req, timeout=cfg.hb_ping_timeout) as r:
            r.read(256)
    except Exception as e:  # noqa
        log.warning("healthcheck ping failed (monitoring not affected): %s", type(e).__name__)


def self_fail(cfg, why):
    """blmon 自己跑不下去（解析器坏了等）：告警，同一问题每 6 小时最多一封；然后按原逻辑退出"""
    log.error(why)
    if DRY_RUN:
        sys.exit(2)
    if TEST_TO:              # 测试发信：不写历史 / 状态，也不发心跳
        sys.exit(2)
    hb_ping(cfg, False)
    hist_append(cfg, {"t": round(time.time()), "ok": 0, "why": why[:200]})
    st = load_state(cfg.state_file)
    if st is not None:
        last = st.get("self_fail", {}).get("alerted", 0)
        if time.time() - last >= 6 * 3600:
            text = finish([f"❌ Monitoring run FAILED (blmon), checks were not completed: {why}",
                           "Blacklist problems will not be detected meanwhile. Check /var/log/blmon.log on the server or run blmon --selftest."])
            sj = tag_subject(cfg, "[NOC Monitoring self-check] Run failed")
            if send_all(cfg, sj, text, html_body=render_alert_html(sj, text)):
                st["self_fail"] = {"alerted": time.time(), "since": st.get("self_fail", {}).get("since", time.time()),
                                   "why": why}
                save_state(cfg.state_file, st)
    sys.exit(2)


_PLUR = re.compile(r"\b(\d[\d,]*)((?:<[^>]*>)*)( (?:[A-Za-z/&]+ ){0,5}?[A-Za-z/]+)\((s|es)\)")


def plur(t):
    """“1 item(s)” → “1 item”，“3 item(s)” → “3 items”"""
    return _PLUR.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + ("" if m.group(1) == "1" else m.group(4)), t)


def cut(s, n):
    """太长时在词的边界切断，不留半个名字"""
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[:n - 3].rsplit(" ", 1)[0].rstrip(" ,;:(.") + "..."


def finish(lines):
    return plur("\n".join(lines + [f"\n{now_str()}, {socket.gethostname()}"]))


# =========================================================================== HTML 邮件（早报 + 告警）
# 只用 table + 行内样式，Outlook（Word 引擎）/ Gmail / 手机都能正常显示；不引用外部图片/字体/脚本。
# 注意：Outlook 桌面版不认 CSS 的 font 简写，所以字号/字体/行高都分开写；字号整体偏大，不用点开放大就能看清。
# v4.1：浅灰底 #F4F6F9 + 纯白卡片 #FFFFFF + 1px #E2E8F0 细边框；深蓝页眉 #0F294A；低饱和度状态胶囊
_C = {"bg": "#F4F6F9", "card": "#FFFFFF", "ink": "#111827", "mut": "#5b6472", "line": "#E2E8F0", "zebra": "#F8FAFC",
      "head": "#0F294A", "head2": "#9FB3CF", "acc": "#5cc8f0", "link": "#0B5CAD",
      "ok": "#166534", "okbg": "#E7F6EC", "bad": "#991B1B", "badbg": "#FDECEC",
      "warn": "#92400E", "warnbg": "#FEF3E2", "na": "#475569", "nabg": "#EEF1F5",
      "off": "#64748b", "offbg": "#f1f5f9", "tile": "#E2E8F0", "code": "#F1F5F9"}
STATUS_PILL = {"ok": "OK", "warn": "WARNING", "bad": "CRITICAL", "na": "INFO", "off": "OFF"}
_MONO = "Consolas,Monaco,monospace"
_SANS = "'Segoe UI',Arial,'Helvetica Neue',Helvetica,sans-serif"
BRANDS = ("", "")   # [report] brand_left / brand_right：页眉左上角的双品牌文字（纯文字，不依赖图片）
EMAIL_BANNER = False  # [report] email_banner = yes：页眉上方再放 CID 内嵌横幅图片（默认不放）
_W = 600          # 邮件正文固定宽度（px）
_PAD = 24         # 左右留白


def _f(size, weight=400, family=None, color=None, lh=None):
    """拆开写的字体样式（Outlook 安全）"""
    lh = lh or round(size * 1.45)
    s = (f"font-family:{family or _SANS};font-size:{size}px;line-height:{lh}px;font-weight:{weight};"
         f"mso-line-height-rule:exactly;")
    return s + (f"color:{color};" if color else "")


def _pill(text, kind, size=13):
    fg, bg = _C[kind], _C[kind + "bg"]
    return (f'<span style="display:inline-block;padding:1px 8px;border-radius:10px;background:{bg};'
            f'border:1px solid {bg};{_f(size, 700, color=fg, lh=size + 6)}letter-spacing:.5px;white-space:nowrap">'
            f'{html.escape(text)}</span>')


def _code(text, size=13, color=None):
    """等宽浅灰胶囊：IP / Token / 关键数字（Outlook 不认圆角，会显示成浅灰底，照样清楚）"""
    return (f'<span style="{_f(size, 600, _MONO, color or _C["ink"], size + 6)}background:{_C["code"]};'
            f'border:1px solid {_C["tile"]};border-radius:10px;padding:0 6px;white-space:nowrap">{html.escape(str(text))}</span>')


_CODE_RE = re.compile(r"(HO-\d{8}-[MN]/?[MN]?-[0-9a-f]+|NOC-[A-Z]{2}-[\w-]+|\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b|"
                      r"(?<![\w:])\d{1,2}:\d{2}(?![\w:])|(?<![\w.%:/-])\d+(?:\.\d+)?%?(?![\w.%:/-]))")


def _codeify(text, size=13):
    """一句话里的 IP / Token / 数字自动套等宽胶囊，其余正常转义"""
    out, i = [], 0
    for m in _CODE_RE.finditer(text):
        out.append(html.escape(text[i:m.start()]))
        out.append(_code(m.group(0), size))
        i = m.end()
    return "".join(out) + html.escape(text[i:])


def _section(title, extra=""):
    return (f'<tr><td class="px" style="padding:16px {_PAD}px 6px">'
            f'<table width="100%" cellpadding="0" cellspacing="0" border="0" role="presentation"><tr>'
            f'<td style="{_f(12, 700, color=_C["mut"], lh=16)}letter-spacing:1.5px;text-transform:uppercase">'
            f'{html.escape(title)}</td>'
            f'<td class="hide-m" align="right" style="{_f(12, color=_C["mut"], lh=16)}">{extra}</td></tr></table></td></tr>')


def load_banner(path):
    """读横幅文件；成功返回 "ok"，否则返回原因关键字（v4.2.4，供 --check-config 显示）"""
    global BANNER
    try:
        if not path or not os.path.isfile(path):
            return "not-found"
        if os.path.getsize(path) > 300 * 1024:
            return "too-big"
        with open(path, "rb") as f:
            data = f.read()
        if data[:3] == b"\xff\xd8\xff" or data[:8] == b"\x89PNG\r\n\x1a\n":
            BANNER = data
            return "ok"
        return "not-jpeg-png"
    except PermissionError:
        return "no-permission"
    except OSError:
        return "unreadable"


def banner_mime():
    return "image/png" if BANNER and BANNER[:4] == b"\x89PNG" else "image/jpeg"


def html_preview(h):
    """预览文件（浏览器直接打开）里把 cid: 换成 data URI"""
    if BANNER and f"cid:{BANNER_CID}" in h:
        h = h.replace(f"cid:{BANNER_CID}", f"data:{banner_mime()};base64," + base64.b64encode(BANNER).decode())
    return h


def _shell(title, kicker, verdict, vk, body, foot, meta=None, summary2="", badge=None, head_extra="", preheader="",
           label=None):
    """v4.1 所有 HTML 邮件共用的外框（BetterStack / Datadog 式极简）：
    隐藏 Preheader → #0F294A 深蓝双品牌页眉（纯文字，右侧状态标签）→ 白底结论条 → 正文 → 页脚。
    600px 居中 role=presentation 表格，100% 行内样式；MSO 条件注释固定 Outlook 宽度/行高。
    label = (文字, 底色)：例如 ("CRITICAL ALERT", "#B91C1C") / ("STATUS REPORT", "#475569")；
    meta = [(标签, 值)] 一行小字；summary2 = 结论条下的一行；badge 仅为兼容旧调用（不再显示）"""
    when = time.strftime("%d %b %Y %H:%M", time.localtime()) + f" {TZ_LABEL}"
    host = html.escape(socket.gethostname())
    if not label:
        label = {"ok": ("OK", "#047857"), "warn": ("WARNING", "#B45309"), "bad": ("ALERT", "#B91C1C")}.get(
            vk, ("STATUS REPORT", "#475569"))
    ltxt, lbg = label
    if meta:
        metaline = " &nbsp;·&nbsp; ".join(
            f'<span style="color:{_C["head2"]}">{html.escape(k)}</span>&nbsp;<span style="color:#ffffff">{html.escape(v)}</span>'
            for k, v in meta)
    else:
        metaline = f'<span style="color:#ffffff">{when}</span> &nbsp;·&nbsp; <span style="color:{_C["head2"]}">{host}</span>'
    b1, b2 = BRANDS
    brand = (f'{html.escape(b1)}' + (f'&nbsp;&nbsp;<span style="color:#5B7BA6">|</span>&nbsp;&nbsp;{html.escape(b2)}' if b2 else "")
             if b1 else html.escape(APP_NAME))
    banner = (f'<tr><td style="padding:0;line-height:0;font-size:0;background:{_C["head"]}" bgcolor="{_C["head"]}">'
              f'<img src="cid:{BANNER_CID}" width="600" alt="{html.escape(" | ".join(b for b in BRANDS if b) or APP_NAME)}" '
              f'style="display:block;width:100%;max-width:100%;height:auto;border:0;outline:none"></td></tr>'
              ) if (BANNER and EMAIL_BANNER) else ""
    vtxt = (f'<tr><td class="px" style="padding:16px {_PAD}px 4px;{_f(17, 700, color=_C["ink"], lh=24)}">'
            f'{_pill(STATUS_PILL.get(vk, "INFO"), vk, 11)}&nbsp; {html.escape(verdict)}</td></tr>')
    sum2 = (f'<tr><td class="px" style="padding:0 {_PAD}px 4px;{_f(13, 400, _MONO, _C["mut"], 18)}">{summary2}</td></tr>'
            if summary2 else "")
    pre = html.escape(preheader or verdict)
    kick = f'<div style="{_f(11, 700, color=_C["head2"], lh=14)}letter-spacing:2px;text-transform:uppercase">{html.escape(kicker)}</div>' if kicker else ""
    foot_row = f"""<tr><td class="px" style="padding:12px {_PAD}px 14px;border-top:1px solid {_C['line']};{_f(12, color=_C['mut'], lh=18)}">
{foot}</td></tr>""" if foot else ""
    return plur(f"""<!doctype html><html xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office"><head>
<meta charset="utf-8"><meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="x-apple-disable-message-reformatting">
<!--[if gte mso 9]><xml><o:OfficeDocumentSettings><o:AllowPNG/><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->
<!--[if mso]><style type="text/css">table,td{{border-collapse:collapse;mso-table-lspace:0pt;mso-table-rspace:0pt}} body,table,td,div,span,a{{font-family:'Segoe UI',Arial,sans-serif !important}}@media only screen and (max-width:640px){{table.wrap,.wrap{{width:100%!important;max-width:100%!important}}td.px,.px{{padding-left:12px!important;padding-right:12px!important}}td.kpi,.kpi{{display:block!important;width:100%!important;box-sizing:border-box!important;margin-bottom:8px!important}}table.tbl,.tbl{{font-size:11px!important}}table.tbl td,table.tbl th{{padding:6px 5px!important;overflow-wrap:anywhere!important}}}}
@media only screen and (max-width:620px){{table.wrap,.wrap{{width:100%!important;max-width:100%!important}}td.px,.px{{padding-left:12px!important;padding-right:12px!important}}table[style*="border:1px solid"] thead,table[style*="border:1px solid"] th{{display:none!important}}table[style*="border:1px solid"] tr{{display:block!important;border-bottom:2px solid #E2E8F0!important;padding:8px 0!important}}table[style*="border:1px solid"] td{{display:block!important;width:100%!important;box-sizing:border-box!important;text-align:left!important;border:0!important;padding:3px 10px!important;white-space:normal!important}}}}
</style><![endif]-->
{head_extra}<title>{html.escape(title)}</title>
<style>
a {{ color:{_C['link']}; }}
@media only screen and (max-width:620px) {{
  .wrap {{ width:100% !important; }}
  .px {{ padding-left:14px !important; padding-right:14px !important; }}
  .hide-m {{ display:none !important; }}
  .blk {{ display:block !important; width:100% !important; box-sizing:border-box; }}
  .kpi {{ display:block !important; width:100% !important; max-width:100% !important; box-sizing:border-box; margin:0 0 6px 0 !important; }}   /* v4.2.6：手机上磁贴单列全宽 */
}}
</style></head>
<body style="margin:0;padding:0;background:{_C['bg']};-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%">
<div style="display:none;font-size:1px;color:{_C['bg']};line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all">{pre}{'&#847;&zwnj;&nbsp;' * 40}</div>
<table width="100%" cellpadding="0" cellspacing="0" border="0" role="presentation" bgcolor="{_C['bg']}" style="background:{_C['bg']}">
<tr><td align="center" style="padding:20px 8px">
<!--[if mso]><table class="wrap" width="{_W}" style="width:100%;max-width:100%" cellpadding="0" cellspacing="0" border="0" role="presentation" align="center"><tr><td><![endif]-->
<table class="wrap" width="{_W}" style="width:100%;max-width:100%" cellpadding="0" cellspacing="0" border="0" role="presentation" bgcolor="{_C['card']}"
 style="width:{_W}px;max-width:100%;background:{_C['card']};border:1px solid {_C['line']}">
{banner}<tr><td class="px" bgcolor="{_C['head']}" style="background:{_C['head']};padding:16px {_PAD}px 14px">
  <table width="100%" cellpadding="0" cellspacing="0" border="0" role="presentation"><tr>
  <td valign="middle" style="{_f(13, 700, color='#ffffff', lh=18)}letter-spacing:2px;text-transform:uppercase">{brand}</td>
  <td align="right" valign="middle" style="white-space:nowrap">
   <table cellpadding="0" cellspacing="0" border="0" role="presentation" align="right"><tr>
   <td bgcolor="{lbg}" style="background:{lbg};padding:5px 12px;border-radius:3px;{_f(11, 700, color='#ffffff', lh=14)}letter-spacing:1.5px;white-space:nowrap">{html.escape(ltxt)}</td>
   </tr></table></td></tr>
  <tr><td colspan="2" style="padding-top:12px">
   {kick}
   <div style="{_f(19, 600, color='#ffffff', lh=25)}padding-top:3px">{html.escape(title)}</div>
   <div style="{_f(12, 400, _MONO, _C['head2'], 17)}padding-top:6px">{metaline}</div>
  </td></tr></table>
</td></tr>
{vtxt}{sum2}
{body}
{foot_row}
</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr></table></body></html>""")


# =========================================================================== Microsoft SNDS
SNDS_BASE = "https://substrate.office.com/ip-domain-management-snds/SNDS/"
SNDS_PAGES = {"data": "DataKey", "status": "IpStatusKey"}
SNDS_COLORS = ("GREEN", "YELLOW", "RED")
SNDS_KEY_DAYS = 30        # Automated Data Access 的 key 30 天过期（要在 SNDS 网站关掉再开启才会换新 key）
SNDS_WARN_DAYS = 5        # 过期前几天开始提醒续期


def snds_key_of(v):
    """ini 里可以写 key 本身，也可以直接粘贴整条链接（取 key= 后面的部分）"""
    v = (v or "").strip()
    m = re.search(r"[?&]key=([A-Za-z0-9-]+)", v, re.I)
    if m:
        return m.group(1)
    return v if re.fullmatch(r"[A-Za-z0-9-]{16,64}", v) else ""


def _snds_get(cfg, page):
    """返回 (状态, 文本)：ok / nodata（404 = 没数据或 key 过期）/ invalid（400 = key 无效）/ error。错误信息里不带 URL 和 key"""
    import urllib.error
    url = f"{SNDS_BASE}{SNDS_PAGES[page]}?Key={urllib.parse.quote(cfg.snds_key)}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "noc-monitoring-snds/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read(2 * 1024 * 1024).decode("utf-8", "replace")
        return ("ok" if body.strip() else "nodata"), body
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return "nodata", ""
        if e.code == 400:
            return "invalid", "HTTP 400 (key invalid)"
        return "error", f"HTTP {e.code}"
    except Exception as e:  # noqa
        return "error", type(e).__name__ + ": " + str(getattr(e, "reason", "") or e).replace(cfg.snds_key, "***")[:120]


def snds_parse_data(text):
    """data.aspx（CSV，无表头）：IP, 开始, 结束, RCPT, DATA, 收件人数, 过滤结果, 投诉率, …
    按“过滤结果”那一列（GREEN/YELLOW/RED）定位，列序有变化也能读。trap hits：Microsoft 在 2026-07-22 拿掉了，所以不读（读不到不能写成 0）"""
    out, day = {}, ""
    for row in csv.reader(io.StringIO(text)):
        row = [c.strip() for c in row]
        if not row or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", row[0]):
            continue
        f = next((i for i, c in enumerate(row) if c.upper() in SNDS_COLORS), None)
        if f is None:
            continue

        def num(i):
            try:
                return int(row[i].replace(",", ""))
            except (IndexError, ValueError):
                return 0
        out[row[0]] = {"f": row[f].upper(), "cr": row[f + 1] if len(row) > f + 1 else "", "rcpt": num(f - 1)}
        day = day or (row[1].split()[0] if len(row) > 1 else "")
    return out, day


def snds_parse_status(text):
    """ipStatus.aspx：首 IP, 末 IP, Yes/No（是否被封）, 说明 → {首IP~末IP: 说明}，只保留被封的"""
    out = {}
    for row in csv.reader(io.StringIO(text)):
        row = [c.strip() for c in row]
        if len(row) >= 3 and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", row[0]) and row[2].lower().startswith("y"):
            rng = row[0] if row[1] in ("", row[0]) else f"{row[0]}-{row[1]}"
            out[rng] = (row[3] if len(row) > 3 else "blocked")[:160]
    return out


def snds_update(cfg, state, now=None, force=False):
    """每 interval_hours 小时拉一次。返回事件 [(kind, ip, detail)]：red / red_clear / blocked / unblocked / feed_error"""
    now = now or time.time()
    if not cfg.snds_key:
        return []
    sn = state.setdefault("snds", {})
    if not force and now - sn.get("tried", 0) < cfg.snds_hours * 3600:
        return []
    sn["tried"] = round(now)
    ev = []
    # ---- key 年龄：按 blmon 第一次看到这个 key 的时间算（换了 key 自动重新计时）；key 本身不存
    kid = hashlib.sha256(cfg.snds_key.encode()).hexdigest()[:12]
    if sn.get("key_id") != kid:
        sn.update(key_id=kid, key_since=round(now), key_ok=False, key_state="ok", n404=0, warned=False,
                  fails=0, error="")
    age_days = (now - sn["key_since"]) / 86400
    if age_days >= SNDS_KEY_DAYS - SNDS_WARN_DAYS and not sn.get("warned") and sn.get("key_state") == "ok":
        sn["warned"] = True
        ev.append(("key_expiring", "", f"{max(0, SNDS_KEY_DAYS - age_days):.0f}"))
    st, body = _snds_get(cfg, "data")
    st2, body2 = _snds_get(cfg, "status")
    if "invalid" in (st, st2) or (st == "nodata" and st2 == "nodata"
                                   and (sn.get("key_ok") or age_days >= SNDS_KEY_DAYS)):
        # 400 = key 无效；之前用这个 key 拿到过数据、现在两个接口都 404 连续 2 次 = 过期
        sn["n404"] = sn.get("n404", 0) + (0 if "invalid" in (st, st2) else 1)
        if "invalid" in (st, st2) or sn["n404"] >= 2 or age_days >= SNDS_KEY_DAYS:
            if sn.get("key_state") != "expired":
                ev.append(("key_expired", "", "HTTP 400, key invalid" if "invalid" in (st, st2)
                           else f"no data for 2 days and key is {age_days:.0f} days old"))
            sn["key_state"] = "expired"
        return ev
    if "error" in (st, st2):
        sn["fails"] = sn.get("fails", 0) + 1
        sn["error"] = body if st == "error" else body2
        if sn["fails"] == 3:      # 连续 3 天拉不到才告警一次（网络、Microsoft 那边出错等）
            ev.append(("feed_error", "", sn["error"]))
        return ev
    sn["fails"], sn["error"], sn["n404"] = 0, "", 0
    if st == "ok" or st2 == "ok":
        sn["key_ok"] = True
        if sn.get("key_state") == "expired":
            sn["key_state"] = "ok"
    data, day = snds_parse_data(body) if st == "ok" else ({}, "")
    old = sn.get("ips", {})
    if data:
        for ip, v in data.items():
            was = (old.get(ip) or {}).get("f")
            if v["f"] == "RED" and was != "RED":
                ev.append(("red", ip, f"complaint rate {v['cr'] or 'not given'}"))
            elif was == "RED" and v["f"] != "RED":
                ev.append(("red_clear", ip, v["f"]))
        sn["ips"], sn["day"], sn["got"] = data, day, round(now)
        hist = sn.setdefault("hist", {})
        # 第二格以前是 trap hits，留空位，旧版本才读得到
        hist[day or time.strftime("%m/%d/%Y", time.localtime(now))] = {ip: [v["f"][0], 0, v.get("rcpt", 0), v.get("cr", "")]
                                                                          for ip, v in data.items()}
        for k in sorted(hist, key=_snds_day_ts)[:-400]:
            del hist[k]
    blocked = snds_parse_status(body2) if st2 == "ok" else {}
    oldb = sn.get("blocked", {})
    for rng, why in blocked.items():
        if rng not in oldb:
            ev.append(("blocked", rng, why))
    for rng in oldb:
        if rng not in blocked:
            ev.append(("unblocked", rng, ""))
    sn["blocked"] = blocked
    sn["state"] = "ok" if (data or blocked or sn.get("ips")) else "nodata"
    return ev


def _snds_day_ts(d):
    for fmt in ("%m/%d/%Y", "%Y-%m-%d", "%m/%d/%y"):
        try:
            return time.mktime(time.strptime(d, fmt))
        except ValueError:
            pass
    return 0


def snds_summary(cfg, state):
    """一行摘要（不含 key）：智能结论 + 每个 IP 颜色 + 关键指标"""
    if not cfg.snds_key:
        return ""
    x = snds_insight(cfg, state)
    parts = [f"Microsoft SNDS{' ' + x['day'] if x['day'] else ''}: {x['verdict']}"]
    if x["tiles"]:
        parts.append(" ".join(f"{lab}={c[0]}" for _, lab, c, _n in x["tiles"]))
    parts += x["meta"]
    return " · ".join(parts)


def _cr_val(cr):
    """'< 0.1%' → 0.1，'0.3%' → 0.3，空 → None"""
    m = re.search(r"(\d+(?:\.\d+)?)", cr or "")
    return float(m.group(1)) if m else None


def _short_ip(ip):
    return "." + ip.rsplit(".", 1)[-1] if ip.count(".") == 3 else ip


def snds_insight(cfg, state):
    """交班报告里 SNDS 卡片要的全部数据 + 一句智能结论。没配置返回 None"""
    if not cfg.snds_key:
        return None
    sn = state.get("snds") or {}
    hist = sn.get("hist") or {}
    days = sorted(hist, key=_snds_day_ts)
    ips = sn.get("ips") or {}
    order = {"R": 0, "Y": 1, "G": 2}
    out = {"day": sn.get("day", ""), "tiles": [], "trend": [], "meta": [], "kind": "na", "verdict": ""}
    # 7 天趋势：每天取所有 IP 里最差的颜色
    for d in days[-7:]:
        worst = min((c for c, *_ in hist[d].values()), key=lambda c: order.get(c, 3), default="")
        out["trend"].append((d, worst))
    # 每个 IP 连续非绿几天
    def streak(ip):
        n = 0
        for d in reversed(days):
            c = (hist[d].get(ip) or ["G"])[0]
            if c == "G":
                break
            n += 1
        return n
    for ip in sorted(ips, key=ipkey):
        out["tiles"].append((ip, _short_ip(ip), ips[ip]["f"], cfg.by_ip[ip].name if ip in cfg.by_ip else ""))
    blocked = sn.get("blocked") or {}
    vol = sum(v.get("rcpt", 0) for v in ips.values())
    prev = hist[days[-2]] if len(days) >= 2 else None

    def prev_sum(i):
        return sum((v[i] if len(v) > i else 0) for v in prev.values()) if prev else None
    pvol = prev_sum(2)
    crs = [(_cr_val(v.get("cr")), ip) for ip, v in ips.items() if _cr_val(v.get("cr")) is not None]
    worst_cr = max(crs) if crs else None
    if ips:
        m = []
        if worst_cr:
            m.append(f"Complaints max {ips[worst_cr[1]]['cr']}" + (f" on {_short_ip(worst_cr[1])}" if worst_cr[0] >= 0.3 else ""))
        if vol:
            m.append(f"{vol:,} recipients" + (f" ({100 * (vol - pvol) / pvol:+.0f}%)" if pvol else ""))
        out["meta"] = m
    red = [ip for ip, v in ips.items() if v["f"] == "RED"]
    yel = [ip for ip, v in ips.items() if v["f"] == "YELLOW"]

    def who(lst, color):
        return ", ".join(f"{_short_ip(ip)} {color}" + (f" for {streak(ip)} days" if streak(ip) > 1 else "")
                         for ip in sorted(lst, key=ipkey)[:3])
    if sn.get("key_state") == "expired":
        out.update(kind="bad", verdict="SNDS key expired. Renew Automated Access to keep this view updated.")
    elif blocked:
        out.update(kind="bad", verdict=f"Microsoft is blocking {', '.join(sorted(blocked))[:60]}. Mail to Outlook/Hotmail is refused.")
    elif red:
        out.update(kind="bad", verdict=f"{len(red)} IP(s) rated RED by Microsoft: {who(red, 'red')}. Mail likely junked or rejected.")
    elif yel:
        out.update(kind="warn", verdict=f"{len(yel)} IP(s) degraded: {who(yel, 'yellow')}.")
    elif ips and time.time() - (sn.get("got") or 0) > 3 * 86400:        # 旧的绿色不能当成现在的
        out.update(kind="na", verdict=f"No new data from Microsoft since {time.strftime('%d %b', time.localtime(sn['got'])) if sn.get('got') else 'the start'}: key expired, or no data yet.")
    elif ips:
        out.update(kind="ok", verdict=f"All {len(ips)} IPs trusted by Microsoft.")
    else:
        out.update(kind="na", verdict="No data from Microsoft: key expired, or no data yet (published 1 to 2 days late).")
    if sn.get("fails") and sn.get("key_state") != "expired":
        out["meta"].append(f"feed error: {sn.get('error', '')}")
    left = snds_key_left(state)
    if left is not None and left <= SNDS_WARN_DAYS and sn.get("key_state") != "expired":
        out["meta"].append(f"key expires in {max(0, left):.0f} day(s)")
    return out


_SN_COL = {"GREEN": ("#059669", "#ffffff"), "YELLOW": ("#d97706", "#ffffff"), "RED": ("#dc2626", "#ffffff"),
           "G": "#10b981", "Y": "#f59e0b", "R": "#ef4444", "": "#d1d5db"}


def render_snds_html(cfg, state):
    """交班报告里的 Microsoft 信誉卡片：一句结论 + 每个 IP 一个色块 + 7 天趋势 + 关键指标（纯 table，Outlook 安全）"""
    x = snds_insight(cfg, state)
    if x is None:
        return ""
    L = _C["line"]
    dot = {"ok": _C["ok"], "warn": _C["warn"], "bad": _C["bad"], "na": "#9aa3af"}[x["kind"]]
    when = f"data for {x['day']}" if x["day"] else "no data yet"
    out = [_section("Microsoft reputation", html.escape(f"SNDS · {when}"))]
    # 结论行：彩色圆点 + 一句话
    out.append(f'<tr><td class="px" style="padding:0 {_PAD}px"><table width="100%" cellpadding="0" cellspacing="0" role="presentation" '
               f'style="border:1px solid {L};border-left:4px solid {dot}"><tr><td style="padding:10px 14px;'
               f'{_f(15, 600, color=_C["ink"], lh=22)}"><span style="color:{dot}">&#9679;</span>&nbsp; {html.escape(x["verdict"])}</td></tr>')
    # 色块 + 趋势（同一行：左色块，右 7 天）
    if x["tiles"] or x["trend"]:
        tiles = "".join(
            f'<td align="center" bgcolor="{_SN_COL[c][0]}" style="background:{_SN_COL[c][0]};padding:5px 0;width:46px;'
            f'{_f(13, 700, _MONO, _SN_COL[c][1], 16)}border-right:3px solid #ffffff">{html.escape(lab)}</td>'
            for _, lab, c, _n in x["tiles"][:10])
        trend = "".join(
            f'<td bgcolor="{_SN_COL.get(c, "#d1d5db")}" style="background:{_SN_COL.get(c, "#d1d5db")};width:12px;height:22px;'
            f'border-right:2px solid #ffffff;font-size:1px;line-height:1px">&nbsp;</td>' for _, c in x["trend"])
        out.append(f'<tr><td style="padding:0 14px 10px;border-top:1px solid {L}"><table width="100%" cellpadding="0" cellspacing="0" '
                   f'role="presentation"><tr><td valign="middle" style="padding-top:10px"><table cellpadding="0" cellspacing="0" '
                   f'role="presentation"><tr>{tiles}</tr></table></td>'
                   + (f'<td class="hide-m" align="right" valign="middle" style="padding-top:10px;white-space:nowrap">'
                      f'<table cellpadding="0" cellspacing="0" role="presentation" align="right"><tr>'
                      f'<td style="padding-right:8px;{_f(11, 700, color=_C["mut"], lh=14)}letter-spacing:1px">7 DAYS</td>{trend}'
                      f'</tr></table></td>' if trend else "")
                   + '</tr></table></td></tr>')
    if x["meta"]:
        out.append(f'<tr><td style="padding:0 14px 10px;{_f(13, color=_C["mut"], lh=19)}">'
                   f'{" &nbsp;·&nbsp; ".join(html.escape(m) for m in x["meta"])}</td></tr>')
    out.append('</table></td></tr>')
    return "".join(out)


def snds_key_left(state, now=None):
    sn = (state or {}).get("snds") or {}
    if not sn.get("key_since"):
        return None
    return SNDS_KEY_DAYS - ((now or time.time()) - sn["key_since"]) / 86400


def snds_message(cfg, kind, ip, detail):
    lab = cfg.label(ip) if ip in cfg.by_ip else ip
    if kind == "red":
        return (f"[NOC Monitoring ALERT] Microsoft SNDS RED: {lab}",
                finish([f"🔴 Microsoft SNDS rates {lab} RED ({detail}).",
                        "  • Outlook / Hotmail / Microsoft 365 will likely junk or reject mail from this IP.",
                        "  • SNDS data is 1–2 days old."]))
    if kind == "red_clear":
        return (f"[NOC Monitoring RECOVERED] Microsoft SNDS no longer RED: {lab}",
                finish([f"✅ Microsoft SNDS now rates {lab} {detail}."]))
    if kind == "blocked":
        return (f"[NOC Monitoring ALERT] Microsoft blocks {lab}",
                finish([f"⛔ Microsoft SNDS IP status: {lab} is BLOCKED ({detail}).",
                        "  • Mail from this IP to Outlook / Hotmail is being refused."]))
    if kind == "unblocked":
        return (f"[NOC Monitoring RECOVERED] Microsoft no longer blocks {lab}",
                finish([f"✅ Microsoft SNDS IP status: {lab} is no longer blocked."]))
    if kind == "key_expiring":
        return (f"[NOC Monitoring ALERT:WARNING] Microsoft SNDS key expires in {detail} day(s)",
                finish([f"🔑 The Microsoft SNDS Automated Data Access key expires in about {detail} day(s).",
                        "  • New key: SNDS site, Automated Access, turn it off and on again.",
                        "  • On the monitoring server, run the paste command from DEPLOY.md (SNDS) with the new key, "
                        "then  blmon --snds-check  should print SNDS-OK."]))
    if kind == "key_expired":
        return ("[NOC Monitoring ALERT:WARNING] Microsoft SNDS key expired",
                finish([f"🔑 Microsoft SNDS data can no longer be read ({detail}).",
                        "  • New key: SNDS site, Automated Access, turn it off and on again.",
                        "  • Paste the new key on the monitoring server (DEPLOY.md, SNDS), then run blmon --snds-check"]))
    return ("[NOC Monitoring self-check] Microsoft SNDS feed not working",
            finish([f"⚠ Could not read Microsoft SNDS data for 3 days in a row ({detail}).",
                    "  • Check Automated Data Access on the SNDS site; if the key changed, update [snds] key."]))


def snds_period(state, t_from, t_to):
    """周报/月报：每个 IP 非绿的天数"""
    hist = (state.get("snds") or {}).get("hist") or {}
    days = {d: v for d, v in hist.items() if t_from <= _snds_day_ts(d) < t_to}
    per = {}
    for d, ips in days.items():
        for ip, v in ips.items():
            p = per.setdefault(ip, {"G": 0, "Y": 0, "R": 0})
            p[v[0]] = p.get(v[0], 0) + 1
    return {"days": len(days), "per": per}


def report_problems(cfg, state, bad_zones):
    """汇总当前所有需关注的问题：[(IP或对象, 名称, 类别, 说明, 严重度 bad/warn)]"""
    out = []
    sbl, spt, ssv = state.get("dnsbl", {}), state.get("ptr", {}), state.get("svc", {})
    for ip in sorted(sbl, key=ipkey):
        lists = sbl[ip]
        major = [z for z in lists if z in cfg.major]
        names = ", ".join(cfg.dnsbls.get(z, z) for z in sorted(lists, key=lambda z: (z not in cfg.major, z)))
        only_ref = all(z in cfg.info_only for z in lists)
        out.append((ip, "Blacklist", f"listed on {len(lists)} (major {len(major)}): {names}", "warn" if only_ref else "bad"))
    for ip in sorted(spt, key=ipkey):
        v = spt[ip]
        if v["status"] != "ok":
            out.append((ip, "PTR", f"{PTR_TXT.get(v['status'], v['status'])} {v.get('ptr', '')}".strip() + (". Old address, the server has moved" if ip in cfg.retired else ""), "warn" if ip in cfg.retired else "bad"))
    for ip in sorted(ssv, key=ipkey):
        for c, v in ssv[ip].items():
            if v["status"] != "up":
                out.append((ip, c.upper(), v.get("detail") or SVC_TXT["blocked"] if v["status"] == "blocked" else f"{SVC_TXT.get(v['status'], v['status'])} {v.get('detail', '')}".strip(),
                            "warn" if v["status"] == "blocked" else "bad"))
    for ip, ports in sorted(state.get("cert", {}).items(), key=lambda x: ipkey(x[0])):
        for p, v in sorted(ports.items(), key=lambda x: int(x[0])):
            if v["status"] != "ok":
                kind = "bad" if v["status"] != "expiring" or cert_days(v) < cfg.cert_crit_days else "warn"
                out.append((ip, f"Cert {p}", f"{CERT_TXT.get(v['status'], v['status'])} {cert_desc(v)}", kind))
    for scope, items in state.get("mail", {}).items():
        for k, v in sorted(items.items()):
            if v["status"] in MAIL_BAD:
                who = scope if not scope.startswith("@") else scope[1:]
                prefix = f"domain {scope[1:]}" if scope.startswith("@") else cfg.label(scope)
                name = mail_label(cfg, scope, k)[len(prefix) + 1:]
                out.append((who, name, "; ".join(i[2] for i in v.get("issues", []))[:240],
                            "bad" if v["status"] == "fail" else "warn"))
    for d, v in sorted((state.get("extdns") or {}).items()):
        if v.get("status") != "ok":
            out.append((d, "Public DNS", v.get("detail", "Resolution failed on 8.8.8.8/1.1.1.1"), "bad"))
    for z, v in sorted((state.get("authdns") or {}).items()):     # v4.2 权威 DNS
        for _, lv, text in v.get("issues", []):
            out.append((z, "NS/SOA", text, lv))
    sn = state.get("snds") or {}
    if cfg.snds_key:
        left = snds_key_left(state)
        if sn.get("key_state") == "expired":
            out.append(("SNDS key", "SNDS key", "SNDS key expired: renew Automated Access and paste the new key", "warn"))       # 读不到评分，不等于评分差
        elif left is not None and left <= SNDS_WARN_DAYS:
            out.append(("SNDS key", "SNDS key", f"SNDS key expires in {max(0, left):.0f} day(s): renew Automated Access", "warn"))
        for ip, v in sorted((sn.get("ips") or {}).items(), key=lambda x: ipkey(x[0])):
            if v["f"] == "RED":
                out.append((ip, "Microsoft", f"SNDS RED ({sn.get('day', '')})", "bad"))
        for rng, why in sorted((sn.get("blocked") or {}).items()):
            out.append((rng, "Microsoft", f"blocked: {why}", "bad"))
    return out


_NA = f'<span style="{_f(14, color="#9aa3af", lh=20)}">&mdash;</span>'
PTR_SHORT = {"ok": "OK", "missing": "Missing", "mismatch": "Mismatch", "unexpected": "Changed"}


REPORT_CATCHUP = 3     # 小时：报告时段错过后，最多晚这么久补发


def _svc_word(detail):
    d = (detail or "").lower()
    return "timeout" if ("timed out" in d or "timeout" in d) else "unreachable"


def alert_subject(cfg, ev, mail_bad):
    """v4.0 即时告警标题（tag_subject 再转成 [ALERT] [严重度] … | NOC blmon）。
    核心三类（黑名单列入 / PTR 不匹配 / SMTP·DNS 端口超时或连不上）同一轮出现多类时，标题里逐类概括：
      [ALERT] [CRITICAL] 2 new listing(s) on 2 IP(s); 192.0.2.25 (MX-1) PTR mismatch; 192.0.2.26 (MX-2) SMTP timeout
    其他类（开放中继 / DNS 记录变更 / 证书 / 域名注册到期 / 其他邮件检查 / 恢复）沿用原来的优先级。"""
    parts, sev = [], "MAJOR"
    listed = ev["listed"]
    if listed:
        n_major = sum(1 for e in listed if e[1] in cfg.major)
        if len(listed) == 1:
            ip, z = listed[0][:2]
            parts.append(f"{cfg.label(ip)} listed on {cfg.dnsbls.get(z, z)}")
        else:
            ips = {e[0] for e in listed}
            parts.append(f"{len(listed)} new blacklist listing(s) on {len(ips)} IP(s)"
                         + (f", {n_major} on major lists" if n_major else ""))
        if n_major:
            sev = "CRITICAL"
    ptr_bad = [e for e in ev["ptr"] if e[2]["status"] != "ok"]
    if ptr_bad:
        ip, _, new = ptr_bad[0]
        parts.append(f"{cfg.label(ip)} PTR {PTR_SHORT.get(new['status'], new['status']).lower()}"
                     + (" (FCrDNS failed)" if new["status"] == "mismatch" else "") if len(ptr_bad) == 1
                     else f"{len(ptr_bad)} PTR problem(s)")
    down = [e for e in ev["svc"] if e[3] not in SVC_FINE]
    if down:
        ip, c, _, _, detail = down[0]
        parts.append(f"{cfg.label(ip)} {c.upper()} port {_svc_word(detail)}" if len(down) == 1
                     else f"{len(down)} SMTP/DNS port(s) down")
        sev = "CRITICAL"
    cut = [e for e in ev["svc"] if e[3] == "blocked"]
    if cut and not ev.get("authdns"):
        if not parts:
            sev = "WARNING"
        parts.append(f"{cfg.label(cut[0][0])} is up, but this monitoring server cannot reach its {cut[0][1].upper()} port" if len(cut) == 1 else f"{len(cut)} ports blocked for this monitoring server only")
    # v4.2 权威 DNS：任一 NS 无响应 = CRITICAL；只有 serial 不一致 / lame = WARNING
    pd = [e for e in ev.get("authdns") or [] if e[2]["level"] != "ok" and e[2].get("kind") == "pubdns"]
    if pd:      # v4.2.3：公共解析器失败单独写标题（不再说成权威 NS 无响应）
        parts.append(f"{pd[0][0]} public DNS resolution failing" if len(pd) == 1 else f"{len(pd)} domain(s) failing public DNS resolution")
        sev = "CRITICAL"
    ad = [e for e in ev.get("authdns") or [] if e[2]["level"] != "ok" and e[2].get("kind") != "pubdns"]
    ad_bad = [e for e in ad if e[2]["level"] == "bad"]
    if ad_bad:
        z, _, new = ad_bad[0]
        dn = [i for i in new["issues"] if i[1] == "bad"]
        parts.append(f"{z} authoritative DNS: {len(dn)} NS not responding" if len(ad_bad) == 1
                     else f"{len(ad_bad)} zone(s) with authoritative NS not responding")
        sev = "CRITICAL"
    elif ad:
        z, _, new = ad[0]
        cut = {i[0][5:].partition("@")[0]: 1 for e in ad for i in e[2]["issues"] if i[0].startswith("path:")}
        if cut and all(i[0].startswith("path:") for e in ad for i in e[2]["issues"]):
            parts.append(f"{', '.join(list(cut)[:3])} {'is' if len(cut) == 1 else 'are'} up, but this monitoring server cannot reach {'it' if len(cut) == 1 else 'them'}")
        else:
            parts.append((f"{z} SOA serial mismatch" if any(i[0] == "serial" for i in new["issues"])
                          else f"{z} authoritative DNS warning") if len(ad) == 1 else f"{len(ad)} zone(s) with NS/SOA warnings")
        if len(parts) == 1:
            sev = "WARNING"
    if parts:
        return f"[NOC Monitoring ALERT:{sev}] " + "; ".join(parts)
    exp = [e for e in mail_bad if e[1] == "expiry"]
    certs_bad = [e for e in ev["cert"] if e[3]["status"] in CERT_BAD]
    if any(i[0] == "open_relay" for e in mail_bad for i in e[3]["issues"]):
        return "[NOC Monitoring CRITICAL] Possible open relay detected"
    if any(e[3].get("changed") for e in ev["mail"]):
        return "[NOC Monitoring DNS change] Domain records changed, please confirm it was intentional"
    if exp or certs_bad:            # 到期类：域名注册 + TLS 证书，同一轮都有时合在一个标题里
        parts, crit = [], False
        if exp:
            crit = any(e[3]["status"] == "fail" for e in exp)
            if len(exp) == 1:
                days = re.search(r"registration (expire[sd] [^(]+?) \(", exp[0][3]["issues"][0][2])
                parts.append(f"{exp[0][0][1:]} registration " + (days.group(1) if days else "expiry problem"))
            else:
                gone = sum(any(i[0] == "exp_expired" for i in e[3]["issues"]) for e in exp)
                parts.append(f"{len(exp)} domain registrations " + ("expired" if gone == len(exp) else "expiring soon" + (f" or expired ({gone})" if gone else "")))
        if certs_bad:
            crit = crit or any(e[3]["status"] != "expiring" or cert_days(e[3]) < cfg.cert_crit_days for e in certs_bad)
            n_exp = sum(e[3]["status"] == "expired" for e in certs_bad)
            if len(certs_bad) == 1:
                ip, port, _, new = certs_bad[0]
                parts.append(f"{cfg.label(ip)} port {port} " + (f"certificate {expiry_words(day_diff(new['not_after']))}"
                                                                if new["status"] == "expiring"
                                                                else f"certificate {CERT_TXT.get(new['status'], new['status'])}"))
            elif all(e[3]["status"] == "expiring" for e in certs_bad):
                parts.append(f"{len(certs_bad)} TLS certificate(s) expiring soon")
            else:
                parts.append(f"{len(certs_bad)} TLS certificate problem(s)" + (f" ({n_exp} expired)" if n_exp else ""))
        return f"[NOC Monitoring {'ALERT' if exp else 'CERT'}:{'CRITICAL' if crit else 'WARNING'}] " + "; ".join(parts)
    if mail_bad:
        return f"[NOC Monitoring ALERT] {len(mail_bad)} mail check(s) failing"
    if ev["delisted"]:
        if len(ev["delisted"]) == 1:
            ip, z = ev["delisted"][0][:2]
            return f"[NOC Monitoring RECOVERED] {ip} delisted from {cfg.dnsbls.get(z, z)}"
        return f"[NOC Monitoring RECOVERED] {len(ev['delisted'])} blacklist listing(s) delisted"
    if ev["svc"] and all(e[3] == "up" for e in ev["svc"]):
        up = ev["svc"]
        return (f"[NOC Monitoring RECOVERED] {cfg.label(up[0][0])} {up[0][1].upper()} back up" if len(up) == 1
                else f"[NOC Monitoring RECOVERED] {len(up)} SMTP/DNS service(s) back up")
    if ev["ptr"] and all(e[2]["status"] == "ok" for e in ev["ptr"]):
        return (f"[NOC Monitoring RECOVERED] {cfg.label(ev['ptr'][0][0])} PTR OK again" if len(ev["ptr"]) == 1
                else f"[NOC Monitoring RECOVERED] {len(ev['ptr'])} PTR record(s) OK again")
    if (ev["mail"] or ev["cert"]) and all(e[3]["status"] not in MAIL_BAD for e in ev["mail"]) and \
            all(e[3]["status"] not in CERT_BAD for e in ev["cert"]) and \
            any(e[2] is not None for e in ev["mail"] + ev["cert"]):
        return "[NOC Monitoring RECOVERED] Mail / certificate / domain checks back to normal"
    if ev["remind"]:
        return f"[NOC Monitoring] Reminder: {len(ev['remind'])} blacklist listing(s) still active"
    return "[NOC Monitoring] Status changed"


def split_events(cfg, ev):
    """v4.2 把一轮的事件拆成 (问题, 恢复) 两份：问题发 [ALERT]，恢复单独发一封 [RESOLVED]（同一套模板，绿色标签）"""
    keys = ("listed", "delisted", "remind", "ptr", "svc", "cert", "mail", "authdns")
    bad = {k: [] for k in keys}
    ok = {k: [] for k in keys}
    bad["listed"], bad["remind"], ok["delisted"] = list(ev["listed"]), list(ev["remind"]), list(ev["delisted"])
    for e in ev["ptr"]:
        (ok if e[2]["status"] == "ok" else bad)["ptr"].append(e)
    for e in ev["svc"]:
        (ok if e[3] == "up" else bad)["svc"].append(e)
    for e in ev.get("cert") or []:
        (ok if e[3]["status"] == "ok" else bad)["cert"].append(e)
    for e in ev.get("mail") or []:
        (bad if e[3].get("changed") or e[3]["status"] in MAIL_BAD else ok)["mail"].append(e)
    for e in ev.get("authdns") or []:
        back = ns_back(e[1], e[2])
        if back:                                     # 两台坏，好了一台：是好消息，不能又寄一封 CRITICAL
            ok["authdns"].append((e[0], e[1], dict(e[2], level="ok", issues=[], back=back)))
            continue
        if e[2]["level"] == "ok":
            ok["authdns"].append(e)
        else:
            now = dns_news(e[1], e[2])
            if now:
                bad["authdns"].append((e[0], e[1], dict(e[2], issues=now, level="bad" if any(i[1] == "bad" for i in now) else "warn")))
        if e[2]["level"] == "warn" and (e[1] or {}).get("level") == "bad":        # 严重的部分好了，剩下的不急：也要讲一声好了，不然单子一直开着
            ok["authdns"].append((e[0], e[1], dict(e[2], level="ok", eased=1)))
    return bad, ok


def resolved_subject(cfg, ok):
    """恢复通知标题（tag_subject 再转成 [RESOLVED] … | NOC blmon）"""
    items = []
    for ip, z, _ in ok["delisted"]:
        items.append(f"{cfg.label(ip)} delisted from {cfg.dnsbls.get(z, z)}")
    for ip, _, new in ok["ptr"]:
        items.append(f"{cfg.label(ip)} PTR OK again")
    for ip, c, _, _, _ in ok["svc"]:
        items.append(f"{cfg.label(ip)} {c.upper()} port {25 if c == 'smtp' else 53} answering again")
    for ip, port, old, new in ok["cert"]:
        items.append(f"{cfg.label(ip)} port {port} certificate " + ("renewed" if old and old["status"] == "ok" else "OK again"))
    for scope, key, _, _ in ok["mail"]:
        items.append(f"{mail_label(cfg, scope, key)} back to normal")
    for z, _, new in ok["authdns"]:
        items.append(f"{z} public DNS resolving again" if new.get("kind") == "pubdns"
                     else f"{z} authoritative DNS: the serious part is over, not every name server can be reached from here" if new.get("eased")
                     else f"{z} authoritative DNS OK (all NS answering, SOA in sync)")
    if not items:
        return ""
    if len(items) == 1:
        return f"[NOC Monitoring RECOVERED] {items[0]}"
    return f"[NOC Monitoring RECOVERED] {len(items)} items back to normal: {items[0]}, +{len(items) - 1} more"


def is_alert_subject(subj):
    """高优先级邮件头只加在 [ALERT] 告警上（汇总 / 周报 / 月报 / 恢复通知保持普通优先级）"""
    return subj.lstrip("🚨✅ ").startswith("[ALERT]")


def fast_targets(cfg, targets):
    """快检那一轮：只保留 fast_checks 里的检查（DNSBL / PTR / 证书 / TLS / 域名都不跑）"""
    out = []
    for t in targets:
        cs = [c for c in t.checks if c in cfg.fast_checks]
        if cs:
            out.append(Target(t.ip, t.name, t.expect_ptr, cs))
    return out


def full_run_due(cfg, state, ts):
    """全量检查是否到期：距离上次全量 ≥ full_minutes（留 150 秒余量，避免 cron 时间抖动错过）"""
    return ts - (state or {}).get("last_full", 0) >= cfg.full_minutes * 60 - 150


_ALERT_RE = re.compile(r"^\[NOC Monitoring (ALERT|RECOVERED|CRITICAL|CERT|DNS change|self-check)(?::([A-Z]+))?\]\s*")
SUBJ_SUFFIX = " | Platform Security Monitor"


def alert_severity(kind, rest):
    """即时告警的严重度：CRITICAL / MAJOR / WARNING（标题里没显式写时按内容判断）"""
    r = rest.lower()
    if kind == "CRITICAL" or "microsoft blocks" in r or "snds red" in r or " down" in r or "key expired" in r \
            or "expired" in r:
        return "CRITICAL"
    if kind in ("CERT", "DNS change") or "expiring" in r:
        return "WARNING"
    return "MAJOR"


def tag_subject(cfg, subj):
    """统一即时告警标题（不带 emoji）。v4.0：[NEW ALERT] → [ALERT]（Outlook 规则按 [ALERT] 匹配）
    [ALERT] [CRITICAL] 192.0.2.25 listed on Spamhaus ZEN | NOC blmon
    [RESOLVED] 192.0.2.25 delisted from Spamhaus ZEN | NOC blmon
    自检 = [SELF-CHECK] …。巡检汇总 / 周报 / 月报不经过这里"""
    m = _ALERT_RE.match(subj)
    if not m:
        return subj
    kind, sev, rest = m.group(1), m.group(2), subj[m.end():]
    if kind == "RECOVERED":
        head = "[RESOLVED]"
    elif kind == "self-check":
        head = "[SELF-CHECK]"
    else:
        head = f"[ALERT] [{sev or alert_severity(kind, rest)}]"
    if cfg.alert_emoji:
        head = {"[RESOLVED]": "✅ "}.get(head, "🚨 " if head.startswith("[ALERT") else "") + head
    return f"{head} {cut(plur(rest), 140)}{SUBJ_SUFFIX}"


def dashboard_json_path(cfg):
    """[dashboard] path：写 JSON 的位置；旧写法（…/index.html）自动改成同目录下的 dashboard.json"""
    p = cfg.dashboard_path
    return os.path.join(os.path.dirname(p), "dashboard.json") if p.lower().endswith((".html", ".htm")) else p


def dashboard_data(cfg, state, bad_zones, now=None):
    """宽屏实时大屏的数据（webui /dashboard/data.json 原样返回）。邮件模板不用它"""
    now = now or time.time()
    mods, by = report_modules(cfg, state, bad_zones)
    verdict, vk = report_verdict(mods)
    shown, more, total = attention_items(cfg, by)
    nb = len([m for m in mods if m[2] in ("bad", "warn")])
    sbl = state.get("dnsbl", {})
    att = []
    for who, cat, desc, kind in shown:
        link = ""
        if cat == "Blacklist" and who in sbl and sbl[who]:
            link = delist_url(sorted(sbl[who], key=lambda z: (z not in cfg.major, z))[0], who)
        att.append({"who": who, "name": cfg.by_ip[who].name if who in cfg.by_ip else "", "cat": cat, "desc": desc,
                    "kind": kind, "link": link})
    gap = now - (state.get("prev_run") or now - 3600)
    return {"v": 1, "app": f"{APP_NAME} v{APP_VERSION}", "generated": round(now), "tz": TZ_LABEL,
            "stale_after": int(min(3 * 3600, max(600, 3 * gap))),
            "verdict": verdict, "level": vk, "badge": "ALL OPERATIONAL" if not nb else
            f"{nb} NEED{'S' if nb == 1 else ''} ATTENTION", "coverage": report_coverage(cfg, state),
            "tiles": [{"key": k, "name": n, "level": lv, "word": STATUS_WORD[lv], "text": t} for k, n, lv, t in mods],
            "attention": att, "more": [{"cat": c, "n": n, "src": k, "url": cfg.zabbix_url if k == "zbx" else ""}
                                       for c, n, k in more], "total": total,
            "recent": list(reversed(state.get("recent") or []))[:15],
            "reports": [f"{x:02d}:00" for x in cfg.report_hours]}


def recent_recoveries(cfg, state, ev, bo_ev, now=None):
    """近期恢复记录（大屏右栏）：最近 24 小时、最多 30 条"""
    now = now or time.time()
    rec = state.setdefault("recent", [])
    for ip, z, since in ev.get("delisted", []):
        if z not in cfg.info_only:
            rec.append({"t": round(now), "who": ip, "text": f"delisted from {cfg.dnsbls.get(z, z)}"
                        + (f" after {fmt_dur(now - since)}" if since else "")})
    for ip, c, o, n, _ in ev.get("svc", []):
        if n == "up" and o != "up":
            rec.append({"t": round(now), "who": ip, "text": f"{c.upper()} back up"})
    for ip, port, old, new in ev.get("cert", []):
        if old and old.get("status") in CERT_BAD and new.get("status") == "ok":
            rec.append({"t": round(now), "who": ip, "text": f"certificate on port {port} OK again"})
    for kind, ip, _ in bo_ev or []:
        if kind == "resumed":
            rec.append({"t": round(now), "who": ip, "text": "reachable again, active checks resumed"})
    state["recent"] = [r for r in rec if now - r["t"] < 86400][-30:]


def write_dashboard(cfg, state, bad_zones):
    """宽屏实时大屏：每轮写一份 JSON（原子写入，权限 640），页面由 webui 的 /dashboard 提供"""
    if not cfg.dashboard_path:
        return
    path = dashboard_json_path(cfg)
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o750, exist_ok=True)
    tmp = path + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640), "w", encoding="utf-8") as f:
        json.dump(dashboard_data(cfg, state, bad_zones), f, ensure_ascii=False)
    os.replace(tmp, path)


def report_slot(cfg, state, ts=None):
    """返回 (报告时段的小时, 是否该发)。只认最近一个 ≤ 当前小时、且在 REPORT_CATCHUP 小时内的时段。
    state["last_daily"] 兼容所有历史格式：缺失/None/非字符串 = 从没发过；"YYYY-MM-DD" = 旧版，表示当天早上那份已发；
    "YYYY-MM-DD@H" = 该时段已发。"""
    lt = time.localtime(ts if ts is not None else time.time())
    today, hour = time.strftime("%Y-%m-%d", lt), lt.tm_hour
    cands = [h for h in cfg.report_hours if 0 <= hour - h < REPORT_CATCHUP]
    if not cands:
        return None, False
    h = max(cands)
    last = state.get("last_daily")
    last = last if isinstance(last, str) else ""
    done = {f"{today}@{h}"} | ({today} if h == cfg.report_hours[0] else set())
    return h, last not in done


def report_modules(cfg, state, bad_zones):
    """报告 / 大屏的状态磁贴：[(key, 名称, 级别 ok/warn/bad/na, 一句话)] + {key: [problems]}。
    v4.0：只返回实际启用的模块；没启用 / 没接入的（level = off）不出现在邮件和大屏上"""
    probs = report_problems(cfg, state, bad_zones)
    sbl = state.get("dnsbl", {})
    by = {"bl": [], "net": [], "mail": [], "dom": [], "snds": [], "zbx": [], "bak": [], "sec": []}
    for p in probs:
        who, cat, _, kind = p
        if cat == "Blacklist":
            if kind == "bad":                     # 只命中参考级（info_only）不算问题
                by["bl"].append(p)
        elif cat in ("PTR", "DNS", "NS/SOA", "Public DNS"):
            by["net"].append(p)
        elif cat in ("Microsoft", "SNDS key"):
            by["snds"].append(p)
        elif re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", who):
            by["mail"].append(p)
        else:
            by["dom"].append(p)

    def lvl(items):
        return "bad" if any(i[3] == "bad" for i in items) else ("warn" if items else "ok")
    mods = []
    n_dnsbl = len([t for t in cfg.targets if "dnsbl" in t.checks])
    listed = [ip for ip in sbl if any(z not in cfg.info_only for z in sbl[ip])]
    major = [ip for ip in listed if any(z in cfg.major for z in sbl[ip])]
    mods.append(("bl", "IP blacklist", lvl(by["bl"]),
                 f"{len(listed)} of {n_dnsbl} IPs listed" + (f", {len(major)} on major lists" if major else "")
                 if listed else f"All {n_dnsbl} IPs clean on {len(cfg.dnsbls) - len(bad_zones)} lists"))
    n_ptr = len([t for t in cfg.targets if "ptr" in t.checks])
    n_dns = len([t for t in cfg.targets if "dns" in t.checks])
    n_zone = len(state.get("authdns") or {})
    mods.append(("net", "PTR & DNS", lvl(by["net"]),
                 f"{len(by['net'])} issue(s)" if by["net"] else f"{n_ptr} PTR OK" + (f", {n_dns} DNS servers up" if n_dns else "")
                 + (f", {n_zone} zones SOA OK" if n_zone else "")))
    mail_t = [t for t in cfg.targets if any(c in t.checks for c in ("smtp", "cert", "handshake", "tls"))]
    paused = active_paused(cfg, state)
    if mail_t:
        lv = lvl(by["mail"]) if not paused else "bad"
        txt = (f"{len(by['mail'])} issue(s) on {len({p[0] for p in by['mail']})} server(s)" if by["mail"]
               else f"{len(mail_t)} servers: SMTP, TLS and certificates OK")
        if paused:
            txt = f"Checks paused on {len(paused)} server(s) (possible IDS block)" + ("; " + txt if by["mail"] else "")
        mods.append(("mail", "Mail services", lv, txt))
    if cfg.domains:
        mods.append(("dom", "Domains", lvl(by["dom"]),
                     f"{len(by['dom'])} issue(s)" if by["dom"] else f"{len(cfg.domains)} domain(s): SPF / DMARC / MX OK"))
    x = snds_insight(cfg, state)
    if x is not None:
        sk = x["kind"] if x["kind"] != "ok" or not by["snds"] else lvl(by["snds"])
        if x["kind"] == "ok" and by["snds"]:
            sk = lvl(by["snds"])
        short = (f"All {len(x['tiles'])} IPs green" if x["kind"] == "ok" else
                 "No data yet" if x["kind"] == "na" and not by["snds"] else x["verdict"].split(":")[0].rstrip("."))
        if by["snds"] and x["kind"] in ("ok", "na"):
            short = by["snds"][0][2][:60]
        mods.append(("snds", "Microsoft SNDS", sk, short))
    # ---- v3.0 外部数据源（Zabbix / Veeam / 安全网关）：数据接入以后由采集代码写进 state["ext"][key]
    #      = {"level": ok/warn/bad, "text": 一句话, "items": [[对象, 说明, warn/bad], ...]}；v4.0：没接入 = 不显示
    ext = state.get("ext") or {}
    for k, name, cat in EXT_SOURCES:
        e = ext.get(k)
        if not e:
            continue
        by[k] = [(str(it[0]), cat, str(it[1]), it[2] if it[2] in ("warn", "bad") else "warn", int(it[3]) if len(it) > 3 else 0)
                 for it in e.get("items") or []]
        lv = e.get("level") if e.get("level") in ("ok", "warn", "bad", "na") else lvl(by[k])
        mods.append((k, name, lv, str(e.get("text") or "")[:70]))
    return mods, by


STATUS_WORD = {"ok": "Operational", "warn": "Degraded", "bad": "Critical", "na": "No data", "off": "Not connected"}
EXT_SOURCES = (("zbx", "Zabbix", "Zabbix"), ("bak", "Backup (Veeam)", "Backup"), ("sec", "Security gateway", "Security"))


ATTN_ORDER = ("bl", "net", "mail", "dom", "zbx", "bak", "sec")


def attention_rank(p):
    """NOC 处置优先级：0 = Critical（黑名单 / Zabbix Disaster），1 = High（其他红色），2 = Warning（DMARC、证书将到期等黄色）"""
    prio = p[4] if len(p) > 4 else 0
    if p[3] == "bad" and (p[1] == "Blacklist" or prio >= 5 or p[2].lstrip().lower().startswith("[disaster]")):
        return 0
    return 1 if p[3] == "bad" else 2


def attention_items(cfg, by):
    """NEEDS ATTENTION（邮件和大屏共用）：全局按严重度排序 Critical → High → Warning，同级按优先级字段（大的在前）、
    再按发生时间（新的在前，有的话）。每个来源最多 attention_per_source 条，整个区块最多 attention_max 条，其余折叠。
    返回 (显示的条目, [(类别, 折叠条数, 来源 key)], 总条数)"""
    allp = []
    for si, k in enumerate(ATTN_ORDER):
        for p in by.get(k) or []:
            r = attention_rank(p)
            pr = 5 if r == 0 else (p[4] if len(p) > 4 else 0)       # 同为 Critical：黑名单和 Disaster 同级，再看时间 / 来源顺序
            allp.append((r, -pr, -(p[5] if len(p) > 5 else 0), si, len(allp), k, p))
    allp.sort(key=lambda x: x[:5])
    shown, per, hidden = [], {}, {}
    for *_, k, p in allp:
        if per.get(k, 0) < cfg.attn_per_source and len(shown) < cfg.attn_max:
            shown.append(p[:4])
            per[k] = per.get(k, 0) + 1
        else:
            hidden.setdefault(k, [p[1], 0])[1] += 1
    more = [(hidden[k][0], hidden[k][1], k) for k in ATTN_ORDER if k in hidden]
    return shown, more, len(allp)


def report_coverage(cfg, state):
    """Coverage 行按实际接入的数据源拼：Zabbix hosts · IPs · mail servers · backup jobs；没接的不显示（不写死示例数字）"""
    ext = state.get("ext") or {}
    cov = []
    if (ext.get("zbx") or {}).get("hosts"):
        cov.append(f"{ext['zbx']['hosts']} hosts")
    cov.append(f"{len([t for t in cfg.targets if 'dnsbl' in t.checks])} IPs")
    n_mail = len([t for t in cfg.targets if any(c in t.checks for c in ("smtp", "cert", "handshake"))])
    if n_mail:
        cov.append(f"{n_mail} mail servers")
    if (ext.get("bak") or {}).get("jobs"):
        cov.append(f"{ext['bak']['jobs']} backup jobs")
    if cfg.domains:
        cov.append(f"{len(cfg.domains)} domain{'s' if len(cfg.domains) > 1 else ''}")
    if cfg.authdns_zones:
        cov.append(f"{len(cfg.authdns_zones)} DNS zone{'s' if len(cfg.authdns_zones) > 1 else ''}")
    return cov


def _kpi_html(mods, by):
    """v4.1 首屏一排紧凑 KPI 卡：只放实际启用的模块；数字 = 该模块当前异常数，颜色/胶囊 = 状态"""
    if not mods:
        return ""
    w = 100 // len(mods)
    cells = []
    for k, name, lv, txt in mods:
        n = len(by.get(k) or [])
        col = _C[lv] if lv in ("bad", "warn") else _C["ink"]
        cells.append(f'<td class="kpi" width="{w}%" valign="top" bgcolor="#ffffff" style="width:{w}%;background:#ffffff;'
                     f'border:1px solid {_C["line"]};padding:9px 10px 10px">'
                     f'<div style="{_f(10, 700, color=_C["mut"], lh=13)}letter-spacing:1px;text-transform:uppercase;'
                     f'white-space:nowrap;overflow:hidden">{html.escape(name)}</div>'
                     f'<div style="{_f(22, 700, _MONO, col, 28)}padding-top:4px">{n}</div>'
                     f'<div style="padding-top:2px">{_pill(STATUS_PILL.get(lv, "INFO"), lv if lv in _C else "na", 10)}</div>'
                     f'<div style="{_f(11, color=_C["mut"], lh=15)}padding-top:5px">{html.escape(txt[:48])}</div></td>')
    return (f'<tr><td class="px" style="padding:12px {_PAD - 4}px 4px"><table width="100%" cellpadding="0" cellspacing="4" '
            f'border="0" role="presentation"><tr>{"".join(cells)}</tr></table></td></tr>')




def pubdns_probe(resolver_ip, domain, timeout=4, had=False):
    """向公共解析器(8.8.8.8 / 1.1.1.1)发带 RD=1 + EDNS0 的 A 记录查询（v4.2.3：网络错误同轮重试，见下）。
    解析器给出的 RCODE（NXDOMAIN / SERVFAIL 等）是真实回答，不重试"""
    t0 = time.time()
    try:
        # v4.2.3：同一轮内最多 3 次 —— 失败后等 1.5s 重试，再失败等 3s 做最后一次；任一次成功 = OK，第 3 次也失败才算 bad
        for attempt, wait in ((1, 1.5), (2, 3.0), (3, None)):
            try:
                qid, pkt = dns_wire_query(domain, qtype=1, rd=True, edns=True)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(timeout)
                    s.sendto(pkt, (resolver_ip, 53))
                    data, _ = s.recvfrom(4096)
                r = dns_parse_soa(data, qid)
                break
            except (OSError, ValueError):     # socket.timeout 是 OSError 的子类；ValueError = 回包损坏 / ID 不符
                if wait is None:
                    raise
                time.sleep(wait)
        ms = int((time.time() - t0) * 1000)
        if r["rcode"] != 0:
            return {"ok": False, "ms": ms, "detail": f"{resolver_ip} returned {DNS_RCODE.get(r['rcode'], 'RCODE ' + str(r['rcode']))}"}
        if had and not r["a"]:           # 名字还在，但是地址没了（记录被删掉）。从来没有地址的名字不算
            return {"ok": False, "ms": ms, "detail": f"{resolver_ip} returned no address, the record had one before", "a": 0}
        return {"ok": True, "ms": ms, "detail": f"{resolver_ip} OK ({ms} ms)", "a": r["a"]}
    except Exception as e:
        for how, fn in (("TCP", _pub_tcp), ("HTTPS", _pub_https)):          # UDP 可能只是在我们这边的路上不见了：换一种方式问同一家
            try:
                rc = fn(resolver_ip, domain, timeout)
            except Exception:  # noqa
                continue
            ms = int((time.time() - t0) * 1000)
            if rc == 0:
                return {"ok": True, "ms": ms, "detail": f"{resolver_ip} OK over {how} (no answer over UDP)", "how": how}
            return {"ok": False, "ms": ms, "detail": f"{resolver_ip} returned {DNS_RCODE.get(rc, 'RCODE ' + str(rc))} (over {how})", "how": how}
        return {"ok": False, "ms": int((time.time() - t0) * 1000), "detail": f"{resolver_ip} timeout/error ({type(e).__name__})"}


DOH = {"8.8.8.8": "https://dns.google/resolve", "8.8.4.4": "https://dns.google/resolve", "1.1.1.1": "https://cloudflare-dns.com/dns-query", "1.0.0.1": "https://cloudflare-dns.com/dns-query"}


def _pub_tcp(ip, domain, timeout):
    qid, pkt = dns_wire_query(domain, qtype=1, rd=True, edns=True)
    with contextlib.closing(socket.create_connection((ip, 53), timeout=timeout)) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack("!H", len(pkt)) + pkt)
        with s.makefile("rb") as f:
            return dns_parse_soa(f.read(struct.unpack("!H", f.read(2))[0]), qid)["rcode"]


def _pub_https(ip, domain, timeout):
    req = urllib.request.Request(DOH[ip] + "?type=A&name=" + urllib.parse.quote(domain), headers={"Accept": "application/dns-json", "User-Agent": "blmon"})
    with open_https(req, timeout) as r:
        return int(json.loads(r.read(65536).decode("utf-8"))["Status"])


def run_extdns_checks(cfg, state):
    """从 configparser 读取 [extdns] 并执行公共解析器拨测，更新 state['extdns']，返回告警/恢复事件"""
    cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
    cp.read(cfg._ini_path, encoding="utf-8")
    if not cp.has_section("extdns") or not truthy(cp["extdns"].get("enabled", "no")):
        state.pop("extdns", None)
        return []
    resolvers = _csv(cp["extdns"].get("resolvers", "8.8.8.8, 1.1.1.1"))
    domains = [d.lower().rstrip(".") for d in _csv(cp["extdns"].get("domains", ""))]
    to = min(float(cp["extdns"].get("timeout", "4") or 4), getattr(cfg, "probe_timeout", 5.0))   # v4.2.3：受 probe_timeout(3–5s) 封顶
    if not resolvers or not domains:
        return []
    jobs = [(d, r) for d in domains for r in resolvers]
    had = {d: bool(((state.get("extdns") or {}).get(d) or {}).get("had")) for d in domains}
    res_map = {}
    with ThreadPoolExecutor(max_workers=min(len(jobs), 20)) as ex:
        for j, out in zip(jobs, ex.map(lambda x: pubdns_probe(x[1], x[0], to, had[x[0]]), jobs)):
            res_map[j] = out
    old_ed = state.get("extdns") or {}
    new_ed, events = {}, []
    for d in domains:
        fails = [res_map[(d, r)]["detail"] for r in resolvers if not res_map[(d, r)]["ok"]]
        st = "bad" if fails else "ok"
        good = [r for r in resolvers if res_map[(d, r)]["ok"]]
        detail = "; ".join(fails) + (f"; {', '.join(good)} works" if good else "") if fails else f"Resolved via {', '.join(resolvers)}"
        new_ed[d] = {"status": st, "detail": detail, "checked": time.time(), "some": bool(fails and good),
                     "had": had[d] or any(res_map[(d, r)].get("a") for r in resolvers)}
        ost = (old_ed.get(d) or {}).get("status", "ok")
        if st != ost:
            events.append((d, ost, st, detail))
    state["extdns"] = new_ed
    return events

def _key_servers_html(cfg, state):
    # v4.2.3：按 targets.conf 的行顺序显示（代码里不放任何真实 IP）
    named = sorted([t for t in cfg.targets if t.name], key=lambda t: (TARGET_LINE.get(t.ip, 10 ** 9), ipkey(t.ip)))
    if not named:
        return ""
    sbl, spt, ssv = state.get("dnsbl", {}), state.get("ptr", {}), state.get("svc", {})
    L = _C["line"]
    th = (f'style="padding:7px 10px;background:{_C["zebra"]};border-bottom:1px solid {L};'
          f'{_f(11, 700, color=_C["mut"], lh=14)}letter-spacing:1px;text-transform:uppercase"')
    rows = []
    for i, t in enumerate(named):
        bg = _C["zebra"] if i % 2 else _C["card"]
        real = [z for z in sbl.get(t.ip, {}) if z not in cfg.info_only]
        bl = _pill(f"LISTED ({len(real)})", "bad", 10) if real else _pill("CLEAN", "ok", 10)
        p = spt.get(t.ip)
        if "ptr" not in t.checks or not p:
            pt = '<span style="color:#9aa3af">&mdash;</span>'
        else:
            pt = _pill("OK", "ok", 10) if p["status"] == "ok" else _pill(PTR_SHORT.get(p["status"], "ISSUE").upper(), "bad", 10)
        svc = ssv.get(t.ip, {})
        if not svc:
            sv = '<span style="color:#9aa3af">&mdash;</span>'
        elif any(v["status"] not in SVC_FINE for v in svc.values()):
            sv = _pill("DOWN", "bad", 10)
        else:
            sv = _pill("UP", "ok", 10)
        td = f'bgcolor="{bg}" style="background:{bg};padding:6px 10px;border-bottom:1px solid {L};white-space:nowrap;'
        rows.append(f'<tr><td {td}{_f(13, 600, _MONO, _C["ink"], 18)}">{t.ip}</td>'
                    f'<td {td}{_f(13, color=_C["ink"], lh=18)}">{html.escape(t.name[:26])}</td>'
                    f'<td align="center" {td}">{bl}</td>'
                    f'<td align="center" {td}">{pt}</td>'
                    f'<td align="center" {td}">{sv}</td></tr>')
    rest = len(cfg.targets) - len(named)
    sub = f"{len(named)} key servers" + (f" (+{rest} range IPs)" if rest else "")
    head = (f'<tr><th align="left" {th}>IP</th><th align="left" {th}>Server / Role</th>'
            f'<th align="center" width="84" {th}>Blacklist</th><th align="center" width="84" {th}>PTR</th>'
            f'<th align="center" width="84" {th}>Service</th></tr>')
    return (_section("Key infrastructure", sub) +
            f'<tr><td class="px" style="padding:0 {_PAD}px"><table width="100%" cellpadding="0" cellspacing="0" '
            f'border="0" role="presentation" style="border:1px solid {L};border-bottom:0">{head}{"".join(rows)}</table></td></tr>')

def render_report_html(cfg, state, bad_zones, title, heartbeat="", trend_html="", live=0):
    """v4.1 巡检汇总（只报异常）：结论条 → 一排 KPI（只含启用模块）→ 4 列异常明细 → 页脚。
    首屏（Outlook 预览窗格）就能看到结论和异常表。纯文本版仍由 fmt_summary 生成（完整）"""
    sbl = state.get("dnsbl", {})
    mods, by = report_modules(cfg, state, bad_zones)
    verdict, vk = report_verdict(mods)
    clean_title = title.lstrip("📋 ").strip()
    L = _C["line"]
    body = [_kpi_html(mods, by)]
    shown, more, total = attention_items(cfg, by)
    rows = report_rows(cfg, state, shown)
    if rows:
        more_html = "".join(
            f'<tr><td colspan="4" style="padding:8px 10px;border-bottom:1px solid {L};{_f(12, color=_C["mut"], lh=17)}">'
            f'&hellip;and {n} more {html.escape(cat)} item{"s" if n > 1 else ""} (see the web UI)</td></tr>'
            for cat, n, src in more)
        body.append(_section("Needs attention", f"{total} item(s)" + (f", top {len(shown)} shown" if more else "")))
        body.append(_issue_table(rows, more_html))
    if any(m[0] == "snds" and m[2] in ("warn", "bad") for m in mods):
        body.append(render_snds_html(cfg, state))
    body.append(_key_servers_html(cfg, state))
    body.append('<tr><td style="padding:0 0 10px"></td></tr>')

    # ---- 页脚：一两行
    n_dnsbl = len([t for t in cfg.targets if "dnsbl" in t.checks])
    run = [heartbeat.lstrip("💓 ").replace("Monitoring is running: ", "") if heartbeat else "",
           f"{n_dnsbl} IPs × {len(cfg.dnsbls) - len(bad_zones)} blacklists"]
    unk = state.get("unknown") or {}
    if unk.get("n"):
        run.append(f"{unk['n']} lookup(s) unknown, previous state kept")
    zs = {}
    for ip in sbl:
        if all(z in cfg.info_only for z in sbl[ip]):
            for z in sbl[ip]:
                zs[z] = zs.get(z, 0) + 1
    if zs:
        run.append("info-only: " + ", ".join(f"{html.escape(cfg.dnsbls.get(z, z))} ×{n}" for z, n in sorted(zs.items())))
    now = time.time()
    hrs = cfg.report_hours or [time.localtime(now).tm_hour]
    cur_h = time.localtime(now).tm_hour
    end = time.mktime(time.localtime(now)[:3] + (cur_h, 0, 0, 0, 0, -1))
    prev_h = max([h_ for h_ in hrs if h_ < cur_h] or [max(hrs)])
    start = end - (((cur_h - prev_h) % 24) or 24) * 3600
    nxt = min([h_ for h_ in hrs if h_ > cur_h] or [min(hrs)])
    rno = f"NOC-ST-{time.strftime('%Y%m%d-%H%M', time.localtime(now))}"
    same = time.strftime('%d %b', time.localtime(start)) == time.strftime('%d %b', time.localtime(end))
    period = (f"{time.strftime('%d %b %H:%M', time.localtime(start))}–"
              f"{time.strftime('%H:%M' if same else '%d %b %H:%M', time.localtime(end))} {TZ_LABEL}")
    meta = [("No.", rno), ("Period", period)]
    summary2 = "Coverage: " + " · ".join(report_coverage(cfg, state))
    ma = mail_auth_hints(cfg, state)      # v4.2 邮件认证提示（SPF 查询次数 / DMARC 缺失或 p=none）
    foot = [" · ".join(x for x in run if x)] + (["Mail auth: " + html.escape(" · ".join(ma))] if ma else []) + [
            f"Report {rno} · Next report: {nxt:02d}:00 {TZ_LABEL} · {APP_NAME} v{APP_VERSION} · Classification: Internal",
            "Per-server status: web UI · trends and history: weekly / monthly report"]
    n_ips = len(cfg.targets)
    pre = rows_preheader(rows, f"{n_ips} IPs checked")
    return _shell(clean_title, "NOC STATUS REPORT", verdict, vk, "\n".join(body), "<br>".join(foot), meta=meta,
                  summary2=summary2, preheader=pre, label=("STATUS REPORT", "#475569"))


def report_verdict(mods):
    """Executive summary：一句话 + 级别"""
    bad_m = [m for m in mods if m[2] == "bad"]
    warn_m = [m for m in mods if m[2] == "warn"]
    if not bad_m and not warn_m:
        return "All systems operational.", "ok"
    parts = [f"{m[1]} ({STATUS_WORD[m[2]].lower()})" for m in bad_m + warn_m]
    return f"{len(parts)} item(s) need attention: {', '.join(parts)}.", "bad" if bad_m else "warn"


def report_subject(cfg, mods, hour=None, day=None):
    """定时巡检汇总标题：[SUMMARY] Status Report – 12 Dec 2026 08:00 MYT – All systems operational"""
    day = day or datetime.date.today()
    n = len([m for m in mods if m[2] in ("bad", "warn")])
    status = "All systems operational" if not n else f"{n} item{'s' if n > 1 else ''} need{'' if n > 1 else 's'} attention"
    at = f" {hour:02d}:00 {TZ_LABEL}" if hour is not None else ""
    return f"[SUMMARY] Status Report – {day.strftime('%d %b %Y')}{at} – {status}"


def render_report_html_classic(cfg, state, bad_zones, title, heartbeat="", trend_html=""):
    """旧版详细布局（KPI + 关键服务器表），保留备用。纯文本版仍由 fmt_summary 生成，作为邮件的 text/plain 部分"""
    sbl, spt, ssv = state.get("dnsbl", {}), state.get("ptr", {}), state.get("svc", {})
    probs = report_problems(cfg, state, bad_zones)
    # 只命中“参考”黑名单（info_only）的 IP 不算问题，折叠到最下面的紧凑小节
    ref = [p for p in probs if p[1] == "Blacklist" and p[3] == "warn"]
    act = [p for p in probs if p not in ref]
    n_bad = sum(1 for p in act if p[3] == "bad")
    n_bl = len([ip for ip in sbl if any(z not in cfg.info_only for z in sbl[ip])])
    n_ptr = sum(1 for v in spt.values() if v["status"] != "ok")
    n_down = sum(1 for ip in ssv for v in ssv[ip].values() if v["status"] not in SVC_FINE)
    n_dnsbl = len([t for t in cfg.targets if "dnsbl" in t.checks])
    zones = len(cfg.dnsbls) - len(bad_zones)
    if not act:
        verdict, vk = "All clear. No IP is blacklisted; PTR and DNS are healthy.", "ok"
    elif n_bad:
        verdict, vk = f"{len(act)} item(s) need attention, {n_bad} require action.", "bad"
    else:
        verdict, vk = f"{len(act)} item(s) to note.", "warn"
    clean_title = title.lstrip("📋 ").strip()
    L = _C["line"]

    def kpi(label, value, kind, last=False):
        color = _C[kind] if kind != "na" else _C["ink"]
        br = "" if last else f"border-right:1px solid {L};"
        return (f'<td class="kpi" width="25%" valign="top" style="width:25%;padding:10px 18px;{br}">'
                f'<div class="kpin" style="{_f(28, 600, _MONO, color, 34)}">{value}</div>'
                f'<div style="{_f(12, 600, color=_C["mut"], lh=16)}letter-spacing:1px;text-transform:uppercase;padding-top:4px">'
                f'{label}</div></td>')

    body = [f'<tr><td style="border-bottom:1px solid {L}"><table width="100%" cellpadding="0" cellspacing="0" role="presentation"><tr>'
            + kpi("IPs monitored", len(cfg.targets), "na")
            + kpi("Blacklisted", n_bl, "bad" if n_bl else "ok")
            + kpi("PTR issues", n_ptr, "bad" if n_ptr else "ok")
            + kpi("Services down", n_down, "bad" if n_down else "ok", last=True)
            + '</tr></table></td></tr>']

    def link(ip, cat):
        if cat != "Blacklist" or ip not in sbl:
            return ""
        z = sorted(sbl[ip], key=lambda z: (z not in cfg.major, z))[0]   # 优先给重点黑名单的解封链接
        return (f'<div style="padding-top:6px;{_f(14, lh=20)}"><a href="{html.escape(delist_url(z, ip))}" '
                f'style="color:{_C["link"]};text-decoration:underline">Lookup / delist &rsaquo;</a></div>')

    def name_of(ip):
        return cfg.by_ip[ip].name if ip in cfg.by_ip else ""

    # ---- 需关注：每个问题一行，左边对象（固定宽），右边类别 + 说明；不挤成多列，手机上自动上下排
    if act:
        rows = []
        for i, (ip, cat, desc, kind) in enumerate(act):
            bg = _C["zebra"] if i % 2 else _C["card"]
            nm = name_of(ip)
            rows.append(
                f'<tr><td class="blk srv" width="190" valign="top" bgcolor="{bg}" style="width:190px;background:{bg};'
                f'padding:9px 14px;border-bottom:1px solid {L}">'
                f'<div style="{_f(15, 600, _MONO, _C["ink"], 20)}">{html.escape(ip)}</div>'
                + (f'<div style="{_f(14, color=_C["mut"], lh=20)}">{html.escape(nm)}</div>' if nm else "")
                + f'</td><td class="blk" valign="top" bgcolor="{bg}" style="background:{bg};padding:9px 14px;border-bottom:1px solid {L}">'
                f'{_pill(cat, kind, 12)} <span style="{_f(15, color=_C["ink"], lh=22)}">{html.escape(desc)}</span>'
                f'{link(ip, cat)}</td></tr>')
        body.append(_section("Needs attention", f"{len(act)} item(s)"))
        body.append(f'<tr><td class="px" style="padding:0 {_PAD}px"><table width="100%" cellpadding="0" cellspacing="0" '
                    f'role="presentation" style="border:1px solid {L};border-bottom:0">{"".join(rows)}</table></td></tr>')

    # ---- 重点服务器：一行一台（IP · 名称 · 黑名单 · PTR · DNS），只命中参考级黑名单 = Clean
    named = [t for t in cfg.targets if t.name]
    sct_, sml_ = state.get("cert", {}), state.get("mail", {})
    has_svc = any(ssv.get(t.ip) or sct_.get(t.ip) or sml_.get(t.ip) for t in named)
    cw = 84
    th = (f'style="padding:7px 10px;background:{_C["zebra"]};border-bottom:1px solid {L};'
          f'{_f(11, 700, color=_C["mut"], lh=14)}letter-spacing:1px;text-transform:uppercase"')
    head = (f'<tr><th align="left" {th}>IP</th><th class="hide-m" align="left" {th}>Name</th>'
            f'<th align="center" width="{cw}" {th}>Blacklist</th><th align="center" width="{cw}" {th}>PTR</th>'
            + (f'<th align="center" width="{cw}" {th}>Service</th>' if has_svc else "") + '</tr>')
    rows = []
    for i, t in enumerate(named):
        bg = _C["zebra"] if i % 2 else _C["card"]
        if "dnsbl" in t.checks:
            real = [z for z in sbl.get(t.ip, {}) if z not in cfg.info_only]
            bl = _pill(f"Listed {len(real)}", "bad", 12) if real else _pill("Clean", "ok", 12)
        else:
            bl = _NA
        p = spt.get(t.ip)
        if "ptr" not in t.checks or not p:
            pt = _NA
        else:
            pt = _pill("OK", "ok", 12) if p["status"] == "ok" else _pill(PTR_SHORT.get(p["status"], "Problem"), "bad", 12)
        # 服务一格：DNS / SMTP 端口 + 证书 + 握手 合成一个状态（细节在 Needs attention）
        svc, crt = ssv.get(t.ip, {}), sct_.get(t.ip, {})
        hs = {k: v for k, v in sml_.get(t.ip, {}).items() if k.startswith(("hs:", "tls:"))}
        if not (svc or crt or hs):
            sv = _NA
        elif any(v["status"] not in SVC_FINE for v in svc.values()) or any(v["status"] == "fail" for v in hs.values()) \
                or any(v.get("status") in ("expired", "invalid") for v in crt.values()):
            sv = _pill("Down" if any(v["status"] not in SVC_FINE for v in svc.values()) else "Problem", "bad", 12)
        elif any(v.get("status") in CERT_BAD for v in crt.values()) or any(v["status"] == "warn" for v in hs.values()):
            sv = _pill("Warn", "warn", 12)
        else:
            sv = _pill("Up" if svc and not (crt or hs) else "OK", "ok", 12)
        td = f'bgcolor="{bg}" style="background:{bg};padding:6px 10px;border-bottom:1px solid {L};white-space:nowrap'
        rows.append(f'<tr><td class="ksip" {td};{_f(14, 600, _MONO, _C["ink"], 20)}">{t.ip}</td>'
                    f'<td class="hide-m" {td};{_f(14, color=_C["ink"], lh=20)}">{html.escape(t.name[:28])}</td>'
                    f'<td align="center" {td}">{bl}</td><td align="center" {td}">{pt}</td>'
                    + (f'<td align="center" {td}">{sv}</td>' if has_svc else "") + '</tr>')
    rest = len(cfg.targets) - len(named)
    named_ips = {t.ip for t in named}
    rest_listed = len([ip for ip in sbl if ip not in named_ips and any(z not in cfg.info_only for z in sbl[ip])])
    rt = ""
    if rest:
        rt = (f"+{rest} other IPs in the range: " + (f"<b style=\"color:{_C['bad']}\">{rest_listed} blacklisted</b>" if rest_listed
                                                      else f"<b style=\"color:{_C['ok']}\">all clean</b>"))
    body.append(_section("Key servers", rt))
    body.append(f'<tr><td class="px" style="padding:0 {_PAD}px"><table width="100%" cellpadding="0" cellspacing="0" '
                f'role="presentation" class="ks" style="border:1px solid {L};border-bottom:0">{head}{"".join(rows)}</table></td></tr>')

    # ---- 页脚：几行小字，把次要信息都压在这里
    foot = []
    if trend_html:
        foot.append(trend_html)
    run = [heartbeat.lstrip("💓 ").replace("Monitoring is running: ", "") if heartbeat else "",
           f"{n_dnsbl} IPs × {zones} blacklists" + (f" ({len(bad_zones)} skipped)" if bad_zones else "")]
    unk = state.get("unknown") or {}
    if unk.get("n"):
        top = unk.get("top")
        run.append(f"{unk['n']} lookup(s) unknown" + (f", mostly {html.escape(cfg.dnsbls.get(top[0], top[0]))} ({top[1]})" if top else "")
                   + ", previous state kept")
    foot.append(" · ".join(x for x in run if x))
    if ref:
        zs = {}
        for ip in sbl:
            if all(z in cfg.info_only for z in sbl[ip]):
                for z in sbl[ip]:
                    zs[z] = zs.get(z, 0) + 1
        foot.append("Info-only (not counted): " + ", ".join(f"{html.escape(cfg.dnsbls.get(z, z))} ×{n}" for z, n in sorted(zs.items())))
    if cfg.snds_key:
        body.append(render_snds_html(cfg, state))
    body.append('<tr><td style="padding:0 0 4px"></td></tr>')
    return _shell(clean_title, "IP REPUTATION", verdict, vk, "\n".join(body), "<br>".join(foot))


# ---------------------------------------------------------------- v4.1 4 列明细表（告警 + 汇总共用）
def _mxt(action, q):
    return f"https://mxtoolbox.com/SuperTool.aspx?action={action}%3a{urllib.parse.quote(q)}"


def pubdns_hint(d):
    """公共 DNS 查不到：按回答的内容说最可能是哪里、先看什么（d 已是小写）"""
    if "dnssec signature" in d:
        return ("The records are still there, but public DNS refuses them because the signature has run out. On the primary PowerDNS server, raise the serial and "
                "notify the other name servers. Do not switch DNSSEC off.")
    if "name servers of" in d and "answer" in d:
        return "Check the name servers that do not answer: service, firewall, or an attack (ask the Network team)."
    if " works" in d:
        return ("Only one of the public DNS services fails, so some visitors are affected. Query the domain's own name servers directly: "
                "if they all answer the same, wait for that service to refresh; if one is wrong or silent, fix that one.")
    if "nxdomain" in d:
        return "Public DNS says this name does not exist. Check that the record is still in the zone and that the domain registration has not lapsed."
    if "servfail" in d:
        return ("Public DNS could not get a valid answer from the domain's own name servers. Check that they answer for this domain, "
                "then check DNSSEC (the DS record at the registrar must match the zone).")
    if "refused" in d:
        return "The query was refused. Check that the domain's own name servers still carry this zone."
    if "timeout" in d:
        return ("No answer came back. Check that the domain's own name servers respond. If other domains fail at the same time, "
                "check outbound DNS from the monitoring server.")
    return "Query the domain's own name servers directly and compare the answer with 8.8.8.8 and 1.1.1.1."


def issue_hint(cfg, who, check, desc, zone=None):
    """每一条异常的排查提示 + 操作链接：返回 (hint, (按钮文字, URL) 或 None)"""
    c, d = check.lower(), (desc or "").lower()
    if "but not to this monitoring server" in d:
        import blpath
        return blpath.hint(desc, who, {"smtp": "25", "dns": "53", "ns/soa": "53"}.get(c, "")), None
    if c == "blacklist":
        return ("Find the account or script sending spam, stop it, then request delisting.",
                ("Delist / Lookup", delist_url(zone, who) if zone else GENERIC_URL.format(ip=who)))
    if c == "ptr":
        t = cfg.by_ip.get(who)
        exp = t.expect_ptr if t and t.expect_ptr and t.expect_ptr.lower() not in ("auto", "-") else ""
        return ((f"PTR should be {exp}. Correct the reverse zone." if exp else
                 "PTR and A record must match. Correct one of them."),
                ("PTR lookup", _mxt("ptr", who)))
    if c == "smtp":
        return ("Check the mail service, server load and firewall.",
                ("SMTP test", _mxt("smtp", who)))
    if c == "dns":
        return "Check the DNS service and the firewall.", None
    if c == "public dns" or (c == "ns/soa" and "external resolver" in d):    # v4.2.1：公共解析器单独提示
        return (pubdns_hint(d),
                ("DNS lookup", _mxt("a", who)))
    if c == "ns/soa":
        if "no response" in d or "not responding" in d or "not answering" in d:
            return ("Check the server, then its DNS service, then the firewall for UDP and TCP 53.", ("SOA check", _mxt("soa", who)))
        if "serial" in d:
            return ("Secondary is behind the primary. Check the zone transfer and the log on the secondary.", ("SOA check", _mxt("soa", who)))
        return ("The zone is missing on this name server.",
                ("SOA check", _mxt("soa", who)))
    if c.startswith("cert"):
        return "Renew the certificate.", None
    if c == "spf":
        return (("Too many DNS lookups: remove unused include: mechanisms or flatten SPF (limit 10)." if "lookup" in d else
                 "Fix the SPF TXT record (syntax / authorised sending IPs)."), ("SPF check", _mxt("spf", who)))
    if c == "dmarc":
        return ("Publish a DMARC TXT at _dmarc." + who + ", e.g. v=DMARC1; p=quarantine; rua=mailto:<report address>.",
                ("DMARC check", _mxt("dmarc", who)))
    if c.startswith("dkim"):
        return "Check the selector TXT record at <selector>._domainkey." + who + ".", None
    if c == "mx":
        return "Check the MX records, the MX host and port 25.", ("MX lookup", _mxt("mx", who))
    if c == "registration expiry":
        return ("Renew at the registrar.",
                ("WHOIS", "https://who.is/whois/" + urllib.parse.quote(who.strip().lower().rstrip("."), safe="")))   # v4.2.6：直接打开 who.is 结果
    if c == "domain blacklist":
        return ("Look for phishing pages or spam links, then request removal.",
                ("Lookup", "https://check.spamhaus.org/results/?query=" + urllib.parse.quote(who)))
    if c == "dns records":
        return "If nobody changed this on purpose, treat it as a hijack.", None
    if "handshake" in c or "tls" in c or c == "open relay":
        return "Check the mail service settings on this port (STARTTLS / latency / protocols / relay rules).", None
    if c == "snds key":
        return ("SNDS site, Automated Data Access: turn it off and on again, then paste the new link on the monitoring server.",
                ("SNDS portal", "https://substrate.office.com/ip-domain-management-snds/SNDS"))
    if c == "microsoft":
        return ("Check the complaint rate in SNDS.",
                ("SNDS portal", "https://substrate.office.com/ip-domain-management-snds/SNDS"))
    return "", None


def web_base(cfg):
    """Web UI 的网址：[report] web_url；没填就用最近一次登录网页时用的网址（webui 记在 web-origin）"""
    cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, strict=False, inline_comment_prefixes=(";", "#"))
    try:
        cp.read(cfg._ini_path, encoding="utf-8")
        u = (cp.get("report", "web_url", fallback="") or "").strip()
        if not u:
            with open(_side_path(cfg, "web-origin"), encoding="utf-8") as f:
                u = f.read(300).strip()
    except (OSError, UnicodeDecodeError, configparser.Error, AttributeError):
        return ""
    return u.rstrip("/") if re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?/?", u) else ""


def fix_path(who, check):
    """这个警报的“怎么处理”页（blfix.py）"""
    return "/fix?c=" + re.sub(r"[^a-z0-9]+", "-", (check or "").lower()).strip("-")[:60] + "&t=" + urllib.parse.quote(str(who), safe="")


def _row(cfg, who, check, kind, detail, zone=None, hint=None):
    import blnoc
    h, act = issue_hint(cfg, who, check, detail, zone)
    t = cfg.by_ip.get(who)
    return {"who": who, "name": t.name if t and t.name and t.name != who else "", "check": check, "kind": kind,
            "detail": detail, "hint": h if hint is None else hint, "act": act if kind != "ok" else None,
            "plain": blnoc.plain(cfg, who, check, detail, kind) if kind in ("bad", "warn") else None,
            "proof": (getattr(cfg, "proof", None) or {}).get(f"{who}|{check}".lower(), {}).get("text", "") if kind in ("bad", "warn") else "",
            "fix": web_base(cfg) + fix_path(who, check) if kind in ("bad", "warn") and web_base(cfg) else ""}


def alert_rows(cfg, ev, state, bad_zones):
    """即时告警的 4 列明细（和纯文本告警同一份事件）"""
    R = []
    sbl = state.get("dnsbl", {})
    for ip, z, codes, txt in sorted(ev["listed"], key=lambda x: (ipkey(x[0]), x[1])):
        n = len(sbl.get(ip, {}))
        R.append(_row(cfg, ip, "Blacklist", "bad" if z in cfg.major else "warn",
                      f"Listed on {cfg.dnsbls.get(z, z)}{' (major list)' if z in cfg.major else ''}: {explain_codes(z, codes)}"
                      + (f". Now on {n} of {len(cfg.dnsbls) - len(bad_zones)} lists" if n > 1 else ""), zone=z))
    for ip, z, since in sorted(ev["delisted"], key=lambda x: (ipkey(x[0]), x[1])):
        R.append(_row(cfg, ip, "Blacklist", "ok", f"Delisted from {cfg.dnsbls.get(z, z)}"
                      + (f" after {fmt_dur(time.time() - since)}" if since else ""), hint="No action needed."))
    for ip, z, since in ev["remind"]:
        R.append(_row(cfg, ip, "Blacklist", "warn", f"Still listed on {cfg.dnsbls.get(z, z)} since {now_str(since)}", zone=z))
    for ip, old, new in ev["ptr"]:
        if new["status"] == "ok":
            R.append(_row(cfg, ip, "PTR", "ok", f"PTR OK again: {new.get('ptr', '')}", hint="No action needed."))
        else:
            R.append(_row(cfg, ip, "PTR", "bad", f"{PTR_TXT.get(new['status'], new['status'])}. Current PTR: "
                                                 f"{new.get('ptr') or '(none)'}"))
    for ip, c, o, n, detail in ev["svc"]:
        port = 25 if c == "smtp" else 53
        if n == "up":
            R.append(_row(cfg, ip, c.upper(), "ok", f"Port {port} answers again", hint="No action needed."))
        elif n == "blocked":
            R.append(_row(cfg, ip, c.upper(), "warn", detail))
        else:
            R.append(_row(cfg, ip, c.upper(), "bad", f"Port {port} {_svc_word(detail)}" + (f" ({detail[:80]})" if detail else "")))
    for ip, port, old, new in sorted(ev.get("cert") or [], key=lambda x: (ipkey(x[0]), x[1])):
        st = new["status"]
        if st == "ok":
            R.append(_row(cfg, ip, f"Cert {port}", "ok", "Certificate OK: " + cert_desc(new), hint="No action needed."))
        else:
            k = "bad" if st != "expiring" or cert_days(new) < cfg.cert_crit_days else "warn"
            R.append(_row(cfg, ip, f"Cert {port}", k, f"{CERT_TXT.get(st, st)}: {cert_desc(new)}"))
    for zone, old, new in sorted(ev.get("authdns") or [], key=_dns_sort):
        if new["level"] == "ok" and new.get("kind") == "pubdns":
            R.append(_row(cfg, zone, "Public DNS", "ok", f"Resolving again, {new.get('detail', '')}", hint="No action needed."))
        elif new["level"] == "ok":
            back = [n for n, _ in new.get("back") or ()]
            R.append(_row(cfg, zone, "NS/SOA", "ok", f"{', '.join(back)} answering again" if back else f"All NS answering again, {new.get('detail', '')}" if not new.get("eased") else "The serious part is over",
                          hint="No action needed."))
            if back:
                P = [p for p in ((state.get("authdns_part") or {}).get(zone, {}).get(k) or {} for _, k in new["back"]) if p.get("falls")]
                R[-1].update(back=back, start=min((p.get("open") or p["falls"][-1] for p in P), default=None), end=max((p["bad"] for p in P if falls(p, time.time()) > 1), default=None))
            if new.get("eased"):
                R[-1].update(eased=1, start=(old or {}).get("since"))
                L = new.get("issues") or []
                if L and all(i[0].startswith("path:") for i in L):         # 我们还是连不到它，只是从外面看是好的：不能写成 DNS works again
                    R[-1]["far"] = sorted({i[0][5:].partition("@")[0] for i in L})
                    R[-1]["detail"] = "; ".join(i[2] for i in L)
        else:
            for key, lv, text in new["issues"]:
                R.append(_row(cfg, zone, "Public DNS" if key == "pubdns" else "NS/SOA", lv, text))
                R[-1]["again"] = new["level"] == "bad" and (old or {}).get("level") == "bad"         # 一直没好过：讲法没有变就不用再寄一封
    for scope, key, old, new in sorted(ev.get("mail") or [], key=_mail_sort):
        who = scope[1:] if scope.startswith("@") else scope
        prefix = f"domain {scope[1:]}" if scope.startswith("@") else cfg.label(scope)
        check = mail_label(cfg, scope, key)[len(prefix) + 1:]
        st = new["status"]
        if new.get("changed"):
            R.append(_row(cfg, who, check, "warn", "Records changed: " + "; ".join(i[2] for i in new["issues"])[:300]))
        elif st in MAIL_BAD:
            R.append(_row(cfg, who, check, "bad" if st == "fail" else "warn", "; ".join(i[2] for i in new["issues"])[:300]))
        else:
            R.append(_row(cfg, who, check, "ok", f"Back to normal. {new.get('detail', '')}".strip()[:200], hint="No action needed."))
    for r in R:                       # v4.2 恢复行的状态胶囊写 RESOLVED（绿色）
        if r["kind"] == "ok":
            r["pill"] = "RESOLVED"
    return R


def report_rows(cfg, state, shown):
    """汇总报告 NEEDS ATTENTION → 4 列明细（shown 来自 attention_items）"""
    sbl = state.get("dnsbl", {})
    R = []
    for who, cat, desc, kind in shown:
        zone = sorted(sbl[who], key=lambda z: (z not in cfg.major, z))[0] if cat == "Blacklist" and sbl.get(who) else None
        R.append(_row(cfg, who, cat, kind, desc, zone=zone))
    return R


_MONO_RE = re.compile(r"(\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b\.?|v=[A-Za-z0-9]+;[^<]*?(?=$|\. ))",
                      re.I)


def _monoify(text, color=None):
    """IP / 域名 / DNS 记录值用等宽字体（不加底色，方便复制），其余正常转义"""
    out, i = [], 0
    for m in _MONO_RE.finditer(text):
        out.append(html.escape(text[i:m.start()]))
        out.append(f'<span style="font-family:{_MONO};{("color:" + color + ";") if color else ""}">{html.escape(m.group(0))}</span>')
        i = m.end()
    return "".join(out) + html.escape(text[i:])


def _issue_table(rows, more_html=""):
    L=_C["line"]; out=[f'<tr><td class="px" style="padding:0 {_PAD}px">']
    for i,r in enumerate(rows):
        bg=_C["zebra"] if i%2 else _C["card"]; pill=_pill(r.get("pill") or STATUS_PILL.get(r["kind"],"INFO"),r["kind"],10)
        nm=(f'<span style="{_f(12,color=_C["mut"],lh=16)}padding-left:6px">({html.escape(r["name"])})</span>') if r["name"] else ""
        ht=(f'<div style="{_f(12,color=_C["mut"],lh=17)}padding-top:4px">&rarr; {_monoify(r["hint"])}</div>') if r["hint"] else ""
        if r.get("proof"):
            ht += f'<div style="{_f(12,color=_C["mut"],lh=17)}padding-top:4px">How it was checked: {html.escape(r["proof"])}</div>'
        if r.get("fix"):
            ht += (f'<div style="padding-top:9px"><a href="{html.escape(r["fix"], quote=True)}" style="display:inline-block;padding:7px 14px;background:{_C["head"]};border:1px solid {_C["head"]};border-radius:4px;'
                   f'{_f(13, 600, color="#FFFFFF", lh=17)}text-decoration:none">What it means and how to fix it</a></div>')
        act=(f'<a href="{html.escape(r["act"][1],quote=True)}" style="display:inline-block;padding:4px 9px;background:#EFF6FF;border:1px solid #BFDBFE;border-radius:4px;{_f(11,600,color=_C["link"],lh=15)}text-decoration:none;white-space:nowrap">{html.escape(r["act"][0])}&nbsp;&#8599;</a>') if (r["act"] and r["act"][1]) else ""
        out.append(f'<div style="background:{bg};border:1px solid {L};border-radius:6px;padding:10px 12px;margin-bottom:8px"><table width="100%" cellpadding="0" cellspacing="0" border="0" role="presentation"><tr><td valign="middle" style="{_f(14,700,_MONO,_C["ink"],20)}word-break:break-all">{html.escape(r["who"])}{nm}&nbsp;&nbsp;{pill}</td><td align="right" valign="top" style="padding-left:8px">{act}</td></tr></table><div style="{_f(12,700,color=_C["mut"],lh=16)}padding-top:4px">{html.escape(r["check"])}</div><div style="{_f(13,color=_C["ink"],lh=19)}padding-top:2px;overflow-wrap:break-word">{_monoify(r["detail"])}</div>{ht}</div>')
    if more_html:
        out.append(f'<table width="100%" cellpadding="0" cellspacing="0" border="0" role="presentation">{more_html}</table>')
    out.append('</td></tr>'); return "".join(out)

def rows_preheader(rows, lead=""):
    bad = [r for r in rows if r["kind"] in ("bad", "warn")]
    nc = sum(r["kind"] == "bad" for r in bad)
    items = ", ".join(f"{r['who']} ({r['check']})" for r in bad[:4]) + (f", +{len(bad) - 4} more" if len(bad) > 4 else "")
    if not bad:
        return (lead + " | " if lead else "") + ("All checks OK" if not rows else "Recovered: " +
                                                  ", ".join(f"{r['who']} ({r['check']})" for r in rows[:4]))
    head = f"{nc} Critical" + (f", {len(bad) - nc} Warning" if len(bad) > nc else "")
    return (lead + " | " if lead else "") + f"{head}: {items}"


_URL = re.compile(r"(https?://[^\s<>\"]+)")


def _linkify(s):
    out, pos = [], 0
    for m in _URL.finditer(s):
        out.append(html.escape(s[pos:m.start()]))
        u = html.escape(m.group(1))
        out.append(f'<a href="{u}" style="color:{_C["link"]};text-decoration:underline">{u}</a>')
        pos = m.end()
    out.append(html.escape(s[pos:]))
    return "".join(out)


def alert_label(subject):
    """页眉右侧状态标签：红底白字 CRITICAL ALERT / 橙红 MAJOR ALERT / 琥珀 WARNING / 绿 RESOLVED / 蓝灰 其他"""
    s = subject.upper()
    if "[RESOLVED]" in s or "RECOVERED" in s:
        return "RESOLVED", "#15803D"
    if "[SELF-CHECK]" in s or "SELF-CHECK" in s:
        return "SELF-CHECK", "#475569"
    if "[ALERT]" in s or "ALERT" in s:
        if "[WARNING]" in s:
            return "WARNING", "#B45309"
        if "[MAJOR]" in s:
            return "MAJOR ALERT", "#C2410C"
        return "CRITICAL ALERT", "#B91C1C"
    return "NOTICE", "#475569"


def render_alert_html(subject, text, rows=None, verdict=None, note="", foot=""):
    """告警 / 自检 / 测试邮件的 HTML 版。
    rows（v4.1，来自 alert_rows）= 4 列明细表 Target | Check | Details & Hint | Action；
    没有 rows 的（自检 / 测试 / 暂停 / SNDS 等）按纯文本结构排版，内容和纯文本完全一致"""
    s = subject.lower()
    if "recovered" in s or "[resolved]" in s or "resumed" in s or "test message" in s:
        vk = "ok"
    elif "[warning]" in s:
        vk = "warn"
    elif "critical" in s or "alert" in s or "failed" in s or "escalation" in s:
        vk = "bad"
    elif "cert" in s or "dns change" in s or "changed" in s:
        vk = "warn"
    else:
        vk = "na"
    subject = subject[:-len(SUBJ_SUFFIX)] if subject.endswith(SUBJ_SUFFIX) else subject
    m = re.match(r"((?:\[[^\]]+\]\s*)+)(.*)", subject)
    tags = [t.upper().replace("NOC MONITORING", "", 1).strip() for t in re.findall(r"\[([^\]]+)\]", m.group(1))] if m else []
    rest = " · ".join(t for t in tags if t)
    kicker, title = "", m.group(2) if m else subject
    label = alert_label(subject)
    para = lambda s: f'<tr><td class="px" style="padding:12px {_PAD}px 0;{_f(14, color=_C["ink"], lh=21)}">{_linkify(s)}</td></tr>'         # noqa: E731
    if rows:
        bad = [r for r in rows if r["kind"] in ("bad", "warn")]
        verdict = verdict or (f"{len(bad)} open problem(s)" + (f", {len(rows) - len(bad)} recovered" if len(rows) > len(bad) else "")
                   if bad else f"{len(rows)} item(s) recovered")
        body = [_section("Details", ""), _issue_table(rows)] + [para(s) for s in note.split("\n") if s] + ['<tr><td style="padding:0 0 16px"></td></tr>']
        return _shell(title, kicker, verdict, vk, "\n".join(body), foot, preheader=rows_preheader(rows), label=label)
    lines = text.rstrip().split("\n")
    # finish() 在最后加了 "Time: … Host: …"，页眉已有时间和主机，去掉
    while lines and (not lines[-1].strip() or lines[-1].startswith("Time: ")):
        lines.pop()
    L = _C["line"]
    body, items = [], []

    def flush():
        if items:
            top = 0 if body else 22     # 紧跟结论条时留出间距
            body.append(f'<tr><td class="px" style="padding:{top}px {_PAD}px 0"><table width="100%" cellpadding="0" cellspacing="0" '
                        f'role="presentation" style="border:1px solid {L};border-bottom:0">{"".join(items)}</table></td></tr>')
            items.clear()

    verdict = None
    for ln in lines:
        if not ln.strip():
            continue
        st = ln.lstrip()
        ind = len(ln) - len(st)
        if ind == 0:
            if verdict is None and not items and not body:
                verdict = st          # 第一行作为结论条
                continue
            if st[0] in "•-":
                items.append(f'<tr><td style="padding:12px 16px;border-bottom:1px solid {L};{_f(15, color=_C["ink"], lh=22)}">{_linkify(st.lstrip("•- "))}</td></tr>')
                continue
            flush()
            # 小标题才用大写样式；一整句话照正文显示
            body.append(_section(st) if st.endswith(":") or (len(st) <= 40 and st[-1] not in ".!?") else para(st))
        elif ind <= 4:            # "  • …" / "  ⇒ …" / "  ✅ …" 一条
            bg = _C["zebra"] if len(items) % 2 else _C["card"]
            items.append(f'<tr><td bgcolor="{bg}" style="background:{bg};padding:12px 16px;border-bottom:1px solid {L};'
                         f'{_f(15, color=_C["ink"], lh=22)}">{_linkify(st.lstrip("•- ").strip())}</td></tr>')
        else:
            sub = f'<div style="{_f(14, color=_C["mut"], lh=20)}padding-top:4px;word-break:break-all">{_linkify(st.lstrip("- "))}</div>'
            if items:
                items[-1] = items[-1].replace("</td></tr>", sub + "</td></tr>", 1) if items[-1].endswith("</td></tr>") else items[-1]
            else:
                body.append(f'<tr><td class="px" style="padding:4px {_PAD}px;{_f(15, color=_C["ink"], lh=22)}">{_linkify(st)}</td></tr>')
    flush()
    body.append('<tr><td style="padding:0 0 22px"></td></tr>')
    return _shell(title, kicker, verdict or title, vk, "\n".join(body), foot, label=label)


# =========================================================================== 运行历史（审计 / 趋势 / 月报）
# 每次成功运行追加一行 JSON 到 <history dir>/YYYY-MM.jsonl（只存在本机，不发往外部）。
# 记录：时间、耗时、查询数/失败数(unknown)、当前在黑名单的 (IP, 列表, 列入时间)、本次事件（列入/解除/PTR/DNS）。
# 一行约 0.3–1 KB，每小时一行，一年约 5–10 MB；超过 retention_days 的整月文件自动删除。

def hist_record(cfg, state, ev, total, errors, zones_ok, bad_zones, dur):
    sbl = state.get("dnsbl", {})
    return {"t": round(time.time()), "ok": 1, "dur": round(dur, 1), "ips": len(cfg.targets),
            "zones": len(zones_ok), "skip": sorted(bad_zones), "q": total, "err": errors,
            "listed": {ip: {z: v.get("since") for z, v in zs.items()} for ip, zs in sbl.items()},
            "ptr_bad": sorted(ip for ip, v in state.get("ptr", {}).items() if v.get("status") != "ok"),
            "down": sorted(f"{ip}/{c}" for ip, cs in state.get("svc", {}).items() for c, v in cs.items()
                           if v.get("status") not in SVC_FINE),
            "ev": {"listed": [[ip, z] for ip, z, *_ in ev.get("listed", [])],
                   "delisted": [[ip, z, since] for ip, z, since in ev.get("delisted", [])],
                   "ptr": [[ip, new.get("status"), new.get("ptr", "")] for ip, _, new in ev.get("ptr", [])],
                   "svc": [[ip, c, n] for ip, c, _, n, _ in ev.get("svc", [])]}}


def hist_append(cfg, rec):
    if not cfg.history_enabled:
        return
    try:
        os.makedirs(cfg.history_dir, mode=0o700, exist_ok=True)
        path = os.path.join(cfg.history_dir, time.strftime("%Y-%m", time.localtime(rec["t"])) + ".jsonl")
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n")
        hist_prune(cfg)
    except Exception as e:  # noqa  历史写不进去不影响监控本身
        log.error("Writing run history failed (monitoring not affected): %s", e)


def hist_prune(cfg):
    cutoff = datetime.date.today() - datetime.timedelta(days=cfg.history_days)
    for fn in os.listdir(cfg.history_dir):
        m = re.fullmatch(r"(\d{4})-(\d{2})\.jsonl", fn)
        if not m:
            continue
        y, mo = int(m.group(1)), int(m.group(2))
        month_end = datetime.date(y + (mo == 12), mo % 12 + 1, 1) - datetime.timedelta(days=1)
        if month_end < cutoff:
            os.remove(os.path.join(cfg.history_dir, fn))
            log.info("History file %s is older than %d days, removed", fn, cfg.history_days)


def hist_load(cfg, t_from, t_to=None):
    """读取 [t_from, t_to) 之间的历史记录，按时间排序；文件不存在/坏行自动跳过"""
    t_to = t_to or time.time() + 1
    out = []
    if not os.path.isdir(cfg.history_dir):
        return out
    d = datetime.date.fromtimestamp(t_from).replace(day=1)
    last = datetime.date.fromtimestamp(t_to)
    while d <= last:
        path = os.path.join(cfg.history_dir, d.strftime("%Y-%m") + ".jsonl")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for ln in f:
                    try:
                        r = json.loads(ln)
                    except ValueError:
                        continue
                    if t_from <= r.get("t", 0) < t_to:
                        out.append(r)
        d = (d + datetime.timedelta(days=32)).replace(day=1)
    return sorted(out, key=lambda r: r["t"])


def _day0(ts):
    return datetime.datetime.fromtimestamp(ts).date()


def hist_trend(cfg, recs, days, now=None, with_today=False):
    """最近 days 个自然日的每日统计；with_today = 最后一天是今天（到目前为止），否则只到昨天"""
    now = now or time.time()
    today = _day0(now)
    rows = {today - datetime.timedelta(days=i): {"runs": 0, "fail": 0, "hours": set(), "bl": 0, "new": 0, "clr": 0,
                                                  "ptr": 0, "dns": 0, "q": 0, "err": 0}
            for i in (range(days) if with_today else range(1, days + 1))}
    for r in recs:
        d = _day0(r["t"])
        x = rows.get(d)
        if x is None:
            continue
        if not r.get("ok"):
            x["fail"] += 1
            continue
        x["runs"] += 1
        x["hours"].add(datetime.datetime.fromtimestamp(r["t"]).hour)
        n = len([ip for ip, zs in r.get("listed", {}).items() if any(z not in cfg.info_only for z in zs)])
        x["bl"] = max(x["bl"], n)
        e = r.get("ev", {})
        x["new"] += len([1 for ip, z in e.get("listed", []) if z not in cfg.info_only])
        x["clr"] += len([1 for ip, z, _ in e.get("delisted", []) if z not in cfg.info_only])
        x["ptr"] += len(e.get("ptr", []))
        x["dns"] += len([1 for ip, c, n in e.get("svc", []) if n not in SVC_FINE])
        x["q"] += r.get("q", 0)
        x["err"] += r.get("err", 0)
    first = recs[0]["t"] if recs else now
    out = []
    for d in sorted(rows, reverse=True):
        x = rows[d]
        x["date"] = d
        x["covered"] = d >= _day0(first)       # blmon 那天是否已经在运行（上线前的日子不算漏跑）
        out.append(x)
    return out


def hist_incidents(cfg, recs, t_from, t_to):
    """黑名单事件（一次列入 = 一个事件），按 (IP, 列表, 列入时间) 识别。返回列表，按列入时间排序"""
    inc = {}
    for r in recs:
        if not r.get("ok"):
            continue
        for ip, zs in r.get("listed", {}).items():
            for z, since in zs.items():
                k = (ip, z, since)
                x = inc.setdefault(k, {"ip": ip, "zone": z, "since": since or r["t"], "cleared": None,
                                       "last_seen": r["t"]})
                x["last_seen"] = r["t"]
        for ip, z, since in r.get("ev", {}).get("delisted", []):
            k = (ip, z, since)
            x = inc.setdefault(k, {"ip": ip, "zone": z, "since": since or r["t"], "cleared": None, "last_seen": r["t"]})
            x["cleared"] = r["t"]
    last = recs[-1] if recs else None
    out = []
    for x in inc.values():
        end = x["cleared"] or x["last_seen"]
        if end < t_from or x["since"] >= t_to:
            continue
        if x["cleared"]:
            x["status"] = "Cleared"
        elif last and x["zone"] in last.get("listed", {}).get(x["ip"], {}):
            x["status"] = "Open"
        else:
            x["status"] = "Stopped monitoring"
        x["sev"] = "Major" if x["zone"] in cfg.major else ("Info-only" if x["zone"] in cfg.info_only else "Standard")
        x["dur"] = (x["cleared"] or min(t_to, time.time())) - x["since"]
        out.append(x)
    return sorted(out, key=lambda x: (x["since"], ipkey(x["ip"]), x["zone"]))


def hist_uptime(recs, t_from, t_to):
    """blmon 自身可用率：窗口内（从第一次有记录起）每个整点小时是否至少有一次成功运行"""
    ok = [r for r in recs if r.get("ok")]
    if not ok:
        return 0, 0
    start = max(t_from, ok[0]["t"] - ok[0]["t"] % 3600)
    end = min(t_to, max(time.time(), ok[-1]["t"] + 1))   # 本次运行的记录时间可能比 now 晚一点点
    expected = max(1, int((end - start + 3599) // 3600))
    hours = {int(r["t"] // 3600) for r in ok if start <= r["t"] < end}
    return min(len(hours), expected), expected


def fmt_dur(sec):
    if sec is None:
        return "—"
    h = sec / 3600
    return f"{h:.1f} h" if h < 48 else f"{h / 24:.1f} d"


def _bar(value, vmax, kind, width=110):
    """Outlook 安全的横向条形图（表格单元格 + 背景色，不用图片）"""
    if not value:
        return f'<span style="{_f(14, 600, _MONO, "#9aa3af", 18)}">0</span>'
    w = max(4, int(width * value / max(vmax, 1)))
    return (f'<table cellpadding="0" cellspacing="0" role="presentation"><tr>'
            f'<td width="{w}" height="12" bgcolor="{_C[kind]}" style="width:{w}px;height:12px;background:{_C[kind]};'
            f'font-size:0;line-height:0">&nbsp;</td>'
            f'<td style="padding-left:8px;{_f(14, 700, _MONO, _C[kind], 18)}">{value}</td></tr></table>')


def _tbl(head, rows, aligns, hide_m=()):
    """通用数据表：head = 列名列表；rows = 每行 HTML 单元格列表；aligns = 每列 left/center/right"""
    L = _C["line"]
    th = (f'style="padding:9px 12px;background:{_C["zebra"]};border-bottom:1px solid {L};'
          f'{_f(12, 700, color=_C["mut"], lh=16)}letter-spacing:1px;text-transform:uppercase"')
    hm = ['class="hide-m" ' if i in hide_m else "" for i in range(len(head))]   # 手机上隐藏的次要列
    h = "".join(f'<th {m}align="{a}" {th}>{c}</th>' for c, a, m in zip(head, aligns, hm))
    body = []
    for i, r in enumerate(rows):
        bg = _C["zebra"] if i % 2 else _C["card"]
        body.append("<tr>" + "".join(
            f'<td {m}align="{a}" valign="middle" bgcolor="{bg}" style="background:{bg};padding:10px 12px;'
            f'border-bottom:1px solid {L};{_f(14, color=_C["ink"], lh=20)}">{c}</td>' for c, a, m in zip(r, aligns, hm)) + "</tr>")
    return (f'<tr><td class="px" style="padding:0 {_PAD}px"><table width="100%" cellpadding="0" cellspacing="0" '
            f'role="presentation" style="border:1px solid {L};border-bottom:0"><tr>{h}</tr>{"".join(body)}</table></td></tr>')


def _mono(s, color=None, weight=600):
    return f'<span style="{_f(14, weight, _MONO, color or _C["ink"], 20)}">{html.escape(str(s))}</span>'


def trend_summary(cfg, recs, now=None):
    """早报页脚的一行趋势（详细的放月报）；数据不足 24 小时时可用率显示“—”"""
    if not recs:
        return ""
    now = now or time.time()
    t7 = hist_trend(cfg, recs, 7, now)
    t30 = hist_trend(cfg, recs, 30, now)
    inc30 = [x for x in hist_incidents(cfg, recs, now - 30 * 86400, now) if x["sev"] != "Info-only"]
    clr = [x["dur"] for x in inc30 if x["status"] == "Cleared"]
    up_ok, up_exp = hist_uptime(recs, now - 30 * 86400, now)
    ev7 = sum(x["ptr"] + x["dns"] for x in t7)
    parts = [f"7 days: +{sum(x['new'] for x in t7)} listed, -{sum(x['clr'] for x in t7)} cleared"
             + (f", {ev7} PTR/DNS event(s)" if ev7 else ""),
             f"30 days: +{sum(x['new'] for x in t30)} / -{sum(x['clr'] for x in t30)}"
             + (f", avg time to delist {fmt_dur(sum(clr) / len(clr))}" if clr else ""),
             "uptime " + (f"{100 * up_ok / up_exp:.1f}%" if up_exp >= 24 else "— (collecting data)")]
    return "Trend · " + " · ".join(parts)


def render_trend_html(cfg, recs, now=None):
    return html.escape(trend_summary(cfg, recs, now))



def hist_timeline(cfg, recs, t_from):
    """有变化的 IP 的时间线：[(ip, [(时间, 类型, 颜色, 说明), ...])]，最近有变化的 IP 排前面"""
    tl = {}
    for r in recs:
        if r["t"] < t_from or not r.get("ok"):
            continue
        e = r.get("ev", {})
        for ip, z in e.get("listed", []):
            info = " (info-only)" if z in cfg.info_only else (" · major" if z in cfg.major else "")
            tl.setdefault(ip, []).append((r["t"], "Listed", "warn" if z in cfg.info_only else "bad",
                                          cfg.dnsbls.get(z, z) + info))
        for ip, z, since in e.get("delisted", []):
            dur = f" after {fmt_dur(r['t'] - since)}" if since else ""
            tl.setdefault(ip, []).append((r["t"], "Cleared", "ok", cfg.dnsbls.get(z, z) + dur))
        for ip, st, ptr in e.get("ptr", []):
            tl.setdefault(ip, []).append((r["t"], "PTR", "ok" if st == "ok" else "bad",
                                          f"{PTR_TXT.get(st, st)} {ptr}".strip()))
        for ip, c, n in e.get("svc", []):
            tl.setdefault(ip, []).append((r["t"], c.upper(), "ok" if n in SVC_FINE else "bad", SVC_TXT.get(n, n)))
    return sorted(tl.items(), key=lambda kv: -max(t for t, *_ in kv[1]))


def fmt_trend_text(cfg, recs, now=None):
    t = trend_summary(cfg, recs, now)
    return [t] if t else []


def month_range(ym=None):
    """'2026-11' -> (开始时间戳, 结束时间戳, date)；不给 = 上个月"""
    if ym:
        y, m = (int(x) for x in ym.split("-"))
    else:
        d = datetime.date.today().replace(day=1) - datetime.timedelta(days=1)
        y, m = d.year, d.month
    a = datetime.datetime(y, m, 1)
    b = datetime.datetime(y + (m == 12), m % 12 + 1, 1)
    return a.timestamp(), b.timestamp(), a.date()


def week_range(day=None):
    """包含 day 的那一周（周一 00:00 到下周一 00:00）；不给 = 上一周"""
    d = datetime.date.fromisoformat(day) if day else datetime.date.today() - datetime.timedelta(days=7)
    a = d - datetime.timedelta(days=d.weekday())
    b = a + datetime.timedelta(days=7)
    ta = datetime.datetime.combine(a, datetime.time()).timestamp()
    tb = datetime.datetime.combine(b, datetime.time()).timestamp()
    label = f"{a.strftime('%d %b')} – {(b - datetime.timedelta(days=1)).strftime('%d %b %Y')}"
    return ta, tb, a, label


def weekly_stats(cfg, day=None, state=None):
    t_from, t_to, a, label = week_range(day)
    s = period_stats(cfg, t_from, t_to, state)
    s.update(kind="Weekly", label=label, key=a.isoformat(),
             days=hist_trend(cfg, s["recs"], 7, t_to)[::-1] if s["recs"] else [])
    return s


def monthly_stats(cfg, ym=None, state=None):
    t_from, t_to, d = month_range(ym)
    s = period_stats(cfg, t_from, t_to, state)
    s.update(kind="Monthly", label=d.strftime("%B %Y"), ym=d.strftime("%Y-%m"), key=d.strftime("%Y-%m"))
    return s


def period_stats(cfg, t_from, t_to, state=None):
    recs = hist_load(cfg, t_from - 62 * 86400, t_to)  # 往前多读 2 个月，拿到跨期事件的列入时间
    mrecs = [r for r in recs if t_from <= r["t"] < t_to]
    inc = hist_incidents(cfg, recs, t_from, t_to)
    up_ok, up_exp = hist_uptime(mrecs, t_from, t_to)
    okr = [r for r in mrecs if r.get("ok")]
    ptr_ev = [(r["t"], *e) for r in okr for e in r.get("ev", {}).get("ptr", [])]
    svc_ev = [(r["t"], *e) for r in okr for e in r.get("ev", {}).get("svc", [])]
    return {"t_from": t_from, "t_to": t_to,
            "recs": mrecs, "runs": len(okr), "failed": len(mrecs) - len(okr), "up_ok": up_ok, "up_exp": up_exp,
            "ips": max([r.get("ips", 0) for r in okr] or [len(cfg.targets)]),
            "zones": round(sum(r.get("zones", 0) for r in okr) / len(okr)) if okr else len(cfg.dnsbls),
            "q": sum(r.get("q", 0) for r in okr), "err": sum(r.get("err", 0) for r in okr),
            "inc": inc, "ptr_ev": ptr_ev, "svc_ev": svc_ev,
            "first": mrecs[0]["t"] if mrecs else None,
            "snds": snds_period(state if state is not None else (load_state(cfg.state_file) or {}), t_from, t_to)
            if cfg.snds_key else None}


def _verdict_monthly(s):
    real = [x for x in s["inc"] if x["sev"] != "Info-only"]
    openi = [x for x in real if x["status"] == "Open"]
    if not s["runs"]:
        return f"No monitoring data for this {s.get('kind', 'Monthly')[:-2].lower()}.", "na"
    if not real:
        return f"No blacklist incidents this {s.get('kind', 'Monthly')[:-2].lower()}.", "ok"
    if openi:
        return f"{len(real)} blacklist incident(s), {len(openi)} still open.", "bad"
    return f"{len(real)} blacklist incident(s), all cleared.", "warn"


def render_monthly_html(cfg, s):
    real = [x for x in s["inc"] if x["sev"] != "Info-only"]
    clr = [x["dur"] for x in real if x["status"] == "Cleared"]
    verdict, vk = _verdict_monthly(s)
    up = 100 * s["up_ok"] / s["up_exp"] if s["up_exp"] else 0
    L = _C["line"]

    def kpi(label, value, kind, last=False):
        color = _C[kind] if kind != "na" else _C["ink"]
        br = "" if last else f"border-right:1px solid {L};"
        return (f'<td class="kpi" width="25%" valign="top" style="width:25%;padding:16px 18px;{br}">'
                f'<div class="kpin" style="{_f(30, 600, _MONO, color, 36)}">{value}</div>'
                f'<div style="{_f(12, 600, color=_C["mut"], lh=16)}letter-spacing:1px;text-transform:uppercase;padding-top:4px">'
                f'{label}</div></td>')

    body = [f'<tr><td style="border-bottom:1px solid {L}"><table width="100%" cellpadding="0" cellspacing="0" role="presentation"><tr>'
            + kpi("Incidents", len(real), "bad" if real else "ok")
            + kpi("Still open", len([x for x in real if x["status"] == "Open"]),
                  "bad" if any(x["status"] == "Open" for x in real) else "ok")
            + kpi("Avg time to delist", fmt_dur(sum(clr) / len(clr)) if clr else "—", "na")
            + kpi("Monitoring uptime", f"{up:.1f}%" if s["up_exp"] else "—",
                  "ok" if up >= 99 else ("warn" if up >= 95 else "bad"), last=True)
            + '</tr></table></td></tr>']

    # ---- 周报：逐日一行（运行次数、在黑名单 IP 数条形图、新列入、解除、PTR/DNS 事件）
    if s.get("days"):
        vmax = max([x["bl"] for x in s["days"]] + [1])
        rows = []
        for x in s["days"]:
            if not x["covered"]:
                runs = '<span style="color:#9aa3af">—</span>'
            else:
                n = len(x["hours"])
                runs = _mono(f"{n}/24", _C["ok"] if n >= 23 else (_C["warn"] if n >= 18 else _C["bad"]))
            ev = []
            if x["ptr"]:
                ev.append(_pill(f"PTR {x['ptr']}", "bad", 12))
            if x["dns"]:
                ev.append(_pill(f"DNS {x['dns']}", "bad", 12))
            rows.append([_mono(x["date"].strftime("%a %d %b"), weight=400), runs, _bar(x["bl"], vmax, "bad"),
                         _mono(x["new"], _C["bad"] if x["new"] else "#9aa3af"),
                         _mono(x["clr"], _C["ok"] if x["clr"] else "#9aa3af"), " ".join(ev) or _mono("0", "#9aa3af")])
        body.append(_section("Day by day"))
        body.append(_tbl(["Day", "Runs", "Blacklisted IPs", "New", "Cleared", "PTR / DNS"], rows,
                         ["left", "center", "left", "center", "center", "center"], hide_m=(1, 5)))

    # ---- 按严重度
    rows = []
    for sev, kind in (("Major", "bad"), ("Standard", "warn"), ("Info-only", "na")):
        xs = [x for x in s["inc"] if x["sev"] == sev]
        c = [x["dur"] for x in xs if x["status"] == "Cleared"]
        rows.append([_pill(sev, kind), _mono(len(xs)), _mono(len([x for x in xs if x["status"] == "Cleared"]), _C["ok"]),
                     _mono(len([x for x in xs if x["status"] == "Open"]),
                           _C["bad"] if sev != "Info-only" and any(x["status"] == "Open" for x in xs) else "#9aa3af"),
                     _mono(fmt_dur(sum(c) / len(c)) if c else "—", weight=400), _mono(fmt_dur(max(c)) if c else "—", weight=400)])
    body.append(_section("Incidents by severity", "Major = lists used by big mailbox providers"))
    body.append(_tbl(["Severity", "Incidents", "Cleared", "Open", "Avg to delist", "Longest"], rows,
                     ["left", "center", "center", "center", "center", "center"], hide_m=(4, 5)))

    # ---- 事件明细
    if s["inc"]:
        rows = []
        for x in s["inc"][:60]:
            nm = cfg.by_ip[x["ip"]].name if x["ip"] in cfg.by_ip else ""
            st_kind = {"Cleared": "ok", "Open": "bad"}.get(x["status"], "na")
            rows.append([_mono(x["ip"]) + (f'<div style="{_f(13, color=_C["mut"], lh=18)}">{html.escape(nm)}</div>' if nm else ""),
                         html.escape(cfg.dnsbls.get(x["zone"], x["zone"])) + "<br>"
                         + _pill(x["sev"], {"Major": "bad", "Standard": "warn"}.get(x["sev"], "na"), 12),
                         _mono(time.strftime("%d %b %H:%M", time.localtime(x["since"])), weight=400),
                         _pill(x["status"], st_kind, 12) + "<br>" + _mono(fmt_dur(x["dur"]), weight=400)])
        more = f"first 60 of {len(s['inc'])}" if len(s["inc"]) > 60 else f"{len(s['inc'])} total"
        body.append(_section("Incident log", more))
        body.append(_tbl(["IP", "Blacklist", "Listed", "Status / duration"], rows, ["left", "left", "left", "left"], hide_m=(2,)))

    # ---- PTR / DNS 事件
    if s["ptr_ev"] or s["svc_ev"]:
        rows = []
        for t, ip, st, ptr in s["ptr_ev"]:
            rows.append([_mono(time.strftime("%d %b %H:%M", time.localtime(t)), weight=400), _mono(ip),
                         _pill("PTR", "ok" if st == "ok" else "bad", 12) + " " + html.escape(f"{PTR_TXT.get(st, st)} {ptr}".strip())])
        for t, ip, c, n in s["svc_ev"]:
            rows.append([_mono(time.strftime("%d %b %H:%M", time.localtime(t)), weight=400), _mono(ip),
                         _pill(c.upper(), "ok" if n == "up" else "warn" if n == "blocked" else "bad", 12) + " " + html.escape(SVC_TXT.get(n, n))])
        rows.sort(key=lambda r: r[0])
        body.append(_section("PTR and DNS events", f"{len(rows)} event(s)"))
        body.append(_tbl(["Time", "IP", "Event"], rows[:60], ["left", "left", "left"]))

    # ---- Microsoft SNDS
    sp = s.get("snds")
    if sp is not None:
        per = sp["per"]
        nong = {ip: p for ip, p in per.items() if p["Y"] or p["R"]}
        body.append(_section("Microsoft SNDS reputation",
                             f"{sp['days']} day(s) of data · {len(per)} IP(s)"
                             if sp["days"] else "no data yet"))
        if nong:
            body.append(_tbl(["IP", "Green days", "Yellow days", "Red days"],
                             [[_mono(html.escape(cfg.label(ip)), weight=400), str(p["G"]), str(p["Y"]),
                               _mono(str(p["R"]), _C["bad"] if p["R"] else None, 400)]
                              for ip, p in sorted(nong.items(), key=lambda x: (-x[1]["R"], -x[1]["Y"], ipkey(x[0])))[:20]],
                             ["left", "center", "center", "center"]))
        elif sp["days"]:
            body.append(f'<tr><td class="px" style="padding:0 {_PAD}px 8px;{_f(14, color=_C["ink"], lh=20)}">'
                        f'All IPs seen by Microsoft were GREEN every day.</td></tr>')

    # ---- 覆盖范围 / 监控自身
    unk = 100 * s["err"] / s["q"] if s["q"] else 0
    since = (f" (monitoring started {time.strftime('%d %b %H:%M', time.localtime(s['first']))})"
             if s["first"] and s["first"] > s["t_from"] + 3600 else "")
    kv = [("IPs monitored", f"{s['ips']} ({len([t for t in cfg.targets if t.name])} key servers)"),
          ("Blacklists checked", f"{s['zones']} per run"),
          ("Checks run", f"{s['runs']} successful, {s['failed']} failed{since}"),
          ("Hourly coverage", f"{s['up_ok']} of {s['up_exp']} hours ({up:.1f}%)" if s["up_exp"] else "—"),
          ("Blacklist lookups", f"{s['q']:,}"),
          ("Unknown results", f"{s['err']:,} ({unk:.2f}%), previous state kept, never counted as cleared")]
    body.append(_section("Coverage"))
    body.append(_tbl(["Item", "Value"], [[html.escape(k), html.escape(v)] for k, v in kv], ["left", "left"]))
    body.append('<tr><td style="padding:0 0 8px"></td></tr>')
    foot = (f"Generated by {APP_NAME} (blmon) from its local run history. Incident = one IP listed on one blacklist; "
            "time to delist = from first detection to confirmed removal. Info-only lists block whole networks and are not counted as incidents.")
    kind = s.get("kind", "Monthly")
    tf = time.localtime(s["t_from"])
    rno = (f"NOC-WK-{time.strftime('%G-W%V', tf)}" if kind == "Weekly" else f"NOC-MR-{time.strftime('%Y-%m', tf)}")
    meta = [("Report no.", rno), ("Report period", s["label"]),
            ("Generated", time.strftime("%d %b %H:%M", time.localtime()) + f" {TZ_LABEL}"), ("Classification", "Internal")]
    foot += f"<br>Report {rno} · {APP_NAME} v{APP_VERSION} · Classification: Internal"
    return _shell(f"{kind} Report · {s['label']}", f"NOC {kind.upper()} REPORT", verdict, vk, "\n".join(body), foot, meta=meta)


def fmt_monthly_text(cfg, s):
    real = [x for x in s["inc"] if x["sev"] != "Info-only"]
    clr = [x["dur"] for x in real if x["status"] == "Cleared"]
    up = 100 * s["up_ok"] / s["up_exp"] if s["up_exp"] else 0
    L = [f"📊 {s.get('kind', 'Monthly')} report · {s['label']}", _verdict_monthly(s)[0],
         f"Incidents: {len(real)} (open {len([x for x in real if x['status'] == 'Open'])}), "
         f"avg time to delist {fmt_dur(sum(clr) / len(clr)) if clr else '—'}, monitoring uptime {up:.1f}% "
         f"({s['up_ok']}/{s['up_exp']} h)",
         f"Coverage: {s['ips']} IPs x {s['zones']} blacklists, {s['runs']} runs ({s['failed']} failed), "
         f"{s['q']:,} lookups, {s['err']:,} unknown"]
    sp = s.get("snds")
    if sp is not None:
        per = sp["per"]
        L.append(f"Microsoft SNDS: {sp['days']} day(s) of data, {len(per)} IP(s)" if sp["days"] else "Microsoft SNDS: no data yet")
        for ip, p in sorted(per.items(), key=lambda x: ipkey(x[0])):
            if p["Y"] or p["R"]:
                L.append(f"  • {cfg.label(ip)}: green {p['G']}, yellow {p['Y']}, red {p['R']} day(s)")
    for x in s["inc"]:
        L.append(f"  • {cfg.label(x['ip'])} @ {cfg.dnsbls.get(x['zone'], x['zone'])} [{x['sev']}] listed "
                 f"{now_str(x['since'])}, {x['status']}, {fmt_dur(x['dur'])}")
    return L


# =========================================================================== HTML 状态页
def write_html(cfg, state, bad_zones, path):
    sbl, spt, ssv = state.get("dnsbl", {}), state.get("ptr", {}), state.get("svc", {})
    sct = state.get("cert", {})
    sml = state.get("mail", {})
    rows = []
    show = [t for t in cfg.targets if t.name or t.ip in sbl or t.ip in ssv or t.ip in spt or t.ip in sct]
    for t in show:
        lists = sbl.get(t.ip, {})
        if lists:
            blc = ("bad", "<br>".join(html.escape(cfg.dnsbls.get(z, z)) for z in sorted(lists)))
        else:
            blc = ("ok", "OK")
        p = spt.get(t.ip)
        if not p:
            ptc = ("na", "—")
        elif p["status"] == "ok":
            ptc = ("ok", html.escape(p["ptr"]))
        else:
            ptc = ("bad", html.escape(p["ptr"] or "") + f"<br><small>{PTR_TXT[p['status']]}</small>")
        sv = []
        for c, v in ssv.get(t.ip, {}).items():
            cls = "ok" if v["status"] == "up" else "warn" if v["status"] == "blocked" else "bad"
            ms = f" {v['ms']}ms" if v.get("ms") is not None and v["status"] == "up" else ""
            sv.append(f'<span class="{cls}">{c.upper()} {SVC_TXT.get(v["status"], v["status"])}{ms}</span>')
        for p, v in sorted(sct.get(t.ip, {}).items(), key=lambda x: int(x[0])):
            cls = "ok" if v["status"] == "ok" else "bad"
            if v.get("not_after"):
                d = (v["not_after"] - time.time()) / 86400
                txt = left_words(day_diff(v["not_after"])) if d >= 0 else "expired"
                if v["status"] == "invalid":
                    txt += " invalid"
            else:
                txt = CERT_TXT.get(v["status"], v["status"])
            tip = html.escape(cert_desc(v), quote=True)
            sv.append(f'<span class="{cls}" title="{tip}">Cert {p} {txt}</span>')
        for k, v in sorted(sml.get(t.ip, {}).items()):
            if v["status"] == "closed":
                continue
            cls = "bad" if v["status"] in MAIL_BAD else "ok"
            ms = f" {v['ms']['total_ms']}ms" if v.get("ms", {}).get("total_ms") is not None else ""
            tip = html.escape("; ".join(i[2] for i in v.get("issues", [])) or v.get("detail", ""), quote=True)
            nm = mail_label(cfg, t.ip, k)[len(cfg.label(t.ip)) + 1:]
            sv.append(f'<span class="{cls}" title="{tip}">{html.escape(nm)} {MAIL_TXT.get(v["status"], "")}{ms}</span>')
        rows.append(f"<tr><td>{t.ip}</td><td>{html.escape(t.name)}</td><td class='{blc[0]}'>{blc[1]}</td>"
                    f"<td class='{ptc[0]}'>{ptc[1]}</td><td>{'<br>'.join(sv) or '—'}</td></tr>")
    drows = []
    for scope in sorted(s for s in sml if s.startswith("@")):
        for k, v in sorted(sml[scope].items()):
            cls = "bad" if v["status"] in MAIL_BAD else ("na" if v["status"] in ("none", "skip") else "ok")
            txt = "; ".join(i[2] for i in v.get("issues", [])) or v.get("detail", "")
            nm = mail_label(cfg, scope, k)[len(scope) + 3:]
            drows.append(f"<tr><td>{html.escape(scope[1:])}</td><td>{html.escape(nm)}</td>"
                         f"<td class='{cls}'>{MAIL_TXT.get(v['status'], v['status'])}</td><td>{html.escape(txt)}</td></tr>")
    dtable = ("<h1 style='margin-top:24px'>Sending domains</h1><div class='wrap'><table><tr><th>Domain</th><th>Check</th>"
              "<th>Status</th><th>Details</th></tr>" + "".join(drows) + "</table></div>") if drows else ""
    rest = len(cfg.targets) - len(show)
    extra = f" · plus {rest} unnamed IPs, all OK" if rest else ""
    badz = f"<br>Blacklists currently unavailable: {html.escape(', '.join(sorted(bad_zones)))}" if bad_zones else ""
    doc = f"""<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="600">
<meta name="robots" content="noindex"><title>IP Blacklist Monitor</title><style>
:root{{--bg:#fff;--fg:#1b1f24;--mut:#6a737d;--line:#e3e6ea;--ok:#1a7f37;--bad:#cf222e}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1216;--fg:#e6e8eb;--mut:#9aa4af;--line:#2a3038;--ok:#3fb950;--bad:#ff7b72}}}}
body{{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;margin:0;padding:16px}}
h1{{font-size:20px;margin:0 0 4px}}p{{color:var(--mut);margin:0 0 16px}}
.wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;min-width:640px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--mut);font-weight:600}}.ok{{color:var(--ok)}}.bad{{color:var(--bad);font-weight:600}}.na{{color:var(--mut)}}
</style></head><body><h1>IP Blacklist Monitor</h1>
<p>Updated {now_str()} · {len(cfg.targets)} IPs x {len(cfg.dnsbls)} blacklists · {len(sbl)} IPs blacklisted{extra}{badz}</p>
<div class="wrap"><table><tr><th>IP</th><th>Name</th><th>Blacklist</th><th>PTR</th><th>Services</th></tr>
{''.join(rows)}</table></div>{dtable}</body></html>"""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(doc)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# =========================================================================== 通知
def http_post(url, data, json_body=False, timeout=15):
    body = json.dumps(data).encode() if json_body else urllib.parse.urlencode(data).encode()
    ctype = "application/json" if json_body else "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers={"Content-Type": ctype}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def notify_telegram(sec, subject, text):
    for i in range(0, len(text), 3900):  # 单条上限 4096 字符
        http_post(f"https://api.telegram.org/bot{sec['bot_token']}/sendMessage",
                  {"chat_id": sec["chat_id"], "text": text[i:i + 3900], "disable_web_page_preview": "true"})


def notify_slack(sec, subject, text):
    http_post(sec["webhook_url"], {"text": f"*{subject}*\n{text}"}, json_body=True)


class MailPathError(Exception):
    """str(e) = 失败在哪一步（connect / starttls / auth）"""


def smtp_open(sec, stages=False):
    """连接 SMTP → STARTTLS / SSL（校验证书和主机名）→ 登录，返回可用的连接。发信和 --check-mail 共用。
    stages=True：出错时抛 MailPathError(步骤)，原始异常在 __cause__"""
    port = int(sec.get("smtp_port", "587"))
    security = (sec.get("security", "starttls") or "starttls").strip().lower()
    ctx = ssl.create_default_context()
    s, stage = None, "connect"
    try:
        if security == "ssl":
            s = smtplib.SMTP_SSL(sec["smtp_host"], port, timeout=30, context=ctx)
        else:
            s = smtplib.SMTP(sec["smtp_host"], port, timeout=30)
        if security == "starttls":
            stage = "starttls"
            s.starttls(context=ctx)
        if sec.get("username"):
            stage = "auth"
            s.login(sec["username"], sec.get("password", ""))
        return s
    except Exception as e:
        if s is not None:
            s.close()
        if stages:
            raise MailPathError(stage) from e
        raise


REFUSED = {}            # 最近一封信里被邮件服务器拒绝的收件人 → 原因


def notify_email(sec, subject, text, html_body=None):
    to = list({x.strip().lower(): x.strip() for x in sec["to"].split(",")[::-1] if x.strip()}.values())[::-1]          # 同一个地址写了两次，只寄一次
    alt = MIMEMultipart("alternative")
    alt.attach(MIMEText(text, "plain", "utf-8"))
    alt.attach(MIMEText(html_body or f"<pre style='font:13px/1.5 monospace'>{html.escape(text)}</pre>", "html", "utf-8"))
    if html_body and BANNER and f"cid:{BANNER_CID}" in html_body:
        # multipart/related：横幅作为内嵌图片随邮件发送（Outlook/Gmail 直接显示，不用点“下载图片”）
        msg = MIMEMultipart("related")
        msg.attach(alt)
        img = MIMEImage(BANNER, banner_mime().split("/")[1])
        img.add_header("Content-ID", f"<{BANNER_CID}>")
        img.add_header("Content-Disposition", "inline", filename="banner." + ("png" if banner_mime().endswith("png") else "jpg"))
        msg.attach(img)
    else:
        msg = alt
    msg["Subject"], msg["From"], msg["To"] = subject, f"Platform Security Monitor <{sec['from']}>", ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    dom = parseaddr(sec["from"])[1].rpartition("@")[2]
    msg["Message-ID"] = make_msgid(domain=dom or None)   # v4.2.7：用发件域名，不带出本机内部主机名
    if sec.get("reply_to"):
        msg["Reply-To"] = sec["reply_to"]
    if sec.get("_priority"):            # v4.0 [ALERT] 告警：Outlook 显示红色感叹号（高重要性）
        msg["X-Priority"] = "1 (Highest)"
        msg["X-MSMail-Priority"] = "High"
        msg["Importance"] = "High"
    s = smtp_open(sec)
    try:
        no = s.sendmail(sec["from"], to, msg.as_string())
        for a, why in (no or {}).items():       # 有人收到、有人被拒绝：不算全部成功，发信队列会再寄给被拒绝的
            REFUSED[a] = f"{why[0]} {why[1].decode('utf-8', 'replace') if isinstance(why[1], bytes) else why[1]}"[:160]
            log.error("The mail server refused one recipient: %s", REFUSED[a])
    finally:
        try:
            s.quit()
        except (smtplib.SMTPException, OSError):
            pass        # 信已经交出去了；QUIT 出错不能让整封被当成失败而重发


def notify_teams(sec, subject, text):
    """Microsoft Teams（Workflows 的 “When a Teams webhook request is received”），发一张 Adaptive Card。默认关闭"""
    body = [{"type": "TextBlock", "text": subject[:300], "weight": "Bolder", "wrap": True},
            {"type": "TextBlock", "text": text[:6000].replace("\n", "\n\n"), "wrap": True}]
    http_post(sec["webhook_url"], {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": body}}]}, json_body=True)


NOTIFIERS = {"telegram": notify_telegram, "slack": notify_slack, "teams": notify_teams, "email": notify_email}


def send_all(cfg, subject, text, report=False, html_body=None, reply_to=None, to=None, priority=False):
    """report=True（定时汇总）且配置了 [general] report_to 时，邮件改发到 report_to；其他渠道不变。
    priority=True（[ALERT] 告警）：邮件带高优先级头。TEST_TO（--to / --test-mail）：只发邮件、只发给测试收件人"""
    if TEST_TO:
        subject = "[TEST] " + subject
        sec = dict(dict(cfg.notifiers).get("email") or {}, to=", ".join(TEST_TO), _priority=priority)
        try:
            notify_email(sec, subject, text, html_body=html_body)
            log.info("TEST mail sent to the test recipient")
            return True
        except Exception as e:  # noqa
            log.error("TEST mail failed: %s", e)
            return False
    if not cfg.notifiers:
        log.warning("No notifier enabled, message written to the log only")
        return True
    sent = 0
    for name, sec in cfg.notifiers:
        if report and name == "email" and cfg.report_to:
            sec = dict(sec, to=", ".join(cfg.report_to))
        if to:                       # 指定收件人（升级邮件）：只走邮件
            if name != "email":
                continue
            sec = dict(sec, to=", ".join(to))
        if reply_to and name == "email":
            sec = dict(sec, reply_to=", ".join(reply_to))
        if name == "email" and not report and not to and (sec.get("critical_to") or "").strip() and \
                (subject.startswith("[RESOLVED]") or "[ALERT] [CRITICAL]" in subject):
            sec = dict(sec, to=f"{sec['to']}, {sec['critical_to']}")
        if priority and name == "email" and 'data-prio="normal"' not in (html_body or "")[:200]:       # 不急的不要红色感叹号
            sec = dict(sec, _priority=True)
        fn = NOTIFIERS.get(name)
        if not fn:
            log.error("Unknown notifier: notify.%s", name)
            continue
        try:
            if name == "email" and html_body:
                fn(sec, subject, text, html_body=html_body)   # 邮件带 HTML 版（早报）；纯文本作为备用
            else:
                fn(sec, subject, text)
            sent += 1
            log.info("Sent via %s", name)
        except Exception as e:  # noqa
            log.error("Sending via %s failed: %s", name, e)
    return sent > 0  # 至少一个渠道成功就算送达


# =========================================================================== 状态文件
def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            raise ValueError("not a state file")
        return refresh_expiry(d)
    except FileNotFoundError:
        return None
    except Exception as e:  # noqa
        log.error("State file corrupt (%s), starting fresh: %s", path, e)
        return None


def save_state(path, state):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, path)


# =========================================================================== v4.2.7 静音 / 确认（webui 写，blmon 读）
# <state 目录>/silence.json：[{id, target, check, until, ack, by, why, created}]
#   target = IP 或 @域名；check = all / dnsbl / ptr / svc / cert / mail
#   target = "*" = 维护窗口，所有对象；可选 from = 开始时间（v4.3）
#   ack = true：问题恢复后自动结束（再次出现会重新告警）；false：一直静音到 until
# 只影响即时告警，不影响检查、报告、历史。到期时问题还在 → 补发告警，不会被吞掉。
# 权威 DNS / 公共 DNS / 域名记录变更（防劫持）/ SNDS 不能静音。
SILENCE_CHECKS = ("all", "dnsbl", "ptr", "svc", "cert", "mail")
SILENCE_MAX_HOURS = 7 * 24


def silence_path(cfg):
    return os.path.join(os.path.dirname(os.path.abspath(cfg.state_file)), "silence.json")


def silence_load(cfg):
    try:
        with open(silence_path(cfg), encoding="utf-8") as f:
            d = json.load(f)
        return [x for x in d if isinstance(x, dict) and x.get("target") and x.get("check") in SILENCE_CHECKS
                and isinstance(x.get("until"), (int, float))]
    except FileNotFoundError:
        return []
    except Exception as e:  # noqa  读不到 = 不静音，宁可多发
        log.error("silence.json unreadable, no alert is silenced: %s", type(e).__name__)
        return []


def silence_update(cfg, fn):
    """加锁读-改-写：fn(列表) 返回新列表"""
    path = silence_path(cfg)
    fd = os.open(path + ".lock", os.O_RDONLY | os.O_CREAT, 0o644)     # 只读打开也能 flock：root 和 blmon 用户都能用
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        cur = silence_load(cfg)
        new = fn(list(cur))
        if new != cur:
            _write_atomic(path, json.dumps(new, ensure_ascii=False, indent=1))
        return new
    finally:
        os.close(fd)


def silence_active(items, now=None):
    now = now or time.time()
    return [x for x in items if x["until"] > now and x.get("from", 0) <= now]


def silence_match(items, target, check):
    """items 应已用 silence_active 过滤"""
    return next((x for x in items if x["target"] in (target, "*") and x["check"] in ("all", check)), None)


def problem_present(state, target, check):
    """state 里 target 现在有没有 check 类的问题"""
    g = {"dnsbl": lambda: bool(state.get("dnsbl", {}).get(target)),
         "ptr": lambda: state.get("ptr", {}).get(target, {}).get("status", "ok") != "ok",
         "svc": lambda: any(v.get("status") != "up" for v in state.get("svc", {}).get(target, {}).values()),
         "cert": lambda: any(v.get("status") != "ok" for v in state.get("cert", {}).get(target, {}).values()),
         "mail": lambda: any(v.get("status") in MAIL_BAD for v in state.get("mail", {}).get(target, {}).values())}
    return any(f() for k, f in g.items() if check in ("all", k))


def _muted_still(state, kind, e):
    """静音期间压下的那条问题现在还在不在"""
    if kind == "listed":
        return e[1] in state.get("dnsbl", {}).get(e[0], {})
    if kind == "ptr":
        return state.get("ptr", {}).get(e[0], {}).get("status", "ok") != "ok"
    if kind == "svc":
        return state.get("svc", {}).get(e[0], {}).get(e[1], {}).get("status", "up") != "up"
    if kind == "cert":
        return state.get("cert", {}).get(e[0], {}).get(str(e[1]), {}).get("status", "ok") != "ok"
    return state.get("mail", {}).get(e[0], {}).get(e[1], {}).get("status") in MAIL_BAD


def apply_silence(cfg, state, ev, now=None):
    """去掉被静音的即时告警。压下的问题记在 state["muted"]：
       静音期间恢复 → 恢复通知也不发（没人收到过告警）；静音结束时还在 → 这一轮补发"""
    items = silence_active(silence_load(cfg), now)
    muted = state.setdefault("muted", {})
    out = {k: list(v) for k, v in ev.items()}
    group = {"listed": "dnsbl", "ptr": "ptr", "svc": "svc", "cert": "cert", "mail": "mail"}
    dns = lambda kind, e: kind == "svc" and e[1] == "dns"           # noqa: E731   DNS 的警报不能静音

    def key(kind, e):
        return "|".join([kind, str(e[0])] + ([] if kind == "ptr" else [str(e[1])]))

    def recovered(kind, e):
        return {"ptr": lambda: e[2]["status"] == "ok", "svc": lambda: e[3] == "up", "cert": lambda: e[3]["status"] == "ok",
                "mail": lambda: e[3]["status"] not in MAIL_BAD, "listed": lambda: False}[kind]()

    out["delisted"] = [e for e in out["delisted"] if not muted.pop(key("listed", e), None)]
    out["remind"] = [e for e in out["remind"] if not silence_match(items, e[0], "dnsbl")]
    for kind, chk in group.items():
        keep = []
        for e in out[kind]:
            if kind == "mail" and e[3].get("changed"):      # 域名记录变更：永远告警
                keep.append(e)
            elif recovered(kind, e):
                if not muted.pop(key(kind, e), None):
                    keep.append(e)
            elif silence_match(items, e[0], chk) and not dns(kind, e):
                muted[key(kind, e)] = {"k": kind, "e": list(e)}
            else:
                muted.pop(key(kind, e), None)
                keep.append(e)
        out[kind] = keep
    for k, m in list(muted.items()):
        if not _muted_still(state, m["k"], m["e"]):
            del muted[k]
        elif not silence_match(items, m["e"][0], group[m["k"]]) or dns(m["k"], m["e"]):
            out[m["k"]].append(tuple(m["e"]))
            del muted[k]
            log.info("Silence ended, problem still present, alerting now: %s", k)
    return out


def silence_gc(cfg, state):
    """删掉已到期的，以及问题已恢复的 ack"""
    if not os.path.exists(silence_path(cfg)):
        return
    try:
        now = time.time()      # 还没开始的维护窗口（from 在将来）要留着
        silence_update(cfg, lambda xs: [x for x in xs if x["until"] > now
                                        if not x.get("ack") or problem_present(state, x["target"], x["check"])])
    except OSError as e:
        log.warning("Cleaning silence.json failed: %s", type(e).__name__)


# =========================================================================== v4.2.7 自监控（dead-man's switch）
def _side_path(cfg, name):
    return os.path.join(os.path.dirname(os.path.abspath(cfg.state_file)), name)


def write_note(path, text):
    """很小的记号文件。磁盘满的时候开不了新文件，就在旧的那个里面原地改：不需要新的空位"""
    try:
        _write_atomic(path, text)
    except OSError:
        with open(path, "r+", encoding="utf-8") as f:
            f.write(text)
            f.truncate()


def mark_success(cfg, ts):
    """每次成功运行后写一行 epoch 到 <state 目录>/last_success，给 --watchdog / Zabbix agent / webui 读"""
    try:
        write_note(_side_path(cfg, "last_success"), f"{int(ts)}\n")
    except OSError as e:
        log.error("Writing last_success failed: %s", type(e).__name__)


class _OnlyHttps(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("redirected to an address without https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_https(req, timeout):
    """从公开网站下载资料：证书要对，中途不能被转去没有加密的地址"""
    if not req.full_url.lower().startswith("https://"):
        raise ValueError("only https addresses are used")
    return urllib.request.build_opener(_OnlyHttps).open(req, timeout=timeout)


def last_success(cfg):
    try:
        with open(_side_path(cfg, "last_success"), encoding="ascii") as f:
            return float(f.read(32).strip())
    except (OSError, ValueError):
        return (load_state(cfg.state_file) or {}).get("last_run") or 0


def daemon_status(cfg, max_age=60):
    """blmond 每几秒写一次 daemon.json。正在运行返回内容，否则 None"""
    try:
        with open(_side_path(cfg, "daemon.json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if time.time() - d.get("t", 0) <= max_age else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def request_run(cfg, kind, target="", by="cli"):
    """给 blmond 留一张“现在就查”的条子（kind = all / ip / report）"""
    d = _side_path(cfg, "requests")
    os.makedirs(d, mode=0o770, exist_ok=True)
    name = f"{time.time():.6f}-{os.getpid()}"
    with open(os.path.join(d, name + ".tmp"), "w", encoding="utf-8") as f:
        json.dump({"kind": kind, "target": target, "by": by}, f)
    if os.geteuid() == 0:                  # root 手动跑时，让 daemon 的用户也能删掉它
        st = os.stat(os.path.dirname(d))
        for p in (d, os.path.join(d, name + ".tmp")):
            os.chown(p, st.st_uid, st.st_gid)
    os.replace(os.path.join(d, name + ".tmp"), os.path.join(d, name + ".json"))


def cmd_run_now(cfg, what):
    if not daemon_status(cfg):
        print("NOT-RUNNING blmon-daemon is not running; use: systemctl start blmon.service")
        return 1
    if what != "all":
        cfg.load_targets()
        if what not in cfg.by_ip:
            print("UNKNOWN-TARGET this IP is not monitored")
            return 1
    request_run(cfg, "all" if what == "all" else "ip", "" if what == "all" else what)
    print("REQUESTED")
    return 0


def cmd_test_heartbeat(cfg):
    if not cfg.hb_ping_url:
        print("HEARTBEAT-OFF [heartbeat] ping_url is empty")
        return 1
    try:
        req = urllib.request.Request(cfg.hb_ping_url, headers={"User-Agent": "blmon"})
        with urllib.request.urlopen(req, timeout=cfg.hb_ping_timeout) as r:
            r.read(256)
            print(f"HEARTBEAT-OK http={r.status}")
        return 0
    except Exception as e:  # noqa
        print(f"HEARTBEAT-ERROR reason={type(e).__name__}" + (f" http={e.code}" if hasattr(e, "code") else ""))
        return 1


def cmd_maintenance(cfg, arg):
    """维护窗口 = 一条 target "*" 的静音。权威 DNS / 公共 DNS / SNDS 照样告警"""
    if arg:
        try:
            h = float(arg[0])
        except ValueError:
            h = 0
        if not 0 < h <= 24 or not arg[1].strip():
            print("MAINTENANCE-ERROR hours must be between 0 and 24, and a reason is required")
            return 2
        now = time.time()
        silence_update(cfg, lambda xs: xs + [{"id": os.urandom(6).hex(), "target": "*", "check": "all", "until": round(now + h * 3600),
                                              "ack": False, "by": "cli", "why": arg[1].strip()[:120], "created": round(now)}])
        print(f"MAINTENANCE-ON until {now_str(now + h * 3600)}")
    else:
        silence_update(cfg, lambda xs: [x for x in xs if x["target"] != "*"])
        print("MAINTENANCE-OFF")
    p = silence_path(cfg)
    if os.geteuid() == 0 and os.path.exists(p):      # root 手动跑：文件属主跟着状态目录，daemon / webui 才能继续改
        st = os.stat(os.path.dirname(p))
        os.chown(p, st.st_uid, st.st_gid)
    return 0


def cmd_note_fallback(cfg):
    """blmon-daemon 反复崩溃，systemd 已切回每小时 timer：告诉值班的人"""
    try:
        os.remove(_side_path(cfg, "daemon.json"))
    except OSError:
        pass
    text = finish(["⚠ Continuous monitoring (blmon-daemon) failed repeatedly and was stopped.",
                   "The hourly timer has taken over, so monitoring continues at one run per hour. "
                   "Check on the server: journalctl -u blmon-daemon -n 80"])
    sj = tag_subject(cfg, "[NOC Monitoring self-check] Continuous monitoring failed, hourly mode is active")
    return 0 if send_all(cfg, sj, text, html_body=render_alert_html(sj, text), priority=True) else 1


def cmd_watchdog(cfg):
    """独立于主程序的 timer 调用：太久没有成功运行 → 告警（6 小时最多一封）+ heartbeat /fail。
    整台 VM 宕机时它也跑不了，那种情况只有外部 [heartbeat] ping_url 能发现"""
    wf, now = _side_path(cfg, "watchdog.json"), time.time()
    try:
        with open(wf, encoding="utf-8") as f:
            w = json.load(f)
    except (OSError, ValueError):
        w = {}
    last = last_success(cfg)
    if os.path.exists(_side_path(cfg, "daemon.json")):      # v4.3 常驻模式每分钟更新一次 last_success，20 分钟没动就是出事了
        cfg.stale_minutes = min(cfg.stale_minutes, 20)
    ref = last or w.get("first_seen") or now
    age, stale = (now - ref) / 60, now - ref > cfg.stale_minutes * 60
    write = not (DRY_RUN or TEST_TO)
    word = "WATCHDOG-STALE" if stale else ("WATCHDOG-OK" if last else "WATCHDOG-NODATA")
    print(f"{word} last_success={f'{age:.0f}m' if last else 'never'} limit={cfg.stale_minutes:g}m")
    if TEST_TO or (stale and write):
        # 主程序自己已经发过“运行失败”的告警时不重复发
        sf = ((load_state(cfg.state_file) or {}).get("self_fail") or {}).get("alerted", 0)
        if TEST_TO or now - max(sf, w.get("alerted", 0)) >= 6 * 3600:
            text = finish([f"❌ Monitoring has not completed a run for {age / 60:.1f} h "
                           f"(last success: {now_str(last) if last else 'never'}).",
                           "Blacklist and service problems are NOT being detected. "
                           "Check on the server: systemctl status blmon-daemon blmon.timer; journalctl -u blmon-daemon -u blmon -n 50"])
            sj = tag_subject(cfg, "[NOC Monitoring self-check] Monitoring stopped: no successful run")
            sent = send_all(cfg, sj, text, html_body=render_alert_html(sj, text), priority=True)
            if sent and write:
                w["alerted"] = now
            if TEST_TO:
                print("TEST-SENT" if sent else "TEST-FAILED")
                return 0 if sent else 1
        hb_ping(cfg, False)
    if write:
        w.setdefault("first_seen", now)
        if not stale:
            w.pop("alerted", None)
        try:
            write_note(wf, json.dumps(w))
        except OSError as e:
            log.error("Writing watchdog.json failed: %s", type(e).__name__)
    if not TEST_TO:
        try:
            import blwatch
            bad = [i["what"] for i in blwatch.run(cfg, write) if not i["ok"]]
            print("WATCHER-OK" if not bad else "WATCHER-FOUND " + ", ".join(bad))
        except Exception as e:  # noqa  看管家的这一步出错，不影响上面的
            log.exception("The second check failed: %s", type(e).__name__)
    return 1 if stale else 0


# =========================================================================== 清单管理
# CLI (--add/--remove) 和 Web 管理界面 (webui.py) 共用下面这几个函数：
#   * 修改前对 targets.conf.lock 加排他锁，两边同时改也不会互相覆盖
#   * 先写临时文件再 os.replace 原子替换，cron 任何时候读到的都是完整文件
@contextlib.contextmanager
def targets_lock(path):
    with open(path + ".lock", "a") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


def _write_atomic(path, text):
    d = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(d, ".%s.%d.tmp" % (os.path.basename(path), os.getpid()))
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        try:  # 保留原文件的权限和属主
            st = os.stat(path)
            os.chmod(tmp, st.st_mode & 0o7777)
            if os.geteuid() == 0:
                os.chown(tmp, st.st_uid, st.st_gid)
        except FileNotFoundError:
            pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _lines_without(lines, keys):
    return [ln for ln in lines if _first_field(ln) not in keys]


def _read_lines(path):
    with open(path, encoding="utf-8") as f:
        return f.read().splitlines()


def target_key(spec):
    net = ipaddress.ip_network(spec, strict=False)
    return net, (str(net.network_address) if net.num_addresses == 1 else str(net))


def format_target_line(key, name, ptr, checks, single=True):
    def q(s):
        return shlex.quote(s) if s else "-"
    return f"{key:<18} {q(name):<34} {q(ptr if single else ''):<46} {checks}"


def targets_add(path, spec, line):
    """把 spec 的旧行（含排除行）去掉，追加 line。返回 True = 原来就有（已更新）"""
    _, key = target_key(spec)
    with targets_lock(path):
        lines = _read_lines(path)
        out = _lines_without(lines, {key, spec, "!" + key})
        _write_atomic(path, "\n".join(out + [line]) + "\n")
    return len(lines) != len(out)


def targets_remove(path, spec):
    """返回 (结果, key)；结果 = removed / excluded（属于某个网段，已加排除行）/ absent"""
    net, key = target_key(spec)
    with targets_lock(path):
        lines = _read_lines(path)
        out = _lines_without(lines, {key, spec})
        tmp = path + ".check"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        try:
            still = [t for t in parse_targets(tmp) if ipaddress.ip_address(t.ip) in net]
        finally:
            os.unlink(tmp)
        if still:
            out.append(f"!{key}")
        if still or len(out) != len(lines):
            _write_atomic(path, "\n".join(out) + "\n")
    if still:
        return "excluded", key
    return ("removed" if len(out) != len(lines) else "absent"), key


def cmd_add(cfg, res, spec, name, ptr, checks):
    net, key = target_key(spec)
    single = net.num_addresses == 1
    if single:
        cur = ptr_lookup(res, key)
        print(f"Current PTR: {cur['ptr'] or 'none'} ({PTR_TXT.get(cur['status'], cur['status'])})")
        name = name or cur["ptr"]
        ptr = ptr or (cur["ptr"] if cur["status"] == "ok" else "auto")
    checks = checks or ("dnsbl,ptr" if single else "dnsbl")
    line = format_target_line(key, name, ptr, checks, single)
    replaced = targets_add(cfg.targets_file, spec, line)
    print(("Updated: " if replaced else "Added: ") + line)


def cmd_remove(cfg, spec):
    r, key = targets_remove(cfg.targets_file, spec)
    if r == "excluded":
        print(f"{key} is inside a listed range, added exclusion line !{key}")
    elif r == "removed":
        print(f"Removed {key}")
    else:
        print(f"{key} is not in the target list")


def cmd_list(cfg, state):
    state = state or {}
    sbl, spt, ssv = state.get("dnsbl", {}), state.get("ptr", {}), state.get("svc", {})
    sct = state.get("cert", {})
    shown = 0
    for t in cfg.targets:
        if not (t.name or t.ip in sbl or t.ip in ssv or t.ip in sct):
            continue
        shown += 1
        bl = ",".join(sorted(sbl.get(t.ip, {}))) or "clean"
        p = spt.get(t.ip, {})
        pt = (p.get("ptr") or "") + ("" if p.get("status") in (None, "ok") else f" [{PTR_TXT[p['status']]}]")
        sv = " ".join(f"{c}:{v['status']}" for c, v in ssv.get(t.ip, {}).items())
        for p, v in sorted(sct.get(t.ip, {}).items(), key=lambda x: int(x[0])):
            d = f"={int((v['not_after'] - time.time()) // 86400)}d" if v.get("not_after") else ""
            sv += f" cert{p}:{v['status']}{d}"
        for k, v in sorted(state.get("mail", {}).get(t.ip, {}).items()):
            if v["status"] != "closed":
                sv += f" {k.replace(':', '')}:{v['status']}"
        print(f"{t.ip:<16} {t.name[:30]:<30} {','.join(t.checks):<18} blacklist:{bl:<10} PTR:{pt:<44} {sv}")
    for scope in sorted(s for s in state.get("mail", {}) if s.startswith("@")):
        items = " ".join(f"{k}:{v['status']}" for k, v in sorted(state["mail"][scope].items()))
        print(f"{'domain ' + scope[1:]:<47} {items}")
    last = now_str(state["last_run"]) if state.get("last_run") else "never"
    print(f"\n{len(cfg.targets)} IPs in total ({shown} shown above: named or with problems), "
          f"{len(sbl)} blacklisted; last run {last}")


# =========================================================================== 入口
def setup_logging(cfg, verbose):
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    log.setLevel(logging.DEBUG if verbose else logging.INFO)
    h = logging.StreamHandler()
    h.setFormatter(fmt)
    log.addHandler(h)
    if cfg.log_file:
        os.makedirs(os.path.dirname(os.path.abspath(cfg.log_file)), exist_ok=True)
        fh = logging.FileHandler(cfg.log_file, encoding="utf-8")
        fh.setFormatter(fmt)
        log.addHandler(fh)


def cmd_selftest(cfg, res):
    print(f"Resolver: {res.nameservers} port {res.port}")
    for z in cfg.dnsbls:
        qz = cfg.query_zone(z)
        t1, t2 = dnsbl_lookup(res, "127.0.0.2", qz), dnsbl_lookup(res, "127.0.0.1", qz)
        if t2[0] == "listed" or (t2[0] == "error" and t2[1]):
            v = f"✗ dead/refusing  {t2[2] or t2[1]}"
        elif t1[0] == "listed":
            v = "✓ OK"
        elif "error" in (t1[0], t2[0]):
            v = f"✗ query error {t1[2] or t2[2]}"
        else:
            v = "? usable, but does not answer the 127.0.0.2 test address (normal for some lists)"
        print(f"{z:36s} {v}")


def cmd_check(cfg, res, ip):
    ip = str(ipaddress.ip_address(ip))
    t0 = cfg.by_ip.get(ip)
    t = Target(ip, t0.name if t0 else "", t0.expect_ptr if t0 else "",
               sorted(set(t0.checks if t0 else ()) | {"dnsbl", "ptr"}))
    good, bad = sane_zones(cfg, res)
    bl, ptrs, svc, certs, _, _ = run_checks(cfg, res, [t], good)
    mail = run_mail_checks(cfg, res, [t], ptrs, force=True, domains={})
    print(f"== {t.label()}  checks: {','.join(t.checks)} ==")
    for (_, z), (st, codes, txt) in sorted(bl.items(), key=lambda x: (x[1][0] != "listed", x[0][1])):
        if st == "listed":
            print(f"✗ LISTED  {z:34s} {explain_codes(z, codes)}  {txt}\n          {delist_url(z, ip)}")
        elif st == "error":
            print(f"? error   {z:34s} {txt}")
        else:
            print(f"  clean   {z}")
    for z, why in bad.items():
        print(f"  skipped {z:34s} {why}")
    p = ptrs.get(ip, {})
    print(f"PTR: {p.get('ptr') or 'none'}  [{PTR_TXT.get(p.get('status'), p.get('status'))}]"
          + (f" expected {p['expect']}" if p.get("expect") else ""))
    for (_, c), r in svc.items():
        print(f"{c.upper()}: {SVC_TXT.get(r['status'], r['status'])}  {r.get('detail', '')}")
    for (_, p), r in sorted(certs.items()):
        st = "port closed" if r["status"] == "closed" else CERT_TXT.get(r["status"], r["status"])
        sni = f" SNI={r['sni']}" if r.get("sni") else ""
        extra = cert_desc(r) if r.get("not_after") else r.get("detail", "")
        print(f"Cert {p}/{r['mode'].upper()}{sni}: {st}  {extra}" + (f"  {r['tls']}" if r.get("tls") else ""))
    hits = [z for (_, z), r in bl.items() if r[0] == "listed"]
    if bl:
        print(f"Blacklist summary: {rbl_aggregate(cfg, hits, bad)}")
    if "relay" in t.checks and not cfg.relay_enabled:
        print("Open relay: relay is ticked but [relay] enabled = no, not run")
    print_mail_results(cfg, mail)


def cmd_check_domain(cfg, res, domain):
    d = domain.strip().lower().rstrip(".")
    dc = cfg.domains.get(d) or {"checks": list(DOMAIN_CHECKS), "dkim": [], "spf_ips": [], "mx_expect": [],
                                "watch_hosts": [], "expiry_date": ""}
    print(f"== domain {d}  checks: {','.join(dc['checks'])}" + ("" if d in cfg.domains else " (not in blmon.ini, using defaults)") + " ==")
    print_mail_results(cfg, run_mail_checks(cfg, res, [], {}, force=True, domains={d: dc}))


def _run(cmd):
    import subprocess
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa
        return 127, type(e).__name__


def cmd_snds_check(cfg):
    """只读：现在拉一次 SNDS，打印一行（不写状态、不发邮件、不打印 key）"""
    if not cfg.snds_key:
        print("SNDS-NOT-CONFIGURED ([snds] key is empty or not a valid key/link)")
        return 1
    st = {}
    snds_update(cfg, st, force=True)
    sn = st.get("snds", {})
    if sn.get("key_state") == "expired":
        print("SNDS-KEY-INVALID (HTTP 400): copy the key again from the SNDS Automated Access page")
        return 1
    if sn.get("fails"):
        print(f"SNDS-ERROR {sn.get('error', '')}")
        return 1
    ips = sn.get("ips") or {}
    if not ips and not sn.get("blocked"):       # 两页都 404：可能是 key 过期，也可能还没有数据，分不出来，不能写 OK
        print("SNDS-NO-DATA: " + ("key accepted, but Microsoft has no rating for our IPs yet" if sn.get("key_ok") else "key expired, or no data yet (both pages empty)"))
        return 1
    print(f"SNDS-OK ips={len(ips)} " + " ".join(f"{c.lower()}={sum(1 for v in ips.values() if v['f'] == c)}" for c in SNDS_COLORS)
          + f" blocked={len(sn.get('blocked') or {})}")
    return 0


def cmd_status(cfg):
    """只读一行核对（不含 IP / 域名 / 密钥）：版本、运行用户、上次运行、全量/快检、看板、心跳、SNDS、签收。
    有问题时开头是 STATUS-WARN，并在 issues= 里列出关键字"""
    import pwd
    now = time.time()
    st = load_state(cfg.state_file) or {}
    issues = []
    user = pwd.getpwuid(os.geteuid()).pw_name
    sdir = os.path.dirname(os.path.abspath(cfg.state_file))
    if not os.access(sdir, os.W_OK):
        issues.append("state-not-writable")
    if user == "root":
        issues.append("running-as-root")

    def age(t):
        if not t:
            return "never"
        m = (now - t) / 60
        return f"{m:.0f}m" if m < 120 else f"{m / 60:.1f}h"
    lr, pr = st.get("last_run"), st.get("prev_run")
    gap = (lr - pr) if lr and pr else 3600
    mode = "continuous" if daemon_status(cfg) else ("5min" if gap < 900 else "hourly")
    if not lr or now - lr > max(3 * gap, 900):
        issues.append("no-recent-run")
    if st.get("self_fail"):
        issues.append("last-run-failed")
    dash = "off"
    if cfg.dashboard_path:
        p = dashboard_json_path(cfg)
        dash = "ok" if os.path.isfile(p) and now - os.path.getmtime(p) < max(3 * gap, 900) else "stale"
        if dash == "stale":
            issues.append("dashboard-stale")
    sn = "off"
    if cfg.snds_key:
        sn = st.get("snds") or {}
        sn = "expired" if sn.get("key_state") == "expired" else "ok" if sn.get("ips") and time.time() - (sn.get("got") or 0) < 3 * 86400 else "no-data"
        left = snds_key_left(st)
        if sn == "expired" or (left is not None and left <= SNDS_WARN_DAYS):
            issues.append("snds-key")
    print(f"{'STATUS-OK' if not issues else 'STATUS-WARN'} v={APP_VERSION} user={user} last_run={age(lr)} "
          f"last_full={age(st.get('last_full'))} cadence={mode} dashboard={dash} "
          f"heartbeat={'on' if cfg.hb_ping_url else 'off'} snds={sn} certs={'every %gh' % cfg.cert_interval}"
          + (f" issues={','.join(issues)}" if issues else ""))
    return 0 if not issues else 1


def cmd_check_resolver(cfg, res):
    """v4.2.7 只读一行：解析器有没有应答、Spamhaus 是否正常应答（127.0.0.2 是它的固定测试地址）"""
    t0 = time.time()
    root = resolver_health(cfg, res)["ok"]
    ms = int((time.time() - t0) * 1000)
    z = "zen.spamhaus.org"
    st, codes, _ = dnsbl_lookup(res, "127.0.0.2", cfg.query_zone(z))
    zen = "OK" if st == "listed" else ("REFUSED" if codes else ("TIMEOUT" if st == "error" else "NOT-LISTED"))
    ok = root and zen == "OK"
    print(f"{'RESOLVER-OK' if ok else 'RESOLVER-FAIL'} root={'OK' if root else 'FAIL'} ms={ms} spamhaus={zen}")
    return 0 if ok else 1


def cmd_check_mail(cfg):
    """v4.2.7 只读一行：连接 → STARTTLS → 登录 → 断开，不发任何邮件"""
    sec = dict(cfg.notifiers).get("email")
    if sec is None:
        print("MAIL-OFF [notify.email] is not enabled")
        return 1
    mode, auth = (sec.get("security", "") or "starttls").strip().lower(), bool(sec.get("username"))
    try:
        s = smtp_open(sec, stages=True)
        s.quit()
    except MailPathError as e:
        why = e.__cause__
        code = getattr(why, "smtp_code", None)
        print(f"MAIL-ERROR stage={e} reason={type(why).__name__}" + (f" code={code}" if code else ""))
        return 1
    except (smtplib.SMTPException, OSError):
        pass
    warn = " warn=password-sent-in-clear" if auth and mode == "none" else ""
    print(f"MAIL-OK port={sec.get('smtp_port', '587')} security={mode} auth={'yes' if auth else 'no'}{warn}")
    return 0


def cmd_check_config(cfg):
    """只读：配置能读 + 报告时段 + 下一份报告状态（只输出关键字/数字，不含 IP/域名）"""
    st = load_state(cfg.state_file) or {}
    h, due = report_slot(cfg, st)
    ld = st.get("last_daily")
    print(f"CONFIG-OK report_hours={','.join(map(str, cfg.report_hours)) or 'none'} "
          f"test_recipient={'set' if cfg.test_recipient else 'none'} last_daily={ld if isinstance(ld, str) and ld else 'none'} "
          f"slot_now={h if h is not None else '-'} due_now={'yes' if due else 'no'} "
          f"probe_timeout={cfg.probe_timeout:g}s authdns_zones={len(cfg.authdns_zones)} spf_lookup_warn={cfg.spf_lookup_warn} "
          f"banner={('OK(' + cfg.banner_src + ')') if BANNER else ('MISSING' if EMAIL_BANNER else 'off')}"
          + (f" banner_skipped={','.join(cfg.banner_skip)}" if BANNER and cfg.banner_skip and cfg.banner_src != "report.banner" and
             any(not x.endswith(":not-set") for x in cfg.banner_skip) else "")
          + (f" banner_tried={','.join(cfg.banner_skip)}" if not BANNER else ""))
    return 0


def cmd_check_authdns(cfg, verbose=False):
    """v4.2 只读：立即向所有权威 NS 问一次 SOA。默认只输出一行关键字（不含域名/IP，方便过公司 DLP）；-v 显示明细"""
    if not cfg.authdns_zones:
        print("AUTHDNS-OFF no [authdns.zones] configured")
        return 0
    t0 = time.time()
    r = authdns_run(cfg, None)
    n_ns = sum(len(v["serials"]) for v in r.values())
    bad = sum(v["level"] == "bad" for v in r.values())
    warn = sum(v["level"] == "warn" for v in r.values())
    word = "AUTHDNS-CRITICAL" if bad else ("AUTHDNS-WARNING" if warn else "AUTHDNS-OK")
    print(f"{word} zones={len(r)} ns_answered={n_ns} critical={bad} warning={warn} took={time.time() - t0:.1f}s")
    if verbose:
        for z, v in sorted(r.items()):
            print(f"  {z}: {v['level']}  {v['detail']}")
            for _, lv, text in v["issues"]:
                print(f"      - [{lv}] {text}")
    return 1 if bad else 0


def cmd_weekly(cfg, day, dry_run):
    if day:
        try:
            datetime.date.fromisoformat(day)
        except ValueError:
            sys.exit("--week must look like 2026-12-07")
    if not cfg.history_enabled:
        sys.exit("[history] enabled = no, there is no run history to report on")
    s = weekly_stats(cfg, day)
    subj = f"[NOC Monitoring] Weekly report {s['label']}"
    text, h = period_message(cfg, s, load_state(cfg.state_file))
    print(text)
    if dry_run:
        path = "/tmp/blmon-weekly-preview.html"
        with open(path, "w", encoding="utf-8") as f:
            f.write(html_preview(h))
        print(f"\nHTML preview: {path}")
        return
    if not s["runs"]:
        sys.exit(f"No run history for {s['label']} in {cfg.history_dir}, nothing sent")
    sys.exit(0 if send_all(cfg, subj, text, report=True, html_body=h) else 1)


def cmd_monthly(cfg, ym, dry_run):
    if ym and not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", ym):
        sys.exit("--month must look like 2026-11")
    if not cfg.history_enabled:
        sys.exit("[history] enabled = no, there is no run history to report on")
    s = monthly_stats(cfg, ym)
    subj = f"[NOC Monitoring] Monthly report {s['label']}"
    text, h = period_message(cfg, s, load_state(cfg.state_file))
    print(text)
    if dry_run:
        path = "/tmp/blmon-monthly-preview.html"
        with open(path, "w", encoding="utf-8") as f:
            f.write(html_preview(h))
        print(f"\nHTML preview: {path}")
        return
    if not s["runs"]:
        sys.exit(f"No run history for {s['label']} in {cfg.history_dir}, nothing sent")
    sys.exit(0 if send_all(cfg, subj, text, report=True, html_body=h) else 1)


def _ext(cfg):
    """v4.3 新增配置段（blext.ExtConfig）；写错了返回 None，报告照发"""
    try:
        import blext
        cp = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(";", "#"))
        cp.optionxform = str
        cp.read(cfg._ini_path, encoding="utf-8")
        return blext.ExtConfig(cp, cfg)
    except (Exception, SystemExit) as e:  # noqa
        log.error("v4.3 settings not usable: %s", e)
        return None


def period_message(cfg, stats, state):
    """周报 / 月报 → (纯文字, HTML)，按 [report] style 选新旧版"""
    if cfg.report_style == "brief":
        try:
            import blreport
            lines, page = blreport.period(cfg, stats, state or {}, _ext(cfg))
            return finish(lines), page
        except Exception:  # noqa
            log.exception("New report layout failed, using the classic one")
    return finish(fmt_monthly_text(cfg, stats)), render_monthly_html(cfg, stats)


def scheduled_reports(cfg, res, state, bad, rec, t0, first_run=False, on_demand=False, beat=""):
    """到点该发的巡检汇总 / 周报 / 月报（timer 模式和 blmond 共用）。会更新 state 里的“已发”标记。
    返回 (messages, {下标: HTML}, 报告的下标集合)。beat：blmond 用来替换心跳那一行的开头"""
    messages, html_for, now = [], {}, time.time()
    report_idx = -1
    # 报告时段：用本轮开始时间（不受检查耗时影响）；错过的时段（停机/运行失败）在 REPORT_CATCHUP 小时内补发
    rh, due_h = report_slot(cfg, state, t0)
    today = time.strftime("%Y-%m-%d", time.localtime(t0))
    hour = rh if rh is not None else time.localtime(t0).tm_hour
    slot = f"{today}@{hour}"
    daily_due = not first_run and due_h
    first_slot = bool(cfg.report_hours) and hour == cfg.report_hours[0]   # 周报/月报只在当天第一份报告里发
    if on_demand or daily_due:
        title = "📋 Status report (on demand)" if on_demand else "📋 Status report"
        SL = fmt_summary(cfg, state, bad, title)
        # 心跳：每日汇总本身就是“blmon 还活着”的信号；哪天没收到 = blmon 出问题了
        rh_ = resolver_health(cfg, res)     # v4.2 自检心跳：本轮耗时 + 本地解析器状态
        SL.insert(1, (beat or f"💓 Monitoring is running: Completed in {time.time() - t0:.1f}s") + f" · {rh_['text']}"
                     + ("" if beat else f" · {state['runs_since_daily']} runs since the last report")
                     + (f" · {n_sil} silenced" if (n_sil := len(silence_active(silence_load(cfg)))) else ""))
        unk = state.get("unknown") or {}
        if unk.get("n"):
            SL.append(f"ℹ Unknown this run: {unk['n']} lookup(s) got no answer; previous state kept")
        recs = (hist_load(cfg, now - 31 * 86400) + [rec]) if cfg.history_enabled and rec else []
        SL += fmt_trend_text(cfg, recs, now)
        if daily_due and not on_demand:     # [SUMMARY] Status Report – 12 Dec 2026 08:00 MYT – All systems operational
            subj = report_subject(cfg, report_modules(cfg, state, bad)[0], hour)
        else:                              # 手动 --report：[SUMMARY] Status Report (on demand) – 12 Dec 2026 – …
            subj = report_subject(cfg, report_modules(cfg, state, bad)[0]).replace(
                "Status Report", "Status Report (on demand)", 1)
        if daily_due and not on_demand and time.localtime(t0).tm_hour != hour:      # 补发（错过了准点那一轮）
            subj += f" (late, sent {time.strftime('%H:%M', time.localtime())})"
        body, page = finish(SL), None
        if cfg.report_style == "brief":
            try:
                import blreport
                x = _ext(cfg)
                tr = [(r_["date"] if isinstance(r_["date"], datetime.date) and not isinstance(r_["date"], datetime.datetime) else
                       r_["date"].date(), r_["bl"] if r_["runs"] else None) for r_ in reversed(hist_trend(cfg, recs, 14, now, with_today=True))] if recs else None
                alive = (SL[1].replace("💓 ", "") + ".") if SL[1:] else ""
                import blnoc
                c_, s_ = blnoc.slim(cfg, state)              # 寄给 NOC 的：不放在 NOC 画面上的服务器也不写
                short, lines, page = blreport.brief(c_, s_, bad, blnoc.slim_x(x, cfg.noc_out), "Status report" + (" (on demand)" if on_demand else ""), alive, tr, now)
                state["brief"] = s_["brief"]
                subj, body = subj.rsplit(" – ", 1)[0] + " – " + short + (subj[subj.index(" (late"):] if " (late" in subj else ""), finish(lines)
            except Exception:  # noqa  新版报告出错不能让当天的报告发不出去
                log.exception("New report layout failed, sending the classic one")
                page = None
        messages.append((subj, body))
        report_idx = len(messages) - 1
        html_for[report_idx] = page or render_report_html(cfg, state, bad, title[2:], heartbeat=SL[1],
                                                          trend_html=render_trend_html(cfg, recs, now))
        if daily_due:
            state["last_daily"] = slot
            state["runs_since_daily"] = 0
    # ---- 月报：每月 1 号早报那一轮，发上个月的月报（到 report_to）
    last_month = (datetime.date.today().replace(day=1) - datetime.timedelta(days=1)).strftime("%Y-%m")
    monthly_idx = -1
    if daily_due and first_slot and cfg.history_enabled and cfg.monthly_report and datetime.date.today().day == 1 \
            and state.get("last_monthly") != last_month:
        ms = monthly_stats(cfg, last_month, state=state)
        if ms["runs"]:
            tx, page = period_message(cfg, ms, state)
            messages.append((f"[NOC Monitoring] Monthly report {ms['label']}", tx))
            monthly_idx = len(messages) - 1
            html_for[monthly_idx] = page
        state["last_monthly"] = last_month
    # ---- 周报：每周 weekly_report_day 早报那一轮，发上一周（周一到周日）
    weekly_idx = -1
    if daily_due and first_slot and cfg.history_enabled and cfg.weekly_report \
            and datetime.date.today().weekday() == cfg.weekly_day:
        ws = weekly_stats(cfg, state=state)
        if state.get("last_weekly") != ws["key"]:
            if ws["runs"]:
                tx, page = period_message(cfg, ws, state)
                messages.append((f"[NOC Monitoring] Weekly report {ws['label']}", tx))
                weekly_idx = len(messages) - 1
                html_for[weekly_idx] = page
            state["last_weekly"] = ws["key"]
    return messages, html_for, {i for i in (report_idx, monthly_idx, weekly_idx) if i >= 0}


def main():
    ap = argparse.ArgumentParser(description="IP blacklist / PTR / SMTP / DNS monitor")
    ap.add_argument("-c", "--config", default="/etc/blmon/blmon.ini")
    ap.add_argument("--add", metavar="IP_OR_CIDR", help="add an IP or range to the target list")
    ap.add_argument("--name", default="", help="with --add: name (defaults to current PTR)")
    ap.add_argument("--ptr", default="", help="with --add: expected PTR; auto = only require forward/reverse match")
    ap.add_argument("--checks", default="", help="with --add: combination of dnsbl,ptr,smtp,dns,cert,handshake,tls,relay")
    ap.add_argument("--remove", metavar="IP_OR_CIDR", help="remove from the target list")
    ap.add_argument("--list", action="store_true", help="list targets and current status")
    ap.add_argument("--check", metavar="IP", help="run all checks on one IP now")
    ap.add_argument("--check-domain", metavar="DOMAIN", help="check a sending domain now (SPF/DKIM/DMARC/MX etc.)")
    ap.add_argument("--report", action="store_true", help="run and send a full summary report")
    ap.add_argument("--shift-report", action="store_true", help=argparse.SUPPRESS)   # v4.0 已移除（交班）
    ap.add_argument("--full", action="store_true", help="force a full run (all checks) even if not due yet")
    ap.add_argument("--dry-run", action="store_true",
                    help="print only (+ local HTML preview in /tmp); no SMTP connection, no alerts sent, no state written")
    ap.add_argument("--to", metavar="ADDR", help="TEST: send every e-mail of this run only to ADDR ([TEST] subject, "
                                               "no Telegram/Slack, no state written)")
    ap.add_argument("--test-mail", action="store_true", help="TEST: like --to, using [notify.email] test_recipient; "
                                                             "refuses to run if neither is set")
    ap.add_argument("--test-notify", action="store_true", help="send a test alert")
    ap.add_argument("--selftest", action="store_true", help="check that every blacklist is usable")
    ap.add_argument("--monthly-report", action="store_true",
                    help="send the monthly report now (default: last month; with --dry-run only preview)")
    ap.add_argument("--month", metavar="YYYY-MM", help="with --monthly-report: which month")
    ap.add_argument("--weekly-report", action="store_true",
                    help="send the weekly report now (default: last week Mon-Sun; with --dry-run only preview)")
    ap.add_argument("--week", metavar="YYYY-MM-DD", help="with --weekly-report: any day in that week")
    ap.add_argument("--snds-check", action="store_true", help="read-only: fetch Microsoft SNDS now and print a one-line summary")
    ap.add_argument("--check-config", action="store_true", help="read-only: validate the config file and show report slots")
    ap.add_argument("--status", action="store_true", help="read-only: one-line health/version summary (no IPs or domains)")
    ap.add_argument("--check-resolver", action="store_true", help="read-only: test the DNS resolver and Spamhaus, print one line")
    ap.add_argument("--check-mail", action="store_true", help="read-only: SMTP connect + TLS + login, sends nothing, print one line")
    ap.add_argument("--watchdog", action="store_true",
                    help="alert if no run has succeeded for [heartbeat] stale_minutes (called by its own timer)")
    ap.add_argument("--run-now", nargs="?", const="all", metavar="IP", help="blmon-daemon: check everything (or one IP) now")
    ap.add_argument("--test-heartbeat", action="store_true", help="send one ping to [heartbeat] ping_url and print one line")
    ap.add_argument("--maintenance", nargs=2, metavar=("HOURS", "REASON"),
                    help="mute instant alerts for all targets for HOURS (max 24; authoritative DNS alerts are never muted)")
    ap.add_argument("--maintenance-end", action="store_true", help="end every maintenance window now")
    ap.add_argument("--note-fallback", action="store_true", help=argparse.SUPPRESS)   # systemd OnFailure 调用
    ap.add_argument("--check-authdns", action="store_true",
                    help="read-only: query SOA on every authoritative NS now and print one line (-v for details)")
    ap.add_argument("--ack-check", action="store_true", help=argparse.SUPPRESS)      # v4.0 已移除（交班签收）
    ap.add_argument("--ack-poll", action="store_true", help=argparse.SUPPRESS)       # v4.0 已移除（交班签收）
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    global DRY_RUN, TEST_TO
    DRY_RUN = a.dry_run
    if a.ack_check or a.ack_poll or a.shift_report:
        print("REMOVED: shift handover / ACK was removed in v4.0 (use --report for an on-demand status report)")
        return

    alone = [x for x in sys.argv[1:] if x.startswith("-")]
    cfg = config_or_good(a.config, a.watchdog or a.note_fallback or set(alone) <= {"-c", "--config", "-v", "--verbose"})
    setup_logging(cfg, a.verbose)
    if a.to or a.test_mail:      # 测试发信：只发给测试收件人，绝不回退到 NOC 邮箱
        to = [x.strip() for x in (a.to or "").split(",") if x.strip()] or cfg.test_recipient
        if not to or any(not re.fullmatch(r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+", x) for x in to):
            sys.exit("TEST-MAIL-ERROR no valid test recipient: pass --to ADDR or set [notify.email] test_recipient "
                     "(nothing sent, state not written)")
        if "email" not in dict(cfg.notifiers):
            sys.exit("TEST-MAIL-ERROR [notify.email] is not enabled (nothing sent, state not written)")
        TEST_TO = to
        log.info("TEST mode: all e-mail of this run goes only to the test recipient; state will not be written")
    res = make_resolver(cfg)
    if a.watchdog:
        sys.exit(cmd_watchdog(cfg))
    if a.check_resolver:
        sys.exit(cmd_check_resolver(cfg, res))
    if a.check_mail:
        sys.exit(cmd_check_mail(cfg))

    if a.run_now:
        sys.exit(cmd_run_now(cfg, a.run_now))
    if a.test_heartbeat:
        sys.exit(cmd_test_heartbeat(cfg))
    if a.maintenance or a.maintenance_end:
        sys.exit(cmd_maintenance(cfg, a.maintenance))
    if a.note_fallback:
        sys.exit(cmd_note_fallback(cfg))

    if a.add:
        return cmd_add(cfg, res, a.add, a.name, a.ptr, a.checks)
    if a.remove:
        return cmd_remove(cfg, a.remove)
    cfg.load_targets()
    if a.list:
        return cmd_list(cfg, load_state(cfg.state_file))
    if a.test_notify:
        subj, text = "[NOC Monitoring] Test message", finish(["This is a test alert. If you received it, notifications are configured correctly."])
        sys.exit(0 if send_all(cfg, subj, text, html_body=render_alert_html(subj, text)) else 1)
    if a.selftest:
        return cmd_selftest(cfg, res)
    if a.check:
        return cmd_check(cfg, res, a.check)
    if a.check_domain:
        return cmd_check_domain(cfg, res, a.check_domain)
    if a.monthly_report:
        return cmd_monthly(cfg, a.month, a.dry_run)
    if a.check_config:
        return cmd_check_config(cfg)
    if a.status:
        sys.exit(cmd_status(cfg))
    if a.check_authdns:
        sys.exit(cmd_check_authdns(cfg, a.verbose))
    if a.snds_check:
        return cmd_snds_check(cfg)
    if a.weekly_report:
        return cmd_weekly(cfg, a.week, a.dry_run)

    # ---------------- 正常运行（cron）
    os.makedirs(os.path.dirname(os.path.abspath(cfg.state_file)), exist_ok=True)
    lockf = open(cfg.state_file + ".lock", "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        # v4.3 常驻服务 blmond 一直持有这把锁。--dry-run / --test-mail 不写任何状态，可以同时跑
        if not (a.dry_run or TEST_TO):
            if daemon_status(cfg):
                request_run(cfg, "report" if a.report else "all")
                print("REQUESTED the running blmon-daemon will do this now")
            else:
                log.warning("Previous run still in progress, skipping this run")
            return

    t0 = time.time()
    pre = load_state(cfg.state_file)
    # v3.1 分层频率：全量（DNSBL/PTR/证书/域名…）到期、要发报告、首次运行或手动时才跑全量；否则只跑快检
    full = (pre is None or a.full or a.report or full_run_due(cfg, pre, t0) or report_slot(cfg, pre, t0)[1])
    if full:
        if not resolver_alive(cfg, res):
            self_fail(cfg, "DNS resolver is not answering, blacklist checks cannot run (check unbound and [resolver]; blmon --check-resolver)")
        good, bad = sane_zones(cfg, res)
        for z, why in bad.items():
            log.warning("Skipping blacklist %s: %s", z, why)
        if not good:
            self_fail(cfg, "No blacklist is usable, check the resolver configuration (--selftest)")
    else:
        good, bad = [], {}

    paused = active_paused(cfg, pre)
    run_targets = targets_without_active(cfg.targets, paused)
    if not full:
        run_targets = fast_targets(cfg, run_targets)
    # v4.0 证书到期检查每 [cert] interval_hours（24）小时最多一次，不随每小时的 DNSBL 轮询触发
    cert_due = full and (time.time() - (pre or {}).get("cert_last", 0) >= cfg.cert_interval * 3600 - 600)
    if not cert_due:
        run_targets = [t if "cert" not in t.checks else Target(t.ip, t.name, t.expect_ptr, [c for c in t.checks if c != "cert"])
                       for t in run_targets]
    bl, ptrs, svc, certs, errors, total = run_checks(cfg, res, run_targets, good)
    if total and errors / total > 0.5:
        self_fail(cfg, f"More than half of blacklist queries failed ({errors}/{total}), probably a resolver problem; state not updated")

    old = load_state(cfg.state_file)
    first_run = old is None
    state = old or {}
    sweep = getattr(cfg, "sweep_info", None) if full else None
    mail = run_mail_checks(cfg, res, run_targets, ptrs, state, domains=None if full else {})
    bo_ev = [] if first_run else active_backoff(cfg, state, cfg.targets, paused, svc, certs, mail)
    if bo_ev:      # 暂停的那一轮：这台机器的“连不上”结果不写进状态，避免再叠一封 down 告警
        stop = {ip for k, ip, _ in bo_ev if k == "paused"}
        svc = {k: v for k, v in svc.items() if k[0] not in stop}
        certs = {k: v for k, v in certs.items() if k[0] not in stop}
        mail = {k: v for k, v in mail.items() if k[0] not in stop}
    ev = update_state(cfg, res, state, bl, ptrs, svc, certs, mail)
    # v4.2 权威 DNS（每轮都跑，包括 5 分钟快检；严格超时 + 并发，单个 NS 被打也最多等 timeout × tries）
    ev["authdns"] = update_authdns_state(cfg, state, authdns_run(cfg, state))
    for d, ost, st, det in run_extdns_checks(cfg, state):
        # v4.2.3：同轮 3 次都失败 = CRITICAL（不再等下一轮）；kind=pubdns 让告警/恢复标成 Public DNS 而不是 NS/SOA
        if st == "bad":
            ev["authdns"].append((d, {"level": ost}, {"level": "bad", "kind": "pubdns", "issues": [["pubdns", "bad", f"External resolver failure: {det}"]], "detail": det}))
        else:
            ev["authdns"].append((d, {"level": ost}, {"level": "ok", "kind": "pubdns", "issues": [], "detail": det}))
    if cert_due and any("cert" in t.checks for t in run_targets):
        state["cert_last"] = t0
    for k in ("ho_secret", "handover_log", "ack_seen", "last_shift"):     # v4.0：清掉交班签收的旧状态
        state.pop(k, None)
    log.info(("Full run: " if full else "Fast run: ") + "Checked %d IPs, %d blacklist queries (%d failed), %.0fs; %d IPs blacklisted; "
             "new %d delisted %d, PTR changes %d, service changes %d, cert changes %d, mail checks %d (changed %d), "
             "authoritative DNS changes %d",
             len(cfg.targets), total, errors, time.time() - t0, len(state.get("dnsbl", {})),
             len(ev["listed"]), len(ev["delisted"]), len(ev["ptr"]), len(ev["svc"]), len(ev["cert"]),
             len(mail), len(ev["mail"]), len(ev["authdns"]))

    rec = hist_record(cfg, state, ev, total, errors, good, bad, time.time() - t0) if full else None   # 历史只记全量
    if rec and sweep:
        rec.update(skipq=sweep["skipped"], dead=sweep["dead"], capped=int(sweep["capped"]))
    if not first_run:
        recent_recoveries(cfg, state, ev, bo_ev)
    messages = []
    for kind, ip, detail in bo_ev:
        messages.append(backoff_message(cfg, kind, ip, detail))
    for kind, ip, detail in snds_update(cfg, state):
        messages.append(snds_message(cfg, kind, ip, detail))
    rows_for = {}     # messages 下标 -> 4 列明细（即时告警）
    html_for = {}     # messages 下标 -> HTML 版正文（基线报告 / 早报）
    now = time.time()
    # ---- 自检：上次运行失败过 / 中间漏跑（cron 停了、服务器宕机）→ 告诉值班的人
    selfL = []
    if state.get("self_fail"):
        sf = state.pop("self_fail")
        selfL.append(f"✅ Monitoring is running normally again (failing since {now_str(sf.get('since'))}: {sf.get('why', '')})")
    if not first_run and state.get("last_run") and cfg.hb_gap_hours > 0 \
            and now - state["last_run"] > cfg.hb_gap_hours * 3600:
        selfL.append(f"⚠ Last successful run was {now_str(state['last_run'])}, {(now - state['last_run']) / 3600:.1f} h ago; "
                     "checks were missed in between (cron not running / server down / run failures); problems in that window may not have been alerted")
    if selfL:
        messages.append(("[NOC Monitoring self-check] Monitoring resumed after an interruption", finish(selfL)))
    if full:
        state["runs_since_daily"] = state.get("runs_since_daily", 0) + 1
        state["last_full"] = t0
    if first_run:
        if cfg.notify_first_run:
            messages.append(("[NOC Monitoring] Baseline report (first run)",
                             finish(fmt_summary(cfg, state, bad, "📋 Baseline report (first run)"))))
            html_for[len(messages) - 1] = render_report_html(cfg, state, bad, "Baseline report (first run)")
    else:
        # 参考级黑名单（info_only，如 SPFBL / UCEPROTECT L2/L3）的列入/解除/提醒不发即时告警：
        # 照样记进 state 和 history，在早报页脚、周报、月报里体现
        ev = dict(ev, **{k: [e for e in ev[k] if e[1] not in cfg.info_only] for k in ("listed", "delisted", "remind")})
        ev = apply_silence(cfg, state, ev)      # v4.2.7 网页上静音 / 确认过的问题不发即时告警（报告照常显示）
        # v4.2 问题和恢复分开发：[ALERT] 一封（只含问题），[RESOLVED] 一封（只含恢复，绿色 RESOLVED 标签）
        ev_bad, ev_ok = split_events(cfg, ev)
        L = fmt_events(cfg, ev_bad, bad, state)
        mail_bad = [e for e in ev_bad["mail"] if e[3]["status"] in MAIL_BAD]
        if L:
            subj = alert_subject(cfg, ev_bad, mail_bad)
            rows_for[len(messages)] = alert_rows(cfg, ev_bad, state, bad)
            messages.append((subj, finish(L)))
        L = fmt_events(cfg, ev_ok, bad, state)
        if L:
            rows_for[len(messages)] = alert_rows(cfg, ev_ok, state, bad)
            messages.append((resolved_subject(cfg, ev_ok) or "[NOC Monitoring RECOVERED] Back to normal", finish(L)))

    rmsgs, rhtml, reports = scheduled_reports(cfg, res, state, bad, rec, t0, first_run, a.report)
    base = len(messages)
    messages += rmsgs
    html_for.update({base + i: h for i, h in rhtml.items()})
    report_ids = {base + i for i in reports}
    messages = [(tag_subject(cfg, sj), tx) for sj, tx in messages]   # [ALERT] / [RESOLVED]
    for i, (subj, text) in enumerate(messages):   # 告警 / 自检邮件也带 HTML 版（同一风格），纯文本仍保留
        if i not in html_for:
            import blnoc
            if rows_for.get(i):
                subj, html_for[i], text = blnoc.mail(cfg, subj, rows_for[i])
                messages[i] = (subj, text)
            else:
                html_for[i] = render_alert_html(subj, text)

    if a.dry_run:
        for subj, text in messages:
            print(f"--- {subj}\n{text}\n")
        if not messages:
            print("No changes")
        for i, h in html_for.items():   # HTML 版预览，可以下载到电脑用浏览器打开看效果
            path = f"/tmp/blmon-report-preview-{i}.html"
            with open(path, "w", encoding="utf-8") as f:
                f.write(html_preview(h))
            print(f"HTML preview: {path}")
        return

    delivered = True
    for i, (subj, text) in enumerate(messages):
        log.info("Sending: %s\n%s", subj, text)
        delivered = send_all(cfg, subj, text, report=i in report_ids,
                             html_body=html_for.get(i), priority=is_alert_subject(subj)) and delivered

    if TEST_TO:     # 测试发信：不写状态 / 历史 / 大屏 / 心跳，真实告警下一轮照常发给 NOC
        print(f"TEST-SENT {len(messages)} message(s) {'OK' if delivered else 'FAILED'}; state not written")
        return

    if cfg.html_file:
        try:
            write_html(cfg, state, bad, cfg.html_file)
        except Exception as e:  # noqa
            log.error("Writing HTML status page failed: %s", e)
    if not delivered and not first_run:
        log.error("All notifiers failed, state not saved; alerts will be retried next run")
        hb_ping(cfg, False)
        sys.exit(3)
    state["prev_run"] = state.get("last_run")
    state["last_run"] = time.time()
    save_state(cfg.state_file, state)
    mark_success(cfg, state["last_run"])
    silence_gc(cfg, state)
    if rec:
        hist_append(cfg, rec)
    try:
        write_dashboard(cfg, state, bad)
    except Exception as e:  # noqa
        log.error("Writing dashboard failed: %s", type(e).__name__)
    hb_ping(cfg, True)


if __name__ == "__main__":
    main()
