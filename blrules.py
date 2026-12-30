#!/usr/bin/env python3
"""
blrules.py - 自己学习的死规则（v4.9.1）。

写死在程序里：设定页、blmon.ini、自动调整、网上读来的资料都改不到。
  1. 故障不会变成“正常”：变慢之后，用变慢以前的标准来比，要管理员确认才换新的标准。
     域名改到别的 name server 也一样，没人确认就一直列着。
  2. 不能为了少误报而漏报或晚报：等待有上限；自动调整只碰邮件服务器，永远不碰 DNS；漏掉和太晚都扣分。
  3. 网上的资料和旧的记录只供参考：只能变成给管理员看的建议，不会改任何设定、门槛或指令。
  4. 外面的文字不能让警报或漏洞变小、关掉或消失：来源改口或撤回，照样列着，直到管理员确认。
"""
WAIT_DNS = 600                   # 从第一次失败到发警报，最多等多久（秒）
WAIT_MAIL = 1800
FLAP_HOLD = 300                  # 来来回回之后又坏了、没再回来：最多再等这么久就发严重警报
HOLD = 3600                      # 等第二个来源确认，最多多久；过了照样发，写明还没确认
RUNS = 5                         # 连续失败几次，最多
SERIAL = 3600                    # 各台 zone 版本不同，最多容许多久
NEVER_MUTED = ("wire", "dnssec", "dnsdeep", "attack", "region", "mx")    # DNS 的检查：不能静音

ADMIN_ONLY = ("cve", "look", "left", "inside")                      # 只寄给管理员，不寄 NOC


def private(mine, test, noc):
    """只给管理员的信寄去哪里。NOC 收警报或报告的地址一律不算，宁可留着不寄。→ (地址, 为什么没有)"""
    noc = {a.strip().lower() for a in noc}
    for L in (mine, test):
        ok = [a for a in L if a.strip().lower() not in noc]
        if ok:
            return ok, ""
        if L:
            return [], "that address also gets the NOC mail"
    return [], "no address is set"


def limits(cfg, opt):
    """把超过上限的设定压回来。→ 哪几样被压了（写进 log，也给设定页看）"""
    out = []

    def cap(o, k, top, what):
        v = getattr(o, k)
        if v > top:
            setattr(o, k, type(v)(top))
            out.append(what)
    cap(opt, "fail_count", RUNS, f"failed checks before an alert: {RUNS} at most")
    cfg.svc_fail_runs = min(cfg.svc_fail_runs, opt.fail_count)
    cap(opt, "hold", HOLD, f"wait for a second source: {HOLD // 60} min at most")
    cap(cfg, "authdns_fail_runs", RUNS, f"failed DNS checks before an alert: {RUNS} at most")
    cap(opt, "authdns", WAIT_DNS / max(cfg.authdns_fail_runs, 1), f"name server alerts: {WAIT_DNS // 60} min after the first failure at most")
    for k, w in (("dns", "DNS port"), ("extdns", "public DNS")):
        cap(opt, k, WAIT_DNS / opt.fail_count, f"{w} alerts: {WAIT_DNS // 60} min after the first failure at most")
    cap(opt, "smtp", WAIT_MAIL / opt.fail_count, f"mail server alerts: {WAIT_MAIL // 60} min after the first failure at most")
    cap(cfg, "authdns_mismatch_runs", max(1, int(SERIAL / opt.authdns)), f"different zone versions: reported after {SERIAL // 60} min at most")
    return out


def tuned(d, every, base):
    """自动调整的结果在用之前再过一次：只有邮件服务器，次数和总时间都不能超过上限"""
    top = max(1, int(WAIT_MAIL // max(every, 1)))
    return {k: max(1, min(int(n), top, 4)) for k, n in (d or {}).items() if str(k).startswith("smtp:") and 2 <= base <= 4}
