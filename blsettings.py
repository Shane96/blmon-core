#!/usr/bin/env python3
"""
blsettings.py - Web UI 的 Settings：黑名单、告警、报告、检查门槛、服务器清单、监控目标（v4.3）。
页面框架（检查、确认、记录、还原）在 webui.IniSettings，这里只有字段、说明、整份检查和“过去 30 天会怎样”的预览。

不放上页面的东西：密码 / token / webhook 地址（框架的 DENY 会直接报错），以及“关掉权威 DNS 告警”。
保存后 blmon-daemon 几秒内自动重新加载；配置有错时它继续用旧的。
"""
import contextlib
import math
import os
import re
import shlex
import shutil
import tempfile
import threading
import time

import blcve
import blknow
import blmon
import blpages
import blreport
import blrules
import bltrial
import blsec

ui = None           # webui 模块，由 webui 填
_LOCK = threading.Lock()
OFF = "dnsbl_off"   # 关掉的黑名单搬到这一段（保留名称，随时可以再打开）
HOST = r"([A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}"
DAYS = (("mon", "Monday"), ("tue", "Tuesday"), ("wed", "Wednesday"), ("thu", "Thursday"), ("fri", "Friday"), ("sat", "Saturday"), ("sun", "Sunday"))


@contextlib.contextmanager
def loaded(cfg, text=None, targets=None):
    """用这份 ini / targets 内容建一个临时配置来检查，不碰正式文件。读配置会改 blmon 的几个全局变量，用完还原"""
    import blmond
    core = cfg.core
    d = tempfile.mkdtemp(prefix="check-", dir=os.path.dirname(os.path.abspath(core.state_file)))
    keep = (blmon.TZ_LABEL, blmon.BRANDS, blmon.EMAIL_BANNER, dict(blmon.TARGET_LINE))
    with _LOCK:
        try:
            if text is None:
                with open(cfg.path, encoding="utf-8") as f:
                    text = f.read()
            t = os.path.join(d, "targets.conf")
            if targets is None:
                shutil.copyfile(core.targets_file, t)
            else:
                with open(t, "w", encoding="utf-8") as f:
                    f.write(targets)
            text = re.sub(r"(?m)^(targets_file\s*[=:]).*$", lambda m: m.group(1) + " " + t, text) if re.search(r"(?m)^targets_file\s*[=:]", text) else text
            p = os.path.join(d, "blmon.ini")
            fd = os.open(p, os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            yield blmond.load_config(p)
        finally:
            blmon.TZ_LABEL, blmon.BRANDS, blmon.EMAIL_BANNER = keep[:3]
            blmon.TARGET_LINE.clear()
            blmon.TARGET_LINE.update(keep[3])
            shutil.rmtree(d, ignore_errors=True)


def checker(cfg, extra=None):
    def check(text):
        try:
            with loaded(cfg, text) as (c, opt):
                if not any(z not in c.info_only for z in c.dnsbls):
                    return "At least one blacklist must raise alerts"
                return extra(c, opt) if extra else None
        except ValueError as e:
            return str(e)[:300]
    return check


def pair(cfg, old, new, fn):
    """旧、新两份配置各算一次 fn(cfg, opt)"""
    out = []
    for t in (old, new):
        with loaded(cfg, t) as (c, o):
            out.append(fn(c, o))
    return out


def lines(L, brief=""):
    L = [x for x in L if x]
    if not L:
        return '<p class="muted" style="margin:0">No visible effect on the last 30 days.</p>'
    return f'<ul style="margin:0;padding-left:18px" data-brief="{ui.esc(brief or L[0])}">' + "".join(f"<li>{ui.esc(x)}</li>" for x in L) + "</ul>"


def mins(s):
    s = round(s)
    return f"{s} seconds" if s < 90 else (f"{s / 60:.3g} minutes" if s < 5400 else f"{s / 3600:.3g} hours")


def read_raw(text):
    """{段: {键: 值}}，和框架用同一个解析"""
    return ui.IniSettings("", "", [], None).raw(text)


def tolerant(fields):
    """现在的值超出建议范围（以前手动写的）时放宽到包含它，否则这一页什么都存不了"""
    def fn(text):
        L = fields(text) if callable(fields) else fields
        raw = read_raw(text)
        for f in L:
            if f.kind in ("int", "float"):
                try:
                    v = float(ui.IniSettings._get(raw, f.sec, f.key) or f.default or f.opt["lo"])
                except ValueError:
                    continue
                f.opt = dict(f.opt, lo=min(f.opt["lo"], int(v) if v == int(v) else v), hi=max(f.opt["hi"], int(v) if v == int(v) else v))
        return L
    return fn


def make(cfg, fields, check, preview, note, maps=(), cls=None):
    fields = tolerant(fields)
    d = os.path.dirname(os.path.abspath(cfg.core.state_file))
    return (cls or ui.IniSettings)(cfg.path, d, fields, check, preview=preview, live=True, maps=maps, note=note)


AUTO = "Changes apply within seconds. "


# =========================================================================== 黑名单
def zone_modes(raw):
    """{zone: [键的原写法, 名称, 模式]}"""
    low = lambda s: {k.lower(): k for k in raw.get(s, {})}          # noqa: E731
    info, major = low("info_only"), low("major") if "major" in raw else {z: z for z in blmon.DEFAULT_MAJOR}
    out = {}
    for sec in ("dnsbl", OFF):
        for k, v in raw.get(sec, {}).items():
            z = k.lower()
            if z not in out:
                out[z] = [k, v or k, "off" if sec == OFF else ("info" if z in info else ("major" if z in major else "alert"))]
    return out


MODES = (("major", "Alert, major list"), ("alert", "Alert"), ("info", "Reference only"), ("off", "Off"))


def make_lists(cfg):
    F = ui.Field
    quality = {}
    for h, z, n, e in blreport.query(cfg.core, "SELECT hour,zone,n,err FROM zstat WHERE hour>?", (time.time() - 7 * 86400,)):
        q = quality.setdefault(z, [0, 0])
        q[0] += n
        q[1] += e

    class Lists(ui.IniSettings):
        """每个黑名单一个选项；存的时候翻译成 [dnsbl] / [dnsbl_off] / [info_only] / [major] 的改动"""

        def current(self, text):
            out = super().current(text)
            for z, (_, _, m) in zone_modes(self.raw(text)).items():
                out[f"lists|{z}"] = m
            return out

        def submitted(self, text, form):
            vals, errs, ch = super().submitted(text, form)
            raw = self.raw(text)
            zs, out = zone_modes(raw), [c for c in ch if c["sec"] not in ("lists", "add")]

            def put(sec, key, old, new, what):
                out.append({"sec": sec, "key": key, "label": what, "old": old, "new": new, "map": 1, "bare": 1})
            majors = {k.lower(): k for k in raw["major"]} if "major" in raw else None
            infos = {k.lower(): k for k in raw.get("info_only", {})}
            moved = [c for c in ch if c["sec"] == "lists"]
            if majors is None and any("major" in (zs[c["key"]][2], c["new"]) for c in moved):
                majors = {}                       # 第一次改：把内置的重点清单写进 ini，再在上面改
                chg = {c["key"]: c["new"] for c in moved}
                for z in blmon.DEFAULT_MAJOR:
                    if z in zs and z not in chg:
                        put("major", z, None, "yes", f"{zs[z][1]}, major list")
            for c in moved:
                z, new = c["key"], c["new"]
                key, name, old = zs[z]
                if (old == "off") != (new == "off"):
                    a, b = (OFF, "dnsbl") if old == "off" else ("dnsbl", OFF)
                    put(a, key, raw[a][key] or "", None, f"{name}, {'switched off' if a == OFF else 'checked'}")
                    put(b, key, None, name, f"{name}, {'switched off' if b == OFF else 'checked'}")
                for sec, have, want, what in (("info_only", infos, new == "info", "reference only"), ("major", majors or {}, new == "major", "major list")):
                    if want and z not in have:
                        put(sec, key, None, "yes", f"{name}, {what}")
                    elif not want and z in have:
                        put(sec, have[z], raw.get(sec, {}).get(have[z]) or "", None, f"{name}, {what}")
            add = (form.get("add|zone") or "").strip().lower().rstrip(".")
            vals["add|zone"], vals["add|title"] = form.get("add|zone", ""), form.get("add|title", "")
            if add and "add|zone" not in errs and "add|title" not in errs:
                if add in zs:
                    errs["add|zone"] = "This list is already in the table"
                else:
                    put("dnsbl", add, None, (form.get("add|title") or "").strip() or add, f"New list {add}")
            return vals, errs, out

    def fields(text):
        L = [F("daemon", "dnsbl_minutes", "Check every address within", "int", 60, lo=15, hi=1440, unit="minutes", card="Speed",
               help="The checks are spread evenly over this time. Shorter means more DNS lookups; free lists may block heavy users. Default 60."),
             F("daemon", "dnsbl_key_minutes", "Named servers within", "int", 15, lo=5, hi=1440, unit="minutes", card="Speed",
               help="For the servers listed by name on the Targets page. Default 15."),
             F("resolver", "timeout", "Wait for one answer", "float", 3, lo=1, hi=5, unit="seconds", card="Speed", help="Default 3."),
             F("resolver", "lifetime", "Give up on a lookup after", "float", 5, lo=2, hi=5, unit="seconds", card="Speed",
               help="A lookup without an answer keeps the earlier result. It never counts as listed or as clean. Default 5.")]
        for z, (_, name, m) in sorted(zone_modes(read_raw(text)).items(), key=lambda i: ([k for k, _ in MODES].index(i[1][2]), i[1][1].lower())):
            n, e = quality.get(z, (0, 0))
            row = (name if name.lower() == z else f"{name} ({z})") + (f" · {e / n * 100:.1f}% unanswered, 7 days" if n else "")
            L.append(F("lists", z, "Use", "choice", "alert", choices=MODES, table="Blacklists", row=row,
                       help="Alert = mail when an address is listed. Major list = shown first and reminded until it is solved. Reference only = shown on the pages, no mail, not counted as blacklisted. Off = not checked."))
        L += [F("add", "zone", "DNS name of the list", "text", "", card="Add a list", regex=HOST, hint="must be a DNS name such as bl.example.org", maxlen=120,
                help="Read the list's terms first. A list that does not answer is skipped automatically and shown on the Health page."),
              F("add", "title", "Name", "text", "", card="Add a list", regex=r"[\w .()&/+\-]{1,40}", hint="may use letters, numbers, spaces and . ( ) & / + -", maxlen=40)]
        return L

    def preview(old, new):
        a, b = zone_modes(read_raw(old)), zone_modes(read_raw(new))
        now = time.time()
        hits, st = {}, blmon.load_state(cfg.core.state_file) or {}
        for r in blmon.hist_load(cfg.core, now - 30 * 86400):
            for _, z in (r.get("ev") or {}).get("listed", []):
                hits[z] = hits.get(z, 0) + 1
        L, word = [], dict(MODES)
        for z in b:
            m0, m1 = a.get(z, ["", "", None])[2], b[z][2]
            if m0 == m1:
                continue
            k, cur = hits.get(z, 0), sum(z in v for v in st.get("dnsbl", {}).values())
            t = f"{b[z][1]}: {word[m1].lower()}" + (f" (was {word[m0].lower()})" if m0 else " (new)") + ". "
            if m0 is None:
                t += "Addresses that are already listed there raise an alert at the first check."
            elif m0 == "off":
                t += "Addresses that are listed there are found at the next check."
            else:
                t += f"In the last 30 days it reported {blreport.plural(k, 'new listing')}; {blreport.plural(cur, 'address', 'addresses')} listed there now."
                if m1 in ("info", "off") and m0 in ("alert", "major") and (k or cur):
                    t += " Those would not have sent any mail."
            L.append(t)
        x, y = pair(cfg, old, new, lambda c, o: (sum("dnsbl" in t.checks for t in c.targets), sum("dnsbl" in t.checks and t.ip in blmon.TARGET_LINE for t in c.targets), len(c.dnsbls), o.dnsbl, o.dnsbl_key))
        load = lambda v: ((v[0] - v[1]) * 86400 / v[3] + v[1] * 86400 / min(v[3], v[4]))          # noqa: E731
        if (load(x), x[2]) != (load(y), y[2]):
            L.append(f"DNS lookups per day: about {load(y) * y[2]:,.0f} in total, {load(y):,.0f} to each list (now {load(x) * x[2]:,.0f} and {load(x):,.0f}).")
        return lines(L)
    return make(cfg, fields, checker(cfg), preview, AUTO + "A listing is always confirmed by a second lookup before any mail is sent.", cls=Lists)


# =========================================================================== 告警
def make_alerts(cfg):
    def F(*a, **o):
        return ui.Field(*a, **o)
    c1, c2, c3, c4 = "When a problem is reported", "Reminders for open critical problems", "Problems that come and go", "Who gets the mail"
    fields = [
        F("daemon", "fail_count", "Failed checks in a row", "int", 3, lo=2, hi=blrules.RUNS, card=c1, help="A server or name server is reported as down after this many failures in a row. Default 3."),
        F("daemon", "verify", "Confirm in a second way first", "bool", "yes", card=c1, help="Before a problem is mailed, another source is asked: other DNS servers, the blacklist itself, or other countries."),
        F("daemon", "hold_minutes", "Wait for that at most", "int", 30, lo=5, hi=blrules.HOLD // 60, unit="minutes", card=c1, help="If the second source gives no answer or disagrees for this long, the problem is mailed anyway and marked Not confirmed. Default 30."),
        F("daemon", "serial_minutes", "Zone copies may differ for", "int", 15, lo=0, hi=blrules.SERIAL // 60, unit="minutes", card=c1, help="After a DNS change the name servers need a moment to synchronise. Default 15."),
        F("daemon", "group_seconds", "Collect related problems for", "int", 30, lo=0, hi=300, unit="seconds", card=c1, help="Problems that start within this time go into one mail. Default 30."),
        F("daemon", "disk_percent", "Warn when the disk is", "int", 90, lo=50, hi=98, unit="% full", card=c1, help="Disk of this monitoring server. Default 90."),
        F("daemon", "tune", "Adjust SMTP checks automatically", "bool", "yes", card=c1, help="Changes how many failed checks in a row are needed for one mail server, between 2 and 4, when its own history shows fewer false alerts or an earlier alert. DNS is never changed. Every change is listed on the Analysis page and can be undone."),
        F("daemon", "warn_mail", "Mail for warnings that are not urgent", "bool", "no", card=c1, help="Off = they appear on the pages and in the 08:00 and 20:00 reports, without a mail of their own. DNS and security warnings are always mailed."),
        F("daemon", "escalate_hours", "First reminder after", "float", 4, lo=0, hi=72, unit="hours", card=c2, help="0 = no reminders. Acknowledging a problem also stops them, except for DNS alerts. Default 4."),
        F("daemon", "remind_every_hours", "Then every", "float", 24, lo=1, hi=168, unit="hours", card=c2, help="Default 24."),
        F("daemon", "flap_changes", "Changes that count as unstable", "int", 4, lo=3, hi=50, card=c3, help="Up to down is one change, down to up is another. One mail says the service is unstable, then the single changes send no mail. Default 4."),
        F("daemon", "flap_minutes", "Within", "int", 60, lo=10, hi=1440, unit="minutes", card=c3, help="Default 60."),
        F("daemon", "flap_stable_minutes", "Stable again after", "int", 30, lo=5, hi=1440, unit="minutes", card=c3, help="Default 30."),
        F("notify.email", "to", "All alerts", "emails", "", card=c4, required=bool((dict(cfg.core.notifiers).get("email") or {}).get("to")), help="Separate several addresses with commas."),
        F("notify.email", "critical_to", "Critical alerts also to", "emails", "", card=c4, placeholder="Nobody else", help="Extra recipients for critical alerts and their reminders. They also get the recovery mails."),
        F("notify.email", "test_recipient", "Test mail goes to", "emails", "", card=c4, help="Used by the Test mail button on the Health page. Test mail never goes to the addresses above."),
        F("daemon", "admin_report", "Daily report to you at", "text", "17:00", card=c4, regex=r"(?i)no|([01]?\d|2[0-3]):[0-5]\d", hint="must be a time such as 17:00, or no", help="What it found, what it did, and what needs you. Sent every day, also when nothing happened. Goes to the address below. Default 17:00."),
        F("daemon", "admin_mail", "Private notes go to", "emails", "", card=c4, placeholder="Same as the test mail", help="A short note on Monday, and one when something needs a decision. Never sent to the addresses that get the alerts.")]

    def preview(old, new):
        a, b = pair(cfg, old, new, lambda c, o: (o.fail_count, c, o))
        (fa, ca, oa), (fb, cb, ob), now, L = a, b, time.time(), []
        Q = lambda s, p=(): blreport.query(cfg.core, s, p)                # noqa: E731
        inc = Q("SELECT start,end,data FROM incidents WHERE level='bad' AND start>?", (now - 30 * 86400,))
        dur = [(e or now) - s for s, e, _ in inc]
        if fa != fb:
            L.append(f"A mail server port that stops answering is reported after about {mins(fb * ob.smtp)} (now {mins(fa * oa.smtp)}), a DNS name server after about {mins(fb * ob.authdns)} (now {mins(fa * oa.authdns)}).")
        L += bltrial.counts(Q, now, oa, ob) + bltrial.mails(Q, now, oa, ob)

        def reminders(o):
            return sum(0 if not o.escalate or d < o.escalate else 1 + math.floor((d - o.escalate) / o.remind) for d in dur)
        if (oa.escalate, oa.remind) != (ob.escalate, ob.remind):
            L.append(f"Reminders in the last 30 days: {reminders(ob)} with these values, {reminders(oa)} with the current ones ({blreport.plural(len(dur), 'critical incident')}).")
        if (oa.flap_changes, oa.flap, oa.flap_stable) != (ob.flap_changes, ob.flap, ob.flap_stable):
            L.append(f"A service that changes {ob.flap_changes} times within {mins(ob.flap)} is reported once as unstable, until it stays the same for {mins(ob.flap_stable)}.")
        if oa.serial_minutes != ob.serial_minutes:
            L.append(f"Name servers with different zone versions are reported after {mins(ob.serial_minutes * 60)} (now {mins(oa.serial_minutes * 60)}).")
        if oa.group != ob.group:
            L.append(f"Alert mails leave up to {mins(ob.group)} after a problem is confirmed.")
        ea, eb = dict(ca.notifiers).get("email") or {}, dict(cb.notifiers).get("email") or {}
        for k, t in (("to", "All alerts go to"), ("critical_to", "Critical alerts also go to")):
            if (ea.get(k) or "") != (eb.get(k) or ""):
                L.append(f"{t}: {eb.get(k) or 'nobody else'}.")
        return lines(L)
    return make(cfg, fields, checker(cfg), preview,
                AUTO + 'Alerts for authoritative DNS cannot be switched off here. Planned work is entered as a <a href="/health">maintenance window on the Health page</a>; one address is silenced on its own page.')


# =========================================================================== 报告
def next_reports(c, now):
    """接下来 35 天里各种报告的下一次时间"""
    L, t = [], time.localtime(now)
    if not c.report_hours:
        return ["No status report is sent."]
    d0 = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1))
    slots = [(d0 + d * 86400 + h * 3600) for d in range(36) for h in c.report_hours if d0 + d * 86400 + h * 3600 > now]
    L.append(f"Next status report: {blmon.now_str(slots[0])}, then {blmon.now_str(slots[1])}.")
    first = [s for s in slots if time.localtime(s).tm_hour == c.report_hours[0]]
    if c.weekly_report:
        s = next((s for s in first if time.localtime(s).tm_wday == c.weekly_day), None)
        L.append(f"Next weekly report: {blmon.now_str(s)}." if s else "")
    if c.monthly_report:
        s = next((s for s in first if time.localtime(s).tm_mday == 1), None)
        L.append(f"Next monthly report: {blmon.now_str(s)}." if s else "")
    return L


def make_reports(cfg):
    F = ui.Field
    c1, c2, c3 = "Schedule", "Content", "History"
    fields = [
        F("general", "report_hours", "Status report at", "hours", ", ".join(map(str, cfg.core.report_hours)) or "8, 20", card=c1, help="Hours of the day, 24-hour clock, separated by commas."),
        F("general", "report_to", "Send reports to", "emails", "", card=c1, placeholder="Same as the alerts", help="Blank = the alert recipients."),
        F("history", "weekly_report", "Weekly report", "bool", "yes", card=c1, help="Sent with the first status report of the day chosen below. Covers Monday to Sunday of last week."),
        F("history", "weekly_report_day", "Weekly report on", "choice", "mon", choices=DAYS, card=c1),
        F("history", "monthly_report", "Monthly report", "bool", "yes", card=c1, help="Sent on the 1st, for the month before."),
        F("report", "style", "Layout", "choice", "brief", choices=(("brief", "Brief: only what needs action"), ("classic", "Classic: full tables, as in v4.2")), card=c2),
        F("report", "attention_max", "List at most", "int", 25, lo=5, hi=100, unit="problems", card=c2, help="The report says how many more there are. Default 25."),
        F("report", "web_url", "Address of this Web UI", "text", "", card=c2, regex=r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?", hint="must be an address such as https://monitor.example.com", maxlen=120,
          help="Used for the links in the reports. Blank = no links."),
        F("report", "brand_left", "Header text, left", "text", "", card=c2, maxlen=40, regex=r"[\w .,&/+()\-]{1,40}", hint="may use letters, numbers, spaces and . , & / + ( ) -"),
        F("report", "brand_right", "Header text, right", "text", "", card=c2, maxlen=40, regex=r"[\w .,&/+()\-]{1,40}", hint="may use letters, numbers, spaces and . , & / + ( ) -"),
        F("history", "retention_days", "Keep the history for", "int", 400, lo=93, hi=1500, unit="days", card=c3, help="Older records are deleted. The monthly report and the trends need them. Default 400.")]

    def preview(old, new):
        now = time.time()
        a, b = pair(cfg, old, new, lambda c, o: (next_reports(c, now), c.report_to or [x.strip() for x in ((dict(c.notifiers).get("email") or {}).get("to") or "").split(",") if x.strip()], c.report_style, c.history_days))
        L = list(b[0]) if a[0] != b[0] else []
        if a[1] != b[1]:
            L.append("Reports go to: " + (", ".join(b[1]) or "nobody") + ".")
        if a[2] != b[2]:
            L.append("The next report uses the " + ("brief" if b[2] == "brief" else "classic") + " layout.")
        if b[3] < a[3]:
            L.append(f"Records older than {b[3]} days are deleted within a day and cannot be restored, not even with Revert.")
        return lines(L)
    return make(cfg, fields, checker(cfg), preview, AUTO + "The availability report of the login pages has its own schedule under Uptime &amp; SLA.")


# =========================================================================== 检查和门槛
def make_checks(cfg):
    F = ui.Field
    c1, c2, c3, c4, c5 = "How often", "Expiry warnings", "Mail authentication of our domains", "Mail delivery test", "This monitoring server"
    fields = [
        F("daemon", "authdns_seconds", "Our name servers", "int", 60, lo=30, hi=blrules.WAIT_DNS // 3, unit="seconds", card=c1, help="SOA query to every authoritative name server. Default 60."),
        F("daemon", "extdns_seconds", "Our domains on public DNS", "int", 120, lo=60, hi=blrules.WAIT_DNS // 3, unit="seconds", card=c1, help="Through 8.8.8.8 and 1.1.1.1. Default 120."),
        F("daemon", "smtp_seconds", "Mail server ports", "int", 300, lo=120, hi=blrules.WAIT_MAIL // 3, unit="seconds", card=c1, help="Only for addresses that have the smtp or handshake check. Each check is a real connection. Default 300."),
        F("email", "node_seconds", "Mail server details", "int", 600, lo=300, hi=86400, unit="seconds", card=c1, help="Greeting, encryption, certificate and clock of the servers on the Servers tab. Default 600."),
        F("daemon", "domain_minutes", "Domain records", "int", 60, lo=15, hi=1440, unit="minutes", card=c1, help="SPF, DKIM, DMARC, MX and domain blacklists. Default 60."),
        F("domain_check", "expiry_warn_days", "Domain: warning", "int", 30, lo=7, hi=120, unit="days before", card=c2, help="Default 30."),
        F("domain_check", "expiry_critical_days", "Domain: critical", "int", 14, lo=1, hi=60, unit="days before", card=c2, help="Default 14."),
        F("cert", "warn_days", "Certificate: mail at", "text", "14, 7, 3, 1", card=c2, regex=r"\d{1,3}(\s*,\s*\d{1,3}){0,7}", hint="must be days separated by commas, for example 14, 7, 3, 1", unit="days before",
          help="The largest number is where the warning starts. Default 14, 7, 3, 1."),
        F("cert", "critical_days", "Certificate: critical", "int", 7, lo=1, hi=60, unit="days before", card=c2, help="Default 7."),
        F("email", "accept_domains", "Mail acceptance: also ask for", "text", "", card=c4, regex=r"(?i)no|[a-z0-9.\-]+(\s*,\s*[a-z0-9.\-]+)*", hint="must be domain names separated by commas, or no", help="Asks our mail servers whether they still accept mail for a domain. Nothing is sent. Domains with an MX check are always included. no = off"),
        F("dnssec", "warn_days", "DNSSEC signature: warning", "float", 5, lo=1, hi=6.5, unit="days before", card=c2, help="PowerDNS renews signatures every Thursday and normally has 7 or more days left, so a lower number means that something is stuck. Default 5."),
        F("dnssec", "zones", "DNSSEC: also watch", "text", "", card=c2, regex=r"[a-z0-9.\-]+(\s*,\s*[a-z0-9.\-]+)*", hint="must be domain names separated by commas", help="Signed domains that are not monitored in another way. Our own zones and all monitored domains are included already."),
        F("domain_check", "spf_lookup_warn", "SPF: warn at", "int", 8, lo=5, hi=10, unit="DNS lookups", card=c3, help="Receivers reject SPF records that need more than 10 lookups. Default 8."),
        F("domain_check", "dmarc_min_policy", "DMARC: at least", "choice", "quarantine", choices=(("none", "p=none"), ("quarantine", "p=quarantine"), ("reject", "p=reject")), card=c3, help="A weaker policy is a warning."),
        F("domain_check", "dkim_warn_bits", "DKIM key: warn below", "choice", 2048, choices=((1024, "1024 bits"), (2048, "2048 bits")), card=c3),
        F("mailflow", "every_minutes", "Send a test message every", "int", 15, lo=5, hi=240, unit="minutes", card=c4, help="Only when the delivery test is switched on. Default 15."),
        F("mailflow", "slow_seconds", "Slow above", "int", 120, lo=10, hi=3600, unit="seconds", card=c4, help="From sending to arrival in the test mailbox. Default 120."),
        F("mailflow", "lost_minutes", "Lost after", "int", 20, lo=5, hi=240, unit="minutes", card=c4, help="Default 20."),
        F("mailflow", "clock_skew_seconds", "Clock warning above", "int", 60, lo=10, hi=600, unit="seconds", card=c4, help="Difference between a mail server's clock and this server. A wrong clock breaks certificates and sign-in. Default 60."),
        F("mailinside", "mail", "Mail me what the mail servers report", "bool", "no", card=c4, help="From the agent on the mail servers: an account that sends too much or may be stolen, refused mail, long queue. To the administrator only, never the NOC. Default off: look at the page Inside the mail servers for a few days first."),
        F("mailinside", "bulk_hour", "Too much from one account", "int", 300, lo=50, hi=100000, unit="recipients per hour", card=c4, help="And 5 times its usual busiest hour. Default 300."),
        F("mailinside", "queue", "Long queue above", "int", 200, lo=20, hi=100000, unit="mails", card=c4, help="For 10 minutes or more. Default 200."),
        F("resolver", "nameservers", "DNS resolver", "text", "", card=c5, required=bool(cfg.core.nameservers), regex=r"\d{1,3}(\.\d{1,3}){3}(\s*,\s*\d{1,3}(\.\d{1,3}){3}){0,2}", hint="must be an IP address",
          help="The local unbound is 127.0.0.1. Public resolvers such as 8.8.8.8 are blocked by most blacklists. A change is tested before it is saved."),
        F("resolver", "port", "Resolver port", "int", 53, lo=1, hi=65535, card=c5, help="The local unbound installed with blmon uses 5335."),
        F("heartbeat", "stale_minutes", "Results are out of date after", "int", 150, lo=15, hi=1440, unit="minutes", card=c5, help="In hourly mode. Continuous mode always uses 20 minutes. Default 150.")]

    def extra(c, o):
        now = cfg.core
        if (c.nameservers, c.port) != (now.nameservers, now.port):
            for ns in c.nameservers:
                if blmon.soa_query(ns, ".", 3, 2, c.port)["status"] not in ("ok", "lame"):
                    return f"The resolver {ns} port {c.port} does not answer, so blacklist checks would stop"
        if c.dom_exp_crit >= c.dom_exp_warn:
            return "Domain: critical must be fewer days than warning"
        if c.cert_crit_days > max(c.cert_warn_days):
            return "Certificate: critical must not be more days than the first warning"
        return None

    def preview(old, new):
        now, L = time.time(), []
        st = blmon.load_state(cfg.core.state_file) or {}

        def fn(c, o):
            ex, n = blreport.expiries(c, st, o.x, now), {"Domain": [0, 0], "cert": [0, 0]}
            for t, k, _, _ in ex:
                d = (t - now) / 86400
                if k == "Domain":
                    n[k][0 if d < c.dom_exp_crit else 1] += d < c.dom_exp_warn
                elif "certificate" in k:
                    n["cert"][0 if d < c.cert_crit_days else 1] += d < max(c.cert_warn_days)
            return n, c, o
        (na, ca, oa), (nb, cb, ob) = pair(cfg, old, new, fn)
        for k, t in (("Domain", "Domains"), ("cert", "Certificates")):
            if na[k] != nb[k]:
                L.append(f"{t} today: {nb[k][0]} critical and {nb[k][1]} warning with these values (now {na[k][0]} and {na[k][1]}).")
        if (ca.dom_exp_warn, ca.dom_exp_crit, ca.cert_warn_days, ca.cert_crit_days) != (cb.dom_exp_warn, cb.dom_exp_crit, cb.cert_warn_days, cb.cert_crit_days) and not L:
            L.append("No domain or certificate changes its status today.")
        for k, t in (("authdns", "Name server failures"), ("smtp", "Mail port failures")):
            if getattr(oa, k) != getattr(ob, k):
                L.append(f"{t} are reported after about {mins(ob.fail_count * getattr(ob, k))} (now {mins(oa.fail_count * getattr(oa, k))}).")
        L += bltrial.counts(lambda s, p=(): blreport.query(cfg.core, s, p), now, oa, ob)
        if (oa.x.flow_slow, oa.x.flow_lost) != (ob.x.flow_slow, ob.x.flow_lost):
            ms = [r[0] / 1000 for r in blreport.query(cfg.core, "SELECT ms FROM samples WHERE key LIKE 'flow:%' AND ms IS NOT NULL")]
            L.append(f"Test messages in the last 14 days: {sum(m > ob.x.flow_slow for m in ms)} of {len(ms)} would count as slow (now {sum(m > oa.x.flow_slow for m in ms)})." if ms else
                     "No test message has been measured yet.")
        if (ca.nameservers, ca.port) != (cb.nameservers, cb.port):
            L.append("The new resolver was tested just now and answers.")
        return lines(L)
    return make(cfg, fields, checker(cfg, extra), preview,
                AUTO + 'After changing the resolver, run the <a href="/health">self-tests on the Health page</a>. Passwords, keys and web hooks are set on the server only.')


# =========================================================================== 服务器 / 负责人
def make_servers(cfg):
    M = ui.MapField
    ip = r"\d{1,3}(\.\d{1,3}){3}"
    maps = [M("mailnodes", "Mail servers", "IP address", "Name | role | ports", ip, r"[\w .()&/+\-]{1,40}(\s*\|\s*(mx|smtp|gateway|mailbox|mail)?(\s*\|\s*[\d,/a-z3 ]{0,60})?)?",
              help="Role: mx, smtp, gateway or mailbox. Ports, for example 25,587, are really connected to, so ask for an allow-list entry in SmarterMail first. "
                   "Without ports the server is rated by blacklist, PTR and Microsoft data only."),
            M("owners", "Owners and runbooks", "IP address or domain", "Owner | link to the runbook", rf"({ip}|{HOST})", r"[\w .()&/+@\-]{1,60}(\s*\|\s*https?://[^\s|\"'<>]{1,200})?",
              help="Shown with every problem in the reports and on the pages. A domain also covers its subdomains."),
            M("hosting.certs", "Website certificates", "Host name", "Customer or owner | port", HOST, r"[\w .()&/+\-]{1,60}(\s*\|\s*\d{1,5})?",
              help="The certificate of each website is read twice a day. The port is 443 unless you give another one.")]
    fields = [ui.Field("mailflow", "enabled", "Mail delivery test", "bool", "no", card="Mail delivery test",
                       help="Sends a small message through each mail path and measures how long it takes to arrive. Needs a test mailbox, which is set up on the server (see DEPLOY.md).")]

    def preview(old, new):
        a, b = pair(cfg, old, new, lambda c, o: o.x)
        L = []
        for t, x, y in (("mail server", {n["ip"]: n["ports"] for n in a.nodes if not a.auto_nodes}, {n["ip"]: n["ports"] for n in b.nodes if not b.auto_nodes}),
                        ("website", dict.fromkeys(s[0] for s in a.sites), dict.fromkeys(s[0] for s in b.sites))):
            if set(y) - set(x):
                L.append(f"{blreport.plural(len(set(y) - set(x)), 'more ' + t)} checked: {', '.join(sorted(set(y) - set(x)))[:200]}.")
            if set(x) - set(y):
                L.append(f"No longer checked: {', '.join(sorted(set(x) - set(y)))[:200]}.")
            new_p = [k for k in y if y[k] and not x.get(k)]
            if new_p:
                L.append(f"Real connections will be made to {', '.join(new_p)[:200]}.")
        if a.flow_on != b.flow_on:
            L.append("The delivery test starts within a minute." if b.flow_on else "No test message is sent any more, and the delivery time is no longer known.")
        return lines(L)
    return make(cfg, fields, checker(cfg), preview, AUTO + 'Addresses for the blacklist check are on the <a href="/settings/targets">Targets</a> tab.', maps=maps)


# =========================================================================== 安全检查
def make_security(cfg):
    F = ui.Field
    x = getattr(blpages.ext(cfg), "sec", None)
    c1, c2, c3 = "What is checked", "Lookalike domains and DNS records", "Vulnerabilities"
    on = lambda k, t, h: F("security", k, t, "bool", "yes", card=c1, help=h)                 # noqa: E731
    dom = rf"{HOST}(\s*,\s*{HOST}){{0,5}}"
    fields = [
        on("dns_attack", "Signs of a DNS attack", "Asks every name server a few times a minute. The normal alerts for a name server that does not answer stay on in any case."),
        on("vulnerabilities", "Vulnerabilities in our products", "Downloads the public lists and compares them here on the server. The product names are not sent out."),
        on("lookalikes", "Domains that look like ours", "Daily."),
        on("old_records", "DNS records nobody uses", "Weekly."),
        on("page_changes", "Changed login pages and certificates", "Every 30 minutes, once the pages can be reached."),
        on("countries_check", "Our DNS seen from other countries", "Uses the free public service Globalping. It receives our domain names and name server names, which are public anyway."),
        on("outside_check", "Ask from outside when a server looks down", "Tells a server that is really down from a path that is blocked for this monitoring server only. Globalping receives the server address, port and domain."),
        F("security", "countries", "Countries", "text", "MY, SG, HK, JP, AU, IN, GB, DE, US", card=c1, regex=r"[A-Za-z]{2}(\s*,\s*[A-Za-z]{2}){0,14}", hint="must be two-letter codes separated by commas", maxlen=80, help="Two-letter country codes, up to 15."),
        F("security", "countries_minutes", "Ask them every", "int", 30, lo=15, hi=1440, unit="minutes", card=c1, help="With many countries it runs less often by itself, to stay within the free limit. Default 30."),
        F("security", "domains", "Domains to protect", "text", "", card=c2, regex=dom, hint="must be domain names separated by commas, 6 at most", maxlen=400,
          placeholder=", ".join(x.domains) if x and x.domains else "", help="Blank = chosen from the domains whose mail is checked. Very short names give many false hits."),
        F("security", "lookalike_words", "Words to try with our name", "text", "mail, webmail, login, support, billing, secure, account, my", card=c2, regex=r"[a-z0-9]{2,15}(\s*,\s*[a-z0-9]{2,15}){0,29}",
          hint="must be short words of small letters separated by commas", maxlen=300, help="For example our name with -login or -billing added."),
        F("security", "online", "Read public IT sites once a day", "bool", "yes", card=c3, help="Vulnerability lists, release notes, advisories and IT news. Only fixed public pages, and nothing about us is sent. Off also stops the vulnerability news."),
        F("security", "severe_score", "Show those from severity", "float", 9, lo=4, hi=10, unit="of 10", card=c3, help="Those used in attacks are always shown and mailed to you. The others are in your daily report from this severity. Default 9.")]
    M = ui.MapField
    maps = [M("security.known", "Reviewed domains and records", "Name", "Note", HOST, r"[\w .()&/+,\-]{1,80}", help="No mail is sent about these. Filled in by the Reviewed button on the Security page."),
            M("security.sources", "IT news sources", "Name", "Feed address, or off", r"[A-Za-z0-9][A-Za-z0-9 .&()\-]{1,58}", r"off|https://[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(/[^\s\"'<>]*)?", help="Built in: " + ", ".join(blknow.FEEDS) + ". To stop one, add its name with off. Tell Network and SOC before adding a new site."),
            M("security.exposed", "Reachable from the internet", "Product", "yes or no", r"[A-Za-z0-9][A-Za-z0-9 .&()\-]{1,58}", r"yes|no", help="Moves its vulnerabilities up or down the list. Mail, DNS and Barracuda count as yes unless you say no here."),
            M("security.done", "Vulnerabilities marked as done", "Number", "Kind, date", r"CVE-\d{4}-\d{4,}", r"(severe|exploited),? ?[\w .\-]{0,60}", help="One marked as severe comes back if attackers start using it.")]

    def preview(old, new):
        a, b = pair(cfg, old, new, lambda c, o: (o.x.sec, blsec.region_cost(o.x.sec, 5)[1], sum(len(blsec.variants(d, o.x.sec.words)) for d in o.x.sec.domains)))
        L = []
        for k, t in (("watch", "Signs of a DNS attack"), ("cve", "Vulnerabilities"), ("look", "Lookalike domains"), ("left", "Unused DNS records"), ("pages", "Changed login pages"), ("region", "The view from other countries")):
            if getattr(a[0], k) != getattr(b[0], k):
                L.append(f"{t}: {'checked again from now on' if getattr(b[0], k) else 'no longer checked, so nobody is told'}.")
        if a[1] != b[1]:
            L.append(f"The other countries are asked about every {b[1] / 60:.0f} minutes.")
        if a[2] != b[2]:
            L.append(f"{b[2]} spellings of {', '.join(b[0].domains) or 'no domain'} are looked up every day. Those that already exist are listed without a mail.")
        if a[0].severe != b[0].severe:
            c = blsec.load(cfg.core, "cve")
            n = [sum(i["kind"] == "severe" for i in blcve.current(c, s.products, s.done, s.severe)) for s in (a[0], b[0])]
            L.append(f"With today's data, {n[1]} severe ones are listed (now {n[0]}).")
        return lines(L)
    return make(cfg, fields, checker(cfg), preview, AUTO + 'Products and versions are on the <a href="/security">Security</a> page.', maps=maps)


# =========================================================================== 监控目标（targets.conf，不是 ini）
def make_targets(cfg):
    with open(cfg.core.targets_file, encoding="utf-8") as fh:
        used = {c.strip().lower() for x in fh for c in re.split(r"[,\s]+", x.partition("#")[0])}
    allow = [c for c in blmon.ALL_CHECKS if c in cfg.checks or c in used]      # [webui] checks 限制网页上能开的检查
    names = "|".join(allow)

    def parse(text):
        """[(行号, 写法, [名称, PTR, 检查], 行尾注释)]，不含排除行"""
        out = []
        for i, x in enumerate(text.split("\n")):
            body, h, note = x.partition("#")
            try:
                p = shlex.split(body)
            except ValueError:
                continue
            if p and not p[0].startswith("!"):
                p += ["-"] * (4 - len(p))
                out.append((i, p[0], ["" if v == "-" else v for v in p[1:4]], (h + note).rstrip("\r")))
        return out
    KEYS = ("name", "ptr", "checks")

    class Targets(ui.IniSettings):
        def raw(self, text):
            return {s.lower(): dict(zip(KEYS, v)) for _, s, v, _ in parse(text)}

        def apply(self, text, ch):
            L, nl = text.split("\n"), "\r" if "\r\n" in text else ""
            rows = {s.lower(): (i, s, list(v), note) for i, s, v, note in parse(text)}
            for c in ch:
                if c["sec"].lower() in rows:
                    rows[c["sec"].lower()][2][KEYS.index(c["key"])] = c["new"] or ""
            for k in {c["sec"].lower() for c in ch} & set(rows):
                i, s, v, note = rows[k]
                single = blmon.target_key(s)[0].num_addresses == 1
                L[i] = blmon.format_target_line(s, v[0], v[1], re.sub(r"\s+", "", v[2]) or ("dnsbl,ptr" if single else "dnsbl"), single) + ("  " + note if note else "") + nl
            return "\n".join(L)

        def _commit(self, user, make_, rev=None, undo=None):
            with blmon.targets_lock(self.path):         # 和 blmon --add / 主页的增删共用一把锁
                return super()._commit(user, make_, rev, undo)

    def fields(text):
        L = []
        for _, s, _, _ in parse(text):
            single = "/" not in s or s.endswith("/32")
            o = dict(table="Targets", row=s, help=f"Checks: {', '.join(allow)}. dnsbl and ptr only look things up in DNS. The others connect to the server, so ask for an allow-list entry there first. "
                     "PTR: a host name, or auto = name and address must match each other.")
            L.append(ui.Field(s, "name", "Name", "text", "", maxlen=60, regex=r"[\w .()&/+\-]{1,60}", hint="may use letters, numbers, spaces and . ( ) & / + -", **o))
            if single:
                L.append(ui.Field(s, "ptr", "Expected PTR", "text", "", maxlen=120, regex=rf"auto|{HOST}", hint="must be a host name or auto", **o))
            L.append(ui.Field(s, "checks", "Checks", "text", "dnsbl,ptr" if single else "dnsbl", maxlen=60, regex=rf"({names})(\s*,\s*({names}))*", hint="must be from this list: " + ", ".join(allow), **o))
        return L

    def check(text):
        try:
            with loaded(cfg, targets=text) as (c, _):
                return None if c.targets else "At least one target is needed"
        except ValueError as e:
            return str(e)[:300]

    def preview(old, new):
        out = []
        for t in (old, new):
            with loaded(cfg, targets=t) as (c, _):
                out.append({x.ip: set(x.checks) for x in c.targets})
        a, b, L = out[0], out[1], []
        for k in blmon.ALL_CHECKS:
            n = [sum(k in v for v in d.values()) for d in (a, b)]
            if n[0] != n[1]:
                L.append(f"{k}: {blreport.plural(n[1], 'address', 'addresses')} (now {n[0]})" + ("" if k in ("dnsbl", "ptr") or n[1] < n[0] else ". This connects to the server"))
        return lines(L or ["Names or expected PTR records change. The PTR is compared again at the next check."])
    d = os.path.dirname(os.path.abspath(cfg.core.state_file))
    return Targets(cfg.core.targets_file, d, fields, check, preview=preview, live=True,
                   note=AUTO + 'Addresses are added and removed on the <a href="/targets">Targets page</a>. Adding a single address from a range gives it its own row here.')


def register(w):
    global ui
    ui = w
    for path, name, fn in (("blacklists", "Blacklists", make_lists), ("alerts", "Alerts", make_alerts), ("reports", "Reports", make_reports),
                           ("checks", "Checks", make_checks), ("servers", "Servers", make_servers), ("security", "Security", make_security), ("targets", "Targets", make_targets)):
        w.SETTINGS_TABS.append((f"/settings/{path}", name))
        w.SETTINGS_PAGES[f"/settings/{path}"] = fn
