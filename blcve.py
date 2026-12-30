#!/usr/bin/env python3
"""
blcve.py - v4.6 的漏洞预警：下载公开名单，在本机比对我们用的产品，并附上解决方法。由 blmond.py 调用。

  来源（各自独立，坏一个不影响其他）：
    kev    美国 CISA 的“已经有黑客在用”名单，两个下载地址
    nvd    NVD 的漏洞资料，按日期整段下载，漏掉的日子会补
    cve    CVE.org 每天的更新包（厂商自己写的修复版本和临时办法），整包下载
  只按日期下载整份，不会把产品名称送出去。
  下载失败、格式变了、资料过期都会明说，绝不显示成“没有漏洞”。

解决方法只用来源写明的内容加上事先写好的步骤；来源没有写修复版本就说没有，不猜。
"""
import gzip
import io
import json
import re
import time
import urllib.parse
import urllib.request
import zipfile

import blmon

KEV = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
       "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_FILE = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz"
CVE = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=100"
SOURCES = {"kev": "CISA list of exploited vulnerabilities", "nvd": "NVD vulnerability database", "cve": "CVE.org vendor records"}
LOOK = 120                     # 第一次、或加了新产品时往回看几天
FMT = 2                        # 存下来的资料的写法。换了就重新往回看一次（2 = 零件的版本和主产品分开放）
STALE = {"kev": 2, "nvd": 2, "cve": 3}         # 几天没成功就算过期
ID = re.compile(r"CVE-\d{4}-\d{4,}")

# 名称: (名单里的写法，任一组的词全部出现就算；不要的词；官方页面；升级步骤)
# 步骤 = 怎样看版本 / 备份什么 / 怎样升级 / 怎样确认
PRODUCTS = {
    "SmarterMail": (("smartermail",), (), "https://www.smartertools.com/smartermail/release-notes/current",
                    ("Sign in as system administrator and read the build number shown in the admin area.",
                     "Take a VM snapshot, and copy the SmarterMail settings folder. Check that last night's mail data backup finished.",
                     "Run the new installer over the old version, one server at a time in a change window. Do one MX or SMTP server first, CloudMail last.",
                     "Service is running, webmail opens, a test mail goes in and out, the queue is going down, and the certificate is still in place.")),
    "PowerDNS Authoritative": (("powerdns authoritative", "powerdns auth", "pdns authoritative"), ("recursor", "dnsdist", "powerdns admin"), "https://doc.powerdns.com/authoritative/security-advisories/",
                               ("Run: pdns_server --version",
                                "Back up the zone database and the PowerDNS configuration folder. Note the serial numbers.",
                                "Update the package from the same repository it came from, one name server at a time, secondaries first.",
                                "The service is running, and every name server gives the same serial number for our zones. The DNS page here shows it within a minute.")),
    "PowerDNS Recursor": (("powerdns recursor", "pdns recursor"), (), "https://doc.powerdns.com/recursor/security-advisories/",
                          ("Run: pdns_recursor --version", "Copy the recursor configuration file.", "Update the package, one server at a time.", "Look up a few inside and outside names through it.")),
    "VMware vCenter": (("vcenter",), (), "https://support.broadcom.com/web/ecx/security-advisory",
                       ("Open the appliance management page on port 5480 and read the version on Summary.",
                        "Make a file-based backup on the same page, and a snapshot of the vCenter VM.",
                        "Use Update on the same page, or attach the patch ISO. Running VMs are not affected, but vCenter is away for a while.",
                        "Sign in, check that all hosts are connected, and that backup jobs can still reach vCenter.")),
    "VMware ESXi": (("vmware esx", "vmware esxi"), (), "https://support.broadcom.com/web/ecx/security-advisory",
                    ("On the host run: vmware -vl", "Back up the host configuration, and check that the VMs have a recent backup.",
                     "Move the VMs away, put the host in maintenance mode, patch it, and restart it. One host at a time.", "The host is back in the cluster, with storage and network as before. Then move VMs back.")),
    "Proxmox VE": (("proxmox",), ("proxmox backup", "mail gateway"), "https://forum.proxmox.com/forums/security-advisories.60/",
                   ("On each node run: pveversion", "Check that last night's VM backups finished, and copy /etc/pve.",
                    "Move VMs away, then run apt update and apt full-upgrade, and restart if a new kernel came in. One node at a time.",
                    "The cluster status shows quorum, all VMs are running, and one test backup works.")),
    "Veeam Backup & Replication": (("veeam backup", "backup and recovery veeam", "veeam backup replication"), ("microsoft azure", "for aws", "google cloud", "office 365", "microsoft 365"),
                                   "https://www.veeam.com/kb_search_results.html?type=security",
                                   ("In the console open Help, About and read the full build number.",
                                    "Run a configuration backup and store it outside the Veeam server. Make sure no job is running.",
                                    "Run the installer for the fixed build on the backup server, then let the console update the other components.",
                                    "Services are running, repositories are reachable, and one small backup and one test restore work.")),
    "cPanel & WHM": (("cpanel", "webpros whm"), ("cpanel plugin", "plugin for cpanel"), "https://docs.cpanel.net/release-notes/",
                     ("Run: /usr/local/cpanel/cpanel -V", "Check that last night's account backups finished.",
                      "Run: /usr/local/cpanel/scripts/upcp, or use Upgrade to Latest Version in WHM.",
                      "WHM and webmail open, and web, mail and DNS services are running in Service Status.")),
    "Barracuda Email Security Gateway": (("barracuda email security gateway", "barracuda networks email security gateway", "barracuda esg"), (), "https://trust.barracuda.com/security/information",
                                         ("Open Advanced, Firmware Update and read the installed version.", "Save a configuration backup under Advanced, Backup.",
                                          "Apply the firmware on the same page in a change window. Mail waits at the sender while it restarts. If CISA lists it as used in attacks, also ask Barracuda support whether the unit is clean.",
                                          "Mail flows in and out, the queue is going down, and definitions are current.")),
    "SolarWinds": (("solarwinds",), (), "https://www.solarwinds.com/trust-center/security-advisories",
                   ("Open the web console and read the product and version at the bottom of the page.", "Back up the SolarWinds database and take a VM snapshot.",
                    "Run the SolarWinds installer for the fixed version on the main server.", "Services are running, the web console opens, and polling continues.")),
    "Zabbix": (("zabbix",), (), "https://www.zabbix.com/security_advisories",
               ("Run: zabbix_server -V. The web page also shows the version at the bottom.", "Back up the Zabbix database and /etc/zabbix.",
                "Update the server, web and agent packages within the same main version.", "The dashboard opens, the server shows as running, and new values are coming in.")),
}
GENERIC = ("Find the installed version on the product's own About page.", "Make a backup or VM snapshot first.", "Follow the vendor's upgrade notes, in a change window.",
           "The service runs, and its main function works.")


# 名单“产品”那一栏只由这些字组成（数字和陪衬字不算），写的才是主产品。厂商一样、产品栏写别的，就是零件、外挂或它的另一个产品：
# 版本号是它自己的，不能拿来跟我们填的版本比，不然会把“中招”说成“没事”
MAIN = {
    "SmarterMail": "smartertools smartermail",
    "PowerDNS Authoritative": "powerdns pdns authoritative auth",
    "PowerDNS Recursor": "powerdns pdns recursor",
    "VMware vCenter": "vmware vcenter",
    "VMware ESXi": "vmware esx esxi",
    "Proxmox VE": "proxmox ve virtual environment pve",
    "Veeam Backup & Replication": "veeam backup replication recovery",
    "cPanel & WHM": "cpanel whm web host manager",
    "Barracuda Email Security Gateway": "barracuda networks email security gateway esg",
    "SolarWinds": "solarwinds orion platform observability self hosted network performance monitor npm",
    "Zabbix": "zabbix agent agent2 proxy frontend web",
}
LOOSE = ("Proxmox VE", "cPanel & WHM", "SolarWinds")          # 只凭厂商名就会对上的：旧资料里零件和主产品混在一起
SIDE = set("server appliance software firmware application the and version edition enterprise standard professional".split())

# 厂商公告里写明、名单却没有带到的做法。只拿来显示，不会改变“中不中”的判断。src = 哪份公告
NOTES = {
    "CVE-2026-151754": {
        "fix": "Firmware 9.2 to 9.4: patch BNSF-40690, Barracuda installs it automatically. Firmware 9.1 and older: upgrade to 9.4.0.033.",
        "check": "Open Advanced, Firmware Update. 9.4.0.033 or later has the fix. On a lower version the page may not show the patch, so ask Barracuda Support to confirm BNSF-40690 for this unit.",
        "after": "The patch does not remove anything placed before it. Look for unknown files and scheduled tasks, and gaps in the logs. Barracuda Support can check the unit.",
        "src": "Barracuda advisory, updated 18 Dec 2026"},
    "CVE-2026-123903": {
        "work": "Broadcom gives no workaround. Until the patch is in, allow the vCenter ports from admin PCs and the backup server only.",
        "src": "Broadcom VMSA-2026-0011"},
}


def norm(s):
    return " ".join(re.findall(r"[a-z0-9]+", str(s or "").lower().replace("&", " ")))


def apart(c, vendor, product):
    """→ "" = 写的是主产品；不然是那个零件（或同厂商另一个产品）的名称"""
    t = norm(product).split()
    if c["name"] not in MAIN and any(len(w.split()) > 1 and _has(w, " ".join(t)) for w in c["words"]):          # 自己加的产品，名称整个写在里面
        return ""
    mine = set((MAIN.get(c["name"]) or f"{norm(c['name'])} {norm(vendor)}").split())
    for p in re.split(r"[,/;]| and ", str(product or "")):                                                    # “ESXi, Workstation, and Fusion”
        t = {w for w in norm(p).split() if not w.isdigit()}
        if t and t <= mine | SIDE and t & mine:
            return ""
    return re.sub(r"[^\x20-\x7e]|\s+", " ", str(product or "")).strip()[:60]


def catalog(watch):
    """watch = {名称: 版本}（网页上改的）→ [{"name","ver","words","not","link","steps"}]；写 off 就不看"""
    out, low = [], {k.lower(): k for k in PRODUCTS}
    for name, ver in watch.items():
        if ver.strip().lower() in ("off", "no"):
            continue
        p = PRODUCTS.get(low.get(name.lower(), ""), ((norm(name),), (), "", GENERIC))
        vs = [x.strip() for x in re.split(r"[,;]", ver) if x.strip() and x.strip().lower() not in ("?", "unknown", "yes", "on")]
        if any(p[0]):
            out.append({"name": low.get(name.lower(), name), "ver": vs, "words": p[0], "not": p[1], "link": p[2], "steps": p[3]})
    return out


def _has(words, text):
    """这组词全部以完整的词出现（esx 也认 esxi8 不行，esxi 才行）"""
    t = set(text.split())
    return all(w in t for w in words.split())


def match(prods, pairs, desc):
    """→ [(产品, 确定吗, 名单里的写法)]。厂商和产品栏对得上 = 确定；只在说明里提到 = 不确定，不丢掉"""
    out = []
    names = [(norm(f"{v} {p}"), v, p) for v, p in pairs]
    d = norm(desc)
    empty = all(n in ("", "n a", "n a n a") for n, _, _ in names)
    for c in prods:
        hit = next((f"{v} {p}" for n, v, p in names if any(_has(w, n) for w in c["words"]) and not any(_has(w, n) for w in c["not"])), None)
        if hit is not None:
            out.append((c["name"], True, hit))
        # 说明文字里常常只是顺带提到，要么栏位是空的，要么整个名称连在一起、一开头就出现，才列为“请看一下”
        elif any(f" {w} " in f" {d} " for w in c["words"]) and not any(_has(w, d) for w in c["not"]) and (empty or any(f" {w} " in f" {d[:90]} " for w in c["words"])):
            out.append((c["name"], False, ""))
    return out


# =========================================================================== 版本
def vparts(s):
    s = re.sub(r"\b(version|versions|build|release|update|hotfix|patch)\b", lambda m: {"update": "u", "hotfix": "hf", "patch": "p"}.get(m.group(1), " "), str(s).lower())
    s = re.sub(r"(?<=\d)\.x\b|\.\*|\*", "", s)
    m = re.search(r"(?<![a-z])v?(\d.*)", s)
    return [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-z]+", m.group(1))][:9] if m else []


def vcmp(a, b):
    """-1 / 0 / 1；写法不同、比不出来 → None"""
    a, b = vparts(a), vparts(b)
    if not a or not b:
        return None
    # 只写了 build 号（SmarterMail 9526 对 100.0.9511）；cPanel 的 11.86 就是 86
    if len(a) == 1 and len(b) >= 3 and isinstance(a[0], int) and a[0] >= 1000:
        b = [x for x in b if isinstance(x, int)][-1:]
    elif len(b) == 1 and len(a) >= 3 and isinstance(b[0], int) and b[0] >= 1000:
        a = [x for x in a if isinstance(x, int)][-1:]
    elif a[0] == 11 and len(a) > 2 and b[0] != 11 and isinstance(b[0], int) and b[0] >= 54:
        a = a[1:]
    elif b[0] == 11 and len(b) > 2 and a[0] != 11 and isinstance(a[0], int) and a[0] >= 54:
        b = b[1:]
    for x, y in zip(a, b):
        if type(x) is not type(y):
            return None
        if x != y:
            return -1 if x < y else 1
    rest = (a if len(a) > len(b) else b)[min(len(a), len(b)):]
    if not any(rest):
        return 0
    return 1 if len(a) > len(b) else -1


def ranges_text(s):
    """厂商写成一句话的版本 → 范围；看不懂 → None"""
    t = str(s).strip()
    m = re.search(r"(\d[\w. ]*?)\s*(?:and|or)\s+(?:below|earlier|prior|older|previous(?: versions)?)\b", t, re.I)
    if m:
        return {"lo": "", "hi": m.group(1).strip(), "inc": True}
    m = re.fullmatch(r"v?(\d[\w.]*)\s+(?:-|to|through)\s+v?(\d[\w.]*)", t, re.I)
    if m:
        return {"lo": m.group(1), "hi": m.group(2), "inc": True}
    m = re.search(r"(?:before|prior to|earlier than|<)\s*v?(\d[\w.]*)", t, re.I)
    if m:
        return {"lo": "", "hi": m.group(1).rstrip("."), "inc": False}
    return None


VER = r"v?(\d[\w.\-]*(?:\s+U(?:pdate\s*)?\d+\w*)?)"


def told(desc, c):
    """说明文字里直接写在我们产品名称后面的版本。NVD 还没整理出范围时用：只拿来显示或判断“中招”，不拿来判断“没事”"""
    out, d = [], re.sub(r"\s+", " ", str(desc or ""))
    for g in c["words"]:
        name = r"(?<!for )(?<!with )(?<!via )\b" + r"[\s\-&]+(?:and )?".join(re.escape(w) for w in g.split()) + r"(?:\s+(?:server|appliance|ve|whm|&|and|\(\w+\)|versions?|builds?|firmware|releases?))*\s+"
        for m in re.finditer(name + VER + r"\s*:\s*fixed in\s+" + VER, d, re.I):
            out.append({"lo": m.group(1), "hi": m.group(2).rstrip(".-"), "inc": False})
        for m in re.finditer(name + r"(?:" + VER + r"\s+)?(before|prior to|earlier than|through|up to(?: and including)?)\s+(?:(?:build|version|release)\s+)?" + VER, d, re.I):
            inc, rest = m.group(2).lower().startswith(("through", "up to")), re.match(r"(?:\s*,?\s*(?:and|or|,)\s*" + VER + r")+", d[m.end():], re.I)
            L = [m.group(3).rstrip(".-")] + ([v.rstrip(".-") for v in re.findall(VER, rest.group(0), re.I)] if rest and not m.group(1) else [])
            if len(L) > 1:                                              # “before 5.1.3, 5.0.9 and 4.9.9”：每条版本线各有一个
                out += [{"lo": ".".join(v.split(".")[:2]), "hi": v, "inc": inc} for v in L if v.count(".") > 1]
            else:
                out.append({"lo": m.group(1) or "", "hi": L[0], "inc": inc})
        for m in re.finditer(name + VER + r"\s+and (?:earlier|below|prior|older)", d, re.I):
            out.append({"lo": "", "hi": m.group(1).rstrip(".-"), "inc": True})
    return [r for n, r in enumerate(out) if vparts(r["hi"]) and r not in out[:n]][:10]


def affected(ver, ranges):
    """yes / no / unsure。只要有一段看不懂又没有命中，就是 unsure，不说没事"""
    if not ranges:
        return "unsure"
    fuzzy = False
    for r in ranges:
        lo = 1 if not r.get("lo") or r["lo"] in ("0", "-", "*") else vcmp(ver, r["lo"])
        if r.get("hi"):
            hi = vcmp(ver, r["hi"])
        elif r.get("lo") and r.get("one"):
            hi = vcmp(ver, r["lo"])
            r = dict(r, inc=True)
        else:
            hi = -1
        if lo is None or hi is None:
            fuzzy = True
        elif lo >= 0 and (hi < 0 or hi == 0 and r.get("inc")):
            return "yes"
    return "unsure" if fuzzy else "no"


# =========================================================================== 下载
def _get(url, limit=120 * 1024 * 1024, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "blmon", "Accept": "*/*"})
    with blmon.open_https(req, timeout) as r:
        b = r.read(limit + 1)
    if len(b) > limit:
        raise ValueError("the download is larger than expected")
    return b


class Changed(ValueError):
    """下载到了，但内容不是认得的格式"""


def get_kev(old=None):
    """→ {CVE: {...}}。两个地址都试；内容突然少了一大截当作坏的"""
    err = None
    for u in KEV:
        try:
            out = {}
            for v in json.loads(_get(u))["vulnerabilities"]:
                if ID.fullmatch(str(v.get("cveID", ""))):
                    out[v["cveID"]] = {"v": v.get("vendorProject", ""), "p": v.get("product", ""), "name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded", ""),
                                       "desc": v.get("shortDescription", ""), "act": v.get("requiredAction", ""), "due": v.get("dueDate", ""), "notes": v.get("notes", ""),
                                       "ransom": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"}
            if len(out) < max(500, .8 * (old or 0)):
                raise Changed("the list is much shorter than before")
            return out
        except (KeyError, TypeError, AttributeError) as e:
            err = Changed("the format has changed: " + type(e).__name__)
        except Exception as e:  # noqa
            err = e
    raise err


def _nvd_rec(c):
    m, score, vec = c.get("metrics") or {}, None, ""
    for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        L = [(x["cvssData"]["baseScore"], str(x["cvssData"].get("vectorString") or "")) for x in m.get(k) or () if x.get("cvssData", {}).get("baseScore") is not None]
        if L:
            score, vec = max(L)
            break
    pairs, rng = [], {}
    for cf in c.get("configurations") or ():
        for n in cf.get("nodes") or ():
            for x in n.get("cpeMatch") or ():
                p = [q.replace("\\", "") for q in re.split(r"(?<!\\):", x.get("criteria", ""))]
                if not x.get("vulnerable") or len(p) < 7:
                    continue
                key = (p[3].replace("_", " "), p[4].replace("_", " "))
                if key not in rng:
                    rng[key] = []
                    pairs.append(key)
                hi, he = x.get("versionEndExcluding"), x.get("versionEndIncluding")
                lo = x.get("versionStartIncluding") or x.get("versionStartExcluding") or ""
                if hi or he:
                    rng[key].append({"lo": lo, "hi": hi or he, "inc": not hi})
                elif p[5] not in ("*", "-", ""):
                    rng[key].append({"lo": p[5] + (" " + p[6] if p[6] not in ("*", "-", "") else ""), "hi": "", "one": True})
                else:
                    rng[key].append({"lo": lo, "hi": ""})
    return {"id": c["id"], "pub": (c.get("published") or "")[:10], "score": score, "vec": vec, "dead": c.get("vulnStatus") == "Rejected",
            "desc": next((d.get("value", "") for d in c.get("descriptions") or () if d.get("lang") == "en"), ""), "pairs": pairs, "rng": [(a, b, r) for (a, b), r in rng.items()],
            "refs": [(r["url"], r.get("tags") or []) for r in c.get("references") or () if r.get("url")][:30], "sol": "", "work": ""}


def _nvd_list(d):
    L = d["vulnerabilities"]
    out = []
    for x in L:
        try:
            out.append(_nvd_rec(x["cve"]))
        except (KeyError, TypeError, AttributeError, ValueError):
            continue
    if L and len(out) < .5 * len(L):
        raise Changed("the format has changed")
    return out


SLOW = "not finished in time, goes on from there next time"
SEVERE = (("cvssV3Severity", "CRITICAL"), ("cvssV3Severity", "HIGH"), ("cvssV4Severity", "CRITICAL"), ("cvssV4Severity", "HIGH"))


def get_nvd(since, now, severe=False, wait=7, end=None, at=(0, 0)):
    """某段时间改过的全部漏洞（severe = 只要那段时间公布的高和严重，用来第一次往回看）。逐页产出 ((第几步, 从第几条接着), 记录)；at = 从哪里接着"""
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(t))          # noqa: E731
    parts, a = [], since
    while a < now:
        parts.append((a, min(now, a + 100 * 86400)))
        a += 100 * 86400
    steps = [(k, p) for k in (SEVERE if severe else (None,)) for p in parts]
    for s in range(at[0], len(steps)):
        (sev, (a, b)), i = steps[s], at[1] if s == at[0] else 0
        while True:
            if end and time.time() > end:
                raise TimeoutError(SLOW)
            q = {"resultsPerPage": 2000, "startIndex": i}
            q.update({"pubStartDate": iso(a), "pubEndDate": iso(b), sev[0]: sev[1]} if sev else {"lastModStartDate": iso(a), "lastModEndDate": iso(b)})
            for n in range(3):
                try:
                    d = json.loads(_get(NVD + "?" + urllib.parse.urlencode(q)))
                    break
                except Exception as e:  # noqa  常见的是 403 / 503：太频繁或太忙
                    if getattr(e, "code", 0) in (400, 404) and sev and "V4" in sev[0]:           # 不认得 v4 的问法：略过，不拖累其他的
                        d = {"totalResults": 0, "vulnerabilities": []}
                        break
                    if n == 2:
                        raise
                    time.sleep(wait * (n + 2))
            try:
                total, L = int(d["totalResults"]), _nvd_list(d)
            except (KeyError, TypeError) as e:
                raise Changed("the format has changed") from e
            i += max(1, len(d["vulnerabilities"]))
            more = i < total and bool(d["vulnerabilities"])
            yield ((s, i) if more else (s + 1, 0)), L
            if not more:
                break
            time.sleep(wait)
        time.sleep(wait if s + 1 < len(steps) else 0)


def get_nvd_file():
    """API 不通时：同一份资料的“最近 8 天”文件"""
    with gzip.GzipFile(fileobj=io.BytesIO(_get(NVD_FILE))) as f:
        try:
            b = f.read(80 * 1024 * 1024 + 1)            # 解开后的上限：太大会把整个监控程序的内存吃光
            if len(b) > 80 * 1024 * 1024:
                raise ValueError("the download is larger than expected")
            return _nvd_list(json.loads(b))
        except (KeyError, TypeError) as e:
            raise Changed("the format has changed") from e


def cve_rec(j):
    """CVE.org 的一份记录"""
    m, c = j["cveMetadata"], j["containers"]["cna"]
    pairs, rng, pkg, score, vec = [], [], {}, None, ""
    for a in c.get("affected") or ():
        v, p, L = a.get("vendor") or "", a.get("product") or "", []
        pairs.append((v, p))
        k = re.match(r"pkg:(deb|rpm)/[a-z0-9.\-]+/([a-z0-9][a-z0-9+.\-]{1,60})(?:$|[@?])", str(a.get("packageURL") or ""))
        if k:
            pkg[p] = [k.group(1), k.group(2)]
        for x in a.get("versions") or ():
            if x.get("status") != "affected":
                continue
            lo, hi, he = str(x.get("version") or ""), x.get("lessThan"), x.get("lessThanOrEqual")
            if hi or he:
                L.append({"lo": lo if vparts(lo) and vcmp(lo, hi or he) != 0 else "", "hi": str(hi or he).rstrip("*"), "inc": not hi})
            elif ranges_text(lo):
                L.append(ranges_text(lo))
            elif re.fullmatch(r"v?[\d.]+(\s?\w+)?", lo) and ".x" not in lo:
                L.append({"lo": lo, "hi": "", "one": True})
            else:
                L.append({"lo": "?", "hi": "?"})           # 看不懂的写法：留着，判断时算“不确定”
        rng.append((v, p, L))
    for box in [c] + list(j["containers"].get("adp") or ()):
        for x in box.get("metrics") or ():
            for k in ("cvssV3_1", "cvssV4_0", "cvssV3_0"):
                if isinstance(x.get(k), dict) and x[k].get("baseScore") is not None:
                    if float(x[k]["baseScore"]) >= (score or 0):
                        score, vec = float(x[k]["baseScore"]), str(x[k].get("vectorString") or "")
    text = lambda k: " ".join(re.sub(r"\s+", " ", str(s.get("value") or "")) for s in c.get(k) or () if str(s.get("lang", "en")).lower().startswith("en")).strip()[:700]       # noqa: E731
    return {"id": m["cveId"], "pub": (m.get("datePublished") or "")[:10], "score": score, "vec": vec, "dead": m.get("state") == "REJECTED", "desc": text("descriptions"), "pairs": pairs, "rng": rng,
            "refs": [(r["url"], r.get("tags") or []) for r in c.get("references") or () if r.get("url")][:30], "sol": text("solutions"), "work": text("workarounds"), "pkg": pkg}


def packages(since, now, end=None):
    """更新包每小时出一份，一页 100 份只有四天左右：一页一页往回翻，翻过要的那一天为止。→ {日期: (时间, 网址)}"""
    day = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))           # noqa: E731
    pick, seen, first = {}, set(), day(since - 86400)
    for page in range(1, 13):
        if end and time.time() > end:
            raise TimeoutError("the download took too long")
        try:
            assets = {a["name"]: a["browser_download_url"] for r in json.loads(_get(CVE + (f"&page={page}" if page > 1 else ""))) for a in r["assets"]}
        except (KeyError, TypeError) as e:
            raise Changed("the format has changed") from e
        days = set()
        for n, u in sorted(assets.items()):
            m = re.fullmatch(r"(\d{4}-\d\d-\d\d)_delta_CVEs_at_(end_of_day|\d{4}Z)\.zip", n)
            if m:
                days.add((m.group(1), m.group(2)))
                if first <= m.group(1) <= day(now) and (m.group(2) == "end_of_day" or not pick.get(m.group(1), ("",))[0].startswith("end") and m.group(2) > pick.get(m.group(1), ("",))[0]):
                    pick[m.group(1)] = (m.group(2), u)
        if not days - seen or min(days)[0] < first:          # 翻到底了，或者翻过了
            break
        seen |= days
    if not pick:
        raise Changed("no update packages found")
    return pick


def read_package(url, prods, known=()):
    """一包更新 → 我们关心的记录。一天几千份：文字里没有我们产品的不解析，只抽几份看格式有没有变"""
    n = tried = bad = 0
    out, groups = [], [[t.encode() for t in w.split()] for c in prods for w in c["words"]]
    with zipfile.ZipFile(io.BytesIO(_get(url))) as z:
        for name in z.namelist():
            i = ID.search(name)
            if not i or not name.endswith(".json") or z.getinfo(name).file_size >= 5 * 1024 * 1024:
                continue
            b = z.read(name)
            low, n = b.lower(), n + 1
            ours = i.group() in known or any(all(t in low for t in g) for g in groups)
            if ours or n % 50 == 1:
                tried += 1
                try:
                    r = cve_rec(json.loads(b))
                    if ours:
                        out.append(r)
                except (KeyError, TypeError, AttributeError, ValueError):
                    bad += b"REJECTED" not in b[:600]
    if tried and bad > .5 * tried:
        raise Changed("the format has changed")
    return out


# =========================================================================== 一轮
def _merge(items, r, prods):
    """把一份记录并进 {CVE: 我们关心的内容}。已经有的内容不会被空的盖掉"""
    if r["dead"]:
        if (items.get(r["id"]) or {}).get("held"):          # 已经提醒过的：来源撤回也不会自己消失，等人确认（blrules 规则 4）
            items[r["id"]]["dead"] = 1
        else:
            items.pop(r["id"], None)
        return
    hit = match(prods, r["pairs"], r["desc"])
    o = items.get(r["id"])
    if not hit and not o:
        return
    o = items.setdefault(r["id"], {"id": r["id"], "prod": {}, "refs": []})
    for name, sure, seen in hit:
        q = o["prod"].setdefault(name, {"sure": False, "rng": []})
        if "main" not in q:                                         # 旧写法：零件和主产品的版本混在一起，重新来
            q.update(main=False, rng=[])
        q["sure"] = q["sure"] or sure
        c, L, side = next(c for c in prods if c["name"] == name), [], {}
        for v, p, rr in r["rng"]:
            n = norm(f"{v} {p}")
            if any(_has(w, n) for w in c["words"]) and not any(_has(w, n) for w in c["not"]):
                t = apart(c, v, p)
                if t:
                    side.setdefault(t, []).extend(rr)
                    if (r.get("pkg") or {}).get(p):
                        q.setdefault("pkg", {})[t] = r["pkg"][p]
                else:
                    q["main"] = True
                    L += rr
        if any(x.get("hi") and x["hi"] != "?" for x in L) or not q["rng"]:
            q["rng"] = L[:40]
        for t, rr in list(side.items())[:6]:
            have = q.setdefault("part", {})
            if any(x.get("hi") and x["hi"] != "?" for x in rr) or not have.get(t):
                have[t] = rr[:20]
        if not q.get("part") or q["main"]:
            q["txt"] = told(r["desc"], c) or q.get("txt") or []
    for k in ("desc", "sol", "work", "pub"):
        o[k] = r[k] or o.get(k, "")
    if r["score"] is not None and re.fullmatch(r"CVSS:[34]\.\d(/[A-Z]{1,3}:[A-Z]{1,8})+", r.get("vec") or "") and (r["score"] >= (o.get("score") or 0) or not o.get("vec")):
        o["vec"] = r["vec"]
    if r["score"] is not None:
        o["score"] = max(r["score"], o.get("score") or 0)              # 来源后来调低，不跟着降
    have = {u for u, _ in o["refs"]}
    o["refs"] = (o["refs"] + [x for x in r["refs"] if x[0] not in have])[:40]


def behind(st, watch):
    """还有没有要往回看的：第一次、加了新产品、换了写法、或上次没读完"""
    want, src = {c["name"] for c in catalog(watch)} | {f"format {FMT}"}, (st or {}).get("src") or {}
    return bool(want - set((src.get("nvd") or {}).get("back") or ()) or want - set((src.get("cve") or {}).get("back") or ()))


def update(old, watch, now=None, limit=480, wait=7):
    """→ 新的一份 {"src", "items", "watch", "t"}。每个来源自己成功或失败；失败的保留上一份，下次从断的地方接着补。
    limit 要比 blmgr.STUCK 短，不然会被当成卡住"""
    now, end = now or time.time(), time.time() + limit
    old = old or {}
    prods, names = catalog(watch), sorted(c["name"] for c in catalog(watch))
    want = names + [f"format {FMT}"]
    src = {k: dict((old.get("src") or {}).get(k) or {}) for k in SOURCES}
    lack = lambda k: bool(set(want) - set(src[k].get("back") or ()))          # noqa: E731  第一次，或加了新产品：往回看
    day = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))                # noqa: E731
    items = {k: json.loads(json.dumps(v)) for k, v in (old.get("items") or {}).items()}
    for o in items.values():
        o["prod"] = {n: q for n, q in o["prod"].items() if n in names}
    kev = None

    def tried(k, fn):
        try:
            fn()
            src[k].update(ok=round(now), err="")
            return True
        except Exception as e:  # noqa  一个来源坏了只影响它自己
            why = str(e) if isinstance(e, (Changed, TimeoutError)) else f"HTTP {e.code}" if hasattr(e, "code") else type(getattr(e, "reason", e)).__name__
            src[k]["err"] = (why or type(e).__name__)[:120]
            return False
        finally:
            src[k]["t"] = round(now)

    def f_kev():
        nonlocal kev
        kev = get_kev(src["kev"].get("n"))
        src["kev"]["n"] = len(kev)

    def f_nvd():
        s = src["nvd"]
        up = s.get("upto") or now - 2 * 86400
        try:                                                        # 最近的先拿，往回看的慢慢补
            for _, L in get_nvd(up - 7200, now, False, wait, end):
                for r in L:
                    _merge(items, r, prods)
        except Changed:
            raise
        except Exception:  # noqa
            if now - up > 7 * 86400:
                raise
            for r in get_nvd_file():
                _merge(items, r, prods)
        s["upto"] = round(now)
        if lack("nvd"):
            at = s.get("at") or {}
            if at.get("want") != want or now - at.get("to", 0) > 7 * 86400:
                at = {"want": want, "to": round(now), "at": [0, 0]}
            s["at"] = at
            time.sleep(wait)
            for p, L in get_nvd(at["to"] - LOOK * 86400, at["to"], True, wait, end, tuple(at["at"])):
                for r in L:
                    _merge(items, r, prods)
                at["at"] = list(p)
            s["back"] = want
            s.pop("at", None)

    def f_cve():
        s = src["cve"]
        if lack("cve") and s.get("for") != want:
            s.update({"for": want, "days": []})
        have = set(s.get("days") or ())
        gaps = [n for n in range(1, 31) if day(now - n * 86400) not in have]            # 哪几天还没读到
        pick = packages(now - (max(gaps) if gaps else 0) * 86400 + 86400, now, end)
        for d in sorted(pick, reverse=True):                          # 新的先读；同一个漏洞只用最新那天写的
            if d in have:
                continue
            if time.time() > end:
                raise TimeoutError(SLOW)
            for r in read_package(pick[d][1], prods, items):
                if (items.get(r["id"]) or {}).get("cv", "") <= d:
                    _merge(items, r, prods)
                    if r["id"] in items:
                        items[r["id"]]["cv"] = d
            if pick[d][0] == "end_of_day":
                have.add(d)
                s["days"] = sorted(have)[-40:]
        s.update(back=want, upto=round(now))
    tried("kev", f_kev)
    a = tried("nvd", f_nvd)
    b = tried("cve", f_cve)
    for i, k in (kev or {}).items():           # KEV 每次都是整份，全部重新比对
        hit = match(prods, [(k["v"], k["p"])], f"{k['name']} {k['desc']}")
        if not hit and i not in items:
            continue
        o = items.setdefault(i, {"id": i, "prod": {}, "refs": [], "desc": k["desc"], "sol": "", "work": "", "pub": k["added"]})
        o["kev"] = {x: k[x] for x in ("added", "act", "due", "ransom", "name")}
        for u in re.findall(r"https?://[^\s;,]+", k["notes"]):
            if u not in {x for x, _ in o["refs"]} and "nvd.nist.gov" not in u and "/directives/" not in u:
                o["refs"].append((u, ["Vendor Advisory"]))
        for name, sure, _ in hit:
            q = o["prod"].setdefault(name, {"sure": False, "rng": [], "main": False})
            q["sure"] = q["sure"] or sure
            t = apart(next(c for c in prods if c["name"] == name), k["v"], k["p"]) if sure else ""
            if t:
                q.setdefault("part", {}).setdefault(t, [])
            elif "main" in q:
                q["main"] = True
    keep = time.strftime("%Y-%m-%d", time.gmtime(now - 400 * 86400))
    first = old.get("first") or round(now)
    for i, o in list(items.items()):
        if not o["prod"] or not o.get("kev") and not o.get("held") and (o.get("pub") or "9") < keep:
            del items[i]
            continue
        o.setdefault("seen", round(now))
    done = set(names) if (a or b) and kev is not None else set(old.get("watch") or ())           # 往回看没成功，下次再来
    return {"t": round(now), "first": first, "src": src, "items": items, "watch": sorted(done & set(names))}


# =========================================================================== 判断和解决方法
def partly(q):
    """名单只写了零件（或同厂商的别的产品），没有写我们的主产品 → 那些名称"""
    return list(q["part"]) if q.get("part") and not q.get("main") else []


def ended(c, ver):
    """这条版本线官方已经不支援了：厂商的名单常常不再写它，“没写”不等于“没事”"""
    return any((ver + ".").startswith(p + ".") and d < time.strftime("%Y-%m-%d") for p, d, _ in SUPPORT.get(c["name"], ()))


def verdict(ver, q, c):
    """一个版本：yes / no / unsure。没有把握就是 unsure"""
    if partly(q) or "main" not in q and c["name"] in LOOSE:
        return "unsure"
    if not q.get("rng"):
        return "yes" if affected(ver, q.get("txt") or ()) == "yes" else "unsure"
    s = affected(ver, q["rng"])
    return "unsure" if s == "no" and ended(c, ver) and all(r.get("lo") and vcmp(ver, r["lo"]) == -1 for r in q["rng"]) else s


def judge(o, prods):
    """→ [(产品, yes / no / unsure / unknown, 我们的版本)]。unknown = 还没填版本"""
    out = []
    for c in prods:
        q = o["prod"].get(c["name"])
        if not q:
            continue
        L = [(verdict(v, q, c), v) for v in c["ver"]]
        if not L:
            out.append((c, "unknown", ""))
        else:
            s = next((s for s in ("yes", "unsure", "no") if any(x[0] == s for x in L)))
            h = (o.get("held") or {}).get(c["name"])
            if h and s != "yes" and h[1] == ", ".join(c["ver"]) and (h[0] == "yes" or s == "no"):
                out.append((c, h[0], h[1]))                 # 版本没换，是来源改口：照旧列着
                continue
            out.append((c, s, ", ".join(v for x, v in L if x == s)))
    return out


def hold(st, L):
    """记下已经给人看过的判断。以后来源改口、撤回，都不会让它变小或消失；升级了版本、或人标记处理好了才会。→ 有没有改"""
    ch = False
    for x in L:
        if x["kind"] in ("exploited", "severe"):
            for c, s, _ in x["who"]:
                v = ", ".join(c["ver"])
                if s == "yes" or x["kind"] == "exploited" and s == "unsure":
                    h = st["items"][x["id"]].setdefault("held", {})
                    if h.get(c["name"]) != [s, v]:
                        h[c["name"]], ch = [s, v], True
    return ch


def recanted(x):
    """来源现在说的比之前轻，或撤回了 → 一句话"""
    if x["o"].get("dead"):
        return "; the source has withdrawn this entry, mark it as done once checked"
    for c, s, _ in x["who"]:
        q = [verdict(v, x["o"]["prod"][c["name"]], c) for v in c["ver"]]
        if q and (x["o"].get("held") or {}).get(c["name"], [""])[0] == s and s not in q and "yes" not in q:
            return "; the source now says something milder, mark it as done once checked"
    return ""


def fixes(o, name, ver=""):
    """来源写明的修复版本；有填版本就先放同一条线的"""
    q = o["prod"].get(name) or {}
    L = [r for r in q.get("rng") or () if r.get("hi") and r["hi"] != "?" and not r.get("inc")] or [r for r in q.get("txt") or () if not r.get("inc")]
    if ver:
        mine = [r for r in L if affected(ver.split(",")[0], [r]) == "yes"]
        L = mine or L
    return list(dict.fromkeys(r["hi"].strip() for r in L))[:5]


def both(L, word="and"):
    L = list(L)
    return f"{', '.join(L[:-1])} {word} {L[-1]}" if len(L) > 1 else "".join(L)


def span(R):
    """哪些版本中招，一句话：9.1 before 9.1.2, 8.0 before 8.0 U3m。没有写就是空的"""
    out, one = [], []
    for r in R or ():
        lo, hi = re.sub(r"(\.x)+$", "", str(r.get("lo") or "").strip()), str(r.get("hi") or "").strip()
        lo = "" if lo in ("0", "0.0", "-", "*", "?", "n/a") else lo
        if hi and hi != "?":
            out.append((lo + (" to " if r.get("inc") else " before ") if lo else "up to " if r.get("inc") else "before ") + hi)
        elif lo and r.get("one"):
            one.append(lo)
        elif lo and not hi:
            out.append(lo + " and later")
    out, one = list(dict.fromkeys(out)), list(dict.fromkeys(one))
    more = [f"{len(out) - 5} more ranges"] if len(out) > 5 else []
    return ", ".join(out[:5] + more + (one if len(one) < 4 else [f"{len(one)} single builds"]))


def range_of(o, c):
    """我们这个产品（或它的零件）中招的版本，一句话"""
    q = o["prod"][c["name"]]
    if partly(q):
        L = [(n, s) for n, s in ((n, span(q["part"][n])) for n in partly(q)) if s]
        return L[0][1] if len(L) == 1 else "; ".join(f"{n} {s}" for n, s in L)
    return span(q.get("rng")) or span(q.get("txt"))


def host(u):
    """网址 → 注册的域名（最后两段）；看不懂就空"""
    try:
        return ".".join((urllib.parse.urlsplit(u).hostname or "").lower().split(".")[-2:])
    except ValueError:
        return ""


def solution(o, c, ver=""):
    """→ {"fix", "sure", "work", "links", "steps"}。没有写明就说没有"""
    q, note, side, steps = o["prod"][c["name"]], NOTES.get(o.get("id")) or {}, partly(o["prod"][c["name"]]), list(c["steps"])
    fx = fixes(o, c["name"], ver)
    last = [r["hi"] for r in q["rng"] if r.get("inc") and r.get("hi")]
    if note.get("fix"):
        fix, sure = note["fix"], True
    elif side:
        L = [(n, list(dict.fromkeys(r["hi"] for r in q["part"][n] if r.get("hi") and r["hi"] != "?" and not r.get("inc")))) for n in side]
        L, fx = [(n, v) for n, v in L if v], []
        fix, sure = ("Update " + both(f"{n} to {both(v, 'or')} or later" for n, v in L) + ".", True) if L else ("The vendor says: " + o["sol"][:400], True) if o.get("sol") else (
            "The record does not say which version has the fix. Look at the vendor's page first.", False)
    elif fx:
        fix, sure = (f"Upgrade to {fx[0]} or later." if len(fx) == 1 else f"Fixed in {both(fx)}. Take the one for our version line."), True
    elif o.get("sol"):
        fix, sure = "The vendor says: " + o["sol"][:400], True
    elif last:
        fix, sure = f"Versions up to {last[0]} are affected. Fixed version not stated. Take the latest release and confirm on the vendor's page.", False
    else:
        fix, sure = "The record does not say which version has the fix. Look at the vendor's page first.", False
    if fx and not note.get("fix") and o.get("sol") and not any(x in o["sol"] for x in fx):
        fix += " The vendor adds: " + o["sol"][:300]
    good = lambda u: re.match(r"https?://[^\s\"'<>]+$", u)            # noqa: E731
    kind = lambda t: {x.lower().replace("-", " ") for x in t or ()}     # noqa: E731
    home = host(c["link"])
    code = lambda u: re.search(r"[?;]a=|/commit/|/pull/|//git\.", u)    # noqa: E731  程式码的改动，看了也没有用处，放最后
    refs = [u for u, t in o["refs"] if good(u) and "vendor advisory" in kind(t)] + [u for u, _ in o["refs"] if good(u) and home and host(u) == home and not code(u)]
    refs += [u for u, t in o["refs"] if good(u) and kind(t) & {"mitigation", "release notes", "patch"} and not code(u)]
    links = list(dict.fromkeys(refs))[:3]
    links += [c["link"]] if c["link"] and c["link"] not in links else []
    links = links or [u for u, _ in o["refs"] if good(u)][:1]
    if note.get("check"):
        steps[0] = note["check"]
    elif side:                                                          # 零件：先看有没有装、是什么版本
        pk = [q.get("pkg", {}).get(n) for n in side]
        steps[0] = (("On each node run: " if c["name"] == "Proxmox VE" else "On the server run: ") + "; ".join(("dpkg-query -W " if k == "deb" else "rpm -q ") + n for k, n in pk) if all(pk)
                    else f"Find out if we have {both(side, 'or')}, and which version. The vendor's page says where to look.")
        if not all(pk):
            steps[2] = f"Update {both(side)} as the vendor's page describes."
    return {"fix": fix, "sure": sure, "work": (o.get("work") or note.get("work") or "")[:500], "links": links, "steps": steps, "after": note.get("after", ""), "src": note.get("src", "")}


def fresh_text(st, now=None):
    """资料新不新。→ (可信吗, 一句话)"""
    now = now or time.time()
    src = (st or {}).get("src") or {}
    if not st or not any(s.get("ok") for s in src.values()):
        return False, "Vulnerability list not downloaded yet."
    late = [k for k in SOURCES if now - (src.get(k, {}).get("ok") or 0) > STALE[k] * 86400]
    old = {k: (f"last good copy {time.strftime('%d %b %H:%M', time.localtime(src[k]['ok']))}" if src.get(k, {}).get("ok") else "never downloaded") for k in late}
    if "kev" in late or {"nvd", "cve"} <= set(late):
        return False, "The vulnerability data is out of date, so new problems may be missing: " + "; ".join(f"{SOURCES[k]}, {old[k]}" for k in late) + "."
    if late:
        return True, f"{SOURCES[late[0]]} is not answering ({old[late[0]]}). The other sources cover for it."
    return True, "All sources are up to date."


HEAVY = {"unscored": 0, "severe": 1, "exploited": 2}


def current(st, watch, done, severe=9.0):
    """现在要给人看的：[{id, o, who:[(产品, 判断, 版本)], "kind": exploited / severe / unscored / other / clear / done}]，要紧的在前。unscored = 还没有人打分，不代表不严重"""
    prods, out = catalog(watch), []
    for i, o in ((st or {}).get("items") or {}).items():
        try:
            who = judge(o, prods)
        except (KeyError, TypeError, AttributeError, ValueError):       # 一条资料的格式不对，只跳过这一条
            continue
        if not who:
            continue
        open_ = [w for w in who if w[1] != "no"]
        kind = "clear" if not open_ else "exploited" if o.get("kev") else "severe" if (o.get("score") or 0) >= severe else "unscored" if o.get("score") is None else "other"
        d = done.get(i, None)
        if d is not None and HEAVY.get(kind, 0) <= HEAVY.get(d.partition(",")[0].strip(), 1):       # 处理过之后才打分、才有黑客在用：再提醒一次
            kind = "done"
        out.append({"id": i, "o": o, "who": open_ or who, "kind": kind, "yes": any(w[1] == "yes" for w in who), "sure": any(o["prod"][w[0]["name"]]["sure"] for w in who),
                    "new": (o.get("kev") or {}).get("added") or o.get("pub") or ""})
    order = {"exploited": 0, "severe": 1, "unscored": 2, "other": 3, "clear": 4, "done": 5}
    out.sort(key=lambda x: x["new"], reverse=True)
    return sorted(out, key=lambda x: (order[x["kind"]], not x["yes"]))


def words(x):
    """一句话：哪个产品、我们中不中"""
    c, st, ver = next((w for w in x["who"] if w[1] == "yes"), x["who"][0])
    q, r = x["o"]["prod"][c["name"]], range_of(x["o"], c)
    t = {"yes": f"our version {ver} is affected", "unsure": f"cannot tell if our version {ver} is affected, pls check", "no": f"our version {ver} is not affected",
         "unknown": "our version is not filled in"}[st]
    if partly(q):
        t = f"it is in {both(partly(q))}, which has its own version number. Check if we have it"
    elif st == "unsure" and any(ended(c, v) for v in ver.split(", ")) and affected(ver.split(", ")[0], q["rng"]) == "no":
        t = f"our version {ver} is no longer supported, and the vendor does not say if it is affected. Better treat it as affected"
    if r and st != "yes" and st != "no":
        t += f". Affected: {r}"
    if not q["sure"]:
        t += "; the match is by description only"
    t += recanted(x)
    return c, ver, t


# =========================================================================== 对我们有多大影响、怎么预防
PUBLIC = ("SmarterMail", "PowerDNS Authoritative", "Barracuda Email Security Gateway")        # 工作本身就要对外的
FIRST = PUBLIC + ("PowerDNS Recursor",)                                                     # 邮件和 DNS 先看
BACK = {
    "SmarterMail": "Install the old build again and put the copied settings folder back. Can also go back to the VM snapshot, but mail received after the snapshot will be lost.",
    "PowerDNS Authoritative": "Install the earlier package version again. Put the database backup back only if the new version changed the tables.",
    "PowerDNS Recursor": "Install the earlier package version again and put the configuration copy back.",
    "VMware vCenter": "Go back to the snapshot of the vCenter VM, or restore the file-based backup to a new appliance.",
    "VMware ESXi": "Restart the host and press Shift+R at the start screen to choose the version from before.",
    "Proxmox VE": "Start the node with the older kernel from the boot menu. Packages cannot simply be taken back, so finish and check one node before the next.",
    "Veeam Backup & Replication": "Cannot downgrade. Install the old version again and restore the configuration backup.",
    "cPanel & WHM": "Downgrade is not supported. Go back to the VM snapshot.",
    "Barracuda Email Security Gateway": "Use Revert on the Firmware Update page.",
    "SolarWinds": "Put the VM snapshot and the database backup back together.",
    "Zabbix": "Install the earlier packages and put the database backup back together.",
}
# 官方写的支援结束日（2026-12-24 查过）：Veeam 产品周期页、PowerDNS 文件、Broadcom 415405、Proxmox 官方论坛。带 ~ 的是官方自己写的大约
SUPPORT = {
    "Veeam Backup & Replication": (("11", "2024-02-29", ""), ("12", "2027-02-28", ""), ("13", "2028-11-30", "")),
    "PowerDNS Authoritative": (("4.7", "2025-08-31", ""), ("4.8", "2026-06-30", ""), ("4.9", "2026-09-30", "~"), ("5.0", "2027-03-31", "~"), ("5.1", "2028-01-31", "~")),
    "VMware vCenter": (("6", "2022-10-15", ""), ("7", "2025-10-02", "")),
    "VMware ESXi": (("6", "2022-10-15", ""), ("7", "2025-10-02", "")),
    "Proxmox VE": (("7", "2024-07-31", ""), ("8", "2026-08-31", "")),
}


def support(watch, now, ahead=180):
    """填了版本、而且官方支援已经结束或半年内结束的 → [(产品, 版本, 日期, 大约吗, 已经过了吗)]"""
    out, day, far = [], time.strftime("%Y-%m-%d", time.localtime(now)), time.strftime("%Y-%m-%d", time.localtime(now + ahead * 86400))
    for c in catalog(watch):
        for v in c["ver"]:
            for p, d, about in SUPPORT.get(c["name"], ()):
                if (v + ".").startswith(p + ".") and d <= far:
                    out.append((c["name"], v, d, bool(about), d < day))
    return out


def meaning(vec):
    """CVSS 向量 → (怎样打进来, 会怎样)。没有就说没有，不猜"""
    d = dict(x.split(":", 1) for x in (vec or "").split("/")[1:] if ":" in x)
    if not d:
        return "", ""
    how = {"N": "Over the network", "A": "From the same network", "L": "Only from an account on the server itself", "P": "Only with physical access"}.get(d.get("AV"), "")
    how += {"N": ", without signing in", "L": ", with any normal account", "H": ", with an administrator account"}.get(d.get("PR"), "")
    if d.get("UI") in ("R", "P", "A"):
        how += ", and somebody has to open or click something"
    c, i, a = (d.get(k) or d.get("V" + k) for k in "CIA")
    w = [t for x, t in ((c, "read everything on it"), (i, "change anything on it"), (a, "stop it")) if x == "H"]
    if len(w) == 3:
        res = "take full control of the server"
    else:
        w = w or [t for x, t in ((c, "read some data"), (i, "change some data"), (a, "slow it down")) if x == "L"]
        res = " and ".join([", ".join(w[:-1]), w[-1]] if len(w) > 1 else w)
    return how, res


def brief(vec):
    """跟 meaning 一样，讲得更短：No login needed. Attacker can take full control of the server"""
    d, (how, res) = dict(x.split(":", 1) for x in (vec or "").split("/")[1:] if ":" in x), meaning(vec)
    if not how or not res:
        return ""
    who = {"A": "Attacker on the same network", "L": "Attacker with an account on the server", "P": "Attacker standing at the server"}.get(d.get("AV"), "Attacker")
    need = {"N": "No login needed", "L": "Needs a normal account", "H": "Needs an administrator account"}.get(d.get("PR"), "") if d.get("AV") == "N" else ""
    return (need + ". " if need else "") + f"{who} can {res}" + (" once somebody opens or clicks something" if d.get("UI") in ("R", "P", "A") else "")


def exposed(name, own=None):
    """外面连得到吗：True / False / None（没填，不猜）。对外服务的产品本来就连得到"""
    v = next((v.strip().lower() for k, v in (own or {}).items() if k.lower() == name.lower()), "")
    return True if v == "yes" else False if v == "no" else True if name in PUBLIC else None


def risk(x, own=None):
    """真正的风险，不是只看分数：有人在用、我们中招、外面连得到、不用登录、邮件和 DNS"""
    v, c = x["o"].get("vec") or "", x["who"][0][0]["name"]
    return (4 * bool(x["o"].get("kev")) + 3 * x["yes"] + 2 * (exposed(c, own) is True) - 1 * (exposed(c, own) is False) + ("/AV:N" in v) + ("/PR:N" in v) + (c in FIRST) + (x["o"].get("score") or 0) / 10)


def plan(x, own=None):
    """一个漏洞 → 给人看的一份预防方案 [(小标题, 内容)]。资料没写的就说没写"""
    c, ver, t = words(x)
    o, s = x["o"], solution(x["o"], c, ver)
    how, res = meaning(o.get("vec"))
    kv, ex = o.get("kev") or {}, exposed(c["name"], own)
    out = [("For us", t[0].upper() + t[1:] + ("" if t.endswith(".") else ".")),
           ("What it allows", (f"{how}, an attacker can {res}." if how and res else "Not stated in a standard form. See the description.")),
           ("Being attacked", (f"Yes, on the CISA list since {kv['added']}" + (", also for ransomware" if kv.get("ransom") else "") + ".") if kv else "Not reported so far."),
           ("Reachable from the internet", {True: "Yes" + ("." if c["name"] not in PUBLIC else ", public service."), False: "No, as filled in below.", None: "Not set yet. Set it below under Reachable from the internet."}[ex]),
           ("Fix", s["fix"] + (f" ({s['src']})" if s["src"] else "")),
           ("Until the upgrade", s["work"] if s["work"] else "No workaround given. In general, allow the admin page from office and VPN only.")]
    out += [(k, v) for k, v in zip(("Check the version", "Back up first", "Upgrade", "Check afterwards"), s["steps"])]
    if s["after"]:
        out.append(("Also check", s["after"]))
    out.append(("If it goes wrong", BACK.get(c["name"], "Go back to the backup or snapshot taken before.")))
    return out, s["links"], s["sure"]


def found(L, st, days=14):
    """要发告警的：黑客已经在用的。第一次启用时，很久以前就在名单上的只在网页列出，不发"""
    cut = time.strftime("%Y-%m-%d", time.gmtime(((st or {}).get("first") or 0) - days * 86400))
    f = {}
    for x in L:
        if x["kind"] == "exploited" and (x["yes"] or x["new"] >= cut):
            c, ver, t = words(x)
            s = solution(x["o"], c, ver)
            f["cve|" + x["id"]] = (c["name"], "bad" if x["yes"] else "warn", f"{x['id']} is being used in attacks; {t}. {s['fix']}"
                                   + (f" Until then: {s['work'][:200]}" if s["work"] else "") + (f" {s['links'][0]}" if s["links"] else ""))
    return f
