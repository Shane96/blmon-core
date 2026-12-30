#!/usr/bin/env python3
"""
blguard.py - Security 页（v4.6）：DNS 像不像被攻击、漏洞、相似域名、没人要的记录、不同国家、登录页和证书变化。
资料由 blmond.py 写在 security.json / cve.json，这里只读。标记“看过了 / 是我们改的 / 处理好了”和产品版本写进 blmon.ini，走 Settings 同一套（备份、记录、可还原）。
"""
import re
import time

import blcve
import blmon
import blpages
import blreport
import blsec

ui = None                # webui 模块，由 webui.py 设置
SECS = ("security.known", "security.done", "security.pages", "security.products")
PNAME = r"[A-Za-z0-9][A-Za-z0-9 .&+()\-]{1,59}"
PVER = r"[A-Za-z0-9 .,()\-]{0,120}"


def store(cfg):
    return ui.SETTINGS_PAGES["/settings/servers"](cfg)


def data(v):
    if not hasattr(v, "_sec"):
        v._sec = (blsec.load(v.core, "security"), blsec.load(v.core, "cve"))
    return v._sec


def rows(v):
    """[(哪一项, 一句话, 级别)]；设置读不到或检查没开就是空的"""
    x = blpages.ext(v.cfg)
    if not x:
        return []
    if not hasattr(v, "_secrows"):
        s, c = data(v)
        v._secrows = blsec.lines(v.core, v.state, x, v.now, s, c)[0]
    return v._secrows


def when(t):
    return time.strftime("%d %b %Y", time.localtime(t))


def note(s, every):
    """这一块多久查一次、上次什么时候、现在有没有出错"""
    t = f"checked {ui.ago(time.time() - s['t'])} ago, {every}" if s.get("t") else every
    return t


def trouble(s):
    return f'<div class="in"><p class="muted" style="margin:0">The last check did not finish ({ui.esc(s["err"])}). {"Showing the result before it. " if s.get("t") else ""}It is tried again by itself.</p></div>' if s.get("err") else ""


# =========================================================================== 漏洞
VERDICT = {"yes": ("Affected", "bad"), "unsure": ("Please check", "warn"), "unknown": ("Version not given", "warn"), "no": ("Not affected", "ok")}


def cve_line(v, sess, i, off, own=None):
    e, o = ui.esc, i["o"]
    c, ver, t = blcve.words(i)
    st = next(w[1] for w in i["who"] if w[0]["name"] == c["name"])
    names = ", ".join(w[0]["name"] for w in i["who"])
    kv = o.get("kev") or {}
    facts = [f"severity {o['score']:g} of 10" if o.get("score") else "", f"published {o['pub']}" if o.get("pub") else ""]
    head, desc = (kv.get("name") or o.get("desc") or "")[:140], o.get("desc", "")[:600]
    small = ", ".join(f for f in facts if f)
    out = ([f"<p>{e(desc)}</p>"] if desc != head else []) + [f'<p class="muted">{e(small[:1].upper() + small[1:])}{"" if names == c["name"] else ". Also for " + e(names)}.</p>']
    P, links, _ = blcve.plan(i, own)
    out.append('<dl class="kv2">' + "".join(f"<dt>{e(k)}</dt><dd>{e(x)}</dd>" for k, x in P) + "</dl>")
    out.append("<p>" + " · ".join(f'<a href="{e(u)}" target="_blank" rel="noopener noreferrer">{e(re.sub(r"^https?://(www[.])?", "", u)[:60])}</a>' for u in links) + "</p>")
    if not off:
        out.append("<p>" + blpages.post(sess, "/security", "Done or not relevant", "sec", do="done", id=i["id"], kind=i["kind"]) + "</p>")
    word, k = VERDICT[st]
    mark = "Attacked" if kv else "Not scored" if i["kind"] == "unscored" else "Severe"
    return (f'<details class="prob ln" data-k="{e(i["id"])}"><summary><i class="{"bad" if i["yes"] and kv else "warn"}">{mark}</i><b>{e(c["name"])}</b>'
            f'<span>{e(i["id"])}: {e(head)}</span><em>{e(word)}</em></summary><div class="x">{"".join(out)}</div></details>')


def cve_card(v, sess, x, off):
    _, c = data(v)
    s = x.sec
    if not s.cve:
        return ""
    e, L = ui.esc, sorted(blcve.current(c, s.products, s.done, s.severe), key=lambda i: -blcve.risk(i, s.exposed))
    good, text = blcve.fresh_text(c, v.now)
    cut = time.strftime("%Y-%m-%d", time.gmtime(v.now - 30 * 86400))
    hot = [i for i in L if i["kind"] in ("exploited", "severe") and (i["yes"] or i["new"] >= cut)]
    old = [i for i in L if i["kind"] in ("exploited", "severe") and i not in hot]
    n = lambda k: sum(i["kind"] == k for i in L)                       # noqa: E731
    out = "" if good and "not answering" not in text else f'<div class="in"><div class="msg {"err" if not good else ""}" style="margin:0">{e(text)}</div></div>'
    out += "".join(cve_line(v, sess, i, off, s.exposed) for i in hot[:60]) or (f'<div class="in none">Nothing new for our products in the last 30 days{"" if not old else ", but see the older ones below"}.</div>' if good else "")
    if old:
        out += (f'<details class="more" data-k="cveold"><summary>{blreport.plural(len(old), "older one")} to check once, because no version is filled in below</summary>' + "".join(cve_line(v, sess, i, off, s.exposed) for i in old[:200]) + "</details>")
    un = [i for i in L if i["kind"] == "unscored" and (i["yes"] or i["new"] >= cut)]
    if un:
        out += (f'<details class="more" data-k="cveun"{" open" if any(i["yes"] for i in un) else ""}><summary>{len(un)} new without a score yet</summary>' + "".join(cve_line(v, sess, i, off, s.exposed) for i in un[:60]) + "</details>")
    src = "; ".join(f"{blcve.SOURCES[k]}: " + (f"{ui.when(q['ok'])}" if q.get("ok") else "not yet") + (f" (now failing: {q['err']})" if q.get("err") else "") for k, q in ((k, (c.get("src") or {}).get(k) or {}) for k in blcve.SOURCES))
    out += f'<div class="in hint">Last good download. {e(src)}. Less serious ones ({n("other")}) are not shown; {n("clear")} do not affect our versions; {n("done")} marked as done.</div>'
    return f'<div id="cve">{blpages.card("Vulnerabilities in our products", out, f"{len(hot)} to look at", pad=False)}</div>'


def product_card(v, sess, x, off):
    """产品和版本：直接在这里改"""
    if not x.sec.cve:
        return ""
    e = ui.esc
    _, c = data(v)
    cnt = {}
    for i in blcve.current(c, x.sec.products, x.sec.done, x.sec.severe):
        if i["kind"] in ("exploited", "severe"):
            for w in i["who"]:
                cnt[w[0]["name"]] = cnt.get(w[0]["name"], 0) + 1
    csrf = f'<input type="hidden" name="csrf" value="{e(sess["csrf"])}">'
    R = []
    for k, ver in sorted(x.sec.products.items(), key=lambda p: (p[1].lower() in ("off", "no"), p[0].lower())):
        gone = ver.lower() in ("off", "no")
        f = (f'<form method="post" action="/security" class="pv">{csrf}<input type="hidden" name="do" value="product"><input type="hidden" name="name" value="{e(k)}">'
             f'<input type="text" name="ver" value="{e("" if gone else ver)}" placeholder="{"not watched" if gone else "version, if known"}" maxlength="120" aria-label="Version of {e(k)}"><button class="sec">{"Watch again" if gone else "Save"}</button>'
             + ("" if gone else '<button class="danger" name="off" value="1">Remove</button>') + "</form>") if not off else e(ver or "not given")
        R.append((f"<b>{e(k)}</b>", ui.pill("Not watched", "na") if gone else ui.pill(f"{cnt[k]} to check", "warn") if cnt.get(k) else ui.pill("Nothing open", "ok") if ver.strip().lower() not in ("", "yes") else ui.pill("Not available, no version", "na"), f))
    add = "" if off else (f'<div class="in"><form method="post" action="/security" class="pv">{csrf}<input type="hidden" name="do" value="product"><input type="hidden" name="new" value="1"><input type="text" name="name" placeholder="Another product, as its vendor writes it" '
                          'maxlength="60" required aria-label="Product name"><input type="text" name="ver" placeholder="version, if known" maxlength="120" aria-label="Version"><button>Add</button></form>'
                          '<p class="hint">Separate several versions with commas. Update after each upgrade.</p></div>')
    return blpages.card("Products we use", blpages.table(("Product", "Now", "Our version"), R, "") + add, f"{len(R)} products", pad=False)


# =========================================================================== DNS
def dns_card(v, x):
    d, e = data(v)[0], ui.esc
    w = d.get("watch") or {}
    if not x.sec.watch or not x.sec.zones:
        return ""
    PILL = {"ok": ("Normal", "ok"), "strained": ("Struggling", "warn"), "down": ("No answer", "bad"), "blocked": ("Blocked from here", "warn"), "path": ("Loss from here", "warn")}
    R = [(f"<b>{e(r['name'])}</b>", ui.pill(*PILL[r["st"]]), e(r["text"])) for r in w.get("rows") or ()]
    last = w.get("last")
    out = trouble(w) + (f'<div class="in"><p style="margin:0">{e(w["text"])}</p></div>' if w.get("text") else "") + blpages.table(("Name server", "Now", "Last 3 minutes"), R, "The first result follows within a minute.")
    out += ('<div class="in hint">' + (f"Last signs of an attack: {ui.when(last['t'])}. " if last else "No signs of an attack recorded. ")
            + "Signs: several name servers slow, losing queries or answering only over TCP at the same time. Source of the traffic: see PowerDNS or ask Network.</div>")
    return blpages.card("Signs of a DNS attack", out, "every minute", pad=False)


def region_card(v, x):
    d, e, s = data(v)[0].get("region") or {}, ui.esc, x.sec
    if not s.region or not s.zones:
        return ""
    C, ns, zn = d.get("countries") or [], d.get("ns") or {}, d.get("zone") or {}
    cell = lambda q: ('<td class="r mono"><span class="muted">–</span></td>' if q[0] == "none" else f'<td class="r mono">{q[1]:.0f} ms</td>' if q[0] == "ok" and q[1] is not None else '<td class="r">OK</td>' if q[0] == "ok"      # noqa: E731
                      else f'<td class="r"><span class="pill p-bad" title="{e(q[2])}">Fails</span></td>')
    R = "".join(f"<tr><td><b>{e(blsec.COUNTRY.get(c, c))}</b></td>" + "".join(cell(r.get(c) or ["none", None, ""]) for r in list(ns.values()) + list(zn.values())) + "</tr>" for c in C)
    head = "".join(f'<th class="r">{e(n.split(".")[0] + "." + ".".join(n.split(".")[1:2]))}</th>' for n in ns) + "".join(f'<th class="r">{e(z)}</th>' for z in zn)
    out = trouble(d) + (f'<div class="scroll"><table><tr><th>Country</th>{head}</tr>{R}</table></div>' if R else '<div class="in muted">No result yet.</div>')
    out += ('<div class="in hint">Name servers: asked directly from that country. Domains: through a resolver there. Dash: no test point. '
            "Uses the public Globalping service, which only receives our domain and name server names.</div>")
    return blpages.card("Our DNS seen from other countries", out, note(d, f"every {s.region_every // 60} min"), pad=False)


# =========================================================================== 域名和记录
def look_card(v, sess, x, off):
    d, e, s = data(v)[0].get("look") or {}, ui.esc, x.sec
    if not s.look or not s.domains:
        return ""
    L = [(k, i) for k, i in (d.get("items") or {}).items() if not i["own"]]
    L.sort(key=lambda p: (p[0] in s.known, p[1]["old"], not p[1]["mail"], p[0]))

    def row(k, i):
        kn = k in s.known
        st = ui.pill("Reviewed", "na") if kn else ui.pill("New", "bad" if i["mail"] else "warn") if not i["old"] else ui.pill("Existed before", "na")
        m = "Receives and sends mail" if i["mx"] and i["spf"] else "Receives mail" if i["mx"] else "Sends mail" if i["spf"] else "No mail"
        b = "" if off else blpages.post(sess, "/security", "Undo" if kn else "Reviewed", "sec", do="unknow" if kn else "know", who=k)
        return (f'<b class="mono">{e(blsec.shown(k))}</b><br><span class="muted">{e(i["how"])}</span>', st, e(m) + (", has a website" if i["web"] else ""),
                f"registered {when(i['reg'])}" if i.get("reg") else f"first seen {when(i['first'])}", b)
    H = ("Domain", "State", "Can do", "Since", "")
    R = [row(k, i) for k, i in L]
    hot = [r for r, (k, i) in zip(R, L) if k not in s.known and not i["old"]]
    out = trouble(d) + (blpages.table(H, hot, "") if hot else '<div class="in none">No new lookalike domain.</div>' if d.get("t") else '<div class="in muted">The first check takes a few minutes.</div>')
    if len(R) > len(hot):
        out += f'<details class="more" data-k="look"><summary>{len(R) - len(hot)} already known</summary>{blpages.table(H, [r for r in R if r not in hot][:300], "")}</details>'
    out += f'<div class="in hint">{d.get("n", 0)} spellings of {e(", ".join(s.domains))} are looked up. Alert only for new ones with an MX record.</div>'
    return blpages.card("Domains that look like ours", out, note(d, "daily before 08:00"), pad=False)


def left_card(v, sess, x, off):
    d, e, s = data(v)[0].get("left") or {}, ui.esc, x.sec
    if not s.left:
        return ""
    R = [(f'<b class="mono">{e(r["name"])}</b>', f'<span class="mono">{e(r["to"])}</span>', ui.pill("Reviewed", "na") if r["name"] in s.known else ui.pill("Take-over risk", "bad") if r["level"] == "bad" else ui.pill("Not used", "warn"), e(r["why"]),
          "" if off else blpages.post(sess, "/security", "Undo" if r["name"] in s.known else "Reviewed", "sec", do="unknow" if r["name"] in s.known else "know", who=r["name"])) for r in d.get("rows") or ()]
    out = trouble(d) + (blpages.table(("Record", "Points to", "State", "Why", ""), R, "") if R else '<div class="in none">None found.</div>' if d.get("t") else '<div class="in muted">The first check takes a few minutes.</div>')
    out += '<div class="in hint">' + (f"{d['n']} names checked, {d['file']} of them from your own list. " if d.get("t") else "") + (
        "" if d.get("file") else f"Only common names such as www or vpn are tried so far. For a complete check, save the zone export from PowerDNS as {e(s.names_file)}.") + "</div>"
    return blpages.card("DNS records nobody uses", out, note(d, "weekly"), pad=False)


def page_card(v, sess, x, off):
    d, e = data(v)[0].get("pages") or {}, ui.esc
    if not x.sec.pages:
        return ""
    R, wait = [], 0
    for k, o in sorted(d.items(), key=lambda i: (not (i[1].get("diff") or i[1].get("cert")), i[1].get("name", "") if isinstance(i[1], dict) else "")) if all(isinstance(i, dict) for i in d.values()) else ():
        if not o.get("t"):
            wait += 1
            continue
        if o.get("diff"):
            R.append((f"<b>{e(o['name'])}</b>", ui.pill("Page changed", "bad" if any(q[0] == "bad" for q in o["diff"]) else "warn"), "; ".join(e(q[1]) for q in o["diff"]),
                      "" if off else blpages.post(sess, "/security", "It was us", "sec", do="page", who=k, id=o["id"])))
        if o.get("cert"):
            R.append((f"<b>{e(o['name'])}</b>", ui.pill("Certificate changed", "warn"), e(o["cert"]["text"]), "" if off else blpages.post(sess, "/security", "It was us", "sec", do="page", who=k, id=o["cert"]["id"])))
        if not o.get("diff") and not o.get("cert"):
            R.append((f"<b>{e(o.get('name', k))}</b>", ui.pill("Unchanged", "ok"), f"watched since {when(o['first'])}" + (f", last answer {ui.ago(v.now - o['t'])} ago" if v.now - o["t"] > 7200 else ""), ""))
    out = blpages.table(("Page", "State", "What", ""), R, "No page has answered yet." + (" Waiting for the Network team to allow access." if wait else ""))
    late = ("1 page cannot be reached yet. " if wait == 1 else f"{wait} pages cannot be reached yet. ") if wait else ""
    out += (f'<div class="in hint">{late}Looks for a different address, code or forms from unknown sites, a different title or text, and a certificate that changed long before it was due. '
            "A normal update can also trigger this, so it is a reason to check, not proof.</div>")
    return blpages.card("Login pages and certificates", out, "every 30 min", pad=False)


# =========================================================================== 整页
def live(v, sess, x=None, off=None):
    x = x or blpages.ext(v.cfg)
    if not x:
        return '<div class="msg err">The settings file has an error, so this page cannot be shown. See Health.</div>'
    off = store(v.cfg).write_problem() if off is None else off
    e, L = ui.esc, rows(v)
    if not blmon.daemon_status(v.core):
        head = '<div class="msg err">These checks run only in continuous mode, which is not running now.</div>'
    else:
        head = ""
    # 有事的排最前、直接展开；没事的收成一行，点开才看细节
    order = sorted(L, key=lambda r: {"bad": 0, "warn": 1}.get(r[2], 2))
    loud = [r for r in order if r[2] in ("bad", "warn")]
    say = (f'<div class="verdict {loud[0][2]}">{len(loud)} of {len(L)} security checks need a look: {e(", ".join(r[0][0].lower() + r[0][1:] if not r[0].startswith("DNS") else r[0] for r in loud))}.</div>' if loud
           else f'<div class="verdict">All {len(L)} security checks are quiet.</div>' if L else '<div class="verdict warn">All checks on this page are switched off.</div>')
    cards = {"Vulnerabilities": lambda: cve_card(v, sess, x, off), "DNS attack signs": lambda: dns_card(v, x), "Lookalike domains": lambda: look_card(v, sess, x, off),
             "DNS records nobody uses": lambda: left_card(v, sess, x, off), "Login pages and certificates": lambda: page_card(v, sess, x, off), "DNS seen from other countries": lambda: region_card(v, x)}
    out = ""
    for n, t, k in order:
        c = blpages.safe(n, cards[n])
        out += c if k in ("bad", "warn") or not c else (f'<details class="qt" data-k="sec-{e(n[:12])}"><summary><i class="{k}"></i><b>{e(n)}</b><span>{e(t)}</span></summary>{c}</details>')
    return head + say + out


CSS = ("<style>.qt{border:1px solid var(--line);border-radius:14px;background:var(--panel);margin-bottom:10px;overflow:hidden}.qt>summary{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline;padding:12px 18px;cursor:pointer;color:var(--ink)}"
       ".qt>summary span{color:var(--mut);flex:1 1 260px;min-width:0}.qt>summary i{width:8px;height:8px;border-radius:50%;background:var(--none);align-self:center}.qt>summary i.ok{background:var(--ok)}"
       ".qt>summary:hover{background:var(--panel2)}.qt .card{border-width:1px 0 0;border-radius:0;margin:0;box-shadow:none}"
       ".pv{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0}.pv input[type=text]{flex:1 1 150px;min-width:0;max-width:340px}.kv2{display:grid;grid-template-columns:minmax(120px,190px) 1fr;gap:7px 14px;margin:8px 0 12px}.kv2 dt{font-weight:600}.kv2 dd{margin:0;overflow-wrap:anywhere}@media(max-width:560px){.kv2{display:block}.kv2 dd{margin:1px 0 9px}}</style>")


def security_page(v, sess, flash, nonce):
    x, st = blpages.ext(v.cfg), store(v.cfg)
    off = st.write_problem()
    csrf = f'<input type="hidden" name="csrf" value="{ui.esc(sess["csrf"])}">'
    body = (f'{CSS}{ui._msgs(flash)}<div class="crumb"><a href="/">&lsaquo; Back to overview</a></div><div class="sh"><h2>Security</h2><a class="btn2" href="/settings/security">Settings</a></div>'
            f'<div id="live">{live(v, sess, x, off or "")}</div>')
    if x:
        body += blpages.safe("Products we use", product_card, v, sess, x, off)
        mine = lambda r: any(c["sec"].lower() in SECS for c in r["ch"])            # noqa: E731
        if not off and any(mine(r) for r in st.history(1000)):
            body += ui.history_card(st, "/security", csrf, off, mine)
    return ui.page("Security · NOC Monitoring", body, sess["user"], sess["csrf"], "/security", nonce)


def change(cfg, f):
    E, do, who = ui.SettingsError, f.get("do", ""), (f.get("who") or "").strip()
    today = time.strftime("%Y-%m-%d")

    def make(text):
        raw = store(cfg).raw(text)

        def put(sec, key, new, label):
            cur = raw.get(sec, {})
            have = next((k for k in cur if k.lower() == key.lower()), None)
            old = None if have is None else cur[have] or ""
            return [] if old == new else [{"sec": sec, "key": have or key, "label": label, "old": old, "new": new, "map": 1}]
        if do in ("know", "unknow"):
            if not re.fullmatch(r"[a-z0-9._\-]{3,253}", who.lower()):
                raise E("That name is not valid")
            return put("security.known", who.lower(), f"reviewed {today}" if do == "know" else None, f"{who.lower()}: {'reviewed' if do == 'know' else 'not reviewed'}")
        if do == "done":
            i, kind = f.get("id", "").upper(), f.get("kind", "")
            if not blcve.ID.fullmatch(i) or kind not in blcve.HEAVY:
                raise E("That vulnerability is not in the list")
            return put("security.done", i, f"{kind}, {today}", f"{i}: done")
        if do == "page":
            i = f.get("id", "")
            if not re.fullmatch(r"(page|site):[A-Za-z0-9._:\-]{1,120}", who) or not re.fullmatch(r"[0-9a-f]{16}", i):
                raise E("That page is not in the list")
            return put("security.pages", who, i, f"{who.partition(':')[2]}: change accepted")
        if do == "product":
            n, ver = re.sub(r"\s+", " ", (f.get("name") or "").strip()), re.sub(r"\s+", " ", (f.get("ver") or "").strip())
            if not re.fullmatch(PNAME, n):
                raise E("A product name has 2 to 60 letters, numbers, spaces and . & + ( ) -")
            if not re.fullmatch(PVER, ver) or ver and not re.search(r"\d", ver):
                raise E("A version looks like 100.0.9511 or 8.0 U3m. Separate several with commas")
            n = next((k for k in list(raw.get("security.products", {})) + list(blcve.PRODUCTS) if k.lower() == n.lower()), n)
            if f.get("new") and not blcve.norm(n):
                raise E("Enter a product name")
            return put("security.products", n, "off" if f.get("off") else ver or "yes", f"{n}: {'not watched' if f.get('off') else 'version ' + ver if ver else 'watched'}")
        raise E("Nothing was changed")
    return make


def security_post(cfg, sess, f, ip):
    """→ (提示级别, 文字)"""
    st, do = store(cfg), f.get("do", "")
    try:
        ch = st.revert(sess["user"], f.get("id", "")) if do == "revert" else st._commit(sess["user"], change(cfg, f))
    except ui.SettingsError as e:
        return ("ok" if str(e).startswith("Nothing to save") else "err"), str(e)
    ui.log.info("webui: user=%s ip=%s security %s: %s", sess["user"], ip, do, "; ".join(f"[{c['sec']}] {c['key']}" for c in ch))
    return "ok", {"know": "Marked as reviewed. No more mail about it", "unknow": "No longer marked as reviewed", "done": "Marked as done. It comes back only if attackers start using it",
                  "page": "Accepted. This is now the normal state of the page", "product": "Saved. The list is matched again within a minute", "revert": "Change undone"}.get(do, "Saved")
