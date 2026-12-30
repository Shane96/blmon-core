#!/usr/bin/env python3
"""
blfix.py - 每一种警报的“怎么处理”（v4.7）：什么问题、会影响什么、可以复制的命令、怎么看结果、下一步。
网页 /fix 只显示命令，从不执行。命令里的域名 / IP 都来自外面的资料，所以只有通过 safe() 的才会填进去，其他的不显示命令。
命令要求：一行、能直接贴进终端、不含星号（有些终端贴上去会掉）。改东西的命令标成 change，和只读的 check 分开。
"""
import ipaddress
import re
import time

import blcause
import blmon
import blpath
import blreport
import blverify

HERE, PDNS, NSBOX, MAILBOX = "monitoring server", "primary PowerDNS server", "name server that has the problem", "mail server (PowerShell)"
FLUSH = (("Clear Google DNS cache", "https://developers.google.com/speed/public-dns/cache"), ("Clear Cloudflare DNS cache", "https://one.one.one.one/purge-cache/"))
L2, NET = "Platform (L2)", "Network team"


def safe(s):
    """能安全放进命令的主机名或 IP，否则空字串"""
    s = str(s or "").strip().rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        pass
    ok = len(s) <= 253 and "." in s and all(re.fullmatch(r"[a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9_])?", p) for p in s.split("."))
    return s if ok else ""


def slug(cat):
    return re.sub(r"[^a-z0-9]+", "-", (cat or "").lower()).strip("-")[:60]


def check(title, cmd, *read, where=HERE):
    return {"kind": "check", "title": title, "cmd": cmd, "read": read, "where": where}


def change(title, cmd, *read, where=PDNS):
    return {"kind": "change", "title": title, "cmd": cmd, "read": read, "where": where}


def name_servers(cfg, state, who):
    """→ (zone, [name server])。先用监控自己查到的，再用设置里的"""
    who = safe(who)
    d = ((state.get("extdns") or {}).get(who) or {}).get("why") or {}
    zone = safe(d.get("zone")) or next((z for z in sorted(cfg.authdns_zones, key=len, reverse=True) if who == z or who.endswith("." + z)), "") or who
    L = [n.get("ns") for n in d.get("ns") or ((state.get("dnssec") or {}).get(zone) or {}).get("ns") or []] or [blmon.parse_ns_spec(s)[0] for s in cfg.authdns_zones.get(zone) or ()]
    return zone, list(dict.fromkeys(n for n in map(safe, L) if n))[:12]


def _each_ns(zone, ns, sig=True):
    src = " ".join(ns) if ns else f"$(dig @8.8.8.8 {zone} NS +cd +short)"
    s = "" if not sig else f""" signed-until=$(dig @$s {zone} SOA +dnssec +short +time=3 +tries=1 | awk '$1=="SOA"{{print $5}}')"""
    return f"""for s in {src}; do echo "$s serial=$(dig @$s {zone} SOA +short +time=3 +tries=1 | awk '$3~/^[0-9]+$/{{print $3}}'){s}"; done"""


R_NS = (("serial= is empty", "That name server did not answer. Check its service and the firewall in front of it."),
        ("One serial is lower than the others", "That server has an old copy of the zone."))
R_SIG = (("signed-until= is in the past", "The date is year, month, day, hour in UTC. The signature on that server has expired, so 8.8.8.8 and 1.1.1.1 treat the domain as broken."),
         ("One server has an older date than the others", "It did not pull the latest signed copy. Go to the next step."),
         ("signed-until= is empty but serial= is filled", "The domain is not signed, or this server lost the signatures."))


def _resign(z):
    return [check("See what the primary itself has", f"dig @127.0.0.1 {z} SOA +dnssec +short", ("The date in the SOA 8 or SOA 13 line is in the future", "The primary is fine; only the other servers are behind. Go on."),
                  ("The date is in the past here too", "Stop. The primary does not renew its signatures. Ask Platform (L2) before changing anything."), where=PDNS),
            change("Save a copy of the zone first", f"sudo pdnsutil list-zone {z} > ~/{z}.bak", ("No output", "Normal. The copy is in your home directory.")),
            change("Increase the serial, so the other servers pull the zone again", f"sudo pdnsutil increase-serial {z}", ("SOA serial for zone ... set to ...", "Done. No other record is changed.")),
            change("Tell the other servers now", f"sudo pdns_control notify {z}", ("Added to queue", "Wait 2 minutes, then run step 1 again.")),
            check("Confirm from outside", f'dig @8.8.8.8 {z} SOA +dnssec | grep -E "status|flags"', ("NOERROR, and ad in the flags", "Solved."),
                  ("SERVFAIL although all dates are new", "Old answer still in cache. Clear it with the two links below."))]


def _cert(host, port, starttls=""):
    n = "" if re.fullmatch(r"[0-9.:a-f]+", host) else f" -servername {host}"
    return check("Read the certificate that is in use now", f"echo | openssl s_client -connect {host}:{port}{n}{' -starttls ' + starttls if starttls else ''} 2>/dev/null | openssl x509 -noout -subject -issuer -enddate",
                 ("notAfter= is in the past or very close", "Renew the certificate."), ("notAfter= is far away", "New certificate is in use. Closes at the next check."),
                 ("No output or 'unable to load certificate'", "The port did not answer with a certificate. Check the service and the firewall."))


def _svc_steps(ip, port):
    return [check("Try the port from here", f"nc -zv -w5 {ip} {port}", ("succeeded / open", "The port answers now. Alert will close at the next check."), ("timed out", "Usually a firewall, or the server is down."),
                  ("refused", "The server is up, but the service is not running.")),
            check("See if the service listens", f'netstat -ano | findstr ":{port} "', ("LISTENING", "The service runs. The cause is the firewall or the network."), ("No output", "The service is stopped. Look at it in services.msc and in the event log."), where=MAILBOX)]


def build(cfg, state, who, cat, text=""):
    """→ {means, steps, after, team, links}。text = 警报现在的说明，用来分辨是哪一种"""
    h, c, t = safe(who), (cat or "").lower(), (text or "").lower()
    tg = cfg.by_ip.get(h)
    is_ip = bool(re.fullmatch(r"[0-9.]+|[0-9a-f:]*:[0-9a-f:]*", h))
    g = {"means": "", "steps": [], "after": blmon.issue_hint(cfg, who, cat, text)[0] or "", "team": L2, "links": []}

    def out(means, steps, after, team=L2, links=()):
        g.update(means=means, steps=steps if h or c in FREE else [], after=after, team=team, links=list(links))
        return g

    if blpath.MARK in (text or ""):
        m = re.match(r"\S+ \(([0-9.]+)\)", text)
        ip, q = safe(m.group(1) if m else h), re.search(r"port (\d+)", text)
        port = q.group(1) if q else "53"
        z = h if h in cfg.authdns_zones else next(iter(cfg.authdns_zones), "example.com")
        steps = [check("Ask it from the monitoring server", f'dig @{ip} {z} SOA +time=3 +tries=1 | grep -E "status|timed out|refused"', ("timed out", "Still blocked."), ("status: NOERROR", "The path is open again.")),
                 check("Ask it from your own PC (office or VPN)", f"nslookup -type=soa {z} {ip}", ("A serial number", "Server is up. Confirmed only the path from the monitoring server is blocked."),
                       ("Request timed out", "Your network also cannot reach. Tell Network team this also."), where="your own PC (Windows)")] if port == "53" else \
                [check("Try the port from the monitoring server", f"nc -zv -w5 {ip} {port}", ("timed out", "Still blocked."), ("succeeded / open", "The path is open again.")),
                 check("Try it from your own PC (office or VPN)", f"Test-NetConnection {ip} -Port {port}", ("TcpTestSucceeded : True", "The server is up. Only the path from the monitoring server is blocked."), where="your own PC (PowerShell)")]
        g.update(means=("We cannot see this server now. The monitoring server cannot reach it, and the check from other countries gives no new result. It was ok at the last check from outside. A critical alert is sent as soon as it is known to be down."
                        if blpath.BLIND in text else
                        "The server works: it answers from other countries. Only this monitoring server cannot reach it, so a firewall or route between them blocks the traffic. If it stops answering from outside too, a critical alert is sent at once."),
                 steps=steps if ip else [], after=blpath.hint(text, h, port), team=NET, note=blpath.request(text, h, port))
        return g
    zone, ns = name_servers(cfg, state, who) if h and not is_ip else (h, [])
    if c == "public dns" or c == "dnssec":
        sig = c == "dnssec" or "signature" in t or "dnssec" in t
        ask = check("Ask Google DNS, first normally, then without the DNSSEC check", f'dig @8.8.8.8 {h} A | grep -E "status|EDE"; dig @8.8.8.8 {h} A +cd | grep status',
                    ("SERVFAIL, then NOERROR", "The records are there, but the DNSSEC signature is not valid."), ("SERVFAIL both times", "The domain's own name servers do not give an answer."),
                    ("NXDOMAIN", "The name does not exist. Check the record in the zone and the domain registration."), ("NOERROR both times", "It works again. Alert will close at the next check."))
        each = check("Compare every name server of the domain", _each_ns(zone, ns), *(R_SIG + R_NS))
        if sig:
            return out("The domain is signed (DNSSEC). Each signature has an end date. After that date, public resolvers refuse the domain even though all records are still there."
                       if "ds " not in t and "no dnskey" not in t else "The key at the registrar and the key in the zone do not belong together, so public resolvers refuse the domain.",
                       [each] + _resign(zone) if c == "dnssec" else [each, ask] + _resign(zone),
                       "Do not turn off DNSSEC or delete any key while the DS record is still at the registrar. It will get worse. If the name servers are not ours, tell the owner of the domain.", links=FLUSH)
        return out("8.8.8.8 and other public DNS cannot resolve this name. It may still work from inside our network.", [ask, each],
                   "One server down or old: fix that one. All no reply: check with Network team for block or attack. Signature expired: follow the DNSSEC steps below.", f"{L2}; {NET} if no server answers",
                   links=(("Steps for an expired DNSSEC signature", f"/fix?c=dnssec&t={zone}"),) + FLUSH)
    if c == "ns/soa" or c == "dns" and not is_ip:
        nz = h if h in cfg.authdns_zones else next((z for z, sp in cfg.authdns_zones.items() if h in [blmon.parse_ns_spec(s)[0] for s in sp]), "")
        z, L = name_servers(cfg, state, nz) if nz else (zone, ns)
        steps = [check("Compare every name server of the domain", _each_ns(z, L, False), *(R_NS + (("All serials are the same", "All servers are in step again. Alert will close at the next check."),)))]
        if "edns" in t or "tcp" in t:
            q = h if not nz or nz != h else (L or [h])[0]
            steps = [check("Ask with and without the newer DNS format, then over TCP", f'for o in +noedns +bufsize=1232 +tcp; do echo "$o $(dig @{q} {z} SOA $o +time=3 +tries=1 | grep -E "status|timed out|refused" | head -1)"; done',
                           ("+noedns works, +bufsize=1232 times out", "A firewall or scrubber drops EDNS0 queries."), ("Only +tcp fails", "TCP port 53 is closed on the way. Large answers will fail."), ("All three show NOERROR", "It works again."))]
            return out("The name server answers simple questions, but part of the DNS traffic is lost on the way.", steps, "Send the result to the Network team and ask them to allow EDNS0 and TCP 53 to this name server.", NET)
        if "serial" in t:
            steps += [check("Ask the outdated server to fetch the zone again", f"sudo pdns_control retrieve {z}", ("Added retrieval request", "Wait 1 minute, then run step 1 again."), where="name server with the lower serial")]
            steps[-1]["kind"] = "change"
            return out("The name servers do not all have the same version of the zone. Visitors may get old answers from one of them.", steps,
                       "If the serial stays behind, read the PowerDNS log on that server for a refused or failed zone transfer.")
        steps += [check("Is the DNS service running?", 'sudo systemctl status pdns --no-pager | grep -E "Active|error"', ("active (running)", "The service is up. Look at the firewall and at the traffic."), ("failed or inactive", "Read the log before starting it again: sudo journalctl -u pdns -n 50 --no-pager"), where=NSBOX)]
        return out("At least one name server is not answering correctly. The others still work, but some users may be slow or get no answer.", steps,
                   "If a few servers no reply at the same time, call Network team. Could be attack or firewall change.", f"{L2}; {NET} if several fail")
    if c == "dns":
        z = next(iter(cfg.authdns_zones), "example.com")
        return out("The DNS service on this server does not answer on port 53.", [check("Ask the server directly", f'dig @{h} {z} SOA +time=3 +tries=1 | grep -E "status|timed out|refused"', ("status: NOERROR or REFUSED", "The service answers again."),
                   ("timed out", "The service is down, or a firewall blocks it.")),
                   check("Is the DNS service running?", 'sudo systemctl status pdns --no-pager | grep -E "Active|error"', ("active (running)", "Look at the firewall and at the traffic."), ("failed or inactive", "Read the log before starting it again: sudo journalctl -u pdns -n 50 --no-pager"), where=NSBOX)],
                   "Service is running but no reply from outside: check with Network team.", f"{L2}, then {NET}")
    if c == "blacklist":
        zs = [z for z in (state.get("dnsbl") or {}).get(h, {}) if safe(z) and z not in cfg.info_only]
        z = sorted(zs, key=lambda x: (x not in cfg.major, x))[0] if zs else "zen.spamhaus.org"
        rev = blmon.reverse_ip(h) if hasattr(blmon, "reverse_ip") else ".".join(reversed(h.split(".")))
        return out("This IP is blacklisted for spam. Other mail servers may reject or junk our mail.", [check("Is it still listed?", f"dig +short {rev}.{z} A", ("127.0.0. and a number", "Still listed."), ("No output", "Not listed any more. Alert will close at the next check."),
                   ("127.255.255. and a number", "The list refused the question. This is not a listing.")), check("Read the reason", f"dig +short {rev}.{z} TXT", ("A web address", "Open it. It shows the reason and the removal form."))],
                   "Find the sender first: in SmarterMail, look for one account with far more messages than normal, change its password and clear its queue. Request delisting only after that, if not it will be listed again.",
                   f"{L2}; SOC if an account was taken over", links=(("Lookup and removal", blmon.delist_url(z, h)),) if zs else ())
    if c == "ptr":
        exp = safe(tg.expect_ptr) if tg and tg.expect_ptr else ""
        return out("PTR of this IP is missing or does not match. Many mail servers will reject.",
                   [check("Look up the reverse name, then its address", f"n=$(dig +short -x {h} | head -1); echo \"name=$n address=$(dig +short $n A | head -1)\"", (f"name= is {exp or 'the right mail host name'} and address= is {h}", "Both match. Alert will close at the next check."),
                          ("name= is empty", "The PTR record is missing."), ("address= is different", "The A record of that name must point to this address."))], "Correct the PTR record in the reverse zone, or ask the owner of the address range to do it.")
    if c == "smtp" or c == "mail server":
        m = re.search(r"\b(?:port )?(25|465|587|993|995|110|143)\b", t)
        p = m.group(1) if m else "25"
        steps = _svc_steps(h, p)
        if "cert" in t or "tls" in t:
            steps = [_cert(h, p, {"25": "smtp", "587": "smtp", "143": "imap", "110": "pop3"}.get(p, ""))] + steps[:1]
        return out("This mail server is not responding properly. Mail may be delayed or rejected.", steps, "Ok on the server itself but not from here: check firewall with Network team.", f"{L2}, then {NET}")
    if c.startswith("cert") or c == "website certificate":
        p = (re.search(r"\d+", c) or re.search(r"$", "")).group(0) or "443"
        return out("The certificate has expired, is close to it, or does not match. Users and mail clients will see a warning.", [_cert(h, p, {"25": "smtp", "587": "smtp", "143": "imap", "110": "pop3"}.get(p, ""))],
                   "Renew the certificate, bind it to every service on that server that uses it, then run the check again. For a customer website, tell the customer first.")
    if c == "registration expiry":
        return out("The domain registration ends soon or has ended. After that, web and mail stop, and others can register it.", [check("Read the registration", f'whois {h} | grep -iE "expir|registrar:|status"', ("A new date next year or later", "Already renewed."),
                   ("pendingDelete or redemption", "Urgent: contact the registrar now."))], "Renew at the registrar. For a customer's domain, contact the customer.")
    if c in ("spf", "dmarc", "dns records", "mta-sts", "tls-rpt") or c.startswith("dkim") or c == "mx":
        sel = re.sub(r"^dkim\s*", "", c)
        nm, rt = {"dmarc": (f"_dmarc.{h}", "TXT"), "mx": (h, "MX"), "mta-sts": (f"_mta-sts.{h}", "TXT"), "tls-rpt": (f"_smtp._tls.{h}", "TXT"), "dns records": (h, "NS")}.get(c, (h, "TXT"))
        if c.startswith("dkim") and safe(f"{sel}.{h}"):
            nm = f"{sel}._domainkey.{h}"
        steps = [check("Read the record from public DNS", f"dig @8.8.8.8 {nm} {rt} +short", ("No output", "The record is missing."), ("A record", "Compare it with the text of the alert."))]
        if c == "spf":
            steps[0]["cmd"] += " | grep -i spf1"
            steps[0]["read"] = (("Two lines", "Only one SPF record is allowed. Join them."), ("No output", "The SPF record is missing."), ("Many include: entries", "More than 10 lookups make SPF fail. Remove senders that are not used any more."))
        if c == "mx":
            steps.append(check("Does every MX host have an address?", f'for m in $(dig @8.8.8.8 {h} MX +short | cut -d" " -f2); do echo "$m $(dig @8.8.8.8 $m A +short | head -1)"; done', ("A host without an address", "Mail for that host cannot be delivered. Correct its A record.")))
        return out(blreport.WHY.get(cat, "") or "A DNS record that mail depends on is missing or wrong.", steps, "Correct the record on the primary PowerDNS server. If not planned, treat as suspicious and inform SOC.", f"{L2}; SOC if the change was not planned")
    if c == "possible dns attack":
        z = next(iter(cfg.authdns_zones), "example.com")
        _, L = name_servers(cfg, state, z)
        return out("A few name servers became slow or no reply at the same time. Could be attack or overload, not proven yet.",
                   [check("How do the name servers answer now?", f"""for s in {' '.join(L) or '$(dig @8.8.8.8 ' + z + ' NS +short)'}; do echo "$s $(dig @$s {z} SOA +time=3 +tries=1 | grep -E 'Query time|timed out' | head -1)"; done""", ("Query time under 300 msec everywhere", "It has calmed down."), ("timed out on several", "Call the Network team now.")),
                    check("Who sends the most queries? (takes up to 20 seconds)", 'sudo timeout 20 tcpdump -nn -l -c 5000 udp dst port 53 2>/dev/null | grep -oE "IP [0-9.]+" | cut -d. -f1-4 | sort | uniq -c | sort -rn | head', ("One or a few addresses with most of the lines", "Give these addresses to the Network team."), ("Many addresses with a few lines each", "A spread-out attack. The scrubber has to filter it."), where=NSBOX)],
                   "Call Network team, give them the start time and the result above, and ask to turn on scrubbing. Do not restart the name servers, the load will get worse.", NET)
    if c == "lookalike domain":
        return out("Someone registered a domain similar to ours. May be nothing, may be used for fake mail.", [check("Who registered it, and can it receive mail?", f'whois {h} | grep -iE "registrar:|creat|abuse"; dig {h} MX +short', ("A creation date in the last weeks, and an MX record", "Suspicious. Go on with the next step."), ("An old date or a known company", "Probably harmless. Mark it as reviewed on the Security page."))],
                   "Do not open the website from your own computer. Tell SOC, and report it to the abuse address of the registrar.", f"{L2} and SOC")
    if c == "unused dns record":
        return out("This record points to a service we no longer have. Others could take it over.", [check("Where does it point?", f"dig @8.8.8.8 {h} CNAME +short; dig @8.8.8.8 {h} A +short", ("Only the first line, no address", "The target is gone. The record can be removed."), ("An address of ours", "It is in use again."))],
                   "Ask the owner of the service. If nobody needs it, remove the record on the primary PowerDNS server.")
    if c == "login page changed" or c == "login page":
        u = f"https://{h}/" if h else ""
        return out("The login page has changed. Could be a planned update also." if "changed" in c else "The login page does not open from here.",
                   [check("Fetch the page without opening it in a browser", f'curl -sS -m 15 -o /dev/null -w "code=%{{http_code}} time=%{{time_total}}s goes-to=%{{redirect_url}}\\n" {u}', ("code=200", "The page opens."), ("goes-to= shows a name that is not ours", "Tell SOC at once."), ("timed out or reset", "Check the web service, then the firewall."))] if u else [],
                   "Ask the owner of the page whether the change was planned. If not, tell SOC and do not sign in there." if "changed" in c else "Check the web service and its certificate, then the firewall.", f"{L2}; SOC if nobody planned it" if "changed" in c else f"{L2}, then {NET}")
    if c == "delegation":
        return out("The registry (.sg, .com and so on) holds a list of name servers for every domain, and that list does not match ours.",
                   [check("Which name servers does the registry give out?", f"dig {h} NS +trace +nodnssec | grep -E '^{h.replace('.', chr(92) + '.')}' | sort -u", ("Our name servers", "The registry is right. Compare with step 2."),
                          ("Other name servers", "The domain was moved. Find out who changed it at the registrar."), ("No output", "The domain is not registered any more, or it is suspended.")),
                    check("What does every name server answer?", _each_ns(zone, ns, False), *R_NS),
                    check("Is the registration still valid?", f'whois {h} | grep -iE "expir|status|name server"', ("clientHold or serverHold", "The registrar switched the domain off. Call the registrar."), ("A date in the past", "Renew it at the registrar first."))],
                   "Planned move: take the domain out of the DNS settings here. Not planned: log in at the registrar, put the right name servers back, change that password and tell SOC.")
    if c == "mail acceptance":
        d = safe((re.search(r"refuses mail for ([a-z0-9.\-]+)\.", t) or [0, ""])[1])
        return out("Mail server is up, but it rejects this domain. Senders get a bounce.",
                   [check("Ask the server the same question. Nothing is sent", f"(sleep 2; echo EHLO test; sleep 1; echo 'MAIL FROM:<>'; sleep 1; echo 'RCPT TO:<postmaster@{d}>'; sleep 2; echo QUIT) | nc -w10 {h} 25",
                          ("250 after RCPT", "It accepts the domain again. Alert will close at the next check."), ("550 and relay or authentication", "The domain is missing on this server.")),
                    check("Where should mail for this domain go?", f"dig @8.8.8.8 {d} MX +short", ("This server is not in the list", "The domain was moved. Nothing to repair here."))] if d and is_ip else [],
                   "In SmarterMail on that server, check that the domain is listed as an incoming gateway (MX servers) or as a domain, and that it is enabled. On Barracuda, check the domain list.")
    if c == "dns from abroad":
        return out("At least one country gets no answer or a different answer from our DNS.", [check("Is it fine from here?", _each_ns(zone, ns, False), *R_NS)] if h else [], "Fine from here: ask the Network team whether that country is blocked or routed differently.", NET)
    if c == "snds key":
        g.update(means="The key to read our rating at Microsoft has ended. Mail is not affected.", after="After the new key is in, the check prints SNDS-OK and the rating comes back by itself.",
                 links=[("Open SNDS", "https://substrate.office.com/ip-domain-management-snds/SNDS")])
    elif c == "microsoft":
        g.update(means="Microsoft rates mail from this address as bad, so Outlook and Hotmail junk or refuse it.", after="Look for an account that sends spam, stop it, then use the Microsoft sender support form. The rating follows 1 to 2 days later.")
    elif c == "vulnerability":
        g.update(means="A product we use has a known vulnerability, already used in attacks.", after="The Security page lists the fixed version, the workaround and the upgrade steps.", links=[("Open Security", "/security")])
    elif c == "mail flow":
        g.update(means="Test mail came late or did not arrive. Customer mail may have the same problem.", after=blreport.HINTS["flow"], links=[("Open Email", "/email")])
    g["after"] = g["after"] or "Compare the result with the text of the alert, correct the cause, then wait for the next check."
    g["means"] = g["means"] or blreport.WHY.get(cat, "") or "This check does not have the expected result."
    if not g["steps"] and h and not is_ip and c not in ("microsoft", "vulnerability", "mail flow"):
        g["steps"] = [check("Read the DNS records of the name", f"dig @8.8.8.8 {h} A +short; dig @8.8.8.8 {h} MX +short", ("No output", "The name does not resolve on public DNS."))]
    return g


FREE = ("possible dns attack",)


# =========================================================================== 网页
def fix_page(v, sess, nonce, who, cat_slug):
    """只认得现在开着的问题，或监控里有的对象；网址里随便写的内容不会显示出来"""
    import blpages
    ui, e = blpages.ui, blpages.ui.esc
    who = (who or "")[:255]
    items = [i for i in blreport.open_items(v.core, v.state) + [dict(i) for i in blpages.open_now(v)[0] if i["cat"] == "Login page"] if slug(i["cat"]) == cat_slug]
    it = next((i for i in items if i["who"] == who), None)
    cat = it["cat"] if it else next((c for c in list(blreport.WHY) + ["DNSSEC", "Login page", "MTA-STS", "TLS-RPT"] if slug(c) == cat_slug), None)
    if not it and re.fullmatch(r"(cert|dkim)-[a-z0-9\-]+", cat_slug):
        cat = "Cert " + cat_slug[5:] if cat_slug[:4] == "cert" and cat_slug[5:].isdigit() else "DKIM"
    if not cat:
        return None
    if not it and not safe(who) and who != "Our name servers":
        who = ""                    # 不认识的名字不显示出来；问题已经好了的线路 / 登录页会走到这里
    if it and cat == "Login page":
        p = next((s for s, _ in blpages.login_rows(v) if s.name == who), None)
        who_cmd = safe(re.sub(r"^https?://", "", getattr(p, "url", "") or "").split("/")[0].split(":")[0])
    else:
        who_cmd = who
    g = build(v.core, v.state, who_cmd, cat, it["text"] if it else "")
    if it:
        now = f'{ui.pill("Critical" if it["level"] == "bad" else "Warning", it["level"])} Open for {blreport.span(v.now - it["since"]) if it.get("since") else "a short time"}<p>{e(it["text"])}</p>'
    else:
        now = f'{ui.pill("Not open now", "ok")}<p>This alert is closed. The commands below still work.</p>'
    out = ['<div class="grid eq">' + blpages.card("What is wrong", now + "<p>" + e(g["means"]) + "</p>")
           + blpages.card("What it affects", "<p>" + e(("" if not it or blpath.MARK not in it["text"] else "Not known now. It was ok at the last check from outside." if blpath.BLIND in it["text"] else "No customer impact seen: it answers from outside.") or (it or {}).get("why") or blreport.WHY.get(cat, "") or "Not known yet.") + "</p><p><b>Who handles it:</b> " + e(g["team"]) + "</p>") + "</div>"]
    try:
        import bllab
        old = blcause.look_back(v.core, bllab.q(v), it, v.now) if it else None
        if old:
            out.append(bllab.CSS + '<div style="margin:0 0 14px">' + bllab.last_time(v, *old) + "</div>")
    except Exception:  # noqa  以前的记录读不到，不能让这一页打不开
        ui.log.exception("webui: earlier solution not shown")
    if any(s["kind"] == "change" for s in g["steps"]):
        out.append('<div class="msg info"><b>Changes something</b>: need a ticket, Platform (L2) only, and only if the step before says so.</div>')
    for n, s in enumerate(g["steps"], 1):
        ch = s["kind"] == "change"
        read = "".join(f"<tr><td class=\"wrap\"><b>{e(a)}</b></td><td class=\"wrap\">{e(b)}</td></tr>" for a, b in s["read"])
        out.append(f'<div class="card fx {"chg" if ch else ""}"><h3>{n}. {e(s["title"])} {ui.pill("Changes something" if ch else "Check only", "warn" if ch else "ok")}</h3><div class="in">'
                   f'<div class="hint">Run on {e(s["where"] if s["where"].startswith("your ") else "the " + s["where"])}</div><textarea id="c{n}" readonly rows="{min(6, len(s["cmd"]) // 90 + 1)}" aria-label="Command {n}" spellcheck="false">{e(s["cmd"])}</textarea>'
                   f'<div class="row"><button type="button" class="sec" data-copy="c{n}">Copy</button></div>'
                   + (f'<table class="cards rd"><tr><th>Output</th><th>Meaning</th></tr>{read}</table>' if read else "") + "</div></div>")
    if g.get("note"):
        out.append(f'<div class="card fx"><h3>Message for the Network team</h3><div class="in"><textarea id="cn" readonly rows="3" aria-label="Message for the Network team">{e(g["note"])}</textarea>'
                   '<div class="row"><button type="button" class="sec" data-copy="cn">Copy</button></div></div></div>')
    hw, pr = blverify.how(cat), ((v.state.get("proof") or {}).get(f"{who}|{cat}".lower()) or {}).get("text") if it else ""
    if hw:
        late = hw[1].replace("the hold time below", "a few minutes")
        out.append(blpages.card("How this alert is confirmed", (f"<p><b>This time:</b> {e(pr)}</p>" if pr else "") + f"<p>{e(hw[0])}</p><p><b>Extra time before the mail:</b> {e(late)}.</p>"
                                f"<p><b>What it cannot tell:</b> {e(hw[2])}</p>"))
    if it:
        try:
            import blask
            T = [x for x in blask.texts(v, it) if not (g.get("note") and x[0] == "network")]
            out.append('<h2 style="margin:20px 0 8px">Ready to send</h2>' + blask.text_cards(T))
        except Exception:  # noqa  文字写不出来，修理步骤照样要看得到
            ui.log.exception("webui: ready texts not shown")
    links = "".join(f'<a class="btn2" href="{e(u)}"{"" if u.startswith("/") else " target=_blank rel=noopener"}>{e(t)}</a> ' for t, u in g["links"])
    det = blpages.who_link(v, who) if who else ""
    out.append(blpages.card("What to do next", f"<p>{e(g['after'])}</p>" + (f"<p>{links}</p>" if links else "") + (f"<p>All results: {det}</p>" if "<a " in det else "")))
    css = ("<style>.fx{margin-top:12px}.fx.chg{border-color:var(--warn,#d97706)}.fx textarea{white-space:pre-wrap;overflow-wrap:anywhere}.fx h3 .pill{margin-left:8px}.rd{margin-top:10px}@media(min-width:721px){.rd td:first-child{width:38%}}.fx textarea{field-sizing:content}</style>")
    name = (it or {}).get("name") or ""
    body = (f'{css}<div class="crumb"><a href="/">&lsaquo; Back to overview</a></div><h2>{e(who) + (" (" + e(name) + ")" if name and name != who else "") + ": " if who else ""}{e(cat)}</h2>' + "".join(out))
    return ui.page(f"How to fix · {who or cat} · NOC Monitoring", body, sess["user"], sess["csrf"], "/", nonce)
