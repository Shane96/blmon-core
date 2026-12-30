#!/usr/bin/env python3
"""
Zero-dependency Mail, DNS (PTR) & SSL/TLS Quick Diagnostic Tool for NOC Ops.
Usage: python3 diag_mail_ssl.py <domain_or_ip> [port]
"""
import sys
import socket
import ssl
from datetime import datetime, timezone

def check_ptr(target):
    try:
        ip = socket.gethostbyname(target)
        ptr = socket.gethostbyaddr(ip)[0]
        print(f"[DNS/PTR]  {target} -> {ip} -> PTR: {ptr}")
        return ip
    except Exception as e:
        print(f"[DNS/PTR]  Lookup failed for {target}: {e}")
        return None

def check_ssl(host, port=443):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                exp_str = cert['notAfter']
                exp_dt = datetime.strptime(exp_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                issuer = dict(x[0] for x in cert.get('issuer', ())).get('organizationName', 'Unknown')
                print(f"[SSL:{port}]  Valid | Days Left: {days_left}d | Issuer: {issuer}")
    except Exception as e:
        print(f"[SSL:{port}]  Check failed: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 diag_mail_ssl.py <hostname_or_ip> [port]")
        sys.exit(1)
    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    check_ptr(host)
    check_ssl(host, port)