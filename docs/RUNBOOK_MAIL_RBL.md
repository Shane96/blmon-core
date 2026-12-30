# NOC Runbook: Email Delivery, Bounce & RBL Incident Response

## 1. Triage & Initial Diagnostics
Run the standalone diagnostic CLI to verify forward/reverse DNS (PTR) and SSL/TLS health before inspecting mail queues:
```bash
python3 tools/diag_mail_ssl.py https://example.com 25
```

## 2. Investigating Delayed or Bounced Mail
1. **Inspect SMTP Queue & Logs**:
   - Check deferral codes (`4xx` temporary throttling vs `5xx` hard reject).
   - Verify outbound IP reputation if multiple recipients report `550 5.7.1` blocks.
2. **Validate DNS Authentication**:
   - **PTR**: Confirm outbound IP resolves cleanly to the HELO/EHLO hostname.
   - **SPF / DKIM / DMARC**: Ensure alignment passes and no recent DNS cutover broke TXT records.

## 3. RBL / DNSBL Delisting Procedure
1. **Identify the Root Cause First**:
   - Check outbound mail logs for compromised accounts, open relays, or sudden volume spikes.
   - Suspend compromised mailboxes and flush malicious messages from the outbound queue **before** requesting delisting.
2. **Fallback Routing (Plan the Fallback First)**:
   - Shift affected outbound mail traffic to a clean secondary relay IP pool while delisting is in progress.
3. **Submit Delisting & Verify**:
   - Request delisting from the reporting RBL provider with incident remediation notes.
   - Trigger an immediate `blmon.py` scan to confirm `OK` state recovery.