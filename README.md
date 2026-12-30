# blmon-core

![blmon-core Architecture](screenshots/architecture.png)


**blmon-core** is a lightweight, zero-dependency NOC monitoring aggregator, RBL/SSL auditing suite, and automated shift-handover reporting engine. Built purely on the Python standard library, it is engineered for air-gapped or restricted Linux environments without relying on external CDNs or heavy third-party agents.

---

## Key Features

* **Zero External Dependencies:** Runs entirely on Python 3.9+ standard library - no `pip install` or external CDN assets required.
* **Comprehensive Infrastructure Auditing:**
  * **RBL / DNSBL Scanning:** Multi-threaded IP reputation checks across 40+ real-time blacklists.
  * **Mail & DNS Health:** Automated verification of SMTP/IMAP/POP3 services, PTR records, SPF, DKIM, and DMARC policies.
  * **SSL/TLS Expiration Tracking:** Proactive certificate expiry monitoring across mail and web clusters.
* **Unified Alert Aggregation:** Integrates external monitoring feeds (e.g., Zabbix API alerts, IMAP backup job reports, and endpoint/mail security status) into a single state engine.
* **State-Diffing Alert Engine:** Tracks state transitions (`OK` <-> `ALERT`) to dispatch real-time `[NEW ALERT]` and `[RESOLVED]` notifications via SMTP without alert fatigue.
* **Dark-Mode Live NOC Dashboard:** Generates a self-contained, responsive HTML dashboard (`live_dashboard.html`) with severity-sorted priority queues and auto-refresh.
* **Automated Shift Handover Reports:** Dispatches inline-CSS formatted summary digests at scheduled shift transitions (08:00 & 20:00) with handover acknowledgement tracking.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Collectors ["Data Collectors (Zero-Dependency)"]
        A1[RBL / DNSBL Scanner]
        A2[Mail & SSL/TLS Prober]
        A3[DNS / SPF / DKIM / DMARC]
        A4[External Feeds: Zabbix / IMAP]
    end

    subgraph Engine ["Core State & Diff Engine"]
        B1[(Local State Store)]
        B2{State Diffing}
    end

    subgraph Outputs ["NOC Outputs & Reporting"]
        C1[Live Dark-Mode HTML Dashboard]
        C2[Real-Time SMTP Alerts: NEW / RESOLVED]
        C3[Scheduled Shift Handover Digest]
        C4[Interactive CHG & Ops UI]
    end

    A1 & A2 & A3 & A4 --> B2
    B1 <--> B2
    B2 -->|State Changed| C2
    B2 -->|60s Refresh| C1
    B2 -->|08:00 / 20:00 Cron| C3
    B1 --> C4
```

---

## Project Structure

```text
blmon-core/
|-- blmon.py          # Core monitoring engine, state differ & report generator
|-- blask.py          # Interactive NOC query & assistant module
|-- blchg_ui.py       # Change management (CHG) formatter & UI helper
|-- bllogin.py        # Portal authentication & multi-timezone NOC clock UI
+-- README.md         # Project documentation
```

---

## Quick Start & Installation

### 1. Prerequisites
* Linux environment (Ubuntu / RHEL / Debian)
* **Python 3.9+** (Standard library only)
* Local or internal SMTP relay for alert delivery

### 2. Clone the Repository
```bash
git clone https://github.com/Shane96/blmon-core.git
cd blmon-core
chmod +x *.py
```

### 3. Configuration
Update the target IP lists, domain records, and SMTP relay settings in your configuration variables (ensure sensitive credentials are stored outside version control or loaded via environment variables).

### 4. Test Run (Dry-Run Mode)
Verify checks and HTML dashboard rendering without dispatching live emails:
```bash
python3 blmon.py --dry-run
```

To test SMTP alert formatting safely:
```bash
python3 blmon.py --test-mail
```

### 5. Automate via Cron
Add scheduled jobs to `crontab -e` for continuous monitoring and shift handover reports:
```cron
# Run health checks & update live dashboard every 5 minutes
*/5 * * * * /usr/bin/python3 /opt/blmon-core/blmon.py >/dev/null 2>&1

# Dispatch Shift Handover reports at 08:00 and 20:00
0 8,20 * * * /usr/bin/python3 /opt/blmon-core/blmon.py --handover >/dev/null 2>&1
```

---

## Security & Sanitization Note
All IP addresses, hostnames, and organizational identifiers in this public repository have been sanitized to generic documentation ranges (`203.0.113.0/24` / RFC 5737) for security compliance.


## WebUI & Systemd Deployment
- **Web Portal (webui.py, llogin.py, ltotp.py)**: Self-hosted NOC portal with TOTP authentication and live status views.
- **Continuous Probing (uptime_probe.py, uptime_sla.py)**: Automated availability checks and SLA reporting.
- **Production Services (install.sh, *.service, *.timer)**: Ready-to-use systemd units for daemon execution, watchdog recovery, and scheduled backups.
- **CLI Tools & Runbooks (	ools/diag_mail_ssl.py, docs/RUNBOOK_MAIL_RBL.md)**: Standalone PTR/SSL diagnostics and NOC email/RBL incident response SOP.
