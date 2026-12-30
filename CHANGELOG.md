# Changelog

## - 2026-12-31
### Added
- **NOC Troubleshooting Runbook (docs/RUNBOOK_MAIL_RBL.md)**: Added standard operating procedures for mail queue triage, DNS validation, and RBL delisting with fallback routing.
- **CLI Diagnostic Tool (	ools/diag_mail_ssl.py)**: Added standalone zero-dependency PTR and SSL/TLS certificate expiry checker for rapid NOC troubleshooting.

## - 2026-12
### Added
- **Unified WebUI & Portal (webui.py, llogin.py, ltotp.py)**: Added multi-timezone NOC portal with TOTP authentication and interactive operations views.
- **Systemd Service Suite (*.service, *.timer)**: Added production daemon, watchdog, ingestion, and automated backup timers alongside install.sh.
- **Uptime & SLA Tracking (uptime_probe.py, uptime_sla.py, lsla.py)**: Added continuous endpoint probing and SLA calculation modules.

## - 2026-10
### Added
- **State-Diffing Alert Engine (lmon.py, lwatch.py)**: Tracks OK <-> ALERT transitions to send deduplicated [NEW ALERT] and [RESOLVED] SMTP notifications.
- **External Feed Ingestion (lingest.py, lext.py, mail-ingest.sh)**: Integrated Zabbix API alerts and IMAP backup report parsing.

## - 2026-07
### Initial Release
- **Zero-Dependency Core**: Multi-threaded RBL/DNSBL scanner, Mail/SSL/DNS auditing, dark-mode HTML dashboard, and 08:00/20:00 shift handover reports.
