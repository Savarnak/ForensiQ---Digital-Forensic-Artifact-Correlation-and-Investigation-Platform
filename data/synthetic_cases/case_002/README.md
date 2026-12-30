# SYNTHETIC TEST EVIDENCE NOTICE - CASE 002

All artifacts in this directory (`case_002`) are **strictly synthetic test artifacts** created to validate the ForensiQ Agentic AI Forensic Platform end-to-end workflow:
- Linux Authentication Log (`auth.log`)
- Bash Command Execution History (`bash_history.txt`)
- Network Socket Connections (`network_conns.csv`)
- System User and Account Directory (`users_accounts.csv`)
- Threat Intelligence Context (`threat_intel.json`)

All IP addresses use RFC 5737 TEST-NET reserved ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
No real personal data, private secrets, or live network indicators are included.

> **Fixture Note (`auth.log`):** `auth.log` is a small, deterministic **synthetic** OpenSSH/PAM authentication log added specifically for regression testing (with an explicit `.gitignore` exception for this path only). It uses fictional accounts and RFC 5737 documentation IPs aligned with `network_conns.csv`, `users_accounts.csv`, and `threat_intel.json`.
