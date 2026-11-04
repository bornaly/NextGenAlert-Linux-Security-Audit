# NextGenAlert Linux Security Audit

![NextGenAlert Linux Security Audit](assets/github/01-hero-banner.png)


Professional Linux security auditing with HTML, PDF, and JSON reporting.


**Quick links:** [Download latest release](https://github.com/bornaly/NextGenAlert-Linux-Security-Audit/releases) · [Installation](#installation) · [Report an issue](https://github.com/bornaly/NextGenAlert-Linux-Security-Audit/issues/new)


**Current release:** `1.0.0-beta.1`

> NextGenAlert is currently in beta. Test it in a safe environment before using it on production systems.

---

## Overview

NextGenAlert Linux Security Audit is a command-line security assessment tool for Linux administrators, security engineers, consultants, and homelab users.

It checks common Linux hardening areas, collects supporting evidence, calculates a weighted security score, and provides practical remediation guidance.

The scanner performs read-only assessment checks. It does not automatically modify system configuration.

---

## Key Features

- 34 built-in Linux security checks
- Professional HTML reports
- Native PDF reports
- JSON output for automation
- Weighted security scoring
- Security grades from A+ to F
- Executive security verdict
- Estimated risk-reduction projection
- Prioritized remediation guidance
- Historical scan comparison
- Scan-history command
- CIS Controls v8.1 reference mapping
- NIST Cybersecurity Framework 2.0 reference mapping
- Global `nextgenalert` command
- Installer and uninstaller
- Offline report generation

---

## Security Areas Covered

Checks currently cover:

- System identity and health
- Package updates and pending reboots
- Root filesystem usage
- Time synchronization
- Host firewall status
- Listening network services
- IP forwarding
- Network redirects and source routing
- SSH authentication and root-login policy
- SSH forwarding controls
- SSH host-key permissions
- Authorized-key permissions
- Privileged users and UID 0 accounts
- Empty passwords and password aging
- Password complexity and reuse prevention
- Failed-login account lockout
- World-writable files
- SUID and SGID executables
- Home-directory permissions
- Running, enabled, and failed services
- Mandatory Access Control
- Brute-force protection
- Linux audit framework
- System logging
- Journald retention
- Log rotation

---

## Supported Operating Systems

### Tested

- Ubuntu 26.04 LTS

### Designed to support

The framework includes Debian-family and RHEL-family detection for:

- Ubuntu
- Debian
- Red Hat Enterprise Linux
- Rocky Linux
- AlmaLinux
- Oracle Linux
- CentOS-compatible systems

Testing on additional distributions is still in progress. Results may vary by distribution version, installed packages, and system role.

---

## Requirements

- Linux
- Python 3.9 or newer
- Root access for a complete scan
- `systemd` for service-related checks
- ReportLab for native PDF generation
- Standard Linux tools such as `ss`, `find`, `df`, and `systemctl`

The installer attempts to install supported virtual-environment and PDF dependencies automatically.

---

## Installation

Extract the release package:

```bash
unzip NextGenAlert-Linux-Security-Audit-1.0.0-beta.1.zip
cd NextGenAlert-Linux-Security-Audit-1.0.0-beta.1
```

Install NextGenAlert:

```bash
sudo ./install.sh
```

The installer creates:

```text
/opt/nextgenalert
/usr/local/bin/nextgenalert
```

Verify the installation:

```bash
nextgenalert version
nextgenalert doctor
```

---

## Quick Start

Run a complete security scan:

```bash
sudo nextgenalert scan
```

Example output:

```text
NextGenAlert Linux Security Audit
=======================================================
Starting security scan...

Distribution   : Ubuntu 26.04 LTS
Root mode      : Yes
Checks run     : 34
Security score : 68/100
Risk level     : High
Failed checks  : 7
Score change   : 0
History         : 0 fixed, 0 new, 34 unchanged
HTML report    : .../report.html
JSON report    : .../report.json
PDF report     : .../report.pdf

Scan completed successfully.
```

A non-root scan is supported, but privileged checks may have reduced visibility.

---

## Commands

```bash
nextgenalert --help
nextgenalert version
nextgenalert doctor
sudo nextgenalert scan
nextgenalert config
nextgenalert history
```

---

## Generated Reports

Every successful scan generates:

```text
report.html
report.json
report.pdf
```

The HTML report includes:

- Executive summary
- Security score and grade
- Deployment verdict
- Historical comparison
- Estimated risk reduction
- Executive action brief
- Remediation priorities
- Framework reference mappings
- Detailed technical evidence
- Suggested remediation commands

The PDF report is designed for sharing with managers, clients, auditors, security teams, and system administrators.

The JSON report supports automation, dashboards, CI/CD processing, SIEM integration, and custom analysis.

Display the configured report location with:

```bash
nextgenalert config
```

---

## Security Scoring

NextGenAlert uses a normalized weighted-percentage model.

### Severity weights

| Severity | Weight |
|---|---:|
| Critical | 10 |
| High | 7 |
| Medium | 4 |
| Low | 2 |
| Informational | 0 |

### Status credit

| Status | Credit |
|---|---:|
| Pass | 100% |
| Review | 75% |
| Unknown | 50% |
| Fail | 0% |
| Not applicable | Excluded |

### Security grades

| Score | Grade |
|---:|:---:|
| 97–100 | A+ |
| 90–96 | A |
| 80–89 | B |
| 70–79 | C |
| 60–69 | D |
| Below 60 | F |

A high score does not guarantee that a system is secure. Risks outside the scanner’s scope must still be evaluated.

---

## Historical Comparison

NextGenAlert compares each scan with the most recent valid report and identifies:

- Score changes
- Risk-level changes
- Fixed findings
- New findings
- Unchanged findings
- Status changes

List previous reports with:

```bash
nextgenalert history
```

---

## Framework Reference Mapping

Findings include informational mappings to:

- CIS Controls v8.1
- NIST Cybersecurity Framework 2.0

These mappings do not represent certification, attestation, legal advice, or a complete compliance assessment.

---

## Safety and Limitations

NextGenAlert is a point-in-time configuration assessment tool.

It is not:

- A penetration test
- A vulnerability exploitation framework
- Malware-detection software
- Endpoint protection
- A guarantee that a host is secure
- A formal compliance certification

Review remediation commands before applying them. Firewall, networking, SSH, authentication, and PAM changes can cause outages or administrative lockout.

Keep a tested recovery session available before modifying remote-access controls.

---

## Uninstallation

From the extracted release directory:

```bash
sudo ./uninstall.sh
```

The uninstaller removes:

```text
/opt/nextgenalert
/usr/local/bin/nextgenalert
```

Existing reports are not deleted.

---

## Build a Release

Create a clean release ZIP:

```bash
./build_release.sh
```

Generated packages are placed under:

```text
release/
```

---

## Roadmap

Planned improvements include:

- Testing on additional Linux distributions
- Additional CIS Linux Benchmark checks
- Server and workstation profiles
- Scheduled scans
- Email delivery
- SARIF export
- Multi-host reporting
- Central fleet dashboard
- Professional and enterprise editions

---
## Feedback, Bug Reports, and Feature Requests

NextGenAlert Linux Security Audit is still in beta, and feedback from Linux administrators, security engineers, and self-hosters is welcome.

If you've tested the tool, I'd especially like to hear:

- Did all 34 security checks run correctly on your system?
- Were the findings and remediation recommendations clear?
- Were the HTML, PDF, and JSON reports useful?
- Which additional Linux security checks would you like to see?
- Did you encounter installation or compatibility issues?

**[Report a bug or suggest an improvement](https://github.com/bornaly/NextGenAlert-Linux-Security-Audit/issues/new)**

When reporting an issue, please include your Linux distribution, version, and relevant error messages.

**Security reminder:** Remove passwords, tokens, public IP addresses, hostnames, and other sensitive information before sharing logs or security reports.

Even a short report about what worked or didn't work is helpful.

## Professional Security Review

The open-source scanner is free to use.

For organizations or administrators who want additional help interpreting findings and prioritizing remediation, an optional professional security review is available.

**[Learn more about NextGenAlert Security Review](https://nextgenalert.com/products/linux-security-audit/)**

This service is separate from the free open-source tool.
---

## License

This project is licensed under the Apache License 2.0.

See the `LICENSE` file for the complete terms.

---

## Developer

Developed by **Faruk Ahmed** under the **NextGenAlert** brand.

Website: https://nextgenalert.com

Use this tool only on systems you own or are authorized to assess.

---

Follow me on social media:

🔗 LinkedIn: https://www.linkedin.com/in/bornaly/  
✍️ Medium: https://medium.com/@bornaly/subscribe  
💬 Discord: https://discord.gg/FkjR2WFs  
🐦 X (Twitter): https://x.com/cyberwebpen  
📘 Facebook: https://www.facebook.com/nextgenthreat

---

## Product Preview

### Executive Dashboard

![NextGenAlert Executive Dashboard](assets/github/02-dashboard.png)

### Security Score

![NextGenAlert Security Score](assets/github/03-security-score.png)

### Executive Verdict

![NextGenAlert Executive Verdict](assets/github/04-executive-verdict.png)

