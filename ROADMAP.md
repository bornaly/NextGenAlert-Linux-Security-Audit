# NextGenAlert Roadmap

This roadmap describes the planned direction of NextGenAlert Linux Security Audit.

Features and timelines may change based on testing, security requirements, and user feedback.

## Current Release

### Version 1.0.0-beta.1

The first public beta includes:

- 34 Linux security and system-health checks
- HTML, PDF, and JSON reports
- Weighted security scoring
- Security grades
- Executive security verdict
- Remediation priorities
- Estimated risk-reduction projections
- Historical scan comparison
- CIS Controls v8.1 reference mapping
- NIST Cybersecurity Framework 2.0 reference mapping
- Installer, uninstaller, and release builder

## Before Stable 1.0.0

The main goal before the stable release is validation rather than adding many new features.

Planned work:

- Test on additional Ubuntu and Debian versions
- Test on Rocky Linux and AlmaLinux
- Validate RHEL-family package and firewall checks
- Improve error handling for missing commands
- Add automated unit and integration tests
- Review all remediation guidance
- Confirm installer behavior on supported distributions
- Collect beta-user feedback
- Resolve packaging and reporting issues discovered during beta testing

## Version 1.1

Possible improvements:

- Server and workstation assessment profiles
- Configurable check selection
- SARIF export
- CSV summary export
- Improved scan-history filtering
- Better score-trend reporting
- Optional scheduled scans
- Optional email report delivery
- Additional system-hardening checks

## Version 1.2

Possible improvements:

- Broader CIS Linux Benchmark coverage
- Additional framework-reference mappings
- Custom organization baselines
- Report branding options
- Baseline exceptions and accepted-risk tracking
- Configuration-file support for scoring and thresholds
- Digitally signed release artifacts

## Version 2.0

Longer-term ideas:

- Multi-host reporting
- Central fleet dashboard
- Agent-based scheduled assessments
- Centralized report storage
- Role-based access
- Team and organization management
- API integration
- Professional and enterprise editions

## Not Planned for the Initial Stable Release

The following features will not block version 1.0.0:

- Kubernetes scanning
- Cloud security posture management
- Vulnerability exploitation
- Malware removal
- Endpoint detection and response
- Full compliance certification
- Hosted SaaS management

## Guiding Principles

Development will continue to prioritize:

- Read-only assessment
- Clear evidence
- Safe remediation guidance
- Offline operation
- Minimal external dependencies
- Cross-distribution compatibility
- Honest reporting of limitations
- Practical value for Linux administrators

## Feedback

Feature priorities will be influenced by real-world use and beta feedback.

Please include the Linux distribution, version, NextGenAlert version, and relevant sanitized output when reporting an issue.
