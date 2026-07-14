# NextGenAlert Architecture

## Overview

NextGenAlert Linux Security Audit is a modular Python command-line application that performs read-only Linux configuration assessments and generates structured reports.

The project separates check execution, scoring, compliance mapping, history comparison, configuration, and report generation into independent components.

## Design Goals

The architecture is designed around these goals:

- Read-only security assessment
- Clear and consistent findings
- Cross-distribution support
- Minimal dependencies
- Offline operation
- Extensible checks
- Structured automation output
- Human-readable reports
- Safe failure handling

## High-Level Flow

```text
CLI command
    |
    v
System and distribution detection
    |
    v
Dynamic check discovery
    |
    v
Individual security checks
    |
    v
Finding objects
    |
    +--> Compliance reference mapping
    |
    +--> Weighted scoring
    |
    +--> Historical comparison
    |
    v
HTML, JSON, and PDF reports
```

## Main Components

### CLI

Location:

```text
nextgenalert/cli/
```

Responsibilities:

- Parse commands
- Start scans
- Run compatibility checks
- Display version information
- Display configuration
- List report history
- Coordinate report generation

Primary entry point:

```text
nextgenalert.cli.main:main
```

### Core Engine

Location:

```text
nextgenalert/core/
```

Responsibilities:

- Detect the operating system and distribution family
- Discover available checks
- Execute checks safely
- Convert unexpected check failures into `unknown` findings
- Return a complete scan result

### Security Checks

Location:

```text
nextgenalert/checks/
```

Each check defines:

- Check ID
- Title
- Category
- Severity
- Root requirement
- Distribution support
- Evidence collection
- Result status
- Recommendation
- Remediation guidance
- References

Checks return a common `Finding` object.

### Finding Model

Location:

```text
nextgenalert/core/models.py
```

A finding contains:

- Check ID
- Title
- Category
- Status
- Severity
- Summary
- Evidence
- Risk explanation
- Recommendation
- Remediation commands
- References
- Compliance mappings
- Root requirement
- Distribution family

Supported statuses:

```text
pass
fail
review
unknown
not_applicable
```

Supported severities:

```text
critical
high
medium
low
info
```

### Scoring Engine

Location:

```text
nextgenalert/scoring/
```

The scoring engine uses normalized weighted scoring.

Severity weights:

```text
critical = 10
high     = 7
medium   = 4
low      = 2
info     = 0
```

Status credit:

```text
pass           = 100%
review         = 75%
unknown        = 50%
fail           = 0%
not_applicable = excluded
```

The normalized model allows scores to remain comparable as checks are added.

### Compliance Mapping

Location:

```text
nextgenalert/compliance/
```

The compliance layer attaches informational references to findings.

Current frameworks:

- CIS Controls v8.1
- NIST Cybersecurity Framework 2.0

Mappings are informational and do not establish certification or compliance.

### Historical Comparison

Location:

```text
nextgenalert/history/
```

Responsibilities:

- Locate the most recent previous JSON report
- Compare finding statuses
- Calculate score changes
- Identify fixed findings
- Identify new findings
- Track unchanged findings
- Track status changes
- List recent scans

### Configuration

Location:

```text
nextgenalert/config/
```

Responsibilities:

- Determine report storage location
- Display active configuration
- Preserve report ownership when scans run with sudo
- Manage paths used by report generation

### Report Generation

Location:

```text
nextgenalert/reports/
```

Generated formats:

#### HTML

The HTML report combines:

- A packaged HTML template
- Packaged CSS
- Executive summary
- Security verdict
- Score projection
- Compliance references
- Historical comparison
- Detailed findings

#### JSON

The JSON report provides:

- Product metadata
- Distribution information
- Security score
- Scoring method
- Finding summary
- Historical comparison
- Complete structured findings

#### PDF

The PDF report is generated natively using ReportLab.

It does not depend on a browser or HTML-to-PDF engine.

### Templates and Assets

Locations:

```text
nextgenalert/templates/
nextgenalert/assets/
```

These files are included in the Python package through setuptools package-data configuration and `MANIFEST.in`.

## Installation Architecture

The installer creates an isolated virtual environment:

```text
/opt/nextgenalert/venv
```

The global command is exposed through:

```text
/usr/local/bin/nextgenalert
```

The installer does not replace the operating system Python environment.

## Report Storage

Reports are generated outside the installed package.

Each scan creates a timestamped directory containing:

```text
report.html
report.json
report.pdf
```

Reports remain available after uninstalling NextGenAlert.

## Security Boundaries

NextGenAlert:

- Reads system configuration and status
- Runs standard administrative inspection commands
- Does not exploit vulnerabilities
- Does not automatically apply remediation
- Does not upload scan data
- Does not require a network connection for scanning
- Does not claim to provide complete compliance coverage

## Extending the Scanner

A new check should:

1. Inherit from the project’s base check interface.
2. Define a unique check ID.
3. Collect narrowly scoped evidence.
4. Return a valid `Finding`.
5. Avoid modifying the system.
6. Handle missing commands and files safely.
7. Include clear recommendations and references.
8. Be tested on applicable distribution families.

## Packaging

Release packaging includes:

- Python source
- Templates
- CSS assets
- README
- License
- Changelog
- Roadmap
- Architecture documentation
- Installer
- Uninstaller

Development backups, cache files, Git metadata, local reports, and build artifacts are excluded.

## Future Architecture

Potential future components include:

- Profile-based check selection
- Scheduled execution
- SARIF export
- Multi-host aggregation
- Centralized report storage
- Fleet dashboard
- Signed releases
- Professional and enterprise modules
