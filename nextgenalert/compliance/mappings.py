from __future__ import annotations

from dataclasses import replace

from nextgenalert.core.models import Finding


COMPLIANCE_DISCLAIMER = (
    "Compliance mappings are informational references only. They do not "
    "represent certification, attestation, legal advice, or a complete "
    "assessment against any framework or benchmark."
)


CIS_SECURE_CONFIGURATION = (
    "CIS Controls v8.1: Control 4 - Secure Configuration of "
    "Enterprise Assets and Software"
)

CIS_ACCOUNT_MANAGEMENT = (
    "CIS Controls v8.1: Control 5 - Account Management"
)

CIS_ACCESS_CONTROL = (
    "CIS Controls v8.1: Control 6 - Access Control Management"
)

CIS_VULNERABILITY_MANAGEMENT = (
    "CIS Controls v8.1: Control 7 - Continuous Vulnerability Management"
)

CIS_AUDIT_LOG_MANAGEMENT = (
    "CIS Controls v8.1: Control 8 - Audit Log Management"
)

CIS_NETWORK_INFRASTRUCTURE = (
    "CIS Controls v8.1: Control 12 - Network Infrastructure Management"
)

CIS_NETWORK_MONITORING = (
    "CIS Controls v8.1: Control 13 - Network Monitoring and Defense"
)

CIS_ASSET_INVENTORY = (
    "CIS Controls v8.1: Control 1 - Inventory and Control of "
    "Enterprise Assets"
)

NIST_ASSET_MANAGEMENT = (
    "NIST CSF 2.0: ID.AM - Asset Management"
)

NIST_IDENTITY_ACCESS = (
    "NIST CSF 2.0: PR.AA - Identity Management, Authentication, "
    "and Access Control"
)

NIST_PLATFORM_SECURITY = (
    "NIST CSF 2.0: PR.PS - Platform Security"
)

NIST_INFRASTRUCTURE_RESILIENCE = (
    "NIST CSF 2.0: PR.IR - Technology Infrastructure Resilience"
)

NIST_CONTINUOUS_MONITORING = (
    "NIST CSF 2.0: DE.CM - Continuous Monitoring"
)


COMPLIANCE_MAPPINGS: dict[str, list[str]] = {
    # Filesystem security
    "FS-001": [
        CIS_SECURE_CONFIGURATION,
        NIST_PLATFORM_SECURITY,
    ],
    "FS-002": [
        CIS_SECURE_CONFIGURATION,
        NIST_PLATFORM_SECURITY,
    ],
    "FS-003": [
        CIS_SECURE_CONFIGURATION,
        NIST_PLATFORM_SECURITY,
    ],
    "FS-004": [
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
        NIST_PLATFORM_SECURITY,
    ],

    # Identity and account management
    "IAM-001": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],
    "IAM-002": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],
    "IAM-003": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],
    "IAM-004": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],

    # Network security
    "NET-001": [
        CIS_NETWORK_INFRASTRUCTURE,
        CIS_NETWORK_MONITORING,
        NIST_PLATFORM_SECURITY,
        NIST_INFRASTRUCTURE_RESILIENCE,
    ],
    "NET-002": [
        CIS_NETWORK_INFRASTRUCTURE,
        CIS_NETWORK_MONITORING,
        NIST_CONTINUOUS_MONITORING,
    ],
    "NET-003": [
        CIS_NETWORK_INFRASTRUCTURE,
        NIST_PLATFORM_SECURITY,
        NIST_INFRASTRUCTURE_RESILIENCE,
    ],
    "NET-004": [
        CIS_NETWORK_INFRASTRUCTURE,
        NIST_PLATFORM_SECURITY,
        NIST_INFRASTRUCTURE_RESILIENCE,
    ],

    # Patch and vulnerability management
    "PKG-001": [
        CIS_VULNERABILITY_MANAGEMENT,
        CIS_SECURE_CONFIGURATION,
        NIST_PLATFORM_SECURITY,
    ],

    # Service management
    "SRV-001": [
        CIS_SECURE_CONFIGURATION,
        NIST_PLATFORM_SECURITY,
        NIST_CONTINUOUS_MONITORING,
    ],
    "SRV-002": [
        CIS_SECURE_CONFIGURATION,
        CIS_ASSET_INVENTORY,
        NIST_ASSET_MANAGEMENT,
        NIST_PLATFORM_SECURITY,
    ],
    "SRV-003": [
        CIS_SECURE_CONFIGURATION,
        CIS_ASSET_INVENTORY,
        NIST_ASSET_MANAGEMENT,
        NIST_PLATFORM_SECURITY,
    ],

    # SSH security
    "SSH-001": [
        CIS_SECURE_CONFIGURATION,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
        NIST_PLATFORM_SECURITY,
    ],
    "SSH-002": [
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],
    "SSH-003": [
        CIS_SECURE_CONFIGURATION,
        CIS_NETWORK_INFRASTRUCTURE,
        NIST_PLATFORM_SECURITY,
    ],
    "SSH-004": [
        CIS_SECURE_CONFIGURATION,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
        NIST_PLATFORM_SECURITY,
    ],
    "SSH-005": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],

    # Security controls
    "SEC-001": [
        CIS_SECURE_CONFIGURATION,
        NIST_PLATFORM_SECURITY,
    ],
    "SEC-002": [
        CIS_ACCESS_CONTROL,
        CIS_NETWORK_MONITORING,
        NIST_IDENTITY_ACCESS,
        NIST_CONTINUOUS_MONITORING,
    ],
    "SEC-003": [
        CIS_AUDIT_LOG_MANAGEMENT,
        NIST_CONTINUOUS_MONITORING,
    ],

    # Logging and monitoring
    "LOG-001": [
        CIS_AUDIT_LOG_MANAGEMENT,
        NIST_CONTINUOUS_MONITORING,
    ],
    "LOG-002": [
        CIS_AUDIT_LOG_MANAGEMENT,
        NIST_CONTINUOUS_MONITORING,
    ],
    "LOG-003": [
        CIS_AUDIT_LOG_MANAGEMENT,
        NIST_CONTINUOUS_MONITORING,
    ],

    # System health and identification
    "SYS-000": [
        CIS_ASSET_INVENTORY,
        NIST_ASSET_MANAGEMENT,
    ],
    "SYS-001": [
        CIS_SECURE_CONFIGURATION,
        CIS_AUDIT_LOG_MANAGEMENT,
        NIST_PLATFORM_SECURITY,
        NIST_INFRASTRUCTURE_RESILIENCE,
    ],
    "SYS-002": [
        CIS_VULNERABILITY_MANAGEMENT,
        CIS_SECURE_CONFIGURATION,
        NIST_PLATFORM_SECURITY,
    ],
    "SYS-003": [
        CIS_SECURE_CONFIGURATION,
        CIS_AUDIT_LOG_MANAGEMENT,
        NIST_PLATFORM_SECURITY,
        NIST_CONTINUOUS_MONITORING,
    ],

    # Password security
    "PWD-001": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],
    "PWD-002": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
    ],
    "PWD-003": [
        CIS_ACCOUNT_MANAGEMENT,
        CIS_ACCESS_CONTROL,
        NIST_IDENTITY_ACCESS,
        NIST_CONTINUOUS_MONITORING,
    ],
}


def apply_compliance_mapping(
    finding: Finding,
) -> Finding:
    mapped_controls = COMPLIANCE_MAPPINGS.get(
        finding.check_id,
        [],
    )

    combined = list(
        dict.fromkeys(
            [
                *finding.compliance,
                *mapped_controls,
            ]
        )
    )

    if combined == finding.compliance:
        return finding

    return replace(
        finding,
        compliance=combined,
    )
