LEGAL_VERSION = "2026-05-27"
LEGAL_EFFECTIVE_DATE = "May 27, 2026"

TERMS_TITLE = "Astra-Scan Acceptable Use, Terms of Service, and Security Testing Agreement"
PRIVACY_TITLE = "Astra-Scan Privacy Policy and Data Handling Notice"

TERMS_TEXT = """Astra-Scan Enterprise Terms of Service and Authorized Use Agreement

Effective date: June 23, 2026
Version: 2026-06-23-ENT

1. Scope of Agreement and Authorized Use
Astra-Scan is an enterprise-grade offensive security and reconnaissance platform designed exclusively for lawful, authorized, defensive vulnerability testing. By accessing or utilizing the Astra-Scan platform ("Platform"), you represent and warrant that you are acting as an authorized agent for an organization and possess explicit, written authorization to perform security assessments against the targets, environments, APIs, and infrastructure ("Targets") you submit.

2. Strict Prohibition on Unauthorized Scanning
You are strictly prohibited from utilizing the Platform to scan, probe, enumerate, exploit, or interact with any Target for which you do not have explicit, documented authorization. 
Legal Impact: Scanning unauthorized sources violates these Terms and may constitute a violation of the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, or applicable local and international cybercrime legislation. You acknowledge that unauthorized scanning carries severe legal, civil, and criminal penalties.

3. Allocation of Responsibilities
3.1 Your Responsibilities:
- Authorization & Scoping: You bear sole and absolute responsibility for verifying authorization, obtaining necessary permissions, and strictly defining the scope of your Targets.
- Operational Safety: You must manage scan timing, request rates, and payload configurations to prevent disruption, degradation, or Denial of Service (DoS) conditions on the Targets.
- Data Compliance: You are responsible for ensuring that any data, authentication materials, or payloads submitted to the Platform comply with applicable data protection laws (e.g., GDPR, CCPA) and your organizational policies.

3.2 Our Responsibilities:
- Platform Availability: We will maintain the operational integrity and availability of the Platform's control plane and reporting infrastructure.
- Secure Processing: We will securely transmit your scan configurations to the execution engines and protect your stored reports and telemetry using industry-standard encryption.
- Non-Interference: We do not independently verify your authorization nor do we interact with your Targets outside the parameters you explicitly configure and initiate.

4. Findings, Liability, and Indemnification
The Platform provides automated vulnerability analysis which may result in false positives, false negatives, or incomplete findings. You must independently validate all findings prior to operationalizing remediation.
To the maximum extent permitted by law, the Platform operators disclaim all liability for damages, downtime, data loss, or regulatory penalties resulting from your scans. You agree to fully indemnify, defend, and hold harmless the Platform operators against any third-party claims, legal actions, or regulatory proceedings arising from your unauthorized scanning or misuse of the Platform.
"""

PRIVACY_TEXT = """Astra-Scan Enterprise Privacy Policy and Data Collection Notice

Effective date: June 23, 2026
Version: 2026-06-23-ENT

1. Purpose and Scope
This Privacy Policy outlines the comprehensive data collection, processing, and retention practices employed by the Astra-Scan Platform to facilitate enterprise security assessments and maintain strict auditability.

2. Explicit Data Collection
To operate the Platform and fulfill our security obligations, we collect and process the following specific data points:
- Identity & Access Data: Email addresses, password hashes, multi-factor authentication states, and session tokens.
- Assessment Metadata: Target URLs, IP addresses, domain names, API endpoints, scan configurations, and execution timestamps.
- Authentication Materials: Cookies, bearer tokens, API keys, and custom headers submitted by you specifically for authenticated scanning.
- Scan Telemetry & Results: HTTP request/response logs generated during the scan, identified vulnerabilities, payloads delivered, and generated assessment reports.
- Audit & Legal Records: IP addresses, user agents, and timestamped records of your acceptance of these legal agreements.

3. Data Processing and Usage
The collected data is utilized exclusively for:
- Executing the security assessments as configured by you.
- Generating, rendering, and securely storing vulnerability reports.
- Maintaining an auditable trail of actions to prevent and investigate misuse or unauthorized scanning.
- Ensuring platform stability, rate-limiting, and error diagnostics.

4. Security Controls and Data Protection
All authentication materials and sensitive scan outputs are processed securely. Access to platform records is strictly limited by role-based access control (RBAC). We employ secure session handling and cryptographic hashing to protect your identity data. You remain responsible for safeguarding your local workstation and exported reports.

5. Data Retention and Deletion
- Audit Logs: Acceptance logs, authentication history, and high-level scan metadata are retained indefinitely to satisfy legal and compliance requirements.
- Scan Artifacts: Detailed vulnerability reports, HTTP traffic logs, and temporary authentication materials are retained only as long as necessary for you to retrieve them. We strongly recommend downloading your reports promptly, as operational data may be routinely purged to minimize data exposure risks.

6. Disclosure to Unauthorized Sources
We will never sell, rent, or monetize your data. We may disclose your identity, audit logs, and scan configurations to law enforcement, regulatory bodies, or third-party infrastructure owners ONLY if compelled by a valid subpoena, court order, or when reasonably necessary to investigate a severe violation of our Terms of Service (e.g., unauthorized offensive attacks).
"""


def legal_documents() -> dict[str, str]:
    return {
        "version": LEGAL_VERSION,
        "effective_date": LEGAL_EFFECTIVE_DATE,
        "terms_title": TERMS_TITLE,
        "privacy_title": PRIVACY_TITLE,
        "terms": TERMS_TEXT,
        "privacy": PRIVACY_TEXT,
    }
