import uuid
from collections.abc import Iterable

from app.models.finding import Evidence, Finding
from app.services.finding_fingerprint import build_finding_fingerprint

SEVERITY_CODES = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONFIDENCE_CODES = {"confirmed": 4, "high": 3, "medium": 2, "low": 1, "false-positive": 0}
DEFAULT_RISK_BY_SEVERITY = {"critical": 9.8, "high": 8.1, "medium": 6.5, "low": 3.7, "info": 0.0}
RISK_SCORE_BY_CATEGORY = {
    "xss": 8.3,
    "dom-xss": 8.3,
    "deserialization": 9.8,
    "xpath-injection": 8.8,
    "cloud-misconfiguration": 8.7,
    "http-request-smuggling": 8.6,
    "html-injection": 6.1,

    "sqli": 9.8,
    "open-redirect": 6.1,
    "lfi": 8.6,
    "rfi": 8.8,
    "session-fixation": 6.8,
    "session-hijacking": 8.5,
    "command-injection": 9.8,
    "idor": 8.8,
    "header-security": 3.1,
    "edge-protection": 1.2,
    "cookie-security": 4.8,
    "information-disclosure": 5.3,
    "directory-listing": 5.8,
    "ssrf": 8.6,
    "ssti": 9.3,
    "csrf": 6.5,
    "file-upload": 8.8,
    "host-header-injection": 6.5,
    "nosql-injection": 9.1,
    "ldap-injection": 8.8,
    "metadata-exposure": 5.3,
    "transport-security": 7.4,
    "tls-ssl-configuration": 6.2,
    "subdomain-enumeration": 5.3,
    "dns-misconfiguration": 5.8,
    "business-logic": 6.5,
    "integrity-security": 6.8,
    "clickjacking": 4.3,
    "path-traversal": 7.5,
    "graphql-surface": 3.5,
    "websocket-surface": 4.0,
    "api-security": 4.8,
    "jwt-security": 7.5,
    "cache-security": 4.0,
    "xml-surface": 4.0,
    "authorization-posture": 5.5,
    "port-exposure": 3.4,
    "graphql-abuse-posture": 5.3,
    "websocket-abuse-posture": 5.3,
    "cache-poisoning-posture": 6.1,
    "xxe-posture": 6.8,
    "ssrf-chain-posture": 6.5,
    "auth-boundary-posture": 6.0,
    "upload-abuse-posture": 6.3,
    "jwt-abuse-posture": 7.0,
}


OWASP_TOP10_2021: dict[str, dict[str, object]] = {
    "A01:2021": {"name": "Broken Access Control", "unauthenticated": True},
    "A02:2021": {"name": "Cryptographic Failures", "unauthenticated": True},
    "A03:2021": {"name": "Injection", "unauthenticated": True},
    "A04:2021": {"name": "Insecure Design", "unauthenticated": True},
    "A05:2021": {"name": "Security Misconfiguration", "unauthenticated": True},
    "A06:2021": {"name": "Vulnerable and Outdated Components", "unauthenticated": False},
    "A07:2021": {"name": "Identification and Authentication Failures", "unauthenticated": False},
    "A08:2021": {"name": "Software and Data Integrity Failures", "unauthenticated": True},
    "A09:2021": {"name": "Security Logging and Monitoring Failures", "unauthenticated": False},
    "A10:2021": {"name": "Server-Side Request Forgery (SSRF)", "unauthenticated": True},
}

OWASP_TOP10_2025: dict[str, dict[str, object]] = {
    "A01:2025": {"name": "Broken Access Control", "unauthenticated": True},
    "A02:2025": {"name": "Security Misconfiguration", "unauthenticated": True},
    "A03:2025": {"name": "Software Supply Chain Failures", "unauthenticated": False},
    "A04:2025": {"name": "Cryptographic Failures", "unauthenticated": True},
    "A05:2025": {"name": "Injection", "unauthenticated": True},
    "A06:2025": {"name": "Insecure Design", "unauthenticated": True},
    "A07:2025": {"name": "Authentication Failures", "unauthenticated": False},
    "A08:2025": {"name": "Software or Data Integrity Failures", "unauthenticated": True},
    "A09:2025": {"name": "Security Logging and Alerting Failures", "unauthenticated": False},
    "A10:2025": {"name": "Mishandling of Exceptional Conditions", "unauthenticated": True},
}

FINDING_TAXONOMY: dict[str, dict[str, object]] = {
    "xss": {
        "alert_ref": "ASTRA-XSS-001",
        "cwe_id": 79,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "cvss_score": 6.1,
        "references": [
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
            "https://cwe.mitre.org/data/definitions/79.html",
        ],
    },
    "dom-xss": {
        "alert_ref": "ASTRA-DOM-XSS-001",
        "cwe_id": 79,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "cvss_score": 6.1,
        "references": [
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
            "https://cwe.mitre.org/data/definitions/79.html",
        ],
    },
    "http-request-smuggling": {
        "alert_ref": "ASTRA-HTTP-SMUGGLING-001",
        "cwe_id": 444,  # HTTP Request Smuggling
        "owasp_category_2021": "A04:2021 - Insecure Design",
        "owasp_category_2025": "A06:2025 - Insecure Design",
        "references": [
            "https://owasp.org/www-community/attacks/HTTP_Request_Smuggling",
            "https://cwe.mitre.org/data/definitions/444.html",
        ],
    },
    "xpath-injection": {
        "alert_ref": "ASTRA-XPATH-001",
        "cwe_id": 693,  # Improper Neutralization of Data in XPath Expressions
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://owasp.org/www-community/attacks/XPath_Injection",
            "https://cwe.mitre.org/data/definitions/693.html",
        ],
    },
    "deserialization": {
        "alert_ref": "ASTRA-DESERIALIZATION-001",
        "cwe_id": 502,  # Deserialization of Untrusted Data
        "owasp_category_2021": "A08:2021 - Software and Data Integrity Failures",
        "owasp_category_2025": "A08:2025 - Software or Data Integrity Failures",
        "references": [
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
            "https://cwe.mitre.org/data/definitions/502.html",
        ],
    },
    "cloud-misconfiguration": {
        "alert_ref": "ASTRA-CLOUD-001",
        "cwe_id": 200,  # Exposure of Sensitive Information to an Unauthorized Actor
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
    },
    "html-injection": {
        "alert_ref": "ASTRA-HTML-001",
        "cwe_id": 79,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
            "https://cwe.mitre.org/data/definitions/79.html",
        ],
    },
    "sqli": {
        "alert_ref": "ASTRA-SQLI-001",
        "cwe_id": 89,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8,
        "references": [
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
            "https://cwe.mitre.org/data/definitions/89.html",
        ],
    },
    "open-redirect": {
        "alert_ref": "ASTRA-REDIRECT-001",
        "cwe_id": 601,
        "owasp_category_2021": "A01:2021 - Broken Access Control",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://cwe.mitre.org/data/definitions/601.html",
            "https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
        ],
    },
    "lfi": {
        "alert_ref": "ASTRA-LFI-001",
        "cwe_id": 98,
        "owasp_category_2021": "A01:2021 - Broken Access Control",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://cwe.mitre.org/data/definitions/98.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "rfi": {
        "alert_ref": "ASTRA-RFI-001",
        "cwe_id": 98,  # Same as LFI - CWE-98: Improper Control of Filename for Inclusion/Requires in Component ('Directory Traversal')
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://cwe.mitre.org/data/definitions/98.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "session-fixation": {
        "alert_ref": "ASTRA-SESSION-FIXATION-001",
        "cwe_id": 384,  # Session Fixation
        "owasp_category_2021": "A07:2021 - Identification and Authentication Failures",
        "owasp_category_2025": "A07:2025 - Authentication Failures",
        "references": [
            "https://cwe.mitre.org/data/definitions/384.html",
            "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/",
        ],
    },
    "session-hijacking": {
        "alert_ref": "ASTRA-SESSION-HIJACKING-001",
        "cwe_id": 384,  # Session Fixation (also covers hijacking aspects)
        "owasp_category_2021": "A07:2021 - Identification and Authentication Failures",
        "owasp_category_2025": "A07:2025 - Authentication Failures",
        "references": [
            "https://cwe.mitre.org/data/definitions/384.html",
            "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/",
        ],
    },
    "command-injection": {
        "alert_ref": "ASTRA-CMD-001",
        "cwe_id": 78,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
        ],
    },
    "idor": {
        "alert_ref": "ASTRA-IDOR-001",
        "cwe_id": 639,
        "owasp_category_2021": "A01:2021 - Broken Access Control",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://cwe.mitre.org/data/definitions/639.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "header-security": {
        "alert_ref": "ASTRA-HDR-001",
        "cwe_id": 693,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/693.html",
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
        ],
    },
    "edge-protection": {
        "alert_ref": "ASTRA-EDGE-001",
        "cwe_id": None,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
        ],
    },
    "cookie-security": {
        "alert_ref": "ASTRA-COOKIE-001",
        "cwe_id": 614,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/614.html",
            "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/",
        ],
    },
    "information-disclosure": {
        "alert_ref": "ASTRA-DISC-001",
        "cwe_id": 200,
        "owasp_category_2021": "A02:2021 - Cryptographic Failures",
        "owasp_category_2025": "A04:2025 - Cryptographic Failures",
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
        ],
    },
    "directory-listing": {
        "alert_ref": "ASTRA-DIRLIST-001",
        "cwe_id": 548,  # Information Exposure Through Directory Listing
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/548.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "ssrf": {
        "alert_ref": "ASTRA-SSRF-001",
        "cwe_id": 918,
        "owasp_category_2021": "A10:2021 - Server-Side Request Forgery (SSRF)",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://cwe.mitre.org/data/definitions/918.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "ssti": {
        "alert_ref": "ASTRA-SSTI-001",
        "cwe_id": 1336,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://cwe.mitre.org/data/definitions/1336.html",
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
        ],
    },
    "csrf": {
        "alert_ref": "ASTRA-CSRF-001",
        "cwe_id": 352,
        "owasp_category_2021": "A01:2021 - Broken Access Control",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://cwe.mitre.org/data/definitions/352.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "file-upload": {
        "alert_ref": "ASTRA-UPLOAD-001",
        "cwe_id": 434,
        "owasp_category_2021": "A04:2021 - Insecure Design",
        "owasp_category_2025": "A06:2025 - Insecure Design",
        "references": [
            "https://cwe.mitre.org/data/definitions/434.html",
            "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload",
        ],
    },
    "host-header-injection": {
        "alert_ref": "ASTRA-HOST-001",
        "cwe_id": 74,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://cwe.mitre.org/data/definitions/74.html",
            "https://portswigger.net/web-security/host-header",
        ],
    },
    "nosql-injection": {
        "alert_ref": "ASTRA-NOSQL-001",
        "cwe_id": 943,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://cwe.mitre.org/data/definitions/943.html",
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
        ],
    },
    "ldap-injection": {
        "alert_ref": "ASTRA-LDAP-001",
        "cwe_id": 90,
        "owasp_category_2021": "A03:2021 - Injection",
        "owasp_category_2025": "A05:2025 - Injection",
        "references": [
            "https://cwe.mitre.org/data/definitions/90.html",
            "https://owasp.org/Top10/2025/A05_2025-Injection/",
        ],
    },
    "metadata-exposure": {
        "alert_ref": "ASTRA-META-001",
        "cwe_id": 200,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
            "https://owasp.org/www-project-web-security-testing-guide/",
        ],
    },
    "transport-security": {
        "alert_ref": "ASTRA-TLS-001",
        "cwe_id": 319,
        "owasp_category_2021": "A02:2021 - Cryptographic Failures",
        "owasp_category_2025": "A04:2025 - Cryptographic Failures",
        "references": [
            "https://cwe.mitre.org/data/definitions/319.html",
            "https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/",
        ],
    },
    "tls-ssl-configuration": {
        "alert_ref": "ASTRA-TLS-CONFIG-001",
        "cwe_id": 326,  # Inadequate Encryption Strength
        "owasp_category_2021": "A02:2021 - Cryptographic Failures",
        "owasp_category_2025": "A04:2025 - Cryptographic Failures",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "cvss_score": 6.2,
        "references": [
            "https://cwe.mitre.org/data/definitions/326.html",
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
        ],
    },
    "subdomain-enumeration": {
        "alert_ref": "ASTRA-SUBDOM-001",
        "cwe_id": 200,  # Exposure of Sensitive Information to an Unauthorized Actor
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 5.3,
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testi`ng/04-Information_Gathering",
        ],
    },
    "dns-misconfiguration": {
        "alert_ref": "ASTRA-DNS-001",
        "cwe_id": 215,  # Insertion of Sensitive Information Into Debugging Code
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 5.8,
        "references": [
            "https://cwe.mitre.org/data/definitions/215.html",
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
            "https://cheatsheetseries.owasp.org/cheatsheets/DNS_Security_Cheat_Sheet.html",
        ],
    },
    "business-logic": {
        "alert_ref": "ASTRA-BL-001",
        "cwe_id": 840,  # Business Logic Vulnerability
        "owasp_category_2021": "A04:2021 - Insecure Design",
        "owasp_category_2025": "A06:2025 - Insecure Design",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "cvss_score": 6.5,
        "references": [
            "https://cwe.mitre.org/data/definitions/840.html",
            "https://owasp.org/Top10/2025/A08_2025-Software_and_Data_Integrity_Failures/",
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testi`ng/08-Data_Guidelines",
        ],
    },
    "integrity-security": {
        "alert_ref": "ASTRA-INTEGRITY-001",
        "cwe_id": 353,
        "owasp_category_2021": "A08:2021 - Software and Data Integrity Failures",
        "owasp_category_2025": "A08:2025 - Software or Data Integrity Failures",
        "references": [
            "https://cwe.mitre.org/data/definitions/353.html",
            "https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/",
        ],
    },
    "clickjacking": {
        "alert_ref": "ASTRA-CLICK-001",
        "cwe_id": 1021,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/1021.html",
            "https://owasp.org/www-community/attacks/Clickjacking",
        ],
    },
    "path-traversal": {
        "alert_ref": "ASTRA-PATH-001",
        "cwe_id": 22,
        "owasp_category_2021": "A01:2021 - Broken Access Control",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://cwe.mitre.org/data/definitions/22.html",
            "https://owasp.org/www-community/attacks/Path_Traversal",
        ],
    },
    "graphql-surface": {
        "alert_ref": "ASTRA-GQL-001",
        "cwe_id": 200,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://graphql.org/learn/security/",
            "https://owasp.org/www-project-web-security-testing-guide/latest/6-Appendix/F-Leveraging_Dev_Tools/02-Testing_GraphQL",
        ],
    },
    "websocket-surface": {
        "alert_ref": "ASTRA-WS-001",
        "cwe_id": 200,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://owasp.org/www-community/WebSockets_Security",
            "https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html",
        ],
    },
    "api-security": {
        "alert_ref": "ASTRA-API-001",
        "cwe_id": 200,
        "owasp_category_2021": "A01:2021 - Broken Access Control",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://owasp.org/API-Security/",
            "https://owasp.org/www-project-web-security-testing-guide/",
        ],
    },
    "jwt-security": {
        "alert_ref": "ASTRA-JWT-001",
        "cwe_id": 345,
        "owasp_category_2021": "A07:2021 - Identification and Authentication Failures",
        "owasp_category_2025": "A07:2025 - Authentication Failures",
        "references": [
            "https://owasp.org/www-project-cheat-sheets/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
            "https://portswigger.net/kb/issues/00200901_jwt-none-algorithm-supported",
        ],
    },
    "cache-security": {
        "alert_ref": "ASTRA-CACHE-001",
        "cwe_id": 525,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/525.html",
            "https://owasp.org/www-community/controls/Web_Application_Caching",
        ],
    },
    "xml-surface": {
        "alert_ref": "ASTRA-XML-001",
        "cwe_id": 611,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/611.html",
            "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing",
        ],
    },
    "authorization-posture": {
        "alert_ref": "ASTRA-AUTHZ-001",
        "cwe_id": 284,
        "owasp_category_2021": "A01:2021 - Broken Access Control",
        "owasp_category_2025": "A01:2025 - Broken Access Control",
        "references": [
            "https://cwe.mitre.org/data/definitions/284.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "port-exposure": {
        "alert_ref": "ASTRA-PORT-001",
        "cwe_id": 200,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
        ],
    },
    "graphql-abuse-posture": {
        "alert_ref": "ASTRA-GQL-POSTURE-001",
        "cwe_id": 200,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/",
            "https://owasp.org/www-project-web-security-testing-guide/latest/6-Appendix/F-Leveraging_Dev_Tools/02-Testing_GraphQL",
        ],
    },
    "websocket-abuse-posture": {
        "alert_ref": "ASTRA-WS-POSTURE-001",
        "cwe_id": 346,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/346.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html",
        ],
    },
    "cache-poisoning-posture": {
        "alert_ref": "ASTRA-CACHE-POISON-001",
        "cwe_id": 444,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/444.html",
            "https://portswigger.net/web-security/web-cache-poisoning",
        ],
    },
    "xxe-posture": {
        "alert_ref": "ASTRA-XXE-POSTURE-001",
        "cwe_id": 611,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/611.html",
            "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing",
        ],
    },
    "ssrf-chain-posture": {
        "alert_ref": "ASTRA-SSRF-CHAIN-001",
        "cwe_id": 918,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/918.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "auth-boundary-posture": {
        "alert_ref": "ASTRA-AUTH-BOUNDARY-001",
        "cwe_id": 284,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/284.html",
            "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
        ],
    },
    "upload-abuse-posture": {
        "alert_ref": "ASTRA-UPLOAD-POSTURE-001",
        "cwe_id": 434,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://cwe.mitre.org/data/definitions/434.html",
            "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload",
        ],
    },
    "jwt-abuse-posture": {
        "alert_ref": "ASTRA-JWT-POSTURE-001",
        "cwe_id": 345,
        "owasp_category_2021": "A05:2021 - Security Misconfiguration",
        "owasp_category_2025": "A02:2025 - Security Misconfiguration",
        "references": [
            "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/",
            "https://owasp.org/www-project-cheat-sheets/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
        ],
    },
}


def build_finding(
    *,
    category: str,
    title: str,
    severity: str,
    confidence: str,
    url: str,
    description: str,
    remediation: str,
    evidence: Evidence,
    tags: Iterable[str] | None = None,
    alert_ref: str | None = None,
    cwe_id: int | None = None,
    owasp_category: str | None = None,
    owasp_category_2021: str | None = None,
    owasp_category_2025: str | None = None,
    references: Iterable[str] | None = None,
) -> Finding:
    meta = FINDING_TAXONOMY.get(category, {})
    normalized_severity = severity.lower()
    normalized_confidence = confidence.lower()

    # Use CVSS score if available, otherwise fall back to legacy risk scoring
    cvss_score = meta.get("cvss_score")
    if cvss_score is not None:
        risk_score = round(float(cvss_score), 1)
    else:
        risk_score = round(float(RISK_SCORE_BY_CATEGORY.get(category, DEFAULT_RISK_BY_SEVERITY.get(normalized_severity, 0.0))), 1)

    return Finding(
        id=str(uuid.uuid4()),
        fingerprint=build_finding_fingerprint(category=category, title=title, url=url, evidence=evidence),
        alert_ref=alert_ref or str(meta.get("alert_ref") or f"ASTRA-{category.upper()}-001"),
        category=category,
        title=title,
        severity=normalized_severity,
        severity_code=SEVERITY_CODES.get(normalized_severity, 0),
        risk_score=risk_score,
        confidence=normalized_confidence,
        confidence_code=CONFIDENCE_CODES.get(normalized_confidence, 1),
        url=url,
        description=description,
        remediation=remediation,
        cwe_id=cwe_id if cwe_id is not None else meta.get("cwe_id"),  # type: ignore[arg-type]
        owasp_category=owasp_category or str(meta.get("owasp_category_2025") or meta.get("owasp_category") or ""),
        owasp_category_2021=owasp_category_2021 or str(meta.get("owasp_category_2021") or ""),
        owasp_category_2025=owasp_category_2025 or str(meta.get("owasp_category_2025") or ""),
        references=list(references) if references is not None else list(meta.get("references") or []),  # type: ignore[arg-type]
        evidence=evidence,
        tags=list(tags or []),
    )


def build_owasp_top10_summary(findings: list[dict]) -> dict[str, object]:
    """Build unauthenticated OWASP Top 10 coverage and finding totals."""
    rows: dict[str, dict[str, object]] = {}
    for code, meta in OWASP_TOP10_2025.items():
        rows[code] = {
            "name": meta["name"],
            "unauthenticated_coverage": bool(meta["unauthenticated"]),
            "finding_count": 0,
            "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "status": "covered" if meta["unauthenticated"] else "excluded-auth-required-or-operational",
        }

    for finding in findings:
        category = str(finding.get("owasp_category_2025") or finding.get("owasp_category") or "")
        code = category.split(" ", 1)[0]
        if code not in rows:
            continue
        row = rows[code]
        row["finding_count"] = int(row["finding_count"]) + 1
        severity = str(finding.get("severity", "info")).lower()
        breakdown = row["severity_breakdown"]
        if isinstance(breakdown, dict):
            breakdown[severity] = int(breakdown.get(severity, 0)) + 1

    covered = [code for code, row in rows.items() if row["unauthenticated_coverage"]]
    with_findings = [code for code, row in rows.items() if int(row["finding_count"]) > 0]
    return {
        "version": "OWASP Top 10:2025",
        "source": "https://owasp.org/Top10/2025/",
        "excluded": ["A03:2025 - Software Supply Chain Failures", "A07:2025 - Authentication Failures", "A09:2025 - Security Logging and Alerting Failures"],
        "covered_unauthenticated_categories": covered,
        "categories_with_findings": with_findings,
        "coverage": rows,
    }
