import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CveRule:
    product: str
    field: str
    pattern: str
    cve_ids: tuple[str, ...]
    summary: str
    category_pattern: str | None = None


CURATED_RULES: tuple[CveRule, ...] = (
    CveRule(
        product="Apache HTTP Server",
        field="server",
        pattern=r"apache(?:/?httpd)?[/ ]2\.4\.49\b",
        cve_ids=("CVE-2021-41773",),
        summary="Apache HTTP Server 2.4.49 was fingerprinted; known path traversal/RCE exposure exists for this version.",
        category_pattern=r"^(path-traversal|lfi|rce|command-injection)$",
    ),
    CveRule(
        product="Apache HTTP Server",
        field="server",
        pattern=r"apache(?:/?httpd)?[/ ]2\.4\.50\b",
        cve_ids=("CVE-2021-42013",),
        summary="Apache HTTP Server 2.4.50 was fingerprinted; known traversal/RCE exposure exists for this version.",
        category_pattern=r"^(path-traversal|lfi|rce|command-injection)$",
    ),
    CveRule(
        product="Apache HTTP Server",
        field="server",
        pattern=r"apache(?:/?httpd)?[/ ]2\.4\.(?:4[9-9]|5[0-1])\b",
        cve_ids=("CVE-2021-41773", "CVE-2021-42013"),
        summary="Apache HTTP Server banner aligns with a 2.4.49-2.4.51 build family that warrants targeted review for traversal-era issues.",
        category_pattern=r"^(path-traversal|lfi|rce|command-injection)$",
    ),
    CveRule(
        product="Exim",
        field="server",
        pattern=r"exim[/ ]4\.9[0-5]\b",
        cve_ids=("CVE-2019-15846",),
        summary="An Exim build in a commonly vulnerable range was exposed in the server banner.",
        category_pattern=r"^(rce|command-injection)$",
    ),
    CveRule(
        product="Microsoft Exchange",
        field="x-owa-version",
        pattern=r"15\.1\.(?:2176|2308|2375)\.\d+\b",
        cve_ids=("CVE-2021-34473", "CVE-2021-34523", "CVE-2021-31207"),
        summary="Exchange OWA version fingerprint aligns with ProxyShell-era vulnerable builds.",
        category_pattern=r"^(rce|command-injection|ssrf)$",
    ),
    CveRule(
        product="Apache Tomcat",
        field="server",
        pattern=r"apache-coyote[/ ]1\.1|tomcat[/ ]9\.0\.0\.m(?:1[0-9]|2[0-6])\b",
        cve_ids=("CVE-2017-12617",),
        summary="Apache Tomcat banner aligns with versions commonly exposed to PUT-based RCE risk when misconfigured.",
        category_pattern=r"^(rce|command-injection)$",
    ),
    CveRule(
        product="Apache Tomcat",
        field="server",
        pattern=r"tomcat[/ ]8\.5\.(?:0|1|2|3|4|5|6|7|8|9|1\d|2\d|3\d)\b",
        cve_ids=("CVE-2020-1938",),
        summary="Apache Tomcat 8.5 banner aligns with builds commonly reviewed for AJP exposure risks such as Ghostcat.",
        category_pattern=r"^(path-traversal|lfi)$",
    ),
    CveRule(
        product="Atlassian Confluence",
        field="x-confluence-request-time",
        pattern=r".+",
        cve_ids=("CVE-2022-26134",),
        summary="Confluence-specific headers were observed; exposed versions should be reviewed for OGNL injection risk.",
        category_pattern=r"^(rce|command-injection|ssti)$",
    ),
    CveRule(
        product="Atlassian Jira",
        field="x-arequestid",
        pattern=r".+",
        cve_ids=("CVE-2021-26086",),
        summary="Atlassian Jira headers were observed; exposed builds should be reviewed for historical file-read and auth-bypass era issues.",
        category_pattern=r"^(path-traversal|lfi|auth-bypass)$",
    ),
    CveRule(
        product="Jenkins",
        field="x-jenkins",
        pattern=r"2\.(?:0|1|2|3|4|5|6|7|8|9|1\d|2\d|3\d)\.\d+\b",
        cve_ids=("CVE-2024-23897",),
        summary="A Jenkins controller banner was exposed in a version range commonly reviewed for CLI parsing risk.",
        category_pattern=r"^(path-traversal|lfi|rce|command-injection)$",
    ),
    CveRule(
        product="Jenkins",
        field="x-jenkins-session",
        pattern=r".+",
        cve_ids=("CVE-2024-23897",),
        summary="Jenkins session headers were observed; exposed controllers should be checked against current advisory posture.",
        category_pattern=r"^(path-traversal|lfi|rce|command-injection)$",
    ),
    CveRule(
        product="Spring Boot",
        field="x-application-context",
        pattern=r".+",
        cve_ids=("CVE-2022-22965",),
        summary="Spring application context headers were exposed; deployments should be reviewed for historical Spring4Shell-era exposure.",
        category_pattern=r"^(rce|command-injection|deserialization)$",
    ),
    CveRule(
        product="F5 BIG-IP",
        field="server",
        pattern=r"\bbig-ip\b|\bf5\b",
        cve_ids=("CVE-2020-5902",),
        summary="F5 BIG-IP indicators were exposed in headers; vulnerable management planes should be reviewed against TMUI era issues.",
        category_pattern=r"^(rce|command-injection|path-traversal)$",
    ),
    CveRule(
        product="OpenSSL",
        field="server",
        pattern=r"openssl[/ ]1\.0\.1[a-z]?\b",
        cve_ids=("CVE-2014-0160",),
        summary="OpenSSL 1.0.1-era banner indicators were observed; this family is historically associated with Heartbleed exposure.",
        category_pattern=r"^(information-disclosure|memory-leak)$",
    ),
    CveRule(
        product="WordPress",
        field="response_excerpt",
        pattern=r"wp-content|wp-includes",
        cve_ids=("CVE-2024-27956",),
        summary="WordPress surface markers were observed; plugin and core exposure should be reviewed against current CMS patch posture.",
        category_pattern=r"^sqli$",
    ),
)


def enrich_with_cves(finding: dict[str, Any]) -> dict[str, Any]:
    headers = {str(k).lower(): str(v) for k, v in ((finding.get("evidence") or {}).get("response_headers") or {}).items()}
    notes = " ".join(str(item) for item in ((finding.get("evidence") or {}).get("notes") or []))
    excerpt = str((finding.get("evidence") or {}).get("response_excerpt") or "")
    text_fields = {"notes": notes, "response_excerpt": excerpt, **headers}

    matches: list[str] = []
    rationale: list[str] = []
    finding_category = str(finding.get("category", "")).lower()
    
    for rule in CURATED_RULES:
        if rule.category_pattern and not re.search(rule.category_pattern, finding_category, re.IGNORECASE):
            continue
            
        haystack = text_fields.get(rule.field, "")
        if haystack and re.search(rule.pattern, haystack, re.IGNORECASE):
            for cve_id in rule.cve_ids:
                if cve_id not in matches:
                    matches.append(cve_id)
            rationale.append(f"{rule.product}: {rule.summary}")

    if matches:
        finding["cve_ids"] = matches
        classification = dict(finding.get("classification") or {})
        classification.setdefault("intelligence", {})
        intelligence = classification["intelligence"]
        if isinstance(intelligence, dict):
            intelligence["cve_match_rationale"] = rationale
        finding["classification"] = classification
    else:
        finding.setdefault("cve_ids", [])
    return finding
