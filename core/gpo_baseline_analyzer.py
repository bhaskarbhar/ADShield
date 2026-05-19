import json
from datetime import datetime

SEVERITY_SCORES = {
    "MEDIUM": 35,
    "HIGH": 65,
    "CRITICAL": 90
}

def run(baseline_path):
    # safely read JSON with BOM handling and empty-file validation
    with open(baseline_path, "r", encoding="utf-8") as f:
        content = f.read()

    # strip UTF-8 BOM if present and whitespace
    if content.startswith('\ufeff'):
        content = content.lstrip('\ufeff')
    content = content.strip()

    if not content:
        raise ValueError(f"GPO baseline JSON at '{baseline_path}' is empty")

    data = json.loads(content)

    findings = []

    # helper to treat null as default for numeric settings
    def get_num(key, default=0):
        v = data.get(key, default)
        return default if v is None else v

    # GB-01 SMB Signing
    if get_num("SMBSigningRequired") == 0:
        findings.append({
            "control_id": "GB-01",
            "control": "SMB Signing Not Enforced",
            "severity": "HIGH",
            "score": SEVERITY_SCORES["HIGH"],
            "evidence": {"RequireSecuritySignature": 0},
            "recommendation": "Enable SMB signing on domain controllers."
        })

    # GB-02 LDAP Signing
    if get_num("LDAPSigning") < 2:
        findings.append({
            "control_id": "GB-02",
            "control": "LDAP Signing Not Enforced",
            "severity": "CRITICAL",
            "score": SEVERITY_SCORES["CRITICAL"],
            "evidence": {"LDAPServerIntegrity": data.get("LDAPSigning")},
            "recommendation": "Set LDAP server signing requirements to 'Require signing'."
        })

    # GB-03 LDAP Channel Binding
    if get_num("LDAPChannelBinding") == 0:
        findings.append({
            "control_id": "GB-03",
            "control": "LDAP Channel Binding Disabled",
            "severity": "HIGH",
            "score": SEVERITY_SCORES["HIGH"],
            "evidence": {"LdapEnforceChannelBinding": 0},
            "recommendation": "Enable LDAP channel binding."
        })

    # GB-04 NTLMv1
    if get_num("NTLMLevel") < 5:
        findings.append({
            "control_id": "GB-04",
            "control": "Weak NTLM Configuration",
            "severity": "HIGH",
            "score": SEVERITY_SCORES["HIGH"],
            "evidence": {"LmCompatibilityLevel": data.get("NTLMLevel")},
            "recommendation": "Disable NTLMv1 and enforce NTLMv2."
        })

    # GB-06 Anonymous Enumeration
    if get_num("AnonymousSIDEnum", 1) == 0:
        findings.append({
            "control_id": "GB-06",
            "control": "Anonymous SID Enumeration Enabled",
            "severity": "HIGH",
            "score": SEVERITY_SCORES["HIGH"],
            "evidence": {"RestrictAnonymous": 0},
            "recommendation": "Restrict anonymous access."
        })

    overall_severity = max(
        findings, key=lambda x: x["score"]
    )["severity"] if findings else "INFO"

    overall_score = max(
        [f["score"] for f in findings], default=0
    )

    return {
        "analyzer": "Enterprise GPO Baseline Analyzer",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": {
            "severity": overall_severity,
            "score": overall_score
        },
        "findings": findings
    }