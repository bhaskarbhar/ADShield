import json
from datetime import datetime

SEVERITY_SCORES = {
    "INFO": 5,
    "LOW": 15,
    "MEDIUM": 35,
    "HIGH": 65,
    "CRITICAL": 90
}

def analyze_password_policy(policy):
    findings = []

    # --- PP-01: Password Length ---
    if policy["MinPasswordLength"] < 8:
        findings.append({
            "control_id": "PP-01",
            "control": "Minimum Password Length",
            "status": "FAIL",
            "severity": "HIGH",
            "score": SEVERITY_SCORES["HIGH"],
            "evidence": f"Minimum length is {policy['MinPasswordLength']}",
            "impact": "Short passwords are vulnerable to brute-force and credential stuffing.",
            "recommendation": "Set minimum password length to at least 12 characters."
        })

    # --- PP-02: Complexity ---
    if not policy["ComplexityEnabled"]:
        findings.append({
            "control_id": "PP-02",
            "control": "Password Complexity",
            "status": "FAIL",
            "severity": "HIGH",
            "score": SEVERITY_SCORES["HIGH"],
            "evidence": "Password complexity is disabled",
            "impact": "Simple passwords significantly reduce resistance to guessing attacks.",
            "recommendation": "Enable password complexity requirements."
        })

    # --- PP-03: Password History ---
    if policy["PasswordHistoryCount"] < 5:
        findings.append({
            "control_id": "PP-03",
            "control": "Password History",
            "status": "WEAK",
            "severity": "MEDIUM",
            "score": SEVERITY_SCORES["MEDIUM"],
            "evidence": f"Password history count is {policy['PasswordHistoryCount']}",
            "impact": "Users can reuse recent passwords, enabling credential recycling.",
            "recommendation": "Enforce password history of at least 10 previous passwords."
        })

    # --- PP-04: Account Lockout ---
    if policy["LockoutThreshold"] == 0:
        findings.append({
            "control_id": "PP-04",
            "control": "Account Lockout Policy",
            "status": "FAIL",
            "severity": "CRITICAL",
            "score": SEVERITY_SCORES["CRITICAL"],
            "evidence": "Account lockout threshold is unlimited",
            "impact": "Allows unlimited brute-force attempts without restriction.",
            "recommendation": "Set lockout threshold between 5–10 failed attempts."
        })

    # --- PP-05: Password Aging ---
    if policy["MaxPasswordAgeDays"] == 0:
        findings.append({
            "control_id": "PP-05",
            "control": "Maximum Password Age",
            "status": "WEAK",
            "severity": "MEDIUM",
            "score": SEVERITY_SCORES["MEDIUM"],
            "evidence": "Passwords never expire",
            "impact": "Long-lived passwords increase exposure from credential compromise.",
            "recommendation": "Set maximum password age between 60–90 days."
        })

    return findings


def calculate_overall_risk(findings):
    if not findings:
        return {
            "overall_severity": "INFO",
            "overall_score": 0
        }

    highest = max(findings, key=lambda x: x["score"])
    return {
        "overall_severity": highest["severity"],
        "overall_score": highest["score"]
    }


def run(policy_path):
    # Read file safely, handle empty files, BOM and invalid JSON with clear errors
    with open(policy_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Strip BOM if present and whitespace
    if content.startswith('\ufeff'):
        content = content.lstrip('\ufeff')
    content = content.strip()

    if not content:
        raise ValueError(f"Password policy JSON at '{policy_path}' is empty")

    try:
        policy = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in password policy file '{policy_path}': {e}")

    findings = analyze_password_policy(policy)
    overall = calculate_overall_risk(findings)

    report = {
        "domain": policy["DomainName"],
        "collected_at": policy["CollectedAt"],
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": overall,
        "findings": findings
    }

    return report