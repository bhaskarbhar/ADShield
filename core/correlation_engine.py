import json
from datetime import datetime

SEVERITY_SCORES = {
    "INFO": 5,
    "HIGH": 65,
    "CRITICAL": 90
}


# ---------- Helpers ----------

def load_findings(report_path):
    with open(report_path, "r", encoding="utf-8") as f:
        data = json.loads(f.read())
    return data.get("findings", [])


def index_findings_by_account(*reports):
    index = {}

    for report in reports:
        for finding in report:
            sam = finding.get("sam_account_name")
            if not sam:
                continue
            index.setdefault(sam, []).append(finding)

    return index


def has_control(findings, prefix):
    return any(f["control_id"].startswith(prefix) for f in findings)


def count_severity(findings, severity):
    return sum(1 for f in findings if f.get("severity") == severity)


# ---------- Correlation Logic ----------

def correlate(account, findings):
    correlated = []

    # Core signals
    is_privileged = has_control(findings, "PA-01")
    is_priv_service = has_control(findings, "PA-04")
    is_stale = has_control(findings, "SU-01")
    is_kerberoastable = has_control(findings, "KR-01")

    # Hygiene signals
    weak_password = has_control(findings, "PP-02") or has_control(findings, "PP-05")
    sa_high_risk = has_control(findings, "SA-01") or has_control(findings, "SA-02")
    sa_hygiene = has_control(findings, "SA-01") or has_control(findings, "SA-04")

    # ---------- CA-01 ----------
    if is_privileged and is_stale:
        correlated.append({
            "control_id": "CA-01",
            "control": "Stale Privileged Account",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "score": SEVERITY_SCORES["CRITICAL"],
            "sam_account_name": account,
            "evidence": ["PA-01", "SU-01"],
            "impact": "Inactive privileged accounts enable silent domain compromise.",
            "recommendation": "Remove privileges or disable inactive admin accounts."
        })

    # ---------- CA-02 ----------
    if is_privileged and is_kerberoastable:
        correlated.append({
            "control_id": "CA-02",
            "control": "Kerberoastable Privileged Account",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "score": SEVERITY_SCORES["CRITICAL"],
            "sam_account_name": account,
            "evidence": ["PA-01", "KR-01"],
            "impact": "Kerberoastable admin accounts enable rapid privilege escalation.",
            "recommendation": "Remove SPNs or privileged rights; use gMSA."
        })

    # ---------- CA-03 ----------
    if is_stale and is_kerberoastable:
        correlated.append({
            "control_id": "CA-03",
            "control": "Stale Kerberoastable Account",
            "severity": "HIGH",
            "confidence": "HIGH",
            "score": SEVERITY_SCORES["HIGH"],
            "sam_account_name": account,
            "evidence": ["SU-01", "KR-01"],
            "impact": "Stale Kerberos service accounts increase cracking success.",
            "recommendation": "Rotate passwords and remove unused SPNs."
        })

    # ---------- CA-04 ----------
    if is_priv_service and (weak_password or is_stale or sa_hygiene):
        correlated.append({
            "control_id": "CA-04",
            "control": "Privileged Service Account with Weak Hygiene",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "score": SEVERITY_SCORES["CRITICAL"],
            "sam_account_name": account,
            "evidence": ["PA-04", "PP/SA/SU"],
            "impact": "Privileged service accounts with weak hygiene enable stealth persistence.",
            "recommendation": "Migrate to gMSA and enforce strict credential hygiene."
        })

    # ---------- CA-06 ----------
    if is_kerberoastable and sa_high_risk:
        correlated.append({
            "control_id": "CA-06",
            "control": "Kerberoastable Service Account with Poor Hygiene",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "score": SEVERITY_SCORES["CRITICAL"],
            "sam_account_name": account,
            "evidence": ["KR-01", "SA-01/SA-02"],
            "impact": "Kerberoastable service accounts with weak hygiene are prime offline cracking targets.",
            "recommendation": "Migrate to gMSA, rotate credentials, and remove unnecessary SPNs."
        })

    # ---------- CA-05 ----------
    if count_severity(findings, "HIGH") >= 3 and not is_privileged:
        correlated.append({
            "control_id": "CA-05",
            "control": "Multiple High-Risk Findings on Single Account",
            "severity": "HIGH",
            "confidence": "MEDIUM",
            "score": SEVERITY_SCORES["HIGH"],
            "sam_account_name": account,
            "evidence": ["Multiple HIGH findings"],
            "impact": "Multiple weaknesses indicate elevated likelihood of compromise.",
            "recommendation": "Perform focused security review of this account."
        })

    return correlated


# ---------- Entry Point ----------

def run(*report_paths):
    reports = [load_findings(p) for p in report_paths]
    indexed = index_findings_by_account(*reports)

    correlated_findings = []

    for account, findings in indexed.items():
        correlated_findings.extend(correlate(account, findings))

    overall_severity = max(
        correlated_findings, key=lambda x: x["score"]
    )["severity"] if correlated_findings else "INFO"

    overall_score = max(
        [f["score"] for f in correlated_findings], default=0
    )

    return {
        "analyzer": "Cross-Analyzer Correlation Engine",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": {
            "severity": overall_severity,
            "score": overall_score
        },
        "findings": correlated_findings
    }