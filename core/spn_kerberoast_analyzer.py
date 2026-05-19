import json
from datetime import datetime, timezone

SEVERITY_SCORES = {
    "INFO": 5,
    "MEDIUM": 35,
    "HIGH": 65,
    "CRITICAL": 90
}

STALE_DAYS_HIGH = 180
PASSWORD_AGE_HIGH = 180


def days_since(date_value):
    if not date_value:
        return None
    if isinstance(date_value, str):
        try:
            date_value = datetime.fromisoformat(date_value)
        except ValueError:
            return None
    now = datetime.now(timezone.utc)
    return (now - date_value.replace(tzinfo=timezone.utc)).days


def calculate_confidence(severity, risk_factors):
    """
    Confidence reflects how strongly we believe this finding
    based on severity and number of contributing risk factors.
    """
    if severity == "CRITICAL":
        return "VERY_HIGH"
    if severity == "HIGH" and len(risk_factors) >= 2:
        return "HIGH"
    if severity == "HIGH":
        return "MEDIUM"
    if severity == "MEDIUM":
        return "LOW"
    return "INFO"


def analyze_spn_account(account):
    findings = []
    risk_factors = []

    pwd_age_days = days_since(account.get("PasswordLastSet"))
    logon_age_days = days_since(account.get("LastLogonDate"))

    # --- KR-01: SPN Present (baseline) ---
    risk_factors.append("SPN_PRESENT")

    # --- KR-02: Password Never Expires ---
    if account.get("PasswordNeverExpires"):
        risk_factors.append("PASSWORD_NEVER_EXPIRES")

    # --- KR-03: Password Age ---
    if pwd_age_days is not None and pwd_age_days > PASSWORD_AGE_HIGH:
        risk_factors.append("PASSWORD_OLD")

    # --- KR-04: Account Activity ---
    if logon_age_days is None:
        risk_factors.append("NEVER_LOGGED_IN")
    elif logon_age_days > STALE_DAYS_HIGH:
        risk_factors.append("STALE_ACCOUNT")

    # --- KR-05: Privilege Context ---
    if account.get("IsPrivileged"):
        risk_factors.append("PRIVILEGED_ACCOUNT")

    # --- Severity Decision Logic (unchanged behavior) ---
    if "PRIVILEGED_ACCOUNT" in risk_factors:
        severity = "CRITICAL"
    elif "PASSWORD_NEVER_EXPIRES" in risk_factors and (
        "STALE_ACCOUNT" in risk_factors or "NEVER_LOGGED_IN" in risk_factors
    ):
        severity = "HIGH"
    elif "PASSWORD_NEVER_EXPIRES" in risk_factors:
        severity = "HIGH"
    elif "STALE_ACCOUNT" in risk_factors or "NEVER_LOGGED_IN" in risk_factors:
        severity = "HIGH"
    else:
        severity = "MEDIUM"

    confidence = calculate_confidence(severity, risk_factors)

    findings.append({
        "control_id": "KR-01",
        "control": "Kerberoastable Service Account",
        "severity": severity,
        "confidence": confidence,
        "score": SEVERITY_SCORES[severity],
        "sam_account_name": account.get("SamAccountName"),
        "spns": account.get("ServicePrincipalName"),
        "risk_factors": risk_factors,
        "evidence": {
            "password_never_expires": account.get("PasswordNeverExpires"),
            "password_age_days": pwd_age_days,
            "last_logon_age_days": logon_age_days,
            "is_privileged": account.get("IsPrivileged")
        },
        "impact": (
            "Kerberos service tickets for this account can be requested and "
            "offline cracked if weak password hygiene exists."
        ),
        "recommendation": (
            "Use gMSA where possible, rotate passwords regularly, "
            "remove unnecessary SPNs, and avoid privilege assignment."
        )
    })

    return findings


def run(spn_json_path):
    # Read file safely, handle BOM, empty files and invalid JSON
    with open(spn_json_path, "r", encoding="utf-8") as f:
        content = f.read()

    if content.startswith('\ufeff'):
        content = content.lstrip('\ufeff')
    content = content.strip()

    if not content:
        raise ValueError(f"SPN accounts JSON at '{spn_json_path}' is empty")

    try:
        accounts = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in SPN accounts file '{spn_json_path}': {e}")

    if isinstance(accounts, dict):
        accounts = [accounts]

    all_findings = []
    for account in accounts:
        all_findings.extend(analyze_spn_account(account))

    overall_severity = max(
        all_findings, key=lambda x: x["score"]
    )["severity"] if all_findings else "INFO"

    overall_score = max(
        [f["score"] for f in all_findings], default=0
    )

    return {
        "analyzer": "SPN / Kerberoast Analyzer",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": {
            "severity": overall_severity,
            "score": overall_score
        },
        "findings": all_findings
    }