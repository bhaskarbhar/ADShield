import json
from datetime import datetime, timezone

SEVERITY_SCORES = {
    "INFO": 5,
    "MEDIUM": 35,
    "HIGH": 65,
    "CRITICAL": 90
}

STALE_DAYS_HIGH = 180


def parse_iso_date(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def days_since(date_value):
    if not date_value:
        return None
    now = datetime.now(timezone.utc)
    return (now - date_value.astimezone(timezone.utc)).days


def is_builtin_administrator(account):
    return account.get("SamAccountName", "").lower() == "administrator"


def is_service_account(account):
    name = account.get("SamAccountName", "").lower()
    desc = (account.get("Description") or "").lower()
    return name.startswith("svc_") or "service" in desc


def run(priv_json_path):
    # read file safely, handle BOM, empty files, and invalid JSON
    with open(priv_json_path, "r", encoding="utf-8") as f:
        content = f.read()

    # strip UTF-8 BOM if present and whitespace
    if content.startswith('\ufeff'):
        content = content.lstrip('\ufeff')
    content = content.strip()

    if not content:
        raise ValueError("Privileged accounts JSON is empty")

    try:
        accounts = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in privileged accounts file '{priv_json_path}': {e}")

    if isinstance(accounts, dict):
        accounts = [accounts]

    findings = []

    for acct in accounts:
        sam = acct.get("SamAccountName")
        priv_groups = acct.get("PrivilegedGroups")
        pwd_never_expires = acct.get("PasswordNeverExpires")
        enabled = acct.get("Enabled")
        desc = acct.get("Description")

        pwd_last_set = parse_iso_date(acct.get("PasswordLastSet"))
        last_logon = parse_iso_date(acct.get("LastLogonDate"))
        logon_age_days = days_since(last_logon)

        builtin_admin = is_builtin_administrator(acct)
        service_acct = is_service_account(acct)

        # ---------------- PA-01 ----------------
        findings.append({
            "control_id": "PA-01",
            "control": "Membership in Tier-0 Privileged Groups",
            "severity": "CRITICAL",
            "confidence": "MEDIUM" if builtin_admin else "HIGH",
            "score": SEVERITY_SCORES["CRITICAL"],
            "sam_account_name": sam,
            "evidence": {
                "privileged_groups": priv_groups
            },
            "impact": "Compromise of this account results in full domain compromise.",
            "recommendation": "Minimize Tier-0 membership and enforce strict monitoring."
        })

        # ---------------- PA-02 ----------------
        if pwd_never_expires:
            findings.append({
                "control_id": "PA-02",
                "control": "Non-Expiring Password on Privileged Account",
                "severity": "CRITICAL",
                "confidence": "MEDIUM" if builtin_admin else "HIGH",
                "score": SEVERITY_SCORES["CRITICAL"],
                "sam_account_name": sam,
                "evidence": {
                    "password_never_expires": True
                },
                "impact": "Provides an infinite window for offline or online password attacks.",
                "recommendation": "Ensure all privileged accounts have regularly rotating passwords."
            })

        # ---------------- PA-03 ----------------
        if not builtin_admin:
            if logon_age_days is None or logon_age_days > STALE_DAYS_HIGH:
                findings.append({
                    "control_id": "PA-03",
                    "control": "Inactive Privileged Account",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                    "score": SEVERITY_SCORES["HIGH"],
                    "sam_account_name": sam,
                    "evidence": {
                        "last_logon_days_ago": logon_age_days
                    },
                    "impact": "Inactive privileged accounts are prime targets for persistence.",
                    "recommendation": "Disable or remove privileges from inactive admin accounts."
                })

        # ---------------- PA-04 ----------------
        if service_acct:
            findings.append({
                "control_id": "PA-04",
                "control": "Privileged Service Account",
                "severity": "CRITICAL",
                "confidence": "HIGH",
                "score": SEVERITY_SCORES["CRITICAL"],
                "sam_account_name": sam,
                "evidence": {
                    "service_account": True
                },
                "impact": "Service accounts with admin rights create high-impact lateral movement paths.",
                "recommendation": "Remove privileged rights from service accounts or migrate to gMSA."
            })

        # ---------------- PA-06 ----------------
        if not desc:
            findings.append({
                "control_id": "PA-06",
                "control": "Unidentified Privileged Account",
                "severity": "MEDIUM",
                "confidence": "MEDIUM",
                "score": SEVERITY_SCORES["MEDIUM"],
                "sam_account_name": sam,
                "evidence": {
                    "description": None
                },
                "impact": "Lack of ownership reduces accountability and increases security risk.",
                "recommendation": "Ensure all privileged accounts have clear ownership documentation."
            })

        # ---------------- PA-07 ----------------
        if enabled is False:
            findings.append({
                "control_id": "PA-07",
                "control": "Disabled Privileged Account Present",
                "severity": "INFO",
                "confidence": "LOW",
                "score": SEVERITY_SCORES["INFO"],
                "sam_account_name": sam,
                "evidence": {
                    "enabled": False
                },
                "impact": "Disabled privileged accounts may be re-enabled during attacks.",
                "recommendation": "Remove or archive disabled privileged accounts."
            })

    overall_severity = max(
        findings, key=lambda x: x["score"]
    )["severity"] if findings else "INFO"

    overall_score = max(
        [f["score"] for f in findings], default=0
    )

    return {
        "analyzer": "Privileged Accounts Analyzer",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": {
            "severity": overall_severity,
            "score": overall_score
        },
        "findings": findings
    }