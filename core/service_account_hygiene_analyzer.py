import json
from datetime import datetime, timezone

SEVERITY_SCORES = {
    "LOW": 15,
    "MEDIUM": 35,
    "HIGH": 65
}

STALE_DAYS = 180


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


def is_service_account(account):
    sam = account.get("SamAccountName", "").lower()
    desc = (account.get("Description") or "").lower()

    if sam == "krbtgt":
        return False

    if sam.endswith("$"):
        return False  # gMSA / computer-style accounts

    return (
        sam.startswith("svc_") or
        sam.startswith("service") or
        "service" in desc or
        "application" in desc
    )


def run(service_accounts_path):
    # read file safely, handle BOM and empty content
    with open(service_accounts_path, "r", encoding="utf-8") as f:
        content = f.read()

    # strip UTF-8 BOM if present and whitespace
    if content.startswith('\ufeff'):
        content = content.lstrip('\ufeff')
    content = content.strip()

    if not content:
        raise ValueError("Service accounts JSON is empty")

    accounts = json.loads(content)

    if isinstance(accounts, dict):
        accounts = [accounts]

    findings = []

    for acct in accounts:
        if not is_service_account(acct):
            continue

        sam = acct.get("SamAccountName")
        enabled = acct.get("Enabled")
        pwd_never_expires = acct.get("PasswordNeverExpires")
        desc = acct.get("Description")

        last_logon = parse_iso_date(acct.get("LastLogonDate"))
        pwd_last_set = parse_iso_date(acct.get("PasswordLastSet"))

        logon_age = days_since(last_logon)

        # -------- SA-01 --------
        if pwd_never_expires:
            findings.append({
                "control_id": "SA-01",
                "control": "Service Account with Non-Expiring Password",
                "severity": "HIGH",
                "score": SEVERITY_SCORES["HIGH"],
                "sam_account_name": sam,
                "evidence": {
                    "password_never_expires": True
                },
                "recommendation": "Rotate passwords regularly or migrate to gMSA."
            })

        # -------- SA-02 --------
        if enabled and logon_age is None:
            findings.append({
                "control_id": "SA-02",
                "control": "Orphaned Service Account",
                "severity": "HIGH",
                "score": SEVERITY_SCORES["HIGH"],
                "sam_account_name": sam,
                "evidence": {
                    "last_logon_days_ago": None
                },
                "recommendation": "Disable or remove unused service accounts."
            })

        # -------- SA-03 --------
        if logon_age is not None and logon_age > STALE_DAYS:
            findings.append({
                "control_id": "SA-03",
                "control": "Stale Service Account",
                "severity": "MEDIUM",
                "score": SEVERITY_SCORES["MEDIUM"],
                "sam_account_name": sam,
                "evidence": {
                    "last_logon_days_ago": logon_age
                },
                "recommendation": "Review service usage and rotate credentials."
            })

        # -------- SA-04 --------
        if not desc:
            findings.append({
                "control_id": "SA-04",
                "control": "Service Account Without Description",
                "severity": "MEDIUM",
                "score": SEVERITY_SCORES["MEDIUM"],
                "sam_account_name": sam,
                "evidence": {
                    "description": None
                },
                "recommendation": "Document ownership and purpose of service accounts."
            })

        # -------- SA-05 --------
        if pwd_never_expires and not sam.endswith("$"):
            findings.append({
                "control_id": "SA-05",
                "control": "Human-Managed Service Account",
                "severity": "LOW",
                "score": SEVERITY_SCORES["LOW"],
                "sam_account_name": sam,
                "evidence": {
                    "gmsa": False
                },
                "recommendation": "Migrate to Group Managed Service Accounts (gMSA)."
            })

    overall_severity = max(
        findings, key=lambda x: x["score"]
    )["severity"] if findings else "INFO"

    overall_score = max(
        [f["score"] for f in findings], default=0
    )

    return {
        "analyzer": "Service Account Hygiene Analyzer",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": {
            "severity": overall_severity,
            "score": overall_score
        },
        "findings": findings
    }