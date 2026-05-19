import json
from datetime import datetime, timezone

SEVERITY_SCORES = {
    "LOW": 15,
    "MEDIUM": 35,
    "HIGH": 65
}

STALE_DAYS_MEDIUM = 90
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


def is_builtin_user(account):
    return account.get("SamAccountName", "").lower() in ("administrator", "krbtgt")


def is_domain_controller(computer):
    dn = computer.get("DistinguishedName", "")
    return "OU=Domain Controllers" in dn


def run_users(users_json):
    findings = []

    for user in users_json:
        sam = user.get("SamAccountName")
        enabled = user.get("Enabled")
        desc = user.get("Description")

        if is_builtin_user(user):
            continue

        last_logon = parse_iso_date(user.get("LastLogonDate"))
        pwd_last_set = parse_iso_date(user.get("PasswordLastSet"))

        logon_age = days_since(last_logon)
        pwd_age = days_since(pwd_last_set)

        # -------- SU-01 --------
        if enabled and not is_builtin_user(user):
            if logon_age is None or logon_age > STALE_DAYS_HIGH:
                findings.append({
                    "control_id": "SU-01",
                    "control": "Inactive User Account",
                    "severity": "HIGH",
                    "score": SEVERITY_SCORES["HIGH"],
                    "sam_account_name": sam,
                    "evidence": {
                        "last_logon_days_ago": logon_age
                    },
                    "recommendation": "Disable or remove inactive user accounts."
                })
            elif STALE_DAYS_MEDIUM < logon_age <= STALE_DAYS_HIGH:
                findings.append({
                    "control_id": "SU-01",
                    "control": "Inactive User Account",
                    "severity": "MEDIUM",
                    "score": SEVERITY_SCORES["MEDIUM"],
                    "sam_account_name": sam,
                    "evidence": {
                        "last_logon_days_ago": logon_age
                    },
                    "recommendation": "Review user activity and disable if no longer required."
                })

        # -------- SU-02 --------
        if enabled is False:
            findings.append({
                "control_id": "SU-02",
                "control": "Disabled User Account Not Removed",
                "severity": "MEDIUM",
                "score": SEVERITY_SCORES["MEDIUM"],
                "sam_account_name": sam,
                "evidence": {
                    "enabled": False
                },
                "recommendation": "Remove or archive disabled user accounts."
            })

        # -------- SU-03 --------
        if pwd_age is not None and pwd_age > STALE_DAYS_HIGH:
            findings.append({
                "control_id": "SU-03",
                "control": "Password Not Rotated for Long Time",
                "severity": "MEDIUM",
                "score": SEVERITY_SCORES["MEDIUM"],
                "sam_account_name": sam,
                "evidence": {
                    "password_age_days": pwd_age
                },
                "recommendation": "Enforce regular password rotation."
            })

        # -------- SU-04 --------
        if not desc:
            findings.append({
                "control_id": "SU-04",
                "control": "Unidentified User Account",
                "severity": "LOW",
                "score": SEVERITY_SCORES["LOW"],
                "sam_account_name": sam,
                "evidence": {
                    "description": None
                },
                "recommendation": "Add clear ownership or purpose to user accounts."
            })

    return findings


def run_computers(computers_json):
    findings = []

    for comp in computers_json:
        name = comp.get("Name")
        enabled = comp.get("Enabled")

        if is_domain_controller(comp):
            continue

        last_logon = parse_iso_date(comp.get("LastLogonDate"))
        logon_age = days_since(last_logon)

        # -------- SC-01 --------
        if logon_age is None or logon_age > STALE_DAYS_HIGH:
            findings.append({
                "control_id": "SC-01",
                "control": "Inactive Computer Account",
                "severity": "HIGH",
                "score": SEVERITY_SCORES["HIGH"],
                "computer_name": name,
                "evidence": {
                    "last_logon_days_ago": logon_age
                },
                "recommendation": "Remove or disable inactive computer accounts."
            })
        elif STALE_DAYS_MEDIUM < logon_age <= STALE_DAYS_HIGH:
            findings.append({
                "control_id": "SC-01",
                "control": "Inactive Computer Account",
                "severity": "MEDIUM",
                "score": SEVERITY_SCORES["MEDIUM"],
                "computer_name": name,
                "evidence": {
                    "last_logon_days_ago": logon_age
                },
                "recommendation": "Review computer account activity."
            })

        # -------- SC-02 --------
        if enabled is False:
            findings.append({
                "control_id": "SC-02",
                "control": "Disabled Computer Account Not Removed",
                "severity": "MEDIUM",
                "score": SEVERITY_SCORES["MEDIUM"],
                "computer_name": name,
                "evidence": {
                    "enabled": False
                },
                "recommendation": "Remove or archive disabled computer accounts."
            })

    return findings


def run(*paths):
    # this analyzer requires exactly two JSON inputs: users and computers
    if len(paths) != 2:
        raise ValueError(
            "stale_objects_analyzer requires two input paths: users_json and computers_json"
        )

    users_path, computers_path = paths

    with open(users_path, "r", encoding="utf-8-sig") as f:
        users = json.loads(f.read().strip())

    with open(computers_path, "r", encoding="utf-8-sig") as f:
        computers = json.loads(f.read().strip())

    user_findings = run_users(users)
    computer_findings = run_computers(computers)

    findings = user_findings + computer_findings

    overall_severity = max(
        findings, key=lambda x: x["score"]
    )["severity"] if findings else "INFO"

    overall_score = max(
        [f["score"] for f in findings], default=0
    )

    return {
        "analyzer": "Stale Users & Computers Analyzer",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": {
            "severity": overall_severity,
            "score": overall_score
        },
        "findings": findings
    }