import json
from datetime import datetime

# MITRE ATT&CK Framework Mapping
MITRE_MAP = {
    "PA-01": "T1069", "PA-02": "T1078", "PA-03": "T1078", 
    "PA-04": "T1078", "PA-06": "T1078", "PA-07": "T1078",
    "PP-01": "T1110", "PP-02": "T1110", "PP-03": "T1110",
    "PP-04": "T1110", "PP-05": "T1110",
    "KR-01": "T1558",
    "SA-01": "T1078", "SA-02": "T1078", "SA-03": "T1078", 
    "SA-04": "T1078", "SA-05": "T1078",
    "SU-01": "T1078", "SU-02": "T1078", "SU-03": "T1078", "SU-04": "T1078",
    "SC-01": "T1078", "SC-02": "T1078",
    "GB-01": "T1557", "GB-02": "T1557", "GB-03": "T1557", "GB-04": "T1557",
    "GB-06": "T1087",
    "CA-01": "T1078", "CA-02": "T1558", "CA-03": "T1558",
    "CA-04": "T1078", "CA-05": "T1078", "CA-06": "T1558"
}

def collect_findings(reports):
    findings = []
    for r in reports:
        for finding in r.get("findings", []):
            cid = finding.get("control_id", "")
            finding["mitre_id"] = MITRE_MAP.get(cid, "N/A")
            findings.append(finding)
    return findings


def summarize(findings):
    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for f in findings:
        sev = f.get("severity", "").lower()
        if sev in summary:
            summary[sev] += 1

    summary["total"] = sum(summary.values())
    return summary


def overall_risk(findings):
    if not findings:
        return {"severity": "INFO", "score": 0}

    highest = max(findings, key=lambda x: x.get("score", 0))

    return {
        "severity": highest.get("severity"),
        "score": highest.get("score")
    }


def group_by_triage(findings):
    categories = {
        "Identity & Credential Security": {"ids": ["PA", "PP"], "findings": []},
        "Service & Attack Surface": {"ids": ["SA", "KR", "CA"], "findings": []},
        "Active Directory Hygiene": {"ids": ["SU", "SC"], "findings": []},
        "Policy & Baseline": {"ids": ["GB"], "findings": []}
    }

    for f in findings:
        cid = f.get("control_id", "")
        prefix = cid[:2]
        
        matched = False
        for cat_name, cat_data in categories.items():
            if prefix in cat_data["ids"]:
                cat_data["findings"].append(f)
                matched = True
                break
        
        # Fallback for unknown IDs
        if not matched:
            if "Policy" in cat_name: # Just a heuristic
                 categories["Policy & Baseline"]["findings"].append(f)

    return categories


def run(*reports, inventory=None, is_automated=False):

    all_findings = collect_findings(reports)

    final_report = {
        "tool": "ADShield",
        "version": "1.0",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "is_automated": is_automated,
        "overall_risk": overall_risk(all_findings),
        "summary": summarize(all_findings),
        "inventory": inventory if inventory else {},
        "analyzers": reports
    }

    return final_report
