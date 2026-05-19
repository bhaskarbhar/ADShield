import os
import json
from datetime import datetime
from core import triage_db

SEVERITY_PRIORITY = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 0,
    "INFO": -1
}

# Mapping IDs to readable tags for the attack path graph and bullets
ID_TAG_MAP = {
    "PA-01": "Privileged",
    "PA-04": "Privileged Service",
    "PP-02": "Weak Password",
    "PP-05": "Non-Expiring Password",
    "KR-01": "Kerberoastable",
    "SA-01": "Exposed Service",
    "SA-02": "Old Service Pass",
    "SA-04": "Dormant Service",
    "SU-01": "Inactive User",
    "SC-01": "Inactive Computer"
}

def _enrich_with_status(finding):
    target = finding.get("sam_account_name") or finding.get("control", "Unknown")
    cid = finding.get("control_id", "Unknown")
    finding["status"] = triage_db.get_status(cid, target)
    return finding

def build_triage(report):
    triage = {
        "immediate_actions": [],
        "attack_paths": [],
        "high_risk_accounts": [],
        "policy_fixes": [],
        "cleanup_tasks": []
    }

    # 1. Gather all findings
    all_findings = []
    for analyzer in report.get("analyzers", []):
        all_findings.extend(analyzer.get("findings", []))

    # Enrich all findings with DB status
    for f in all_findings:
        _enrich_with_status(f)

    # 2. Extract Immediate Actions (Top priority stuff: Criticals + top CAs)
    # Sort by priority, then score
    sorted_for_immediate = sorted(all_findings, key=lambda x: (SEVERITY_PRIORITY.get(x.get("severity", "INFO"), -1), x.get("score", 0)), reverse=True)
    
    # Take the top 15 highest risk items for the immediate actions table
    triage["immediate_actions"] = sorted_for_immediate[:15]

    # 3. Extract Attack Paths (CA- findings)
    ca_findings = [f for f in all_findings if f.get("control_id", "").startswith("CA")]
    ca_findings.sort(key=lambda x: x.get("score", 0), reverse=True)
    triage["attack_paths"] = ca_findings

    # 4. Group remaining by account or policy
    account_groups = {}
    policy_findings = []
    cleanup_findings = []

    for f in all_findings:
        if f.get("control_id", "").startswith("CA"):
            continue # already handled

        target = f.get("sam_account_name")
        cid = f.get("control_id", "")
        sev = f.get("severity", "INFO")

        if cid.startswith("GB") or cid.startswith("PP"):
            # Policy fix
            # Special case: PP-04 Account Lockout is top priority
            priority_boost = 100 if cid == "PP-04" else 0
            policy_findings.append({
                "finding": f,
                "sort_score": f.get("score", 0) + priority_boost
            })
        elif target:
            # Account specific
            if target not in account_groups:
                account_groups[target] = {"issues": [], "max_sev": "INFO", "total_score": 0}
            account_groups[target]["issues"].append(f)
            account_groups[target]["total_score"] += f.get("score", 0)
            if SEVERITY_PRIORITY.get(sev, -1) > SEVERITY_PRIORITY.get(account_groups[target]["max_sev"], -1):
                account_groups[target]["max_sev"] = sev
        else:
            # Other
            cleanup_findings.append(f)

    # Process account groups
    for account, data in account_groups.items():
        if data["max_sev"] in ["HIGH", "CRITICAL"]:
            # High risk account
            # Map issues to concise bullet points
            bullet_points = []
            for issue in data["issues"]:
                # Try to map to tag, else use control name
                tag = ID_TAG_MAP.get(issue.get("control_id"), issue.get("control"))
                bullet_points.append(tag)
            
            # Combine recommendations uniquely
            actions = list(set([i.get("recommendation") for i in data["issues"] if i.get("recommendation")]))
            
            triage["high_risk_accounts"].append({
                "account": account,
                "max_sev": data["max_sev"],
                "total_score": data["total_score"],
                "issue_count": len(data["issues"]),
                "bullets": list(set(bullet_points)), # Deduplicate
                "actions": actions
            })
        else:
            # Low/Medium risk accounts go to cleanup
            cleanup_findings.extend(data["issues"])

    # Sort High-Risk Accounts by total score
    triage["high_risk_accounts"].sort(key=lambda x: x["total_score"], reverse=True)

    # Sort Policy Fixes
    policy_findings.sort(key=lambda x: x["sort_score"], reverse=True)
    triage["policy_fixes"] = [p["finding"] for p in policy_findings]

    # Sort Cleanup
    cleanup_findings.sort(key=lambda x: SEVERITY_PRIORITY.get(x.get("severity", "INFO"), -1), reverse=True)
    triage["cleanup_tasks"] = cleanup_findings

    return triage
