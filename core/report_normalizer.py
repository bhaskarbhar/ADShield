import json
from datetime import datetime


def load_report(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def collect_findings(reports):
    findings = []
    for r in reports:
        findings.extend(r.get("findings", []))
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


def run(*report_paths):

    reports = [load_report(p) for p in report_paths]

    all_findings = collect_findings(reports)

    final_report = {
        "tool": "ADShield",
        "version": "1.0",
        "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_risk": overall_risk(all_findings),
        "summary": summarize(all_findings),
        "analyzers": reports
    }

    return final_report