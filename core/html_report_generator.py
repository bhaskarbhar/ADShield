import json
from datetime import datetime


# ---------------------------------
# Control Reference Mapping
# ---------------------------------

CONTROL_REFERENCE = {

# Password Policy
"PP-01": "Minimum Password Length",
"PP-02": "Password Complexity Disabled",
"PP-03": "Weak Password History Policy",
"PP-04": "Account Lockout Policy Not Configured",
"PP-05": "Passwords Never Expire",

# Privileged Accounts
"PA-01": "Membership in Tier-0 Privileged Groups",
"PA-02": "Privileged Account with Non-Expiring Password",
"PA-03": "Inactive Privileged Account",
"PA-04": "Privileged Service Account",
"PA-06": "Privileged Account Without Description",
"PA-07": "Disabled Privileged Account Present",

# Service Accounts
"SA-01": "Service Account with Non-Expiring Password",
"SA-02": "Orphaned Service Account",
"SA-03": "Stale Service Account",
"SA-04": "Service Account Without Description",
"SA-05": "Human Managed Service Account (not gMSA)",

# Kerberos
"KR-01": "Kerberoastable Service Account",

# Stale Users
"SU-01": "Inactive User Account",
"SU-02": "Disabled User Account Not Removed",
"SU-03": "Password Not Rotated for Long Time",
"SU-04": "Unidentified User Account",

# Computers
"SC-01": "Inactive Computer Account",
"SC-02": "Disabled Computer Account Not Removed",

# GPO Baseline
"GB-01": "SMB Signing Not Enforced",
"GB-02": "LDAP Signing Not Enforced",
"GB-03": "LDAP Channel Binding Disabled",
"GB-04": "Weak NTLM Configuration",
"GB-06": "Anonymous SID Enumeration Enabled",

# Correlation
"CA-01": "Stale Privileged Account",
"CA-02": "Kerberoastable Privileged Account",
"CA-03": "Stale Kerberoastable Account",
"CA-04": "Privileged Service Account with Weak Hygiene",
"CA-05": "Multiple High-Risk Findings on One Account",
"CA-06": "Kerberoastable Service Account with Poor Hygiene"

}


# ---------------------------------
# Evidence Formatter
# ---------------------------------

def format_evidence(evidence):

    if isinstance(evidence, list):

        readable = []

        for item in evidence:

            if item in CONTROL_REFERENCE:
                readable.append(f"{CONTROL_REFERENCE[item]} ({item})")
            else:
                readable.append(str(item))

        return ", ".join(readable)

    return str(evidence)


def load_report(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_html(report):

    summary = report["summary"]
    overall = report["overall_risk"]

    score = overall.get("score")

    if score >= 80:
        bar_color = "#dc2626"
    elif score >= 60:
        bar_color = "#ea580c"
    elif score >= 40:
        bar_color = "#ca8a04"
    else:
        bar_color = "#16a34a"

    html = f"""
    <html>
    <head>
        <title>ADShield Security Report</title>

        <style>

            body {{
                font-family: Arial, Helvetica, sans-serif;
                margin: 40px;
                background-color: #f5f7fa;
            }}

            h1 {{
                color: #1f2937;
            }}

            h2 {{
                margin-top: 0;
            }}

            .card {{
                background: white;
                padding: 20px;
                margin-bottom: 25px;
                border-radius: 8px;
                box-shadow: 0 2px 6px rgba(0,0,0,0.1);
            }}

            table {{
                border-collapse: collapse;
                width: 100%;
                margin-top: 10px;
            }}

            th, td {{
                border: 1px solid #ddd;
                padding: 8px;
                text-align: left;
            }}

            th {{
                background-color: #111827;
                color: white;
            }}

            .critical {{
                color: red;
                font-weight: bold;
            }}

            .high {{
                color: orange;
                font-weight: bold;
            }}

            .medium {{
                color: #b58900;
                font-weight: bold;
            }}

            .low {{
                color: green;
                font-weight: bold;
            }}
            /* score bar styling */
            .score-bar {{
                width: 100%;
                background: #e5e7eb;
                border-radius: 6px;
                overflow: hidden;
                height: 24px;
                margin-top: 10px;
            }}

            .score-fill {{
                height: 100%;
                text-align: center;
                color: white;
                font-weight: bold;
                line-height: 24px;
            }}
        </style>

    </head>

    <body>

    <h1>ADShield Active Directory Security Report</h1>

    <div class="card">
        <h2>Overall Risk</h2>
        <p><b>Severity:</b> {overall["severity"]}</p>
        <p><b>Score:</b> {score}</p>

        <div class="score-bar">
            <div class="score-fill" style="width:{score}%; background:{bar_color};">
                {score}/100
            </div>
        </div>
    </div>

    <div class="card">
        <h2>Summary</h2>

        <table>

        <tr>
            <th>Critical</th>
            <th>High</th>
            <th>Medium</th>
            <th>Low</th>
            <th>Total</th>
        </tr>

        <tr>
            <td class="critical">{summary["critical"]}</td>
            <td class="high">{summary["high"]}</td>
            <td class="medium">{summary["medium"]}</td>
            <td class="low">{summary["low"]}</td>
            <td>{summary["total"]}</td>
        </tr>

        </table>
    </div>
    """

    for analyzer in report["analyzers"]:

        name = analyzer.get("analyzer", "Password Policy Analyzer")

        html += f"""
        <div class="card">

        <h2>{name}</h2>

        <table>

        <tr>
            <th>Control ID</th>
            <th>MITRE Tactic</th>
            <th>Control</th>
            <th>Severity</th>
            <th>Evidence</th>
            <th>Recommendation</th>
        </tr>
        """

        for f in analyzer["findings"]:

            severity = str(f.get("severity", "")).lower()

            evidence = format_evidence(f.get("evidence"))
            
            mitre = f.get("mitre_id", "N/A")
            cid = f.get("control_id", "")

            html += f"""
            <tr>
                <td>{cid}</td>
                <td>{mitre}</td>
                <td>{f.get("control")}</td>
                <td class="{severity}">{f.get("severity")}</td>
                <td>{evidence}</td>
                <td>{f.get("recommendation")}</td>
            </tr>
            """

        html += "</table></div>"

    # ---------------------------------
    # Control Reference Section
    # ---------------------------------

    html += """
    <div class="card">

    <h2>Control Reference</h2>

    <table>

    <tr>
        <th>Control ID</th>
        <th>Description</th>
    </tr>
    """

    for cid, desc in sorted(CONTROL_REFERENCE.items()):

        html += f"""
        <tr>
            <td>{cid}</td>
            <td>{desc}</td>
        </tr>
        """

    html += """
    </table>
    </div>
    """

    html += """
    </body>
    </html>
    """

    return html


def run(report_path):

    report = load_report(report_path)

    html = build_html(report)

    output_file = "reports/adshield_report.html"

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html)

    return {
        "report": output_file,
        "generated_at": datetime.now().strftime("%Y_%m_%d_%H:%M:%S")
    }