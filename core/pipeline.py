import os
import json
from . import password_policy_analyzer
from . import spn_kerberoast_analyzer
from . import privileged_accounts_analyzer
from . import stale_objects_analyzer
from . import service_account_hygiene_analyzer
from . import gpo_baseline_analyzer
from . import correlation_engine_gui as correlation_engine
from . import report_normalizer_gui as report_normalizer

REQUIRED_FILES = [
    "password_policy.json",
    "spn_accounts.json",
    "privileged_accounts.json",
    "users_activity.json",
    "computers_activity.json",
    "service_accounts.json",
    "gpo_baseline.json"
]

INVENTORY_FILES = {
    "domain_info": "domain_info.json",
    "domain_controllers": "domain_controllers.json",
    "domain_groups": "domain_groups.json",
    "domain_ous": "domain_ous.json"
}

def validate_required_files(folder_path):
    missing = [f for f in REQUIRED_FILES if not os.path.exists(os.path.join(folder_path, f))]
    if missing:
        raise Exception(f"Missing files: {missing}")

def build_paths(folder_path):
    return {
        "password": os.path.join(folder_path, "password_policy.json"),
        "spn": os.path.join(folder_path, "spn_accounts.json"),
        "priv": os.path.join(folder_path, "privileged_accounts.json"),
        "users": os.path.join(folder_path, "users_activity.json"),
        "computers": os.path.join(folder_path, "computers_activity.json"),
        "service": os.path.join(folder_path, "service_accounts.json"),
        "gpo": os.path.join(folder_path, "gpo_baseline.json")
    }

def save_final_report(normalized, output_path="reports/adshield_final_report.json"):
    # Ensure reports directory exists at project root level
    # Since core/ is inside ADShield/core, adshield_final_report.json goes to ADShield/reports/
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    full_output_path = os.path.join(base_dir, output_path)
    os.makedirs(os.path.dirname(full_output_path), exist_ok=True)
    
    with open(full_output_path, "w", encoding="utf-8") as f:
        json.dump(normalized, f, indent=4)

def run_pipeline(folder_path, progress_callback=None, is_automated=False):
    def update(msg, pct):
        if progress_callback:
            progress_callback(msg, pct)

    update("Validating required JSON files...", 5)
    validate_required_files(folder_path)

    update("Loading file paths...", 10)
    paths = build_paths(folder_path)

    update("Running Password Policy Analyzer...", 20)
    pp  = password_policy_analyzer.run(paths["password"])

    update("Running SPN / Kerberoast Analyzer...", 35)
    spn = spn_kerberoast_analyzer.run(paths["spn"])

    update("Running Privileged Accounts Analyzer...", 50)
    pa  = privileged_accounts_analyzer.run(paths["priv"])

    update("Running Stale Objects Analyzer...", 65)
    su  = stale_objects_analyzer.run(paths["users"], paths["computers"])

    update("Running Service Account Hygiene Analyzer...", 80)
    sa  = service_account_hygiene_analyzer.run(paths["service"])

    update("Running GPO Baseline Analyzer...", 85)
    gpo = gpo_baseline_analyzer.run(paths["gpo"])

    # Collect optional inventory data (always try to load if they exist)
    inventory_data = {}
    
    update("Collecting Domain Inventory metadata...", 88)
    for key, filename in INVENTORY_FILES.items():
        fpath = os.path.join(folder_path, filename)
        if os.path.exists(fpath):
            try:
                # Use utf-8-sig to handle potential BOM from PowerShell
                with open(fpath, "r", encoding="utf-8-sig") as f:
                    inventory_data[key] = json.load(f)
            except:
                pass
    
    # Load user and computer full lists for counts
    try:
        if os.path.exists(paths["users"]):
            with open(paths["users"], "r", encoding="utf-8-sig") as f:
                inventory_data["users"] = json.load(f)
                inventory_data["users_count"] = len(inventory_data["users"])
        if os.path.exists(paths["computers"]):
            with open(paths["computers"], "r", encoding="utf-8-sig") as f:
                inventory_data["computers"] = json.load(f)
                inventory_data["computers_count"] = len(inventory_data["computers"])
    except:
        pass

    update("Running Cross-Risk Correlation Engine...", 90)
    # 4. CORRELATION (GPO Excluded - since it's domain-level)
    corr = correlation_engine.run(pp, spn, pa, su, sa)

    update("Normalizing Engine & Score Calculation...", 95)
    # 5. NORMALIZATION (Includes GPO again and correlation)
    normalized = report_normalizer.run(pp, spn, pa, su, sa, gpo, corr, inventory=inventory_data, is_automated=is_automated)

    update("Saving Final Report to Disk...", 98)
    # 6. FINAL REPORT (Normalizer output is final_report)
    save_final_report(normalized)

    update("Finalizing GUI Render...", 100)
    return normalized
