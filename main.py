# main.py
# Multi-cloud security dashboard.
# Aggregates findings from AWS, Azure, and GCP into one unified report.

import json
import os
from datetime import datetime, timezone

from providers import aws, azure, gcp
from dashboard.report import generate_dashboard

def run_dashboard():
    print("\n" + "=" * 55)
    print("  MULTI-CLOUD SECURITY DASHBOARD")
    print("=" * 55 + "\n")

    # Step 1 — Collect findings from all three clouds
    print("[1] Collecting findings...")

    all_findings = []

    try:
        aws_findings = aws.get_findings()
        all_findings.extend(aws_findings)
        print(f"  AWS: {len(aws_findings)} findings")
    except Exception as e:
        print(f"  AWS: failed — {e}")

    try:
        azure_findings = azure.get_findings()
        all_findings.extend(azure_findings)
        print(f"  Azure: {len(azure_findings)} findings")
    except Exception as e:
        print(f"  Azure: failed — {e}")

    try:
        gcp_findings = gcp.get_findings()
        all_findings.extend(gcp_findings)
        print(f"  GCP: {len(gcp_findings)} findings")
    except Exception as e:
        print(f"  GCP: failed — {e}")

    print(f"\n  Total: {len(all_findings)} findings across all clouds\n")

    # Step 2 — Sort by risk score
    all_findings.sort(key=lambda f: f["risk_score"], reverse=True)

    # Step 3 — Print summary
    print("[2] Summary by severity:")
    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = sum(1 for f in all_findings if f["severity"] == severity)
        if count > 0:
            print(f"  {severity}: {count}")

    print("\n[3] Top 5 highest risk findings:")
    for finding in all_findings[:5]:
        print(f"  [{finding['cloud']}] [{finding['severity']}] {finding['resource_name']} — {finding['issue']}")

    # Step 4 — Save JSON
    try:
        os.makedirs("output", exist_ok=True)
        json_path = os.path.join("output", "multicloud_report.json")
        report_data = {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "total_findings": len(all_findings),
            "findings": all_findings
        }
        with open(json_path, "w") as f:
            json.dump(report_data, f, indent=4, default=str)
        print(f"\n[4] JSON report saved to {json_path}")
    except Exception as e:
        print(f"\n[4] Failed to save JSON: {e}")

    # Step 5 — Generate dashboard
    try:
        html_path = os.path.join("output", "multicloud_dashboard.html")
        generate_dashboard(all_findings, html_path)
        os.startfile(html_path)
    except Exception as e:
        print(f"  Failed to generate dashboard: {e}")

    print("\nDone.")

run_dashboard()