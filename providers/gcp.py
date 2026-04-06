# gcp.py
# Pulls GCP mock data and runs security checks.
# In production replace mock data with real GCP SDK calls.

from datetime import datetime, timezone, timedelta

def get_findings():
    iam_bindings = [
        {
            "role": "roles/owner",
            "members": [
                "user:alice@company.com",
                "user:contractor@external.com",
                "serviceAccount:legacy-sa@project.iam.gserviceaccount.com"
            ],
            "resource": "projects/my-project"
        },
        {
            "role": "roles/editor",
            "members": ["allUsers"],
            "resource": "projects/my-project"
        }
    ]

    service_accounts = [
        {
            "email": "legacy-sa@project.iam.gserviceaccount.com",
            "displayName": "Legacy Service Account",
            "keys": [
                {
                    "keyType": "USER_MANAGED",
                    "validAfterTime": datetime.now(timezone.utc) - timedelta(days=200)
                }
            ]
        }
    ]

    storage_buckets = [
        {
            "name": "my-project-public-assets",
            "publicAccess": True,
            "encryption": None,
            "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": True}
            }
        },
        {
            "name": "my-project-backups",
            "publicAccess": False,
            "encryption": "GOOGLE_MANAGED",
            "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": False}
            }
        }
    ]

    findings = []
    ninety_days_ago = datetime.now(timezone.utc) - timedelta(days=90)
    primitive_roles = ["roles/owner", "roles/editor", "roles/viewer"]

    for binding in iam_bindings:
        role = binding["role"]
        for member in binding["members"]:
            if member == "allUsers":
                findings.append({
                    "cloud": "GCP",
                    "resource_type": "IAM Binding",
                    "resource_name": member,
                    "issue": f"Role '{role}' granted to allUsers — fully public",
                    "severity": "CRITICAL",
                    "risk_score": 100,
                    "recommendation": "Remove allUsers binding immediately"
                })
            elif role in primitive_roles:
                severity = "CRITICAL" if role == "roles/owner" else "HIGH"
                score = 90 if role == "roles/owner" else 70
                findings.append({
                    "cloud": "GCP",
                    "resource_type": "IAM Binding",
                    "resource_name": member,
                    "issue": f"Primitive role '{role}' assigned",
                    "severity": severity,
                    "risk_score": score,
                    "recommendation": "Replace with predefined least-privilege role"
                })

    for sa in service_accounts:
        for key in sa["keys"]:
            if key["keyType"] == "USER_MANAGED":
                age = (datetime.now(timezone.utc) - key["validAfterTime"]).days
                if age > 90:
                    findings.append({
                        "cloud": "GCP",
                        "resource_type": "Service Account",
                        "resource_name": sa["displayName"],
                        "issue": f"User-managed key is {age} days old",
                        "severity": "HIGH",
                        "risk_score": 75,
                        "recommendation": "Rotate key and migrate to Workload Identity Federation"
                    })

    for bucket in storage_buckets:
        if bucket["publicAccess"]:
            findings.append({
                "cloud": "GCP",
                "resource_type": "Storage Bucket",
                "resource_name": bucket["name"],
                "issue": "Bucket is publicly accessible",
                "severity": "CRITICAL",
                "risk_score": 95,
                "recommendation": "Remove public access and enable uniform bucket-level access"
            })
        if not bucket["encryption"]:
            findings.append({
                "cloud": "GCP",
                "resource_type": "Storage Bucket",
                "resource_name": bucket["name"],
                "issue": "No encryption configured",
                "severity": "HIGH",
                "risk_score": 70,
                "recommendation": "Enable Google-managed or customer-managed encryption"
            })
        if not bucket["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"]:
            findings.append({
                "cloud": "GCP",
                "resource_type": "Storage Bucket",
                "resource_name": bucket["name"],
                "issue": "Uniform bucket-level access disabled",
                "severity": "MEDIUM",
                "risk_score": 55,
                "recommendation": "Enable uniform bucket-level access to enforce IAM-only access"
            })

    return findings