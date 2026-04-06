# azure.py
# Pulls Azure mock data and runs security checks.
# In production replace mock data with real Azure SDK calls.

from datetime import datetime, timezone, timedelta

def get_findings():
    users = [
        {
            "id": "user-001",
            "displayName": "Bob External",
            "userType": "Guest",
            "mfaRegistered": False,
            "assignedRoles": ["Contributor"],
            "signInActivity": {
                "lastSignInDateTime": datetime.now(timezone.utc) - timedelta(days=95)
            }
        },
        {
            "id": "user-002",
            "displayName": "Carol Admin",
            "userType": "Member",
            "mfaRegistered": False,
            "assignedRoles": ["Global Administrator"],
            "signInActivity": {
                "lastSignInDateTime": datetime.now(timezone.utc) - timedelta(days=120)
            }
        }
    ]

    service_principals = [
        {
            "id": "sp-001",
            "displayName": "LegacyIntegration",
            "assignedRoles": ["Owner"],
            "hasExpiredSecrets": True,
            "secretsExpiringSoon": True
        }
    ]

    findings = []
    ninety_days_ago = datetime.now(timezone.utc) - timedelta(days=90)

    for user in users:
        if not user["mfaRegistered"]:
            is_admin = any(r in ["Global Administrator", "Privileged Role Administrator"]
                         for r in user["assignedRoles"])
            findings.append({
                "cloud": "Azure",
                "resource_type": "AD User",
                "resource_name": user["displayName"],
                "issue": "MFA not registered",
                "severity": "CRITICAL" if is_admin else "HIGH",
                "risk_score": 95 if is_admin else 75,
                "recommendation": "Enforce MFA via Conditional Access policy"
            })

        if user["userType"] == "Guest":
            elevated = any(r in ["Contributor", "Owner", "Global Administrator"]
                         for r in user["assignedRoles"])
            if elevated:
                findings.append({
                    "cloud": "Azure",
                    "resource_type": "AD User",
                    "resource_name": user["displayName"],
                    "issue": "Guest user with elevated role",
                    "severity": "HIGH",
                    "risk_score": 80,
                    "recommendation": "Restrict guest access to Reader role only"
                })

        sign_in = user.get("signInActivity")
        if sign_in and sign_in["lastSignInDateTime"] < ninety_days_ago:
            findings.append({
                "cloud": "Azure",
                "resource_type": "AD User",
                "resource_name": user["displayName"],
                "issue": "No sign-in activity in 90+ days",
                "severity": "MEDIUM",
                "risk_score": 45,
                "recommendation": "Review and disable inactive account"
            })

    for sp in service_principals:
        if "Owner" in sp["assignedRoles"]:
            findings.append({
                "cloud": "Azure",
                "resource_type": "Service Principal",
                "resource_name": sp["displayName"],
                "issue": "Service principal assigned Owner role",
                "severity": "CRITICAL",
                "risk_score": 95,
                "recommendation": "Reduce to least privilege — remove Owner role"
            })

        if sp["hasExpiredSecrets"]:
            findings.append({
                "cloud": "Azure",
                "resource_type": "Service Principal",
                "resource_name": sp["displayName"],
                "issue": "Expired secrets on service principal",
                "severity": "HIGH",
                "risk_score": 70,
                "recommendation": "Rotate secrets immediately"
            })

    return findings