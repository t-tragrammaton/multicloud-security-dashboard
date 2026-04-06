# aws.py
# Pulls AWS mock data and runs IAM auditor checks.
# In production replace mock data with real boto3 calls.

from datetime import datetime, timezone, timedelta

def get_findings():
    # Mock AWS IAM data
    users = [
        {
            "UserName": "alice",
            "UserId": "AIDA000000000000ALICE",
            "MFAEnabled": True,
            "PasswordLastUsed": datetime.now(timezone.utc) - timedelta(days=10),
            "AccessKeys": [
                {
                    "AccessKeyId": "AKIA000000000000AAA1",
                    "Status": "Active",
                    "CreateDate": datetime.now(timezone.utc) - timedelta(days=20)
                }
            ]
        },
        {
            "UserName": "bob",
            "UserId": "AIDA000000000000BOBBB",
            "MFAEnabled": False,
            "PasswordLastUsed": datetime.now(timezone.utc) - timedelta(days=100),
            "AccessKeys": [
                {
                    "AccessKeyId": "AKIA000000000000BBB1",
                    "Status": "Active",
                    "CreateDate": datetime.now(timezone.utc) - timedelta(days=95)
                }
            ]
        },
        {
            "UserName": "carol",
            "UserId": "AIDA000000000000CAROL",
            "MFAEnabled": False,
            "PasswordLastUsed": None,
            "AccessKeys": []
        }
    ]

    roles = [
        {
            "RoleName": "AdminRole",
            "RoleId": "AROA000000000000ADMIN",
            "PolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*"
                    }
                ]
            }
        }
    ]

    findings = []
    ninety_days_ago = datetime.now(timezone.utc) - timedelta(days=90)

    for user in users:
        if not user["MFAEnabled"]:
            findings.append({
                "cloud": "AWS",
                "resource_type": "IAM User",
                "resource_name": user["UserName"],
                "issue": "MFA not enabled",
                "severity": "CRITICAL",
                "risk_score": 95,
                "recommendation": "Enable MFA for this user immediately"
            })

        for key in user["AccessKeys"]:
            if key["CreateDate"] < ninety_days_ago:
                findings.append({
                    "cloud": "AWS",
                    "resource_type": "IAM User",
                    "resource_name": user["UserName"],
                    "issue": "Access key older than 90 days",
                    "severity": "HIGH",
                    "risk_score": 70,
                    "recommendation": "Rotate access key immediately"
                })

        if user["PasswordLastUsed"] is None:
            findings.append({
                "cloud": "AWS",
                "resource_type": "IAM User",
                "resource_name": user["UserName"],
                "issue": "User has never logged in",
                "severity": "MEDIUM",
                "risk_score": 50,
                "recommendation": "Disable or remove unused account"
            })

    for role in roles:
        for statement in role["PolicyDocument"]["Statement"]:
            if statement["Action"] == "*" and statement["Resource"] == "*":
                findings.append({
                    "cloud": "AWS",
                    "resource_type": "IAM Role",
                    "resource_name": role["RoleName"],
                    "issue": "Wildcard * permissions",
                    "severity": "CRITICAL",
                    "risk_score": 100,
                    "recommendation": "Replace wildcard permissions with least privilege policy"
                })

    return findings