# Multi-Cloud Security Dashboard

A unified security dashboard that aggregates findings from AWS, Azure, and GCP into a single interactive HTML report. Built for security engineers who need visibility across multiple cloud environments without switching between tools.

## What it aggregates

### AWS
- IAM users without MFA
- Access keys older than 90 days
- Unused accounts
- Roles with wildcard * permissions

### Azure
- AD users without MFA registered
- Guest users with elevated roles
- Inactive accounts (90+ days)
- Service principals with Owner role
- Expired service principal secrets

### GCP
- allUsers and allAuthenticatedUsers IAM bindings
- Primitive role assignments (Owner, Editor, Viewer)
- Service account keys older than 90 days
- Public Cloud Storage buckets
- Missing bucket encryption

## Dashboard features

- Total findings count across all clouds
- Per-cloud finding counts (AWS, Azure, GCP)
- Severity breakdown (CRITICAL, HIGH, MEDIUM)
- Interactive filters by cloud provider and severity
- Risk score sorting — highest risk findings at the top
- Color coded by cloud provider and severity

## How to run it

**1. Clone the repo**

`git clone https://github.com/t-tragrammaton/multicloud-security-dashboard.git`

`cd multicloud-security-dashboard`

**2. Run with mock data**

`python main.py`

**3. Connect to real cloud accounts**

Set credentials for each provider and update `providers/aws.py`, `providers/azure.py`, and `providers/gcp.py` to call real APIs instead of mock data.

AWS: `aws configure`

Azure: `az login`

GCP: `gcloud auth application-default login`

## Project structure

- `providers/aws.py` — AWS IAM findings
- `providers/azure.py` — Azure AD and service principal findings
- `providers/gcp.py` — GCP IAM, service account, and storage findings
- `dashboard/report.py` — HTML dashboard generator with interactive filters
- `main.py` — Entry point, aggregates all providers

## Status

- [x] AWS IAM auditing
- [x] Azure AD and service principal auditing
- [x] GCP IAM, service account, and storage auditing
- [x] Unified HTML dashboard with interactive filters
- [x] JSON report output
- [x] Risk score sorting across all clouds
- [ ] Live API integration for all three providers
- [ ] Scheduled runs and report delivery
- [ ] Slack and email alerting for critical findings
- [ ] Trend tracking across multiple audit runs