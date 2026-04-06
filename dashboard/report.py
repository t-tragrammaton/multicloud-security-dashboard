# report.py
# Generates a unified multi-cloud security dashboard.
# Aggregates findings from AWS, Azure, and GCP into one HTML report.

from datetime import datetime, timezone

SEVERITY_COLORS = {
    "CRITICAL": "#ff4444",
    "HIGH": "#ff8800",
    "MEDIUM": "#ffcc00",
    "LOW": "#4499ff",
    None: "#aaaaaa"
}

CLOUD_COLORS = {
    "AWS": "#ff9900",
    "Azure": "#0078d4",
    "GCP": "#4285f4"
}

def generate_dashboard(all_findings, output_path):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    total = len(all_findings)
    critical = sum(1 for f in all_findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in all_findings if f["severity"] == "HIGH")
    medium = sum(1 for f in all_findings if f["severity"] == "MEDIUM")

    aws_count = sum(1 for f in all_findings if f["cloud"] == "AWS")
    azure_count = sum(1 for f in all_findings if f["cloud"] == "Azure")
    gcp_count = sum(1 for f in all_findings if f["cloud"] == "GCP")

    rows = ""
    for finding in all_findings:
        severity_color = SEVERITY_COLORS.get(finding["severity"], "#aaaaaa")
        cloud_color = CLOUD_COLORS.get(finding["cloud"], "#aaaaaa")
        rows += f"""
        <tr>
            <td style="color: {cloud_color}; font-weight: bold;">{finding["cloud"]}</td>
            <td>{finding["resource_type"]}</td>
            <td>{finding["resource_name"]}</td>
            <td>{finding["issue"]}</td>
            <td style="color: {severity_color}; font-weight: bold;">{finding["severity"]}</td>
            <td style="color: {severity_color}; font-weight: bold;">{finding["risk_score"]}</td>
            <td>{finding["recommendation"]}</td>
        </tr>
        """

    html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Multi-Cloud Security Dashboard</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: #0f0f0f;
            color: #e0e0e0;
            margin: 0;
            padding: 40px;
        }}
        h1 {{ color: #ffffff; font-size: 26px; margin-bottom: 4px; }}
        .timestamp {{ color: #888; font-size: 13px; margin-bottom: 40px; }}
        .summary {{
            display: flex;
            gap: 16px;
            margin-bottom: 24px;
            flex-wrap: wrap;
        }}
        .card {{
            background: #1a1a1a;
            border-radius: 8px;
            padding: 18px 28px;
            min-width: 110px;
            text-align: center;
        }}
        .card .number {{ font-size: 32px; font-weight: bold; }}
        .card .label {{ font-size: 12px; color: #888; margin-top: 4px; text-transform: uppercase; }}
        .total {{ color: #ffffff; }}
        .critical {{ color: #ff4444; }}
        .high {{ color: #ff8800; }}
        .medium {{ color: #ffcc00; }}
        .aws {{ color: #ff9900; }}
        .azure {{ color: #0078d4; }}
        .gcp {{ color: #4285f4; }}
        .filters {{
            display: flex;
            gap: 10px;
            margin-bottom: 24px;
            flex-wrap: wrap;
        }}
        .filter-btn {{
            padding: 8px 16px;
            border-radius: 6px;
            border: 1px solid #333;
            background: #1a1a1a;
            color: #e0e0e0;
            cursor: pointer;
            font-size: 13px;
        }}
        .filter-btn:hover {{ background: #222; }}
        .filter-btn.active {{ border-color: #666; background: #2a2a2a; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            background: #1a1a1a;
            border-radius: 8px;
            overflow: hidden;
        }}
        th {{
            background: #222;
            padding: 12px 16px;
            text-align: left;
            font-size: 12px;
            color: #888;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        td {{
            padding: 12px 16px;
            border-top: 1px solid #222;
            font-size: 13px;
            vertical-align: top;
        }}
        tr:hover td {{ background: #222; }}
        tr.hidden {{ display: none; }}
    </style>
</head>
<body>
    <h1>Multi-Cloud Security Dashboard</h1>
    <div class="timestamp">Generated: {timestamp}</div>

    <div class="summary">
        <div class="card">
            <div class="number total">{total}</div>
            <div class="label">Total Findings</div>
        </div>
        <div class="card">
            <div class="number critical">{critical}</div>
            <div class="label">Critical</div>
        </div>
        <div class="card">
            <div class="number high">{high}</div>
            <div class="label">High</div>
        </div>
        <div class="card">
            <div class="number medium">{medium}</div>
            <div class="label">Medium</div>
        </div>
        <div class="card">
            <div class="number aws">{aws_count}</div>
            <div class="label">AWS</div>
        </div>
        <div class="card">
            <div class="number azure">{azure_count}</div>
            <div class="label">Azure</div>
        </div>
        <div class="card">
            <div class="number gcp">{gcp_count}</div>
            <div class="label">GCP</div>
        </div>
    </div>

    <div class="filters">
        <button class="filter-btn active" onclick="filterCloud('all')">All Clouds</button>
        <button class="filter-btn" onclick="filterCloud('AWS')" style="color: #ff9900;">AWS</button>
        <button class="filter-btn" onclick="filterCloud('Azure')" style="color: #0078d4;">Azure</button>
        <button class="filter-btn" onclick="filterCloud('GCP')" style="color: #4285f4;">GCP</button>
        <button class="filter-btn" onclick="filterSeverity('CRITICAL')" style="color: #ff4444;">Critical Only</button>
        <button class="filter-btn" onclick="filterSeverity('HIGH')" style="color: #ff8800;">High Only</button>
    </div>

    <table id="findings-table">
        <thead>
            <tr>
                <th>Cloud</th>
                <th>Type</th>
                <th>Resource</th>
                <th>Issue</th>
                <th>Severity</th>
                <th>Risk Score</th>
                <th>Recommendation</th>
            </tr>
        </thead>
        <tbody>
            {rows}
        </tbody>
    </table>

    <script>
        function filterCloud(cloud) {{
            document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
            event.target.classList.add('active');
            document.querySelectorAll('#findings-table tbody tr').forEach(row => {{
                if (cloud === 'all' || row.cells[0].textContent === cloud) {{
                    row.classList.remove('hidden');
                }} else {{
                    row.classList.add('hidden');
                }}
            }});
        }}

        function filterSeverity(severity) {{
            document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
            event.target.classList.add('active');
            document.querySelectorAll('#findings-table tbody tr').forEach(row => {{
                if (row.cells[4].textContent === severity) {{
                    row.classList.remove('hidden');
                }} else {{
                    row.classList.add('hidden');
                }}
            }});
        }}
    </script>
</body>
</html>
"""

    with open(output_path, "w") as f:
        f.write(html)

    print(f"  Dashboard saved to {output_path}")