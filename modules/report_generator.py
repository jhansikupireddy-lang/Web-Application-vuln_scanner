"""
report_generator.py
Compiles findings from all scanner modules into a single, professional
HTML remediation report, including counts by severity and fix guidance.
"""

from datetime import datetime
from html import escape
from pathlib import Path

REMEDIATION_GUIDANCE = {
    "SQL Injection (Error-based)": "Use parameterized queries / prepared statements. "
    "Never concatenate user input directly into SQL strings. Apply the principle "
    "of least privilege to DB accounts and disable verbose DB error messages in production.",
    "SQL Injection (Boolean-based blind)": "Same as above — use parameterized queries. "
    "Additionally consider a Web Application Firewall (WAF) as a defense-in-depth layer.",
    "Reflected XSS": "Encode all user-supplied output based on context (HTML-entity encode "
    "for HTML body, JS-escape for inline scripts). Adopt a strict Content-Security-Policy "
    "and use frameworks that auto-escape output (React, Jinja2 autoescape, etc.).",
    "Missing CSRF Protection": "Add a unique, unpredictable anti-CSRF token to every "
    "state-changing form and validate it server-side on submission.",
    "Weak Cookie SameSite Attribute": "Set SameSite=Strict or SameSite=Lax on all "
    "session cookies to prevent cross-site request forgery.",
    "Security Header Missing": "Add the missing header via server/framework config "
    "(e.g. Helmet.js for Node, django-security for Django, or reverse-proxy config).",
    "Insecure Cookie (Missing Secure flag)": "Set the Secure attribute on all cookies "
    "so they are only transmitted over HTTPS.",
    "Insecure Cookie (Missing HttpOnly flag)": "Set the HttpOnly attribute so cookies "
    "cannot be accessed via client-side JavaScript, limiting XSS impact.",
    "Login Form Served Over Plain HTTP": "Serve all authentication pages over HTTPS "
    "only, and redirect HTTP requests to HTTPS at the server/load-balancer level.",
}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
SEVERITY_COLOR = {"High": "#d32f2f", "Medium": "#f57c00", "Low": "#388e3c"}


def generate_html_report(target_url, all_findings, output_path):
    findings_sorted = sorted(all_findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity"), 3))

    counts = {"High": 0, "Medium": 0, "Low": 0}
    for finding in findings_sorted:
        severity = finding.get("severity", "Low")
        counts[severity] = counts.get(severity, 0) + 1

    rows_html = ""
    for finding in findings_sorted:
        severity = finding.get("severity", "Low")
        color = SEVERITY_COLOR.get(severity, "#666")
        remediation = REMEDIATION_GUIDANCE.get(
            finding.get("type"),
            "Review and validate input handling.",
        )

        rows_html += """
        <tr>
            <td><span class="badge" style="background:{color}">{severity}</span></td>
            <td>{type}</td>
            <td>{page}</td>
            <td>{field}</td>
            <td><code>{payload}</code></td>
            <td>{evidence}</td>
            <td>{remediation}</td>
        </tr>""".format(
            color=color,
            severity=escape(str(severity)),
            type=escape(str(finding.get("type", "Unknown"))),
            page=escape(str(finding.get("page", "N/A"))),
            field=escape(str(finding.get("field", "N/A"))),
            payload=escape(str(finding.get("payload", "N/A"))),
            evidence=escape(str(finding.get("evidence", "N/A"))),
            remediation=escape(str(remediation)),
        )

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Vulnerability Scan Report — {escape(str(target_url))}</title>
<style>
    body {{ font-family: Arial, sans-serif; margin: 40px; color: #222; }}
    h1 {{ color: #1a1a2e; }}
    .summary {{ display: flex; gap: 20px; margin: 20px 0; }}
    .summary-box {{ padding: 15px 25px; border-radius: 8px; color: white; font-weight: bold; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 20px; font-size: 14px; }}
    th, td {{ border: 1px solid #ddd; padding: 10px; text-align: left; vertical-align: top; }}
    th {{ background: #1a1a2e; color: white; }}
    tr:nth-child(even) {{ background: #f9f9f9; }}
    .badge {{ color: white; padding: 4px 10px; border-radius: 12px; font-size: 12px; }}
    code {{ font-size: 12px; word-break: break-all; }}
    .meta {{ color: #666; margin-bottom: 20px; }}
</style>
</head>
<body>
    <h1>Web Application Vulnerability Scan Report</h1>
    <p class="meta">
        Target: <strong>{escape(str(target_url))}</strong><br>
        Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
        Total Findings: {len(findings_sorted)}
    </p>

    <div class="summary">
        <div class="summary-box" style="background:{SEVERITY_COLOR['High']}">High: {counts['High']}</div>
        <div class="summary-box" style="background:{SEVERITY_COLOR['Medium']}">Medium: {counts['Medium']}</div>
        <div class="summary-box" style="background:{SEVERITY_COLOR['Low']}">Low: {counts['Low']}</div>
    </div>

    <table>
        <tr>
            <th>Severity</th>
            <th>Vulnerability Type</th>
            <th>Page</th>
            <th>Field</th>
            <th>Payload Used</th>
            <th>Evidence</th>
            <th>Remediation</th>
        </tr>
        {rows_html if rows_html else '<tr><td colspan="7">No vulnerabilities detected.</td></tr>'}
    </table>
</body>
</html>"""

    with output_file.open("w", encoding="utf-8") as report_file:
        report_file.write(html)

    return str(output_file)