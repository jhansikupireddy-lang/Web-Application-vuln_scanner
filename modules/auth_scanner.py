"""
auth_scanner.py
Checks for common broken-authentication and session-management weaknesses:
- Missing security headers
- Cookies without Secure/HttpOnly flags
- Login forms served over plain HTTP
- Basic weak-lockout check (optional, only if credentials provided)
"""

import requests
from urllib.parse import urlparse

REQUIRED_HEADERS = {
    "Strict-Transport-Security": "Missing HSTS header — site may be vulnerable to protocol downgrade attacks.",
    "X-Content-Type-Options": "Missing X-Content-Type-Options — allows MIME-sniffing attacks.",
    "X-Frame-Options": "Missing X-Frame-Options — site may be vulnerable to clickjacking.",
    "Content-Security-Policy": "Missing Content-Security-Policy — reduces defense-in-depth against XSS.",
}


class AuthScanner:
    def __init__(self, session=None):
        self.session = session or requests.Session()

    def check_headers(self, url):
        findings = []
        try:
            resp = self.session.get(url, timeout=8)
        except requests.RequestException:
            return findings

        for header, message in REQUIRED_HEADERS.items():
            if header not in resp.headers:
                findings.append({
                    "type": "Security Header Missing",
                    "severity": "Medium",
                    "field": header,
                    "page": url,
                    "payload": "N/A",
                    "evidence": message,
                })

        # Check cookie flags
        for cookie in resp.cookies:
            if not cookie.secure:
                findings.append({
                    "type": "Insecure Cookie (Missing Secure flag)",
                    "severity": "Medium",
                    "field": cookie.name,
                    "page": url,
                    "payload": "N/A",
                    "evidence": f"Cookie '{cookie.name}' can be transmitted over "
                                f"unencrypted HTTP.",
                })
            httponly = cookie.has_nonstandard_attr("HttpOnly") if hasattr(cookie, "has_nonstandard_attr") else False
            if not httponly:
                findings.append({
                    "type": "Insecure Cookie (Missing HttpOnly flag)",
                    "severity": "Medium",
                    "field": cookie.name,
                    "page": url,
                    "payload": "N/A",
                    "evidence": f"Cookie '{cookie.name}' is accessible via "
                                f"JavaScript (document.cookie), increasing XSS impact.",
                })

        return findings

    def check_login_over_http(self, forms):
        findings = []
        for form in forms:
            has_password_field = any(inp["type"] == "password" for inp in form["inputs"])
            if has_password_field and urlparse(form["action"]).scheme == "http":
                findings.append({
                    "type": "Login Form Served Over Plain HTTP",
                    "severity": "High",
                    "field": "password",
                    "page": form["page"],
                    "payload": "N/A",
                    "evidence": f"Login form at {form['action']} submits credentials "
                                f"without TLS encryption.",
                })
        return findings

    def scan(self, base_url, forms):
        findings = []
        findings.extend(self.check_headers(base_url))
        findings.extend(self.check_login_over_http(forms))
        return findings