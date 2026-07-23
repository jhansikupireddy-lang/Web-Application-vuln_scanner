"""
csrf_scanner.py
Detects likely CSRF vulnerabilities by checking whether state-changing forms
(POST forms) include an anti-CSRF token, and whether the server sets
SameSite cookie attributes.
"""

# Common naming patterns for CSRF token fields across frameworks
CSRF_TOKEN_HINTS = [
    "csrf", "token", "authenticity_token", "_token",
    "xsrf", "nonce", "requestverificationtoken"
]


class CSRFScanner:
    def __init__(self, session=None):
        self.session = session

    def _has_csrf_field(self, form):
        for inp in form["inputs"]:
            name = inp["name"].lower()
            if any(hint in name for hint in CSRF_TOKEN_HINTS):
                return True
        return False

    def _cookie_samesite_missing(self):
        """Check cookies set by the session for a missing/weak SameSite attribute."""
        issues = []
        if self.session is None:
            return issues

        for cookie in self.session.cookies:
            samesite = getattr(cookie, "_rest", {}).get("SameSite") if hasattr(cookie, "_rest") else None
            if not samesite or samesite.lower() == "none":
                issues.append(cookie.name)
        return issues

    def scan(self, forms):
        findings = []

        for form in forms:
            if form["method"] == "post" and not self._has_csrf_field(form):
                findings.append({
                    "type": "Missing CSRF Protection",
                    "severity": "Medium",
                    "field": "N/A (form-level)",
                    "page": form["page"],
                    "payload": "N/A",
                    "evidence": f"POST form at {form['action']} has no recognizable "
                                f"anti-CSRF token field.",
                })

        weak_cookies = self._cookie_samesite_missing()
        for cookie_name in weak_cookies:
            findings.append({
                "type": "Weak Cookie SameSite Attribute",
                "severity": "Low",
                "field": cookie_name,
                "page": "site-wide",
                "payload": "N/A",
                "evidence": f"Cookie '{cookie_name}' is missing a strict "
                            f"SameSite attribute, increasing CSRF exposure.",
            })

        return findings