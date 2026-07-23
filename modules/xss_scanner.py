"""
xss_scanner.py
Detects reflected Cross-Site Scripting (XSS) vulnerabilities by injecting
a unique marker wrapped in a script/event-handler payload, then checking
whether it comes back UNESCAPED in the response HTML.
"""

import uuid
import requests

# Each payload embeds a unique token so we can confirm exact reflection
# rather than a false match against unrelated page content.
def build_payloads(token):
    return [
        f"<script>alert('{token}')</script>",
        f"\"><img src=x onerror=alert('{token}')>",
        f"'><svg onload=alert('{token}')>",
        f"<{token}>",  # simple unescaped tag check
    ]


class XSSScanner:
    def __init__(self, session=None):
        self.session = session or requests.Session()

    def _send(self, form, payload_map):
        data = {inp["name"]: payload_map.get(inp["name"], "test") for inp in form["inputs"]}
        try:
            if form["method"] == "post":
                return self.session.post(form["action"], data=data, timeout=8)
            else:
                return self.session.get(form["action"], params=data, timeout=8)
        except requests.RequestException:
            return None

    def scan_form(self, form):
        findings = []

        for field in form["inputs"]:
            token = uuid.uuid4().hex[:8]
            payloads = build_payloads(token)

            for payload in payloads:
                resp = self._send(form, {field["name"]: payload})
                if resp is None:
                    continue

                # If the raw payload appears unescaped in the response, it's reflected
                if payload in resp.text:
                    findings.append({
                        "type": "Reflected XSS",
                        "severity": "High",
                        "field": field["name"],
                        "page": form["page"],
                        "payload": payload,
                        "evidence": "Injected script payload was reflected "
                                    "unescaped in the HTTP response.",
                    })
                    break  # one confirmed hit per field is enough

        return findings

    def scan(self, forms):
        all_findings = []
        for form in forms:
            all_findings.extend(self.scan_form(form))
        return all_findings