"""
sqli_scanner.py
Detects SQL Injection vulnerabilities using two techniques:
1. Error-based: inject characters that break SQL syntax and look for DB error signatures.
2. Boolean-based (blind): compare responses for always-true vs always-false conditions.
"""

import requests

# Payloads designed to trigger a SQL error message in the response, not to
# actually damage or extract data.
ERROR_PAYLOADS = [
    "'", "\"", "' OR '1'='1", "1' AND '1'='2", "1;--", "') OR ('1'='1"
]

# Common DB error signatures across MySQL, PostgreSQL, MSSQL, Oracle, SQLite
ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlstate",
    "pg_query()",
    "postgresql query failed",
    "ora-01756",
    "microsoft odbc",
    "sqlite3.operationalerror",
    "syntax error in query expression",
]

TRUE_PAYLOAD = "' OR '1'='1"
FALSE_PAYLOAD = "' AND '1'='2"


class SQLiScanner:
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
            # --- Error-based detection ---
            for payload in ERROR_PAYLOADS:
                payload_map = {field["name"]: payload}
                resp = self._send(form, payload_map)
                if resp is None:
                    continue

                body_lower = resp.text.lower()
                if any(sig in body_lower for sig in ERROR_SIGNATURES):
                    findings.append({
                        "type": "SQL Injection (Error-based)",
                        "severity": "High",
                        "field": field["name"],
                        "page": form["page"],
                        "payload": payload,
                        "evidence": "Database error message returned in response.",
                    })
                    break  # no need to keep trying payloads on this field

            # --- Boolean-based blind detection ---
            true_resp = self._send(form, {field["name"]: TRUE_PAYLOAD})
            false_resp = self._send(form, {field["name"]: FALSE_PAYLOAD})

            if true_resp is not None and false_resp is not None:
                if (len(true_resp.text) != len(false_resp.text)) and \
                   not any(f["field"] == field["name"] for f in findings):
                    findings.append({
                        "type": "SQL Injection (Boolean-based blind)",
                        "severity": "High",
                        "field": field["name"],
                        "page": form["page"],
                        "payload": f"TRUE: {TRUE_PAYLOAD} | FALSE: {FALSE_PAYLOAD}",
                        "evidence": "Response content length differs between "
                                    "always-true and always-false conditions.",
                    })

        return findings

    def scan(self, forms):
        all_findings = []
        for form in forms:
            all_findings.extend(self.scan_form(form))
        return all_findings