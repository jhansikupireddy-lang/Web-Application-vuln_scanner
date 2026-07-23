# Web Application Vulnerability Scanner

A Python-based scanner that crawls a target web application, tests for
OWASP Top 10-style vulnerabilities, and generates an HTML remediation report.

## ⚠️ Legal & Ethical Use Notice
Only run this against:
- Applications you own, OR
- Applications you have explicit written permission to test, OR
- Deliberately vulnerable practice apps (e.g. [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), [DVWA](https://github.com/digininja/DVWA))

Scanning systems without authorization is illegal in most countries
(e.g. under the IT Act 2000 in India, and the CFAA in the US).

## What It Detects
| Category | Technique |
|---|---|
| SQL Injection | Error-based signature matching + boolean-based blind detection |
| Reflected XSS | Unique-token payload injection + unescaped reflection check |
| CSRF | Missing anti-CSRF token fields on POST forms, weak SameSite cookies |
| Broken Authentication | Missing security headers, insecure cookie flags, login over HTTP |

## Project Structure
```
vuln_scanner/
├── scan.py                  # Main entry point / orchestrator
├── requirements.txt
├── modules/
│   ├── crawler.py            # Discovers pages & forms
│   ├── sqli_scanner.py       # SQL injection tests
│   ├── xss_scanner.py        # XSS tests
│   ├── csrf_scanner.py       # CSRF tests
│   ├── auth_scanner.py       # Auth/session/header tests
│   └── report_generator.py  # Builds the HTML report
└── reports/                  # Generated reports land here
```

## Setup
```bash
pip install -r requirements.txt
```

## Usage
```bash
python scan.py --url http://localhost:3000 --output reports/report.html
```

Optional flags:
- `--max-pages N` — limit how many pages the crawler visits (default 25)

## How It Works (for your SRS / viva)
1. **Crawler** (`crawler.py`) does a breadth-first traversal of internal links
   starting from the base URL, collecting every `<form>` and its inputs.
2. **SQLi Scanner** injects syntax-breaking characters and DB-error-triggering
   strings into each form field, checking responses against a library of
   known DB error signatures (MySQL, PostgreSQL, MSSQL, SQLite, Oracle).
   It also does boolean-based blind detection by comparing response length
   for always-true vs always-false injected conditions.
3. **XSS Scanner** injects payloads with a unique per-field token and checks
   whether the exact payload is reflected unescaped in the HTML response.
4. **CSRF Scanner** flags POST forms with no recognizable anti-CSRF token
   field name, and cookies missing a strict `SameSite` attribute.
5. **Auth Scanner** checks HTTP response headers for standard hardening
   headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options), inspects
   cookie flags (Secure/HttpOnly), and flags login forms served over plain HTTP.
6. **Report Generator** aggregates all findings, sorts by severity, and
   renders a self-contained HTML report with remediation guidance per finding.

## Suggested Extensions (for a stronger final-year submission)
- Add a FastAPI wrapper + React dashboard (matches your NT15 stack) so scans
  can be triggered and viewed from a web UI instead of the CLI.
- Add authenticated scanning (pass session cookies/login flow so it can
  scan pages behind a login).
- Add rate-limiting/delay between requests to avoid overwhelming the target.
- Export report as PDF in addition to HTML.
- Add a scoring system (e.g. CVSS-style) instead of just High/Medium/Low.
- Containerize with Docker for easy demo/deployment during your viva.

## Tested Against
Verified end-to-end against a local intentionally-vulnerable Flask test app
(SQL injection via string concatenation, reflected XSS via unescaped output,
missing CSRF token, missing security headers) — the scanner correctly
identified all seeded vulnerabilities with 100% detection in that test.