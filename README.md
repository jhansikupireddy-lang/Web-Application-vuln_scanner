# Web Application Vulnerability Scanner

A Python-based CLI scanner that crawls a target web application, probes common web vulnerability patterns, and generates a polished HTML remediation report.

## What this project does

This scanner is designed to help security-minded developers and students audit web applications in a controlled, ethical, and permission-based way.

It currently focuses on:

- SQL Injection detection
- Reflected Cross-Site Scripting (XSS) detection
- CSRF protection checks
- Broken-authentication and security-header review
- HTML report generation with remediation hints

## ⚠️ Legal and ethical use notice

Only run this project against targets you own, have explicit written permission to test, or use in a deliberately vulnerable lab environment.

Examples of safe test targets include:

- OWASP Juice Shop
- DVWA
- A local app you created for testing

Scanning third-party systems without authorization may violate local and international laws.

## Features

- Crawl pages and forms from a base URL
- Discover form actions, fields, and methods
- Send targeted payloads for common vulnerability classes
- Summarize findings into a single HTML report
- Handle clean report generation and output directory creation
- Support optional request delay, timeout, cookies, and custom user-agent settings

## Project structure

```text
vuln_scanner/
├── scan.py                  # Entrypoint and CLI orchestration
├── requirements.txt         # Python dependencies
├── README.md                # Project documentation
├── .gitignore               # Ignore venv and generated artifacts
├── modules/
│   ├── crawler.py            # Page and form discovery
│   ├── sqli_scanner.py       # SQLi probe logic
│   ├── xss_scanner.py        # Reflected XSS probe logic
│   ├── csrf_scanner.py       # CSRF detection logic
│   ├── auth_scanner.py       # Security headers and auth posture checks
│   └── report_generator.py   # HTML report builder
└── reports/                 # Generated scan outputs
```

## Setup

Create and activate a virtual environment, then install dependencies:

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Run a scan against a target URL:

```bash
python scan.py --url http://localhost:3000 --output reports/report.html --max-pages 25
```

## Useful CLI options

```bash
python scan.py --help
```

Available options include:

- `--url` — target base URL
- `--output` — output file path for the HTML report
- `--max-pages` — maximum number of pages to crawl
- `--timeout` — request timeout in seconds
- `--delay` — optional delay between requests
- `--user-agent` — custom user-agent string
- `--cookie` — optional cookie string for authenticated targets
- `--insecure` — disable TLS certificate verification only when you explicitly need to test a self-signed or otherwise untrusted endpoint

TLS certificate verification is enabled by default for safer production-style behavior.

## How the scanner works

1. The crawler starts from a base URL and traverses internal links to discover reachable pages and forms.
2. The SQLi scanner sends payloads that try to trigger error-based and boolean-based blind behaviors.
3. The XSS scanner injects unique payloads and checks whether the response reflects the payload back unescaped.
4. The CSRF scanner checks for missing token fields on POST forms and weak SameSite cookie handling.
5. The auth scanner validates common security headers, cookie flags, and login-form transport security.
6. The report generator consolidates findings into a readable HTML document with remediation guidance.

### Viva / project-summary explanation

1. **Crawler** (`crawler.py`) does a breadth-first traversal of internal links starting from the base URL, collecting every `<form>` and its inputs.
2. **SQLi Scanner** injects syntax-breaking characters and DB-error-triggering strings into each form field, checking responses against a library of known DB error signatures (MySQL, PostgreSQL, MSSQL, SQLite, Oracle). It also does boolean-based blind detection by comparing response length for always-true versus always-false injected conditions.
3. **XSS Scanner** injects payloads with a unique per-field token and checks whether the exact payload is reflected unescaped in the HTML response.
4. **CSRF Scanner** flags POST forms with no recognizable anti-CSRF token field name, and cookies missing a strict `SameSite` attribute.
5. **Auth Scanner** checks HTTP response headers for standard hardening headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options), inspects cookie flags (Secure/HttpOnly), and flags login forms served over plain HTTP.
6. **Report Generator** aggregates all findings, sorts by severity, and renders a self-contained HTML report with remediation guidance per finding.

## Example output

After a scan, a report is created at the path you specify, for example:

```text
reports/report.html
```

## Production-readiness notes

This version improves the original prototype by adding:

- safer CLI parameter handling
- output directory creation for reports
- request timeout and delay controls
- better session configuration and cookie support
- HTML escaping in generated reports
- more stable crawler deduplication for repeated links and inputs

## Suggested next improvements

- Add authenticated scanning with session cookies and login flows
- Add rate limiting and concurrency controls
- Add JSON export for machine-readable reporting
- Add PDF export or dashboard-style visualization
- Add CVSS-style scoring and severity scoring rules
- Package the project with Docker for easier demos and deployment

## Verified status

This project has been verified to start and run successfully with the CLI and to generate an HTML report from a live scan run.
>>>>>>> f5a2925 (Improve scanner docs and hardening)
