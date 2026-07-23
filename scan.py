"""
scan.py
Main entry point for the Web Application Vulnerability Scanner.

Usage:
    python scan.py --url http://localhost:3000 --output reports/report.html

IMPORTANT: Only scan applications you own or have explicit written
permission to test. Use a local test target such as OWASP Juice Shop
(https://github.com/juice-shop/juice-shop) or DVWA while developing this.
"""

import argparse
from pathlib import Path

import requests

from modules.auth_scanner import AuthScanner
from modules.crawler import Crawler
from modules.csrf_scanner import CSRFScanner
from modules.report_generator import generate_html_report
from modules.sqli_scanner import SQLiScanner
from modules.xss_scanner import XSSScanner


def build_session(args):
    session = requests.Session()
    session.headers.update({
        "User-Agent": args.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    session.verify = args.verify_ssl
    session.timeout = args.timeout

    if args.cookie:
        for cookie in args.cookie.split(";"):
            cookie = cookie.strip()
            if not cookie:
                continue
            if "=" in cookie:
                name, value = cookie.split("=", 1)
                session.cookies.set(name.strip(), value.strip())

    return session


def parse_args():
    parser = argparse.ArgumentParser(description="Web Application Vulnerability Scanner")
    parser.add_argument("--url", required=True, help="Target base URL, e.g. http://localhost:3000")
    parser.add_argument("--output", default="reports/report.html", help="Path for the HTML report")
    parser.add_argument("--max-pages", type=int, default=25, help="Max pages to crawl")
    parser.add_argument("--timeout", type=float, default=8.0, help="HTTP request timeout in seconds")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay in seconds between crawl requests")
    parser.add_argument("--user-agent", default="vuln_scanner/1.0", help="User-Agent string to send with requests")
    parser.add_argument("--cookie", default="", help="Optional session cookie string, e.g. sessionid=abc; auth=xyz")
    parser.add_argument(
        "--insecure",
        action="store_false",
        dest="verify_ssl",
        default=True,
        help="Disable TLS certificate verification for the target host",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    session = build_session(args)

    print(f"[*] Starting scan of {args.url}")
    print("[*] Phase 1/5: Crawling target for pages and forms...")
    crawler = Crawler(
        args.url,
        max_pages=args.max_pages,
        session=session,
        timeout=args.timeout,
        delay=args.delay,
    )
    crawl_result = crawler.crawl()
    print(
        f"    -> Visited {len(crawl_result['pages_visited'])} pages, "
        f"found {len(crawl_result['forms'])} forms."
    )

    all_findings = []

    print("[*] Phase 2/5: Testing for SQL Injection...")
    sqli = SQLiScanner(session=session)
    sqli_findings = sqli.scan(crawl_result["forms"])
    all_findings.extend(sqli_findings)
    print(f"    -> {len(sqli_findings)} finding(s).")

    print("[*] Phase 3/5: Testing for Cross-Site Scripting (XSS)...")
    xss = XSSScanner(session=session)
    xss_findings = xss.scan(crawl_result["forms"])
    all_findings.extend(xss_findings)
    print(f"    -> {len(xss_findings)} finding(s).")

    print("[*] Phase 4/5: Testing for CSRF weaknesses...")
    csrf = CSRFScanner(session=session)
    csrf_findings = csrf.scan(crawl_result["forms"])
    all_findings.extend(csrf_findings)
    print(f"    -> {len(csrf_findings)} finding(s).")

    print("[*] Phase 5/5: Checking authentication & security headers...")
    auth = AuthScanner(session=session)
    auth_findings = auth.scan(args.url, crawl_result["forms"])
    all_findings.extend(auth_findings)
    print(f"    -> {len(auth_findings)} finding(s).")

    print(f"[*] Generating report at {output_path}...")
    generate_html_report(args.url, all_findings, str(output_path))

    print(
        f"[+] Scan complete. {len(all_findings)} total findings. "
        f"Report saved to {output_path}"
    )


if __name__ == "__main__":
    main()