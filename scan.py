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
import requests
import time

from modules.crawler import Crawler
from modules.sqli_scanner import SQLiScanner
from modules.xss_scanner import XSSScanner
from modules.csrf_scanner import CSRFScanner
from modules.auth_scanner import AuthScanner
from modules.report_generator import generate_html_report


def main():
    parser = argparse.ArgumentParser(description="Web Application Vulnerability Scanner")
    parser.add_argument("--url", required=True, help="Target base URL, e.g. http://localhost:3000")
    parser.add_argument("--output", default="reports/report.html", help="Path for the HTML report")
    parser.add_argument("--max-pages", type=int, default=25, help="Max pages to crawl")
    args = parser.parse_args()

    session = requests.Session()

    print(f"[*] Starting scan of {args.url}")
    print("[*] Phase 1/5: Crawling target for pages and forms...")
    crawler = Crawler(args.url, max_pages=args.max_pages, session=session)
    crawl_result = crawler.crawl()
    print(f"    -> Visited {len(crawl_result['pages_visited'])} pages, "
          f"found {len(crawl_result['forms'])} forms.")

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

    print(f"[*] Generating report at {args.output}...")
    generate_html_report(args.url, all_findings, args.output)

    print(f"[+] Scan complete. {len(all_findings)} total findings. "
          f"Report saved to {args.output}")


if __name__ == "__main__":
    main()