#!/usr/bin/env python3
"""
Web Security Scanner
A comprehensive security auditing tool for websites.
"""

import sys
from config import TARGET_URL, TIMEOUT, SCANNERS, VERBOSE, SAVE_REPORT
from scanners import (
    SecurityHeadersScanner,
    SSLScanner,
    CookieScanner,
    XSSScanner,
    DirectoryScanner,
    InfoDisclosureScanner,
    SQLInjectionScanner,
    CSRFScanner,
    OpenRedirectScanner,
    FormSecurityScanner,
)
from reports.generator import ReportGenerator


def main():
    """Run security scans on target website."""
    target = TARGET_URL

    # Allow command line override
    if len(sys.argv) > 1:
        target = sys.argv[1]

    print(f"\n{'=' * 60}")
    print(f"Web Security Scanner")
    print(f"{'=' * 60}")
    print(f"Target: {target}")
    print(f"{'=' * 60}\n")

    # Initialize report generator
    report = ReportGenerator(target)

    # Run enabled scanners
    scanners_run = []

    if SCANNERS.get("security_headers"):
        print("[*] Scanning security headers...")
        scanner = SecurityHeadersScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("Security Headers")

    if SCANNERS.get("ssl_tls"):
        print("[*] Scanning SSL/TLS configuration...")
        scanner = SSLScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("SSL/TLS")

    if SCANNERS.get("cookies"):
        print("[*] Scanning cookie security...")
        scanner = CookieScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("Cookies")

    if SCANNERS.get("info_disclosure"):
        print("[*] Checking information disclosure...")
        scanner = InfoDisclosureScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("Info Disclosure")

    if SCANNERS.get("directory_enum"):
        print("[*] Enumerating directories...")
        scanner = DirectoryScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("Directory Enumeration")

    if SCANNERS.get("xss"):
        print("[*] Checking for XSS vulnerabilities...")
        scanner = XSSScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("XSS")

    if SCANNERS.get("sql_injection"):
        print("[*] Checking for SQL injection vulnerabilities...")
        scanner = SQLInjectionScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("SQL Injection")

    if SCANNERS.get("csrf"):
        print("[*] Checking for CSRF protection...")
        scanner = CSRFScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("CSRF")

    if SCANNERS.get("open_redirect"):
        print("[*] Checking for open redirect vulnerabilities...")
        scanner = OpenRedirectScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("Open Redirect")

    if SCANNERS.get("form_security"):
        print("[*] Checking form security...")
        scanner = FormSecurityScanner()
        result = scanner.scan(target, TIMEOUT)
        report.add_result(result)
        scanners_run.append("Form Security")

    print(f"\n[*] Completed {len(scanners_run)} scanners: {', '.join(scanners_run)}")

    # Generate report
    print("\n[*] Generating report...")
    report.print_report(verbose=VERBOSE)

    if SAVE_REPORT:
        filename = report.save_report()
        print(f"[*] Report saved to: {filename}")


if __name__ == "__main__":
    main()
