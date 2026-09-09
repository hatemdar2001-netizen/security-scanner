"""Security headers scanner."""

import requests
from typing import Dict, List


class SecurityHeadersScanner:
    """Check for essential security headers."""

    REQUIRED_HEADERS = {
        "Strict-Transport-Security": {
            "severity": "HIGH",
            "description": "HSTS header missing - site vulnerable to protocol downgrade attacks",
            "fix": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        },
        "Content-Security-Policy": {
            "severity": "MEDIUM",
            "description": "CSP header missing - increased XSS and injection risk",
            "fix": "Add header: Content-Security-Policy: default-src 'self'",
        },
        "X-Frame-Options": {
            "severity": "MEDIUM",
            "description": "X-Frame-Options missing - site vulnerable to clickjacking",
            "fix": "Add header: X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN",
        },
        "X-Content-Type-Options": {
            "severity": "LOW",
            "description": "X-Content-Type-Options missing - MIME sniffing possible",
            "fix": "Add header: X-Content-Type-Options: nosniff",
        },
        "Referrer-Policy": {
            "severity": "LOW",
            "description": "Referrer-Policy missing - referrer information may leak",
            "fix": "Add header: Referrer-Policy: strict-origin-when-cross-origin",
        },
        "Permissions-Policy": {
            "severity": "LOW",
            "description": "Permissions-Policy missing - browser features not restricted",
            "fix": "Add header: Permissions-Policy: geolocation=(), microphone=(), camera=()",
        },
    }

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan for security headers."""
        results = {
            "name": "Security Headers",
            "findings": [],
            "passed": 0,
            "failed": 0,
        }

        try:
            response = requests.get(url, timeout=timeout, allow_redirects=True)
            headers = response.headers

            for header, info in self.REQUIRED_HEADERS.items():
                if header in headers:
                    results["passed"] += 1
                    results["findings"].append({
                        "type": "PASS",
                        "header": header,
                        "value": headers.get(header)[:100] + "..." if len(headers.get(header, "")) > 100 else headers.get(header),
                    })
                else:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": info["severity"],
                        "header": header,
                        "description": info["description"],
                    })

        except requests.RequestException as e:
            results["error"] = str(e)

        return results
