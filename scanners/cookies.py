"""Cookie security scanner."""

import requests
from typing import Dict
from urllib.parse import urlparse


class CookieScanner:
    """Check cookie security settings."""

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan cookies for security issues."""
        results = {
            "name": "Cookie Security",
            "findings": [],
            "passed": 0,
            "failed": 0,
        }

        try:
            session = requests.Session()
            response = session.get(url, timeout=timeout, allow_redirects=True)
            cookies = response.cookies

            if not cookies:
                results["findings"].append({
                    "type": "INFO",
                    "info": "No cookies set by the server",
                })
                return results

            for cookie in cookies:
                cookie_info = {"name": cookie.name, "domain": cookie.domain or urlparse(url).hostname}

                # Check Secure flag
                if cookie.secure:
                    results["passed"] += 1
                    results["findings"].append({
                        "type": "PASS",
                        "info": f"Cookie '{cookie.name}' has Secure flag",
                    })
                else:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "MEDIUM",
                        "cookie": cookie.name,
                        "description": f"Cookie '{cookie.name}' missing Secure flag - can be transmitted over HTTP",
                        "fix": "Set the Secure flag when creating the cookie: session.cookie_secure = True",
                    })
                    continue

                # Check HttpOnly flag
                if cookie.has_nonstandard_attr("HttpOnly") or "httponly" in cookie._rest.get("HttpOnly", "").lower():
                    results["passed"] += 1
                    cookie_info["httponly"] = "PASS - Cookie has HttpOnly flag"
                else:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "MEDIUM",
                        "cookie": cookie.name,
                        "issue": "Cookie missing HttpOnly flag - accessible via JavaScript (XSS risk)",
                        "fix": "Set the HttpOnly flag: session.cookie_httponly = True",
                    })
                    continue  # Skip SameSite check if HttpOnly is missing to avoid cascading findings

                # Check SameSite attribute
                samesite = cookie._rest.get("SameSite", "")
                if samesite:
                    results["passed"] += 1
                    cookie_info["samesite"] = f"PASS - SameSite={samesite}"
                else:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "LOW",
                        "cookie": cookie.name,
                        "issue": "Cookie missing SameSite attribute - CSRF protection reduced",
                        "fix": "Set SameSite attribute: SameSite=Strict or SameSite=Lax",
                    })

        except requests.RequestException as e:
            results["error"] = str(e)

        return results
