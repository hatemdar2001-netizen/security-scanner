"""Information disclosure scanner."""

import requests
from typing import Dict
from bs4 import BeautifulSoup
import re


class InfoDisclosureScanner:
    """Check for information disclosure vulnerabilities."""

    # Patterns that may indicate sensitive info
    SENSITIVE_PATTERNS = [
        (r"password\s*[=:]\s*['\"]?[\w@#$%^&*]+['\"]?", "Hardcoded password"),
        (r"api[_-]?key\s*[=:]\s*['\"]?[\w-]+['\"]?", "API key exposure"),
        (r"secret\s*[=:]\s*['\"]?[\w-]+['\"]?", "Secret key exposure"),
        (r"aws[_-]?access", "AWS credentials"),
        (r"private[_-]?key", "Private key"),
        (r"\d{3}-\d{2}-\d{4}", "Possible SSN"),
        (r"\b\d{16}\b", "Possible credit card number"),
    ]

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan for information disclosure."""
        results = {
            "name": "Information Disclosure",
            "findings": [],
            "passed": 0,
            "failed": 0,
        }

        try:
            session = requests.Session()
            session.headers.update({
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            })

            response = session.get(url, timeout=timeout, allow_redirects=True)

            # Check for server information in headers
            server_header = response.headers.get("Server", "")
            x_powered_by = response.headers.get("X-Powered-By", "")

            if server_header and any(x in server_header.lower() for x in ["apache", "nginx", "iis"]):
                results["findings"].append({
                    "type": "FAIL",
                    "severity": "LOW",
                    "header": "Server",
                    "value": server_header,
                    "description": "Server header reveals technology - helps attackers identify vulnerabilities",
                    "fix": "Configure server to hide version info or remove Server header entirely",
                })
                results["failed"] += 1
            else:
                results["passed"] += 1

            if x_powered_by:
                results["findings"].append({
                    "type": "FAIL",
                    "severity": "LOW",
                    "header": "X-Powered-By",
                    "value": x_powered_by,
                    "description": "X-Powered-By header reveals technology stack",
                    "fix": "Remove X-Powered-By header in server config (e.g., expose_php=Off in php.ini)",
                })
                results["failed"] += 1
            else:
                results["passed"] += 1

            # Check HTML comments for sensitive info
            soup = BeautifulSoup(response.text, "html.parser")
            comments = soup.find_all(string=lambda text: isinstance(text, str) and text.strip().startswith("<!--"))

            for comment in comments:
                comment_text = str(comment)
                for pattern, description in self.SENSITIVE_PATTERNS:
                    if re.search(pattern, comment_text, re.IGNORECASE):
                        results["failed"] += 1
                        results["findings"].append({
                            "type": "FAIL",
                            "severity": "HIGH",
                            "location": "HTML Comment",
                            "description": f"Potential {description} in HTML comment",
                        })

            # Check for verbose error messages
            error_indicators = [
                "sql syntax", "mysql_fetch", "ORA-", "PostgreSQL",
                "stack trace", "exception occurred", "debug mode",
                "fatal error", "warning:", "notice:"
            ]

            response_lower = response.text.lower()
            for indicator in error_indicators:
                if indicator in response_lower:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "MEDIUM",
                        "description": f"Potential verbose error message detected ({indicator})",
                    })
                    break
            else:
                results["passed"] += 1

        except requests.RequestException as e:
            results["error"] = str(e)

        return results
