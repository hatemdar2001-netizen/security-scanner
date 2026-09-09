"""CSRF token scanner."""

import requests
from typing import Dict
from bs4 import BeautifulSoup


class CSRFScanner:
    """Check for CSRF protection."""

    CSRF_TOKEN_NAMES = [
        "csrf", "csrf_token", "csrftoken", "_csrf", "csrf-token",
        "xsrf", "xsrf_token", "_xsrf", "token", "authenticity_token",
    ]

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan for CSRF protection."""
        results = {
            "name": "CSRF Protection",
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
            soup = BeautifulSoup(response.text, "html.parser")

            # Find all forms
            forms = soup.find_all("form")

            if not forms:
                results["findings"].append({
                    "type": "INFO",
                    "info": "No forms found on page - CSRF not applicable",
                })
                return results

            state_changing_methods = ["post", "put", "delete", "patch"]

            for i, form in enumerate(forms):
                method = (form.get("method") or "get").lower()

                # Only check state-changing methods
                if method not in state_changing_methods:
                    continue

                # Look for CSRF token
                has_token = False
                token_name = None

                # Check hidden inputs
                for input_field in form.find_all("input", {"type": "hidden"}):
                    input_name = (input_field.get("name") or "").lower()
                    if any(token in input_name for token in self.CSRF_TOKEN_NAMES):
                        has_token = True
                        token_name = input_field.get("name")
                        break

                # Check meta tags
                if not has_token:
                    meta = soup.find("meta", attrs={"name": lambda x: x and "csrf" in x.lower()})
                    if meta:
                        has_token = True
                        token_name = meta.get("name")

                if has_token:
                    results["passed"] += 1
                    results["findings"].append({
                        "type": "PASS",
                        "info": f"Form {i+1} has CSRF protection (token: {token_name})",
                    })
                else:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "HIGH",
                        "form_action": form.get("action", "current page"),
                        "method": method.upper(),
                        "description": f"Form {i+1} ({method.upper()}) missing CSRF token",
                        "fix": "Add CSRF token to form: <input type='hidden' name='csrf_token' value='{{ csrf_token() }}'>",
                    })

        except Exception as e:
            results["error"] = str(e)

        return results
