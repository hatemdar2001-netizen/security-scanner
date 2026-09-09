"""Form security scanner - checks password fields, autocomplete, etc."""

import requests
from typing import Dict
from bs4 import BeautifulSoup


class FormSecurityScanner:
    """Check form security best practices."""

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan forms for security issues."""
        results = {
            "name": "Form Security",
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

            forms = soup.find_all("form")

            if not forms:
                results["findings"].append({
                    "type": "INFO",
                    "info": "No forms found on page",
                })
                return results

            for i, form in enumerate(forms):
                # Check password fields
                password_fields = form.find_all("input", {"type": "password"})
                for pwd_field in password_fields:
                    # Check autocomplete attribute
                    autocomplete = pwd_field.get("autocomplete", "")
                    field_name = (pwd_field.get("name") or "").lower()

                    # Password fields should have autocomplete="new-password" or "current-password"
                    if not autocomplete or autocomplete == "on":
                        results["failed"] += 1
                        results["findings"].append({
                            "type": "FAIL",
                            "severity": "LOW",
                            "form": f"Form {i+1}",
                            "field": pwd_field.get("name", "unnamed"),
                            "description": "Password field missing autocomplete attribute",
                            "fix": "Add autocomplete='new-password' or autocomplete='current-password'",
                        })
                    else:
                        results["passed"] += 1

                # Check for form action over HTTP
                form_action = form.get("action", "")
                if form_action and form_action.startswith("http://"):
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "HIGH",
                        "form": f"Form {i+1}",
                        "action": form_action,
                        "description": "Form submits to insecure HTTP endpoint",
                        "fix": "Change form action to use HTTPS",
                    })
                else:
                    results["passed"] += 1

            # Check for password fields outside forms (shouldn't happen but worth checking)
            orphan_passwords = soup.find_all("input", {"type": "password"})
            for pwd in orphan_passwords:
                if not pwd.find_parent("form"):
                    results["findings"].append({
                        "type": "INFO",
                        "info": f"Password field found outside of form element",
                    })

        except Exception as e:
            results["error"] = str(e)

        return results
