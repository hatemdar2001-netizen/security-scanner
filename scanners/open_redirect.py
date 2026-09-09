"""Open redirect scanner."""

import requests
from typing import Dict, List
from urllib.parse import urlparse, parse_qs, urlencode
from bs4 import BeautifulSoup


class OpenRedirectScanner:
    """Check for open redirect vulnerabilities."""

    REDIRECT_PARAMS = [
        "redirect", "next", "url", "target", "rurl", "dest",
        "destination", "redir", "return", "returnto", "goto",
        "continue", "return_url", "landing", "page", "uri",
    ]

    TEST_URL = "http://evil.com"

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan for open redirect vulnerabilities."""
        results = {
            "name": "Open Redirect",
            "findings": [],
            "passed": 0,
            "failed": 0,
        }

        try:
            session = requests.Session()
            session.headers.update({
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            })

            # Get initial page and find redirect parameters
            response = session.get(url, timeout=timeout, allow_redirects=True)
            parsed = urlparse(url)
            params = parse_qs(parsed.query)

            # Check URL parameters for redirect vulnerabilities
            for param_name in params.keys():
                if any(redirect_param in param_name.lower() for redirect_param in self.REDIRECT_PARAMS):
                    finding = self._test_redirect(url, param_name, session, timeout)
                    if finding:
                        results["failed"] += 1
                        results["findings"].append(finding)
                    else:
                        results["passed"] += 1

            # Check forms for redirect fields
            soup = BeautifulSoup(response.text, "html.parser")
            for input_field in soup.find_all("input", {"name": lambda x: x and any(r in x.lower() for r in self.REDIRECT_PARAMS)}):
                results["findings"].append({
                    "type": "INFO",
                    "info": f"Form has redirect parameter: {input_field.get('name')}",
                })

            if not params and not any(soup.find_all("input", {"name": lambda x: x and any(r in x.lower() for r in self.REDIRECT_PARAMS)})):
                results["findings"].append({
                    "type": "PASS",
                    "info": "No redirect parameters detected",
                })
                results["passed"] += 1

        except Exception as e:
            results["error"] = str(e)

        return results

    def _test_redirect(self, base_url: str, param_name: str, session: requests.Session, timeout: int) -> Dict:
        """Test if a parameter is vulnerable to open redirect."""
        parsed = urlparse(base_url)
        params = parse_qs(parsed.query)
        params[param_name] = [self.TEST_URL]

        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(params, doseq=True)}"

        try:
            response = session.get(test_url, timeout=timeout, allow_redirects=True)

            # Check if redirected to external URL
            if response.history:
                for resp in response.history:
                    if resp.is_redirect:
                        location = resp.headers.get("Location", "")
                        if location and "evil.com" in location.lower():
                            return {
                                "type": "OPEN_REDIRECT",
                                "severity": "MEDIUM",
                                "url": base_url,
                                "parameter": param_name,
                                "description": f"Open redirect vulnerability in parameter '{param_name}'",
                                "fix": "Validate redirect URLs against whitelist. Use relative paths only.",
                            }
        except Exception:
            pass

        return None
