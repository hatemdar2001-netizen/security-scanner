"""XSS vulnerability scanner."""

import requests
from typing import Dict, List
from bs4 import BeautifulSoup
from urllib.parse import urlparse, parse_qs, urlencode


class XSSScanner:
    """Check for Cross-Site Scripting vulnerabilities."""

    # Common XSS payloads
    PAYLOADS = [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "'\"><script>alert(1)</script>",
        "javascript:alert(1)",
        "<svg onload=alert(1)>",
    ]

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan for XSS vulnerabilities."""
        results = {
            "name": "XSS Scanner",
            "findings": [],
            "passed": 0,
            "failed": 0,
            "urls_tested": 0,
        }

        try:
            # First, crawl to find input vectors
            urls_to_test = self._crawl(url, timeout)
            results["urls_tested"] = len(urls_to_test)

            for test_url in urls_to_test[:10]:  # Limit to first 10 URLs
                parsed = urlparse(test_url)
                params = parse_qs(parsed.query)

                if params:
                    for param_name in params.keys():
                        for payload in self.PAYLOADS[:3]:  # Test first 3 payloads
                            test_params = params.copy()
                            test_params[param_name] = [payload]
                            test_url_with_payload = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"

                            finding = self._test_xss(test_url_with_payload, payload, timeout)
                            if finding:
                                results["failed"] += 1
                                results["findings"].append(finding)
                            else:
                                results["passed"] += 1

        except Exception as e:
            results["error"] = str(e)

        return results

    def _crawl(self, base_url: str, timeout: int) -> List[str]:
        """Simple crawler to find URLs with parameters."""
        urls = []
        try:
            response = self.session.get(base_url, timeout=timeout)
            soup = BeautifulSoup(response.text, "html.parser")

            # Find links with query parameters
            for link in soup.find_all("a", href=True):
                href = link["href"]
                if "?" in href and not href.startswith("//"):
                    if href.startswith("http"):
                        urls.append(href)
                    else:
                        parsed = urlparse(base_url)
                        urls.append(f"{parsed.scheme}://{parsed.netloc}/{href.lstrip('/')}")

        except Exception:
            pass

        return urls[:20]

    def _test_xss(self, url: str, payload: str, timeout: int) -> Dict:
        """Test if XSS payload is reflected."""
        try:
            response = self.session.get(url, timeout=timeout)

            # Check if payload is reflected in response
            if payload in response.text:
                # Check if it's properly encoded
                if self._is_properly_encoded(response.text, payload):
                    return None  # Properly encoded, likely safe

                return {
                    "type": "POTENTIAL_XSS",
                    "severity": "MEDIUM",
                    "url": url,
                    "payload": payload,
                    "description": "Payload reflected in response without proper encoding",
                }

        except Exception:
            pass

        return None

    def _is_properly_encoded(self, html: str, payload: str) -> bool:
        """Check if payload is properly HTML encoded."""
        # Check for common encodings
        dangerous = ["<script>", ">", "<", '"', "'"]
        for char in dangerous:
            if char in payload:
                encoded = payload.replace("<", "&lt;").replace(">", "&gt;")
                if encoded in html or "&lt;" in html:
                    return True
        return False
