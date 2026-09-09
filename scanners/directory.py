"""Directory enumeration scanner."""

import requests
from typing import Dict, List


class DirectoryScanner:
    """Enumerate common directories and files."""

    # Common paths to check - categorized by risk
    CRITICAL_PATHS = [".git", ".env", "wp-config.php", "config.php",
                      "phpmyadmin", "pma", "mysql", "database", "backup", "backups"]
    HIGH_PATHS = ["admin", "administrator", "wp-admin", "wp-login.php",
                  ".htaccess", "phpinfo.php", "info.php"]
    MEDIUM_PATHS = ["old", "test", "dev", "staging", "server-status"]
    LOW_PATHS = ["robots.txt", "sitemap.xml", ".well-known/security.txt",
                 "api", "api/v1", "api/v2", "graphql", "swagger"]

    PATHS = CRITICAL_PATHS + HIGH_PATHS + MEDIUM_PATHS + LOW_PATHS

    def scan(self, base_url: str, timeout: int = 10) -> Dict:
        """Scan for exposed directories and sensitive files."""
        results = {
            "name": "Directory Enumeration",
            "findings": [],
            "passed": 0,
            "failed": 0,
        }

        session = requests.Session()
        session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })

        # Ensure base URL ends with slash
        if not base_url.endswith("/"):
            base_url += "/"

        for path in self.PATHS:
            test_url = base_url.rstrip("/") + "/" + path

            try:
                response = session.get(test_url, timeout=timeout, allow_redirects=False)

                if response.status_code == 200:
                    # Check if it's actually content, not a custom 404
                    if len(response.text) > 100:
                        severity = self._assess_severity(path)
                        # Only count as failed for non-low severity paths (robots.txt etc are expected)
                        if severity != "LOW":
                            results["failed"] += 1
                        results["findings"].append({
                            "type": "EXPOSED",
                            "severity": severity,
                            "url": test_url,
                            "status": response.status_code,
                            "description": f"Exposed path found: /{path}",
                            "fix": f"Remove or restrict access to /{path} via server config or authentication",
                        })
                elif response.status_code in [401, 403]:
                    results["findings"].append({
                        "type": "PROTECTED",
                        "path": path,
                        "status": response.status_code,
                        "description": f"Path requires authentication: /{path}",
                    })
                    results["passed"] += 1

            except requests.RequestException:
                pass

        return results

    def _assess_severity(self, path: str) -> str:
        """Assess severity based on path name."""
        if path in self.CRITICAL_PATHS:
            return "CRITICAL"
        elif path in self.HIGH_PATHS:
            return "HIGH"
        elif path in self.MEDIUM_PATHS:
            return "MEDIUM"
        else:
            return "LOW"
