"""SQL Injection scanner - safe detection only."""

import requests
from typing import Dict, List
from urllib.parse import urlparse, parse_qs, urlencode


class SQLInjectionScanner:
    """Check for SQL injection vulnerabilities using safe detection."""

    # Safe SQL injection test payloads (time-based and error-based)
    TIME_PAYLOADS = [
        "' OR SLEEP(2)--",
        "' OR BENCHMARK(10000000,SHA1('test'))--",
        "1' AND (SELECT * FROM (SELECT(SLEEP(2)))a)--",
    ]

    ERROR_PAYLOADS = [
        "'",
        "''",
        "' OR '1'='1",
        "' OR '1'='1'--",
        "1 OR 1=1",
        "1; DROP TABLE users--",
    ]

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan for SQL injection vulnerabilities."""
        results = {
            "name": "SQL Injection",
            "findings": [],
            "passed": 0,
            "failed": 0,
        }

        try:
            session = requests.Session()
            session.headers.update({
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            })

            # First check for error-based SQL injection
            error_finding = self._check_error_based(url, session, timeout)
            if error_finding:
                results["failed"] += 1
                results["findings"].append(error_finding)
            else:
                results["passed"] += 1

            # Check for time-based SQL injection
            time_finding = self._check_time_based(url, session, timeout)
            if time_finding:
                results["failed"] += 1
                results["findings"].append(time_finding)

        except Exception as e:
            results["error"] = str(e)

        return results

    def _check_error_based(self, url: str, session: requests.Session, timeout: int) -> Dict:
        """Check for error-based SQL injection."""
        error_patterns = [
            "SQL syntax", "MySQL", "mysql_fetch", "ORA-", "Oracle",
            "PostgreSQL", "SQLite", "ODBC", "JDBC", "syntax error",
            "Unclosed quotation mark", "Invalid column name",
        ]

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for param_name in params.keys():
            for payload in self.ERROR_PAYLOADS[:3]:
                test_params = params.copy()
                test_params[param_name] = [payload]
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"

                try:
                    response = session.get(test_url, timeout=timeout)

                    for pattern in error_patterns:
                        if pattern.lower() in response.text.lower():
                            return {
                                "type": "POTENTIAL_SQLI",
                                "severity": "CRITICAL",
                                "url": test_url,
                                "parameter": param_name,
                                "payload": payload,
                                "description": f"SQL error message detected ({pattern})",
                                "fix": "Use parameterized queries/prepared statements. Never concatenate user input into SQL.",
                            }
                except Exception:
                    pass

        return None

    def _check_time_based(self, url: str, session: requests.Session, timeout: int) -> Dict:
        """Check for time-based SQL injection (blind)."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for param_name in params.keys():
            for payload in self.TIME_PAYLOADS[:2]:
                test_params = params.copy()
                test_params[param_name] = [payload]
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params, doseq=True)}"

                try:
                    start = __import__('time').time()
                    response = session.get(test_url, timeout=timeout + 5)
                    elapsed = __import__('time').time() - start

                    if elapsed > 2:
                        return {
                            "type": "POTENTIAL_SQLI",
                            "severity": "CRITICAL",
                            "url": test_url,
                            "parameter": param_name,
                            "payload": payload,
                            "description": f"Time-based injection detected (response delayed {elapsed:.1f}s)",
                            "fix": "Use parameterized queries/prepared statements. Implement input validation.",
                        }
                except Exception:
                    pass

        return None
