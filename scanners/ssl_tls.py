"""SSL/TLS configuration scanner."""

import ssl
import socket
from typing import Dict
from urllib.parse import urlparse
from datetime import datetime


class SSLScanner:
    """Check SSL/TLS configuration."""

    WEAK_PROTOCOLS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]
    WEAK_CIPHERS = [
        "DES", "RC4", "MD5", "NULL", "EXPORT", "anon"
    ]

    def scan(self, url: str, timeout: int = 10) -> Dict:
        """Scan SSL/TLS configuration."""
        results = {
            "name": "SSL/TLS Configuration",
            "findings": [],
            "passed": 0,
            "failed": 0,
        }

        try:
            parsed = urlparse(url)
            hostname = parsed.hostname
            port = parsed.port or 443

            # Get certificate info
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    cipher = ssock.cipher()

            # Check protocol version
            if protocol in self.WEAK_PROTOCOLS:
                results["failed"] += 1
                results["findings"].append({
                    "type": "FAIL",
                    "severity": "HIGH",
                    "issue": f"Weak protocol in use: {protocol}",
                })
            else:
                results["passed"] += 1
                results["findings"].append({
                    "type": "PASS",
                    "info": f"Using secure protocol: {protocol}",
                })

            # Check cipher
            if cipher:
                cipher_name = cipher[0]
                if any(weak in cipher_name.upper() for weak in self.WEAK_CIPHERS):
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "HIGH",
                        "issue": f"Weak cipher detected: {cipher_name}",
                    })
                else:
                    results["passed"] += 1
                    results["findings"].append({
                        "type": "PASS",
                        "info": f"Secure cipher in use: {cipher_name}",
                    })

            # Check certificate expiry
            not_after = cert.get("notAfter", "")
            if not_after:
                expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_until_expiry = (expiry_date - datetime.now()).days

                if days_until_expiry < 0:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "CRITICAL",
                        "issue": "SSL certificate has EXPIRED",
                    })
                elif days_until_expiry < 30:
                    results["failed"] += 1
                    results["findings"].append({
                        "type": "FAIL",
                        "severity": "HIGH",
                        "issue": f"SSL certificate expires in {days_until_expiry} days",
                    })
                else:
                    results["passed"] += 1
                    results["findings"].append({
                        "type": "PASS",
                        "info": f"Certificate valid for {days_until_expiry} days (expires {expiry_date.strftime('%Y-%m-%d')})",
                    })

            # Check certificate issuer
            issuer = dict(x[0] for x in cert.get("issuer", []))
            org = issuer.get("organizationName", "Unknown")
            if org != "Unknown":
                results["findings"].append({
                    "type": "PASS",
                    "info": f"Certificate issued by: {org}",
                })

        except ssl.SSLError as e:
            results["failed"] += 1
            results["findings"].append({
                "type": "FAIL",
                "severity": "CRITICAL",
                "issue": f"SSL Error: {str(e)}",
            })
        except Exception as e:
            results["error"] = str(e)

        return results
