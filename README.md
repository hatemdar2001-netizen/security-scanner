# Web Security Scanner

A comprehensive Python security auditing tool for websites.

## Features

- **Security Headers Check** - Verifies HSTS, CSP, X-Frame-Options, etc.
- **SSL/TLS Analysis** - Checks certificate validity, protocol version, ciphers
- **Cookie Security** - Validates Secure, HttpOnly, SameSite flags
- **XSS Detection** - Tests for reflected cross-site scripting
- **Directory Enumeration** - Finds exposed admin panels, config files, backups
- **Information Disclosure** - Detects verbose errors, exposed technology info

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Scan default target (configured in config.py)
python main.py

# Scan a specific URL
python main.py https://example.com
```

## Configuration

Edit `config.py` to:
- Change the target URL
- Enable/disable specific scanners
- Adjust timeout settings
- Configure output options

## Scanner Modules

| Scanner | Description | Risk Level |
|---------|-------------|------------|
| Security Headers | Checks HTTP security headers | Safe |
| SSL/TLS | Analyzes certificate and encryption | Safe |
| Cookies | Validates cookie security flags | Safe |
| Info Disclosure | Detects information leaks | Safe |
| Directory Enum | Finds exposed paths | Low impact |
| XSS | Tests for cross-site scripting | Low impact |

## Output

The scanner generates:
1. Console report with color-coded findings
2. Text file report (saved automatically)

## Severity Levels

- **CRITICAL** - Immediate action required
- **HIGH** - Fix soon
- **MEDIUM** - Should address
- **LOW** - Recommended improvement
- **INFO** - Informational

## Legal Notice

Only use this tool on websites you own or have explicit written permission to test.
Unauthorized security testing may violate computer crime laws.

## License

MIT License
