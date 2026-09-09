# Security Scanner - User Manual

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run with default target (from config.py)
python main.py

# Run with custom URL
python main.py https://example.com
```

---

## Configuration

Edit `config.py` to customize the scanner:

```python
TARGET_URL = "https://fi.laplandia.fi/"  # Default target

TIMEOUT = 10  # Request timeout in seconds
MAX_PAGES = 50  # Max pages to crawl
USER_AGENT = "Mozilla/5.0..."  # User agent string

# Enable/disable specific scanners
SCANNERS = {
    "security_headers": True,
    "ssl_tls": True,
    "xss": True,
    "sql_injection": True,
    "directory_enum": True,
    "info_disclosure": True,
    "cookies": True,
    "csrf": True,
    "open_redirect": True,
    "form_security": True,
}

VERBOSE = True   # Show detailed output
SAVE_REPORT = True  # Save report to file
```

---

## Command Line Usage

### Basic Scan
```bash
python main.py https://target-site.com
```

### Scan with Custom Config
```bash
# Edit config.py first, then:
python main.py
```

---

## Understanding the Report

### Severity Levels

| Level | Color | Action |
|-------|-------|--------|
| **CRITICAL** | Red | Fix immediately - active exploitation risk |
| **HIGH** | Red | Fix soon - significant security gap |
| **MEDIUM** | Yellow | Should address - reduces attack surface |
| **LOW** | Cyan | Recommended improvement |
| **INFO** | White | Informational only |
| **PASS** | Green | Check passed |

### Report Sections

Each scanner section shows:
- `[SEVERITY]` - Issue severity level
- Description of the vulnerability
- Relevant details (URL, cookie name, header, etc.)
- **FIX:** - Specific remediation steps

---

## Scanner Reference

### 1. Security Headers
**What it checks:** HTTP security headers

| Header | Risk if Missing | Fix |
|--------|-----------------|-----|
| Strict-Transport-Security | Protocol downgrade attacks | `Strict-Transport-Security: max-age=31536000; includeSubDomains` |
| Content-Security-Policy | XSS, injection attacks | `Content-Security-Policy: default-src 'self'` |
| X-Frame-Options | Clickjacking | `X-Frame-Options: DENY` or `SAMEORIGIN` |
| X-Content-Type-Options | MIME sniffing | `X-Content-Type-Options: nosniff` |
| Referrer-Policy | Referrer info leaks | `Referrer-Policy: strict-origin-when-cross-origin` |
| Permissions-Policy | Browser feature abuse | `Permissions-Policy: geolocation=(), microphone=()` |

---

### 2. SSL/TLS Configuration
**What it checks:** Certificate validity, protocol version, cipher strength

**Common issues:**
- Expired certificate → Renew with CA
- Weak protocol (TLS 1.0/1.1) → Disable in server config
- Weak cipher → Update cipher suite

---

### 3. Cookie Security
**What it checks:** Secure, HttpOnly, SameSite flags

| Flag | Purpose | Fix |
|------|---------|-----|
| Secure | Prevent HTTP transmission | `session.cookie_secure = True` |
| HttpOnly | Prevent JavaScript access (XSS) | `session.cookie_httponly = True` |
| SameSite | CSRF protection | `SameSite=Strict` or `Lax` |

---

### 4. XSS Scanner
**What it checks:** Reflected cross-site scripting in URL parameters

**If vulnerable:**
- Encode all user input on output
- Use Content-Security-Policy header
- Validate and sanitize input

---

### 5. SQL Injection Scanner
**What it checks:** SQL injection via error-based and time-based detection

**If vulnerable:**
- Use parameterized queries/prepared statements
- Never concatenate user input into SQL
- Implement input validation

```python
# BAD
query = "SELECT * FROM users WHERE id = " + user_input

# GOOD
cursor.execute("SELECT * FROM users WHERE id = ?", (user_input,))
```

---

### 6. Directory Enumeration
**What it checks:** Exposed admin panels, config files, backups

| Path Type | Severity | Action |
|-----------|----------|--------|
| .git, .env | CRITICAL | Remove from webroot, add to .gitignore |
| wp-config.php | CRITICAL | Move outside webroot |
| admin, wp-admin | HIGH | Add authentication, restrict by IP |
| backup, backups | CRITICAL | Delete or move outside webroot |

---

### 7. Information Disclosure
**What it checks:** Server headers, verbose errors, exposed technology info

**Common fixes:**
- Hide Server header: `ServerTokens Prod` (Apache) or `server_tokens off` (Nginx)
- Remove X-Powered-By: `expose_php = Off` (PHP)
- Disable debug mode in production

---

### 8. CSRF Protection
**What it checks:** Missing CSRF tokens in state-changing forms

**If vulnerable:**
```html
<!-- Add to all POST/PUT/DELETE forms -->
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

Server-side (PHP example):
```php
session_start();
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
```

---

### 9. Open Redirect
**What it checks:** Unvalidated redirect parameters

**If vulnerable:**
```python
# BAD
return redirect(request.GET.get('next'))

# GOOD
allowed_hosts = ['example.com']
next_url = request.GET.get('next')
if urlparse(next_url).netloc in allowed_hosts:
    return redirect(next_url)
return redirect('/')
```

---

### 10. Form Security
**What it checks:** Password field autocomplete, HTTP form actions

**Fixes:**
```html
<!-- Password fields -->
<input type="password" autocomplete="current-password">

<!-- For new password fields -->
<input type="password" autocomplete="new-password">

<!-- Always use HTTPS for form actions -->
<form action="https://example.com/login" method="POST">
```

---

## Output Files

Reports are saved as:
```
security_report_YYYYMMDD_HHMMSS.txt
```

---

## Legal Notice

**Only use this scanner on:**
- Websites you own
- Websites with explicit written permission
- Your own development/staging environments

Unauthorized security testing may violate computer crime laws.

---

## Troubleshooting

### "No modules found" error
```bash
pip install -r requirements.txt
```

### Scanner timeout
Increase timeout in `config.py`:
```python
TIMEOUT = 30  # Increase from 10 to 30 seconds
```

### False positives
Some findings may be intentional (e.g., robots.txt is expected to be public). Review severity levels - LOW findings are often informational.

---

## Quick Remediation Checklist

- [ ] Add all missing security headers
- [ ] Set Secure, HttpOnly, SameSite on all cookies
- [ ] Add CSRF tokens to all state-changing forms
- [ ] Remove/restrict access to sensitive paths (.git, .env, backups)
- [ ] Hide server version information
- [ ] Use parameterized queries everywhere
- [ ] Set password autocomplete attributes
- [ ] Ensure all forms submit over HTTPS
