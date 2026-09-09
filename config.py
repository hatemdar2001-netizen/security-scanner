"""Security scanner configuration."""

TARGET_URL = "https://fi.laplandia.fi/"

# Scanner settings
TIMEOUT = 10  # seconds
MAX_PAGES = 50
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

# Enable/disable scanners
SCANNERS = {
    "security_headers": True,
    "ssl_tls": True,
    "xss": True,
    "sql_injection": True,  # Safe detection only - no destructive tests
    "directory_enum": True,
    "info_disclosure": True,
    "cookies": True,
    "csrf": True,
    "open_redirect": True,
    "form_security": True,
}

# Output settings
VERBOSE = True
SAVE_REPORT = True
