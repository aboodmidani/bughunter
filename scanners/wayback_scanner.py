"""
Wayback Machine Scanner
Discovers historical endpoints and leaked paths
Uses CDX API with web interface fallback
"""
import httpx
import time
import re
from dataclasses import dataclass, field


@dataclass
class WaybackResult:
    urls: list[str] = field(default_factory=list)
    interesting_urls: list[str] = field(default_factory=list)
    critical_urls: list[str] = field(default_factory=list)
    high_urls: list[str] = field(default_factory=list)
    medium_urls: list[str] = field(default_factory=list)
    total_found: int = 0
    patterns: dict = field(default_factory=dict)


HIGH_SEVERITY_PATTERNS = [
    ".env", ".git/config", "git/config", ".htaccess", "web.config",
    ".sql", "backup.sql", "dump.sql", "database.sql",
    "id_rsa", "id_dsa", ".ssh", "authorized_keys",
    "credentials", ".netrc", ".git-credentials",
    "wp-config", "config.bak",
]

MEDIUM_SEVERITY_PATTERNS = [
    "admin", "login", "dashboard", "panel", "console", "debug",
    "backup", "bak", "old", "test", "staging", "dev",
    ".bak", "config", "database", "db",
    ".svn", ".svn/entries", "wc.db",
    "upload", "uploads", "file", "files", "download",
    "wp-admin", "wp-login", "wp-content", "wp-includes",
    "shell", "cmd", "exec", "system",
    "cgi-bin", "actuator", "phpinfo",
]

CRITICAL_SEVERITY_PATTERNS = [
    ".env", ".git/config", "id_rsa", ".ssh", "credentials",
    "private_key", "backup.sql", ".netrc",
    "wp-config.php", "wp-config.php.bak",
]

LOW_SEVERITY_PATTERNS = [
    "api/v1", "api/v2", "graphql", "swagger", "api-docs",
    "robots.txt", "sitemap.xml", ".well-known",
    ".php", ".asp", ".aspx", ".jsp", ".cgi",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "application/json",
}


class WaybackScanner:
    def __init__(self, timeout: int = 60, max_urls: int = 10000):
        self.timeout = timeout
        self.max_urls = max_urls

    def _try_cdx_api(self, domain: str) -> list[str]:
        url = f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&fl=original&collapse=urlkey&limit={self.max_urls}"

        for attempt in range(2):
            try:
                with httpx.Client(timeout=25, follow_redirects=True, headers=HEADERS) as client:
                    resp = client.get(url)
                    if resp.status_code == 200:
                        data = resp.json()
                        if data and len(data) > 1:
                            urls = []
                            for row in data[1:]:
                                if isinstance(row, list) and len(row) > 0:
                                    original = row[0]
                                elif isinstance(row, str):
                                    original = row
                                else:
                                    continue
                                urls.append(original)
                            return urls
                        return []
                    elif resp.status_code == 503:
                        time.sleep(2 * (attempt + 1))
                        continue
                    else:
                        return []
            except Exception:
                if attempt < 1:
                    time.sleep(1)
                    continue
                return []
        return []

    def _try_web_fallback(self, domain: str) -> list[str]:
        import datetime
        current_year = datetime.datetime.now().year
        urls = []
        for prefix in [f"https://www.{domain}", f"https://{domain}"]:
            try:
                wayback_url = f"https://web.archive.org/web/{current_year}/{prefix}/"
                with httpx.Client(timeout=20, follow_redirects=True, headers=HEADERS) as client:
                    resp = client.get(wayback_url)
                    if resp.status_code == 200:
                        html = resp.text
                        pattern = r'href="(/web/\d+/[^"]*)"'
                        for match in re.finditer(pattern, html):
                            path = match.group(1)
                            full_url = f"https://web.archive.org{path}"
                            if full_url not in urls:
                                urls.append(full_url)
                        break
            except Exception:
                continue
        return urls

    def scan(self, domain: str) -> WaybackResult:
        result = WaybackResult()

        urls = self._try_cdx_api(domain)

        if not urls:
            urls = self._try_web_fallback(domain)

        seen = set()
        for url in urls:
            if url not in seen:
                seen.add(url)
                result.urls.append(url)

        for url in result.urls:
            url_lower = url.lower()

            is_critical = any(p in url_lower for p in CRITICAL_SEVERITY_PATTERNS)
            is_high = any(p in url_lower for p in HIGH_SEVERITY_PATTERNS)
            is_medium = any(p in url_lower for p in MEDIUM_SEVERITY_PATTERNS)
            is_low = any(p in url_lower for p in LOW_SEVERITY_PATTERNS)

            if is_critical:
                result.critical_urls.append(url)
                result.interesting_urls.append(url)
            elif is_high:
                result.high_urls.append(url)
                result.interesting_urls.append(url)
            elif is_medium:
                result.medium_urls.append(url)
                result.interesting_urls.append(url)
            elif is_low:
                result.interesting_urls.append(url)

            for pattern_set in [HIGH_SEVERITY_PATTERNS, MEDIUM_SEVERITY_PATTERNS, LOW_SEVERITY_PATTERNS]:
                for pattern in pattern_set[:20]:
                    if pattern in url_lower:
                        result.patterns[pattern] = result.patterns.get(pattern, 0) + 1
                        break

        result.total_found = len(result.urls)
        return result
