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
    total_found: int = 0
    patterns: dict = field(default_factory=dict)


INTERESTING_PATTERNS = [
    "admin", "login", "dashboard", "panel", "console", "debug",
    "api", "graphql", "swagger", "api-docs", "api/v1", "api/v2",
    "backup", "bak", "old", "new", "test", "staging", "dev",
    ".env", "config", "database", "db", "sql", "dump",
    ".git", ".svn", ".htaccess", "web.config",
    "robots.txt", "sitemap.xml", ".well-known",
    "upload", "uploads", "file", "files", "download",
    "wp-admin", "wp-login", "wp-content", "wp-includes",
    ".php", ".asp", ".aspx", ".jsp", ".cgi",
    "cgi-bin", "shell", "cmd", "exec", "system",
    "backup.sql", "database.sql", "dump.sql",
    "id_rsa", "id_dsa", ".ssh", "authorized_keys",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "application/json",
}


class WaybackScanner:
    def __init__(self, timeout: int = 60):
        self.timeout = timeout

    def _try_cdx_api(self, domain: str) -> list[str]:
        url = f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&fl=original&collapse=urlkey&limit=2000"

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
            for pattern in INTERESTING_PATTERNS:
                if pattern in url_lower:
                    result.interesting_urls.append(url)
                    if pattern not in result.patterns:
                        result.patterns[pattern] = 0
                    result.patterns[pattern] += 1
                    break

        result.total_found = len(result.urls)
        return result
