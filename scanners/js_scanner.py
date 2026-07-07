"""
JavaScript Secret Scanner
Analyzes JS files for leaked secrets, API keys, and sensitive endpoints
Uses Wayback Machine as fallback when direct access is blocked by WAF/CDN
"""
import re
import httpx
from dataclasses import dataclass, field


@dataclass
class JSSecret:
    secret_type: str
    severity: str
    file_url: str
    line: str
    pattern: str


@dataclass
class JSResult:
    secrets: list[JSSecret] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    _endpoint_set: set = field(default_factory=set)
    total_secrets: int = 0


SECRET_PATTERNS = [
    (r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']([^"\']{8,})["\']', "API Key", "high"),
    (r'(?:secret[_-]?key|secretkey)\s*[:=]\s*["\']([^"\']{8,})["\']', "Secret Key", "high"),
    (r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{6,})["\']', "Password", "high"),
    (r'(?:token|auth[_-]?token|access[_-]?token)\s*[:=]\s*["\']([^"\']{8,})["\']', "Auth Token", "high"),
    (r'(?:aws[_-]?access[_-]?key[_-]?id)\s*[:=]\s*["\']?(AKIA[A-Z0-9]{16})["\']?', "AWS Access Key", "critical"),
    (r'(?:aws[_-]?secret[_-]?access[_-]?key)\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?', "AWS Secret Key", "critical"),
    (r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}', "GitHub Token", "critical"),
    (r'sk-[A-Za-z0-9]{32,}', "OpenAI API Key", "high"),
    (r'xox[bpoa]-[0-9]{10,}-[A-Za-z0-9-]+', "Slack Token", "high"),
    (r'(?:SG)\.[A-Za-z0-9_-]{22,}\.[A-Za-z0-9_-]{43,}', "SendGrid Key", "high"),
    (r'(?:key|secret|password|token|auth)[\'"]*\s*[:=]\s*[\'"][^\'"]{8,}[\'"]\s*,', "Generic Secret", "medium"),
    (r'(?i)begin\s+(?:rsa\s+)?private\s+key', "Private Key", "critical"),
    (r'(?:jdbc|mysql|postgres|mongodb|redis|amqp):\/\/[^\s"\']+', "Database URL", "critical"),
    (r'(?:0x[a-fA-F0-9]{40,})', "Potential Private Key", "medium"),
    (r'(?:sk_live|pk_live|rk_live)_[a-zA-Z0-9]{20,}', "Stripe Key", "critical"),
    (r'(?:eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,})', "JWT Token", "medium"),
]

ENDPOINT_PATTERNS = [
    r'(?:https?://[^\s"\'<>]+(?:api|v[0-9]|graphql|webhook|admin|dashboard)[^\s"\'<>]*)',
    r'(?:/[a-zA-Z0-9_/-]{2,}/(?:api|v[0-9]|graphql|admin)[^\s"\'<>]*)',
    r'fetch\s*\(\s*["\']([^"\']+)["\']',
    r'axios\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
    r'(?:url|endpoint|base_url|base_url|api_url)\s*[:=]\s*["\']([^"\']+)["\']',
]


HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


class JSSecretScanner:
    def __init__(self, timeout: int = 20):
        self.timeout = timeout

    def scan_urls(self, urls: list[str]) -> JSResult:
        result = JSResult()
        js_urls = [u for u in urls if u.endswith(".js") or ".js?" in u]

        with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False, headers=HEADERS) as client:
            for url in js_urls[:20]:
                try:
                    resp = client.get(url)
                    if resp.status_code == 200:
                        content = resp.text
                        self._extract_secrets(content, url, result)
                        self._extract_endpoints(content, url, result)
                except Exception:
                    continue

        result.total_secrets = len(result.secrets)
        return result

    def _get_wayback_page(self, domain: str) -> str:
        import datetime
        current_year = datetime.datetime.now().year
        try:
            url = f"https://web.archive.org/web/{current_year}/https://www.{domain}/"
            with httpx.Client(timeout=20, follow_redirects=True, headers=HEADERS) as client:
                resp = client.get(url)
                if resp.status_code == 200:
                    return resp.text
        except Exception:
            pass

        try:
            url = f"https://web.archive.org/web/{current_year}/https://{domain}/"
            with httpx.Client(timeout=20, follow_redirects=True, headers=HEADERS) as client:
                resp = client.get(url)
                if resp.status_code == 200:
                    return resp.text
        except Exception:
            pass

        return ""

    def scan_from_web(self, base_url: str) -> JSResult:
        result = JSResult()
        js_urls = []

        from urllib.parse import urlparse
        parsed = urlparse(base_url)
        domain = parsed.netloc or parsed.path
        if domain.startswith("www."):
            domain = domain[4:]

        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False, headers=HEADERS) as client:
                resp = client.get(base_url)
                if resp.status_code == 200:
                    html = resp.text
                    js_pattern = r'(?:src|href)=["\']([^"\']*\.js[^"\']*)["\']'
                    for match in re.finditer(js_pattern, html, re.IGNORECASE):
                        js_path = match.group(1)
                        if js_path.startswith("//"):
                            js_path = "https:" + js_path
                        elif js_path.startswith("/"):
                            from urllib.parse import urljoin
                            js_path = urljoin(base_url, js_path)
                        js_urls.append(js_path)

                    inline_pattern = r'<script[^>]*>(.*?)</script>'
                    for match in re.finditer(inline_pattern, html, re.DOTALL | re.IGNORECASE):
                        content = match.group(1).strip()
                        if len(content) > 50:
                            self._extract_secrets(content, base_url + "#inline", result)
                            self._extract_endpoints(content, base_url + "#inline", result)
                elif resp.status_code == 403:
                    html = self._get_wayback_page(domain)
                    if html:
                        js_pattern = r'(?:src|href)=["\']([^"\']*\.js[^"\']*)["\']'
                        for match in re.finditer(js_pattern, html, re.IGNORECASE):
                            js_path = match.group(1)
                            if "archive.org" in js_path:
                                js_urls.append(js_path)
                            elif js_path.startswith("//"):
                                js_urls.append("https:" + js_path)
                            elif js_path.startswith("/"):
                                from urllib.parse import urljoin
                                js_urls.append(urljoin(f"https://www.{domain}/", js_path))
                            else:
                                js_urls.append(js_path)
        except Exception:
            html = self._get_wayback_page(domain)
            if html:
                js_pattern = r'(?:src|href)=["\']([^"\']*\.js[^"\']*)["\']'
                for match in re.finditer(js_pattern, html, re.IGNORECASE):
                    js_path = match.group(1)
                    if "archive.org" in js_path:
                        js_urls.append(js_path)
                    elif js_path.startswith("//"):
                        js_urls.append("https:" + js_path)
                    elif js_path.startswith("/"):
                        from urllib.parse import urljoin
                        js_urls.append(urljoin(f"https://www.{domain}/", js_path))
                    else:
                        js_urls.append(js_path)

        seen = set()
        unique_js_urls = []
        for url in js_urls:
            if url not in seen and "archive.org/_static" not in url:
                seen.add(url)
                unique_js_urls.append(url)

        with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False, headers=HEADERS) as client:
            for url in unique_js_urls[:20]:
                try:
                    resp = client.get(url)
                    if resp.status_code == 200:
                        content = resp.text
                        self._extract_secrets(content, url, result)
                        self._extract_endpoints(content, url, result)
                except Exception:
                    continue

        result.total_secrets = len(result.secrets)
        return result

    def _extract_secrets(self, content: str, file_url: str, result: JSResult):
        for pattern, secret_type, severity in SECRET_PATTERNS:
            for match in re.finditer(pattern, content):
                line_start = content.rfind("\n", 0, match.start()) + 1
                line_end = content.find("\n", match.end())
                if line_end == -1:
                    line_end = len(content)
                line = content[line_start:line_end].strip()[:200]

                finding = JSSecret(
                    secret_type=secret_type,
                    severity=severity,
                    file_url=file_url,
                    line=line,
                    pattern=pattern,
                )
                result.secrets.append(finding)

    def _extract_endpoints(self, content: str, file_url: str, result: JSResult):
        for pattern in ENDPOINT_PATTERNS:
            for match in re.finditer(pattern, content):
                endpoint = match.group(1) if match.lastindex else match.group(0)
                if endpoint and len(endpoint) > 5 and endpoint not in result._endpoint_set:
                    result._endpoint_set.add(endpoint)
                    result.endpoints.append(endpoint)
