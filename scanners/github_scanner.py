"""
GitHub Dorking Scanner
Searches for leaked secrets and sensitive files on GitHub
"""
import httpx
import re
from dataclasses import dataclass, field


@dataclass
class GitHubFinding:
    title: str
    severity: str
    url: str
    description: str
    query: str


@dataclass
class GitHubResult:
    findings: list[GitHubFinding] = field(default_factory=list)
    total_found: int = 0


GITHUB_DORKS = [
    {
        "query": '"DOMAIN" password',
        "severity": "high",
        "title": "Password in code",
        "description": "Potential hardcoded password found",
    },
    {
        "query": '"DOMAIN" api_key',
        "severity": "high",
        "title": "API key exposed",
        "description": "Potential API key found in repository",
    },
    {
        "query": '"DOMAIN" secret',
        "severity": "high",
        "title": "Secret exposed",
        "description": "Potential secret/credential found",
    },
    {
        "query": '"DOMAIN" token',
        "severity": "high",
        "title": "Token exposed",
        "description": "Potential auth token found",
    },
    {
        "query": '"DOMAIN" aws_access_key',
        "severity": "critical",
        "title": "AWS access key",
        "description": "AWS access key ID potentially exposed",
    },
    {
        "query": '"DOMAIN" aws_secret_key',
        "severity": "critical",
        "title": "AWS secret key",
        "description": "AWS secret access key potentially exposed",
    },
    {
        "query": '"DOMAIN" private_key',
        "severity": "critical",
        "title": "Private key exposed",
        "description": "SSL/TLS private key potentially exposed",
    },
    {
        "query": '"DOMAIN" filename:.env',
        "severity": "high",
        "title": ".env file exposed",
        "description": "Environment file with potential secrets",
    },
    {
        "query": '"DOMAIN" filename:credentials',
        "severity": "high",
        "title": "Credentials file",
        "description": "Credentials file found in repository",
    },
    {
        "query": '"DOMAIN" filename:id_rsa',
        "severity": "critical",
        "title": "SSH private key",
        "description": "SSH private key found in repository",
    },
    {
        "query": '"DOMAIN" filename:config.json',
        "severity": "medium",
        "title": "Config file exposed",
        "description": "Configuration file that may contain secrets",
    },
    {
        "query": '"DOMAIN" filename:docker-compose',
        "severity": "medium",
        "title": "Docker compose file",
        "description": "Docker compose file may contain credentials",
    },
    {
        "query": '"DOMAIN" filename:wp-config',
        "severity": "high",
        "title": "WordPress config",
        "description": "WordPress config with DB credentials",
    },
    {
        "query": '"DOMAIN" filename:.git-credentials',
        "severity": "critical",
        "title": "Git credentials",
        "description": "Git credentials file found",
    },
    {
        "query": '"DOMAIN" filename:.netrc',
        "severity": "critical",
        "title": "Netrc credentials",
        "description": "Netrc file with login credentials",
    },
]


class GitHubDorkScanner:
    def __init__(self, token: str = "", timeout: int = 30):
        self.token = token
        self.timeout = timeout

    def scan(self, domain: str) -> GitHubResult:
        result = GitHubResult()
        base_url = "https://api.github.com/search/code"
        headers = {"Accept": "application/vnd.github.v3+json"}
        if self.token:
            headers["Authorization"] = f"token {self.token}"

        org_name = self._extract_org_name(domain)
        rate_limit_hit = False

        with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
            for dork_info in GITHUB_DORKS:
                if rate_limit_hit:
                    break
                query = dork_info["query"].replace("DOMAIN", org_name)
                try:
                    resp = client.get(base_url, params={"q": query, "per_page": 5}, headers=headers)
                    if resp.status_code == 200:
                        data = resp.json()
                        items = data.get("items", [])
                        if not isinstance(items, list):
                            continue
                        for item in items[:3]:
                            finding = GitHubFinding(
                                title=dork_info["title"],
                                severity=dork_info["severity"],
                                url=item.get("html_url", ""),
                                description=dork_info["description"],
                                query=query,
                            )
                            result.findings.append(finding)
                    elif resp.status_code == 403:
                        rl_resp = resp.headers.get("x-ratelimit-remaining", "")
                        if rl_resp == "0":
                            rate_limit_hit = True
                            try:
                                reset_time = int(resp.headers.get("x-ratelimit-reset", "0"))
                                import time as _time
                                wait = max(reset_time - int(_time.time()), 1)
                                if wait < 300:
                                    import time as _t
                                    _t.sleep(min(wait, 60))
                                    with httpx.Client(timeout=self.timeout, follow_redirects=True) as retry_client:
                                        resp2 = retry_client.get(base_url, params={"q": query, "per_page": 5}, headers=headers)
                                        if resp2.status_code == 200:
                                            data = resp2.json()
                                            items = data.get("items", [])
                                            if isinstance(items, list):
                                                for item in items[:3]:
                                                    finding = GitHubFinding(
                                                        title=dork_info["title"],
                                                        severity=dork_info["severity"],
                                                        url=item.get("html_url", ""),
                                                        description=dork_info["description"],
                                                        query=query,
                                                    )
                                                    result.findings.append(finding)
                            except Exception:
                                rate_limit_hit = True
                        else:
                            rate_limit_hit = True
                    elif resp.status_code == 429:
                        import time as _t
                        _t.sleep(5)
                        rate_limit_hit = True
                except Exception:
                    continue

        result.total_found = len(result.findings)
        return result

    @staticmethod
    def _extract_org_name(domain: str) -> str:
        try:
            import tldextract
            extracted = tldextract.extract(domain)
            return extracted.domain or domain.split(".")[0]
        except ImportError:
            parts = domain.split(".")
            if len(parts) >= 2:
                return parts[-2]
            return parts[0]
