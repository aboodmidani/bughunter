"""
WAF Bypass Scanner
Attempts various WAF bypass techniques for nuclei scanning
"""
import httpx
import subprocess
import shlex
import time
from dataclasses import dataclass, field


@dataclass
class BypassResult:
    technique: str
    success: bool
    status_code: int
    response_length: int
    blocked: bool
    details: str = ""


@dataclass
class WAFBypassReport:
    target: str
    waf_name: str
    techniques_tried: int = 0
    techniques_succeeded: int = 0
    results: list[BypassResult] = field(default_factory=list)
    recommended_technique: str = ""
    nuclei_args: str = ""


HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0",
    "curl/7.88.1",
    "python-requests/2.31.0",
    "Go-http-client/1.1",
    "Wget/1.21.3",
    "sqlmap/1.7.12",
    "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
]


class WAFBypassScanner:
    def __init__(self, timeout: int = 15):
        self.timeout = timeout

    def _test_payload(self, url: str, payload: str, headers: dict = None) -> BypassResult:
        test_url = f"{url}{payload}"
        try:
            h = {**HEADERS, **(headers or {})}
            with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False) as client:
                resp = client.get(test_url, headers=h)
                blocked = resp.status_code in (403, 406, 429, 501, 503)
                if resp.status_code == 200:
                    blocked = False
                return BypassResult(
                    technique=f"payload:{payload[:50]}",
                    success=not blocked,
                    status_code=resp.status_code,
                    response_length=len(resp.text),
                    blocked=blocked,
                )
        except Exception as e:
            return BypassResult(
                technique=f"payload:{payload[:50]}",
                success=False, status_code=0, response_length=0, blocked=True,
                details=str(e)[:100],
            )

    def _test_user_agent(self, url: str, ua: str) -> BypassResult:
        try:
            h = {**HEADERS, "User-Agent": ua}
            with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False) as client:
                resp = client.get(url, headers=h)
                blocked = resp.status_code in (403, 406, 429, 501, 503)
                return BypassResult(
                    technique=f"user-agent:{ua[:30]}",
                    success=not blocked,
                    status_code=resp.status_code,
                    response_length=len(resp.text),
                    blocked=blocked,
                )
        except Exception as e:
            return BypassResult(
                technique=f"user-agent:{ua[:30]}",
                success=False, status_code=0, response_length=0, blocked=True,
                details=str(e)[:100],
            )

    def _test_method(self, url: str, method: str) -> BypassResult:
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False) as client:
                resp = client.request(method, url, headers=HEADERS)
                blocked = resp.status_code in (403, 406, 429, 501, 503)
                return BypassResult(
                    technique=f"method:{method}",
                    success=not blocked,
                    status_code=resp.status_code,
                    response_length=len(resp.text),
                    blocked=blocked,
                )
        except Exception as e:
            return BypassResult(
                technique=f"method:{method}",
                success=False, status_code=0, response_length=0, blocked=True,
                details=str(e)[:100],
            )

    def _test_path_manipulation(self, url: str) -> list[BypassResult]:
        results = []
        manipulations = [
            ("/", "//"),
            ("/", "/./"),
            ("/", "/..;/."),
            ("/", "/%2e/"),
            ("/", "/%2f/"),
            ("/", "/;"),
            ("/", "/..%00/"),
            ("/", "/..%0d/"),
            ("/", "/..%0a/"),
            ("/", "/..%2f"),
            ("/", "/..%5c"),
            ("/", "/..%255c"),
            ("/", "/..%252f"),
            ("/", "/..%c0%af"),
            ("/", "/..%c1%9c"),
        ]
        for path, manipulation in manipulations:
            test_url = url.rstrip("/") + manipulation
            try:
                with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False) as client:
                    resp = client.get(test_url, headers=HEADERS)
                    results.append(BypassResult(
                        technique=f"path:{manipulation}",
                        success=resp.status_code == 200,
                        status_code=resp.status_code,
                        response_length=len(resp.text),
                        blocked=resp.status_code in (403, 406, 429, 501, 503),
                    ))
            except Exception:
                results.append(BypassResult(
                    technique=f"path:{manipulation}",
                    success=False, status_code=0, response_length=0, blocked=True,
                ))
        return results

    def _test_header_manipulation(self, url: str) -> list[BypassResult]:
        results = []
        header_bypasses = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Forwarded-For": "1.1.1.1"},
            {"X-Forwarded-For": "8.8.8.8"},
            {"X-Real-IP": "127.0.0.1"},
            {"X-Originating-IP": "127.0.0.1"},
            {"Client-IP": "127.0.0.1"},
            {"X-Forwarded-Host": "127.0.0.1"},
            {"X-Remote-IP": "127.0.0.1"},
            {"X-Remote-Addr": "127.0.0.1"},
            {"X-ProxyUser-Ip": "127.0.0.1"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"Authorization": "Basic YWRtaW46YWRtaW4="},
            {"Cookie": "session=admin"},
            {"Referer": "https://google.com"},
            {"X-Forwarded-Proto": "https"},
            {"X-HTTP-Method-Override": "GET"},
            {"X-HTTP-Method": "GET"},
            {"X-Method-Override": "GET"},
        ]
        for headers in header_bypasses:
            try:
                h = {**HEADERS, **headers}
                with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False) as client:
                    resp = client.get(url, headers=h)
                    results.append(BypassResult(
                        technique=f"header:{list(headers.keys())[0]}={list(headers.values())[0]}",
                        success=resp.status_code == 200,
                        status_code=resp.status_code,
                        response_length=len(resp.text),
                        blocked=resp.status_code in (403, 406, 429, 501, 503),
                    ))
            except Exception:
                results.append(BypassResult(
                    technique=f"header:{list(headers.keys())[0]}",
                    success=False, status_code=0, response_length=0, blocked=True,
                ))
        return results

    def scan(self, target: str, waf_name: str = "Unknown") -> WAFBypassReport:
        report = WAFBypassReport(target=target, waf_name=waf_name)
        url = f"https://{target}" if not target.startswith("http") else target

        baseline_blocked = False
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=False) as client:
                resp = client.get(url, headers=HEADERS)
                baseline_blocked = resp.status_code in (403, 406, 429, 501, 503)
                baseline_code = resp.status_code
        except Exception:
            baseline_code = 0

        for ua in USER_AGENTS:
            result = self._test_user_agent(url, ua)
            report.results.append(result)
            report.techniques_tried += 1
            if result.success:
                report.techniques_succeeded += 1
            time.sleep(0.2)

        for method in ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]:
            result = self._test_method(url, method)
            report.results.append(result)
            report.techniques_tried += 1
            if result.success:
                report.techniques_succeeded += 1
            time.sleep(0.2)

        header_results = self._test_header_manipulation(url)
        for r in header_results:
            report.results.append(r)
            report.techniques_tried += 1
            if r.success:
                report.techniques_succeeded += 1

        path_results = self._test_path_manipulation(url)
        for r in path_results:
            report.results.append(r)
            report.techniques_tried += 1
            if r.success:
                report.techniques_succeeded += 1

        successful = [r for r in report.results if r.success]
        if successful:
            report.recommended_technique = successful[0].technique

        if report.techniques_succeeded > 0:
            report.nuclei_args = "-bypass-waf"
        else:
            report.nuclei_args = "-silent"

        return report
