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
    server_unreachable: bool = False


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
    def __init__(self, timeout: int = 15, verify_ssl: bool = True):
        self.timeout = timeout
        self.verify_ssl = verify_ssl

    def _test_payload(self, url: str, payload: str, headers: dict = None) -> BypassResult:
        from urllib.parse import quote
        test_url = f"{url}{quote(payload, safe='/')}"
        try:
            h = {**HEADERS, **(headers or {})}
            with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=self.verify_ssl) as client:
                resp = client.get(test_url, headers=h)
                blocked = resp.status_code in (403, 406, 429, 501, 503)
                server_up = resp.status_code > 0 and resp.status_code < 400
                success = server_up and not blocked
                return BypassResult(
                    technique=f"payload:{payload[:50]}",
                    success=success,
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

    def _test_user_agent(self, url: str, ua: str, client: httpx.Client) -> BypassResult:
        try:
            h = {**HEADERS, "User-Agent": ua}
            resp = client.get(url, headers=h)
            blocked = resp.status_code in (403, 406, 429, 501, 503)
            server_up = resp.status_code > 0 and resp.status_code < 400
            success = server_up and not blocked
            return BypassResult(
                technique=f"user-agent:{ua[:30]}",
                success=success,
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

    def _test_method(self, url: str, method: str, client: httpx.Client) -> BypassResult:
        try:
            resp = client.request(method, url, headers=HEADERS)
            blocked = resp.status_code in (403, 406, 429, 501, 503)
            server_up = resp.status_code > 0 and resp.status_code < 400
            success = server_up and not blocked
            return BypassResult(
                technique=f"method:{method}",
                success=success,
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

    def _test_path_manipulation(self, url: str, client: httpx.Client) -> list[BypassResult]:
        results = []
        manipulations = [
            "//",
            "/./",
            "/..;/.",
            "/%2e/",
            "/%2f/",
            "/;",
            "/..%00/",
            "/..%0d/",
            "/..%0a/",
            "/..%2f",
        ]
        for manipulation in manipulations:
            test_url = url.rstrip("/") + manipulation
            try:
                resp = client.get(test_url, headers=HEADERS)
                blocked = resp.status_code in (403, 406, 429, 501, 503)
                server_up = resp.status_code > 0 and resp.status_code < 400
                success = server_up and not blocked
                results.append(BypassResult(
                    technique=f"path:{manipulation}",
                    success=success,
                    status_code=resp.status_code,
                    response_length=len(resp.text),
                    blocked=blocked,
                ))
            except Exception:
                results.append(BypassResult(
                    technique=f"path:{manipulation}",
                    success=False, status_code=0, response_length=0, blocked=True,
                ))
        return results

    def _test_header_manipulation(self, url: str, client: httpx.Client, baseline_blocked: bool, baseline_code: int) -> list[BypassResult]:
        results = []
        header_bypasses = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Real-IP": "127.0.0.1"},
            {"X-Originating-IP": "127.0.0.1"},
            {"X-Remote-IP": "127.0.0.1"},
            {"X-Remote-Addr": "127.0.0.1"},
            {"Client-IP": "127.0.0.1"},
            {"X-Forwarded-Host": "127.0.0.1"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"Referer": "https://google.com"},
            {"X-Forwarded-Proto": "https"},
        ]
        for bypass_headers in header_bypasses:
            try:
                h = {**HEADERS, **bypass_headers}
                resp = client.get(url, headers=h)
                blocked = resp.status_code in (403, 406, 429, 501, 503)
                server_up = resp.status_code > 0 and resp.status_code < 400
                normal_response = baseline_code == 200 and resp.status_code == 200
                bypassed_waf = baseline_blocked and not blocked and server_up
                success = server_up and (bypassed_waf or normal_response)
                results.append(BypassResult(
                    technique=f"header:{list(bypass_headers.keys())[0]}={list(bypass_headers.values())[0]}",
                    success=success,
                    status_code=resp.status_code,
                    response_length=len(resp.text),
                    blocked=blocked,
                ))
            except Exception:
                results.append(BypassResult(
                    technique=f"header:{list(bypass_headers.keys())[0]}",
                    success=False, status_code=0, response_length=0, blocked=True,
                ))
        return results

    def scan(self, target: str, waf_name: str = "Unknown") -> WAFBypassReport:
        report = WAFBypassReport(target=target, waf_name=waf_name)
        url = f"https://{target}" if not target.startswith("http") else target

        baseline_blocked = False
        baseline_code = 200
        server_unreachable = False
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=self.verify_ssl) as client:
                resp = client.get(url, headers=HEADERS)
                baseline_blocked = resp.status_code in (403, 406, 429, 501, 503)
                baseline_code = resp.status_code
                if baseline_code == 0:
                    server_unreachable = True
        except Exception:
            server_unreachable = True
            baseline_code = 0

        report.server_unreachable = server_unreachable

        if server_unreachable:
            return report

        with httpx.Client(timeout=self.timeout, follow_redirects=True, verify=self.verify_ssl) as client:
            for ua in USER_AGENTS:
                result = self._test_user_agent(url, ua, client)
                if not baseline_blocked:
                    result.success = result.success and result.status_code == 200
                report.results.append(result)
                report.techniques_tried += 1
                if result.success:
                    report.techniques_succeeded += 1
                time.sleep(0.2)

            for method in ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]:
                result = self._test_method(url, method, client)
                if not baseline_blocked:
                    result.success = result.success and result.status_code == 200
                report.results.append(result)
                report.techniques_tried += 1
                if result.success:
                    report.techniques_succeeded += 1
                time.sleep(0.2)

            header_results = self._test_header_manipulation(url, client, baseline_blocked, baseline_code)
            for r in header_results:
                report.results.append(r)
                report.techniques_tried += 1
                if r.success:
                    report.techniques_succeeded += 1

            path_results = self._test_path_manipulation(url, client)
            for r in path_results:
                report.results.append(r)
                report.techniques_tried += 1
                if r.success:
                    report.techniques_succeeded += 1

        successful = [r for r in report.results if r.success]
        successful.sort(key=lambda r: (
            r.status_code == 200,
            r.response_length,
        ), reverse=True)
        if successful:
            report.recommended_technique = successful[0].technique

        report.nuclei_args = "-silent"

        return report
