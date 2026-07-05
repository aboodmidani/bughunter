"""
WAF Detection Scanner Module
Detects Web Application Firewalls that may cause false positives
"""
import subprocess
import shlex
from dataclasses import dataclass
from scanners.base import BaseScanner, ScanResult


WAF_FINGERPRINTS = {
    "Cloudflare": ["cloudflare", "cf-ray", "cf-cache-status", "__cfduid"],
    "AWS WAF": ["aws", "x-amzn-requestid", "x-amzn-trace-id"],
    "Akamai": ["akamai", "x-akamai", "akamai-origin-hop"],
    "Sucuri": ["sucuri", "sucuri_cloudproxy"],
    "ModSecurity": ["mod_security", "modsecurity", "NOYB"],
    "Imperva": ["imperva", "incapsula", "x-iinfo"],
    "F5 BIG-IP": ["bigip", "f5", "tsunami"],
    "Barracuda": ["barracuda"],
    "Fortinet": ["fortiweb", "fortinet"],
    "DenyAll": ["denyall", "conditionist"],
    "NetScaler": ["netscaler", "citrix"],
    "StackPath": ["stackpath", "highwinds"],
    "Fastly": ["fastly"],
    "Varnish": ["varnish"],
    "Azure Front Door": ["azure", "x-azure"],
    "Google Cloud CDN": ["google", "x-goog"],
}


@dataclass
class WAFResult:
    detected: bool
    waf_name: str
    confidence: str
    evidence: list[str]
    recommended_profile: str


class WAFScanner(BaseScanner):
    def __init__(self, timeout: int = 30):
        super().__init__(tool_path="curl", timeout=timeout)

    def detect(self, target: str) -> WAFResult:
        url = target if target.startswith("http") else f"https://{target}"

        result = self._run(f"-sI {url}", target=target)
        if not result.success:
            result = self._run(f"-I {url}", target=target)

        evidence = []
        detected_waf = None

        output_lower = (result.raw_output or "").lower()

        for waf_name, indicators in WAF_FINGERPRINTS.items():
            for indicator in indicators:
                if indicator.lower() in output_lower:
                    evidence.append(f"{waf_name}: {indicator}")
                    detected_waf = waf_name
                    break
            if detected_waf:
                break

        if not detected_waf:
            detect_cmd = f"curl -sI -o /dev/null -w '%{{http_code}}' {url}"
            try:
                curl_result = subprocess.run(
                    shlex.split(detect_cmd),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                status = curl_result.stdout.strip().strip("'")
                if status in ("403", "406", "429", "501", "503"):
                    evidence.append(f"Suspicious HTTP status: {status}")
                    detected_waf = "Unknown WAF (status-based)"
            except Exception:
                pass

        if not detected_waf:
            test_payloads = [
                ("<script>alert(1)</script>", "XSS test"),
                ("' OR '1'='1", "SQLi test"),
                ("../../../etc/passwd", "Path traversal test"),
            ]
            for payload, desc in test_payloads:
                try:
                    probe_cmd = f"curl -s -o /dev/null -w '%{{http_code}}' '{url}?test={payload}'"
                    probe_result = subprocess.run(
                        shlex.split(probe_cmd),
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    code = probe_result.stdout.strip().strip("'")
                    if code in ("403", "406", "429"):
                        evidence.append(f"{desc} blocked (HTTP {code})")
                        detected_waf = "Unknown WAF (behavior-based)"
                        break
                except Exception:
                    continue

        detected = detected_waf is not None
        if detected:
            confidence = "high" if len(evidence) >= 2 else "medium"
            profile = self._recommend_profile(detected_waf)
        else:
            confidence = "none"
            profile = "normal"

        return WAFResult(
            detected=detected,
            waf_name=detected_waf or "None",
            confidence=confidence,
            evidence=evidence,
            recommended_profile=profile,
        )

    def _recommend_profile(self, waf_name: str) -> str:
        aggressive_wafs = ["Cloudflare", "AWS WAF", "Akamai", "Imperva", "F5 BIG-IP"]
        if any(w in waf_name for w in aggressive_wafs):
            return "stealth"
        return "normal"


class ResultValidator:
    """Validates scan results against WAF behavior to filter false positives."""

    def __init__(self, waf_result: WAFResult):
        self.waf = waf_result

    def validate_nmap_results(self, parsed_data: dict) -> dict:
        if not self.waf.detected:
            return parsed_data

        suspicious_ports = []
        confirmed_ports = []

        for port in parsed_data.get("open_ports", []):
            port_num = port.get("port", 0)
            service = port.get("service", "").lower()

            if port_num in (80, 443, 8080, 8443) and "http" in service:
                confirmed_ports.append(port)
                continue

            if service in ("http", "https"):
                confirmed_ports.append(port)
                continue

            if self._is_likely_waf_artifact(port_num, service):
                suspicious_ports.append(port)
            else:
                confirmed_ports.append(port)

        if suspicious_ports:
            parsed_data["waf_filtered_ports"] = suspicious_ports
            parsed_data["waf_filtered_count"] = len(suspicious_ports)
            parsed_data["open_ports"] = confirmed_ports
            parsed_data["warnings"] = parsed_data.get("warnings", [])
            parsed_data["warnings"].append(
                f"WAF detected ({self.waf.waf_name}): "
                f"{len(suspicious_ports)} ports likely false positives, "
                f"filtered out. {len(confirmed_ports)} confirmed."
            )

        return parsed_data

    def _is_likely_waf_artifact(self, port_num: int, service: str) -> bool:
        common_waf_ports = set(range(1, 1024))
        if port_num in common_waf_ports and service in ("http", "https", "ssl/http"):
            return False

        if service in ("http", "https") and port_num > 10000:
            return True

        if service == "unknown" and port_num not in (22, 53, 80, 443):
            return True

        return False

    def validate_httpx_results(self, parsed_data: dict) -> dict:
        if not self.waf.detected:
            return parsed_data

        filtered_hosts = []
        for host in parsed_data.get("alive_hosts", []):
            url = host.get("url", "")
            title = host.get("title", "").lower()
            webserver = host.get("webserver", "").lower()

            is_waf_page = any(w.lower() in title for w in [
                "cloudflare", "access denied", "blocked",
                "security check", "just a moment", "verifying"
            ])
            if is_waf_page:
                host["waf_intercept"] = True
                continue

            filtered_hosts.append(host)

        parsed_data["alive_hosts"] = filtered_hosts
        parsed_data["total_probes"] = len(filtered_hosts)
        return parsed_data
