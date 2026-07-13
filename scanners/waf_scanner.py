"""
WAF Detection Scanner Module
Detects Web Application Firewalls that may cause false positives
"""
import subprocess
import shlex
from dataclasses import dataclass, field
from scanners.base import BaseScanner, ScanResult


WAF_FINGERPRINTS = {
    "Cloudflare": ["cf-ray", "cf-cache-status", "__cfduid", "cloudflare"],
    "AWS WAF": ["x-amzn-requestid", "x-amzn-trace-id", "x-amz-cf-id", "x-amzn-waf"],
    "Akamai": ["x-akamai", "akamai-origin-hop", "x-akamai-request-id"],
    "Sucuri": ["sucuri_cloudproxy", "x-sucuri-id", "x-sucuri-cache"],
    "ModSecurity": ["modsecurity", "NOYB"],
    "Imperva": ["incapsula", "x-iinfo", "_incap_"],
    "F5 BIG-IP": ["bigip", "tsunami", "x-cnection"],
    "Barracuda": ["barracuda"],
    "Fortinet": ["fortiweb"],
    "DenyAll": ["denyall", "conditionist"],
    "NetScaler": ["netscaler", "citrix"],
    "StackPath": ["stackpath", "highwinds"],
    "Fastly": ["fastly", "x-fastly"],
    "Varnish": ["x-varnish", "x-cache-hits"],
    "Azure Front Door": ["x-azure-ref", "x-azure-fdid", "x-fd-int"],
    "Google Cloud CDN": ["x-google-cache", "x-goog-", "via: 1.1 google"],
    "CloudFront": ["x-amz-cf-", "x-amz-cf-pop", "via: 1.1"],
    "Akamai CDN": ["x-akamai-", "akamaiedge"],
}


@dataclass
class WAFResult:
    detected: bool
    waf_name: str
    confidence: str
    evidence: list[str]
    recommended_profile: str
    detected_wafs: list[str] = field(default_factory=list)


class WAFScanner(BaseScanner):
    def __init__(self, timeout: int = 30):
        super().__init__(tool_path="curl", timeout=timeout)

    def detect(self, target: str) -> WAFResult:
        url = target if target.startswith("http") else f"https://{target}"

        result = self._run("-sI " + shlex.quote(url), target=target)
        if not result.success:
            result = self._run("-I " + shlex.quote(url), target=target)

        evidence = []
        detected_wafs = set()

        output_lower = (result.raw_output or "").lower()

        for waf_name, indicators in WAF_FINGERPRINTS.items():
            for indicator in indicators:
                if indicator.lower() in output_lower:
                    evidence.append(f"{waf_name}: {indicator}")
                    detected_wafs.add(waf_name)
                    break

        detected_waf = None
        if not detected_wafs:
            try:
                curl_result = subprocess.run(
                    ["curl", "-sI", "-o", "/dev/null", "-w", "%{http_code}", url],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                status = curl_result.stdout.strip().strip("'")
                if status in ("403", "406", "429", "501", "503"):
                    evidence.append(f"Suspicious HTTP status: {status}")
                    detected_wafs.add("Unknown WAF (status-based)")
            except Exception:
                pass

        if not detected_wafs:
            test_payloads = [
                ("<script>alert(1)</script>", "XSS test"),
                ("' OR '1'='1", "SQLi test"),
                ("../../../etc/passwd", "Path traversal test"),
            ]
            from urllib.parse import quote
            for payload, desc in test_payloads:
                try:
                    encoded_payload = quote(payload, safe="")
                    probe_result = subprocess.run(
                        ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                         f"{url}?test={encoded_payload}"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    code = probe_result.stdout.strip().strip("'")
                    if code in ("403", "406", "429"):
                        evidence.append(f"{desc} blocked (HTTP {code})")
                        detected_wafs.add("Unknown WAF (behavior-based)")
                        break
                except Exception:
                    continue

        detected = len(detected_wafs) > 0
        waf_list = sorted(detected_wafs)
        primary_waf = waf_list[0] if waf_list else "None"
        if detected:
            confidence = "high" if len(evidence) >= 2 else "medium"
            profile = self._recommend_profile(waf_list)
        else:
            confidence = "none"
            profile = "normal"

        return WAFResult(
            detected=detected,
            waf_name=primary_waf,
            confidence=confidence,
            evidence=evidence,
            recommended_profile=profile,
            detected_wafs=waf_list,
        )

    def _recommend_profile(self, waf_names: list[str]) -> str:
        aggressive_wafs = ["Cloudflare", "AWS WAF", "Akamai", "Imperva", "F5 BIG-IP", "CloudFront"]
        if any(w in waf_names for w in aggressive_wafs):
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

        waf_keywords_strict = ["just a moment", "checking your browser", "verifying you are human"]
        waf_keywords_soft = ["cloudflare", "access denied", "blocked", "security check"]

        filtered_hosts = []
        for host in parsed_data.get("alive_hosts", []):
            title = host.get("title", "").lower()
            webserver = host.get("webserver", "").lower()

            is_strict_waf = any(w in title for w in waf_keywords_strict)
            is_soft_waf = any(w in title for w in waf_keywords_soft)

            if is_strict_waf or (is_soft_waf and len(title) < 50):
                host["waf_intercept"] = True
                continue

            filtered_hosts.append(host)

        parsed_data["alive_hosts"] = filtered_hosts
        parsed_data["total_probes"] = len(filtered_hosts)
        return parsed_data
