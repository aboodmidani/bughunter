"""
Certificate Transparency Log Scanner
Discovers subdomains via CT logs (crt.sh) with backup sources
"""
import json
import httpx
import time
from dataclasses import dataclass, field
from scanners.base import ScanResult


@dataclass
class CTResult:
    subdomains: list[str] = field(default_factory=list)
    unique_subdomains: list[str] = field(default_factory=list)
    total_found: int = 0
    source: str = ""


CT_SOURCES = [
    {
        "name": "crt.sh",
        "url_template": "https://crt.sh/?q=%.{domain}&output=json",
    },
    {
        "name": "certspotter",
        "url_template": "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
    },
]


class CTScanner:
    def __init__(self, timeout: int = 30):
        self.timeout = timeout

    def scan(self, domain: str) -> tuple[CTResult, list[str]]:
        subdomains = set()
        source = ""
        domain_lower = domain.lower()

        for attempt in range(2):
            try:
                with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                    resp = client.get(f"https://crt.sh/?q=%.{domain}&output=json")
                    if resp.status_code == 200:
                        try:
                            data = resp.json()
                        except Exception:
                            data = None
                        if isinstance(data, list):
                            source = "crt.sh"
                            for entry in data:
                                name = entry.get("name_value", "")
                                for line in name.split("\n"):
                                    line = line.strip().lower()
                                    if line.endswith(f".{domain_lower}") or line == domain_lower:
                                        if "*" not in line and line:
                                            subdomains.add(line)
                            if subdomains:
                                break
                        elif attempt == 0:
                            time.sleep(2)
                            continue
                    elif attempt == 0:
                        time.sleep(2)
                        continue
            except Exception:
                if attempt == 0:
                    time.sleep(2)
                    continue

        if not subdomains:
            try:
                with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                    resp = client.get(f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names")
                    if resp.status_code == 200:
                        data = resp.json()
                        if isinstance(data, list):
                            source = "certspotter"
                            for entry in data:
                                for dns_name in entry.get("dns_names", []):
                                    line = dns_name.strip().lower()
                                    if line.endswith(f".{domain_lower}") or line == domain_lower:
                                        if "*" not in line and line:
                                            subdomains.add(line)
            except Exception:
                pass

        unique = sorted(subdomains)
        result = CTResult(
            subdomains=unique,
            unique_subdomains=unique,
            total_found=len(unique),
            source=source or "none",
        )
        return result, unique
