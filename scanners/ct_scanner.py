"""
Certificate Transparency Log Scanner
Discovers subdomains via CT logs (crt.sh)
"""
import json
import httpx
from dataclasses import dataclass, field
from scanners.base import ScanResult


@dataclass
class CTResult:
    subdomains: list[str] = field(default_factory=list)
    unique_subdomains: list[str] = field(default_factory=list)
    total_found: int = 0


class CTScanner:
    def __init__(self, timeout: int = 30):
        self.timeout = timeout

    def scan(self, domain: str) -> tuple[CTResult, list[str]]:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                resp = client.get(url)
                resp.raise_for_status()
                data = resp.json()
        except Exception:
            return CTResult(), []

        subdomains = set()
        domain_lower = domain.lower()
        for entry in data:
            name = entry.get("name_value", "")
            for line in name.split("\n"):
                line = line.strip().lower()
                if line.endswith(f".{domain_lower}") or line == domain_lower:
                    if "*" not in line:
                        subdomains.add(line)

        unique = sorted(subdomains)
        result = CTResult(
            subdomains=unique,
            unique_subdomains=unique,
            total_found=len(unique),
        )
        return result, unique
