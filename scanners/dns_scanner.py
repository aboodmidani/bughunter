"""
DNS Records Scanner
Enumerates DNS records for misconfigurations and intel
"""
import subprocess
import shlex
import json
from dataclasses import dataclass, field


@dataclass
class DNSResult:
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    srv_records: list[str] = field(default_factory=list)
    soa_record: str = ""
    zone_transfer: bool = False
    zone_data: str = ""
    findings: list[str] = field(default_factory=list)


class DNSScanner:
    def __init__(self, timeout: int = 15):
        self.timeout = timeout

    def _dig(self, domain: str, record_type: str) -> list[str]:
        try:
            cmd = f"dig +short {domain} {record_type}"
            result = subprocess.run(
                shlex.split(cmd),
                capture_output=True, text=True, timeout=self.timeout
            )
            lines = [l.strip().rstrip(".") for l in result.stdout.strip().split("\n") if l.strip()]
            return lines
        except Exception:
            return []

    def scan(self, domain: str) -> DNSResult:
        result = DNSResult()

        result.a_records = self._dig(domain, "A")
        result.aaaa_records = self._dig(domain, "AAAA")
        result.mx_records = self._dig(domain, "MX")
        result.ns_records = self._dig(domain, "NS")
        result.txt_records = self._dig(domain, "TXT")
        result.cname_records = self._dig(domain, "CNAME")
        result.srv_records = self._dig(domain, "SRV")
        soa = self._dig(domain, "SOA")
        if soa:
            result.soa_record = soa[0]

        for txt in result.txt_records:
            txt_lower = txt.lower()
            if "v=spf1" in txt_lower:
                if "include:_spf.google.com" in txt_lower:
                    result.findings.append("Google Workspace email")
                elif "include:amazonses.com" in txt_lower:
                    result.findings.append("AWS SES email")
                elif "include:protonmail" in txt_lower:
                    result.findings.append("ProtonMail email")
            if "google-site-verification" in txt_lower:
                result.findings.append("Google Search Console verified")
            if "apple-domain-verification" in txt_lower:
                result.findings.append("Apple Domain Verification")
            if "ms-domain-verification" in txt_lower:
                result.findings.append("Microsoft Domain Verification")
            if "facebook-domain-verification" in txt_lower:
                result.findings.append("Facebook Domain Verification")
            if "adobe-domain-verification" in txt_lower:
                result.findings.append("Adobe Domain Verification")

        for ns in result.ns_records:
            ns_lower = ns.lower()
            if "aws" in ns_lower or "amazonaws" in ns_lower:
                result.findings.append("AWS Route53 DNS")
            elif "cloudflare" in ns_lower:
                result.findings.append("Cloudflare DNS")
            elif "google" in ns_lower:
                result.findings.append("Google Cloud DNS")
            elif "azure" in ns_lower:
                result.findings.append("Azure DNS")
            elif "digitalocean" in ns_lower:
                result.findings.append("DigitalOcean DNS")

        for mx in result.mx_records:
            mx_lower = mx.lower()
            if "google" in mx_lower or "gmail" in mx_lower:
                result.findings.append("Google Workspace email")
            elif "outlook" in mx_lower or "microsoft" in mx_lower:
                result.findings.append("Microsoft 365 email")
            elif "protonmail" in mx_lower:
                result.findings.append("ProtonMail email")

        result.findings = list(set(result.findings))
        return result

    def zone_transfer(self, domain: str) -> tuple[bool, str]:
        ns_records = self._dig(domain, "NS")
        for ns in ns_records:
            try:
                cmd = f"dig @{ns} {domain} AXFR"
                result = subprocess.run(
                    shlex.split(cmd),
                    capture_output=True, text=True, timeout=self.timeout
                )
                output = result.stdout
                if "XFR size" in output or "Transfer completed" in output:
                    return True, output
                if "failed" not in output.lower() and "refused" not in output.lower():
                    if domain in output:
                        return True, output
            except Exception:
                continue
        return False, ""
