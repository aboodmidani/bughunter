"""
Subdomain Discovery Scanner using Subfinder
"""
import json
import shlex
from scanners.base import BaseScanner, ScanResult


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


class SubdomainScanner(BaseScanner):
    def enumerate(self, domain: str, extra_args: str = "") -> ScanResult:
        safe_domain = shlex.quote(domain)
        args = f"-d {safe_domain} -silent -json {extra_args}"
        result = self._run(args, target=domain)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def enumerate_recursive(self, domain: str) -> ScanResult:
        safe_domain = shlex.quote(domain)
        args = f"-d {safe_domain} -recursive -silent -json"
        result = self._run(args, target=domain)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def enumerate_all_sources(self, domain: str, extra_args: str = "") -> ScanResult:
        safe_domain = shlex.quote(domain)
        args = f"-d {safe_domain} -all -silent -json {extra_args}"
        result = self._run(args, target=domain)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def _parse_output(self, output: str) -> dict:
        parsed = {
            "subdomains": [],
            "unique_ips": [],
            "total_found": 0,
        }

        seen_subdomains = set()
        seen_ips = set()

        for line in output.strip().split("\n"):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                host = data.get("host", "")
                ip = data.get("ip", "")
                source = data.get("source", "")

                if host and host not in seen_subdomains:
                    seen_subdomains.add(host)
                    parsed["subdomains"].append({
                        "host": host,
                        "ip": ip,
                        "source": source,
                    })
                if ip and ip not in seen_ips:
                    seen_ips.add(ip)
                    parsed["unique_ips"].append(ip)

            except json.JSONDecodeError:
                subdomain = line.strip()
                if subdomain and subdomain not in seen_subdomains:
                    seen_subdomains.add(subdomain)
                    parsed["subdomains"].append({"host": subdomain})

        parsed["total_found"] = len(parsed["subdomains"])
        return parsed
