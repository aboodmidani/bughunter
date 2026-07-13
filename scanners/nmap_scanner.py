"""
Nmap Scanner Module
"""
import re
import shlex
from scanners.base import BaseScanner, ScanResult


class NmapScanner(BaseScanner):
    def scan(self, target: str, args: str = "-sV -sC -O --open", extra_args: str = "") -> ScanResult:
        safe_target = shlex.quote(target)
        full_args = f"{args} {extra_args} {safe_target}".strip()
        result = self._run(full_args, target=target)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def quick_scan(self, target: str) -> ScanResult:
        return self.scan(target, args="-sV --open -T4")

    def full_scan(self, target: str) -> ScanResult:
        return self.scan(target, args="-sV -sC -O -A -p- --open")

    def vuln_scan(self, target: str) -> ScanResult:
        return self.scan(target, args="--script vuln --open")

    def stealth_scan(self, target: str) -> ScanResult:
        return self.scan(target, args="-sS -sV -O --open -T2")

    def udp_scan(self, target: str) -> ScanResult:
        return self.scan(target, args="-sU -sV --open --top-ports 100")

    def _parse_output(self, output: str) -> dict:
        parsed = {
            "hosts": [],
            "open_ports": [],
            "services": [],
            "os_detection": [],
            "vulnerabilities": [],
        }

        current_host = None
        for line in output.split("\n"):
            line = line.strip()

            host_match = re.match(r"Nmap scan report for (.+?)(?:\s+\((\d+\.\d+\.\d+\.\d+)\))?$", line)
            if host_match:
                hostname = host_match.group(1)
                ip = host_match.group(2) or hostname
                current_host = {"hostname": hostname, "ip": ip, "ports": []}
                parsed["hosts"].append(current_host)

            port_match = re.match(r"(\d+)/(tcp|udp)\s+(\w+)\s+(\S+)(?:\s+(.+?))?(?:\s+\((.+?)\))?$", line)
            if port_match:
                port_info = {
                    "port": int(port_match.group(1)),
                    "protocol": port_match.group(2),
                    "state": port_match.group(3),
                    "service": port_match.group(4),
                    "version": port_match.group(5) or "",
                }
                parsed["open_ports"].append(port_info)
                parsed["services"].append(port_match.group(4))
                if current_host:
                    current_host["ports"].append(port_info)

            if re.match(r"\s*OS(?:\s+(?:details?|guess|detection))?:\s", line) and line not in parsed["os_detection"]:
                parsed["os_detection"].append(line)

            if re.search(r"\|\s*VULNERABLE\s*\|", line):
                parsed["vulnerabilities"].append(line)
            elif re.search(r"\bCVE-\d{4}-\d{4,7}\b", line):
                parsed["vulnerabilities"].append(line)
            elif re.search(r"\bEXPLOIT(?:ABLE)?\b", line):
                parsed["vulnerabilities"].append(line)

        parsed["services"] = list(set(parsed["services"]))
        return parsed
