"""
Nuclei Scanner Module - Template-based vulnerability scanning
"""
import json
import shlex
from scanners.base import BaseScanner, ScanResult


class NucleiScanner(BaseScanner):
    def scan(self, target: str, severity: str = "info,low,medium,high,critical",
             templates: str = "", extra_args: str = "") -> ScanResult:
        safe_target = shlex.quote(target)
        args = f"-u {safe_target} -severity {severity} -jsonl -silent -timeout 10 -retries 2 {extra_args}"
        if templates:
            args += f" -t {templates}"
        result = self._run(args, target=target)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def scan_list(self, targets_file: str, severity: str = "info,low,medium,high,critical") -> ScanResult:
        safe_file = shlex.quote(targets_file)
        args = f"-l {safe_file} -severity {severity} -jsonl -silent -timeout 10"
        result = self._run(args, target=targets_file)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def scan_with_tags(self, target: str, tags: str, severity: str = "low,medium,high,critical") -> ScanResult:
        safe_target = shlex.quote(target)
        args = f"-u {safe_target} -tags {tags} -severity {severity} -jsonl -silent -timeout 10"
        result = self._run(args, target=target)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def cve_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="cve", severity="info,low,medium,high,critical")

    def tech_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="tech", severity="info,low,medium,high,critical")

    def exposure_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="exposure", severity="low,medium,high,critical")

    def misconfig_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="misconfig", severity="low,medium,high,critical")

    def sqli_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="sqli", severity="medium,high,critical")

    def xss_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="xss", severity="medium,high,critical")

    def lfi_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="lfi", severity="medium,high,critical")

    def rce_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="rce", severity="medium,high,critical")

    def ssrf_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="ssrf", severity="medium,high,critical")

    def takeover_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="takeover", severity="low,medium,high,critical")

    def default_logins_scan(self, target: str) -> ScanResult:
        return self.scan_with_tags(target, tags="default-login", severity="medium,high,critical")

    def full_scan(self, target: str) -> ScanResult:
        safe_target = shlex.quote(target)
        args = f"-u {safe_target} -severity info,low,medium,high,critical -jsonl -silent -timeout 10 -retries 2 -tags cve,exposure,misconfig,sqli,xss,lfi,rce,ssrf,takeover,default-login,tech,panel,wordpress,joomla,drupal,apache,nginx,php"
        result = self._run(args, target=target)
        if result.success:
            result.parsed_data = self._parse_output(result.raw_output)
        return result

    def _parse_output(self, output: str) -> dict:
        parsed = {
            "vulnerabilities": [],
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
            "info": [],
            "templates_used": [],
            "total_findings": 0,
            "by_tag": {},
        }

        for line in output.strip().split("\n"):
            if not line.strip():
                continue
            try:
                finding = json.loads(line)
                severity = finding.get("info", {}).get("severity", "unknown")
                if isinstance(severity, str):
                    severity = severity.lower()
                else:
                    severity = "unknown"
                tags = finding.get("info", {}).get("tags", [])
                if not isinstance(tags, list):
                    if isinstance(tags, str):
                        tags = [t.strip() for t in tags.split(",")]
                    else:
                        tags = []

                vuln_entry = {
                    "template_id": finding.get("template-id", ""),
                    "name": finding.get("info", {}).get("name", ""),
                    "severity": severity,
                    "matched_at": finding.get("matched-at", ""),
                    "description": finding.get("info", {}).get("description", ""),
                    "reference": finding.get("info", {}).get("reference", []),
                    "tags": tags,
                    "matcher_name": finding.get("matcher-name", ""),
                    "type": finding.get("type", ""),
                    "curl_command": finding.get("curl-command", ""),
                }
                parsed["vulnerabilities"].append(vuln_entry)

                if severity in parsed:
                    parsed[severity].append(vuln_entry)

                for tag in tags:
                    if tag not in parsed["by_tag"]:
                        parsed["by_tag"][tag] = []
                    parsed["by_tag"][tag].append(vuln_entry)

                if finding.get("template-id"):
                    parsed["templates_used"].append(finding["template-id"])

            except json.JSONDecodeError:
                parsed["vulnerabilities"].append({"raw": line, "severity": "unknown"})

        parsed["total_findings"] = len(parsed["vulnerabilities"])
        parsed["templates_used"] = list(set(parsed["templates_used"]))
        return parsed
