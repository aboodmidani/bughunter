"""
Vulnerability Analyzer - Ranks and analyzes scan results
"""
from dataclasses import dataclass, field
from scanners.base import ScanResult


SEVERITY_SCORES = {
    "critical": 10,
    "high": 8,
    "medium": 5,
    "low": 2,
    "info": 0,
    "unknown": 1,
}


@dataclass
class Finding:
    title: str
    severity: str
    score: int
    description: str
    target: str
    evidence: str
    tool: str
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


class Analyzer:
    def __init__(self):
        self.findings: list[Finding] = []

    def analyze_nmap(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []

        findings = []
        for vuln in result.parsed_data.get("vulnerabilities", []):
            severity = "high"
            if "CVE-" in vuln:
                severity = "high"
            elif "EXPLOIT" in vuln:
                severity = "critical"
            score = SEVERITY_SCORES.get(severity, 8)
            findings.append(Finding(
                title="Nmap Script Vulnerability",
                severity=severity,
                score=score,
                description=vuln,
                target=result.target,
                evidence=vuln,
                tool="nmap",
            ))

        for port in result.parsed_data.get("open_ports", []):
            service = port.get("service", "")
            version = port.get("version", "")
            port_num = port.get("port", 0)

            risky_services = {
                "ftp": ("FTP Service Exposed", "medium"),
                "telnet": ("Telnet Service Exposed (Cleartext)", "high"),
                "mysql": ("MySQL Exposed to Network", "medium"),
                "postgresql": ("PostgreSQL Exposed to Network", "medium"),
                "mongodb": ("MongoDB Exposed to Network", "high"),
                "redis": ("Redis Exposed to Network", "high"),
                "memcached": ("Memcached Exposed to Network", "medium"),
                "smb": ("SMB Service Exposed", "medium"),
                "vnc": ("VNC Service Exposed", "high"),
                "rdp": ("RDP Service Exposed", "medium"),
            }

            for svc_key, (title, severity) in risky_services.items():
                if svc_key in service.lower():
                    findings.append(Finding(
                        title=title,
                        severity=severity,
                        score=SEVERITY_SCORES.get(severity, 5),
                        description=f"Service {service} {version} is exposed on port {port_num}",
                        target=result.target,
                        evidence=f"Port {port_num}/{port.get('protocol', 'tcp')}: {service} {version}",
                        tool="nmap",
                    ))

        return findings

    def analyze_nuclei(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []

        findings = []
        for vuln in result.parsed_data.get("vulnerabilities", []):
            severity = vuln.get("severity", "unknown")
            score = SEVERITY_SCORES.get(severity, 1)
            refs = vuln.get("reference", [])
            if isinstance(refs, str):
                refs = [refs]

            cves = [r for r in refs if "CVE" in str(r).upper()]

            findings.append(Finding(
                title=vuln.get("name", "Nuclei Finding"),
                severity=severity,
                score=score,
                description=vuln.get("description", ""),
                target=vuln.get("matched_at", result.target),
                evidence=f"Template: {vuln.get('template_id', 'N/A')}",
                tool="nuclei",
                references=refs,
                cve_ids=cves,
                tags=vuln.get("tags", []) if isinstance(vuln.get("tags"), list) else [],
            ))

        return findings

    def analyze_nuclei_bypass(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        if result.parsed_data.get("success"):
            findings.append(Finding(
                title=f"Nuclei bypass succeeded via {result.parsed_data.get('bypass', 'unknown')}",
                severity="high",
                score=8,
                description="Nuclei scan succeeded using WAF bypass technique",
                target=result.target,
                evidence=f"Bypass: {result.parsed_data.get('bypass', 'N/A')}",
                tool="nuclei_bypass",
            ))
        output = result.parsed_data.get("output", "")
        if output:
            parsed = self._parse_nuclei_output(output)
            findings.extend(parsed)
        return findings

    def _parse_nuclei_output(self, output: str) -> list[Finding]:
        import json
        findings = []
        for line in output.strip().split("\n"):
            if not line.strip():
                continue
            try:
                finding = json.loads(line)
                severity = finding.get("info", {}).get("severity", "unknown")
                if not isinstance(severity, str):
                    severity = "unknown"
                findings.append(Finding(
                    title=finding.get("info", {}).get("name", "Nuclei Finding"),
                    severity=severity,
                    score=SEVERITY_SCORES.get(severity, 1),
                    description=finding.get("info", {}).get("description", ""),
                    target=finding.get("matched-at", ""),
                    evidence=f"Template: {finding.get('template-id', 'N/A')}",
                    tool="nuclei_bypass",
                ))
            except (json.JSONDecodeError, AttributeError, TypeError):
                continue
        return findings

    def analyze_httpx(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []

        findings = []
        for host in result.parsed_data.get("alive_hosts", []):
            status = host.get("status_code", 0)
            techs = host.get("tech", [])

            if status in (401, 403):
                findings.append(Finding(
                    title=f"Restricted Access ({status})",
                    severity="info",
                    score=1,
                    description=f"HTTP {status} on {host.get('url', '')}",
                    target=host.get("url", ""),
                    evidence=f"Status: {status}",
                    tool="httpx",
                ))

            if status == 200:
                findings.append(Finding(
                    title="Live Web Application",
                    severity="info",
                    score=0,
                    description=f"Active web app at {host.get('url', '')}",
                    target=host.get("url", ""),
                    evidence=f"Title: {host.get('title', 'N/A')}, Server: {host.get('webserver', 'N/A')}",
                    tool="httpx",
                    tags=techs,
                ))

            outdated_indicators = ["Apache/2.2", "Apache/2.3", "nginx/1.0", "PHP/5", "PHP/7.0"]
            for indicator in outdated_indicators:
                if indicator.lower() in host.get("webserver", "").lower():
                    findings.append(Finding(
                        title="Outdated Web Server",
                        severity="medium",
                        score=5,
                        description=f"Potentially outdated web server: {host.get('webserver', '')}",
                        target=host.get("url", ""),
                        evidence=f"Server: {host.get('webserver', '')}",
                        tool="httpx",
                    ))

        return findings

    def analyze_subdomains(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []

        findings = []
        for sub in result.parsed_data.get("subdomains", []):
            findings.append(Finding(
                title="Subdomain Discovered",
                severity="info",
                score=0,
                description=f"Subdomain: {sub.get('host', '')}",
                target=sub.get("host", ""),
                evidence=f"IP: {sub.get('ip', 'N/A')}, Source: {sub.get('source', 'N/A')}",
                tool="subfinder",
            ))

        return findings

    def analyze_wayback(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        interesting = result.parsed_data.get("interesting_urls", [])
        patterns = result.parsed_data.get("patterns", {})
        for url in interesting[:20]:
            url_lower = url.lower()
            severity = "info"
            if any(x in url_lower for x in ["admin", "login", "panel", "console", "debug"]):
                severity = "medium"
            elif any(x in url_lower for x in [".env", ".git", ".bak", ".sql", "backup", "config"]):
                severity = "high"
            elif any(x in url_lower for x in ["api", "graphql", "swagger"]):
                severity = "medium"
            findings.append(Finding(
                title="Wayback Historical Endpoint",
                severity=severity,
                score=SEVERITY_SCORES.get(severity, 1),
                description=f"Archived URL: {url}",
                target=url,
                evidence=f"Patterns: {', '.join(f'{k}:{v}' for k,v in patterns.items() if k in url_lower)}",
                tool="wayback",
            ))
        return findings

    def analyze_ct(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        subs = result.parsed_data.get("ct_subdomains", [])
        for sub in subs[:20]:
            findings.append(Finding(
                title="CT Subdomain Discovered",
                severity="info",
                score=0,
                description=f"Certificate Transparency: {sub}",
                target=sub,
                evidence="Source: crt.sh",
                tool="ct",
            ))
        return findings

    def analyze_dns(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        dns_data = result.parsed_data.get("dns", {})
        if result.parsed_data.get("zone_transfer"):
            findings.append(Finding(
                title="DNS Zone Transfer Possible",
                severity="critical",
                score=10,
                description="DNS zone transfer is enabled - critical misconfiguration",
                target="",
                evidence="AXFR transfer successful",
                tool="dns",
            ))
        for finding in dns_data.get("findings", []):
            findings.append(Finding(
                title=f"DNS: {finding}",
                severity="info",
                score=0,
                description=finding,
                target="",
                evidence=finding,
                tool="dns",
            ))
        return findings

    def analyze_github(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        for item in result.parsed_data.get("findings", []):
            severity = item.get("severity", "medium")
            findings.append(Finding(
                title=f"GitHub: {item.get('title', 'Leak')}",
                severity=severity,
                score=SEVERITY_SCORES.get(severity, 5),
                description=item.get("description", ""),
                target=item.get("url", ""),
                evidence="Query: GitHub dork",
                tool="github_dorks",
            ))
        return findings

    def analyze_js(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        for secret in result.parsed_data.get("secrets", []):
            severity = secret.get("severity", "medium")
            findings.append(Finding(
                title=f"JS Secret: {secret.get('type', 'Unknown')}",
                severity=severity,
                score=SEVERITY_SCORES.get(severity, 5),
                description=f"Secret found in JavaScript: {secret.get('type', '')}",
                target=secret.get("url", ""),
                evidence=f"Line: {secret.get('line', '')[:100]}",
                tool="js_secrets",
            ))
        for ep in result.parsed_data.get("endpoints", [])[:10]:
            findings.append(Finding(
                title="JS Hidden Endpoint",
                severity="info",
                score=0,
                description=f"Endpoint found in JS: {ep}",
                target=ep,
                evidence="Extracted from JavaScript",
                tool="js_secrets",
            ))
        return findings

    def analyze_cloud(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        for item in result.parsed_data.get("findings", []):
            severity = item.get("severity", "medium")
            findings.append(Finding(
                title=f"Cloud: {item.get('provider', '')} {item.get('status', '')}",
                severity=severity,
                score=SEVERITY_SCORES.get(severity, 5),
                description=f"{item.get('provider', '')} bucket '{item.get('bucket', '')}' - {item.get('status', '')}",
                target=item.get("url", ""),
                evidence=f"Provider: {item.get('provider', '')}",
                tool="cloud_buckets",
            ))
        return findings

    def analyze_waf(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        waf_data = result.parsed_data.get("waf", {})
        if waf_data.get("detected"):
            evidence = waf_data.get("evidence", [])
            if isinstance(evidence, list):
                evidence = ", ".join(str(e) for e in evidence)
            findings.append(Finding(
                title=f"WAF Detected: {waf_data.get('waf_name', 'Unknown')}",
                severity="info",
                score=1,
                description=f"WAF detected with {waf_data.get('confidence', 'unknown')} confidence",
                target=result.target,
                evidence=f"Evidence: {evidence}",
                tool="waf_detect",
            ))
        return findings

    def analyze_bypass(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        succeeded = result.parsed_data.get("techniques_succeeded", 0)
        if succeeded > 0:
            findings.append(Finding(
                title=f"WAF Bypass: {succeeded} techniques succeeded",
                severity="high",
                score=8,
                description=f"{succeeded} out of {result.parsed_data.get('techniques_tried', 0)} bypass techniques succeeded",
                target=result.target,
                evidence=f"Recommended: {result.parsed_data.get('recommended', 'None')}",
                tool="waf_bypass",
            ))
        return findings

    def analyze_adaptive(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        custom = result.parsed_data.get("custom", {})
        if custom.get("success"):
            findings.append(Finding(
                title=f"Adaptive: {custom.get('technique', 'Unknown')} succeeded",
                severity="high",
                score=8,
                description=f"Custom request technique bypassed defenses: {custom.get('technique', '')}",
                target=result.target,
                evidence=f"Response length: {custom.get('response_length', 0)}",
                tool="adaptive",
            ))
        takeover = result.parsed_data.get("takeover", {})
        if takeover.get("vulnerable"):
            findings.append(Finding(
                title="Subdomain Takeover Possible",
                severity="critical",
                score=10,
                description=f"Subdomain may be vulnerable to takeover: {takeover.get('subdomain', '')}",
                target=takeover.get("subdomain", result.target),
                evidence=f"CNAME: {takeover.get('cname', '')}",
                tool="adaptive",
            ))
        return findings

    def analyze_workflow(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []
        wf_name = result.parsed_data.get("workflow", "unknown")
        steps = result.parsed_data.get("steps", [])
        findings.append(Finding(
            title=f"Workflow Completed: {wf_name}",
            severity="info",
            score=0,
            description=f"Workflow '{wf_name}' executed {len(steps)} steps",
            target=result.target,
            evidence=f"Steps: {', '.join(steps)}",
            tool="workflow",
        ))
        return findings

    def analyze_advanced_recon(self, result: ScanResult) -> list[Finding]:
        if not result.parsed_data:
            return []
        findings = []

        ct_data = {"parsed_data": {"ct_subdomains": result.parsed_data.get("ct_subdomains", [])}}
        findings.extend(self.analyze_ct(ScanResult(tool="ct", target=result.target, command="", output="", raw_output="", duration=0, success=True, parsed_data=ct_data.get("parsed_data", {}))))

        dns_data = result.parsed_data.get("dns", {})
        findings.extend(self.analyze_dns(ScanResult(tool="dns", target=result.target, command="", output="", raw_output="", duration=0, success=True, parsed_data={"dns": dns_data, "zone_transfer": dns_data.get("zone_transfer", False)})))

        wayback_data = result.parsed_data.get("wayback", {})
        findings.extend(self.analyze_wayback(ScanResult(tool="wayback", target=result.target, command="", output="", raw_output="", duration=0, success=True, parsed_data=wayback_data)))

        github_data = result.parsed_data.get("github", {})
        findings.extend(self.analyze_github(ScanResult(tool="github", target=result.target, command="", output="", raw_output="", duration=0, success=True, parsed_data=github_data)))

        js_data = result.parsed_data.get("js_secrets", {})
        findings.extend(self.analyze_js(ScanResult(tool="js", target=result.target, command="", output="", raw_output="", duration=0, success=True, parsed_data=js_data)))

        cloud_data = result.parsed_data.get("cloud", {})
        findings.extend(self.analyze_cloud(ScanResult(tool="cloud", target=result.target, command="", output="", raw_output="", duration=0, success=True, parsed_data=cloud_data)))

        return findings

    def analyze_all(self, results: list[ScanResult]) -> list[Finding]:
        all_findings = list(self.findings)
        seen = set()
        for f in self.findings:
            seen.add(f"{f.tool}:{f.target}:{f.title}")

        for result in results:
            if not result.success:
                continue

            result_id = f"{result.tool}:{result.target}:{result.command}"
            if result_id in seen:
                continue
            seen.add(result_id)

            tool = result.tool.lower()
            new_findings = []
            if "nuclei_bypass" in tool:
                new_findings = self.analyze_nuclei_bypass(result)
            elif "nuclei" in tool:
                new_findings = self.analyze_nuclei(result)
            elif "waf_bypass" in tool:
                new_findings = self.analyze_bypass(result)
            elif "waf" in tool:
                new_findings = self.analyze_waf(result)
            elif "nmap" in tool:
                new_findings = self.analyze_nmap(result)
            elif "httpx" in tool:
                new_findings = self.analyze_httpx(result)
            elif "subfinder" in tool:
                new_findings = self.analyze_subdomains(result)
            elif "wayback" in tool:
                new_findings = self.analyze_wayback(result)
            elif "ct" in tool:
                new_findings = self.analyze_ct(result)
            elif "dns" in tool:
                new_findings = self.analyze_dns(result)
            elif "github" in tool:
                new_findings = self.analyze_github(result)
            elif "js" in tool:
                new_findings = self.analyze_js(result)
            elif "cloud" in tool:
                new_findings = self.analyze_cloud(result)
            elif "bypass" in tool:
                new_findings = self.analyze_bypass(result)
            elif "adaptive" in tool:
                new_findings = self.analyze_adaptive(result)
            elif "workflow" in tool:
                new_findings = self.analyze_workflow(result)
            elif "advanced_recon" in tool:
                new_findings = self.analyze_advanced_recon(result)

            for f in new_findings:
                fkey = f"{f.tool}:{f.target}:{f.title}"
                if fkey not in seen:
                    all_findings.append(f)
                    seen.add(fkey)

        all_findings.sort(key=lambda f: f.score, reverse=True)
        self.findings = all_findings
        return all_findings

    def get_summary(self) -> dict:
        severity_counts = {}
        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        return {
            "total_findings": len(self.findings),
            "by_severity": severity_counts,
            "top_findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "target": f.target,
                    "score": f.score,
                }
                for f in self.findings[:10]
            ],
            "unique_tools": list(set(f.tool for f in self.findings)),
            "unique_targets": list(set(f.target for f in self.findings)),
        }

    def get_context_for_llm(self) -> str:
        if not self.findings:
            return "No findings yet."

        lines = [f"=== SCAN RESULTS SUMMARY ({len(self.findings)} findings) ===\n"]

        for severity in ["critical", "high", "medium", "low", "info"]:
            severity_findings = [f for f in self.findings if f.severity == severity]
            if not severity_findings:
                continue
            lines.append(f"\n--- {severity.upper()} ({len(severity_findings)}) ---")
            for f in severity_findings[:5]:
                lines.append(f"  [{f.severity.upper()}] {f.title}")
                lines.append(f"    Target: {f.target}")
                lines.append(f"    Evidence: {f.evidence[:150]}")
                lines.append("")

        return "\n".join(lines)
