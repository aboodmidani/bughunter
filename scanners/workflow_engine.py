"""
Workflow Engine - Chains tools together into intelligent pipelines
Instead of isolated tools, workflows connect detection → bypass → exploitation
"""
import json
import os
import time
from dataclasses import dataclass, field
from typing import Optional
from rich.console import Console


console = Console()


@dataclass
class WorkflowStep:
    name: str
    tool: str
    args: str = ""
    description: str = ""
    condition: str = ""  # e.g. "waf_detected", "always", "no_results"
    depends_on: str = ""  # step name this depends on
    skip_if: str = ""  # condition to skip this step
    max_retries: int = 0


@dataclass
class WorkflowResult:
    workflow_name: str
    target: str
    steps_executed: list[str] = field(default_factory=list)
    steps_skipped: list[str] = field(default_factory=list)
    findings: dict = field(default_factory=dict)
    success: bool = True
    summary: str = ""


class WorkflowEngine:
    def __init__(self, agent):
        self.agent = agent
        self.workflows = self._define_workflows()

    def _define_workflows(self) -> dict[str, list[WorkflowStep]]:
        return {
            "waf_full": [
                WorkflowStep(
                    name="detect",
                    tool="waf",
                    description="Detect WAF type and configuration",
                    condition="always",
                ),
                WorkflowStep(
                    name="bypass",
                    tool="waf_bypass",
                    description="Test bypass techniques against detected WAF",
                    condition="waf_detected",
                    depends_on="detect",
                ),
                WorkflowStep(
                    name="adaptive",
                    tool="adaptive",
                    description="Try adaptive scanning with bypass headers",
                    condition="waf_detected",
                    depends_on="bypass",
                ),
                WorkflowStep(
                    name="nuclei_bypass",
                    tool="nuclei_bypass",
                    description="Run nuclei with learned bypass techniques",
                    condition="waf_detected",
                    depends_on="bypass",
                ),
            ],
            "recon_full": [
                WorkflowStep(
                    name="subdomains",
                    tool="subfinder",
                    description="Enumerate all subdomains",
                    condition="always",
                ),
                WorkflowStep(
                    name="ct",
                    tool="ct",
                    description="Certificate Transparency subdomain discovery",
                    condition="always",
                ),
                WorkflowStep(
                    name="dns",
                    tool="dns",
                    description="DNS record enumeration and zone transfer check",
                    condition="always",
                ),
                WorkflowStep(
                    name="httpx",
                    tool="httpx",
                    description="Probe subdomains for live web apps",
                    condition="has_subdomains",
                    depends_on="subdomains",
                ),
                WorkflowStep(
                    name="wayback",
                    tool="wayback",
                    description="Historical URL discovery",
                    condition="always",
                ),
                WorkflowStep(
                    name="github",
                    tool="github",
                    description="GitHub dorking for leaked secrets",
                    condition="always",
                ),
                WorkflowStep(
                    name="js",
                    tool="js",
                    description="JavaScript secret scanning",
                    condition="always",
                ),
                WorkflowStep(
                    name="cloud",
                    tool="cloud",
                    description="Cloud bucket enumeration",
                    condition="always",
                ),
            ],
            "vuln_scan": [
                WorkflowStep(
                    name="waf_check",
                    tool="waf",
                    description="Check for WAF before vulnerability scanning",
                    condition="always",
                ),
                WorkflowStep(
                    name="bypass_if_needed",
                    tool="waf_bypass",
                    description="Test bypass techniques if WAF detected",
                    condition="waf_detected",
                    depends_on="waf_check",
                ),
                WorkflowStep(
                    name="nuclei",
                    tool="nuclei_full",
                    description="Full vulnerability scan with all categories",
                    condition="always",
                ),
                WorkflowStep(
                    name="nmap",
                    tool="nmap",
                    description="Port and service scanning",
                    condition="always",
                ),
            ],
            "targeted_recon": [
                WorkflowStep(
                    name="waf_check",
                    tool="waf",
                    description="Detect WAF",
                    condition="always",
                ),
                WorkflowStep(
                    name="subdomains",
                    tool="subfinder",
                    description="Enumerate subdomains",
                    condition="always",
                ),
                WorkflowStep(
                    name="ct",
                    tool="ct",
                    description="Certificate Transparency",
                    condition="always",
                ),
                WorkflowStep(
                    name="httpx",
                    tool="httpx",
                    description="Probe for live hosts",
                    condition="has_subdomains",
                    depends_on="subdomains",
                ),
                WorkflowStep(
                    name="nmap",
                    tool="nmap",
                    description="Port scan live hosts",
                    condition="has_live_hosts",
                    depends_on="httpx",
                ),
                WorkflowStep(
                    name="wayback",
                    tool="wayback",
                    description="Historical endpoints",
                    condition="always",
                ),
                WorkflowStep(
                    name="nuclei",
                    tool="nuclei_full",
                    description="Vulnerability scanning",
                    condition="always",
                ),
            ],
        }

    def _check_condition(self, condition: str, context: dict) -> bool:
        if condition == "always":
            return True
        elif condition == "waf_detected":
            return context.get("waf_detected", False)
        elif condition == "no_waf":
            return not context.get("waf_detected", False)
        elif condition == "has_subdomains":
            return context.get("subdomain_count", 0) > 0
        elif condition == "has_live_hosts":
            return context.get("live_host_count", 0) > 0
        elif condition == "has_findings":
            return context.get("finding_count", 0) > 0
        return True

    def _execute_step(self, step: WorkflowStep, context: dict) -> Optional[dict]:
        if step.condition and not self._check_condition(step.condition, context):
            console.print(f"  [dim]Skipping {step.name}: condition '{step.condition}' not met[/]")
            return None

        if step.depends_on and step.depends_on not in context.get("completed_steps", []):
            console.print(f"  [dim]Skipping {step.name}: depends on '{step.depends_on}' not completed[/]")
            return None

        console.print(f"  [bold cyan]Running:[/] {step.description}")

        if step.max_retries and step.max_retries > 0:
            last_err = None
            for attempt in range(step.max_retries + 1):
                try:
                    return self._execute_step_impl(step, context)
                except Exception as e:
                    last_err = e
                    if attempt < step.max_retries:
                        wait = 2 ** attempt
                        console.print(f"  [yellow]Attempt {attempt + 1} failed: {e}. Retrying in {wait}s...[/]")
                        time.sleep(wait)
            console.print(f"  [red]{step.name} failed after {step.max_retries + 1} attempts: {last_err}[/]")
            return None
        return self._execute_step_impl(step, context)

    def _execute_step_impl(self, step: WorkflowStep, context: dict) -> Optional[dict]:
        if step.tool == "waf":
            result = self.agent.waf.detect(self.agent.target)
            self.agent.waf_result = result
            context["waf_detected"] = result.detected
            context["waf_name"] = result.waf_name if result.detected else ""
            return {"tool": "waf", "detected": result.detected, "waf_name": result.waf_name}

        elif step.tool == "waf_bypass":
            waf_name = context.get("waf_name", "Unknown")
            result = self.agent.waf_bypass.scan(self.agent.target, waf_name=waf_name)
            context["bypass_techniques"] = result.techniques_succeeded
            return {"tool": "waf_bypass", "techniques_tried": result.techniques_tried, "succeeded": result.techniques_succeeded}

        elif step.tool == "adaptive":
            result = self.agent.adaptive.try_custom_request(self.agent.target)
            context["adaptive_result"] = result
            return {"tool": "adaptive", "success": result.get("success", False), "technique": result.get("technique", "")}

        elif step.tool == "nuclei_bypass":
            result = self.agent.adaptive.try_nuclei_with_bypass(self.agent.target, nuclei_path=self.agent.config.scanner.nuclei_path)
            return {"tool": "nuclei_bypass", "success": result.get("success", False), "output": result.get("output", "")[:200]}

        elif step.tool == "subfinder":
            result = self.agent.subfinder.enumerate_all_sources(self.agent.target)
            if result.success:
                count = result.parsed_data.get("total_found", 0)
                context["subdomain_count"] = count
                context["subdomains"] = result.parsed_data.get("subdomains", [])
            return {"tool": "subfinder", "success": result.success, "count": context.get("subdomain_count", 0)}

        elif step.tool == "ct":
            ct_result, subs = self.agent.ct_scanner.scan(self.agent.target)
            context["ct_subdomains"] = subs
            context["subdomain_count"] = context.get("subdomain_count", 0) + len(subs)
            return {"tool": "ct", "count": len(subs)}

        elif step.tool == "dns":
            result = self.agent.dns_scanner.scan(self.agent.target)
            zone_transfer, _ = self.agent.dns_scanner.zone_transfer(self.agent.target)
            context["dns_findings"] = result.findings
            context["zone_transfer"] = zone_transfer
            return {"tool": "dns", "findings": result.findings, "zone_transfer": zone_transfer}

        elif step.tool == "httpx":
            subs = context.get("subdomains", [])
            ct_subs = context.get("ct_subdomains", [])
            all_hosts = [self.agent.target]
            all_hosts += [s.get("host", "") for s in subs[:50] if s.get("host")]
            all_hosts += [s for s in ct_subs[:50] if s]
            targets = list(dict.fromkeys(all_hosts))
            import tempfile
            probe_fd, probe_file = tempfile.mkstemp(prefix="bughunter_targets_", suffix=".txt")
            try:
                with os.fdopen(probe_fd, "w") as f:
                    f.write("\n".join(targets))
                result = self.agent.httpx.probe_list(probe_file)
            finally:
                try:
                    os.unlink(probe_file)
                except OSError:
                    pass
            if result.success:
                live = result.parsed_data.get("total_probes", 0)
                context["live_host_count"] = live
                context["live_hosts"] = result.parsed_data.get("alive_hosts", [])
            return {"tool": "httpx", "success": result.success, "live_hosts": context.get("live_host_count", 0)}

        elif step.tool == "wayback":
            result = self.agent.wayback_scanner.scan(self.agent.target)
            context["wayback_urls"] = result.total_found
            context["wayback_interesting"] = len(result.interesting_urls)
            return {"tool": "wayback", "total": result.total_found, "interesting": len(result.interesting_urls)}

        elif step.tool == "github":
            result = self.agent.github_scanner.scan(self.agent.target)
            context["github_leaks"] = result.total_found
            return {"tool": "github", "leaks": result.total_found}

        elif step.tool == "js":
            result = self.agent.js_scanner.scan_from_web(f"https://{self.agent.target}")
            context["js_secrets"] = result.total_secrets
            context["js_endpoints"] = len(result.endpoints)
            return {"tool": "js", "secrets": result.total_secrets, "endpoints": len(result.endpoints)}

        elif step.tool == "cloud":
            result = self.agent.cloud_scanner.scan(self.agent.target)
            context["cloud_buckets"] = result.total_found
            return {"tool": "cloud", "buckets": result.total_found}

        elif step.tool == "nmap":
            result = self.agent.nmap.scan(self.agent.target)
            if result.success:
                context["open_ports"] = len(result.parsed_data.get("open_ports", []))
            return {"tool": "nmap", "success": result.success, "ports": context.get("open_ports", 0)}

        elif step.tool == "nuclei_full":
            result = self.agent.nuclei.full_scan(self.agent.target)
            if result.success:
                context["vuln_count"] = result.parsed_data.get("total_findings", 0)
            return {"tool": "nuclei", "success": result.success, "vulns": context.get("vuln_count", 0)}

        return None

    def run(self, workflow_name: str, target: str) -> WorkflowResult:
        if workflow_name not in self.workflows:
            return WorkflowResult(
                workflow_name=workflow_name,
                target=target,
                success=False,
                summary=f"Unknown workflow: {workflow_name}. Available: {', '.join(self.workflows.keys())}",
            )

        saved_target = getattr(self.agent, 'target', None)
        self.agent.target = target
        steps = self.workflows[workflow_name]
        context = {"target": target, "completed_steps": []}
        result = WorkflowResult(workflow_name=workflow_name, target=target)

        console.print(f"\n[bold green]Running workflow: {workflow_name}[/] for [bold]{target}[/]\n")

        try:
            for step in steps:
                step_result = self._execute_step(step, context)
                if step_result:
                    result.steps_executed.append(step.name)
                    context["completed_steps"].append(step.name)
                    result.findings[step.name] = step_result
                    status = "[green]OK[/]"
                    console.print(f"  {status} - {step.description}")
                else:
                    result.steps_skipped.append(step.name)
        finally:
            if saved_target is not None:
                self.agent.target = saved_target
            elif hasattr(self.agent, 'target'):
                try:
                    del self.agent.target
                except AttributeError:
                    pass

        summary_parts = []
        for step_name, finding in result.findings.items():
            if isinstance(finding, dict):
                summary_parts.append(f"{step_name}: {finding}")

        result.summary = "\n".join(summary_parts) if summary_parts else "No significant findings"
        return result

    def list_workflows(self) -> dict[str, str]:
        descriptions = {
            "waf_full": "Complete WAF analysis: detect → bypass → adaptive scan → nuclei with bypass",
            "recon_full": "Full reconnaissance: subdomains → CT → DNS → httpx → wayback → github → js → cloud",
            "vuln_scan": "Vulnerability scanning: WAF check → nuclei → nmap",
            "targeted_recon": "Targeted recon: WAF → subdomains → CT → httpx → nmap → wayback → nuclei",
        }
        return descriptions
