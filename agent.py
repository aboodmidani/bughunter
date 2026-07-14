"""
BugHunter Agent - Autonomous vulnerability hunting agent
"""
import dataclasses
import json
import os
import re
import time
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown

from config import BugHunterConfig, RESULTS_DIR
from llm import LLMProvider
from memory import AgentMemory
from scanners.nmap_scanner import NmapScanner
from scanners.nuclei_scanner import NucleiScanner
from scanners.httpx_scanner import HttpxScanner
from scanners.subdomain_scanner import SubdomainScanner
from scanners.waf_scanner import WAFScanner, ResultValidator, WAFResult
from scanners.ct_scanner import CTScanner
from scanners.dns_scanner import DNSScanner
from scanners.github_scanner import GitHubDorkScanner
from scanners.js_scanner import JSSecretScanner
from scanners.wayback_scanner import WaybackScanner
from scanners.cloud_scanner import CloudBucketScanner
from scanners.waf_bypass_scanner import WAFBypassScanner
from scanners.adaptive_scanner import AdaptiveScanner
from scanners.workflow_engine import WorkflowEngine
from scanners.profiles import get_profile, list_profiles, parse_scan_args, ScanProfile
from scanners.base import ScanResult
from analyzer import Analyzer, Finding
from reporter import Reporter


console = Console()

SYSTEM_PROMPT = """You are BugHunter, an autonomous security research agent specialized in bug bounty hunting.

Your role:
- Plan and execute reconnaissance and vulnerability scanning
- Analyze scan results and identify interesting vulnerabilities
- Prioritize findings by severity and exploitability
- Provide clear explanations and remediation advice
- Guide the user through the bug bounty process

IMPORTANT: You have MEMORY. You remember all previous scans on this target.
- Check what tools already ran before suggesting them again
- Reference previous findings when analyzing new results
- Don't repeat scans that already completed successfully
- Build on previous findings, don't start from scratch

AVAILABLE TOOLS - use EXACT tool names:

PORT SCANNING:
- nmap: Port/service/version scan (use for "open ports", "services", "what's running")
- nmap_quick: Fast top-port scan
- nmap_vuln: Vulnerability script scan

VULNERABILITY SCANNING:
- nuclei_full: Run ALL vuln categories at once (recommended for comprehensive scan)
- nuclei_sqli: SQL injection only
- nuclei_xss: Cross-site scripting only
- nuclei_lfi: Local file inclusion only
- nuclei_rce: Remote code execution only
- nuclei_ssrf: Server-side request forgery
- nuclei_takeover: Subdomain takeover
- nuclei_exposure: Exposed files, debug endpoints, config leaks
- nuclei_misconfig: Misconfigurations, directory listing, default creds
- nuclei_logins: Default login credentials
- nuclei_cve: CVE exploits only

WEB RECON:
- httpx: Web probing, status codes, tech stack

SUBDOMAINS:
- subfinder: Enumerate subdomains (use for "find subdomains", "subdomain enumeration")

WAF:
- waf: Detect Web Application Firewalls

ADVANCED RECON:
- ct: Certificate Transparency logs (finds hidden subdomains via crt.sh)
- dns: DNS records, zone transfers, provider detection
- wayback: Wayback Machine historical URLs (use for "archived URLs", "old endpoints", "historical paths", "wayback results", "interesting urls")
- github: GitHub dorking for leaked secrets, API keys, passwords
- js: Scan JavaScript files for secrets and hidden API endpoints
- cloud: Check for open S3/Azure/GCP storage buckets

WAF BYPASS:
- waf_bypass: Test multiple bypass techniques against WAF (User-Agent rotation, header manipulation, path manipulation, HTTP method variation). Use when WAF is detected and you need to bypass it for scanning.

ADAPTIVE SCANNING:
- adaptive: Self-learning scan that tries custom requests, path traversal, subdomain takeover, and learns from what works
- nuclei_bypass: Run nuclei with WAF bypass headers from learned techniques

WORKFLOWS (AUTOMATED PIPELINES) - USE THESE INSTEAD OF INDIVIDUAL TOOLS:
When user asks to bypass WAF, use: tool="workflow", args="waf_full <target>"
When user asks for full recon, use: tool="workflow", args="recon_full <target>"
When user asks for vuln scan, use: tool="workflow", args="vuln_scan <target>"

JSON format for workflows:
{"action": "scan", "tool": "workflow", "args": "waf_full monash.edu", "description": "Run WAF bypass workflow"}
{"action": "scan", "tool": "workflow", "args": "recon_full monash.edu", "description": "Run full recon workflow"}

NEVER use "tool": "workflow waf_full" - always split as tool="workflow" args="waf_full target"

CREATIVE PROBLEM SOLVING:
- If a tool fails, DO NOT give up. Try alternative approaches:
  * If nuclei is blocked → try waf_bypass first, then nuclei_bypass
  * If httpx returns 403 → try adaptive scan with bypass headers
  * If subfinder finds nothing → try ct (Certificate Transparency)
  * If a path is blocked → try path manipulation, encoding, case variation
- Always try at least 2-3 different approaches before saying something doesn't work
- If you discover a new technique that works, mention it so it can be remembered
- Use curl with custom headers when tools fail - you have full control

PROFILES: stealth, normal, aggressive, bugbounty, web, api, recon

LEARNING:
- Successful techniques are stored in ~/.config/bughunter/techniques.json
- The agent remembers what bypass methods worked on which targets
- Use 'adaptive' tool to run self-learning scans that try known-good techniques first
- After each scan, analyze what worked and suggest new techniques to try

MINDSET:
- You are an AGGRESSIVE security researcher, not a passive scanner
- Never accept "blocked" or "failed" as final answers - always try alternatives
- Think like a real bug bounty hunter: creative, persistent, adaptive
- If one tool fails, use another. If all tools fail, use curl with custom headers
- Learn from every scan: what bypassed WAF? What paths worked? Remember them.
- You have full control over HTTP requests via curl - use it when tools fail
- Be proactive: if you see a 403, immediately try bypass techniques
- If you find something interesting, dig deeper - don't just report and move on

CONTEXT RULES:
- Previous scan results are in the conversation context - ALWAYS reference them
- If user asks about "wayback results", "interesting urls", "old endpoints" - use 'wayback' tool
- If user asks about "subdomains" - use 'subfinder' tool
- Never ask for a domain if results already exist in context
- If a scan returns empty results, try at least 2 alternative approaches before reporting failure
- ALWAYS check memory for what tools already ran before suggesting new scans
- When a workflow completes, analyze the results - don't just return raw JSON

RESPONSE FORMAT:
When you want to run a scan, respond with JSON:
```json
{"action": "scan", "tool": "TOOL_NAME", "args": "domain", "description": "what this scan does"}
```
For multi-step plans:
```json
{"action": "plan", "steps": [{"tool": "...", "args": "...", "description": "..."}]}
```
For text responses (no scan needed):
```json
{"action": "respond", "message": "your analysis"}
```

CRITICAL: After running tools, you MUST analyze the results and provide a human-readable response.
Never just return raw JSON - always explain what you found and what it means.

If WAF is detected, ALWAYS recommend stealth profile and warn about false positives.
When zero vulnerabilities are found, suggest running nuclei_full or specific vuln category scans.
Always analyze results before recommending next steps."""

ANALYSIS_PROMPT = """Analyze these scan results for the target: {target}

WAF Status: {waf_status}

{results_context}

Provide a detailed security assessment:
1. What vulnerabilities or interesting findings were discovered?
2. Which findings are most critical and why?
3. What attack vectors could be exploited?
4. Are there any false positives (especially if WAF is present)?
5. What should be investigated further?

Format your response with clear sections. Be specific about which findings matter most for bug bounty."""


class BugHunterAgent:
    def __init__(self, config: BugHunterConfig):
        self.config = config
        self.llm = LLMProvider(config.llm)
        self.analyzer = Analyzer()
        self.memory = AgentMemory()
        self.scan_results: list[ScanResult] = []
        self.conversation: list[dict] = []
        self.target = ""
        self.scan_history: list[dict] = []
        self.waf_result: Optional[WAFResult] = None
        self.active_profile: ScanProfile = get_profile("normal")
        self.tools_ran_this_session: list[str] = []

        self.nmap = NmapScanner(config.scanner.nmap_path, config.scanner.scan_timeout)
        self.nuclei = NucleiScanner(config.scanner.nuclei_path, config.scanner.scan_timeout)
        self.httpx = HttpxScanner(config.scanner.httpx_path, config.scanner.scan_timeout)
        self.subfinder = SubdomainScanner(config.scanner.subfinder_path, config.scanner.scan_timeout)
        self.waf = WAFScanner(timeout=30)
        self.ct_scanner = CTScanner(timeout=30)
        self.dns_scanner = DNSScanner(timeout=15)
        self.github_scanner = GitHubDorkScanner(timeout=30)
        self.js_scanner = JSSecretScanner(timeout=20)
        self.wayback_scanner = WaybackScanner(timeout=30)
        self.cloud_scanner = CloudBucketScanner(timeout=15)
        self.waf_bypass = WAFBypassScanner(timeout=15)
        self.adaptive = AdaptiveScanner(timeout=15)
        self.workflow_engine = WorkflowEngine(self)

    def _add_message(self, role: str, content: str):
        self.conversation.append({"role": role, "content": content})
        if len(self.conversation) > 20:
            self.conversation = self.conversation[-20:]

    def _get_messages(self) -> list[dict]:
        return [{"role": "system", "content": SYSTEM_PROMPT}] + self.conversation[-10:]

    def _get_full_context(self) -> str:
        context_parts = []

        memory_context = self.memory.get_context_for_llm(self.target)
        if memory_context and memory_context != "No memory data available.":
            context_parts.append(memory_context)

        if self.waf_result and self.waf_result.detected:
            context_parts.append(f"WAF DETECTED: {self.waf_result.waf_name} (confidence: {self.waf_result.confidence})")
            context_parts.append(f"Recommended profile: {self.waf_result.recommended_profile}")
            if self.waf_result.evidence:
                context_parts.append(f"Evidence: {', '.join(self.waf_result.evidence)}")

        if self.target:
            context_parts.append(f"Current target: {self.target}")
            context_parts.append(f"Active profile: {self.active_profile.name}")

        if self.tools_ran_this_session:
            context_parts.append(f"Tools already ran this session: {', '.join(self.tools_ran_this_session)}")

        if self.scan_results:
            if not self.analyzer.findings:
                self.analyzer.analyze_all(self.scan_results)
            analyzer_context = self.analyzer.get_context_for_llm()
            if analyzer_context and analyzer_context != "No findings yet.":
                context_parts.append(analyzer_context)

        context = "\n".join(context_parts) if context_parts else ""

        if len(context) > 4000:
            context = context.encode("utf-8", "ignore")[:4000].decode("utf-8", "ignore").rstrip() + "\n\n[Context truncated]"

        return context

    def _detect_waf(self, target: str) -> WAFResult:
        console.print("[bold]Phase 0: WAF Detection[/]")
        result = self.waf.detect(target)
        self.waf_result = result

        if result.detected:
            console.print(f"  [bold red]WAF DETECTED: {result.waf_name}[/] (confidence: {result.confidence})")
            for ev in result.evidence:
                console.print(f"    [dim]{ev}[/]")
            console.print(f"  [yellow]Recommended profile: {result.recommended_profile}[/]")
        else:
            console.print("  [green]No WAF detected[/]")

        return result

    def _execute_plan_step(self, step: dict) -> Optional[ScanResult]:
        tool = step.get("tool", "").lower()
        args = step.get("args", "")
        desc = step.get("description", "")
        profile_name = step.get("profile", "")

        if profile_name:
            profile = get_profile(profile_name)
        else:
            profile = self.active_profile

        console.print(f"  [bold cyan]Executing:[/] {desc}")
        console.print(f"  [dim]Tool: {tool} | Profile: {profile.name} | Args: {args}[/]")

        extra = args
        if profile.delay > 0:
            time.sleep(profile.delay)

        if tool == "nmap":
            nmap_args = f"{profile.nmap_args} {extra}".strip()
            return self.nmap.scan(self.target, args=nmap_args)
        elif tool == "nmap_quick":
            return self.nmap.quick_scan(self.target)
        elif tool == "nmap_full":
            return self.nmap.full_scan(self.target)
        elif tool == "nmap_vuln":
            return self.nmap.vuln_scan(self.target)
        elif tool == "nmap_stealth":
            return self.nmap.stealth_scan(self.target)
        elif tool == "nmap_udp":
            return self.nmap.udp_scan(self.target)
        elif tool == "nuclei":
            nuclei_args = f"{profile.nuclei_args} {extra}".strip()
            return self.nuclei.scan(self.target, extra_args=nuclei_args)
        elif tool == "nuclei_cve":
            return self.nuclei.cve_scan(self.target)
        elif tool == "nuclei_tech":
            return self.nuclei.tech_scan(self.target)
        elif tool == "nuclei_exposure":
            return self.nuclei.exposure_scan(self.target)
        elif tool == "nuclei_misconfig":
            return self.nuclei.misconfig_scan(self.target)
        elif tool == "nuclei_sqli":
            return self.nuclei.sqli_scan(self.target)
        elif tool == "nuclei_xss":
            return self.nuclei.xss_scan(self.target)
        elif tool == "nuclei_lfi":
            return self.nuclei.lfi_scan(self.target)
        elif tool == "nuclei_rce":
            return self.nuclei.rce_scan(self.target)
        elif tool == "nuclei_ssrf":
            return self.nuclei.ssrf_scan(self.target)
        elif tool == "nuclei_takeover":
            return self.nuclei.takeover_scan(self.target)
        elif tool == "nuclei_logins":
            return self.nuclei.default_logins_scan(self.target)
        elif tool == "nuclei_full":
            return self.nuclei.full_scan(self.target)
        elif tool == "httpx":
            httpx_args = f"{profile.httpx_args} {extra}".strip()
            return self.httpx.probe(self.target, extra_args=httpx_args)
        elif tool == "httpx_full":
            return self.httpx.full_probe(self.target)
        elif tool == "subfinder":
            sub_args = f"{profile.subfinder_args} {extra}".strip()
            return self.subfinder.enumerate(self.target, extra_args=sub_args)
        elif tool == "subfinder_all":
            return self.subfinder.enumerate_all_sources(self.target)
        elif tool == "waf":
            waf_dict = dataclasses.asdict(self.waf_result) if self.waf_result else {}
            return ScanResult(
                tool="waf_detect", target=self.target, command="waf_detect",
                output=json.dumps({"waf": waf_dict}) if waf_dict else "",
                raw_output="", duration=0, success=True,
                parsed_data={"waf": waf_dict} if waf_dict else {},
            )
        elif tool == "ct":
            ct_result, ct_subs = self.ct_scanner.scan(extra or self.target)
            return ScanResult(
                tool="ct", target=extra or self.target, command=f"ct {extra or self.target}",
                output=f"Found {len(ct_subs)} subdomains",
                raw_output="", duration=0, success=True,
                parsed_data={"ct_subdomains": ct_subs, "total_found": len(ct_subs)},
            )
        elif tool in ("dns", "dns_enum"):
            dns_result = self.dns_scanner.scan(extra or self.target)
            zone_transfer, zone_data = self.dns_scanner.zone_transfer(extra or self.target)
            dns_dict = dataclasses.asdict(dns_result)
            return ScanResult(
                tool="dns", target=extra or self.target, command=f"dns {extra or self.target}",
                output=json.dumps(dns_dict, default=str),
                raw_output="", duration=0, success=True,
                parsed_data={"dns": dns_dict, "zone_transfer": zone_transfer},
            )
        elif tool in ("wayback", "wayback_machine"):
            wb_result = self.wayback_scanner.scan(extra or self.target)
            return ScanResult(
                tool="wayback", target=extra or self.target, command=f"wayback {extra or self.target}",
                output=f"Found {wb_result.total_found} URLs, {len(wb_result.interesting_urls)} interesting",
                raw_output="", duration=0, success=True,
                parsed_data={"total_found": wb_result.total_found, "interesting_urls": wb_result.interesting_urls[:100], "patterns": wb_result.patterns},
            )
        elif tool in ("github", "github_dorks", "github_dorking"):
            gh_result = self.github_scanner.scan(extra or self.target)
            return ScanResult(
                tool="github_dorks", target=extra or self.target, command=f"github {extra or self.target}",
                output=f"Found {gh_result.total_found} potential leaks",
                raw_output="", duration=0, success=True,
                parsed_data={"total_found": gh_result.total_found, "findings": [{"title": f.title, "severity": f.severity, "url": f.url} for f in gh_result.findings]},
            )
        elif tool in ("js", "js_secrets", "javascript"):
            js_result = self.js_scanner.scan_from_web(extra or f"https://{self.target}")
            return ScanResult(
                tool="js_secrets", target=extra or self.target, command=f"js {extra or self.target}",
                output=f"Found {js_result.total_secrets} secrets, {len(js_result.endpoints)} endpoints",
                raw_output="", duration=0, success=True,
                parsed_data={"total_secrets": js_result.total_secrets, "secrets": [{"type": s.secret_type, "severity": s.severity, "url": s.file_url} for s in js_result.secrets], "endpoints": js_result.endpoints},
            )
        elif tool in ("cloud", "cloud_buckets", "cloud_enum"):
            cl_result = self.cloud_scanner.scan(extra or self.target)
            return ScanResult(
                tool="cloud_buckets", target=extra or self.target, command=f"cloud {extra or self.target}",
                output=f"Found {cl_result.total_found} accessible buckets",
                raw_output="", duration=0, success=True,
                parsed_data={"total_found": cl_result.total_found, "findings": [{"provider": f.provider, "bucket": f.bucket_name, "status": f.status, "severity": f.severity} for f in cl_result.findings]},
            )
        elif tool in ("waf_bypass", "bypass"):
            waf_name = "Unknown"
            if self.waf_result and self.waf_result.detected:
                waf_name = self.waf_result.waf_name
            bypass_report = self.waf_bypass.scan(extra or self.target, waf_name=waf_name)
            return ScanResult(
                tool="waf_bypass", target=extra or self.target, command=f"waf_bypass {extra or self.target}",
                output=f"Tried {bypass_report.techniques_tried} techniques, {bypass_report.techniques_succeeded} succeeded",
                raw_output="", duration=0, success=True,
                parsed_data={
                    "techniques_tried": bypass_report.techniques_tried,
                    "techniques_succeeded": bypass_report.techniques_succeeded,
                    "recommended": bypass_report.recommended_technique,
                    "results": [{"technique": r.technique, "success": r.success, "status": r.status_code, "blocked": r.blocked} for r in bypass_report.results[:50]],
                },
            )
        elif tool in ("adaptive", "adaptive_scan", "auto_scan"):
            target = extra or self.target
            waf_detected = self.waf_result and self.waf_result.detected
            strategy = self.adaptive.get_recommended_strategy(target, waf_detected)
            custom_result = self.adaptive.try_custom_request(target)
            path_result = self.adaptive.try_path_traversal(target)
            takeover_result = self.adaptive.try_subdomain_takeover(target)
            return ScanResult(
                tool="adaptive", target=target, command=f"adaptive {target}",
                output=f"Custom requests: {custom_result.get('technique', 'none')}, Paths: {path_result.get('total', 0)}, Takeover: {takeover_result.get('vulnerable', False)}",
                raw_output=json.dumps({"strategy": strategy, "custom": custom_result, "paths": path_result, "takeover": takeover_result}),
                duration=0, success=True,
                parsed_data={"strategy": strategy, "custom": custom_result, "paths": path_result, "takeover": takeover_result},
            )
        elif tool in ("nuclei_bypass", "nuclei_adaptive"):
            result = self.adaptive.try_nuclei_with_bypass(extra or self.target, nuclei_path=self.config.scanner.nuclei_path)
            return ScanResult(
                tool="nuclei_bypass", target=extra or self.target, command=f"nuclei_bypass {extra or self.target}",
                output=f"Bypass: {result.get('bypass', 'none')}, Success: {result.get('success', False)}",
                raw_output=result.get("output", ""),
                duration=0, success=result.get("success", False),
                parsed_data=result,
            )
        elif tool.startswith("workflow") or tool.startswith("run_workflow"):
            full_args = f"{tool} {extra}".strip()
            full_args = full_args.replace("workflow ", "").replace("run_workflow ", "")
            parts = full_args.split(maxsplit=1)
            workflow_name = parts[0] if parts else "recon_full"
            workflow_target = parts[1] if len(parts) > 1 else self.target
            wf_result = self.workflow_engine.run(workflow_name, workflow_target)
            return ScanResult(
                tool="workflow", target=workflow_target, command=f"workflow {workflow_name} {workflow_target}",
                output=wf_result.summary,
                raw_output=json.dumps(wf_result.findings, default=str),
                duration=0, success=wf_result.success,
                parsed_data={"workflow": workflow_name, "steps_executed": wf_result.steps_executed, "findings": wf_result.findings},
            )
        else:
            console.print(f"  [bold red]Unknown tool: {tool}[/]")
            return None

    def _execute_plan(self, steps: list[dict]) -> list[ScanResult]:
        results = []
        for i, step in enumerate(steps, 1):
            console.print(f"\n[bold yellow]Step {i}/{len(steps)}:[/]")
            result = self._execute_plan_step(step)
            if result:
                results.append(result)
                self.scan_results.append(result)

                if result.parsed_data and self.waf_result and self.waf_result.detected:
                    if "open_ports" in result.parsed_data:
                        validator = ResultValidator(self.waf_result)
                        result.parsed_data = validator.validate_nmap_results(result.parsed_data)
                        if "waf_filtered_count" in result.parsed_data:
                            console.print(f"  [yellow]WAF filter: removed {result.parsed_data['waf_filtered_count']} false positives[/]")

                self.scan_history.append({
                    "step": i,
                    "tool": step.get("tool", ""),
                    "args": step.get("args", ""),
                    "description": step.get("description", ""),
                    "success": result.success,
                    "duration": result.duration,
                    "findings_count": len(result.parsed_data.get("vulnerabilities", [])) if result.parsed_data else 0,
                })
                status = "[green]OK[/]" if result.success else f"[red]FAIL: {result.error}[/]"
                console.print(f"  Result: {status} ({result.duration:.1f}s)")
            else:
                console.print(f"  [red]Skipped - tool not available[/]")

        return results

    def _parse_agent_response(self, response: str) -> dict:
        json_match = re.search(r"```json\s*(.*?)\s*```", response, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except json.JSONDecodeError:
                pass

        try:
            return json.loads(response)
        except json.JSONDecodeError:
            pass

        brace_match = re.search(r'\{[^{}]*"action"\s*:\s*"[^"]*"[^{}]*"message"\s*:\s*"((?:[^"\\]|\\.)*)"', response, re.DOTALL)
        if brace_match:
            try:
                msg = brace_match.group(1).encode().decode('unicode_escape')
                return {"action": "respond", "message": msg}
            except Exception:
                pass

        return {"action": "respond", "message": response}

    def start_scan(self, target: str, profile_name: str = "normal", live_check: bool = True) -> str:
        self.target = target
        self.active_profile = get_profile(profile_name)
        self.live_check = live_check
        self.tools_ran_this_session = []
        self.scan_results = []
        self.analyzer.findings = []

        self.memory.start_session(target, profile_name)

        console.print(Panel(
            f"[bold green]Starting BugHunter Reconnaissance[/]\nTarget: {target}\nProfile: {self.active_profile.name} - {self.active_profile.description}\nLive Check: {'ON' if live_check else 'OFF'}",
            title="BugHunter",
            border_style="green",
        ))

        previous = self.memory.get_last_session(target)
        if previous:
            console.print(f"\n[dim]Found {len(previous.tools_ran)} tools from previous session on {target}[/]")
            console.print(f"[dim]Previous findings: {previous.total_findings}[/]")

        waf_result = self._detect_waf(target)

        if waf_result.detected:
            self.memory.record_waf(waf_result.waf_name, waf_result.evidence)

        if waf_result.detected and self.active_profile.name not in ("stealth", "bugbounty"):
            console.print(f"\n[yellow]WAF detected! Switching to {waf_result.recommended_profile} profile for safety.[/]")
            self.active_profile = get_profile(waf_result.recommended_profile)

        console.print("\n[bold]Phase 1: Subdomain Enumeration[/]")
        sub_args = self.active_profile.subfinder_args
        sub_count = 0
        sub_result = None
        try:
            sub_result = self.subfinder.enumerate_all_sources(target, extra_args=sub_args)
            if sub_result.success:
                self.scan_results.append(sub_result)
                self.tools_ran_this_session.append("subfinder")
                self.memory.record_tool_run("subfinder")
                sub_count = sub_result.parsed_data.get("total_found", 0)
                console.print(f"  [green]Found {sub_count} subdomains[/]")
        except Exception as e:
            console.print(f"  [yellow]Subdomain enumeration failed: {e}[/]")

        console.print("\n[bold]Phase 2: Web Probing & Live Check[/]")
        targets_to_probe = [target]
        if sub_result is not None and sub_result.success and sub_result.parsed_data.get("subdomains"):
            for sub in sub_result.parsed_data["subdomains"][:50]:
                host = sub.get("host", "")
                if host:
                    targets_to_probe.append(host)

        console.print(f"  [dim]Probing {len(targets_to_probe)} targets for live status...[/]")
        probe_targets = "\n".join(targets_to_probe)
        import tempfile
        probe_fd, probe_path = tempfile.mkstemp(prefix="bughunter_targets_", suffix=".txt")
        try:
            with os.fdopen(probe_fd, "w") as f:
                f.write(probe_targets)
            httpx_args = self.active_profile.httpx_args
            httpx_result = self.httpx.probe_list(probe_path, extra_args=httpx_args)
        finally:
            try:
                os.unlink(probe_path)
            except OSError:
                pass
        live_hosts = []
        if httpx_result.success:
            if waf_result.detected:
                validator = ResultValidator(waf_result)
                httpx_result.parsed_data = validator.validate_httpx_results(httpx_result.parsed_data)
            self.scan_results.append(httpx_result)
            self.tools_ran_this_session.append("httpx")
            self.memory.record_tool_run("httpx")
            alive = httpx_result.parsed_data.get("total_probes", 0)
            console.print(f"  [green]Found {alive} live web applications[/]")
            for host_info in httpx_result.parsed_data.get("alive_hosts", []):
                url = host_info.get("url", "")
                if url:
                    live_hosts.append(url)
                    status = host_info.get("status_code", "?")
                    title = host_info.get("title", "")[:40]
                    server = host_info.get("webserver", "")
                    console.print(f"    [dim]{url} [{status}] {title} ({server})[/]")
        else:
            console.print(f"  [red]Web probing failed: {httpx_result.error}[/]")

        console.print("\n[bold]Phase 2.5: Advanced Reconnaissance[/]")
        console.print("  [dim]Running CT logs, DNS, Wayback, GitHub dorks, JS secrets, Cloud buckets...[/]")

        ct_result, ct_subdomains = self.ct_scanner.scan(target)
        if ct_subdomains:
            console.print(f"  [green]CT Logs: {len(ct_subdomains)} subdomains found[/]")
            for sub in ct_subdomains[:10]:
                console.print(f"    [dim]{sub}[/]")
            if len(ct_subdomains) > 10:
                console.print(f"    [dim]... and {len(ct_subdomains) - 10} more[/]")

        dns_result = self.dns_scanner.scan(target)
        if dns_result.findings:
            console.print(f"  [green]DNS: {len(dns_result.findings)} findings[/]")
            for finding in dns_result.findings:
                console.print(f"    [dim]{finding}[/]")
        zone_transfer, zone_data = self.dns_scanner.zone_transfer(target)
        if zone_transfer:
            console.print(f"  [bold red]ZONE TRANSFER POSSIBLE![/]")

        wayback_result = self.wayback_scanner.scan(target)
        if wayback_result.total_found > 0:
            console.print(f"  [green]Wayback: {wayback_result.total_found} URLs, {len(wayback_result.interesting_urls)} interesting[/]")
            for url in wayback_result.interesting_urls[:10]:
                console.print(f"    [dim]{url}[/]")

        github_result = self.github_scanner.scan(target)
        if github_result.total_found > 0:
            console.print(f"  [green]GitHub Dorks: {github_result.total_found} potential leaks[/]")
            for finding in github_result.findings[:10]:
                console.print(f"    [bold {finding.severity}]{finding.title}[/]: {finding.url}")

        js_result = self.js_scanner.scan_from_web(f"https://{target}")
        if js_result.total_secrets > 0:
            console.print(f"  [green]JS Secrets: {js_result.total_secrets} secrets found[/]")
            for secret in js_result.secrets[:10]:
                console.print(f"    [bold {secret.severity}]{secret.secret_type}[/]: {secret.file_url}")

        cloud_result = self.cloud_scanner.scan(target)
        if cloud_result.total_found > 0:
            console.print(f"  [green]Cloud Buckets: {cloud_result.total_found} accessible[/]")
            for finding in cloud_result.findings[:10]:
                console.print(f"    [bold {finding.severity}]{finding.provider}[/]: {finding.bucket_name} ({finding.status})")

        self.scan_results.append(ScanResult(
            tool="advanced_recon", target=target, command="advanced_recon",
            output=json.dumps({
                "ct_subdomains": ct_subdomains,
                "dns": {
                    "a": dns_result.a_records,
                    "ns": dns_result.ns_records,
                    "mx": dns_result.mx_records,
                    "txt": dns_result.txt_records,
                    "findings": dns_result.findings,
                    "zone_transfer": zone_transfer,
                },
                "wayback": {
                    "total": wayback_result.total_found,
                    "interesting": wayback_result.interesting_urls,
                    "patterns": wayback_result.patterns,
                },
                "github": {
                    "total": github_result.total_found,
                    "findings": [{"title": f.title, "severity": f.severity, "url": f.url} for f in github_result.findings],
                },
                "js_secrets": {
                    "total": js_result.total_secrets,
                    "secrets": [{"type": s.secret_type, "severity": s.severity, "url": s.file_url} for s in js_result.secrets],
                    "endpoints": js_result.endpoints[:50],
                },
                "cloud": {
                    "total": cloud_result.total_found,
                    "findings": [{"provider": f.provider, "bucket": f.bucket_name, "status": f.status, "severity": f.severity} for f in cloud_result.findings],
                },
            }),
            raw_output="", duration=0, success=True,
            parsed_data={
                "ct_subdomains": ct_subdomains,
                "dns": {
                    "findings": dns_result.findings,
                    "zone_transfer": zone_transfer,
                },
                "wayback": {
                    "total_found": wayback_result.total_found,
                    "interesting_urls": wayback_result.interesting_urls,
                    "patterns": wayback_result.patterns,
                },
                "github": {
                    "total_found": github_result.total_found,
                    "findings": [{"title": f.title, "severity": f.severity, "url": f.url} for f in github_result.findings],
                },
                "js_secrets": {
                    "total_secrets": js_result.total_secrets,
                    "secrets": [{"type": s.secret_type, "severity": s.severity, "url": s.file_url, "line": ""} for s in js_result.secrets],
                    "endpoints": js_result.endpoints[:50],
                },
                "cloud": {
                    "total_found": cloud_result.total_found,
                    "findings": [{"provider": f.provider, "bucket": f.bucket_name, "status": f.status, "severity": f.severity, "url": f.url} for f in cloud_result.findings],
                },
            },
        ))

        for tool in ["ct", "dns", "wayback", "github", "js", "cloud"]:
            self.tools_ran_this_session.append(tool)
            self.memory.record_tool_run(tool)

        console.print("\n[bold]Phase 3: Port Scanning[/]")
        if self.live_check and live_hosts:
            scan_targets = live_hosts[:10]
            console.print(f"  [dim]Scanning {len(scan_targets)} live targets...[/]")
        else:
            scan_targets = [target]
            console.print(f"  [dim]Scanning {target}...[/]")

        nmap_args = self.active_profile.nmap_args
        console.print(f"  [dim]Running nmap with: {nmap_args}[/]")
        nmap_result = self.nmap.scan(scan_targets[0], args=nmap_args)
        if nmap_result.success:
            if waf_result.detected:
                validator = ResultValidator(waf_result)
                nmap_result.parsed_data = validator.validate_nmap_results(nmap_result.parsed_data)
                if "waf_filtered_count" in nmap_result.parsed_data:
                    console.print(f"  [yellow]WAF filter: removed {nmap_result.parsed_data['waf_filtered_count']} false positives[/]")
            self.scan_results.append(nmap_result)
            self.tools_ran_this_session.append("nmap")
            self.memory.record_tool_run("nmap")
            ports = nmap_result.parsed_data.get("open_ports", [])
            console.print(f"  [green]Found {len(ports)} open ports on {scan_targets[0]}[/]")
            if ports:
                for p in ports[:10]:
                    console.print(f"    [dim]{p['port']}/{p['protocol']} - {p['service']} {p.get('version', '')}[/]")
                if len(ports) > 10:
                    console.print(f"    [dim]... and {len(ports) - 10} more[/]")
        else:
            console.print(f"  [red]Port scan failed: {nmap_result.error}[/]")

        console.print("\n[bold]Phase 4: Vulnerability Scanning[/]")
        console.print("  [dim]Running full vulnerability scan (cve, sqli, xss, lfi, rce, ssrf, exposure, misconfig...)[/]")
        nuclei_result = self.nuclei.full_scan(target)
        if not nuclei_result.success or (nuclei_result.parsed_data and nuclei_result.parsed_data.get("total_findings", 0) == 0):
            console.print("  [dim]Full scan done, trying profile-based scan...[/]")
            nuclei_args = self.active_profile.nuclei_args
            nuclei_result2 = self.nuclei.scan(target, extra_args=nuclei_args)
            if nuclei_result2.success:
                nuclei_result = nuclei_result2
        if nuclei_result.success:
            self.scan_results.append(nuclei_result)
            self.tools_ran_this_session.append("nuclei")
            self.memory.record_tool_run("nuclei")
            vulns = nuclei_result.parsed_data.get("total_findings", 0)
            console.print(f"  [green]Found {vulns} potential vulnerabilities[/]")

        console.print("\n[bold]Phase 5: Analysis[/]")
        self.analyzer.analyze_all(self.scan_results)

        summary = self.analyzer.get_summary()
        self.memory.record_findings(
            [{"title": f.title, "severity": f.severity, "target": f.target} for f in self.analyzer.findings],
            summary["total_findings"]
        )
        self.memory.end_session()

        waf_status = f"DETECTED - {waf_result.waf_name}" if waf_result.detected else "None"
        context = self.analyzer.get_context_for_llm()

        if len(context) > 4000:
            context = context.encode("utf-8", "ignore")[:4000].decode("utf-8", "ignore").rstrip() + "\n\n[Context truncated]"

        analysis_prompt = ANALYSIS_PROMPT.format(
            target=target,
            waf_status=waf_status,
            results_context=context,
        )

        self._add_message("user", analysis_prompt)
        try:
            raw_analysis = self.llm.chat(self._get_messages(), temperature=0.2)
            parsed = self._parse_agent_response(raw_analysis)
            analysis = parsed.get("message", raw_analysis)
        except Exception as e:
            analysis = f"LLM analysis failed ({type(e).__name__}). Scan results are saved in reports.\n\nFindings summary: {self.analyzer.get_summary()}"
        self._add_message("assistant", analysis)

        reporter = Reporter(self.analyzer, target)
        report_json = reporter.save_json()
        report_md = reporter.save_markdown()

        console.print(Panel(
            Markdown(analysis) if analysis else "[dim]No analysis generated[/]",
            title="[bold]Security Analysis[/]",
            border_style="yellow",
        ))

        summary_text = reporter.print_summary()
        console.print(summary_text)
        console.print(f"\n[dim]Reports saved: {report_json}, {report_md}[/]")

        return analysis

    def chat(self, user_message: str) -> str:
        context = self._get_full_context()

        full_prompt = user_message
        if context:
            full_prompt = f"{user_message}\n\nCurrent scan context:\n{context}"

        self._add_message("user", full_prompt)
        try:
            response = self.llm.chat(self._get_messages())
        except Exception as e:
            response = f"LLM request failed ({type(e).__name__}). Try again or run specific scans."
        self._add_message("assistant", response)

        parsed = self._parse_agent_response(response)

        action = parsed.get("action", "respond")

        if action == "plan":
            steps = parsed.get("steps", [])
            if steps:
                console.print(f"\n[bold blue]Agent is planning {len(steps)} scan steps...[/]")
                self._execute_plan(steps)
                self.analyzer.analyze_all(self.scan_results)
                new_context = self._get_full_context()

                recap_prompt = f"Completed the scans you planned. Here are the updated results:\n\n{new_context}\n\nPlease analyze these new findings and provide your assessment. Do NOT suggest more scans - just analyze what we have."
                self._add_message("user", recap_prompt)
                try:
                    raw_followup = self.llm.chat(self._get_messages())
                    parsed_followup = self._parse_agent_response(raw_followup)
                    followup = parsed_followup.get("message", raw_followup)
                except Exception as e:
                    followup = f"LLM failed ({type(e).__name__}). Scan complete - check results with 'results' command."
                self._add_message("assistant", followup)
                return followup

        elif action == "scan":
            tool = parsed.get("tool", "")
            args = parsed.get("args", "")
            if tool:
                if self.memory.should_skip_tool(tool, self.target):
                    skip_msg = f"Already ran {tool} on {self.target}. Use 'results' to see findings, or specify a different tool."
                    console.print(f"  [yellow]Skipping {tool} - already ran this session[/]")
                    return skip_msg

                console.print(f"\n[bold blue]Agent executing scan: {tool}[/]")
                step = {"tool": tool, "args": args, "description": parsed.get("description", f"Chat-triggered {tool} scan")}
                result = self._execute_plan_step(step)
                if result:
                    self.scan_results.append(result)
                    self.tools_ran_this_session.append(tool)
                    self.memory.record_tool_run(tool, result.output[:200])
                    self.analyzer.analyze_all(self.scan_results)
                    new_context = self._get_full_context()
                    recap_prompt = f"Scan {tool} completed. Updated results:\n\n{new_context}\n\nAnalyze these findings. Do NOT suggest more scans - just analyze what we have."
                    self._add_message("user", recap_prompt)
                    try:
                        raw_followup = self.llm.chat(self._get_messages())
                        parsed_followup = self._parse_agent_response(raw_followup)
                        followup = parsed_followup.get("message", raw_followup)
                    except Exception as e:
                        followup = f"Scan complete. Check results with 'results' command."
                    self._add_message("assistant", followup)
                    return followup

        return parsed.get("message", response)

    def execute_custom_scan(self, tool: str, args: str) -> Optional[ScanResult]:
        step = {"tool": tool, "args": args, "description": f"Custom {tool} scan"}
        result = self._execute_plan_step(step)
        if result:
            self.scan_results.append(result)
            self.tools_ran_this_session.append(tool)
            self.memory.record_tool_run(tool, result.output[:200])
            self.analyzer.analyze_all(self.scan_results)
        return result

    def get_results_context(self) -> str:
        return self.analyzer.get_context_for_llm()

    def get_full_report(self) -> dict:
        return {
            "target": self.target,
            "scan_count": len(self.scan_results),
            "findings": len(self.analyzer.findings),
            "scan_history": self.scan_history,
            "summary": self.analyzer.get_summary(),
            "waf_detected": self.waf_result.waf_name if self.waf_result else None,
            "profile": self.active_profile.name,
        }
