#!/usr/bin/env python3
"""
BugHunter CLI - Interactive Chat Interface
"""
import sys
import os
import signal
import json
import shlex
import dataclasses
import importlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.markdown import Markdown
from rich.table import Table

from config import BugHunterConfig, NVIDIA_MODELS, OLLAMA_MODELS
from agent import BugHunterAgent
from scanners.profiles import list_profiles, get_profile, parse_scan_args
from scanners.base import ScanResult


console = Console()
_agent = None

BANNER = (
    "[bold red]"
    " 888888b.                     888    888                   888\n"
    " 888  \"88b                    888    888                   888\n"
    " 888  .88P                    888    888                   888\n"
    " 8888888K.  888  888  .d88b.  8888888888 888  888 88888b.  888888 .d88b.  888d888\n"
    " 888  \"Y88b 888  888 d88P\"88b 888    888 888  888 888 \"88b 888   d8P  Y8b 888P\"\n"
    " 888    888 888  888 888  888 888    888 888  888 888  888 888   88888888 888\n"
    " 888   d88P Y88b 888 Y88b 888 888    888 Y88b 888 888  888 Y88b. Y8b.     888\n"
    " 8888888P\"   \"Y88888  \"Y88888 888    888  \"Y88888 888  888  \"Y888 \"Y8888  888\n"
    "                         888\n"
    "                    Y8b d88P\n"
    "                     \"Y88P\"\n"
    "[/]"
    "[bold white]  Autonomous Bug Bounty Agent v1.0[/]\n"
    "[dim]  Made by @Jbril | Powered by NVIDIA NIM / Ollama LLM[/]\n"
)

HELP_TEXT = """
[bold cyan]Available Commands:[/]

  [bold green]scan <target> [flags][/]       - Full autonomous recon + vuln scan
  [bold green]shell[/]                      - Enter continuous chat mode (no 'chat' prefix needed)
  [bold green]chat <message>[/]              - Chat with the agent about findings
  [bold green]nmap <target> [args][/]        - Run nmap scan
  [bold green]nuclei <target> [args][/]      - Run nuclei scan
  [bold green]nuclei_full <target>[/]        - Full nuclei scan (all categories)
  [bold green]nuclei_cve <target>[/]         - Scan for CVEs only
  [bold green]nuclei_sqli <target>[/]        - Scan for SQL injection
  [bold green]nuclei_xss <target>[/]         - Scan for XSS
  [bold green]nuclei_lfi <target>[/]         - Scan for LFI
  [bold green]nuclei_rce <target>[/]         - Scan for RCE
  [bold green]nuclei_ssrf <target>[/]        - Scan for SSRF
  [bold green]nuclei_exposure <target>[/]    - Scan for data exposure
  [bold green]nuclei_misconfig <target>[/]   - Scan for misconfigurations
  [bold green]nuclei_takeover <target>[/]    - Scan for subdomain takeover
  [bold green]nuclei_logins <target>[/]      - Scan for default logins
  [bold green]httpx <target> [args][/]       - Run httpx probe
  [bold green]subfinder <domain> [/]         - Enumerate subdomains
  [bold green]waf <target>[/]                - Detect WAF on target
  [bold green]ct <domain>[/]                 - Certificate Transparency subdomain discovery
  [bold green]dns <domain>[/]                - DNS record enumeration
  [bold green]wayback <domain>[/]            - Wayback Machine endpoint discovery
  [bold green]github <domain>[/]             - GitHub dorking for leaked secrets
  [bold green]js <target>[/]                 - JavaScript secret scanning
  [bold green]cloud <domain>[/]              - Cloud bucket enumeration
  [bold green]bypass <target>[/]             - Test WAF bypass techniques
  [bold green]workflow <name> <target>[/]    - Run automated workflow (waf_full, recon_full, vuln_scan, targeted_recon)
  [bold green]workflows[/]                  - List available workflows
  [bold green]profiles[/]                   - List scan profiles
  [bold green]results[/]                    - Show current findings summary
  [bold green]report[/]                     - Generate full report
  [bold green]memory[/]                     - Show agent memory (past scans, learned techniques)
  [bold green]model[/]                      - Show/switch LLM models
  [bold green]config[/]                     - Show current configuration
  [bold green]test[/]                       - Test LLM connection
  [bold green]help[/]                       - Show this help
  [bold green]quit[/]                       - Exit BugHunter

[bold cyan]Scan Flags:[/]

  --profile <name>     Scan profile: stealth, normal, aggressive, bugbounty, web, api, recon
  --live               Only scan live/alive hosts (default: ON)
  --no-live            Scan all targets without live check
  --threads <n>        Number of concurrent threads
  --timeout <s>        Scan timeout in seconds
  --delay <s>          Delay between requests (seconds)
  --waf                Force WAF-aware mode
  --no-verify          Skip result verification

[bold cyan]Examples:[/]

  [dim]scan example.com --profile stealth[/]
  [dim]scan example.com --profile aggressive --timeout 900[/]
  [dim]scan 10.10.10.1 --profile bugbounty --waf[/]
  [dim]scan example.com --live --profile bugbounty[/]
  [dim]scan example.com --no-live[/]
  [dim]nmap 10.10.10.1 -sV -sC -p 80,443,8080[/]
  [dim]nuclei example.com -tags sqli,xss[/]
  [dim]nuclei_sqli example.com[/]
"""


def setup_config(config: BugHunterConfig) -> BugHunterConfig:
    errors = config.validate()
    if errors:
        console.print("[bold yellow]Configuration Issues:[/]")
        for err in errors:
            console.print(f"  [red]![/] {err}")
        console.print()

        try:
            provider = Prompt.ask(
                "Which LLM provider?",
                choices=["nvidia", "ollama"],
                default=config.llm.provider,
            )
        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]Cancelled.[/]")
            sys.exit(0)

        config.llm.provider = provider

        if provider == "nvidia":
            try:
                key = Prompt.ask("Enter NVIDIA API key (or leave empty to skip)", default="")
            except (KeyboardInterrupt, EOFError):
                console.print("\n[dim]Cancelled.[/]")
                sys.exit(0)
            if key:
                config.llm.nvidia_api_key = key
        else:
            try:
                url = Prompt.ask("Ollama base URL", default=config.llm.ollama_base_url)
            except (KeyboardInterrupt, EOFError):
                console.print("\n[dim]Cancelled.[/]")
                sys.exit(0)
            config.llm.ollama_base_url = url

        config.save()

    if config.llm.provider == "nvidia" and not config.llm.nvidia_api_key:
        console.print("[bold red]Cannot start without API key.[/]")
        console.print("Set: [cyan]export NVIDIA_API_KEY=your_key[/]")
        sys.exit(1)

    return config


def dispatch_command(agent: BugHunterAgent, cmd: str, args: str, user_input: str = ""):
    if cmd in ("quit", "exit", "q", "~"):
        return "quit"
    elif cmd == "help":
        console.print(HELP_TEXT)
    elif cmd == "shell":
        cmd_shell(agent)
    elif cmd == "scan":
        cmd_scan(agent, args)
    elif cmd == "chat":
        msg = user_input[len(cmd):].strip() if user_input else args
        cmd_chat(agent, msg)
    elif cmd == "nmap":
        cmd_nmap(agent, args)
    elif cmd == "nuclei":
        cmd_nuclei(agent, args)
    elif cmd == "nuclei_cve":
        cmd_nuclei_type(agent, "cve", args)
    elif cmd == "nuclei_sqli":
        cmd_nuclei_type(agent, "sqli", args)
    elif cmd == "nuclei_xss":
        cmd_nuclei_type(agent, "xss", args)
    elif cmd == "nuclei_lfi":
        cmd_nuclei_type(agent, "lfi", args)
    elif cmd == "nuclei_rce":
        cmd_nuclei_type(agent, "rce", args)
    elif cmd == "nuclei_ssrf":
        cmd_nuclei_type(agent, "ssrf", args)
    elif cmd == "nuclei_exposure":
        cmd_nuclei_type(agent, "exposure", args)
    elif cmd == "nuclei_misconfig":
        cmd_nuclei_type(agent, "misconfig", args)
    elif cmd == "nuclei_takeover":
        cmd_nuclei_type(agent, "takeover", args)
    elif cmd == "nuclei_logins":
        cmd_nuclei_type(agent, "default_logins", args)
    elif cmd == "nuclei_full":
        cmd_nuclei_type(agent, "full", args)
    elif cmd == "httpx":
        cmd_httpx(agent, args)
    elif cmd == "subfinder":
        cmd_subfinder(agent, args)
    elif cmd == "waf":
        cmd_waf(agent, args)
    elif cmd == "ct":
        cmd_ct(agent, args)
    elif cmd == "dns":
        cmd_dns(agent, args)
    elif cmd == "wayback":
        cmd_wayback(agent, args)
    elif cmd == "github":
        cmd_github(agent, args)
    elif cmd == "js":
        cmd_js(agent, args)
    elif cmd == "cloud":
        cmd_cloud(agent, args)
    elif cmd == "bypass":
        cmd_bypass(agent, args)
    elif cmd == "workflow":
        cmd_workflow(agent, args)
    elif cmd == "workflows":
        cmd_workflows(agent)
    elif cmd == "profiles":
        cmd_profiles()
    elif cmd == "results":
        cmd_results(agent)
    elif cmd == "report":
        cmd_report(agent)
    elif cmd == "memory":
        cmd_memory(agent)
    elif cmd == "config":
        cmd_config(agent)
    elif cmd == "model":
        if args.lower().startswith("primary "):
            cmd_model_set(agent, "primary", args.split(None, 1)[1] if len(args.split()) > 1 else "")
        elif args.lower().startswith("fallback "):
            cmd_model_set(agent, "fallback", args.split(None, 1)[1] if len(args.split()) > 1 else "")
        elif args.lower() == "test":
            cmd_model_test(agent)
        else:
            cmd_model(agent, args)
    elif cmd == "test":
        if args:
            cmd_chat(agent, user_input or args)
        else:
            cmd_model_test(agent)
    else:
        console.print(f"[yellow]Unknown command: {cmd}. Type 'help' for available commands.[/]")
    return "ok"


def _parse_target_and_flags(args: str) -> tuple[str, str]:
    """Extract target (first non-flag token) + remaining flags using shlex.

    `nmap -sV -p 80 example.com` → ('example.com', '-sV -p 80')
    `nmap example.com -sV` → ('example.com', '-sV')
    `example.com` → ('example.com', '')

    Flags that take a value (-p, -t, --threads, --timeout): next token is the value.
    """
    try:
        parts = shlex.split(args)
    except ValueError:
        parts = args.split()

    flags_with_value = {
        "-p", "-t", "-u", "-l", "-severity", "-tags",
        "--threads", "--timeout", "--delay",
        "-threads", "-timeout", "-delay",
    }
    target = ""
    flags = []
    skip_next = False
    for p in parts:
        if skip_next:
            flags.append(p)
            skip_next = False
            continue
        if not target and not p.startswith("-"):
            target = p
        else:
            flags.append(p)
            if p in flags_with_value:
                skip_next = True
    return target, " ".join(flags)


def cmd_scan(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: scan <target> [--profile <name>] [--waf] [--live/--no-live] [--threads N] [--timeout S][/]")
        return
    try:
        parsed = parse_scan_args(args)
        target = parsed["target"]
        if not target:
            console.print("[red]No target specified. Usage: scan <target> --profile stealth[/]")
            return
        live_check = parsed["flags"].get("live", True)
        agent.start_scan(target, profile_name=parsed["profile"], live_check=live_check)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/]")


def cmd_chat(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: chat <message>[/]")
        return
    try:
        with console.status("[bold green]Agent thinking...[/]"):
            response = agent.chat(args)
        console.print(Panel(Markdown(response), title="[bold]Agent Response[/]", border_style="blue"))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/]")


def cmd_shell(agent: BugHunterAgent):
    console.print(Panel(
        "[bold green]Session Mode[/]\n"
        "Type messages to chat with the agent. Commands still work.\n"
        "Type [bold]'exit'[/] or [bold]'~'[/] to leave session mode.",
        title="Shell",
        border_style="green",
    ))
    while True:
        try:
            user_input = Prompt.ask("[bold red]BugHunter:[/]")
        except (KeyboardInterrupt, EOFError):
            agent.memory.save()
            console.print("\n[dim]Leaving session mode.[/]")
            break

        if not user_input.strip():
            continue

        parts = user_input.split(None, 2)
        cmd = parts[0].lower()

        if len(parts) == 1:
            args = ""
        elif len(parts) == 2:
            args = parts[1]
        else:
            args = f"{parts[1]} {parts[2]}"

        result = dispatch_command(agent, cmd, args, user_input)
        if result == "quit":
            agent.memory.save()
            console.print("[dim]Leaving session mode.[/]")
            break


def cmd_nmap(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: nmap <target> [args][/]")
        return
    try:
        target, extra = _parse_target_and_flags(args)
        if not target:
            console.print("[red]Usage: nmap <target> [flags][/]")
            return
        with console.status("[bold cyan]Running nmap...[/]"):
            result = agent.nmap.scan(target, extra_args=extra)
        agent.scan_results.append(result)
        agent.analyzer.analyze_all(agent.scan_results)
        if result.success:
            console.print(f"[green]Scan completed in {result.duration:.1f}s[/]")
            if result.parsed_data:
                ports = result.parsed_data.get("open_ports", [])
                table = Table(title="Open Ports")
                table.add_column("Port", style="cyan")
                table.add_column("Protocol", style="green")
                table.add_column("Service", style="yellow")
                table.add_column("Version", style="white")
                for p in ports:
                    table.add_row(str(p["port"]), p["protocol"], p["service"], p.get("version", ""))
                console.print(table)
        else:
            console.print(f"[red]Scan failed: {result.error}[/]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_nuclei(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: nuclei <target> [args][/]")
        return
    try:
        target, extra = _parse_target_and_flags(args)
        if not target:
            console.print("[red]No target specified.[/]")
            return
        with console.status("[bold cyan]Running nuclei...[/]"):
            result = agent.nuclei.scan(target, extra_args=extra)
        agent.scan_results.append(result)
        agent.analyzer.analyze_all(agent.scan_results)
        if result.success:
            vulns = result.parsed_data.get("total_findings", 0)
            console.print(f"[green]Found {vulns} findings in {result.duration:.1f}s[/]")
        else:
            console.print(f"[red]Scan failed: {result.error}[/]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_httpx(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: httpx <target> [args][/]")
        return
    try:
        target, extra = _parse_target_and_flags(args)
        if not target:
            console.print("[red]No target specified.[/]")
            return
        with console.status("[bold cyan]Running httpx...[/]"):
            result = agent.httpx.probe(target, extra_args=extra)
        agent.scan_results.append(result)
        agent.analyzer.analyze_all(agent.scan_results)
        if result.success:
            hosts = result.parsed_data.get("total_probes", 0)
            console.print(f"[green]Found {hosts} live hosts in {result.duration:.1f}s[/]")
        else:
            console.print(f"[red]Probe failed: {result.error}[/]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Probe interrupted.[/]")


def cmd_subfinder(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: subfinder <domain>[/]")
        return
    try:
        with console.status("[bold cyan]Enumerating subdomains...[/]"):
            result = agent.subfinder.enumerate_all_sources(args)
        agent.scan_results.append(result)
        agent.analyzer.analyze_all(agent.scan_results)
        if result.success:
            count = result.parsed_data.get("total_found", 0)
            console.print(f"[green]Found {count} subdomains[/]")
            for sub in result.parsed_data.get("subdomains", [])[:20]:
                console.print(f"  [dim]{sub.get('host', '')}[/]")
            if count > 20:
                console.print(f"  [dim]... and {count - 20} more[/]")
        else:
            console.print(f"[red]Enumeration failed: {result.error}[/]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Enumeration interrupted.[/]")


def cmd_waf(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: waf <target>[/]")
        return
    try:
        import time
        start = time.time()
        result = agent.waf.detect(args)
        duration = time.time() - start
        agent.waf_result = result
        agent.target = args
        if result.detected:
            console.print(Panel(
                f"[bold red]WAF DETECTED[/]\n\n"
                f"Name: {result.waf_name}\n"
                f"Confidence: {result.confidence}\n"
                f"Recommended profile: {result.recommended_profile}\n\n"
                f"Evidence:\n" + "\n".join(f"  - {e}" for e in result.evidence),
                title="[bold]WAF Detection Result[/]",
                border_style="red",
            ))
        else:
            console.print("[green]No WAF detected on target.[/]")

        scan_result = ScanResult(
            tool="waf_detect", target=args, command=f"waf {args}",
            output=f"WAF: {result.waf_name}" if result.detected else "No WAF",
            raw_output="", duration=duration, success=True,
            parsed_data={"waf": dataclasses.asdict(result)},
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Detection interrupted.[/]")


def cmd_ct(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: ct <domain>[/]")
        return
    try:
        with console.status("[bold cyan]Querying Certificate Transparency logs...[/]"):
            result, subdomains = agent.ct_scanner.scan(args)
        if subdomains:
            console.print(f"[green]Found {len(subdomains)} subdomains via CT logs[/]")
            for sub in subdomains[:30]:
                console.print(f"  [dim]{sub}[/]")
            if len(subdomains) > 30:
                console.print(f"  [dim]... and {len(subdomains) - 30} more[/]")
        else:
            console.print("[yellow]No subdomains found in CT logs[/]")
        scan_result = ScanResult(
            tool="ct", target=args, command=f"ct {args}",
            output=f"Found {len(subdomains)} subdomains via CT logs",
            raw_output="", duration=0, success=True,
            parsed_data={"ct_subdomains": subdomains, "total_found": len(subdomains)},
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_dns(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: dns <domain>[/]")
        return
    try:
        with console.status("[bold cyan]Enumerating DNS records...[/]"):
            result = agent.dns_scanner.scan(args)
            zone_transfer, zone_data = agent.dns_scanner.zone_transfer(args)

        table = Table(title=f"DNS Records for {args}")
        table.add_column("Type", style="cyan")
        table.add_column("Records", style="white")
        if result.a_records:
            table.add_row("A", ", ".join(result.a_records[:5]))
        if result.aaaa_records:
            table.add_row("AAAA", ", ".join(result.aaaa_records[:5]))
        if result.mx_records:
            table.add_row("MX", ", ".join(result.mx_records[:5]))
        if result.ns_records:
            table.add_row("NS", ", ".join(result.ns_records[:5]))
        if result.txt_records:
            table.add_row("TXT", "\n".join(result.txt_records[:5]))
        if result.cname_records:
            table.add_row("CNAME", ", ".join(result.cname_records[:5]))
        if result.soa_record:
            table.add_row("SOA", result.soa_record)
        console.print(table)

        if result.findings:
            console.print("\n[bold]Findings:[/]")
            for finding in result.findings:
                console.print(f"  [yellow]{finding}[/]")

        if zone_transfer:
            console.print("\n[bold red]ZONE TRANSFER POSSIBLE![/] This is a critical misconfiguration.")

        scan_result = ScanResult(
            tool="dns", target=args, command=f"dns {args}",
            output=json.dumps(dataclasses.asdict(result), default=str),
            raw_output="", duration=0, success=True,
            parsed_data={"dns": dataclasses.asdict(result), "zone_transfer": zone_transfer},
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_wayback(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: wayback <domain>[/]")
        return
    try:
        with console.status("[bold cyan]Querying Wayback Machine...[/]"):
            result = agent.wayback_scanner.scan(args)
        if result.total_found > 0:
            console.print(f"[green]Found {result.total_found} historical URLs[/]")
            if result.interesting_urls:
                console.print(f"\n[bold]Interesting endpoints ({len(result.interesting_urls)}):[/]")
                for url in result.interesting_urls[:30]:
                    console.print(f"  [yellow]{url}[/]")
            if result.patterns:
                console.print("\n[bold]Pattern distribution:[/]")
                for pattern, count in sorted(result.patterns.items(), key=lambda x: x[1], reverse=True)[:15]:
                    console.print(f"  {pattern}: {count}")
        else:
            console.print("[yellow]No historical URLs found[/]")

        scan_result = ScanResult(
            tool="wayback", target=args, command=f"wayback {args}",
            output=f"Found {result.total_found} URLs, {len(result.interesting_urls)} interesting",
            raw_output="", duration=0, success=True,
            parsed_data={
                "total_found": result.total_found,
                "interesting_urls": result.interesting_urls[:100],
                "patterns": result.patterns,
            },
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_github(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: github <domain>[/]")
        return
    try:
        with console.status("[bold cyan]Searching GitHub for leaked secrets...[/]"):
            result = agent.github_scanner.scan(args)
        if result.total_found > 0:
            console.print(f"[green]Found {result.total_found} potential leaks[/]")
            for finding in result.findings:
                sev_style = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}.get(finding.severity, "dim")
                console.print(f"  [{sev_style}]{finding.severity.upper()}[/] {finding.title}")
                console.print(f"    [dim]{finding.url}[/]")
        else:
            console.print("[yellow]No leaked secrets found on GitHub[/]")

        scan_result = ScanResult(
            tool="github_dorks", target=args, command=f"github {args}",
            output=f"Found {result.total_found} potential leaks",
            raw_output="", duration=0, success=True,
            parsed_data={
                "total_found": result.total_found,
                "findings": [{"title": f.title, "severity": f.severity, "url": f.url, "description": f.description} for f in result.findings],
            },
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_js(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: js <target>[/]")
        return
    try:
        target = args if args.startswith("http") else f"https://{args}"
        with console.status("[bold cyan]Scanning JavaScript files for secrets...[/]"):
            result = agent.js_scanner.scan_from_web(target)
        if result.total_secrets > 0:
            console.print(f"[green]Found {result.total_secrets} secrets in JavaScript[/]")
            for secret in result.secrets[:20]:
                sev_style = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}.get(secret.severity, "dim")
                console.print(f"  [{sev_style}]{secret.severity.upper()}[/] {secret.secret_type}")
                console.print(f"    [dim]{secret.file_url}[/]")
        else:
            console.print("[yellow]No secrets found in JavaScript files[/]")

        if result.endpoints:
            console.print(f"\n[bold]Discovered {len(result.endpoints)} endpoints:[/]")
            for ep in result.endpoints[:20]:
                console.print(f"  [dim]{ep}[/]")

        scan_result = ScanResult(
            tool="js_secrets", target=args, command=f"js {args}",
            output=f"Found {result.total_secrets} secrets, {len(result.endpoints)} endpoints",
            raw_output="", duration=0, success=True,
            parsed_data={
                "total_secrets": result.total_secrets,
                "secrets": [{"type": s.secret_type, "severity": s.severity, "url": s.file_url, "line": s.line} for s in result.secrets],
                "endpoints": result.endpoints,
            },
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_cloud(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: cloud <domain>[/]")
        return
    try:
        with console.status("[bold cyan]Enumerating cloud storage buckets...[/]"):
            result = agent.cloud_scanner.scan(args)
        if result.total_found > 0:
            console.print(f"[green]Found {result.total_found} accessible buckets[/]")
            for finding in result.findings:
                sev_style = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}.get(finding.severity, "dim")
                console.print(f"  [{sev_style}]{finding.severity.upper()}[/] {finding.provider}: {finding.bucket_name}")
                console.print(f"    Status: {finding.status} | URL: {finding.url}")
        else:
            console.print("[yellow]No accessible cloud buckets found[/]")

        scan_result = ScanResult(
            tool="cloud_buckets", target=args, command=f"cloud {args}",
            output=f"Found {result.total_found} accessible buckets",
            raw_output="", duration=0, success=True,
            parsed_data={
                "total_found": result.total_found,
                "findings": [{"provider": f.provider, "bucket": f.bucket_name, "status": f.status, "severity": f.severity, "url": f.url} for f in result.findings],
            },
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_bypass(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: bypass <target>[/]")
        return
    try:
        waf_name = "Unknown"
        if agent.waf_result and agent.waf_result.detected:
            waf_name = agent.waf_result.waf_name
        with console.status("[bold cyan]Testing WAF bypass techniques...[/]"):
            result = agent.waf_bypass.scan(args, waf_name=waf_name)
        console.print(Panel(
            f"[bold]WAF Bypass Report[/]\n\n"
            f"Target: {args}\n"
            f"WAF: {waf_name}\n"
            f"Techniques tried: {result.techniques_tried}\n"
            f"Succeeded: {result.techniques_succeeded}\n"
            f"Recommended: {result.recommended_technique or 'None found'}",
            title="[bold]Bypass Results[/]",
            border_style="yellow",
        ))
        if result.results:
            console.print("\n[bold]Detailed Results:[/]")
            for r in result.results[:30]:
                status = "[green]PASS[/]" if r.success else "[red]BLOCK[/]"
                console.print(f"  {status} [{r.status_code}] {r.technique}")

        scan_result = ScanResult(
            tool="waf_bypass", target=args, command=f"bypass {args}",
            output=f"Tried {result.techniques_tried}, {result.techniques_succeeded} succeeded",
            raw_output="", duration=0, success=True,
            parsed_data={
                "techniques_tried": result.techniques_tried,
                "techniques_succeeded": result.techniques_succeeded,
                "recommended": result.recommended_technique,
                "results": [{"technique": r.technique, "success": r.success, "status": r.status_code} for r in result.results],
            },
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_workflow(agent: BugHunterAgent, args: str):
    if not args:
        console.print("[red]Usage: workflow <name> <target>[/]")
        console.print("[dim]Available workflows: waf_full, recon_full, vuln_scan, targeted_recon[/]")
        return
    parts = args.split(maxsplit=1)
    workflow_name = parts[0]
    target = parts[1] if len(parts) > 1 else agent.target
    if not target:
        console.print("[red]No target specified. Usage: workflow <name> <target>[/]")
        return
    try:
        result = agent.workflow_engine.run(workflow_name, target)
        console.print(Panel(
            f"[bold]Workflow: {workflow_name}[/]\n"
            f"Target: {target}\n"
            f"Steps executed: {', '.join(result.steps_executed)}\n"
            f"Steps skipped: {', '.join(result.steps_skipped) if result.steps_skipped else 'None'}\n\n"
            f"{result.summary}",
            title="[bold]Workflow Result[/]",
            border_style="green",
        ))
        scan_result = ScanResult(
            tool="workflow", target=target, command=f"workflow {workflow_name} {target}",
            output=result.summary,
            raw_output=json.dumps(result.findings, default=str),
            duration=0, success=result.success,
            parsed_data={"workflow": workflow_name, "steps": result.steps_executed, "findings": result.findings},
        )
        agent.scan_results.append(scan_result)
        agent.analyzer.analyze_all(agent.scan_results)
    except KeyboardInterrupt:
        console.print("\n[yellow]Workflow interrupted.[/]")


def cmd_workflows(agent: BugHunterAgent):
    workflows = agent.workflow_engine.list_workflows()
    table = Table(title="Available Workflows")
    table.add_column("Name", style="cyan bold")
    table.add_column("Description", style="white")
    for name, desc in workflows.items():
        table.add_row(name, desc)
    console.print(table)
    console.print("\n[bold cyan]Usage:[/]")
    console.print("  workflow <name> <target>")


def cmd_memory(agent: BugHunterAgent):
    memory = agent.memory
    table = Table(title="Agent Memory")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Total Sessions", str(len(memory.sessions)))
    table.add_row("Current Target", agent.target or "None")
    table.add_row("Tools Ran This Session", str(len(agent.tools_ran_this_session)))
    if agent.tools_ran_this_session:
        table.add_row("Tools", ", ".join(agent.tools_ran_this_session[:15]))
    table.add_row("Learned Techniques", str(len(memory.learned_techniques)))
    console.print(table)

    if agent.target:
        history = memory.get_target_history(agent.target)
        if history:
            console.print(f"\n[bold]Previous sessions for {agent.target} ({len(history)} total):[/]")
            for session in history[-3:]:
                console.print(f"  [dim]{session.timestamp}[/] - {session.total_findings} findings, tools: {', '.join(session.tools_ran[:5])}")
                if session.waf_detected:
                    console.print(f"    WAF: {session.waf_detected}")

    if memory.learned_techniques:
        console.print(f"\n[bold]Top learned techniques:[/]")
        sorted_techs = sorted(memory.learned_techniques.items(), key=lambda x: x[1].get("success_count", 0), reverse=True)[:10]
        for name, tech in sorted_techs:
            console.print(f"  [green]{name}[/] - {tech.get('success_count', 0)} successes, reliability: {tech.get('reliability', 0):.0%}")


def cmd_profiles():
    profiles = list_profiles()
    table = Table(title="Scan Profiles")
    table.add_column("Name", style="cyan bold")
    table.add_column("Description", style="white")
    table.add_column("WAF Aware", style="yellow")
    table.add_column("Verify", style="green")
    for name, desc in profiles.items():
        p = get_profile(name)
        table.add_row(name, desc, "Yes" if p.waf_aware else "No", "Yes" if p.verify_results else "No")
    console.print(table)


def cmd_nuclei_type(agent: BugHunterAgent, scan_type: str, args: str):
    if not args:
        console.print(f"[red]Usage: {scan_type} <target>[/]")
        return
    try:
        target, extra = _parse_target_and_flags(args)
        if not target:
            console.print("[red]No target specified.[/]")
            return
        with console.status(f"[bold cyan]Running nuclei {scan_type} scan...[/]"):
            method = getattr(agent.nuclei, f"{scan_type}_scan", None)
            if method:
                result = method(target)
            else:
                result = agent.nuclei.scan(target, extra_args=extra)
        agent.scan_results.append(result)
        agent.analyzer.analyze_all(agent.scan_results)
        if result.success:
            vulns = result.parsed_data.get("total_findings", 0)
            console.print(f"[green]Found {vulns} findings in {result.duration:.1f}s[/]")
            if vulns > 0:
                by_tag = result.parsed_data.get("by_tag", {})
                if by_tag:
                    console.print("  [dim]By category:[/]")
                    for tag, findings in sorted(by_tag.items(), key=lambda x: len(x[1]), reverse=True)[:10]:
                        console.print(f"    {tag}: {len(findings)}")
        else:
            console.print(f"[red]Scan failed: {result.error}[/]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted.[/]")


def cmd_results(agent: BugHunterAgent):
    if not agent.analyzer.findings:
        console.print("[dim]No findings yet. Run a scan first.[/]")
        return
    summary = agent.analyzer.get_summary()
    table = Table(title=f"Findings for {agent.target or 'N/A'}")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = summary.get("by_severity", {}).get(sev, 0)
        if count > 0:
            style = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}.get(sev, "")
            table.add_row(sev.upper(), str(count), style=style)
    table.add_row("TOTAL", str(summary["total_findings"]), style="bold")
    console.print(table)

    console.print("\n[bold]Top Findings:[/]")
    for i, f in enumerate(summary.get("top_findings", [])[:10], 1):
        sev_style = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}.get(f["severity"], "dim")
        console.print(f"  {i}. [{sev_style}]{f['severity'].upper()}[/] {f['title']}")
        console.print(f"     Target: {f['target']}")


def cmd_report(agent: BugHunterAgent):
    if not agent.target:
        console.print("[dim]No target set. Run a scan first.[/]")
        return
    from reporter import Reporter
    reporter = Reporter(agent.analyzer, agent.target)
    json_path = reporter.save_json()
    md_path = reporter.save_markdown()
    console.print(f"[green]Reports saved:[/]")
    console.print(f"  JSON: {json_path}")
    console.print(f"  Markdown: {md_path}")
    console.print(reporter.print_summary())


def cmd_config(agent: BugHunterAgent):
    table = Table(title="BugHunter Configuration")
    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("LLM Provider", agent.config.llm.provider)
    if agent.config.llm.provider == "nvidia":
        table.add_row("Primary Model", agent.config.llm.nvidia_model)
        table.add_row("Fallback Model", agent.config.llm.nvidia_fallback_model)
        key_display = agent.config.llm.nvidia_api_key[:12] + "..." if len(agent.config.llm.nvidia_api_key) > 12 else "***" if agent.config.llm.nvidia_api_key else "NOT SET"
        table.add_row("API Key", key_display)
    else:
        table.add_row("Primary Model", agent.config.llm.ollama_model)
        table.add_row("Fallback Model", agent.config.llm.ollama_fallback_model)
        table.add_row("URL", agent.config.llm.ollama_base_url)
    table.add_row("Active Profile", agent.active_profile.name)
    table.add_row("Scan Timeout", f"{agent.config.scanner.scan_timeout}s")
    if agent.waf_result and agent.waf_result.detected:
        table.add_row("WAF", agent.waf_result.waf_name)
    console.print(table)


def cmd_model(agent: BugHunterAgent, args: str):
    models = agent.llm.get_models()
    table = Table(title="LLM Models")
    table.add_column("Role", style="bold")
    table.add_column("Model", style="cyan")
    table.add_row("Active", models["active"] or "N/A")
    table.add_row("Fallback", models["fallback"] or "N/A")
    console.print(table)

    if agent.config.llm.provider == "nvidia":
        available = NVIDIA_MODELS
    else:
        available = OLLAMA_MODELS

    console.print(f"\n[bold]Available models:[/]")
    for i, m in enumerate(available, 1):
        marker = ""
        if m == models["active"]:
            marker = " [green](active)[/]"
        elif m == models["fallback"]:
            marker = " [yellow](fallback)[/]"
        console.print(f"  {i}. {m}{marker}")

    console.print("\n[bold cyan]Commands:[/]")
    console.print("  model primary <number/name>   - Set primary model")
    console.print("  model fallback <number/name>  - Set fallback model")
    console.print("  model test                    - Test current models")


def cmd_model_set(agent: BugHunterAgent, role: str, value: str):
    if agent.config.llm.provider == "nvidia":
        available = NVIDIA_MODELS
    else:
        available = OLLAMA_MODELS

    model = value
    if value.isdigit():
        idx = int(value) - 1
        if 0 <= idx < len(available):
            model = available[idx]
        else:
            console.print(f"[red]Invalid number. Use 1-{len(available)}[/]")
            return

    if role == "primary":
        agent.llm.set_primary_model(model)
        console.print(f"[green]Primary model set to: {model}[/]")
    elif role == "fallback":
        agent.llm.set_fallback_model(model)
        console.print(f"[green]Fallback model set to: {model}[/]")

    agent.config.save()


def cmd_model_test(agent: BugHunterAgent):
    console.print("[bold]Testing primary model...[/]")
    ok, msg = agent.llm.test_connection()
    if ok:
        console.print(f"[green]OK: {msg}[/]")
    else:
        console.print(f"[red]FAILED: {msg}[/]")


def signal_handler(sig, frame):
    console.print("\n[dim]Saving memory...[/]")
    if _agent:
        _agent.memory.save()
    console.print("[dim]Goodbye![/]")
    sys.exit(0)


def main():
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    console.print(BANNER)

    try:
        config = BugHunterConfig.load()
    except KeyboardInterrupt:
        console.print("\n[dim]Goodbye![/]")
        return

    try:
        config = setup_config(config)
    except KeyboardInterrupt:
        console.print("\n[dim]Goodbye![/]")
        return

    console.print("[bold green]Testing LLM connection...[/]")
    agent = BugHunterAgent(config)
    global _agent
    _agent = agent
    try:
        ok, msg = agent.llm.test_connection()
        if ok:
            console.print(f"[green]Connected! {msg}[/]\n")
        else:
            console.print(f"[red]Connection failed: {msg}[/]")
            console.print("[yellow]Continuing anyway - scans will work but analysis may fail[/]\n")
    except KeyboardInterrupt:
        console.print("\n[dim]Skipping connection test.[/]\n")
    except Exception as e:
        console.print(f"[red]Connection error: {e}[/]")
        console.print("[yellow]Continuing anyway[/]\n")

    console.print("[dim]Type 'help' for commands, 'quit' to exit[/]\n")

    while True:
        try:
            user_input = Prompt.ask("[bold red]BugHunter[/]")
        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]Goodbye![/]")
            break

        if not user_input.strip():
            continue

        parts = user_input.split(None, 2)
        cmd = parts[0].lower()

        if len(parts) == 1:
            args = ""
        elif len(parts) == 2:
            args = parts[1]
        else:
            args = f"{parts[1]} {parts[2]}"

        if cmd in ("quit", "exit", "q"):
            console.print("[dim]Saving memory...[/]")
            agent.memory.save()
            console.print("[dim]Goodbye![/]")
            break
        elif cmd == "help":
            console.print(HELP_TEXT)
        elif cmd == "shell":
            cmd_shell(agent)
        elif cmd == "scan":
            cmd_scan(agent, args)
        elif cmd == "chat":
            msg = user_input[len(cmd):].strip() if len(parts) > 1 else ""
            cmd_chat(agent, msg)
        elif cmd == "nmap":
            cmd_nmap(agent, args)
        elif cmd == "nuclei":
            cmd_nuclei(agent, args)
        elif cmd == "nuclei_cve":
            cmd_nuclei_type(agent, "cve", args)
        elif cmd == "nuclei_sqli":
            cmd_nuclei_type(agent, "sqli", args)
        elif cmd == "nuclei_xss":
            cmd_nuclei_type(agent, "xss", args)
        elif cmd == "nuclei_lfi":
            cmd_nuclei_type(agent, "lfi", args)
        elif cmd == "nuclei_rce":
            cmd_nuclei_type(agent, "rce", args)
        elif cmd == "nuclei_ssrf":
            cmd_nuclei_type(agent, "ssrf", args)
        elif cmd == "nuclei_exposure":
            cmd_nuclei_type(agent, "exposure", args)
        elif cmd == "nuclei_misconfig":
            cmd_nuclei_type(agent, "misconfig", args)
        elif cmd == "nuclei_takeover":
            cmd_nuclei_type(agent, "takeover", args)
        elif cmd == "nuclei_logins":
            cmd_nuclei_type(agent, "default_logins", args)
        elif cmd == "nuclei_full":
            cmd_nuclei_type(agent, "full", args)
        elif cmd == "httpx":
            cmd_httpx(agent, args)
        elif cmd == "subfinder":
            cmd_subfinder(agent, args)
        elif cmd == "waf":
            cmd_waf(agent, args)
        elif cmd == "ct":
            cmd_ct(agent, args)
        elif cmd == "dns":
            cmd_dns(agent, args)
        elif cmd == "wayback":
            cmd_wayback(agent, args)
        elif cmd == "github":
            cmd_github(agent, args)
        elif cmd == "js":
            cmd_js(agent, args)
        elif cmd == "cloud":
            cmd_cloud(agent, args)
        elif cmd == "bypass":
            cmd_bypass(agent, args)
        elif cmd == "workflow":
            cmd_workflow(agent, args)
        elif cmd == "workflows":
            cmd_workflows(agent)
        elif cmd == "profiles":
            cmd_profiles()
        elif cmd == "results":
            cmd_results(agent)
        elif cmd == "report":
            cmd_report(agent)
        elif cmd == "memory":
            cmd_memory(agent)
        elif cmd == "config":
            cmd_config(agent)
        elif cmd == "model":
            if args.lower().startswith("primary "):
                cmd_model_set(agent, "primary", args.split(None, 1)[1] if len(args.split()) > 1 else "")
            elif args.lower().startswith("fallback "):
                cmd_model_set(agent, "fallback", args.split(None, 1)[1] if len(args.split()) > 1 else "")
            elif args.lower() == "test":
                cmd_model_test(agent)
            else:
                cmd_model(agent, args)
        elif cmd == "test":
            if args:
                cmd_chat(agent, user_input)
            else:
                cmd_model_test(agent)
        else:
            cmd_chat(agent, user_input)


if __name__ == "__main__":
    main()
