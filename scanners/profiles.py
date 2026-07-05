"""
Scan Profiles - Predefined scanning strategies with configurable options
"""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ScanProfile:
    name: str
    description: str
    nmap_args: str
    nuclei_args: str
    httpx_args: str
    subfinder_args: str
    timeout: int
    threads: int
    delay: float = 0.0
    verify_results: bool = False
    waf_aware: bool = False
    live_check: bool = True


PROFILES = {
    "stealth": ScanProfile(
        name="stealth",
        description="Low and slow, avoids WAF detection",
        nmap_args="-sT -sV --open -T2 -Pn --max-rate 10 --scan-delay 1s",
        nuclei_args="-severity medium,high,critical -rate-limit 10 -bulk-size 5 -concurrency 3",
        httpx_args="-rate-limit 10 -threads 5 -timeout 10 -retries 3",
        subfinder_args="-all -timeout 60",
        timeout=1200,
        threads=2,
        delay=1.0,
        verify_results=True,
        waf_aware=True,
    ),
    "normal": ScanProfile(
        name="normal",
        description="Balanced speed and thoroughness",
        nmap_args="-sV -sC --open -T3 -Pn",
        nuclei_args="-severity low,medium,high,critical",
        httpx_args="-follow-redirects -status-code -tech-detect",
        subfinder_args="-all",
        timeout=600,
        threads=5,
        delay=0.0,
        verify_results=False,
        waf_aware=False,
    ),
    "aggressive": ScanProfile(
        name="aggressive",
        description="Fast and thorough, may trigger WAF",
        nmap_args="-sV -sC -O -A --open -T4 -Pn -p-",
        nuclei_args="-severity low,medium,high,critical -tags sqli,xss,lfi,rce,ssrf",
        httpx_args="-follow-redirects -status-code -tech-detect -content-length -web-server",
        subfinder_args="-all -recursive",
        timeout=900,
        threads=10,
        delay=0.0,
        verify_results=False,
        waf_aware=False,
    ),
    "bugbounty": ScanProfile(
        name="bugbounty",
        description="Optimized for bug bounty programs",
        nmap_args="-sV --open -T3 -Pn --top-ports 1000",
        nuclei_args="-severity medium,high,critical -tags cve,exposure,misconfig",
        httpx_args="-follow-redirects -status-code -tech-detect -title",
        subfinder_args="-all",
        timeout=600,
        threads=5,
        delay=0.2,
        verify_results=True,
        waf_aware=True,
    ),
    "web": ScanProfile(
        name="web",
        description="Web application focused",
        nmap_args="-sV --open -T3 -Pn -p 80,443,8080,8443,3000,5000,8000,9000",
        nuclei_args="-severity low,medium,high,critical -tags tech",
        httpx_args="-follow-redirects -status-code -tech-detect -title -content-type -web-server -screenshot",
        subfinder_args="-all",
        timeout=300,
        threads=5,
        delay=0.0,
        verify_results=False,
        waf_aware=True,
    ),
    "api": ScanProfile(
        name="api",
        description="API endpoint discovery and testing",
        nmap_args="-sV --open -T3 -Pn -p 80,443,3000,5000,8000,8080,8443,9000",
        nuclei_args="-severity medium,high,critical -tags api,exposure",
        httpx_args="-follow-redirects -status-code -json -content-type",
        subfinder_args="-all",
        timeout=300,
        threads=3,
        delay=0.3,
        verify_results=True,
        waf_aware=True,
    ),
    "recon": ScanProfile(
        name="recon",
        description="Maximum recon, enumerate everything",
        nmap_args="-sV -sC --open -T3 -Pn",
        nuclei_args="-severity info,low,medium,high,critical",
        httpx_args="-follow-redirects -status-code -tech-detect -title -content-length -web-server -cdn -ipv4 -ipv6",
        subfinder_args="-all -recursive",
        timeout=900,
        threads=8,
        delay=0.0,
        verify_results=False,
        waf_aware=False,
    ),
}


def get_profile(name: str) -> ScanProfile:
    return PROFILES.get(name, PROFILES["normal"])


def list_profiles() -> dict:
    return {name: p.description for name, p in PROFILES.items()}


def parse_scan_args(args: str) -> dict:
    result = {"target": "", "profile": "normal", "extra_args": "", "flags": {}}

    parts = args.split()
    i = 0
    while i < len(parts):
        part = parts[i]
        if part == "--profile" and i + 1 < len(parts):
            result["profile"] = parts[i + 1]
            i += 2
        elif part == "--threads" and i + 1 < len(parts):
            try:
                result["flags"]["threads"] = int(parts[i + 1])
            except ValueError:
                pass
            i += 2
        elif part == "--timeout" and i + 1 < len(parts):
            try:
                result["flags"]["timeout"] = int(parts[i + 1])
            except ValueError:
                pass
            i += 2
        elif part == "--delay" and i + 1 < len(parts):
            try:
                result["flags"]["delay"] = float(parts[i + 1])
            except ValueError:
                pass
            i += 2
        elif part == "--waf":
            result["flags"]["waf"] = True
            i += 1
        elif part == "--live":
            result["flags"]["live"] = True
            i += 1
        elif part == "--no-live":
            result["flags"]["live"] = False
            i += 1
        elif part == "--no-verify":
            result["flags"]["no_verify"] = True
            i += 1
        elif not part.startswith("-"):
            result["target"] = part
            i += 1
        else:
            result["extra_args"] += f" {part}"
            if i + 1 < len(parts) and not parts[i + 1].startswith("-"):
                result["extra_args"] += f" {parts[i + 1]}"
                i += 2
            else:
                i += 1

    return result
