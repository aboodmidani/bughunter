# BugHunter

**Made by @Jbril**

> **Disclaimer:** This tool is for authorized security testing only. Only use on systems you have permission to test. Unauthorized scanning is illegal.

Autonomous bug bounty agent with AI-powered recon, WAF detection/bypass, and vulnerability scanning — all in one command.

## Features

- **Full autonomous scan pipeline** — subdomains, ports, vulns, all in one command
- **WAF detection & bypass** — detects Cloudflare/AWS/Akamai, tries 50+ bypass techniques
- **AI-powered analysis** — NVIDIA NIM or Ollama LLM analyzes findings in real-time
- **Workflow engine** — chains tools into intelligent pipelines (detect → bypass → scan)
- **Self-learning** — remembers what bypass techniques work across sessions
- **7 scan profiles** — stealth, normal, aggressive, bugbounty, web, api, recon
- **Interactive chat** — ask the agent questions about findings

## Quick Start

```bash
# 1. Check Python version (3.10+ required)
python3 --version

# 2. Clone and install
git clone https://github.com/aboodmidani/bughunter.git
cd bughunter
pip install -r requirements.txt

# 3. Configure API key
cp .env.example .env
# Edit .env and add your NVIDIA NIM key (get from https://build.nvidia.com/)
# Or use Ollama locally (no API key needed)

# 4. Run
python3 bughunter.py
```

**Required tools** (must be in PATH): `nmap`, `nuclei`, `httpx`, `subfinder`

## How It Works

1. **Detect** — Identifies WAF, selects optimal scan profile
2. **Recon** — Enumerates subdomains, ports, JS secrets, cloud buckets, historical URLs
3. **Analyze** — LLM ranks findings, suggests bypasses, generates report

## Commands

| Command | Description |
|---------|-------------|
| `scan <target> [flags]` | Full autonomous recon + vuln scan |
| `chat <message>` | Ask agent about findings |
| `shell` | Enter continuous chat mode |
| `workflow <name> <target>` | Run automated pipeline |
| `bypass <target>` | Test WAF bypass techniques |
| `nmap/nuclei/httpx <target>` | Individual tool scans |
| `memory` | View agent memory |
| `results` | Show findings summary |
| `report` | Generate JSON + Markdown report |

## Profiles

| Profile | Description |
|---------|-------------|
| `stealth` | Slow, minimal noise, WAF-aware |
| `normal` | Balanced speed and coverage |
| `aggressive` | Fast, comprehensive |
| `bugbounty` | Bug bounty optimized |
| `web` | Web-focused scanning |
| `api` | API endpoint testing |
| `recon` | Reconnaissance only |

## Requirements

- Python 3.10+
- nmap, nuclei, httpx, subfinder (in PATH)
- NVIDIA NIM API key OR local Ollama

## License

MIT
