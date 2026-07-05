# BugHunter

Autonomous bug bounty agent with AI-powered recon, vulnerability scanning, and WAF bypass.

## Features

- **Full autonomous scan pipeline** — subdomains, ports, vulns, all in one command
- **WAF detection & bypass** — detects Cloudflare/AWS/Akamai, tries 50+ bypass techniques
- **AI-powered analysis** — NVIDIA NIM or Ollama LLM analyzes findings
- **Workflow engine** — chains tools into intelligent pipelines (detect → bypass → exploit)
- **Self-learning** — remembers what bypass techniques work across sessions
- **7 scan profiles** — stealth, normal, aggressive, bugbounty, web, api, recon
- **Interactive chat** — ask the agent questions about findings

## Quick Start

```bash
# Clone
git clone https://github.com/aboodmidani/bughunter.git
cd bughunter

# Install dependencies
pip install -r requirements.txt

# Configure API key
cp .env.example .env
# Edit .env with your NVIDIA NIM key (or use Ollama)

# Run
python3 bughunter.py
```

## Usage

```
BugHunter: scan example.com --profile stealth
BugHunter: chat what are the most critical findings?
BugHunter: bypass example.com
BugHunter: workflow waf_full example.com
```

### Commands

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

### Scan Profiles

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
- nmap, nuclei, httpx, subfinder (in PATH or configured)
- NVIDIA NIM API key OR local Ollama

## License

MIT
