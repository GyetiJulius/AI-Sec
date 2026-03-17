# AI-Sec Bug Bounty Scanner

A modular, high-performance bug bounty recon and vulnerability scanner for Kali/Linux.

## Features

- Input handling for single domain, multiple domains, or list file
- Resume support with per-target state tracking
- Subdomain enumeration (`subfinder`, optional `assetfinder`)
- Live host detection (`httpx`)
- URL collection (`waybackurls`, `gau`, `katana`)
- Directory discovery (`dirsearch`)
- URL filtering (in-scope + non-static + dedupe)
- Parameter extraction + alive verification
- Endpoint signal intelligence profiling (API/auth/admin/upload/redirect/search)
- Vulnerability scanning (`nuclei`) with JSON/TXT/CSV outputs
- Confidence scoring and ranked findings output
- Iterative autonomous differential rescans
- Decision-driven autonomous routing (non-linear execution)
- LLM-powered coverage critic agent for gap analysis and next-action override (heuristic fallback)
- Final consolidated report agent (`final_report.json` and `final_report.md`)
- Actionable analyst guidance in final report (why no findings + next manual checks)
- Safe active checks (headers, CORS, redirect patterns)
- Optional external security tooling integration (`whatweb`, `wafw00f`)
- LangGraph-based multi-agent pipeline orchestration
- Autonomous AI strategy planning with Groq/Cerebras LLMs
- Optional Tavily web intelligence enrichment
- Deep Agents integration remains enabled and is used automatically on compatible provider/model paths
- Optional webhook notifications
- Built-in Flask web interface
- Real-time web logs and progress bars
- Per-target dashboard with severity/confidence summaries

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Create local environment config:

```bash
cp .env.example .env
```

Install AI autonomy stack (Deep Agents + Groq/Cerebras + Tavily):

```bash
pip install -r requirements-ai.txt
```

Install required external tools on Kali/Linux:

```bash
# Core packages from apt (Kali/Debian)
sudo apt update
sudo apt install -y golang git curl python3 python3-pip whatweb wafw00f

# Go-based recon stack
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest

# Optional
go install github.com/tomnomnom/assetfinder@latest

# dirsearch (if not available through apt)
git clone --depth 1 https://github.com/maurosoria/dirsearch.git /opt/dirsearch
sudo ln -sf /opt/dirsearch/dirsearch.py /usr/local/bin/dirsearch
```

Ensure Go binaries are in PATH:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
```

## Autonomous AI setup

Make sure AI dependencies are installed first:

```bash
pip install -r requirements-ai.txt
```

Set at least one LLM API key:

```bash
export GROQ_API_KEY="..."
# or
export CEREBRAS_API_KEY="..."
```

Optional web intelligence:

```bash
export TAVILY_API_KEY="..."
```

Deep Agents SDK is used for autonomous strategy planning (`create_deep_agent`) and runs with provider-prefixed models (for example `groq:llama-3.3-70b-versatile` or `cerebras:llama-3.3-70b`).

## Usage

Single target:

```bash
python3 scanner.py example.com
```

List of targets:

```bash
python3 scanner.py -l domains.txt
```

Common flags:

```bash
python3 scanner.py -l domains.txt --threads 50 --rate-limit 100 --resume
python3 scanner.py example.com --skip-subfinder --crawl-only
python3 scanner.py example.com --notify-webhook https://example.com/webhook
python3 scanner.py example.com --llm-provider groq --llm-model llama-3.3-70b-versatile
python3 scanner.py -l domains.txt --disable-web-intel
python3 scanner.py -l domains.txt --iterations 2 --min-new-urls 10 --confidence-threshold 0.6
python3 scanner.py example.com --skip-safe-checks
python3 scanner.py example.com --autonomy-cycles 3
```

Web interface:

```bash
python3 web.py
# open http://localhost:8080
```

UI features include:

- Live auto-refresh jobs board
- Real-time log streaming
- Phase/progress bars
- Stop running job action
- Severity/confidence dashboard with top findings

Docker:

```bash
docker compose up --build
# open http://localhost:8080
```

Docker automatically loads `.env` via `env_file`.

## Output structure

```text
output/
  target.com/
    subdomains.txt
    alive_subdomains.txt
    all_urls.txt
    filtered_urls.txt
    params.txt
    alive_params.txt
    findings.json
    findings.txt
    findings.csv
    findings_scored.json
    findings_ranked.csv
    safe_checks.jsonl
    safe_checks_summary.json
    tech_fingerprint.txt
    waf_detection.txt
    endpoint_intel.json
    final_report.json
    final_report.md
    coverage_critic.json
    findings_cycle_1.json
    new_urls_cycle_1.txt
    new_params_cycle_1.txt
    state.json
```

## Notes

- This framework is optimized for automation-first reconnaissance and triage.
- Use only on authorized targets in scope.
- If no LLM credentials are available, planner/critic automatically fall back to deterministic heuristics.
- Deep Agents planner is automatically gated only for provider/model combos that are known to fail tool-calling paths (for example Groq/Cerebras GPT-OSS routes); in those cases direct LLM planning is used.
- Autonomous reloop is capped strictly by `--autonomy-cycles` (critic cannot exceed this cap).
- On per-target runtime failure, scanner still writes `final_report.json` and `final_report.md` with failure status and error details.
