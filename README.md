# Super Robot Castle Guard - AI Security Agent

An autonomous AI Security Agent built with LangGraph that performs comprehensive security audits on web applications and local source code, acting as an ethical hacker (White Hat) to identify vulnerabilities before malicious actors do.

## Features

- **Path/URL Input** - Scan live web apps via URL or local source code directories
- **Attack Simulation** - Automated Penetration Testing (DAST & SAST)
- **Zero-Day Logic** - LLM-powered analysis to identify logic flaws and unpatched vulnerabilities
- **Protocol Advice** - OWASP-recommended security fixes (HTTPS, CSP, Input Validation, etc.)
- **Corporate Scale** - Built to handle both small apps and enterprise-level portals

## Quick Start

### 1. Clone & Setup
```bash
cd super-robot-castle-guard
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure Environment
Copy `.env.example` to `.env` and add your NVIDIA API key:
```bash
cp .env.example .env
```
Edit `.env`:
```
NVIDIA_API_KEY=your_nvidia_api_key_here
SCAN_TIMEOUT=30
LOG_LEVEL=INFO
```

### 3. Run a Scan
```bash
# Scan a live website
python main.py https://example.com

# Scan local source code
python main.py /path/to/your/project
```

## Project Structure

```
super-robot-castle-guard/
├── src/
│   ├── state.py              # LangGraph State definition
│   ├── graph.py              # LangGraph workflow compilation
│   ├── nodes/                # Graph node implementations
│   └── utils/                # Logging, LLM helper, scanners
├── tests/                    # Unit and integration tests
├── main.py                   # CLI entry point
├── requirements.txt          # Python dependencies
└── .env.example              # Environment variables template
```

## How It Works

1. **Input Validation** - Validates target URL or local path
2. **Reconnaissance** - Crawls endpoints, identifies tech stack, maps the attack surface
3. **Vulnerability Scanning** - Checks for injections, missing security headers, and logic flaws
4. **Report Generation** - Produces structured findings with OWASP-aligned fix recommendations

## Success Criteria

- Finds at least one vulnerability (bug) not previously known
- Provides clear, actionable fix instructions
- Operates ethically without damaging the target
- Scales from small apps to enterprise portals

## CI/CD

GitHub Actions workflow (`.github/workflows/main.yml`) runs linting (flake8), formatting checks (black), and tests (pytest) on every push and pull request.

## License

MIT
