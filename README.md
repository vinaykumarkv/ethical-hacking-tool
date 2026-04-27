# 🔒 Ethical Hacking Tool

> **Authorized Penetration Testing Framework**  
> Built-in scope enforcement, tamper-evident audit logging, and safe-only vulnerability detection.

[![Python](https://img.shields.io/badge/python-3.13%2B-blue)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Nmap](https://img.shields.io/badge/nmap-required-orange)](https://nmap.org)

---

## 📋 Table of Contents

- [Features](#-features)
- [Screenshots](#-screenshots)
- [Installation](#-installation)
- [Usage](#-usage)
  - [Web Dashboard](#web-dashboard-recommended)
  - [CLI Mode](#cli-mode)
  - [Programmatic API](#programmatic-api)
- [Scan Modules](#-scan-modules)
- [Reports](#-reports)
- [Project Structure](#-project-structure)
- [Legal Notice](#-legal-notice)

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔐 **Scope Enforcement** | Hard-blocks unauthorized targets before any packet is sent |
| 📋 **Audit Chain** | Cryptographically hashed, append-only logs for legal compliance |
| ⏱️ **Rate Limiting** | Configurable delays to prevent accidental DoS |
| 🌐 **Port Scanner** | Nmap-based TCP scanning with insecure protocol detection |
| 🌍 **Web Scanner** | Security header checks, TLS version validation, banner disclosure |
| 🔍 **Subdomain Enum** | DNS brute-forcing with 3 built-in wordlist sizes |
| 🔌 **API Fuzzer** | Discovers hidden endpoints (`/api`, `/swagger`, `/.env`, `/actuator`) |
| 📊 **CVSS v3.1** | Auto-calculates severity scores for every finding |
| 📄 **Reports** | JSON, Markdown, and professional HTML with executive summary |
| 🖥️ **Web Dashboard** | Streamlit-based interactive UI |

---

## 📸 Screenshots

*Dashboard showing scan results with severity distribution charts and filterable findings.*

---

## 🚀 Installation

### Prerequisites

- **Python 3.13+**
- **Nmap** (the actual program, not just the Python wrapper)

**Install Nmap:**

| OS | Command |
|----|---------|
| Windows | [Download installer](https://nmap.org/download.html) → Check "Add to PATH" |
| macOS | `brew install nmap` |
| Ubuntu/Debian | `sudo apt install nmap` |

Verify Nmap is accessible:
```bash
nmap --version
```

### Setup

```bash
# Clone or navigate to project
cd Ethical-Hacking-Tool

# Sync dependencies with uv
uv sync
```

---

## 🎮 Usage

### Web Dashboard (Recommended)

Launch the interactive Streamlit dashboard:

```bash
uv run streamlit run src/ethical_hacking_tool/ui.py
```

Open your browser to **http://localhost:8501**

**Dashboard tabs:**
- **🚀 Scan** — Run network, web, subdomain, or API scans
- **📊 Results** — Filterable findings with severity bar charts
- **📄 Reports** — Generate and download Markdown, JSON, or HTML reports
- **📋 Audit Log** — View tamper-evident hashed logs

### CLI Mode

```bash
# Run entry point
uv run ethical-scan

# Or as a module
uv run python -m ethical_hacking_tool
```

### Programmatic API

```python
from ethical_hacking_tool.core import Config, EthicalScanner

config = Config(
    AUTHORIZED_TARGETS=[
        "192.168.1.0/24",      # CIDR range
        "client-site.com",      # Domain
        "127.0.0.1",            # localhost for testing
    ],
    ENGAGEMENT_ID="PT-2026-0427",
    RATE_LIMIT_DELAY=0.5,
    TIMEOUT=5,
    WORDLIST_SIZE="medium",     # small | medium | large
)

scanner = EthicalScanner(config)

# Network scan
scanner.run_network_scan("192.168.1.10", ports="22,80,443,8080")

# Web scan
scanner.run_web_scan("https://client-site.com")

# Subdomain enumeration
scanner.run_subdomain_enum("client-site.com")

# API endpoint fuzzing
scanner.run_api_fuzz("https://client-site.com")

# Generate professional HTML report
scanner.generate_html_report("client-site.com")
```

---

## 🔬 Scan Modules

### Port Scanner
Detects open TCP ports, service versions, and flags insecure protocols (Telnet, FTP).

```python
scanner.run_network_scan("127.0.0.1", ports="1-1000")
```

| Output | Severity |
|--------|----------|
| Open ports | INFO |
| Insecure protocols (Telnet/FTP) | HIGH |

### Web Scanner
Checks for missing security headers, deprecated TLS versions, and server banner disclosure.

```python
scanner.run_web_scan("https://example.com")
```

| Finding | Severity |
|---------|----------|
| Missing HSTS | HIGH |
| Missing CSP / X-Frame-Options / X-Content-Type-Options | MEDIUM |
| Deprecated TLS (1.0/1.1/SSL) | CRITICAL |
| Server banner disclosure | LOW |

### Subdomain Enumerator
DNS brute-forcing with built-in wordlists.

```python
scanner.run_subdomain_enum("example.com")
```

| Wordlist Size | Entries |
|---------------|---------|
| small | ~35 |
| medium | ~75 |
| large | ~130 |

### API Fuzzer
Discovers common API endpoints, documentation pages, and exposed configuration files.

```python
scanner.run_api_fuzz("https://example.com")
```

| Endpoint Type | Severity |
|---------------|----------|
| `/.env`, `/.git/config`, `/config.json` | CRITICAL |
| `/admin`, `/actuator/*`, `/management` | HIGH |
| `/api`, `/swagger`, `/graphql` | INFO |
| `/health`, `/metrics`, `/robots.txt` | INFO |

---

## 📄 Reports

Three report formats are generated for every scan:

| Format | Purpose | Location |
|--------|---------|----------|
| **JSON** | Machine-readable, CI/CD integration | `reports/<engagement_id>/findings_*.json` |
| **Markdown** | Human-readable documentation | `reports/<engagement_id>/report_*.md` |
| **HTML** | Professional printable report with charts | `reports/<engagement_id>/report_*.html` |

### HTML Report Features
- Dark-themed, print-friendly design
- Executive summary with severity distribution bar chart
- CVSS v3.1 scores and vectors per finding
- Categorized by: network, web, subdomain, api

---

## 🏗️ Project Structure

```
Ethical-Hacking-Tool/
├── pyproject.toml                          # Project config & dependencies
├── README.md                               # This file
├── src/
│   └── ethical_hacking_tool/
│       ├── __init__.py                     # Package init
│       ├── __main__.py                     # CLI entry point
│       ├── core.py                         # All scanning engines
│       ├── ui.py                           # Streamlit dashboard
│       └── templates/
│           └── report.html                 # Jinja2 HTML report template
└── reports/                                # Generated reports & audit logs
    └── <engagement_id>/
        ├── findings_*.json
        ├── report_*.md
        ├── report_*.html
        └── audit_*.log
```

---

## ⚠️ Legal Notice

**Use this tool ONLY against systems you have explicit, written authorization to test.**

Unauthorized access to computer systems is illegal under:
- **United States**: Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030
- **European Union**: Directive on attacks against information systems (2013/40/EU)
- **United Kingdom**: Computer Misuse Act 1990
- **India**: Information Technology Act, 2000 (Section 66)
- **And similar laws worldwide**

The authors and contributors assume **no liability** for misuse of this tool. Always:
1. Obtain a signed **Rules of Engagement (RoE)** document
2. Define exact IP ranges, domains, and time windows
3. Provide emergency contact information to the client
4. Maintain professional liability insurance

---

## 🤝 Contributing

Contributions are welcome. Please ensure:
- All scans are **passive/safe** (no exploitation)
- Scope enforcement cannot be bypassed
- Audit logs remain tamper-evident
- Code passes `ruff` linting and `mypy` type checking

```bash
uv sync --extra dev
uv run ruff check src/
uv run mypy src/
```

---

## 📜 License

MIT License — See [LICENSE](LICENSE) for details.

---

<div align="center">
  <sub>Built for ethical security professionals. Use responsibly.</sub>
</div>
