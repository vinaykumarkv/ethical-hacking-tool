"""Core scanning modules with ethical guardrails."""

import sys
import time
import json
import hashlib
import logging
import ipaddress
import socket
import ssl
import random
import string
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, asdict, field
from urllib.parse import urlparse, urljoin

import requests
import dns.resolver
from jinja2 import Environment, FileSystemLoader, select_autoescape

# Nmap is optional — port scanning fails gracefully if not installed
try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False


# ============================================================================
# DATA MODELS
# ============================================================================

@dataclass
class Config:
    AUTHORIZED_TARGETS: List[str] = field(default_factory=list)
    ENGAGEMENT_ID: str = ""
    RATE_LIMIT_DELAY: float = 1.0
    MAX_THREADS: int = 10
    TIMEOUT: int = 5
    OUTPUT_DIR: str = "./reports"
    WORDLIST_SIZE: str = "small"  # small, medium, large

    def __post_init__(self):
        if self.AUTHORIZED_TARGETS is None:
            self.AUTHORIZED_TARGETS = []


@dataclass
class Finding:
    target: str
    port: Optional[int]
    service: str
    severity: str
    title: str
    description: str
    remediation: str
    evidence: str
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    category: str = "general"  # network, web, subdomain, api


# ============================================================================
# CVSS v3.1 CALCULATOR
# ============================================================================

class CVSSCalculator:
    """Simplified CVSS v3.1 Base Score calculator."""

    SEVERITY_MAP = {
        "CRITICAL": (9.0, 10.0),
        "HIGH": (7.0, 8.9),
        "MEDIUM": (4.0, 6.9),
        "LOW": (0.1, 3.9),
        "INFO": (0.0, 0.0),
    }

    @staticmethod
    def from_finding(title: str, severity: str, description: str) -> Tuple[float, str]:
        """Generate approximate CVSS score and vector from finding metadata."""
        base_score = 5.0
        av = "N"  # Attack Vector: Network
        ac = "L"  # Attack Complexity: Low
        pr = "N"  # Privileges Required: None
        ui = "N"  # User Interaction: None
        s = "U"   # Scope: Unchanged
        c = "N"   # Confidentiality
        i = "N"   # Integrity
        a = "N"   # Availability

        # Adjust based on keywords
        title_lower = title.lower()
        desc_lower = description.lower()

        if "deprecated tls" in title_lower or "sslv2" in title_lower or "sslv3" in title_lower:
            base_score = 9.1
            c, i = "H", "H"
        elif "insecure protocol" in title_lower or "telnet" in title_lower or "ftp" in title_lower:
            base_score = 7.5
            c = "H"
        elif "missing security header" in title_lower:
            base_score = 5.3
            c = "L"
            if "hsts" in title_lower:
                base_score = 6.5
                c = "H"
            elif "csp" in title_lower:
                base_score = 4.3
                c = "L"
        elif "server banner" in title_lower:
            base_score = 2.3
            c = "L"
        elif "open port" in title_lower:
            base_score = 0.0
        elif "subdomain" in title_lower:
            base_score = 4.0
            c = "L"
        elif "api" in title_lower and "exposed" in title_lower:
            base_score = 6.1
            c, i = "L", "L"

        # Override by explicit severity
        if severity == "CRITICAL":
            base_score = max(base_score, 9.0)
            c, i, a = "H", "H", "H"
        elif severity == "HIGH":
            base_score = max(base_score, 7.5)
            c = "H"
        elif severity == "MEDIUM":
            base_score = max(base_score, 5.0)
            c = "L"
        elif severity == "LOW":
            base_score = max(base_score, 2.0)
        elif severity == "INFO":
            base_score = 0.0

        vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
        return round(base_score, 1), vector


# ============================================================================
# AUDIT LOGGER
# ============================================================================

class AuditLogger:
    def __init__(self, engagement_id: str):
        self.engagement_id = engagement_id
        self.log_file = Path(f"reports/audit_{engagement_id}.log")
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.prev_hash = "0" * 64

        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
            handlers=[
                logging.FileHandler(self.log_file),
                logging.StreamHandler(sys.stdout),
            ],
        )
        self.logger = logging.getLogger("EthicalScanner")
        self._write_chain("SYSTEM", "Audit chain initialized")

    def _hash_entry(self, timestamp: str, action: str, target: str, prev_hash: str) -> str:
        data = f"{timestamp}|{action}|{target}|{prev_hash}"
        return hashlib.sha256(data.encode()).hexdigest()

    def _write_chain(self, action: str, target: str, details: str = ""):
        timestamp = datetime.utcnow().isoformat()
        entry_hash = self._hash_entry(timestamp, action, target, self.prev_hash)
        line = (
            f"[{timestamp}] [{entry_hash[:16]}] ACTION={action} TARGET={target} "
            f"DETAILS={details} PREV={self.prev_hash[:16]}\n"
        )
        self.prev_hash = entry_hash
        with open(self.log_file, "a") as f:
            f.write(line)
        self.logger.info(f"{action} -> {target} {details}")

    def log_scan_start(self, target: str, scan_type: str):
        self._write_chain("SCAN_START", target, f"type={scan_type}")

    def log_finding(self, target: str, severity: str, finding: str):
        self._write_chain("FINDING", target, f"severity={severity} finding={finding}")

    def log_error(self, target: str, error: str):
        self._write_chain("ERROR", target, error)

    def log_scan_end(self, target: str):
        self._write_chain("SCAN_END", target)


# ============================================================================
# SCOPE VALIDATOR
# ============================================================================

class ScopeValidator:
    def __init__(self, authorized_targets: List[str]):
        self.authorized_networks = []
        self.authorized_domains = []

        for target in authorized_targets:
            try:
                self.authorized_networks.append(ipaddress.ip_network(target, strict=False))
            except ValueError:
                self.authorized_domains.append(target.lower())

    def is_authorized(self, target: str) -> bool:
        try:
            ip = ipaddress.ip_address(target)
            for network in self.authorized_networks:
                if ip in network:
                    return True
        except ValueError:
            pass

        target_lower = target.lower()
        for domain in self.authorized_domains:
            if target_lower == domain or target_lower.endswith(f".{domain}"):
                return True

        return False

    def validate_or_die(self, target: str):
        if not self.is_authorized(target):
            print(f"[CRITICAL] Target {target} is NOT in authorized scope. Aborting.")
            print("[CRITICAL] Unauthorized scanning may violate computer fraud laws.")
            sys.exit(1)


# ============================================================================
# PORT SCANNER
# ============================================================================

class PortScanner:
    def __init__(self, config: Config, logger: AuditLogger, scope: ScopeValidator):
        self.config = config
        self.logger = logger
        self.scope = scope
        self.nm = None

        if not NMAP_AVAILABLE:
            logger.logger.warning(
                "[SKIP] python-nmap module not installed. Port scanning disabled."
            )
            return

        try:
            self.nm = nmap.PortScanner()
        except Exception as e:
            logger.logger.warning(
                f"[SKIP] Nmap executable not found in PATH. Port scanning disabled. "
                f"Install Nmap from https://nmap.org/download.html and add it to PATH. Error: {e}"
            )

    def scan(self, target: str, ports: str = "1-1000") -> List[Finding]:
        if self.nm is None:
            print("[WARN] Port scanning unavailable — Nmap is not installed or not in PATH.")
            return []

        self.scope.validate_or_die(target)
        self.logger.log_scan_start(target, "port_scan")

        findings = []
        try:
            time.sleep(self.config.RATE_LIMIT_DELAY)
            self.nm.scan(target, ports, arguments="-sV --open -T3")

            for host in self.nm.all_hosts():
                for proto in self.nm[host].all_protocols():
                    lport = sorted(self.nm[host][proto].keys())
                    for port in lport:
                        state = self.nm[host][proto][port]["state"]
                        service = self.nm[host][proto][port].get("name", "unknown")
                        version = self.nm[host][proto][port].get("version", "")
                        product = self.nm[host][proto][port].get("product", "")

                        if state == "open":
                            finding = Finding(
                                target=host,
                                port=port,
                                service=f"{product} {service}".strip(),
                                severity="INFO",
                                title=f"Open Port: {port}/{proto}",
                                description=f"{proto.upper()} port {port} is open running {product} {service} {version}".strip(),
                                remediation="Review if this port needs to be exposed to the network.",
                                evidence=f"nmap scan result: {state}",
                                category="network",
                            )
                            finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                                finding.title, finding.severity, finding.description
                            )
                            findings.append(finding)

                            if service in ["telnet", "ftp"]:
                                finding = Finding(
                                    target=host,
                                    port=port,
                                    service=service,
                                    severity="HIGH",
                                    title=f"Insecure Protocol Detected: {service.upper()}",
                                    description=f"{service.upper()} transmits data in cleartext and is considered insecure.",
                                    remediation=f"Replace {service.upper()} with encrypted alternative (e.g., SSH/SFTP).",
                                    evidence=f"Service banner indicates {service}",
                                    category="network",
                                )
                                finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                                    finding.title, finding.severity, finding.description
                                )
                                findings.append(finding)
        except Exception as e:
            self.logger.log_error(target, str(e))

        self.logger.log_scan_end(target)
        return findings


# ============================================================================
# WEB SCANNER
# ============================================================================

class WebScanner:
    def __init__(self, config: Config, logger: AuditLogger, scope: ScopeValidator):
        self.config = config
        self.logger = logger
        self.scope = scope
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": "EthicalSecurityScanner/1.0 (Authorized Penetration Test)"}
        )

    def scan(self, url: str) -> List[Finding]:
        parsed = urlparse(url)
        self.scope.validate_or_die(parsed.hostname)
        self.logger.log_scan_start(url, "web_scan")

        findings = []
        try:
            time.sleep(self.config.RATE_LIMIT_DELAY)
            resp = self.session.get(url, timeout=self.config.TIMEOUT, verify=False)

            headers = resp.headers
            security_headers = {
                "Strict-Transport-Security": "HSTS missing - enables SSL stripping attacks",
                "X-Content-Type-Options": "X-Content-Type-Options missing - enables MIME sniffing",
                "X-Frame-Options": "X-Frame-Options missing - enables clickjacking",
                "Content-Security-Policy": "CSP missing - increases XSS impact",
            }

            for header, issue in security_headers.items():
                if header not in headers:
                    severity = "MEDIUM"
                    if header == "Strict-Transport-Security":
                        severity = "HIGH"
                    finding = Finding(
                        target=url,
                        port=443 if parsed.scheme == "https" else 80,
                        service="HTTP",
                        severity=severity,
                        title=f"Missing Security Header: {header}",
                        description=issue,
                        remediation=f"Implement the {header} header in web server configuration.",
                        evidence="Header not present in response",
                        category="web",
                    )
                    finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                        finding.title, finding.severity, finding.description
                    )
                    findings.append(finding)

            if parsed.scheme == "https":
                findings.extend(self._check_ssl(parsed.hostname, parsed.port or 443))

            server = headers.get("Server", "")
            if server:
                finding = Finding(
                    target=url,
                    port=443 if parsed.scheme == "https" else 80,
                    service="HTTP",
                    severity="LOW",
                    title="Server Banner Disclosure",
                    description=f"Server header reveals: {server}",
                    remediation="Configure server to suppress or obfuscate version banners.",
                    evidence=f"Server: {server}",
                    category="web",
                )
                finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                    finding.title, finding.severity, finding.description
                )
                findings.append(finding)

        except requests.exceptions.SSLError as e:
            finding = Finding(
                target=url,
                port=443,
                service="HTTPS",
                severity="HIGH",
                title="SSL/TLS Configuration Error",
                description=str(e),
                remediation="Review and update SSL certificate and configuration.",
                evidence=str(e),
                category="web",
            )
            finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                finding.title, finding.severity, finding.description
            )
            findings.append(finding)
        except Exception as e:
            self.logger.log_error(url, str(e))

        self.logger.log_scan_end(url)
        return findings

    def _check_ssl(self, hostname: str, port: int) -> List[Finding]:
        findings = []
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.config.TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    version = ssock.version()

                    if version in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
                        finding = Finding(
                            target=hostname,
                            port=port,
                            service="HTTPS",
                            severity="CRITICAL",
                            title=f"Deprecated TLS Version: {version}",
                            description=f"The server supports {version} which has known vulnerabilities.",
                            remediation="Disable TLS 1.0/1.1 and SSL. Enable TLS 1.2+ only.",
                            evidence=f"TLS version: {version}",
                            category="web",
                        )
                        finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                            finding.title, finding.severity, finding.description
                        )
                        findings.append(finding)

                    if "TLSv1.3" not in version and "TLSv1.2" not in version:
                        finding = Finding(
                            target=hostname,
                            port=port,
                            service="HTTPS",
                            severity="HIGH",
                            title="Weak TLS Configuration",
                            description="Server does not enforce modern TLS standards.",
                            remediation="Configure server to require TLS 1.2 or higher.",
                            evidence=f"TLS version detected: {version}",
                            category="web",
                        )
                        finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                            finding.title, finding.severity, finding.description
                        )
                        findings.append(finding)
        except Exception as e:
            self.logger.log_error(f"{hostname}:{port}", f"SSL check failed: {e}")
        return findings


# ============================================================================
# SUBDOMAIN ENUMERATOR
# ============================================================================

class SubdomainEnumerator:
    """DNS-based subdomain enumeration with built-in wordlists."""

    WORDLISTS = {
        "small": [
            "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "webdisk",
            "ns2", "cpanel", "whm", "autodiscover", "autoconfig", "ns3", "m", "imap", "test",
            "ns", "blog", "pop3", "dev", "www2", "admin", "forum", "news", "vpn", "ns4",
            "www1", "imap4", "billing", "smtp2", "wp", "api", "support", "mobile", "remote",
        ],
        "medium": [],  # Will extend small
        "large": [],   # Will extend medium
    }

    def __init__(self, config: Config, logger: AuditLogger, scope: ScopeValidator):
        self.config = config
        self.logger = logger
        self.scope = scope
        # Build wordlists
        base = self.WORDLISTS["small"]
        self.WORDLISTS["medium"] = base + [
            "shop", "store", "app", "portal", "secure", "login", "auth", "cdn", "static",
            "assets", "media", "files", "docs", "wiki", "help", "status", "monitor", "grafana",
            "prometheus", "jenkins", "git", "gitlab", "github", "docker", "k8s", "kube",
            "staging", "prod", "production", "uat", "qa", "dev2", "demo", "beta", "alpha",
        ]
        self.WORDLISTS["large"] = self.WORDLISTS["medium"] + [
            "backup", "bak", "old", "v1", "v2", "v3", "2019", "2020", "2021", "2022",
            "2023", "2024", "2025", "internal", "intranet", "extranet", "private",
            "public", "sandbox", "temp", "tmp", "test2", "testing", "staging2", "preview",
            "review", "build", "ci", "cd", "deploy", "release", "artifactory", "nexus",
            "registry", "harbor", "vault", "consul", "etcd", "zookeeper", "kafka",
            "rabbitmq", "redis", "mysql", "postgres", "mongo", "elasticsearch", "db",
            "database", "sql", "phpmyadmin", "adminer", "pma", "webmin", "plesk",
        ]

    def enumerate(self, domain: str) -> List[Finding]:
        self.scope.validate_or_die(domain)
        self.logger.log_scan_start(domain, "subdomain_enum")

        findings = []
        wordlist = self.WORDLISTS.get(self.config.WORDLIST_SIZE, self.WORDLISTS["small"])

        print(f"[*] Enumerating subdomains for {domain} using {len(wordlist)} words...")

        for sub in wordlist:
            subdomain = f"{sub}.{domain}"
            try:
                time.sleep(0.1)  # Rate limit DNS queries
                answers = dns.resolver.resolve(subdomain, "A")
                ips = [str(rdata) for rdata in answers]

                finding = Finding(
                    target=subdomain,
                    port=None,
                    service="DNS",
                    severity="INFO",
                    title=f"Discovered Subdomain: {subdomain}",
                    description=f"Subdomain {subdomain} resolves to {', '.join(ips)}",
                    remediation="Review if this subdomain should be publicly accessible.",
                    evidence=f"DNS A record: {', '.join(ips)}",
                    category="subdomain",
                )
                finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                    finding.title, finding.severity, finding.description
                )
                findings.append(finding)
                self.logger.log_finding(subdomain, "INFO", f"Discovered subdomain: {subdomain}")

            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
                continue
            except Exception as e:
                self.logger.log_error(subdomain, str(e))

        self.logger.log_scan_end(domain)
        print(f"[+] Subdomain enumeration complete. Found {len(findings)} subdomains.")
        return findings


# ============================================================================
# API FUZZER
# ============================================================================

class APIFuzzer:
    """Discover common API endpoints and documentation pages."""

    COMMON_PATHS = [
        "/api", "/api/v1", "/api/v2", "/api/v3", "/api/v4",
        "/swagger", "/swagger-ui", "/swagger.json", "/swagger.yaml",
        "/api-docs", "/api/docs", "/docs", "/redoc",
        "/openapi.json", "/openapi.yaml", "/openapi.yml",
        "/graphql", "/graphiql", "/playground",
        "/health", "/healthz", "/ready", "/live", "/status", "/metrics",
        "/.env", "/.git/config", "/config.json", "/config.yaml",
        "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
        "/admin", "/admin/api", "/manage", "/management",
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/info",
        "/debug", "/trace", "/phpinfo", "/info",
    ]

    def __init__(self, config: Config, logger: AuditLogger, scope: ScopeValidator):
        self.config = config
        self.logger = logger
        self.scope = scope
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "EthicalSecurityScanner/1.0 (Authorized Penetration Test)",
            "Accept": "application/json, text/html, */*",
        })

    def fuzz(self, base_url: str) -> List[Finding]:
        parsed = urlparse(base_url)
        self.scope.validate_or_die(parsed.hostname)
        self.logger.log_scan_start(base_url, "api_fuzz")

        findings = []
        print(f"[*] Fuzzing API endpoints on {base_url}...")

        for path in self.COMMON_PATHS:
            url = urljoin(base_url, path)
            try:
                time.sleep(self.config.RATE_LIMIT_DELAY)
                resp = self.session.get(url, timeout=self.config.TIMEOUT, allow_redirects=False)

                if resp.status_code in [200, 201, 401, 403, 405]:
                    severity = "INFO"
                    if path in ["/.env", "/.git/config", "/config.json", "/config.yaml"]:
                        severity = "CRITICAL"
                    elif path in ["/admin", "/admin/api", "/manage", "/management"]:
                        severity = "HIGH"
                    elif "/actuator" in path:
                        severity = "HIGH"
                    elif resp.status_code == 401:
                        severity = "LOW"

                    finding = Finding(
                        target=url,
                        port=parsed.port or (443 if parsed.scheme == "https" else 80),
                        service="HTTP",
                        severity=severity,
                        title=f"Exposed Endpoint: {path}",
                        description=f"Endpoint {url} returned HTTP {resp.status_code}. This may expose API functionality or sensitive information.",
                        remediation="Review access controls and disable unnecessary endpoints.",
                        evidence=f"HTTP {resp.status_code}, Content-Length: {len(resp.content)}, Server: {resp.headers.get('Server', 'unknown')}",
                        category="api",
                    )
                    finding.cvss_score, finding.cvss_vector = CVSSCalculator.from_finding(
                        finding.title, finding.severity, finding.description
                    )
                    findings.append(finding)
                    self.logger.log_finding(url, severity, f"Exposed endpoint: {path}")

            except Exception as e:
                self.logger.log_error(url, str(e))

        self.logger.log_scan_end(base_url)
        print(f"[+] API fuzzing complete. Found {len(findings)} exposed endpoints.")
        return findings


# ============================================================================
# REPORT GENERATORS
# ============================================================================

class ReportGenerator:
    def __init__(self, engagement_id: str):
        self.engagement_id = engagement_id
        self.output_dir = Path(f"reports/{engagement_id}")
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def _sanitize_filename(self, name: str) -> str:
        invalid = """<>:\\/\\|?*"""
        for ch in invalid:
            name = name.replace(ch, '_')
        name = name.strip(' .')
        if not name:
            name = "untitled"
        return name

    def generate_json(self, findings: List[Finding], target: str):
        safe_target = self._sanitize_filename(target)
        filepath = self.output_dir / f"findings_{safe_target}.json"
        data = {
            "engagement_id": self.engagement_id,
            "generated_at": datetime.utcnow().isoformat(),
            "target": target,
            "findings_count": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
        print(f"[+] JSON report saved: {filepath}")
        return str(filepath)

    def generate_markdown(self, findings: List[Finding], target: str):
        safe_target = self._sanitize_filename(target)
        filepath = self.output_dir / f"report_{safe_target}.md"
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(x.severity, 99))

        md = f"""# Penetration Test Report
**Engagement ID:** {self.engagement_id}  
**Target:** {target}  
**Date:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}  
**Findings:** {len(findings)}

---

"""
        for i, f in enumerate(sorted_findings, 1):
            md += f"""## {i}. {f.title}
- **Severity:** {f.severity}
- **CVSS Score:** {f.cvss_score or 'N/A'} {f.cvss_vector or ''}
- **Category:** {f.category}
- **Service:** {f.service}
- **Port:** {f.port or 'N/A'}
- **Description:** {f.description}
- **Evidence:** `{f.evidence}`
- **Remediation:** {f.remediation}

---

"""
        with open(filepath, "w") as f:
            f.write(md)
        print(f"[+] Markdown report saved: {filepath}")
        return str(filepath)


class HTMLReportGenerator:
    """Generate professional HTML reports using Jinja2 templates."""

    def __init__(self, engagement_id: str):
        self.engagement_id = engagement_id
        self.output_dir = Path(f"reports/{engagement_id}")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        template_dir = Path(__file__).parent / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def _sanitize_filename(self, name: str) -> str:
        invalid = '<>/\\|?*'
        for ch in invalid:
            name = name.replace(ch, '_')
        name = name.strip(' .')
        if not name:
            name = "untitled"
        return name

    def generate(self, findings: List[Finding], target: str, scan_metadata: Dict) -> str:
        safe_target = self._sanitize_filename(target)
        filepath = self.output_dir / f"report_{safe_target}.html"

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(x.severity, 99))

        # Calculate stats
        stats = {
            "total": len(findings),
            "critical": sum(1 for f in findings if f.severity == "CRITICAL"),
            "high": sum(1 for f in findings if f.severity == "HIGH"),
            "medium": sum(1 for f in findings if f.severity == "MEDIUM"),
            "low": sum(1 for f in findings if f.severity == "LOW"),
            "info": sum(1 for f in findings if f.severity == "INFO"),
        }

        template = self.env.get_template("report.html")
        html = template.render(
            engagement_id=self.engagement_id,
            target=target,
            generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            findings=sorted_findings,
            stats=stats,
            metadata=scan_metadata,
        )

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[+] HTML report saved: {filepath}")
        return str(filepath)


# ============================================================================
# MAIN CONTROLLER
# ============================================================================

class EthicalScanner:
    def __init__(self, config: Config):
        self.config = config
        self.logger = AuditLogger(config.ENGAGEMENT_ID)
        self.scope = ScopeValidator(config.AUTHORIZED_TARGETS)
        self.port_scanner = PortScanner(config, self.logger, self.scope)
        self.web_scanner = WebScanner(config, self.logger, self.scope)
        self.subdomain_enum = SubdomainEnumerator(config, self.logger, self.scope)
        self.api_fuzzer = APIFuzzer(config, self.logger, self.scope)
        self.reporter = ReportGenerator(config.ENGAGEMENT_ID)
        self.html_reporter = HTMLReportGenerator(config.ENGAGEMENT_ID)
        self.all_findings: List[Finding] = []

    def run_network_scan(self, target: str, ports: str = "1-1000") -> List[Finding]:
        print(f"\n[*] Starting network scan against {target}")
        findings = self.port_scanner.scan(target, ports)
        self._process_findings(findings, target)
        return findings

    def run_web_scan(self, url: str) -> List[Finding]:
        print(f"\n[*] Starting web scan against {url}")
        findings = self.web_scanner.scan(url)
        self._process_findings(findings, url)
        return findings

    def run_subdomain_enum(self, domain: str) -> List[Finding]:
        print(f"\n[*] Starting subdomain enumeration for {domain}")
        findings = self.subdomain_enum.enumerate(domain)
        self._process_findings(findings, domain)
        return findings

    def run_api_fuzz(self, base_url: str) -> List[Finding]:
        print(f"\n[*] Starting API fuzzing on {base_url}")
        findings = self.api_fuzzer.fuzz(base_url)
        self._process_findings(findings, base_url)
        return findings

    def _process_findings(self, findings: List[Finding], target: str):
        self.all_findings.extend(findings)
        for f in findings:
            self.logger.log_finding(f.target, f.severity, f.title)

        self.reporter.generate_json(findings, target)
        self.reporter.generate_markdown(findings, target)

        print(f"[+] Scan complete. {len(findings)} findings identified.")
        severity_counts = {}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        for sev, count in sorted(
            severity_counts.items(),
            key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(x[0], 99),
        ):
            print(f"    {sev}: {count}")

    def generate_html_report(self, target: str, scan_metadata: Dict = None) -> str:
        if scan_metadata is None:
            scan_metadata = {}
        return self.html_reporter.generate(self.all_findings, target, scan_metadata)
