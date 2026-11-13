"""Tool decision engine: determines follow-up tools based on findings.

Implements chain rules and confidence-gated decisions.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("orchestrator")

# Chain rules: source_tool -> list of (condition_fn, next_tool, rationale)
# condition_fn receives (tool_name, findings, raw_output) and returns bool.

ChainRule = Tuple[
    str,                                           # next tool
    str,                                           # rationale
]


def _has_open_ports(findings: List[Dict], raw_output: str) -> bool:
    """Check if nmap/masscan found open ports."""
    for f in findings:
        if f.get("state") == "open":
            return True
    # nmap: "80/tcp open"; masscan: "Discovered open port 80/tcp on 1.2.3.4"
    return bool(re.search(r"\d+/(tcp|udp)\s+open|open port \d+/(tcp|udp)", raw_output))


def _has_web_service(findings: List[Dict], raw_output: str) -> bool:
    """Check if findings include HTTP/HTTPS services."""
    web_keywords = {"http", "https", "apache", "nginx", "httpd", "iis", "tomcat", "lighttpd"}
    for f in findings:
        svc = (f.get("service") or "").lower()
        ver = (f.get("version") or "").lower()
        if any(kw in svc or kw in ver for kw in web_keywords):
            return True
    return bool(re.search(r"(http|https|apache|nginx|httpd)", raw_output, re.IGNORECASE))


def _has_directories(findings: List[Dict], raw_output: str) -> bool:
    """Check if gobuster/ffuf found directories or paths."""
    if findings:
        return True
    return bool(re.search(r"Status:\s*(200|301|302|403)", raw_output))


def _has_web_vulns(findings: List[Dict], raw_output: str) -> bool:
    """Check if nikto found web vulnerabilities."""
    vuln_keywords = ["vulnerability", "vuln", "injection", "xss", "sql", "osvdb", "cve"]
    for f in findings:
        detail = (f.get("detail") or "").lower()
        if any(kw in detail for kw in vuln_keywords):
            return True
    return bool(re.search(r"(OSVDB|CVE-|vulnerability|injection)", raw_output, re.IGNORECASE))


def _has_forms_or_params(findings: List[Dict], raw_output: str) -> bool:
    """Check if findings suggest injectable forms/parameters."""
    form_keywords = ["form", "parameter", "input", "login", "search", "query"]
    for f in findings:
        detail = (f.get("detail") or "").lower()
        if any(kw in detail for kw in form_keywords):
            return True
    return bool(re.search(r"(form|parameter|login|input)", raw_output, re.IGNORECASE))


def _has_auth_endpoints(findings: List[Dict], raw_output: str) -> bool:
    """Check if findings suggest authentication endpoints."""
    auth_keywords = ["login", "auth", "signin", "password", "credential", "admin"]
    for f in findings:
        detail = (f.get("detail") or "").lower()
        if any(kw in detail for kw in auth_keywords):
            return True
    return bool(re.search(r"(login|auth|signin|admin)", raw_output, re.IGNORECASE))


def _has_output(_findings: List[Dict], raw_output: str) -> bool:
    return bool((raw_output or "").strip())


def _has_urls(findings: List[Dict], raw_output: str) -> bool:
    return bool(re.search(r"https?://\S+", raw_output or ""))


def _has_host_ports(findings: List[Dict], raw_output: str) -> bool:
    """naabu-style `host:port` lines."""
    return bool(re.search(r"^\S+:\d{1,5}\s*$", raw_output or "", re.M))


def _always(_findings: List[Dict], _raw: str) -> bool:
    return True


def _has_subdomains(findings: List[Dict], raw_output: str) -> bool:
    """Check if a subdomain-enum tool produced hostnames."""
    for f in findings:
        if f.get("type") == "subdomain" or f.get("host"):
            return True
    return bool(re.search(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", raw_output, re.IGNORECASE))


def _has_live_http(findings: List[Dict], raw_output: str) -> bool:
    """httpx/curl found a live HTTP endpoint."""
    for f in findings:
        if f.get("status_code") in (200, 301, 302, 401, 403):
            return True
    return bool(re.search(r"\[(?:200|301|302|401|403)\]|HTTP/[\d.]+ (?:200|301|302)", raw_output))


def _has_tls_issue(findings: List[Dict], raw_output: str) -> bool:
    return bool(re.search(r"(vulnerable|heartbleed|breach|sweet32|poodle|weak cipher)", raw_output, re.IGNORECASE))


def _is_wordpress(findings: List[Dict], raw_output: str) -> bool:
    return bool(re.search(r"(wordpress|wp-content|wp-login|wp-json)", raw_output, re.IGNORECASE))


# Tool chain definitions: source_tool -> [(condition_fn, next_tool, rationale)].
# All next-tools are literal registry names — no model picks these, so the
# chain can never branch to a tool that does not exist.
TOOL_CHAINS: Dict[str, List[Tuple[Any, str, str]]] = {
    # --- recon: ports ---
    "masscan": [
        (_has_open_ports, "nmap", "Masscan found open ports — running nmap for service detection"),
    ],
    "nmap": [
        (_has_web_service, "nikto", "Open web service detected — scanning for vulnerabilities"),
        (_has_open_ports, "gobuster", "Open ports found — enumerating directories"),
    ],
    # --- recon: subdomains/OSINT -> probe what's alive ---
    "subfinder": [
        (_has_subdomains, "httpx", "Subdomains found — probing which are live"),
    ],
    "amass": [
        (_has_subdomains, "httpx", "Assets discovered — probing which are live"),
    ],
    "subdominator": [
        (_has_subdomains, "httpx", "Subdomains found — probing for live hosts"),
    ],
    "theharvester": [
        (_has_subdomains, "httpx", "Hosts harvested — probing which respond"),
    ],
    "httpx": [
        (_has_live_http, "nikto", "Live web host found — scanning for web vulnerabilities"),
    ],
    # --- web enumeration ---
    "gobuster": [
        (_has_directories, "ffuf", "Directories found — fuzzing for hidden endpoints"),
        (_has_directories, "gitleaks", "Directories found — scanning for exposed secrets"),
    ],
    "ffuf": [
        (_has_directories, "nuclei", "Endpoints found — running template-based CVE scan"),
    ],
    "nikto": [
        (_is_wordpress, "wpscan", "WordPress detected — running WordPress vulnerability scan"),
        (_has_web_vulns, "sqlmap", "Web vulnerabilities found — testing for SQL injection"),
        (_has_auth_endpoints, "hydra", "Auth endpoints found — testing credentials"),
        (_has_web_vulns, "nuclei", "Vulnerabilities found — running template-based scan"),
    ],
    # --- vuln scanning -> exploit lookup ---
    "nuclei": [
        (_has_web_vulns, "searchsploit", "CVEs detected — searching Exploit-DB for known exploits"),
    ],
    "wapiti": [
        (_has_web_vulns, "sqlmap", "Injection points found — confirming SQL injection"),
    ],
    "wpscan": [
        (_has_web_vulns, "searchsploit", "WordPress CVEs found — searching for exploits"),
    ],
    "testssl": [
        (_has_tls_issue, "nuclei", "TLS weakness found — running CVE templates"),
    ],
    # --- attack-surface mapping ---
    "dnsx": [
        (_has_subdomains, "httpx", "Hosts resolve — probing which serve HTTP"),
    ],
    "dnsrecon": [
        (_has_subdomains, "httpx", "DNS records found — probing which hosts serve HTTP"),
    ],
    "naabu": [
        (_has_host_ports, "nmap", "Open ports found — running nmap for service detection"),
    ],
    "katana": [
        (_has_urls, "nuclei", "Endpoints crawled — running template-based scan"),
    ],
    "tlsx": [
        (_has_output, "testssl", "TLS data collected — auditing the TLS configuration"),
    ],
    "wafw00f": [
        (_is_wordpress, "wpscan", "WordPress detected — running WordPress vulnerability scan"),
        (_has_output, "nuclei", "Fingerprint complete — running template-based scan"),
    ],
    "gau": [
        (_has_urls, "katana", "Archived URLs found — crawling the live site for current endpoints"),
    ],
    # --- cracking ---
    "john": [
        (_always, "hashcat", "John completed — running hashcat for additional cracking"),
    ],
}


def decide_next_tools(
    tool_name: str,
    findings: List[Dict],
    raw_output: str,
    confidence: float,
    confidence_threshold: float = 0.75,
) -> List[Dict[str, Any]]:
    """Decide which follow-up tools to run based on current tool's results.

    Returns a list of dicts: [{"tool": str, "rationale": str, "parameters": {}}]
    Only returns the FIRST matching chain rule (to avoid over-branching).
    """
    if confidence < confidence_threshold:
        logger.info(f"Confidence {confidence:.2f} below threshold {confidence_threshold} — stopping chain")
        return []

    chains = TOOL_CHAINS.get(tool_name, [])
    if not chains:
        return []

    for condition_fn, next_tool, rationale in chains:
        try:
            if condition_fn(findings, raw_output):
                logger.info(f"Chain decision: {tool_name} -> {next_tool} ({rationale})")
                return [{
                    "tool": next_tool,
                    "rationale": rationale,
                    "parameters": _build_follow_up_params(tool_name, next_tool, findings, raw_output),
                }]
        except Exception as e:
            logger.warning(f"Chain condition check failed for {tool_name}->{next_tool}: {e}")

    return []


def _build_follow_up_params(
    source_tool: str,
    next_tool: str,
    findings: List[Dict],
    raw_output: str,
) -> Dict[str, Any]:
    """Build parameters for the follow-up tool based on source findings."""
    params: Dict[str, Any] = {}

    if source_tool in ("nmap", "masscan") and next_tool == "nikto":
        # Pass web ports to nikto
        web_ports = []
        for f in findings:
            if f.get("state") == "open":
                svc = (f.get("service") or "").lower()
                if any(kw in svc for kw in ("http", "https", "web")):
                    web_ports.append(f["port"])
        if web_ports:
            params["port"] = web_ports[0]

    elif source_tool == "nmap" and next_tool == "gobuster":
        web_ports = []
        for f in findings:
            if f.get("state") == "open":
                svc = (f.get("service") or "").lower()
                if "http" in svc:
                    web_ports.append(f["port"])
        if web_ports:
            params["port"] = web_ports[0]

    return params
