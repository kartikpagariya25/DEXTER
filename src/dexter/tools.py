from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse
from xml.etree import ElementTree

from .authorization import is_authorized
from .models import Finding
from .progress import Spinner
from . import sandbox

SEVERITY_MAP = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "low",
    "UNDEFINED": "low",
    "UNKNOWN": "low",
}

CONFIDENCE_LABELS = {"HIGH": 0.85, "MEDIUM": 0.6, "LOW": 0.4}


def _severity(value: str | None) -> str:
    return SEVERITY_MAP.get((value or "").upper(), "medium")


def _confidence(value: str | None, default: float = 0.6) -> float:
    return CONFIDENCE_LABELS.get((value or "").upper(), default)


def _auth_skip_finding(tool: str, target: str) -> list[Finding]:
    """A live-target tool was about to run against an unauthorized target.
    Returning an empty list here would make the scan look clean with no
    trace that it was actually skipped — this marker finding makes the skip
    visible in the report instead. loop.py's _verify() recognizes the
    "dexter-guard" source and leaves it untouched (it's a notice, not a
    vulnerability to verify)."""
    return [Finding(
        title=f"{tool} skipped — target not authorized",
        severity="info",
        category="authorization",
        description=f"{target} is not on the authorized-targets list, so {tool} was not run against it.",
        evidence=target,
        remediation=f"Run `dexter authorize {target}` if you have permission to test this target, then re-scan.",
        source="dexter-guard",
        confidence=1.0,
        verification="verified",
    )]


def _parse_json(out: str):
    """Shared json.loads wrapper for tool adapters: returns None on malformed
    output instead of raising, so each adapter can do `if data is None: return
    []` instead of duplicating its own try/except json.JSONDecodeError."""
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def _which(binary: str) -> str | None:
    return shutil.which(binary)


def _effective_timeout(requested: int) -> int:
    """DEXTER_TOOL_TIMEOUT, when set, caps every tool's subprocess timeout —
    useful in CI to keep a single slow tool from blowing the whole job's time
    budget. It only ever lowers the timeout a caller asked for, never raises
    it above what the adapter itself requested."""
    cap = os.environ.get("DEXTER_TOOL_TIMEOUT", "")
    if not cap:
        return requested
    try:
        return min(requested, int(cap))
    except ValueError:
        return requested


def _run(cmd: list[str], timeout: int = 300) -> tuple[int, str, str]:
    """Run a tool command. If a sandbox is active for this run (DEXTER_SANDBOX=1
    and loop.py opened one for the current target), the command is executed
    inside that container instead of on the host — any argument that points
    inside the sandboxed target directory is rewritten to /workspace first.
    Otherwise this behaves exactly as before (host subprocess)."""
    timeout = _effective_timeout(timeout)
    label = cmd[0] if cmd else "tool"
    box = sandbox.get_active()
    if box is not None:
        translated = [sandbox.to_workspace_path(box, arg) for arg in cmd]
        with Spinner(f"{label} (sandboxed)"):
            return box.exec(translated, timeout=timeout)
    try:
        with Spinner(label):
            result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return result.returncode, result.stdout, result.stderr
    except FileNotFoundError:
        return -1, "", "binary not found"
    except subprocess.TimeoutExpired:
        return -2, "", "timed out"
    except (PermissionError, OSError) as exc:
        # Covers cases like a tool binary quarantined by antivirus or blocked
        # by OS policy, which raise PermissionError/OSError rather than
        # FileNotFoundError — without this the whole scan would crash instead
        # of skipping that one tool.
        return -1, "", f"could not launch {label}: {exc}"


def _report_path(name: str) -> tuple[str, Path]:
    """Return (path_for_command, path_for_reading_back).

    Non-sandboxed: both are the same host tempfile path.
    Sandboxed: the command gets a container-side /output/<name> path; the
    read-back path is the host side of that same bind-mounted directory, so
    Dexter can read the file the tool just wrote inside the container.
    """
    box = sandbox.get_active()
    if box is not None:
        return f"/output/{name}", box.output_dir / name
    host_path = Path(tempfile.gettempdir()) / name
    return str(host_path), host_path


def _snippet(path: str | None, line: int | None) -> str:
    if not path or not line:
        return ""
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
        return lines[line - 1].strip()[:300] if 0 < line <= len(lines) else ""
    except OSError:
        return ""


EXCLUDED_DIRS = [".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "site-packages"]


def excluded_dirs() -> list[str]:
    """EXCLUDED_DIRS plus any extra directory names from DEXTER_EXTRA_EXCLUDE_DIRS
    (comma-separated), e.g. DEXTER_EXTRA_EXCLUDE_DIRS=vendor,coverage. Read
    lazily (not baked in at import time) so it still works mid-process and is
    easy to test."""
    extra = os.environ.get("DEXTER_EXTRA_EXCLUDE_DIRS", "")
    extra_dirs = [d.strip() for d in extra.split(",") if d.strip()]
    return EXCLUDED_DIRS + extra_dirs


def run_semgrep(target: str) -> list[Finding]:
    if not _which("semgrep"):
        return []
    exclude_args = []
    for d in excluded_dirs():
        exclude_args += ["--exclude", d]
    _, out, _ = _run(["semgrep", "--config=auto", "--json", "--quiet", "--timeout", "120", *exclude_args, target], timeout=240)
    data = _parse_json(out)
    if data is None:
        return []
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})
        path = r.get("path", target)
        line = r.get("start", {}).get("line")
        cwe_list = metadata.get("cwe") or []
        findings.append(Finding(
            title=extra.get("message", r.get("check_id", "Semgrep finding")).split(".")[0][:120],
            severity=_severity(extra.get("severity")),
            category="Semgrep",
            description=extra.get("message", ""),
            evidence=_snippet(path, line) or r.get("check_id", ""),
            remediation="See the Semgrep rule reference (shortlink in metadata) for the recommended fix.",
            file=path,
            line=line,
            cwe=cwe_list[0].split(":")[0] if cwe_list else None,
            cvss=None,
            source="semgrep",
            confidence=_confidence(metadata.get("confidence"), 0.7),
        ))
    return findings


def _bandit_code(code_lines: list[str]) -> str:
    for raw in reversed(code_lines):
        text = re.sub(r"^\s*\d+\s*", "", raw).strip()
        if text:
            return text[:300]
    return ""


def run_bandit(target: str) -> list[Finding]:
    if not _which("bandit"):
        return []
    _, out, _ = _run(["bandit", "-r", target, "-f", "json", "-q", "-x", ",".join(excluded_dirs())], timeout=180)
    data = _parse_json(out)
    if data is None:
        return []
    findings = []
    for r in data.get("results", []):
        code_lines = (r.get("code", "") or "").strip().splitlines()
        findings.append(Finding(
            title=r.get("issue_text", "Bandit finding")[:120],
            severity=_severity(r.get("issue_severity")),
            category="Bandit",
            description=r.get("issue_text", ""),
            evidence=_snippet(r.get("filename"), r.get("line_number")) or _bandit_code(code_lines),
            remediation=r.get("more_info", "See Bandit documentation for remediation guidance."),
            file=r.get("filename"),
            line=r.get("line_number"),
            cwe=f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe") else None,
            cvss=None,
            source="bandit",
            confidence=_confidence(r.get("issue_confidence"), 0.6),
        ))
    return findings


def run_gitleaks(target: str) -> list[Finding]:
    binary = _which("gitleaks")
    if not binary:
        return []
    cmd_path, read_path = _report_path(f"dexter_gitleaks_{abs(hash(target))}.json")
    _run([binary, "detect", "--source", target, "--no-git", "--report-format", "json", "--report-path", cmd_path, "--exit-code", "0"], timeout=180)
    findings: list[Finding] = []
    if read_path.exists():
        try:
            data = json.loads(read_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = []
        for r in data:
            findings.append(Finding(
                title=f"Secret detected: {r.get('RuleID', 'unknown rule')}",
                severity="high",
                category="Gitleaks",
                description=r.get("Description", "A secret was detected by gitleaks."),
                evidence=(r.get("Match", "") or "")[:200],
                remediation="Rotate the exposed credential immediately and remove it from source (and git history if committed).",
                file=r.get("File"),
                line=r.get("StartLine"),
                cwe="CWE-798",
                cvss=8.1,
                source="gitleaks",
                confidence=0.85,
            ))
        read_path.unlink(missing_ok=True)
    return findings


def run_checkov(target: str) -> list[Finding]:
    # IaC / container misconfiguration — Dockerfile, Kubernetes manifests,
    # Terraform. Checkov auto-detects whichever frameworks are present in
    # the target and silently finds nothing for the rest, so it's safe to
    # run on any file/dir target unconditionally, the same as Semgrep.
    binary = _which("checkov")
    if not binary or not Path(target).is_dir():
        return []
    _, out, _ = _run([binary, "-d", target, "-o", "json", "--compact", "--quiet"], timeout=300)
    data = _parse_json(out)
    if data is None:
        return []
    reports = data if isinstance(data, list) else [data]
    findings: list[Finding] = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        check_type = report.get("check_type", "iac")
        for check in (report.get("results") or {}).get("failed_checks", []) or []:
            line_range = check.get("file_line_range") or [None]
            findings.append(Finding(
                title=(check.get("check_name") or "Infrastructure misconfiguration")[:120],
                severity=_severity(check.get("severity") or "MEDIUM"),
                category=f"Checkov ({check_type})",
                description=check.get("check_name", ""),
                evidence=check.get("resource") or check.get("check_id", ""),
                remediation=check.get("guideline") or f"Review the {check_type} resource against policy {check.get('check_id')} and fix the flagged configuration.",
                file=check.get("file_path"),
                line=line_range[0],
                cwe=None,
                cvss=None,
                source="checkov",
                confidence=0.75,
            ))
    return findings


def run_trivy(target: str) -> list[Finding]:
    binary = _which("trivy")
    if not binary or not Path(target).is_dir():
        return []
    cmd_path, read_path = _report_path(f"dexter_trivy_{abs(hash(target))}.json")
    _run([binary, "fs", "--format", "json", "--scanners", "vuln", "--output", cmd_path, target], timeout=300)
    findings: list[Finding] = []
    if read_path.exists():
        try:
            data = json.loads(read_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        groups: dict[tuple, list[dict]] = {}
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities") or []:
                key = (result.get("Target"), vuln.get("PkgName", "dependency"), vuln.get("InstalledVersion", "?"))
                groups.setdefault(key, []).append(vuln)
        for (target_file, pkg, version), vulns in groups.items():
            vulns.sort(key=lambda v: -rank.get(_severity(v.get("Severity")), 0))
            top = vulns[0]
            fixes = sorted({v["FixedVersion"] for v in vulns if v.get("FixedVersion")})
            fixed = fixes[-1] if fixes else "a patched version"
            ids = [v.get("VulnerabilityID", "") for v in vulns]
            shown = ", ".join(ids[:5]) + (f" +{len(ids) - 5} more" if len(ids) > 5 else "")
            findings.append(Finding(
                title=f"{pkg} {version} has {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}",
                severity=_severity(top.get("Severity")),
                category="Trivy (dependency)",
                description=((top.get("Title") or top.get("Description", ""))[:300] + f" IDs: {shown}").strip(),
                evidence=f"{pkg}@{version} (fixed in {fixed})",
                remediation=f"Upgrade {pkg} to {fixed}.",
                file=target_file,
                line=None,
                cwe=None,
                cvss=None,
                source="trivy",
                confidence=0.9,
            ))
        read_path.unlink(missing_ok=True)
    return findings


def run_nmap(target: str) -> list[Finding]:
    binary = _which("nmap")
    if not binary:
        return []
    if not is_authorized(target):
        return _auth_skip_finding("nmap", target)
    host = urlparse(target).hostname or target
    cmd_path, read_path = _report_path(f"dexter_nmap_{abs(hash(target))}.xml")
    _run([binary, "-T4", "-sV", "--top-ports", "100", "-oX", cmd_path, host], timeout=240)
    findings: list[Finding] = []
    if read_path.exists():
        try:
            root = ElementTree.parse(read_path).getroot()
        except ElementTree.ParseError:
            root = None
        if root is not None:
            for host_el in root.findall("host"):
                addr_el = host_el.find("address")
                addr = addr_el.get("addr") if addr_el is not None else host
                ports_el = host_el.find("ports")
                if ports_el is None:
                    continue
                for port_el in ports_el.findall("port"):
                    state_el = port_el.find("state")
                    if state_el is None or state_el.get("state") != "open":
                        continue
                    service_el = port_el.find("service")
                    service = service_el.get("name") if service_el is not None else "unknown"
                    port_id = port_el.get("portid")
                    protocol = port_el.get("protocol")
                    findings.append(Finding(
                        title=f"Open port {port_id}/{protocol} ({service})",
                        severity="low",
                        category="Nmap (recon)",
                        description=f"Port {port_id}/{protocol} is open on {addr}, running {service}.",
                        evidence=f"{addr}:{port_id} ({service})",
                        remediation="Confirm this service is intended to be exposed to the network; close or firewall it if not.",
                        source="nmap",
                        confidence=0.95,
                    ))
        read_path.unlink(missing_ok=True)
    return findings


ZAP_RISK_MAP = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "low"}
ZAP_CONFIDENCE_MAP = {"Confirmed": 0.95, "High": 0.85, "Medium": 0.6, "Low": 0.4}


def _zap_base_url() -> str:
    return os.environ.get("DEXTER_ZAP_URL", "http://localhost:8080")


def _zap_get(path: str, params: dict[str, str] | None = None, timeout: int = 15) -> dict | None:
    query = dict(params or {})
    api_key = os.environ.get("DEXTER_ZAP_API_KEY", "")
    if api_key:
        query["apikey"] = api_key
    url = f"{_zap_base_url()}{path}"
    if query:
        url += f"?{urllib.parse.urlencode(query)}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception:
        return None


def zap_reachable() -> bool:
    return _zap_get("/JSON/core/view/version/") is not None


def run_zap(target: str) -> list[Finding]:
    # ZAP is a daemon Dexter connects to, not a binary it launches — start it
    # yourself first (zap.sh -daemon, or Docker). See README.
    if not is_authorized(target):
        return _auth_skip_finding("zap", target)
    if not zap_reachable():
        return []

    spider = _zap_get("/JSON/spider/action/scan/", {"url": target})
    if spider and "scan" in spider:
        scan_id = spider["scan"]
        for _ in range(60):  # up to ~2 minutes
            status = _zap_get("/JSON/spider/view/status/", {"scanId": scan_id})
            if status and status.get("status") == "100":
                break
            time.sleep(2)

    if os.environ.get("DEXTER_ZAP_ACTIVE_SCAN") == "1":
        # Active scan sends real attack payloads and can take a long time —
        # opt-in only, same posture as sqlmap/Metasploit being excluded by
        # default. Bounded wait; grabs whatever alerts exist if it overruns.
        ascan = _zap_get("/JSON/ascan/action/scan/", {"url": target})
        if ascan and "scan" in ascan:
            ascan_id = ascan["scan"]
            for _ in range(200):  # up to ~10 minutes
                status = _zap_get("/JSON/ascan/view/status/", {"scanId": ascan_id})
                if status and status.get("status") == "100":
                    break
                time.sleep(3)
    else:
        for _ in range(30):
            remaining = _zap_get("/JSON/pscan/view/recordsToScan/")
            if remaining and remaining.get("recordsToScan") == "0":
                break
            time.sleep(2)

    alerts = _zap_get("/JSON/core/view/alerts/", {"baseurl": target})
    findings: list[Finding] = []
    for a in (alerts or {}).get("alerts", []):
        cweid = a.get("cweid")
        findings.append(Finding(
            title=a.get("alert") or a.get("name", "ZAP finding"),
            severity=ZAP_RISK_MAP.get(a.get("risk"), "medium"),
            category="OWASP ZAP",
            description=a.get("description", ""),
            evidence=a.get("evidence") or a.get("url", target),
            remediation=a.get("solution", "See ZAP's alert reference for remediation guidance.").split("\n")[0][:400],
            source="zap",
            confidence=ZAP_CONFIDENCE_MAP.get(a.get("confidence"), 0.6),
            cwe=f"CWE-{cweid}" if cweid and cweid not in ("-1", "0") else None,
        ))
    return findings


SENSITIVE_PATH_MARKERS = (".env", ".git", "backup", ".sql", "config", "credential", "secret", "private", "id_rsa", ".key", ".htpasswd", ".aws", ".ssh", ".npmrc", "dump")


def _default_wordlist() -> Path:
    return Path(__file__).parent / "wordlists" / "common.txt"


def run_ffuf(target: str) -> list[Finding]:
    binary = _which("ffuf")
    if not binary:
        return []
    if not is_authorized(target):
        return _auth_skip_finding("ffuf", target)
    fuzz_url = target.rstrip("/") + "/FUZZ"
    cmd_path, read_path = _report_path(f"dexter_ffuf_{abs(hash(target))}.json")
    _run([binary, "-u", fuzz_url, "-w", str(_default_wordlist()), "-mc", "200,204,301,302,307,401,403", "-of", "json", "-o", cmd_path, "-s"], timeout=180)
    findings: list[Finding] = []
    if read_path.exists():
        try:
            data = json.loads(read_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        for r in data.get("results", []):
            path = r.get("input", {}).get("FUZZ", "")
            status = r.get("status")
            sensitive = any(marker in path.lower() for marker in SENSITIVE_PATH_MARKERS)
            exposed = status == 200
            if sensitive and exposed:
                severity, confidence = "high", 0.9
                desc = f"Sensitive path /{path} returned HTTP 200 — its contents are directly accessible."
                remediation = "Remove this file from the public web root or block it at the server config immediately."
            elif sensitive:
                severity, confidence = "low", 0.6
                desc = f"Sensitive path /{path} exists (HTTP {status}) but access is currently blocked — contents were not retrieved."
                remediation = "Access is already blocked; no immediate action needed, but confirm the block can't be bypassed (e.g. via alternate paths)."
            elif exposed:
                severity, confidence = "low", 0.6
                desc = f"An unlinked path responded with HTTP {status}."
                remediation = "Confirm this path should be publicly reachable; remove or restrict access if not."
            else:
                severity, confidence = "low", 0.4
                desc = f"An unlinked path responded with HTTP {status} (access blocked, contents not retrieved)."
                remediation = "Informational only — path exists but is not reachable."
            findings.append(Finding(
                title=f"Discovered path: /{path} (HTTP {status})",
                severity=severity,
                category="ffuf (content discovery)",
                description=desc,
                evidence=r.get("url", target),
                remediation=remediation,
                source="ffuf",
                confidence=confidence,
            ))
        read_path.unlink(missing_ok=True)
    return findings


SQLI_CWE = "CWE-89"


def run_sqlmap(target: str, param: str) -> list[Finding]:
    # Deliberately NOT registered in URL_ADAPTERS — a normal `scan` must never
    # trigger real exploitation attempts. Only reachable via an explicit,
    # separate invocation that names the exact parameter to test.
    binary = _which("sqlmap")
    if not binary:
        return []
    if not param:
        raise ValueError("sqlmap requires an explicit parameter name (e.g. --param id) — it does not blind-fuzz a whole target.")
    if not is_authorized(target):
        return _auth_skip_finding("sqlmap", target)

    output_dir = Path(tempfile.gettempdir()) / f"dexter_sqlmap_{abs(hash(target))}"
    _run([binary, "-u", target, "-p", param, "--batch", "--level=1", "--risk=1", f"--output-dir={output_dir}"], timeout=180)

    findings: list[Finding] = []
    log_files = list(output_dir.rglob("log"))
    if not log_files:
        return findings
    text = log_files[0].read_text(encoding="utf-8", errors="ignore")
    if "injection point(s)" not in text:
        return findings  # ran clean, no injectable parameter found

    dbms_match = re.search(r"back-end DBMS:\s*(.+)", text)
    dbms = dbms_match.group(1).strip() if dbms_match else "unknown"

    for block in re.split(r"\n\s*\n", text):
        type_match = re.search(r"Type:\s*(.+)", block)
        title_match = re.search(r"Title:\s*(.+)", block)
        payload_match = re.search(r"Payload:\s*(.+)", block)
        if not (type_match and title_match):
            continue
        findings.append(Finding(
            title=f"SQL injection confirmed ({type_match.group(1).strip()}) on '{param}'",
            severity="critical",
            category="sqlmap (confirmed exploit)",
            description=f"{title_match.group(1).strip()}. Back-end DBMS: {dbms}.",
            evidence=payload_match.group(1).strip() if payload_match else param,
            remediation="Use parameterized queries / prepared statements. Never build SQL via string concatenation of user input.",
            source="sqlmap",
            confidence=0.98,
            verification="verified",
        ))
    return findings


def run_nuclei(target: str) -> list[Finding]:
    binary = _which("nuclei")
    if not binary:
        return []
    if not is_authorized(target):
        return _auth_skip_finding("nuclei", target)
    # Nuclei's default template set is thousands of templates and can take
    # 10-30+ minutes unscoped. Default to critical/high/medium severity only
    # — override with DEXTER_NUCLEI_SEVERITY (e.g. "critical,high,medium,low,info"
    # for the full unscoped run) if you specifically want everything.
    severity = os.environ.get("DEXTER_NUCLEI_SEVERITY", "critical,high,medium")
    cmd = [binary, "-u", target, "-jsonl", "-silent", "-severity", severity, "-rate-limit", "150", "-timeout", "5"]
    _, out, _ = _run(cmd, timeout=300)
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = r.get("info", {})
        findings.append(Finding(
            title=info.get("name", "Nuclei finding"),
            severity=_severity(info.get("severity")),
            category="Nuclei",
            description=info.get("description", ""),
            evidence=r.get("matched-at", target),
            remediation="Review the matched template's reference links for remediation guidance.",
            source="nuclei",
            confidence=0.7,
        ))
    return findings


def run_nikto(target: str) -> list[Finding]:
    binary = _which("nikto")
    if not binary:
        return []
    if not is_authorized(target):
        return _auth_skip_finding("nikto", target)
    _, out, _ = _run([binary, "-h", target, "-Format", "json", "-output", "-"], timeout=300)
    findings = []
    data = _parse_json(out)
    if data is None:
        return findings
    for v in data.get("vulnerabilities", []):
        findings.append(Finding(
            title=(v.get("msg", "Nikto finding") or "Nikto finding")[:120],
            severity="medium",
            category="Nikto",
            description=v.get("msg", ""),
            evidence=v.get("url", target),
            remediation="Review the server configuration flagged by Nikto.",
            source="nikto",
            confidence=0.5,
        ))
    return findings


# ---------------------------------------------------------------------------
# Secrets — trufflehog (complements gitleaks by also scanning git history,
# not just the current working tree)
# ---------------------------------------------------------------------------
def run_trufflehog(target: str) -> list[Finding]:
    binary = _which("trufflehog")
    if not binary:
        return []
    _, out, _ = _run([binary, "filesystem", target, "--json", "--no-update"], timeout=180)
    findings: list[Finding] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        detector = r.get("DetectorName", "unknown")
        file_path = ((r.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem", {}).get("file")
        verified = bool(r.get("Verified"))
        findings.append(Finding(
            title=f"Secret detected: {detector}" + (" (verified live)" if verified else ""),
            severity="critical" if verified else "high",
            category="Trufflehog",
            description=f"Trufflehog matched a {detector} credential pattern" + (
                ", and confirmed it is currently active by testing it against the provider's API."
                if verified else ". Verification against the live provider was not possible/attempted."
            ),
            evidence=(r.get("Redacted") or "")[:200],
            remediation="Rotate the exposed credential immediately and remove it from source and git history.",
            file=file_path,
            line=r.get("line"),
            cwe="CWE-798",
            cvss=9.1 if verified else 8.1,
            source="trufflehog",
            confidence=0.98 if verified else 0.75,
            verification="verified" if verified else "unverified",
        ))
    return findings


# ---------------------------------------------------------------------------
# JS dependency vulnerabilities — retire.js (front-end specific; Trivy covers
# backend/lockfile dependencies but historically has weaker front-end-bundle
# coverage, so both are kept)
# ---------------------------------------------------------------------------
def run_retire(target: str) -> list[Finding]:
    binary = _which("retire")
    if not binary:
        return []
    cmd_path, read_path = _report_path(f"dexter_retire_{abs(hash(target))}.json")
    _run([binary, "--path", target, "--outputformat", "json", "--outputpath", cmd_path, "--exitwith", "0"], timeout=180)
    findings: list[Finding] = []
    if read_path.exists():
        try:
            data = json.loads(read_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        for entry in data.get("data", []):
            file_path = entry.get("file")
            for result in entry.get("results", []):
                component = result.get("component", "unknown component")
                version = result.get("version", "?")
                for vuln in result.get("vulnerabilities", []):
                    identifiers = vuln.get("identifiers", {})
                    cve_list = identifiers.get("CVE") or []
                    findings.append(Finding(
                        title=f"{component} {version} has a known vulnerability" + (f" ({cve_list[0]})" if cve_list else ""),
                        severity=_severity(vuln.get("severity")),
                        category="Retire.js (frontend dependency)",
                        description=identifiers.get("summary", f"{component} {version} matches a known-vulnerable signature."),
                        evidence=f"{component}@{version}" + (f" (fixed below {vuln['below']})" if vuln.get("below") else ""),
                        remediation=f"Upgrade {component} to a patched version" + (f" (>= {vuln['below']})." if vuln.get("below") else "."),
                        file=file_path,
                        cwe="CWE-1104" if not cve_list else None,
                        source="retire.js",
                        confidence=0.85,
                    ))
        read_path.unlink(missing_ok=True)
    return findings


# ---------------------------------------------------------------------------
# Recon enrichment — httpx (liveness + technology fingerprint) and katana
# (crawling). Both are informational/recon-stage tools: they rarely confirm
# a vulnerability by themselves, so findings here stay low-severity context
# unless a discovered path looks sensitive.
# ---------------------------------------------------------------------------
def run_httpx(target: str) -> list[Finding]:
    binary = _which("httpx")
    if not binary:
        return []
    if not is_authorized(target):
        return _auth_skip_finding("httpx", target)
    _, out, _ = _run([binary, "-u", target, "-json", "-silent", "-title", "-tech-detect", "-server"], timeout=60)
    findings: list[Finding] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        tech = ", ".join(r.get("tech", []) or [])
        server = r.get("webserver", "")
        if not (tech or server):
            continue
        findings.append(Finding(
            title="Technology fingerprint",
            severity="low",
            category="httpx (recon)",
            description="Identified server/technology stack; use this to prioritize which CVE feeds and Nuclei templates are relevant.",
            evidence=f"server={server or 'unknown'}; tech={tech or 'none detected'}",
            remediation="Not a vulnerability by itself — remove identifying banners if minimizing fingerprinting surface is a goal.",
            source="httpx",
            confidence=0.9,
            verification="verified",
        ))
    return findings


def run_katana(target: str) -> list[Finding]:
    binary = _which("katana")
    if not binary:
        return []
    if not is_authorized(target):
        return _auth_skip_finding("katana", target)
    _, out, _ = _run([binary, "-u", target, "-jsonl", "-silent", "-depth", "2", "-timeout", "30"], timeout=120)
    findings: list[Finding] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        endpoint = (r.get("request") or {}).get("endpoint", "")
        if not endpoint or not any(marker in endpoint.lower() for marker in SENSITIVE_PATH_MARKERS):
            continue  # only surface crawled paths that look sensitive; the rest is just a sitemap, not a finding
        findings.append(Finding(
            title=f"Crawler discovered a sensitive-looking path: {endpoint}",
            severity="medium",
            category="Katana (crawl)",
            description="This path was reachable via normal crawling and its name suggests it may expose sensitive data or functionality.",
            evidence=endpoint,
            remediation="Confirm this path is intended to be publicly reachable; restrict or remove it if not.",
            source="katana",
            confidence=0.5,
        ))
    return findings


# ---------------------------------------------------------------------------
# JS SAST — eslint, scoped to a small security-relevant ruleset rather than
# a full style/lint pass (which would bury real issues under formatting
# noise and requires the target's own, possibly-absent, eslint config).
# ---------------------------------------------------------------------------
_ESLINT_SECURITY_CONFIG = {
    "env": {"browser": True, "node": True, "es2021": True},
    "parserOptions": {"ecmaVersion": 2021, "sourceType": "module"},
    "rules": {
        "no-eval": "error",
        "no-implied-eval": "error",
        "no-new-func": "error",
        "no-script-url": "error",
    },
}


def run_eslint(target: str) -> list[Finding]:
    binary = _which("eslint")
    if not binary:
        return []
    config_path = Path(tempfile.gettempdir()) / f"dexter_eslintrc_{abs(hash(target))}.json"
    config_path.write_text(json.dumps(_ESLINT_SECURITY_CONFIG), encoding="utf-8")
    _, out, _ = _run([binary, "--no-eslintrc", "-c", str(config_path), "--ext", ".js,.jsx,.ts,.tsx", "--format", "json", target], timeout=180)
    config_path.unlink(missing_ok=True)
    findings: list[Finding] = []
    data = _parse_json(out)
    if data is None:
        return findings
    for file_result in data:
        file_path = file_result.get("filePath")
        for msg in file_result.get("messages", []):
            rule = msg.get("ruleId") or "unknown-rule"
            findings.append(Finding(
                title=f"ESLint security rule violation: {rule}",
                severity="high" if msg.get("severity") == 2 else "medium",
                category="ESLint (security rules)",
                description=msg.get("message", ""),
                evidence=_snippet(file_path, msg.get("line")),
                remediation="Avoid dynamic code execution (eval/Function/setTimeout with strings) — refactor to explicit function references.",
                file=file_path,
                line=msg.get("line"),
                cwe="CWE-95",
                source="eslint",
                confidence=0.75,
            ))
    return findings


# ---------------------------------------------------------------------------
# Structural SAST — ast-grep. Matches code by AST shape rather than text, so
# it catches things a text-regex would miss (e.g. eval() called with
# whitespace/line-breaks/comments in between) and misses less than the
# built-in scanner.py regex rules would on reformatted code. Ships with a
# small built-in pattern set rather than requiring an external rules repo.
# ---------------------------------------------------------------------------
_AST_GREP_PATTERNS: list[tuple[str, str, str]] = [
    # (pattern, language, human title)
    ("eval($X)", "python", "Dynamic code execution via eval()"),
    ("eval($X)", "javascript", "Dynamic code execution via eval()"),
    ("document.write($X)", "javascript", "Unsafe DOM write via document.write()"),
    ("subprocess.call($X, shell=True)", "python", "Shell injection risk via subprocess shell=True"),
]


def run_ast_grep(target: str) -> list[Finding]:
    binary = _which("ast-grep")
    if not binary:
        return []
    findings: list[Finding] = []
    for pattern, lang, title in _AST_GREP_PATTERNS:
        _, out, _ = _run([binary, "run", "--pattern", pattern, "--lang", lang, "--json", target], timeout=60)
        try:
            matches = json.loads(out)
        except json.JSONDecodeError:
            continue
        for m in matches:
            file_path = m.get("file")
            line = ((m.get("range") or {}).get("start") or {}).get("line")
            findings.append(Finding(
                title=title,
                severity="high",
                category="ast-grep (structural)",
                description=f"Structural match for pattern `{pattern}` ({lang}) — matched regardless of formatting/whitespace.",
                evidence=(m.get("text") or "")[:300],
                remediation="Review whether dynamic execution/shell invocation here is necessary; replace with a safer, explicit alternative.",
                file=file_path,
                line=(line + 1) if isinstance(line, int) else None,  # ast-grep lines are 0-indexed
                cwe="CWE-95",
                source="ast-grep",
                confidence=0.7,
            ))
    return findings


# ---------------------------------------------------------------------------
# JWT testing — jwt_tool. Like sqlmap, this is an active-testing tool that
# needs an explicit input (a token) it wasn't handed automatically, so it is
# deliberately NOT registered in FILE_ADAPTERS/URL_ADAPTERS. Only reachable
# via `dexter exploit jwt_tool <token>`.
# ---------------------------------------------------------------------------
def run_jwt_tool(token: str) -> list[Finding]:
    binary = _which("jwt_tool")
    if not binary:
        return []
    if not token:
        raise ValueError("jwt_tool requires an explicit JWT to test (e.g. --token <jwt>).")
    _, out, _ = _run([binary, token, "-M", "pb"], timeout=120)
    findings: list[Finding] = []
    for line in out.splitlines():
        if "vulnerable" not in line.lower():
            continue
        findings.append(Finding(
            title="JWT weakness identified",
            severity="high",
            category="jwt_tool",
            description=line.strip()[:300],
            evidence=line.strip()[:300],
            remediation="Enforce a fixed, strong signing algorithm server-side (reject 'none' and algorithm-confusion attempts) and use a high-entropy secret or asymmetric keys.",
            cwe="CWE-347",
            source="jwt_tool",
            confidence=0.75,
        ))
    return findings


FILE_ADAPTERS: dict[str, Callable[[str], list[Finding]]] = {
    "semgrep": run_semgrep,
    "bandit": run_bandit,
    "gitleaks": run_gitleaks,
    "trivy": run_trivy,
    "trufflehog": run_trufflehog,
    "retire": run_retire,
    "eslint": run_eslint,
    "ast-grep": run_ast_grep,
    "checkov": run_checkov,
}

URL_ADAPTERS: dict[str, Callable[[str], list[Finding]]] = {
    "nuclei": run_nuclei,
    "nikto": run_nikto,
    "nmap": run_nmap,
    "zap": run_zap,
    "ffuf": run_ffuf,
    "httpx": run_httpx,
    "katana": run_katana,
}

ALL_ADAPTERS: dict[str, Callable[[str], list[Finding]]] = {**FILE_ADAPTERS, **URL_ADAPTERS}


def is_url(target: str) -> bool:
    return urlparse(target).scheme in {"http", "https"}


def is_live_target(target: str) -> bool:
    # A URL, or anything that isn't a real local path — covers bare
    # hostnames/IPs (nmap doesn't take a scheme, just a host).
    return is_url(target) or not Path(target).exists()


def is_installed(name: str) -> bool:
    if name == "zap":
        return zap_reachable()
    box = sandbox.get_active()
    if box is not None:
        rc, _, _ = box.exec(["sh", "-c", f"command -v {name}"])
        return rc == 0
    return _which(name) is not None


INSTALL_HINTS = {
    "semgrep": "pip install semgrep",
    "bandit": "pip install bandit",
    "gitleaks": "https://github.com/gitleaks/gitleaks/releases",
    "trivy": "https://github.com/aquasecurity/trivy/releases (or: winget install AquaSecurity.Trivy)",
    "trufflehog": "https://github.com/trufflesecurity/trufflehog/releases",
    "retire": "npm install -g retire",
    "eslint": "npm install -g eslint",
    "ast-grep": "npm install -g @ast-grep/cli",
    "nuclei": "https://github.com/projectdiscovery/nuclei/releases",
    "nikto": "https://github.com/sullo/nikto (Perl-based; needs Strawberry Perl on Windows)",
    "nmap": "https://nmap.org/download.html",
    "zap": "https://www.zaproxy.org/download/ (also needs a running daemon — see README)",
    "ffuf": "https://github.com/ffuf/ffuf/releases",
    "httpx": "https://github.com/projectdiscovery/httpx/releases",
    "katana": "https://github.com/projectdiscovery/katana/releases",
    "sqlmap": "pip install sqlmap",
    "jwt_tool": "git clone https://github.com/ticarpi/jwt_tool",
    "checkov": "pip install checkov",
}


def tool_status() -> list[dict]:
    def kind(name: str) -> str:
        if name in FILE_ADAPTERS:
            return "file/dir"
        if name in EXPLOIT_TOOLS:
            return "exploit-tier (dexter exploit only)"
        if name == "zap":
            return "live URL (requires authorization + a running daemon)"
        return "live host/URL (requires authorization)"

    all_names = list(ALL_ADAPTERS) + list(EXPLOIT_TOOLS)
    return [
        {"name": name, "installed": is_installed(name), "target_kind": kind(name), "install": INSTALL_HINTS.get(name, "")}
        for name in all_names
    ]


def run_adapters(target: str, on_tool: Callable[[str], None] | None = None) -> list[Finding]:
    if Path(target).is_dir():
        adapters = FILE_ADAPTERS
    elif is_live_target(target):
        adapters = URL_ADAPTERS
    else:
        adapters = {}
    findings: list[Finding] = []
    for name, fn in adapters.items():
        if not is_installed(name):
            continue
        if on_tool:
            on_tool(name)
        findings.extend(fn(target))
    return findings


EXPLOIT_TOOLS = {"sqlmap", "jwt_tool"}


def run_single_exploit(name: str, target: str, param: str) -> list[Finding]:
    if name not in EXPLOIT_TOOLS:
        raise ValueError(f"Unknown exploit tool: {name}. Known: {', '.join(EXPLOIT_TOOLS)}")
    if not _which(name):
        raise RuntimeError(f"{name} is not installed or not on PATH.")
    if name == "sqlmap":
        return run_sqlmap(target, param)
    if name == "jwt_tool":
        return run_jwt_tool(target)  # `target` holds the JWT string for this tool
    raise ValueError(f"No dispatcher wired for {name}")


def run_single_adapter(name: str, target: str) -> list[Finding]:
    fn = ALL_ADAPTERS.get(name)
    if not fn:
        raise ValueError(f"Unknown tool: {name}. Known tools: {', '.join(ALL_ADAPTERS)}")
    if not is_installed(name):
        raise RuntimeError(f"{name} is not installed or not on PATH.")
    return fn(target)