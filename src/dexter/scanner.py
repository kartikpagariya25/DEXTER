from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from .models import Finding
from .tools import excluded_dirs

TEXT_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs", ".yaml", ".yml", ".json", ".env", ".conf"}
# A file literally named ".env" (or ".env.local", ".env.production", etc.) has
# an EMPTY path.suffix in pathlib — the leading dot is read as "hidden file",
# not an extension — so it's invisible to the check above. Without this,
# the single most common place for real secrets is silently never scanned.
DOTFILE_PREFIXES = (".env",)
DOTFILE_NAMES = {".npmrc", ".dockercfg"}


def _is_scannable(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    name = path.name.lower()
    return name in DOTFILE_NAMES or name.startswith(DOTFILE_PREFIXES)


def _is_dotenv_file(path: Path) -> bool:
    name = path.name.lower()
    return name in DOTFILE_NAMES or name.startswith(DOTFILE_PREFIXES) or path.suffix.lower() == ".env"


def _finding(rule: tuple[re.Pattern[str], str, str, str, str, str, float, float], path: Path, line_number: int, line: str) -> Finding:
    pattern, title, severity, description, remediation, cwe, cvss, confidence = rule
    return Finding(title, severity, "OWASP", description, line.strip()[:500], remediation, str(path), line_number, cwe, cvss, confidence=confidence)


# Trailing float on each rule is base confidence: how reliable this regex is
# at matching a real issue vs. a placeholder/false positive. The verify stage
# in loop.py adjusts this per-finding; this is just the starting point.
#
# The secret-detection rule below is QUOTED-VALUE ONLY, deliberately. An
# earlier, more permissive unquoted-value version correctly caught real
# .env-style `KEY=value` secrets, but applied to regular source code it also
# matched things like `SECRET = os.getenv("...")` and `token=result["x"]` —
# any right-hand expression of 6+ non-space characters before a quote, which
# includes function calls and dict/array access, not just literal values.
# Unquoted matching is still needed for real .env files (they're never
# quoted), so it lives in DOTENV_SECRET_RULE below instead, applied only to
# files that are genuinely .env-style — not to .py/.js/etc source code.
RULES = [
    (re.compile(r"(?i)(password|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"]{3,}['\"]"), "Hard-coded secret", "high", "A credential-like value is embedded in source or config.", "Move the value to a secret manager or environment variable and rotate it.", "CWE-798", 8.1, 0.5),
    (re.compile(r"(?i)\beval\s*\(|child_process\.(exec|execSync)\s*\(|os\.system\s*\("), "Dynamic command execution", "high", "Dynamic execution can become command injection when input is controllable.", "Remove dynamic execution or use an allowlisted argument array with strict validation.", "CWE-78", 9.0, 0.7),
    (re.compile(r"(?i)\b(debug\s*=\s*true|app\.run\([^)]*debug\s*=\s*True)"), "Debug mode enabled", "medium", "Debug configuration may expose stack traces or interactive tooling.", "Disable debug mode outside local development.", "CWE-489", 5.3, 0.9),
    (re.compile(r"(?i)\b(verify=False|rejectUnauthorized\s*:\s*false|ssl[_-]?verify\s*=\s*false)"), "TLS verification disabled", "high", "Disabled certificate verification permits man-in-the-middle attacks.", "Keep certificate verification enabled and install the correct trust chain.", "CWE-295", 7.4, 0.85),
    (re.compile(r"(?i)select\s+.+\s+from\s+.+\+\s*\w+|execute\s*\([^)]*\+"), "Potential SQL injection", "high", "SQL assembled from concatenated input can alter query semantics.", "Use parameterized queries and allowlist dynamic identifiers.", "CWE-89", 9.0, 0.4),
    (re.compile(r"(?i)jwt\.sign\s*\([^,]+,\s*['\"][^'\"]+['\"]"), "Hardcoded JWT signing secret", "high", "The JWT signing secret is a literal string in source instead of a managed secret.", "Load the signing secret from environment variables or a secret manager, and use a high-entropy value.", "CWE-321", 8.3, 0.75),
    (re.compile(r"(?i)(cors\([^)]*origin\s*:\s*['\"]\*['\"]|access-control-allow-origin['\"]?\s*[:=]\s*['\"]\*['\"]|cors\([^)]*origin\s*:\s*true|allow_origin_regex\s*=\s*r?['\"][^'\"]*\.[*+][^'\"]*['\"]|allow_origins\s*=\s*\[?\s*['\"]\*['\"])"), "CORS wildcard / reflected origin", "medium", "Allowing any origin (or matching all origins via an overly broad regex) lets any website make authenticated cross-origin requests.", "Restrict CORS to an explicit allowlist of trusted origins — avoid wildcard origins and broad origin regexes, especially alongside allow_credentials.", "CWE-942", 6.5, 0.7),
    (re.compile(r"dangerouslySetInnerHTML"), "Potential XSS via unescaped HTML rendering", "high", "Rendering unsanitized content directly into the DOM can execute attacker-controlled scripts.", "Sanitize the content (e.g. DOMPurify) before rendering, or avoid raw HTML injection entirely.", "CWE-79", 7.6, 0.55),
    # --- LLM / agentic application security (OWASP Top 10 for LLM Apps) ---
    # Precise provider-prefix match, not a generic "secret" guess — far lower
    # false-positive rate than the catch-all secret rule above, so it earns a
    # higher base confidence and a critical severity (a live LLM key is
    # direct financial exposure, not just a leaked credential).
    (re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,})\b"), "Hardcoded LLM provider API key", "critical", "A literal OpenAI/Anthropic-style API key is embedded in source, letting anyone who reads this code run paid inference or exfiltrate data under this account.", "Move the key to an environment variable or secret manager and rotate it immediately — treat it as already compromised.", "CWE-798", 9.1, 0.9),
    (re.compile(r"(?i)\b(eval|exec)\s*\(\s*(response|completion|llm_output|model_output|agent_output|ai_response|message\.content)\b"), "Unsafe execution of LLM-generated output", "high", "Model/agent output is passed directly into eval/exec, letting a prompt-injected or jailbroken response run arbitrary code.", "Never eval/exec model output. Parse it against a strict schema/allowlist and validate structure before acting on it.", "CWE-94", 8.8, 0.6),
    (re.compile(r"(?i)\b(subprocess\.(run|call|Popen|check_output)|os\.system|child_process\.(exec|spawn))\s*\([^)]*\b(response|completion|llm_output|model_output|agent_output|tool_input|tool_call)\b"), "Agent tool call executes LLM output as a shell command", "high", "A shell/subprocess call is built from model or tool-call output, letting the model (or a prompt injection against it) run arbitrary commands on the host.", "Never pass raw model output to a shell. Use a fixed, allowlisted set of typed tool functions instead of shelling out to model text.", "CWE-78", 9.0, 0.55),
]

# Applied only to genuine .env-style files (see _is_dotenv_file) — these are
# flat KEY=value text, never executable code, so an unquoted-value match here
# can't accidentally hit a function call or expression the way it could in a
# .py/.js file.
DOTENV_SECRET_RULE = (
    re.compile(r"(?i)^[\w.-]*(?:password|secret|api[_-]?key|token)[\w.-]*\s*=\s*(.{3,})$"),
    "Hard-coded secret", "high",
    "A credential-like value is embedded in an environment file.",
    "Move the value to a secret manager and ensure this file is not committed to version control.",
    "CWE-798", 8.1, 0.5,
)


def _dexterignore_patterns(root: Path) -> list[str]:
    """Extra scan-path excludes from a `.dexterignore` file at the target
    root, one glob pattern per line (matched against the file's path
    relative to root), same idea as .gitignore but far simpler — no
    negation, no directory-only markers. Missing file -> no extra patterns."""
    ignore_file = root / ".dexterignore"
    if not ignore_file.is_file():
        return []
    try:
        lines = ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def _dexterignore_matches(rel_posix: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(rel_posix, pattern.rstrip("/") + "/*")
        for pattern in patterns
    )


def scan_source(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    # Shared with tools.py's external-adapter exclude list, so the local
    # rule scanner and Semgrep/Bandit/etc. skip exactly the same directories
    # instead of drifting apart (it used to miss dist/build/site-packages).
    ignored = set(excluded_dirs())
    dexterignore = _dexterignore_patterns(root)
    for path in root.rglob("*"):
        # Check the ignore list and extension BEFORE touching the filesystem
        #  (is_file() below calls stat(), which raises OSError on a broken
        # symlink/junction — e.g. a Linux venv's "lib64 -> lib" symlink is
        # unreadable on Windows with WinError 1920). Filtering by path parts
        # first means a broken link inside an ignored dir like venv/ never
        # reaches stat() at all.
        if any(part in ignored for part in path.parts) or not _is_scannable(path):
            continue
        if dexterignore and _dexterignore_matches(path.relative_to(root).as_posix(), dexterignore):
            continue
        try:
            if not path.is_file():
                continue
        except OSError:
            continue  # unreadable path (broken symlink/junction) — skip it
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        if _is_dotenv_file(path):
            for number, line in enumerate(lines, 1):
                if DOTENV_SECRET_RULE[0].search(line):
                    findings.append(_finding(DOTENV_SECRET_RULE, path, number, line))
                for rule in RULES[1:]:  # skip the general secret rule — DOTENV_SECRET_RULE covers it here
                    if rule[0].search(line):
                        findings.append(_finding(rule, path, number, line))
        else:
            for number, line in enumerate(lines, 1):
                for rule in RULES:
                    if rule[0].search(line):
                        findings.append(_finding(rule, path, number, line))
    return findings


# Path fragments that mark an operation as administrative/internal rather
# than a normal public endpoint — missing auth here is API5 (Broken Function
# Level Authorization), not just an undocumented public operation, so it
# gets a critical severity instead of medium.
ADMIN_PATH_HINTS = ("/admin", "/internal", "/_internal", "/debug", "/management", "/actuator")


def scan_contract(path: Path) -> list[Finding]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    findings: list[Finding] = []

    # API2: Broken Authentication — nothing in the spec requires callers to
    # authenticate at all.
    has_security_scheme = bool((raw.get("components") or {}).get("securitySchemes"))
    if not has_security_scheme and not raw.get("security"):
        findings.append(Finding("No authentication scheme declared for this API", "high", "API security", "The OpenAPI document declares no securitySchemes and no global security requirement — nothing in the spec enforces that callers authenticate.", str(path), "Define a securityScheme (API key, OAuth2 or HTTP bearer) and apply it globally or per-operation.", str(path), None, "CWE-306", 7.5, confidence=0.75))

    # API8: Security Misconfiguration — a server entry served over plaintext.
    for server in raw.get("servers", []):
        url = server.get("url", "")
        if url.startswith("http://"):
            findings.append(Finding("API server declared over plaintext HTTP", "medium", "API security", f"Server entry '{url}' uses http:// instead of https://.", url, "Serve the API only over HTTPS and remove the plaintext server entry.", str(path), None, "CWE-319", 5.9, confidence=0.9))

    # API8: an API-key scheme transmitted via query string ends up in logs,
    # browser history and proxies — should be a header instead.
    for scheme in (raw.get("components") or {}).get("securitySchemes", {}).values():
        if scheme.get("type") == "apiKey" and scheme.get("in") == "query":
            findings.append(Finding("API key accepted as a URL query parameter", "medium", "API security", f"Security scheme '{scheme.get('name', 'apiKey')}' is passed via query string, where it ends up in server logs, browser history and proxies.", str(scheme), "Accept the API key via a header (e.g. Authorization or a custom header) instead of a query parameter.", str(path), None, "CWE-598", 5.3, confidence=0.85))

    for endpoint, methods in raw.get("paths", {}).items():
        is_admin_path = any(hint in endpoint.lower() for hint in ADMIN_PATH_HINTS)
        for method, operation in methods.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete", "options", "head"}:
                continue
            if operation.get("security", raw.get("security")):
                continue
            # API5: Broken Function Level Authorization — an admin/internal
            # operation with no security requirement is a much sharper risk
            # than a generic undocumented public endpoint.
            if is_admin_path:
                findings.append(Finding("Administrative endpoint has no function-level authorization", "critical", "API security", f"{method.upper()} {endpoint} looks like an administrative/internal operation but declares no security requirement.", f"{method.upper()} {endpoint}", "Require a privileged auth scheme (e.g. admin-scoped OAuth2 or mTLS) on this operation and verify the role server-side, not just at the gateway.", str(path), None, "CWE-285", 8.5, confidence=0.8))
            else:
                findings.append(Finding("Undocumented public API operation", "medium", "API security", f"{method.upper()} {endpoint} has no declared security requirement.", "OpenAPI operation lacks a security field.", "Declare the required auth scheme and enforce it server-side.", str(path), None, "CWE-306", 5.3, confidence=0.85))
    return findings


def scan_target(target: str) -> list[Finding]:
    parsed = urlparse(target)
    if parsed.scheme in {"http", "https"}:
        if parsed.scheme == "http":
            return [Finding("Cleartext HTTP target", "medium", "Transport security", "The target uses HTTP and may transmit data without encryption.", target, "Use HTTPS and redirect HTTP to HTTPS.", target, None, "CWE-319", 5.9, confidence=0.95)]
        return []
    path = Path(target).expanduser().resolve()
    if path.is_file() and path.suffix.lower() == ".json":
        return scan_contract(path)
    return scan_source(path) if path.is_dir() else []