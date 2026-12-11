# Changelog

## 1.4.0 (current)
- `dexter doctor` — one-shot environment/tool/Docker/LLM-key pre-flight check
- `--fail-on <severity>` CI gating flag (critical/high/medium/low/none); default no longer fails a build on an info-level auth-skip notice alone
- `dexter report --format sarif` — SARIF 2.1.0 output for GitHub code scanning and other CI tools
- `.dexterignore` file support for the local rule scanner
- `DEXTER_EXTRA_EXCLUDE_DIRS` env var to extend the excluded-directory list without a code change
- `--timeout` / `DEXTER_TOOL_TIMEOUT` to cap every tool's own subprocess timeout
- Secret-finding evidence is now redacted before a run is saved/reported (verification still sees the real value)
- Exact-duplicate findings from one tool are collapsed before correlation
- `scanner.py`'s local-rule excludes now match `tools.py`'s external-adapter excludes (was missing dist/build/site-packages)

## 1.3.1
- Loop-engineering adapters for IaC (Checkov), LLM/agent security, and API security rules
- Agentic ReAct-style Verify stage with read-only codebase tools
- Docker sandbox execution mode (`DEXTER_SANDBOX=1`) for isolated tool runs
- GitHub repo scanning via `--target https://github.com/owner/repo` (no clone, no API rate limits)
- Verify cache keyed by finding fingerprint, persisted across runs
- Multi-key LLM provider pool with per-key rate-limit cooldown and local-LLM fallback
- Analyst summary rendered as markdown in the HTML report viewer
- `wakeupdexter` banner fixes, grouped findings, Windows arg quoting fix

## Earlier
- Initial SAVR loop (Scan -> Analyze -> Verify -> Refine -> Report)
- Core tool adapters (Semgrep, Bandit, Gitleaks, Trivy, Nmap, ZAP, ffuf, sqlmap, Nuclei, Nikto, and others)
- Local regex-based rule scanner for secrets, CORS, XSS, eval/exec, TLS/debug flags
- `dexter` CLI and `wakeupdexter` interactive dashboard
