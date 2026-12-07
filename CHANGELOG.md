# Changelog

## 1.3.1 (current)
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
