from __future__ import annotations

import argparse
import html
import os
import re
import secrets
import sys
import threading
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, verify_cache
from .authorization import authorize, is_authorized, list_authorized, revoke
from .dashboard import Theme, launch, _rule, _width
from .env_file import load_env
from .loop import insight_summary, run_savr
from .provider_pool import pool_status
from .report import generate_human_report, generate_sarif_report
from .sandbox import build_image, docker_available, image_exists, sandbox_enabled
from .storage import data_dir, load_run, save_run, safe_run_id
from .tools import is_live_target, run_single_exploit, tool_status

load_env()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dexter", description="Local-first application security assessment CLI")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--target", "-t", action="append", help="Local directory, OpenAPI JSON, or authorized URL")
    parser.add_argument("--target-list", type=Path, help="File containing one target per line")
    parser.add_argument("--instruction", default="")
    parser.add_argument("--instruction-file", type=Path)
    parser.add_argument("--scan-mode", choices=["quick", "standard"], default="standard")
    parser.add_argument("--non-interactive", "-n", action="store_true")
    parser.add_argument("--run-name", default="")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="low",
                         help="Exit 1 only if a finding at or above this severity exists (CI gating). "
                              "'none' always exits 0. Default 'low' matches the old any-finding-fails behavior, "
                              "but never counts an informational notice like an auth-skip marker.")
    parser.add_argument("--timeout", type=int, default=None,
                         help="Cap every tool's own subprocess timeout at this many seconds (DEXTER_TOOL_TIMEOUT). "
                              "Only ever lowers a tool's timeout, never raises it above what the adapter requested.")
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("wakeupdexter", help="Launch the interactive Dexter command center")
    view = subparsers.add_parser("view", help="Open a local run viewer")
    view.add_argument("run", nargs="?")
    view.add_argument("--host", default="127.0.0.1")
    view.add_argument("--port", type=int, default=0)
    view.add_argument("--no-open", action="store_true")
    report = subparsers.add_parser("report", help="Export a run report")
    report.add_argument("run", nargs="?")
    report.add_argument("--format", choices=["json", "markdown", "human", "sarif"], default="markdown")
    report.add_argument("--output", type=Path)
    config = subparsers.add_parser("config", help="Show local configuration location")
    config.add_argument("action", choices=["path"], default="path")
    subparsers.add_parser("auth", help="Show LLM provider/key pool status")
    subparsers.add_parser("tools", help="Show which external security tools are installed")
    authorize_cmd = subparsers.add_parser("authorize", help="Manage authorized targets for live-target tools (Nuclei, Nikto, ZAP, ffuf, sqlmap)")
    authorize_cmd.add_argument("target", nargs="?")
    authorize_cmd.add_argument("--list", action="store_true")
    authorize_cmd.add_argument("--revoke", action="store_true")
    exploit_cmd = subparsers.add_parser("exploit", help="Explicit, separate step for active exploitation tools (never runs from a normal scan)")
    exploit_cmd.add_argument("tool", choices=["sqlmap", "jwt_tool"])
    exploit_cmd.add_argument("target", help="URL+param target for sqlmap, or the JWT string itself for jwt_tool")
    exploit_cmd.add_argument("--param", help="Exact parameter name to test — required for sqlmap, unused by jwt_tool")
    sandbox_cmd = subparsers.add_parser("sandbox", help="Manage the Docker sandbox image used when DEXTER_SANDBOX=1")
    sandbox_cmd.add_argument("action", choices=["build", "status"])
    sandbox_cmd.add_argument("--with-browser", action="store_true", help="Also install Chromium + agent-browser (adds ~20-30 min; skip unless you need browser-driven checks)")
    cache_cmd = subparsers.add_parser("cache", help="Manage the agentic-verify cache (avoids re-spending LLM calls on unchanged findings)")
    cache_cmd.add_argument("action", choices=["status", "clear"])
    subparsers.add_parser("doctor", help="One-shot environment check: Python/Dexter version, installed tools, Docker sandbox, LLM keys, authorized targets")
    return parser


def run_doctor() -> str:
    import sys as _sys
    lines = [f"Dexter {__version__}  (Python {_sys.version.split()[0]})", ""]

    statuses = tool_status()
    installed = sum(1 for s in statuses if s["installed"])
    lines.append(f"Tools: {installed}/{len(statuses)} installed")
    missing = [s["name"] for s in statuses if not s["installed"]]
    if missing:
        lines.append(f"  not found: {', '.join(missing)}")

    lines.append("")
    lines.append(f"Docker sandbox: {'enabled (DEXTER_SANDBOX=1)' if sandbox_enabled() else 'disabled'}")
    lines.append(f"  docker available: {docker_available()}")
    lines.append(f"  image built:      {image_exists()}")

    lines.append("")
    lines.append(pool_status())

    lines.append("")
    authorized = list_authorized()
    lines.append(f"Authorized targets: {len(authorized)}")

    return "\n".join(lines)


def markdown_report(run: dict) -> str:
    counts = {level: sum(f["severity"] == level for f in run["findings"]) for level in ("critical", "high", "medium", "low")}
    lines = [f"# Dexter Security Report: {run['run_id']}", "", f"- Target(s): {', '.join(run['targets'])}", f"- Status: {run['status']}", f"- Findings: {counts}", "", "## Analyst Summary", run.get("summary", "") or "No summary available.", "", "## Findings"]
    for finding in run["findings"]:
        location = f" ({finding['file']}:{finding['line']})" if finding.get("file") else ""
        verification = finding.get("verification", "unverified")
        confidence = finding.get("confidence", 0.5)
        lines.extend([f"### [{finding['severity'].upper()}] {finding['title']}", f"**Category:** {finding['category']}  ", f"**Location:** {location or 'target-level'}  ", f"**Verification:** {verification} (confidence {confidence:.2f})  ", f"**Evidence:** `{finding['evidence']}`", "", finding["description"], "", f"**Remediation:** {finding['remediation']}", ""])
    return "\n".join(lines)


def _markdown_inline(text: str) -> str:
    text = html.escape(text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"`([^`]+?)`", r"<code>\1</code>", text)
    return text


def _markdown_to_html(text: str) -> str:
    """Render the small subset of Markdown the LLM's analyst summary
    actually uses (headers, bold, tables, lists, blockquotes, hr) — kept
    dependency-free rather than pulling in a 'markdown' package, since
    Dexter ships with zero required dependencies."""
    lines = text.splitlines()
    out: list[str] = []
    buf: list[str] = []
    i, n = 0, len(lines)

    def flush() -> None:
        if buf:
            out.append("<p>" + " ".join(_markdown_inline(part.strip()) for part in buf) + "</p>")
            buf.clear()

    def split_row(row: str) -> list[str]:
        row = row.strip()
        row = row[1:] if row.startswith("|") else row
        row = row[:-1] if row.endswith("|") else row
        return [cell.strip() for cell in row.split("|")]

    while i < n:
        stripped = lines[i].strip()

        if not stripped:
            flush()
            i += 1
            continue

        if re.fullmatch(r"[-*_]{3,}", stripped):
            flush()
            out.append("<hr>")
            i += 1
            continue

        header = re.match(r"(#{1,6})\s+(.*)", stripped)
        if header:
            flush()
            level = min(len(header.group(1)) + 2, 6)
            out.append(f"<h{level}>{_markdown_inline(header.group(2))}</h{level}>")
            i += 1
            continue

        if stripped.startswith("|") and i + 1 < n and re.fullmatch(r"[\s:|-]+", lines[i + 1].strip()):
            flush()
            headers = split_row(stripped)
            i += 2
            body: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                body.append(split_row(lines[i].strip()))
                i += 1
            table = ["<table class='md-table'><thead><tr>"]
            table += [f"<th>{_markdown_inline(c)}</th>" for c in headers]
            table.append("</tr></thead><tbody>")
            for row in body:
                table.append("<tr>" + "".join(f"<td>{_markdown_inline(c)}</td>" for c in row) + "</tr>")
            table.append("</tbody></table>")
            out.append("".join(table))
            continue

        if stripped.startswith(">"):
            flush()
            quote: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            out.append("<blockquote>" + " ".join(_markdown_inline(q) for q in quote if q) + "</blockquote>")
            continue

        if re.match(r"[-*]\s+", stripped):
            flush()
            items: list[str] = []
            while i < n and re.match(r"[-*]\s+", lines[i].strip()):
                items.append(re.match(r"[-*]\s+(.*)", lines[i].strip()).group(1))
                i += 1
            out.append("<ul>" + "".join(f"<li>{_markdown_inline(it)}</li>" for it in items) + "</ul>")
            continue

        if re.match(r"\d+\.\s+", stripped):
            flush()
            items = []
            while i < n and re.match(r"\d+\.\s+", lines[i].strip()):
                items.append(re.match(r"\d+\.\s+(.*)", lines[i].strip()).group(1))
                i += 1
            out.append("<ol>" + "".join(f"<li>{_markdown_inline(it)}</li>" for it in items) + "</ol>")
            continue

        buf.append(lines[i])
        i += 1

    flush()
    return "".join(out) if out else "<p>No summary available.</p>"


def serve(run: dict, host: str, port: int, no_open: bool) -> None:
    import json as _json
    token = secrets.token_urlsafe(24)
    run_json = html.escape(_json.dumps(run, indent=2))

    severity_order = ("critical", "high", "medium", "low")
    counts = {level: sum(f["severity"] == level for f in run["findings"]) for level in severity_order}
    badges = "".join(f'<span class="badge {level}">{counts[level]} {level}</span>' for level in severity_order if counts[level])
    badge_html = badges or '<span class="badge clean">clean scan &mdash; no findings</span>'

    def rank(f: dict) -> int:
        return severity_order.index(f["severity"]) if f["severity"] in severity_order else len(severity_order)

    rows = []
    for f in sorted(run["findings"], key=rank):
        location = f"{f['file']}:{f['line']}" if f.get("file") else f.get("evidence", "")
        verification = f.get("verification", "unverified")
        confidence = f.get("confidence", 0.5)
        rows.append(
            f'<tr><td><span class="pill {f["severity"]}">{html.escape(f["severity"])}</span></td>'
            f'<td><div class="finding-title">{html.escape(f["title"])}</div>'
            f'<div class="finding-meta">{html.escape(f.get("category", ""))} &middot; {html.escape(verification)} &middot; conf {confidence:.2f}</div></td>'
            f'<td><code>{html.escape(location)}</code></td>'
            f'<td>{html.escape(f["remediation"])}</td></tr>'
        )
    table_rows = "".join(rows) if rows else '<tr><td colspan="4" class="empty">No findings &mdash; clean scan.</td></tr>'

    summary_text = run.get("summary", "") or "No summary available."
    summary_html = _markdown_to_html(summary_text)

    page = f"""<html>
<head>
<title>Dexter {html.escape(run['run_id'])}</title>
<style>
body {{ font: 15px/1.6 system-ui, sans-serif; max-width: 1100px; margin: 40px auto; padding: 0 20px; color: #1a1a1a; background: #fafafa; }}
h1 {{ font-size: 22px; margin-bottom: 4px; }}
h2 {{ font-size: 17px; margin-top: 32px; }}
.meta {{ color: #666; margin-bottom: 24px; }}
.badges {{ margin-bottom: 24px; }}
.badge {{ display: inline-block; padding: 6px 14px; border-radius: 20px; font-weight: 600; font-size: 13px; margin-right: 8px; }}
.badge.critical, .badge.high {{ background: #fde8e6; color: #b42318; }}
.badge.medium {{ background: #fef0e2; color: #b54708; }}
.badge.low {{ background: #eef2ff; color: #3730a3; }}
.badge.clean {{ background: #e6f4ea; color: #1e7e34; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
td, th {{ padding: 12px 14px; border-bottom: 1px solid #eee; text-align: left; vertical-align: top; }}
th {{ background: #f5f5f5; font-size: 12px; text-transform: uppercase; letter-spacing: 0.03em; color: #666; }}
.pill {{ display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 12px; font-weight: 700; text-transform: uppercase; white-space: nowrap; }}
.pill.critical, .pill.high {{ background: #fde8e6; color: #b42318; }}
.pill.medium {{ background: #fef0e2; color: #b54708; }}
.pill.low {{ background: #eef2ff; color: #3730a3; }}
.finding-title {{ font-weight: 600; margin-bottom: 2px; }}
.finding-meta {{ font-size: 12px; color: #888; }}
.empty {{ text-align: center; color: #888; padding: 30px; }}
.summary-card {{ background: #fff; border-left: 4px solid #3730a3; padding: 16px 20px; border-radius: 0 8px 8px 0; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
.summary-card p {{ margin: 0 0 10px; }}
.summary-card p:last-child {{ margin-bottom: 0; }}
.summary-card h3, .summary-card h4, .summary-card h5, .summary-card h6 {{ margin: 18px 0 8px; color: #1a1a1a; }}
.summary-card h3:first-child, .summary-card h4:first-child {{ margin-top: 0; }}
.summary-card ul, .summary-card ol {{ margin: 0 0 12px; padding-left: 22px; }}
.summary-card li {{ margin-bottom: 4px; }}
.summary-card blockquote {{ margin: 12px 0; padding: 10px 16px; background: #f5f6fb; border-left: 3px solid #3730a3; border-radius: 0 6px 6px 0; }}
.summary-card blockquote p {{ margin: 0; }}
.summary-card hr {{ border: none; border-top: 1px solid #eee; margin: 18px 0; }}
.summary-card code {{ background: #f0f0f0; padding: 1px 5px; border-radius: 4px; font-size: 13px; }}
table.md-table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }}
table.md-table th, table.md-table td {{ border: 1px solid #e5e5e5; padding: 8px 10px; text-align: left; vertical-align: top; }}
table.md-table th {{ background: #f5f5f5; }}
details {{ margin-top: 24px; }}
summary {{ cursor: pointer; color: #666; }}
pre {{ white-space: pre-wrap; background: #fff; padding: 14px; border-radius: 8px; font-size: 12px; overflow-x: auto; }}
</style>
</head>
<body>
<h1>Dexter Security Run</h1>
<p class="meta"><b>{html.escape(run['run_id'])}</b> &middot; {html.escape(', '.join(run['targets']))}</p>
<div class="badges">{badge_html}</div>
<table>
<tr><th>Severity</th><th>Finding</th><th>Location</th><th>Remediation</th></tr>
{table_rows}
</table>
<h2>Analyst Summary</h2>
<div class="summary-card">{summary_html}</div>
<details><summary>Raw run data</summary><pre>{run_json}</pre></details>
</body>
</html>"""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != f"/?token={token}":
                self.send_error(403, "Invalid viewer token")
                return
            body = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_args: object) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{server.server_port}/?token={token}"
    print(f"Dexter viewer: {url}")
    if not no_open:
        threading.Timer(0.15, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nViewer stopped.")
    finally:
        server.server_close()


_live_progress = {"stage": None, "count": 0, "cache_hits": 0}


def _print_stage(name: str) -> None:
    ts = f"{Theme.dim}[{datetime.now().strftime('%H:%M:%S')}]{Theme.reset}"
    if ":" in name:
        stage, detail = name.split(":", 1)
        if stage.upper() == "VERIFY":
            if _live_progress["stage"] != stage:
                _live_progress["stage"], _live_progress["count"], _live_progress["cache_hits"] = stage, 0, 0
            _live_progress["count"] += 1
            if "cache hit" in detail:
                _live_progress["cache_hits"] += 1
            cache_note = f", {_live_progress['cache_hits']} from cache" if _live_progress["cache_hits"] else ""
            line = f"{ts}    {Theme.dim}verifying findings — {_live_progress['count']} checked{cache_note}{Theme.reset}"
            print(f"\r\033[K{line}", end="", flush=True)
            return
        if _live_progress["stage"] is not None:
            print()
            _live_progress["stage"] = None
        print(f"{ts}    {Theme.dim}{detail}{Theme.reset}")
    else:
        if _live_progress["stage"] is not None:
            print()
            _live_progress["stage"] = None
        print(f"{ts} {Theme.red}▸{Theme.reset} {Theme.white}{Theme.bold}{name.upper()}{Theme.reset}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "wakeupdexter":
        return launch()
    if args.command == "view":
        try:
            serve(load_run(args.run), args.host, args.port, args.no_open)
            return 0
        except FileNotFoundError as exc:
            parser.error(str(exc))
    if args.command == "report":
        try:
            run = load_run(args.run)
        except FileNotFoundError as exc:
            parser.error(str(exc))
        if args.format == "json":
            content = __import__("json").dumps(run, indent=2)
        elif args.format == "human":
            content = generate_human_report(run)
        elif args.format == "sarif":
            content = generate_sarif_report(run)
        else:
            content = markdown_report(run)
        if args.output:
            args.output.write_text(content, encoding="utf-8")
            print(args.output)
        else:
            print(content)
        return 0
    if args.command == "config":
        print(data_dir())
        return 0
    if args.command == "auth":
        print(pool_status())
        return 0
    if args.command == "tools":
        for row in tool_status():
            status = "installed" if row["installed"] else "not found"
            print(f"{row['name']:<10} {status:<12} {row['target_kind']}")
            if not row["installed"] and row["install"]:
                print(f"           → install: {row['install']}")
        return 0
    if args.command == "authorize":
        if args.list or not args.target:
            targets = list_authorized()
            print("\n".join(targets) if targets else "No authorized targets yet.")
            return 0
        if args.revoke:
            revoke(args.target)
            print(f"Revoked: {args.target}")
        else:
            authorize(args.target)
            print(f"Authorized: {args.target}")
        return 0
    if args.command == "sandbox":
        if args.action == "status":
            print(f"docker available: {docker_available()}")
            print(f"image built:      {image_exists()}")
            print(f"DEXTER_SANDBOX=1 to enable it for scans once the image is built.")
            return 0
        if args.action == "build":
            extra = " (with browser/Chromium — adds ~20-30 min)" if args.with_browser else ""
            print(f"Building dexter-sandbox image{extra} — can take a few minutes.")
            print("(Docker prints nothing while a step is running, so pauses on heavy steps are normal, not a hang.)\n")
            ok, _ = build_image(on_line=print, with_browser=args.with_browser)
            print("\nBuild succeeded." if ok else "\nBuild FAILED — see output above.")
            return 0 if ok else 1
    if args.command == "doctor":
        print(run_doctor())
        return 0
    if args.command == "cache":
        if args.action == "status":
            entries = len(verify_cache._load())
            print(f"agentic-verify cache: {entries} entr{'y' if entries == 1 else 'ies'} stored")
            print(f"location: {verify_cache._cache_path()}")
            return 0
        if args.action == "clear":
            removed = verify_cache.clear()
            print(f"Cleared {removed} cached verification(s).")
            return 0
    if args.command == "exploit":
        if args.tool == "sqlmap" and not args.param:
            parser.error("sqlmap requires --param (exact parameter name to test — no blind-fuzzing a whole target)")
        try:
            findings = run_single_exploit(args.tool, args.target, args.param or "")
        except (ValueError, RuntimeError) as exc:
            parser.error(str(exc))
        for finding in findings:
            print(f"[{finding.severity.upper()}] {finding.title}\n  evidence: {finding.evidence}")
        return 1 if findings else 0
    if args.timeout is not None:
        os.environ["DEXTER_TOOL_TIMEOUT"] = str(args.timeout)
    targets = list(args.target or [])
    if args.target_list:
        targets.extend(line.strip() for line in args.target_list.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#"))
    if not targets:
        parser.error("at least one --target or --target-list is required")
    instructions = args.instruction
    if args.instruction_file:
        instructions += "\n" + args.instruction_file.read_text(encoding="utf-8")
    for target in targets:
        if is_live_target(target) and not is_authorized(target):
            print(f"Note: {target} is not authorized — live-target tools (Nmap, Nuclei, Nikto, ZAP, ffuf) will be skipped. Run: dexter authorize {target}")
    run_id = safe_run_id(args.run_name or f"run-{datetime.now().strftime('%Y%m%d-%H%M%S')}")
    try:
        run = run_savr(targets, instructions, args.scan_mode, run_id, on_stage=_print_stage)
    except KeyboardInterrupt:
        print("\nScan interrupted — no run was saved. Live-target tools (nuclei, ffuf, etc.) can take several minutes; let them finish or scope the target down if this keeps happening.")
        return 130
    path = save_run(run)
    w = _width()
    print(f"\n{Theme.green}✓{Theme.reset} run saved: {Theme.white}{path}{Theme.reset}")
    print(_rule(w))
    print(f"{Theme.bold}{Theme.white}SUMMARY{Theme.reset}")
    print(insight_summary(run))
    if run.findings:
        print(_rule(w))
        _print_findings_table(run.findings)
    print(_rule(w))
    if not args.non_interactive:
        print(f"full report: {Theme.white}dexter view {run_id}{Theme.reset}")
    return 1 if _exceeds_fail_on(run.findings, args.fail_on) else 0


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _exceeds_fail_on(findings: list, threshold: str) -> bool:
    if threshold == "none":
        return False
    cutoff = SEVERITY_RANK[threshold]
    return any(SEVERITY_RANK.get(f.severity, 0) >= cutoff for f in findings)


VERIFICATION_ICON = {"verified": "✓", "needs-manual-review": "?", "false-positive-suspected": "~"}
VERIFICATION_COLOR = {"verified": Theme.green, "needs-manual-review": Theme.ember, "false-positive-suspected": Theme.dim}


def _print_findings_table(findings: list) -> None:
    ranked = sorted(findings, key=lambda f: (f.cvss or 0, f.confidence), reverse=True)
    counts: dict[str, int] = {}
    for finding in ranked:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    severity_order = ["critical", "high", "medium", "low"]
    summary = "  ".join(
        f"{Theme.sev(level)}{Theme.bold}{counts[level]} {level}{Theme.reset}"
        for level in severity_order if counts.get(level)
    )
    print(f"{Theme.white}{Theme.bold}{len(ranked)} finding(s){Theme.reset}  {summary}\n")

    groups: dict[tuple[str, str], list] = {}
    for finding in ranked:
        groups.setdefault((finding.title, finding.category), []).append(finding)

    sev_width = max(len(f.severity) for f in ranked)
    for (title, _category), group in sorted(groups.items(), key=lambda item: (item[1][0].cvss or 0, item[1][0].confidence), reverse=True):
        lead = group[0]
        sev_color = Theme.sev(lead.severity)
        v_color = VERIFICATION_COLOR.get(lead.verification, Theme.grey)
        v_icon = VERIFICATION_ICON.get(lead.verification, "-")
        sev_tag = f"{sev_color}{lead.severity.upper():<{sev_width}}{Theme.reset}"
        v_tag = f"{v_color}{v_icon} {lead.verification}{Theme.reset}"
        conf_tag = f"{Theme.muted}conf {lead.confidence:.2f}{Theme.reset}"
        count_tag = f"{Theme.muted}×{len(group)} {Theme.reset}" if len(group) > 1 else ""
        print(f"[{sev_tag}] {count_tag}{Theme.white}{title}{Theme.reset}  {v_tag}  {conf_tag}")
        shown = group[:3]
        for finding in shown:
            location = (f"{finding.file}:{finding.line}" if finding.line else finding.file) if finding.file else finding.category
            print(f"   {Theme.dim}{location} — {finding.evidence[:100]}{Theme.reset}")
        remaining = len(group) - len(shown)
        if remaining > 0:
            print(f"   {Theme.muted}+ {remaining} more — see `dexter view` for the full list{Theme.reset}")
        print()


if __name__ == "__main__":
    sys.exit(main())