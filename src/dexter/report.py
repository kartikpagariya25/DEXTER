from __future__ import annotations

import json
import re
from typing import Any

from .provider_pool import call_llm

HUMAN_SYSTEM_PROMPT = (
    "You are explaining a security scan to someone who is not a security expert — "
    "a manager, a professor, a teammate. Use short sentences and everyday words. "
    "No jargon without a one-line explanation. No CVSS scores, no CWE codes. "
    "Structure: 1) one paragraph, what this means overall and how worried to be, "
    "2) the most important issues in plain language and why they matter, "
    "3) what to do about it, in order. Do not invent findings that weren't given to you."
)


def _fallback_human_report(run: dict[str, Any], reason: str | None = None) -> str:
    findings = run.get("findings", [])
    if not findings:
        return "Good news — the scan didn't find any issues in this codebase."
    counts = {level: sum(f["severity"] == level for f in findings) for level in ("critical", "high", "medium", "low")}
    lines = [f"This scan of {', '.join(run.get('targets', []))} found {len(findings)} issue(s)."]
    if counts["critical"] or counts["high"]:
        lines.append(f"{counts['critical'] + counts['high']} of these are serious and should be fixed soon.")
    lines.append("")
    lines.append("What was found, in plain terms:")
    ranked = sorted(findings, key=lambda f: (f.get("cvss") or 0, f.get("confidence", 0.5)), reverse=True)
    for finding in ranked[:10]:
        lines.append(f"- {finding['title']}: {finding.get('description', '')}")
    lines.append("")
    if reason:
        lines.append(f"(This is a simplified auto-generated summary, not a full narrative — the LLM call didn't succeed: {reason})")
    else:
        lines.append("(No LLM configured, so this is a simplified auto-generated summary rather than a full narrative. Set DEXTER_LLM_KEYS for a richer explanation.)")
    return "\n".join(lines)


def generate_human_report(run: dict[str, Any]) -> str:
    findings = run.get("findings", [])
    if not findings:
        return "Good news — the scan didn't find any issues in this codebase."
    payload = [
        {
            "title": f["title"],
            "severity": f["severity"],
            "verification": f.get("verification", "unverified"),
            "description": f.get("description", ""),
            "remediation": f.get("remediation", ""),
            "location": (f"{f.get('file')}:{f.get('line')}" if f.get("line") else f.get("file")) if f.get("file") else "n/a",
        }
        for f in findings
    ]
    messages = [
        {"role": "system", "content": HUMAN_SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps({"findings": payload})},
    ]
    result = call_llm(messages)
    if result.provider == "none" or not result.text:
        return _fallback_human_report(run, reason=result.error)
    suffix = "\n\n(generated via local fallback model)" if result.provider == "local" else ""
    return result.text + suffix


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def generate_sarif_report(run: dict[str, Any]) -> str:
    """SARIF 2.1.0, for GitHub code scanning (upload-sarif action) and other
    CI tools that consume it. Rules are derived from the finding titles
    actually present in this run — SARIF wants every result's ruleId backed
    by a rule definition, so this builds one rule per distinct title."""
    findings = run.get("findings", [])
    rule_ids: dict[str, str] = {}
    rules: list[dict[str, Any]] = []
    for f in findings:
        title = f["title"]
        if title in rule_ids:
            continue
        rule_id = re.sub(r"[^a-zA-Z0-9]+", "-", title).strip("-").lower() or "finding"
        rule_ids[title] = rule_id
        rules.append({
            "id": rule_id,
            "name": title,
            "shortDescription": {"text": title},
            "fullDescription": {"text": f.get("description", title)},
            "helpUri": "",
            "properties": {"category": f.get("category", "")},
        })

    results = []
    for f in findings:
        uri = (f.get("file") or "").replace("\\", "/")
        region = {"startLine": f["line"]} if f.get("line") else {"startLine": 1}
        results.append({
            "ruleId": rule_ids[f["title"]],
            "level": SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f.get("description") or f["title"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri or "unknown"},
                    "region": region,
                }
            }] if uri else [],
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Dexter",
                    "informationUri": "https://github.com/kartikpagariya25/DEXTER",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)
