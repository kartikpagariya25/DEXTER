from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Callable

from .agentic_verify import agentic_verify
from .github_fetch import fetch_github_repo, is_github_repo_url
from .llm import enrich
from .models import Finding, Run
from .provider_pool import call_llm
from .sandbox import Sandbox, sandbox_enabled, set_active
from .scanner import scan_target
from .tools import run_adapters

MAX_REFINE_ITERATIONS = 2

PLACEHOLDER_MARKERS = ("changeme", "example", "xxx", "todo", "dummy", "your_api_key", "<", "insert_")

SECRET_LIKE_TITLES = {"Hard-coded secret", "Hardcoded JWT signing secret"}

DETERMINISTIC_TITLES = {
    "Debug mode enabled",
    "TLS verification disabled",
    "Cleartext HTTP target",
    "Undocumented public API operation",
}

StageCallback = Callable[[str], None]


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# Loose topic vocabulary used to decide whether two findings on the same
# line are actually the same underlying issue (merge them) or coincidentally
# co-located but unrelated (e.g. a debug flag next to a secret — keep both).
TOPIC_KEYWORDS = ("secret", "password", "credential", "token", "jwt", "sql", "injection", "xss", "cors", "origin", "debug", "tls", "ssl", "vulnerable", "outdated", "cve", "eval", "exec", "command", "certificate", "verif", "path")


def _location_key(path: str) -> str:
    norm = os.path.normpath(path.replace("\\", "/")).replace("\\", "/")
    return norm.lower() if re.match(r"^[A-Za-z]:", norm) else norm


SECRET_FAMILY = {"secret", "password", "credential", "token"}


def _topics(finding: Finding) -> set[str]:
    text = f"{finding.title} {finding.category} {finding.description}".lower()
    found = {kw for kw in TOPIC_KEYWORDS if kw in text}
    if found & SECRET_FAMILY:
        found = (found - SECRET_FAMILY) | {"secret"}
    return found


def _cluster_by_topic(group: list[Finding]) -> list[list[Finding]]:
    clusters: list[list[Finding]] = []
    for finding in group:
        finding_topics = _topics(finding)
        for cluster in clusters:
            if any(_topics(existing) & finding_topics for existing in cluster):
                cluster.append(finding)
                break
        else:
            clusters.append([finding])
    return clusters


def _merge_cluster(cluster: list[Finding]) -> Finding:
    primary = max(cluster, key=lambda f: (SEVERITY_RANK.get(f.severity, 0), f.confidence))
    sources = sorted({f.source for f in cluster})
    if len(sources) > 1:
        # Independent tools agreeing is real corroborating evidence — this is
        # the whole point of cross-tool correlation, not just tidier output.
        primary.confidence = min(primary.confidence + 0.1 * (len(sources) - 1), 0.98)
        primary.description = f"{primary.description}\n\nCross-confirmed independently by: {', '.join(sources)}."
    return primary


def _dedupe_exact(findings: list[Finding]) -> list[Finding]:
    """Drops byte-for-byte duplicate findings (same source, title, file,
    line, evidence) before correlation runs. This is distinct from
    correlate()'s own same-tool-same-location passthrough below, which is
    about not merging two genuinely different findings that happen to share
    a line — this only removes true duplicates, e.g. a tool that reports
    the identical match twice because two of its own rules both fired."""
    seen: set[tuple] = set()
    deduped: list[Finding] = []
    for finding in findings:
        key = (finding.source, finding.title, finding.file, finding.line, finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def correlate(findings: list[Finding]) -> list[Finding]:
    """Merges findings from different tools describing the same underlying
    issue at the same location. Deliberately deterministic, not LLM-driven —
    this is a mechanical matching problem (same file, same line, related
    topic), and a rule-based implementation is faster, free, and can't
    hallucinate a merge that shouldn't happen."""
    findings = _dedupe_exact(findings)
    by_location: dict[tuple[str, int], list[Finding]] = {}
    unlocated: list[Finding] = []
    for finding in findings:
        if not finding.file or not finding.line:
            unlocated.append(finding)
            continue
        by_location.setdefault((_location_key(finding.file), finding.line), []).append(finding)

    merged: list[Finding] = list(unlocated)
    for group in by_location.values():
        if len({f.source for f in group}) == 1:
            # Same tool flagging the same line twice is unusual and not what
            # correlation is for — pass through unchanged.
            merged.extend(group)
            continue
        for cluster in _cluster_by_topic(group):
            merged.append(_merge_cluster(cluster) if len(cluster) > 1 else cluster[0])
    return merged


REFINE_SYSTEM_PROMPT = (
    "You are reviewing a full set of security findings from one scan, AFTER "
    "each was individually verified. Your job is to reason across the whole "
    "set together — not any single finding in isolation.\n\n"
    "Look for findings that reinforce or contradict each other (e.g. two "
    "findings pointing at the same root cause via different paths, or a "
    "'debug mode enabled' finding that changes how seriously to weigh a "
    "nearby secret). For each such relationship, suggest a small confidence "
    "adjustment with a one-sentence reason. Only adjust when you have real "
    "cross-finding evidence — do not just re-restate a finding's own "
    "description as a reason.\n\n"
    'Respond with ONLY a JSON object: {"adjustments": '
    '[{"index": <int>, "confidence_delta": <-0.3 to 0.3>, "reason": "<short, plain language>"}], '
    '"summary": "<one short paragraph on what the findings mean together>"}. '
    "Never invent a finding or an index that wasn't given to you."
)


def _agentic_refine(findings: list[Finding], instructions: str, on_step: Callable[[str], None] | None = None) -> dict | None:
    if not findings:
        return None
    # Keep the REFINE prompt within the provider's tokens-per-minute budget
    # regardless of scan size: past ~60 findings, drop the less essential
    # fields per item (the model can still spot cross-finding patterns from
    # title/severity/confidence alone) — it still sees every finding, just
    # a lighter description of each.
    compact = len(findings) > 60
    payload = [
        {
            "index": i,
            "title": f.title,
            "severity": f.severity,
            "confidence": f.confidence,
            **({} if compact else {"category": f.category, "verification": f.verification, "file": f.file, "line": f.line}),
        }
        for i, f in enumerate(findings)
    ]
    messages = [
        {"role": "system", "content": REFINE_SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps({"instructions": instructions, "findings": payload})},
    ]
    
    result = call_llm(messages)
    if result.provider == "none" or not result.text:
        if on_step:
            on_step(f"skipped — {result.error or 'empty response'}")
        return None
    cleaned = result.text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:]
    cleaned = cleaned.strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        cleaned = cleaned[start:end + 1]
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        if on_step:
            on_step(f"response didn't parse — raw: {result.text[:150]!r}")
        return None


def _apply_refine_result(findings: list[Finding], result: dict) -> None:
    for adjustment in result.get("adjustments") or []:
        if not isinstance(adjustment, dict):
            continue
        index = adjustment.get("index")
        if not isinstance(index, int) or not (0 <= index < len(findings)):
            continue
        try:
            delta = float(adjustment.get("confidence_delta", 0))
        except (TypeError, ValueError):
            continue
        # Hard safety clamp regardless of what the model says — a single
        # cross-finding observation should nudge confidence, not flip a
        # verdict outright.
        delta = max(-0.3, min(0.3, delta))
        finding = findings[index]
        finding.confidence = max(0.05, min(0.98, finding.confidence + delta))
        reason = adjustment.get("reason")
        if reason:
            finding.description = f"{finding.description}\n\nRefine: {reason}"


def _looks_like_placeholder(evidence: str) -> bool:
    lowered = evidence.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _fallback_verify_heuristic(finding: Finding) -> None:
    # Used only when no LLM is reachable — same logic as before agentic
    # verification existed, kept so Dexter still works fully offline.
    if finding.title in SECRET_LIKE_TITLES:
        if _looks_like_placeholder(finding.evidence):
            finding.verification = "false-positive-suspected"
            finding.confidence = max(finding.confidence - 0.3, 0.05)
        else:
            finding.verification = "verified"
            finding.confidence = min(finding.confidence + 0.2, 0.95)
    else:
        finding.verification = "needs-manual-review"


def _verify(finding: Finding, on_step: StageCallback | None = None) -> None:
    if finding.source == "dexter-guard":
        return  # already fully set — an authorization-skip marker, not a real finding
    if finding.source != "local-rule":
        # External tools report their own confidence; trust it rather than
        # re-guessing. High confidence from a real scanner is as close to
        # "verified" as static analysis gets.
        if finding.confidence >= 0.8:
            finding.verification = "verified"
        elif finding.confidence >= 0.5:
            finding.verification = "needs-manual-review"
        else:
            finding.verification = "false-positive-suspected"
        finding.validated = finding.verification == "verified"
        return
    if finding.title in DETERMINISTIC_TITLES:
        finding.verification = "verified"
        finding.validated = True
        return

    root = str(Path(finding.file).parent) if finding.file else "."
    result = agentic_verify(finding.to_dict(), root, on_step=on_step)
    if result:
        finding.verification = result["verdict"]
        finding.confidence = result["confidence"]
        if result.get("reasoning"):
            finding.description = f"{finding.description}\n\nAI verification: {result['reasoning']}"
    else:
        if on_step:
            on_step("falling back to offline heuristic")
        _fallback_verify_heuristic(finding)
    finding.validated = finding.verification == "verified"


def _redact_secret(value: str) -> str:
    """Partially mask a raw secret value: keep enough to recognize/search for
    it, hide the rest. Verification already ran by the time this is called,
    so it never sees the masked form — only the saved run / reports do."""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 6)}{value[-2:]}"


def _redact_secrets(findings: list[Finding]) -> None:
    """Mask raw secret values in Finding.evidence for secret-category
    findings, in place, after verification/refine have already used the real
    value — so the report, the saved run.json, and anything derived from
    them (SARIF, the LLM analyst summary) never carry the actual credential."""
    for finding in findings:
        if finding.title in SECRET_LIKE_TITLES and finding.evidence:
            finding.evidence = _redact_secret(finding.evidence)


def _refine_once(finding: Finding, keywords: list[str]) -> bool:
    if finding.verification != "needs-manual-review" or not keywords:
        return False
    haystack = f"{finding.title} {finding.category} {finding.description}".lower()
    if any(keyword in haystack for keyword in keywords):
        finding.confidence = min(finding.confidence + 0.15, 0.9)
        return True
    return False


def run_savr(
    targets: list[str],
    instructions: str,
    scan_mode: str,
    run_id: str,
    on_stage: StageCallback | None = None,
) -> Run:
    def stage(name: str) -> None:
        if on_stage:
            on_stage(name)

    run = Run.create(run_id, targets, scan_mode, instructions)

    stage("scan")
    findings: list[Finding] = []
    github_temp_dirs: list[str] = []
    for target in targets:
        if is_github_repo_url(target):
            try:
                target = fetch_github_repo(target, on_step=lambda s: stage(f"scan:{s}"))
                github_temp_dirs.append(target)
            except (ValueError, RuntimeError) as exc:
                stage(f"scan:github fetch failed — {exc}")
                continue
        findings.extend(scan_target(target))
        box: Sandbox | None = None
        if sandbox_enabled():
            local_dir = target if Path(target).is_dir() else None
            try:
                box = Sandbox(local_dir)
                box.start()
                set_active(box)
                stage(f"scan:sandbox-started ({box.container_name})")
            except RuntimeError as exc:
                stage(f"scan:sandbox-unavailable ({exc}) — falling back to host execution")
                box = None
        try:
            findings.extend(run_adapters(target, on_tool=lambda name: stage(f"scan:{name}")))
        finally:
            if box is not None:
                set_active(None)
                box.stop()
    run.findings = findings

    stage("analyze")
    before = len(run.findings)
    run.findings = correlate(run.findings)
    if len(run.findings) < before:
        stage(f"analyze:merged {before - len(run.findings)} overlapping finding(s) from different tools")

    stage("verify")
    for finding in run.findings:
        stage(f"verify:checking '{finding.title[:40]}' ({finding.file or finding.category})")
        _verify(finding, on_step=lambda step, f=finding: stage(f"verify:{f.title[:24]} → {step}"))

    stage("refine")
    refine_result = _agentic_refine(run.findings, instructions, on_step=lambda step: stage(f"refine:{step}"))
    if refine_result:
        _apply_refine_result(run.findings, refine_result)
        if refine_result.get("summary"):
            stage(f"refine:{refine_result['summary'][:150]}")
    else:
        # No LLM reachable (or it returned something unparseable) — same
        # deterministic keyword-matching behavior as before agentic refine
        # existed, so Dexter still works fully offline.
        keywords = [w.strip(".,").lower() for w in instructions.split() if len(w) > 3]
        already_refined: set[int] = set()
        for _ in range(MAX_REFINE_ITERATIONS):
            changed = False
            for finding in run.findings:
                if id(finding) in already_refined:
                    continue
                if _refine_once(finding, keywords):
                    already_refined.add(id(finding))
                    changed = True
            if not changed:
                break

    _redact_secrets(run.findings)

    stage("report")
    run.summary = enrich([finding.to_dict() for finding in run.findings], instructions)
    run.status = "completed"

    if github_temp_dirs and os.environ.get("DEXTER_KEEP_GITHUB_TEMP") != "1":
        for temp_dir in github_temp_dirs:
            shutil.rmtree(temp_dir, ignore_errors=True)
            parent = str(Path(temp_dir).parent)
            shutil.rmtree(parent, ignore_errors=True)

    return run


def insight_summary(run: Run) -> str:
    total = len(run.findings)
    if not total:
        return "No findings — clean scan."
    by_severity = {level: sum(f.severity == level for f in run.findings) for level in ("critical", "high", "medium", "low")}
    verified = sum(f.verification == "verified" for f in run.findings)
    review = sum(f.verification == "needs-manual-review" for f in run.findings)
    dropped = sum(f.verification == "false-positive-suspected" for f in run.findings)
    top = max(run.findings, key=lambda f: (f.cvss or 0.0, f.confidence))
    lines = [
        f"{total} finding(s) — critical:{by_severity['critical']} high:{by_severity['high']} medium:{by_severity['medium']} low:{by_severity['low']}",
        f"{verified} verified, {review} need manual review, {dropped} likely false positive",
        f"Top risk: [{top.severity.upper()}] {top.title} (confidence {top.confidence:.2f})",
    ]
    return "\n".join(lines)
