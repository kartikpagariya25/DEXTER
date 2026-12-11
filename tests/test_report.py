import json

from dexter.report import generate_sarif_report


def _run(findings):
    return {"targets": ["./app"], "findings": findings}


def test_sarif_output_is_valid_json():
    run = _run([
        {"title": "Hard-coded secret", "severity": "high", "category": "secrets",
         "description": "d", "file": "a.py", "line": 3},
    ])

    data = json.loads(generate_sarif_report(run))

    assert data["version"] == "2.1.0"
    assert len(data["runs"]) == 1
    assert len(data["runs"][0]["results"]) == 1


def test_sarif_dedupes_rules_by_title():
    run = _run([
        {"title": "Hard-coded secret", "severity": "high", "category": "secrets", "description": "d1", "file": "a.py", "line": 1},
        {"title": "Hard-coded secret", "severity": "high", "category": "secrets", "description": "d2", "file": "b.py", "line": 2},
    ])

    data = json.loads(generate_sarif_report(run))

    assert len(data["runs"][0]["tool"]["driver"]["rules"]) == 1
    assert len(data["runs"][0]["results"]) == 2


def test_sarif_severity_maps_to_sarif_level():
    run = _run([
        {"title": "A", "severity": "critical", "category": "x", "description": "d", "file": "a.py", "line": 1},
        {"title": "B", "severity": "medium", "category": "x", "description": "d", "file": "a.py", "line": 2},
        {"title": "C", "severity": "low", "category": "x", "description": "d", "file": "a.py", "line": 3},
    ])

    data = json.loads(generate_sarif_report(run))
    levels = {r["ruleId"]: r["level"] for r in data["runs"][0]["results"]}

    assert levels["a"] == "error"
    assert levels["b"] == "warning"
    assert levels["c"] == "note"


def test_sarif_handles_missing_file_or_line():
    run = _run([
        {"title": "No location", "severity": "info", "category": "x", "description": "d", "file": None, "line": None},
    ])

    data = json.loads(generate_sarif_report(run))

    assert data["runs"][0]["results"][0]["locations"] == []
