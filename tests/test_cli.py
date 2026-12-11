import re
from pathlib import Path

from dexter.cli import _exceeds_fail_on, main
from dexter.models import Finding


def test_local_scan_persists_finding(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr("dexter.loop.run_adapters", lambda target, on_tool=None: [])
    target = tmp_path / "app.py"
    target.write_text('password = "exposed-value-not-a-placeholder"\n', encoding="utf-8")
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path / ".dexter"))

    assert main(["-n", "--target", str(tmp_path), "--run-name", "fixture"]) == 1
    output = capsys.readouterr().out
    assert "Hard-coded secret" in output
    assert "verified" in output
    assert str(target) in output or target.name in output
    assert (tmp_path / ".dexter" / "runs" / "fixture" / "run.json").exists()


def test_ctrl_c_during_scan_exits_cleanly(tmp_path: Path, monkeypatch, capsys):
    # Regression test: a long-running live-target scan (nuclei etc. can take
    # several minutes) interrupted with Ctrl+C used to propagate a raw
    # KeyboardInterrupt traceback instead of exiting cleanly.
    def raise_interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("dexter.cli.run_savr", raise_interrupt)
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path / ".dexter"))

    exit_code = main(["-n", "--target", str(tmp_path), "--run-name", "interrupted"])

    assert exit_code == 130
    assert "interrupted" in capsys.readouterr().out.lower()
    assert not (tmp_path / ".dexter" / "runs" / "interrupted").exists()

def _finding(severity: str) -> Finding:
    return Finding(title="x", severity=severity, category="c", description="d", evidence="e", remediation="r")


def test_exceeds_fail_on_respects_threshold():
    findings = [_finding("medium")]
    assert _exceeds_fail_on(findings, "medium") is True
    assert _exceeds_fail_on(findings, "high") is False
    assert _exceeds_fail_on(findings, "low") is True


def test_exceeds_fail_on_none_never_fails():
    findings = [_finding("critical")]
    assert _exceeds_fail_on(findings, "none") is False


def test_exceeds_fail_on_ignores_info_by_default():
    # An auth-skip notice (severity="info") shouldn't fail a CI run on its own.
    findings = [_finding("info")]
    assert _exceeds_fail_on(findings, "low") is False


def test_fail_on_flag_overrides_exit_code(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr("dexter.loop.run_adapters", lambda target, on_tool=None: [])
    target = tmp_path / "app.py"
    target.write_text('password = "exposed-value-not-a-placeholder"\n', encoding="utf-8")
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path / ".dexter"))

    exit_code = main(["-n", "--target", str(tmp_path), "--run-name", "fixture2", "--fail-on", "critical"])

    assert exit_code == 0  # the hardcoded-secret finding is "high", below the "critical" cutoff


def test_doctor_command_runs_clean(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path / ".dexter"))

    exit_code = main(["doctor"])

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Dexter" in output
    assert "Tools:" in output
    assert "Docker sandbox:" in output
    assert "Authorized targets:" in output


def test_run_doctor_reports_tool_counts(monkeypatch, tmp_path):
    from dexter.cli import run_doctor

    monkeypatch.setenv("DEXTER_HOME", str(tmp_path / ".dexter"))
    output = run_doctor()

    assert re.search(r"Tools: \d+/\d+ installed", output)


def test_timeout_flag_sets_env_var(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("dexter.loop.run_adapters", lambda target, on_tool=None: [])
    monkeypatch.setenv("DEXTER_HOME", str(tmp_path / ".dexter"))
    monkeypatch.delenv("DEXTER_TOOL_TIMEOUT", raising=False)

    main(["-n", "--target", str(tmp_path), "--run-name", "timeout-test", "--timeout", "45"])

    import os
    assert os.environ["DEXTER_TOOL_TIMEOUT"] == "45"
    del os.environ["DEXTER_TOOL_TIMEOUT"]
