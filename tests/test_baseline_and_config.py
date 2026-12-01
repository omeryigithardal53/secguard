from typer.testing import CliRunner

from secguard import cli
from secguard.config import BaselineManager
from secguard.scanner import scan_directory


def test_baseline_fingerprint_ignores_line_context_and_path_form(tmp_path):
    baseline = tmp_path / ".secguard-baseline.json"
    original = {
        "file": str(tmp_path / "src" / "example.py"),
        "issue": "  Command injection  ",
        "code": "  os.system(user_input)  ",
        "line": 2,
        "context": "line 2: os.system(user_input)",
    }
    shifted = {
        **original,
        "file": r".\example.py",
        "line": 20,
        "context": "line 20: os.system(user_input)",
    }

    assert BaselineManager.compute_fingerprint(original) == (
        BaselineManager.compute_fingerprint(shifted)
    )
    BaselineManager.save_baseline(baseline, [original])
    assert BaselineManager.filter_new_findings(baseline, [shifted]) == []


def test_baseline_suppresses_existing_findings_after_line_shift(tmp_path):
    source = tmp_path / "example.py"
    baseline = tmp_path / ".secguard-baseline.json"
    source.write_text('import os\nos.system(input("old"))\n', encoding="utf-8")

    runner = CliRunner()
    initial = runner.invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--no-ai",
            "--no-deps",
            "--no-cache",
            "--update-baseline",
            str(baseline),
        ],
    )
    assert initial.exit_code == 0, initial.output
    assert baseline.is_file()
    assert "example.py:2" in initial.output

    source.write_text(
        '\n\nimport os\nos.system(input("old"))\nos.system(input("new"))\n',
        encoding="utf-8",
    )
    rescanned = runner.invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--no-ai",
            "--no-deps",
            "--no-cache",
            "--baseline",
            str(baseline),
        ],
    )

    assert rescanned.exit_code == 0, rescanned.output
    assert "example.py:4" not in rescanned.output
    assert "example.py:5" in rescanned.output


def test_baseline_findings_are_excluded_from_report_and_fail_on(tmp_path):
    source = tmp_path / "example.py"
    baseline = tmp_path / ".secguard-baseline.json"
    source.write_text('import os\nos.system(input("old"))\n', encoding="utf-8")

    runner = CliRunner()
    initial = runner.invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--no-ai",
            "--no-deps",
            "--no-cache",
            "--update-baseline",
            str(baseline),
        ],
    )
    assert initial.exit_code == 0, initial.output

    rescanned = runner.invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--no-ai",
            "--no-deps",
            "--no-cache",
            "--baseline",
            str(baseline),
            "--format",
            "json",
            "--fail-on",
            "high",
        ],
    )

    assert rescanned.exit_code == 0, rescanned.output
    assert "os.system" not in rescanned.output
    assert "CI threshold exceeded" not in rescanned.output


def test_project_config_exclusions_sanitizers_and_custom_rules(tmp_path):
    (tmp_path / ".secguard.yml").write_text(
        """exclude_paths:
  - "excluded/**"
custom_sanitizers:
  - clean_input
custom_rules:
  - id: project-marker
    pattern: 'MAGIC_TOKEN_[A-Z]+'
    issue: Project Policy Marker
    severity: HIGH
""",
        encoding="utf-8",
    )
    excluded = tmp_path / "excluded"
    excluded.mkdir()
    (excluded / "unsafe.py").write_text(
        'import os\nos.system(input("excluded"))\n',
        encoding="utf-8",
    )
    (tmp_path / "sanitized.py").write_text(
        'import os\nos.system(clean_input(input("safe")))\n',
        encoding="utf-8",
    )
    (tmp_path / "marker.txt").write_text(
        "Review MAGIC_TOKEN_EXAMPLE before release.\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(tmp_path))

    assert not any(finding["file"].startswith("excluded/") for finding in findings)
    assert not any(
        "command injection" in finding["issue"].lower()
        or "dangerous function call (os.system)" in finding["issue"].lower()
        for finding in findings
    )
    custom = [finding for finding in findings if finding.get("rule_id") == "project-marker"]
    assert len(custom) == 1
    assert custom[0]["issue"] == "Project Policy Marker"
    assert custom[0]["severity"] == "HIGH"
