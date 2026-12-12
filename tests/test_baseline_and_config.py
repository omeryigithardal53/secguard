import pytest
from typer.testing import CliRunner

from secguard import cli
from secguard.config import BaselineManager, ProjectConfig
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


def test_yaml_project_config_supports_all_scan_options_and_yaml_extension(tmp_path):
    (tmp_path / ".secguard.yaml").write_text(
        "max_file_size: 2048\n"
        "workers: 3\n"
        "exclude_paths:\n"
        "  - 'generated/**'\n"
        "min_severity: medium\n"
        "no_ai: true\n",
        encoding="utf-8",
    )

    config = ProjectConfig.load(tmp_path)

    assert config.max_file_size == 2048
    assert config.workers == 3
    assert config.exclude_paths == ["generated/**"]
    assert config.min_severity == "MEDIUM"
    assert config.no_ai is True


def test_cli_options_override_project_config_values(tmp_path, monkeypatch):
    (tmp_path / ".secguard.yml").write_text(
        "max_file_size: 900\n"
        "workers: 4\n"
        "min_severity: CRITICAL\n"
        "no_ai: true\n",
        encoding="utf-8",
    )
    seen = {}

    def fake_scan(_target, **options):
        seen.update(options)
        return [{
            "file": "sample.py",
            "line": 1,
            "issue": "Command Injection Risk",
            "severity": "HIGH",
            "code": "os.system(user_input)",
            "explanation": "Untrusted input reaches a command execution sink.",
        }]

    analyzed = []
    monkeypatch.setattr(cli, "scan_directory", fake_scan)
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    monkeypatch.setattr(cli, "load_config", lambda: {
        "provider": "test",
        "model": "offline",
    })
    monkeypatch.setattr(
        cli,
        "analyze_findings",
        lambda findings, **_kwargs: (
            analyzed.extend(findings)
            or [{"is_vulnerable": False, "severity": "LOW"} for _ in findings]
        ),
    )

    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--ai",
            "--no-deps",
            "--max-file-size",
            "44",
            "--workers",
            "2",
            "--min-severity",
            "MEDIUM",
        ],
    )

    assert result.exit_code == 0, result.output
    assert seen["max_file_size"] == 44
    assert seen["workers"] == 2
    assert seen["project_config"].no_ai is True
    assert len(analyzed) == 1


def test_cli_config_option_uses_the_supplied_file(tmp_path, monkeypatch):
    (tmp_path / ".secguard.yml").write_text(
        "max_file_size: 100\n",
        encoding="utf-8",
    )
    external_config = tmp_path / "custom.yml"
    external_config.write_text(
        "max_file_size: 17\nworkers: 3\n",
        encoding="utf-8",
    )
    seen = {}

    def fake_scan(_target, **options):
        seen.update(options)
        return []

    monkeypatch.setattr(cli, "scan_directory", fake_scan)
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])

    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--config",
            str(external_config),
            "--no-ai",
            "--no-deps",
        ],
    )

    assert result.exit_code == 0, result.output
    assert seen["max_file_size"] == 17
    assert seen["workers"] == 3


@pytest.mark.parametrize(
    ("config_text", "error_text"),
    [
        ("workers: [\n", "Could not parse project configuration"),
        ("workers: many\n", "'workers' must be an integer"),
        ('no_ai: "yes"\n', "'no_ai' must be a boolean"),
    ],
)
def test_cli_reports_invalid_project_yaml(tmp_path, config_text, error_text):
    (tmp_path / ".secguard.yml").write_text(config_text, encoding="utf-8")

    result = CliRunner().invoke(
        cli.app,
        ["scan", str(tmp_path), "--no-ai", "--no-deps"],
    )

    assert result.exit_code == 1
    assert error_text in result.output
