import json

import pytest
from typer.testing import CliRunner

from secguard import cli
from secguard.analyzers.custom_rules import load_custom_rules
from secguard.html_report import render_html_report
from secguard.reporter import (
    render_json_report,
    render_markdown_report,
    render_sarif_report,
    render_table_report,
    render_text_report,
)
from secguard.scanner import scan_directory


RULE_YAML = """\
rules:
  - id: custom-weak-cipher
    message: Insecure DES cipher usage detected
    severity: HIGH
    cwe: CWE-327
    languages: [python]
    pattern: '\\bDES\\.new\\('
    fix_hint: Use AES-GCM instead of DES.
"""


def _write_project(tmp_path, source_files):
    project = tmp_path / "project"
    project.mkdir()
    for relative_path, content in source_files.items():
        target = project / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return project


def test_custom_rule_matches_and_emits_sarif_rule_id(tmp_path):
    project = _write_project(tmp_path, {
        "cipher.py": "cipher = DES.new(key)\n",
    })
    rules_path = tmp_path / "rules.yml"
    rules_path.write_text(RULE_YAML, encoding="utf-8")
    rules = load_custom_rules([rules_path])

    finding = next(
        item for item in scan_directory(str(project), external_rules=rules)
        if item.get("rule_id") == "custom-weak-cipher"
    )

    assert finding["issue"] == "Insecure DES cipher usage detected"
    assert finding["line"] == 1
    assert finding["severity"] == "HIGH"
    assert finding["cwe"] == "CWE-327"
    assert finding["fix_hint"] == "Use AES-GCM instead of DES."

    json_finding = json.loads(render_json_report([finding], str(project)))["findings"][0]
    assert json_finding["rule_id"] == "custom-weak-cipher"
    assert json_finding["fix_hint"] == finding["fix_hint"]
    for report in (
        render_table_report([finding]),
        render_text_report([finding]),
        render_markdown_report([finding]),
        render_html_report([finding]),
    ):
        assert "custom-weak-cipher" in report
        assert finding["fix_hint"] in report

    sarif_result = json.loads(render_sarif_report([finding]))["runs"][0]["results"][0]
    assert sarif_result["ruleId"] == "custom-weak-cipher"
    assert sarif_result["properties"]["cwe"] == "CWE-327"
    assert sarif_result["properties"]["fix_hint"] == "Use AES-GCM instead of DES."


def test_custom_rule_language_filter(tmp_path):
    project = _write_project(
        tmp_path,
        {
            "cipher.py": "cipher = DES.new(key)\n",
            "cipher.js": "const cipher = DES.new(key);\n",
        },
    )
    rules_path = tmp_path / "rules.yml"
    rules_path.write_text(RULE_YAML, encoding="utf-8")

    findings = scan_directory(
        str(project),
        external_rules=load_custom_rules([rules_path]),
    )

    custom_files = {
        finding["file"]
        for finding in findings
        if finding.get("rule_id") == "custom-weak-cipher"
    }
    assert custom_files == {"cipher.py"}


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("rules: [\n", "Could not parse custom rules file"),
        ("rules:\n  - message: missing id\n", "missing required"),
        (
            RULE_YAML.replace("severity: HIGH", "severity: URGENT"),
            "invalid severity",
        ),
        (
            RULE_YAML.replace(r"pattern: '\bDES\.new\('", "pattern: '['"),
            "invalid regex",
        ),
    ],
)
def test_custom_rule_schema_and_regex_errors_are_clear(tmp_path, content, message):
    rules_path = tmp_path / "invalid.yml"
    rules_path.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        load_custom_rules([rules_path])


def test_project_config_rules_file_is_resolved_relative_to_config(tmp_path):
    project = _write_project(tmp_path, {
        "cipher.py": "cipher = DES.new(key)\nunsafe = weakCipher()\n",
        ".secguard.yml": (
            "rules_file:\n"
            "  - ../rules/weak-cipher.yml\n"
            "  - ../rules/weak-function.yml\n"
        ),
    })
    rules_path = tmp_path / "rules" / "weak-cipher.yml"
    rules_path.parent.mkdir()
    rules_path.write_text(RULE_YAML, encoding="utf-8")
    (rules_path.parent / "weak-function.yml").write_text(
        """\
rules:
  - id: custom-weak-function
    message: Weak function usage
    severity: MEDIUM
    pattern: weakCipher
""",
        encoding="utf-8",
    )

    findings = scan_directory(str(project))

    assert {
        item.get("rule_id") for item in findings if item.get("custom_rule")
    } == {"custom-weak-cipher", "custom-weak-function"}


def test_custom_rule_matches_respect_inline_suppressions(tmp_path):
    project = _write_project(tmp_path, {
        "cipher.py": "cipher = DES.new(key)  # secguard: ignore[CWE-327]\n",
    })
    rules_path = tmp_path / "rules.yml"
    rules_path.write_text(RULE_YAML, encoding="utf-8")

    finding = next(
        item
        for item in scan_directory(
            str(project),
            external_rules=load_custom_rules([rules_path]),
        )
        if item.get("rule_id") == "custom-weak-cipher"
    )

    assert finding["suppressed"] is True


def test_cli_accepts_multiple_rules_files_and_cwe_baseline_filters(
    tmp_path,
    monkeypatch,
):
    project = _write_project(tmp_path, {
        "cipher.py": "cipher = DES.new(key)\nunsafe = weakCipher()\n",
        ".secguard.yml": "min_severity: MEDIUM\nno_ai: true\n",
    })
    first_rules = tmp_path / "first.yml"
    first_rules.write_text(RULE_YAML, encoding="utf-8")
    second_rules = tmp_path / "second.yml"
    second_rules.write_text(
        """\
rules:
  - id: custom-weak-function
    message: Weak function usage
    severity: MEDIUM
    pattern: weakCipher
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    runner = CliRunner()
    args = [
        "scan",
        str(project),
        "--rules",
        str(first_rules),
        "--rules",
        str(second_rules),
        "--format",
        "json",
        "--no-deps",
        "--no-cache",
    ]

    initial = runner.invoke(cli.app, [*args, "--cwe", "CWE-327"])
    assert initial.exit_code == 0, initial.output
    report_findings = json.loads(initial.stdout)["findings"]
    assert [item["rule_id"] for item in report_findings] == [
        "custom-weak-cipher",
    ]
    assert report_findings[0]["ai_verified"] is False

    excluded = runner.invoke(
        cli.app,
        [*args, "--exclude-cwe", "CWE-327"],
    )
    assert excluded.exit_code == 0, excluded.output
    assert len(json.loads(excluded.stdout)["findings"]) == 1

    baseline = tmp_path / "baseline.json"
    saved = runner.invoke(
        cli.app,
        [*args, "--update-baseline", str(baseline)],
    )
    assert saved.exit_code == 0, saved.output
    rescanned = runner.invoke(
        cli.app,
        [*args, "--baseline", str(baseline)],
    )
    assert rescanned.exit_code == 0, rescanned.output
    assert json.loads(rescanned.stdout)["findings"] == []


def test_cli_reports_custom_rule_file_errors(tmp_path):
    project = _write_project(tmp_path, {"source.py": "value = 1\n"})
    rules_path = tmp_path / "invalid.yml"
    rules_path.write_text(
        "rules:\n"
        "  - id: broken\n"
        "    message: broken regex rule\n"
        "    severity: HIGH\n"
        "    pattern: '['\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli.app,
        ["scan", str(project), "--rules", str(rules_path), "--no-ai", "--no-deps"],
    )

    assert result.exit_code == 1
    assert "Could not load custom rules" in result.output
    assert "invalid regex" in result.output
