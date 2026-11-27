import json

from typer.testing import CliRunner

from secguard import cli
from secguard.reporter import render_markdown_report, render_sarif_report


def _finding(**overrides):
    finding = {
        "file": "src/db.py",
        "line": 12,
        "issue": "SQL Injection",
        "severity": "HIGH",
        "cwe": "CWE-89",
        "explanation": "Kullanıcı girdisi sorgu metnine ekleniyor.",
        "vulnerable_code": 'cursor.execute("SELECT " + user_id)',
        "fixed_code": 'cursor.execute("SELECT ?", (user_id,))',
    }
    finding.update(overrides)
    return finding


def test_markdown_report_has_summary_finding_details_and_patch_diff():
    findings = [
        _finding(),
        _finding(
            file="src/auth.py",
            line=30,
            issue="Weak hash",
            severity="LOW",
            cwe="CWE-328",
        ),
    ]

    report = render_markdown_report(findings)

    assert "Toplam doğrulanmış bulgu: **2**" in report
    assert "| 2 | 0 | 1 | 0 | 1 | 0 |" in report
    assert "`src/db.py:12`" in report
    assert "CWE-89" in report
    assert "Kullanıcı girdisi sorgu metnine ekleniyor." in report
    assert '-cursor.execute("SELECT " + user_id)' in report
    assert '+cursor.execute("SELECT ?", (user_id,))' in report


def test_sarif_report_is_valid_json_with_sarif_2_1_structure():
    report = json.loads(render_sarif_report([_finding()]))

    assert report["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert report["version"] == "2.1.0"
    assert len(report["runs"]) == 1
    run = report["runs"][0]
    assert run["tool"]["driver"]["name"] == "SecGuard"

    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "CWE-89"
    assert rule["defaultConfiguration"]["level"] == "error"

    result = run["results"][0]
    assert result["ruleId"] == rule["id"]
    assert result["level"] == "error"
    assert result["message"]["text"] == "Kullanıcı girdisi sorgu metnine ekleniyor."
    physical_location = result["locations"][0]["physicalLocation"]
    assert physical_location["artifactLocation"]["uri"] == "src/db.py"
    assert physical_location["region"]["startLine"] == 12
    assert result["fixes"][0]["artifactChanges"][0]["replacements"][0]["insertedContent"]["text"] == (
        'cursor.execute("SELECT ?", (user_id,))'
    )


def test_scan_writes_utf8_markdown_report_to_output_path(tmp_path, monkeypatch):
    output = tmp_path / "report.md"
    monkeypatch.setattr(cli, "scan_directory", lambda _: [_finding()])
    monkeypatch.setattr(cli, "scan_dependencies", lambda _: [])
    monkeypatch.setattr(cli, "load_config", lambda: {"configured": True})
    monkeypatch.setattr(
        cli,
        "analyze_findings",
        lambda *_args, **_kwargs: [{
            "is_vulnerable": True,
            "severity": "HIGH",
            "cwe": "CWE-89",
            "explanation": "Doğrulanmış SQL enjeksiyonu.",
            "vulnerable_code": "unsafe()",
            "fixed_code": "safe()",
        }],
    )

    result = CliRunner().invoke(
        cli.app,
        ["scan", "target", "--format", "md", "--output", str(output)],
    )

    assert result.exit_code == 0, result.output
    saved_report = output.read_text(encoding="utf-8")
    assert "Doğrulanmış SQL enjeksiyonu." in saved_report
    assert "Rapor UTF-8 olarak kaydedildi" in result.output


def test_scan_prints_clean_sarif_json_without_progress_noise(monkeypatch):
    monkeypatch.setattr(cli, "scan_directory", lambda _: [_finding()])
    monkeypatch.setattr(cli, "scan_dependencies", lambda _: [])
    monkeypatch.setattr(cli, "load_config", lambda: {"configured": True})
    monkeypatch.setattr(
        cli,
        "analyze_findings",
        lambda *_args, **_kwargs: [{
            "is_vulnerable": True,
            "severity": "HIGH",
            "cwe": "CWE-89",
            "explanation": "Doğrulanmış SQL enjeksiyonu.",
            "vulnerable_code": "unsafe()",
            "fixed_code": "safe()",
        }],
    )

    result = CliRunner().invoke(cli.app, ["scan", "target", "--format", "sarif"])

    assert result.exit_code == 0, result.output
    printed_report = json.loads(result.stdout)
    assert printed_report["version"] == "2.1.0"
    assert "Statik: " in result.stderr


def test_scan_prints_stage_timing_summary(monkeypatch):
    monkeypatch.setattr(cli, "scan_directory", lambda _: [])
    monkeypatch.setattr(cli, "scan_dependencies", lambda _: [])
    monkeypatch.setattr(cli, "load_config", lambda: {
        "provider": "groq",
        "model": "llama-3.3-70b-versatile",
    })

    result = CliRunner().invoke(cli.app, ["scan", "target"])

    assert result.exit_code == 0, result.output
    assert "Statik: " in result.output
    assert "AI (groq/llama-3.3-70b-versatile): 0.0s" in result.output
