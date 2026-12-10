import json

from typer.testing import CliRunner

from secguard import cli
from secguard.scanner import get_scan_stats, scan_directory


def test_inline_suppressions_support_general_and_scoped_directives(tmp_path):
    target = tmp_path / "suppressions.py"
    target.write_text(
        "import os\n"
        "from sqlalchemy import text\n"
        "# secguard: ignore[CWE-78]\n"
        "os.system(input())\n"
        "# secguard: ignore[sql-injection]\n"
        "os.system(input())\n"
        "# secguard: ignore[sql-injection]\n"
        "text('SELECT * FROM users WHERE id=' + input())\n"
        "# secguard: ignore[CWE-89]\n"
        "text('SELECT * FROM users WHERE id=' + input())\n"
        "os.system(input())  # secguard: ignore\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    relevant = [
        finding for finding in findings
        if "Command Injection" in finding["issue"]
        or "SQL Injection" in finding["issue"]
    ]

    assert len(relevant) == 5
    assert [finding["suppressed"] for finding in relevant] == [
        True, False, True, True, True,
    ]
    assert get_scan_stats()["suppressed_findings"] == 4


def test_inline_javascript_suppression_on_finding_line_and_line_above(tmp_path):
    target = tmp_path / "suppressions.js"
    target.write_text(
        "const { execSync } = require('child_process');\n"
        "// secguard: ignore\n"
        "execSync(process.argv[2]);\n"
        "execSync(process.argv[2]); // secguard: ignore\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    relevant = [
        finding for finding in findings
        if "Code Execution" in finding["issue"]
    ]

    assert len(relevant) == 2
    assert all(finding["suppressed"] for finding in relevant)
    assert get_scan_stats()["suppressed_findings"] == 2


def test_suppression_stats_are_cached_and_python_floor_division_is_not_a_comment(
    tmp_path,
):
    target = tmp_path / "cached.py"
    target.write_text(
        "import os\n"
        "os.system(input() // 1)  # secguard: ignore\n",
        encoding="utf-8",
    )

    for _ in range(2):
        findings = scan_directory(str(target), use_cache=True)
        relevant = [
            finding for finding in findings
            if "Command Injection" in finding["issue"]
        ]
        assert len(relevant) == 1
        assert relevant[0]["suppressed"] is True
        assert get_scan_stats()["suppressed_findings"] == 1


def test_cli_cwe_include_and_exclude_filters_are_normalized_and_repeatable(
    tmp_path,
    monkeypatch,
):
    target = tmp_path / "sample.py"
    target.write_text("pass\n", encoding="utf-8")
    findings = [
        {
            "file": "sample.py",
            "abs_path": str(target),
            "line": 1,
            "issue": "Command Injection",
            "severity": "HIGH",
            "code": "os.system(value)",
            "cwe": "",
        },
        {
            "file": "sample.py",
            "abs_path": str(target),
            "line": 1,
            "issue": "SQL Injection",
            "severity": "HIGH",
            "code": "query(value)",
            "cwe": "",
        },
        {
            "file": "sample.py",
            "abs_path": str(target),
            "line": 1,
            "issue": "Cross-Site Scripting",
            "severity": "MEDIUM",
            "code": "element.innerHTML = value",
            "cwe": "",
        },
    ]
    verdicts = [
        {
            "is_vulnerable": True,
            "severity": finding["severity"],
            "explanation": "Confirmed vulnerability.",
            "vulnerable_code": finding["code"],
            "fixed_code": "",
            "cwe": cwe,
        }
        for finding, cwe in zip(
            findings,
            ("cwe-078", "CWE 089", "CWE-079"),
        )
    ]
    monkeypatch.setattr(cli, "scan_directory", lambda *_args, **_kwargs: findings)
    monkeypatch.setattr(cli, "analyze_findings", lambda *_args, **_kwargs: verdicts)

    result = CliRunner().invoke(
        cli.app,
        [
            "scan", str(target), "--local", "--no-deps", "--format", "json",
            "--cwe", "CWE-78", "--cwe", "89",
            "--exclude-cwe", "CWE-089",
        ],
    )

    assert result.exit_code == 0, result.output
    reported = json.loads(result.stdout)["findings"]
    assert len(reported) == 1
    assert reported[0]["title"] == "Command Injection"
    assert reported[0]["cwe"] == "cwe-078"


def test_cli_cwe_accepts_comma_separated_values_and_excludes_matching_cwes(
    tmp_path,
    monkeypatch,
):
    target = tmp_path / "sample.py"
    target.write_text("pass\n", encoding="utf-8")
    findings = [
        {
            "file": "sample.py",
            "abs_path": str(target),
            "line": 1,
            "issue": issue,
            "severity": "HIGH",
            "code": issue,
        }
        for issue in ("Command Injection", "SQL Injection", "Cross-Site Scripting")
    ]
    verdicts = [
        {
            "is_vulnerable": True,
            "severity": "HIGH",
            "explanation": "Confirmed vulnerability.",
            "vulnerable_code": finding["code"],
            "fixed_code": "",
            "cwe": cwe,
        }
        for finding, cwe in zip(findings, ("CWE-78", "CWE-89", "CWE-79"))
    ]
    monkeypatch.setattr(cli, "scan_directory", lambda *_args, **_kwargs: findings)
    monkeypatch.setattr(cli, "analyze_findings", lambda *_args, **_kwargs: verdicts)

    result = CliRunner().invoke(
        cli.app,
        [
            "scan", str(target), "--local", "--no-deps", "--format", "json",
            "--cwe", "78, CWE-89", "--exclude-cwe", "CWE-89,CWE-79",
        ],
    )

    assert result.exit_code == 0, result.output
    reported = json.loads(result.stdout)["findings"]
    assert [finding["title"] for finding in reported] == ["Command Injection"]


def test_cli_cwe_filters_static_findings_when_ai_is_disabled(
    tmp_path,
    monkeypatch,
):
    target = tmp_path / "sample.py"
    target.write_text("pass\n", encoding="utf-8")
    findings = [
        {
            "file": "sample.py",
            "abs_path": str(target),
            "line": line,
            "issue": issue,
            "severity": "HIGH",
            "code": issue,
        }
        for line, issue in enumerate(
            ("Command Injection", "SQL Injection"),
            start=1,
        )
    ]
    monkeypatch.setattr(cli, "scan_directory", lambda *_args, **_kwargs: findings)

    result = CliRunner().invoke(
        cli.app,
        [
            "scan", str(target), "--no-ai", "--no-deps", "--format", "text",
            "--cwe", "CWE-78", "--exclude-cwe", "89",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Command Injection" in result.output
    assert "SQL Injection" not in result.output


def test_cli_rejects_invalid_cwe_identifier(tmp_path):
    target = tmp_path / "sample.py"
    target.write_text("pass\n", encoding="utf-8")

    result = CliRunner().invoke(
        cli.app,
        ["scan", str(target), "--cwe", "CWE-ABC"],
    )

    assert result.exit_code == 2
    assert "Expected CWE identifiers" in result.output
