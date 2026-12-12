import json

import pytest
from typer.testing import CliRunner

from secguard import cli
from secguard.rules_loader import load_custom_rules
from secguard.scanner import scan_directory


def _write_rule(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _project(tmp_path, files):
    project = tmp_path / "project"
    project.mkdir()
    for relative_path, content in files.items():
        _write_rule(project / relative_path, content)
    return project


def test_loads_single_file_root_list_and_rule_directory(tmp_path):
    single = _write_rule(
        tmp_path / "single.yaml",
        "- id: list-rule\n"
        "  title: Direct list rule\n"
        "  pattern: dangerous_call\n",
    )
    rules_directory = tmp_path / "team-rules"
    _write_rule(
        rules_directory / "second.yml",
        "rules:\n"
        "  - id: directory-rule\n"
        "    message: Directory rule\n"
        "    pattern: weak_call\n",
    )
    _write_rule(
        rules_directory / "nested" / "third.yaml",
        "- id: nested-rule\n"
        "  message: Nested rule\n"
        "  pattern: exposed_call\n",
    )

    rules = load_custom_rules([single, rules_directory])

    assert [rule.id for rule in rules] == [
        "list-rule",
        "nested-rule",
        "directory-rule",
    ]
    assert rules[0].severity == "MEDIUM"
    assert rules[0].category == "Custom Rule"


def test_pattern_not_and_file_scope_filtering(tmp_path):
    project = _project(
        tmp_path,
        {
            "source.py": (
                "dangerous_call()\n"
                "dangerous_call()  # safe_exception\n"
            ),
            "source.ts": "dangerous_call()\n",
            "source.java": "dangerous_call()\n",
        },
    )
    rules_file = _write_rule(
        tmp_path / "rules.yml",
        "rules:\n"
        "  - id: python-rule\n"
        "    title: Python-only dangerous call\n"
        "    languages: [python]\n"
        "    pattern: dangerous_call\n"
        "    pattern_not: safe_exception\n"
        "  - id: typescript-rule\n"
        "    message: TypeScript dangerous call\n"
        "    extensions: [.ts]\n"
        "    pattern: dangerous_call\n"
        "  - id: java-rule\n"
        "    message: Java dangerous call\n"
        "    languages: [java]\n"
        "    pattern: dangerous_call\n",
    )

    findings = scan_directory(
        str(project),
        external_rules=load_custom_rules([rules_file]),
        use_cache=False,
    )
    custom_findings = {
        (finding["rule_id"], finding["file"], finding["line"])
        for finding in findings
        if finding.get("custom_rule")
    }

    assert custom_findings == {
        ("python-rule", "source.py", 1),
        ("typescript-rule", "source.ts", 1),
        ("java-rule", "source.java", 1),
    }


def test_long_lines_are_skipped_for_custom_patterns(tmp_path):
    project = _project(
        tmp_path,
        {"source.py": "dangerous_call()" + (" " * 1500) + "\n"},
    )
    rules_file = _write_rule(
        tmp_path / "rules.yml",
        "- id: long-line-rule\n"
        "  message: Long line pattern\n"
        "  pattern: dangerous_call\n",
    )

    findings = scan_directory(
        str(project),
        external_rules=load_custom_rules([rules_file]),
        use_cache=False,
    )

    assert not any(
        finding.get("rule_id") == "long-line-rule" for finding in findings
    )


@pytest.mark.parametrize(
    ("content", "error"),
    [
        ("rules: [\n", "Could not parse custom rules file"),
        ("- id: missing-pattern\n  title: Missing pattern\n", "pattern"),
        (
            "- id: invalid-regex\n  message: Bad regex\n  pattern: '['\n",
            "invalid regex in 'pattern'",
        ),
        (
            "- id: invalid-exclusion\n  message: Bad exclusion\n"
            "  pattern: value\n  pattern_not: '['\n",
            "invalid regex in 'pattern_not'",
        ),
    ],
)
def test_invalid_yaml_and_rules_raise_clear_value_errors(
    tmp_path,
    content,
    error,
):
    rules_file = _write_rule(tmp_path / "invalid.yml", content)

    with pytest.raises(ValueError, match=error):
        load_custom_rules([rules_file])


def test_duplicate_ids_across_rule_files_are_rejected(tmp_path):
    first = _write_rule(
        tmp_path / "first.yml",
        "- id: duplicate\n  message: First\n  pattern: first\n",
    )
    second = _write_rule(
        tmp_path / "second.yml",
        "- id: duplicate\n  message: Second\n  pattern: second\n",
    )

    with pytest.raises(ValueError, match="Duplicate custom rule id"):
        load_custom_rules([first, second])


def test_cli_sarif_emits_yaml_rule_id_and_metadata(tmp_path, monkeypatch):
    project = _project(
        tmp_path,
        {"source.py": "dangerous_call()\n"},
    )
    rules_file = _write_rule(
        tmp_path / "custom.yml",
        "- id: exact-sarif-rule-id\n"
        "  title: Dangerous call\n"
        "  severity: HIGH\n"
        "  category: Injection\n"
        "  cwe: CWE-78\n"
        "  owasp: A03:2021\n"
        "  remediation: Use a safe API.\n"
        "  languages: [python]\n"
        "  pattern: dangerous_call\n",
    )
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])

    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(project),
            "--rules",
            str(rules_file),
            "--no-default-rules",
            "--no-ai",
            "--no-deps",
            "--no-cache",
            "--format",
            "sarif",
        ],
    )

    assert result.exit_code == 0, result.output
    sarif = json.loads(result.stdout)
    run = sarif["runs"][0]
    assert run["results"][0]["ruleId"] == "exact-sarif-rule-id"
    assert run["results"][0]["properties"]["owasp"] == "A03:2021"
    assert run["tool"]["driver"]["rules"][0]["properties"]["category"] == "Injection"
    assert run["tool"]["driver"]["rules"][0]["help"]["text"] == "Use a safe API."


def test_target_default_rules_are_discovered_but_can_be_disabled(tmp_path, monkeypatch):
    project = _project(
        tmp_path,
        {"source.py": "dangerous_call()\n"},
    )
    _write_rule(
        project / ".secguard-rules.yml",
        "- id: automatic-rule\n"
        "  message: Automatically discovered rule\n"
        "  pattern: dangerous_call\n",
    )
    _write_rule(
        project / ".secguard" / "rules" / "team.yml",
        "- id: directory-automatic-rule\n"
        "  message: Automatically discovered directory rule\n"
        "  pattern: dangerous_call\n",
    )
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    runner = CliRunner()
    base_args = [
        "scan",
        str(project),
        "--no-ai",
        "--no-deps",
        "--no-cache",
        "--format",
        "json",
    ]

    automatic = runner.invoke(cli.app, base_args)
    disabled = runner.invoke(cli.app, [*base_args, "--no-default-rules"])

    assert automatic.exit_code == 0, automatic.output
    assert {
        finding["rule_id"]
        for finding in json.loads(automatic.stdout)["findings"]
        if finding.get("custom_rule")
    } == {"automatic-rule", "directory-automatic-rule"}
    assert disabled.exit_code == 0, disabled.output
    assert not any(
        finding.get("rule_id") in {
            "automatic-rule",
            "directory-automatic-rule",
        }
        for finding in json.loads(disabled.stdout)["findings"]
    )

    filtered = runner.invoke(
        cli.app,
        [*base_args, "--min-severity", "CRITICAL"],
    )
    assert filtered.exit_code == 0, filtered.output
    assert not any(
        finding.get("rule_id") in {
            "automatic-rule",
            "directory-automatic-rule",
        }
        for finding in json.loads(filtered.stdout)["findings"]
    )

