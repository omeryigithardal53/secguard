import json
import subprocess

from typer.testing import CliRunner

from secguard import ai_engine, cli
from secguard.patcher import apply_patch
from secguard.reporter import render_json_report, render_sarif_report
from secguard.scanner import scan_directory, scan_git_history


def _finding(target, code="value = input()"):
    return {
        "file": target.name,
        "abs_path": str(target),
        "line": 1,
        "issue": "Command Injection",
        "code": code,
        "context": code,
        "suppressed": False,
    }


def _safe_verdict(_findings, local=False):
    return [{
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Dynamic value is unsafe.",
        "vulnerable_code": "value = input()",
        "fixed_code": "value = str(input())",
        "patch_applicable": True,
    } for _ in _findings]


def _git(cwd, *args):
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def test_fix_apply_writes_validated_patch(tmp_path, monkeypatch):
    target = tmp_path / "example.py"
    target.write_text("value = input()\n")
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [_finding(target)])
    monkeypatch.setattr(cli, "analyze_findings", _safe_verdict)

    result = CliRunner().invoke(
        cli.app,
        ["fix", str(target), "--apply", "--local"],
    )

    assert result.exit_code == 0, result.output
    assert target.read_text() == "value = str(input())\n"
    assert "Düzeltildi" in result.output


def test_full_function_patch_replaces_containing_python_function_once(tmp_path):
    target = tmp_path / "profiles.py"
    target.write_text(
        "def helper():\n"
        "    return None\n"
        "\n"
        "def read_profile(root, filename):\n"
        "    target = root + \"/\" + filename\n"
        "    return open(target).read()\n"
    )
    fixed_function = (
        "def read_profile(root, filename):\n"
        "    safe_filename = filename.replace(\"..\", \"\")\n"
        "    target = root + \"/\" + safe_filename\n"
        "    return open(target).read()"
    )

    patched, message = apply_patch(
        str(target),
        "return open(target).read()",
        fixed_function,
        backup=False,
    )

    result = target.read_text()
    assert patched, message
    assert result.count("def read_profile(") == 1
    assert "safe_filename = filename.replace" in result
    assert "def helper():" in result
    assert result.count("return open(target).read()") == 1


def test_full_function_patch_replaces_containing_js_and_php_functions(tmp_path):
    examples = [
        (
            "profile.js",
            "function read_profile(root, filename) {\n"
            "  const value = root + filename;\n"
            "  return value;\n"
            "}\n",
            "return value;",
            "function read_profile(root, filename) {\n"
            "  const safe = filename.trim();\n"
            "  return safe;\n"
            "}",
            "function read_profile(",
        ),
        (
            "profile.php",
            "<?php\n"
            "function read_profile($root, $filename) {\n"
            "  $value = $root . $filename;\n"
            "  return $value;\n"
            "}\n",
            "return $value;",
            "function read_profile($root, $filename) {\n"
            "  $safe = trim($filename);\n"
            "  return $safe;\n"
            "}",
            "function read_profile(",
        ),
    ]

    for filename, original, vulnerable, fixed, signature in examples:
        target = tmp_path / filename
        target.write_text(original)
        patched, message = apply_patch(
            str(target),
            vulnerable,
            fixed,
            backup=False,
        )
        assert patched, message
        assert target.read_text().count(signature) == 1
        assert "return safe;" in target.read_text() or "$safe = trim" in target.read_text()


def test_fix_without_apply_shows_diff_and_leaves_file_unchanged(tmp_path, monkeypatch):
    target = tmp_path / "example.py"
    original = "value = input()\n"
    target.write_text(original)
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [_finding(target)])
    monkeypatch.setattr(cli, "analyze_findings", _safe_verdict)

    result = CliRunner().invoke(cli.app, ["fix", str(target), "--local"])

    assert result.exit_code == 0, result.output
    assert "--- a/" in result.output
    assert "+++ b/" in result.output
    assert target.read_text() == original


def test_fix_invalid_syntax_is_rejected_without_modifying_file(tmp_path, monkeypatch):
    target = tmp_path / "example.js"
    target.write_text("const value = input;\n")
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [{
        **_finding(target, "const value = input;"),
        "issue": "Command Injection",
    }])
    monkeypatch.setattr(cli, "analyze_findings", lambda _findings, local=False: [{
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Unsafe command.",
        "vulnerable_code": "const value = input;",
        "fixed_code": "const value = ;",
    }])

    result = CliRunner().invoke(cli.app, ["fix", str(target), "--apply", "--local"])

    assert result.exit_code == 1
    assert target.read_text() == "const value = input;\n"
    assert "Tree-sitter sözdizimi hatası" in result.output


def test_fix_verify_tests_failure_rolls_back_applied_patch(tmp_path, monkeypatch):
    target = tmp_path / "example.py"
    target.write_text("value = input()\n")
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [_finding(target)])
    monkeypatch.setattr(cli, "analyze_findings", _safe_verdict)
    monkeypatch.setattr(
        cli,
        "_verify_pytest",
        lambda _target: subprocess.CompletedProcess(
            args=["pytest"], returncode=1, stdout="tests failed", stderr=""
        ),
    )

    result = CliRunner().invoke(
        cli.app,
        ["fix", str(target), "--apply", "--verify-tests", "--local"],
    )

    assert result.exit_code == 1
    assert target.read_text() == "value = input()\n"
    assert "geri alındı" in result.output


def test_dom_xss_patch_rejects_innerhtml_and_uses_textcontent_fallback():
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Untrusted HTML reaches a DOM sink.",
        "vulnerable_code": "node.innerHTML = user_input;",
        "fixed_code": (
            "node.innerHTML = document.createTextNode(user_input).nodeValue;"
        ),
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "node.innerHTML = user_input;",
        lang="JavaScript",
        issue="DOM XSS",
    )
    fallback = ai_engine._preserve_rejected_patch_finding(
        {"issue": "DOM XSS"},
        raw,
        feedback,
        "node.innerHTML = user_input;",
        "",
        "JavaScript",
    )

    assert result is None
    assert "innerHTML" in feedback
    assert fallback["fixed_code"] == "node.textContent = user_input;"
    assert fallback["patch_applicable"] is True


def test_git_history_finds_secret_removed_from_current_file(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "SecGuard Test")
    target = tmp_path / "settings.py"
    target.write_text("API_KEY = 'placeholder'\n")
    _git(tmp_path, "add", "settings.py")
    _git(tmp_path, "commit", "-qm", "base")

    target.write_text(
        "API_KEY = 'AKIA1234567890ABCDEF'\n"
        "payload = 'a9F3q0V8z2K7m4P1x6N5c8R0'\n"
    )
    _git(tmp_path, "add", "settings.py")
    _git(tmp_path, "commit", "-qm", "add leaked key")

    target.write_text("API_KEY = 'placeholder'\n")
    _git(tmp_path, "add", "settings.py")
    _git(tmp_path, "commit", "-qm", "remove leaked key")

    findings = scan_git_history(str(tmp_path))

    secret = next(item for item in findings if "AWS Access Key" in item["issue"])
    assert secret["file"] == "settings.py"
    assert secret["commit"] and len(secret["commit"]) == 12
    assert secret["is_history"] is True
    assert secret["severity"] == "HIGH"
    assert any("Yüksek Entropili Gizli Bilgi" in item["issue"] for item in findings)
    report_findings = json.loads(render_json_report(findings, str(tmp_path)))["findings"]
    aws_report = next(item for item in report_findings if "AWS Access Key" in item["title"])
    assert aws_report["commit"] == secret["commit"]

    cli_result = CliRunner().invoke(
        cli.app,
        [
            "scan", str(tmp_path), "--history", "--max-commits", "2",
            "--no-ai", "--no-deps", "--format", "json",
        ],
    )
    assert cli_result.exit_code == 0, cli_result.output
    cli_findings = json.loads(cli_result.stdout)["findings"]
    cli_secret = next(item for item in cli_findings if "AWS Access Key" in item["title"])
    assert cli_secret["commit"] == secret["commit"]


def test_sarif_and_json_keep_suppression_state():
    finding = {
        "file": "ignored.py",
        "line": 2,
        "issue": "Command Injection",
        "severity": "HIGH",
        "explanation": "Suppressed finding.",
        "suppressed": True,
        "commit": "0123456789ab",
    }

    json_result = json.loads(render_json_report([finding], "."))
    sarif_result = json.loads(render_sarif_report([finding]))["runs"][0]["results"][0]

    assert json_result["findings"][0]["suppressed"] is True
    assert json_result["findings"][0]["commit"] == "0123456789ab"
    assert sarif_result["properties"]["commit"] == "0123456789ab"
    assert sarif_result["suppressions"][0]["kind"] == "inSource"


def test_secguard_ignore_suppresses_current_and_preceding_line_findings(tmp_path):
    target = tmp_path / "ignored.py"
    target.write_text(
        "import os\n"
        "# secguard: ignore\n"
        "os.system(input())\n"
        "os.system(input())  # secguard: ignore\n"
        "comment_like = '# secguard: ignore'\n"
        "os.system(input())\n"
    )

    findings = scan_directory(str(target))
    relevant = [item for item in findings if "Command Injection" in item["issue"]]

    assert len(relevant) == 3
    assert [item.get("suppressed") for item in relevant] == [True, True, False]


def test_scan_fail_on_high_exits_nonzero_for_high_finding(tmp_path, monkeypatch):
    target = tmp_path / "example.py"
    target.write_text("value = input()\n")
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [_finding(target)])
    monkeypatch.setattr(cli, "analyze_findings", _safe_verdict)

    result = CliRunner().invoke(
        cli.app,
        ["scan", str(target), "--local", "--no-deps", "--fail-on", "high"],
    )

    assert result.exit_code == 1
    assert "CI eşiği aşıldı" in result.output


def test_scan_fail_on_ignores_suppressed_high_finding(tmp_path, monkeypatch):
    target = tmp_path / "example.py"
    target.write_text("value = input()\n")
    finding = {**_finding(target), "severity": "HIGH", "suppressed": True}
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [finding])
    monkeypatch.setattr(
        cli,
        "analyze_findings",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("suppressed finding analyzed")),
    )

    result = CliRunner().invoke(
        cli.app,
        ["scan", str(target), "--local", "--no-deps", "--fail-on", "high"],
    )

    assert result.exit_code == 0, result.output
