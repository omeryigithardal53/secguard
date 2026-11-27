import json

import pytest
from typer.testing import CliRunner

from secguard import ai_engine, cli
from secguard.scanner import scan_directory


@pytest.mark.parametrize(
    "call",
    [
        "requests.get(target)",
        "requests.post(target)",
        "httpx.get(target)",
        "httpx.post(target)",
        "urllib.request.urlopen(target)",
    ],
)
def test_python_http_sinks_flag_dynamic_urls(tmp_path, call):
    source = f"""
def fetch():
    target = build_target()
    {call}
"""
    target = tmp_path / "fetch.py"
    target.write_text(source)

    findings = scan_directory(str(target))

    assert any("SSRF" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "query",
    [
        '''query = (
        "SELECT * FROM users "
        + "WHERE name = '%s'" % username
    )''',
        '''query = (
        "SELECT * FROM users WHERE name = '{}'"
        .format(username)
    )''',
    ],
)
def test_multiline_sql_composition_is_detected(tmp_path, query):
    target = tmp_path / "query.py"
    target.write_text(
        "def lookup(username):\n"
        f"    {query}\n"
        "    cursor.execute(query)\n"
    )

    findings = scan_directory(str(target))

    assert any("SQL Injection" in item["issue"] for item in findings)


def test_authentication_exception_fallback_true_is_detected(tmp_path):
    target = tmp_path / "auth.py"
    target.write_text(
        "def authorize(user):\n"
        "    try:\n"
        "        return check_permission(user)\n"
        "    except Exception:\n"
        "        return True\n"
    )

    findings = scan_directory(str(target))

    assert any("Fail-Open" in item["issue"] for item in findings)


def test_swallowed_auth_exception_followed_by_true_is_detected(tmp_path):
    target = tmp_path / "auth.py"
    target.write_text(
        "def has_permission(user):\n"
        "    try:\n"
        "        check_permission(user)\n"
        "    except Exception:\n"
        "        pass\n"
        "    return True\n"
    )

    findings = scan_directory(str(target))

    assert any("Fail-Open" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    ("encoding", "expected_encoding"),
    [("utf-16", "utf-16"), ("utf-16-le", "utf-16-le")],
)
def test_utf16_source_is_decoded_and_encoding_is_reported(
    tmp_path,
    encoding,
    expected_encoding,
):
    target = tmp_path / "utf16.py"
    target.write_bytes(
        "import os\nuser_input = input()\nos.system(user_input)\n".encode(encoding)
    )

    findings = scan_directory(str(target))

    command_finding = next(item for item in findings if "Command Injection" in item["issue"])
    assert command_finding["encoding"] == expected_encoding
    assert "os.system(user_input)" in command_finding["context"]


def test_wildcard_cors_uses_standardized_issue_title(tmp_path):
    target = tmp_path / "cors.js"
    target.write_text('app.use(cors({ origin: "*" }));\n')

    findings = scan_directory(str(target))

    assert any(item["issue"] == "Güvensiz CORS Yapılandırması" for item in findings)


@pytest.mark.parametrize(
    ("fixed_code", "language", "expected_feedback"),
    [
        ("candidate = Path(base) / Path(user_path)", "Python", "Path Traversal"),
        ("value = eval(user_input)", "Python", "eval()"),
        ("system('echo ' . $user_input);", "PHP", "escapeshellarg()"),
    ],
)
def test_ai_validator_rejects_unsafe_patch_patterns(
    fixed_code,
    language,
    expected_feedback,
):
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Unsafe operation",
        "vulnerable_code": "unsafe_operation(user_input)",
        "fixed_code": fixed_code,
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "unsafe_operation(user_input)",
        lang=language,
        issue="Path Traversal",
    )

    assert result is None
    assert expected_feedback in feedback


def test_ai_policy_marks_rce_and_sqli_critical_and_normalizes_cors():
    assert ai_engine._apply_finding_policy(
        {"issue": "SQL Injection Riski"},
        {"is_vulnerable": True, "severity": "HIGH"},
    )["severity"] == "CRITICAL"
    assert ai_engine._apply_finding_policy(
        {"issue": "Remote Code Execution"},
        {"is_vulnerable": True, "severity": "HIGH"},
    )["severity"] == "CRITICAL"
    assert ai_engine._apply_finding_policy(
        {"issue": "Güvensiz CORS Yapılandırması"},
        {"is_vulnerable": True, "severity": "MEDIUM"},
    )["title"] == "Güvensiz CORS Yapılandırması"


def test_ai_validator_accepts_resolved_path_fix_with_basename_guard():
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Validate the path",
        "vulnerable_code": "open(user_path)",
        "fixed_code": (
            "base_dir = Path(base).resolve()\n"
            "target_path = (base_dir / Path(user_path).name).resolve()\n"
            "if not target_path.is_relative_to(base_dir):\n"
            "    raise ValueError('outside base')"
        ),
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "open(user_path)",
        lang="Python",
        issue="Path Traversal",
    )

    assert feedback == ""
    assert result is not None


def test_ai_validator_rejects_resolve_before_joining_user_path():
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Validate the path",
        "vulnerable_code": "open(user_path)",
        "fixed_code": (
            "base_dir = Path(base).resolve()\n"
            "target_path = Path(base).resolve() / Path(user_path).resolve()\n"
            "if not target_path.is_relative_to(base_dir):\n"
            "    raise ValueError('outside base')"
        ),
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "open(user_path)",
        lang="Python",
        issue="Path Traversal",
    )

    assert result is None
    assert "Path Traversal" in feedback


def test_ai_validator_cleans_line_numbers_and_duplicate_imports():
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Use a secure hash",
        "vulnerable_code": "digest = unsafe_hash(data)",
        "fixed_code": (
            "1: import hashlib\n"
            "2: import hashlib\n"
            "3: def calculate(data):\n"
            "4:     return hashlib.sha256(data).hexdigest()"
        ),
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "digest = unsafe_hash(data)",
        full_source="import hashlib\ndigest = unsafe_hash(data)\n",
        lang="Python",
        issue="Weak Hash",
    )

    assert feedback == ""
    assert result is not None
    assert result["fixed_code"] == (
        "def calculate(data):\n"
        "    return hashlib.sha256(data).hexdigest()"
    )


def test_ai_validator_rejects_relative_check_before_resolving_paths():
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Validate the path",
        "vulnerable_code": "open(user_path)",
        "fixed_code": (
            "base_dir = Path(base)\n"
            "target_path = (base_dir / Path(user_path).name).resolve()\n"
            "if not target_path.is_relative_to(base_dir):\n"
            "    raise ValueError('outside base')"
        ),
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "open(user_path)",
        lang="Python",
        issue="Path Traversal",
    )

    assert result is None
    assert ".resolve()" in feedback


def test_ai_validator_accepts_resolved_path_containment_check():
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Validate the path",
        "vulnerable_code": "open(user_path)",
        "fixed_code": (
            "base_dir = Path(base).resolve()\n"
            "target_path = (base_dir / Path(user_path).name).resolve()\n"
            "if not target_path.is_relative_to(base_dir):\n"
            "    raise ValueError('outside base')"
        ),
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "open(user_path)",
        lang="Python",
        issue="Path Traversal",
    )

    assert feedback == ""
    assert result is not None


@pytest.mark.parametrize("no_deps", [False, True])
def test_scan_dependency_scan_runs_unless_disabled(tmp_path, monkeypatch, no_deps):
    dependency_scan = []
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [])
    monkeypatch.setattr(
        cli,
        "scan_dependencies",
        lambda target: dependency_scan.append(target) or [],
    )
    arguments = ["scan", str(tmp_path), "--no-ai"]
    if no_deps:
        arguments.append("--no-deps")

    result = CliRunner().invoke(cli.app, arguments)

    assert result.exit_code == 0, result.output
    assert dependency_scan == ([] if no_deps else [str(tmp_path)])
