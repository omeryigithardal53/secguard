import json
import subprocess

import pytest
from typer.testing import CliRunner

from secguard import ai_engine, cli
from secguard.reporter import render_sarif_report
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

    assert any(item["issue"] == "Unsafe CORS Configuration" for item in findings)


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
        {"issue": "SQL Injection Risk (Dynamic Query)"},
        {"is_vulnerable": True, "severity": "HIGH"},
    )["severity"] == "CRITICAL"
    assert ai_engine._apply_finding_policy(
        {"issue": "Remote Code Execution"},
        {"is_vulnerable": True, "severity": "HIGH"},
    )["severity"] == "CRITICAL"
    assert ai_engine._apply_finding_policy(
        {"issue": "Unsafe CORS Configuration"},
        {"is_vulnerable": True, "severity": "MEDIUM"},
        lang="Python",
    )["title"] == "Unsafe CORS Configuration"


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


def test_ai_validator_defaults_to_python_path_validation():
    raw = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "Validate the path",
        "vulnerable_code": "open(user_path)",
        "fixed_code": "target_path = Path(base) / Path(user_path).name",
    })

    result, feedback = ai_engine._validate_with_feedback(
        raw,
        "open(user_path)",
        issue="Path Traversal",
    )

    assert result is None
    assert ".resolve()" in feedback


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


def test_cross_file_user_input_reaches_imported_sql_sink(tmp_path):
    (tmp_path / "api_handler.py").write_text(
        "from db_service import load_record\n"
        "def handler(request):\n"
        "    record_id = request.args.get('id')\n"
        "    return load_record(record_id)\n"
    )
    (tmp_path / "db_service.py").write_text(
        "def load_record(record_id):\n"
        "    query = 'SELECT * FROM records WHERE id = ' + record_id\n"
        "    cursor.execute(query)\n"
    )

    findings = scan_directory(str(tmp_path))

    cross_file = next(
        item for item in findings
        if "Cross-File Data Flow" in item["issue"]
    )
    assert cross_file["file"] == "api_handler.py -> db_service.py"
    assert "api_handler.py:3" in cross_file["context"]
    assert "db_service.py:3" in cross_file["context"]
    assert "cursor.execute(query)" in cross_file["context"]
    assert cross_file["function_context"].startswith("def handler")


def test_cross_file_module_qualified_call_is_followed(tmp_path):
    (tmp_path / "api_handler.py").write_text(
        "import db_service\n"
        "def handler(request):\n"
        "    value = request.args.get('id')\n"
        "    return db_service.load_record(value)\n"
    )
    (tmp_path / "db_service.py").write_text(
        "def load_record(value):\n"
        "    cursor.execute(value)\n"
    )

    findings = scan_directory(str(tmp_path))

    assert any("Cross-File Data Flow" in item["issue"] for item in findings)


def test_external_id_mutation_without_authorization_flags_possible_idor(tmp_path):
    target = tmp_path / "routes.py"
    target.write_text(
        "def delete_record(record_id):\n"
        "    database.delete(record_id)\n"
    )

    findings = scan_directory(str(target))

    assert any(
        item["issue"] == "Potential Missing Authorization / IDOR Check"
        for item in findings
    )


def test_id_mutation_with_authorization_context_is_not_flagged(tmp_path):
    target = tmp_path / "routes.py"
    target.write_text(
        "def delete_record(record_id, current_user):\n"
        "    if current_user.id != record_id:\n"
        "        raise PermissionError()\n"
        "    database.delete(record_id)\n"
    )

    findings = scan_directory(str(target))

    assert not any(
        "Potential Missing Authorization / IDOR Check" in item["issue"]
        for item in findings
    )


def test_minified_javascript_reports_distinct_findings_on_one_line(tmp_path):
    target = tmp_path / "bundle.js"
    target.write_text(
        "const user = req.query.value; eval(user); "
        "element.innerHTML = user; " + (" " * 320) + "\n"
    )

    findings = scan_directory(str(target))
    issues = {item["issue"] for item in findings}

    assert any("eval" in issue or "Code Injection" in issue for issue in issues)
    assert any("DOM XSS" in issue for issue in issues)
    assert len([item for item in findings if item["line"] == 1]) >= 2
    assert all(len(item["context"]) <= 500 for item in findings if item["line"] == 1)


def test_string_concatenated_eval_is_detected_as_obfuscation(tmp_path):
    target = tmp_path / "obfuscated.js"
    target.write_text('const fn = "ev" + "al"; fn(userInput);\n')

    findings = scan_directory(str(target))

    assert any("Obfuscated eval" in item["issue"] for item in findings)


def test_ai_patch_cleanup_strips_git_diff_prefixes():
    cleaned = ai_engine._clean_patch_text(
        "+ safeCall();\n- unsafeCall();",
        "",
        "JavaScript",
    )

    assert cleaned == "safeCall();\nunsafeCall();"


def test_standalone_md5_or_sha1_findings_are_medium():
    result = ai_engine._apply_finding_policy(
        {"issue": "Weak Cryptographic Hash (hashlib.md5)"},
        {"is_vulnerable": True, "severity": "HIGH"},
    )

    assert result["severity"] == "MEDIUM"


def test_path_traversal_finding_survives_rejected_ai_patch(monkeypatch):
    finding = {
        "file": "download.py",
        "line": 2,
        "issue": "Path Traversal",
        "code": "return open(user_path)",
        "context": (
            "def download(user_path):\n"
            "    return open(user_path)"
        ),
    }
    rejected_response = json.dumps({
        "is_vulnerable": True,
        "severity": "HIGH",
        "explanation": "User-controlled path is opened.",
        "vulnerable_code": "return open(user_path)",
        "fixed_code": (
            "base_dir = Path(base).resolve()\n"
            "target_path = Path(base).resolve() / Path(user_path).resolve()\n"
            "if not target_path.is_relative_to(base_dir):\n"
            "    raise ValueError('outside base')"
        ),
    })
    monkeypatch.setattr(ai_engine, "_local_config", lambda lang="en": {"model": "test"})
    monkeypatch.setattr(
        ai_engine,
        "_completion_requester",
        lambda _cfg, *_args, **_kwargs: (lambda *_args, **_kwargs: rejected_response, {}),
    )

    verdict = ai_engine.analyze_finding(finding, local=True)

    assert verdict is not None
    assert verdict["is_vulnerable"] is True
    assert verdict["fixed_code"].startswith("Patch validation failed:")
    assert "verify containment" in verdict["fixed_code"]


def test_batch_keeps_path_traversal_finding_when_fix_is_rejected(monkeypatch):
    finding = {
        "file": "download.py",
        "line": 2,
        "issue": "Path Traversal",
        "code": "return open(user_path)",
        "context": "def download(user_path):\n    return open(user_path)",
    }
    response = json.dumps([{
        "index": 0,
        "is_vulnerable": True,
        "severity": "HIGH",
        "title": "Path Traversal",
        "description": "User-controlled path is opened.",
        "fix": (
            "base_dir = Path(base).resolve()\n"
            "target_path = Path(base).resolve() / Path(user_path).resolve()\n"
            "if not target_path.is_relative_to(base_dir):\n"
            "    raise ValueError('outside base')"
        ),
    }])
    monkeypatch.setattr(ai_engine, "load_config", lambda: {"model": "test"})
    monkeypatch.setattr(
        ai_engine,
        "_completion_requester",
        lambda _cfg, **_kwargs: (lambda *_args, **_kwargs: response, {"using_local": False}),
    )

    verdicts = ai_engine._analyze_finding_batch([finding])

    assert verdicts[0] is not None
    assert verdicts[0]["is_vulnerable"] is True
    assert verdicts[0]["fixed_code"].startswith("Patch validation failed:")
    assert (
        "proposed patch was rejected by safety checks"
        in verdicts[0]["explanation"]
    )


@pytest.mark.parametrize(
    ("query_call", "imports"),
    [
        ("User.objects.raw(query)", ""),
        ("User.objects.extra(where=[query])", ""),
        ("text(query)", "from sqlalchemy import text\n"),
    ],
)
def test_orm_dynamic_queries_are_reported(tmp_path, query_call, imports):
    target = tmp_path / "orm.py"
    target.write_text(
        imports
        + "def search(request):\n"
        "    query = 'SELECT * FROM users WHERE id=' + request.args.get('id')\n"
        f"    return {query_call}\n"
    )

    findings = scan_directory(str(target))

    assert any("ORM Injection" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    ("template_source", "template_call"),
    [
        (
            "from jinja2 import Template\n",
            "template = Template(request.args.get('template'))\n"
            "    return template.render()",
        ),
        (
            "from flask import render_template_string\n",
            "return render_template_string(request.args.get('template'))",
        ),
    ],
)
def test_dynamic_template_content_is_ssti(tmp_path, template_source, template_call):
    target = tmp_path / "templates.py"
    target.write_text(
        template_source
        + "def render(request):\n"
        f"    {template_call}\n"
    )

    findings = scan_directory(str(target))

    assert any("SSTI" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    ("source", "expected_issue"),
    [
        ("import pickle\npickle.loads(data)\n", "Unsafe Deserialization"),
        ("import yaml\nyaml.load(data)\n", "Unsafe YAML Deserialization"),
        (
            "import xml.etree.ElementTree as ET\nET.fromstring(data)\n",
            "XXE Risk",
        ),
    ],
)
def test_unsafe_deserialization_and_xml_parsers_are_reported(
    tmp_path,
    source,
    expected_issue,
):
    target = tmp_path / "deserialize.py"
    target.write_text(source)

    findings = scan_directory(str(target))

    assert any(expected_issue in item["issue"] for item in findings)


@pytest.mark.parametrize(
    ("source", "expected_issue"),
    [
        (
            "import os, shlex\n"
            "def run(request):\n"
            "    os.system(shlex.quote(request.args.get('cmd')))\n",
            "Command Injection",
        ),
        (
            "import os, shlex\n"
            "def run():\n"
            "    command = shlex.quote(input())\n"
            "    os.system(command)\n",
            "Command Injection",
        ),
        (
            "from markupsafe import escape\n"
            "def render(request):\n"
            "    mark_safe(escape(request.args.get('html')))\n",
            "Potential XSS",
        ),
        (
            "import html\n"
            "def render(request):\n"
            "    mark_safe(html.escape(request.args.get('html')))\n",
            "Potential XSS",
        ),
        (
            "import bleach\n"
            "def render(request):\n"
            "    safe_html = bleach.clean(request.args.get('html'))\n"
            "    mark_safe(safe_html)\n",
            "Potential XSS",
        ),
    ],
)
def test_recognized_sanitizers_suppress_relevant_sink_findings(
    tmp_path,
    source,
    expected_issue,
):
    target = tmp_path / "sanitized.py"
    target.write_text(source)

    findings = scan_directory(str(target))

    assert not any(expected_issue in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "command",
    [
        "'echo ' + shlex.quote(input())",
        "f'echo {shlex.quote(input())}'",
    ],
)
def test_quoted_command_components_do_not_trigger_shell_findings(
    tmp_path,
    command,
):
    target = tmp_path / "quoted_command.py"
    target.write_text(
        "import os, shlex\n"
        "def run():\n"
        f"    os.system({command})\n"
    )

    findings = scan_directory(str(target))

    assert not any(
        "Command Injection" in item["issue"]
        or "Dangerous Function Call (os.system)" in item["issue"]
        for item in findings
    )


@pytest.mark.parametrize(
    "expression",
    [
        '"ping -c 1 " + shlex.quote(host)',
        'f"ping -c 1 {shlex.quote(host)}"',
        '"ping -c 1 %s" % shlex.quote(host)',
        '"ping -c 1 {}".format(shlex.quote(host))',
    ],
)
def test_composed_shlex_quoted_command_is_safe_for_shell_true(
    tmp_path,
    expression,
):
    target = tmp_path / "quoted_subprocess.py"
    target.write_text(
        "import shlex, subprocess\n"
        "host = input()\n"
        f"command = {expression}\n"
        "subprocess.run(command, shell=True)\n"
    )

    findings = scan_directory(str(target))

    assert not any(
        "Command Injection Risk (subprocess.run shell=True" in item["issue"]
        for item in findings
    )


def test_subprocess_shell_command_issue_uses_correct_english_spelling(tmp_path):
    target = tmp_path / "shell_command.py"
    target.write_text(
        "import subprocess\n"
        "def run(command):\n"
        "    subprocess.run('echo ' + command, shell=True)\n"
    )

    findings = scan_directory(str(target))
    command_findings = [
        item for item in findings if "Command Injection" in item["issue"]
    ]

    assert command_findings
    assert all("Command Injection Risk" in item["issue"] for item in command_findings)
    assert all("Riski" not in item["issue"] for item in command_findings)


def test_defusedxml_parser_does_not_trigger_standard_xml_finding(tmp_path):
    target = tmp_path / "safe_xml.py"
    target.write_text(
        "import defusedxml.ElementTree as ET\n"
        "def parse(data):\n"
        "    return ET.fromstring(data)\n"
    )

    findings = scan_directory(str(target))

    assert not any("XXE Risk" in item["issue"] for item in findings)


def test_class_attribute_taint_reaches_sink_in_another_method(tmp_path):
    target = tmp_path / "controller.py"
    target.write_text(
        "class Controller:\n"
        "    def save(self, request):\n"
        "        self.query = request.args.get('query')\n"
        "    def run(self):\n"
        "        cursor.execute(self.query)\n"
    )

    findings = scan_directory(str(target))

    assert any(
        "Intra-Class Data Flow" in item["issue"]
        and "SQL Injection Risk" in item["issue"]
        for item in findings
    )


def test_class_attribute_keeps_command_taint_sanitized_for_shell_sink(tmp_path):
    target = tmp_path / "runner.py"
    target.write_text(
        "import os, shlex\n"
        "class Runner:\n"
        "    def save(self, request):\n"
        "        self.command = shlex.quote(request.args.get('cmd'))\n"
        "    def run(self):\n"
        "        os.system(self.command)\n"
    )

    findings = scan_directory(str(target))

    assert not any("Command Injection" in item["issue"] for item in findings)


def test_three_file_taint_chain_includes_full_function_path(tmp_path):
    (tmp_path / "a.py").write_text(
        "from b import service\n"
        "def handler(request):\n"
        "    value = request.args.get('id')\n"
        "    return service(value)\n"
    )
    (tmp_path / "b.py").write_text(
        "from c import repository\n"
        "def service(value):\n"
        "    return repository(value)\n"
    )
    (tmp_path / "c.py").write_text(
        "def repository(value):\n"
        "    cursor.execute(value)\n"
    )

    findings = scan_directory(str(tmp_path))

    chain_finding = next(
        item for item in findings
        if "Cross-File Data Flow" in item["issue"]
        and item["file"] == "a.py -> c.py"
    )
    assert "a.py:handler -> b.py:service -> c.py:repository" in chain_finding["call_chain"]
    assert "c.py:2" in chain_finding["call_chain"]


def test_ai_policy_marks_pickle_ssti_and_orm_critical():
    for issue in (
        "Unsafe Deserialization (pickle.loads)",
        "Potential SSTI / XSS (dynamic render_template_string)",
        "ORM Injection Risk (Interprocedural Taint Flow: query)",
    ):
        verdict = ai_engine._apply_finding_policy(
            {"issue": issue},
            {"is_vulnerable": True, "severity": "HIGH"},
        )
        assert verdict["severity"] == "CRITICAL"


@pytest.mark.parametrize(
    ("filename", "source", "expected_issue"),
    [
        (
            "route.js",
            "const q = req.query.id;\ndb.query(q);\n",
            "SQL Injection (Tree-sitter Taint Flow)",
        ),
        (
            "route.php",
            "<?php\n$cmd = $_GET['cmd'];\nsystem($cmd);\n",
            "Dangerous Code / Command Execution (Tree-sitter Taint Flow)",
        ),
        (
            "route.c",
            "void run(int argc, char **argv) {\n"
            "  char *cmd = argv[1];\n"
            "  popen(cmd, \"r\");\n"
            "}\n",
            "Unsafe C Sink (Tree-sitter Taint Flow)",
        ),
    ],
)
def test_tree_sitter_tracks_taint_in_js_php_and_c(
    tmp_path, filename, source, expected_issue
):
    target = tmp_path / filename
    target.write_text(source)

    findings = scan_directory(str(target))

    assert any(expected_issue in item["issue"] for item in findings)


def test_tree_sitter_tracks_eval_alias_and_respects_html_sanitizer(tmp_path):
    target = tmp_path / "route.js"
    target.write_text(
        "const fn = eval;\n"
        "fn(req.query.script);\n"
        "const safe = DOMPurify.sanitize(req.query.html);\n"
        "element.innerHTML = safe;\n"
    )

    findings = scan_directory(str(target))

    assert any("Tree-sitter Taint Flow" in item["issue"] for item in findings)
    assert not any("innerHTML" in item["issue"] for item in findings)


def test_dockerfile_and_compose_security_rules_are_reported(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM ubuntu:latest\n"
        "USER root\n"
        "COPY .env /app/.env\n"
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  db:\n"
        "    privileged: true\n"
        "    ports:\n"
        '      - "0.0.0.0:5432:5432"\n'
        "    environment:\n"
        "      PASSWORD: plaintext\n"
        "  cache:\n"
        "    ports:\n"
        "      - target: 6379\n"
        "        published: 6379\n"
        "        host_ip: 0.0.0.0\n"
    )

    findings = scan_directory(str(tmp_path))
    issues = [item["issue"] for item in findings]

    assert any("no USER directive" not in issue and "root" in issue.lower() for issue in issues)
    assert any("latest" in issue for issue in issues)
    assert any("secret or environment file" in issue for issue in issues)
    assert any("privileged: true" in issue for issue in issues)
    assert any("port is exposed on all interfaces" in issue for issue in issues)
    assert any("hardcoded secret in environment" in issue for issue in issues)


def test_dockerfile_ignores_digest_pins_and_env_example(tmp_path):
    target = tmp_path / "Dockerfile"
    target.write_text(
        "FROM ubuntu@sha256:0123456789abcdef\n"
        "COPY .env.example /app/.env.example\n"
    )

    findings = scan_directory(str(target))

    assert not any("untagged or uncontrolled :latest base image" in item["issue"] for item in findings)
    assert not any(
        "secret or environment file is copied into the image" in item["issue"]
        for item in findings
    )


def test_diff_scan_only_scans_changed_lines(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "SecGuard Test"], cwd=tmp_path, check=True)
    target = tmp_path / "sample.py"
    target.write_text("safe_one()\nsafe_two()\n")
    subprocess.run(["git", "add", "sample.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "base"], cwd=tmp_path, check=True)
    target.write_text("safe_one()\nchanged_two()\n")

    def fake_scan(path):
        return [
            {"file": "sample.py", "abs_path": str(path), "line": 1, "issue": "old"},
            {"file": "sample.py", "abs_path": str(path), "line": 2, "issue": "changed"},
        ]

    monkeypatch.setattr(cli, "scan_directory", fake_scan)
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    result = CliRunner().invoke(
        cli.app,
        ["scan", str(tmp_path), "--diff", "--no-ai", "--no-deps", "--format", "text"],
    )

    assert result.exit_code == 0, result.output
    assert "sample.py:2 - changed" in result.output
    assert "sample.py:1 - old" not in result.output


def test_scan_sarif_format_emits_sarif_2_1_0(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [])
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])

    result = CliRunner().invoke(
        cli.app,
        ["scan", str(tmp_path), "--format", "sarif", "--no-ai", "--no-deps"],
    )

    assert result.exit_code == 0, result.output
    sarif = json.loads(result.stdout)
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    assert sarif["version"] == "2.1.0"
    assert "driver" in sarif["runs"][0]["tool"]
    assert "results" in sarif["runs"][0]


def test_sarif_results_include_rule_and_physical_location():
    report = json.loads(render_sarif_report([{
        "file": "src/example.py",
        "line": 7,
        "issue": "SQL Injection",
        "severity": "HIGH",
        "explanation": "Dynamic SQL query",
    }]))

    result = report["runs"][0]["results"][0]
    assert result["ruleId"]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 7


@pytest.mark.parametrize("expression", ['"md" + "5"', '"5dm"[::-1]'])
def test_hashlib_new_resolves_folded_weak_hash_names(tmp_path, expression):
    target = tmp_path / "weak_hash.py"
    target.write_text(
        "import hashlib\n"
        f"algorithm = {expression}\n"
        "hashlib.new(algorithm)\n"
    )
    findings = scan_directory(str(target))
    assert any("Weak Cryptographic Hash" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "source",
    [
        'options = {"debug": True, "host": "0.0.0.0"}\napp.run(**options)\n',
        'options = {}\noptions.update({"debug": True})\napp.run(**options)\n',
        'options = {"debug": True, "name": request.args["name"]}\napp.run(**options)\n',
    ],
)
def test_app_run_expanded_static_options_are_checked(tmp_path, source):
    target = tmp_path / "server.py"
    target.write_text(source)
    findings = scan_directory(str(target))
    assert any("Unsafe Server Configuration" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "source",
    [
        'import subprocess\ndef run():\n    subprocess.run(["sh", "-c", input()])\n',
        'import subprocess\ndef run():\n    command = ["bash", "-c", input()]\n    subprocess.Popen(command)\n',
        'import os\ndef run(request):\n    values = {}\n    values["command"] = request.args["cmd"]\n    os.system(values["command"])\n',
        'import os\ndef run(request):\n    values = {}\n    values.update({"command": request.args["cmd"]})\n    os.system(values["command"])\n',
        'import os\ndef run(request):\n    source = {"command": request.args["cmd"]}\n    values = {}\n    values.update(source)\n    os.system(values["command"])\n',
    ],
)
def test_subprocess_shell_vectors_with_user_input_are_detected(tmp_path, source):
    target = tmp_path / "command.py"
    target.write_text(source)
    findings = scan_directory(str(target))
    assert any("Command Injection" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "source, expected",
    [
        ("import numpy as np\nnp.load('data.npy', allow_pickle=True)\n", "numpy.load allow_pickle=True"),
        ("import yaml\nyaml.load_all(data, Loader=yaml.Loader)\n", "YAML Deserialization"),
        ("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n", None),
    ],
)
def test_numpy_and_yaml_deserialization_rules(tmp_path, source, expected):
    target = tmp_path / "deserialize.py"
    target.write_text(source)
    findings = scan_directory(str(target))
    if expected is None:
        assert not any("YAML Deserialization" in item["issue"] for item in findings)
    else:
        assert any(expected in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "source",
    [
        "def run(code):\n    compiled = compile(code, '<input>', 'exec')\n    exec(compiled)\n",
        "import types\ndef run(code):\n    types.FunctionType(compile(code, '<input>', 'exec'), {})\n",
    ],
)
def test_compiled_untrusted_code_execution_is_detected(tmp_path, source):
    target = tmp_path / "compile_exec.py"
    target.write_text(source)
    findings = scan_directory(str(target))
    assert any("compile output is executed" in item["issue"] for item in findings)


def test_manual_authorization_jwt_decode_is_detected_without_jwt_library(tmp_path):
    target = tmp_path / "jwt.py"
    target.write_text(
        "import base64, json\n"
        "def parse(request):\n"
        '    token = request.headers.get("Authorization").split()[1]\n'
        "    payload = base64.urlsafe_b64decode(token.split('.')[1])\n"
        "    return json.loads(payload)\n"
    )
    findings = scan_directory(str(target))
    assert any("Unverified JWT" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "source, expected",
    [
        (
            "import jinja2\ndef render(request):\n"
            "    env = jinja2.Environment()\n"
            "    return env.from_string(request.args['template']).render()\n",
            "SSTI",
        ),
        (
            "from pathlib import Path\n"
            "def read(request):\n"
            "    return (Path('/srv/data') / request.args['name']).read_text()\n",
            "Path Traversal",
        ),
        (
            "import requests\ndef fetch(request):\n"
            "    client = requests.Session()\n"
            "    return client.get(request.args['url'])\n",
            "SSRF",
        ),
        (
            "def redirect(request, response):\n"
            '    response.headers["Location"] = request.args["next"]\n',
            "Open Redirect",
        ),
        (
            "def redirect(request):\n"
            '    headers = {"Location": request.args["next"]}\n',
            "Open Redirect",
        ),
        (
            "def unpack(archive, destination):\n"
            "    for member in archive.getmembers():\n"
            "        target = destination / member.name\n"
            "        with open(target, 'wb') as output:\n"
            "            output.write(archive.extractfile(member).read())\n",
            "Tar Slip",
        ),
    ],
)
def test_indirect_python_object_taint_patterns(tmp_path, source, expected):
    target = tmp_path / "taint.py"
    target.write_text(source)
    findings = scan_directory(str(target))
    assert any(expected in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "source",
    [
        "import os, hashlib\nhashlib.new(os.environ['HASH_ALGORITHM'])\n",
        "def lookup(cursor, user_id):\n"
        "    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n",
        "import yaml\nyaml.safe_load(data)\n",
        "import hmac\nhmac.compare_digest(expected, supplied)\n",
    ],
)
def test_safe_indirect_python_patterns_are_not_reported(tmp_path, source):
    target = tmp_path / "safe.py"
    target.write_text(source)
    findings = scan_directory(str(target))
    issues = "\n".join(item["issue"] for item in findings)
    assert "Weak Cryptographic Hash" not in issues
    assert "SQL Injection" not in issues
    assert "YAML Deserialization" not in issues
    assert "Command Injection" not in issues


@pytest.mark.parametrize(
    "key, expression",
    [
        ("SECRET_KEY", '"terces"[::-1]'),
        ("API_KEY", '"yek-ipa"[::-1]'),
        ("TOKEN", '"nekot"[::-1]'),
        ("PASSWORD", '"drowssap"[::-1]'),
    ],
)
def test_config_update_reports_folded_hardcoded_secrets(tmp_path, key, expression):
    target = tmp_path / "config.py"
    target.write_text(f"config.update({{{key!r}: {expression}}})\n")

    findings = scan_directory(str(target))

    assert any("Hardcoded Secret / API Key" in item["issue"] for item in findings)


def test_environ_update_is_excluded_from_config_update_secret_rule(tmp_path):
    target = tmp_path / "config.py"
    target.write_text('import os\nos.environ.update({"SECRET_KEY": "hardcoded-value"})\n')

    findings = scan_directory(str(target))

    assert not any("Hardcoded Secret / API Key" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "client",
    ["requests.Session()", "httpx.Client()"],
)
def test_module_level_http_clients_are_tracked_in_route_functions(tmp_path, client):
    target = tmp_path / "routes.py"
    target.write_text(
        f"import requests, httpx\nhttp = {client}\n"
        "def route(request):\n"
        "    return http.get(request.args['url'])\n"
    )

    findings = scan_directory(str(target))

    assert any("SSRF" in item["issue"] for item in findings)


def test_flask_three_tuple_location_header_is_open_redirect(tmp_path):
    target = tmp_path / "routes.py"
    target.write_text(
        "def route(request):\n"
        '    return "redirecting", 302, {"Location": request.args["next"]}\n'
    )

    findings = scan_directory(str(target))

    assert any("Open Redirect" in item["issue"] for item in findings)


@pytest.mark.parametrize(
    "sink",
    [
        "send_file(Path('/srv/files') / request.args['name'])",
        "send_from_directory('/srv/files', Path('/srv/files') / request.args['name'])",
        "open(Path('/srv/files') / request.args['name'])",
    ],
)
def test_path_division_is_flagged_when_passed_directly_to_file_sinks(tmp_path, sink):
    target = tmp_path / "download.py"
    target.write_text(
        "from pathlib import Path\n"
        "def download(request):\n"
        f"    return {sink}\n"
    )

    findings = scan_directory(str(target))

    assert any("Path Traversal" in item["issue"] for item in findings)
