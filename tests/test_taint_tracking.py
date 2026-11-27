import pytest

from secguard import scanner


def _findings(source: str) -> list[tuple[int, str]]:
    return scanner._scan_python_ast(source)


def test_taint_flows_from_request_through_multiline_sql_and_http_sinks():
    findings = _findings(
        """
def handler():
    value = request.args.get(
        "value"
    )
    query = "SELECT * FROM users WHERE name = '" + value
    cursor.execute(query)
    target = "https://" + value
    requests.get(target)
"""
    )

    assert any("SQL Injection" in issue for _, issue in findings)
    assert any("SSRF" in issue for _, issue in findings)


def test_tainted_path_and_shell_arguments_include_source_line():
    findings = _findings(
        """
def handler():
    user_path = input()
    open(user_path)
    command = request.form.get("command")
    subprocess.run(command, shell=True)
"""
    )

    assert any(
        line == 3 and "Path Traversal" in issue and "kaynak satır 3" in issue
        for line, issue in findings
    )
    assert any(
        line == 6 and "Command Injection" in issue and "kaynak satır 5" in issue
        for line, issue in findings
    )


def test_same_name_in_another_function_does_not_inherit_taint():
    findings = _findings(
        """
def source():
    url = request.args.get("url")

def sink():
    requests.get(url)
"""
    )

    assert not any("SSRF" in issue for _, issue in findings)


def test_internal_file_and_dictionary_accesses_are_not_external_sources():
    findings = _findings(
        '''
from pathlib import Path
import json

def load_config(cfg, headers):
    content = Path("config.json").read_text()
    parsed = json.loads(content)
    token = cfg.get("token")
    auth = headers["Authorization"]
    Path("cache.json").write_text(json.dumps({"token": token, "auth": auth}))
    open(cfg["path"])
    requests.get(cfg["api_url"])
'''
    )

    assert findings == []


def test_route_parameter_still_flows_to_http_sink():
    findings = _findings(
        '''
@app.get("/fetch")
def fetch(target_url):
    requests.get(target_url)
'''
    )

    assert any("SSRF" in issue for _, issue in findings)


def test_sync_and_async_parameters_are_tainted_sources():
    findings = _findings(
        """
def handler(target):
    requests.get(target)

async def async_handler(path):
    open(path)
"""
    )

    assert any("SSRF" in issue for _, issue in findings)
    assert any("Path Traversal" in issue for _, issue in findings)


@pytest.mark.parametrize(
    "source",
    [
        "input()",
        "sys.argv[1]",
        'os.environ.get("TARGET_URL")',
        'request.args.get("url")',
        'request.form.get("url")',
        "request.json",
        "request.values",
        "request.headers",
        "request.cookies",
    ],
)
def test_declared_sources_taint_http_urls(source):
    findings = _findings(
        f"""
def handler():
    target = {source}
    httpx.get(target)
"""
    )

    assert any("SSRF" in issue for _, issue in findings)


@pytest.mark.parametrize(
    ("expression", "sink"),
    [
        ('request.get_json().get("url", "")', "requests.get"),
        (
            '(request.get_json(silent=True) or {}).get("url", "")',
            "httpx.get",
        ),
        ('request.get_json()["url"]', "urllib.request.urlopen"),
    ],
)
def test_request_get_json_values_taint_http_urls(expression, sink):
    findings = _findings(
        f"""
def handler():
    target_url = {expression}
    {sink}(target_url)
"""
    )

    assert any("SSRF" in issue for _, issue in findings)


@pytest.mark.parametrize(
    "sanitizer",
    [
        "os.path.basename",
        "shlex.quote",
        "int",
        "float",
        "uuid.UUID",
    ],
)
def test_safe_converters_clear_taint(sanitizer):
    findings = _findings(
        f"""
def handler():
    raw = request.args.get("value")
    clean = {sanitizer}(raw)
    open(clean)
"""
    )

    assert not any("Path Traversal" in issue for _, issue in findings)


def test_sanitized_variable_and_constant_api_url_are_not_tainted():
    findings = _findings(
        """
API_URL = "https://api.example.test"

def handler():
    user_path = request.args.get("path")
    safe_path = os.path.basename(user_path)
    open(safe_path)
    requests.get(API_URL)
"""
    )

    assert not any("Path Traversal" in issue or "SSRF" in issue for _, issue in findings)


def test_parameterized_sql_and_non_sink_sql_fstring_are_not_reported():
    findings = _findings(
        """
def handler(uid):
    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))
    logger.info(f"SELECT result for {uid}")
"""
    )

    assert not any("SQL Injection" in issue for _, issue in findings)


def test_duplicate_same_line_ssrf_findings_are_collapsed(tmp_path):
    source = """
def handler():
    target_url = request.args.get("url")
    requests.get(target_url); httpx.get(target_url)
"""
    findings = _findings(source)

    ssrf_findings = [(line, issue) for line, issue in findings if "SSRF" in issue]
    assert len(ssrf_findings) == 1

    (tmp_path / "duplicate.py").write_text(source, encoding="utf-8")
    report_findings = scanner.scan_directory(str(tmp_path))
    report_ssrf = [
        finding for finding in report_findings if "SSRF" in finding["issue"]
    ]
    assert len(report_ssrf) == 1
    assert {
        "file",
        "abs_path",
        "line",
        "is_binary",
        "issue",
        "code",
        "context",
    } <= report_ssrf[0].keys()


def test_static_rule_definitions_are_not_reported_as_vulnerabilities():
    source = '''
import re

STATIC_PATTERNS = {
    "secret": re.compile("password=secretvalue"),
}
KNOWN_SECRET_RULES = [
    ("example", re.compile("password=secretvalue")),
]

def inspect_rules():
    dangerous_funcs = {"eval("}

password = "secretvalue"
'''

    line_issues, parse_ok = scanner._scan_text_content(source, ".py")

    assert parse_ok
    assert line_issues == {len(source.splitlines()): "Hardcoded Secret / API Key"}


def test_python_string_literals_and_regex_text_are_not_security_findings():
    source = r'''
import re

debug_text = "debug=True"
verify_text = "verify=False"
compiled_rule = re.compile(r"debug=True|verify=False|password=hardcodedpattern")
secret_pattern = r"debug=True|verify=False|aB3$dE7!fG9#hJ2%kL5"
'''

    line_issues, parse_ok = scanner._scan_text_content(source, ".py")

    assert parse_ok
    assert not any(
        "debug=True" in issue
        or "verify=False" in issue
        or "Yüksek Entropili" in issue
        or "Hardcoded Secret" in issue
        for issue in line_issues.values()
    )


def test_executable_debug_and_verify_options_are_still_reported():
    findings = _findings(
        """
def start_app():
    app.run(debug=True)
    requests.get("https://example.test", verify=False)
"""
    )

    assert any("debug=True" in issue for _, issue in findings)
    assert any("verify=False" in issue for _, issue in findings)
