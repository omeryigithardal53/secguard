import pytest

from secguard.scanner import scan_directory


@pytest.mark.parametrize("source", ["req.query.term", "req.body.command"])
def test_javascript_taint_reaches_sink_through_same_file_helper(tmp_path, source):
    target = tmp_path / "route.js"
    target.write_text(
        "function executeQuery(value) {\n"
        "  db.query(`SELECT * FROM records WHERE value = '${value}'`);\n"
        "}\n"
        f"executeQuery({source});\n",
        encoding="utf-8",
    )

    finding = next(
        item for item in scan_directory(str(target))
        if item["issue"] == "SQL Injection (Tree-sitter Taint Flow)"
    )

    assert finding["line"] == 2
    assert finding["code_flow"]
    flow_code = [step["code"] for step in finding["code_flow"]]
    assert any(source in code for code in flow_code)
    assert any("executeQuery(" in code for code in flow_code)
    assert any("db.query(" in code for code in flow_code)


def test_javascript_helper_return_preserves_taint(tmp_path):
    target = tmp_path / "returned.js"
    target.write_text(
        "function readValue(request) {\n"
        "  return request.query.value;\n"
        "}\n"
        "const value = readValue(req);\n"
        "db.query(`SELECT * FROM records WHERE value = '${value}'`);\n",
        encoding="utf-8",
    )

    finding = next(
        item for item in scan_directory(str(target))
        if item["issue"] == "SQL Injection (Tree-sitter Taint Flow)"
    )

    assert finding["code_flow"]
    assert any("request.query.value" in step["code"] for step in finding["code_flow"])


def test_realistic_secret_is_reported_but_placeholders_are_ignored(tmp_path):
    target = tmp_path / "credentials.js"
    target.write_text(
        'const api_key = "sk-proj-7F3a9K2mP8vR4xN6cD1qW5zB0hL3jS9u";\n'
        'const password = "changeme";\n'
        'const token = "dummy_secret_example";\n',
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert any(
        finding["line"] == 1
        and (
            "Secret" in finding["issue"]
            or "Token" in finding["issue"]
            or "API Key" in finding["issue"]
        )
        for finding in findings
    )
    assert not any(finding["line"] in {2, 3} for finding in findings)


def test_secret_in_example_file_is_not_reported(tmp_path):
    target = tmp_path / "credentials.example.js"
    target.write_text(
        'const api_key = "sk-proj-7F3a9K2mP8vR4xN6cD1qW5zB0hL3jS9u";\n',
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert not any(
        "Secret" in finding["issue"]
        or "Token" in finding["issue"]
        or "API Key" in finding["issue"]
        for finding in findings
    )
