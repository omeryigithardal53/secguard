import json
from pathlib import Path

import pytest

from secguard.reporter import render_sarif_report
from secguard.scanner import scan_directory


def _write_project(tmp_path: Path, files: dict[str, str]) -> Path:
    for relative_path, content in files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp_path


def _cross_file_findings(findings: list[dict]) -> list[dict]:
    return [
        finding
        for finding in findings
        if "Cross-File Data Flow" in finding.get("issue", "")
    ]


def _assert_flow(finding: dict, expected_files: tuple[str, ...]) -> None:
    flow = finding.get("code_flow")
    assert isinstance(flow, list) and len(flow) >= 3, finding
    assert all(
        step.get("file") and isinstance(step.get("line"), int)
        and step["line"] > 0 and step.get("message")
        for step in flow
    )
    assert all(any(step["file"] == name for step in flow) for name in expected_files)
    assert finding.get("call_chain")


def test_php_include_once_propagates_request_data_to_sql_helper(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "public/index.php": (
                "<?php\n"
                "include_once __DIR__ . '/../lib/query.php';\n"
                "$sql = $_GET['sql'];\n"
                "runQuery($sql);\n"
            ),
            "lib/query.php": (
                "<?php\n"
                "function runQuery($sql) {\n"
                "    $db->query($sql);\n"
                "}\n"
            ),
        },
    )

    findings = _cross_file_findings(scan_directory(str(project)))
    finding = next(item for item in findings if "SQL Injection Risk" in item["issue"])

    assert finding["file"] == "lib/query.php"
    _assert_flow(finding, ("public/index.php", "lib/query.php"))
    assert any("$_GET" in step["code"] for step in finding["code_flow"])
    sarif = json.loads(render_sarif_report([finding]))
    locations = sarif["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [
        item["location"]["physicalLocation"]["artifactLocation"]["uri"]
        for item in locations
    ] == ["public/index.php", "public/index.php", "lib/query.php"]


def test_php_returned_request_data_reaches_command_sink(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "app.php": (
                "<?php\n"
                "require_once 'input.php';\n"
                "$command = requestCommand();\n"
                "shell_exec($command);\n"
            ),
            "input.php": (
                "<?php\n"
                "function requestCommand() {\n"
                "    return $_REQUEST['command'];\n"
                "}\n"
            ),
        },
    )

    findings = _cross_file_findings(scan_directory(str(project)))
    finding = next(item for item in findings if "Command Injection Risk" in item["issue"])

    _assert_flow(finding, ("input.php", "app.php"))
    assert any("requestCommand()" in step["code"] for step in finding["code_flow"])


def test_php_dynamic_include_sink_is_reported_across_function_boundary(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "controller.php": (
                "<?php\n"
                "require 'loader.php';\n"
                "$page = $_GET['page'];\n"
                "loadPage($page);\n"
            ),
            "loader.php": (
                "<?php\n"
                "function loadPage($path) {\n"
                "    include_once $path;\n"
                "}\n"
            ),
        },
    )

    findings = _cross_file_findings(scan_directory(str(project)))
    finding = next(item for item in findings if "File Inclusion" in item["issue"])

    _assert_flow(finding, ("controller.php", "loader.php"))


def test_php_concatenated_request_path_reaches_file_sinks(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "paths.php": (
                "<?php\n"
                "$path = $_GET['file'] . '/report.txt';\n"
                "readfile($path);\n"
                "file_get_contents($path);\n"
                "fopen($path, 'r');\n"
                "unlink($path);\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    path_findings = [
        item for item in findings if "PHP Path Traversal" in item["issue"]
    ]

    assert [item["line"] for item in path_findings] == [3, 4, 5, 6]
    assert all("$_GET" in item["code_flow"][0]["code"] for item in path_findings)


@pytest.mark.parametrize(
    "include_expression",
    [
        '__DIR__ . "/render.php"',
        'dirname(__FILE__) . "/render.php"',
    ],
)
def test_php_typed_parameter_reaches_cross_file_xss_sink(
    tmp_path: Path,
    include_expression: str,
):
    project = _write_project(
        tmp_path,
        {
            "app.php": (
                "<?php\n"
                f"require_once {include_expression};\n"
                "$value = $_GET['value'];\n"
                "renderValue($value);\n"
            ),
            "render.php": (
                "<?php\n"
                "function renderValue(string $value): void {\n"
                "    echo $value;\n"
                "}\n"
            ),
        },
    )

    findings = _cross_file_findings(scan_directory(str(project)))
    finding = next(item for item in findings if "XSS" in item["issue"])

    assert finding["file"] == "render.php"
    _assert_flow(finding, ("app.php", "render.php"))


@pytest.mark.parametrize("sanitizer", ["escapeshellarg", "escapeshellcmd"])
@pytest.mark.parametrize("sink", ["shell_exec", "exec", "system", "passthru"])
def test_php_shell_sanitizers_suppress_command_execution(
    tmp_path: Path,
    sanitizer: str,
    sink: str,
):
    target = tmp_path / "command.php"
    target.write_text(
        "<?php\n"
        f"$command = {sanitizer}($_GET['command']);\n"
        f"{sink}($command);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert not any(
        "Dangerous Code / Command Execution" in item["issue"]
        or "Command Injection Risk" in item["issue"]
        for item in findings
    )


def test_php_literal_and_escaped_argument_suppress_command_execution(
    tmp_path: Path,
):
    target = tmp_path / "safe_command.php"
    target.write_text(
        "<?php\n"
        '$command = "cat " . escapeshellarg($filename);\n'
        "shell_exec($command);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert not any(
        "Dangerous Code / Command Execution" in item["issue"]
        or "Command Injection Risk" in item["issue"]
        or "scan.rule.command_execution" in item["issue"]
        for item in findings
    )


def test_php_shell_sanitizer_does_not_suppress_unescaped_concatenation(
    tmp_path: Path,
):
    target = tmp_path / "unsafe_command.php"
    target.write_text(
        "<?php\n"
        '$command = "cat " . $filename;\n'
        "shell_exec($command);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert any(
        "Dangerous Code / Command Execution" in item["issue"]
        or "Command Injection Risk" in item["issue"]
        or "scan.rule.command_execution" in item["issue"]
        for item in findings
    )


def test_same_file_php_flow_uses_non_cross_file_label(tmp_path: Path):
    target = tmp_path / "same_file.php"
    target.write_text(
        "<?php\n"
        "$path = $_GET['path'];\n"
        "readfile($path);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    finding = next(
        item for item in findings if "PHP Path Traversal Risk" in item["issue"]
    )

    assert "Data Flow" in finding["issue"]
    assert "Cross-File Data Flow" not in finding["issue"]


def test_php_shell_sanitizer_remains_effective_across_function_boundary(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "app.php": (
                "<?php\n"
                "require_once 'commands.php';\n"
                "$command = escapeshellarg($_GET['command']);\n"
                "runCommand($command);\n"
            ),
            "commands.php": (
                "<?php\n"
                "function runCommand(string $command): void {\n"
                "    system($command);\n"
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))

    assert not any(
        "Dangerous Code / Command Execution" in item["issue"]
        or "Command Injection Risk" in item["issue"]
        for item in findings
    )


def test_c_fgets_buffer_flows_through_header_to_command_sink(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/main.c": (
                '#include "command.h"\n'
                "#include <stdio.h>\n"
                "int main(void) {\n"
                "    char command[128];\n"
                "    fgets(command, sizeof command, stdin);\n"
                "    run_command(command);\n"
                "}\n"
            ),
            "src/command.h": 'void run_command(const char *command);\n',
            "src/command.c": (
                '#include "command.h"\n'
                "#include <stdlib.h>\n"
                "void run_command(const char *command) {\n"
                "    system(command);\n"
                "}\n"
            ),
        },
    )

    findings = _cross_file_findings(scan_directory(str(project)))
    finding = next(item for item in findings if "Command Injection Risk" in item["issue"])

    _assert_flow(finding, ("src/main.c", "src/command.c"))
    assert any("fgets" in step["code"] for step in finding["code_flow"])


def test_c_argv_flows_through_header_to_format_string_sink(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/main.c": (
                '#include "logging.h"\n'
                "int main(int argc, char **argv) {\n"
                "    if (argc > 1) log_message(argv[1]);\n"
                "}\n"
            ),
            "src/logging.h": "void log_message(const char *format);\n",
            "src/logging.c": (
                '#include "logging.h"\n'
                "#include <stdio.h>\n"
                "void log_message(const char *format) {\n"
                "    printf(format);\n"
                "}\n"
            ),
        },
    )

    findings = _cross_file_findings(scan_directory(str(project)))
    finding = next(item for item in findings if "Format String" in item["issue"])

    _assert_flow(finding, ("src/main.c", "src/logging.c"))
    assert "argv[1]" in finding["code_flow"][0]["code"]


def test_c_scanf_buffer_flows_to_cross_file_copy_sink(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/main.c": (
                '#include "copy.h"\n'
                "#include <stdio.h>\n"
                "int main(void) {\n"
                "    char input[128], output[8];\n"
                "    scanf(\"%127s\", input);\n"
                "    copy_value(output, input);\n"
                "}\n"
            ),
            "src/copy.h": "void copy_value(char *out, const char *input);\n",
            "src/copy.c": (
                '#include "copy.h"\n'
                "#include <string.h>\n"
                "void copy_value(char *out, const char *input) {\n"
                "    strcpy(out, input);\n"
                "}\n"
            ),
        },
    )

    findings = _cross_file_findings(scan_directory(str(project)))
    finding = next(item for item in findings if "Buffer Overflow" in item["issue"])

    _assert_flow(finding, ("src/main.c", "src/copy.c"))


@pytest.mark.parametrize(
    "files",
    [
        {
            "app.php": (
                "<?php\n"
                "require 'commands.php';\n"
                "$command = escapeshellarg($_GET['command']);\n"
                "runCommand($command);\n"
            ),
            "commands.php": (
                "<?php\n"
                "function runCommand($command) { system($command); }\n"
            ),
        },
        {
            "app.php": (
                "<?php\n"
                "require 'queries.php';\n"
                "$id = intval($_GET['id']);\n"
                "runQuery($id);\n"
            ),
            "queries.php": (
                "<?php\n"
                "function runQuery($id) { $db->query($id); }\n"
            ),
        },
        {
            "app.php": (
                "<?php\n"
                "require 'queries.php';\n"
                "$stmt = $db->prepare('SELECT * FROM users WHERE id = ?');\n"
                "$stmt->bind_param('i', $_GET['id']);\n"
                "$stmt->execute();\n"
            ),
            "queries.php": "<?php\nfunction helper() { return 1; }\n",
        },
        {
            "src/main.c": (
                '#include "commands.h"\n'
                "#include <stdlib.h>\n"
                "int main(int argc, char **argv) {\n"
                "    if (argc > 1) run_command(strtol(argv[1], 0, 10));\n"
                "}\n"
            ),
            "src/commands.h": "void run_command(long command);\n",
            "src/commands.c": (
                '#include "commands.h"\n'
                "#include <stdlib.h>\n"
                "void run_command(long command) { system(command); }\n"
            ),
        },
        {
            "src/main.c": (
                '#include "commands.h"\n'
                "#include <stdio.h>\n"
                "int main(void) {\n"
                "    char command[128];\n"
                "    fgets(command, sizeof command, stdin);\n"
                "    if (!is_allowed(command)) return 1;\n"
                "    run_command(command);\n"
                "}\n"
            ),
            "src/commands.h": (
                "int is_allowed(const char *command);\n"
                "void run_command(const char *command);\n"
            ),
            "src/commands.c": (
                '#include "commands.h"\n'
                "#include <stdlib.h>\n"
                "void run_command(const char *command) { system(command); }\n"
            ),
        },
    ],
)
def test_sanitized_or_parameterized_cross_file_flows_are_not_reported(
    tmp_path: Path, files: dict[str, str]
):
    project = _write_project(tmp_path, files)

    assert _cross_file_findings(scan_directory(str(project))) == []
