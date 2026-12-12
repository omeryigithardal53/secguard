import subprocess

from typer.testing import CliRunner

from secguard import cli
from secguard.scanner import scan_directory


def _findings(target):
    return scan_directory(str(target))


def test_javascript_template_sql_injection_has_code_flow(tmp_path):
    target = tmp_path / "query.js"
    target.write_text(
        "const userId = req.params.id;\n"
        "db.query(`SELECT * FROM users WHERE id = '${userId}'`);\n"
    )

    finding = next(
        item for item in _findings(target)
        if "SQL Injection" in item["issue"]
    )

    assert finding["code_flow"]
    assert [step["line"] for step in finding["code_flow"]] == [1, 2]


def test_javascript_execsync_command_injection_has_code_flow(tmp_path):
    target = tmp_path / "command.js"
    target.write_text(
        "execSync(`echo ${req.body.command}`);\n"
        "spawnSync('echo', [req.body.argument]);\n"
    )

    findings = [
        item for item in _findings(target)
        if "Code Execution Risk" in item["issue"]
    ]

    assert len(findings) == 2
    assert all(item["code_flow"] for item in findings)


def test_dynamic_nested_assignment_detects_prototype_pollution(tmp_path):
    target = tmp_path / "objects.js"
    target.write_text(
        "const target = {};\n"
        "target[first][second] = req.body.value;\n"
    )

    finding = next(
        item for item in _findings(target)
        if "Prototype Pollution" in item["issue"]
    )

    assert [step["line"] for step in finding["code_flow"]] == [2, 2]


def test_prototype_guard_suppresses_nested_assignment_finding(tmp_path):
    target = tmp_path / "guarded.js"
    target.write_text(
        "function assign(target, first, second) {\n"
        "  if (first === '__proto__') return;\n"
        "  if (first === 'constructor') return;\n"
        "  target[first][second] = req.body.value;\n"
        "}\n"
    )

    assert not any(
        "Prototype Pollution" in item["issue"]
        for item in _findings(target)
    )


def test_c_unbounded_string_sinks_report_tainted_flows(tmp_path):
    target = tmp_path / "buffers.c"
    target.write_text(
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "void copy(int argc, char **argv) {\n"
        "  char buffer[32];\n"
        "  char *input = argv[1];\n"
        "  strcpy(buffer, input);\n"
        "  sprintf(buffer, \"%s\", getenv(\"VALUE\"));\n"
        "}\n"
    )

    findings = [
        item for item in _findings(target)
        if "Tree-sitter Taint Flow" in item["issue"]
    ]

    assert {item["issue"] for item in findings} == {
        "C Buffer Overflow Risk (Tree-sitter Taint Flow)"
    }
    assert len(findings) == 2
    assert all(item["code_flow"] for item in findings)


def test_c_bounded_string_alternatives_do_not_report_taint_flow(tmp_path):
    target = tmp_path / "bounded.c"
    target.write_text(
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "void copy(char **argv) {\n"
        "  char buffer[32];\n"
        "  strncpy(buffer, argv[1], sizeof(buffer));\n"
        "  snprintf(buffer, sizeof(buffer), \"%s\", argv[1]);\n"
        "}\n"
    )

    findings = _findings(target)

    assert not any("Buffer Overflow" in item["issue"] for item in findings)


def test_c_strcpy_findings_are_deduplicated_by_file_and_line(tmp_path):
    target = tmp_path / "copy.c"
    target.write_text(
        "void copy(char *destination, const char *source) {\n"
        "  strcpy(destination, source);\n"
        "}\n",
        encoding="utf-8",
    )

    findings = [
        item for item in _findings(target)
        if "strcpy" in item["issue"]
    ]

    assert [item["issue"] for item in findings] == [
        "Buffer Overflow Risk (strcpy/strcat/wcscpy)"
    ]


def test_diff_keeps_findings_with_changed_code_flow_and_filters_other_lines(
    tmp_path,
    monkeypatch,
):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "SecGuard Test"],
        cwd=tmp_path,
        check=True,
    )
    target = tmp_path / "sample.py"
    target.write_text("unchanged()\nold_line()\nlast_line()\n")
    subprocess.run(["git", "add", "sample.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "base"], cwd=tmp_path, check=True)
    target.write_text("unchanged()\nnew_line()\nlast_line()\n")

    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    monkeypatch.setattr(
        cli,
        "scan_directory",
        lambda path: [
            {
                "file": "sample.py",
                "abs_path": str(path),
                "line": 1,
                "issue": "Unchanged-line finding",
                "code": "unchanged()",
                "context": "unchanged()",
            },
            {
                "file": "sample.py",
                "abs_path": str(path),
                "line": 2,
                "issue": "Changed-line finding",
                "code": "new_line()",
                "context": "new_line()",
            },
            {
                "file": "sample.py",
                "abs_path": str(path),
                "line": 1,
                "issue": "Changed-flow finding",
                "code": "unchanged()",
                "context": "unchanged()",
                "code_flow": [{
                    "file": "sample.py",
                    "line": 2,
                    "message": "Tainted value reaches a sink.",
                    "code": "new_line()",
                }],
            },
            {
                "file": "sample.py",
                "abs_path": str(path),
                "line": 1,
                "issue": "Unchanged-flow finding",
                "code": "unchanged()",
                "context": "unchanged()",
                "code_flow": [{
                    "file": "sample.py",
                    "line": 3,
                    "message": "Tainted value reaches a sink.",
                    "code": "last_line()",
                }],
            },
        ],
    )

    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--diff",
            "HEAD",
            "--no-ai",
            "--no-deps",
            "--format",
            "text",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Changed-flow finding" in result.output
    assert "Changed-line finding" in result.output
    assert "Unchanged-line finding" not in result.output
    assert "Unchanged-flow finding" not in result.output


def test_cross_file_javascript_imported_source_return_reaches_command_sink(tmp_path):
    helper = tmp_path / "sourceHelper.js"
    helper.write_text(
        "export function readUserCmd(req) {\n"
        "  return req.body.cmd;\n"
        "}\n"
    )
    app = tmp_path / "app.js"
    app.write_text(
        "import { readUserCmd } from './sourceHelper.js';\n"
        "\n"
        "function handler(req) {\n"
        "  const command = readUserCmd(req);\n"
        "  exec(command);\n"
        "}\n"
    )

    finding = next(
        item for item in scan_directory(str(tmp_path))
        if "Cross-File Data Flow" in item["issue"]
    )

    assert finding["file"] == "app.js"
    assert finding["line"] == 5
    assert [step["file"] for step in finding["code_flow"]] == [
        "sourceHelper.js",
        "sourceHelper.js",
        "app.js",
        "app.js",
    ]
    assert "readUserCmd" in finding["call_chain"]
    assert finding["encoding"] == "utf-8"


def test_cross_file_tsx_return_reaches_dangerously_set_inner_html(tmp_path):
    helper = tmp_path / "htmlHelper.tsx"
    helper.write_text(
        "export function readHtml(req: any) {\n"
        "  return req.body.html;\n"
        "}\n"
    )
    app = tmp_path / "view.tsx"
    app.write_text(
        "import { readHtml } from './htmlHelper';\n"
        "function View(req: any) {\n"
        "  return <div dangerouslySetInnerHTML={{__html: readHtml(req)}} />;\n"
        "}\n"
    )

    finding = next(
        item for item in scan_directory(str(tmp_path))
        if "Cross-Site Scripting" in item["issue"]
    )

    assert finding["file"] == "view.tsx"
    assert [step["file"] for step in finding["code_flow"]] == [
        "htmlHelper.tsx",
        "htmlHelper.tsx",
        "view.tsx",
        "view.tsx",
    ]


def test_cross_file_typescript_require_parameter_reaches_sink(tmp_path):
    helper = tmp_path / "sinkUtil.ts"
    helper.write_text(
        "function runQuery(rawSql: string) {\n"
        "  eval(rawSql);\n"
        "}\n"
        "module.exports = { runQuery };\n"
    )
    app = tmp_path / "controller.ts"
    app.write_text(
        "const { runQuery } = require('./sinkUtil');\n"
        "\n"
        "function handle(req: any) {\n"
        "  const input = req.query.filter;\n"
        "  runQuery(input);\n"
        "}\n"
    )

    finding = next(
        item for item in scan_directory(str(tmp_path))
        if "Cross-File Data Flow" in item["issue"]
    )

    assert finding["file"] == "sinkUtil.ts"
    assert finding["line"] == 2
    assert [step["file"] for step in finding["code_flow"]] == [
        "controller.ts",
        "controller.ts",
        "sinkUtil.ts",
    ]
    assert "req.query.filter" in finding["code_flow"][0]["code"]


def test_cross_file_javascript_constant_return_does_not_create_flow(tmp_path):
    helper = tmp_path / "safeHelper.js"
    helper.write_text(
        "export function getSafeAction() {\n"
        "  return 'req.body.value';\n"
        "}\n"
    )
    app = tmp_path / "worker.js"
    app.write_text(
        "import { getSafeAction } from './safeHelper.js';\n"
        "function run() {\n"
        "  exec(getSafeAction());\n"
        "}\n"
    )

    findings = scan_directory(str(tmp_path))

    assert not any("Cross-File Data Flow" in item["issue"] for item in findings)


def test_diff_option_uses_head_with_or_without_explicit_base(tmp_path, monkeypatch):
    base_refs = []
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    monkeypatch.setattr(cli, "scan_directory", lambda _path: [])
    monkeypatch.setattr(
        cli,
        "_git_changed_lines",
        lambda _target, base_ref: base_refs.append(base_ref) or {},
    )

    runner = CliRunner()
    for diff_args in (["--diff"], ["--diff", "HEAD"]):
        result = runner.invoke(
            cli.app,
            [
                "scan",
                str(tmp_path),
                *diff_args,
                "--no-ai",
                "--no-deps",
                "--format",
                "text",
            ],
        )

        assert result.exit_code == 0, result.output

    assert base_refs == ["HEAD", "HEAD"]


def test_diff_without_git_repository_exits_with_clear_message(tmp_path):
    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--diff",
            "--no-ai",
            "--no-deps",
            "--format",
            "text",
        ],
    )

    assert result.exit_code != 0
    assert "The target is not inside a Git repository" in result.output
