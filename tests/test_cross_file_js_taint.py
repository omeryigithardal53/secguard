import json
from time import perf_counter
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secguard import cli
from secguard.analyzers import js_taint
from secguard.analyzers.js_taint import _cross_file_js_taint_findings
from secguard.scanner import ensure_finding_severity, scan_directory


def _write_project(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel_path, content in files.items():
        target = tmp_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp_path


def _cross_file_findings(findings: list[dict]) -> list[dict]:
    return [
        f
        for f in findings
        if "->" in str(f.get("file", ""))
        or "cross-file" in str(f.get("issue", "")).lower()
        or "cross_file" in str(f.get("issue", "")).lower()
    ]


def _assert_valid_code_flow(finding: dict, expected_files: list[str]) -> list[dict]:
    flow = finding.get("code_flow")
    assert isinstance(flow, list) and len(flow) >= 2, f"Expected multi-step code_flow, got: {finding}"
    for step in flow:
        assert isinstance(step, dict)
        assert step.get("file"), f"Missing 'file' in code_flow step: {step}"
        assert isinstance(step.get("line"), int) and step["line"] > 0, f"Invalid 'line' in step: {step}"
        assert step.get("message") or step.get("code"), f"Empty step details: {step}"

    flow_files = [step["file"] for step in flow]
    for expected in expected_files:
        assert expected in flow_files, f"Expected '{expected}' in code_flow files {flow_files}"
    return flow


def test_cross_file_js_import_return_to_sink_code_flow(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/sourceHelper.js": (
                "export function readUserCmd(req) {\n"
                "  const raw = req.body.cmd;\n"
                "  return raw;\n"
                "}\n"
            ),
            "src/app.js": (
                "import { exec } from 'child_process';\n"
                "import { readUserCmd } from './sourceHelper.js';\n"
                "\n"
                "export function handler(req) {\n"
                "  const cmd = readUserCmd(req);\n"
                "  return exec(cmd);\n"
                "}\n"
            ),
        },
    )
    findings = scan_directory(str(project))
    cf = _cross_file_findings(findings)
    assert cf, f"Expected cross-file finding for import->return->sink, got: {findings}"

    matched = cf[0]
    flow = _assert_valid_code_flow(matched, ["src/sourceHelper.js", "src/app.js"])
    assert flow[0]["file"] == "src/sourceHelper.js"
    assert flow[-1]["file"] == "src/app.js"
    assert matched.get("call_chain"), f"Expected non-empty call_chain, got: {matched}"


def test_cross_file_ts_require_param_to_sink_code_flow(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/sinkUtil.ts": (
                "export function runCode(codeSnippet: string): void {\n"
                "  eval(codeSnippet);\n"
                "}\n"
            ),
            "src/controller.ts": (
                "const { runCode } = require('./sinkUtil');\n"
                "\n"
                "export function handle(req: any): void {\n"
                "  const payload: string = req.query.expr;\n"
                "  runCode(payload);\n"
                "}\n"
            ),
        },
    )
    findings = scan_directory(str(project))
    cf = _cross_file_findings(findings)
    assert cf, f"Expected cross-file TS finding for require->param->sink, got: {findings}"

    matched = cf[0]
    flow = _assert_valid_code_flow(matched, ["src/controller.ts", "src/sinkUtil.ts"])
    assert flow[0]["file"] == "src/controller.ts"
    assert flow[-1]["file"] == "src/sinkUtil.ts"


def test_cross_file_ts_file_read_reports_path_traversal_not_xss(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "src/server.ts": (
                'import express, { Request, Response } from "express";\n'
                'import { readUserFile } from "./services/files";\n\n'
                "const app = express();\n\n"
                'app.get("/files", (req: Request, res: Response) => {\n'
                "  const name = String(req.query.name);\n"
                "  const content = readUserFile(name);\n"
                '  res.type("text/plain").send(content);\n'
                "});\n"
            ),
            "src/services/files.ts": (
                'import * as fs from "fs";\n'
                'import * as path from "path";\n\n'
                'const BASE = path.join(__dirname, "..", "..", "storage");\n\n'
                "export function readUserFile(name: string): string {\n"
                "  const full = path.join(BASE, name);\n"
                '  return fs.readFileSync(full, "utf8");\n'
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    path_findings = [
        finding
        for finding in findings
        if "Path Traversal" in str(finding.get("issue", ""))
        and "Cross-File Data Flow" in str(finding.get("issue", ""))
    ]

    assert path_findings, f"Expected cross-file path traversal, got: {findings}"
    finding = path_findings[0]
    assert "CWE-22" in finding["issue"]
    flow = _assert_valid_code_flow(
        finding,
        ["src/server.ts", "src/services/files.ts"],
    )
    assert flow[0]["file"] == "src/server.ts"
    assert flow[-1]["file"] == "src/services/files.ts"
    assert "readFileSync(full" in finding.get("call_chain", "")
    assert not any("XSS" in str(item.get("issue", "")) for item in findings)


@pytest.mark.parametrize(
    ("path_expression", "file_operation"),
    [
        ('path.join(BASE, name)', 'fs.readFile(full, "utf8")'),
        ('path.join(BASE, name)', 'fs.readFileSync(full, "utf8")'),
        ('path.join(BASE, name)', "fs.createReadStream(full)"),
        ('path.join(BASE, name)', 'fs.promises.readFile(full, "utf8")'),
        ("path.resolve(BASE, name)", "res.sendFile(full)"),
    ],
)
def test_cross_file_ts_path_traversal_covers_file_read_sinks(
    tmp_path: Path,
    path_expression: str,
    file_operation: str,
):
    project = _write_project(
        tmp_path,
        {
            "src/server.ts": (
                'import { readUserFile } from "./services/files";\n'
                "export function handler(req: any) {\n"
                "  return readUserFile(String(req.query.name));\n"
                "}\n"
            ),
            "src/services/files.ts": (
                'import * as fs from "fs";\n'
                'import * as path from "path";\n'
                "export function readUserFile(name: string) {\n"
                f"  const full = {path_expression};\n"
                f"  return {file_operation};\n"
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    path_findings = [
        finding
        for finding in findings
        if "Path Traversal" in str(finding.get("issue", ""))
        and "Cross-File Data Flow" in str(finding.get("issue", ""))
    ]

    assert path_findings, f"Expected path sink {file_operation}, got: {findings}"
    assert "CWE-22" in path_findings[0]["issue"]
    _assert_valid_code_flow(
        path_findings[0],
        ["src/server.ts", "src/services/files.ts"],
    )


def test_cross_file_js_json_response_is_not_reported_as_xss(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/server.ts": (
                'import express from "express";\n'
                "const app = express();\n"
                'app.get("/data", (req, res) => {\n'
                "  res.json({ value: req.query.value });\n"
                "});\n"
            ),
        },
    )

    findings = scan_directory(str(project))

    assert not any("XSS" in str(item.get("issue", "")) for item in findings)


def test_cross_file_js_constant_or_non_tainted_no_false_positive(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/safeHelper.js": (
                "function getSafeAction() {\n"
                "  return 'healthcheck';\n"
                "}\n"
                "module.exports = { getSafeAction };\n"
            ),
            "src/worker.js": (
                "const { execSync } = require('child_process');\n"
                "const { getSafeAction } = require('./safeHelper');\n"
                "\n"
                "function run() {\n"
                "  const action = getSafeAction();\n"
                "  return execSync(action);\n"
                "}\n"
            ),
        },
    )
    findings = scan_directory(str(project))
    cf = _cross_file_findings(findings)
    assert cf == [], f"Expected no cross-file false positives, got: {cf}"


@pytest.mark.parametrize(
    "helper_relative_path",
    [
        "test/helper.js",
        "tests/helper.js",
        "cypress/helper.js",
        "e2e/helper.js",
        ".angular/cache/helper.js",
        "frontend/dist/helper.js",
        "helper.spec.ts",
        "helper.spec.js",
        "helper.test.ts",
        "helper.test.js",
    ],
)
def test_cross_file_analysis_excludes_tests_and_build_outputs(
    tmp_path: Path,
    helper_relative_path: str,
):
    helper = tmp_path / helper_relative_path
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text(
        "export function runCode(code: string) {\n"
        "  eval(code);\n"
        "}\n",
        encoding="utf-8",
    )
    app = tmp_path / "app.ts"
    module_specifier = "./" + helper_relative_path.rsplit(".", 1)[0]
    app_content = (
        f"import {{ runCode }} from '{module_specifier}';\n"
        "export function handler(req: any) {\n"
        "  runCode(req.body.code);\n"
        "}\n"
    )
    app.write_text(app_content, encoding="utf-8")

    findings = _cross_file_js_taint_findings(
        tmp_path,
        {
            app: ("app.ts", app_content),
            helper: (helper_relative_path, helper.read_text(encoding="utf-8")),
        },
    )

    assert findings == []


def test_same_file_and_cross_file_queries_share_one_parse_per_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    helper = tmp_path / "utils.js"
    helper_content = (
        "export function runCode(code) {\n"
        "  eval(code);\n"
        "}\n"
    )
    helper.write_text(helper_content, encoding="utf-8")
    app = tmp_path / "app.js"
    app_content = (
        "import { runCode } from './utils';\n"
        "export function handler(req) {\n"
        "  runCode(req.body.code);\n"
        "}\n"
    )
    app.write_text(app_content, encoding="utf-8")

    parse_count = 0
    original_parser = js_taint._tree_sitter_parser

    class CountingParser:
        def __init__(self, parser):
            self.parser = parser

        def parse(self, source):
            nonlocal parse_count
            parse_count += 1
            return self.parser.parse(source)

    def counting_parser(ext):
        parser = original_parser(ext)
        return CountingParser(parser) if parser is not None else None

    monkeypatch.setattr(js_taint, "_tree_sitter_parser", counting_parser)
    js_taint._tree_sitter_taint_findings(
        app_content,
        ".js",
        relative_path="app.js",
        file_path=app,
    )
    findings = js_taint._cross_file_js_taint_findings(
        tmp_path,
        {
            app: ("app.js", app_content),
            helper: ("utils.js", helper_content),
        },
    )

    assert findings
    assert parse_count == 2


def test_cross_file_taint_scans_300_importers_under_three_seconds(tmp_path: Path):
    files = {
        "shared.js": (
            "export function runCode(code) {\n"
            "  eval(code);\n"
            "}\n"
        ),
    }
    for index in range(298):
        files[f"src/module_{index}.js"] = (
            "import { runCode } from '../shared';\n"
            "export function run() { return runCode('safe'); }\n"
        )
    files["src/handler.js"] = (
        "import { runCode } from '../shared';\n"
        "export function handler(req) {\n"
        "  return runCode(req.body.code);\n"
        "}\n"
    )
    project = _write_project(tmp_path, files)

    start = perf_counter()
    findings = scan_directory(str(project))
    elapsed = perf_counter() - start

    assert elapsed < 3.0, f"Scanning 300 JS files took {elapsed:.3f}s"
    assert _cross_file_findings(findings)


def test_cross_file_xml_parser_with_noent_reports_high_severity(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "lib/xml.js": (
                "const option = libxml.ParseOption.XML_PARSE_NOENT;\n"
                "export function parseXmlString(data) {\n"
                "  return libxml.XmlDocument.fromString(data, { option });\n"
                "}\n"
            ),
            "routes/upload.js": (
                "import { parseXmlString } from '../lib/xml';\n"
                "export function upload(req) {\n"
                "  const data = req.file.buffer.toString();\n"
                "  return parseXmlString(data);\n"
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    xxe = [
        finding
        for finding in findings
        if "XXE" in finding.get("issue", "")
        and "Cross-File Data Flow" in finding.get("issue", "")
    ]

    assert xxe, f"Expected cross-file XXE finding, got: {findings}"
    assert xxe[0]["severity"] == "HIGH"
    _assert_valid_code_flow(xxe[0], ["routes/upload.js", "lib/xml.js"])


def test_no_ai_cross_file_command_injection_survives_min_severity_and_has_stable_sarif_id(
    tmp_path: Path,
):
    (tmp_path / ".secguard.yml").write_text(
        "min_severity: MEDIUM\nno_ai: true\n",
        encoding="utf-8",
    )
    _write_project(
        tmp_path,
        {
            "reporter.js": (
                "export function readUserCmd(req) {\n"
                "  return req.body.command;\n"
                "}\n"
            ),
            "server.js": (
                "const { exec } = require('child_process');\n"
                "const { readUserCmd } = require('./reporter');\n"
                "\n"
                "function handler(req) {\n"
                "  const command = readUserCmd(req);\n"
                "  exec(command);\n"
                "}\n"
            ),
        },
    )

    sarif_result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--format",
            "sarif",
            "--no-deps",
            "--no-cache",
        ],
    )

    assert sarif_result.exit_code == 0, sarif_result.output
    sarif = json.loads(sarif_result.stdout)
    run = sarif["runs"][0]
    findings = [
        finding for finding in run["results"]
        if "Command Injection" in finding["message"]["text"]
    ]
    assert findings, sarif
    finding = findings[0]
    assert finding["properties"]["ai_verified"] is False
    assert finding["codeFlows"][0]["threadFlows"][0]["locations"]
    assert finding["ruleId"] == "command-injection-risk"
    assert "server.js" not in finding["ruleId"]
    assert "reporter.js" not in finding["ruleId"]

    json_result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--format",
            "json",
            "--no-deps",
            "--no-cache",
        ],
    )
    assert json_result.exit_code == 0, json_result.output
    json_findings = json.loads(json_result.stdout)["findings"]
    command_finding = next(
        item for item in json_findings
        if "Command Injection" in item["title"]
    )
    assert command_finding["severity"] == "CRITICAL"
    assert command_finding["ai_verified"] is False
    assert command_finding["code_flow"]


@pytest.mark.parametrize(
    ("issue", "severity"),
    [
        ("SQL Injection Risk", "CRITICAL"),
        ("Command Injection Risk", "CRITICAL"),
        ("Dangerous Code / Command Execution", "CRITICAL"),
        ("Remote Code Execution (RCE)", "CRITICAL"),
        ("Server-Side Template Injection (SSTI)", "CRITICAL"),
        ("Unsafe Pickle Deserialization", "CRITICAL"),
        ("Cross-Site Scripting (XSS)", "HIGH"),
        ("Path Traversal", "HIGH"),
        ("Format String Risk", "HIGH"),
        ("Terraform Unrestricted Ingress", "HIGH"),
        ("Hardcoded Secret", "HIGH"),
        ("Buffer Overflow Risk", "MEDIUM"),
        ("Other Static Rule", "MEDIUM"),
    ],
)
def test_missing_static_severity_is_inferred_from_issue(issue: str, severity: str):
    finding = {"issue": issue}

    assert ensure_finding_severity(finding)["severity"] == severity


def test_blank_severity_is_inferred_but_existing_severity_is_preserved():
    assert ensure_finding_severity({
        "issue": "Command Injection Risk",
        "severity": "",
    })["severity"] == "CRITICAL"
    assert ensure_finding_severity({
        "issue": "Command Injection Risk",
        "severity": "LOW",
    })["severity"] == "LOW"
