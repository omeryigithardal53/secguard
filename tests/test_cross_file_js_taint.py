from pathlib import Path

from secguard.scanner import scan_directory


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
