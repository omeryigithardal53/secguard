from pathlib import Path

from secguard.scanner import scan_directory


def _write_project(tmp_path: Path, files: dict[str, str]) -> Path:
    for relative_path, content in files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp_path


def _framework_findings(findings: list[dict], issue: str) -> list[dict]:
    return [
        finding for finding in findings
        if issue in finding.get("issue", "")
        and (
            "Cross-File Data Flow" in finding.get("issue", "")
            or "(Data Flow)" in finding.get("issue", "")
        )
    ]


def test_flask_path_converter_parameters_flow_to_cross_file_sink(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "app.py": (
                "from flask import Flask\n"
                "from helpers import run_command\n"
                "app = Flask(__name__)\n"
                "\n"
                "@app.route('/files/<path:command>')\n"
                "def download(command):\n"
                "    run_command(command)\n"
            ),
            "helpers.py": (
                "import os\n"
                "\n"
                "def run_command(value):\n"
                "    os.system(value)\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    command_findings = _framework_findings(findings, "Command Injection")

    assert len(command_findings) == 1
    finding = command_findings[0]
    assert finding["file"] == "app.py -> helpers.py"
    assert [
        (step["file"], step["line"])
        for step in finding["code_flow"]
    ] == [
        ("app.py", 6),
        ("app.py", 7),
        ("helpers.py", 4),
    ]
    assert finding["call_chain"]


def test_flask_blueprint_route_path_parameters_are_sources(tmp_path: Path):
    target = tmp_path / "blueprint.py"
    target.write_text(
        "import os\n"
        "from flask import Blueprint\n"
        "bp = Blueprint('files', __name__)\n"
        "\n"
        "@bp.route('/files/<path:command>')\n"
        "def download(command):\n"
        "    os.system(command)\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    command_findings = [
        finding for finding in findings
        if "Command Injection" in finding["issue"]
    ]

    assert len(command_findings) == 1
    assert command_findings[0]["code_flow"][0]["line"] == 6
    assert command_findings[0]["code_flow"][0]["message"] == (
        "Untrusted data enters through a function parameter."
    )


def test_fastapi_path_parameters_are_sources_but_injected_dependencies_are_not(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "app.py": (
                "import os\n"
                "from fastapi import Depends, FastAPI, Response\n"
                "from starlette.requests import Request\n"
                "from helpers import run_command\n"
                "app = FastAPI()\n"
                "\n"
                "def get_service():\n"
                "    return 'service'\n"
                "\n"
                "@app.post('/run/{command}')\n"
                "def run(command: str, request: Request, response: Response, "
                "service: str = Depends(get_service)):\n"
                "    run_command(command)\n"
                "    os.system(service)\n"
                "    os.system(request)\n"
                "    os.system(response)\n"
            ),
            "helpers.py": (
                "import os\n"
                "\n"
                "def run_command(value):\n"
                "    os.system(value)\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    command_findings = _framework_findings(findings, "Command Injection")

    assert len(command_findings) == 1
    finding = command_findings[0]
    assert finding["file"] == "app.py -> helpers.py"
    assert finding["code_flow"][0]["file"] == "app.py"
    assert finding["code_flow"][0]["line"] == 11
    assert finding["code_flow"][-1]["file"] == "helpers.py"
    assert "service" not in finding["code"]


def test_flask_and_fastapi_sanitized_path_parameters_are_not_reported(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "safe_app.py": (
                "import os\n"
                "import shlex\n"
                "from flask import Flask\n"
                "from fastapi import FastAPI\n"
                "flask_app = Flask(__name__)\n"
                "fastapi_app = FastAPI()\n"
                "\n"
                "@flask_app.route('/safe/<command>')\n"
                "def flask_safe(command):\n"
                "    os.system(shlex.quote(command))\n"
                "\n"
                "@fastapi_app.get('/safe/{command}')\n"
                "def fastapi_safe(command: str):\n"
                "    safe_command = shlex.quote(command)\n"
                "    os.system(safe_command)\n"
            ),
        },
    )

    findings = scan_directory(str(project))

    assert not any(
        "Command Injection" in finding.get("issue", "")
        for finding in findings
    )


def test_mounted_express_routers_include_mount_in_flow_and_honor_sanitizers(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "src/app.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "const router = require('./router');\n"
                "app.use('/api', router);\n"
            ),
            "src/router.js": (
                "const express = require('express');\n"
                "const { exec } = require('child_process');\n"
                "const { runCommand } = require('./commands');\n"
                "const router = express.Router();\n"
                "router.get('/run/:cmd', (req, res) => {\n"
                "  const command = req.params.cmd;\n"
                "  runCommand(command);\n"
                "});\n"
                "router.post('/post/:cmd', (req, res) => {\n"
                "  exec(req.params.cmd);\n"
                "});\n"
                "router.use('/safe/:cmd', (req, res) => {\n"
                "  const command = escapeshellarg(req.params.cmd);\n"
                "  runCommand(command);\n"
                "});\n"
                "module.exports = router;\n"
            ),
            "src/commands.js": (
                "const { exec } = require('child_process');\n"
                "function runCommand(command) {\n"
                "  exec(command);\n"
                "}\n"
                "module.exports = { runCommand };\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    command_findings = _framework_findings(findings, "Command Injection")

    assert len(command_findings) == 2
    for finding in command_findings:
        flow_files = [step["file"] for step in finding["code_flow"]]
        assert flow_files[:3] == [
            "src/router.js", "src/router.js", "src/app.js",
        ]
        assert flow_files[-1] in {"src/router.js", "src/commands.js"}
        assert any(
            step["message"] == "Express router is mounted with app.use()."
            and step["file"] == "src/app.js"
            and step["code"] == "app.use('/api', router)"
            for step in finding["code_flow"]
        )
        assert "app.use('/api', router)" in finding["call_chain"]
        assert "router." in finding["call_chain"]


def test_mounted_typescript_express_router_includes_mount_step(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/app.ts": (
                "import express from 'express';\n"
                "import router from './router';\n"
                "const app = express();\n"
                "app.use('/api', router);\n"
            ),
            "src/router.ts": (
                "import express from 'express';\n"
                "import { execSync } from 'child_process';\n"
                "const router = express.Router();\n"
                "router.post('/run/:command', (req, res) => {\n"
                "  const command: string = req.params.command;\n"
                "  execSync(command);\n"
                "});\n"
                "export default router;\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    command_findings = _framework_findings(findings, "Command Injection")

    assert len(command_findings) == 1
    finding = command_findings[0]
    assert "src/app.ts" in [step["file"] for step in finding["code_flow"]]
    assert "app.use('/api', router)" in finding["call_chain"]
    assert "router.post" in finding["call_chain"]
