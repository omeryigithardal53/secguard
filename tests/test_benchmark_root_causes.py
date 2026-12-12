from pathlib import Path

import pytest

from secguard.scanner import scan_directory


def _write_project(tmp_path: Path, files: dict[str, str]) -> Path:
    for relative_path, content in files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    "call",
    [
        "requests.get(url)",
        "requests.post(url)",
        "requests.put(url)",
        "requests.delete(url)",
        "requests.head(url)",
        "requests.patch(url)",
        'requests.request("GET", url)',
        "httpx.get(url)",
        "httpx.post(url)",
        'httpx.request("GET", url)',
        "urllib.request.urlopen(url)",
    ],
)
def test_python_http_calls_are_high_severity_ssrf_sinks(
    tmp_path: Path,
    call: str,
):
    source = (
        "from flask import request\n"
        "def endpoint():\n"
        "    url = request.args.get('url')\n"
        f"    {call}\n"
    )
    target = tmp_path / "endpoint.py"
    target.write_text(source, encoding="utf-8")

    findings = scan_directory(str(target))

    ssrf = [item for item in findings if "SSRF" in item["issue"]]
    assert ssrf
    assert all(item["severity"] == "HIGH" for item in ssrf)


@pytest.mark.parametrize(
    "sink",
    [
        "requests.get(url)",
        "requests.post(url)",
        "requests.put(url)",
        "requests.delete(url)",
        "requests.head(url)",
        "requests.patch(url)",
        'requests.request("GET", url)',
        "httpx.get(url)",
        "httpx.post(url)",
        'httpx.request("GET", url)',
        "urllib.request.urlopen(url)",
    ],
)
def test_python_ssrf_flows_across_route_and_helper_files(
    tmp_path: Path,
    sink: str,
):
    project = _write_project(
        tmp_path,
        {
            "routes.py": (
                "from flask import request\n"
                "from transport import fetch\n"
                "@app.get('/fetch')\n"
                "def endpoint():\n"
                "    return fetch(request.args.get('url'))\n"
            ),
            "transport.py": (
                "def fetch(url):\n"
                f"    return {sink}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    cross_file = [
        item for item in findings
        if "SSRF" in item["issue"] and "Cross-File Data Flow" in item["issue"]
    ]

    assert cross_file
    assert cross_file[0]["severity"] == "HIGH"
    assert "routes.py" in cross_file[0]["issue"]
    assert "transport.py" in cross_file[0]["issue"]


@pytest.mark.parametrize(
    "decode",
    [
        "jwt.decode(token, verify=False)",
        "jwt.decode(token, verify_signature=False)",
        "jwt.decode(token, options={'verify_signature': False})",
        "jwt.decode(token, key=public_key, options={'verify_signature': False})",
        "jwt.decode(\n"
        "        token,\n"
        "        key=public_key,\n"
        "        options={'verify': False},\n"
        "    )",
    ],
)
def test_jwt_decode_signature_disabling_is_high_severity(
    tmp_path: Path,
    decode: str,
):
    target = tmp_path / "auth.py"
    target.write_text(
        "def decode_token(token):\n"
        f"    return {decode}\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    jwt_findings = [
        item for item in findings if "Insecure JWT Verification" in item["issue"]
    ]

    assert jwt_findings
    assert jwt_findings[0]["severity"] == "HIGH"


@pytest.mark.parametrize(
    "body",
    [
        "return open(name).read()",
        "return Path(name).read_text()",
        "return open(os.path.join('/srv/files', name)).read()",
        "path = Path('/srv/files') / name\n    return path.read_text()",
        "path = Path('/srv/files') / name\n    return path.write_text('data')",
        "return FileResponse(os.path.join('/srv/files', name))",
        "return FileResponse(path=os.path.join('/srv/files', name))",
        "return send_file(os.path.join('/srv/files', name))",
    ],
)
def test_python_path_sinks_are_reported_cross_file(
    tmp_path: Path,
    body: str,
):
    project = _write_project(
        tmp_path,
        {
            "routes.py": (
                "from flask import request\n"
                "from files import read_file\n"
                "def endpoint():\n"
                "    return read_file(request.args.get('name'))\n"
            ),
            "files.py": (
                "from pathlib import Path\n"
                "import os\n"
                "def read_file(name):\n"
                f"    {body}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    paths = [
        item for item in findings
        if "Path Traversal" in item["issue"]
        and "Cross-File Data Flow" in item["issue"]
    ]

    assert paths
    assert paths[0]["severity"] == "HIGH"
    assert "routes.py" in paths[0]["issue"]
    assert "files.py" in paths[0]["issue"]


def test_python_path_resolve_and_startswith_suppress_cross_file_finding(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "routes.py": (
                "from flask import request\n"
                "from files import read_file\n"
                "def endpoint():\n"
                "    return read_file(request.args.get('name'))\n"
            ),
            "files.py": (
                "from pathlib import Path\n"
                "BASE = Path('/srv/files')\n"
                "def read_file(name):\n"
                "    resolved = (BASE / name).resolve()\n"
                "    if not str(resolved).startswith(str(BASE.resolve())):\n"
                "        raise ValueError('invalid path')\n"
                "    return open(resolved).read()\n"
            ),
        },
    )

    findings = scan_directory(str(project))

    assert not any(
        "Path Traversal" in item["issue"]
        and "Cross-File Data Flow" in item["issue"]
        for item in findings
    )


@pytest.mark.parametrize(
    ("sink", "issue_fragment"),
    [
        ("child_process.exec(input)", "Command Injection"),
        ("child_process.execSync(input)", "Command Injection"),
        ("pug.compile(input)", "SSTI"),
        ("ejs.render(input)", "SSTI"),
        ("nunjucks.renderString(input)", "SSTI"),
        ("handlebars.compile(input)", "SSTI"),
    ],
)
def test_js_sink_summaries_report_cross_file_command_and_template_injection(
    tmp_path: Path,
    sink: str,
    issue_fragment: str,
):
    project = _write_project(
        tmp_path,
        {
            "routes.js": (
                "import { renderInput } from './renderer.js';\n"
                "app.get('/render', (req, res) => {\n"
                "  return renderInput(req.query.input);\n"
                "});\n"
            ),
            "renderer.js": (
                "export function renderInput(input) {\n"
                f"  return {sink};\n"
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    matching = [
        item for item in findings
        if issue_fragment in item["issue"]
        and "Cross-File Data Flow" in item["issue"]
    ]

    assert matching


def test_js_startswith_path_boundary_check_sanitizes_cross_file_taint(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "routes.js": (
                "import { readUserFile } from './files.js';\n"
                "app.get('/files', (req, res) => {\n"
                "  return readUserFile(req.query.name);\n"
                "});\n"
            ),
            "files.js": (
                "import * as fs from 'fs';\n"
                "import * as path from 'path';\n"
                "const baseDir = '/srv/files';\n"
                "export function readUserFile(name) {\n"
                "  const resolved = path.resolve(baseDir, name);\n"
                "  if (!resolved.startsWith(baseDir)) throw new Error('invalid path');\n"
                "  return fs.readFileSync(resolved, 'utf8');\n"
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))

    assert not any(
        "Path Traversal" in item["issue"]
        and "Cross-File Data Flow" in item["issue"]
        for item in findings
    )


def test_static_eval_literals_are_ignored_but_dynamic_eval_is_reported(
    tmp_path: Path,
):
    target = tmp_path / "code.js"
    target.write_text(
        'eval("2 + 2");\n'
        "eval('SELECT 1');\n"
        "eval(userInput);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    code_execution = [
        item for item in findings
        if "eval / Function / string setTimeout" in item["issue"]
    ]

    assert len(code_execution) == 1
    assert code_execution[0]["line"] == 3


def test_js_eval_of_local_literal_variables_is_ignored_but_mutation_is_reported(
    tmp_path: Path,
):
    target = tmp_path / "static_eval.js"
    target.write_text(
        'const q = "SELECT 1";\n'
        'eval("\'" + q + "\'");\n'
        "const n = 2;\n"
        "eval(n + 1);\n"
        "let mutable = 2;\n"
        "mutable = getUserInput();\n"
        "eval(mutable + 1);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    eval_findings = [
        item for item in findings
        if "eval / Function / string setTimeout" in item["issue"]
    ]

    assert [item["line"] for item in eval_findings] == [7]


def test_python_eval_with_immutable_local_string_concatenation_is_ignored(
    tmp_path: Path,
):
    target = tmp_path / "static_eval.py"
    target.write_text(
        "def static_query():\n"
        "    query = 'SELECT 1'\n"
        "    eval(\"'\" + query + \"'\")\n"
        "\n"
        "def mutable_query():\n"
        "    query = 'SELECT 1'\n"
        "    query = input()\n"
        "    eval(\"'\" + query + \"'\")\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    eval_findings = [
        item for item in findings
        if "eval" in item["issue"].lower()
    ]

    assert len(eval_findings) == 1
    assert eval_findings[0]["line"] == 8


@pytest.mark.parametrize(
    "promisify_expression",
    ["util.promisify(exec)", "promisify(child_process.exec)"],
)
def test_js_promisified_exec_alias_tracks_taint_but_not_literal(
    tmp_path: Path,
    promisify_expression: str,
):
    project = _write_project(
        tmp_path,
        {
            "commands.js": (
                "export function readCommand(req) {\n"
                "  return req.body.command;\n"
                "}\n"
            ),
            "worker.js": (
                "import { readCommand } from './commands.js';\n"
                f"const execPromise = {promisify_expression};\n"
                "export async function handler(req) {\n"
                "  await execPromise(readCommand(req));\n"
                "  await execPromise('echo fixed_lookup');\n"
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    command_findings = [
        item for item in findings
        if "Command Injection" in item["issue"]
    ]

    assert command_findings
    assert any("Cross-File Data Flow" in item["issue"] for item in command_findings)
    assert all("fixed_lookup" not in item["code"] for item in command_findings)


def test_js_promisified_exec_alias_is_tracked_intra_file(tmp_path: Path):
    target = tmp_path / "worker.js"
    target.write_text(
        "import { exec } from 'child_process';\n"
        "import * as util from 'util';\n"
        "async function handler(req) {\n"
        "  await execPromise(req.body.command);\n"
        "  await execPromise('echo fixed_lookup');\n"
        "}\n"
        "const execPromise = util.promisify(exec);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    command_findings = [
        item for item in findings
        if "Command Injection" in item["issue"]
    ]

    assert command_findings
    assert all("fixed_lookup" not in item["code"] for item in command_findings)


def test_js_template_sink_with_literal_template_is_not_reported(tmp_path: Path):
    target = tmp_path / "templates.js"
    target.write_text(
        "pug.compile('h1= title');\n"
        "handlebars.compile('Hello {{name}}');\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert not any("SSTI" in item["issue"] for item in findings)


def test_recognized_secrets_and_python_extractall_are_at_least_high(
    tmp_path: Path,
):
    target = tmp_path / "archive_and_keys.py"
    target.write_text(
        "stripe_key = 'sk_live_" + ("a" * 24) + "'\n"
        "aws_key = 'AKIA1234567890ABCDEF'\n"
        "import tarfile\n"
        "import zipfile\n"
        "tarfile.open('archive.tar').extractall('/tmp/out')\n"
        "zipfile.ZipFile('archive.zip').extractall('/tmp/out')\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))
    calibrated = [
        item for item in findings
        if any(
            marker in item["issue"].lower()
            for marker in (
                "stripe live key",
                "aws access key id",
                "zip/tar slip",
            )
        )
    ]

    assert len(calibrated) >= 4
    assert all(item["severity"] in {"HIGH", "CRITICAL"} for item in calibrated)
