import json
from pathlib import Path

from secguard.reporter import render_sarif_report
from secguard.scanner import scan_directory


def _write_project(tmp_path: Path, files: dict[str, str]) -> Path:
    for relative_path, content in files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp_path


def _sql_findings(project: Path) -> list[dict]:
    return [
        finding
        for finding in scan_directory(str(project))
        if "SQL Injection" in str(finding.get("issue", ""))
        and "Cross-File Data Flow" in str(finding.get("issue", ""))
    ]


def test_cross_file_python_sqli_matches_routes_and_db_fixture(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "routes.py": (
                "from flask import Flask, request, jsonify\n"
                "from db import run_query\n\n"
                "app = Flask(__name__)\n\n"
                "def build_search(term):\n"
                "    return \"SELECT id, email FROM users WHERE name LIKE '%\" + term + \"%'\"\n\n"
                "@app.route('/search')\n"
                "def search():\n"
                "    term = request.args.get('q', '')\n"
                "    sql = build_search(term)\n"
                "    return jsonify(run_query(sql))\n"
            ),
            "db.py": (
                "import sqlite3\n\n"
                "def run_query(sql):\n"
                "    conn = sqlite3.connect('users.db')\n"
                "    cur = conn.cursor()\n"
                "    cur.execute(sql)\n"
                "    return cur.fetchall()\n"
            ),
        },
    )

    findings = _sql_findings(project)

    assert findings, "Expected request input to reach cursor.execute across files"
    finding = findings[0]
    flow = finding.get("code_flow")
    assert isinstance(flow, list) and len(flow) >= 3, finding
    assert {step["file"] for step in flow} >= {"routes.py", "db.py"}
    assert "routes.py:search" in finding.get("call_chain", "")
    assert "routes.py:build_search" in finding.get("call_chain", "")
    assert "db.py:run_query" in finding.get("call_chain", "")
    assert "cur.execute(sql)" in finding.get("call_chain", "")


def test_cross_file_python_sqli_resolves_module_import_alias(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "routes.py": (
                "import db\n"
                "from flask import request\n\n"
                "def search():\n"
                "    term = request.args.get('q', '')\n"
                "    query = f\"SELECT * FROM users WHERE name = '{term}'\"\n"
                "    return db.run_query(query)\n"
            ),
            "db.py": (
                "def run_query(sql):\n"
                "    cur.execute(sql)\n"
            ),
        },
    )

    findings = _sql_findings(project)

    assert findings, "Expected import db; db.run_query(...) to resolve"
    assert "db.py:run_query" in findings[0].get("call_chain", "")


def test_cross_file_python_sqli_resolves_module_and_relative_imports(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/routes.py": (
                "from flask import request\n"
                "from . import db\n"
                "from .db import run_query\n\n"
                "def search():\n"
                "    term = request.args.get('q', '')\n"
                "    query1 = f\"SELECT * FROM users WHERE name = '{term}'\"\n"
                "    query2 = \"SELECT * FROM users WHERE name = '%s'\" % term\n"
                "    query3 = \"SELECT * FROM users WHERE name = '{}'\".format(term)\n"
                "    query4 = \"SELECT * FROM users WHERE name = '\" + term + \"'\"\n"
                "    run_query(query1)\n"
                "    run_query(query2)\n"
                "    run_query(query3)\n"
                "    run_query(query4)\n"
                "    return db.run_query(query1)\n"
            ),
            "pkg/db.py": (
                "def run_query(sql):\n"
                "    cur.execute(sql)\n"
            ),
        },
    )

    findings = _sql_findings(project)

    assert findings, "Expected relative module and function imports to resolve"
    assert all(item.get("file") == "pkg/db.py" for item in findings)
    assert all(
        len(item.get("code_flow", [])) >= 3
        and "pkg/db.py" in item.get("call_chain", "")
        for item in findings
    )
    assert all(item["line"] == 2 for item in findings)


def test_cross_file_python_sqli_resolves_sibling_module_and_sarif_sink_location(
    tmp_path: Path,
):
    project = _write_project(
        tmp_path,
        {
            "subpkg/routes.py": (
                "from flask import request\n"
                "from db import run_query\n\n"
                "def search():\n"
                "    term = request.args.get('q', '')\n"
                "    query = f\"SELECT * FROM users WHERE name = '{term}'\"\n"
                "    return run_query(query)\n"
            ),
            "subpkg/db.py": (
                "def run_query(sql):\n"
                "    cur.execute(sql)\n"
            ),
        },
    )

    findings = _sql_findings(project)

    assert findings, "Expected subpkg sibling import to resolve"
    finding = findings[0]
    assert finding["file"] == "subpkg/db.py"
    assert finding["line"] == 2
    assert "subpkg/routes.py -> subpkg/db.py" in finding["issue"]
    assert "subpkg/routes.py" in finding["call_chain"]
    assert "subpkg/db.py" in finding["call_chain"]
    flow = finding.get("code_flow")
    assert isinstance(flow, list) and len(flow) >= 3
    assert flow[-1]["file"] == "subpkg/db.py"
    assert flow[-1]["line"] == 2

    result = json.loads(render_sarif_report([finding]))["runs"][0]["results"][0]
    assert (
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "subpkg/db.py"
    )
    locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [
        item["location"]["physicalLocation"]["artifactLocation"]["uri"]
        for item in locations
    ] == [step["file"] for step in flow]
    assert locations[-1]["location"]["physicalLocation"]["region"]["startLine"] == 2
