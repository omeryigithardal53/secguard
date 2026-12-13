"""Tests for multi-hop cross-file taint, framework sources/sinks, and AI triage code_flow."""

from pathlib import Path

import pytest

from secguard import ai_engine
from secguard.analyzers.python_taint import _cross_file_python_findings
from secguard.scanner import scan_directory


def _write_project(tmp_path: Path, files: dict[str, str]) -> Path:
    for relative_path, content in files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp_path


# ---------------------------------------------------------------------------
# 1. Python Multi-Hop Cross-File Chains (max_depth=5, cycle-safe, class methods)
# ---------------------------------------------------------------------------


def test_python_multi_hop_route_controller_service_repo_class_chain(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "routes.py": (
                "from flask import Flask, request\n"
                "from controller import UserController\n\n"
                "app = Flask(__name__)\n"
                "controller = UserController()\n\n"
                "@app.route('/users')\n"
                "def get_users():\n"
                "    term = request.args.get('q', '')\n"
                "    return controller.search(term)\n"
            ),
            "controller.py": (
                "from service import UserService\n\n"
                "class UserController:\n"
                "    def __init__(self):\n"
                "        self.service = UserService()\n\n"
                "    def search(self, query_text):\n"
                "        return self.service.find_users(query_text)\n"
            ),
            "service.py": (
                "from repository import UserRepository\n\n"
                "class UserService:\n"
                "    def __init__(self):\n"
                "        self.repo = UserRepository()\n\n"
                "    def find_users(self, term):\n"
                "        sql = f\"SELECT * FROM users WHERE name = '{term}'\"\n"
                "        return self.repo.run(sql)\n"
            ),
            "repository.py": (
                "import sqlite3\n\n"
                "class UserRepository:\n"
                "    def run(self, sql):\n"
                "        conn = sqlite3.connect('app.db')\n"
                "        cur = conn.cursor()\n"
                "        cur.execute(sql)\n"
                "        return cur.fetchall()\n"
            ),
        },
    )

    findings = [
        f for f in scan_directory(str(project))
        if "SQL Injection" in str(f.get("issue", ""))
        and "Cross-File Data Flow" in str(f.get("issue", ""))
    ]
    assert findings, "Expected 4-layer Python class-method cross-file SQLi finding"
    finding = findings[0]
    assert finding["file"] == "repository.py"
    flow_files = [step["file"] for step in finding.get("code_flow", [])]
    assert flow_files[0] == "routes.py"
    assert flow_files[-1] == "repository.py"
    assert {"routes.py", "controller.py", "service.py", "repository.py"}.issubset(
        set(flow_files)
    )
    call_chain = finding.get("call_chain", "")
    assert "routes.py:get_users" in call_chain
    assert "controller.py:UserController.search" in call_chain
    assert "service.py:UserService.find_users" in call_chain
    assert "repository.py:UserRepository.run" in call_chain


def test_python_multi_hop_return_value_propagation(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "routes.py": (
                "from flask import request\n"
                "from service import build_and_run\n\n"
                "def search():\n"
                "    raw = request.args.get('q', '')\n"
                "    return build_and_run(raw)\n"
            ),
            "formatter.py": (
                "def normalize(val):\n"
                "    return val.strip()\n"
            ),
            "service.py": (
                "from formatter import normalize\n"
                "from repo import execute_sql\n\n"
                "def build_and_run(raw):\n"
                "    cleaned = normalize(raw)\n"
                "    return execute_sql(f\"SELECT * FROM items WHERE name='{cleaned}'\")\n"
            ),
            "repo.py": (
                "def execute_sql(query):\n"
                "    cur.execute(query)\n"
            ),
        },
    )

    findings = [
        f for f in scan_directory(str(project))
        if "SQL Injection" in str(f.get("issue", ""))
        and "Cross-File Data Flow" in str(f.get("issue", ""))
    ]
    assert findings, "Expected return-value pass-through across Python modules"
    assert findings[0]["file"] == "repo.py"
    flow_files = {step["file"] for step in findings[0].get("code_flow", [])}
    assert {"routes.py", "service.py", "repo.py"}.issubset(flow_files)


def test_python_multi_hop_cycle_safe_and_max_depth_cap(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "a.py": (
                "from flask import request\n"
                "from b import step_b\n\n"
                "def entry():\n"
                "    return step_b(request.args.get('x', ''))\n\n"
                "def cycle_a(v):\n"
                "    return step_b(v)\n"
            ),
            "b.py": (
                "from a import cycle_a\n"
                "from c import step_c\n\n"
                "def step_b(v):\n"
                "    if len(v) > 100:\n"
                "        return cycle_a(v)\n"
                "    return step_c(v)\n"
            ),
            "c.py": (
                "import os\n\n"
                "def step_c(cmd):\n"
                "    os.system(cmd)\n"
            ),
        },
    )

    findings = [
        f for f in scan_directory(str(project))
        if "Command Injection" in str(f.get("issue", ""))
        and "Cross-File Data Flow" in str(f.get("issue", ""))
    ]
    assert findings, "Cyclic call graph should terminate and still report reachable sink"
    assert findings[0]["file"] == "c.py"

    # Verify max_depth=5 stops chains deeper than 5 hops.
    deep_files = {
        "h0.py": (
            "from flask import request\n"
            "from h1 import f1\n"
            "def entry():\n"
            "    return f1(request.args.get('x', ''))\n"
        ),
        "h1.py": "from h2 import f2\ndef f1(x):\n    return f2(x)\n",
        "h2.py": "from h3 import f3\ndef f2(x):\n    return f3(x)\n",
        "h3.py": "from h4 import f4\ndef f3(x):\n    return f4(x)\n",
        "h4.py": "from h5 import f5\ndef f4(x):\n    return f5(x)\n",
        "h5.py": "from h6 import f6\ndef f5(x):\n    return f6(x)\n",
        "h6.py": "import os\ndef f6(x):\n    os.system(x)\n",
    }
    deep_proj = _write_project(tmp_path / "deep", deep_files)
    sources = {
        (deep_proj / name).resolve(): (name, text)
        for name, text in deep_files.items()
    }
    capped = _cross_file_python_findings(deep_proj, sources, max_depth=5)
    assert not capped, f"Expected 6-hop chain to be excluded by max_depth=5, got: {capped}"


# ---------------------------------------------------------------------------
# 2. Python Framework Coverage: Django (GET/POST/body) & httpx / aiohttp
# ---------------------------------------------------------------------------


def test_python_django_request_sources_and_httpx_aiohttp_sinks(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "views.py": (
                "import httpx\n"
                "import aiohttp\n"
                "from django.http import HttpRequest\n\n"
                "def search_view(request: HttpRequest):\n"
                "    target = request.GET.get('url')\n"
                "    with httpx.Client() as client:\n"
                "        return client.get(target)\n\n"
                "async def webhook_view(request: HttpRequest):\n"
                "    endpoint = request.POST['hook']\n"
                "    async with aiohttp.ClientSession() as session:\n"
                "        return await session.post(endpoint, data=request.body)\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    ssrf_lines = {
        f["line"] for f in findings
        if "SSRF" in str(f.get("issue", ""))
    }
    assert 8 in ssrf_lines, f"Expected httpx.Client SSRF on line 8, got: {findings}"
    assert 13 in ssrf_lines, f"Expected aiohttp.ClientSession SSRF on line 13, got: {findings}"


def test_python_django_cross_file_aiohttp_ssrf(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "views.py": (
                "from django.http import HttpRequest\n"
                "from fetcher import fetch_remote\n\n"
                "async def proxy(request: HttpRequest):\n"
                "    url = request.GET.get('target')\n"
                "    return await fetch_remote(url)\n"
            ),
            "fetcher.py": (
                "import aiohttp\n\n"
                "async def fetch_remote(url):\n"
                "    async with aiohttp.ClientSession() as session:\n"
                "        return await session.get(url)\n"
            ),
        },
    )

    findings = [
        f for f in scan_directory(str(project))
        if "SSRF" in str(f.get("issue", ""))
        and "Cross-File Data Flow" in str(f.get("issue", ""))
    ]
    assert findings, "Expected cross-file Django -> aiohttp SSRF finding"
    assert findings[0]["file"] == "fetcher.py"


# ---------------------------------------------------------------------------
# 3. JS/TS Multi-Hop Cross-File Chains, NestJS, Next.js, .then() / async-await
# ---------------------------------------------------------------------------


def test_js_ts_multi_hop_route_controller_service_repo_chain(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/route.ts": (
                "import { UserController } from './controller';\n"
                "const controller = new UserController();\n\n"
                "export async function handleRequest(req: any) {\n"
                "  const q = req.query.name;\n"
                "  return await controller.search(q);\n"
                "}\n"
            ),
            "src/controller.ts": (
                "import { UserService } from './service';\n\n"
                "export class UserController {\n"
                "  private service = new UserService();\n"
                "  async search(term: string) {\n"
                "    return await this.service.findUsers(term);\n"
                "  }\n"
                "}\n"
            ),
            "src/service.ts": (
                "import { UserRepository } from './repo';\n\n"
                "export class UserService {\n"
                "  private repo = new UserRepository();\n"
                "  async findUsers(term: string) {\n"
                "    const sql = `SELECT * FROM users WHERE name = '${term}'`;\n"
                "    return await this.repo.run(sql);\n"
                "  }\n"
                "}\n"
            ),
            "src/repo.ts": (
                "export class UserRepository {\n"
                "  async run(sql: string) {\n"
                "    return db.query(sql);\n"
                "  }\n"
                "}\n"
            ),
        },
    )

    findings = [
        f for f in scan_directory(str(project))
        if "SQL Injection" in str(f.get("issue", ""))
        and "Cross-File Data Flow" in str(f.get("issue", ""))
    ]
    assert findings, "Expected 4-layer TS class-method cross-file SQLi finding"
    finding = findings[0]
    assert finding["file"] == "src/repo.ts"
    flow_files = [step["file"] for step in finding.get("code_flow", [])]
    assert flow_files[0] == "src/route.ts"
    assert flow_files[-1] == "src/repo.ts"
    assert {"src/route.ts", "src/controller.ts", "src/service.ts", "src/repo.ts"}.issubset(
        set(flow_files)
    )
    call_chain = finding.get("call_chain", "")
    assert "src/controller.ts:UserController.search" in call_chain
    assert "src/service.ts:UserService.findUsers" in call_chain
    assert "src/repo.ts:UserRepository.run" in call_chain


def test_js_ts_nestjs_decorators_cross_file_di(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/users.controller.ts": (
                "import { Controller, Post, Body, Query, Param } from '@nestjs/common';\n"
                "import { UsersService } from './users.service';\n\n"
                "@Controller('users')\n"
                "export class UsersController {\n"
                "  constructor(private readonly usersService: UsersService) {}\n\n"
                "  @Post(':id')\n"
                "  create(@Body() payload: string, @Query('q') q: string, @Param('id') id: string) {\n"
                "    return this.usersService.lookup(payload);\n"
                "  }\n"
                "}\n"
            ),
            "src/users.service.ts": (
                "import { UsersRepo } from './users.repo';\n\n"
                "export class UsersService {\n"
                "  constructor(private readonly repo: UsersRepo) {}\n"
                "  lookup(input: string) {\n"
                "    return this.repo.findRaw(input);\n"
                "  }\n"
                "}\n"
            ),
            "src/users.repo.ts": (
                "export class UsersRepo {\n"
                "  findRaw(filter: string) {\n"
                "    return db.query(`SELECT * FROM users WHERE data = '${filter}'`);\n"
                "  }\n"
                "}\n"
            ),
        },
    )

    findings = [
        f for f in scan_directory(str(project))
        if "SQL Injection" in str(f.get("issue", ""))
        and "Cross-File Data Flow" in str(f.get("issue", ""))
    ]
    assert findings, "Expected NestJS @Body() -> Service -> Repo cross-file SQLi"
    flow_files = {step["file"] for step in findings[0].get("code_flow", [])}
    assert {
        "src/users.controller.ts",
        "src/users.service.ts",
        "src/users.repo.ts",
    }.issubset(flow_files)


def test_js_ts_nextjs_route_server_action_and_then_chain(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "app/api/fetch/route.ts": (
                "import { NextRequest } from 'next/server';\n\n"
                "export async function POST(req: NextRequest) {\n"
                "  return req.json().then((body) => {\n"
                "    return fetch(body.url);\n"
                "  });\n"
                "}\n"
            ),
            "app/actions.ts": (
                "'use server';\n"
                "import { execSync } from 'child_process';\n\n"
                "export async function runDiagnostic(host: string) {\n"
                "  return execSync(`ping -c 1 ${host}`);\n"
                "}\n"
            ),
        },
    )

    findings = scan_directory(str(project))
    ssrf = [f for f in findings if f["file"] == "app/api/fetch/route.ts" and "SSRF" in str(f.get("issue", ""))]
    cmd = [
        f for f in findings
        if f["file"] == "app/actions.ts"
        and any(k in str(f.get("issue", "")) for k in ("Command Injection", "Code Execution"))
    ]
    assert ssrf, f"Expected Next.js route.ts .then() SSRF finding, got: {findings}"
    assert cmd, f"Expected Next.js 'use server' Server Action execSync finding, got: {findings}"


def test_js_ts_multi_hop_cycle_safe_and_sanitized_no_false_positive(tmp_path: Path):
    project = _write_project(
        tmp_path,
        {
            "src/a.js": (
                "import { stepB } from './b';\n"
                "export function cycleA(x) {\n"
                "  return stepB(x);\n"
                "}\n"
                "export function entry(req) {\n"
                "  const safe = DOMPurify.sanitize(req.body.html);\n"
                "  return stepB(safe);\n"
                "}\n"
            ),
            "src/b.js": (
                "import { cycleA } from './a';\n"
                "export function stepB(val) {\n"
                "  if (val.length > 50) return cycleA(val);\n"
                "  document.write(val);\n"
                "}\n"
            ),
        },
    )

    findings = [
        f for f in scan_directory(str(project))
        if "Cross-File Data Flow" in str(f.get("issue", ""))
    ]
    assert not findings, f"Sanitized input across cyclic JS modules must not trigger FP: {findings}"


# ---------------------------------------------------------------------------
# 4. AI Triage Context Integrity (code_flow steps preserved)
# ---------------------------------------------------------------------------


def test_ai_triage_context_includes_all_code_flow_steps(monkeypatch, tmp_path: Path):
    sink_file = tmp_path / "repo.py"
    sink_file.write_text("def run(sql):\n    cur.execute(sql)\n", encoding="utf-8")

    finding = {
        "file": "repo.py",
        "abs_path": str(sink_file),
        "line": 2,
        "issue": "SQL Injection Risk (Cross-File Data Flow: routes.py -> service.py -> repo.py)",
        "code": "cur.execute(sql)",
        "context": "Cross-file data flow",
        "call_chain": "routes.py:search -> service.py:find -> repo.py:run -> repo.py:2 (cur.execute(sql))",
        "code_flow": [
            {
                "file": "routes.py",
                "line": 5,
                "message": "Untrusted data enters the program.",
                "code": "term = request.args.get('q')",
            },
            {
                "file": "service.py",
                "line": 8,
                "message": "Untrusted data is passed from 'find' to 'run'.",
                "code": "return self.repo.run(sql)",
            },
            {
                "file": "repo.py",
                "line": 2,
                "message": "Untrusted data reaches a security-sensitive sink.",
                "code": "cur.execute(sql)",
            },
        ],
    }

    # Verify batch/window context includes all code_flow steps.
    window = ai_engine._read_finding_code_window(finding)
    assert "Code flow:" in window
    assert "routes.py:5" in window
    assert "service.py:8" in window
    assert "repo.py:2" in window

    # Verify single-finding analyze_finding prompt includes all code_flow steps.
    captured_messages: list[list[dict]] = []

    def fake_requester(messages, max_tokens=1000):
        captured_messages.append(messages)
        return (
            '{"is_vulnerable": true, "severity": "CRITICAL", "cwe": "CWE-89", '
            '"explanation": "SQLi across route -> service -> repo.", '
            '"vulnerable_code": "cur.execute(sql)", '
            '"fixed_code": "cur.execute(\\"SELECT * FROM users WHERE name = ?\\", (sql,))"}'
        )

    monkeypatch.setattr(ai_engine, "load_config", lambda: {"provider": "test"})
    monkeypatch.setattr(
        ai_engine,
        "_completion_requester",
        lambda cfg, local: (fake_requester, None),
    )

    result = ai_engine.analyze_finding(finding)
    assert result is not None
    assert captured_messages
    user_prompt = captured_messages[0][1]["content"]
    assert "Code flow steps:" in user_prompt
    assert "routes.py:5" in user_prompt
    assert "service.py:8" in user_prompt
    assert "repo.py:2" in user_prompt
