from secguard.scanner import scan_directory


def _python_findings(target, source):
    target.write_text(source)
    return scan_directory(str(target))


def test_tainted_helper_return_preserves_return_step_in_code_flow(tmp_path):
    target = tmp_path / "returns.py"
    findings = _python_findings(
        target,
        "import os\n"
        "\n"
        "def helper(value):\n"
        "    return value\n"
        "\n"
        "def endpoint():\n"
        "    raw = input()\n"
        "    result = helper(raw)\n"
        "    os.system(result)\n",
    )

    finding = next(
        item for item in findings
        if "Command Injection" in item["issue"]
    )
    flow = finding["code_flow"]

    assert [step["message"] for step in flow] == [
        "Untrusted data enters the program.",
        "Untrusted data is returned by 'helper'.",
        "Untrusted data is assigned to 'result'.",
        "Untrusted data reaches a security-sensitive sink.",
    ]
    assert flow[1]["line"] == 4
    assert all(step["message"].isascii() for step in flow)


def test_fastapi_parameter_and_async_request_bodies_are_sources(tmp_path):
    target = tmp_path / "fastapi_sources.py"
    findings = _python_findings(
        target,
        "import os\n"
        "from typing import Annotated\n"
        "from fastapi import Body, Cookie, Form, Header, Query\n"
        "from starlette.requests import Request\n"
        "\n"
        "def query_value(term: str = Query(...)):\n"
        "    os.system(term)\n"
        "\n"
        "def body_parameter(payload: Annotated[str, Body()]):\n"
        "    os.system(payload)\n"
        "\n"
        "def header_parameter(value: Annotated[str, Header()]):\n"
        "    os.system(value)\n"
        "\n"
        "def cookie_parameter(value: Annotated[str, Cookie()]):\n"
        "    os.system(value)\n"
        "\n"
        "def form_parameter(value: Annotated[str, Form()]):\n"
        "    os.system(value)\n"
        "\n"
        "async def read_json(request: Request):\n"
        "    payload = await request.json()\n"
        "    os.system(payload)\n"
        "\n"
        "async def read_form(request: Request):\n"
        "    payload = await request.form()\n"
        "    os.system(payload)\n"
        "\n"
        "async def read_body(request: Request):\n"
        "    payload = await request.body()\n"
        "    os.system(payload)\n",
    )
    command_findings = [
        item for item in findings
        if "Command Injection" in item["issue"]
    ]

    assert len(command_findings) == 8
    assert all(item.get("code_flow") for item in command_findings)
    assert any(
        "function parameter" in step["message"]
        for item in command_findings
        for step in item["code_flow"]
    )
    assert all(
        step["message"].isascii()
        for item in command_findings
        for step in item["code_flow"]
    )


def test_sqlalchemy_and_django_dynamic_queries_report_english_findings(tmp_path):
    target = tmp_path / "orm_injection.py"
    findings = _python_findings(
        target,
        "from sqlalchemy import text\n"
        "from django.db.models.expressions import RawSQL\n"
        "\n"
        "def search(request):\n"
        "    value = request.args['id']\n"
        "    statement = f'SELECT * FROM users WHERE id={value}'\n"
        "    text(statement)\n"
        "    text('SELECT * FROM users WHERE id=%s' % value)\n"
        "    text('SELECT * FROM users WHERE id={}'.format(value))\n"
        "    text('SELECT * FROM users WHERE id=' + value)\n"
        "    RawSQL(f'SELECT * FROM users WHERE id={value}', [])\n"
        "    User.objects.extra(where=[f'id={value}'])\n"
        "    filters = {'name': value}\n"
        "    User.objects.filter(**filters)\n"
        "    User.objects.exclude(**filters)\n",
    )
    relevant = [
        item for item in findings
        if "SQL Injection" in item["issue"] or "ORM Injection" in item["issue"]
    ]

    assert any("SQL Injection" in item["issue"] for item in relevant)
    assert any("ORM Injection" in item["issue"] for item in relevant)
    assert all(item.get("code_flow") for item in relevant)
    assert all(
        item["issue"].isascii()
        and all(step["message"].isascii() for step in item["code_flow"])
        for item in relevant
    )


def test_static_orm_queries_and_bound_extra_params_are_not_reported(tmp_path):
    target = tmp_path / "safe_orm.py"
    findings = _python_findings(
        target,
        "from sqlalchemy import text\n"
        "from django.db.models.expressions import RawSQL\n"
        "\n"
        "def search(value):\n"
        "    value = input()\n"
        "    text('SELECT * FROM users WHERE id = 1')\n"
        "    RawSQL('SELECT * FROM users WHERE id = %s', [value])\n"
        "    User.objects.extra(where=['id = %s'], params=[value])\n"
        "    User.objects.filter(**{'name': 'static'})\n"
        "    User.objects.exclude(**{'active': True})\n",
    )

    assert not any(
        "SQL Injection" in item["issue"] or "ORM Injection" in item["issue"]
        for item in findings
    )


def test_httpx_and_aiohttp_dynamic_urls_report_flows_but_guards_and_literals_do_not(
    tmp_path,
):
    target = tmp_path / "http_clients.py"
    findings = _python_findings(
        target,
        "import httpx\n"
        "import aiohttp\n"
        "\n"
        "def httpx_fetch(request):\n"
        "    target = request.args['url']\n"
        "    httpx.get(target)\n"
        "    httpx.put(target)\n"
        "    httpx.delete(target)\n"
        "    httpx.request('GET', target)\n"
        "    with httpx.Client() as client:\n"
        "        client.post(target)\n"
        "        client.request('GET', target)\n"
        "\n"
        "async def aiohttp_fetch(request):\n"
        "    target = request.args['url']\n"
        "    async with aiohttp.ClientSession() as session:\n"
        "        await session.get(target)\n"
        "        await session.post(target)\n"
        "        await session.request('GET', target)\n"
        "\n"
        "def safe_fetch(request):\n"
        "    target = request.args['url']\n"
        "    if not is_safe_url(target):\n"
        "        raise ValueError('invalid URL')\n"
        "    httpx.get(target)\n"
        "    httpx.get('https://service.example/api')\n",
    )
    ssrf_findings = [
        item for item in findings
        if "SSRF" in item["issue"]
    ]

    assert len(ssrf_findings) == 9
    assert all(item.get("code_flow") for item in ssrf_findings)
    assert all(
        item["issue"].isascii()
        and all(step["message"].isascii() for step in item["code_flow"])
        for item in ssrf_findings
    )
