import json
import shutil
import stat
import threading
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secguard import ai_engine, cli, config, patcher, scanner


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PATCH_TESTS = REPOSITORY_ROOT / "scanner_test_pack" / "patch_tests"


def _copy_fixture(fixture_name: str, destination: Path) -> Path:
    target = destination / fixture_name
    shutil.copyfile(PATCH_TESTS / fixture_name, target)
    return target


def test_scanner_finding_is_mock_patched_to_parameterized_sql(tmp_path, monkeypatch):
    target = _copy_fixture("patch_me.py", tmp_path)
    findings = scanner.scan_directory(str(tmp_path))

    finding = next(
        item for item in findings if "SQL Injection" in item["issue"]
    )
    assert finding["code"].startswith('sql = "SELECT')

    source_lines = target.read_text(encoding="utf-8").splitlines()
    vulnerable_code = "\n".join(source_lines[finding["line"] - 1 : finding["line"] + 1])
    response = {
        "is_vulnerable": True,
        "severity": "HIGH",
        "cwe": "CWE-89",
        "explanation": "Sorgu kullanıcı girdisiyle birleştiriliyor.",
        "vulnerable_code": vulnerable_code,
        "fixed_code": (
            'sql = "SELECT * FROM inventory WHERE record = ?"\n'
            "db.execute(sql, (record,))"
        ),
    }
    monkeypatch.setattr(ai_engine, "analyze_finding", lambda _: response)

    mocked_response = ai_engine.analyze_finding(finding)
    success, message = patcher.apply_patch(
        str(target),
        mocked_response["vulnerable_code"],
        mocked_response["fixed_code"],
        backup=False,
    )

    assert success, message
    patched_source = target.read_text(encoding="utf-8")
    assert 'sql = "SELECT * FROM inventory WHERE record = ?"' in patched_source
    assert "db.execute(sql, (record,))" in patched_source
    assert " + record +" not in patched_source
    assert not any(
        "SQL Injection" in item["issue"]
        for item in scanner.scan_directory(str(tmp_path))
    )


def test_scanner_reports_already_safe_file_as_clean(tmp_path):
    _copy_fixture("already_safe.py", tmp_path)

    assert scanner.scan_directory(str(tmp_path)) == []


def test_scan_skips_test_directories_unless_targeted_directly(tmp_path):
    root = tmp_path / "project"
    source = "def handler(value):\n    requests.get(value)\n"
    for directory in ("tests", "__tests__", "src/tests"):
        test_dir = root / directory
        test_dir.mkdir(parents=True, exist_ok=True)
        (test_dir / "issue.py").write_text(source, encoding="utf-8")

    assert scanner.scan_directory(str(root)) == []
    assert any(
        "SSRF" in finding["issue"]
        for finding in scanner.scan_directory(str(root / "tests"))
    )
    assert any(
        "SSRF" in finding["issue"]
        for finding in scanner.scan_directory(str(root / "__tests__"))
    )


def test_python_scanner_ignores_comments_docstrings_and_static_string_calls(tmp_path):
    source = textwrap.dedent(
        '''
        # password = "commentsecret"
        def passive():
            """password = "docsecret123"
            eval(user_input)
            """
            eval("1 + 1")
            subprocess.run("echo safe", shell=True)
        '''
    )
    (tmp_path / "passive.py").write_text(source, encoding="utf-8")
    (tmp_path / "active.py").write_text(
        "def active(value):\n    eval(value)\n",
        encoding="utf-8",
    )

    findings = scanner.scan_directory(str(tmp_path))

    assert len(findings) == 1
    assert findings[0]["file"] == "active.py"
    assert "Tehlikeli Fonksiyon" in findings[0]["issue"]


def test_validate_finding_response_preserves_disposable_finding_and_aligns_code():
    source = (PATCH_TESTS / "patch_me.py").read_text(encoding="utf-8").rstrip()
    context = "def inspect():\n" + textwrap.indent(source, "    ")
    response = {
        "is_vulnerable": True,
        "severity": "HIGH",
        "cwe": "CWE-89",
        "explanation": "SQL sorgusu kullanıcı girdisiyle birleştiriliyor.",
        "vulnerable_code": source,
        "fixed_code": 'db.execute("SELECT ... WHERE record = ?", (record,))',
    }

    result = ai_engine._validate_finding_response(json.dumps(response), context)

    assert result is not None
    assert result["is_vulnerable"] is True
    assert "# Disposable patch test" in result["vulnerable_code"]
    assert result["vulnerable_code"] == textwrap.indent(source, "    ")


def test_patcher_rolls_back_patch_that_adds_undefined_name(tmp_path):
    target = tmp_path / "example.py"
    original = 'value = "safe"\nprint(value)\n'
    target.write_text(original, encoding="utf-8")

    success, message = patcher.apply_patch(
        str(target),
        "print(value)",
        "print(undefined_name)",
    )

    assert not success
    assert "undefined_name" in message
    assert target.read_text(encoding="utf-8") == original
    assert not target.with_suffix(".py.bak").exists()


def test_scan_local_option_routes_analysis_to_local_mode(monkeypatch):
    finding = {"file": "example.py", "line": 1, "issue": "test"}
    calls = []
    monkeypatch.setattr(cli, "scan_directory", lambda _: [finding])
    monkeypatch.setattr(cli, "scan_dependencies", lambda _: [])
    monkeypatch.setattr(cli, "load_config", lambda: None)
    monkeypatch.setattr(
        cli,
        "analyze_findings",
        lambda items, local=False: calls.append((items, local)) or [
            {"is_vulnerable": False}
        ],
    )

    result = CliRunner().invoke(cli.app, ["scan", "target", "--local"])

    assert result.exit_code == 0, result.output
    assert calls == [([finding], True)]


@pytest.mark.parametrize(
    ("model_choice", "expected_model"),
    [
        ("", "provider/model-32b"),
        ("3", "provider/versatile-chat"),
    ],
)
def test_groq_config_prompt_uses_live_model_list(
    monkeypatch,
    model_choice,
    expected_model,
):
    saved = []
    monkeypatch.setattr(cli, "save_config", lambda *args: saved.append(args))
    monkeypatch.setattr(
        cli,
        "detect_provider_from_key",
        lambda _key: {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "gsk_example_key",
            "model": "provider/model-32b",
            "models": [
                "provider/basic-chat",
                "provider/model-32b",
                "provider/versatile-chat",
            ],
        },
    )

    result = CliRunner().invoke(
        cli.app,
        ["config"],
        input=f"gsk_example_key\n{model_choice}\n",
    )

    assert result.exit_code == 0, result.output
    assert saved[0][0] == "groq"
    assert saved[0][3] == expected_model


def test_fetch_active_models_filters_non_chat_and_selects_priority(monkeypatch):
    requests = []

    class ModelsResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"data": [
                {"id": "provider/basic-chat"},
                {"id": "provider/whisper-large"},
                {"id": "provider/model-32b"},
                {"id": "provider/model-20b"},
                {"id": "provider/moderation"},
                {"id": "provider/allam-chat"},
                {"id": "provider/safeguard-model"},
                {"id": "provider/orpheus"},
                {"id": "provider/tts"},
                {"id": "provider/guard"},
                {"id": "provider/playai"},
                {"id": "provider/embed-model"},
            ]}

    monkeypatch.setattr(
        config.httpx,
        "get",
        lambda url, **kwargs: requests.append((url, kwargs)) or ModelsResponse(),
    )

    models = config.fetch_active_models(
        "https://api.groq.com/openai/v1/",
        "gsk_example_key",
    )

    assert models == [
        "provider/basic-chat",
        "provider/model-32b",
        "provider/model-20b",
    ]
    assert config.select_active_model(models) == "provider/model-32b"
    assert config.order_active_models([
        "provider/model-20b",
        "moonshotai/kimi-k2-instruct",
        "qwen/qwen3-32b",
        "meta-llama/llama-4-scout-17b-16e-instruct",
        "meta-llama/llama-3.1-8b-instant",
        "llama-3.3-70b-versatile",
    ]) == [
        "meta-llama/llama-4-scout-17b-16e-instruct",
        "meta-llama/llama-3.1-8b-instant",
        "llama-3.3-70b-versatile",
        "moonshotai/kimi-k2-instruct",
        "qwen/qwen3-32b",
        "provider/model-20b",
    ]
    assert requests == [(
        "https://api.groq.com/openai/v1/models",
        {
            "headers": {"Authorization": "Bearer gsk_example_key"},
            "timeout": 8.0,
        },
    )]


def test_groq_api_key_uses_live_preferred_model(monkeypatch):
    monkeypatch.setattr(
        config,
        "fetch_active_models",
        lambda *_args: ["provider/first-chat", "provider/model-versatile"],
    )

    detected = config.detect_provider_from_key("gsk_example_key")

    assert detected["model"] == "provider/model-versatile"
    assert detected["models"] == ["provider/first-chat", "provider/model-versatile"]


def test_analyze_findings_batches_by_file_in_groups_of_eight_and_preserves_order(
    monkeypatch,
):
    from concurrent.futures import ThreadPoolExecutor as RealThreadPoolExecutor

    worker_counts = []
    requests = []
    monkeypatch.setattr(
        ai_engine,
        "ThreadPoolExecutor",
        lambda max_workers: (
            worker_counts.append(max_workers)
            or RealThreadPoolExecutor(max_workers=max_workers)
        ),
    )
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())

    def complete(_client, _model, messages, **_kwargs):
        user_content = messages[-1]["content"]
        requests.append(user_content)
        items = json.loads(user_content.split("İndeksli bulgular:\n", 1)[1])
        return json.dumps([
            {
                "index": item["index"],
                "is_vulnerable": True,
                "severity": "HIGH",
                "title": item["code"],
                "description": "Potential issue.",
                "fix": "Use a safe alternative.",
            }
            for item in items
        ])

    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)

    findings = [
        {
            "file": "a.py",
            "line": index + 1,
            "issue": "test",
            "code": f"a-{index}",
            "context": "SHARED_CONTEXT",
        }
        for index in range(9)
    ] + [{
        "file": "b.py",
        "line": 1,
        "issue": "test",
        "code": "b-0",
        "context": "SHARED_CONTEXT",
    }]

    results = ai_engine.analyze_findings(findings)

    assert worker_counts == [2]
    assert len(requests) == 2
    request_batches = []
    for request in requests:
        batch_items = json.loads(request.split("İndeksli bulgular:\n", 1)[1])
        assert 1 <= len(batch_items) <= 8
        assert request.count("SHARED_CONTEXT") == len(batch_items)
        request_batches.append(batch_items)
    assert any(
        len({item["file"] for item in batch}) > 1
        for batch in request_batches
    )
    assert [result["title"] for result in results] == [
        finding["code"] for finding in findings
    ]


def test_analyze_findings_uses_one_worker_for_local_ollama(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor as RealThreadPoolExecutor

    worker_counts = []
    monkeypatch.setattr(
        ai_engine,
        "ThreadPoolExecutor",
        lambda max_workers: (
            worker_counts.append(max_workers)
            or RealThreadPoolExecutor(max_workers=max_workers)
        ),
    )
    monkeypatch.setattr(
        ai_engine,
        "_local_config",
        lambda: {
            "base_url": "http://localhost:11434/v1",
            "api_key": "ollama",
            "model": "local-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())
    monkeypatch.setattr(
        ai_engine,
        "_call_chat_completion",
        lambda *_args, **_kwargs: json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        }),
    )

    findings = [
        {"file": "same.py", "line": line, "issue": "test", "code": ""}
        for line in (1, 2)
    ]

    results = ai_engine.analyze_findings(findings, local=True)

    assert worker_counts == [1]
    assert len(results) == 2
    assert all(result["is_vulnerable"] is False for result in results)


def test_missing_batch_index_falls_back_only_for_that_finding(monkeypatch):
    fallbacks = []
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())
    monkeypatch.setattr(
        ai_engine,
        "_call_chat_completion",
        lambda *_args, **_kwargs: json.dumps([{
            "index": 0,
            "is_vulnerable": False,
            "severity": "LOW",
            "title": "first",
            "description": "safe",
            "fix": "",
        }]),
    )
    monkeypatch.setattr(
        ai_engine,
        "analyze_finding",
        lambda finding, local=False: fallbacks.append(finding) or {
            "is_vulnerable": False,
            "severity": "LOW",
        },
    )
    findings = [
        {"file": "same.py", "line": line, "issue": "test", "code": str(line)}
        for line in (1, 2)
    ]

    results = ai_engine.analyze_findings(findings)

    assert len(results) == 2
    assert fallbacks == [findings[1]]


def test_cross_file_batch_has_bounded_labeled_windows_and_accepts_minimal_false(
    tmp_path,
    monkeypatch,
):
    requests = []
    output_limits = []
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)

    def complete(_client, _model, messages, **_kwargs):
        output_limits.append(_kwargs.get("max_tokens"))
        user_content = messages[-1]["content"]
        requests.append(user_content)
        items = json.loads(user_content.split("İndeksli bulgular:\n", 1)[1])
        return json.dumps([
            {"index": item["index"], "is_vulnerable": False}
            for item in items
        ])

    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)

    findings = []
    for filename in ("a.py", "b.py"):
        source_path = tmp_path / filename
        source_path.write_text(
            "\n".join(f"line_{number}" for number in range(1, 22)),
            encoding="utf-8",
        )
        findings.append({
            "file": filename,
            "abs_path": str(source_path),
            "line": 11,
            "issue": "test",
            "code": "line_11",
        })

    large_path = tmp_path / "large.py"
    large_path.write_text(
        "\n".join(f"{number}: " + ("x" * 300) for number in range(1, 22)),
        encoding="utf-8",
    )
    findings.append({
        "file": "large.py",
        "abs_path": str(large_path),
        "line": 11,
        "issue": "test",
        "code": "large target",
    })

    results = ai_engine.analyze_findings(findings)

    assert len(requests) == 2
    assert output_limits == [650, 650]
    context_sections = [
        request.split("```\n", 1)[1].split("\n```", 1)[0]
        for request in requests
    ]
    assert all(len(context) <= 2200 for context in context_sections)
    cross_file_context = next(
        context for context in context_sections if "[bulgu 0 | a.py:11]" in context
    )
    assert "[bulgu 1 | b.py:11]" in cross_file_context
    assert "5: line_5" in cross_file_context
    assert "17: line_17" in cross_file_context
    assert "[bulgu 0 | large.py:11]" in next(
        context for context in context_sections if "large.py:11" in context
    )
    assert all(result["is_vulnerable"] is False for result in results)


def test_cloud_requests_use_soft_pacing(monkeypatch):
    clock = [100.0]
    delays = []
    monkeypatch.setattr(ai_engine, "_last_cloud_request_at", 0.0)
    monkeypatch.setattr(ai_engine.time, "monotonic", lambda: clock[0])

    def advance_clock(delay):
        delays.append(delay)
        clock[0] += delay

    monkeypatch.setattr(ai_engine.time, "sleep", advance_clock)

    ai_engine._pace_cloud_request()
    ai_engine._pace_cloud_request()

    assert delays == pytest.approx([0.35])


def test_analyze_finding_local_uses_ollama_configuration(monkeypatch):
    client_options = []
    requested_models = []
    monkeypatch.setattr(ai_engine, "load_config", lambda: None)
    monkeypatch.setenv("SECGUARD_LOCAL_MODEL", "custom-ollama-model")
    monkeypatch.setattr(
        ai_engine,
        "OpenAI",
        lambda **kwargs: client_options.append(kwargs) or object(),
    )
    monkeypatch.setattr(
        ai_engine,
        "_call_chat_completion",
        lambda _client, model, _messages, **_kwargs: requested_models.append(model) or json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        }),
    )

    result = ai_engine.analyze_finding(
        {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""},
        local=True,
    )

    assert result is not None
    assert client_options == [{
        "base_url": "http://localhost:11434/v1",
        "api_key": "ollama",
    }]
    assert requested_models == ["custom-ollama-model"]


def test_analyze_finding_local_auto_selects_qwen_model_from_ollama_tags(monkeypatch, capsys):
    class TagsResponse:
        status_code = 200

        @staticmethod
        def json():
            return {
                "models": [
                    {"name": "llama3.2:latest"},
                    {"name": "qwen2.5-coder:3b"},
                    {"name": "qwen2.5-coder:7b"},
                ]
            }

    requested_models = []
    monkeypatch.delenv("SECGUARD_LOCAL_MODEL", raising=False)
    monkeypatch.setattr(ai_engine.httpx, "get", lambda _url, timeout: TagsResponse())
    monkeypatch.setattr(ai_engine, "load_config", lambda: None)
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())
    monkeypatch.setattr(
        ai_engine,
        "_call_chat_completion",
        lambda _client, model, _messages, **_kwargs: requested_models.append(model) or json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        }),
    )

    result = ai_engine.analyze_finding(
        {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""},
        local=True,
    )

    assert result is not None
    assert requested_models == ["qwen2.5-coder:3b"]
    assert "Ollama modeli otomatik seçildi: qwen2.5-coder:3b" in capsys.readouterr().out


def test_local_completion_uses_long_timeout_and_limited_tokens():
    requests = []

    class Completions:
        @staticmethod
        def create(**kwargs):
            requests.append(kwargs)
            return type("Response", (), {
                "choices": [type("Choice", (), {
                    "message": type("Message", (), {"content": "ok"})()
                })()]
            })()

    client = type("Client", (), {
        "chat": type("Chat", (), {"completions": Completions()})()
    })()

    assert ai_engine._call_chat_completion(client, "local-model", [], local=True) == "ok"
    assert requests == [{
        "model": "local-model",
        "messages": [],
        "temperature": 0.1,
        "max_tokens": 512,
        "timeout": 120.0,
        "response_format": {"type": "json_object"},
    }]


@pytest.mark.parametrize(
    ("model", "reasoning_option"),
    [
        ("openai/gpt-oss-20b", {"reasoning_effort": "low"}),
        ("qwen/qwen3-32b", {"extra_body": {"reasoning_format": "hidden"}}),
    ],
)
def test_reasoning_models_use_bounded_low_cost_options(model, reasoning_option):
    requests = []

    class Completions:
        @staticmethod
        def create(**kwargs):
            requests.append(kwargs)
            return type("Response", (), {
                "choices": [type("Choice", (), {
                    "message": type("Message", (), {"content": "ok"})()
                })()]
            })()

    client = type("Client", (), {
        "chat": type("Chat", (), {"completions": Completions()})()
    })()

    assert ai_engine._call_chat_completion(
        client,
        model,
        [],
        max_tokens=650,
    ) == "ok"
    assert requests[0]["max_tokens"] == 500
    for key, value in reasoning_option.items():
        assert requests[0][key] == value


def test_qwen3_extra_body_type_error_retries_without_extra_body():
    requests = []

    class Completions:
        @staticmethod
        def create(**kwargs):
            requests.append(kwargs)
            if "extra_body" in kwargs:
                raise TypeError("unexpected keyword argument 'extra_body'")
            return type("Response", (), {
                "choices": [type("Choice", (), {
                    "message": type("Message", (), {"content": "ok"})()
                })()]
            })()

    client = type("Client", (), {
        "chat": type("Chat", (), {"completions": Completions()})()
    })()

    result = ai_engine._call_chat_completion(
        client,
        "qwen/qwen3-32b",
        [],
    )

    assert result == "ok"
    assert requests[0]["extra_body"] == {"reasoning_format": "hidden"}
    assert "reasoning_format" not in requests[0]
    assert "extra_body" not in requests[1]


def test_short_429_retry_runs_after_all_live_models_are_tried(monkeypatch):
    class RateLimitError(Exception):
        status_code = 429
        response = type("Response", (), {"headers": {"Retry-After": "3"}})()

    active_models = [
        "provider/model-a",
        "provider/model-b",
        "provider/model-c",
        "provider/model-d",
    ]
    requested_models = []
    delays = []
    monkeypatch.setattr(ai_engine, "rate_limit_until", 0.0)
    monkeypatch.setattr(ai_engine, "_rate_limit_notice_until", 0.0)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(ai_engine, "fetch_active_models", lambda *_args: active_models)
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "cloud-key",
            "model": active_models[0],
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())

    def complete(_client, model, _messages, **_kwargs):
        requested_models.append(model)
        if len(requested_models) < 5:
            raise RateLimitError()
        return json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        })

    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)
    monkeypatch.setattr(ai_engine.time, "sleep", delays.append)
    monkeypatch.setattr(
        ai_engine,
        "_ollama_is_available",
        lambda: pytest.fail("Short Retry-After should be retried before Ollama"),
    )

    result = ai_engine.analyze_finding({
        "file": "example.py",
        "context": "",
        "issue": "test",
        "line": 1,
        "code": "",
    })

    assert result is not None
    assert requested_models == [*active_models, active_models[-1]]
    assert delays == pytest.approx([3.0], abs=1e-4)


def test_full_source_excerpt_is_bounded_and_keeps_imports_and_finding(tmp_path):
    source_path = tmp_path / "large.py"
    lines = [f"import module_{line}" for line in range(1, 17)]
    lines.extend(
        f"value_{line} = '{'x' * 180}'  # row {line}"
        for line in range(1, 241)
    )
    source_path.write_text("\n".join(lines), encoding="utf-8")
    finding_line = 235

    excerpt = ai_engine._read_source_excerpt({
        "abs_path": str(source_path),
        "line": finding_line,
        "is_binary": False,
    })

    assert "import module_15" in excerpt
    assert "import module_16" not in excerpt
    assert "# row 219" in excerpt
    assert "# row 1" not in excerpt
    assert "# row 210" not in excerpt
    assert len(excerpt) <= 1800
    assert len(excerpt.splitlines()) <= 123


def test_analyze_finding_retries_429_using_retry_after(monkeypatch):
    class RateLimitError(Exception):
        status_code = 429
        response = type("Response", (), {"headers": {"Retry-After": "7"}})()

    attempts = []
    delays = []
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())

    def complete(*_args, **_kwargs):
        attempts.append(True)
        if len(attempts) == 1:
            raise RateLimitError()
        return json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        })

    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)
    monkeypatch.setattr(ai_engine, "_ollama_is_available", lambda: pytest.fail("No fallback expected"))
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(ai_engine.time, "sleep", delays.append)

    result = ai_engine.analyze_finding(
        {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""}
    )

    assert result is not None
    assert len(attempts) == 2
    assert delays == pytest.approx([7.0], abs=1e-3)


def test_long_groq_retry_after_switches_to_alternative_model(monkeypatch, capsys):
    class RateLimitError(Exception):
        status_code = 429
        response = type("Response", (), {"headers": {"Retry-After": "9"}})()

    requested_models = []
    monkeypatch.setattr(ai_engine, "rate_limit_until", 0.0)
    monkeypatch.setattr(ai_engine, "_rate_limit_notice_until", 0.0)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(
        ai_engine,
        "fetch_active_models",
        lambda base_url, api_key: [
            "provider/current-model",
            "provider/next-chat-model",
        ],
    )
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "cloud-key",
            "model": "provider/current-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())

    def complete(_client, model, _messages, **_kwargs):
        requested_models.append(model)
        if len(requested_models) == 1:
            raise RateLimitError()
        return json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        })

    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)
    monkeypatch.setattr(
        ai_engine.time,
        "sleep",
        lambda _delay: pytest.fail("Long Groq rate limits should switch models"),
    )
    monkeypatch.setattr(
        ai_engine,
        "_ollama_is_available",
        lambda: pytest.fail("Groq model switching should not use Ollama"),
    )

    result = ai_engine.analyze_finding(
        {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""}
    )

    assert result is not None
    assert requested_models == [
        "provider/current-model",
        "provider/next-chat-model",
    ]
    assert capsys.readouterr().out.count("HTTP 429") == 1


@pytest.mark.parametrize("status_code", [400, 404])
def test_groq_model_errors_switch_to_next_live_chat_model(monkeypatch, status_code):
    class ModelRequestError(Exception):
        def __init__(self, status):
            super().__init__(f"HTTP {status}")
            self.status_code = status

    requested_models = []
    model_requests = []
    active_models = ["provider/current-model", "provider/next-chat-model"]
    monkeypatch.setattr(ai_engine, "rate_limit_until", 0.0)
    monkeypatch.setattr(ai_engine, "_rate_limit_notice_until", 0.0)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "cloud-key",
            "model": active_models[0],
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())

    def discover_models(base_url, api_key):
        model_requests.append((base_url, api_key))
        return active_models

    def complete(_client, model, _messages, **_kwargs):
        requested_models.append(model)
        if len(requested_models) == 1:
            raise ModelRequestError(status_code)
        return json.dumps({"is_vulnerable": False})

    monkeypatch.setattr(ai_engine, "fetch_active_models", discover_models)
    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)

    result = ai_engine.analyze_finding({
        "file": "example.py",
        "context": "",
        "issue": "test",
        "line": 1,
        "code": "",
    })

    assert result is not None
    assert requested_models == active_models
    assert model_requests == [("https://api.groq.com/openai/v1", "cloud-key")]


def test_parallel_429_responses_share_one_cooldown_notice(monkeypatch, capsys):
    class RateLimitError(Exception):
        status_code = 429
        response = type("Response", (), {"headers": {"Retry-After": "2"}})()

    barrier = threading.Barrier(2)
    both_sleeping = threading.Event()
    sleep_lock = threading.Lock()
    sleep_calls = []
    request_lock = threading.Lock()
    attempts = 0
    monkeypatch.setattr(ai_engine, "rate_limit_until", 0.0)
    monkeypatch.setattr(ai_engine, "_rate_limit_notice_until", 0.0)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())

    def complete(_client, _model, _messages, **_kwargs):
        nonlocal attempts
        with request_lock:
            attempts += 1
            attempt = attempts
        if attempt <= 2:
            barrier.wait(timeout=2)
            raise RateLimitError()
        return json.dumps([{
            "index": 0,
            "is_vulnerable": False,
            "severity": "LOW",
            "title": "safe",
            "description": "",
            "fix": "",
        }])

    def synchronized_sleep(delay):
        with sleep_lock:
            sleep_calls.append(delay)
            if len(sleep_calls) == 2:
                both_sleeping.set()
        assert both_sleeping.wait(timeout=2)

    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)
    monkeypatch.setattr(ai_engine.time, "sleep", synchronized_sleep)

    results = ai_engine.analyze_findings([
        {
            "file": filename,
            "line": 1,
            "issue": "test",
            "code": "",
            "context": "\n".join(["x" * 300 for _ in range(13)]),
        }
        for filename in ("a.py", "b.py")
    ])

    assert len(results) == 2
    assert len(sleep_calls) == 2
    assert capsys.readouterr().out.count("HTTP 429") == 1


def test_save_config_sets_private_file_permissions(tmp_path, monkeypatch):
    config_dir = tmp_path / ".secguard"
    config_file = config_dir / "config.json"
    monkeypatch.setattr(config, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(config, "CONFIG_FILE", config_file)

    config.save_config("groq", "https://api.example/v1", "key", "model")

    assert stat.S_IMODE(config_file.stat().st_mode) == 0o600


def test_save_config_warns_but_succeeds_when_chmod_fails(
    tmp_path,
    monkeypatch,
):
    config_dir = tmp_path / ".secguard"
    config_file = config_dir / "config.json"
    monkeypatch.setattr(config, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(config, "CONFIG_FILE", config_file)

    def fail_chmod(*_args, **_kwargs):
        raise OSError("permission change denied")

    monkeypatch.setattr(config.os, "chmod", fail_chmod)

    with pytest.warns(RuntimeWarning, match="izinleri 0o600 yapılamadı"):
        config.save_config("groq", "https://api.example/v1", "key", "model")

    assert config_file.is_file()


def test_cloud_success_does_not_probe_ollama(monkeypatch):
    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())
    monkeypatch.setattr(
        ai_engine,
        "_call_chat_completion",
        lambda *_args, **_kwargs: json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        }),
    )
    monkeypatch.setattr(
        ai_engine,
        "_ollama_is_available",
        lambda: pytest.fail("Cloud success must not probe Ollama"),
    )

    result = ai_engine.analyze_finding(
        {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""}
    )

    assert result is not None
    assert result["is_vulnerable"] is False


def test_cloud_429_without_ollama_shows_optional_local_command(monkeypatch, capsys):
    class RateLimitError(Exception):
        status_code = 429

    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", lambda **_kwargs: object())

    attempts = []
    delays = []

    def fail_with_rate_limit(*_args, **_kwargs):
        attempts.append(True)
        raise RateLimitError()

    monkeypatch.setattr(ai_engine, "_call_chat_completion", fail_with_rate_limit)
    monkeypatch.setattr(ai_engine, "_ollama_is_available", lambda: False)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(ai_engine.time, "sleep", delays.append)

    with pytest.raises(RuntimeError) as error:
        ai_engine.analyze_finding(
            {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""}
        )

    assert "Bulut AI isteği başarısız oldu (HTTP 429)" in str(error.value)
    assert "`secguard scan . --local`" in str(error.value)
    assert len(attempts) == 4
    assert delays == pytest.approx([2, 4, 8], abs=1e-3)
    assert "Ollama" not in capsys.readouterr().out


def test_analyze_finding_falls_back_to_ollama_on_429(monkeypatch, capsys):
    class RateLimitError(Exception):
        status_code = 429

    client_options = []
    requested_models = []
    delays = []

    class FakeClient:
        def __init__(self, base_url):
            self.base_url = base_url

    def create_client(**kwargs):
        client_options.append(kwargs)
        return FakeClient(kwargs["base_url"])

    def complete(client, model, _messages):
        requested_models.append(model)
        if client.base_url != "http://localhost:11434/v1":
            raise RateLimitError("quota exceeded")
        return json.dumps({
            "is_vulnerable": False,
            "severity": "LOW",
            "explanation": "",
            "vulnerable_code": "",
            "fixed_code": "",
        })

    monkeypatch.setattr(
        ai_engine,
        "load_config",
        lambda: {
            "base_url": "https://cloud.example/v1",
            "api_key": "cloud-key",
            "model": "cloud-model",
        },
    )
    monkeypatch.setattr(ai_engine, "OpenAI", create_client)
    monkeypatch.setattr(
        ai_engine,
        "_call_chat_completion",
        lambda client, model, messages, **_kwargs: complete(client, model, messages),
    )
    monkeypatch.setattr(ai_engine, "_ollama_is_available", lambda: True)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(ai_engine.time, "sleep", delays.append)
    monkeypatch.setattr(
        ai_engine.httpx,
        "get",
        lambda _url, timeout: type("TagsResponse", (), {
            "status_code": 200,
            "json": staticmethod(lambda: {"models": [{"name": "qwen2.5-coder:3b"}]}),
        })(),
    )
    monkeypatch.delenv("SECGUARD_LOCAL_MODEL", raising=False)

    result = ai_engine.analyze_finding(
        {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""}
    )

    assert result is not None
    assert client_options == [
        {"base_url": "https://cloud.example/v1", "api_key": "cloud-key"},
        {"base_url": "http://localhost:11434/v1", "api_key": "ollama"},
    ]
    assert requested_models == ["cloud-model"] * 4 + ["qwen2.5-coder:3b"]
    assert delays == pytest.approx([2, 4, 8], abs=1e-3)
    output = capsys.readouterr().out
    assert "HTTP 429" in output
    assert "yerel Ollama modeline aktarılıyor" in output
