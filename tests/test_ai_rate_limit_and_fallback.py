"""Unit tests for Groq HTTP 429 retry/backoff, Ollama check, and static fallback."""

import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from typer.testing import CliRunner

from secguard import ai_engine, cli


def test_429_without_retry_after_uses_exponential_backoff_2_4_8_then_succeeds(
    monkeypatch,
):
    class RateLimit(Exception):
        status_code = 429
        response = SimpleNamespace(headers={})

    class DummyClient:
        def __init__(self, **_kwargs):
            pass

    scheduled_delays: list[float] = []
    attempts = 0

    def fake_completion(_client, _model, _messages, **_kwargs):
        nonlocal attempts
        attempts += 1
        if attempts <= 3:
            raise RateLimit()
        return '{"is_vulnerable": false}'

    monkeypatch.setattr(ai_engine, "OpenAI", DummyClient)
    monkeypatch.setattr(ai_engine, "_call_chat_completion", fake_completion)
    monkeypatch.setattr(ai_engine, "_wait_for_shared_rate_limit", lambda: None)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(
        ai_engine,
        "_schedule_shared_rate_limit",
        lambda delay: (scheduled_delays.append(delay) or delay, True),
    )
    monkeypatch.setattr(ai_engine, "_claim_rate_limit_notice", lambda: False)
    monkeypatch.setattr(ai_engine, "_uses_groq", lambda _cfg: True)
    monkeypatch.setattr(ai_engine, "_next_live_groq_model", lambda _cfg, _tried: None)

    request, _state = ai_engine._completion_requester(
        {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "gsk_test",
            "model": "llama-3.3-70b-versatile",
        },
        local=False,
    )

    assert request([{"role": "user", "content": "hi"}]) == '{"is_vulnerable": false}'
    assert attempts == 4
    assert scheduled_delays == [2.0, 4.0, 8.0]


def test_429_respects_retry_after_header_before_fallback(monkeypatch):
    class RateLimit(Exception):
        status_code = 429
        response = SimpleNamespace(headers={"Retry-After": "3.5"})

    class DummyClient:
        def __init__(self, **_kwargs):
            pass

    scheduled_delays: list[float] = []
    attempts = 0

    def fake_completion(_client, _model, _messages, **_kwargs):
        nonlocal attempts
        attempts += 1
        if attempts <= 2:
            raise RateLimit()
        return "recovered"

    monkeypatch.setattr(ai_engine, "OpenAI", DummyClient)
    monkeypatch.setattr(ai_engine, "_call_chat_completion", fake_completion)
    monkeypatch.setattr(ai_engine, "_wait_for_shared_rate_limit", lambda: None)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(
        ai_engine,
        "_schedule_shared_rate_limit",
        lambda delay: (scheduled_delays.append(delay) or delay, True),
    )
    monkeypatch.setattr(ai_engine, "_claim_rate_limit_notice", lambda: False)
    monkeypatch.setattr(ai_engine, "_uses_groq", lambda _cfg: True)

    request, _state = ai_engine._completion_requester(
        {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "gsk_test",
            "model": "llama-3.3-70b-versatile",
        },
        local=False,
    )

    assert request([{"role": "user", "content": "hi"}]) == "recovered"
    assert scheduled_delays == [3.5, 3.5]


def test_429_exhausted_checks_ollama_with_1s_timeout_and_raises_unavailable(
    monkeypatch,
):
    class RateLimit(Exception):
        status_code = 429
        response = SimpleNamespace(headers={})

    class DummyClient:
        def __init__(self, **_kwargs):
            pass

    scheduled_delays: list[float] = []
    ollama_checks: list[tuple[str, float]] = []

    def fake_ollama_get(url, timeout=None):
        ollama_checks.append((url, timeout))
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(ai_engine, "OpenAI", DummyClient)
    monkeypatch.setattr(
        ai_engine,
        "_call_chat_completion",
        lambda *_a, **_kw: (_ for _ in ()).throw(RateLimit()),
    )
    monkeypatch.setattr(ai_engine, "_wait_for_shared_rate_limit", lambda: None)
    monkeypatch.setattr(ai_engine, "_pace_cloud_request", lambda: None)
    monkeypatch.setattr(
        ai_engine,
        "_schedule_shared_rate_limit",
        lambda delay: (scheduled_delays.append(delay) or delay, True),
    )
    monkeypatch.setattr(ai_engine, "_claim_rate_limit_notice", lambda: False)
    monkeypatch.setattr(ai_engine, "_uses_groq", lambda _cfg: True)
    monkeypatch.setattr(ai_engine, "_next_live_groq_model", lambda _cfg, _tried: None)
    monkeypatch.setattr(ai_engine.httpx, "get", fake_ollama_get)

    request, _state = ai_engine._completion_requester(
        {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "gsk_test",
            "model": "llama-3.3-70b-versatile",
        },
        local=False,
    )

    with pytest.raises(ai_engine.AIUnavailableError):
        request([{"role": "user", "content": "hi"}])

    assert scheduled_delays == [2.0, 4.0, 8.0]
    assert ollama_checks == [(ai_engine.LOCAL_TAGS_URL, 1.0)]


def test_cli_scan_429_and_no_ollama_warns_and_returns_static_results(
    tmp_path: Path,
    monkeypatch,
):
    target = tmp_path / "app.py"
    target.write_text(
        "import os\n"
        "def run(cmd):\n"
        "    os.system(cmd)\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        cli,
        "load_config",
        lambda: {
            "provider": "groq",
            "base_url": "https://api.groq.com/openai/v1",
            "api_key": "gsk_test",
            "model": "llama-3.3-70b-versatile",
        },
    )
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])

    def raise_unavailable(*_args, **_kwargs):
        raise ai_engine.AIUnavailableError(
            "Cloud AI request failed (HTTP 429). Local Ollama is unavailable."
        )

    monkeypatch.setattr(cli, "analyze_findings", raise_unavailable)

    report_path = tmp_path / "report.json"
    result = CliRunner().invoke(
        cli.app,
        ["scan", str(tmp_path), "--format", "json", "--output", str(report_path)],
    )

    assert result.exit_code == 0, result.output
    assert "Skipping AI triage" in result.output or report_path.exists()
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    findings = payload if isinstance(payload, list) else payload.get("findings", [])
    assert findings, "Expected static findings to be returned when AI is unavailable"
    assert all(item.get("ai_verified") is False for item in findings)


def test_analyze_findings_batches_same_file_findings_in_single_request(
    tmp_path: Path,
    monkeypatch,
):
    target = tmp_path / "app.py"
    target.write_text(
        "import os\n"
        "def f1(a):\n    os.system(a)\n"
        "def f2(b):\n    eval(b)\n",
        encoding="utf-8",
    )
    findings = [
        {
            "file": "app.py",
            "abs_path": str(target),
            "line": 3,
            "issue": "Command Injection",
            "code": "os.system(a)",
            "context": "os.system(a)",
        },
        {
            "file": "app.py",
            "abs_path": str(target),
            "line": 5,
            "issue": "Code Execution",
            "code": "eval(b)",
            "context": "eval(b)",
        },
    ]

    batch_calls: list[int] = []

    def fake_batch(batch_findings, _local, _windows):
        batch_calls.append(len(batch_findings))
        return [{"is_vulnerable": True, "severity": "CRITICAL"} for _ in batch_findings]

    monkeypatch.setattr(ai_engine, "_analyze_finding_batch", fake_batch)

    verdicts = ai_engine.analyze_findings(findings, local=False)
    assert len(verdicts) == 2
    assert batch_calls == [2], f"Expected 1 batched call for 2 same-file findings, got {batch_calls}"
