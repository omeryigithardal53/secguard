import json
import shutil
import textwrap
from pathlib import Path

from typer.testing import CliRunner

from secguard import ai_engine, cli, patcher, scanner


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
        "analyze_finding",
        lambda item, local=False: calls.append((item, local)) or {"is_vulnerable": False},
    )

    result = CliRunner().invoke(cli.app, ["scan", "target", "--local"])

    assert result.exit_code == 0, result.output
    assert calls == [(finding, True)]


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
        lambda _client, model, _messages: requested_models.append(model) or json.dumps({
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


def test_analyze_finding_falls_back_to_ollama_on_429(monkeypatch, capsys):
    class RateLimitError(Exception):
        status_code = 429

    client_options = []
    requested_models = []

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
    monkeypatch.setattr(ai_engine, "_call_chat_completion", complete)
    monkeypatch.setattr(ai_engine, "_ollama_is_available", lambda: True)
    monkeypatch.delenv("SECGUARD_LOCAL_MODEL", raising=False)

    result = ai_engine.analyze_finding(
        {"file": "example.py", "context": "", "issue": "test", "line": 1, "code": ""}
    )

    assert result is not None
    assert client_options == [
        {"base_url": "https://cloud.example/v1", "api_key": "cloud-key"},
        {"base_url": "http://localhost:11434/v1", "api_key": "ollama"},
    ]
    assert requested_models == ["cloud-model", "qwen2.5-coder:7b"]
    assert "yerel Ollama modeline aktarılıyor" in capsys.readouterr().out
