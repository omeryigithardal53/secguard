import json
import threading

from typer.testing import CliRunner

from secguard import ai_engine, cli, scanner
from secguard.cache import ScanCache


def _finding(target):
    return {
        "file": target.name,
        "abs_path": str(target),
        "line": 1,
        "issue": "Command Injection",
        "code": "run(user_input)",
        "context": "run(user_input)",
    }


def _configure_ai(monkeypatch, model="test-model"):
    monkeypatch.setattr(ai_engine, "load_config", lambda: {
        "provider": "test-provider",
        "base_url": "https://example.invalid/v1",
        "api_key": "test-key",
        "model": model,
    })
    calls = []

    def completion_requester(_cfg, local):
        assert not local

        def request(_messages, *, max_tokens=None):
            calls.append(max_tokens)
            return json.dumps([{"index": 0, "is_vulnerable": False}])

        return request, {"using_local": False}

    monkeypatch.setattr(ai_engine, "_completion_requester", completion_requester)
    return calls


def test_cached_finding_does_not_call_ai_again(tmp_path, monkeypatch):
    target = tmp_path / "app.py"
    target.write_text("run(user_input)\n", encoding="utf-8")
    finding = _finding(target)
    cache = ScanCache(tmp_path)
    calls = _configure_ai(monkeypatch)

    first = ai_engine.analyze_findings([finding], cache=cache)
    second = ai_engine.analyze_findings([finding], cache=cache)

    assert first == second
    assert len(calls) == 1


def test_file_content_or_model_change_invalidates_cached_verdict(
    tmp_path,
    monkeypatch,
):
    target = tmp_path / "app.py"
    target.write_text("run(user_input)\n", encoding="utf-8")
    finding = _finding(target)
    cache = ScanCache(tmp_path)
    calls = _configure_ai(monkeypatch)

    ai_engine.analyze_findings([finding], cache=cache)
    target.write_text("run(validated_input)\n", encoding="utf-8")
    ai_engine.analyze_findings([finding], cache=cache)
    monkeypatch.setattr(ai_engine, "load_config", lambda: {
        "provider": "test-provider",
        "base_url": "https://example.invalid/v1",
        "api_key": "test-key",
        "model": "another-model",
    })
    ai_engine.analyze_findings([finding], cache=cache)

    assert len(calls) == 3


def test_scan_no_cache_skips_cache(tmp_path, monkeypatch):
    target = tmp_path / "app.py"
    target.write_text("run(user_input)\n", encoding="utf-8")
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [_finding(target)])
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    monkeypatch.setattr(cli, "load_config", lambda: {
        "provider": "test-provider",
        "model": "test-model",
    })
    analyzer_args = []

    def analyze(findings, local=False, cache=None):
        analyzer_args.append(cache)
        return [{"is_vulnerable": False, "severity": "LOW"}]

    monkeypatch.setattr(cli, "analyze_findings", analyze)
    result = CliRunner().invoke(
        cli.app,
        ["scan", str(tmp_path), "--no-deps", "--no-cache", "--format", "text"],
    )

    assert result.exit_code == 0, result.output
    assert analyzer_args == [None]
    assert not (tmp_path / ".secguard-cache.json").exists()


def test_parallel_directory_scan_is_deterministic(tmp_path, monkeypatch):
    (tmp_path / "b.py").write_text("eval(user_input)\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("eval(user_input)\n", encoding="utf-8")
    original_scan_single_file = scanner._scan_single_file
    workers_barrier = threading.Barrier(2)

    def synchronized_scan(*args):
        workers_barrier.wait(timeout=5)
        return original_scan_single_file(*args)

    monkeypatch.setattr(scanner, "_scan_single_file", synchronized_scan)

    first = scanner.scan_directory(str(tmp_path))
    second = scanner.scan_directory(str(tmp_path))

    assert first
    assert first == second
    assert [finding["file"] for finding in first] == sorted(
        finding["file"] for finding in first
    )


def test_scan_directory_ignores_its_cache_file(tmp_path, monkeypatch):
    cache_file = tmp_path / ".secguard-cache.json"
    cache_file.write_text("eval(user_input)\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("safe = True\n", encoding="utf-8")
    original_scan_single_file = scanner._scan_single_file
    scanned_files = []

    def record_scan(*args):
        scanned_files.append(args[0])
        return original_scan_single_file(*args)

    monkeypatch.setattr(scanner, "_scan_single_file", record_scan)
    scanner.scan_directory(str(tmp_path))

    assert scanned_files == [tmp_path / "app.py"]


def test_scan_directory_reuses_static_cache(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("eval(user_input)\n", encoding="utf-8")
    (tmp_path / "other.py").write_text("safe = True\n", encoding="utf-8")
    original_scan_single_file = scanner._scan_single_file
    scanned_files = []

    def record_scan(*args):
        scanned_files.append(args[0])
        return original_scan_single_file(*args)

    monkeypatch.setattr(scanner, "_scan_single_file", record_scan)

    first = scanner.scan_directory(str(tmp_path), use_cache=True)
    calls_after_first_scan = len(scanned_files)
    second = scanner.scan_directory(str(tmp_path), use_cache=True)

    assert first
    assert first == second
    assert calls_after_first_scan == 2
    assert len(scanned_files) == calls_after_first_scan
    assert scanner.get_scan_stats()["scanned"] == 2
