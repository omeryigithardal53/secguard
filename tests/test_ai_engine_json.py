import json

from typer.testing import CliRunner

from secguard import ai_engine, cli


def test_extract_json_list_wraps_single_finding_object():
    response = '{"index": 0, "is_vulnerable": false}'

    assert ai_engine._extract_json_list(response) == [{
        "index": 0,
        "is_vulnerable": False,
    }]


def test_extract_json_list_reads_results_wrapper():
    response = json.dumps({
        "results": [{"index": 0, "is_vulnerable": False}],
    })

    assert ai_engine._extract_json_list(response) == [
        {"index": 0, "is_vulnerable": False},
    ]


def test_unparseable_batch_response_falls_back_to_single_finding(monkeypatch):
    finding = {
        "file": "example.py",
        "line": 1,
        "issue": "Command Injection",
        "code": "run(user_input)",
    }
    fallback = {"is_vulnerable": True, "severity": "HIGH"}
    calls = []
    monkeypatch.setattr(ai_engine, "load_config", lambda: {"model": "test"})

    def completion_requester(_cfg, **_kwargs):
        return lambda *_args, **_kwargs: "not valid JSON", {}

    monkeypatch.setattr(ai_engine, "_completion_requester", completion_requester)
    monkeypatch.setattr(
        ai_engine,
        "analyze_finding",
        lambda candidate, local=False: calls.append((candidate, local)) or fallback,
    )

    verdicts = ai_engine._analyze_finding_batch([finding])

    assert calls == [(finding, False)]
    assert verdicts == [fallback]


def test_cli_keeps_unverified_finding_in_report(tmp_path, monkeypatch):
    target = tmp_path / "example.py"
    target.write_text("run(user_input)\n", encoding="utf-8")
    report_path = tmp_path / "report.json"
    finding = {
        "file": target.name,
        "abs_path": str(target),
        "line": 1,
        "issue": "Command Injection",
        "code": "run(user_input)",
        "severity": "HIGH",
    }
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [finding])
    monkeypatch.setattr(cli, "analyze_findings", lambda *_args, **_kwargs: [None])

    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(target),
            "--local",
            "--no-deps",
            "--no-cache",
            "--format",
            "json",
            "--output",
            str(report_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "[Unverified finding]" in result.output
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] == 1
    assert report["findings"][0]["description"].startswith(
        "AI could not validate the response"
    )
