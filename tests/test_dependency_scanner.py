import json

import httpx
import pytest
from typer.testing import CliRunner

from secguard import cli
from secguard import dependency_scanner
from secguard.reporter import render_sarif_report


def _osv_vulnerability(
    vulnerability_id,
    package_name,
    ecosystem,
    fixed_version,
    *,
    aliases=None,
):
    return {
        "id": vulnerability_id,
        "aliases": aliases or [],
        "summary": f"{package_name} has a known security issue.",
        "affected": [{
            "package": {"name": package_name, "ecosystem": ecosystem},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": fixed_version}],
            }],
        }],
        "database_specific": {
            "severity": "HIGH",
            "cwe_ids": ["CWE-79"],
        },
    }


def test_dependency_scan_batches_pinned_pypi_and_npm_queries(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "# production dependencies\nrequests==2.31.0\nunbounded>=1.0.0\nwildcard==1.2.*\n",
        encoding="utf-8",
    )
    package_json = tmp_path / "package.json"
    package_json.write_text(
        json.dumps({
            "dependencies": {"lodash": "^4.17.15", "floating": "*"},
            "devDependencies": {"jest": "29.0.0"},
        }, indent=2),
        encoding="utf-8",
    )

    responses = {
        ("npm", "lodash", "4.17.15"): _osv_vulnerability(
            "GHSA-5crp-9r3c-p9vr",
            "lodash",
            "npm",
            "4.17.21",
        ),
        ("PyPI", "requests", "2.31.0"): _osv_vulnerability(
            "GHSA-9wx4-h78v-vm56",
            "requests",
            "PyPI",
            "2.32.0",
            aliases=["CVE-2024-35195"],
        ),
    }
    calls = []

    class FakeResponse:
        def __init__(self, queries):
            self.queries = queries

        def raise_for_status(self):
            pass

        def json(self):
            return {
                "results": [
                    {
                        "vulns": [responses[key]]
                        if (key := (
                            query["package"]["ecosystem"],
                            query["package"]["name"],
                            query["version"],
                        )) in responses
                        else []
                    }
                    for query in self.queries
                ],
            }

    def fake_post(url, *, json, timeout):
        calls.append((url, json, timeout))
        return FakeResponse(json["queries"])

    monkeypatch.setattr(dependency_scanner.httpx, "post", fake_post)

    findings = dependency_scanner.scan_dependencies(tmp_path)

    assert len(calls) == 1
    assert calls[0][0] == dependency_scanner.OSV_QUERY_BATCH_URL
    assert calls[0][2] == dependency_scanner.OSV_TIMEOUT_SECONDS
    assert {
        (query["package"]["ecosystem"], query["package"]["name"], query["version"])
        for query in calls[0][1]["queries"]
    } == {
        ("npm", "lodash", "4.17.15"),
        ("npm", "jest", "29.0.0"),
        ("PyPI", "requests", "2.31.0"),
    }
    assert len(findings) == 2

    lodash = next(item for item in findings if item["package"] == "lodash")
    assert lodash["is_dependency"] is True
    assert lodash["vulnerability_ids"] == ["GHSA-5CRP-9R3C-P9VR"]
    assert lodash["file"] == "package.json"
    assert lodash["fixed_version"] == "4.17.21"
    assert lodash["fixed_code"] == '"lodash": "4.17.21"'

    requests = next(item for item in findings if item["package"] == "requests")
    assert requests["vulnerability_ids"] == ["GHSA-9WX4-H78V-VM56", "CVE-2024-35195"]
    assert requests["file"] == "requirements.txt"
    assert requests["line"] == 2
    assert requests["fixed_code"] == "requests==2.32.0"
    assert requests["severity"] == "HIGH"
    assert requests["cwe"] == "CWE-79"


@pytest.mark.parametrize(
    "error",
    [httpx.ConnectError("mock offline"), httpx.ReadTimeout("mock timeout")],
)
def test_dependency_scan_warns_and_returns_empty_on_network_error(
    tmp_path,
    monkeypatch,
    capsys,
    error,
):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    def fail_request(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(dependency_scanner.httpx, "post", fail_request)

    assert dependency_scanner.scan_dependencies(tmp_path) == []
    assert "OSV.dev bağlantısı başarısız" in capsys.readouterr().err


def test_scan_includes_osv_findings_in_terminal_and_markdown_report(monkeypatch):
    dependency_finding = {
        "file": "requirements.txt",
        "line": 1,
        "is_vulnerable": True,
        "is_dependency": True,
        "package": "requests",
        "version": "2.31.0",
        "ecosystem": "PyPI",
        "issue": "Bağımlılık zafiyeti: CVE-2024-35195",
        "severity": "HIGH",
        "cwe": "CWE-79",
        "explanation": "Requests zafiyetli sürümde.",
        "vulnerable_code": "requests==2.31.0",
        "fixed_code": "requests==2.32.0",
        "fixed_version": "2.32.0",
    }
    monkeypatch.setattr(cli, "scan_directory", lambda _: [])
    monkeypatch.setattr(cli, "scan_dependencies", lambda _: [dependency_finding])

    result = CliRunner().invoke(
        cli.app,
        ["scan", "target", "--no-ai", "--format", "md"],
    )

    assert result.exit_code == 0, result.output
    assert "CVE-2024-35195" in result.output
    assert "requests 2.31.0 (PyPI)" in result.output
    assert "requests==2.32.0" in result.output


def test_sarif_report_retains_osv_vulnerability_identifiers():
    finding = {
        "file": "package.json",
        "line": 4,
        "issue": "Bağımlılık zafiyeti: GHSA-5CRP-9R3C-P9VR, CVE-2024-12345",
        "severity": "HIGH",
        "cwe": "CWE-79",
        "explanation": "Paketin bu sürümü zafiyetlidir.",
        "is_dependency": True,
        "vulnerability_ids": ["GHSA-5CRP-9R3C-P9VR", "CVE-2024-12345"],
    }

    report = json.loads(render_sarif_report([finding]))
    result = report["runs"][0]["results"][0]

    assert "CVE-2024-12345" in result["message"]["text"]
    assert result["properties"]["vulnerabilityIds"] == finding["vulnerability_ids"]


def test_dependency_findings_still_report_when_ai_is_not_configured(monkeypatch):
    dependency_finding = {
        "file": "requirements.txt",
        "line": 1,
        "is_vulnerable": True,
        "is_dependency": True,
        "package": "requests",
        "version": "2.31.0",
        "version_spec": "2.31.0",
        "ecosystem": "PyPI",
        "issue": "Bağımlılık zafiyeti: CVE-2024-35195",
        "severity": "HIGH",
        "cwe": "CWE-79",
        "explanation": "Requests zafiyetli sürümde.",
        "vulnerable_code": "requests==2.31.0",
        "fixed_code": "requests==2.32.0",
        "fixed_version": "2.32.0",
    }
    monkeypatch.setattr(
        cli,
        "scan_directory",
        lambda _: [{"file": "app.py", "line": 5, "issue": "Static finding"}],
    )
    monkeypatch.setattr(cli, "scan_dependencies", lambda _: [dependency_finding])
    monkeypatch.setattr(cli, "load_config", lambda: None)
    monkeypatch.setattr(
        cli,
        "analyze_finding",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("AI should not run")),
    )

    result = CliRunner().invoke(cli.app, ["scan", "target", "--format", "md"])

    assert result.exit_code == 0, result.output
    assert "CVE-2024-35195" in result.output
    assert "kod bulguları doğrulanmadan bırakılıyor" in result.output


def test_scan_no_deps_skips_osv_scan(monkeypatch):
    monkeypatch.setattr(cli, "scan_directory", lambda _: [])
    monkeypatch.setattr(
        cli,
        "scan_dependencies",
        lambda _: (_ for _ in ()).throw(AssertionError("OSV scan should be skipped")),
    )

    result = CliRunner().invoke(cli.app, ["scan", "target", "--no-ai", "--no-deps"])

    assert result.exit_code == 0, result.output
