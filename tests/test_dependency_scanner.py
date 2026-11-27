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
    severity="HIGH",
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
            "severity": severity,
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
                            query.get("version"),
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
        (
            query["package"]["ecosystem"],
            query["package"]["name"],
            query.get("version"),
        )
        for query in calls[0][1]["queries"]
    } == {
        ("npm", "lodash", "4.17.15"),
        ("npm", "jest", "29.0.0"),
        ("PyPI", "requests", "2.31.0"),
        ("PyPI", "unbounded", "1.0.0"),
        ("npm", "floating", None),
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


def test_requirements_lower_bounds_are_queried_and_reported_as_unpinned(
    tmp_path,
    monkeypatch,
):
    (tmp_path / "requirements-dev.txt").write_text(
        "alpha>=1.2.0\nbeta~=2.3.4\n",
        encoding="utf-8",
    )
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
                        "vulns": [_osv_vulnerability(
                            f"GHSA-1111-2222-{index:04}",
                            query["package"]["name"],
                            "PyPI",
                            "3.0.0",
                        )],
                    }
                    for index, query in enumerate(self.queries, start=1)
                ],
            }

    def fake_post(_url, *, json, timeout):
        calls.append(json)
        return FakeResponse(json["queries"])

    monkeypatch.setattr(dependency_scanner.httpx, "post", fake_post)

    findings = dependency_scanner.scan_dependencies(tmp_path)

    assert {
        (query["package"]["name"], query["version"])
        for query in calls[0]["queries"]
    } == {("alpha", "1.2.0"), ("beta", "2.3.4")}
    assert len(findings) == 2
    assert "tam sabitlenmemiş (>=1.2.0)" in findings[0]["explanation"]
    assert "alt sınır sürümü 1.2.0" in findings[0]["explanation"]
    assert "tam sabitlenmemiş (~=2.3.4)" in findings[1]["explanation"]


def test_unversioned_requirements_query_only_reports_high_or_critical(
    tmp_path,
    monkeypatch,
):
    (tmp_path / "requirements.txt").write_text("floating-package\n", encoding="utf-8")
    critical = _osv_vulnerability(
        "GHSA-1111-2222-3333",
        "floating-package",
        "PyPI",
        "2.0.0",
        severity="CRITICAL",
    )
    medium = _osv_vulnerability(
        "GHSA-4444-5555-6666",
        "floating-package",
        "PyPI",
        "2.0.0",
        severity="MEDIUM",
    )
    calls = []

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"results": [{"vulns": [critical, medium]}]}

    def fake_post(_url, *, json, timeout):
        calls.append(json)
        return FakeResponse()

    monkeypatch.setattr(dependency_scanner.httpx, "post", fake_post)

    findings = dependency_scanner.scan_dependencies(tmp_path)

    assert calls[0]["queries"] == [
        {"package": {"name": "floating-package", "ecosystem": "PyPI"}}
    ]
    assert len(findings) == 1
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["version"] == "belirtilmemiş"
    assert "sürüm sabitlenmemiş (belirtilmemiş)" in findings[0]["explanation"]


def test_package_lock_v1_and_v2_resolved_versions_use_npm_ecosystem(
    tmp_path,
    monkeypatch,
):
    modern_dir = tmp_path / "modern"
    modern_dir.mkdir()
    (modern_dir / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/lodash": {"version": "4.17.20"},
                "node_modules/@scope/pkg": {"version": "1.0.2"},
            },
        }),
        encoding="utf-8",
    )
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    (legacy_dir / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 1,
            "dependencies": {
                "express": {
                    "version": "4.18.2",
                    "dependencies": {"cookie": {"version": "0.5.0"}},
                },
            },
        }),
        encoding="utf-8",
    )
    calls = []

    class FakeResponse:
        def __init__(self, queries):
            self.queries = queries

        def raise_for_status(self):
            pass

        def json(self):
            return {"results": [{"vulns": []} for _ in self.queries]}

    def fake_post(_url, *, json, timeout):
        calls.append(json)
        return FakeResponse(json["queries"])

    monkeypatch.setattr(dependency_scanner.httpx, "post", fake_post)

    findings = dependency_scanner.scan_dependencies(tmp_path)

    queries = calls[0]["queries"]
    assert {
        (query["package"]["name"], query["package"]["ecosystem"], query["version"])
        for query in queries
    } == {
        ("lodash", "npm", "4.17.20"),
        ("@scope/pkg", "npm", "1.0.2"),
        ("express", "npm", "4.18.2"),
        ("cookie", "npm", "0.5.0"),
    }
    assert findings == []


def test_malformed_manifest_does_not_prevent_other_dependency_scans(
    tmp_path,
    monkeypatch,
    capsys,
):
    (tmp_path / "package.json").write_text("{ invalid json", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "valid-package==1.0.0\nnot a valid requirement !!!\n",
        encoding="utf-8",
    )

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"results": [{"vulns": []}]}

    calls = []

    def fake_post(_url, *, json, timeout):
        calls.append(json)
        return FakeResponse()

    monkeypatch.setattr(dependency_scanner.httpx, "post", fake_post)

    assert dependency_scanner.scan_dependencies(tmp_path) == []
    assert len(calls) == 1
    assert len(calls[0]["queries"]) == 1
    assert calls[0]["queries"][0]["package"]["name"] == "valid-package"
    assert "geçerli JSON değil" in capsys.readouterr().err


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
