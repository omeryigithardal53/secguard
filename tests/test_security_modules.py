import json
import shutil
import textwrap
from pathlib import Path

from secguard import ai_engine, patcher, scanner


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
