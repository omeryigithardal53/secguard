from typer.testing import CliRunner

from secguard import cli
from secguard.html_report import render_html_report


def test_html_report_escapes_code_and_includes_flow_and_patch():
    payload = "<script>alert(1)</script>"
    report = render_html_report(
        [
            {
                "file": "unsafe.py",
                "line": 12,
                "issue": "Unsafe code",
                "severity": "HIGH",
                "code": payload,
                "code_flow": [
                    {
                        "file": "unsafe.py",
                        "line": 12,
                        "code": payload,
                        "message": "Untrusted input reaches a sink.",
                    }
                ],
                "explanation": "User-controlled input is executed.",
                "patch": "safe = html.escape(user_input)",
            }
        ]
    )

    assert "<!DOCTYPE html>" in report
    assert "<style>" in report
    assert "<script>" in report
    assert "<link " not in report
    assert "<script src=" not in report
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report
    assert payload not in report
    assert "Kod akışı" in report
    assert "Untrusted input reaches a sink." in report
    assert "safe = html.escape(user_input)" in report


def test_scan_writes_standalone_html_report_offline(tmp_path, monkeypatch):
    source = tmp_path / "clean.py"
    source.write_text("value = 1\n", encoding="utf-8")
    output = tmp_path / "report.html"
    monkeypatch.setattr(cli, "scan_dependencies", lambda _target: [])
    runner = CliRunner()

    result = runner.invoke(
        cli.app,
        [
            "scan",
            str(source),
            "--no-ai",
            "--no-deps",
            "--format",
            "html",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    report = output.read_text(encoding="utf-8")
    assert report.startswith("<!DOCTYPE html>")
    assert "<html" in report and "</html>" in report
