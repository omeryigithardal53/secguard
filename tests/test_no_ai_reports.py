import json

from secguard.html_report import render_html_report
from secguard.reporter import (
    render_json_report,
    render_markdown_report,
    render_text_report,
)


def test_non_sarif_reports_preserve_no_ai_flow_metadata():
    finding = {
        "file": "server.js",
        "line": 8,
        "issue": "Command Injection Risk",
        "severity": "CRITICAL",
        "explanation": "Untrusted input reaches a command execution sink.",
        "ai_verified": False,
        "call_chain": "reporter.js:2 -> server.js:8",
        "code_flow": [
            {
                "file": "reporter.js",
                "line": 2,
                "message": "Untrusted data enters the program.",
            },
            {
                "file": "server.js",
                "line": 8,
                "message": "Untrusted data reaches a command sink.",
            },
        ],
    }

    json_finding = json.loads(
        render_json_report([finding], "project")
    )["findings"][0]
    assert json_finding["severity"] == "CRITICAL"
    assert json_finding["ai_verified"] is False
    assert json_finding["code_flow"][0]["file"] == "reporter.js"
    assert json_finding["call_chain"] == finding["call_chain"]

    markdown = render_markdown_report([finding])
    assert "AI verified:** No" in markdown
    assert "reporter.js:2" in markdown
    assert finding["call_chain"] in markdown

    text = render_text_report([finding])
    assert "AI verified: No" in text
    assert "reporter.js:2" in text
    assert finding["call_chain"] in text

    html = render_html_report([finding])
    assert "AI verified:</strong> No" in html
    assert "reporter.js:2" in html
    assert "reporter.js:2 -&gt; server.js:8" in html
