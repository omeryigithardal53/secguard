import pytest

from secguard.scanner import scan_directory


@pytest.mark.parametrize(
    "response",
    [
        'res.type("html").send(req.query.message)',
        "res.status(200).send(req.query.message)",
        'res.set("Content-Type", "text/html").send(req.query.message)',
    ],
)
def test_chained_express_response_methods_are_xss_sinks(tmp_path, response):
    target = tmp_path / "route.js"
    target.write_text(
        "app.get('/', (req, res) => {\n"
        f"  {response};\n"
        "});\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert any("XSS" in finding["issue"] for finding in findings)


def test_typescript_typed_helper_returns_taint_to_express_response(tmp_path):
    target = tmp_path / "route.ts"
    target.write_text(
        "function renderNotice(message: string): string {\n"
        "  return `<div>${String(message).trim()}</div>`;\n"
        "}\n"
        "export function handler(req: Request, res: Response): void {\n"
        "  const message: string = String(req.query.notice).trim();\n"
        '  res.type("html").send(renderNotice(message));\n'
        "}\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert any("XSS" in finding["issue"] for finding in findings)
